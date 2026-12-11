//! Everything kept in the shared object store: the passkey list, the revocation list and
//! enrolment tickets.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use object_store::path::Path;
use object_store::{ObjectStore, ObjectStoreExt, PutMode, PutOptions, UpdateVersion};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use webauthn_rs::prelude::Passkey;

use crate::AuthError;
use crate::crypto::sha256_hex;

pub(crate) const PASSKEYS_PATH: &str = "auth/passkeys.json";
pub(crate) const REVOKED_PATH: &str = "auth/revoked.json";
const TICKETS_PREFIX: &str = "auth/tickets";
/// Documents here are tiny; anything larger is damage, not data.
const MAX_DOC_BYTES: u64 = 1024 * 1024;
const UPDATE_ATTEMPTS: u32 = 16;
pub(crate) const CACHE_TTL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct PasskeyFile {
    #[serde(default)]
    pub passkeys: Vec<StoredPasskey>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StoredPasskey {
    /// Credential id, base64url.
    pub id: String,
    pub label: String,
    /// Unix seconds.
    pub created: u64,
    #[serde(default)]
    pub last_used: Option<u64>,
    /// Public key, counter and flags as webauthn-rs keeps them.
    pub passkey: Passkey,
}

impl PasskeyFile {
    pub(crate) fn find(&self, id: &str) -> Option<&StoredPasskey> {
        self.passkeys.iter().find(|p| p.id == id)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct RevokedFile {
    /// Sessions signed in before this time (unix seconds) no longer work: "sign out everywhere".
    #[serde(default)]
    pub not_before: u64,
    #[serde(default)]
    pub sids: Vec<RevokedSid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct RevokedSid {
    pub sid: String,
    /// After this time no copy of the session can still be valid, so the entry can go.
    pub until: u64,
}

/// Revoked session ids kept individually; past this, "sign out everywhere" takes over.
pub(crate) const MAX_REVOKED_SIDS: usize = 500;

/// A JSON document in the object store, cached briefly and updated with conditional puts so
/// that two machines writing at once cannot lose each other's change.
pub(crate) struct JsonDoc<T> {
    store: Arc<dyn ObjectStore>,
    path: Path,
    cache: Mutex<Option<(Instant, Arc<T>)>>,
    warned_unconditional: AtomicBool,
}

impl<T> JsonDoc<T>
where
    T: Serialize + DeserializeOwned + Default + Send + Sync + 'static,
{
    pub(crate) fn new(store: Arc<dyn ObjectStore>, path: &str) -> Self {
        Self {
            store,
            path: Path::from(path),
            cache: Mutex::new(None),
            warned_unconditional: AtomicBool::new(false),
        }
    }

    async fn read(&self) -> Result<(T, Option<UpdateVersion>), AuthError> {
        match self.store.get(&self.path).await {
            Ok(got) => {
                if got.meta.size > MAX_DOC_BYTES {
                    return Err(AuthError::Corrupt(self.path.to_string()));
                }
                let version = UpdateVersion {
                    e_tag: got.meta.e_tag.clone(),
                    version: got.meta.version.clone(),
                };
                let bytes = got.bytes().await?;
                let value = serde_json::from_slice(&bytes)
                    .map_err(|_| AuthError::Corrupt(self.path.to_string()))?;
                Ok((value, Some(version)))
            }
            Err(object_store::Error::NotFound { .. }) => Ok((T::default(), None)),
            Err(e) => Err(e.into()),
        }
    }

    fn remember(&self, value: Arc<T>) {
        if let Ok(mut c) = self.cache.lock() {
            *c = Some((Instant::now(), value));
        }
    }

    /// The document, at most [`CACHE_TTL`] old.
    pub(crate) async fn get(&self) -> Result<Arc<T>, AuthError> {
        if let Ok(c) = self.cache.lock()
            && let Some((at, value)) = c.as_ref()
            && at.elapsed() < CACHE_TTL
        {
            return Ok(value.clone());
        }
        self.get_fresh().await
    }

    /// The document as the store has it now.
    pub(crate) async fn get_fresh(&self) -> Result<Arc<T>, AuthError> {
        let (value, _) = self.read().await?;
        let value = Arc::new(value);
        self.remember(value.clone());
        Ok(value)
    }

    /// Read, change with `change`, and write back only if nobody else wrote in between;
    /// otherwise start again from what they wrote. `change` may run several times.
    pub(crate) async fn update<R>(
        &self,
        mut change: impl FnMut(&mut T) -> Result<R, AuthError>,
    ) -> Result<R, AuthError> {
        for attempt in 0..UPDATE_ATTEMPTS {
            let (mut value, version) = self.read().await?;
            let out = change(&mut value)?;
            let bytes = serde_json::to_vec_pretty(&value)?;
            let mode = match version {
                None => PutMode::Create,
                Some(v) if v.e_tag.is_none() && v.version.is_none() => PutMode::Overwrite,
                Some(v) => PutMode::Update(v),
            };
            match self
                .store
                .put_opts(&self.path, bytes.clone().into(), PutOptions::from(mode))
                .await
            {
                Ok(_) => {
                    self.remember(Arc::new(value));
                    return Ok(out);
                }
                Err(object_store::Error::Precondition { .. })
                | Err(object_store::Error::AlreadyExists { .. }) => {
                    // Someone else wrote first; back off a little, with jitter, and retry.
                    let jitter = crate::crypto::random_bytes::<1>()
                        .map(|b| b[0])
                        .unwrap_or(0);
                    let ms = (u64::from(attempt) + 1) * 5 + u64::from(jitter % 20);
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                }
                Err(object_store::Error::NotImplemented { .. }) => {
                    // A local directory store cannot do conditional updates. It is only used on
                    // one machine, so an ordinary overwrite is safe enough there.
                    if !self.warned_unconditional.swap(true, Ordering::Relaxed) {
                        tracing::warn!(
                            path = %self.path,
                            "object store has no conditional put; using plain overwrite"
                        );
                    }
                    self.store
                        .put_opts(
                            &self.path,
                            bytes.into(),
                            PutOptions::from(PutMode::Overwrite),
                        )
                        .await?;
                    self.remember(Arc::new(value));
                    return Ok(out);
                }
                Err(e) => return Err(e.into()),
            }
        }
        Err(AuthError::Conflict)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TicketFile {
    created: u64,
    expires: u64,
}

/// One-time enrolment links. Only a hash of each ticket is stored, so reading the store does
/// not give anyone a usable link.
pub(crate) struct Tickets {
    store: Arc<dyn ObjectStore>,
}

pub(crate) const TICKET_TTL_SECS: u64 = 15 * 60;

/// Tickets are 43 base64url characters; anything else is not one of ours.
fn ticket_shape_ok(ticket: &str) -> bool {
    ticket.len() == 43
        && ticket
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl Tickets {
    pub(crate) fn new(store: Arc<dyn ObjectStore>) -> Self {
        Self { store }
    }

    fn path(hash: &str, suffix: &str) -> Path {
        Path::from(format!("{TICKETS_PREFIX}/{hash}{suffix}"))
    }

    /// Hash of a ticket, or `None` if it cannot be one.
    pub(crate) fn hash(ticket: &str) -> Option<String> {
        ticket_shape_ok(ticket).then(|| sha256_hex(ticket.as_bytes()))
    }

    /// Makes a new ticket valid for 15 minutes and clears out expired ones.
    pub(crate) async fn create(&self, now: u64) -> Result<String, AuthError> {
        self.sweep(now).await;
        let ticket = crate::crypto::random_token()?;
        let hash = sha256_hex(ticket.as_bytes());
        let file = TicketFile {
            created: now,
            expires: now.saturating_add(TICKET_TTL_SECS),
        };
        self.store
            .put_opts(
                &Self::path(&hash, ".json"),
                serde_json::to_vec(&file)?.into(),
                PutOptions::from(PutMode::Create),
            )
            .await?;
        Ok(ticket)
    }

    async fn load(&self, hash: &str) -> Result<Option<TicketFile>, AuthError> {
        match self.store.get(&Self::path(hash, ".json")).await {
            Ok(got) => {
                if got.meta.size > 4096 {
                    return Ok(None);
                }
                let bytes = got.bytes().await?;
                Ok(serde_json::from_slice(&bytes).ok())
            }
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Whether the ticket with this hash exists and has not expired, without using it up.
    pub(crate) async fn is_valid(&self, hash: &str, now: u64) -> Result<bool, AuthError> {
        Ok(self.load(hash).await?.is_some_and(|t| t.expires > now))
    }

    /// Uses up a ticket. Exactly one caller can succeed, even across machines: the first to
    /// create the `.used` marker wins, and the ticket is checked only after that.
    pub(crate) async fn consume(&self, hash: &str, now: u64) -> Result<bool, AuthError> {
        let marker = Self::path(hash, ".used");
        match self
            .store
            .put_opts(
                &marker,
                b"1".to_vec().into(),
                PutOptions::from(PutMode::Create),
            )
            .await
        {
            Ok(_) => {}
            Err(object_store::Error::AlreadyExists { .. }) => return Ok(false),
            Err(e) => return Err(e.into()),
        }
        let valid = self.load(hash).await?.is_some_and(|t| t.expires > now);
        let ticket = Self::path(hash, ".json");
        match self.store.delete(&ticket).await {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => {}
            Err(e) => {
                // Leave the marker in place so the ticket stays unusable.
                tracing::warn!(error = %e, "could not delete a used enrolment ticket");
                return Ok(valid);
            }
        }
        // The ticket is gone, so a later marker cannot lead to a second use.
        if let Err(e) = self.store.delete(&marker).await {
            tracing::debug!(error = %e, "could not delete ticket marker");
        }
        Ok(valid)
    }

    /// Deletes expired tickets. Best effort: failures only leave harmless files behind.
    async fn sweep(&self, now: u64) {
        let prefix = Path::from(TICKETS_PREFIX);
        let mut listing = self.store.list(Some(&prefix));
        let mut stale = Vec::new();
        while let Some(Ok(meta)) = listing.next().await {
            let name = meta.location.filename().unwrap_or_default().to_string();
            if let Some(hash) = name.strip_suffix(".json") {
                if self
                    .load(hash)
                    .await
                    .ok()
                    .flatten()
                    .is_none_or(|t| t.expires <= now)
                {
                    stale.push(meta.location.clone());
                }
            } else if name.ends_with(".used") {
                // Markers older than a ticket's whole life are leftovers.
                let age = modified_age(&meta, now);
                if age > TICKET_TTL_SECS * 2 {
                    stale.push(meta.location.clone());
                }
            }
            if stale.len() > 200 {
                break;
            }
        }
        for path in stale {
            let _ = self.store.delete(&path).await;
        }
    }
}

fn modified_age(meta: &object_store::ObjectMeta, now: u64) -> u64 {
    let modified = u64::try_from(meta.last_modified.timestamp()).unwrap_or(0);
    now.saturating_sub(modified)
}

#[cfg(test)]
mod tests {
    use super::*;
    use object_store::memory::InMemory;

    #[derive(Debug, Default, Clone, Serialize, Deserialize)]
    struct Counter {
        items: Vec<u32>,
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_updates_from_two_machines_keep_every_change() {
        let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
        // Two documents over the same store stand in for two machines.
        let a = Arc::new(JsonDoc::<Counter>::new(store.clone(), "auth/test.json"));
        let b = Arc::new(JsonDoc::<Counter>::new(store.clone(), "auth/test.json"));
        let mut tasks = Vec::new();
        for i in 0..24u32 {
            let doc = if i % 2 == 0 { a.clone() } else { b.clone() };
            tasks.push(tokio::spawn(async move {
                doc.update(|c| {
                    c.items.push(i);
                    Ok(())
                })
                .await
            }));
        }
        for t in tasks {
            t.await.expect("join").expect("update");
        }
        let mut items = a.get_fresh().await.expect("read").items.clone();
        items.sort_unstable();
        assert_eq!(items, (0..24).collect::<Vec<_>>());
    }

    #[tokio::test]
    async fn cache_serves_stale_until_fresh_read() {
        let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
        let a = JsonDoc::<Counter>::new(store.clone(), "auth/test.json");
        let b = JsonDoc::<Counter>::new(store.clone(), "auth/test.json");
        assert!(a.get().await.expect("get").items.is_empty());
        b.update(|c| {
            c.items.push(1);
            Ok(())
        })
        .await
        .expect("update");
        // Machine A still has its 30-second cache.
        assert!(a.get().await.expect("get").items.is_empty());
        assert_eq!(a.get_fresh().await.expect("get").items, vec![1]);
    }

    #[tokio::test]
    async fn ticket_is_single_use() {
        let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
        let tickets = Tickets::new(store.clone());
        let now = 1_000_000;
        let t = tickets.create(now).await.expect("create");
        let h = Tickets::hash(&t).expect("shape");
        assert!(tickets.is_valid(&h, now + 1).await.expect("valid"));
        // A second machine racing for the same ticket: exactly one wins.
        let other = Tickets::new(store.clone());
        let (r1, r2) = tokio::join!(tickets.consume(&h, now + 2), other.consume(&h, now + 2));
        let wins = [r1.expect("c1"), r2.expect("c2")]
            .iter()
            .filter(|w| **w)
            .count();
        assert_eq!(wins, 1);
        assert!(!tickets.consume(&h, now + 3).await.expect("again"));
        assert!(!tickets.is_valid(&h, now + 3).await.expect("valid"));
    }

    #[tokio::test]
    async fn ticket_expires_after_15_minutes() {
        let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
        let tickets = Tickets::new(store);
        let now = 1_000_000;
        let t = tickets.create(now).await.expect("create");
        let h = Tickets::hash(&t).expect("shape");
        assert!(
            tickets
                .is_valid(&h, now + TICKET_TTL_SECS - 1)
                .await
                .expect("v")
        );
        assert!(
            !tickets
                .is_valid(&h, now + TICKET_TTL_SECS)
                .await
                .expect("v")
        );
        assert!(!tickets.consume(&h, now + TICKET_TTL_SECS).await.expect("c"));
        // An expired ticket is swept when a new one is made.
        let _ = tickets
            .create(now + TICKET_TTL_SECS + 1)
            .await
            .expect("create");
        assert!(tickets.load(&h).await.expect("load").is_none());
    }

    #[test]
    fn ticket_shape() {
        assert!(Tickets::hash("../../etc/passwd").is_none());
        assert!(Tickets::hash("").is_none());
        assert!(Tickets::hash(&"a".repeat(43)).is_some());
        assert!(Tickets::hash(&"a".repeat(44)).is_none());
    }
}
