//! The daily stand-in for a visitor.
//!
//! A stand-in is an HMAC of the site, the address and the user agent under a key that lives
//! for one day. Every machine uses the same key for a day, so a visitor gets the same stand-in
//! whichever machine answers. The key is random and its only stored copy, sealed in the object
//! store, is deleted when the day is over; once it is gone nobody can recompute a stand-in from
//! an address, so the stand-ins in the records say nothing about who the visitor was.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use futures_util::TryStreamExt;
use object_store::path::Path as StorePath;
use object_store::{ObjectStore, ObjectStoreExt, PutMode, PutOptions, PutPayload};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::now_micros;

const MICROS_PER_SEC: i64 = 1_000_000;
const DAY_SECS: i64 = 86_400;
/// Key days turn at 09:00 UTC.
const TURN_SECS: i64 = 9 * 3_600;
/// How long before the turn the next day's key is fetched.
const LEAD_SECS: i64 = 10 * 60;
const SYNC_EVERY: Duration = Duration::from_secs(30);
/// How often the store is listed for keys to delete on an ordinary pass. The first pass of
/// a process and the first pass of each new day always list, so yesterday's key is gone
/// within a pass of the turn; the hourly look catches anything a failed delete left behind.
const PRUNE_EVERY_SECS: i64 = 3_600;
const PREFIX: &str = "visitor-keys";
const SEAL_VERSION: u8 = 1;
const KEY_LEN: usize = 32;

/// The key day a moment falls in, `YYYY-MM-DD`. Days turn at 09:00 UTC, the quietest hour
/// for a mostly North American audience, so that few visits are cut in two.
pub fn key_day(ts_micros: i64) -> String {
    day_name(day_index(ts_micros))
}

/// Whole key days since the one that began at 1970-01-01T09:00Z.
fn day_index(ts_micros: i64) -> i64 {
    ts_micros
        .div_euclid(MICROS_PER_SEC)
        .saturating_sub(TURN_SECS)
        .div_euclid(DAY_SECS)
}

fn day_name(index: i64) -> String {
    match time::OffsetDateTime::from_unix_timestamp(index.saturating_mul(DAY_SECS)) {
        Ok(at) => format!(
            "{:04}-{:02}-{:02}",
            at.year(),
            u8::from(at.month()),
            at.day()
        ),
        Err(_) => "0000-00-00".to_string(),
    }
}

/// Unix microseconds at which key day `index` ends.
fn day_end_micros(index: i64) -> i64 {
    index
        .saturating_add(1)
        .saturating_mul(DAY_SECS)
        .saturating_add(TURN_SECS)
        .saturating_mul(MICROS_PER_SEC)
}

fn object_key(day: &str) -> String {
    format!("{PREFIX}/{day}")
}

/// One day's HMAC key. Its `Debug` never shows the key.
struct DayKey(hmac::Key);

impl DayKey {
    fn from_bytes(bytes: &[u8; KEY_LEN]) -> DayKey {
        DayKey(hmac::Key::new(hmac::HMAC_SHA256, bytes))
    }

    fn random() -> DayKey {
        DayKey::from_bytes(&random_key_bytes())
    }
}

impl std::fmt::Debug for DayKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DayKey(..)")
    }
}

fn random_key_bytes() -> [u8; KEY_LEN] {
    let mut bytes = [0u8; KEY_LEN];
    if SystemRandom::new().fill(&mut bytes).is_err() {
        // Without the system generator there is no secret key to be had; fall back to one
        // drawn from the clock and the allocator so stand-ins still differ between runs.
        let seed = format!("{}:{:p}", now_micros(), &bytes);
        let digest = ring::digest::digest(&ring::digest::SHA256, seed.as_bytes());
        bytes.copy_from_slice(digest.as_ref());
        tracing::error!("system random generator failed; visitor key is weak");
    }
    bytes
}

/// The key that seals day keys in the store. Its `Debug` never shows the key.
struct SealKey([u8; 32]);

impl std::fmt::Debug for SealKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SealKey(..)")
    }
}

impl SealKey {
    fn aead(&self) -> Option<LessSafeKey> {
        UnboundKey::new(&CHACHA20_POLY1305, &self.0)
            .ok()
            .map(LessSafeKey::new)
    }

    fn aad(object_key: &str) -> Vec<u8> {
        let mut aad = Vec::with_capacity(1 + object_key.len());
        aad.push(SEAL_VERSION);
        aad.extend_from_slice(object_key.as_bytes());
        aad
    }

    /// `version || nonce || ciphertext || tag`, with the version and object key as associated
    /// data so a sealed key moved to another day fails to open.
    fn seal(&self, object_key: &str, plain: &[u8]) -> Option<Vec<u8>> {
        let mut nonce = [0u8; NONCE_LEN];
        SystemRandom::new().fill(&mut nonce).ok()?;
        let mut buf = plain.to_vec();
        self.aead()?
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(Self::aad(object_key)),
                &mut buf,
            )
            .ok()?;
        let mut out = Vec::with_capacity(1 + NONCE_LEN + buf.len());
        out.push(SEAL_VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&buf);
        Some(out)
    }

    fn open(&self, object_key: &str, sealed: &[u8]) -> Option<[u8; KEY_LEN]> {
        let (&version, rest) = sealed.split_first()?;
        if version != SEAL_VERSION || rest.len() < NONCE_LEN {
            return None;
        }
        let (nonce, ciphertext) = rest.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
        let mut buf = ciphertext.to_vec();
        let plain = self
            .aead()?
            .open_in_place(nonce, Aad::from(Self::aad(object_key)), &mut buf)
            .ok()?;
        <[u8; KEY_LEN]>::try_from(&*plain).ok()
    }
}

/// What the store held for a day.
enum Fetched {
    Key([u8; KEY_LEN]),
    /// The object is there but does not open under this machine's seal key.
    Unreadable,
}

#[derive(Default)]
struct Held {
    /// Keys shared through the store, by day name.
    shared: HashMap<String, DayKey>,
    /// Keys known only to this process, by day name, used while no shared key is held.
    local: HashMap<String, DayKey>,
}

/// Daily visitor keys, shared between machines through the object store when one is given.
pub struct VisitorKeys {
    held: RwLock<Held>,
    store: Option<(Arc<dyn ObjectStore>, SealKey)>,
    /// The day and time of the last pass that deleted other days' keys from the store.
    pruned: Mutex<Option<(String, i64)>>,
    stop: Notify,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for VisitorKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VisitorKeys")
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

/// Which visitor key is in use.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct KeyStatus {
    /// The key day in use now, `YYYY-MM-DD`.
    pub day: String,
    /// True when this machine is using the key shared through the store, false while it is
    /// still on a key only this process knows.
    pub shared: bool,
}

impl VisitorKeys {
    /// Never fails and never waits on the store. It starts with a random key known only to
    /// this process; a background task swaps in the day's shared key as soon as the store
    /// gives or accepts one. Outside a Tokio runtime there is no background task and the keys
    /// stay local to this process.
    pub fn start(store: Arc<dyn ObjectStore>, seal_key: [u8; 32]) -> Arc<VisitorKeys> {
        let keys = Arc::new(Self::with_store(Some((store, SealKey(seal_key)))));
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                let worker = Arc::clone(&keys);
                let handle = runtime.spawn(async move { worker.run().await });
                *keys.task.lock().unwrap_or_else(PoisonError::into_inner) = Some(handle);
            }
            Err(_) => tracing::warn!("visitor keys started outside a runtime; keys stay local"),
        }
        keys
    }

    /// Keys that never leave this process: for tests and for running without a store.
    pub fn local() -> Arc<VisitorKeys> {
        Arc::new(Self::with_store(None))
    }

    fn with_store(store: Option<(Arc<dyn ObjectStore>, SealKey)>) -> VisitorKeys {
        VisitorKeys {
            held: RwLock::new(Held::default()),
            store,
            pruned: Mutex::new(None),
            stop: Notify::new(),
            task: Mutex::new(None),
        }
    }

    /// The stand-in for one visitor: 32 lowercase hex characters. Cheap and synchronous.
    ///
    /// It is the first 16 bytes of HMAC-SHA256, under the key for `key_day(ts_micros)`, of the
    /// site, a zero byte, the address as 16 bytes (an IPv4 address as IPv4-mapped IPv6, so
    /// both spellings agree) and the user agent.
    pub fn visitor(&self, ts_micros: i64, site: &str, addr: IpAddr, user_agent: &str) -> String {
        let day = key_day(ts_micros);
        let addr16 = match addr.to_canonical() {
            IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
            IpAddr::V6(v6) => v6.octets(),
        };
        let mut message = Vec::with_capacity(site.len() + 17 + user_agent.len());
        message.extend_from_slice(site.as_bytes());
        message.push(0);
        message.extend_from_slice(&addr16);
        message.extend_from_slice(user_agent.as_bytes());

        let sign = |key: &DayKey| hmac::sign(&key.0, &message);
        let tag = {
            let held = self.held.read().unwrap_or_else(PoisonError::into_inner);
            held.shared
                .get(&day)
                .or_else(|| held.local.get(&day))
                .map(sign)
        };
        let tag = match tag {
            Some(tag) => tag,
            None => {
                let mut held = self.held.write().unwrap_or_else(PoisonError::into_inner);
                let Held { shared, local } = &mut *held;
                match shared.get(&day) {
                    Some(key) => sign(key),
                    None => sign(local.entry(day).or_insert_with(DayKey::random)),
                }
            }
        };
        let bytes = tag.as_ref();
        hex::encode(bytes.get(..16).unwrap_or(bytes))
    }

    /// The key day now and whether its key is the shared one.
    pub fn status(&self) -> KeyStatus {
        self.status_at(now_micros())
    }

    fn status_at(&self, now: i64) -> KeyStatus {
        let day = key_day(now);
        let shared = self
            .held
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .shared
            .contains_key(&day);
        KeyStatus { day, shared }
    }

    /// Stops the background task and waits for it to finish.
    pub async fn shutdown(&self) {
        self.stop.notify_one();
        let handle = self
            .task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(handle) = handle {
            let _ = handle.await;
        }
    }

    async fn run(&self) {
        loop {
            self.sync(now_micros()).await;
            tokio::select! {
                biased;
                () = self.stop.notified() => return,
                () = tokio::time::sleep(SYNC_EVERY) => {}
            }
        }
    }

    /// One pass of the background task as if the time were `now`: hold today's shared key,
    /// and tomorrow's once the turn is near; delete stored keys of other days; forget keys of
    /// days already over.
    async fn sync(&self, now: i64) {
        let today_index = day_index(now);
        let today = day_name(today_index);
        let tomorrow = day_name(today_index.saturating_add(1));
        let near_turn =
            now >= day_end_micros(today_index).saturating_sub(LEAD_SECS * MICROS_PER_SEC);

        {
            let mut held = self.held.write().unwrap_or_else(PoisonError::into_inner);
            held.shared.retain(|day, _| *day >= today);
            held.local.retain(|day, _| *day >= today);
        }

        let Some((store, seal)) = &self.store else {
            return;
        };
        self.hold_shared(store, seal, &today).await;
        if near_turn {
            self.hold_shared(store, seal, &tomorrow).await;
        }
        let due = {
            let pruned = self.pruned.lock().unwrap_or_else(PoisonError::into_inner);
            match &*pruned {
                Some((day, at)) => {
                    *day != today || now.saturating_sub(*at) >= PRUNE_EVERY_SECS * MICROS_PER_SEC
                }
                None => true,
            }
        };
        if due {
            match prune_store(store, &today, &tomorrow).await {
                Ok(()) => {
                    *self.pruned.lock().unwrap_or_else(PoisonError::into_inner) =
                        Some((today, now));
                }
                Err(err) => tracing::warn!(error = %err, "could not delete old visitor keys"),
            }
        }
    }

    async fn hold_shared(&self, store: &Arc<dyn ObjectStore>, seal: &SealKey, day: &str) {
        let already = self
            .held
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .shared
            .contains_key(day);
        if already {
            return;
        }
        match get_or_create(store, seal, day).await {
            Ok(Fetched::Key(bytes)) => {
                let mut held = self.held.write().unwrap_or_else(PoisonError::into_inner);
                held.local.remove(day);
                held.shared
                    .insert(day.to_string(), DayKey::from_bytes(&bytes));
                tracing::info!(day, "holding the shared visitor key");
            }
            Ok(Fetched::Unreadable) => {
                tracing::error!(
                    day,
                    "the shared visitor key does not open with this machine's seal key; \
                     staying on a key only this process knows"
                );
            }
            Err(err) => {
                tracing::warn!(day, error = %err, "could not get the shared visitor key");
            }
        }
    }
}

/// Reads the day's sealed key, creating it when no machine has yet.
async fn get_or_create(
    store: &Arc<dyn ObjectStore>,
    seal: &SealKey,
    day: &str,
) -> Result<Fetched, object_store::Error> {
    let name = object_key(day);
    let location = StorePath::from(name.as_str());
    if let Some(found) = read(store, seal, &name, &location).await? {
        return Ok(found);
    }
    let fresh = random_key_bytes();
    let Some(sealed) = seal.seal(&name, &fresh) else {
        return Err(object_store::Error::Generic {
            store: "visitor-keys",
            source: "could not seal a new visitor key".into(),
        });
    };
    let put = store
        .put_opts(
            &location,
            PutPayload::from(sealed),
            PutOptions::from(PutMode::Create),
        )
        .await;
    match put {
        Ok(_) => Ok(Fetched::Key(fresh)),
        Err(object_store::Error::AlreadyExists { .. }) => {
            // Another machine created it first; use theirs so both agree.
            match read(store, seal, &name, &location).await? {
                Some(found) => Ok(found),
                None => Err(object_store::Error::Generic {
                    store: "visitor-keys",
                    source: format!("{name} exists but could not be read").into(),
                }),
            }
        }
        Err(err) => Err(err),
    }
}

async fn read(
    store: &Arc<dyn ObjectStore>,
    seal: &SealKey,
    name: &str,
    location: &StorePath,
) -> Result<Option<Fetched>, object_store::Error> {
    let sealed = match store.get(location).await {
        Ok(got) => got.bytes().await?,
        Err(object_store::Error::NotFound { .. }) => return Ok(None),
        Err(err) => return Err(err),
    };
    Ok(Some(match seal.open(name, &sealed) {
        Some(bytes) => Fetched::Key(bytes),
        None => Fetched::Unreadable,
    }))
}

/// Deletes every stored visitor key whose day is neither `today` nor `tomorrow`.
async fn prune_store(
    store: &Arc<dyn ObjectStore>,
    today: &str,
    tomorrow: &str,
) -> Result<(), object_store::Error> {
    let prefix = StorePath::from(PREFIX);
    let objects: Vec<object_store::ObjectMeta> = store.list(Some(&prefix)).try_collect().await?;
    for meta in objects {
        let day = meta.location.filename().unwrap_or_default();
        if day == today || day == tomorrow {
            continue;
        }
        match store.delete(&meta.location).await {
            Ok(()) => tracing::info!(day, "deleted a visitor key whose day is over"),
            Err(object_store::Error::NotFound { .. }) => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use object_store::memory::InMemory;

    /// 2026-12-11T12:00:00Z.
    const NOON: i64 = 1_796_990_400 * MICROS_PER_SEC;
    const HOUR: i64 = 3_600 * MICROS_PER_SEC;
    const DAY: i64 = 24 * HOUR;

    fn addr(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn pair() -> (Arc<dyn ObjectStore>, VisitorKeys, VisitorKeys) {
        let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
        let a = VisitorKeys::with_store(Some((Arc::clone(&store), SealKey([1; 32]))));
        let b = VisitorKeys::with_store(Some((Arc::clone(&store), SealKey([1; 32]))));
        (store, a, b)
    }

    async fn stored_days(store: &Arc<dyn ObjectStore>) -> Vec<String> {
        let mut days: Vec<String> = store
            .list(None)
            .try_collect::<Vec<_>>()
            .await
            .unwrap()
            .into_iter()
            .map(|m| m.location.to_string())
            .collect();
        days.sort();
        days
    }

    #[test]
    fn key_days_turn_at_nine_utc() {
        assert_eq!(key_day(NOON), "2026-12-11");
        let turn = NOON - 3 * HOUR;
        assert_eq!(key_day(turn), "2026-12-11");
        assert_eq!(key_day(turn - 1), "2026-12-10");
        assert_eq!(key_day(turn + DAY - 1), "2026-12-11");
        assert_eq!(key_day(turn + DAY), "2026-12-12");
        assert_eq!(key_day(0), "1969-12-31");
        assert_eq!(key_day(9 * HOUR), "1970-01-01");
        assert_eq!(day_end_micros(day_index(NOON)), turn + DAY);
    }

    #[tokio::test]
    async fn two_machines_agree_after_syncing() {
        let (store, a, b) = pair();
        let ip = addr("203.0.113.9");
        assert!(!a.status_at(NOON).shared);
        let before = a.visitor(NOON, "example.com", ip, "UA");
        assert_ne!(before, b.visitor(NOON, "example.com", ip, "UA"));

        a.sync(NOON).await;
        b.sync(NOON).await;
        assert!(a.status_at(NOON).shared && b.status_at(NOON).shared);
        let va = a.visitor(NOON, "example.com", ip, "UA");
        assert_eq!(va, b.visitor(NOON, "example.com", ip, "UA"));
        assert_ne!(va, before, "the shared key replaces the local one");
        assert_eq!(va.len(), 32);
        assert!(
            va.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        );
        assert_eq!(stored_days(&store).await, vec!["visitor-keys/2026-12-11"]);
    }

    #[tokio::test]
    async fn stand_ins_differ_by_day_site_address_and_agent() {
        let (_store, a, _b) = pair();
        a.sync(NOON).await;
        let ip = addr("203.0.113.9");
        let base = a.visitor(NOON, "example.com", ip, "UA");
        assert_eq!(base, a.visitor(NOON + HOUR, "example.com", ip, "UA"));
        assert_ne!(base, a.visitor(NOON + DAY, "example.com", ip, "UA"));
        assert_ne!(base, a.visitor(NOON, "example.org", ip, "UA"));
        assert_ne!(
            base,
            a.visitor(NOON, "example.com", addr("203.0.113.10"), "UA")
        );
        assert_ne!(base, a.visitor(NOON, "example.com", ip, "UA2"));
        // The zero byte keeps the site and the address apart.
        assert_ne!(
            a.visitor(NOON, "a", addr("::1"), "b"),
            a.visitor(NOON, "a\0", addr("::1"), "b")
        );
    }

    #[test]
    fn mapped_ipv4_equals_ipv4() {
        let keys = VisitorKeys::local();
        assert_eq!(
            keys.visitor(NOON, "s", addr("::ffff:1.2.3.4"), "u"),
            keys.visitor(NOON, "s", addr("1.2.3.4"), "u")
        );
        assert_ne!(
            keys.visitor(NOON, "s", addr("::1.2.3.4"), "u"),
            keys.visitor(NOON, "s", addr("1.2.3.4"), "u")
        );
    }

    #[tokio::test]
    async fn local_keys_work_without_a_store() {
        let keys = VisitorKeys::local();
        let ip = addr("2001:db8::1");
        let v = keys.visitor(NOON, "s", ip, "u");
        assert_eq!(v, keys.visitor(NOON, "s", ip, "u"));
        keys.sync(NOON).await;
        assert_eq!(v, keys.visitor(NOON, "s", ip, "u"));
        assert_eq!(
            keys.status_at(NOON),
            KeyStatus {
                day: "2026-12-11".into(),
                shared: false
            }
        );
        // Another process has its own key.
        assert_ne!(v, VisitorKeys::local().visitor(NOON, "s", ip, "u"));
        keys.shutdown().await;
    }

    #[tokio::test]
    async fn tomorrows_key_is_held_before_the_turn_and_yesterdays_is_destroyed() {
        let (store, a, b) = pair();
        let ip = addr("198.51.100.7");
        a.sync(NOON).await;
        b.sync(NOON).await;
        let yesterday = a.visitor(NOON, "s", ip, "u");

        let turn = NOON + 21 * HOUR;
        a.sync(turn - 5 * 60 * MICROS_PER_SEC).await;
        assert_eq!(
            stored_days(&store).await,
            vec!["visitor-keys/2026-12-11", "visitor-keys/2026-12-12"]
        );
        let tomorrow = a.visitor(turn + HOUR, "s", ip, "u");
        assert!(
            a.status_at(turn + HOUR).shared,
            "no store call needed at the turn"
        );

        a.sync(turn + 60 * MICROS_PER_SEC).await;
        b.sync(turn + 60 * MICROS_PER_SEC).await;
        assert_eq!(stored_days(&store).await, vec!["visitor-keys/2026-12-12"]);
        assert_eq!(tomorrow, b.visitor(turn + HOUR, "s", ip, "u"));
        assert!(
            a.held
                .read()
                .unwrap()
                .shared
                .keys()
                .all(|d| d == "2026-12-12")
        );

        // Nobody can reproduce yesterday's stand-in any more.
        assert_ne!(yesterday, a.visitor(NOON, "s", ip, "u"));
        assert_ne!(yesterday, b.visitor(NOON, "s", ip, "u"));
        let c = VisitorKeys::with_store(Some((Arc::clone(&store), SealKey([1; 32]))));
        c.sync(NOON).await;
        assert_ne!(yesterday, c.visitor(NOON, "s", ip, "u"));
    }

    #[tokio::test]
    async fn a_key_sealed_under_another_seal_key_is_left_alone() {
        let (store, a, _b) = pair();
        a.sync(NOON).await;
        let location = StorePath::from("visitor-keys/2026-12-11");
        let original = store.get(&location).await.unwrap().bytes().await.unwrap();

        let other = VisitorKeys::with_store(Some((Arc::clone(&store), SealKey([2; 32]))));
        other.sync(NOON).await;
        assert!(!other.status_at(NOON).shared);
        let after = store.get(&location).await.unwrap().bytes().await.unwrap();
        assert_eq!(original, after);
        let ip = addr("192.0.2.1");
        assert_ne!(
            other.visitor(NOON, "s", ip, "u"),
            a.visitor(NOON, "s", ip, "u")
        );
        assert!(!format!("{other:?}").contains("[2"));
    }

    #[tokio::test]
    async fn started_keys_become_shared_and_shut_down() {
        let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
        let keys = VisitorKeys::start(Arc::clone(&store), [3; 32]);
        for _ in 0..100 {
            if keys.status().shared {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(keys.status().shared);
        keys.shutdown().await;
    }

    #[test]
    fn sealing_round_trips_and_binds_the_day() {
        let seal = SealKey([9; 32]);
        let sealed = seal.seal("visitor-keys/2026-12-11", &[5; 32]).unwrap();
        assert_eq!(sealed.len(), 1 + NONCE_LEN + 32 + 16);
        assert_eq!(seal.open("visitor-keys/2026-12-11", &sealed), Some([5; 32]));
        assert_eq!(seal.open("visitor-keys/2026-12-12", &sealed), None);
        assert_eq!(
            SealKey([8; 32]).open("visitor-keys/2026-12-11", &sealed),
            None
        );
        assert_eq!(seal.open("visitor-keys/2026-12-11", &[]), None);
    }
}
