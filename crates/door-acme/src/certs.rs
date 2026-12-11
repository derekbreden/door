//! Certificates on this machine: the local PEM cache, the shared object store, and the rustls
//! resolver that picks one per handshake.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use futures_util::TryStreamExt;
use object_store::path::Path as StorePath;
use object_store::{ObjectStore, ObjectStoreExt, PutPayload};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::AcmeError;
use crate::names::{normalize, storage_name, wildcard_of};
use crate::seal::{self, ShareKey};

const STORE_PREFIX: &str = "certs";
const STORE_SUFFIX: &str = ".json.enc";
const CHAIN_SUFFIX: &str = ".crt.pem";
const KEY_SUFFIX: &str = ".key.pem";

pub struct CertsOptions {
    /// Local cache of PEM files: `{name}.crt.pem` and `{name}.key.pem` (a wildcard's `*.` is
    /// written `_.`).
    pub dir: PathBuf,
    /// Shared between machines.
    pub store: Option<Arc<dyn ObjectStore>>,
    /// Encrypts private material in the store. Required when `store` is set.
    pub share_key: Option<[u8; 32]>,
}

/// What a certificate covers and when.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CertInfo {
    /// DNS names from the subjectAltName extension (or the common name when there is none),
    /// lowercased, in certificate order. The first is the primary name.
    pub names: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub not_before: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub not_after: OffsetDateTime,
    pub issuer: String,
    pub self_signed: bool,
}

impl CertInfo {
    pub fn primary(&self) -> &str {
        self.names.first().map(String::as_str).unwrap_or("")
    }

    pub fn covers(&self, name: &str) -> bool {
        let name = normalize(name);
        let wildcard = wildcard_of(&name);
        self.names
            .iter()
            .any(|n| *n == name || Some(n) == wildcard.as_ref())
    }
}

struct Entry {
    info: CertInfo,
    key: Arc<CertifiedKey>,
}

#[derive(Default)]
struct State {
    /// Keyed by primary name: a newer certificate for the same primary replaces the old one.
    entries: BTreeMap<String, Arc<Entry>>,
    by_name: HashMap<String, Arc<Entry>>,
}

impl State {
    fn with(&self, entry: Entry) -> State {
        let mut entries = self.entries.clone();
        entries.insert(entry.info.primary().to_string(), Arc::new(entry));
        let mut by_name: HashMap<String, Arc<Entry>> = HashMap::new();
        for entry in entries.values() {
            for name in &entry.info.names {
                // A CA-issued certificate beats a self-signed one; then the later expiry wins.
                let rank = |e: &Entry| (!e.info.self_signed, e.info.not_after);
                let better = by_name.get(name).is_none_or(|old| rank(entry) > rank(old));
                if better {
                    by_name.insert(name.clone(), Arc::clone(entry));
                }
            }
        }
        State { entries, by_name }
    }

    fn lookup(&self, name: &str) -> Option<&Arc<Entry>> {
        self.by_name
            .get(name)
            .or_else(|| wildcard_of(name).and_then(|w| self.by_name.get(&w)))
    }
}

/// The certificates this machine serves.
pub struct Certs {
    dir: PathBuf,
    store: Option<Arc<dyn ObjectStore>>,
    share_key: Option<ShareKey>,
    state: RwLock<Arc<State>>,
    fallback: Arc<CertifiedKey>,
    /// Serializes writers so two installs cannot interleave their read-modify-write of `state`.
    writer: tokio::sync::Mutex<()>,
}

impl std::fmt::Debug for Certs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Certs")
            .field("dir", &self.dir)
            .field("store", &self.store.is_some())
            .field("names", &self.snapshot().by_name.len())
            .finish_non_exhaustive()
    }
}

#[derive(Serialize, Deserialize)]
struct StoredCert {
    version: u32,
    chain_pem: String,
    key_pem: String,
}

impl Certs {
    /// Reads the local cache, makes the self-signed fallback, and, when a store is configured,
    /// pulls newer certificates from it. An unreachable store is logged, not fatal: a machine
    /// must come up on what it has.
    pub async fn load(options: CertsOptions) -> Result<Arc<Certs>, AcmeError> {
        if options.store.is_some() && options.share_key.is_none() {
            return Err(AcmeError::Config(
                "a shared store needs a share key to protect private keys".into(),
            ));
        }
        let dir = options.dir;
        let loaded = {
            let dir = dir.clone();
            tokio::task::spawn_blocking(move || read_dir_pems(&dir))
                .await
                .map_err(|e| AcmeError::Config(format!("loading certificates: {e}")))??
        };
        let fallback = self_signed_fallback()?;
        let mut state = State::default();
        for entry in loaded {
            state = state.with(entry);
        }
        let certs = Arc::new(Certs {
            dir,
            store: options.store,
            share_key: options.share_key.map(ShareKey::new),
            state: RwLock::new(Arc::new(state)),
            fallback,
            writer: tokio::sync::Mutex::new(()),
        });
        if certs.store.is_some() {
            match certs.refresh_from_store().await {
                Ok(n) if n > 0 => {
                    tracing::info!(count = n, "pulled certificates from the shared store")
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::warn!(error = %err, "could not read the shared certificate store")
                }
            }
        }
        Ok(certs)
    }

    /// A rustls certificate resolver: exact name, then wildcard, then the self-signed fallback.
    /// It never fails a handshake for lack of a certificate.
    pub fn resolver(self: &Arc<Self>) -> Arc<dyn ResolvesServerCert> {
        Arc::new(Resolver(Arc::clone(self)))
    }

    /// The certificate a handshake for `server_name` would get, fallback included.
    pub fn select(&self, server_name: Option<&str>) -> Arc<CertifiedKey> {
        let state = self.snapshot();
        server_name
            .map(normalize)
            .and_then(|name| state.lookup(&name).map(|e| Arc::clone(&e.key)))
            .unwrap_or_else(|| Arc::clone(&self.fallback))
    }

    /// The installed certificate that covers `name` (exact, then wildcard). The built-in
    /// fallback is not reported.
    pub fn info(&self, name: &str) -> Option<CertInfo> {
        self.snapshot()
            .lookup(&normalize(name))
            .map(|e| e.info.clone())
    }

    pub fn all(&self) -> Vec<CertInfo> {
        self.snapshot()
            .entries
            .values()
            .map(|e| e.info.clone())
            .collect()
    }

    /// True when any of `names` has no certificate, only a self-signed one, or one that
    /// expires within `renew_before`.
    pub fn needs_renewal(&self, names: &[String], renew_before: Duration) -> bool {
        needs_renewal_at(self, names, renew_before, OffsetDateTime::now_utc())
    }

    /// Validates that the key matches the chain, writes to the local directory, uploads
    /// encrypted to the shared store, and swaps it in. A failed upload is logged and the
    /// certificate is still served here.
    pub async fn install(&self, chain_pem: &str, key_pem: &str) -> Result<CertInfo, AcmeError> {
        let entry = parse_pair(chain_pem, key_pem)?;
        let info = entry.info.clone();
        let _guard = self.writer.lock().await;
        self.write_local(&info, chain_pem, key_pem).await?;
        if let Err(err) = self.upload(&info, chain_pem, key_pem).await {
            tracing::error!(name = info.primary(), error = %err, "certificate not shared with other machines");
        }
        self.swap_in(entry);
        tracing::info!(names = ?info.names, not_after = %info.not_after, "certificate installed");
        Ok(info)
    }

    /// Pulls certificates other machines put in the shared store that are newer than the
    /// local ones. Returns how many were installed. Objects that fail to decrypt or parse are
    /// logged and skipped.
    pub async fn refresh_from_store(&self) -> Result<usize, AcmeError> {
        let (Some(store), Some(key)) = (&self.store, &self.share_key) else {
            return Ok(0);
        };
        let prefix = StorePath::from(STORE_PREFIX);
        let objects: Vec<object_store::ObjectMeta> =
            store.list(Some(&prefix)).try_collect().await?;
        let newest = newest_per_name(objects.iter().map(|m| m.location.as_ref()));

        let _guard = self.writer.lock().await;
        let mut installed = 0;
        for (storage, (not_after, location)) in newest {
            let local = self
                .snapshot()
                .entries
                .values()
                .find(|e| storage_name(e.info.primary()) == storage)
                .map(|e| e.info.not_after.unix_timestamp());
            if local.is_some_and(|local| local >= not_after) {
                continue;
            }
            let result = async {
                let sealed = store
                    .get(&StorePath::from(location.as_str()))
                    .await?
                    .bytes()
                    .await?;
                let plain = seal::open(key, &location, &sealed)?;
                let stored: StoredCert = serde_json::from_slice(&plain)
                    .map_err(|e| AcmeError::Malformed(format!("{location}: {e}")))?;
                let entry = parse_pair(&stored.chain_pem, &stored.key_pem)?;
                self.write_local(&entry.info, &stored.chain_pem, &stored.key_pem)
                    .await?;
                Ok::<Entry, AcmeError>(entry)
            }
            .await;
            match result {
                Ok(entry) => {
                    tracing::info!(names = ?entry.info.names, not_after = %entry.info.not_after, "certificate pulled from the shared store");
                    self.swap_in(entry);
                    installed += 1;
                }
                Err(err) => {
                    tracing::warn!(object = %location, error = %err, "skipping shared certificate")
                }
            }
        }
        Ok(installed)
    }

    pub(crate) fn store(&self) -> Option<(&Arc<dyn ObjectStore>, &ShareKey)> {
        match (&self.store, &self.share_key) {
            (Some(store), Some(key)) => Some((store, key)),
            _ => None,
        }
    }

    fn snapshot(&self) -> Arc<State> {
        let guard = self.state.read().unwrap_or_else(|p| p.into_inner());
        Arc::clone(&guard)
    }

    fn swap_in(&self, entry: Entry) {
        let mut guard = self.state.write().unwrap_or_else(|p| p.into_inner());
        let next = guard.with(entry);
        *guard = Arc::new(next);
    }

    async fn write_local(
        &self,
        info: &CertInfo,
        chain_pem: &str,
        key_pem: &str,
    ) -> Result<(), AcmeError> {
        let base = storage_name(info.primary());
        let dir = self.dir.clone();
        let chain = chain_pem.as_bytes().to_vec();
        let key = key_pem.as_bytes().to_vec();
        tokio::task::spawn_blocking(move || {
            std::fs::create_dir_all(&dir).map_err(|e| AcmeError::io(&dir, e))?;
            // Key first: a chain on disk without its key would be skipped at the next load,
            // but a key without its new chain would be paired with the old chain.
            write_atomic(&dir.join(format!("{base}{KEY_SUFFIX}")), &key, true)?;
            write_atomic(&dir.join(format!("{base}{CHAIN_SUFFIX}")), &chain, false)
        })
        .await
        .map_err(|e| AcmeError::Config(format!("writing certificate: {e}")))?
    }

    async fn upload(
        &self,
        info: &CertInfo,
        chain_pem: &str,
        key_pem: &str,
    ) -> Result<(), AcmeError> {
        let Some((store, key)) = self.store() else {
            return Ok(());
        };
        let location = object_key(info);
        let plain = serde_json::to_vec(&StoredCert {
            version: 1,
            chain_pem: chain_pem.to_string(),
            key_pem: key_pem.to_string(),
        })
        .map_err(|e| AcmeError::Malformed(e.to_string()))?;
        let sealed = seal::seal(key, &location, &plain)?;
        store
            .put(
                &StorePath::from(location.as_str()),
                PutPayload::from(sealed),
            )
            .await?;
        Ok(())
    }
}

pub(crate) fn needs_renewal_at(
    certs: &Certs,
    names: &[String],
    renew_before: Duration,
    now: OffsetDateTime,
) -> bool {
    let margin = time::Duration::try_from(renew_before).unwrap_or(time::Duration::MAX);
    names.is_empty()
        || names.iter().any(|name| match certs.info(name) {
            None => true,
            Some(info) => info.self_signed || info.not_after - now < margin,
        })
}

fn object_key(info: &CertInfo) -> String {
    format!(
        "{STORE_PREFIX}/{}/{}{STORE_SUFFIX}",
        storage_name(info.primary()),
        info.not_after.unix_timestamp()
    )
}

/// `certs/{name}/{not_after}.json.enc` -> newest object per name.
fn newest_per_name<'a>(
    locations: impl Iterator<Item = &'a str>,
) -> BTreeMap<String, (i64, String)> {
    let mut newest: BTreeMap<String, (i64, String)> = BTreeMap::new();
    for location in locations {
        let mut parts = location.split('/');
        let (Some(STORE_PREFIX), Some(name), Some(file), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let Some(not_after) = file
            .strip_suffix(STORE_SUFFIX)
            .and_then(|n| n.parse::<i64>().ok())
        else {
            continue;
        };
        if newest.get(name).is_none_or(|(t, _)| *t < not_after) {
            newest.insert(name.to_string(), (not_after, location.to_string()));
        }
    }
    newest
}

#[derive(Debug)]
struct Resolver(Arc<Certs>);

impl ResolvesServerCert for Resolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.select(client_hello.server_name()))
    }
}

fn write_atomic(path: &FsPath, bytes: &[u8], private: bool) -> Result<(), AcmeError> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut file = options.open(&tmp).map_err(|e| AcmeError::io(&tmp, e))?;
    file.write_all(bytes).map_err(|e| AcmeError::io(&tmp, e))?;
    file.sync_all().map_err(|e| AcmeError::io(&tmp, e))?;
    std::fs::rename(&tmp, path).map_err(|e| AcmeError::io(path, e))
}

fn read_dir_pems(dir: &FsPath) -> Result<Vec<Entry>, AcmeError> {
    let read = match std::fs::read_dir(dir) {
        Ok(read) => read,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(AcmeError::io(dir, e)),
    };
    let mut out = Vec::new();
    for item in read {
        let item = item.map_err(|e| AcmeError::io(dir, e))?;
        let path = item.path();
        let Some(base) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix(CHAIN_SUFFIX))
        else {
            continue;
        };
        let key_path = dir.join(format!("{base}{KEY_SUFFIX}"));
        let loaded = std::fs::read_to_string(&path)
            .map_err(|e| AcmeError::io(&path, e))
            .and_then(|chain| {
                let key =
                    std::fs::read_to_string(&key_path).map_err(|e| AcmeError::io(&key_path, e))?;
                parse_pair(&chain, &key)
            });
        match loaded {
            Ok(entry) => out.push(entry),
            Err(err) => {
                tracing::warn!(file = %path.display(), error = %err, "skipping local certificate")
            }
        }
    }
    Ok(out)
}

fn parse_pair(chain_pem: &str, key_pem: &str) -> Result<Entry, AcmeError> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(chain_pem.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|e| AcmeError::Pem(format!("certificate chain: {e}")))?;
    let leaf = chain
        .first()
        .ok_or_else(|| AcmeError::Pem("no certificate in chain".into()))?;
    let info = cert_info(leaf)?;
    // Never echo the key parse error: some formats quote the offending input.
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|_| AcmeError::Pem("private key is not valid PEM".into()))?;
    let signing = rustls::crypto::ring::sign::any_supported_type(&key)
        .map_err(|_| AcmeError::Pem("unsupported private key".into()))?;
    let certified = CertifiedKey::new(chain, signing);
    certified.keys_match().map_err(|_| AcmeError::KeyMismatch)?;
    Ok(Entry {
        info,
        key: Arc::new(certified),
    })
}

pub(crate) fn cert_info(der: &CertificateDer<'_>) -> Result<CertInfo, AcmeError> {
    let (_, cert) = x509_parser::parse_x509_certificate(der.as_ref())
        .map_err(|e| AcmeError::Certificate(e.to_string()))?;
    let mut names: Vec<String> = Vec::new();
    if let Some(san) = cert
        .subject_alternative_name()
        .map_err(|e| AcmeError::Certificate(e.to_string()))?
    {
        for general in &san.value.general_names {
            if let x509_parser::extensions::GeneralName::DNSName(name) = general {
                let name = normalize(name);
                if !names.contains(&name) {
                    names.push(name);
                }
            }
        }
    }
    if names.is_empty() {
        for cn in cert.subject().iter_common_name() {
            if let Ok(cn) = cn.as_str() {
                names.push(normalize(cn));
            }
        }
    }
    if names.is_empty() {
        return Err(AcmeError::Certificate("certificate names no hosts".into()));
    }
    let time = |t: i64| {
        OffsetDateTime::from_unix_timestamp(t).map_err(|e| AcmeError::Certificate(e.to_string()))
    };
    Ok(CertInfo {
        names,
        not_before: time(cert.validity().not_before.timestamp())?,
        not_after: time(cert.validity().not_after.timestamp())?,
        issuer: cert.issuer().to_string(),
        self_signed: cert.issuer().as_raw() == cert.subject().as_raw(),
    })
}

fn self_signed_fallback() -> Result<Arc<CertifiedKey>, AcmeError> {
    let (chain, key) = self_signed_pem(&["localhost".to_string()])?;
    Ok(parse_pair(&chain, &key)?.key)
}

/// A fresh ECDSA P-256 key and a self-signed certificate for `names`, both PEM.
pub fn self_signed_pem(names: &[String]) -> Result<(String, String), AcmeError> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let cert = rcgen::CertificateParams::new(names.to_vec())?.self_signed(&key)?;
    Ok((cert.pem(), key.serialize_pem()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use object_store::memory::InMemory;

    fn options(dir: &FsPath) -> CertsOptions {
        CertsOptions {
            dir: dir.to_path_buf(),
            store: None,
            share_key: None,
        }
    }

    /// A CA-signed leaf so it is not self-signed, with a chosen validity window.
    fn issued(names: &[&str], not_after: OffsetDateTime) -> (String, String) {
        let (chain, key, _) = issued_with_ca(names, not_after);
        (chain, key)
    }

    fn issued_with_ca(names: &[&str], not_after: OffsetDateTime) -> (String, String, String) {
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca.distinguished_name
            .push(rcgen::DnType::CommonName, "Test CA");
        let ca_pem = ca.self_signed(&ca_key).unwrap().pem();
        let issuer = rcgen::Issuer::new(ca, ca_key);
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params =
            rcgen::CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                .unwrap();
        params.not_before = OffsetDateTime::now_utc() - time::Duration::days(1);
        params.not_after = not_after;
        let cert = params.signed_by(&key, &issuer).unwrap();
        (cert.pem(), key.serialize_pem(), ca_pem)
    }

    fn in_days(days: i64) -> OffsetDateTime {
        // Whole seconds: certificates carry no fractions.
        let t = OffsetDateTime::now_utc() + time::Duration::days(days);
        OffsetDateTime::from_unix_timestamp(t.unix_timestamp()).unwrap()
    }

    fn leaf_of(key: &CertifiedKey) -> CertInfo {
        cert_info(key.end_entity_cert().unwrap()).unwrap()
    }

    #[tokio::test]
    async fn resolver_choice() {
        let dir = tempfile::tempdir().unwrap();
        let certs = Certs::load(options(dir.path())).await.unwrap();
        let (c, k) = issued(&["example.com", "www.example.com"], in_days(60));
        certs.install(&c, &k).await.unwrap();
        let (c, k) = issued(&["*.example.com"], in_days(60));
        certs.install(&c, &k).await.unwrap();

        let pick = |sni: Option<&str>| leaf_of(&certs.select(sni)).names;
        assert_eq!(
            pick(Some("example.com")),
            vec!["example.com", "www.example.com"]
        );
        assert_eq!(
            pick(Some("WWW.Example.com.")),
            vec!["example.com", "www.example.com"]
        );
        assert_eq!(pick(Some("api.example.com")), vec!["*.example.com"]);
        assert_eq!(pick(Some("a.b.example.com")), vec!["localhost"]);
        assert_eq!(pick(Some("other.org")), vec!["localhost"]);
        assert_eq!(pick(None), vec!["localhost"]);
        assert!(leaf_of(&certs.select(None)).self_signed);

        assert!(certs.info("api.example.com").is_some());
        assert!(certs.info("other.org").is_none());
        assert_eq!(certs.all().len(), 2);
    }

    #[tokio::test]
    async fn loads_pems_from_disk() {
        let dir = tempfile::tempdir().unwrap();
        let (chain, key) = self_signed_pem(&["disk.example.com".into()]).unwrap();
        std::fs::write(dir.path().join("disk.example.com.crt.pem"), chain).unwrap();
        std::fs::write(dir.path().join("disk.example.com.key.pem"), key).unwrap();
        // A chain without its key is skipped, not fatal.
        let (orphan, _) = self_signed_pem(&["orphan.example.com".into()]).unwrap();
        std::fs::write(dir.path().join("orphan.example.com.crt.pem"), orphan).unwrap();

        let certs = Certs::load(options(dir.path())).await.unwrap();
        let info = certs.info("disk.example.com").unwrap();
        assert!(info.self_signed);
        assert_eq!(info.names, vec!["disk.example.com"]);
        assert!(certs.info("orphan.example.com").is_none());

        // install writes files that the next load reads back.
        let (c, k) = issued(&["new.example.com"], in_days(80));
        certs.install(&c, &k).await.unwrap();
        let again = Certs::load(options(dir.path())).await.unwrap();
        assert!(!again.info("new.example.com").unwrap().self_signed);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join("new.example.com.key.pem"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0);
        }
    }

    #[tokio::test]
    async fn install_rejects_mismatched_key() {
        let dir = tempfile::tempdir().unwrap();
        let certs = Certs::load(options(dir.path())).await.unwrap();
        let (chain, _) = issued(&["a.example.com"], in_days(60));
        let (_, other_key) = issued(&["a.example.com"], in_days(60));
        assert!(matches!(
            certs.install(&chain, &other_key).await,
            Err(AcmeError::KeyMismatch)
        ));
        assert!(certs.install("garbage", &other_key).await.is_err());
        assert!(certs.info("a.example.com").is_none());
        assert_eq!(
            std::fs::read_dir(dir.path())
                .map(|d| d.count())
                .unwrap_or(0),
            0
        );
    }

    #[tokio::test]
    async fn store_requires_share_key() {
        let dir = tempfile::tempdir().unwrap();
        let result = Certs::load(CertsOptions {
            dir: dir.path().to_path_buf(),
            store: Some(Arc::new(InMemory::new())),
            share_key: None,
        })
        .await;
        assert!(matches!(result, Err(AcmeError::Config(_))));
    }

    #[tokio::test]
    async fn machines_share_through_store() {
        let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
        let (d1, d2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let open = |dir: &FsPath| CertsOptions {
            dir: dir.to_path_buf(),
            store: Some(Arc::clone(&store)),
            share_key: Some([42; 32]),
        };
        let one = Certs::load(open(d1.path())).await.unwrap();
        let two = Certs::load(open(d2.path())).await.unwrap();

        let (c, k) = issued(&["shared.example.com"], in_days(60));
        one.install(&c, &k).await.unwrap();
        assert!(two.info("shared.example.com").is_none());
        assert_eq!(two.refresh_from_store().await.unwrap(), 1);
        assert_eq!(
            two.info("shared.example.com"),
            one.info("shared.example.com")
        );
        assert_eq!(
            two.refresh_from_store().await.unwrap(),
            0,
            "already current"
        );

        // Newer wins; older objects stay in the store but are ignored.
        let (c, k) = issued(&["shared.example.com"], in_days(89));
        two.install(&c, &k).await.unwrap();
        assert_eq!(one.refresh_from_store().await.unwrap(), 1);
        assert_eq!(
            one.info("shared.example.com").unwrap().not_after,
            in_days(89)
        );

        // Private keys are never stored in the clear.
        let listed: Vec<_> = store.list(None).try_collect().await.unwrap();
        assert_eq!(listed.len(), 2);
        for meta in &listed {
            let bytes = store
                .get(&meta.location)
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap();
            assert!(!bytes.windows(11).any(|w| w == b"PRIVATE KEY"));
            assert!(
                meta.location
                    .as_ref()
                    .starts_with("certs/shared.example.com/")
            );
        }

        // A third machine with the wrong key skips what it cannot open.
        let d3 = tempfile::tempdir().unwrap();
        let three = Certs::load(CertsOptions {
            dir: d3.path().to_path_buf(),
            store: Some(Arc::clone(&store)),
            share_key: Some([1; 32]),
        })
        .await
        .unwrap();
        assert!(three.info("shared.example.com").is_none());
    }

    #[tokio::test]
    async fn renewal_needed() {
        let dir = tempfile::tempdir().unwrap();
        let certs = Certs::load(options(dir.path())).await.unwrap();
        let month = Duration::from_secs(30 * 86_400);
        let group = |names: &[&str]| names.iter().map(|s| s.to_string()).collect::<Vec<_>>();

        assert!(certs.needs_renewal(&group(&["missing.example.com"]), month));

        let (c, k) = self_signed_pem(&["self.example.com".into()]).unwrap();
        certs.install(&c, &k).await.unwrap();
        assert!(certs.needs_renewal(&group(&["self.example.com"]), month));

        let (c, k) = issued(&["soon.example.com"], in_days(10));
        certs.install(&c, &k).await.unwrap();
        assert!(certs.needs_renewal(&group(&["soon.example.com"]), month));
        assert!(!certs.needs_renewal(&group(&["soon.example.com"]), Duration::from_secs(86_400)));

        let (c, k) = issued(&["fresh.example.com", "www.fresh.example.com"], in_days(80));
        certs.install(&c, &k).await.unwrap();
        assert!(!certs.needs_renewal(
            &group(&["fresh.example.com", "www.fresh.example.com"]),
            month
        ));
        // One uncovered name in the group is enough.
        assert!(certs.needs_renewal(
            &group(&["fresh.example.com", "api.fresh.example.com"]),
            month
        ));

        // A real certificate replaces a self-signed one for the same name.
        let (c, k) = issued(&["self.example.com"], in_days(80));
        certs.install(&c, &k).await.unwrap();
        assert!(!certs.needs_renewal(&group(&["self.example.com"]), month));
    }

    /// The resolver inside a real rustls handshake: SNI picks the wildcard certificate and the
    /// client, trusting only the test CA, accepts it.
    #[tokio::test]
    async fn handshake_uses_resolver() {
        use rustls::pki_types::ServerName;
        let dir = tempfile::tempdir().unwrap();
        let certs = Certs::load(options(dir.path())).await.unwrap();
        let (chain, key, ca) = issued_with_ca(&["*.example.com"], in_days(60));
        certs.install(&chain, &key).await.unwrap();

        // rustls 0.23.48 deprecates the ring provider (no post-quantum key exchange) without a
        // ring replacement; the workspace chose ring.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_config = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(certs.resolver());
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(ca.as_bytes()).unwrap())
            .unwrap();
        let client_config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();

        let mut client = rustls::ClientConnection::new(
            Arc::new(client_config),
            ServerName::try_from("api.example.com").unwrap(),
        )
        .unwrap();
        let mut server = rustls::ServerConnection::new(Arc::new(server_config)).unwrap();
        for _ in 0..10 {
            let mut buf = Vec::new();
            client.write_tls(&mut buf).unwrap();
            server.read_tls(&mut buf.as_slice()).unwrap();
            server.process_new_packets().unwrap();
            let mut buf = Vec::new();
            server.write_tls(&mut buf).unwrap();
            client.read_tls(&mut buf.as_slice()).unwrap();
            client.process_new_packets().unwrap();
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
        }
        assert!(!client.is_handshaking());
        assert_eq!(server.server_name(), Some("api.example.com"));
    }

    #[test]
    fn newest_object_per_name() {
        let newest = newest_per_name(
            [
                "certs/a.example.com/100.json.enc",
                "certs/a.example.com/300.json.enc",
                "certs/a.example.com/200.json.enc",
                "certs/b.example.com/5.json.enc",
                "certs/b.example.com/junk",
                "certs/too/deep/1.json.enc",
                "acme/account.json.enc",
            ]
            .into_iter(),
        );
        assert_eq!(newest.len(), 2);
        assert_eq!(newest["a.example.com"].0, 300);
        assert_eq!(newest["b.example.com"].1, "certs/b.example.com/5.json.enc");
    }
}
