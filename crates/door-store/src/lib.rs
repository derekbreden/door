//! The object store records are shipped to: Cloudflare R2, a local directory, or memory.
//!
//! R2 is reached through its S3 API. The S3 credentials are derived from a Cloudflare API token
//! the way Cloudflare documents it: the access key id is the token's id and the secret access
//! key is the lowercase hex SHA-256 of the token value. The token and the derived secret never
//! appear in errors, logs or `Debug` output.

#![forbid(unsafe_code)]

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use object_store::ObjectStore;
use object_store::aws::AmazonS3Builder;
use object_store::local::LocalFileSystem;
use object_store::memory::InMemory;
use serde::Deserialize;
use sha2::{Digest, Sha256};

pub use object_store;

const CLOUDFLARE_API: &str = "https://api.cloudflare.com/client/v4";

pub enum StoreConfig {
    Memory,
    Local {
        dir: PathBuf,
    },
    R2 {
        account_id: String,
        bucket: String,
        /// A Cloudflare API token value with R2 access to the bucket.
        token: String,
    },
}

impl fmt::Debug for StoreConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreConfig::Memory => f.write_str("Memory"),
            StoreConfig::Local { dir } => f.debug_struct("Local").field("dir", dir).finish(),
            StoreConfig::R2 {
                account_id,
                bucket,
                token,
            } => f
                .debug_struct("R2")
                .field("account_id", account_id)
                .field("bucket", bucket)
                .field("token", &format_args!("<{} bytes redacted>", token.len()))
                .finish(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("creating local store directory {dir}: {source}")]
    CreateDir {
        dir: PathBuf,
        source: std::io::Error,
    },
    #[error("the R2 token is empty")]
    EmptyToken,
    /// The error text comes from reqwest, which never includes request headers.
    #[error("asking Cloudflare for the token id: {0}")]
    Verify(String),
    #[error(
        "Cloudflare did not accept the token (account endpoint: {account}; user endpoint: {user})"
    )]
    TokenRejected { account: String, user: String },
    #[error("opening the object store: {0}")]
    Build(#[from] object_store::Error),
}

/// Opens the configured store.
pub async fn open(config: &StoreConfig) -> Result<Arc<dyn ObjectStore>, StoreError> {
    match config {
        StoreConfig::Memory => Ok(Arc::new(InMemory::new())),
        StoreConfig::Local { dir } => {
            std::fs::create_dir_all(dir).map_err(|source| StoreError::CreateDir {
                dir: dir.clone(),
                source,
            })?;
            Ok(Arc::new(LocalFileSystem::new_with_prefix(dir)?))
        }
        StoreConfig::R2 {
            account_id,
            bucket,
            token,
        } => {
            if token.trim().is_empty() {
                return Err(StoreError::EmptyToken);
            }
            let key_id = token_id(account_id, token).await?;
            tracing::info!(account_id, bucket, key_id, "opening R2 bucket");
            let store = AmazonS3Builder::new()
                .with_endpoint(format!("https://{account_id}.r2.cloudflarestorage.com"))
                .with_region("auto")
                .with_bucket_name(bucket)
                .with_access_key_id(key_id)
                .with_secret_access_key(secret_access_key(token))
                .build()?;
            Ok(Arc::new(store))
        }
    }
}

/// The S3 secret access key Cloudflare derives from an API token.
fn secret_access_key(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

#[derive(Deserialize)]
struct VerifyResponse {
    #[serde(default)]
    success: bool,
    result: Option<VerifyResult>,
    #[serde(default)]
    errors: Vec<ApiMessage>,
}

#[derive(Deserialize)]
struct VerifyResult {
    id: String,
}

#[derive(Deserialize)]
struct ApiMessage {
    #[serde(default)]
    code: i64,
    #[serde(default)]
    message: String,
}

/// Looks up the token's id, trying it as an account-owned token and then as a user-owned one.
async fn token_id(account_id: &str, token: &str) -> Result<String, StoreError> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .build()
        .map_err(|e| StoreError::Verify(e.without_url().to_string()))?;
    let account_url = format!("{CLOUDFLARE_API}/accounts/{account_id}/tokens/verify");
    let account = match verify(&client, &account_url, token).await? {
        Ok(id) => return Ok(id),
        Err(why) => why,
    };
    let user_url = format!("{CLOUDFLARE_API}/user/tokens/verify");
    match verify(&client, &user_url, token).await? {
        Ok(id) => Ok(id),
        Err(user) => Err(StoreError::TokenRejected { account, user }),
    }
}

/// `Ok(Ok(id))` when the endpoint knows the token, `Ok(Err(reason))` when it answered but did
/// not, `Err` when it could not be asked.
async fn verify(
    client: &reqwest::Client,
    url: &str,
    token: &str,
) -> Result<Result<String, String>, StoreError> {
    let response = client
        .get(url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| StoreError::Verify(e.without_url().to_string()))?;
    let status = response.status();
    let body = response
        .bytes()
        .await
        .map_err(|e| StoreError::Verify(e.without_url().to_string()))?;
    let parsed: VerifyResponse = match serde_json::from_slice(&body) {
        Ok(parsed) => parsed,
        Err(_) => return Ok(Err(format!("HTTP {status}, unreadable body"))),
    };
    match parsed.result {
        Some(result) if parsed.success && !result.id.is_empty() => Ok(Ok(result.id)),
        _ => {
            let errors: Vec<String> = parsed
                .errors
                .iter()
                .map(|e| format!("{} {}", e.code, e.message))
                .collect();
            Ok(Err(format!("HTTP {status}: {}", errors.join("; "))))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use futures_util::TryStreamExt;
    use object_store::ObjectStoreExt;
    use object_store::path::Path;

    #[test]
    fn secret_is_lowercase_hex_sha256() {
        assert_eq!(
            secret_access_key("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn debug_hides_the_token() {
        let config = StoreConfig::R2 {
            account_id: "acct".into(),
            bucket: "bucket".into(),
            token: "very-secret-token-value".into(),
        };
        let shown = format!("{config:?}");
        assert!(!shown.contains("very-secret"), "{shown}");
        assert!(!shown.contains(&secret_access_key("very-secret-token-value")));
        assert!(shown.contains("acct"));
    }

    #[tokio::test]
    async fn empty_token_is_refused_without_network() {
        let config = StoreConfig::R2 {
            account_id: "acct".into(),
            bucket: "bucket".into(),
            token: "  ".into(),
        };
        assert!(matches!(open(&config).await, Err(StoreError::EmptyToken)));
    }

    async fn round_trip(store: &dyn ObjectStore, prefix: &str) {
        let key = Path::from(format!("{prefix}/door-store-{}.txt", std::process::id()));
        let body = Bytes::from_static(b"hello from door-store\n");
        store.put(&key, body.clone().into()).await.unwrap();
        let listed: Vec<_> = store
            .list(Some(&Path::from(prefix)))
            .try_collect()
            .await
            .unwrap();
        assert!(listed.iter().any(|m| m.location == key), "{listed:?}");
        let got = store.get(&key).await.unwrap().bytes().await.unwrap();
        assert_eq!(got, body);
        store.delete(&key).await.unwrap();
        let listed: Vec<_> = store
            .list(Some(&Path::from(prefix)))
            .try_collect()
            .await
            .unwrap();
        assert!(!listed.iter().any(|m| m.location == key));
    }

    #[tokio::test]
    async fn memory_store_round_trip() {
        let store = open(&StoreConfig::Memory).await.unwrap();
        round_trip(store.as_ref(), "selftest").await;
    }

    #[tokio::test]
    async fn local_store_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&StoreConfig::Local {
            dir: dir.path().join("objects"),
        })
        .await
        .unwrap();
        round_trip(store.as_ref(), "selftest").await;
    }

    /// Runs against the real bucket when DOOR_R2_TOKEN, DOOR_R2_ACCOUNT and DOOR_R2_BUCKET are
    /// set: `cargo test -p door-store -- --ignored`.
    #[tokio::test]
    #[ignore]
    async fn r2_round_trip() {
        let (Ok(token), Ok(account_id), Ok(bucket)) = (
            std::env::var("DOOR_R2_TOKEN"),
            std::env::var("DOOR_R2_ACCOUNT"),
            std::env::var("DOOR_R2_BUCKET"),
        ) else {
            eprintln!("DOOR_R2_TOKEN, DOOR_R2_ACCOUNT or DOOR_R2_BUCKET not set; skipping");
            return;
        };
        let config = StoreConfig::R2 {
            account_id,
            bucket,
            token,
        };
        let store = match open(&config).await {
            Ok(store) => store,
            Err(e) => panic!("open R2: {e}"),
        };
        round_trip(store.as_ref(), "selftest").await;
        conditional_writes(store.as_ref(), "selftest").await;
    }

    /// Certificates and passkeys are shared between machines with create-only and
    /// compare-and-swap writes, so the store has to refuse the losing write.
    async fn conditional_writes(store: &dyn ObjectStore, prefix: &str) {
        use object_store::{PutMode, PutOptions, UpdateVersion};

        let key = Path::from(format!("{prefix}/conditional-{}", std::process::id()));
        let _ = store.delete(&key).await;
        let create = || PutOptions {
            mode: PutMode::Create,
            ..PutOptions::default()
        };

        let first = store
            .put_opts(&key, "one".into(), create())
            .await
            .expect("create-only put");
        let second = store.put_opts(&key, "two".into(), create()).await;
        assert!(
            matches!(second, Err(object_store::Error::AlreadyExists { .. })),
            "a second create-only put must be refused, got {second:?}"
        );

        let swap = |e_tag: Option<String>| PutOptions {
            mode: PutMode::Update(UpdateVersion {
                e_tag,
                version: None,
            }),
            ..PutOptions::default()
        };
        let updated = store
            .put_opts(&key, "three".into(), swap(first.e_tag.clone()))
            .await
            .expect("compare-and-swap with the current tag");
        let stale = store.put_opts(&key, "four".into(), swap(first.e_tag)).await;
        assert!(
            matches!(stale, Err(object_store::Error::Precondition { .. })),
            "compare-and-swap with a stale tag must be refused, got {stale:?}"
        );
        let body = store
            .get(&key)
            .await
            .expect("get")
            .bytes()
            .await
            .expect("body");
        assert_eq!(&body[..], b"three");
        assert!(updated.e_tag.is_some());
        store.delete(&key).await.expect("delete");
    }
}
