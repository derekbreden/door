use std::path::PathBuf;

/// Everything that can go wrong in this crate.
///
/// No variant carries private keys, account credentials, API tokens or the share key: messages
/// hold names, paths, status codes and the text of remote error documents only.
#[derive(Debug, thiserror::Error)]
pub enum AcmeError {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid PEM: {0}")]
    Pem(String),
    #[error("invalid certificate: {0}")]
    Certificate(String),
    #[error("the private key does not match the certificate")]
    KeyMismatch,
    #[error("sealed object {0} failed to decrypt (wrong share key, tampered, or corrupt)")]
    Unseal(String),
    #[error("encryption failed")]
    Crypto,
    #[error("object store: {0}")]
    Store(#[from] object_store::Error),
    #[error("acme: {0}")]
    Acme(#[from] instant_acme::Error),
    #[error("cloudflare: {0}")]
    Cloudflare(String),
    #[error("dns: {0}")]
    Dns(String),
    #[error("http: {0}")]
    Http(String),
    #[error("invalid name: {0}")]
    Name(String),
    #[error("configuration: {0}")]
    Config(String),
    #[error("timed out: {0}")]
    Timeout(String),
    #[error("stored data is malformed: {0}")]
    Malformed(String),
}

impl AcmeError {
    pub(crate) fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        AcmeError::Io {
            path: path.into(),
            source,
        }
    }
}

impl From<reqwest::Error> for AcmeError {
    fn from(err: reqwest::Error) -> Self {
        // reqwest's message names the URL; tokens travel in headers and never appear there.
        AcmeError::Http(err.to_string())
    }
}

impl From<rcgen::Error> for AcmeError {
    fn from(err: rcgen::Error) -> Self {
        AcmeError::Certificate(err.to_string())
    }
}
