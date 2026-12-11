//! The one ACME account key every machine shares.
//!
//! The store holds the account's private key, sealed. The first machine to start generates the
//! key and writes it with a create-only put; a machine that loses that race reads the winner's
//! key instead. Because ACME identifies an account by its key, every machine then registers
//! (or finds) the same account, and every machine can compute the same HTTP-01 answers.

use std::sync::Arc;

use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine};
use object_store::path::Path as StorePath;
use object_store::{ObjectStore, ObjectStoreExt, PutMode, PutOptions, PutPayload};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde::{Deserialize, Serialize};

use crate::AcmeError;
use crate::seal::{self, ShareKey};

pub(crate) const ACCOUNT_OBJECT: &str = "acme/account.json.enc";

#[derive(Serialize, Deserialize)]
struct StoredAccount {
    version: u32,
    /// PKCS#8 DER, base64url.
    key_pkcs8: String,
}

/// The account's private key (PKCS#8 DER). `Debug` never shows it.
#[derive(Clone)]
pub(crate) struct AccountKey(Vec<u8>);

impl std::fmt::Debug for AccountKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AccountKey(..)")
    }
}

impl AccountKey {
    pub(crate) fn pkcs8(&self) -> &[u8] {
        &self.0
    }

    /// RFC 7638 thumbprint of the public JWK, base64url.
    pub(crate) fn thumbprint(&self) -> Result<String, AcmeError> {
        let pair = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            &self.0,
            &SystemRandom::new(),
        )
        .map_err(|_| AcmeError::Malformed("account key is not an ECDSA P-256 key".into()))?;
        let point = pair.public_key().as_ref();
        // Uncompressed SEC1 point: 0x04 || x (32) || y (32).
        let (Some(4), Some(x), Some(y)) = (point.first(), point.get(1..33), point.get(33..65))
        else {
            return Err(AcmeError::Malformed(
                "unexpected public key encoding".into(),
            ));
        };
        let canonical = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            BASE64_URL_SAFE_NO_PAD.encode(x),
            BASE64_URL_SAFE_NO_PAD.encode(y)
        );
        Ok(jwk_thumbprint(&canonical))
    }

    fn generate() -> Result<AccountKey, AcmeError> {
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
                .map_err(|_| AcmeError::Crypto)?;
        Ok(AccountKey(pkcs8.as_ref().to_vec()))
    }
}

/// SHA-256 of a JWK already in RFC 7638 canonical form (required members only, sorted, no
/// whitespace), base64url without padding.
pub(crate) fn jwk_thumbprint(canonical_json: &str) -> String {
    BASE64_URL_SAFE_NO_PAD.encode(ring::digest::digest(
        &ring::digest::SHA256,
        canonical_json.as_bytes(),
    ))
}

/// Reads the shared account key, creating it when no machine has yet. Returns the key and
/// whether this call created it.
pub(crate) async fn load_or_create(
    store: &Arc<dyn ObjectStore>,
    key: &ShareKey,
) -> Result<(AccountKey, bool), AcmeError> {
    let location = StorePath::from(ACCOUNT_OBJECT);
    if let Some(found) = read(store, key, &location).await? {
        return Ok((found, false));
    }
    let fresh = AccountKey::generate()?;
    let plain = serde_json::to_vec(&StoredAccount {
        version: 1,
        key_pkcs8: BASE64_URL_SAFE_NO_PAD.encode(fresh.pkcs8()),
    })
    .map_err(|e| AcmeError::Malformed(e.to_string()))?;
    let sealed = seal::seal(key, ACCOUNT_OBJECT, &plain)?;
    let put = store
        .put_opts(
            &location,
            PutPayload::from(sealed),
            PutOptions::from(PutMode::Create),
        )
        .await;
    match put {
        Ok(_) => {
            tracing::info!("created the shared ACME account key");
            Ok((fresh, true))
        }
        Err(object_store::Error::AlreadyExists { .. }) => {
            // Another machine won the race; use its key so there is exactly one account.
            match read(store, key, &location).await? {
                Some(found) => Ok((found, false)),
                None => Err(AcmeError::Malformed(
                    "account object exists but could not be read".into(),
                )),
            }
        }
        Err(err) => Err(err.into()),
    }
}

async fn read(
    store: &Arc<dyn ObjectStore>,
    key: &ShareKey,
    location: &StorePath,
) -> Result<Option<AccountKey>, AcmeError> {
    let sealed = match store.get(location).await {
        Ok(got) => got.bytes().await?,
        Err(object_store::Error::NotFound { .. }) => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let plain = seal::open(key, ACCOUNT_OBJECT, &sealed)?;
    let stored: StoredAccount =
        serde_json::from_slice(&plain).map_err(|_| AcmeError::Malformed(ACCOUNT_OBJECT.into()))?;
    let der = BASE64_URL_SAFE_NO_PAD
        .decode(stored.key_pkcs8)
        .map_err(|_| AcmeError::Malformed(ACCOUNT_OBJECT.into()))?;
    let found = AccountKey(der);
    found.thumbprint()?;
    Ok(Some(found))
}

#[cfg(test)]
mod tests {
    use super::*;
    use object_store::memory::InMemory;

    #[test]
    fn rfc7638_example() {
        // RFC 7638 section 3.1.
        let canonical = concat!(
            r#"{"e":"AQAB","kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2"#,
            "aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCi",
            "FV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65Y",
            "GjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n",
            "91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_x",
            r#"BniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"}"#,
        );
        assert_eq!(
            jwk_thumbprint(canonical),
            "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
        );
    }

    #[tokio::test]
    async fn creation_race_converges() {
        let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
        let key = ShareKey::new([9; 32]);
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let store = Arc::clone(&store);
                let key = key.clone();
                tokio::spawn(async move { load_or_create(&store, &key).await.unwrap() })
            })
            .collect();
        let mut results = Vec::new();
        for task in tasks {
            results.push(task.await.unwrap());
        }
        assert_eq!(results.iter().filter(|(_, created)| *created).count(), 1);
        let first = results[0].0.thumbprint().unwrap();
        assert!(
            results
                .iter()
                .all(|(k, _)| k.thumbprint().unwrap() == first)
        );

        let (again, created) = load_or_create(&store, &key).await.unwrap();
        assert!(!created);
        assert_eq!(again.pkcs8(), results[0].0.pkcs8());

        // The wrong share key cannot read it, and does not overwrite it.
        assert!(
            load_or_create(&store, &ShareKey::new([1; 32]))
                .await
                .is_err()
        );
    }
}
