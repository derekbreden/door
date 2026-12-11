//! ChaCha20-Poly1305 envelopes for private material kept in the shared object store.
//!
//! Layout: `version (1 byte) || nonce (12 bytes) || ciphertext || tag (16 bytes)`. The
//! associated data is the version byte followed by the object key, so a sealed object moved to
//! another key, or replayed under another version, fails to open.

use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};

use crate::AcmeError;

const VERSION: u8 = 1;

/// The 32-byte key shared by every machine. Its `Debug` never shows the bytes.
#[derive(Clone)]
pub(crate) struct ShareKey([u8; 32]);

impl ShareKey {
    pub(crate) fn new(bytes: [u8; 32]) -> Self {
        ShareKey(bytes)
    }

    fn aead(&self) -> Result<LessSafeKey, AcmeError> {
        UnboundKey::new(&CHACHA20_POLY1305, &self.0)
            .map(LessSafeKey::new)
            .map_err(|_| AcmeError::Crypto)
    }
}

impl std::fmt::Debug for ShareKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ShareKey(..)")
    }
}

fn aad(object_key: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(1 + object_key.len());
    aad.push(VERSION);
    aad.extend_from_slice(object_key.as_bytes());
    aad
}

pub(crate) fn seal(
    key: &ShareKey,
    object_key: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, AcmeError> {
    let mut nonce = [0u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| AcmeError::Crypto)?;
    let mut buf = plaintext.to_vec();
    key.aead()?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad(object_key)),
            &mut buf,
        )
        .map_err(|_| AcmeError::Crypto)?;
    let mut out = Vec::with_capacity(1 + NONCE_LEN + buf.len());
    out.push(VERSION);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&buf);
    Ok(out)
}

pub(crate) fn open(key: &ShareKey, object_key: &str, sealed: &[u8]) -> Result<Vec<u8>, AcmeError> {
    let fail = || AcmeError::Unseal(object_key.to_string());
    let (&version, rest) = sealed.split_first().ok_or_else(fail)?;
    if version != VERSION || rest.len() < NONCE_LEN {
        return Err(fail());
    }
    let (nonce, ciphertext) = rest.split_at(NONCE_LEN);
    let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| fail())?;
    let mut buf = ciphertext.to_vec();
    let plain = key
        .aead()?
        .open_in_place(nonce, Aad::from(aad(object_key)), &mut buf)
        .map_err(|_| fail())?;
    Ok(plain.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_tamper() {
        let key = ShareKey::new([7; 32]);
        let sealed = seal(&key, "certs/a/1.json.enc", b"secret").unwrap();
        assert_eq!(
            open(&key, "certs/a/1.json.enc", &sealed).unwrap(),
            b"secret"
        );

        let again = seal(&key, "certs/a/1.json.enc", b"secret").unwrap();
        assert_ne!(sealed, again, "nonces must differ");

        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert!(open(&key, "certs/a/1.json.enc", &bad).is_err(), "byte {i}");
        }
        assert!(open(&key, "certs/b/1.json.enc", &sealed).is_err());
        assert!(open(&ShareKey::new([8; 32]), "certs/a/1.json.enc", &sealed).is_err());
        assert!(open(&key, "certs/a/1.json.enc", &sealed[..10]).is_err());
        assert!(open(&key, "certs/a/1.json.enc", &[]).is_err());
    }
}
