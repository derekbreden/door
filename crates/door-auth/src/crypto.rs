//! Keys derived from the shared secret, signed session tokens, sealed ceremony cookies and
//! constant-time comparison.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::AuthError;

type HmacSha256 = Hmac<Sha256>;

/// Longest cookie value either kind of cookie is allowed to have; anything longer is hostile.
const MAX_COOKIE_LEN: usize = 8192;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

/// Purpose-separated keys, all derived from the one shared secret so every machine agrees.
pub(crate) struct Keys {
    session_mac: HmacSha256,
    ceremony: XChaCha20Poly1305,
    owner_handle: [u8; 16],
}

fn derive(secret: &[u8; 32], label: &str) -> Result<[u8; 32], AuthError> {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(secret)
        .map_err(|_| AuthError::Config("secret has an unusable length".into()))?;
    mac.update(b"door-auth/v1/");
    mac.update(label.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(mac.finalize().into_bytes().as_slice());
    Ok(out)
}

impl Keys {
    pub(crate) fn derive(secret: &[u8; 32]) -> Result<Self, AuthError> {
        let session_key = derive(secret, "session-mac")?;
        let ceremony_key = derive(secret, "ceremony-aead")?;
        let handle = derive(secret, "owner-user-handle")?;
        let session_mac = <HmacSha256 as KeyInit>::new_from_slice(&session_key)
            .map_err(|_| AuthError::Config("session key".into()))?;
        let ceremony = <XChaCha20Poly1305 as KeyInit>::new_from_slice(&ceremony_key)
            .map_err(|_| AuthError::Config("ceremony key".into()))?;
        let mut owner_handle = [0u8; 16];
        owner_handle.copy_from_slice(handle.get(..16).unwrap_or(&[0u8; 16]));
        Ok(Self {
            session_mac,
            ceremony,
            owner_handle,
        })
    }

    /// The WebAuthn user handle of the one owner; the same on every machine.
    pub(crate) fn owner_handle(&self) -> [u8; 16] {
        self.owner_handle
    }

    fn session_tag(&self, payload: &str) -> Vec<u8> {
        let mut mac = self.session_mac.clone();
        mac.update(b"door_session.");
        mac.update(payload.as_bytes());
        mac.finalize().into_bytes().to_vec()
    }

    /// Serialises and signs session claims into a cookie value: `payload.tag`.
    pub(crate) fn sign_session(&self, claims: &SessionClaims) -> Result<String, AuthError> {
        let payload = B64.encode(serde_json::to_vec(claims)?);
        let tag = B64.encode(self.session_tag(&payload));
        Ok(format!("{payload}.{tag}"))
    }

    /// Verifies a session cookie value in constant time and checks its lifetime against `now`.
    /// Returns `None` for anything forged, malformed or expired.
    pub(crate) fn verify_session(&self, value: &str, now: u64) -> Option<SessionClaims> {
        if value.len() > MAX_COOKIE_LEN {
            return None;
        }
        let (payload, tag) = value.split_once('.')?;
        let tag = B64.decode(tag).ok()?;
        let mut mac = self.session_mac.clone();
        mac.update(b"door_session.");
        mac.update(payload.as_bytes());
        mac.verify_slice(&tag).ok()?;
        let claims: SessionClaims = serde_json::from_slice(&B64.decode(payload).ok()?).ok()?;
        // Allow a minute of clock difference between machines for the issue time.
        if claims.exp <= now || claims.iat > now.saturating_add(60) {
            return None;
        }
        Some(claims)
    }

    /// Encrypts and authenticates `plaintext`, binding it to `purpose` so a value sealed for one
    /// use cannot be replayed as another.
    pub(crate) fn seal(&self, purpose: &str, plaintext: &[u8]) -> Result<String, AuthError> {
        let nonce_bytes: [u8; NONCE_LEN] = random_bytes()?;
        let nonce = XNonce::from(nonce_bytes);
        let ciphertext = self
            .ceremony
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: purpose.as_bytes(),
                },
            )
            .map_err(|_| AuthError::Crypto)?;
        let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(B64.encode(out))
    }

    /// Opens a value made by [`Keys::seal`] for the same purpose; `None` if anything is wrong.
    pub(crate) fn open(&self, purpose: &str, value: &str) -> Option<Vec<u8>> {
        if value.len() > MAX_COOKIE_LEN {
            return None;
        }
        let raw = B64.decode(value).ok()?;
        if raw.len() < NONCE_LEN + TAG_LEN {
            return None;
        }
        let (nonce, ciphertext) = raw.split_at(NONCE_LEN);
        let nonce: [u8; NONCE_LEN] = nonce.try_into().ok()?;
        self.ceremony
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: ciphertext,
                    aad: purpose.as_bytes(),
                },
            )
            .ok()
    }
}

/// What a session cookie says. Signed, not encrypted: it holds nothing secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SessionClaims {
    /// Credential id (base64url) of the passkey that signed in.
    pub cred: String,
    /// When the passkey sign-in happened; kept across renewals.
    pub auth: u64,
    /// When this cookie value was issued.
    pub iat: u64,
    /// When this cookie value stops working.
    pub exp: u64,
    /// Random session id, shared by every renewal of one sign-in; used for revocation.
    pub sid: String,
}

/// Compares two secrets without revealing, through timing, where they differ or how long
/// either is: both sides are hashed to a fixed length first.
pub(crate) fn secret_eq(a: &str, b: &str) -> bool {
    let ha = Sha256::digest(a.as_bytes());
    let hb = Sha256::digest(b.as_bytes());
    bool::from(ha.as_slice().ct_eq(hb.as_slice()))
}

pub(crate) fn random_bytes<const N: usize>() -> Result<[u8; N], AuthError> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|_| AuthError::Random)?;
    Ok(buf)
}

/// A random URL-safe token with 256 bits of entropy.
pub(crate) fn random_token() -> Result<String, AuthError> {
    Ok(B64.encode(random_bytes::<32>()?))
}

pub(crate) fn b64(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(Sha256::digest(data).as_slice());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> Keys {
        Keys::derive(&[7u8; 32]).expect("keys")
    }

    fn claims(now: u64) -> SessionClaims {
        SessionClaims {
            cred: "Y3JlZA".into(),
            auth: now,
            iat: now,
            exp: now + 3600,
            sid: "sid".into(),
        }
    }

    #[test]
    fn session_round_trip() {
        let k = keys();
        let c = claims(1_000_000);
        let v = k.sign_session(&c).expect("sign");
        assert_eq!(k.verify_session(&v, 1_000_010), Some(c));
    }

    #[test]
    fn session_expires() {
        let k = keys();
        let v = k.sign_session(&claims(1_000_000)).expect("sign");
        assert!(k.verify_session(&v, 1_003_600).is_none());
        assert!(k.verify_session(&v, 1_003_599).is_some());
    }

    #[test]
    fn session_from_the_future_is_refused() {
        let k = keys();
        let v = k.sign_session(&claims(2_000_000)).expect("sign");
        assert!(k.verify_session(&v, 1_000_000).is_none());
    }

    #[test]
    fn session_tamper_is_refused() {
        let k = keys();
        let v = k.sign_session(&claims(1_000_000)).expect("sign");
        let (payload, tag) = v.split_once('.').expect("dot");
        // A forged payload with a longer expiry under the old tag.
        let mut forged = claims(1_000_000);
        forged.exp += 1_000_000;
        let forged_payload = B64.encode(serde_json::to_vec(&forged).expect("json"));
        assert!(
            k.verify_session(&format!("{forged_payload}.{tag}"), 1_000_010)
                .is_none()
        );
        // Flipped tag bits.
        let mut t = B64.decode(tag).expect("b64");
        t[0] ^= 1;
        assert!(
            k.verify_session(&format!("{payload}.{}", B64.encode(t)), 1_000_010)
                .is_none()
        );
        // Garbage of all kinds.
        for bad in ["", ".", "a.b", "....", &"x".repeat(10_000), payload] {
            assert!(k.verify_session(bad, 1_000_010).is_none());
        }
        // A different secret.
        let other = Keys::derive(&[8u8; 32]).expect("keys");
        assert!(other.verify_session(&v, 1_000_010).is_none());
    }

    #[test]
    fn sealed_round_trip_and_tamper() {
        let k = keys();
        let sealed = k.seal("ceremony", b"hello state").expect("seal");
        assert_eq!(
            k.open("ceremony", &sealed).as_deref(),
            Some(&b"hello state"[..])
        );
        // Wrong purpose.
        assert!(k.open("other", &sealed).is_none());
        // Every single-byte change is caught.
        let raw = B64.decode(&sealed).expect("b64");
        for i in 0..raw.len() {
            let mut r = raw.clone();
            r[i] ^= 0x40;
            assert!(k.open("ceremony", &B64.encode(&r)).is_none(), "byte {i}");
        }
        // Truncated and junk values.
        assert!(k.open("ceremony", &B64.encode(&raw[..30])).is_none());
        assert!(k.open("ceremony", "not base64!").is_none());
        assert!(k.open("ceremony", "").is_none());
        // Another secret cannot open it.
        let other = Keys::derive(&[8u8; 32]).expect("keys");
        assert!(other.open("ceremony", &sealed).is_none());
        // Two seals of the same plaintext differ (fresh nonce).
        assert_ne!(sealed, k.seal("ceremony", b"hello state").expect("seal"));
    }

    #[test]
    fn secret_eq_behaves() {
        assert!(secret_eq("abc", "abc"));
        assert!(!secret_eq("abc", "abd"));
        assert!(!secret_eq("abc", "abcd"));
        assert!(!secret_eq("", "a"));
    }
}
