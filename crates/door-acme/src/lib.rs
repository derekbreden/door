//! Certificates for door: storage, selection by server name, and issuing and renewing them
//! from an ACME CA with no human involved.
//!
//! Every machine holds the same certificates and the same ACME account. Both live in a shared
//! object store, private keys sealed with ChaCha20-Poly1305 under a 32-byte share key:
//!
//! - `acme/account.json.enc`: the account key, created once with a create-only put.
//! - `certs/{primary-name}/{not_after_unix}.json.enc`: chain and key; the newest per name wins.
//!
//! Because the account key is shared, any machine can answer any HTTP-01 challenge.

#![forbid(unsafe_code)]

mod account;
mod acme;
mod certs;
mod dns;
mod error;
mod names;
mod seal;

pub use acme::{Acme, AcmeOptions, LETS_ENCRYPT_PRODUCTION, LETS_ENCRYPT_STAGING};
pub use certs::{CertInfo, Certs, CertsOptions, self_signed_pem};
pub use dns::CloudflareDns;
pub use error::AcmeError;
