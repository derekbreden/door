//! Parsers for the bytes a client sends before any protocol library sees them: the TLS
//! ClientHello (with its JA3 and JA4 fingerprints), the first TCP packet as saved by the
//! kernel, and the HTTP/2 connection preface.
//!
//! Everything here is pure: no I/O, no async. Every input comes from a remote client, so every
//! parser returns an error or `None` on truncated or malformed bytes and never panics.

#![forbid(unsafe_code)]

mod h2;
mod hex;
mod reader;
mod syn;
mod tls;

#[cfg(test)]
mod fuzz;
#[cfg(test)]
mod hello_builder;

pub use h2::{PrefaceProgress, h2_preface_progress, parse_h2_preface};
pub use syn::{guess_os, parse_syn};
pub use tls::{HelloProgress, hello_progress, parse_client_hello};

/// Why a ClientHello could not be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    #[error("not a TLS handshake record carrying a ClientHello")]
    NotTls,
    #[error("the ClientHello is incomplete")]
    Truncated,
    #[error("malformed ClientHello: {0}")]
    Malformed(&'static str),
}
