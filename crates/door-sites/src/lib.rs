//! Static websites served from directories the way GitHub Pages serves them, each directory
//! kept in step with a public GitHub repository.
//!
//! [`StaticSite`] answers requests for one directory. [`SyncedSite`] keeps unpacked revisions of
//! a repository on disk and swaps the live [`StaticSite`] when a new commit appears.

#![forbid(unsafe_code)]

mod mime;
mod site;
mod sync;
mod unpack;

use std::path::{Path, PathBuf};

use bytes::Bytes;
use http::header::{self, HeaderValue};
use http::{Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full};

pub use site::StaticSite;
pub use sync::{Source, SyncedSite};

/// The body of every response this crate builds.
pub type Body = http_body_util::combinators::UnsyncBoxBody<Bytes, std::io::Error>;

#[derive(Debug, thiserror::Error)]
pub enum SitesError {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid option: {0}")]
    InvalidOption(String),
    #[error("invalid source: {0}")]
    InvalidSource(String),
    #[error("request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("{0}")]
    Remote(String),
    #[error("archive: {0}")]
    Archive(String),
    #[error("background task failed: {0}")]
    Task(String),
}

impl SitesError {
    pub(crate) fn io(path: &Path, source: std::io::Error) -> SitesError {
        SitesError::Io {
            path: path.to_path_buf(),
            source,
        }
    }
}

/// How a [`StaticSite`] labels its responses.
#[derive(Debug, Clone)]
pub struct StaticOptions {
    /// `Cache-Control` for HTML files.
    pub cache_control_html: String,
    /// `Cache-Control` for every other file.
    pub cache_control_other: String,
    /// The file, relative to the root, sent with status 404 for unknown paths.
    pub not_found_file: String,
    /// Added to every response, replacing a header of the same name.
    pub extra_headers: Vec<(String, String)>,
    /// Markup written into every HTML document just before its closing `</body>` tag, or
    /// before `</html>` when it has no body tag. A file with neither is served as it is, so
    /// fragments a page fetches for itself are never changed.
    pub html_insert: Option<String>,
}

impl Default for StaticOptions {
    fn default() -> StaticOptions {
        StaticOptions {
            cache_control_html: "no-cache".into(),
            cache_control_other: "no-cache".into(),
            not_found_file: "404.html".into(),
            extra_headers: Vec::new(),
            html_insert: None,
        }
    }
}

/// A redirect with an empty body, for hosts that only send visitors elsewhere. An invalid
/// `location` gives a 500 rather than a malformed header.
pub fn redirect(status: StatusCode, location: &str) -> Response<Body> {
    let mut resp = Response::new(empty_body());
    match HeaderValue::from_str(location) {
        Ok(value) => {
            *resp.status_mut() = status;
            resp.headers_mut().insert(header::LOCATION, value);
        }
        Err(_) => *resp.status_mut() = StatusCode::INTERNAL_SERVER_ERROR,
    }
    resp.headers_mut()
        .insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    resp
}

pub(crate) fn empty_body() -> Body {
    Empty::new().map_err(|never| match never {}).boxed_unsync()
}

pub(crate) fn full_body(bytes: impl Into<Bytes>) -> Body {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed_unsync()
}

#[cfg(test)]
mod tests;
