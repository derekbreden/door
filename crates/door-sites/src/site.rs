//! Serving one directory the way GitHub Pages does.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::TryStreamExt;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body::Frame;
use http_body_util::{BodyExt, StreamBody};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio_util::io::ReaderStream;

use crate::{Body, SitesError, StaticOptions, empty_body, full_body, mime};

/// Files at or below this size are not worth compressing.
const COMPRESS_MIN: u64 = 1024;
/// Above this size Brotli drops from its slowest, smallest setting to one that is much faster.
const BROTLI_MAX_QUALITY_LIMIT: u64 = 4 << 20;
const CHUNK: usize = 64 * 1024;
/// HTML documents larger than this are served without [`StaticOptions::html_insert`].
const INSERT_MAX: u64 = 16 << 20;
/// Guards against symlinked directory loops.
const MAX_DEPTH: usize = 48;

const PATH_SEGMENT: &percent_encoding::AsciiSet = &percent_encoding::CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'\\')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

struct Variant {
    path: PathBuf,
    len: u64,
    etag: HeaderValue,
}

struct FileEntry {
    path: PathBuf,
    len: u64,
    /// Whole seconds since the epoch, as `Last-Modified` carries them.
    modified: u64,
    last_modified: HeaderValue,
    etag: HeaderValue,
    content_type: HeaderValue,
    html: bool,
    /// Hex SHA-256 of the content as served; names the copies in the cache.
    hash: String,
    /// The file served is a copy in the cache: the document with the configured markup
    /// written into it.
    rewritten: bool,
    br: Option<Variant>,
    gzip: Option<Variant>,
}

/// One directory served as a static website.
///
/// The directory is indexed when it is opened: only files found then are served, and a file is
/// only reachable through the index, so a path can never name anything outside the root.
pub struct StaticSite {
    root: PathBuf,
    files: HashMap<String, Arc<FileEntry>>,
    cache_control_html: HeaderValue,
    cache_control_other: HeaderValue,
    not_found_file: String,
    extra_headers: Vec<(HeaderName, HeaderValue)>,
}

impl std::fmt::Debug for StaticSite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StaticSite")
            .field("root", &self.root)
            .field("files", &self.files.len())
            .finish()
    }
}

impl StaticSite {
    /// Indexes `root` and writes Brotli and gzip copies of its compressible files to a cache
    /// directory beside it (`<root>.compressed`). Blocking: call it from `spawn_blocking` in
    /// async code.
    pub fn open(
        root: impl Into<PathBuf>,
        options: StaticOptions,
    ) -> Result<StaticSite, SitesError> {
        let root = root.into();
        let name = root
            .file_name()
            .ok_or_else(|| {
                SitesError::InvalidOption(format!("site root {} has no name", root.display()))
            })?
            .to_string_lossy()
            .into_owned();
        let cache = root.with_file_name(format!("{name}.compressed"));
        StaticSite::open_with_cache(root, &cache, options)
    }

    pub(crate) fn open_with_cache(
        root: impl Into<PathBuf>,
        cache_dir: &Path,
        options: StaticOptions,
    ) -> Result<StaticSite, SitesError> {
        let root = root.into();
        let canonical = fs::canonicalize(&root).map_err(|e| SitesError::io(&root, e))?;
        if !canonical.is_dir() {
            return Err(SitesError::InvalidOption(format!(
                "{} is not a directory",
                root.display()
            )));
        }
        let header_value = |what: &str, v: &str| {
            HeaderValue::from_str(v)
                .map_err(|_| SitesError::InvalidOption(format!("{what}: invalid header value")))
        };
        let mut extra_headers = Vec::with_capacity(options.extra_headers.len());
        for (name, value) in &options.extra_headers {
            let name = HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| SitesError::InvalidOption(format!("invalid header name {name:?}")))?;
            extra_headers.push((name.clone(), header_value(name.as_str(), value)?));
        }
        fs::create_dir_all(cache_dir).map_err(|e| SitesError::io(cache_dir, e))?;
        let mut files = HashMap::new();
        let mut walker = Walker {
            root: &canonical,
            cache_dir,
            files: &mut files,
            html_insert: options
                .html_insert
                .as_deref()
                .filter(|markup| !markup.is_empty())
                .map(str::as_bytes),
        };
        walker.walk(&canonical, "", 0)?;
        Ok(StaticSite {
            root: canonical,
            files,
            cache_control_html: header_value("cache_control_html", &options.cache_control_html)?,
            cache_control_other: header_value("cache_control_other", &options.cache_control_other)?,
            not_found_file: options.not_found_file.trim_start_matches('/').to_string(),
            extra_headers,
        })
    }

    /// The directory this site serves.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Content hashes of the files that have copies in the cache; names their cache files.
    pub(crate) fn cached_hashes(&self) -> impl Iterator<Item = &str> {
        self.files
            .values()
            .filter(|f| f.rewritten || f.br.is_some() || f.gzip.is_some())
            .map(|f| f.hash.as_str())
    }

    /// Answers a request for this site. Never fails: every error becomes a response.
    pub async fn respond<B>(&self, req: &Request<B>) -> Response<Body> {
        let mut resp = self.answer(req).await;
        let headers = resp.headers_mut();
        for (name, value) in &self.extra_headers {
            headers.insert(name.clone(), value.clone());
        }
        resp
    }

    async fn answer<B>(&self, req: &Request<B>) -> Response<Body> {
        let head = match *req.method() {
            Method::GET => false,
            Method::HEAD => true,
            _ => {
                let mut resp = text_response(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "405 Method Not Allowed\n",
                    false,
                );
                resp.headers_mut()
                    .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
                return resp;
            }
        };
        let (segments, trailing_slash) = match parse_path(req.uri().path()) {
            Ok(p) => p,
            Err(PathError::Bad) => {
                return text_response(StatusCode::BAD_REQUEST, "400 Bad Request\n", head);
            }
            Err(PathError::Hidden) => return self.not_found(req.headers(), head).await,
        };
        let rel = segments.join("/");
        if trailing_slash || rel.is_empty() {
            let index = if rel.is_empty() {
                "index.html".to_string()
            } else {
                format!("{rel}/index.html")
            };
            return match self.files.get(&index) {
                Some(entry) => self.serve(entry, req.headers(), head, StatusCode::OK).await,
                None => self.not_found(req.headers(), head).await,
            };
        }
        if let Some(entry) = self.files.get(&rel) {
            return self.serve(entry, req.headers(), head, StatusCode::OK).await;
        }
        if self.files.contains_key(&format!("{rel}/index.html")) {
            let mut location = String::new();
            for segment in &segments {
                location.push('/');
                location.extend(percent_encoding::utf8_percent_encode(segment, PATH_SEGMENT));
            }
            location.push('/');
            if let Some(query) = req.uri().query() {
                location.push('?');
                location.push_str(query);
            }
            return crate::redirect(StatusCode::MOVED_PERMANENTLY, &location);
        }
        if let Some(entry) = self.files.get(&format!("{rel}.html")) {
            return self.serve(entry, req.headers(), head, StatusCode::OK).await;
        }
        self.not_found(req.headers(), head).await
    }

    async fn not_found(&self, headers: &HeaderMap, head: bool) -> Response<Body> {
        match self.files.get(&self.not_found_file) {
            Some(entry) => {
                self.serve(entry, headers, head, StatusCode::NOT_FOUND)
                    .await
            }
            None => not_found_page(head),
        }
    }

    async fn serve(
        &self,
        entry: &FileEntry,
        headers: &HeaderMap,
        head: bool,
        status: StatusCode,
    ) -> Response<Body> {
        let ok = status == StatusCode::OK;
        // Ranges are byte offsets into the file as stored, so they are always answered from the
        // uncompressed file; a range that does not apply leaves the client free to get a
        // compressed copy.
        let range = if ok {
            requested_range(headers, entry)
        } else {
            RangeRequest::None
        };
        let variant = match range {
            RangeRequest::None => choose_encoding(headers, entry),
            _ => None,
        };
        let etag = variant.map_or(&entry.etag, |(_, v)| &v.etag);

        let mut resp = Response::new(empty_body());
        *resp.status_mut() = status;
        let h = resp.headers_mut();
        h.insert(header::CONTENT_TYPE, entry.content_type.clone());
        h.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        let cache_control = if entry.html {
            &self.cache_control_html
        } else {
            &self.cache_control_other
        };
        h.insert(header::CACHE_CONTROL, cache_control.clone());
        h.insert(header::LAST_MODIFIED, entry.last_modified.clone());
        h.insert(header::ETAG, etag.clone());
        h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        if entry.br.is_some() || entry.gzip.is_some() {
            h.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
        }

        if ok && not_modified(headers, etag, entry.modified) {
            *resp.status_mut() = StatusCode::NOT_MODIFIED;
            resp.headers_mut().remove(header::CONTENT_TYPE);
            return resp;
        }

        let (path, start, len) = match (range, variant) {
            (RangeRequest::Unsatisfiable, _) => {
                *resp.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
                let h = resp.headers_mut();
                h.insert(
                    header::CONTENT_RANGE,
                    header_value(&format!("bytes */{}", entry.len)),
                );
                h.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
                return resp;
            }
            (RangeRequest::Single(start, end), _) => {
                *resp.status_mut() = StatusCode::PARTIAL_CONTENT;
                resp.headers_mut().insert(
                    header::CONTENT_RANGE,
                    header_value(&format!("bytes {start}-{end}/{}", entry.len)),
                );
                (&entry.path, start, end - start + 1)
            }
            (RangeRequest::None, Some((coding, v))) => {
                resp.headers_mut()
                    .insert(header::CONTENT_ENCODING, HeaderValue::from_static(coding));
                (&v.path, 0, v.len)
            }
            (RangeRequest::None, None) => (&entry.path, 0, entry.len),
        };
        resp.headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from(len));
        if head {
            return resp;
        }
        match file_body(path, start, len).await {
            Ok(body) => {
                *resp.body_mut() = body;
                resp
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                text_response(StatusCode::NOT_FOUND, "404 Not Found\n", head)
            }
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "cannot read site file");
                text_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "500 Internal Server Error\n",
                    head,
                )
            }
        }
    }
}

/// Opens the file and streams `len` bytes from `start`. The file must still have the length it
/// had when indexed, or the response would promise a `Content-Length` it cannot deliver.
async fn file_body(path: &Path, start: u64, len: u64) -> io::Result<Body> {
    let mut file = tokio::fs::File::open(path).await?;
    let actual = file.metadata().await?.len();
    let end = start
        .checked_add(len)
        .ok_or_else(|| io::Error::other("range overflow"))?;
    if end > actual {
        return Err(io::Error::other("file shrank since the site was indexed"));
    }
    if start > 0 {
        file.seek(io::SeekFrom::Start(start)).await?;
    }
    let stream = ReaderStream::with_capacity(file.take(len), CHUNK).map_ok(Frame::data);
    Ok(StreamBody::new(stream).boxed_unsync())
}

/// What a visitor sees for a missing page on a site that has no `404.html` of its own.
const NOT_FOUND_PAGE: &str = concat!(
    "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\">",
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">",
    "<title>Page not found</title>",
    "<style>body{font:17px/1.5 system-ui,sans-serif;margin:18vh auto;max-width:28rem;",
    "padding:0 1.5rem;color:#1f1f1f;background:#fafafa}a{color:#0b57d0}",
    "@media(prefers-color-scheme:dark){body{color:#ececec;background:#141414}a{color:#8ab4f8}}",
    "</style><h1>Page not found</h1><p>There is nothing at this address.</p>",
    "<p><a href=\"/\">Go to the home page</a></p></html>\n",
);

fn not_found_page(head: bool) -> Response<Body> {
    let mut resp = text_response(StatusCode::NOT_FOUND, NOT_FOUND_PAGE, head);
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp
}

fn text_response(status: StatusCode, text: &'static str, head: bool) -> Response<Body> {
    let mut resp = Response::new(if head { empty_body() } else { full_body(text) });
    *resp.status_mut() = status;
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(text.len()));
    resp
}

fn header_value(s: &str) -> HeaderValue {
    HeaderValue::from_str(s).unwrap_or_else(|_| HeaderValue::from_static(""))
}

enum PathError {
    /// Malformed or hostile: answered with 400.
    Bad,
    /// A dot-file or dot-directory: answered as if it did not exist.
    Hidden,
}

/// Percent-decodes the path once and splits it into segments, dropping empty and `.` segments.
fn parse_path(raw: &str) -> Result<(Vec<String>, bool), PathError> {
    let decoded = percent_encoding::percent_decode_str(raw)
        .decode_utf8()
        .map_err(|_| PathError::Bad)?;
    if decoded.contains('\0') || decoded.contains('\\') || !decoded.starts_with('/') {
        return Err(PathError::Bad);
    }
    let trailing_slash = decoded.ends_with('/');
    let mut segments = Vec::new();
    let mut hidden = false;
    for (i, segment) in decoded
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .enumerate()
    {
        if segment == ".." {
            return Err(PathError::Bad);
        }
        if segment.starts_with('.') && !(i == 0 && segment == ".well-known") {
            hidden = true;
        }
        segments.push(segment.to_string());
    }
    if hidden {
        return Err(PathError::Hidden);
    }
    Ok((segments, trailing_slash))
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum RangeRequest {
    None,
    /// Inclusive byte offsets.
    Single(u64, u64),
    Unsatisfiable,
}

fn requested_range(headers: &HeaderMap, entry: &FileEntry) -> RangeRequest {
    let Some(range) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) else {
        return RangeRequest::None;
    };
    if let Some(if_range) = headers.get(header::IF_RANGE) {
        let Ok(if_range) = if_range.to_str() else {
            return RangeRequest::None;
        };
        let if_range = if_range.trim();
        let matches = if if_range.starts_with('"') {
            // If-Range needs a strong match, and only the uncompressed file is ranged.
            entry.etag.as_bytes() == if_range.as_bytes()
        } else if if_range.starts_with("W/") {
            false
        } else {
            httpdate::parse_http_date(if_range).is_ok_and(|t| unix_secs(t) == entry.modified)
        };
        if !matches {
            return RangeRequest::None;
        }
    }
    parse_range(range, entry.len)
}

/// Parses a `Range` header. Malformed headers and multi-range requests are ignored (the whole
/// file is sent), as RFC 9110 allows.
fn parse_range(range: &str, len: u64) -> RangeRequest {
    let Some((unit, spec)) = range.split_once('=') else {
        return RangeRequest::None;
    };
    if !unit.trim().eq_ignore_ascii_case("bytes") || spec.contains(',') {
        return RangeRequest::None;
    }
    let Some((first, last)) = spec.trim().split_once('-') else {
        return RangeRequest::None;
    };
    let (first, last) = (first.trim(), last.trim());
    let parse = |s: &str| -> Option<u64> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    };
    if first.is_empty() {
        let Some(suffix) = parse(last) else {
            return RangeRequest::None;
        };
        if suffix == 0 || len == 0 {
            return RangeRequest::Unsatisfiable;
        }
        let start = len.saturating_sub(suffix);
        return RangeRequest::Single(start, len - 1);
    }
    let Some(start) = parse(first) else {
        return RangeRequest::None;
    };
    let end = if last.is_empty() {
        None
    } else {
        match parse(last) {
            Some(end) if end >= start => Some(end),
            _ => return RangeRequest::None,
        }
    };
    if start >= len {
        return RangeRequest::Unsatisfiable;
    }
    let end = end.map_or(len - 1, |e| e.min(len - 1));
    RangeRequest::Single(start, end)
}

/// Picks a compressed copy the client accepts: Brotli first, then gzip.
fn choose_encoding<'a>(
    headers: &HeaderMap,
    entry: &'a FileEntry,
) -> Option<(&'static str, &'a Variant)> {
    if entry.br.is_none() && entry.gzip.is_none() {
        return None;
    }
    let mut accepted: Vec<(String, bool)> = Vec::new();
    for value in headers.get_all(header::ACCEPT_ENCODING) {
        let Ok(value) = value.to_str() else { continue };
        for item in value.split(',') {
            let mut parts = item.split(';');
            let coding = parts.next().unwrap_or("").trim().to_ascii_lowercase();
            if coding.is_empty() {
                continue;
            }
            let mut q_ok = true;
            for param in parts {
                if let Some((k, v)) = param.split_once('=')
                    && k.trim().eq_ignore_ascii_case("q")
                {
                    q_ok = v.trim().parse::<f32>().map(|q| q > 0.0).unwrap_or(false);
                }
            }
            accepted.push((coding, q_ok));
        }
    }
    let accepts = |coding: &str| -> bool {
        if let Some((_, ok)) = accepted.iter().find(|(c, _)| c == coding) {
            return *ok;
        }
        accepted
            .iter()
            .find(|(c, _)| c == "*")
            .is_some_and(|(_, ok)| *ok)
    };
    if let Some(v) = &entry.br
        && accepts("br")
    {
        return Some(("br", v));
    }
    if let Some(v) = &entry.gzip
        && (accepts("gzip") || accepts("x-gzip"))
    {
        return Some(("gzip", v));
    }
    None
}

/// `If-None-Match` (weak comparison) wins over `If-Modified-Since`, as RFC 9110 orders them.
fn not_modified(headers: &HeaderMap, etag: &HeaderValue, modified: u64) -> bool {
    let inm: Vec<&HeaderValue> = headers.get_all(header::IF_NONE_MATCH).iter().collect();
    if !inm.is_empty() {
        let ours = etag.to_str().unwrap_or("");
        let ours = ours.strip_prefix("W/").unwrap_or(ours);
        return inm
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|tag| {
                let tag = tag.trim();
                tag == "*" || tag.strip_prefix("W/").unwrap_or(tag) == ours
            });
    }
    headers
        .get(header::IF_MODIFIED_SINCE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| httpdate::parse_http_date(v).ok())
        .is_some_and(|since| modified <= unix_secs(since))
}

fn unix_secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

struct Walker<'a> {
    root: &'a Path,
    cache_dir: &'a Path,
    files: &'a mut HashMap<String, Arc<FileEntry>>,
    /// See [`StaticOptions::html_insert`].
    html_insert: Option<&'a [u8]>,
}

impl Walker<'_> {
    fn walk(&mut self, dir: &Path, prefix: &str, depth: usize) -> Result<(), SitesError> {
        if depth > MAX_DEPTH {
            tracing::warn!(dir = %dir.display(), "site directory nested too deep; skipped");
            return Ok(());
        }
        let entries = fs::read_dir(dir).map_err(|e| SitesError::io(dir, e))?;
        for dirent in entries {
            let dirent = dirent.map_err(|e| SitesError::io(dir, e))?;
            let Ok(name) = dirent.file_name().into_string() else {
                continue;
            };
            if name.starts_with('.') && !(depth == 0 && name == ".well-known") {
                continue;
            }
            if name.contains('\\') {
                continue;
            }
            let path = dirent.path();
            let file_type = dirent.file_type().map_err(|e| SitesError::io(&path, e))?;
            let path = if file_type.is_symlink() {
                // A symlink is served only when what it points at is inside the root.
                // Walked paths are real paths, so a cycle always points at an ancestor.
                match fs::canonicalize(&path) {
                    Ok(target) if target.starts_with(self.root) && !dir.starts_with(&target) => {
                        target
                    }
                    _ => continue,
                }
            } else {
                path
            };
            let meta = fs::metadata(&path).map_err(|e| SitesError::io(&path, e))?;
            let rel = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if meta.is_dir() {
                self.walk(&path, &rel, depth + 1)?;
            } else if meta.is_file() {
                let entry = self.index_file(&path, &name, &meta)?;
                self.files.insert(rel, Arc::new(entry));
            }
        }
        Ok(())
    }

    fn index_file(
        &self,
        path: &Path,
        name: &str,
        meta: &fs::Metadata,
    ) -> Result<FileEntry, SitesError> {
        let modified_time = meta.modified().unwrap_or(UNIX_EPOCH);
        let modified = unix_secs(modified_time);
        let (content_type, compressible) = mime::for_name(name);
        let html =
            content_type.starts_with("text/html") || content_type.starts_with("application/xhtml");
        let rewritten = match self.html_insert {
            Some(markup) if html && meta.len() <= INSERT_MAX => self.rewrite(path, markup)?,
            _ => None,
        };
        let (served, len, hash, rewritten) = match rewritten {
            Some((copy, len, hash)) => (copy, len, hash, true),
            None => {
                let hash = hash_file(path).map_err(|e| SitesError::io(path, e))?;
                (path.to_path_buf(), meta.len(), hash, false)
            }
        };
        let path = served.as_path();
        let (br, gzip) = if compressible && len > COMPRESS_MIN {
            (
                self.variant(path, &hash, len, Coding::Br)?,
                self.variant(path, &hash, len, Coding::Gzip)?,
            )
        } else {
            (None, None)
        };
        let tag = hash.get(..32).unwrap_or(&hash);
        Ok(FileEntry {
            path: path.to_path_buf(),
            len,
            modified,
            last_modified: header_value(&httpdate::fmt_http_date(
                UNIX_EPOCH + Duration::from_secs(modified),
            )),
            etag: header_value(&format!("\"{tag}\"")),
            content_type: HeaderValue::from_static(content_type),
            html,
            br,
            gzip,
            hash,
            rewritten,
        })
    }

    /// Writes a copy of the document at `path` with `markup` in it to the cache, named by the
    /// hash of the copy, and returns the copy's path, length and hash. `None` when the
    /// document has no closing tag to put the markup before.
    fn rewrite(
        &self,
        path: &Path,
        markup: &[u8],
    ) -> Result<Option<(PathBuf, u64, String)>, SitesError> {
        let original = fs::read(path).map_err(|e| SitesError::io(path, e))?;
        let Some(at) = insert_point(&original) else {
            return Ok(None);
        };
        let (before, after) = original.split_at(at);
        let mut document = Vec::with_capacity(original.len() + markup.len());
        document.extend_from_slice(before);
        document.extend_from_slice(markup);
        document.extend_from_slice(after);
        let hash = hex::encode(Sha256::digest(&document));
        let copy = self.cache_dir.join(format!("{hash}.html"));
        let present = fs::metadata(&copy)
            .ok()
            .is_some_and(|m| m.is_file() && m.len() == document.len() as u64);
        if !present {
            let tmp = self
                .cache_dir
                .join(format!("{hash}.html.tmp{}", std::process::id()));
            let written = fs::write(&tmp, &document).and_then(|()| fs::rename(&tmp, &copy));
            if let Err(e) = written {
                let _ = fs::remove_file(&tmp);
                return Err(SitesError::io(&copy, e));
            }
        }
        Ok(Some((copy, document.len() as u64, hash)))
    }

    /// Returns the cached compressed copy, writing it first when it is missing. Copies are named
    /// by content hash, so unchanged files are compressed once across revisions and restarts.
    fn variant(
        &self,
        path: &Path,
        hash: &str,
        len: u64,
        coding: Coding,
    ) -> Result<Option<Variant>, SitesError> {
        let ext = coding.ext();
        let cached = self.cache_dir.join(format!("{hash}.{ext}"));
        let existing = fs::metadata(&cached)
            .ok()
            .filter(|m| m.is_file() && m.len() > 0);
        let clen = match existing {
            Some(m) => m.len(),
            None => {
                let tmp = self
                    .cache_dir
                    .join(format!("{hash}.{ext}.tmp{}", std::process::id()));
                let result =
                    compress(path, &tmp, len, coding).and_then(|()| fs::rename(&tmp, &cached));
                if let Err(e) = result {
                    let _ = fs::remove_file(&tmp);
                    return Err(SitesError::io(&cached, e));
                }
                fs::metadata(&cached)
                    .map_err(|e| SitesError::io(&cached, e))?
                    .len()
            }
        };
        if clen >= len {
            return Ok(None);
        }
        let tag = hash.get(..32).unwrap_or(hash);
        Ok(Some(Variant {
            path: cached,
            len: clen,
            etag: header_value(&format!("\"{tag}-{ext}\"")),
        }))
    }
}

/// Where markup goes in an HTML document: just before its last `</body` (or, without one, its
/// last `</html`), whatever the case of the tag.
fn insert_point(document: &[u8]) -> Option<usize> {
    let last = |tag: &[u8]| {
        document
            .windows(tag.len())
            .rposition(|window| window.eq_ignore_ascii_case(tag))
    };
    last(b"</body").or_else(|| last(b"</html"))
}

#[derive(Clone, Copy)]
enum Coding {
    Br,
    Gzip,
}

impl Coding {
    fn ext(self) -> &'static str {
        match self {
            Coding::Br => "br",
            Coding::Gzip => "gz",
        }
    }
}

fn compress(src: &Path, dst: &Path, len: u64, coding: Coding) -> io::Result<()> {
    let mut input = io::BufReader::with_capacity(CHUNK, fs::File::open(src)?);
    let mut output = io::BufWriter::new(fs::File::create(dst)?);
    match coding {
        Coding::Br => {
            let params = brotli::enc::BrotliEncoderParams {
                quality: if len <= BROTLI_MAX_QUALITY_LIMIT {
                    11
                } else {
                    9
                },
                lgwin: 22,
                ..Default::default()
            };
            brotli::BrotliCompress(&mut input, &mut output, &params)?;
        }
        Coding::Gzip => {
            let mut encoder =
                flate2::write::GzEncoder::new(&mut output, flate2::Compression::best());
            io::copy(&mut input, &mut encoder)?;
            encoder.finish()?;
        }
    }
    output.flush()?;
    output.get_ref().sync_all()
}

fn hash_file(path: &Path) -> io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(buf.get(..n).unwrap_or_default());
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Deletes cached compressed copies whose content hash is not in `keep`.
pub(crate) fn prune_cache(cache_dir: &Path, keep: &HashSet<String>) {
    let Ok(entries) = fs::read_dir(cache_dir) else {
        return;
    };
    for dirent in entries.flatten() {
        let name = dirent.file_name();
        let name = name.to_string_lossy();
        let hash = name.split('.').next().unwrap_or("");
        if !keep.contains(hash) {
            let _ = fs::remove_file(dirent.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        assert_eq!(parse_range("bytes=0-9", 100), RangeRequest::Single(0, 9));
        assert_eq!(parse_range("bytes=90-", 100), RangeRequest::Single(90, 99));
        assert_eq!(parse_range("bytes=-10", 100), RangeRequest::Single(90, 99));
        assert_eq!(parse_range("bytes=-1000", 100), RangeRequest::Single(0, 99));
        assert_eq!(
            parse_range("bytes=50-1000", 100),
            RangeRequest::Single(50, 99)
        );
        assert_eq!(parse_range("bytes=100-", 100), RangeRequest::Unsatisfiable);
        assert_eq!(parse_range("bytes=-0", 100), RangeRequest::Unsatisfiable);
        assert_eq!(parse_range("bytes=0-0", 0), RangeRequest::Unsatisfiable);
        assert_eq!(parse_range("bytes=9-1", 100), RangeRequest::None);
        assert_eq!(parse_range("bytes=0-1,5-6", 100), RangeRequest::None);
        assert_eq!(parse_range("items=0-1", 100), RangeRequest::None);
        assert_eq!(parse_range("bytes=x-1", 100), RangeRequest::None);
        assert_eq!(
            parse_range("bytes=99999999999999999999999-", 100),
            RangeRequest::None
        );
    }

    #[test]
    fn paths() {
        let ok = |p: &str| parse_path(p).ok().map(|(s, t)| (s.join("/"), t));
        assert_eq!(ok("/"), Some((String::new(), true)));
        assert_eq!(ok("/a//b/./c/"), Some(("a/b/c".into(), true)));
        assert_eq!(ok("/a%20b"), Some(("a b".into(), false)));
        assert_eq!(ok("/%252e%252e"), Some(("%2e%2e".into(), false)));
        assert_eq!(ok("/.well-known/x"), Some((".well-known/x".into(), false)));
        assert!(matches!(parse_path("/a/../b"), Err(PathError::Bad)));
        assert!(matches!(parse_path("/a/%2e%2e/b"), Err(PathError::Bad)));
        assert!(matches!(parse_path("/a%00"), Err(PathError::Bad)));
        assert!(matches!(parse_path("/a%5cb"), Err(PathError::Bad)));
        assert!(matches!(parse_path("/%ff"), Err(PathError::Bad)));
        assert!(matches!(parse_path("/.git/config"), Err(PathError::Hidden)));
        assert!(matches!(parse_path("/a/.env"), Err(PathError::Hidden)));
        assert!(matches!(
            parse_path("/a/.well-known/x"),
            Err(PathError::Hidden)
        ));
    }
}
