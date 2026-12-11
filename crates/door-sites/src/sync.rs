//! Keeping a site directory in step with a branch of a public GitHub repository.
//!
//! # How a new commit is noticed
//!
//! Each check is one unauthenticated GET of the repository's smart-HTTP ref advertisement,
//! `https://github.com/{owner}/{repo}.git/info/refs?service=git-upload-pack` — the same request
//! `git ls-remote` makes first, without needing a `git` binary on the machine. It names the
//! commit at the tip of every branch (a few hundred bytes for these repositories), is served by
//! GitHub's git frontend rather than the REST API, and so does not count against the
//! 60-requests-per-hour unauthenticated API limit: 65 back-to-back checks of one repository all
//! answered 200 (checked by hand in December 2026), where the API would have refused after 60.
//! When the commit differs from the one being served, the tarball for exactly that commit is
//! fetched from `https://codeload.github.com/{owner}/{repo}/tar.gz/{commit}`, and the commit id
//! names the revision directory.
//!
//! If the ref advertisement cannot be fetched or read, the check falls back to a conditional
//! GET of the branch tarball (`.../tar.gz/refs/heads/{branch}`) with the `ETag` from the last
//! download: codeload answers 304 with no body while the branch is unchanged, and the commit id
//! is then taken from the pax header `git archive` writes into every tarball.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http::header::{self, HeaderValue};
use http::{Request, Response, StatusCode};
use tokio::io::AsyncWriteExt;

use crate::site::{StaticSite, prune_cache};
use crate::unpack::{self, LIMITS};
use crate::{Body, SitesError, StaticOptions, full_body};

/// Ref advertisements of repositories with very many tags are larger; ours are tiny.
const MAX_ADVERTISEMENT: usize = 4 << 20;
const CURRENT_FILE: &str = "current";
const CACHE_DIR: &str = "compressed";
const PARTIAL_PREFIX: &str = ".partial-";
const DOWNLOAD_PREFIX: &str = ".download-";

/// Where a site's files come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// `owner/name`.
    pub repo: String,
    /// The branch to follow.
    pub git_ref: String,
    /// The directory within the repository that holds the site: `""` for the repository root,
    /// or for example `"docs"`.
    pub subdir: String,
}

#[derive(Debug, Clone)]
pub(crate) struct Endpoints {
    pub git: String,
    pub codeload: String,
}

impl Endpoints {
    fn github() -> Endpoints {
        Endpoints {
            git: "https://github.com".into(),
            codeload: "https://codeload.github.com".into(),
        }
    }
}

struct Live {
    revision: String,
    site: Arc<StaticSite>,
}

#[derive(Default)]
struct SyncState {
    /// `ETag` of the last branch tarball, for the fallback check.
    tarball_etag: Option<String>,
}

/// A [`StaticSite`] that follows a GitHub branch. The live site is swapped atomically when a
/// new revision is installed; responses already streaming keep reading the files they opened.
pub struct SyncedSite {
    name: String,
    source: Source,
    subdir: Vec<String>,
    site_dir: PathBuf,
    options: StaticOptions,
    endpoints: Endpoints,
    client: reqwest::Client,
    live: RwLock<Option<Arc<Live>>>,
    sync: tokio::sync::Mutex<SyncState>,
}

impl std::fmt::Debug for SyncedSite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncedSite")
            .field("name", &self.name)
            .field("source", &self.source)
            .field("revision", &self.revision())
            .finish()
    }
}

impl SyncedSite {
    /// Uses the newest revision already on disk at once (if any), then keeps checking for a
    /// newer one: immediately, and then every `poll` (at least one second). Revisions live in
    /// `data_dir/sites/{name}/{revision}/`. The background task ends when the last `Arc` is
    /// dropped.
    pub async fn start(
        name: &str,
        source: Source,
        data_dir: &Path,
        options: StaticOptions,
        poll: Duration,
    ) -> Result<Arc<SyncedSite>, SitesError> {
        SyncedSite::start_with(
            name,
            source,
            data_dir,
            options,
            Some(poll),
            Endpoints::github(),
        )
        .await
    }

    pub(crate) async fn start_with(
        name: &str,
        source: Source,
        data_dir: &Path,
        options: StaticOptions,
        poll: Option<Duration>,
        endpoints: Endpoints,
    ) -> Result<Arc<SyncedSite>, SitesError> {
        if !valid_name(name) {
            return Err(SitesError::InvalidOption(format!(
                "invalid site name {name:?}"
            )));
        }
        let subdir = validate_source(&source)?;
        let site_dir = data_dir.join("sites").join(name);
        fs::create_dir_all(&site_dir).map_err(|e| SitesError::io(&site_dir, e))?;
        let client = reqwest::Client::builder()
            .user_agent(concat!("door-sites/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(15))
            .read_timeout(Duration::from_secs(60))
            .build()?;

        let live = {
            let (dir, options) = (site_dir.clone(), options.clone());
            match tokio::task::spawn_blocking(move || load_current(&dir, options)).await {
                Ok(Ok(live)) => live,
                Ok(Err(e)) => {
                    tracing::warn!(site = name, error = %e, "cannot open the revision on disk");
                    None
                }
                Err(e) => return Err(SitesError::Task(e.to_string())),
            }
        };
        if let Some(live) = &live {
            tracing::info!(site = name, revision = %live.revision, "serving revision from disk");
        }
        let site = Arc::new(SyncedSite {
            name: name.to_string(),
            source,
            subdir,
            site_dir,
            options,
            endpoints,
            client,
            live: RwLock::new(live.map(Arc::new)),
            sync: tokio::sync::Mutex::new(SyncState::default()),
        });
        if let Some(poll) = poll {
            spawn_poller(&site, poll.max(Duration::from_secs(1)));
        }
        Ok(site)
    }

    /// Answers with the live revision, or 503 with `Retry-After` until the first is ready.
    pub async fn respond<B>(&self, req: &Request<B>) -> Response<Body> {
        let live = self.live.read().unwrap_or_else(|e| e.into_inner()).clone();
        match live {
            Some(live) => live.site.respond(req).await,
            None => {
                let text = "503 Service Unavailable: this site is being fetched\n";
                let mut resp = Response::new(full_body(text));
                *resp.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                let h = resp.headers_mut();
                h.insert(header::RETRY_AFTER, HeaderValue::from_static("10"));
                h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                h.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/plain; charset=utf-8"),
                );
                h.insert(header::CONTENT_LENGTH, HeaderValue::from(text.len()));
                resp
            }
        }
    }

    /// The revision being served: a commit id.
    pub fn revision(&self) -> Option<String> {
        self.live
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|l| l.revision.clone())
    }

    /// Checks GitHub once and installs a newer revision if there is one. Returns true when a
    /// new revision was installed. On failure the current revision keeps serving.
    pub async fn sync_now(&self) -> Result<bool, SitesError> {
        let mut state = self.sync.lock().await;
        let current = self.revision();
        let (expected, archive, etag) = match self.remote_commit().await {
            Ok(commit) => {
                if current.as_deref() == Some(commit.as_str()) {
                    return Ok(false);
                }
                let url = format!(
                    "{}/{}/tar.gz/{commit}",
                    self.endpoints.codeload, self.source.repo
                );
                match self.download(&url, None).await? {
                    Some((archive, _)) => (Some(commit), archive, None),
                    None => return Err(SitesError::Remote(format!("{url}: unexpected 304"))),
                }
            }
            Err(SitesError::Remote(why)) if why.starts_with("branch ") => {
                return Err(SitesError::Remote(why));
            }
            Err(e) => {
                tracing::warn!(site = %self.name, error = %e, "ref check failed; trying the branch tarball");
                let url = format!(
                    "{}/{}/tar.gz/refs/heads/{}",
                    self.endpoints.codeload, self.source.repo, self.source.git_ref
                );
                match self.download(&url, state.tarball_etag.clone()).await? {
                    Some((archive, etag)) => (None, archive, etag),
                    None => return Ok(false),
                }
            }
        };
        let installed = self
            .install(expected, &archive, etag.as_deref(), current.as_deref())
            .await;
        let _ = tokio::fs::remove_file(&archive).await;
        let installed = installed?;
        if etag.is_some() {
            state.tarball_etag = etag;
        }
        Ok(installed)
    }

    /// The commit at the tip of the branch, from the smart-HTTP ref advertisement.
    async fn remote_commit(&self) -> Result<String, SitesError> {
        let url = format!(
            "{}/{}.git/info/refs?service=git-upload-pack",
            self.endpoints.git, self.source.repo
        );
        let mut resp = self
            .client
            .get(&url)
            .timeout(Duration::from_secs(30))
            .send()
            .await?;
        if resp.status() != reqwest::StatusCode::OK {
            return Err(SitesError::Remote(format!(
                "{url}: status {}",
                resp.status()
            )));
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            if body.len().saturating_add(chunk.len()) > MAX_ADVERTISEMENT {
                return Err(SitesError::Remote(format!(
                    "{url}: advertisement too large"
                )));
            }
            body.extend_from_slice(&chunk);
        }
        let wanted = format!("refs/heads/{}", self.source.git_ref);
        match parse_advertisement(&body, &wanted)? {
            Some(commit) => Ok(commit),
            None => Err(SitesError::Remote(format!(
                "branch {} not found in {}",
                self.source.git_ref, self.source.repo
            ))),
        }
    }

    /// Streams a tarball to a file in the site directory. `None` means 304 Not Modified.
    async fn download(
        &self,
        url: &str,
        etag: Option<String>,
    ) -> Result<Option<(PathBuf, Option<String>)>, SitesError> {
        let mut req = self.client.get(url);
        if let Some(etag) = &etag {
            req = req.header(header::IF_NONE_MATCH, etag);
        }
        let mut resp = req.send().await?;
        if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(SitesError::Remote(format!(
                "{url}: status {}",
                resp.status()
            )));
        }
        let new_etag = resp
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let path = self.site_dir.join(format!("{DOWNLOAD_PREFIX}{}", unique()));
        let result = async {
            let mut file = tokio::fs::File::create(&path)
                .await
                .map_err(|e| SitesError::io(&path, e))?;
            let mut total: u64 = 0;
            while let Some(chunk) = resp.chunk().await? {
                total = total.saturating_add(chunk.len() as u64);
                if total > LIMITS.max_bytes {
                    return Err(SitesError::Archive(format!(
                        "{url}: download larger than {} bytes",
                        LIMITS.max_bytes
                    )));
                }
                file.write_all(&chunk)
                    .await
                    .map_err(|e| SitesError::io(&path, e))?;
            }
            file.flush().await.map_err(|e| SitesError::io(&path, e))?;
            Ok(())
        }
        .await;
        if let Err(e) = result {
            let _ = tokio::fs::remove_file(&path).await;
            return Err(e);
        }
        Ok(Some((path, new_etag)))
    }

    /// Unpacks, indexes and compresses a revision, then makes it live and prunes old ones.
    async fn install(
        &self,
        expected: Option<String>,
        archive: &Path,
        etag: Option<&str>,
        current: Option<&str>,
    ) -> Result<bool, SitesError> {
        let partial = self.site_dir.join(format!("{PARTIAL_PREFIX}{}", unique()));
        let unpacked = {
            let (archive, subdir, partial) =
                (archive.to_path_buf(), self.subdir.clone(), partial.clone());
            tokio::task::spawn_blocking(move || unpack::unpack(&archive, &subdir, &partial, LIMITS))
                .await
                .map_err(|e| SitesError::Task(e.to_string()))
        };
        let unpacked = match unpacked {
            Ok(Ok(u)) => u,
            Ok(Err(e)) | Err(e) => {
                let _ = tokio::fs::remove_dir_all(&partial).await;
                return Err(e);
            }
        };
        let revision = expected
            .or(unpacked.commit.filter(|c| is_commit(c)))
            .or_else(|| etag.map(etag_revision))
            .filter(|r| valid_revision(r));
        let Some(revision) = revision else {
            let _ = tokio::fs::remove_dir_all(&partial).await;
            return Err(SitesError::Archive(
                "cannot tell which commit the tarball holds".into(),
            ));
        };
        if current == Some(revision.as_str()) {
            let _ = tokio::fs::remove_dir_all(&partial).await;
            return Ok(false);
        }

        let final_dir = self.site_dir.join(&revision);
        let (site_dir, options) = (self.site_dir.clone(), self.options.clone());
        let opened = tokio::task::spawn_blocking({
            let (partial, final_dir) = (partial.clone(), final_dir.clone());
            move || -> Result<StaticSite, SitesError> {
                if final_dir.exists() {
                    fs::remove_dir_all(&final_dir).map_err(|e| SitesError::io(&final_dir, e))?;
                }
                fs::rename(&partial, &final_dir).map_err(|e| SitesError::io(&final_dir, e))?;
                StaticSite::open_with_cache(&final_dir, &site_dir.join(CACHE_DIR), options)
            }
        })
        .await
        .map_err(|e| SitesError::Task(e.to_string()));
        let site = match opened {
            Ok(Ok(site)) => Arc::new(site),
            Ok(Err(e)) | Err(e) => {
                let _ = tokio::fs::remove_dir_all(&partial).await;
                return Err(e);
            }
        };

        let new = Arc::new(Live {
            revision: revision.clone(),
            site,
        });
        let old = self
            .live
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .replace(new.clone());
        tracing::info!(
            site = %self.name,
            revision = %revision,
            files = unpacked.files,
            bytes = unpacked.bytes,
            "installed new revision"
        );

        let site_dir = self.site_dir.clone();
        let cleanup = tokio::task::spawn_blocking(move || {
            write_current(&site_dir, &new.revision)?;
            let mut keep_revisions = HashSet::from([new.revision.clone()]);
            let mut keep_hashes: HashSet<String> =
                new.site.cached_hashes().map(str::to_string).collect();
            if let Some(old) = &old {
                keep_revisions.insert(old.revision.clone());
                keep_hashes.extend(old.site.cached_hashes().map(str::to_string));
            }
            prune_revisions(&site_dir, &keep_revisions);
            prune_cache(&site_dir.join(CACHE_DIR), &keep_hashes);
            Ok::<(), SitesError>(())
        })
        .await;
        match cleanup {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::warn!(site = %self.name, error = %e, "cleanup after install failed")
            }
            Err(e) => tracing::warn!(site = %self.name, error = %e, "cleanup after install failed"),
        }
        Ok(true)
    }
}

fn spawn_poller(site: &Arc<SyncedSite>, poll: Duration) {
    let weak = Arc::downgrade(site);
    tokio::spawn(async move {
        loop {
            let Some(site) = weak.upgrade() else { return };
            if let Err(e) = site.sync_now().await {
                tracing::warn!(site = %site.name, error = %e, "sync failed; the current revision keeps serving");
            }
            drop(site);
            tokio::time::sleep(poll).await;
        }
    });
}

fn load_current(site_dir: &Path, options: StaticOptions) -> Result<Option<Live>, SitesError> {
    let pointer = site_dir.join(CURRENT_FILE);
    let revision = match fs::read_to_string(&pointer) {
        Ok(s) => s.trim().to_string(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(SitesError::io(&pointer, e)),
    };
    if !valid_revision(&revision) || !site_dir.join(&revision).is_dir() {
        return Ok(None);
    }
    let site =
        StaticSite::open_with_cache(site_dir.join(&revision), &site_dir.join(CACHE_DIR), options)?;
    Ok(Some(Live {
        revision,
        site: Arc::new(site),
    }))
}

fn write_current(site_dir: &Path, revision: &str) -> Result<(), SitesError> {
    let tmp = site_dir.join(format!("{CURRENT_FILE}.tmp"));
    let pointer = site_dir.join(CURRENT_FILE);
    fs::write(&tmp, format!("{revision}\n")).map_err(|e| SitesError::io(&tmp, e))?;
    fs::rename(&tmp, &pointer).map_err(|e| SitesError::io(&pointer, e))
}

/// Deletes revision directories other than `keep`, and leftovers of interrupted syncs.
fn prune_revisions(site_dir: &Path, keep: &HashSet<String>) {
    let Ok(entries) = fs::read_dir(site_dir) else {
        return;
    };
    for dirent in entries.flatten() {
        let Ok(name) = dirent.file_name().into_string() else {
            continue;
        };
        let leftover = name.starts_with(PARTIAL_PREFIX) || name.starts_with(DOWNLOAD_PREFIX);
        if !(leftover || valid_revision(&name))
            || keep.contains(&name)
            || name == CACHE_DIR
            || name == CURRENT_FILE
        {
            continue;
        }
        let path = dirent.path();
        let result = if path.is_dir() {
            fs::remove_dir_all(&path)
        } else {
            fs::remove_file(&path)
        };
        if let Err(e) = result {
            tracing::warn!(path = %path.display(), error = %e, "cannot delete old revision");
        }
    }
}

/// Finds `wanted` in a git smart-HTTP ref advertisement: pkt-lines of `<id> <ref>`, the first
/// carrying capabilities after a NUL. `Ok(None)` when the ref is not there.
fn parse_advertisement(body: &[u8], wanted: &str) -> Result<Option<String>, SitesError> {
    let bad = |why: &str| SitesError::Remote(format!("unreadable ref advertisement: {why}"));
    let mut pos = 0usize;
    while pos < body.len() {
        let len_hex = body
            .get(pos..pos + 4)
            .ok_or_else(|| bad("truncated length"))?;
        let len_hex = std::str::from_utf8(len_hex).map_err(|_| bad("length is not hex"))?;
        let len = usize::from_str_radix(len_hex, 16).map_err(|_| bad("length is not hex"))?;
        if len == 0 {
            pos += 4;
            continue;
        }
        if len < 4 {
            return Err(bad("short line"));
        }
        let line = body
            .get(pos + 4..pos + len)
            .ok_or_else(|| bad("truncated line"))?;
        pos += len;
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        let line = line.split(|b| *b == 0).next().unwrap_or_default();
        let Ok(line) = std::str::from_utf8(line) else {
            continue;
        };
        if let Some((id, name)) = line.split_once(' ')
            && name == wanted
        {
            if !is_commit(id) {
                return Err(bad("commit id is not hex"));
            }
            return Ok(Some(id.to_ascii_lowercase()));
        }
    }
    if pos == 0 {
        return Err(bad("empty"));
    }
    Ok(None)
}

fn is_commit(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn etag_revision(etag: &str) -> String {
    let tag: String = etag
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(40)
        .collect();
    format!("etag-{tag}")
}

fn valid_revision(s: &str) -> bool {
    (1..=80).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && s != CACHE_DIR
        && s != CURRENT_FILE
}

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && !s.starts_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Checks the source and returns the subdirectory's components.
fn validate_source(source: &Source) -> Result<Vec<String>, SitesError> {
    let invalid = |why: &str| SitesError::InvalidSource(format!("{source:?}: {why}"));
    let repo_part = |s: &str| {
        !s.is_empty()
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    };
    match source.repo.split_once('/') {
        Some((owner, name)) if repo_part(owner) && repo_part(name) => {}
        _ => return Err(invalid("repo must be owner/name")),
    }
    let r = &source.git_ref;
    if r.is_empty()
        || r.starts_with('/')
        || r.ends_with('/')
        || r.contains("..")
        || r.contains("//")
        || !r
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'/'))
    {
        return Err(invalid("unusable branch name"));
    }
    let mut parts = Vec::new();
    for part in source
        .subdir
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
    {
        if part == ".." || part.contains('\\') || part.contains('\0') {
            return Err(invalid("subdir must stay inside the repository"));
        }
        parts.push(part.to_string());
    }
    Ok(parts)
}

fn unique() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("{}-{nanos}", std::process::id())
}

#[cfg(test)]
mod tests;
