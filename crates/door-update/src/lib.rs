//! A machine replacing its own binary with the latest GitHub release.
//!
//! Layout under [`UpdateOptions::install_dir`]:
//!
//! ```text
//! releases/<tag>/door     one directory per installed release, newest three kept
//! current -> releases/<tag>
//! ```
//!
//! [`check_and_install`] never restarts anything. It returns [`Outcome::Installed`] and the caller
//! (the `door self-update` command under systemd) exits with [`EXIT_INSTALLED`] so the unit
//! restarts the server.

#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Process exit code for "installed a new build; restart the service".
pub const EXIT_INSTALLED: i32 = 10;
/// Process exit code for "nothing to do" (up to date, or waiting on the canary).
pub const EXIT_NOTHING_TO_DO: i32 = 0;
/// Process exit code for a failed run. The current build is left untouched.
pub const EXIT_FAILED: i32 = 1;

pub const DEFAULT_GITHUB_API: &str = "https://api.github.com";
pub const DEFAULT_ASSET: &str = "door-x86_64-unknown-linux-gnu";
pub const DEFAULT_INSTALL_DIR: &str = "/opt/door";
pub const DEFAULT_STATE_DIR: &str = "/var/lib/door-update";
pub const DEFAULT_HEALTHY_FOR: Duration = Duration::from_secs(10 * 60);
pub const CHECKSUMS_ASSET: &str = "SHA256SUMS";
/// Releases kept under `releases/`, the new one included.
pub const KEEP_RELEASES: usize = 3;

const STATE_FILE: &str = "update-state.json";
const MAX_API_BYTES: usize = 4 << 20;
const MAX_SUMS_BYTES: usize = 64 << 10;
const MAX_BINARY_BYTES: usize = 512 << 20;
const MAX_HEALTH_BYTES: usize = 64 << 10;
const VERSION_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub struct UpdateOptions {
    /// `owner/name` on GitHub, e.g. `derekbreden/door`.
    pub repo: String,
    /// Name of the release asset holding the binary.
    pub asset: String,
    /// Holds `releases/<tag>/door` and the `current` symlink.
    pub install_dir: PathBuf,
    /// Build id of the running binary: the release tag it came from.
    pub current_build: String,
    /// Remembers the last ETag, the release it described, and canary observations.
    pub state_dir: PathBuf,
    /// `None` on the first machine; set on machines that follow a canary.
    pub wait_for: Option<Canary>,
    /// Base URL of the GitHub REST API; overridable in tests.
    pub github_api: String,
}

impl UpdateOptions {
    /// Options with the production defaults for everything but the repository and build.
    pub fn new(repo: impl Into<String>, current_build: impl Into<String>) -> Self {
        Self {
            repo: repo.into(),
            asset: DEFAULT_ASSET.to_owned(),
            install_dir: PathBuf::from(DEFAULT_INSTALL_DIR),
            current_build: current_build.into(),
            state_dir: PathBuf::from(DEFAULT_STATE_DIR),
            wait_for: None,
            github_api: DEFAULT_GITHUB_API.to_owned(),
        }
    }
}

/// A machine whose health decides when this one may follow.
#[derive(Debug, Clone)]
pub struct Canary {
    /// Returns JSON containing `"build": "<tag>"` and `"healthy": true`.
    pub health_url: String,
    /// How long the canary must report the new build healthy, on every check, before following.
    pub healthy_for: Duration,
}

impl Canary {
    pub fn new(health_url: impl Into<String>) -> Self {
        Self {
            health_url: health_url.into(),
            healthy_for: DEFAULT_HEALTHY_FOR,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    UpToDate,
    /// Not installing yet; the text says why.
    Waiting(String),
    Installed {
        from: String,
        to: String,
    },
}

impl Outcome {
    /// The process exit code `door self-update` should use for this outcome.
    pub fn exit_code(&self) -> i32 {
        match self {
            Outcome::Installed { .. } => EXIT_INSTALLED,
            Outcome::UpToDate | Outcome::Waiting(_) => EXIT_NOTHING_TO_DO,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    #[error("HTTP request to {url} failed: {source}")]
    Http {
        url: String,
        #[source]
        source: reqwest::Error,
    },
    #[error("{url} answered {status}")]
    Status { url: String, status: u16 },
    #[error("{url} sent more than {limit} bytes")]
    TooLarge { url: String, limit: usize },
    #[error("could not parse the release from {url}: {source}")]
    ReleaseJson {
        url: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("release tag {0:?} is not a safe directory name")]
    BadTag(String),
    #[error("release {tag} has no asset named {asset}")]
    MissingAsset { tag: String, asset: String },
    #[error("SHA256SUMS of release {tag} lists no checksum for {asset}")]
    MissingChecksum { tag: String, asset: String },
    #[error("checksum mismatch for {asset}: SHA256SUMS says {expected}, download is {actual}")]
    ChecksumMismatch {
        asset: String,
        expected: String,
        actual: String,
    },
    #[error("{binary} --version did not report {tag}: {detail}")]
    VersionCheck {
        binary: PathBuf,
        tag: String,
        detail: String,
    },
    #[error("{op} {path}: {source}")]
    Io {
        op: &'static str,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

fn io_err(op: &'static str, path: &Path) -> impl FnOnce(std::io::Error) -> UpdateError + use<> {
    let path = path.to_owned();
    move |source| UpdateError::Io { op, path, source }
}

/// Checks for a newer release and installs it when allowed. See the crate documentation.
pub async fn check_and_install(options: &UpdateOptions) -> Result<Outcome, UpdateError> {
    check_and_install_at(options, SystemTime::now()).await
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
struct State {
    etag: Option<String>,
    release: Option<KnownRelease>,
    canary: Option<CanaryState>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct KnownRelease {
    tag: String,
    /// Unix seconds when this machine first saw the tag as the latest release.
    first_seen: u64,
    binary_url: Option<String>,
    sums_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct CanaryState {
    tag: String,
    /// Unix seconds of the first check in the current unbroken run of healthy checks.
    healthy_since: u64,
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
}

#[derive(Debug, Deserialize)]
struct Health {
    build: Option<String>,
    healthy: Option<bool>,
}

fn unix(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

async fn check_and_install_at(
    options: &UpdateOptions,
    now: SystemTime,
) -> Result<Outcome, UpdateError> {
    let client = reqwest::Client::builder()
        .user_agent(concat!(
            "door-update/",
            env!("CARGO_PKG_VERSION"),
            " (+https://github.com/derekbreden/door)"
        ))
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(300))
        .build()
        .map_err(|source| UpdateError::Http {
            url: String::new(),
            source,
        })?;

    let state_path = options.state_dir.join(STATE_FILE);
    let mut state = load_state(&state_path);

    let Some(release) = latest_release(&client, options, &mut state, now).await? else {
        return Ok(Outcome::Waiting("no release has been published".to_owned()));
    };
    save_state(&state_path, &state)?;

    if release.tag == options.current_build {
        return Ok(Outcome::UpToDate);
    }

    if let Some(canary) = &options.wait_for {
        let verdict = canary_verdict(&client, canary, &release.tag, &mut state, now).await;
        save_state(&state_path, &state)?;
        if let Some(reason) = verdict {
            return Ok(Outcome::Waiting(reason));
        }
    }

    install(&client, options, &release).await?;
    state.canary = None;
    save_state(&state_path, &state)?;
    Ok(Outcome::Installed {
        from: options.current_build.clone(),
        to: release.tag,
    })
}

/// One conditional request to the GitHub API. `None` when the repository has no release yet.
async fn latest_release(
    client: &reqwest::Client,
    options: &UpdateOptions,
    state: &mut State,
    now: SystemTime,
) -> Result<Option<KnownRelease>, UpdateError> {
    let url = format!(
        "{}/repos/{}/releases/latest",
        options.github_api.trim_end_matches('/'),
        options.repo
    );
    let mut request = client
        .get(&url)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28");
    // An ETag is only worth sending while the release it described is remembered too.
    if let (Some(etag), Some(_)) = (&state.etag, &state.release) {
        request = request.header(reqwest::header::IF_NONE_MATCH, etag);
    }
    let mut response = request.send().await.map_err(|source| UpdateError::Http {
        url: url.clone(),
        source,
    })?;
    let status = response.status();
    if status == reqwest::StatusCode::NOT_MODIFIED {
        return Ok(state.release.clone());
    }
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !status.is_success() {
        return Err(UpdateError::Status {
            url,
            status: status.as_u16(),
        });
    }
    let etag = response
        .headers()
        .get(reqwest::header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = read_limited(&mut response, &url, MAX_API_BYTES).await?;
    let parsed: GithubRelease =
        serde_json::from_slice(&body).map_err(|source| UpdateError::ReleaseJson {
            url: url.clone(),
            source,
        })?;
    check_tag(&parsed.tag_name)?;
    let find = |name: &str| {
        parsed
            .assets
            .iter()
            .find(|a| a.name == name)
            .map(|a| a.browser_download_url.clone())
    };
    let first_seen = match &state.release {
        Some(known) if known.tag == parsed.tag_name => known.first_seen,
        _ => unix(now),
    };
    let release = KnownRelease {
        tag: parsed.tag_name.clone(),
        first_seen,
        binary_url: find(&options.asset),
        sums_url: find(CHECKSUMS_ASSET),
    };
    state.etag = etag;
    state.release = Some(release.clone());
    Ok(Some(release))
}

/// `None` when the canary has reported `tag` healthy on every check for long enough; otherwise
/// the reason to keep waiting. Any check that is not healthy on `tag` restarts the clock.
async fn canary_verdict(
    client: &reqwest::Client,
    canary: &Canary,
    tag: &str,
    state: &mut State,
    now: SystemTime,
) -> Option<String> {
    let observed = match fetch_health(client, &canary.health_url).await {
        Ok(health) => health,
        Err(error) => {
            state.canary = None;
            return Some(format!("canary health check failed: {error}"));
        }
    };
    match (observed.build.as_deref(), observed.healthy) {
        (Some(build), Some(true)) if build == tag => {}
        (build, healthy) => {
            state.canary = None;
            return Some(format!(
                "canary reports build {} healthy={}, waiting for {tag} healthy",
                build.unwrap_or("(none)"),
                healthy.map_or("(none)".to_owned(), |h| h.to_string()),
            ));
        }
    }
    let now_s = unix(now);
    let since = match &state.canary {
        Some(c) if c.tag == tag && c.healthy_since <= now_s => c.healthy_since,
        _ => {
            state.canary = Some(CanaryState {
                tag: tag.to_owned(),
                healthy_since: now_s,
            });
            now_s
        }
    };
    let healthy = Duration::from_secs(now_s.saturating_sub(since));
    if healthy >= canary.healthy_for {
        None
    } else {
        Some(format!(
            "canary healthy on {tag} for {}s of the required {}s",
            healthy.as_secs(),
            canary.healthy_for.as_secs()
        ))
    }
}

async fn fetch_health(client: &reqwest::Client, url: &str) -> Result<Health, UpdateError> {
    let mut response = client
        .get(url)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|source| UpdateError::Http {
            url: url.to_owned(),
            source,
        })?;
    if !response.status().is_success() {
        return Err(UpdateError::Status {
            url: url.to_owned(),
            status: response.status().as_u16(),
        });
    }
    let body = read_limited(&mut response, url, MAX_HEALTH_BYTES).await?;
    serde_json::from_slice(&body).map_err(|source| UpdateError::ReleaseJson {
        url: url.to_owned(),
        source,
    })
}

async fn read_limited(
    response: &mut reqwest::Response,
    url: &str,
    limit: usize,
) -> Result<Vec<u8>, UpdateError> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|source| UpdateError::Http {
        url: url.to_owned(),
        source,
    })? {
        if body.len().saturating_add(chunk.len()) > limit {
            return Err(UpdateError::TooLarge {
                url: url.to_owned(),
                limit,
            });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

async fn download(
    client: &reqwest::Client,
    url: &str,
    limit: usize,
) -> Result<Vec<u8>, UpdateError> {
    let mut response = client
        .get(url)
        .send()
        .await
        .map_err(|source| UpdateError::Http {
            url: url.to_owned(),
            source,
        })?;
    if !response.status().is_success() {
        return Err(UpdateError::Status {
            url: url.to_owned(),
            status: response.status().as_u16(),
        });
    }
    read_limited(&mut response, url, limit).await
}

/// The tag becomes a directory name, so it must not be able to name anything else.
fn check_tag(tag: &str) -> Result<(), UpdateError> {
    let ok = !tag.is_empty()
        && tag.len() <= 128
        && !tag.starts_with('.')
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(UpdateError::BadTag(tag.to_owned()))
    }
}

/// Finds `asset` in `sha256sum` output (`<hex>  <name>` or `<hex> *<name>`).
fn expected_checksum(sums: &str, asset: &str) -> Option<String> {
    sums.lines().find_map(|line| {
        let (hash, name) = line.trim().split_once(char::is_whitespace)?;
        let name = name.trim_start();
        let name = name.strip_prefix('*').unwrap_or(name);
        (name == asset && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| hash.to_ascii_lowercase())
    })
}

async fn install(
    client: &reqwest::Client,
    options: &UpdateOptions,
    release: &KnownRelease,
) -> Result<(), UpdateError> {
    let tag = &release.tag;
    check_tag(tag)?;
    let missing = |asset: &str| UpdateError::MissingAsset {
        tag: tag.clone(),
        asset: asset.to_owned(),
    };
    let binary_url = release
        .binary_url
        .as_deref()
        .ok_or_else(|| missing(&options.asset))?;
    let sums_url = release
        .sums_url
        .as_deref()
        .ok_or_else(|| missing(CHECKSUMS_ASSET))?;

    let sums = download(client, sums_url, MAX_SUMS_BYTES).await?;
    let expected =
        expected_checksum(&String::from_utf8_lossy(&sums), &options.asset).ok_or_else(|| {
            UpdateError::MissingChecksum {
                tag: tag.clone(),
                asset: options.asset.clone(),
            }
        })?;
    let binary = download(client, binary_url, MAX_BINARY_BYTES).await?;
    let actual = hex::encode(Sha256::digest(&binary));
    if actual != expected {
        return Err(UpdateError::ChecksumMismatch {
            asset: options.asset.clone(),
            expected,
            actual,
        });
    }

    let releases = options.install_dir.join("releases");
    fs::create_dir_all(&releases).map_err(io_err("create", &releases))?;
    let staging = releases.join(format!(".staging-{tag}-{}", std::process::id()));
    remove_dir_if_present(&staging)?;
    fs::create_dir(&staging).map_err(io_err("create", &staging))?;
    let staged_binary = staging.join("door");
    write_executable(&staged_binary, &binary)?;
    if let Err(error) = verify_version(&staged_binary, tag).await {
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }

    let target = releases.join(tag);
    if target.exists() {
        // A leftover from an earlier attempt. Moved aside rather than deleted first so the name
        // never points at a half-removed directory.
        let aside = releases.join(format!(".old-{tag}-{}", std::process::id()));
        remove_dir_if_present(&aside)?;
        fs::rename(&target, &aside).map_err(io_err("rename", &target))?;
        fs::rename(&staging, &target).map_err(io_err("rename", &staging))?;
        remove_dir_if_present(&aside)?;
    } else {
        fs::rename(&staging, &target).map_err(io_err("rename", &staging))?;
    }
    sync_dir(&releases)?;

    let previous = fs::read_link(options.install_dir.join("current")).ok();
    flip_current(&options.install_dir, tag)?;
    prune(&releases, tag, previous.as_deref())?;
    Ok(())
}

fn write_executable(path: &Path, bytes: &[u8]) -> Result<(), UpdateError> {
    let mut file = fs::File::create(path).map_err(io_err("create", path))?;
    file.write_all(bytes).map_err(io_err("write", path))?;
    file.set_permissions(fs::Permissions::from_mode(0o755))
        .map_err(io_err("chmod", path))?;
    file.sync_all().map_err(io_err("sync", path))?;
    Ok(())
}

async fn verify_version(binary: &Path, tag: &str) -> Result<(), UpdateError> {
    let fail = |detail: String| UpdateError::VersionCheck {
        binary: binary.to_owned(),
        tag: tag.to_owned(),
        detail,
    };
    // Linux refuses to run a file that any process still holds open for writing. This
    // function's caller has closed its handle, but a process forked at the wrong moment
    // elsewhere in the program inherits one until it execs, so that refusal is retried.
    const TEXT_FILE_BUSY: i32 = 26;
    let mut attempts = 0;
    let output = loop {
        let child = tokio::process::Command::new(binary)
            .arg("--version")
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output();
        match tokio::time::timeout(VERSION_TIMEOUT, child).await {
            Err(_) => {
                return Err(fail(format!(
                    "no answer within {}s",
                    VERSION_TIMEOUT.as_secs()
                )));
            }
            Ok(Err(error)) if error.raw_os_error() == Some(TEXT_FILE_BUSY) && attempts < 40 => {
                attempts += 1;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Ok(Err(error)) => return Err(fail(format!("could not run: {error}"))),
            Ok(Ok(output)) => break output,
        }
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() {
        return Err(fail(format!("exited with {}", output.status)));
    }
    if !stdout.contains(tag) {
        return Err(fail(format!("printed {:?}", stdout.trim())));
    }
    Ok(())
}

/// Points `current` at `releases/<tag>` with a single rename, so `current/door` always resolves
/// to a complete binary: the old one until the rename, the new one after.
fn flip_current(install_dir: &Path, tag: &str) -> Result<(), UpdateError> {
    let current = install_dir.join("current");
    let temporary = install_dir.join(format!(".current-{}", std::process::id()));
    let _ = fs::remove_file(&temporary);
    std::os::unix::fs::symlink(Path::new("releases").join(tag), &temporary)
        .map_err(io_err("symlink", &temporary))?;
    fs::rename(&temporary, &current).map_err(io_err("rename", &temporary))?;
    sync_dir(install_dir)
}

/// Keeps the [`KEEP_RELEASES`] newest releases. The new release and the one `current` pointed to
/// before the flip are never removed, so a rollback target always exists.
fn prune(releases: &Path, new_tag: &str, previous: Option<&Path>) -> Result<(), UpdateError> {
    let previous_tag = previous
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .map(str::to_owned);
    let mut found = Vec::new();
    for entry in fs::read_dir(releases).map_err(io_err("list", releases))? {
        let entry = entry.map_err(io_err("list", releases))?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let path = entry.path();
        if name.starts_with(".staging-") || name.starts_with(".old-") {
            // Leftovers of an interrupted run; this run's own were renamed away already.
            let _ = fs::remove_dir_all(&path);
            continue;
        }
        if name.starts_with('.') {
            continue;
        }
        let modified = entry
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(UNIX_EPOCH);
        found.push((run_number(&name), modified, name, path));
    }
    // Newest first: by the workflow's run number, then by install time.
    found.sort_by_key(|entry| std::cmp::Reverse((entry.0, entry.1)));
    let mut kept = 0usize;
    for (_, _, name, path) in found {
        let protected = name == new_tag || previous_tag.as_deref() == Some(name.as_str());
        if kept < KEEP_RELEASES || protected {
            kept += 1;
            continue;
        }
        fs::remove_dir_all(&path).map_err(io_err("remove", &path))?;
    }
    Ok(())
}

/// `build-<run_number>-<sha>` gives the run number; other names sort as oldest.
fn run_number(tag: &str) -> Option<u64> {
    tag.strip_prefix("build-")?.split('-').next()?.parse().ok()
}

fn remove_dir_if_present(path: &Path) -> Result<(), UpdateError> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_err("remove", path)(e)),
    }
}

fn sync_dir(path: &Path) -> Result<(), UpdateError> {
    fs::File::open(path)
        .and_then(|d| d.sync_all())
        .map_err(io_err("sync", path))
}

/// A missing or unreadable state file means starting fresh: one unconditional request.
fn load_state(path: &Path) -> State {
    fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn save_state(path: &Path, state: &State) -> Result<(), UpdateError> {
    let dir = path.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(dir).map_err(io_err("create", dir))?;
    let temporary = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec_pretty(state).unwrap_or_default();
    let mut file = fs::File::create(&temporary).map_err(io_err("create", &temporary))?;
    file.write_all(&bytes)
        .map_err(io_err("write", &temporary))?;
    file.sync_all().map_err(io_err("sync", &temporary))?;
    fs::rename(&temporary, path).map_err(io_err("rename", &temporary))
}

#[cfg(test)]
mod tests;
