use super::*;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Clone)]
struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

#[derive(Debug, Clone)]
struct Seen {
    path: String,
    headers: HashMap<String, String>,
}

/// A minimal HTTP/1.1 server: one request per connection, replies looked up by path.
#[derive(Clone)]
struct Mock {
    base: String,
    routes: Arc<Mutex<HashMap<String, Reply>>>,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Mock {
    async fn start() -> Mock {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let mock = Mock {
            base,
            routes: Arc::new(Mutex::new(HashMap::new())),
            seen: Arc::new(Mutex::new(Vec::new())),
        };
        let server = mock.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let server = server.clone();
                tokio::spawn(async move {
                    let mut buffer = Vec::new();
                    let mut chunk = [0u8; 4096];
                    while !buffer.windows(4).any(|w| w == b"\r\n\r\n") {
                        match socket.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let text = String::from_utf8_lossy(&buffer).to_string();
                    let mut lines = text.split("\r\n");
                    let path = lines.next().unwrap().split(' ').nth(1).unwrap().to_owned();
                    let headers = lines
                        .take_while(|l| !l.is_empty())
                        .filter_map(|l| l.split_once(':'))
                        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
                        .collect();
                    server.seen.lock().unwrap().push(Seen {
                        path: path.clone(),
                        headers,
                    });
                    let reply =
                        server
                            .routes
                            .lock()
                            .unwrap()
                            .get(&path)
                            .cloned()
                            .unwrap_or(Reply {
                                status: 404,
                                headers: vec![],
                                body: b"not found".to_vec(),
                            });
                    let mut head = format!(
                        "HTTP/1.1 {} X\r\nContent-Length: {}\r\nConnection: close\r\n",
                        reply.status,
                        reply.body.len()
                    );
                    for (k, v) in &reply.headers {
                        head.push_str(&format!("{k}: {v}\r\n"));
                    }
                    head.push_str("\r\n");
                    let _ = socket.write_all(head.as_bytes()).await;
                    let _ = socket.write_all(&reply.body).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        mock
    }

    fn route(&self, path: &str, status: u16, headers: &[(&str, &str)], body: impl Into<Vec<u8>>) {
        self.routes.lock().unwrap().insert(
            path.to_owned(),
            Reply {
                status,
                headers: headers
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
                body: body.into(),
            },
        );
    }

    fn seen(&self, path: &str) -> Vec<Seen> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.path == path)
            .cloned()
            .collect()
    }

    /// Publishes `tag` as the latest release with a binary that prints `version_output`.
    fn publish(&self, tag: &str, version_output: &str, sums_override: Option<&str>) {
        let binary = fake_binary(version_output);
        let sums = match sums_override {
            Some(s) => s.to_owned(),
            None => format!(
                "{}  {}\n",
                hex::encode(Sha256::digest(&binary)),
                DEFAULT_ASSET
            ),
        };
        let bin_path = format!("/download/{tag}/{DEFAULT_ASSET}");
        let sums_path = format!("/download/{tag}/SHA256SUMS");
        let release = serde_json::json!({
            "tag_name": tag,
            "assets": [
                {"name": DEFAULT_ASSET, "browser_download_url": format!("{}{bin_path}", self.base)},
                {"name": "SHA256SUMS", "browser_download_url": format!("{}{sums_path}", self.base)},
            ],
        });
        self.route(&bin_path, 200, &[], binary);
        self.route(&sums_path, 200, &[], sums);
        self.route(
            LATEST,
            200,
            &[("ETag", &format!("\"etag-{tag}\""))],
            release.to_string(),
        );
    }

    fn health(&self, build: &str, healthy: bool) {
        self.route(
            "/-/health",
            200,
            &[("Content-Type", "application/json")],
            serde_json::json!({"build": build, "healthy": healthy, "uptime": 5}).to_string(),
        );
    }
}

const LATEST: &str = "/repos/derekbreden/door/releases/latest";

fn fake_binary(version_output: &str) -> Vec<u8> {
    format!("#!/bin/sh\necho '{version_output}'\n").into_bytes()
}

struct Machine {
    _dir: tempfile::TempDir,
    options: UpdateOptions,
}

fn machine(mock: &Mock, current_build: &str) -> Machine {
    let dir = tempfile::tempdir().unwrap();
    let options = UpdateOptions {
        repo: "derekbreden/door".to_owned(),
        asset: DEFAULT_ASSET.to_owned(),
        install_dir: dir.path().join("opt"),
        current_build: current_build.to_owned(),
        state_dir: dir.path().join("state"),
        wait_for: None,
        github_api: mock.base.clone(),
    };
    Machine { _dir: dir, options }
}

fn current_target(options: &UpdateOptions) -> String {
    fs::read_link(options.install_dir.join("current"))
        .unwrap()
        .to_string_lossy()
        .into_owned()
}

fn installed(options: &UpdateOptions) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(options.install_dir.join("releases"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[tokio::test]
async fn installs_new_release() {
    let mock = Mock::start().await;
    mock.publish("build-7-abc1234", "door build-7-abc1234", None);
    let m = machine(&mock, "build-6-0000000");

    let outcome = check_and_install(&m.options).await.unwrap();
    assert_eq!(
        outcome,
        Outcome::Installed {
            from: "build-6-0000000".into(),
            to: "build-7-abc1234".into()
        }
    );
    assert_eq!(outcome.exit_code(), EXIT_INSTALLED);
    assert_eq!(current_target(&m.options), "releases/build-7-abc1234");
    let binary = m.options.install_dir.join("current/door");
    let mode = fs::metadata(&binary).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o755);
    assert_eq!(
        fs::read(&binary).unwrap(),
        fake_binary("door build-7-abc1234")
    );

    let requests = mock.seen(LATEST);
    assert_eq!(requests.len(), 1);
    assert!(requests[0].headers["user-agent"].starts_with("door-update/"));
    assert!(!requests[0].headers.contains_key("if-none-match"));
}

#[tokio::test]
async fn up_to_date_via_304() {
    let mock = Mock::start().await;
    mock.publish("build-7-abc1234", "door build-7-abc1234", None);
    let mut m = machine(&mock, "build-6-0000000");
    check_and_install(&m.options).await.unwrap();

    // The machine restarted onto the new build; GitHub now answers 304.
    m.options.current_build = "build-7-abc1234".into();
    mock.route(LATEST, 304, &[("ETag", "\"etag-build-7-abc1234\"")], "");
    let outcome = check_and_install(&m.options).await.unwrap();
    assert_eq!(outcome, Outcome::UpToDate);
    assert_eq!(outcome.exit_code(), EXIT_NOTHING_TO_DO);

    let requests = mock.seen(LATEST);
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[1].headers["if-none-match"],
        "\"etag-build-7-abc1234\""
    );
}

#[tokio::test]
async fn up_to_date_on_first_run() {
    let mock = Mock::start().await;
    mock.publish("build-7-abc1234", "door build-7-abc1234", None);
    let m = machine(&mock, "build-7-abc1234");
    assert_eq!(
        check_and_install(&m.options).await.unwrap(),
        Outcome::UpToDate
    );
    assert!(!m.options.install_dir.join("releases").exists());
}

#[tokio::test]
async fn checksum_mismatch_refused() {
    let mock = Mock::start().await;
    let wrong = format!("{}  {}\n", "0".repeat(64), DEFAULT_ASSET);
    mock.publish("build-7-abc1234", "door build-7-abc1234", Some(&wrong));
    let m = machine(&mock, "build-6-0000000");

    let error = check_and_install(&m.options).await.unwrap_err();
    assert!(
        matches!(error, UpdateError::ChecksumMismatch { .. }),
        "{error}"
    );
    assert!(!m.options.install_dir.join("current").exists());
    assert!(
        !m.options
            .install_dir
            .join("releases/build-7-abc1234")
            .exists()
    );
}

#[tokio::test]
async fn missing_checksum_refused() {
    let mock = Mock::start().await;
    mock.publish(
        "build-7-abc1234",
        "door build-7-abc1234",
        Some("abc  other-file\n"),
    );
    let m = machine(&mock, "build-6-0000000");
    let error = check_and_install(&m.options).await.unwrap_err();
    assert!(
        matches!(error, UpdateError::MissingChecksum { .. }),
        "{error}"
    );
}

#[tokio::test]
async fn binary_reporting_wrong_version_refused() {
    let mock = Mock::start().await;
    mock.publish("build-7-abc1234", "door build-5-fffffff", None);
    let m = machine(&mock, "build-6-0000000");
    let error = check_and_install(&m.options).await.unwrap_err();
    assert!(matches!(error, UpdateError::VersionCheck { .. }), "{error}");
    assert!(!m.options.install_dir.join("current").exists());
    assert_eq!(installed(&m.options), Vec::<String>::new());
}

#[tokio::test]
async fn unsafe_tag_refused() {
    let mock = Mock::start().await;
    mock.publish("../../etc", "door ../../etc", None);
    let m = machine(&mock, "build-6-0000000");
    let error = check_and_install(&m.options).await.unwrap_err();
    assert!(matches!(error, UpdateError::BadTag(_)), "{error}");
}

fn follower(mock: &Mock, healthy_for: Duration) -> Machine {
    let mut m = machine(mock, "build-6-0000000");
    m.options.wait_for = Some(Canary {
        health_url: format!("{}/-/health", mock.base),
        healthy_for,
    });
    m
}

#[tokio::test]
async fn canary_not_yet_healthy_long_enough() {
    let mock = Mock::start().await;
    mock.publish("build-7-abc1234", "door build-7-abc1234", None);
    mock.health("build-7-abc1234", true);
    let m = follower(&mock, Duration::from_secs(600));
    let t0 = UNIX_EPOCH + Duration::from_secs(1_800_000_000);

    let first = check_and_install_at(&m.options, t0).await.unwrap();
    assert!(matches!(first, Outcome::Waiting(_)), "{first:?}");
    let later = check_and_install_at(&m.options, t0 + Duration::from_secs(300))
        .await
        .unwrap();
    assert!(
        matches!(later, Outcome::Waiting(ref s) if s.contains("300s")),
        "{later:?}"
    );
    assert!(!m.options.install_dir.join("current").exists());
    // Waiting never downloads.
    assert!(
        mock.seen(&format!("/download/build-7-abc1234/{DEFAULT_ASSET}"))
            .is_empty()
    );

    let done = check_and_install_at(&m.options, t0 + Duration::from_secs(600))
        .await
        .unwrap();
    assert_eq!(
        done,
        Outcome::Installed {
            from: "build-6-0000000".into(),
            to: "build-7-abc1234".into()
        }
    );
}

#[tokio::test]
async fn canary_failed_check_resets_clock() {
    let mock = Mock::start().await;
    mock.publish("build-7-abc1234", "door build-7-abc1234", None);
    mock.health("build-7-abc1234", true);
    let m = follower(&mock, Duration::from_secs(600));
    let t0 = UNIX_EPOCH + Duration::from_secs(1_800_000_000);

    check_and_install_at(&m.options, t0).await.unwrap();
    mock.health("build-7-abc1234", false);
    let unhealthy = check_and_install_at(&m.options, t0 + Duration::from_secs(300))
        .await
        .unwrap();
    assert!(matches!(unhealthy, Outcome::Waiting(_)));
    mock.route("/-/health", 503, &[], "down");
    let down = check_and_install_at(&m.options, t0 + Duration::from_secs(400))
        .await
        .unwrap();
    assert!(
        matches!(down, Outcome::Waiting(ref s) if s.contains("503")),
        "{down:?}"
    );

    mock.health("build-7-abc1234", true);
    let t1 = t0 + Duration::from_secs(700);
    let restarted = check_and_install_at(&m.options, t1).await.unwrap();
    assert!(
        matches!(restarted, Outcome::Waiting(ref s) if s.contains(" 0s")),
        "{restarted:?}"
    );
    let not_yet = check_and_install_at(&m.options, t1 + Duration::from_secs(599))
        .await
        .unwrap();
    assert!(matches!(not_yet, Outcome::Waiting(_)));
    let done = check_and_install_at(&m.options, t1 + Duration::from_secs(600))
        .await
        .unwrap();
    assert!(matches!(done, Outcome::Installed { .. }));
}

#[tokio::test]
async fn canary_on_different_build() {
    let mock = Mock::start().await;
    mock.publish("build-7-abc1234", "door build-7-abc1234", None);
    mock.health("build-6-0000000", true);
    let m = follower(&mock, Duration::from_secs(600));
    let t0 = UNIX_EPOCH + Duration::from_secs(1_800_000_000);

    for minutes in [0u64, 10, 20, 30] {
        let at = t0 + Duration::from_secs(minutes * 60);
        let outcome = check_and_install_at(&m.options, at).await.unwrap();
        assert!(matches!(outcome, Outcome::Waiting(ref s) if s.contains("build-6-0000000")));
    }
    assert!(!m.options.install_dir.join("current").exists());
}

#[tokio::test]
async fn canary_wait_uses_cached_release_on_304() {
    let mock = Mock::start().await;
    mock.publish("build-7-abc1234", "door build-7-abc1234", None);
    mock.health("build-7-abc1234", true);
    let m = follower(&mock, Duration::from_secs(600));
    let t0 = UNIX_EPOCH + Duration::from_secs(1_800_000_000);

    check_and_install_at(&m.options, t0).await.unwrap();
    mock.route(LATEST, 304, &[], "");
    let done = check_and_install_at(&m.options, t0 + Duration::from_secs(600))
        .await
        .unwrap();
    assert!(matches!(done, Outcome::Installed { ref to, .. } if to == "build-7-abc1234"));
}

#[tokio::test]
async fn prunes_old_releases() {
    let mock = Mock::start().await;
    let mut m = machine(&mock, "build-1-0000000");
    for n in 2..=6 {
        let tag = format!("build-{n}-abcdef{n}");
        mock.publish(&tag, &format!("door {tag}"), None);
        let outcome = check_and_install(&m.options).await.unwrap();
        assert!(matches!(outcome, Outcome::Installed { .. }));
        m.options.current_build = tag;
    }
    assert_eq!(
        installed(&m.options),
        vec!["build-4-abcdef4", "build-5-abcdef5", "build-6-abcdef6"]
    );
    assert_eq!(current_target(&m.options), "releases/build-6-abcdef6");
}

#[tokio::test]
async fn symlink_flip_is_atomic() {
    let mock = Mock::start().await;
    let mut m = machine(&mock, "build-1-0000000");
    mock.publish("build-2-aaaaaaa", "door build-2-aaaaaaa", None);
    check_and_install(&m.options).await.unwrap();
    m.options.current_build = "build-2-aaaaaaa".into();

    // A reader resolving current/door the whole time must never find it missing or partial.
    let binary = m.options.install_dir.join("current/door");
    let stop = Arc::new(AtomicBool::new(false));
    let reader = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            let mut reads = 0u64;
            while !stop.load(Ordering::Relaxed) {
                let bytes = fs::read(&binary).expect("current/door must always resolve");
                assert!(
                    bytes.starts_with(b"#!/bin/sh\necho 'door build-"),
                    "partial binary"
                );
                reads += 1;
            }
            reads
        })
    };
    for n in 3..=12 {
        let tag = format!("build-{n}-aaaaaaa");
        mock.publish(&tag, &format!("door {tag}"), None);
        // Before the rename the old target is still the one `current` names.
        let before = current_target(&m.options);
        assert!(m.options.install_dir.join(&before).join("door").exists());
        check_and_install(&m.options).await.unwrap();
        m.options.current_build = tag;
    }
    stop.store(true, Ordering::Relaxed);
    let reads = reader.join().unwrap();
    assert!(reads > 0);
    assert_eq!(current_target(&m.options), "releases/build-12-aaaaaaa");
    // No temporary symlinks or staging directories left behind.
    let leftovers: Vec<_> = fs::read_dir(&m.options.install_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with('.'))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[test]
fn flip_replaces_symlink_in_one_rename() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("releases/a")).unwrap();
    fs::create_dir_all(dir.path().join("releases/b")).unwrap();
    flip_current(dir.path(), "a").unwrap();
    assert_eq!(
        fs::read_link(dir.path().join("current")).unwrap(),
        Path::new("releases/a")
    );
    flip_current(dir.path(), "b").unwrap();
    assert_eq!(
        fs::read_link(dir.path().join("current")).unwrap(),
        Path::new("releases/b")
    );
}

#[test]
fn parses_sha256sum_output() {
    let hash = "a".repeat(64);
    let sums = format!(
        "{}  other\n{} *{}\n",
        "b".repeat(64),
        hash.to_uppercase(),
        DEFAULT_ASSET
    );
    assert_eq!(expected_checksum(&sums, DEFAULT_ASSET), Some(hash));
    assert_eq!(
        expected_checksum("short  door-x86_64-unknown-linux-gnu", DEFAULT_ASSET),
        None
    );
}

#[test]
fn run_numbers() {
    assert_eq!(run_number("build-42-abc1234"), Some(42));
    assert_eq!(run_number("v1.0"), None);
}
