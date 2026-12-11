use std::collections::HashMap;
use std::sync::Mutex;

use http_body_util::BodyExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::unpack::tests::{finish, pax_global_comment, raw_entry};

const C1: &str = "1111111111111111111111111111111111111111";
const C2: &str = "2222222222222222222222222222222222222222";
const C3: &str = "3333333333333333333333333333333333333333";

type Routes = HashMap<String, (u16, Option<String>, Vec<u8>)>;

/// A stand-in for github.com and codeload.github.com on a local port.
#[derive(Default)]
struct Fake {
    /// path (with query) -> (status, etag, body)
    routes: Mutex<Routes>,
    hits: Mutex<Vec<String>>,
}

impl Fake {
    fn set(&self, path: &str, status: u16, etag: Option<&str>, body: Vec<u8>) {
        self.routes
            .lock()
            .unwrap()
            .insert(path.to_string(), (status, etag.map(str::to_string), body));
    }
    fn hits(&self) -> Vec<String> {
        std::mem::take(&mut *self.hits.lock().unwrap())
    }
}

async fn serve_fake(fake: Arc<Fake>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let fake = fake.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let Ok(n) = sock.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let text = String::from_utf8_lossy(&buf).to_string();
                let path = text.split_whitespace().nth(1).unwrap_or("").to_string();
                let inm = text
                    .lines()
                    .find_map(|l| {
                        l.strip_prefix("if-none-match: ")
                            .or_else(|| l.strip_prefix("If-None-Match: "))
                    })
                    .map(str::to_string);
                fake.hits.lock().unwrap().push(path.clone());
                let route = fake.routes.lock().unwrap().get(&path).cloned();
                let (status, etag, body) = route.unwrap_or((404, None, b"not found".to_vec()));
                let (status, body) = if etag.is_some() && inm.is_some() && etag == inm {
                    (304, Vec::new())
                } else {
                    (status, body)
                };
                let mut head = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
                if let Some(etag) = etag {
                    head.push_str(&format!("ETag: {etag}\r\n"));
                }
                head.push_str("\r\n");
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(&body).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    format!("http://{addr}")
}

fn pkt(s: &str) -> String {
    format!("{:04x}{s}", s.len() + 4)
}

fn advertisement(commit: &str) -> Vec<u8> {
    let mut s = pkt("# service=git-upload-pack\n");
    s.push_str("0000");
    s.push_str(&pkt(&format!(
        "{commit} HEAD\0multi_ack symref=HEAD:refs/heads/main\n"
    )));
    s.push_str(&pkt(&format!("{C3} refs/heads/other\n")));
    s.push_str(&pkt(&format!("{commit} refs/heads/main\n")));
    s.push_str("0000");
    s.into_bytes()
}

fn tarball(commit: &str, page: &str) -> Vec<u8> {
    let mut t = Vec::new();
    pax_global_comment(&mut t, commit);
    let top = format!("site-{commit}");
    raw_entry(
        &mut t,
        &format!("{top}/"),
        tar::EntryType::Directory,
        b"",
        None,
    );
    raw_entry(
        &mut t,
        &format!("{top}/README.md"),
        tar::EntryType::Regular,
        b"readme",
        None,
    );
    raw_entry(
        &mut t,
        &format!("{top}/docs/index.html"),
        tar::EntryType::Regular,
        page.as_bytes(),
        None,
    );
    let css = "p { margin: 0 }\n".repeat(200);
    raw_entry(
        &mut t,
        &format!("{top}/docs/style.css"),
        tar::EntryType::Regular,
        css.as_bytes(),
        None,
    );
    finish(t)
}

fn source() -> Source {
    Source {
        repo: "owner/site".into(),
        git_ref: "main".into(),
        subdir: "docs".into(),
    }
}

const REFS: &str = "/owner/site.git/info/refs?service=git-upload-pack";

async fn start(data: &Path, base: &str) -> Arc<SyncedSite> {
    let endpoints = Endpoints {
        git: base.to_string(),
        codeload: base.to_string(),
    };
    SyncedSite::start_with(
        "example",
        source(),
        data,
        StaticOptions::default(),
        None,
        endpoints,
    )
    .await
    .unwrap()
}

async fn page(site: &SyncedSite) -> (StatusCode, Vec<u8>) {
    let resp = site.respond(&Request::get("/").body(()).unwrap()).await;
    let status = resp.status();
    (
        status,
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
}

fn revisions(data: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(data.join("sites/example"))
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| valid_revision(n))
        .collect();
    names.sort();
    names
}

#[tokio::test]
async fn follows_the_branch() {
    let fake = Arc::new(Fake::default());
    let base = serve_fake(fake.clone()).await;
    let data = tempfile::tempdir().unwrap();
    let site = start(data.path(), &base).await;

    let resp = site.respond(&Request::get("/").body(()).unwrap()).await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(resp.headers().get("retry-after").unwrap(), "10");
    assert_eq!(site.revision(), None);

    fake.set(REFS, 200, None, advertisement(C1));
    fake.set(
        &format!("/owner/site/tar.gz/{C1}"),
        200,
        None,
        tarball(C1, "one"),
    );
    assert!(site.sync_now().await.unwrap());
    assert_eq!(site.revision().as_deref(), Some(C1));
    assert_eq!(page(&site).await, (StatusCode::OK, b"one".to_vec()));
    assert!(
        data.path()
            .join(format!("sites/example/{C1}/index.html"))
            .is_file()
    );
    assert!(
        !data
            .path()
            .join(format!("sites/example/{C1}/README.md"))
            .exists()
    );
    assert_eq!(
        fake.hits(),
        vec![REFS.to_string(), format!("/owner/site/tar.gz/{C1}")]
    );

    // Unchanged: one small request, no download.
    assert!(!site.sync_now().await.unwrap());
    assert_eq!(fake.hits(), vec![REFS.to_string()]);

    // A response that started before the swap keeps reading the old files.
    let in_flight = site.respond(&Request::get("/").body(()).unwrap()).await;

    fake.set(REFS, 200, None, advertisement(C2));
    fake.set(
        &format!("/owner/site/tar.gz/{C2}"),
        200,
        None,
        tarball(C2, "two"),
    );
    assert!(site.sync_now().await.unwrap());
    assert_eq!(page(&site).await.1, b"two");
    assert_eq!(
        in_flight
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        b"one"
    );

    fake.set(REFS, 200, None, advertisement(C3));
    fake.set(
        &format!("/owner/site/tar.gz/{C3}"),
        200,
        None,
        tarball(C3, "three"),
    );
    assert!(site.sync_now().await.unwrap());
    assert_eq!(revisions(data.path()), vec![C2.to_string(), C3.to_string()]);
    assert_eq!(
        fs::read_to_string(data.path().join("sites/example/current"))
            .unwrap()
            .trim(),
        C3
    );
    // Only the compressed copies of the two kept revisions remain (style.css is the same in
    // all of them, so one hash with two encodings).
    assert_eq!(
        fs::read_dir(data.path().join("sites/example/compressed"))
            .unwrap()
            .count(),
        2
    );

    // A broken tarball leaves the current revision serving.
    fake.set(REFS, 200, None, advertisement(C1));
    fake.set(
        &format!("/owner/site/tar.gz/{C1}"),
        200,
        None,
        b"not a tarball".to_vec(),
    );
    assert!(site.sync_now().await.is_err());
    assert_eq!(site.revision().as_deref(), Some(C3));
    assert_eq!(page(&site).await.1, b"three");
    let leftovers: Vec<_> = fs::read_dir(data.path().join("sites/example"))
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with('.'))
        .collect();
    assert!(leftovers.is_empty());

    // A missing branch is an error, not a fallback download.
    fake.set(REFS, 200, None, without_main(advertisement(C3)));
    fake.hits();
    let err = site.sync_now().await.unwrap_err();
    assert!(err.to_string().contains("not found"), "{err}");
    assert_eq!(fake.hits(), vec![REFS.to_string()]);

    // A restart serves the revision on disk at once.
    drop(site);
    let again = start(data.path(), &base).await;
    assert_eq!(again.revision().as_deref(), Some(C3));
    assert_eq!(page(&again).await.1, b"three");
}

/// Renames the branch so `main` is no longer advertised (same length, so pkt-lines hold).
fn without_main(adv: Vec<u8>) -> Vec<u8> {
    String::from_utf8(adv)
        .unwrap()
        .replace("refs/heads/main", "refs/heads/mair")
        .into_bytes()
}

#[tokio::test]
async fn falls_back_to_the_branch_tarball() {
    let fake = Arc::new(Fake::default());
    let base = serve_fake(fake.clone()).await;
    let data = tempfile::tempdir().unwrap();
    let site = start(data.path(), &base).await;
    let branch = "/owner/site/tar.gz/refs/heads/main".to_string();

    fake.set(REFS, 500, None, b"down".to_vec());
    fake.set(&branch, 200, Some("\"tag1\""), tarball(C1, "one"));
    assert!(site.sync_now().await.unwrap());
    assert_eq!(site.revision().as_deref(), Some(C1));
    assert_eq!(fake.hits(), vec![REFS.to_string(), branch.clone()]);

    // Unchanged: codeload answers 304 to the stored ETag.
    assert!(!site.sync_now().await.unwrap());
    assert_eq!(fake.hits(), vec![REFS.to_string(), branch.clone()]);

    fake.set(&branch, 200, Some("\"tag2\""), tarball(C2, "two"));
    assert!(site.sync_now().await.unwrap());
    assert_eq!(page(&site).await.1, b"two");
}

#[tokio::test]
async fn advertisement_parsing() {
    assert_eq!(
        parse_advertisement(&advertisement(C1), "refs/heads/main")
            .unwrap()
            .as_deref(),
        Some(C1)
    );
    assert_eq!(
        parse_advertisement(&advertisement(C1), "refs/heads/other")
            .unwrap()
            .as_deref(),
        Some(C3)
    );
    assert_eq!(
        parse_advertisement(&advertisement(C1), "refs/heads/nope").unwrap(),
        None
    );
    assert!(parse_advertisement(b"", "refs/heads/main").is_err());
    assert!(parse_advertisement(b"zzzz", "refs/heads/main").is_err());
    assert!(parse_advertisement(b"00ffabc", "refs/heads/main").is_err());
    assert!(parse_advertisement(b"0002", "refs/heads/main").is_err());
    let bad_id = pkt("nothex refs/heads/main\n");
    assert!(parse_advertisement(bad_id.as_bytes(), "refs/heads/main").is_err());
}

#[test]
fn sources_are_checked() {
    let ok = |repo: &str, r: &str, sub: &str| {
        validate_source(&Source {
            repo: repo.into(),
            git_ref: r.into(),
            subdir: sub.into(),
        })
        .is_ok()
    };
    assert!(ok("derekbreden/repo-replay", "main", "docs"));
    assert!(ok("a/b.c", "feature/x", ""));
    assert!(ok("a/b", "main", "/site/public/"));
    assert!(!ok("a", "main", ""));
    assert!(!ok("a/b/c", "main", ""));
    assert!(!ok("../b", "main", ""));
    assert!(!ok("a/b", "", ""));
    assert!(!ok("a/b", "a..b", ""));
    assert!(!ok("a/b", "x?y", ""));
    assert!(!ok("a/b", "main", "../x"));
    assert!(!valid_name("../x"));
    assert!(!valid_name(".hidden"));
    assert!(valid_name("repo-replay"));
}

/// Fetches the real repositories. Run with `cargo test -p door-sites -- --ignored`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the network"]
async fn real_repositories() {
    let data = tempfile::tempdir().unwrap();
    for (name, repo, subdir) in [
        ("repo-replay", "derekbreden/repo-replay", "docs"),
        ("good-and-evil", "derekbreden/good-and-evil-concepts", ""),
        ("nobody-home", "derekbreden/nobody-home", "docs"),
    ] {
        let source = Source {
            repo: repo.into(),
            git_ref: "main".into(),
            subdir: subdir.into(),
        };
        let site = SyncedSite::start_with(
            name,
            source,
            data.path(),
            StaticOptions::default(),
            None,
            Endpoints::github(),
        )
        .await
        .unwrap();
        let started = std::time::Instant::now();
        assert!(site.sync_now().await.unwrap(), "{name}");
        let revision = site.revision().unwrap();
        assert!(is_commit(&revision));
        let (status, body) = page(&site).await;
        assert_eq!(status, StatusCode::OK, "{name}");
        assert!(!body.is_empty());
        println!("{name}: {revision} in {:?}", started.elapsed());
        assert!(!site.sync_now().await.unwrap(), "{name} second check");
    }
}
