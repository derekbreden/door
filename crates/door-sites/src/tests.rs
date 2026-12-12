use std::fs;
use std::io::Read;
use std::path::Path;

use http::{Request, Response, StatusCode, header};
use http_body_util::BodyExt;

use crate::{Body, StaticOptions, StaticSite, redirect};

fn big_html() -> String {
    "<p>The quick brown fox jumps over the lazy dog.</p>\n".repeat(80)
}

fn data_bin() -> Vec<u8> {
    (0..2560u32).map(|i| (i % 251) as u8).collect()
}

fn build_site(root: &Path) {
    let w = |p: &str, c: &[u8]| {
        let path = root.join(p);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, c).unwrap();
    };
    w(
        "index.html",
        format!("<h1>home</h1>{}", big_html()).as_bytes(),
    );
    w("about.html", b"<h1>about</h1>");
    w("docs/index.html", b"<h1>docs</h1>");
    w("docs/guide.html", b"<h1>guide</h1>");
    w("a b/index.html", b"spaced");
    w("style.css", "body { color: red; }\n".repeat(100).as_bytes());
    w("small.txt", b"hello");
    w("data.bin", &data_bin());
    w("app.wasm", &[0u8; 10]);
    w("model.glb", b"glTF");
    w("part.step", b"ISO-10303-21;");
    w("lib.mjs", b"export {}");
    w("404.html", b"<h1>missing</h1>");
    w(".well-known/apple-app-site-association", b"{}");
    w("apple-app-site-association", b"{}");
    w(".git/config", b"secret");
    w(".env", b"secret");
    w("noindex/x.png", b"png");
    fs::write(root.parent().unwrap().join("outside.txt"), b"outside").unwrap();
    std::os::unix::fs::symlink(root.join("small.txt"), root.join("inside-link.txt")).unwrap();
    std::os::unix::fs::symlink(
        root.parent().unwrap().join("outside.txt"),
        root.join("escape.txt"),
    )
    .unwrap();
    std::os::unix::fs::symlink(root.parent().unwrap(), root.join("escape-dir")).unwrap();
    std::os::unix::fs::symlink(root, root.join("loop")).unwrap();
}

fn site_with(options: StaticOptions) -> (tempfile::TempDir, StaticSite) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("site");
    fs::create_dir(&root).unwrap();
    build_site(&root);
    let site = StaticSite::open(&root, options).unwrap();
    (dir, site)
}

fn site() -> (tempfile::TempDir, StaticSite) {
    site_with(StaticOptions::default())
}

fn req(method: &str, uri: &str, headers: &[(&str, &str)]) -> Request<()> {
    let mut b = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    b.body(()).unwrap()
}

async fn get(site: &StaticSite, uri: &str, headers: &[(&str, &str)]) -> Response<Body> {
    site.respond(&req("GET", uri, headers)).await
}

async fn body(resp: Response<Body>) -> Vec<u8> {
    resp.into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec()
}

fn h<'a>(resp: &'a Response<Body>, name: &str) -> Option<&'a str> {
    resp.headers().get(name).and_then(|v| v.to_str().ok())
}

#[tokio::test]
async fn methods() {
    let (_d, site) = site();
    for m in ["POST", "PUT", "DELETE", "OPTIONS", "PATCH"] {
        let resp = site.respond(&req(m, "/", &[])).await;
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED, "{m}");
        assert_eq!(h(&resp, "allow"), Some("GET, HEAD"));
    }
    let resp = site.respond(&req("HEAD", "/small.txt", &[])).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(h(&resp, "content-length"), Some("5"));
    assert!(body(resp).await.is_empty());
}

#[tokio::test]
async fn routing_like_github_pages() {
    let (_d, site) = site();
    let resp = get(&site, "/", &[]).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(body(resp).await.starts_with(b"<h1>home</h1>"));

    let resp = get(&site, "/docs/", &[]).await;
    assert_eq!(body(resp).await, b"<h1>docs</h1>");

    let resp = get(&site, "/docs", &[]).await;
    assert_eq!(resp.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(h(&resp, "location"), Some("/docs/"));
    let resp = get(&site, "/docs?x=1&y=2", &[]).await;
    assert_eq!(h(&resp, "location"), Some("/docs/?x=1&y=2"));
    let resp = get(&site, "/a%20b", &[]).await;
    assert_eq!(h(&resp, "location"), Some("/a%20b/"));
    // A doubled slash must not become a redirect to another host.
    let resp = get(&site, "//docs", &[]).await;
    assert_eq!(h(&resp, "location"), Some("/docs/"));

    let resp = get(&site, "/about", &[]).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body(resp).await, b"<h1>about</h1>");
    let resp = get(&site, "/docs/guide", &[]).await;
    assert_eq!(body(resp).await, b"<h1>guide</h1>");
    let resp = get(&site, "/about.html", &[]).await;
    assert_eq!(body(resp).await, b"<h1>about</h1>");

    for missing in [
        "/nope",
        "/nope/",
        "/noindex/",
        "/noindex",
        "/about/",
        "/docs/index.html/",
    ] {
        let resp = get(&site, missing, &[]).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{missing}");
        assert_eq!(h(&resp, "content-type"), Some("text/html; charset=utf-8"));
        assert_eq!(body(resp).await, b"<h1>missing</h1>", "{missing}");
    }
    let resp = site.respond(&req("HEAD", "/nope", &[])).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert!(body(resp).await.is_empty());
}

#[tokio::test]
async fn built_in_404_page_without_a_404_page() {
    let (_d, site) = site_with(StaticOptions {
        not_found_file: "missing.html".into(),
        ..Default::default()
    });
    let resp = get(&site, "/nope", &[]).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(h(&resp, "content-type"), Some("text/html; charset=utf-8"));
    let page = String::from_utf8(body(resp).await.to_vec()).unwrap();
    assert!(page.contains("Page not found"));
    assert!(page.contains("href=\"/\""));
}

#[tokio::test]
async fn path_safety() {
    let (_d, site) = site();
    for bad in [
        "/../outside.txt",
        "/docs/../../outside.txt",
        "/%2e%2e/outside.txt",
        "/a%00",
        "/a%5cb",
        "/%c3%28",
    ] {
        let resp = get(&site, bad, &[]).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{bad}");
    }
    for hidden in [
        "/.git/config",
        "/.env",
        "/.git/",
        "/docs/.hidden",
        "/escape.txt",
        "/escape-dir/outside.txt",
        "/loop/small.txt",
    ] {
        let resp = get(&site, hidden, &[]).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{hidden}");
        assert_eq!(body(resp).await, b"<h1>missing</h1>");
    }
    let resp = get(&site, "/inside-link.txt", &[]).await;
    assert_eq!(body(resp).await, b"hello");
    let resp = get(&site, "/.well-known/apple-app-site-association", &[]).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        h(&resp, "content-type"),
        Some("application/json; charset=utf-8")
    );
    // Percent-decoding happens once: an encoded percent stays a literal file name.
    let resp = get(&site, "/small%252etxt", &[]).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn content_types() {
    let (_d, site) = site();
    for (path, ct) in [
        ("/", "text/html; charset=utf-8"),
        ("/style.css", "text/css; charset=utf-8"),
        ("/small.txt", "text/plain; charset=utf-8"),
        ("/lib.mjs", "text/javascript; charset=utf-8"),
        ("/app.wasm", "application/wasm"),
        ("/model.glb", "model/gltf-binary"),
        ("/part.step", "model/step"),
        ("/data.bin", "application/octet-stream"),
        (
            "/apple-app-site-association",
            "application/json; charset=utf-8",
        ),
    ] {
        let resp = get(&site, path, &[]).await;
        assert_eq!(resp.status(), StatusCode::OK, "{path}");
        assert_eq!(h(&resp, "content-type"), Some(ct), "{path}");
        assert_eq!(h(&resp, "x-content-type-options"), Some("nosniff"));
        assert_eq!(h(&resp, "accept-ranges"), Some("bytes"));
    }
}

#[tokio::test]
async fn validators() {
    let (_d, site) = site();
    let resp = get(&site, "/data.bin", &[]).await;
    let etag = h(&resp, "etag").unwrap().to_string();
    let last_modified = h(&resp, "last-modified").unwrap().to_string();
    assert!(etag.starts_with('"') && etag.ends_with('"'), "{etag}");

    let resp = get(&site, "/data.bin", &[("if-none-match", &etag)]).await;
    assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(h(&resp, "etag"), Some(etag.as_str()));
    assert!(body(resp).await.is_empty());
    let weak = format!("\"other\", W/{etag}");
    let resp = get(&site, "/data.bin", &[("if-none-match", &weak)]).await;
    assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);
    let resp = get(&site, "/data.bin", &[("if-none-match", "*")]).await;
    assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);

    let resp = get(&site, "/data.bin", &[("if-modified-since", &last_modified)]).await;
    assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);
    let resp = get(
        &site,
        "/data.bin",
        &[("if-modified-since", "Sat, 01 Jan 2000 00:00:00 GMT")],
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    // If-None-Match takes precedence over If-Modified-Since.
    let resp = get(
        &site,
        "/data.bin",
        &[
            ("if-none-match", "\"other\""),
            ("if-modified-since", &last_modified),
        ],
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    // The same content has the same ETag, whatever its name.
    fs::write(site.root().join("copy.bin"), data_bin()).unwrap();
    let again = StaticSite::open(site.root(), StaticOptions::default()).unwrap();
    let resp = get(&again, "/copy.bin", &[]).await;
    assert_eq!(h(&resp, "etag"), Some(etag.as_str()));
}

#[tokio::test]
async fn ranges() {
    let (_d, site) = site();
    let data = data_bin();
    let resp = get(&site, "/data.bin", &[("range", "bytes=10-19")]).await;
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(h(&resp, "content-range"), Some("bytes 10-19/2560"));
    assert_eq!(h(&resp, "content-length"), Some("10"));
    assert_eq!(body(resp).await, &data[10..20]);

    let resp = get(&site, "/data.bin", &[("range", "bytes=-5")]).await;
    assert_eq!(h(&resp, "content-range"), Some("bytes 2555-2559/2560"));
    assert_eq!(body(resp).await, &data[2555..]);

    let resp = get(&site, "/data.bin", &[("range", "bytes=2500-")]).await;
    assert_eq!(body(resp).await, &data[2500..]);

    let resp = get(&site, "/data.bin", &[("range", "bytes=5000-")]).await;
    assert_eq!(resp.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(h(&resp, "content-range"), Some("bytes */2560"));
    assert!(body(resp).await.is_empty());

    let resp = get(&site, "/data.bin", &[("range", "bytes=0-1,5-6")]).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body(resp).await, data);

    let full = get(&site, "/data.bin", &[]).await;
    let etag = h(&full, "etag").unwrap().to_string();
    let lm = h(&full, "last-modified").unwrap().to_string();
    let resp = get(
        &site,
        "/data.bin",
        &[("range", "bytes=0-0"), ("if-range", &etag)],
    )
    .await;
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    let resp = get(
        &site,
        "/data.bin",
        &[("range", "bytes=0-0"), ("if-range", &lm)],
    )
    .await;
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    let resp = get(
        &site,
        "/data.bin",
        &[("range", "bytes=0-0"), ("if-range", "\"stale\"")],
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body(resp).await.len(), 2560);
    let resp = get(
        &site,
        "/data.bin",
        &[
            ("range", "bytes=0-0"),
            ("if-range", "Sat, 01 Jan 2000 00:00:00 GMT"),
        ],
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn compression() {
    let (dir, site) = site();
    let plain = fs::read(site.root().join("index.html")).unwrap();
    assert!(dir.path().join("site.compressed").is_dir());
    assert!(
        fs::read_dir(site.root())
            .unwrap()
            .flatten()
            .all(|e| !e.file_name().to_string_lossy().ends_with(".br"))
    );

    let identity = get(&site, "/", &[]).await;
    let identity_etag = h(&identity, "etag").unwrap().to_string();
    assert_eq!(h(&identity, "vary"), Some("Accept-Encoding"));
    assert_eq!(h(&identity, "content-encoding"), None);
    assert_eq!(body(identity).await, plain);

    let resp = get(
        &site,
        "/",
        &[("accept-encoding", "gzip, deflate, br, zstd")],
    )
    .await;
    assert_eq!(h(&resp, "content-encoding"), Some("br"));
    assert_eq!(h(&resp, "vary"), Some("Accept-Encoding"));
    let br_etag = h(&resp, "etag").unwrap().to_string();
    assert_ne!(br_etag, identity_etag);
    let compressed = body(resp).await;
    assert!(compressed.len() < plain.len());
    let mut decoded = Vec::new();
    brotli::Decompressor::new(&compressed[..], 4096)
        .read_to_end(&mut decoded)
        .unwrap();
    assert_eq!(decoded, plain);

    let resp = get(&site, "/", &[("accept-encoding", "br;q=0, gzip")]).await;
    assert_eq!(h(&resp, "content-encoding"), Some("gzip"));
    let gz_etag = h(&resp, "etag").unwrap().to_string();
    assert!(gz_etag != br_etag && gz_etag != identity_etag);
    let mut decoded = Vec::new();
    flate2::read::GzDecoder::new(&body(resp).await[..])
        .read_to_end(&mut decoded)
        .unwrap();
    assert_eq!(decoded, plain);

    let resp = get(&site, "/", &[("accept-encoding", "*")]).await;
    assert_eq!(h(&resp, "content-encoding"), Some("br"));
    let resp = get(&site, "/", &[("accept-encoding", "identity")]).await;
    assert_eq!(h(&resp, "content-encoding"), None);

    let resp = get(
        &site,
        "/",
        &[("accept-encoding", "br"), ("if-none-match", &br_etag)],
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);
    let resp = get(
        &site,
        "/",
        &[("accept-encoding", "gzip"), ("if-none-match", &br_etag)],
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = get(
        &site,
        "/",
        &[("accept-encoding", "br"), ("range", "bytes=0-12")],
    )
    .await;
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(h(&resp, "content-encoding"), None);
    assert_eq!(body(resp).await, b"<h1>home</h1>");

    let resp = get(&site, "/style.css", &[("accept-encoding", "gzip")]).await;
    assert_eq!(h(&resp, "content-encoding"), Some("gzip"));
    let resp = get(&site, "/small.txt", &[("accept-encoding", "br")]).await;
    assert_eq!(h(&resp, "content-encoding"), None);
    assert_eq!(h(&resp, "vary"), None);
    let resp = get(&site, "/data.bin", &[("accept-encoding", "br")]).await;
    assert_eq!(h(&resp, "content-encoding"), None);

    // Reopening reuses the cache rather than compressing again.
    let cached: Vec<_> = fs::read_dir(dir.path().join("site.compressed"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();
    assert_eq!(cached.len(), 4);
    let before = fs::metadata(&cached[0]).unwrap().modified().unwrap();
    StaticSite::open(site.root(), StaticOptions::default()).unwrap();
    assert_eq!(
        fs::metadata(&cached[0]).unwrap().modified().unwrap(),
        before
    );
}

#[tokio::test]
async fn cache_control_and_extra_headers() {
    let (_d, site) = site_with(StaticOptions {
        cache_control_html: "max-age=60".into(),
        cache_control_other: "max-age=3600".into(),
        not_found_file: "404.html".into(),
        extra_headers: vec![(
            "Strict-Transport-Security".into(),
            "max-age=31536000".into(),
        )],
        html_insert: None,
    });
    let resp = get(&site, "/about", &[]).await;
    assert_eq!(h(&resp, "cache-control"), Some("max-age=60"));
    assert_eq!(
        h(&resp, "strict-transport-security"),
        Some("max-age=31536000")
    );
    let resp = get(&site, "/style.css", &[]).await;
    assert_eq!(h(&resp, "cache-control"), Some("max-age=3600"));
    for resp in [
        get(&site, "/nope", &[]).await,
        get(&site, "/docs", &[]).await,
        site.respond(&req("POST", "/", &[])).await,
    ] {
        assert_eq!(
            h(&resp, "strict-transport-security"),
            Some("max-age=31536000")
        );
    }
}

#[test]
fn bad_options_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let opts = StaticOptions {
        extra_headers: vec![("bad header".into(), "x".into())],
        ..Default::default()
    };
    assert!(StaticSite::open(dir.path(), opts).is_err());
    let opts = StaticOptions {
        cache_control_html: "a\nb".into(),
        ..Default::default()
    };
    assert!(StaticSite::open(dir.path(), opts).is_err());
    assert!(StaticSite::open(dir.path().join("missing"), StaticOptions::default()).is_err());
}

#[tokio::test]
async fn large_files_stream_in_chunks() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("site");
    fs::create_dir(&root).unwrap();
    let video: Vec<u8> = (0..3_000_000u32).map(|i| (i % 253) as u8).collect();
    fs::write(root.join("movie.mp4"), &video).unwrap();
    let site = StaticSite::open(&root, StaticOptions::default()).unwrap();
    let resp = get(&site, "/movie.mp4", &[]).await;
    assert_eq!(h(&resp, "content-length"), Some("3000000"));
    let mut body = resp.into_body();
    let (mut frames, mut got) = (0, Vec::new());
    while let Some(frame) = body.frame().await {
        frames += 1;
        got.extend_from_slice(frame.unwrap().data_ref().unwrap());
    }
    assert!(frames > 10, "{frames}");
    assert_eq!(got, video);

    let resp = get(&site, "/movie.mp4", &[("range", "bytes=2999990-")]).await;
    assert_eq!(super::tests::body(resp).await, &video[2_999_990..]);
}

#[test]
fn redirect_helper() {
    let resp = redirect(StatusCode::MOVED_PERMANENTLY, "https://example.com/");
    assert_eq!(resp.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(
        resp.headers().get(header::LOCATION).unwrap(),
        "https://example.com/"
    );
    let resp = redirect(StatusCode::FOUND, "bad\nvalue");
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

const TAG: &str = "<script src=\"/-/x.js\" defer></script>";

fn site_inserting(files: &[(&str, &str)]) -> (tempfile::TempDir, StaticSite) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("site");
    fs::create_dir(&root).unwrap();
    for (name, content) in files {
        fs::write(root.join(name), content).unwrap();
    }
    let options = StaticOptions {
        html_insert: Some(TAG.into()),
        ..StaticOptions::default()
    };
    let site = StaticSite::open(&root, options).unwrap();
    (dir, site)
}

#[tokio::test]
async fn markup_is_written_before_the_closing_body_tag() {
    let page = format!(
        "<!doctype html><html><body>{}<p>a &lt;/body&gt; in text</p></BODY></html>\n",
        big_html()
    );
    let (_d, site) = site_inserting(&[
        ("index.html", &page),
        ("bare.html", "<html><p>no body tag</p></html>"),
        ("part.html", "<li>a fragment a page fetches</li>"),
        ("app.js", "document.write('</body>')"),
    ]);

    let resp = get(&site, "/", &[]).await;
    let etag = h(&resp, "etag").unwrap().to_string();
    let served = String::from_utf8(body(resp).await).unwrap();
    assert_eq!(served, page.replace("</BODY>", &format!("{TAG}</BODY>")));
    assert_eq!(served.matches(TAG).count(), 1);

    // The length, the validators and a range all describe the page as served.
    let head = site.respond(&req("HEAD", "/", &[])).await;
    assert_eq!(
        h(&head, "content-length"),
        Some(served.len().to_string().as_str())
    );
    let again = get(&site, "/", &[("if-none-match", &etag)]).await;
    assert_eq!(again.status(), StatusCode::NOT_MODIFIED);
    let tail = get(&site, "/", &[("range", "bytes=-15")]).await;
    assert_eq!(tail.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(body(tail).await, b"</BODY></html>\n");

    // So do the compressed copies.
    let resp = get(&site, "/", &[("accept-encoding", "gzip")]).await;
    assert_eq!(h(&resp, "content-encoding"), Some("gzip"));
    let mut plain = String::new();
    flate2::read::GzDecoder::new(&body(resp).await[..])
        .read_to_string(&mut plain)
        .unwrap();
    assert_eq!(plain, served);

    let bare = String::from_utf8(body(get(&site, "/bare", &[]).await).await).unwrap();
    assert_eq!(bare, format!("<html><p>no body tag</p>{TAG}</html>"));
    let part = body(get(&site, "/part", &[]).await).await;
    assert_eq!(part, b"<li>a fragment a page fetches</li>");
    let script = body(get(&site, "/app.js", &[]).await).await;
    assert_eq!(script, b"document.write('</body>')");
}

#[tokio::test]
async fn a_page_served_without_markup_has_another_etag() {
    let page = "<html><body><p>hello</p></body></html>";
    let (_d, with) = site_inserting(&[("index.html", page)]);
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("site");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("index.html"), page).unwrap();
    let without = StaticSite::open(&root, StaticOptions::default()).unwrap();

    let a = get(&with, "/", &[]).await;
    let b = get(&without, "/", &[]).await;
    assert_ne!(h(&a, "etag"), h(&b, "etag"));
    assert_eq!(body(b).await, page.as_bytes());
    // The rewritten copy is one of the cache files a sync must keep.
    assert_eq!(with.cached_hashes().count(), 1);
    assert_eq!(without.cached_hashes().count(), 0);
}
