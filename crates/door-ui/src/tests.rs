//! Route tests against the fixture and an empty database.

use std::path::Path;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt;

use crate::{UiOptions, fixture, router};

fn app(path: &Path) -> axum::Router {
    router(UiOptions {
        db_path: path.to_path_buf(),
        title: "example.com".into(),
        geo_attribution: Some("Location data by <Example> Geo".into()),
    })
}

async fn call(
    app: &axum::Router,
    req: Request<Body>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

async fn get(app: &axum::Router, uri: &str) -> (StatusCode, axum::http::HeaderMap, String) {
    call(app, Request::get(uri).body(Body::empty()).unwrap()).await
}

fn fixture_db() -> (tempfile::TempDir, std::path::PathBuf, fixture::Summary) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("analysis.sqlite3");
    let summary = fixture::build(&path, crate::db::now_us()).unwrap();
    (dir, path, summary)
}

const PAGES: [&str; 22] = [
    "/",
    "/?range=24h",
    "/?range=30d",
    "/?range=all",
    "/?range=nonsense",
    "/sites/shortbigwords?range=30d",
    "/sites/sleepylighthouse?range=all",
    "/sites/no-such-site",
    "/live",
    "/live?site=door",
    "/visits",
    "/visits?kind=people&range=30d&site=calipers",
    "/visits?kind=ai_user&range=all",
    "/visits?agent=GPTBot&range=30d",
    "/visits?path=%2F&site=door&range=30d&from=news.ycombinator.com",
    "/machines?range=30d",
    "/connections?range=30d",
    "/connections?range=all&ja4=t13d2014h2_a09f3c656075_14788d8d241b",
    "/trouble?range=30d",
    "/trouble?range=7d&site=shortbigwords",
    "/ask",
    "/ask?sql=SELECT%20site%2C%20COUNT(*)%20FROM%20requests%20GROUP%20BY%201",
];

#[tokio::test]
async fn every_page_renders_with_the_fixture() {
    let (_dir, path, summary) = fixture_db();
    assert!(summary.requests > 2_000, "{}", summary.requests);
    let app = app(&path);
    for uri in PAGES {
        let (status, headers, body) = get(&app, uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body}");
        assert!(
            body.starts_with("<!doctype html>") || uri.starts_with("/live"),
            "{uri}"
        );
        let csp = headers
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(
            csp.contains("default-src 'none'") && csp.contains("sha256-"),
            "{uri}"
        );
        assert!(!csp.contains("unsafe-inline"));
        assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
        assert_eq!(headers.get("referrer-policy").unwrap(), "no-referrer");
        assert_eq!(headers.get("cache-control").unwrap(), "no-store");
        assert!(headers.get("set-cookie").is_none());
        assert!(
            !body.contains("http://") || !body.contains("<link"),
            "{uri}"
        );
    }
    for uri in [
        format!("/visits/{}", summary.person_visit),
        format!("/records/{}", summary.hostile_record),
        format!("/records/{}", summary.connection_record),
    ] {
        let (status, _, body) = get(&app, &uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body}");
    }
    let (_, _, site) = get(&app, "/sites/shortbigwords?range=30d").await;
    assert!(site.contains("How far people got"));
    assert!(site.contains("moon-socks-audiobook.m4a"));
}

#[tokio::test]
async fn every_page_renders_with_an_empty_database() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("empty.sqlite3");
    fixture::create_empty(&path).unwrap();
    let app = app(&path);
    for uri in PAGES {
        let (status, _, body) = get(&app, uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body}");
    }
    let (_, _, body) = get(&app, "/").await;
    assert!(body.contains("No activity in the last 7 days"));
    for uri in ["/visits/nope", "/records/nope", "/no/such/page"] {
        let (status, _, body) = get(&app, uri).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
        assert!(body.contains("Not found"));
    }
    let (status, _, body) = get(&app, "/health").await;
    assert_eq!(status, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["requests"], 0);
    assert!(v["newest_request_ts"].is_null());
    for uri in ["/api/overview?range=24h", "/api/sites/x?range=all"] {
        let (status, _, body) = get(&app, uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
        assert!(serde_json::from_str::<serde_json::Value>(&body).is_ok());
    }
}

#[tokio::test]
async fn a_missing_database_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let app = app(&dir.path().join("absent.sqlite3"));
    let (status, _, body) = get(&app, "/").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.contains("No data yet"));
    let (status, _, body) = get(&app, "/health").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.contains("missing"));
    assert!(
        !dir.path().join("absent.sqlite3").exists(),
        "the UI must never create the database"
    );
}

#[tokio::test]
async fn hostile_strings_are_escaped_everywhere() {
    let (_dir, path, summary) = fixture_db();
    let app = app(&path);
    let mut uris: Vec<String> = PAGES.iter().map(|s| s.to_string()).collect();
    uris.push(format!("/records/{}", summary.hostile_record));
    uris.push("/visits?range=24h".into());
    uris.push("/machines?range=24h".into());
    uris.push("/trouble?range=24h".into());
    uris.push("/connections?range=24h".into());
    uris.push("/ask?sql=SELECT%20path%2C%20ua%2C%20referer%20FROM%20requests%20ORDER%20BY%20ts%20DESC%20LIMIT%205".into());
    let mut seen_escaped = false;
    for uri in &uris {
        let (_, _, body) = get(&app, uri).await;
        for bad in [
            "<script>alert",
            "<img src=x",
            "<b>Browser",
            "<i>OS",
            "<ja4>",
            "<u>src",
            "<Example>",
        ] {
            assert!(!body.contains(bad), "{uri} contains {bad}");
        }
        if body.contains("&lt;script&gt;alert") || body.contains("&lt;img src=x") {
            seen_escaped = true;
        }
    }
    assert!(seen_escaped, "the hostile strings should appear, escaped");
    let (_, _, body) = get(&app, &format!("/records/{}", summary.hostile_record)).await;
    assert!(body.contains("&lt;script&gt;alert(&#39;path&#39;)&lt;/script&gt;"));
}

#[tokio::test]
async fn json_api() {
    let (_dir, path, _) = fixture_db();
    let app = app(&path);
    let (status, headers, body) = get(&app, "/api/overview?range=30d").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("application/json")
    );
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(v["totals"]["people"].as_i64().unwrap() > 50);
    assert!(v["totals"]["ai_user"].as_i64().unwrap() > 0);
    assert_eq!(v["series"]["people"].as_array().unwrap().len(), 30);

    let (_, _, body) = get(&app, "/api/sites/sleepylighthouse?range=30d").await;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let media = v["media"].as_array().unwrap();
    assert!(
        media
            .iter()
            .any(|m| m["path"] == "/media/trailer.mp4" && m["size"] == 48_000_000)
    );

    let post = |sql: &str| {
        Request::post("/api/query")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::json!({ "sql": sql }).to_string()))
            .unwrap()
    };
    let (status, _, body) = call(&app, post("SELECT COUNT(*) AS n FROM requests")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["columns"][0], "n");
    let (status, _, body) = call(&app, post("SELECT id FROM requests")).await;
    assert_eq!(status, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["rows"].as_array().unwrap().len(), 1_000);
    assert_eq!(v["truncated"], true);
    for bad in [
        "DELETE FROM requests",
        "SELECT 1; SELECT 2",
        "ATTACH 'x' AS y",
        "PRAGMA table_info(requests)",
    ] {
        let (status, _, body) = call(&app, post(bad)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
        assert!(body.contains("error"));
    }
    let (status, _, _) = call(
        &app,
        Request::post("/api/query")
            .body(Body::from("nope"))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, _, body) = get(&app, "/api/overview").await;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["range"], "7d");

    let (status, _, body) = get(&app, "/health").await;
    assert_eq!(status, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["status"], "ok");
    assert!(v["requests"].as_i64().unwrap() > 2_000);
    assert!(v["newest_request_age_seconds"].as_i64().unwrap() < 3_600);
}

#[tokio::test]
async fn ask_form_posts_and_refuses_writes() {
    let (_dir, path, _) = fixture_db();
    let app = app(&path);
    let form = |sql: &str| {
        let body = format!("sql={}", crate::fmt::url(sql));
        Request::post("/ask")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap()
    };
    let (status, _, body) = call(
        &app,
        form("SELECT agent_name, COUNT(*) FROM requests GROUP BY 1"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("GPTBot"));
    let (status, _, body) = call(&app, form("DROP TABLE requests")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("class=\"err\""));
    let (_, _, body) = call(&app, form("SELECT COUNT(*) FROM requests")).await;
    assert!(!body.contains("class=\"err\""));
}

#[test]
fn fixture_is_deterministic() {
    let dir = tempfile::tempdir().unwrap();
    let now = 1_800_000_000_000_000;
    let a = fixture::build(&dir.path().join("a.sqlite3"), now).unwrap();
    let b = fixture::build(&dir.path().join("b.sqlite3"), now).unwrap();
    assert_eq!(a.requests, b.requests);
    assert_eq!(a.person_visit, b.person_visit);
    assert_eq!(a.hostile_record, b.hostile_record);
    let conn = rusqlite::Connection::open(dir.path().join("a.sqlite3")).unwrap();
    let classes: i64 = conn
        .query_row(
            "SELECT COUNT(DISTINCT agent_class) FROM requests WHERE agent_class IN ('human','ai_user','ai_search','ai_train','preview','bot','monitor','tool','probe')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(classes, 9);
    let ranged: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM requests WHERE range_header IS NOT NULL AND resp_completed = 0",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(ranged > 10);
}

/// Every place in `text` where an address inside one of `blocks` is written out in full rather
/// than as the block: `73.12.4.9` for `73.12.4.0/24`, or `2600:1700:ab12::7` for
/// `2600:1700:ab00::/40`.
fn full_addresses(text: &str, blocks: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for block in blocks {
        let Some(base) = block.split('/').next() else {
            continue;
        };
        let (stem, written) = if block.ends_with("/24") {
            (base.trim_end_matches('0').to_string(), format!("{base}/24"))
        } else {
            (
                base.trim_end_matches(':')
                    .trim_end_matches("00")
                    .to_string(),
                block.clone(),
            )
        };
        for (at, _) in text.match_indices(&stem) {
            let before = text[..at].chars().next_back();
            if before.is_some_and(|c| c.is_ascii_hexdigit() || c == '.' || c == ':') {
                continue;
            }
            let rest = &text[at..];
            if rest.starts_with(&written) {
                continue;
            }
            let end = rest
                .find(|c: char| !(c.is_ascii_hexdigit() || c == '.' || c == ':'))
                .unwrap_or(rest.len());
            out.push(rest[..end].to_string());
        }
    }
    out
}

#[test]
fn the_address_finder_finds_addresses() {
    let blocks = vec![
        "73.12.4.0/24".to_string(),
        "2600:1700:ab00::/40".to_string(),
    ];
    assert_eq!(
        full_addresses("from 73.12.4.9 and 73.12.4.0/24", &blocks),
        vec!["73.12.4.9"]
    );
    assert_eq!(
        full_addresses("2600:1700:ab00::/40 2600:1700:ab12::7", &blocks),
        vec!["2600:1700:ab12::7"]
    );
    assert!(full_addresses("Chrome 131.0.0.0 · 173.12.4.9 · 12:30", &blocks).is_empty());
}

#[tokio::test]
async fn no_page_shows_a_full_address() {
    let (_dir, path, summary) = fixture_db();
    let conn = rusqlite::Connection::open(&path).unwrap();
    let blocks: Vec<String> = conn
        .prepare("SELECT net FROM requests UNION SELECT net FROM connections")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(
        blocks.len() > 100 && blocks.iter().any(|b| b.ends_with("/40")),
        "{}",
        blocks.len()
    );
    for (table, col) in [
        ("requests", "raw"),
        ("connections", "raw"),
        ("requests", "net"),
        ("visits", "net"),
        ("connections", "net"),
    ] {
        let texts: Vec<String> = conn
            .prepare(&format!("SELECT {col} FROM {table}"))
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for t in &texts {
            assert!(full_addresses(t, &blocks).is_empty(), "{table}.{col}: {t}");
        }
    }
    let app = app(&path);
    let visits: Vec<String> = conn
        .prepare("SELECT id FROM visits ORDER BY started_ts DESC LIMIT 40")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let records: Vec<String> = conn
        .prepare("SELECT id FROM requests ORDER BY ts DESC LIMIT 40")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let mut uris: Vec<String> = PAGES.iter().map(|s| s.to_string()).collect();
    uris.extend(
        [
            "/machines?range=all",
            "/connections?range=all",
            "/trouble?range=all",
            "/?range=all",
            "/live",
        ]
        .map(String::from),
    );
    uris.extend(visits.iter().map(|v| format!("/visits/{v}")));
    uris.extend(records.iter().map(|r| format!("/records/{r}")));
    uris.push(format!("/visits/{}", summary.person_visit));
    uris.push(format!("/records/{}", summary.connection_record));
    for e in crate::ask::EXAMPLES {
        uris.push(format!("/ask?sql={}", crate::fmt::url(e.1)));
    }
    uris.push("/ask?sql=SELECT%20*%20FROM%20requests%20LIMIT%20200".into());
    for uri in &uris {
        let (status, _, body) = get(&app, uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
        let found = full_addresses(&body, &blocks);
        assert!(found.is_empty(), "{uri} shows {found:?}");
    }
    let (_, _, visit) = get(&app, &format!("/visits/{}", summary.person_visit)).await;
    assert!(visit.contains("Address block") && visit.contains("The full address is not kept."));
    assert!(visit.contains("Same-day visitor mark"));
}

#[tokio::test]
async fn real_and_borrowed_crawler_names_are_told_apart() {
    let (_dir, path, _) = fixture_db();
    let app = app(&path);
    let (_, _, body) = get(&app, "/machines?range=30d").await;
    assert!(
        body.contains("from Google’s published addresses"),
        "a verified Googlebot"
    );
    assert!(
        body.contains("not from Google’s published addresses"),
        "a borrowed name"
    );
    assert!(body.contains("not from OpenAI’s published addresses"));
    let probes = body.split("id=\"probe\"").nth(1).unwrap();
    assert!(probes.contains("<b>Googlebot</b>") && probes.contains("not from Google’s"));
    let bots = body
        .split("id=\"bot\"")
        .nth(1)
        .unwrap()
        .split("id=\"monitor\"")
        .next()
        .unwrap();
    assert!(bots.contains("<b>Googlebot</b>") && !bots.contains("not from Google’s"));
    let (_, _, overview) = get(&app, "/?range=30d").await;
    assert_eq!(overview.matches("counted per day").count(), 1);
}
