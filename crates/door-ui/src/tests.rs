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

const PAGES: [&str; 28] = [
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
    "/hands",
    "/hands?range=7d&site=shortbigwords",
    "/hands?range=24h&site=no-such-site",
    "/visits",
    "/visits?kind=browser&range=30d",
    "/visits?kind=pretender&range=all",
    "/visits?kind=automated&range=all",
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
    assert!(body.contains("No activity in the last 30 days"));
    assert!(body.contains("Nothing was recorded in the last 30 days."));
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
    assert_eq!(v["range"], "30d");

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

/// The `<nav class="seg">` range switch in `body`, as (label, link) pairs.
fn switch(body: &str) -> Option<Vec<(String, String)>> {
    let nav = body
        .split("<nav class=\"seg\" aria-label=\"Time range\">")
        .nth(1)?;
    let nav = nav.split("</nav>").next()?;
    Some(
        nav.split("<a href=\"")
            .skip(1)
            .map(|a| {
                let href = a.split('"').next().unwrap_or("").to_string();
                let label = a
                    .split('>')
                    .nth(1)
                    .unwrap_or("")
                    .trim_end_matches("</a")
                    .to_string();
                (label, href)
            })
            .collect(),
    )
}

#[tokio::test]
async fn the_range_switch_is_three_buttons_and_defaults_to_30_days() {
    let (_dir, path, _) = fixture_db();
    let app = app(&path);
    let mut with_switch = 0;
    for uri in PAGES {
        let (_, _, body) = get(&app, uri).await;
        let Some(buttons) = switch(&body) else {
            continue;
        };
        with_switch += 1;
        let labels: Vec<&str> = buttons.iter().map(|b| b.0.as_str()).collect();
        assert_eq!(labels, ["30 days", "7 days", "1 day"], "{uri}");
        assert!(buttons[0].1.ends_with("range=30d"), "{uri}: {buttons:?}");
        assert!(buttons[2].1.ends_with("range=24h"), "{uri}: {buttons:?}");
        assert!(!body.contains("All time"), "{uri}");
        let on = body.split("<nav class=\"seg\"").nth(1).unwrap();
        let on = on.split("class=\"on\">").nth(1).unwrap();
        let expected = if uri.contains("range=24h") {
            "1 day"
        } else if uri.contains("range=7d") {
            "7 days"
        } else {
            "30 days"
        };
        assert!(on.starts_with(expected), "{uri} highlights {on:.20}");
    }
    assert!(with_switch >= 10, "{with_switch}");
    for uri in ["/?range=1d", "/machines?range=1d"] {
        let (_, _, body) = get(&app, uri).await;
        assert!(body.contains("class=\"on\">1 day</a>"), "{uri}");
    }
}

#[tokio::test]
async fn the_first_page_leads_with_the_buttons_and_the_chart() {
    let (_dir, path, _) = fixture_db();
    let app = app(&path);
    let (_, _, body) = get(&app, "/").await;
    let main = body.split("<main>").nth(1).unwrap();
    let at = |s: &str| main.find(s).unwrap_or_else(|| panic!("no {s}"));
    assert!(main.starts_with("<div class=\"ranges\"><nav class=\"seg\""));
    assert!(at("<h1>All recorded activity</h1>") < at("<figure class=\"lc\""));
    assert!(at("<figure class=\"lc\"") < at("id=\"domains\""));
    assert!(at("id=\"domains\"") < at("<div class=\"tiles\">"));
    assert!(at("<div class=\"tiles\">") < at("Pages people read"));
    assert!(!main.contains("People and machines over time"));
    for name in [
        "Everything",
        "People",
        "AI",
        "Other machines",
        "Probes and scanners",
    ] {
        assert!(main.contains(&format!("data-n=\"{name}\"")), "{name}");
    }
    assert!(main.contains("One point is a day."));
    let (_, _, day) = get(&app, "/?range=24h").await;
    assert!(day.contains("One point is an hour."));
}

#[tokio::test]
async fn the_five_kinds_add_up_to_everything() {
    let (_dir, path, summary) = fixture_db();
    let app = app(&path);
    for range in ["30d", "7d", "24h"] {
        let (_, _, body) = get(&app, &format!("/api/overview?range={range}")).await;
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let mut sets = vec![v["activity"].clone()];
        sets.extend(v["domains"].as_array().unwrap().iter().cloned());
        for a in &sets {
            let col = |k: &str| -> Vec<i64> {
                a[k].as_array()
                    .unwrap()
                    .iter()
                    .map(|x| x.as_i64().unwrap())
                    .collect()
            };
            let all = col("everything");
            assert!(!all.is_empty());
            for (i, total) in all.iter().enumerate() {
                let sum: i64 = ["people", "browsers", "ai", "other_machines", "probes"]
                    .iter()
                    .map(|k| col(k)[i])
                    .sum();
                assert_eq!(sum, *total, "{range} bucket {i}");
            }
        }
        if range == "30d" {
            let all: i64 = v["activity"]["everything"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_i64().unwrap())
                .sum();
            let w = crate::db::Range::Month.window(crate::db::now_us());
            let conn = rusqlite::Connection::open(&path).unwrap();
            let count = |table: &str| -> i64 {
                conn.query_row(
                    &format!("SELECT COUNT(*) FROM {table} WHERE ts >= ?1 AND ts < ?2"),
                    [w.chart_start, w.chart_end()],
                    |r| r.get(0),
                )
                .unwrap()
            };
            assert_eq!(all, count("requests") + count("connections"));
            assert!(all as usize > summary.requests / 2);
            let split: i64 = v["domains"]
                .as_array()
                .unwrap()
                .iter()
                .map(|d| d["total"].as_i64().unwrap())
                .sum();
            assert_eq!(split, all, "the domains share out everything");
        }
    }
}

/// A small database like the first hours of the real one: a few sites reached by several
/// host names, requests for names the server does not answer for, and silent connections,
/// all in the last hour.
fn early_db(now: i64) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("early.sqlite3");
    fixture::create_empty(&path).unwrap();
    let conn = rusqlite::Connection::open(&path).unwrap();
    let mut n = 0;
    let mut req = |site: &str, host: &str, class: Option<&str>, kind: &str, count: usize| {
        for _ in 0..count {
            n += 1;
            conn.execute(
                "INSERT INTO requests (id, ts, day, node, site, host, path, agent_class, kind, visitor, raw) \
                 VALUES (?1, ?2, '2027-01-15', 'a', ?3, ?4, '/', ?5, ?6, ?7, '{}')",
                rusqlite::params![
                    format!("r{n}"),
                    now - 600_000_000 - n,
                    site,
                    host,
                    class,
                    kind,
                    format!("v{}", n % 3)
                ],
            )
            .unwrap();
        }
    };
    req("tiny", "tiny.example.org", Some("bot"), "page", 3);
    req("words", "words.example.com", Some("human"), "page", 6);
    req("words", "www.words.example.com", Some("human"), "asset", 4);
    req(
        "words",
        "words.example.com:443",
        Some("ai_train"),
        "page",
        2,
    );
    req("words", "words.example.com", Some("probe"), "error", 1);
    req("words", "words.example.com", None, "page", 1);
    req(
        "confessions",
        "www.confessions.example",
        Some("tool"),
        "page",
        5,
    );
    req(
        "confessions",
        "www.confessions.example",
        Some("human"),
        "page",
        2,
    );
    req(
        "confessions",
        "confessions.example",
        Some("ai_user"),
        "page",
        2,
    );
    req("none", "192.0.2.1", Some("probe"), "error", 7);
    for i in 0..4 {
        conn.execute(
            "INSERT INTO connections (id, ts, day, node, raw) VALUES (?1, ?2, '2027-01-15', 'a', '{}')",
            rusqlite::params![format!("c{i}"), now - 300_000_000 - i],
        )
        .unwrap();
    }
    (dir, path)
}

#[tokio::test]
async fn the_split_is_one_chart_per_domain_busiest_first() {
    let now = crate::db::now_us();
    let (_dir, path) = early_db(now);
    let app = app(&path);
    let (_, _, body) = get(&app, "/").await;
    let split = body.split("id=\"domains\"").nth(1).unwrap();
    let split = split.split("</section>").next().unwrap();
    let names: Vec<&str> = split
        .split("<a class=\"dn\" href=\"")
        .skip(1)
        .map(|a| a.split('>').nth(1).unwrap().trim_end_matches("</a"))
        .collect();
    assert_eq!(
        names,
        [
            "words.example.com",
            "confessions.example",
            "tiny.example.org",
            "No site: scanners trying the address"
        ]
    );
    assert_eq!(split.matches("<figure class=\"lc sm\"").count(), 4);
    assert!(split.contains("href=\"/sites/words?range=30d\""));
    assert!(split.contains("href=\"/sites/none?range=30d\""));
    assert!(split.contains(
        "<span class=\"dt\" title=\"Everything recorded in the last 30 days\">14</span>"
    ));
    assert!(split.contains(
        "<span class=\"dt\" title=\"Everything recorded in the last 30 days\">11</span>"
    ));
    assert!(split.contains("3 people · 6 pages"), "{split}");
    assert!(!split.contains(">words<"), "site names stay out of sight");
    // The header menu names domains too.
    let menu = body.split("<details class=\"menu\">").nth(1).unwrap();
    assert!(menu.contains(">words.example.com</a>") && menu.contains(">confessions.example</a>"));

    let (_, _, json) = get(&app, "/api/overview").await;
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    let all = v["activity"]["everything"].as_array().unwrap();
    assert_eq!(all.len(), 30);
    assert!(
        all[..29].iter().all(|x| x == 0),
        "only the last day holds anything"
    );
    assert_eq!(all[29], 33 + 4);
    assert_eq!(v["activity"]["probes"][29], 1 + 7 + 4);
    assert_eq!(v["activity"]["ai"][29], 4);
}

#[tokio::test]
async fn a_filtered_page_shows_its_domain_alone() {
    let now = crate::db::now_us();
    let (_dir, path) = early_db(now);
    let app = app(&path);
    let (status, _, body) = get(&app, "/sites/words?range=24h").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("<title>words.example.com · example.com</title>"));
    assert!(body.contains("<h1>Recorded activity on words.example.com</h1>"));
    assert!(body.contains("Other sites are left out."));
    assert!(!body.contains("id=\"domains\""));
    assert!(body.contains("href=\"/?range=24h#domains\">← All sites, side by side</a>"));
    assert!(body.contains("<summary>words.example.com</summary>"));
    assert!(
        body.contains("Everything <b>14</b>"),
        "only words: 14 requests, no connections"
    );
    let (_, _, none) = get(&app, "/sites/none").await;
    assert!(
        none.contains("Everything <b>11</b>"),
        "7 requests and 4 silent connections"
    );
    assert!(none.contains("Probes and scanners <b>11</b>"));
}

fn text_of(conn: &rusqlite::Connection, sql: &str) -> String {
    conn.query_row(sql, [], |r| r.get::<_, String>(0)).unwrap()
}

fn number_of(conn: &rusqlite::Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |r| r.get(0)).unwrap()
}

#[tokio::test]
async fn a_person_is_a_browser_in_which_a_hand_was_seen() {
    let (_dir, path, summary) = fixture_db();
    let app = app(&path);
    let conn = rusqlite::Connection::open(&path).unwrap();
    // Every person's visit has a recording that cleared the bar, and nobody else's does.
    assert_eq!(
        number_of(
            &conn,
            "SELECT COUNT(*) FROM visits WHERE (agent_class = 'human') != (hand = 1 AND automated = 0)"
        ),
        0
    );
    for class in ["human", "browser", "pretender", "automated"] {
        let visits = number_of(
            &conn,
            &format!("SELECT COUNT(*) FROM visits WHERE agent_class = '{class}'"),
        );
        assert!(visits >= 3, "{class}: {visits}");
        // A visit's requests carry its class.
        assert_eq!(
            number_of(
                &conn,
                &format!(
                    "SELECT COUNT(*) FROM requests r JOIN visits v ON v.id = r.visit_id \
                     WHERE v.agent_class = '{class}' AND r.agent_class != '{class}'"
                )
            ),
            0,
            "{class}"
        );
    }

    let (_, _, overview) = get(&app, "/?range=30d").await;
    assert!(overview.contains("data-n=\"Browsers, no hand seen\""));
    assert!(overview.contains("ln-browser"));
    assert!(overview.contains("browsers where no hand was seen"));
    assert!(overview.contains("href=\"/hands?range=30d\""));

    let (_, _, hands) = get(&app, "/hands?range=30d").await;
    for text in [
        "Who is a person",
        "Said it was a browser",
        "Connected like that browser",
        "Its page ran and reported",
        "A hand was seen: a person",
        "Latest recordings",
        "<svg class=\"hd-win\"",
        "Browsers where no hand was seen",
        "No recording came from its pages",
        "Pretenders",
        "Says Chrome on Windows, connects like Go",
        "Says Safari on iOS, connects like Chrome",
        "Automated browsers",
        "The bar for a hand",
    ] {
        assert!(hands.contains(text), "the page lacks {text:?}");
    }
    // The steps only ever narrow.
    let w = crate::db::Range::Month.window(crate::db::now_us());
    let step = |cond: &str| {
        conn.query_row(
            &format!(
                "SELECT COUNT(DISTINCT COALESCE(visitor, id)) FROM visits WHERE started_ts >= ?1 AND started_ts < ?2 AND {cond}"
            ),
            [w.start, w.end],
            |r| r.get::<_, i64>(0),
        )
        .unwrap()
    };
    let said = step("agent_class IN ('human','browser','automated','pretender')");
    let connected = step("agent_class IN ('human','browser','automated')");
    let reported = step("agent_class IN ('human','browser','automated') AND views > 0");
    let hand = step("agent_class = 'human'");
    assert!(said > connected && connected > reported && reported > hand && hand > 0);
    for n in [said, connected, reported, hand] {
        assert!(
            hands.contains(&format!("<b class=\"num\">{}</b>", crate::fmt::int(n)))
                || hands.contains(&format!(">{}<", crate::fmt::int(n))),
            "the page lacks the count {n}"
        );
    }

    // A person's visit shows why it is one and draws what its page recorded.
    let (status, _, visit) = get(&app, &format!("/visits/{}", summary.hand_visit)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(visit.contains("<title>A person"));
    for text in [
        "What its pages recorded",
        "A hand was seen",
        "<svg class=\"hd-win\"",
        "<polyline class=\"hd-path\"",
        "<svg class=\"hd-time\"",
        "Play it back",
        "data-play=\"0,",
        "Pointer moved",
        "Connects like",
        "the browser it names",
        "Connection stayed open",
    ] {
        assert!(visit.contains(text), "the visit lacks {text:?}");
    }
    assert!(!visit.contains("style=\""));
    let why = text_of(
        &conn,
        &format!("SELECT why FROM visits WHERE id = '{}'", summary.hand_visit),
    );
    assert!(why.starts_with("pointer moved"), "{why}");

    // A pretender's says what gives it away.
    let (status, _, visit) = get(&app, &format!("/visits/{}", summary.pretender_visit)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(visit.contains("<title>A pretender"));
    assert!(visit.contains("Pretender"));
    assert!(visit.contains("connects like"));
    assert!(!visit.contains("What its pages recorded"));

    let (_, _, list) = get(&app, "/visits?kind=pretender&range=all").await;
    assert!(list.contains("Pretender: Go"));
    assert!(list.contains("Says Chrome on Windows, connects like Go"));
    let (_, _, list) = get(&app, "/visits?kind=browser&range=all").await;
    assert!(list.contains("Browser, no hand seen"));
    assert!(!list.contains("Pretender: ") && !list.contains("connects like Go"));
    let (_, _, machines) = get(&app, "/machines?range=30d").await;
    assert!(machines.contains("id=\"pretender\"") && machines.contains("id=\"automated\""));
    assert!(machines.contains("They say they are a browser and connect like something else"));
}

#[tokio::test]
async fn every_recording_in_the_fixture_reads_as_the_recorder_writes_it() {
    let (_dir, path, _) = fixture_db();
    let conn = rusqlite::Connection::open(&path).unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT h.verdict, h.moves, h.touches, h.wheels, h.scrolls, h.webdriver, \
             (SELECT json_group_array(json_extract(raw, '$.hand')) FROM (SELECT raw FROM hand_pieces p \
               WHERE p.visitor = h.visitor AND p.view = h.view ORDER BY seq)) FROM hands h",
        )
        .unwrap();
    let rows: Vec<(String, i64, i64, i64, i64, i64, String)> = stmt
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
            ))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(rows.len() > 300, "{}", rows.len());
    for (verdict, moves, touches, wheels, scrolls, webdriver, bodies) in rows {
        let bodies: Vec<String> = serde_json::from_str(&bodies).unwrap();
        let pieces: Vec<door_record::hand::Piece> = bodies
            .iter()
            .map(|b| door_record::hand::parse(b).unwrap())
            .collect();
        assert!(pieces.len() >= 2 && pieces[0].number == 0);
        assert_eq!(pieces.iter().map(|p| p.unread).sum::<u32>(), 0);
        let count = |f: fn(&door_record::hand::What) -> bool| {
            pieces
                .iter()
                .flat_map(|p| p.events.iter())
                .filter(|e| f(&e.what))
                .count() as i64
        };
        use door_record::hand::What;
        assert_eq!(
            count(|w| matches!(w, What::Move { .. })),
            moves,
            "{verdict}"
        );
        assert_eq!(count(|w| matches!(w, What::TouchStart { .. })), touches);
        assert_eq!(count(|w| matches!(w, What::Wheel { .. })), wheels);
        assert_eq!(count(|w| matches!(w, What::Scroll { .. })), scrolls);
        assert_eq!(
            pieces[0].start.map(|s| s.webdriver),
            Some(webdriver == 1),
            "{verdict}"
        );
        // Every position stays inside the window the recorder reported.
        let start = pieces[0].start.unwrap();
        for event in pieces.iter().flat_map(|p| p.events.iter()) {
            if let What::Move { x, y, .. } | What::TouchStart { x, y, .. } = event.what {
                assert!(
                    (0..=start.width).contains(&x) && (0..=start.height).contains(&y),
                    "{verdict}: {x},{y} outside {}x{}",
                    start.width,
                    start.height
                );
            }
        }
    }
}
