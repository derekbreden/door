//! The private analysis site: server-rendered pages and JSON over the analysis database.
//!
//! [`router`] serves every page. It assumes the caller has already signed the visitor in;
//! another crate wraps it with authentication. Every response carries a strict
//! Content-Security-Policy (inline style and script allowed by hash only), `X-Frame-Options:
//! DENY`, `Referrer-Policy: no-referrer` and `Cache-Control: no-store`. Nothing sets cookies and
//! nothing is fetched from anywhere else.
//!
//! # Pages
//!
//! | Path | What it shows |
//! | --- | --- |
//! | `/` | Overview of every site: a line chart of everything recorded, then one per domain, then the numbers; `?range=30d\|7d\|24h` (30 days when absent; `1d` also means 24 hours) |
//! | `/sites/{site}` | The same for one site, plus entry and exit pages, downloads and how far people got through audio, video and PDFs |
//! | `/hands` | Who is a person: everything that said it was a browser by how far it got, the latest recordings of pointer movement, browsers no hand was seen on, pretenders and automated browsers; filter `site` |
//! | `/visits` | Visits; filters `site`, `kind` (`people`, `browser`, `pretender`, `automated`, `ai_user`, `ai_search`, `ai_train`, `preview`, `other`), `agent`, `path`, `from`, `before` |
//! | `/visits/{id}` | One visit as a timeline, with everything known about the visitor, why it is the kind it is, and what its pages recorded |
//! | `/machines` | Crawlers, AI agents, previews, monitors, tools and probes, and what each read |
//! | `/connections` | TLS and HTTP versions, fingerprints, claimed versus guessed systems, round trips, connections without requests; `?ja4=` narrows to one fingerprint |
//! | `/trouble` | Missing pages, probes, slow answers, abandoned downloads, server errors |
//! | `/records/{id}` | One raw record |
//! | `/ask` | Read-only SQL (`GET ?sql=` or `POST` form field `sql`) |
//! | `/live` | HTML fragment of the latest activity (`?site=`), used by the overview to refresh itself |
//!
//! # JSON for scripts and agents
//!
//! All timestamps in JSON are unix seconds unless a field name ends in `_ts` and comes straight
//! from the database, where they are unix microseconds as stored. Field names are stable; new
//! fields may be added.
//!
//! * `GET /api/overview?range=30d|7d|24h` — the overview: `totals` (`people`, `visits`,
//!   `pages`, `ai_user`, `ai_search`, `ai_train`, `previews`, `other`), `previous` (the same
//!   for the window just before), `series` (`bucket_seconds`, `starts`, `people`, `machines`),
//!   `activity` (`bucket_seconds`, `starts`, and per bucket `everything`, `people`, `ai`,
//!   `other_machines`, `probes`: every request plus every connection without one, the four
//!   adding up to `everything`), `domains` (the same per site, busiest first, with `site`,
//!   `domain`, `total`, `people`, `pages`; `none` last), `sites`, `top_pages`,
//!   `linking_sites`, `arrivals`, `campaigns`, `countries`, `cities`, `devices`, `browsers`,
//!   `systems`, `latest` (`ts` in microseconds).
//! * `GET /api/sites/{site}?range=...` — the same for one site, plus `entry_pages`,
//!   `exit_pages`, `pages_per_visit`, `files`, and `media` (per file: `path`, `size`,
//!   `people`, `median_share` 0–1, `bands` counting visits that received under 10%, 10–25%,
//!   25–50%, 50–75%, 75–95% and 95% or more of the file).
//! * `POST /api/query` with `{"sql": "SELECT ..."}` — one read-only `SELECT`, `WITH` or
//!   `EXPLAIN`; at most 1,000 rows and 5 seconds. Answers
//!   `{"columns": [...], "rows": [[...]], "truncated": bool, "elapsed_ms": n}`, or
//!   `{"error": "..."}` with status 400 (refused or invalid), 408 (too slow) or 503 (no database).
//! * `GET /health` — `{"status": "ok"|"missing"|"error", "newest_request_ts",
//!   "newest_request_age_seconds", "newest_connection_ts", "requests", "connections", "visits",
//!   "ingested_objects"}` (timestamps in unix seconds).

#![forbid(unsafe_code)]

mod ask;
mod chart;
mod connections;
mod db;
mod fmt;
mod hands;
mod html;
mod machines;
mod overview;
mod records;
mod trouble;
mod visits;

#[doc(hidden)]
pub mod fixture;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Form, Json};
use base64::Engine as _;
use rusqlite::Connection;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::db::{DbError, Range};
use crate::html::{Frame, Nav};

pub struct UiOptions {
    pub db_path: PathBuf,
    /// Shown in the header and page titles, e.g. `derekbreden.com`.
    pub title: String,
    /// Shown in the footer when set, e.g. the credit line a location database requires.
    pub geo_attribution: Option<String>,
}

struct Shared {
    options: UiOptions,
    csp: HeaderValue,
}

type St = State<Arc<Shared>>;
type Params = Query<HashMap<String, String>>;

/// How long a page may spend in the database before it is stopped.
const PAGE_LIMIT: Duration = Duration::from_secs(15);

fn csp() -> HeaderValue {
    let hash =
        |s: &str| base64::engine::general_purpose::STANDARD.encode(Sha256::digest(s.as_bytes()));
    let value = format!(
        "default-src 'none'; style-src 'sha256-{}'; script-src 'sha256-{}'; img-src 'self' data:; \
         connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        hash(html::CSS),
        hash(html::JS)
    );
    HeaderValue::from_str(&value).unwrap_or(HeaderValue::from_static("default-src 'none'"))
}

/// Every route assumes the caller is already signed in (another crate wraps this router with
/// authentication).
pub fn router(options: UiOptions) -> Router {
    let shared = Arc::new(Shared {
        options,
        csp: csp(),
    });
    Router::new()
        .route("/", get(overview_page))
        .route("/sites/{site}", get(site_page))
        .route("/live", get(live))
        .route("/hands", get(hands_page))
        .route("/visits", get(visits_page))
        .route("/visits/{id}", get(visit_page))
        .route("/machines", get(machines_page))
        .route("/connections", get(connections_page))
        .route("/trouble", get(trouble_page))
        .route("/records/{id}", get(record_page))
        .route("/ask", get(ask_get).post(ask_post))
        .route("/api/overview", get(api_overview))
        .route("/api/sites/{site}", get(api_site))
        .route("/api/query", post(api_query))
        .route("/health", get(health))
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(
            shared.clone(),
            security_headers,
        ))
        .with_state(shared)
}

async fn security_headers(State(shared): St, req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(header::CONTENT_SECURITY_POLICY, shared.csp.clone());
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    res
}

fn param(q: &HashMap<String, String>, k: &str) -> Option<String> {
    q.get(k)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Renders a page: `f` runs on a blocking thread with a read-only connection and returns the
/// page title and body; the frame (header, site menu, footer) is added around it.
async fn render<F>(
    shared: Arc<Shared>,
    nav: Nav,
    range: Range,
    site: Option<String>,
    f: F,
) -> Response
where
    F: FnOnce(&Connection, &[db::Site], i64) -> Result<(String, String), DbError> + Send + 'static,
{
    let now = db::now_us();
    let path = shared.options.db_path.clone();
    let result = db::run(path, PAGE_LIMIT, move |conn| {
        let sites = db::sites(conn)?;
        let newest = db::one(conn, "SELECT MAX(ts) FROM requests", [], |r| {
            Ok(db::n(r, 0))
        })?
        .flatten();
        let (title, body) = f(conn, &sites, now)?;
        Ok((sites, newest, title, body))
    })
    .await;
    let opts = &shared.options;
    let (status, sites, newest, title, body) = match result {
        Ok((sites, newest, title, body)) => (StatusCode::OK, sites, newest, title, body),
        Err(e) => {
            let (status, title, text) = describe(&e);
            (
                status,
                Vec::new(),
                None,
                title.to_string(),
                format!(
                    "<div class=\"head\"><div><h1>{}</h1><p>{}</p></div></div><p><a href=\"/\">Back to the overview</a></p>",
                    fmt::esc(title),
                    fmt::esc(&text)
                ),
            )
        }
    };
    let frame = Frame {
        title: &opts.title,
        geo_attribution: opts.geo_attribution.as_deref(),
        sites: &sites,
        now,
        newest,
        site: site.as_deref(),
        range,
    };
    (status, Html(html::page(&frame, nav, &title, &body))).into_response()
}

fn describe(e: &DbError) -> (StatusCode, &'static str, String) {
    match e {
        DbError::Missing(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "No data yet",
            "The analysis database has not been built yet. It appears after the first records are shipped and analysed.".into(),
        ),
        DbError::NotFound(m) => (StatusCode::NOT_FOUND, "Not found", m.clone()),
        DbError::TimedOut(s) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "Taking too long",
            format!("This page needed more than {s} seconds of database time and was stopped. Try a shorter time range."),
        ),
        DbError::Rejected(m) => (StatusCode::BAD_REQUEST, "Not allowed", m.clone()),
        other => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Something went wrong",
            other.to_string(),
        ),
    }
}

async fn overview_page(State(s): St, Query(q): Params) -> Response {
    let range = Range::parse(q.get("range").map(String::as_str));
    render(s, Nav::Overview, range, None, move |c, _, now| {
        let o = overview::gather(c, None, range, now)?;
        Ok(("Overview".into(), overview::render(&o, range, now)))
    })
    .await
}

async fn site_page(State(s): St, Path(site): Path<String>, Query(q): Params) -> Response {
    let range = Range::parse(q.get("range").map(String::as_str));
    let name = site.clone();
    render(s, Nav::Overview, range, Some(site), move |c, _, now| {
        let o = overview::gather(c, Some(&name), range, now)?;
        let title = o.domain.clone().unwrap_or_else(|| name.clone());
        Ok((title, overview::render(&o, range, now)))
    })
    .await
}

async fn live(State(s): St, Query(q): Params) -> Response {
    let site = param(&q, "site");
    let now = db::now_us();
    let path = s.options.db_path.clone();
    let result = db::run(path, PAGE_LIMIT, move |c| {
        overview::latest(c, site.as_deref(), 25)
    })
    .await;
    match result {
        Ok(items) => Html(overview::render_latest(&items, now)).into_response(),
        Err(e) => {
            let (status, _, text) = describe(&e);
            (status, Html(html::empty(&text))).into_response()
        }
    }
}

async fn visits_page(State(s): St, Query(q): Params) -> Response {
    let range = Range::parse(q.get("range").map(String::as_str));
    let filter = visits::Filter {
        range,
        site: param(&q, "site"),
        kind: visits::kind_key(q.get("kind").map(String::as_str)),
        agent: param(&q, "agent"),
        from: param(&q, "from"),
        path: param(&q, "path"),
        before: param(&q, "before").and_then(|b| b.parse().ok()),
    };
    let site = filter.site.clone();
    render(s, Nav::Visits, range, site, move |c, sites, now| {
        visits::list(c, &filter, sites, now)
    })
    .await
}

async fn visit_page(State(s): St, Path(id): Path<String>, Query(q): Params) -> Response {
    let range = Range::parse(q.get("range").map(String::as_str));
    render(s, Nav::Visits, range, None, move |c, _, now| {
        visits::detail(c, &id, now)
    })
    .await
}

async fn hands_page(State(s): St, Query(q): Params) -> Response {
    let range = Range::parse(q.get("range").map(String::as_str));
    let site = param(&q, "site");
    let name = site.clone();
    render(s, Nav::People, range, site, move |c, _, now| {
        hands::page(c, range, name.as_deref(), now)
    })
    .await
}

async fn machines_page(State(s): St, Query(q): Params) -> Response {
    let range = Range::parse(q.get("range").map(String::as_str));
    render(s, Nav::Machines, range, None, move |c, _, now| {
        machines::page(c, range, now)
    })
    .await
}

async fn connections_page(State(s): St, Query(q): Params) -> Response {
    let range = Range::parse(q.get("range").map(String::as_str));
    let ja4 = param(&q, "ja4");
    render(s, Nav::Connections, range, None, move |c, _, now| {
        connections::page(c, range, ja4.as_deref(), now)
    })
    .await
}

async fn trouble_page(State(s): St, Query(q): Params) -> Response {
    let range = Range::parse(q.get("range").map(String::as_str));
    let site = param(&q, "site");
    let s2 = site.clone();
    render(s, Nav::Trouble, range, site, move |c, _, now| {
        trouble::page(c, range, s2.as_deref(), now)
    })
    .await
}

async fn record_page(State(s): St, Path(id): Path<String>, Query(q): Params) -> Response {
    let range = Range::parse(q.get("range").map(String::as_str));
    render(s, Nav::None, range, None, move |c, _, now| {
        records::page(c, &id, now)
    })
    .await
}

async fn ask_page(s: Arc<Shared>, q: &HashMap<String, String>, sql: Option<String>) -> Response {
    let range = Range::parse(q.get("range").map(String::as_str));
    let path = s.options.db_path.clone();
    // The question runs under its own, shorter limit; the frame queries are cheap.
    let answer = match sql.clone().filter(|v| !v.trim().is_empty()) {
        Some(sql) => Some(db::run(path, ask::TIME_LIMIT, move |c| ask::execute(c, &sql)).await),
        None => None,
    };
    render(s, Nav::Ask, range, None, move |c, _, _| {
        ask::page(c, sql.as_deref(), answer)
    })
    .await
}

async fn ask_get(State(s): St, Query(q): Params) -> Response {
    let sql = q.get("sql").cloned();
    ask_page(s, &q, sql).await
}

async fn ask_post(
    State(s): St,
    Query(q): Params,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let sql = form.get("sql").cloned();
    ask_page(s, &q, sql).await
}

fn json_error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

fn api_error(e: &DbError) -> Response {
    let status = match e {
        DbError::Missing(_) => StatusCode::SERVICE_UNAVAILABLE,
        DbError::Rejected(_) | DbError::Sqlite(_) => StatusCode::BAD_REQUEST,
        DbError::TimedOut(_) => StatusCode::REQUEST_TIMEOUT,
        DbError::NotFound(_) => StatusCode::NOT_FOUND,
        DbError::Worker => StatusCode::INTERNAL_SERVER_ERROR,
    };
    json_error(status, &e.to_string())
}

async fn api_overview(State(s): St, Query(q): Params) -> Response {
    let range = Range::parse(q.get("range").map(String::as_str));
    let path = s.options.db_path.clone();
    match db::run(path, PAGE_LIMIT, move |c| {
        overview::gather(c, None, range, db::now_us())
    })
    .await
    {
        Ok(o) => Json(o).into_response(),
        Err(e) => api_error(&e),
    }
}

async fn api_site(State(s): St, Path(site): Path<String>, Query(q): Params) -> Response {
    let range = Range::parse(q.get("range").map(String::as_str));
    let path = s.options.db_path.clone();
    match db::run(path, PAGE_LIMIT, move |c| {
        overview::gather(c, Some(&site), range, db::now_us())
    })
    .await
    {
        Ok(o) => Json(o).into_response(),
        Err(e) => api_error(&e),
    }
}

async fn api_query(State(s): St, body: Option<Json<serde_json::Value>>) -> Response {
    let Some(sql) = body
        .as_ref()
        .and_then(|b| b.get("sql"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
    else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "send JSON like {\"sql\": \"SELECT ...\"}",
        );
    };
    let path = s.options.db_path.clone();
    match db::run(path, ask::TIME_LIMIT, move |c| ask::execute(c, &sql)).await {
        Ok(r) => Json(r).into_response(),
        Err(e) => api_error(&e),
    }
}

async fn health(State(s): St) -> Response {
    let path = s.options.db_path.clone();
    let now = db::now_us();
    let result = db::run(path, PAGE_LIMIT, move |c| {
        let count = |sql: &str| -> Result<i64, DbError> {
            Ok(db::one(c, sql, [], |r| Ok(db::z(r, 0)))?.unwrap_or(0))
        };
        let max = |sql: &str| -> Result<Option<i64>, DbError> {
            Ok(db::one(c, sql, [], |r| Ok(db::n(r, 0)))?.flatten())
        };
        let newest = max("SELECT MAX(ts) FROM requests")?;
        Ok(json!({
            "status": "ok",
            "newest_request_ts": newest.map(|t| t / 1_000_000),
            "newest_request_age_seconds": newest.map(|t| (now - t) / 1_000_000),
            "newest_connection_ts": max("SELECT MAX(ts) FROM connections")?.map(|t| t / 1_000_000),
            "requests": count("SELECT COUNT(*) FROM requests")?,
            "connections": count("SELECT COUNT(*) FROM connections")?,
            "visits": count("SELECT COUNT(*) FROM visits")?,
            "ingested_objects": count("SELECT COUNT(*) FROM ingested_objects")?,
        }))
    })
    .await;
    match result {
        Ok(v) => Json(v).into_response(),
        Err(DbError::Missing(_)) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "missing" })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "error", "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn not_found(State(s): St, Query(q): Params) -> Response {
    let range = Range::parse(q.get("range").map(String::as_str));
    render(s, Nav::None, range, None, |_, _, _| {
        Err(DbError::NotFound(
            "There is no page at this address.".into(),
        ))
    })
    .await
}

#[cfg(test)]
mod tests;
