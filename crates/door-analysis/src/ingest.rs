//! Writing batch objects into the database: one object, one transaction.

use std::io::Read;
use std::path::Path;

use door_record::address::net_base;
use door_record::{Crawler, Kind, Record};
use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension, Transaction, params, params_from_iter};

use crate::agent::{self, classify_agent, classify_user_agent};
use crate::derive::{
    bare_content_type, day_of, os_guess, query_param, referer_kind, request_kind, url_host,
};
use crate::geo::{GEO_ATTRIBUTION, GeoInfo, Locator, network_kind};
use crate::hand::{self, Seen};
use crate::shape;
use crate::ua::parse_user_agent;
use crate::{AnalysisError, SCHEMA};

/// Requests with one visitor stand-in belong to one visit while no gap exceeds this.
pub const VISIT_GAP_US: i64 = 30 * 60 * 1_000_000;

/// The layout `schema.sql` describes and the rules its rows were made by, stored as
/// `meta.schema_version`. A database stamped with anything else is emptied when opened, and
/// ingest rebuilds it from the record files. Raise it when the layout changes, and when a rule
/// that decides what a row says changes ([`crate::hand::clears_bar`], [`crate::shape`]), so
/// that every past record is judged by the rule as it now stands.
pub(crate) const DB_VERSION: &str = "4";

/// Every table `schema.sql` creates.
const TABLES: [&str; 8] = [
    "requests",
    "connections",
    "closes",
    "visits",
    "hand_pieces",
    "hands",
    "ingested_objects",
    "meta",
];

/// A batch object never legitimately decompresses to more than this.
const MAX_OBJECT_BYTES: u64 = 1 << 30;

/// Opens the database for writing: WAL so readers in other processes never block on the
/// writer, `synchronous=NORMAL` because the database is a cache that can be rebuilt.
pub(crate) fn open_db(path: &Path) -> Result<Connection, AnalysisError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let conn = Connection::open(path)?;
    conn.busy_timeout(std::time::Duration::from_secs(10))?;
    let _mode: String = conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    empty_if_outdated(&conn)?;
    conn.execute_batch(SCHEMA)?;
    conn.execute(
        "INSERT OR REPLACE INTO meta (k, v) VALUES ('schema_version', ?1), ('geo_attribution', ?2)",
        params![DB_VERSION, GEO_ATTRIBUTION],
    )?;
    Ok(conn)
}

/// Drops every table of a database built to another layout. `CREATE TABLE IF NOT EXISTS`
/// would otherwise keep the old columns, and an earlier layout held full addresses.
fn empty_if_outdated(conn: &Connection) -> Result<(), AnalysisError> {
    let present: Vec<String> = {
        let mut stmt = conn.prepare("SELECT name FROM sqlite_master WHERE type = 'table'")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .filter(|name| TABLES.contains(&name.as_str()))
            .collect()
    };
    if present.is_empty() {
        return Ok(());
    }
    let version: Option<String> = if present.iter().any(|t| t == "meta") {
        conn.query_row(
            "SELECT CAST(v AS TEXT) FROM meta WHERE k = 'schema_version'",
            [],
            |r| r.get(0),
        )
        .optional()?
        .flatten()
    } else {
        None
    };
    if version.as_deref() == Some(DB_VERSION) {
        return Ok(());
    }
    tracing::info!(
        found = version.as_deref().unwrap_or("none"),
        want = DB_VERSION,
        "analysis database has another layout; emptying it to rebuild from the record files"
    );
    let drops: String = TABLES
        .iter()
        .map(|t| format!("DROP TABLE IF EXISTS {t};"))
        .collect();
    conn.execute_batch(&format!("BEGIN; {drops} COMMIT;"))?;
    // The dropped rows held full addresses and would stay in the file's free pages and in the
    // write-ahead log: rewrite the file, then fold the log into it and cut the log to nothing.
    conn.execute_batch("VACUUM")?;
    let _: (i64, i64, i64) = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
    })?;
    Ok(())
}

/// The record's own stand-in, when it carries one.
fn visitor_of(rec: &Record) -> Option<String> {
    rec.visitor.clone().filter(|v| !v.is_empty())
}

/// Where the record came from: the answer it carries, else a lookup of the first address of
/// its block.
fn locate(rec: &Record, locator: Option<&Locator>) -> GeoInfo {
    if let Some(origin) = rec.origin.as_ref().filter(|o| !o.is_empty()) {
        return GeoInfo::from_origin(origin);
    }
    match (locator, net_base(&rec.conn.net)) {
        (Some(locator), Some(addr)) => locator.lookup(addr),
        _ => GeoInfo {
            network_kind: network_kind(None, None),
            ..GeoInfo::default()
        },
    }
}

/// What one object contributed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ObjectResult {
    pub records: u64,
    pub requests: u64,
    pub connections: u64,
    /// Pieces of recordings.
    pub pieces: u64,
    pub duplicates: u64,
    pub bad_lines: u64,
}

/// Decompresses a batch and parses one record per line. A truncated or corrupt stream yields
/// the complete lines before the damage; lines that are not records are counted and skipped.
pub(crate) fn decode_object(data: &[u8]) -> (Vec<(Record, String)>, u64) {
    let mut text = Vec::new();
    match zstd::stream::read::Decoder::new(data) {
        Ok(decoder) => {
            let mut limited = decoder.take(MAX_OBJECT_BYTES);
            if let Err(err) = limited.read_to_end(&mut text) {
                tracing::warn!(%err, kept = text.len(), "batch object decompressed only in part");
                // The last line is likely cut short.
                if let Some(end) = text.iter().rposition(|b| *b == b'\n') {
                    text.truncate(end + 1);
                } else {
                    text.clear();
                }
            }
        }
        Err(err) => tracing::warn!(%err, "batch object is not zstd"),
    }
    let mut records = Vec::new();
    let mut bad = 0;
    for line in text.split(|b| *b == b'\n') {
        let Ok(line) = std::str::from_utf8(line) else {
            bad += 1;
            continue;
        };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        match Record::from_line(line) {
            Ok(record) => records.push((record, line.to_string())),
            Err(_) => bad += 1,
        }
    }
    (records, bad)
}

/// Writes every record of one batch object and marks the object ingested, in one transaction.
pub(crate) fn ingest_object(
    conn: &mut Connection,
    locator: Option<&Locator>,
    key: &str,
    data: &[u8],
    now_us: i64,
) -> Result<ObjectResult, AnalysisError> {
    let (records, bad_lines) = decode_object(data);
    let tx = conn.transaction()?;
    let mut result = ObjectResult {
        bad_lines,
        ..ObjectResult::default()
    };
    for (record, raw) in &records {
        result.records += 1;
        if is_own_traffic(record) {
            continue;
        }
        let inserted = match record.kind {
            Kind::Request if is_hand_post(record) => {
                let fresh = insert_hand_piece(&tx, record, raw)?;
                result.pieces += u64::from(fresh);
                fresh
            }
            Kind::Request => {
                let fresh = insert_request(&tx, locator, record, raw)?;
                result.requests += u64::from(fresh);
                fresh
            }
            Kind::Connection if record.end.as_ref().is_some_and(|end| end.requests > 0) => {
                let fresh = insert_close(&tx, record, raw)?;
                result.connections += u64::from(fresh);
                fresh
            }
            Kind::Connection => {
                let fresh = insert_connection(&tx, locator, record, raw)?;
                result.connections += u64::from(fresh);
                fresh
            }
        };
        result.duplicates += u64::from(!inserted);
    }
    tx.execute(
        "INSERT OR REPLACE INTO ingested_objects (key, records, ingested_ts) VALUES (?1, ?2, ?3)",
        params![key, clamp(result.records), now_us],
    )?;
    tx.commit()?;
    Ok(result)
}

/// Site names the server gives to requests for itself rather than for one of the sites it
/// hosts: the analysis site, a machine's own hostname, and certificate validation.
const OWN_SITES: [&str; 3] = ["analysis", "node", "door"];

/// The server's own traffic: anything addressed to the analysis site or to a machine's own
/// name (the owner reading the analysis, health checks, and whatever crawls those names),
/// and certificate authorities validating a name. It stays in the record files and is left
/// out of the visitor database, which is about the hosted sites.
fn is_own_traffic(record: &Record) -> bool {
    record.route.as_ref().is_some_and(|route| {
        OWN_SITES.contains(&route.site.as_str())
            || matches!(route.handler.as_str(), "analysis" | "health" | "acme")
    })
}

/// A post to the place a page's recorder sends its pieces. It is a row of `hand_pieces`, not
/// of `requests`: it is the measuring of a page view, not something the visitor asked for.
fn is_hand_post(record: &Record) -> bool {
    record.hand.is_some()
        || (record.route.as_ref().is_some_and(|route| {
            route.handler == "hand" && route.detail.as_deref() == Some("piece")
        }) && record
            .req
            .as_ref()
            .is_some_and(|req| req.method.eq_ignore_ascii_case("POST")))
}

fn clamp(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn text(v: Option<&str>) -> Value {
    match v {
        Some(s) if !s.is_empty() => Value::Text(s.to_string()),
        _ => Value::Null,
    }
}

fn owned(v: Option<String>) -> Value {
    text(v.as_deref())
}

fn int(v: Option<i64>) -> Value {
    v.map_or(Value::Null, Value::Integer)
}

fn real(v: Option<f64>) -> Value {
    v.map_or(Value::Null, Value::Real)
}

fn insert_row(
    tx: &Transaction<'_>,
    table: &str,
    cols: &[(&str, Value)],
) -> Result<bool, AnalysisError> {
    let names: Vec<&str> = cols.iter().map(|(n, _)| *n).collect();
    let marks: Vec<String> = (1..=cols.len()).map(|i| format!("?{i}")).collect();
    let sql = format!(
        "INSERT OR IGNORE INTO {table} ({}) VALUES ({})",
        names.join(", "),
        marks.join(", ")
    );
    let mut stmt = tx.prepare_cached(&sql)?;
    let changed = stmt.execute(params_from_iter(cols.iter().map(|(_, v)| v)))?;
    Ok(changed > 0)
}

fn insert_request(
    tx: &Transaction<'_>,
    locator: Option<&Locator>,
    rec: &Record,
    raw: &str,
) -> Result<bool, AnalysisError> {
    let req = rec.req.clone().unwrap_or_default();
    let resp = rec.resp.as_ref();
    let ua = rec.header("user-agent");
    let referer = rec.header("referer");
    let host = Some(req.authority.as_str()).filter(|h| !h.is_empty());
    let referer_host = referer.and_then(url_host);
    let status = resp.map(|r| r.status).unwrap_or(0);
    let content_type = resp
        .and_then(|r| {
            r.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        })
        .and_then(|(_, v)| bare_content_type(v));
    let dest = rec.header("sec-fetch-dest");
    let route = rec.route.as_ref();
    let kind = if resp.is_some() {
        request_kind(
            status,
            &req.method,
            &req.path,
            content_type.as_deref(),
            dest,
        )
    } else {
        "other"
    };
    let mut agent = classify_agent(ua, &req.method, &req.path);
    // A request for a hostname this server does not answer for is not a visit to any site,
    // whatever browser it claims to be: it is something walking the address space.
    if rec.route.as_ref().is_some_and(|route| route.site == "none")
        && matches!(agent.class, agent::BROWSER | agent::UNKNOWN)
    {
        agent.class = agent::PROBE;
    }
    // What the connection itself says, set against the browser the user agent names. The
    // names come from the user agent alone here: a client hint is one more thing a pretender
    // can send.
    let says_browser = ua.is_some_and(|ua| classify_user_agent(ua).class == agent::BROWSER);
    let engine = shape::connection_engine(rec);
    let software = shape::software(rec);
    let via = shape::via(rec);
    let claim = if says_browser {
        let named = parse_user_agent(ua.unwrap_or(""), None, None);
        shape::claim(rec, named.browser.as_deref(), named.os.as_deref())
    } else {
        None
    };
    // Until its visit decides otherwise, a request that names a browser and connects like
    // something else is a pretender's.
    if agent.class == agent::BROWSER && matches!(claim, Some(shape::OTHER | shape::NONE)) {
        agent.class = agent::PRETENDER;
        agent.name = software.map(str::to_string);
    }
    let crawler = rec.crawler.as_ref();
    let verdict = crawler
        .map(|c| c.verdict.as_str())
        .filter(|v| !v.is_empty());
    // A crawler's name from an address its operator does not crawl from is someone hiding
    // behind it.
    if verdict == Some(Crawler::IMPOSTOR) {
        agent.class = agent::PROBE;
    }
    if agent.name.is_none() {
        agent.name = crawler.map(|c| c.name.clone()).filter(|n| !n.is_empty());
    }
    let platform = rec.header("sec-ch-ua-platform");
    let mobile = rec.header("sec-ch-ua-mobile");
    let brands = rec.header("sec-ch-ua");
    let mut info = parse_user_agent(ua.unwrap_or(""), platform, mobile);
    if info.browser.as_deref() == Some("Chrome") && brands.is_some_and(|b| b.contains("\"Brave\""))
    {
        info.browser = Some("Brave".into());
    }
    let location = locate(rec, locator);
    let site = route.map(|r| r.site.as_str()).unwrap_or("");
    let visitor = visitor_of(rec);
    let query = req.query.as_deref();
    let conditional =
        rec.header("if-none-match").is_some() || rec.header("if-modified-since").is_some();
    let tls = rec.tls.as_ref();
    let hello = tls.and_then(|t| t.hello.as_ref());
    let syn = rec.syn.as_ref();
    let rkind = referer_kind(referer_host.as_deref(), host);
    let utm_source = query_param(query, "utm_source");
    let utm_medium = query_param(query, "utm_medium");
    let utm_campaign = query_param(query, "utm_campaign");
    let resp_bytes = resp.map(|r| clamp(r.body_bytes));

    let cols: Vec<(&str, Value)> = vec![
        ("id", Value::Text(rec.id.clone())),
        ("ts", Value::Integer(rec.ts)),
        ("day", Value::Text(day_of(rec.ts))),
        ("node", Value::Text(rec.node.clone())),
        ("site", text(route.map(|r| r.site.as_str()))),
        ("handler", text(route.map(|r| r.handler.as_str()))),
        ("host", text(host)),
        ("method", text(Some(&req.method))),
        ("path", text(Some(&req.path))),
        ("query", text(query)),
        ("scheme", text(Some(&req.scheme))),
        ("http_version", text(Some(&req.version))),
        ("status", int(resp.map(|r| i64::from(r.status)))),
        ("req_bytes", Value::Integer(clamp(req.body_bytes))),
        ("resp_bytes", int(resp_bytes)),
        ("resp_completed", int(resp.map(|r| i64::from(r.completed)))),
        ("ttfb_us", int(resp.map(|r| clamp(r.ttfb_us)))),
        ("total_us", int(resp.map(|r| clamp(r.total_us)))),
        ("content_type", owned(content_type.clone())),
        ("kind", text(Some(kind))),
        ("net", text(Some(&rec.conn.net))),
        ("visitor", owned(visitor.clone())),
        ("port", Value::Integer(i64::from(rec.conn.port))),
        ("conn_id", text(Some(&rec.conn.id))),
        ("conn_seq", Value::Integer(i64::from(rec.conn.seq))),
        ("ua", text(ua)),
        ("referer", text(referer)),
        ("referer_host", owned(referer_host.clone())),
        ("accept_language", text(rec.header("accept-language"))),
        ("sec_fetch_site", text(rec.header("sec-fetch-site"))),
        ("sec_fetch_mode", text(rec.header("sec-fetch-mode"))),
        ("sec_fetch_dest", text(dest)),
        ("sec_fetch_user", text(rec.header("sec-fetch-user"))),
        ("range_header", text(rec.header("range"))),
        ("conditional", Value::Integer(i64::from(conditional))),
        ("utm_source", owned(utm_source.clone())),
        ("utm_medium", owned(utm_medium.clone())),
        ("utm_campaign", owned(utm_campaign.clone())),
        ("agent_class", text(Some(agent.class))),
        ("agent_name", owned(agent.name.clone())),
        ("crawler_verdict", text(verdict)),
        (
            "crawler_operator",
            text(crawler.map(|c| c.operator.as_str())),
        ),
        ("browser", owned(info.browser.clone())),
        ("browser_version", owned(info.version.clone())),
        ("os", owned(info.os.clone())),
        ("device", text(Some(info.device))),
        ("country", owned(location.country.clone())),
        ("region", owned(location.region.clone())),
        ("city", owned(location.city.clone())),
        ("lat", real(location.lat)),
        ("lon", real(location.lon)),
        ("timezone", owned(location.timezone.clone())),
        ("asn", int(location.asn.map(i64::from))),
        ("as_org", owned(location.as_org.clone())),
        ("network_kind", text(Some(location.network_kind))),
        ("tls_version", text(tls.map(|t| t.version.as_str()))),
        ("tls_cipher", text(tls.map(|t| t.cipher.as_str()))),
        ("alpn", text(tls.and_then(|t| t.alpn.as_deref()))),
        (
            "sni",
            text(tls.and_then(|t| t.sni.as_deref().or(hello.and_then(|h| h.sni.as_deref())))),
        ),
        ("ja3_hash", text(hello.map(|h| h.ja3_hash.as_str()))),
        ("ja4", text(hello.map(|h| h.ja4.as_str()))),
        (
            "h2_fingerprint",
            text(rec.h2.as_ref().map(|h| h.fingerprint.as_str())),
        ),
        ("syn_ttl", int(syn.map(|s| i64::from(s.ttl)))),
        ("syn_window", int(syn.map(|s| i64::from(s.window)))),
        ("syn_mss", int(syn.and_then(|s| s.mss).map(i64::from))),
        ("syn_options", text(syn.map(|s| s.options.as_str()))),
        ("os_guess", text(syn.and_then(os_guess))),
        ("rtt_us", int(rec.tcp.as_ref().map(|t| i64::from(t.rtt_us)))),
        ("visit_id", Value::Null),
        ("raw", Value::Text(raw.to_string())),
        ("os_version", owned(info.os_version.clone())),
        ("referer_kind", text(rkind)),
        ("utm_term", owned(query_param(query, "utm_term"))),
        ("utm_content", owned(query_param(query, "utm_content"))),
        ("accept", text(rec.header("accept"))),
        ("accept_encoding", text(rec.header("accept-encoding"))),
        ("sec_ch_ua", text(brands)),
        ("sec_ch_ua_platform", text(platform)),
        ("sec_ch_ua_mobile", text(mobile)),
        ("local_port", Value::Integer(i64::from(rec.conn.local_port))),
        (
            "route_detail",
            text(route.and_then(|r| r.detail.as_deref())),
        ),
        ("tls_handshake_us", int(tls.map(|t| clamp(t.handshake_us)))),
        ("tls_ech", int(hello.map(|h| i64::from(h.ech)))),
        ("continent", owned(location.continent.clone())),
        (
            "min_rtt_us",
            int(rec.tcp.as_ref().map(|t| i64::from(t.min_rtt_us))),
        ),
        (
            "total_retrans",
            int(rec.tcp.as_ref().map(|t| i64::from(t.total_retrans))),
        ),
        ("syn_df", int(syn.map(|s| i64::from(s.df)))),
        ("syn_wscale", int(syn.and_then(|s| s.wscale).map(i64::from))),
        ("conn_engine", text(engine.map(shape::Engine::name))),
        ("claim", text(claim)),
        ("via", text(via)),
        ("software", text(software)),
    ];
    if !insert_row(tx, "requests", &cols)? {
        return Ok(false);
    }
    let input = VisitInput {
        id: rec.id.clone(),
        ts: rec.ts,
        site: Some(site.to_string()).filter(|s| !s.is_empty()),
        net: Some(rec.conn.net.clone()).filter(|s| !s.is_empty()),
        visitor,
        ua: ua.map(str::to_string).filter(|s| !s.is_empty()),
        agent_class: Some(agent.class.to_string()),
        crawler_verdict: verdict.map(str::to_string),
        kind: Some(kind.to_string()),
        path: Some(req.path.clone()).filter(|s| !s.is_empty()),
        referer: referer.map(str::to_string).filter(|s| !s.is_empty()),
        referer_host,
        referer_kind: rkind.map(str::to_string),
        utm_source,
        utm_medium,
        utm_campaign,
        country: location.country,
        region: location.region,
        city: location.city,
        browser: info.browser,
        os: info.os,
        device: Some(info.device.to_string()),
        asn: location.asn.map(i64::from),
        as_org: location.as_org,
        network_kind: Some(location.network_kind.to_string()),
        resp_bytes: resp_bytes.unwrap_or(0),
        claim: claim.map(str::to_string),
        via: via.map(str::to_string),
    };
    attach_visit(tx, &input)?;
    Ok(true)
}

fn insert_connection(
    tx: &Transaction<'_>,
    locator: Option<&Locator>,
    rec: &Record,
    raw: &str,
) -> Result<bool, AnalysisError> {
    let location = locate(rec, locator);
    let tls = rec.tls.as_ref();
    let hello = tls.and_then(|t| t.hello.as_ref());
    let end = rec.end.as_ref();
    let syn = rec.syn.as_ref();
    let cols: Vec<(&str, Value)> = vec![
        ("id", Value::Text(rec.id.clone())),
        ("ts", Value::Integer(rec.ts)),
        ("day", Value::Text(day_of(rec.ts))),
        ("node", Value::Text(rec.node.clone())),
        ("net", text(Some(&rec.conn.net))),
        ("visitor", owned(visitor_of(rec))),
        ("port", Value::Integer(i64::from(rec.conn.port))),
        ("local_port", Value::Integer(i64::from(rec.conn.local_port))),
        ("outcome", text(end.map(|e| e.outcome.as_str()))),
        (
            "sni",
            text(
                tls.and_then(|t| t.sni.as_deref())
                    .or(hello.and_then(|h| h.sni.as_deref())),
            ),
        ),
        ("ja4", text(hello.map(|h| h.ja4.as_str()))),
        ("bytes_in", int(end.map(|e| clamp(e.bytes_in)))),
        ("duration_us", int(end.map(|e| clamp(e.duration_us)))),
        ("country", owned(location.country)),
        ("asn", int(location.asn.map(i64::from))),
        ("as_org", owned(location.as_org)),
        ("raw", Value::Text(raw.to_string())),
        ("region", owned(location.region)),
        ("city", owned(location.city)),
        ("network_kind", text(Some(location.network_kind))),
        ("error", text(end.and_then(|e| e.error.as_deref()))),
        (
            "first_bytes",
            text(end.and_then(|e| e.first_bytes.as_deref())),
        ),
        ("ja3_hash", text(hello.map(|h| h.ja3_hash.as_str()))),
        ("syn_ttl", int(syn.map(|s| i64::from(s.ttl)))),
        ("syn_window", int(syn.map(|s| i64::from(s.window)))),
        ("syn_options", text(syn.map(|s| s.options.as_str()))),
        ("os_guess", text(syn.and_then(os_guess))),
    ];
    insert_row(tx, "connections", &cols)
}

/// The facts about one request that a visit is built from.
#[derive(Debug, Clone, Default)]
struct VisitInput {
    id: String,
    ts: i64,
    site: Option<String>,
    net: Option<String>,
    visitor: Option<String>,
    ua: Option<String>,
    agent_class: Option<String>,
    crawler_verdict: Option<String>,
    kind: Option<String>,
    path: Option<String>,
    referer: Option<String>,
    referer_host: Option<String>,
    referer_kind: Option<String>,
    utm_source: Option<String>,
    utm_medium: Option<String>,
    utm_campaign: Option<String>,
    country: Option<String>,
    region: Option<String>,
    city: Option<String>,
    browser: Option<String>,
    os: Option<String>,
    device: Option<String>,
    asn: Option<i64>,
    as_org: Option<String>,
    network_kind: Option<String>,
    resp_bytes: i64,
    /// [`shape::claim`] for this request.
    claim: Option<String>,
    /// [`shape::via`] for this request.
    via: Option<String>,
}

/// One `visits` row. Adding a request is the same operation whether the visit is being built
/// incrementally or rebuilt from its requests, so both paths agree.
#[derive(Debug, Clone, Default, PartialEq)]
struct VisitAgg {
    id: String,
    site: Option<String>,
    net: Option<String>,
    visitor: Option<String>,
    ua: Option<String>,
    crawler_verdict: Option<String>,
    started_ts: i64,
    last_ts: i64,
    requests: i64,
    pages: i64,
    entry_path: Option<String>,
    exit_path: Option<String>,
    entry_referer: Option<String>,
    entry_referer_host: Option<String>,
    entry_referer_kind: Option<String>,
    utm_source: Option<String>,
    utm_medium: Option<String>,
    utm_campaign: Option<String>,
    country: Option<String>,
    region: Option<String>,
    city: Option<String>,
    browser: Option<String>,
    os: Option<String>,
    device: Option<String>,
    asn: Option<i64>,
    as_org: Option<String>,
    network_kind: Option<String>,
    loaded_assets: i64,
    resp_bytes: i64,
    probe_requests: i64,
    entry_ts: Option<i64>,
    exit_ts: Option<i64>,
    utm_ts: Option<i64>,
    /// Requests whose connection had the shape of the browser the user agent names, of
    /// another browser, of none.
    claim_match: i64,
    claim_other: i64,
    claim_none: i64,
    /// Requests that came through a proxy, and that did not.
    proxied: i64,
    direct: i64,
    /// The class and name on the stored row, for a visit read back from the database.
    stored: Option<(String, Option<String>)>,
}

/// What the recordings of a visit's page views add up to (`hands` rows).
#[derive(Debug, Clone, Default, PartialEq)]
struct HandState {
    /// Page views whose recorder reported.
    views: i64,
    /// One of them cleared the bar.
    hand: bool,
    /// One of them was automated, scripted or junk.
    automated: bool,
    /// Arrival of the latest piece.
    last_ts: Option<i64>,
    /// The note of the view that decides the most.
    note: Option<String>,
}

/// What a visit turned out to be.
struct Decided {
    class: &'static str,
    name: Option<String>,
    /// The reason in plain words, for a visit that says it is a browser.
    why: Option<String>,
}

/// Which requests may carry a class other than their visit's when the visit is saved.
#[derive(Clone, Copy)]
enum Sync<'a> {
    /// Only the request just added.
    Request(&'a str),
    /// None, unless the visit's class has changed: its recordings were measured again.
    Refreshed,
    /// Any: the visit was put together again from its requests.
    Rebuilt,
}

impl VisitAgg {
    fn new(id: &str, r: &VisitInput) -> VisitAgg {
        VisitAgg {
            id: id.to_string(),
            site: r.site.clone(),
            net: r.net.clone(),
            visitor: r.visitor.clone(),
            ua: r.ua.clone(),
            started_ts: r.ts,
            last_ts: r.ts,
            ..VisitAgg::default()
        }
    }

    /// Entry is the earliest page (the earliest request while there are no pages); exit is the
    /// latest page, likewise. Location and device keep the first value seen. The crawler
    /// verdict keeps the gravest seen, so it does not depend on the order requests arrive in.
    fn add(&mut self, r: &VisitInput) {
        let is_page = r.kind.as_deref() == Some("page");
        let had_pages = self.pages > 0;
        let first = self.requests == 0;
        let take_entry = first
            || if is_page {
                !had_pages || self.entry_ts.is_none_or(|t| r.ts < t)
            } else {
                !had_pages && self.entry_ts.is_none_or(|t| r.ts < t)
            };
        let take_exit = first
            || if is_page {
                !had_pages || self.exit_ts.is_none_or(|t| r.ts >= t)
            } else {
                !had_pages && self.exit_ts.is_none_or(|t| r.ts >= t)
            };
        if take_entry {
            self.entry_ts = Some(r.ts);
            self.entry_path = r.path.clone();
            self.entry_referer = r.referer.clone();
            self.entry_referer_host = r.referer_host.clone();
            self.entry_referer_kind = r.referer_kind.clone();
        }
        if take_exit {
            self.exit_ts = Some(r.ts);
            self.exit_path = r.path.clone();
        }
        let has_utm = r.utm_source.is_some() || r.utm_medium.is_some() || r.utm_campaign.is_some();
        if has_utm && self.utm_ts.is_none_or(|t| r.ts < t) {
            self.utm_ts = Some(r.ts);
            self.utm_source = r.utm_source.clone();
            self.utm_medium = r.utm_medium.clone();
            self.utm_campaign = r.utm_campaign.clone();
        }
        fn keep<T: Clone>(slot: &mut Option<T>, v: &Option<T>) {
            if slot.is_none() {
                slot.clone_from(v);
            }
        }
        keep(&mut self.country, &r.country);
        keep(&mut self.region, &r.region);
        keep(&mut self.city, &r.city);
        keep(&mut self.browser, &r.browser);
        keep(&mut self.os, &r.os);
        keep(&mut self.device, &r.device);
        keep(&mut self.asn, &r.asn);
        keep(&mut self.as_org, &r.as_org);
        keep(&mut self.network_kind, &r.network_kind);
        keep(&mut self.net, &r.net);
        if verdict_rank(r.crawler_verdict.as_deref())
            > verdict_rank(self.crawler_verdict.as_deref())
        {
            self.crawler_verdict.clone_from(&r.crawler_verdict);
        }
        self.started_ts = self.started_ts.min(r.ts);
        self.last_ts = self.last_ts.max(r.ts);
        self.requests += 1;
        self.pages += i64::from(is_page);
        if r.kind.as_deref() == Some("asset") {
            self.loaded_assets = 1;
        }
        self.resp_bytes = self.resp_bytes.saturating_add(r.resp_bytes);
        self.probe_requests += i64::from(r.agent_class.as_deref() == Some(agent::PROBE));
        match r.claim.as_deref() {
            Some(shape::MATCH) => self.claim_match += 1,
            Some(shape::OTHER) => self.claim_other += 1,
            Some(shape::NONE) => self.claim_none += 1,
            _ => {}
        }
        match r.via.as_deref() {
            Some(shape::PROXY) => self.proxied += 1,
            Some(shape::DIRECT) => self.direct += 1,
            _ => {}
        }
    }

    /// How the visit's connections compared with the browser it names: a match if any did.
    fn claim(&self) -> Option<&'static str> {
        if self.claim_match > 0 {
            Some(shape::MATCH)
        } else if self.claim_other > 0 {
            Some(shape::OTHER)
        } else if self.claim_none > 0 {
            Some(shape::NONE)
        } else {
            None
        }
    }

    fn via(&self) -> Option<&'static str> {
        if self.proxied > 0 {
            Some(shape::PROXY)
        } else if self.direct > 0 {
            Some(shape::DIRECT)
        } else {
            None
        }
    }

    /// What the visit is. A visit that used a crawler's name from addresses its operator does
    /// not list is a probe, and so is a browser-looking or generic one that went after attack
    /// paths. Otherwise a named agent is what its user agent says. A visit that says it is a
    /// browser is decided by what it did:
    ///
    /// * its browser said software was driving it, or its pointer events were a script's, or
    ///   it posted something the recorder never sends: automated;
    /// * a page of it recorded a hand: a person;
    /// * a page of it reported at all, or a connection of it had the shape of the browser it
    ///   names: a browser, no hand seen;
    /// * nothing about it is a browser's but the name: a pretender.
    fn decide(&self, hands: &HandState) -> Decided {
        let base = classify_user_agent(self.ua.as_deref().unwrap_or(""));
        let generic = matches!(
            base.class,
            agent::BROWSER | agent::UNKNOWN | agent::TOOL | agent::BOT
        );
        if self.crawler_verdict.as_deref() == Some(Crawler::IMPOSTOR)
            || (self.probe_requests > 0 && generic)
        {
            return Decided {
                class: agent::PROBE,
                name: base.name,
                why: None,
            };
        }
        if base.class != agent::BROWSER {
            return Decided {
                class: base.class,
                name: base.name,
                why: None,
            };
        }
        let decided = |class, why: String| Decided {
            class,
            name: None,
            why: Some(why),
        };
        let note = hands.note.clone().unwrap_or_default();
        if hands.automated {
            return decided(agent::AUTOMATED, note);
        }
        if hands.hand {
            return decided(agent::HUMAN, note);
        }
        if hands.views > 0 {
            // A page ran its script, so a browser engine was there, whatever carried it.
            let between = self.claim_match == 0 && self.claim_other + self.claim_none > 0;
            return decided(
                agent::BROWSER,
                if between {
                    format!(
                        "{note}; its connection is not its browser's own, so something sits between"
                    )
                } else {
                    note
                },
            );
        }
        if self.claim_match > 0 {
            return decided(
                agent::BROWSER,
                "connects like the browser it names; its pages sent no recording".into(),
            );
        }
        decided(agent::PRETENDER, self.pretence(None))
    }

    /// Why a visit is a pretender: what it says it is, and what gives it away. `software` is
    /// the program its connections look like, when known.
    fn pretence(&self, software: Option<&str>) -> String {
        let named = parse_user_agent(self.ua.as_deref().unwrap_or(""), None, None);
        let says = match (named.browser, named.os) {
            (Some(browser), Some(os)) => format!("says {browser} on {os}"),
            (Some(browser), None) => format!("says {browser}"),
            _ => "says it is a browser".to_string(),
        };
        let gives_away = if self.claim_other + self.claim_none == 0 {
            "never followed the redirect to https".to_string()
        } else {
            match software {
                Some(software) => format!("connects like {software}"),
                None => "connects like no browser".to_string(),
            }
        };
        format!("{says}, {gives_away}")
    }
}

/// The classes a visit that says it is a browser can end up with. Its requests carry the
/// same one.
const BROWSER_CLASSES: [&str; 4] = [
    agent::HUMAN,
    agent::BROWSER,
    agent::AUTOMATED,
    agent::PRETENDER,
];

/// How much a crawler verdict says about a visit: impostor over real over unchecked.
fn verdict_rank(verdict: Option<&str>) -> u8 {
    match verdict {
        Some(Crawler::IMPOSTOR) => 3,
        Some(Crawler::REAL) => 2,
        Some(_) => 1,
        None => 0,
    }
}

const VISIT_COLS: &str = "id, site, net, visitor, ua, crawler_verdict, started_ts, last_ts, requests, pages, entry_path, exit_path, entry_referer, \
    entry_referer_host, entry_referer_kind, utm_source, utm_medium, utm_campaign, country, region, city, browser, os, device, \
    asn, as_org, network_kind, loaded_assets, resp_bytes, probe_requests, entry_ts, exit_ts, utm_ts, \
    claim_match, claim_other, claim_none, proxied, direct, agent_class, agent_name, last_request_ts";

fn load_visit(tx: &Transaction<'_>, id: &str) -> Result<Option<VisitAgg>, AnalysisError> {
    let sql = format!("SELECT {VISIT_COLS} FROM visits WHERE id = ?1");
    let mut stmt = tx.prepare_cached(&sql)?;
    let agg = stmt
        .query_row([id], |r| {
            let count = |i: usize| -> rusqlite::Result<i64> {
                Ok(r.get::<_, Option<i64>>(i)?.unwrap_or(0))
            };
            let stored_last: i64 = r.get(7)?;
            Ok(VisitAgg {
                id: r.get(0)?,
                site: r.get(1)?,
                net: r.get(2)?,
                visitor: r.get(3)?,
                ua: r.get(4)?,
                crawler_verdict: r.get(5)?,
                started_ts: r.get(6)?,
                // The stored end of a visit includes its recordings; the visit is built from
                // the end of its requests, and the recordings are added back when it is saved.
                last_ts: r.get::<_, Option<i64>>(40)?.unwrap_or(stored_last),
                requests: r.get(8)?,
                pages: r.get(9)?,
                entry_path: r.get(10)?,
                exit_path: r.get(11)?,
                entry_referer: r.get(12)?,
                entry_referer_host: r.get(13)?,
                entry_referer_kind: r.get(14)?,
                utm_source: r.get(15)?,
                utm_medium: r.get(16)?,
                utm_campaign: r.get(17)?,
                country: r.get(18)?,
                region: r.get(19)?,
                city: r.get(20)?,
                browser: r.get(21)?,
                os: r.get(22)?,
                device: r.get(23)?,
                asn: r.get(24)?,
                as_org: r.get(25)?,
                network_kind: r.get(26)?,
                loaded_assets: count(27)?,
                resp_bytes: count(28)?,
                probe_requests: count(29)?,
                entry_ts: r.get(30)?,
                exit_ts: r.get(31)?,
                utm_ts: r.get(32)?,
                claim_match: count(33)?,
                claim_other: count(34)?,
                claim_none: count(35)?,
                proxied: count(36)?,
                direct: count(37)?,
                stored: r
                    .get::<_, Option<String>>(38)?
                    .map(|class| Ok::<_, rusqlite::Error>((class, r.get(39)?)))
                    .transpose()?,
            })
        })
        .optional()?;
    Ok(agg)
}

/// What the recordings of the visit's page views add up to.
fn hand_state(tx: &Transaction<'_>, visit_id: &str) -> Result<HandState, AnalysisError> {
    let mut totals = tx.prepare_cached(
        "SELECT count(*), coalesce(max(verdict = 'hand'), 0), \
         coalesce(max(verdict IN ('automated', 'scripted', 'junk')), 0), max(last_ts) \
         FROM hands WHERE visit_id = ?1",
    )?;
    let mut state = totals.query_row([visit_id], |r| {
        Ok(HandState {
            views: r.get(0)?,
            hand: r.get::<_, i64>(1)? != 0,
            automated: r.get::<_, i64>(2)? != 0,
            last_ts: r.get(3)?,
            note: None,
        })
    })?;
    if state.views > 0 {
        // The view that decides the most speaks for the visit.
        let mut note = tx.prepare_cached(
            "SELECT note FROM hands WHERE visit_id = ?1 ORDER BY CASE verdict \
             WHEN 'automated' THEN 0 WHEN 'scripted' THEN 1 WHEN 'junk' THEN 2 WHEN 'hand' THEN 3 \
             WHEN 'scrolled' THEN 4 ELSE 5 END, first_ts, view LIMIT 1",
        )?;
        state.note = note
            .query_row([visit_id], |r| r.get::<_, Option<String>>(0))
            .optional()?
            .flatten();
    }
    Ok(state)
}

/// The program a pretender's connections look like: that of its first request whose
/// connection was not the named browser's, when one is known.
fn pretender_software(
    tx: &Transaction<'_>,
    visit_id: &str,
) -> Result<Option<String>, AnalysisError> {
    let mut stmt = tx.prepare_cached(
        "SELECT software FROM requests WHERE visit_id = ?1 AND software IS NOT NULL \
         ORDER BY claim IN ('other', 'none') DESC, ts, id LIMIT 1",
    )?;
    Ok(stmt
        .query_row([visit_id], |r| r.get::<_, Option<String>>(0))
        .optional()?
        .flatten())
}

fn save_visit(tx: &Transaction<'_>, v: &VisitAgg, sync: Sync<'_>) -> Result<(), AnalysisError> {
    let hands = hand_state(tx, &v.id)?;
    let Decided {
        class,
        mut name,
        mut why,
    } = v.decide(&hands);
    let mut software = None;
    if class == agent::PRETENDER {
        software = pretender_software(tx, &v.id)?;
        why = Some(v.pretence(software.as_deref()));
        name.clone_from(&software);
    }
    let last_ts = hands.last_ts.map_or(v.last_ts, |ts| ts.max(v.last_ts));
    let sql = "INSERT OR REPLACE INTO visits (id, site, net, visitor, ua, crawler_verdict, agent_class, agent_name, started_ts, \
        last_ts, requests, pages, entry_path, exit_path, entry_referer, entry_referer_host, utm_source, utm_campaign, country, \
        region, city, browser, os, device, loaded_assets, utm_medium, entry_referer_kind, asn, as_org, network_kind, resp_bytes, \
        probe_requests, entry_ts, exit_ts, utm_ts, why, views, hand, automated, claim, via, software, claim_match, claim_other, \
        claim_none, proxied, direct, last_request_ts) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, \
        ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32, ?33, ?34, ?35, ?36, ?37, ?38, \
        ?39, ?40, ?41, ?42, ?43, ?44, ?45, ?46, ?47, ?48)";
    let mut stmt = tx.prepare_cached(sql)?;
    stmt.execute(params![
        v.id,
        v.site,
        v.net,
        v.visitor,
        v.ua,
        v.crawler_verdict,
        class,
        name,
        v.started_ts,
        last_ts,
        v.requests,
        v.pages,
        v.entry_path,
        v.exit_path,
        v.entry_referer,
        v.entry_referer_host,
        v.utm_source,
        v.utm_campaign,
        v.country,
        v.region,
        v.city,
        v.browser,
        v.os,
        v.device,
        v.loaded_assets,
        v.utm_medium,
        v.entry_referer_kind,
        v.asn,
        v.as_org,
        v.network_kind,
        v.resp_bytes,
        v.probe_requests,
        v.entry_ts,
        v.exit_ts,
        v.utm_ts,
        why,
        hands.views,
        hands.hand,
        hands.automated,
        v.claim(),
        v.via(),
        software,
        v.claim_match,
        v.claim_other,
        v.claim_none,
        v.proxied,
        v.direct,
        v.last_ts,
    ])?;
    if !BROWSER_CLASSES.contains(&class) {
        return Ok(());
    }
    // The visit's requests carry its class. A request arrives with the class its own
    // connection suggests, and the others change only when the visit's class does.
    let changed = v
        .stored
        .as_ref()
        .is_none_or(|(stored_class, stored_name)| stored_class != class || *stored_name != name);
    const CARRY: &str = "UPDATE requests SET agent_class = ?1, agent_name = ?2 \
        WHERE agent_class IN ('human', 'browser', 'automated', 'pretender') \
        AND (agent_class != ?1 OR agent_name IS NOT ?2) AND";
    match sync {
        Sync::Request(id) if !changed || v.requests <= 1 => {
            tx.prepare_cached(&format!("{CARRY} id = ?3"))?
                .execute(params![class, name, id])?;
        }
        Sync::Refreshed if !changed => {}
        _ => {
            tx.prepare_cached(&format!("{CARRY} visit_id = ?3"))?
                .execute(params![class, name, v.id])?;
        }
    }
    Ok(())
}

/// Gives the visit the recordings of its visitor that arrived before any of its requests.
fn adopt_hands(tx: &Transaction<'_>, v: &VisitAgg) -> Result<(), AnalysisError> {
    let Some(visitor) = &v.visitor else {
        return Ok(());
    };
    tx.prepare_cached(
        "UPDATE hands SET visit_id = ?1 WHERE visitor = ?2 AND visit_id IS NULL \
         AND first_ts >= ?3 AND first_ts <= ?4",
    )?
    .execute(params![
        v.id,
        visitor,
        v.started_ts.saturating_sub(VISIT_GAP_US),
        v.last_ts.saturating_add(VISIT_GAP_US)
    ])?;
    Ok(())
}

/// Puts a newly inserted request into the visit it belongs to. A request within 30 minutes of
/// an existing visit's span with the same visitor stand-in joins it, which tolerates batches
/// from different machines arriving out of order; a request that bridges two visits merges
/// them. A request without a stand-in is a visit of its own: nothing says whose it is.
fn attach_visit(tx: &Transaction<'_>, r: &VisitInput) -> Result<(), AnalysisError> {
    let candidates: Vec<String> = match &r.visitor {
        None => Vec::new(),
        Some(visitor) => {
            let mut stmt = tx.prepare_cached(
                "SELECT id FROM visits INDEXED BY visits_key WHERE visitor = ?1 AND last_ts >= ?2 AND started_ts <= ?3 \
                 ORDER BY started_ts, id",
            )?;
            let rows = stmt.query_map(
                params![
                    visitor,
                    r.ts.saturating_sub(VISIT_GAP_US),
                    r.ts.saturating_add(VISIT_GAP_US)
                ],
                |row| row.get(0),
            )?;
            rows.collect::<Result<_, _>>()?
        }
    };
    let mut ids = candidates.iter();
    let Some(survivor) = ids.next() else {
        let mut agg = VisitAgg::new(&r.id, r);
        agg.add(r);
        tx.execute("UPDATE requests SET visit_id = ?1 WHERE id = ?1", [&r.id])?;
        adopt_hands(tx, &agg)?;
        return save_visit(tx, &agg, Sync::Request(&r.id));
    };
    tx.execute(
        "UPDATE requests SET visit_id = ?1 WHERE id = ?2",
        [survivor, &r.id],
    )?;
    let others: Vec<&String> = ids.collect();
    if others.is_empty() {
        let mut agg = load_visit(tx, survivor)?.unwrap_or_else(|| VisitAgg::new(survivor, r));
        agg.add(r);
        adopt_hands(tx, &agg)?;
        return save_visit(tx, &agg, Sync::Request(&r.id));
    }
    for other in others {
        tx.execute(
            "UPDATE requests SET visit_id = ?1 WHERE visit_id = ?2",
            [survivor, other],
        )?;
        tx.execute(
            "UPDATE hands SET visit_id = ?1 WHERE visit_id = ?2",
            [survivor, other],
        )?;
        tx.execute("DELETE FROM visits WHERE id = ?1", [other])?;
    }
    rebuild_visit(tx, survivor)
}

/// Recomputes a visit from its requests.
fn rebuild_visit(tx: &Transaction<'_>, id: &str) -> Result<(), AnalysisError> {
    let inputs: Vec<VisitInput> = {
        let mut stmt = tx.prepare_cached(
            "SELECT id, ts, site, net, visitor, ua, agent_class, crawler_verdict, kind, path, referer, referer_host, \
             referer_kind, utm_source, utm_medium, utm_campaign, country, region, city, browser, os, device, asn, as_org, \
             network_kind, resp_bytes, claim, via FROM requests WHERE visit_id = ?1 ORDER BY ts, id",
        )?;
        let rows = stmt.query_map([id], |r| {
            Ok(VisitInput {
                id: r.get(0)?,
                ts: r.get(1)?,
                site: r.get(2)?,
                net: r.get(3)?,
                visitor: r.get(4)?,
                ua: r.get(5)?,
                agent_class: r.get(6)?,
                crawler_verdict: r.get(7)?,
                kind: r.get(8)?,
                path: r.get(9)?,
                referer: r.get(10)?,
                referer_host: r.get(11)?,
                referer_kind: r.get(12)?,
                utm_source: r.get(13)?,
                utm_medium: r.get(14)?,
                utm_campaign: r.get(15)?,
                country: r.get(16)?,
                region: r.get(17)?,
                city: r.get(18)?,
                browser: r.get(19)?,
                os: r.get(20)?,
                device: r.get(21)?,
                asn: r.get(22)?,
                as_org: r.get(23)?,
                network_kind: r.get(24)?,
                resp_bytes: r.get::<_, Option<i64>>(25)?.unwrap_or(0),
                claim: r.get(26)?,
                via: r.get(27)?,
            })
        })?;
        rows.collect::<Result<_, _>>()?
    };
    let Some(first) = inputs.first() else {
        tx.execute("UPDATE hands SET visit_id = NULL WHERE visit_id = ?1", [id])?;
        tx.execute("DELETE FROM visits WHERE id = ?1", [id])?;
        return Ok(());
    };
    let mut agg = VisitAgg::new(id, first);
    for input in &inputs {
        agg.add(input);
    }
    adopt_hands(tx, &agg)?;
    save_visit(tx, &agg, Sync::Rebuilt)
}

/// Saves the visit again after one of its recordings was measured.
fn refresh_visit(tx: &Transaction<'_>, id: &str) -> Result<(), AnalysisError> {
    match load_visit(tx, id)? {
        Some(agg) => save_visit(tx, &agg, Sync::Refreshed),
        None => Ok(()),
    }
}

/// The visit a page view whose first piece arrived at `ts` belongs to: the visitor's visit
/// that was going on then.
fn find_visit(
    tx: &Transaction<'_>,
    visitor: &str,
    ts: i64,
) -> Result<Option<String>, AnalysisError> {
    let mut stmt = tx.prepare_cached(
        "SELECT id FROM visits INDEXED BY visits_key WHERE visitor = ?1 AND last_ts >= ?2 AND started_ts <= ?3 \
         ORDER BY started_ts DESC, id LIMIT 1",
    )?;
    Ok(stmt
        .query_row(
            params![
                visitor,
                ts.saturating_sub(VISIT_GAP_US),
                ts.saturating_add(VISIT_GAP_US)
            ],
            |r| r.get(0),
        )
        .optional()?)
}

/// Writes one posted piece of a recording and measures its page view again.
fn insert_hand_piece(tx: &Transaction<'_>, rec: &Record, raw: &str) -> Result<bool, AnalysisError> {
    let Some(visitor) = visitor_of(rec) else {
        return Ok(false);
    };
    // A post the server turned away for being one too many or too slow says nothing about
    // what posted it, and neither does a piece in a format newer than this reader.
    let turned_away = rec.hand.is_none()
        && rec
            .resp
            .as_ref()
            .is_some_and(|resp| matches!(resp.status, 408 | 429));
    let read = rec.hand.as_deref().map(door_record::hand::parse);
    if turned_away || matches!(read, Some(Err(door_record::hand::PieceError::Newer))) {
        return Ok(false);
    }
    // Any other post that cannot be read as a piece is a page view of its own, and junk: the
    // recorder never sends one.
    let (view, seq) = match read {
        Some(Ok(piece)) => (piece.view, i64::from(piece.number)),
        _ => (format!("!{}", rec.id), 0),
    };
    let cols: Vec<(&str, Value)> = vec![
        ("id", Value::Text(rec.id.clone())),
        ("ts", Value::Integer(rec.ts)),
        ("node", Value::Text(rec.node.clone())),
        ("site", text(rec.route.as_ref().map(|r| r.site.as_str()))),
        ("visitor", Value::Text(visitor.clone())),
        ("view", Value::Text(view.clone())),
        ("seq", Value::Integer(seq)),
        ("conn_id", text(Some(&rec.conn.id))),
        ("raw", Value::Text(raw.to_string())),
    ];
    if !insert_row(tx, "hand_pieces", &cols)? {
        return Ok(false);
    }
    rebuild_hand(tx, &visitor, &view)?;
    Ok(true)
}

/// Measures a page view from all its pieces and writes its `hands` row.
fn rebuild_hand(tx: &Transaction<'_>, visitor: &str, view: &str) -> Result<(), AnalysisError> {
    let rows: Vec<(i64, Option<String>, String)> = {
        let mut stmt = tx.prepare_cached(
            "SELECT ts, site, raw FROM hand_pieces WHERE visitor = ?1 AND view = ?2 ORDER BY seq, id",
        )?;
        let rows = stmt.query_map([visitor, view], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        rows.collect::<Result<_, _>>()?
    };
    let (Some(first_ts), Some(last_ts)) = (
        rows.iter().map(|(ts, _, _)| *ts).min(),
        rows.iter().map(|(ts, _, _)| *ts).max(),
    ) else {
        return Ok(());
    };
    let seen: Seen = if view.starts_with('!') {
        hand::junk()
    } else {
        let pieces: Vec<door_record::hand::Piece> = rows
            .iter()
            .filter_map(|(_, _, raw)| Record::from_line(raw).ok()?.hand)
            .filter_map(|body| door_record::hand::parse(&body).ok())
            .collect();
        hand::measure(&pieces)
    };
    let known: Option<String> = tx
        .prepare_cached("SELECT visit_id FROM hands WHERE visitor = ?1 AND view = ?2")?
        .query_row([visitor, view], |r| r.get::<_, Option<String>>(0))
        .optional()?
        .flatten();
    let visit_id = match known {
        Some(id) => Some(id),
        None => find_visit(tx, visitor, first_ts)?,
    };
    let flag = |b: bool| Value::Integer(i64::from(b));
    let cols: Vec<(&str, Value)> = vec![
        ("visitor", Value::Text(visitor.to_string())),
        ("view", Value::Text(view.to_string())),
        (
            "site",
            owned(rows.iter().find_map(|(_, site, _)| site.clone())),
        ),
        ("path", owned(seen.path.clone())),
        ("visit_id", owned(visit_id.clone())),
        ("first_ts", Value::Integer(first_ts)),
        ("last_ts", Value::Integer(last_ts)),
        ("verdict", Value::Text(seen.verdict.to_string())),
        ("note", text(Some(&seen.note))),
        ("pieces", Value::Integer(seen.pieces.max(rows.len() as i64))),
        ("events", Value::Integer(seen.events)),
        ("dropped", Value::Integer(seen.dropped)),
        ("unread", Value::Integer(seen.unread)),
        ("webdriver", flag(seen.webdriver)),
        ("framed", flag(seen.framed)),
        ("width", Value::Integer(seen.width)),
        ("height", Value::Integer(seen.height)),
        ("doc_height", Value::Integer(seen.doc_height)),
        ("open_ms", Value::Integer(seen.open_ms)),
        ("visible_ms", Value::Integer(seen.visible_ms)),
        ("moves", Value::Integer(seen.moves)),
        ("move_ms", Value::Integer(seen.move_ms)),
        ("distance", Value::Integer(seen.distance)),
        ("presses", Value::Integer(seen.presses)),
        ("touches", Value::Integer(seen.touches)),
        ("touch_moves", Value::Integer(seen.touch_moves)),
        ("wheels", Value::Integer(seen.wheels)),
        ("keys", Value::Integer(seen.keys)),
        ("scrolls", Value::Integer(seen.scrolls)),
        ("scrolls_alone", Value::Integer(seen.scrolls_alone)),
        ("depth", Value::Integer(seen.depth)),
        ("untrusted", Value::Integer(seen.untrusted)),
    ];
    let names: Vec<&str> = cols.iter().map(|(n, _)| *n).collect();
    let marks: Vec<String> = (1..=cols.len()).map(|i| format!("?{i}")).collect();
    let sql = format!(
        "INSERT OR REPLACE INTO hands ({}) VALUES ({})",
        names.join(", "),
        marks.join(", ")
    );
    tx.prepare_cached(&sql)?
        .execute(params_from_iter(cols.iter().map(|(_, v)| v)))?;
    match visit_id {
        Some(id) => refresh_visit(tx, &id),
        None => Ok(()),
    }
}

/// Writes the end of a connection that carried requests.
fn insert_close(tx: &Transaction<'_>, rec: &Record, raw: &str) -> Result<bool, AnalysisError> {
    let end = rec.end.as_ref();
    let cols: Vec<(&str, Value)> = vec![
        ("conn_id", Value::Text(rec.conn.id.clone())),
        ("ts", Value::Integer(rec.ts)),
        ("day", Value::Text(day_of(rec.ts))),
        ("node", Value::Text(rec.node.clone())),
        ("outcome", text(end.map(|e| e.outcome.as_str()))),
        ("requests", int(end.map(|e| i64::from(e.requests)))),
        ("duration_us", int(end.map(|e| clamp(e.duration_us)))),
        ("bytes_in", int(end.map(|e| clamp(e.bytes_in)))),
        ("error", text(end.and_then(|e| e.error.as_deref()))),
        ("raw", Value::Text(raw.to_string())),
    ];
    insert_row(tx, "closes", &cols)
}

/// Newest record time in the database, unix microseconds.
pub(crate) fn newest_ts(conn: &Connection) -> Result<Option<i64>, AnalysisError> {
    Ok(conn.query_row(
        "SELECT max(t) FROM (SELECT max(ts) AS t FROM requests UNION ALL SELECT max(ts) FROM connections)",
        [],
        |r| r.get(0),
    )?)
}

/// (objects ingested, records in them)
pub(crate) fn ingested_totals(conn: &Connection) -> Result<(u64, u64), AnalysisError> {
    let (objects, records): (i64, i64) = conn.query_row(
        "SELECT count(*), coalesce(sum(records), 0) FROM ingested_objects",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok((
        u64::try_from(objects).unwrap_or(0),
        u64::try_from(records).unwrap_or(0),
    ))
}

/// Keys already ingested that start with `prefix`.
pub(crate) fn ingested_keys(
    conn: &Connection,
    prefix: &str,
) -> Result<std::collections::HashSet<String>, AnalysisError> {
    // Keys are ASCII, so every key starting with the prefix sorts between it and prefix + U+FFFF.
    let upper = format!("{prefix}\u{ffff}");
    let mut stmt =
        conn.prepare_cached("SELECT key FROM ingested_objects WHERE key >= ?1 AND key < ?2")?;
    let rows = stmt.query_map(params![prefix, upper], |r| r.get::<_, String>(0))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// site, net, started, last, requests, pages, entry, exit, agent class, loaded assets
    pub(crate) type VisitRow = (
        String,
        String,
        i64,
        i64,
        i64,
        i64,
        Option<String>,
        Option<String>,
        Option<String>,
        i64,
    );

    pub(crate) fn visits(conn: &Connection) -> Vec<VisitRow> {
        let mut stmt = conn
            .prepare(
                "SELECT site, net, started_ts, last_ts, requests, pages, entry_path, exit_path, agent_class, loaded_assets \
                 FROM visits ORDER BY site, net, started_ts",
            )
            .unwrap();
        stmt.query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
                r.get(9)?,
            ))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
    }

    #[test]
    fn visit_agg_entry_and_exit_prefer_pages() {
        let mk = |id: &str, ts: i64, kind: &str, path: &str| VisitInput {
            id: id.into(),
            ts,
            kind: Some(kind.into()),
            path: Some(path.into()),
            ..VisitInput::default()
        };
        let reqs = [
            mk("a", 10, "asset", "/a.css"),
            mk("b", 20, "page", "/"),
            mk("c", 30, "page", "/two"),
            mk("d", 40, "asset", "/b.png"),
        ];
        let mut in_order = VisitAgg::new("v", &reqs[0]);
        for r in &reqs {
            in_order.add(r);
        }
        let mut shuffled = VisitAgg::new("v", &reqs[3]);
        for i in [3, 1, 0, 2] {
            shuffled.add(&reqs[i]);
        }
        assert_eq!(in_order.entry_path.as_deref(), Some("/"));
        assert_eq!(in_order.exit_path.as_deref(), Some("/two"));
        assert_eq!(in_order.pages, 2);
        assert_eq!(in_order.loaded_assets, 1);
        assert_eq!((in_order.started_ts, in_order.last_ts), (10, 40));
        assert_eq!(shuffled, in_order);
    }

    #[test]
    fn corrupt_streams_keep_whole_lines() {
        assert_eq!(decode_object(b"not zstd at all").0.len(), 0);
        let (records, bad) = decode_object(&zstd::encode_all(&b"{\"broken\n\n"[..], 3).unwrap());
        assert_eq!((records.len(), bad), (0, 1));
    }
}
