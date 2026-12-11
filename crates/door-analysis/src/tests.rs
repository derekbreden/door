use std::sync::Arc;

use door_record::{Conn, ConnEnd, Crawler, Kind, Origin, Record, Req, Resp, Route, Syn, TcpStats};
use object_store::memory::InMemory;
use object_store::path::Path as StorePath;
use object_store::{ObjectStore, ObjectStoreExt};
use rusqlite::Connection;

use super::*;

const CHROME: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const MIN: i64 = 60_000_000;

fn base_ts() -> i64 {
    // Noon UTC today, so the pass lists today's prefix.
    let now = door_record::now_micros();
    now.div_euclid(86_400_000_000) * 86_400_000_000 + 12 * 3600 * 1_000_000
}

fn id(n: u32) -> String {
    format!("0193b2f0-0000-7000-8000-{n:012}")
}

fn fnv(s: &str) -> u64 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
    })
}

/// A stand-in shaped like the server's: one address, user agent and site on one day.
fn stand_in(ts: i64, site: &str, ip: &str, ua: &str) -> String {
    let text = format!("{}|{site}|{ip}|{ua}", derive::day_of(ts));
    format!("{:016x}{:016x}", fnv(&text), fnv(&format!("{text}|2")))
}

fn net(ip: &str) -> String {
    door_record::net_of(ip.parse().unwrap())
}

/// `record` as a version 1 build would have written it, with `ip` as the client's address.
fn v1_line(record: &Record, ip: &str) -> String {
    let mut value = serde_json::to_value(record).unwrap();
    let obj = value.as_object_mut().unwrap();
    obj.insert("v".into(), 1.into());
    for gone in ["visitor", "origin", "crawler"] {
        obj.remove(gone);
    }
    let conn = obj.get_mut("conn").unwrap().as_object_mut().unwrap();
    conn.remove("net");
    conn.insert("ip".into(), ip.into());
    let mut line = serde_json::to_string(&value).unwrap();
    line.push('\n');
    line
}

#[allow(clippy::too_many_arguments)]
fn request(
    n: u32,
    ts: i64,
    node: &str,
    ip: &str,
    ua: &str,
    path: &str,
    query: Option<&str>,
    status: u16,
    ct: &str,
    dest: Option<&str>,
) -> Record {
    let mut headers = vec![("user-agent".to_string(), ua.to_string())];
    if let Some(d) = dest {
        headers.push(("sec-fetch-dest".into(), d.into()));
    }
    if path == "/" {
        headers.push(("referer".into(), "https://www.google.com/search?q=x".into()));
    }
    if path.ends_with(".css") {
        headers.push(("if-none-match".into(), "\"x\"".into()));
    }
    Record {
        v: door_record::SCHEMA_VERSION,
        kind: Kind::Request,
        id: id(n),
        node: node.into(),
        ts,
        conn: Conn {
            id: format!("c-{n}"),
            net: net(ip),
            v1_ip: None,
            port: 50_000,
            local_ip: "198.51.100.1".into(),
            local_port: 443,
            accepted_ts: ts,
            seq: 1,
        },
        visitor: Some(stand_in(ts, "example", ip, ua)),
        origin: None,
        crawler: None,
        syn: Some(Syn {
            ip_version: 4,
            ttl: 51,
            window: 64240,
            mss: Some(1460),
            options: "mss,sok,ts,nop,ws".into(),
            ..Syn::default()
        }),
        tls: None,
        h2: None,
        req: Some(Req {
            method: "GET".into(),
            scheme: "https".into(),
            authority: "example.com".into(),
            path: path.into(),
            query: query.map(str::to_string),
            version: "HTTP/2".into(),
            headers,
            body_bytes: 0,
        }),
        resp: Some(Resp {
            status,
            headers: vec![("content-type".into(), ct.into())],
            body_bytes: 1000,
            ttfb_us: 100,
            total_us: 200,
            completed: true,
        }),
        route: Some(Route {
            site: "example".into(),
            handler: "static".into(),
            detail: None,
        }),
        tcp: Some(TcpStats {
            rtt_us: 23_456,
            ..TcpStats::default()
        }),
        end: None,
    }
}

fn page(n: u32, ts: i64, node: &str, ip: &str, path: &str) -> Record {
    request(
        n,
        ts,
        node,
        ip,
        CHROME,
        path,
        None,
        200,
        "text/html; charset=utf-8",
        Some("document"),
    )
}

fn connection(n: u32, ts: i64, node: &str) -> Record {
    Record {
        v: door_record::SCHEMA_VERSION,
        kind: Kind::Connection,
        id: id(n),
        node: node.into(),
        ts,
        conn: Conn {
            id: format!("c-{n}"),
            net: "203.0.113.0/24".into(),
            v1_ip: None,
            port: 1234,
            local_ip: "198.51.100.1".into(),
            local_port: 443,
            accepted_ts: ts,
            seq: 0,
        },
        visitor: Some(stand_in(ts, "", "203.0.113.50", "")),
        origin: None,
        crawler: None,
        syn: None,
        tls: None,
        h2: None,
        req: None,
        resp: None,
        route: None,
        tcp: None,
        end: Some(ConnEnd {
            outcome: "not_tls".into(),
            duration_us: 10,
            bytes_in: 3,
            error: None,
            first_bytes: Some("474554".into()),
        }),
    }
}

fn key(ts: i64, node: &str, tag: &str) -> String {
    let day = derive::day_of(ts);
    let hh = ts.div_euclid(3_600_000_000).rem_euclid(24);
    format!(
        "records/v1/dt={day}/hh={hh:02}/{node}-{}-{tag}.ndjson.zst",
        ts / 1000
    )
}

fn compress(lines: &str) -> Vec<u8> {
    zstd::encode_all(lines.as_bytes(), 3).unwrap()
}

fn batch(records: &[Record]) -> Vec<u8> {
    compress(&records.iter().map(Record::to_line).collect::<String>())
}

async fn put(store: &InMemory, key: &str, data: Vec<u8>) {
    store.put(&StorePath::from(key), data.into()).await.unwrap();
}

async fn open(store: Arc<InMemory>, dir: &std::path::Path) -> Analysis {
    let options = AnalysisOptions::new(dir.join("db/analysis.sqlite3"));
    Analysis::open(store, options).await.unwrap()
}

async fn open_with(store: Arc<InMemory>, dir: &std::path::Path, locator: Locator) -> Analysis {
    let options = AnalysisOptions {
        locator: Some(Arc::new(locator)),
        ..AnalysisOptions::new(dir.join("db/analysis.sqlite3"))
    };
    Analysis::open(store, options).await.unwrap()
}

fn table_locator() -> Locator {
    Locator::from_table(vec![
        (
            "203.0.113.".into(),
            GeoInfo {
                country: Some("NZ".into()),
                city: Some("Wellington".into()),
                asn: Some(64500),
                as_org: Some("Example Broadband".into()),
                ..GeoInfo::default()
            },
        ),
        (
            "198.18.".into(),
            GeoInfo {
                country: Some("DE".into()),
                asn: Some(24940),
                as_org: Some("Hetzner Online GmbH".into()),
                ..GeoInfo::default()
            },
        ),
    ])
}

fn count(conn: &Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |r| r.get(0)).unwrap()
}

#[tokio::test]
async fn ingests_requests_and_connections_from_two_nodes() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(InMemory::new());
    let t = base_ts();
    let a = vec![
        page(1, t, "ash", "73.1.1.1", "/"),
        request(
            2,
            t + 1_000_000,
            "ash",
            "73.1.1.1",
            CHROME,
            "/site.css",
            None,
            304,
            "text/css",
            Some("style"),
        ),
        connection(3, t + 2_000_000, "ash"),
    ];
    let b = [
        page(4, t + 500_000, "fra", "73.1.1.1", "/about/"),
        request(
            5,
            t + 600_000,
            "fra",
            "66.249.66.1",
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
            "/",
            None,
            200,
            "text/html",
            None,
        ),
        request(
            6,
            t + 700_000,
            "fra",
            "5.5.5.5",
            "curl/8.0",
            "/wp-login.php",
            None,
            404,
            "text/html",
            None,
        ),
        request(
            7,
            t + 800_000,
            "fra",
            "73.2.2.2",
            CHROME,
            "/",
            Some("utm_source=news&utm_campaign=launch%20day"),
            200,
            "text/html",
            Some("document"),
        ),
    ];
    // Object b carries a duplicate of a record already in a, and one corrupt line.
    let mut b_text: String = b.iter().map(Record::to_line).collect();
    b_text.push_str("{\"this is\": not a record\n");
    b_text.push_str(&a[0].to_line());
    put(&store, &key(t, "ash", "aaaa"), batch(&a)).await;
    put(&store, &key(t + 1, "fra", "bbbb"), compress(&b_text)).await;
    put(
        &store,
        &key(t + 2, "fra", "cccc"),
        b"definitely not zstd".to_vec(),
    )
    .await;
    put(&store, "records/v1/README", b"ignored".to_vec()).await;

    let analysis = open(store.clone(), dir.path()).await;
    let report = analysis.ingest_once().await.unwrap();
    assert_eq!(report.objects, 3);
    assert_eq!(report.requests, 6);
    assert_eq!(report.connections, 1);
    assert_eq!(report.duplicates, 1);
    assert_eq!(report.bad_lines, 1);
    let status = analysis.status();
    assert_eq!(status.objects_ingested, 3);
    assert_eq!(status.newest_record_ts, Some(t + 2_000_000));
    assert!(status.last_poll_ts.is_some());
    assert_eq!(status.last_error, None);

    let conn = Connection::open(analysis.db_path()).unwrap();
    let row = conn
        .query_row(
            "SELECT day, kind, referer_host, referer_kind, agent_class, browser, os, device, content_type, os_guess, rtt_us, \
             site, visit_id, network_kind, raw FROM requests WHERE id = ?1",
            [id(1)],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, Option<String>>(9)?,
                    r.get::<_, Option<i64>>(10)?,
                    r.get::<_, Option<String>>(11)?,
                    r.get::<_, Option<String>>(12)?,
                    r.get::<_, Option<String>>(13)?,
                    r.get::<_, String>(14)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(row.0, derive::day_of(t));
    assert_eq!(row.1, "page");
    assert_eq!(row.2.as_deref(), Some("www.google.com"));
    assert_eq!(row.3.as_deref(), Some("search"));
    assert_eq!(row.4, "human");
    assert_eq!(
        (row.5.as_deref(), row.6.as_deref(), row.7.as_str()),
        (Some("Chrome"), Some("macOS"), "desktop")
    );
    assert_eq!(row.8.as_deref(), Some("text/html"));
    assert_eq!(row.9.as_deref(), Some("Linux"));
    assert_eq!(row.10, Some(23_456));
    assert_eq!(row.11.as_deref(), Some("example"));
    assert_eq!(row.12, Some(id(1)));
    assert_eq!(row.13.as_deref(), Some("unknown"));
    assert_eq!(Record::from_line(&row.14).unwrap(), a[0]);

    let css: (String, i64) = conn
        .query_row(
            "SELECT kind, conditional FROM requests WHERE id = ?1",
            [id(2)],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(css, ("asset".to_string(), 1));
    let utm: (String, String, Option<String>) = conn
        .query_row(
            "SELECT utm_source, utm_campaign, utm_medium FROM requests WHERE id = ?1",
            [id(7)],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(utm, ("news".to_string(), "launch day".to_string(), None));
    let agents: Vec<(String, Option<String>)> = conn
        .prepare("SELECT agent_class, agent_name FROM requests WHERE id IN (?1, ?2) ORDER BY id")
        .unwrap()
        .query_map([id(5), id(6)], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        agents,
        vec![
            ("bot".into(), Some("Googlebot".into())),
            ("probe".into(), Some("curl".into()))
        ]
    );
    let c: (String, String, Option<String>) = conn
        .query_row(
            "SELECT outcome, first_bytes, country FROM connections",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(c, ("not_tls".to_string(), "474554".to_string(), None));

    // One person on 73.1.1.1 across two nodes is one visit: two pages and a stylesheet.
    let v: (i64, i64, String, String, i64, String, String) = conn
        .query_row(
            "SELECT requests, pages, entry_path, exit_path, loaded_assets, agent_class, entry_referer_host FROM visits WHERE net = '73.1.1.0/24'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
        )
        .unwrap();
    assert_eq!(
        v,
        (
            3,
            2,
            "/".into(),
            "/about/".into(),
            1,
            "human".into(),
            "www.google.com".into()
        )
    );
    assert_eq!(count(&conn, "SELECT count(*) FROM visits"), 4);
    assert_eq!(
        count(
            &conn,
            "SELECT agent_class = 'probe' FROM visits WHERE net = '5.5.5.0/24'"
        ),
        1
    );
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM requests WHERE visit_id IS NULL"
        ),
        0
    );
    let wal: String = conn
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    assert_eq!(wal, "wal");
}

#[tokio::test]
async fn re_ingest_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(InMemory::new());
    let t = base_ts();
    let recs: Vec<Record> = (0..10)
        .map(|i| page(i, t + i64::from(i) * MIN, "ash", "73.1.1.1", "/"))
        .collect();
    put(&store, &key(t, "ash", "a"), batch(&recs[..5])).await;
    put(&store, &key(t + 1, "ash", "b"), batch(&recs[5..])).await;
    let analysis = open(store.clone(), dir.path()).await;
    analysis.ingest_once().await.unwrap();
    let conn = Connection::open(analysis.db_path()).unwrap();
    let before = ingest::tests::visits(&conn);

    let again = analysis.ingest_once().await.unwrap();
    assert_eq!(again.objects, 0);

    // As if a crash lost the bookkeeping after the rows were written.
    conn.execute("DELETE FROM ingested_objects", []).unwrap();
    let redo = analysis.ingest_once().await.unwrap();
    assert_eq!((redo.objects, redo.requests, redo.duplicates), (2, 0, 10));
    assert_eq!(ingest::tests::visits(&conn), before);
    assert_eq!(count(&conn, "SELECT count(*) FROM requests"), 10);
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].4, 10);
}

#[tokio::test]
async fn visits_tolerate_out_of_order_batches() {
    let t = base_ts();
    let ip = "73.9.9.9";
    // A stylesheet at -2 minutes and pages at 0, 20, 45 and 80: every gap is under 30 minutes
    // except 45 -> 80, so two visits once everything is in.
    let all = [
        page(1, t, "ash", ip, "/"),
        page(2, t + 20 * MIN, "fra", ip, "/two/"),
        page(3, t + 45 * MIN, "ash", ip, "/three/"),
        page(4, t + 80 * MIN, "ash", ip, "/four/"),
        request(
            5,
            t - 2 * MIN,
            "fra",
            ip,
            CHROME,
            "/x.css",
            None,
            200,
            "text/css",
            Some("style"),
        ),
    ];
    let in_order = {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(InMemory::new());
        let mut sorted = all.to_vec();
        sorted.sort_by_key(|r| r.ts);
        put(&store, &key(t, "ash", "x"), batch(&sorted)).await;
        let analysis = open(store, dir.path()).await;
        analysis.ingest_once().await.unwrap();
        let conn = Connection::open(analysis.db_path()).unwrap();
        ingest::tests::visits(&conn)
    };
    assert_eq!(in_order.len(), 2, "{in_order:?}");
    assert_eq!(in_order[0].4, 4);
    assert_eq!(in_order[0].6.as_deref(), Some("/"));
    assert_eq!(in_order[0].7.as_deref(), Some("/three/"));
    assert_eq!(in_order[1].4, 1);

    // The same requests, the bridging ones arriving last from the other node.
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(InMemory::new());
    put(
        &store,
        &key(t, "ash", "1"),
        batch(&[all[0].clone(), all[2].clone(), all[3].clone()]),
    )
    .await;
    let analysis = open(store.clone(), dir.path()).await;
    analysis.ingest_once().await.unwrap();
    let conn = Connection::open(analysis.db_path()).unwrap();
    assert_eq!(
        ingest::tests::visits(&conn).len(),
        3,
        "0 and 45 minutes are apart until 20 arrives"
    );
    put(
        &store,
        &key(t + 1, "fra", "2"),
        batch(&[all[1].clone(), all[4].clone()]),
    )
    .await;
    analysis.ingest_once().await.unwrap();
    assert_eq!(ingest::tests::visits(&conn), in_order);
    assert_eq!(
        count(&conn, "SELECT count(DISTINCT visit_id) FROM requests"),
        2
    );
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM requests r LEFT JOIN visits v ON v.id = r.visit_id WHERE v.id IS NULL"
        ),
        0
    );
}

#[tokio::test]
async fn first_pass_finds_older_days_and_later_passes_list_recent_ones() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(InMemory::new());
    let t = base_ts();
    let old = t - 3 * 86_400_000_000;
    put(
        &store,
        &key(old, "ash", "old"),
        batch(&[page(1, old, "ash", "1.1.1.1", "/")]),
    )
    .await;
    put(
        &store,
        &key(t, "ash", "new"),
        batch(&[page(2, t, "ash", "1.1.1.1", "/")]),
    )
    .await;
    let analysis = open(store.clone(), dir.path()).await;
    let first = analysis.ingest_once().await.unwrap();
    assert_eq!((first.days_listed, first.objects), (2, 2));
    put(
        &store,
        &key(t + 5, "fra", "later"),
        batch(&[page(3, t + MIN, "fra", "1.1.1.1", "/")]),
    )
    .await;
    let second = analysis.ingest_once().await.unwrap();
    assert_eq!((second.days_listed, second.objects), (2, 1));
}

#[tokio::test]
async fn background_loop_ingests_and_shuts_down() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(InMemory::new());
    let t = base_ts();
    put(
        &store,
        &key(t, "ash", "a"),
        batch(&[page(1, t, "ash", "1.1.1.1", "/")]),
    )
    .await;
    let options = AnalysisOptions {
        poll: std::time::Duration::from_millis(20),
        ..AnalysisOptions::new(dir.path().join("a.sqlite3"))
    };
    let analysis = Analysis::start(store.clone() as Arc<dyn ObjectStore>, options)
        .await
        .unwrap();
    for _ in 0..200 {
        if analysis.status().records == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(analysis.status().records, 1);
    analysis.shutdown().await;
    // A reopened database remembers what it ingested.
    let reopened = open(store, dir.path()).await;
    assert_eq!(
        reopened.status().objects_ingested,
        0,
        "different path, fresh database"
    );
    let options = AnalysisOptions::new(dir.path().join("a.sqlite3"));
    let same = Analysis::open(Arc::new(InMemory::new()), options)
        .await
        .unwrap();
    assert_eq!(same.status().objects_ingested, 1);
}

#[test]
fn batch_key_times() {
    assert_eq!(
        key_millis("records/v1/dt=2026-12-11/hh=03/ash-1796000000123-9f2c.ndjson.zst"),
        Some(1_796_000_000_123)
    );
    assert_eq!(
        key_millis("records/v1/dt=2026-12-11/hh=03/node-with-dashes-1796000000123-9f2c.ndjson.zst"),
        Some(1_796_000_000_123)
    );
    assert_eq!(key_millis("records/v1/README"), None);
}

/// Every text in every column of every table, with where it was found.
fn all_text(conn: &Connection) -> Vec<(String, String)> {
    let tables: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let mut out = Vec::new();
    for table in tables {
        let mut stmt = conn.prepare(&format!("SELECT * FROM {table}")).unwrap();
        let names: Vec<String> = stmt.column_names().map(str::to_string).collect();
        let mut rows = stmt.query([]).unwrap();
        while let Some(row) = rows.next().unwrap() {
            for (i, name) in names.iter().enumerate() {
                let value = match row.get_ref(i).unwrap() {
                    rusqlite::types::ValueRef::Text(t) => String::from_utf8_lossy(t).into_owned(),
                    rusqlite::types::ValueRef::Blob(b) => String::from_utf8_lossy(b).into_owned(),
                    rusqlite::types::ValueRef::Integer(n) => n.to_string(),
                    rusqlite::types::ValueRef::Real(f) => f.to_string(),
                    rusqlite::types::ValueRef::Null => continue,
                };
                out.push((format!("{table}.{name}"), value));
            }
        }
    }
    out
}

#[tokio::test]
async fn a_full_address_from_a_version_1_record_is_stored_nowhere() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(InMemory::new());
    let t = base_ts();
    let ip = "203.0.113.77";
    // 203.0.113.77 is cb00714d in a captured header.
    let packet = "4500003c1c4640004006b1e6cb00714dc6336401c350";
    let mut first = page(1, t, "ash", ip, "/");
    first.syn.as_mut().unwrap().raw = packet.into();
    first
        .req
        .as_mut()
        .unwrap()
        .headers
        .push(("x-forwarded-for".into(), "192.0.2.43, 203.0.113.77".into()));
    let second = page(2, t + MIN, "ash", ip, "/about/");
    let mut probe = connection(3, t + 2 * MIN, "ash");
    probe.syn = Some(Syn {
        ip_version: 4,
        raw: packet.into(),
        ..Syn::default()
    });
    let lines = [
        v1_line(&first, ip),
        v1_line(&second, ip),
        v1_line(&probe, ip),
    ];
    for line in &lines {
        assert!(line.contains(ip), "the test lines carry the address");
    }
    put(&store, &key(t, "ash", "v1"), compress(&lines.concat())).await;

    let analysis = open_with(store, dir.path(), table_locator()).await;
    let report = analysis.ingest_once().await.unwrap();
    assert_eq!((report.requests, report.connections), (2, 1));

    let conn = Connection::open(analysis.db_path()).unwrap();
    let texts = all_text(&conn);
    assert!(texts.len() > 100);
    for needle in [ip, "192.0.2.43", "cb00714d", "\"ip\""] {
        let found: Vec<&(String, String)> =
            texts.iter().filter(|(_, v)| v.contains(needle)).collect();
        assert!(
            found.is_empty(),
            "{needle} stored in {:?}",
            found.iter().map(|f| &f.0).collect::<Vec<_>>()
        );
    }

    // The address was still used while it was in memory: located, and the two pages grouped.
    let (net, country, visitor, raw): (String, String, String, String) = conn
        .query_row(
            "SELECT net, country, visitor, raw FROM requests WHERE id = ?1",
            [id(1)],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!((net.as_str(), country.as_str()), ("203.0.113.0/24", "NZ"));
    assert_eq!(visitor.len(), 32);
    assert!(visitor.bytes().all(|b| b.is_ascii_hexdigit()));
    let kept = Record::from_line(&raw).unwrap();
    assert_eq!(kept.conn.v1_ip, None);
    assert_eq!(
        kept.header("x-forwarded-for"),
        Some("192.0.2.0/24, 203.0.113.0/24")
    );
    assert_eq!(count(&conn, "SELECT count(*) FROM visits"), 1);
    assert_eq!(count(&conn, "SELECT requests FROM visits"), 2);
    let (cnet, cvisitor): (String, String) = conn
        .query_row("SELECT net, visitor FROM connections", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(cnet, "203.0.113.0/24");
    assert_ne!(
        cvisitor, visitor,
        "a connection's stand-in leaves out site and browser"
    );
}

#[tokio::test]
async fn crawler_verdicts_are_stored_and_an_impostor_is_a_probe() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(InMemory::new());
    let t = base_ts();
    let googlebot = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
    let gptbot = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)";
    let crawl = |n: u32, ts: i64, ip: &str, ua: &str, name: &str, operator: &str, verdict: &str| {
        let mut r = request(n, ts, "ash", ip, ua, "/", None, 200, "text/html", None);
        r.crawler = Some(Crawler {
            name: name.into(),
            operator: operator.into(),
            verdict: verdict.into(),
        });
        r
    };
    let records = [
        crawl(
            1,
            t,
            "66.249.66.1",
            googlebot,
            "Googlebot",
            "Google",
            Crawler::REAL,
        ),
        crawl(
            2,
            t,
            "198.18.0.9",
            googlebot,
            "Googlebot",
            "Google",
            Crawler::IMPOSTOR,
        ),
        crawl(
            3,
            t,
            "198.18.0.10",
            gptbot,
            "GPTBot",
            "OpenAI",
            Crawler::UNCHECKED,
        ),
        crawl(
            4,
            t + MIN,
            "198.18.0.10",
            gptbot,
            "GPTBot",
            "OpenAI",
            Crawler::IMPOSTOR,
        ),
        crawl(
            5,
            t + 2 * MIN,
            "198.18.0.10",
            gptbot,
            "GPTBot",
            "OpenAI",
            Crawler::UNCHECKED,
        ),
    ];
    put(&store, &key(t, "ash", "c"), batch(&records)).await;
    let analysis = open(store, dir.path()).await;
    analysis.ingest_once().await.unwrap();
    let conn = Connection::open(analysis.db_path()).unwrap();
    let rows: Vec<(String, String, String, String)> = conn
        .prepare(
            "SELECT agent_class, agent_name, crawler_verdict, crawler_operator FROM requests ORDER BY id",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let row = |a: &str, b: &str, c: &str, d: &str| (a.into(), b.into(), c.into(), d.into());
    assert_eq!(
        rows,
        vec![
            row("bot", "Googlebot", "real", "Google"),
            row("probe", "Googlebot", "impostor", "Google"),
            row("ai_train", "GPTBot", "unchecked", "OpenAI"),
            row("probe", "GPTBot", "impostor", "OpenAI"),
            row("ai_train", "GPTBot", "unchecked", "OpenAI"),
        ]
    );
    let visits: Vec<(String, String, String, i64)> = conn
        .prepare(
            "SELECT net, agent_class, crawler_verdict, requests FROM visits ORDER BY net, requests",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        visits,
        vec![
            ("198.18.0.0/24".into(), "probe".into(), "impostor".into(), 1),
            ("198.18.0.0/24".into(), "probe".into(), "impostor".into(), 3),
            ("66.249.66.0/24".into(), "bot".into(), "real".into(), 1),
        ]
    );
}

#[tokio::test]
async fn location_comes_from_the_record_else_from_the_block() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(InMemory::new());
    let t = base_ts();
    let mut answered = page(1, t, "ash", "198.18.0.9", "/");
    answered.origin = Some(Origin {
        country: Some("FI".into()),
        city: Some("Helsinki".into()),
        asn: Some(24940),
        as_org: Some("Hetzner Online GmbH".into()),
        ..Origin::default()
    });
    let unanswered = page(2, t, "ash", "203.0.113.9", "/");
    put(&store, &key(t, "ash", "o"), batch(&[answered, unanswered])).await;
    let analysis = open_with(store, dir.path(), table_locator()).await;
    analysis.ingest_once().await.unwrap();
    let conn = Connection::open(analysis.db_path()).unwrap();
    let rows: Vec<(String, Option<String>, String)> = conn
        .prepare("SELECT country, city, network_kind FROM requests ORDER BY id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        rows,
        vec![
            ("FI".into(), Some("Helsinki".into()), "hosting".into()),
            ("NZ".into(), Some("Wellington".into()), "residential".into()),
        ]
    );
}

#[tokio::test]
async fn requests_without_a_stand_in_are_never_grouped() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(InMemory::new());
    let t = base_ts();
    let records: Vec<Record> = (1..=3)
        .map(|n| {
            let mut r = page(n, t + i64::from(n) * MIN, "ash", "73.1.1.1", "/");
            r.visitor = None;
            r
        })
        .collect();
    put(&store, &key(t, "ash", "n"), batch(&records)).await;
    let analysis = open(store, dir.path()).await;
    analysis.ingest_once().await.unwrap();
    let conn = Connection::open(analysis.db_path()).unwrap();
    assert_eq!(count(&conn, "SELECT count(*) FROM visits"), 3);
    assert_eq!(
        count(&conn, "SELECT count(*) FROM visits WHERE visitor IS NULL"),
        3
    );
    assert_eq!(
        count(&conn, "SELECT count(*) FROM requests WHERE visit_id = id"),
        3
    );
}

#[test]
fn a_database_with_the_old_layout_is_emptied() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("old.sqlite3");
    {
        let old = Connection::open(&path).unwrap();
        let _: String = old
            .query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))
            .unwrap();
        old.execute_batch(
            "CREATE TABLE requests (id TEXT PRIMARY KEY, ts INTEGER NOT NULL, ip TEXT, raw TEXT NOT NULL);
             CREATE INDEX requests_ip_ts ON requests (ip, ts);
             CREATE TABLE connections (id TEXT PRIMARY KEY, ts INTEGER NOT NULL, ip TEXT, raw TEXT NOT NULL);
             CREATE TABLE visits (id TEXT PRIMARY KEY, site TEXT, ip TEXT, ua TEXT, started_ts INTEGER NOT NULL);
             CREATE INDEX visits_key ON visits (ip, site, ua, started_ts);
             CREATE TABLE ingested_objects (key TEXT PRIMARY KEY, records INTEGER NOT NULL, ingested_ts INTEGER NOT NULL);
             CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT);
             INSERT INTO requests VALUES ('r1', 1, '203.0.113.77', '{\"conn\":{\"ip\":\"203.0.113.77\"}}');
             INSERT INTO connections VALUES ('c1', 1, '203.0.113.77', '{}');
             INSERT INTO visits VALUES ('r1', 'blog', '203.0.113.77', 'ua', 1);
             INSERT INTO ingested_objects VALUES ('records/v1/dt=2026-12-01/hh=00/a-1-x.ndjson.zst', 1, 1);
             INSERT INTO meta VALUES ('schema_version', '1');",
        )
        .unwrap();
    }
    let conn = ingest::open_db(&path).unwrap();
    for table in ["requests", "connections", "visits", "ingested_objects"] {
        assert_eq!(
            count(&conn, &format!("SELECT count(*) FROM {table}")),
            0,
            "{table}"
        );
        let cols: Vec<String> = conn
            .prepare(&format!("SELECT name FROM pragma_table_info('{table}')"))
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(!cols.iter().any(|c| c == "ip"), "{table}: {cols:?}");
    }
    assert!(
        all_text(&conn)
            .iter()
            .all(|(_, v)| !v.contains("203.0.113.77"))
    );
    let version: String = conn
        .query_row("SELECT v FROM meta WHERE k = 'schema_version'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(version, ingest::DB_VERSION);
    // Checked while the connection is still open, before closing could tidy anything up.
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    for file in [path.clone(), std::path::PathBuf::from(wal)] {
        let Ok(bytes) = std::fs::read(&file) else {
            continue;
        };
        assert!(
            !bytes.windows(12).any(|w| w == b"203.0.113.77"),
            "{} still holds the address",
            file.display()
        );
    }
    drop(conn);
}

#[test]
fn a_current_database_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("current.sqlite3");
    let conn = ingest::open_db(&path).unwrap();
    conn.execute(
        "INSERT INTO ingested_objects VALUES ('records/v1/dt=2026-12-01/hh=00/a-1-x.ndjson.zst', 1, 1)",
        [],
    )
    .unwrap();
    drop(conn);
    let again = ingest::open_db(&path).unwrap();
    assert_eq!(count(&again, "SELECT count(*) FROM ingested_objects"), 1);
}
