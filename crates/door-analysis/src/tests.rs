use std::sync::Arc;

use door_record::{
    Conn, ConnEnd, Crawler, Kind, Origin, Record, Req, Resp, Route, Syn, TcpStats, Tls,
};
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
        // Every request arrives the way Chrome connects, whatever it says it is.
        tls: Some(Tls {
            version: "TLSv1.3".into(),
            alpn: Some("h2".into()),
            handshake_us: 30_000,
            hello: Some(shape::tests::chrome_hello()),
            ..Tls::default()
        }),
        h2: Some(shape::tests::h2(shape::tests::CHROME_H2)),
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
        hand: None,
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
            requests: 0,
            error: None,
            first_bytes: Some("474554".into()),
        }),
        hand: None,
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
    // It says it is a browser and connects like one; no page of it recorded a hand.
    assert_eq!(row.4, "browser");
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
            "browser".into(),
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
async fn a_full_address_is_stored_nowhere() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(InMemory::new());
    let t = base_ts();
    let ip = "203.0.113.77";
    // A captured header from 203.0.113.77 (cb00714d) as the writer stores it, host byte blanked.
    let packet = "4500003c1c4640004006b1e6cb007100c6336401c350";
    let mut first = page(1, t, "ash", ip, "/");
    first.syn.as_mut().unwrap().raw = packet.into();
    first.req.as_mut().unwrap().headers.push((
        "x-forwarded-for".into(),
        "192.0.2.0/24, 203.0.113.0/24".into(),
    ));
    let second = page(2, t + MIN, "ash", ip, "/about/");
    let mut probe = connection(3, t + 2 * MIN, "ash");
    probe.syn = Some(Syn {
        ip_version: 4,
        raw: packet.into(),
        ..Syn::default()
    });
    let lines: String = [&first, &second, &probe]
        .into_iter()
        .map(Record::to_line)
        .collect();
    put(&store, &key(t, "ash", "a"), compress(&lines)).await;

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

    // Located from the first address of the block, grouped by the stand-in, kept as written.
    let (net, country, raw): (String, String, String) = conn
        .query_row(
            "SELECT net, country, raw FROM requests WHERE id = ?1",
            [id(1)],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!((net.as_str(), country.as_str()), ("203.0.113.0/24", "NZ"));
    assert_eq!(raw, first.to_line().trim_end());
    assert_eq!(count(&conn, "SELECT count(*) FROM visits"), 1);
    assert_eq!(count(&conn, "SELECT requests FROM visits"), 2);
    let cnet: String = conn
        .query_row("SELECT net FROM connections", [], |r| r.get(0))
        .unwrap();
    assert_eq!(cnet, "203.0.113.0/24");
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

#[test]
fn a_database_stamped_with_the_previous_version_is_emptied() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("previous.sqlite3");
    let conn = ingest::open_db(&path).unwrap();
    conn.execute_batch(
        "INSERT INTO ingested_objects VALUES ('records/v1/dt=2026-12-01/hh=00/a-1-x.ndjson.zst', 1, 1);
         UPDATE meta SET v = '3' WHERE k = 'schema_version';",
    )
    .unwrap();
    drop(conn);
    let again = ingest::open_db(&path).unwrap();
    assert_eq!(count(&again, "SELECT count(*) FROM ingested_objects"), 0);
    let version: String = again
        .query_row("SELECT v FROM meta WHERE k = 'schema_version'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!((ingest::DB_VERSION, version.as_str()), ("4", "4"));
}

/// A post from a page's recorder: one piece of a recording.
fn piece(n: u32, ts: i64, ip: &str, ua: &str, body: &str) -> Record {
    let mut rec = request(
        n,
        ts,
        "ash",
        ip,
        ua,
        "/-/hand",
        None,
        204,
        "",
        Some("empty"),
    );
    if let Some(req) = rec.req.as_mut() {
        req.method = "POST".into();
        req.body_bytes = body.len() as u64;
    }
    rec.route = Some(Route {
        site: "example".into(),
        handler: "hand".into(),
        detail: Some("piece".into()),
    });
    rec.hand = Some(body.to_string());
    rec
}

fn hello_piece(view: &str, path: &str, webdriver: u8) -> String {
    format!(
        r#"{{"v":1,"p":"{view}","n":0,"u":"{path}","t":300,"b":0,"dh":40000,"w":12800,"h":8000,"sx":0,"sy":0,"wd":{webdriver},"vs":1,"fr":0}}"#
    )
}

fn moving_piece(view: &str, number: u32) -> String {
    format!(
        r#"{{"v":1,"p":"{view}","n":{number},"u":"/","t":4000,"b":0,"dh":40000,"e":"M20000,4000,3000;m80,300,0;M80,300,0;W9000,0,1200,0;S160,0,1200"}}"#
    )
}

/// Ingests the batches in order, each as its own object, and opens the database.
fn ingested(dir: &std::path::Path, batches: &[&[Record]]) -> Connection {
    let mut conn = ingest::open_db(&dir.join("t.sqlite3")).unwrap();
    for (i, records) in batches.iter().enumerate() {
        ingest::ingest_object(&mut conn, None, &format!("k{i}"), &batch(records), 1).unwrap();
    }
    conn
}

/// (class, name, why, views, hand, automated, claim, via) of the only visit.
type Verdict = (
    String,
    Option<String>,
    Option<String>,
    i64,
    i64,
    i64,
    Option<String>,
    Option<String>,
);

fn verdict(conn: &Connection) -> Verdict {
    assert_eq!(count(conn, "SELECT count(*) FROM visits"), 1);
    conn.query_row(
        "SELECT agent_class, agent_name, why, views, hand, automated, claim, via FROM visits",
        [],
        |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
            ))
        },
    )
    .unwrap()
}

fn request_classes(conn: &Connection) -> Vec<(String, Option<String>)> {
    conn.prepare("SELECT agent_class, agent_name FROM requests ORDER BY id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

const IP: &str = "73.9.9.9";

#[test]
fn a_recorded_hand_makes_the_visit_a_person() {
    let dir = tempfile::tempdir().unwrap();
    let t = base_ts();
    let visit = [
        page(1, t, "ash", IP, "/"),
        request(
            2,
            t + 100_000,
            "ash",
            IP,
            CHROME,
            "/site.css",
            None,
            200,
            "text/css",
            Some("style"),
        ),
        piece(3, t + 300_000, IP, CHROME, &hello_piece("v1", "/", 0)),
    ];
    let conn = ingested(dir.path(), &[&visit]);
    // The page ran and nothing has moved yet: a browser, no hand seen.
    let (class, name, why, views, hand, automated, claim, _) = verdict(&conn);
    assert_eq!(
        (class.as_str(), name, views, hand, automated),
        ("browser", None, 1, 0, 0)
    );
    assert_eq!(
        why.as_deref(),
        Some("page open under a second, nothing moved")
    );
    assert_eq!(claim.as_deref(), Some("match"));
    drop(conn);

    let later = [piece(4, t + 4_000_000, IP, CHROME, &moving_piece("v1", 1))];
    let conn = ingested(dir.path(), &[&later]);
    let (class, name, why, views, hand, automated, _, _) = verdict(&conn);
    assert_eq!(
        (class.as_str(), name, views, hand, automated),
        ("human", None, 1, 1, 0)
    );
    assert_eq!(
        why.as_deref(),
        Some("pointer moved under a second over 60 px, wheel turned once")
    );
    // Every request of the visit is a person's now, and the posts are not requests at all.
    assert_eq!(
        request_classes(&conn),
        vec![("human".to_string(), None), ("human".to_string(), None)]
    );
    assert_eq!(count(&conn, "SELECT count(*) FROM hand_pieces"), 2);
    assert_eq!(count(&conn, "SELECT requests FROM visits"), 2);
    let view: (String, String, i64, i64, i64, i64, i64, String) = conn
        .query_row(
            "SELECT verdict, path, pieces, moves, wheels, scrolls, width, visit_id FROM hands",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(view, ("hand".into(), "/".into(), 2, 3, 1, 1, 1280, id(1)));
    // The visit lasted until the last piece arrived; its last request was earlier.
    let ends: (i64, i64) = conn
        .query_row("SELECT last_ts, last_request_ts FROM visits", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(ends, (t + 4_000_000, t + 100_000));
    assert_eq!(
        conn.query_row(
            "SELECT json_extract(raw, '$.hand') FROM hand_pieces WHERE id = ?1",
            [id(4)],
            |r| r.get::<_, String>(0)
        )
        .unwrap(),
        moving_piece("v1", 1)
    );
}

#[test]
fn a_recording_that_arrives_before_its_page_is_still_the_visit_s() {
    let dir = tempfile::tempdir().unwrap();
    let t = base_ts();
    let pieces = [
        piece(3, t + 300_000, IP, CHROME, &hello_piece("v1", "/", 0)),
        piece(4, t + 4_000_000, IP, CHROME, &moving_piece("v1", 1)),
    ];
    let pages = [page(1, t, "fra", IP, "/")];
    let conn = ingested(dir.path(), &[&pieces]);
    assert_eq!(count(&conn, "SELECT count(*) FROM visits"), 0);
    assert_eq!(
        count(&conn, "SELECT count(*) FROM hands WHERE visit_id IS NULL"),
        1
    );
    drop(conn);
    let conn = ingested(dir.path(), &[&pages]);
    let (class, _, _, views, hand, _, _, _) = verdict(&conn);
    assert_eq!((class.as_str(), views, hand), ("human", 1, 1));
    assert_eq!(request_classes(&conn), vec![("human".to_string(), None)]);
    assert_eq!(
        count(&conn, "SELECT count(*) FROM hands WHERE visit_id IS NULL"),
        0
    );
}

#[test]
fn visits_that_merge_keep_their_recordings() {
    let dir = tempfile::tempdir().unwrap();
    let t = base_ts();
    // Two visits an hour apart, the second with a hand; then a request between them arrives
    // late and makes them one.
    let first = [page(1, t, "ash", IP, "/")];
    let second = [
        page(2, t + 50 * MIN, "ash", IP, "/b/"),
        piece(
            3,
            t + 50 * MIN + 300_000,
            IP,
            CHROME,
            &hello_piece("v2", "/b/", 0),
        ),
        piece(
            4,
            t + 50 * MIN + 4_000_000,
            IP,
            CHROME,
            &moving_piece("v2", 1),
        ),
    ];
    let conn = ingested(dir.path(), &[&first, &second]);
    assert_eq!(count(&conn, "SELECT count(*) FROM visits"), 2);
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM visits WHERE agent_class = 'human'"
        ),
        1
    );
    assert_eq!(
        request_classes(&conn),
        vec![("browser".to_string(), None), ("human".to_string(), None)]
    );
    drop(conn);
    let bridge = [page(5, t + 25 * MIN, "fra", IP, "/a/")];
    let conn = ingested(dir.path(), &[&bridge]);
    let (class, _, _, views, hand, _, _, _) = verdict(&conn);
    assert_eq!((class.as_str(), views, hand), ("human", 1, 1));
    assert_eq!(count(&conn, "SELECT requests FROM visits"), 3);
    assert_eq!(request_classes(&conn), vec![("human".to_string(), None); 3]);
    assert_eq!(
        conn.query_row("SELECT visit_id FROM hands", [], |r| r.get::<_, String>(0))
            .unwrap(),
        conn.query_row("SELECT id FROM visits", [], |r| r.get::<_, String>(0))
            .unwrap()
    );
}

#[test]
fn a_browser_that_says_it_is_driven_is_automated_whatever_moves() {
    let dir = tempfile::tempdir().unwrap();
    let t = base_ts();
    let visit = [
        page(1, t, "ash", IP, "/"),
        piece(2, t + 300_000, IP, CHROME, &hello_piece("v1", "/", 1)),
        piece(3, t + 4_000_000, IP, CHROME, &moving_piece("v1", 1)),
    ];
    let conn = ingested(dir.path(), &[&visit]);
    let (class, name, why, views, hand, automated, _, _) = verdict(&conn);
    assert_eq!(
        (class.as_str(), name, views, hand, automated),
        ("automated", None, 1, 0, 1)
    );
    assert!(
        why.as_deref()
            .unwrap()
            .starts_with("its browser says software is driving it")
    );
    assert_eq!(
        request_classes(&conn),
        vec![("automated".to_string(), None)]
    );
}

#[test]
fn a_post_that_is_not_a_piece_is_automation_too() {
    let dir = tempfile::tempdir().unwrap();
    let t = base_ts();
    let mut refused = piece(3, t + 2_000_000, IP, CHROME, "");
    refused.hand = None;
    refused.resp.as_mut().unwrap().status = 413;
    let visit = [
        page(1, t, "ash", IP, "/"),
        piece(2, t + 1_000_000, IP, CHROME, "{\"v\":1,\"nonsense\":true}"),
        refused,
    ];
    let conn = ingested(dir.path(), &[&visit]);
    let (class, _, why, views, hand, automated, _, _) = verdict(&conn);
    assert_eq!(
        (class.as_str(), views, hand, automated),
        ("automated", 2, 0, 1)
    );
    assert_eq!(
        why.as_deref(),
        Some("posted something the recorder never sends")
    );
    assert_eq!(
        count(&conn, "SELECT count(*) FROM hands WHERE verdict = 'junk'"),
        2
    );
    // Asking for the address by hand is not a post, so it is an ordinary request.
    drop(conn);
    let mut looked = piece(9, t + 3_000_000, "73.8.8.8", CHROME, "");
    looked.hand = None;
    looked.req.as_mut().unwrap().method = "GET".into();
    looked.resp.as_mut().unwrap().status = 405;
    let conn = ingested(dir.path(), &[&[looked]]);
    assert_eq!(count(&conn, "SELECT count(*) FROM hand_pieces"), 2);
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM requests WHERE path = '/-/hand'"
        ),
        1
    );
}

#[test]
fn a_post_turned_away_or_in_a_newer_format_says_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let t = base_ts();
    let mut too_many = piece(3, t + 2_000_000, IP, CHROME, "");
    too_many.hand = None;
    too_many.resp.as_mut().unwrap().status = 429;
    let visit = [
        page(1, t, "ash", IP, "/"),
        piece(2, t + 1_000_000, IP, CHROME, r#"{"v":2,"p":"v1","n":0}"#),
        too_many,
    ];
    let conn = ingested(dir.path(), &[&visit]);
    assert_eq!(count(&conn, "SELECT count(*) FROM hand_pieces"), 0);
    assert_eq!(count(&conn, "SELECT count(*) FROM requests"), 1);
    assert_eq!(verdict(&conn).0, "browser");
}

/// A request that says it is Chrome and arrives the way `hello` and `h2` say.
fn dressed(n: u32, ts: i64, ua: &str, hello: door_record::Hello, h2: Option<&str>) -> Record {
    let mut rec = request(n, ts, "ash", IP, ua, "/", None, 200, "text/html", None);
    rec.tls.as_mut().unwrap().hello = Some(hello);
    rec.h2 = h2.map(shape::tests::h2);
    if h2.is_none() {
        rec.req.as_mut().unwrap().version = "HTTP/1.1".into();
    }
    rec
}

const IPHONE: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1";

#[test]
fn a_program_that_only_says_it_is_a_browser_is_a_pretender() {
    let t = base_ts();
    // Go's standard library saying it is Chrome.
    let dir = tempfile::tempdir().unwrap();
    let go = [dressed(1, t, CHROME, shape::tests::go_hello(), None)];
    let conn = ingested(dir.path(), &[&go]);
    let (class, name, why, views, _, _, claim, _) = verdict(&conn);
    assert_eq!(
        (class.as_str(), name.as_deref(), views),
        ("pretender", Some("Go"), 0)
    );
    assert_eq!(
        why.as_deref(),
        Some("says Chrome on macOS, connects like Go")
    );
    assert_eq!(claim.as_deref(), Some("none"));
    assert_eq!(
        request_classes(&conn),
        vec![("pretender".to_string(), Some("Go".to_string()))]
    );
    let row: (Option<String>, String, Option<String>) = conn
        .query_row(
            "SELECT conn_engine, claim, software FROM requests",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(row, (None, "none".into(), Some("Go".into())));

    // Chrome saying it is Safari on an iPhone.
    let dir = tempfile::tempdir().unwrap();
    let chrome = [dressed(
        1,
        t,
        IPHONE,
        shape::tests::chrome_hello(),
        Some(shape::tests::CHROME_H2),
    )];
    let conn = ingested(dir.path(), &[&chrome]);
    let (class, name, why, _, _, _, claim, _) = verdict(&conn);
    assert_eq!(
        (class.as_str(), name.as_deref()),
        ("pretender", Some("Chrome"))
    );
    assert_eq!(
        why.as_deref(),
        Some("says Safari on iOS, connects like Chrome")
    );
    assert_eq!(claim.as_deref(), Some("other"));

    // Chrome's hello followed by Go's HTTP/2.
    let dir = tempfile::tempdir().unwrap();
    let both = [dressed(
        1,
        t,
        CHROME,
        shape::tests::chrome_hello(),
        Some(shape::tests::GO_H2),
    )];
    let conn = ingested(dir.path(), &[&both]);
    let (class, name, why, _, _, _, _, _) = verdict(&conn);
    assert_eq!((class.as_str(), name.as_deref()), ("pretender", Some("Go")));
    assert_eq!(
        why.as_deref(),
        Some("says Chrome on macOS, connects like Go")
    );

    // A browser name over plain http that never comes back over https.
    let dir = tempfile::tempdir().unwrap();
    let mut plain = request(1, t, "ash", IP, CHROME, "/", None, 301, "", None);
    plain.tls = None;
    plain.h2 = None;
    plain.req.as_mut().unwrap().scheme = "http".into();
    let conn = ingested(dir.path(), &[&[plain.clone()]]);
    let (class, name, why, _, _, _, claim, _) = verdict(&conn);
    assert_eq!((class.as_str(), name, claim), ("pretender", None, None));
    assert_eq!(
        why.as_deref(),
        Some("says Chrome on macOS, never followed the redirect to https")
    );
    drop(conn);
    // When it does come back the way Chrome connects, it was a browser all along.
    let followed = [page(2, t + 200_000, "ash", IP, "/")];
    let conn = ingested(dir.path(), &[&followed]);
    let (class, _, why, _, _, _, claim, _) = verdict(&conn);
    assert_eq!(
        (class.as_str(), claim.as_deref()),
        ("browser", Some("match"))
    );
    assert_eq!(
        why.as_deref(),
        Some("connects like the browser it names; its pages sent no recording")
    );
    assert_eq!(
        request_classes(&conn),
        vec![("browser".to_string(), None); 2]
    );
}

#[test]
fn a_page_that_ran_was_in_a_browser_whatever_carried_it() {
    let dir = tempfile::tempdir().unwrap();
    let t = base_ts();
    // Something between the reader and the site opens its own connections, as antivirus and
    // office proxies do, so the connection is not Chrome's; but the page's script ran.
    let mut hello = piece(2, t + 300_000, IP, CHROME, &hello_piece("v1", "/", 0));
    hello.tls.as_mut().unwrap().hello = Some(shape::tests::go_hello());
    hello.h2 = None;
    let visit = [dressed(1, t, CHROME, shape::tests::go_hello(), None), hello];
    let conn = ingested(dir.path(), &[&visit]);
    let (class, name, why, views, hand, _, claim, _) = verdict(&conn);
    assert_eq!((class.as_str(), name, views, hand), ("browser", None, 1, 0));
    assert_eq!(claim.as_deref(), Some("none"));
    assert_eq!(
        why.as_deref(),
        Some(
            "page open under a second, nothing moved; its connection is not its browser's own, so something sits between"
        )
    );
    assert_eq!(request_classes(&conn), vec![("browser".to_string(), None)]);
    drop(conn);
    // And a hand on such a page is a person.
    let mut moved = piece(3, t + 4_000_000, IP, CHROME, &moving_piece("v1", 1));
    moved.tls.as_mut().unwrap().hello = Some(shape::tests::go_hello());
    let conn = ingested(dir.path(), &[&[moved]]);
    assert_eq!(verdict(&conn).0, "human");
}

#[test]
fn a_probe_stays_a_probe_and_a_named_agent_is_not_judged_as_a_browser() {
    let dir = tempfile::tempdir().unwrap();
    let t = base_ts();
    let visit = [
        dressed(1, t, CHROME, shape::tests::go_hello(), None),
        request(
            2,
            t + 1_000,
            "ash",
            IP,
            CHROME,
            "/.env",
            None,
            404,
            "text/html",
            None,
        ),
    ];
    let conn = ingested(dir.path(), &[&visit]);
    let (class, _, why, _, _, _, _, _) = verdict(&conn);
    assert_eq!((class.as_str(), why), ("probe", None));
    // Its ordinary request keeps what its own connection said.
    assert_eq!(
        request_classes(&conn),
        vec![
            ("pretender".to_string(), Some("Go".to_string())),
            ("probe".to_string(), None)
        ]
    );

    let dir = tempfile::tempdir().unwrap();
    let curl = [request(
        1,
        t,
        "ash",
        IP,
        "curl/8.0",
        "/",
        None,
        200,
        "text/html",
        None,
    )];
    let conn = ingested(dir.path(), &[&curl]);
    let (class, name, why, _, _, _, claim, _) = verdict(&conn);
    assert_eq!((class.as_str(), name.as_deref()), ("tool", Some("curl")));
    assert_eq!((why, claim), (None, None));
    // What the connection looks like is still noted.
    assert_eq!(
        conn.query_row("SELECT software FROM requests", [], |r| r
            .get::<_, Option<String>>(0))
            .unwrap()
            .as_deref(),
        Some("Chrome")
    );
}

#[test]
fn a_long_handshake_on_a_short_round_trip_came_through_a_proxy() {
    let dir = tempfile::tempdir().unwrap();
    let t = base_ts();
    let mut through = page(1, t, "ash", IP, "/");
    through.tls.as_mut().unwrap().handshake_us = 569_000;
    through.tcp = Some(TcpStats {
        rtt_us: 1_100,
        min_rtt_us: 900,
        ..TcpStats::default()
    });
    let mut straight = page(2, t + 1_000, "ash", "73.7.7.7", "/");
    straight.tls.as_mut().unwrap().handshake_us = 62_000;
    straight.tcp = Some(TcpStats {
        rtt_us: 56_000,
        min_rtt_us: 55_000,
        ..TcpStats::default()
    });
    let conn = ingested(dir.path(), &[&[through, straight]]);
    let via: Vec<(String, String)> = conn
        .prepare(
            "SELECT r.via, v.via FROM requests r JOIN visits v ON v.id = r.visit_id ORDER BY r.id",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        via,
        vec![
            ("proxy".to_string(), "proxy".to_string()),
            ("direct".to_string(), "direct".to_string())
        ]
    );
}

#[test]
fn the_end_of_a_connection_that_carried_requests_is_a_close() {
    let dir = tempfile::tempdir().unwrap();
    let t = base_ts();
    let mut close = connection(2, t, "ash");
    close.conn.id = "c-1".into();
    close.end = Some(ConnEnd {
        outcome: "closed".into(),
        duration_us: 192_000_000,
        bytes_in: 2_400,
        requests: 7,
        error: None,
        first_bytes: None,
    });
    let records = [
        page(1, t, "ash", IP, "/"),
        close,
        connection(3, t + 5, "ash"),
    ];
    let conn = ingested(dir.path(), &[&records]);
    assert_eq!(count(&conn, "SELECT count(*) FROM connections"), 1);
    let row: (String, String, i64, i64) = conn
        .query_row(
            "SELECT c.outcome, r.path, c.requests, c.duration_us FROM closes c JOIN requests r ON r.conn_id = c.conn_id",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(row, ("closed".into(), "/".into(), 7, 192_000_000));
    // A record written before closes were kept says nothing about requests: it is a
    // connection without one.
    let line = connection(4, t + 9, "ash").to_line();
    assert!(!line.contains("\"requests\""));
}

#[test]
fn building_a_visit_piece_by_piece_and_all_at_once_agree() {
    let t = base_ts();
    let records = [
        page(1, t, "ash", IP, "/"),
        dressed(2, t + 1_000, CHROME, shape::tests::go_hello(), None),
        piece(3, t + 300_000, IP, CHROME, &hello_piece("v1", "/", 0)),
        page(4, t + 40 * MIN, "ash", IP, "/b/"),
        piece(
            5,
            t + 40 * MIN + 4_000_000,
            IP,
            CHROME,
            &moving_piece("v9", 1),
        ),
        page(6, t + 20 * MIN, "fra", IP, "/a/"),
    ];
    let snapshot = |conn: &Connection| -> Vec<String> {
        let mut out: Vec<String> = conn
            .prepare(
                "SELECT quote(agent_class) || quote(agent_name) || quote(why) || quote(views) || quote(hand) || quote(claim) \
                 || quote(claim_match) || quote(claim_none) || quote(requests) || quote(started_ts) || quote(last_ts) \
                 || quote(last_request_ts) FROM visits",
            )
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        out.extend(
            conn.prepare(
                "SELECT id || quote(agent_class) || quote(agent_name) FROM requests ORDER BY id",
            )
            .unwrap()
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap(),
        );
        out
    };
    let dir = tempfile::tempdir().unwrap();
    let together = snapshot(&ingested(dir.path(), &[&records]));
    for order in [
        [5usize, 4, 3, 2, 1, 0],
        [2, 4, 0, 5, 1, 3],
        [1, 5, 3, 0, 4, 2],
    ] {
        let dir = tempfile::tempdir().unwrap();
        let one_by_one: Vec<Vec<Record>> =
            order.iter().map(|i| vec![records[*i].clone()]).collect();
        let batches: Vec<&[Record]> = one_by_one.iter().map(Vec::as_slice).collect();
        assert_eq!(
            snapshot(&ingested(dir.path(), &batches)),
            together,
            "{order:?}"
        );
    }
    assert_eq!(together.len(), 1 + 4);
    assert!(
        together[0].starts_with("'human'NULL'pointer moved"),
        "{}",
        together[0]
    );
}
