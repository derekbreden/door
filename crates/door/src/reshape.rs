//! Rewriting record batches written before version 2, so that object storage holds no
//! client's full address.
//!
//! A version 1 record carried the address itself. Each one is given what a current record
//! has in its place (the block, a stand-in, the location and network owner, a crawler
//! verdict) and its batch is put back under the same key. Nothing else in a record changes.

use std::net::IpAddr;
use std::sync::Arc;

use anyhow::Context;
use door_address::{Crawlers, VisitorKeys};
use door_analysis::Locator;
use door_record::{Kind, Record};
use door_store::object_store::path::Path as StorePath;
use door_store::object_store::{ObjectStore, ObjectStoreExt, PutPayload};
use futures_util::TryStreamExt;

use crate::record::kept_first_bytes;

const OBJECT_SUFFIX: &str = ".ndjson.zst";
/// The level the spool compresses batches at.
const ZSTD_LEVEL: i32 = 3;
/// A batch never legitimately decompresses to more than this.
const MAX_BATCH_BYTES: usize = 1 << 30;

/// What the address is replaced with. Stand-ins come from keys this process makes up, one
/// per day, and forgets when it exits: they group a day's old records exactly as a current
/// record's stand-in does, and cannot be recomputed afterwards.
pub struct Replacements {
    pub locator: Arc<Locator>,
    pub crawlers: Arc<Crawlers>,
    pub keys: Arc<VisitorKeys>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub objects: u64,
    /// Objects that held at least one version 1 record.
    pub objects_with_old_records: u64,
    pub records: u64,
    pub old_records: u64,
    /// Lines that are not records. They are kept as they are and reported, because a line
    /// nobody could read is a line nobody checked.
    pub unreadable_lines: u64,
}

impl Counts {
    fn add(&mut self, other: Counts) {
        self.objects += other.objects;
        self.objects_with_old_records += other.objects_with_old_records;
        self.records += other.records;
        self.old_records += other.old_records;
        self.unreadable_lines += other.unreadable_lines;
    }
}

/// One version 1 record in the current shape. `record` has already been read by
/// [`Record::from_line`], which filled in its block and cut its captured packet and
/// forwarding headers; this adds what needs the full address.
fn replace_address(record: &mut Record, with: &Replacements) {
    let addr = record
        .conn
        .v1_ip
        .take()
        .and_then(|ip| ip.trim().parse::<IpAddr>().ok());
    if let Some(end) = &mut record.end
        && let Some(first) = &end.first_bytes
        && let Ok(bytes) = hex::decode(first)
    {
        end.first_bytes = Some(kept_first_bytes(&bytes));
    }
    let Some(addr) = addr else {
        return;
    };
    if record.origin.is_none() {
        record.origin = with.locator.origin(addr);
    }
    match record.kind {
        Kind::Request => {
            let user_agent = record.header("user-agent").unwrap_or("").to_string();
            let site = record
                .route
                .as_ref()
                .map_or("", |route| route.site.as_str());
            record.visitor = Some(with.keys.visitor(record.ts, site, addr, &user_agent));
            record.crawler = with.crawlers.check(&user_agent, addr);
        }
        Kind::Connection => {
            record.visitor = Some(with.keys.visitor(record.ts, "", addr, ""));
        }
    }
}

/// The text of a batch with every version 1 record rewritten, or `None` when it holds none.
pub fn reshape_text(text: &str, with: &Replacements) -> (Option<String>, Counts) {
    let mut counts = Counts {
        objects: 1,
        ..Counts::default()
    };
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        match Record::from_line(line) {
            Ok(mut record) if record.conn.v1_ip.is_some() => {
                counts.records += 1;
                counts.old_records += 1;
                replace_address(&mut record, with);
                out.push_str(&record.to_line());
            }
            Ok(_) => {
                counts.records += 1;
                out.push_str(line);
                out.push('\n');
            }
            Err(_) => {
                counts.unreadable_lines += 1;
                out.push_str(line);
                out.push('\n');
            }
        }
    }
    if counts.old_records == 0 {
        return (None, counts);
    }
    counts.objects_with_old_records = 1;
    (Some(out), counts)
}

/// Rewrites every batch under `prefix` that holds a version 1 record. With `write` false it
/// only counts.
pub async fn reshape_store(
    store: &dyn ObjectStore,
    prefix: &str,
    with: &Replacements,
    write: bool,
) -> anyhow::Result<Counts> {
    let listed: Vec<StorePath> = store
        .list(Some(&StorePath::from(prefix.trim_matches('/'))))
        .map_ok(|meta| meta.location)
        .try_filter(|key| std::future::ready(key.as_ref().ends_with(OBJECT_SUFFIX)))
        .try_collect()
        .await
        .context("listing record batches")?;
    let mut total = Counts::default();
    for key in listed {
        let compressed = store
            .get(&key)
            .await
            .with_context(|| format!("reading {key}"))?
            .bytes()
            .await
            .with_context(|| format!("reading {key}"))?;
        let bytes = zstd::bulk::decompress(&compressed, MAX_BATCH_BYTES)
            .with_context(|| format!("decompressing {key}"))?;
        let text = String::from_utf8(bytes).with_context(|| format!("{key} is not text"))?;
        let (reshaped, counts) = reshape_text(&text, with);
        total.add(counts);
        if let Some(reshaped) = reshaped
            && write
        {
            let packed = zstd::bulk::compress(reshaped.as_bytes(), ZSTD_LEVEL)
                .with_context(|| format!("compressing {key}"))?;
            store
                .put(&key, PutPayload::from(packed))
                .await
                .with_context(|| format!("writing {key}"))?;
        }
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    const V1_REQUEST: &str = concat!(
        r#"{"v":1,"kind":"request","id":"0193b2f0-0000-7000-8000-000000000001","node":"ash","ts":1796990400000000,"#,
        r#""conn":{"id":"0193b2f0-0000-7000-8000-00000000000a","ip":"66.249.64.5","port":51234,"local_ip":"198.51.100.1","local_port":443,"accepted_ts":1796990399900000,"seq":1},"#,
        r#""syn":{"ip_version":4,"ttl":52,"df":true,"ecn":false,"window":65535,"sack":true,"timestamps":true,"options":"mss","raw":"4500003c1c4640004006b1e642f94005c6336401c350"},"#,
        r#""req":{"method":"GET","scheme":"https","authority":"example.com","path":"/","version":"HTTP/2","headers":[["user-agent","Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"],["x-forwarded-for","192.0.2.43"]],"body_bytes":0},"#,
        r#""resp":{"status":200,"headers":[],"body_bytes":10,"ttfb_us":1,"total_us":2,"completed":true},"#,
        r#""route":{"site":"example","handler":"static"}}"#
    );
    const V1_REQUEST_AGAIN: &str = concat!(
        r#"{"v":1,"kind":"request","id":"0193b2f0-0000-7000-8000-000000000002","node":"hil","ts":1796990460000000,"#,
        r#""conn":{"id":"0193b2f0-0000-7000-8000-00000000000b","ip":"66.249.64.5","port":51235,"local_ip":"198.51.100.2","local_port":443,"accepted_ts":1796990459900000,"seq":1},"#,
        r#""req":{"method":"GET","scheme":"https","authority":"example.com","path":"/about","version":"HTTP/2","headers":[["user-agent","Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"]],"body_bytes":0},"#,
        r#""route":{"site":"example","handler":"static"}}"#
    );
    /// A connection that was not TLS and opened with a PROXY header naming another client.
    fn v1_connection() -> String {
        let first_bytes = hex::encode(b"PROXY TCP4 198.51.100.22 203.0.113.7 35646 80\r\n");
        [
            r#"{"v":1,"kind":"connection","id":"0193b2f0-0000-7000-8000-000000000003","node":"ash","ts":1796990400000000,"#,
            r#""conn":{"id":"0193b2f0-0000-7000-8000-00000000000c","ip":"203.0.113.77","port":40000,"local_ip":"198.51.100.1","local_port":443,"accepted_ts":1796990400000000,"seq":0},"#,
            r#""end":{"outcome":"not_tls","duration_us":5,"bytes_in":47,"first_bytes":""#,
            first_bytes.as_str(),
            r#""}}"#,
        ]
        .concat()
    }

    fn replacements() -> Replacements {
        let google = r#"{"prefixes": [{"ipv4Prefix": "66.249.64.0/27"}]}"#;
        Replacements {
            locator: Arc::new(Locator::from_table(vec![(
                "66.249.".to_string(),
                door_analysis::GeoInfo {
                    country: Some("US".into()),
                    asn: Some(15169),
                    as_org: Some("Google LLC".into()),
                    ..door_analysis::GeoInfo::default()
                },
            )])),
            crawlers: Crawlers::from_lists(&[
                ("google-common", google),
                ("google-special", google),
                ("google-user", google),
                ("google-user-google", google),
                ("google-agents", google),
            ]),
            keys: VisitorKeys::local(),
        }
    }

    #[test]
    fn old_records_lose_the_address_and_gain_what_replaces_it() {
        let text = format!("{V1_REQUEST}\n{V1_REQUEST_AGAIN}\n\n{}\n", v1_connection());
        let (reshaped, counts) = reshape_text(&text, &replacements());
        let reshaped = reshaped.unwrap();
        assert_eq!(
            counts,
            Counts {
                objects: 1,
                objects_with_old_records: 1,
                records: 3,
                old_records: 3,
                unreadable_lines: 0,
            }
        );
        let proxied = hex::encode("198.51.100.22");
        for address in [
            "66.249.64.5",
            "203.0.113.77",
            "192.0.2.43",
            "42f94005",
            "\"ip\"",
            proxied.as_str(),
        ] {
            assert!(!reshaped.contains(address), "{address} is still there");
        }

        let records: Vec<Record> = reshaped
            .lines()
            .map(|line| Record::from_line(line).unwrap())
            .collect();
        assert_eq!(records.len(), 3);
        let first = &records[0];
        assert_eq!(first.v, door_record::SCHEMA_VERSION);
        assert_eq!(first.conn.net, "66.249.64.0/24");
        assert_eq!(first.conn.v1_ip, None);
        assert_eq!(first.header("x-forwarded-for"), Some("192.0.2.0/24"));
        let origin = first.origin.as_ref().unwrap();
        assert_eq!(origin.country.as_deref(), Some("US"));
        assert_eq!(origin.asn, Some(15169));
        let crawler = first.crawler.as_ref().unwrap();
        assert_eq!(
            (crawler.name.as_str(), crawler.verdict.as_str()),
            ("Googlebot", door_record::Crawler::REAL)
        );
        // Two requests from one address, browser and site on one day share a stand-in,
        // whichever machine took them.
        assert_eq!(first.visitor.as_ref().map(String::len), Some(32));
        assert_eq!(first.visitor, records[1].visitor);

        let connection = &records[2];
        assert_eq!(connection.conn.net, "203.0.113.0/24");
        assert!(connection.visitor.is_some());
        assert_ne!(connection.visitor, first.visitor);
        let kept = hex::decode(
            connection
                .end
                .as_ref()
                .unwrap()
                .first_bytes
                .as_ref()
                .unwrap(),
        );
        assert_eq!(
            String::from_utf8(kept.unwrap()).unwrap(),
            "PROXY TCP4 198.51.100.0/24 203.0.113.0/24 35646 80\r\n"
        );
    }

    #[test]
    fn a_batch_without_old_records_is_left_alone() {
        let (reshaped, _) = reshape_text(V1_REQUEST, &replacements());
        let current = reshaped.unwrap();
        let (again, counts) = reshape_text(&format!("{current}not a record\n"), &replacements());
        assert_eq!(again, None);
        assert_eq!(
            counts,
            Counts {
                objects: 1,
                objects_with_old_records: 0,
                records: 1,
                old_records: 0,
                unreadable_lines: 1,
            }
        );
    }

    #[tokio::test]
    async fn the_store_is_rewritten_only_when_asked() {
        let store = door_store::object_store::memory::InMemory::new();
        let old = StorePath::from("records/v1/dt=2026-12-11/hh=16/ash-1-a.ndjson.zst");
        let current = StorePath::from("records/v1/dt=2026-12-11/hh=17/ash-2-b.ndjson.zst");
        let other = StorePath::from("records/v1/dt=2026-12-11/hh=17/notes.txt");
        let with = replacements();
        let pack = |text: &str| PutPayload::from(zstd::bulk::compress(text.as_bytes(), 3).unwrap());
        let current_text = reshape_text(V1_REQUEST_AGAIN, &with).0.unwrap();
        store.put(&old, pack(V1_REQUEST)).await.unwrap();
        store.put(&current, pack(&current_text)).await.unwrap();
        store
            .put(&other, PutPayload::from_static(b"66.249.64.5"))
            .await
            .unwrap();
        let read = |key: StorePath| {
            let store = &store;
            async move {
                let bytes = store.get(&key).await.unwrap().bytes().await.unwrap();
                String::from_utf8(zstd::bulk::decompress(&bytes, 1 << 20).unwrap()).unwrap()
            }
        };

        let counted = reshape_store(&store, "records/v1", &with, false)
            .await
            .unwrap();
        assert_eq!((counted.objects, counted.old_records), (2, 1));
        assert!(read(old.clone()).await.contains("66.249.64.5"));

        let done = reshape_store(&store, "/records/v1/", &with, true)
            .await
            .unwrap();
        assert_eq!(done, counted);
        assert!(!read(old.clone()).await.contains("66.249.64.5"));
        assert_eq!(read(current).await, current_text);

        let after = reshape_store(&store, "records/v1", &with, true)
            .await
            .unwrap();
        assert_eq!((after.objects, after.old_records), (2, 0));
    }
}
