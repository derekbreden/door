//! A realistic synthetic analysis database, for building and checking the analysis site
//! without real traffic. Everything is derived from a fixed seed, so the same end time always
//! gives the same database.
//!
//! The records are in the current shape: an address block, a visitor stand-in that changes from
//! one UTC day to the next for the same person, the location answer, and crawler verdicts,
//! including crawler names used from addresses their operators do not list.
//!
//! ```no_run
//! door_analysis::fixtures::write_database(std::path::Path::new("analysis.sqlite3")).unwrap();
//! ```

use std::collections::BTreeMap;
use std::path::Path;

use door_record::{
    Conn, ConnEnd, Crawler, H2, Hello, Kind, Origin, Record, Req, Resp, Route, SCHEMA_VERSION, Syn,
    TcpStats, Tls, net_of,
};

use crate::AnalysisError;
use crate::derive::day_of;
use crate::ingest;

/// 2026-12-08T00:00:00Z: the default end of the fixture week.
pub const FIXTURE_END_TS: i64 = 1_796_688_000_000_000;

const DAY_US: i64 = 86_400_000_000;
const MIN_US: i64 = 60_000_000;

/// What a fixture database holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FixtureSummary {
    pub objects: u64,
    pub requests: u64,
    pub connections: u64,
    /// Pieces of recordings.
    pub pieces: u64,
}

/// Writes the fixture database for the week ending [`FIXTURE_END_TS`], replacing any file at `path`.
pub fn write_database(path: &Path) -> Result<FixtureSummary, AnalysisError> {
    write_database_ending(path, FIXTURE_END_TS)
}

/// Writes the fixture database for the seven days before `end_ts` (unix microseconds),
/// replacing any file at `path`. Pass the current time to get data the site shows as recent.
pub fn write_database_ending(path: &Path, end_ts: i64) -> Result<FixtureSummary, AnalysisError> {
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.as_os_str().to_owned();
        p.push(suffix);
        match std::fs::remove_file(&p) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    let mut conn = ingest::open_db(path)?;
    let mut summary = FixtureSummary::default();
    for (key, data) in batches("records/v1", &records(end_ts)) {
        let r = ingest::ingest_object(&mut conn, None, &key, &data, end_ts)?;
        summary.objects += 1;
        summary.requests += r.requests;
        summary.connections += r.connections;
        summary.pieces += r.pieces;
    }
    Ok(summary)
}

/// Groups records into compressed batch objects the way the spool writes them: one object per
/// node per hour, keyed `{prefix}/dt=YYYY-MM-DD/hh=HH/{node}-{unix_millis}-{random}.ndjson.zst`.
/// Objects come back in key order.
pub fn batches(prefix: &str, records: &[Record]) -> Vec<(String, Vec<u8>)> {
    let mut groups: BTreeMap<(i64, String), Vec<&Record>> = BTreeMap::new();
    for r in records {
        groups
            .entry((r.ts.div_euclid(3_600_000_000), r.node.clone()))
            .or_default()
            .push(r);
    }
    let mut out = Vec::new();
    for ((hour, node), mut group) in groups {
        group.sort_by_key(|r| r.ts);
        let last_ms = group.last().map_or(0, |r| r.ts / 1000);
        let mut text = String::new();
        for r in &group {
            text.push_str(&r.to_line());
        }
        let data = zstd::encode_all(text.as_bytes(), 3).unwrap_or_default();
        let hh = hour.rem_euclid(24);
        let day = day_of(hour * 3_600_000_000);
        out.push((
            format!(
                "{prefix}/dt={day}/hh={hh:02}/{node}-{last_ms}-{:08x}.ndjson.zst",
                (hash(&node) ^ hour as u64) & 0xffff_ffff
            ),
            data,
        ));
    }
    out.sort();
    out
}

fn hash(s: &str) -> u64 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
    })
}

/// splitmix64: small, fast and the same everywhere.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }
    fn range(&mut self, lo: i64, hi: i64) -> i64 {
        lo + self.below((hi - lo).max(1) as u64) as i64
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len() as u64) as usize]
    }
}

struct Site {
    name: &'static str,
    host: &'static str,
    pages: &'static [&'static str],
}

const SITES: &[Site] = &[
    Site {
        name: "blog",
        host: "blog.example.com",
        pages: &[
            "/",
            "/posts/rust-sqlite/",
            "/posts/static-sites/",
            "/posts/ai-crawlers/",
            "/about/",
            "/archive/",
        ],
    },
    Site {
        name: "shop",
        host: "shop.example.com",
        pages: &["/", "/products/lamp/", "/products/desk/", "/cart/", "/faq/"],
    },
    Site {
        name: "docs",
        host: "docs.example.org",
        pages: &[
            "/",
            "/guide/install/",
            "/guide/configure/",
            "/reference/api/",
            "/changelog/",
        ],
    },
    Site {
        name: "photos",
        host: "photos.example.net",
        pages: &["/", "/2026/autumn/", "/2026/coast/", "/about/"],
    },
    Site {
        name: "book",
        host: "book.example.com",
        pages: &["/", "/chapter-1/", "/buy/", "/press/"],
    },
];

const ASSETS: &[(&str, &str)] = &[
    ("/assets/site.css", "text/css"),
    ("/assets/site.js", "text/javascript"),
    ("/assets/logo.svg", "image/svg+xml"),
    ("/assets/hero.webp", "image/webp"),
    ("/assets/inter.woff2", "font/woff2"),
    ("/favicon.ico", "image/x-icon"),
];

/// (ip prefix, country, region, city, lat, lon, asn, as org)
type Network = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    f64,
    f64,
    u32,
    &'static str,
);

const NETWORKS: &[Network] = &[
    (
        "73.15.",
        "US",
        "Colorado",
        "Denver",
        39.74,
        -104.99,
        7922,
        "Comcast Cable Communications, LLC",
    ),
    (
        "98.42.",
        "US",
        "Texas",
        "Austin",
        30.27,
        -97.74,
        11351,
        "Charter Communications Inc",
    ),
    (
        "172.56.",
        "US",
        "California",
        "Los Angeles",
        34.05,
        -118.24,
        21928,
        "T-Mobile USA, Inc.",
    ),
    (
        "86.12.",
        "GB",
        "England",
        "London",
        51.51,
        -0.13,
        2856,
        "British Telecommunications PLC",
    ),
    (
        "91.64.",
        "DE",
        "Berlin",
        "Berlin",
        52.52,
        13.40,
        3209,
        "Vodafone GmbH",
    ),
    (
        "2a01:e0a:",
        "FR",
        "Île-de-France",
        "Paris",
        48.86,
        2.35,
        12322,
        "Free SAS",
    ),
    (
        "49.36.",
        "IN",
        "Maharashtra",
        "Mumbai",
        19.08,
        72.88,
        55836,
        "Reliance Jio Infocomm Limited",
    ),
    (
        "128.32.",
        "US",
        "California",
        "Berkeley",
        37.87,
        -122.27,
        25,
        "University of California at Berkeley",
    ),
    (
        "52.70.",
        "US",
        "Virginia",
        "Ashburn",
        39.04,
        -77.49,
        14618,
        "Amazon.com, Inc.",
    ),
    (
        "20.171.",
        "US",
        "Iowa",
        "Des Moines",
        41.59,
        -93.62,
        8075,
        "Microsoft Corporation",
    ),
    (
        "66.249.",
        "US",
        "California",
        "Mountain View",
        37.39,
        -122.08,
        15169,
        "Google LLC",
    ),
    (
        "5.9.",
        "DE",
        "Bavaria",
        "Nuremberg",
        49.45,
        11.08,
        24940,
        "Hetzner Online GmbH",
    ),
    (
        "165.227.",
        "US",
        "New Jersey",
        "Clifton",
        40.86,
        -74.16,
        14061,
        "DigitalOcean, LLC",
    ),
    (
        "47.82.",
        "SG",
        "Singapore",
        "Singapore",
        1.29,
        103.85,
        45102,
        "Alibaba (US) Technology Co., Ltd.",
    ),
    (
        "185.191.",
        "NL",
        "North Holland",
        "Amsterdam",
        52.37,
        4.90,
        9009,
        "M247 Europe SRL",
    ),
    (
        "31.13.",
        "US",
        "Oregon",
        "Prineville",
        44.30,
        -120.83,
        32934,
        "Facebook, Inc.",
    ),
];

/// The location answer the server would have recorded for `ip`.
fn origin_of(ip: &str) -> Option<Origin> {
    let (_, country, region, city, lat, lon, asn, org) =
        NETWORKS.iter().find(|n| ip.starts_with(n.0))?;
    Some(Origin {
        country: Some((*country).into()),
        region: Some((*region).into()),
        city: Some((*city).into()),
        lat: Some(*lat),
        lon: Some(*lon),
        timezone: None,
        continent: None,
        asn: Some(*asn),
        as_org: Some((*org).into()),
    })
}

/// The block the server would have recorded for `ip`.
fn net(ip: &str) -> String {
    ip.parse().map(net_of).unwrap_or_default()
}

/// A stand-in shaped like the server's: 32 hex characters, the same for one address, user agent
/// and site on one UTC day, unrelated from one day to the next.
fn visitor(ts: i64, site: &str, ip: &str, ua: &str) -> String {
    let text = format!("{}|{site}|{ip}|{ua}", day_of(ts));
    format!("{:016x}{:016x}", hash(&text), hash(&format!("{text}|2")))
}

/// Crawlers whose operators publish the addresses they crawl from:
/// (lowercase user agent part, name, operator, published networks).
const PUBLISHED: &[(&str, &str, &str, &[&str])] = &[
    ("googlebot", "Googlebot", "Google", &["66.249."]),
    ("bingbot", "bingbot", "Microsoft", &["20.171."]),
    ("gptbot", "GPTBot", "OpenAI", &["20.171."]),
    ("oai-searchbot", "OAI-SearchBot", "OpenAI", &["20.171."]),
    ("chatgpt-user", "ChatGPT-User", "OpenAI", &["20.171."]),
    ("perplexitybot", "PerplexityBot", "Perplexity", &["52.70."]),
    ("amazonbot", "Amazonbot", "Amazon", &["52.70."]),
];

/// What the server would have found checking `ua` from `ip` at `ts`: the operators' lists are
/// fetched a few hours into the first day, so requests before that are unchecked.
fn crawler_of(ua: &str, ip: &str, ts: i64, checked_from: i64) -> Option<Crawler> {
    let lower = ua.to_ascii_lowercase();
    let (_, name, operator, nets) = PUBLISHED.iter().find(|p| lower.contains(p.0))?;
    let verdict = if ts < checked_from {
        Crawler::UNCHECKED
    } else if nets.iter().any(|n| ip.starts_with(n)) {
        Crawler::REAL
    } else {
        Crawler::IMPOSTOR
    };
    Some(Crawler {
        name: (*name).into(),
        operator: (*operator).into(),
        verdict: verdict.into(),
    })
}

fn ip_in(rng: &mut Rng, prefix: &str) -> String {
    if prefix.contains(':') {
        format!(
            "{prefix}{:x}:{:x}::{:x}",
            rng.below(0xffff),
            rng.below(0xffff),
            rng.below(0xffff) + 1
        )
    } else {
        format!("{prefix}{}.{}", rng.below(256), rng.below(254) + 1)
    }
}

/// A client's fingerprint: user agent, client hints and what its network stack sends.
struct Client {
    ua: &'static str,
    platform: Option<&'static str>,
    mobile: Option<&'static str>,
    brands: Option<&'static str>,
    ja4: &'static str,
    h2: Option<&'static str>,
    syn: (u8, u16, &'static str),
}

const CHROME_JA4: &str = "t13d1516h2_8daaf6152771_d8a2da3f94cd";
const SAFARI_JA4: &str = "t13d2014h2_a09f3c656075_14788d8d241b";
const FIREFOX_JA4: &str = "t13d1715h2_5b57614c22b0_3d5424432f57";
const CHROME_H2: &str = "1:65536;2:0;4:6291456;6:262144|15663105|0";
const SAFARI_H2: &str = "2:0;3:100;4:2097152;9:1|10420225|0";
const FIREFOX_H2: &str = "1:65536;2:0;4:131072;5:16384|12517377|0";
const LINUX_SYN: (u8, u16, &str) = (64, 64240, "mss,sok,ts,nop,ws");
const APPLE_SYN: (u8, u16, &str) = (64, 65535, "mss,nop,ws,nop,nop,ts,sok,eol,eol");
const WINDOWS_SYN: (u8, u16, &str) = (128, 64240, "mss,nop,ws,nop,nop,sok");

/// What a client with this JA4 puts in its TLS hello, as far as the analysis reads it: a
/// browser engine's hello has the shape only that engine sends ([`crate::shape`]).
fn hello_of(ja4: &str, host: &str) -> Hello {
    let run = |n: u16, first: u16| -> Vec<u16> { (0..n).map(|i| first + i).collect() };
    let with_grease = |mut list: Vec<u16>, grease: u16| {
        list.insert(0, grease);
        list
    };
    let (ciphers, extensions, cert_compression, grease) = match ja4 {
        CHROME_JA4 => (
            with_grease(run(15, 0x1301), 0x4a4a),
            vec![
                0x1a1a, 0, 5, 10, 11, 13, 16, 18, 23, 27, 35, 43, 45, 51, 17613, 65037, 65281,
            ],
            vec![2],
            true,
        ),
        SAFARI_JA4 => (
            with_grease(run(20, 0x1301), 0x2a2a),
            vec![0x3a3a, 0, 5, 10, 11, 13, 16, 18, 23, 27, 43, 45, 51, 65281],
            vec![1],
            true,
        ),
        FIREFOX_JA4 => (
            run(17, 0x1301),
            vec![0, 5, 10, 11, 13, 16, 21, 23, 28, 34, 35, 43, 45, 51, 65281],
            Vec::new(),
            false,
        ),
        other => (
            run(
                other.get(4..6).and_then(|n| n.parse().ok()).unwrap_or(12),
                0xc02b,
            ),
            vec![0, 5, 10, 11, 13, 16, 23, 43, 45, 51, 65281],
            Vec::new(),
            false,
        ),
    };
    Hello {
        sni: Some(host.into()),
        ja4: ja4.into(),
        ja3_hash: format!("{:032x}", u128::from(hash(ja4))),
        grease,
        ciphers,
        extensions,
        cert_compression,
        alpn: if ja4.contains("h2_") {
            vec!["h2".into(), "http/1.1".into()]
        } else {
            vec!["http/1.1".into()]
        },
        ..Hello::default()
    }
}

const BROWSERS: &[Client] = &[
    Client {
        ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        platform: Some("\"macOS\""),
        mobile: Some("?0"),
        brands: Some(
            "\"Google Chrome\";v=\"131\", \"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\"",
        ),
        ja4: CHROME_JA4,
        h2: Some(CHROME_H2),
        syn: APPLE_SYN,
    },
    Client {
        ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        platform: Some("\"Windows\""),
        mobile: Some("?0"),
        brands: Some(
            "\"Google Chrome\";v=\"131\", \"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\"",
        ),
        ja4: CHROME_JA4,
        h2: Some(CHROME_H2),
        syn: WINDOWS_SYN,
    },
    Client {
        ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.2903.86",
        platform: Some("\"Windows\""),
        mobile: Some("?0"),
        brands: Some(
            "\"Microsoft Edge\";v=\"131\", \"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\"",
        ),
        ja4: CHROME_JA4,
        h2: Some(CHROME_H2),
        syn: WINDOWS_SYN,
    },
    Client {
        ua: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
        platform: None,
        mobile: None,
        brands: None,
        ja4: SAFARI_JA4,
        h2: Some(SAFARI_H2),
        syn: APPLE_SYN,
    },
    Client {
        ua: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1",
        platform: None,
        mobile: None,
        brands: None,
        ja4: SAFARI_JA4,
        h2: Some(SAFARI_H2),
        syn: APPLE_SYN,
    },
    Client {
        ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
        platform: None,
        mobile: None,
        brands: None,
        ja4: SAFARI_JA4,
        h2: Some(SAFARI_H2),
        syn: APPLE_SYN,
    },
    Client {
        ua: "Mozilla/5.0 (iPad; CPU OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1",
        platform: None,
        mobile: None,
        brands: None,
        ja4: SAFARI_JA4,
        h2: Some(SAFARI_H2),
        syn: APPLE_SYN,
    },
    Client {
        ua: "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
        platform: Some("\"Android\""),
        mobile: Some("?1"),
        brands: Some(
            "\"Google Chrome\";v=\"131\", \"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\"",
        ),
        ja4: CHROME_JA4,
        h2: Some(CHROME_H2),
        syn: LINUX_SYN,
    },
    Client {
        ua: "Mozilla/5.0 (Linux; Android 14; SAMSUNG SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/26.0 Chrome/122.0.0.0 Mobile Safari/537.36",
        platform: Some("\"Android\""),
        mobile: Some("?1"),
        brands: None,
        ja4: CHROME_JA4,
        h2: Some(CHROME_H2),
        syn: LINUX_SYN,
    },
    Client {
        ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
        platform: None,
        mobile: None,
        brands: None,
        ja4: FIREFOX_JA4,
        h2: Some(FIREFOX_H2),
        syn: WINDOWS_SYN,
    },
    Client {
        ua: "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
        platform: None,
        mobile: None,
        brands: None,
        ja4: FIREFOX_JA4,
        h2: Some(FIREFOX_H2),
        syn: LINUX_SYN,
    },
    Client {
        ua: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 Instagram 339.0.3.12.91 (iPhone14,5; iOS 18_1; en_US; en; scale=3.00; 1170x2532; 618120587)",
        platform: None,
        mobile: None,
        brands: None,
        ja4: SAFARI_JA4,
        h2: Some(SAFARI_H2),
        syn: APPLE_SYN,
    },
    Client {
        ua: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 [FBAN/FBIOS;FBAV/470.0.0.38.109;FBBV/628456789;FBDV/iPhone14,5;FBMD/iPhone;FBSN/iOS;FBSV/18.1;FBSS/3;FBID/phone;FBLC/en_US;FBOP/5]",
        platform: None,
        mobile: None,
        brands: None,
        ja4: SAFARI_JA4,
        h2: Some(SAFARI_H2),
        syn: APPLE_SYN,
    },
    Client {
        ua: "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        platform: Some("\"Chrome OS\""),
        mobile: Some("?0"),
        brands: Some(
            "\"Google Chrome\";v=\"131\", \"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\"",
        ),
        ja4: CHROME_JA4,
        h2: Some(CHROME_H2),
        syn: LINUX_SYN,
    },
];

const fn agent(ua: &'static str, ja4: &'static str) -> Client {
    Client {
        ua,
        platform: None,
        mobile: None,
        brands: None,
        ja4,
        h2: None,
        syn: LINUX_SYN,
    }
}

const GO_JA4: &str = "t13d1312h2_f57a46bbacb6_e7c285222651";
const PY_JA4: &str = "t13d1812h1_85036bcba153_375ca2c5e164";
const CURL_JA4: &str = "t13d3112h2_e8f1e7e78f70_6bebaf5329ac";

/// (client, network prefixes, requests per day, pages only)
const CRAWLERS: &[(Client, &[&str], u64)] = &[
    (
        agent(
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)",
            GO_JA4,
        ),
        &["20.171."],
        30,
    ),
    (
        agent(
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
            GO_JA4,
        ),
        &["52.70."],
        25,
    ),
    (
        agent("CCBot/2.0 (https://commoncrawl.org/faq/)", PY_JA4),
        &["52.70."],
        10,
    ),
    (
        agent(
            "Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36 (compatible; Bytespider; spider-feedback@bytedance.com)",
            GO_JA4,
        ),
        &["47.82."],
        20,
    ),
    (
        agent(
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Amazonbot/0.1; +https://developer.amazon.com/support/amazonbot) Chrome/119.0.6045.214 Safari/537.36",
            GO_JA4,
        ),
        &["52.70."],
        8,
    ),
    (
        agent(
            "meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)",
            GO_JA4,
        ),
        &["31.13."],
        8,
    ),
    (
        agent(
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot",
            GO_JA4,
        ),
        &["20.171."],
        8,
    ),
    (
        agent(
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)",
            GO_JA4,
        ),
        &["52.70."],
        6,
    ),
    (
        agent(
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-SearchBot/1.0; +Claude-SearchBot@anthropic.com)",
            GO_JA4,
        ),
        &["52.70."],
        4,
    ),
    (
        agent(
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
            GO_JA4,
        ),
        &["66.249."],
        20,
    ),
    // Someone using Google's and OpenAI's crawler names from rented servers.
    (
        agent(
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
            PY_JA4,
        ),
        &["5.9.", "185.191."],
        4,
    ),
    (
        agent(
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)",
            PY_JA4,
        ),
        &["165.227."],
        3,
    ),
    (
        agent(
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm) Chrome/116.0.1938.76 Safari/537.36",
            GO_JA4,
        ),
        &["20.171."],
        12,
    ),
    (
        agent(
            "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)",
            GO_JA4,
        ),
        &["5.9."],
        10,
    ),
    (
        agent(
            "Mozilla/5.0 (compatible; SemrushBot/7~bl; +http://www.semrush.com/bot.html)",
            GO_JA4,
        ),
        &["185.191."],
        6,
    ),
];

/// Fetches made because a person asked an assistant, and link previews.
const ON_DEMAND: &[(Client, &[&str], u64, bool)] = &[
    (
        agent(
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot",
            GO_JA4,
        ),
        &["20.171."],
        6,
        false,
    ),
    (
        agent(
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-User/1.0; +Claude-User@anthropic.com)",
            GO_JA4,
        ),
        &["52.70."],
        3,
        false,
    ),
    (
        agent(
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Perplexity-User/1.0; +https://perplexity.ai/perplexity-user)",
            GO_JA4,
        ),
        &["52.70."],
        3,
        false,
    ),
    (
        agent(
            "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
            GO_JA4,
        ),
        &["52.70."],
        3,
        true,
    ),
    (agent("Twitterbot/1.0", GO_JA4), &["165.227."], 2, true),
    (
        agent(
            "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
            GO_JA4,
        ),
        &["31.13."],
        2,
        true,
    ),
    (
        agent(
            "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)",
            GO_JA4,
        ),
        &["165.227."],
        2,
        true,
    ),
    (
        agent(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_11_1) AppleWebKit/601.2.4 (KHTML, like Gecko) Version/9.0.1 Safari/601.2.4 facebookexternalhit/1.1 Facebot Twitterbot/1.0",
            SAFARI_JA4,
        ),
        &["73.15.", "172.56."],
        2,
        true,
    ),
    (
        agent(
            "Mozilla/5.0 (compatible; Bluesky Cardyb/1.1; +mailto:support@bsky.app)",
            GO_JA4,
        ),
        &["165.227."],
        1,
        true,
    ),
    (
        agent("curl/8.7.1", CURL_JA4),
        &["73.15.", "165.227."],
        3,
        false,
    ),
    (
        agent("python-requests/2.32.3", PY_JA4),
        &["165.227.", "5.9."],
        3,
        false,
    ),
];

const PROBE_PATHS: &[&str] = &[
    "/wp-login.php",
    "/xmlrpc.php",
    "/.env",
    "/.git/config",
    "/phpmyadmin/index.php",
    "/cgi-bin/luci",
    "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
    "/actuator/env",
    "/wp-admin/setup-config.php",
];
const PROBE_UAS: &[&str] = &[
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36",
    "Mozilla/5.0 zgrab/0.x",
    "python-requests/2.25.1",
    "",
];

const REFERERS: &[(&str, u64)] = &[
    ("", 40),
    ("https://www.google.com/", 20),
    ("https://t.co/", 6),
    ("https://news.ycombinator.com/", 5),
    ("https://chatgpt.com/", 5),
    ("https://www.bing.com/", 4),
    ("https://duckduckgo.com/", 4),
    ("https://l.facebook.com/", 4),
    ("https://www.reddit.com/", 4),
    ("https://perplexity.ai/", 3),
    ("https://claude.ai/", 2),
    ("https://bsky.app/", 3),
];

struct Gen {
    rng: Rng,
    seq: u64,
    out: Vec<Record>,
    /// When the crawler lists had been fetched.
    checked_from: i64,
    /// Requests come through a proxy: the round trip is short and the handshake long.
    proxied: bool,
    /// The next request posts this piece of a recording.
    piece: Option<String>,
}

impl Gen {
    fn id(&mut self, ts: i64) -> String {
        self.seq += 1;
        let ms = (ts / 1000) as u64;
        let tail = self.rng.next();
        format!(
            "{:08x}-{:04x}-7{:03x}-{:04x}-{:012x}",
            ms >> 16,
            ms & 0xffff,
            self.seq & 0xfff,
            0x8000 | (tail & 0x3fff),
            (tail >> 16) & 0xffff_ffff_ffff
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn request(
        &mut self,
        ts: i64,
        client: &Client,
        ip: &str,
        site: &Site,
        path: &str,
        query: Option<&str>,
        status: u16,
        content_type: Option<&str>,
        dest: Option<&str>,
        referer: Option<&str>,
        conn_id: &str,
        seq: u32,
    ) {
        let node = if hash(ip).is_multiple_of(3) {
            "fra"
        } else {
            "ash"
        };
        let mut headers: Vec<(String, String)> = Vec::new();
        if !client.ua.is_empty() {
            headers.push(("user-agent".into(), client.ua.into()));
        }
        headers.push(("accept-encoding".into(), "gzip, deflate, br".into()));
        if let Some(dest) = dest {
            let accept = if dest == "document" {
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
            } else {
                "*/*"
            };
            headers.push(("accept".into(), accept.into()));
            headers.push((
                "accept-language".into(),
                (*self.rng.pick(&[
                    "en-US,en;q=0.9",
                    "en-GB,en;q=0.8",
                    "de-DE,de;q=0.9,en;q=0.7",
                    "fr-FR,fr;q=0.9",
                ]))
                .into(),
            ));
            headers.push(("sec-fetch-dest".into(), dest.into()));
            headers.push((
                "sec-fetch-mode".into(),
                if dest == "document" {
                    "navigate"
                } else {
                    "no-cors"
                }
                .into(),
            ));
            headers.push((
                "sec-fetch-site".into(),
                if referer.is_some_and(|r| r.contains(site.host)) {
                    "same-origin"
                } else if referer.is_some() {
                    "cross-site"
                } else {
                    "none"
                }
                .into(),
            ));
            if dest == "document" {
                headers.push(("sec-fetch-user".into(), "?1".into()));
            }
        }
        if let Some(p) = client.platform {
            headers.push(("sec-ch-ua-platform".into(), p.into()));
        }
        if let Some(m) = client.mobile {
            headers.push(("sec-ch-ua-mobile".into(), m.into()));
        }
        if let Some(b) = client.brands {
            headers.push(("sec-ch-ua".into(), b.into()));
        }
        if let Some(r) = referer {
            headers.push(("referer".into(), r.into()));
        }
        if status == 304 {
            headers.push(("if-none-match".into(), "\"abc123\"".into()));
        }
        let body = match status {
            200 => 2_000 + self.rng.below(120_000),
            _ => 0,
        };
        let mut resp_headers = Vec::new();
        if let Some(ct) = content_type {
            let value = if ct.starts_with("text/") {
                format!("{ct}; charset=utf-8")
            } else {
                ct.to_string()
            };
            resp_headers.push(("content-type".to_string(), value));
        }
        let ttfb = 200 + self.rng.below(3_000);
        let rtt = if self.proxied {
            900 + (hash(ip) % 3_000) as u32
        } else {
            8_000 + (hash(ip) % 180_000) as u32
        };
        let handshake_us = if self.proxied {
            u64::from(rtt) + 240_000 + hash(ip) % 400_000
        } else {
            u64::from(rtt) * 2
        };
        let piece = self.piece.take();
        let handler = match (&piece, path) {
            (Some(_), _) => ("hand", Some("piece")),
            (None, "/-/hand.js") => ("hand", Some("script")),
            _ => ("static", None),
        };
        let id = self.id(ts);
        self.out.push(Record {
            v: SCHEMA_VERSION,
            kind: Kind::Request,
            id,
            node: node.into(),
            ts,
            conn: Conn {
                id: conn_id.into(),
                net: net(ip),
                port: 40_000 + self.rng.below(25_000) as u16,
                local_ip: "198.51.100.10".into(),
                local_port: 443,
                accepted_ts: ts - 50_000,
                seq,
            },
            visitor: Some(visitor(ts, site.name, ip, client.ua)),
            origin: origin_of(ip),
            crawler: crawler_of(client.ua, ip, ts, self.checked_from),
            syn: Some(Syn {
                ip_version: if ip.contains(':') { 6 } else { 4 },
                ttl: client.syn.0 - (hash(ip) % 20) as u8,
                df: true,
                ecn: false,
                window: client.syn.1,
                mss: Some(1460),
                wscale: Some(if client.syn.0 == 128 { 8 } else { 7 }),
                sack: true,
                timestamps: client.syn.2.contains("ts"),
                options: client.syn.2.into(),
                raw: String::new(),
            }),
            tls: Some(Tls {
                version: "TLSv1.3".into(),
                cipher: "TLS13_AES_128_GCM_SHA256".into(),
                alpn: Some(
                    if client.h2.is_some() {
                        "h2"
                    } else {
                        "http/1.1"
                    }
                    .into(),
                ),
                sni: Some(site.host.into()),
                handshake_us,
                hello: Some(hello_of(client.ja4, site.host)),
            }),
            h2: client.h2.map(|fp| H2 {
                fingerprint: fp.into(),
                ..H2::default()
            }),
            req: Some(Req {
                method: if piece.is_some() { "POST" } else { "GET" }.into(),
                scheme: "https".into(),
                authority: site.host.into(),
                path: path.into(),
                query: query.map(str::to_string),
                version: if client.h2.is_some() {
                    "HTTP/2"
                } else {
                    "HTTP/1.1"
                }
                .into(),
                headers,
                body_bytes: piece.as_ref().map_or(0, |p| p.len() as u64),
            }),
            resp: Some(Resp {
                status,
                headers: resp_headers,
                body_bytes: body,
                ttfb_us: ttfb,
                total_us: ttfb + body / 50,
                completed: true,
            }),
            route: Some(Route {
                site: site.name.into(),
                handler: handler.0.into(),
                detail: handler.1.map(str::to_string),
            }),
            tcp: Some(TcpStats {
                rtt_us: rtt,
                rttvar_us: rtt / 4,
                min_rtt_us: rtt - rtt / 10,
                snd_mss: 1448,
                snd_cwnd: 10,
                bytes_acked: body,
                ..TcpStats::default()
            }),
            end: None,
            hand: piece,
        });
    }

    /// Posts the pieces of one page view's recording, each `(ms after the page, piece)`, and
    /// returns the connection's next request number.
    #[allow(clippy::too_many_arguments)]
    fn post_recording(
        &mut self,
        page_ts: i64,
        client: &Client,
        ip: &str,
        site: &Site,
        page_url: &str,
        conn_id: &str,
        mut seq: u32,
        pieces: Vec<(i64, String)>,
    ) -> u32 {
        for (after_ms, piece) in pieces {
            seq += 1;
            self.piece = Some(piece);
            self.request(
                page_ts + after_ms * 1000,
                client,
                ip,
                site,
                "/-/hand",
                None,
                204,
                None,
                Some("empty"),
                Some(page_url),
                conn_id,
                seq,
            );
        }
        seq
    }

    /// The end of a connection that carried requests.
    fn close(&mut self, accepted_ts: i64, ip: &str, conn_id: &str, requests: u32, open_us: u64) {
        let id = self.id(accepted_ts + open_us as i64);
        let node = if hash(ip).is_multiple_of(3) {
            "fra"
        } else {
            "ash"
        };
        self.out.push(Record {
            v: SCHEMA_VERSION,
            kind: Kind::Connection,
            id,
            node: node.into(),
            ts: accepted_ts,
            conn: Conn {
                id: conn_id.into(),
                net: net(ip),
                port: 40_000 + self.rng.below(25_000) as u16,
                local_ip: "198.51.100.10".into(),
                local_port: 443,
                accepted_ts,
                seq: 0,
            },
            visitor: Some(visitor(accepted_ts, "", ip, "")),
            origin: origin_of(ip),
            crawler: None,
            syn: None,
            tls: None,
            h2: None,
            req: None,
            resp: None,
            route: None,
            tcp: None,
            end: Some(ConnEnd {
                outcome: "closed".into(),
                duration_us: open_us,
                bytes_in: u64::from(requests) * 420,
                requests,
                error: None,
                first_bytes: None,
            }),
            hand: None,
        });
    }

    fn connection(&mut self, ts: i64, ip: &str, outcome: &str, first_bytes: Option<&str>) {
        let id = self.id(ts);
        let conn_id = self.id(ts);
        let node = if hash(ip).is_multiple_of(3) {
            "fra"
        } else {
            "ash"
        };
        self.out.push(Record {
            v: SCHEMA_VERSION,
            kind: Kind::Connection,
            id,
            node: node.into(),
            ts,
            conn: Conn {
                id: conn_id,
                net: net(ip),
                port: 30_000 + self.rng.below(30_000) as u16,
                local_ip: "198.51.100.10".into(),
                local_port: *self.rng.pick(&[443, 80]),
                accepted_ts: ts,
                seq: 0,
            },
            visitor: Some(visitor(ts, "", ip, "")),
            origin: origin_of(ip),
            crawler: None,
            syn: Some(Syn {
                ip_version: 4,
                ttl: 240,
                window: 1024,
                mss: Some(1460),
                options: "mss".into(),
                ..Syn::default()
            }),
            tls: None,
            h2: None,
            req: None,
            resp: None,
            route: None,
            tcp: None,
            end: Some(ConnEnd {
                outcome: outcome.into(),
                duration_us: self.rng.below(5_000_000),
                bytes_in: first_bytes.map_or(0, |b| b.len() as u64 / 2),
                requests: 0,
                error: (outcome == "handshake_failed").then(|| "no shared cipher".to_string()),
                first_bytes: first_bytes.map(str::to_string),
            }),
            hand: None,
        });
    }
}

/// What a page view's recorder reports in the fixture.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Recorded {
    /// A pointer or a finger moved, the page was scrolled by it.
    Hand,
    /// The page was open and nothing happened.
    Still,
    /// The page scrolled with no input: a script did it.
    Scrolled,
    /// The browser said software was driving it, and the pointer went in a straight line.
    Automated,
}

/// The events of a piece, written the way the recorder writes them: each time and position as
/// the change since the one before, in tenths.
struct Events {
    text: String,
    at: i64,
    last: i64,
    x: i64,
    y: i64,
    px: i64,
    py: i64,
    scroll: i64,
    last_scroll: i64,
}

impl Events {
    fn new(at: i64, x: i64, y: i64) -> Events {
        Events {
            text: String::new(),
            at,
            last: 0,
            x,
            y,
            px: 0,
            py: 0,
            scroll: 0,
            last_scroll: 0,
        }
    }

    fn push(&mut self, letter: char, rest: &str) {
        if !self.text.is_empty() {
            self.text.push(';');
        }
        self.text
            .push_str(&format!("{letter}{}{rest}", self.at - self.last));
        self.last = self.at;
    }

    fn point(&mut self, letter: char, more: &str) {
        let rest = format!(",{},{}{more}", self.x - self.px, self.y - self.py);
        (self.px, self.py) = (self.x, self.y);
        self.push(letter, &rest);
    }

    fn scrolled(&mut self, by: i64) {
        self.scroll = (self.scroll + by).max(0);
        let rest = format!(",0,{}", self.scroll - self.last_scroll);
        self.last_scroll = self.scroll;
        self.push('S', &rest);
    }
}

/// The pieces a page view's recorder posts, each with the milliseconds after the page request
/// at which it arrives. `stay_ms` is how long the page stays open.
fn recording(
    rng: &mut Rng,
    path: &str,
    what: Recorded,
    mobile: bool,
    stay_ms: i64,
) -> Vec<(i64, String)> {
    let view = format!("{:x}", rng.next() >> 16);
    let (width, height) = if mobile {
        (3_900, 8_440)
    } else {
        (14_400, 9_000)
    };
    let document = height * (2 + rng.below(8) as i64);
    let automated = i64::from(what == Recorded::Automated);
    let head = |number: u32, sent_ms: i64, base: i64| {
        format!(
            r#"{{"v":1,"p":"{view}","n":{number},"u":"{path}","t":{sent_ms},"b":{base},"dh":{document}"#
        )
    };
    let mut pieces = vec![(
        350,
        format!(
            r#"{},"w":{width},"h":{height},"sx":0,"sy":0,"wd":{automated},"vs":1,"fr":0}}"#,
            head(0, 350, 0)
        ),
    )];
    let mut e = Events::new(
        8_000 + rng.range(0, 30_000),
        rng.range(width / 5, width * 4 / 5),
        rng.range(height / 5, height * 4 / 5),
    );
    match what {
        Recorded::Still => {}
        Recorded::Scrolled => {
            for _ in 0..(3 + rng.below(5)) {
                e.at += 10_000 + rng.range(0, 5_000);
                e.scrolled(height);
            }
        }
        Recorded::Automated => {
            // Straight to a link at an even pace, then a click.
            let (to_x, to_y) = (rng.range(1_000, width - 1_000), rng.range(1_000, height));
            let (from_x, from_y) = (e.x, e.y);
            for step in 0..=20 {
                e.at += 160;
                e.x = from_x + (to_x - from_x) * step / 20;
                e.y = from_y + (to_y - from_y) * step / 20;
                e.point('M', "");
            }
            e.at += 500;
            e.point('D', ",0");
            e.at += 300;
            e.point('U', ",0");
        }
        Recorded::Hand if mobile => {
            for _ in 0..(2 + rng.below(4)) {
                e.at += 6_000 + rng.range(0, 40_000);
                e.x = rng.range(width / 4, width * 3 / 4);
                e.y = rng.range(height / 2, height * 4 / 5);
                e.point('T', ",1");
                let mut speed = 300 + rng.range(0, 500);
                for _ in 0..(8 + rng.below(14)) {
                    e.at += 160 + rng.range(0, 20);
                    e.x += rng.range(-12, 13);
                    e.y -= speed;
                    speed = speed * 9 / 10 + rng.range(0, 30);
                    e.point('V', "");
                    e.at += 10;
                    e.scrolled(speed);
                }
                e.at += 300;
                e.push('E', ",0");
                // The page glides on after the finger lifts.
                for _ in 0..(4 + rng.below(6)) {
                    e.at += 160;
                    speed = speed * 7 / 10;
                    e.scrolled(speed.max(5));
                }
            }
        }
        Recorded::Hand => {
            for _ in 0..(2 + rng.below(4)) {
                // The pointer sweeps to somewhere else, quick in the middle and slow at the
                // ends, never quite straight.
                e.at += 4_000 + rng.range(0, 30_000);
                let (from_x, from_y) = (e.x, e.y);
                let to_x = rng.range(600, width - 600);
                let to_y = rng.range(600, height - 600);
                let bend = rng.range(-1_500, 1_500);
                let samples = 24 + rng.below(50) as i64;
                for step in 1..=samples {
                    let t = step as f64 / samples as f64;
                    let eased = t * t * (3.0 - 2.0 * t);
                    let arc = (4.0 * t * (1.0 - t) * bend as f64) as i64;
                    e.at += 60 + rng.range(0, 60);
                    e.x = from_x
                        + ((to_x - from_x) as f64 * eased) as i64
                        + arc / 3
                        + rng.range(-6, 7);
                    e.y = from_y + ((to_y - from_y) as f64 * eased) as i64 + arc + rng.range(-6, 7);
                    e.point(if step % 3 == 0 { 'm' } else { 'M' }, "");
                }
                if rng.chance(30) {
                    e.at += 900 + rng.range(0, 3_000);
                    e.point('D', ",0");
                    e.at += 700 + rng.range(0, 600);
                    e.point('U', ",0");
                }
                // Then the wheel turns, in a few bursts.
                for _ in 0..(3 + rng.below(12)) {
                    e.at += 300 + rng.range(0, 1_500);
                    let turn = if rng.chance(12) { -1_000 } else { 1_000 };
                    e.push('W', &format!(",0,{turn},0"));
                    for glide in [600, 300, 100] {
                        e.at += 160;
                        e.scrolled(glide * turn / 1_000);
                    }
                }
            }
        }
    }
    let events_end_ms = e.at / 10 + 400;
    let stay_ms = stay_ms.max(events_end_ms + 500);
    if !e.text.is_empty() {
        pieces.push((
            events_end_ms,
            format!(r#"{},"e":"{}"}}"#, head(1, events_end_ms, 0), e.text),
        ));
    }
    let number = pieces.len() as u32;
    pieces.push((
        stay_ms,
        format!(
            r#"{},"e":"H{}","end":1}}"#,
            head(number, stay_ms, e.last),
            stay_ms * 10 - e.last
        ),
    ));
    pieces
}

/// The fixture records for the seven days before `end_ts`, in no particular order.
pub fn records(end_ts: i64) -> Vec<Record> {
    let start = end_ts - 7 * DAY_US;
    let mut g = Gen {
        rng: Rng(0x00d0_0a11_a175_1500),
        seq: 0,
        out: Vec::new(),
        checked_from: start + 5 * 3_600 * 1_000_000,
        proxied: false,
        piece: None,
    };
    let human_nets: &[&str] = &[
        "73.15.",
        "98.42.",
        "172.56.",
        "86.12.",
        "91.64.",
        "2a01:e0a:",
        "49.36.",
        "128.32.",
    ];
    // People who come back most days from the same address and browser. Their stand-in is new
    // each day, as the server's is.
    let regulars: Vec<(&Site, &Client, String)> = (0..4)
        .map(|_| {
            let site = g.rng.pick(SITES);
            let client = g.rng.pick(BROWSERS);
            let net = *g.rng.pick(human_nets);
            (site, client, ip_in(&mut g.rng, net))
        })
        .collect();

    for day in 0..7 {
        let day_start = start + day * DAY_US;
        // People: around forty visits a day, busier in the afternoon UTC.
        let visits = 32 + g.rng.below(16);
        for n in 0..visits {
            let regular = regulars.get(n as usize).filter(|_| g.rng.chance(75));
            let (site, client, ip) = match regular {
                Some((site, client, ip)) => (*site, *client, ip.clone()),
                None => {
                    let site = g.rng.pick(SITES);
                    let client = g.rng.pick(BROWSERS);
                    let net = *g.rng.pick(human_nets);
                    (site, client, ip_in(&mut g.rng, net))
                }
            };
            let mut ts =
                day_start + g.rng.range(6 * 60, 23 * 60) * MIN_US + g.rng.range(0, 60_000_000);
            let roll = g.rng.below(100);
            let mut acc = 0;
            let mut referer = "";
            for (r, w) in REFERERS {
                acc += w;
                if roll < acc {
                    referer = r;
                    break;
                }
            }
            let utm = if g.rng.chance(12) {
                Some(*g.rng.pick(&[
                    "utm_source=newsletter&utm_medium=email&utm_campaign=december",
                    "utm_source=bsky&utm_medium=social",
                    "utm_source=hn",
                ]))
            } else {
                None
            };
            let returns = if g.rng.chance(15) { 2 } else { 1 };
            let mobile = client.ua.contains("Mobile");
            for visit in 0..returns {
                let conn_id = g.id(ts);
                let opened = ts;
                let pages = 1 + g.rng.below(4);
                let mut path = *g.rng.pick(site.pages);
                let mut prev: Option<String> = if visit == 0 && !referer.is_empty() {
                    Some(referer.to_string())
                } else {
                    None
                };
                let mut seq = 0;
                for p in 0..pages {
                    seq += 1;
                    let query = if p == 0 && visit == 0 { utm } else { None };
                    let status = if g.rng.chance(4) { 404 } else { 200 };
                    g.request(
                        ts,
                        client,
                        &ip,
                        site,
                        path,
                        query,
                        status,
                        Some("text/html"),
                        Some("document"),
                        prev.as_deref(),
                        &conn_id,
                        seq,
                    );
                    let page_url = format!("https://{}{}", site.host, path);
                    // A cached second view revalidates instead of downloading the assets again.
                    let cached = p > 0 || visit > 0;
                    let n_assets = if g.rng.chance(85) {
                        3 + g.rng.below(3)
                    } else {
                        0
                    };
                    for a in 0..n_assets {
                        let (asset, ct) = ASSETS[(a as usize + p as usize) % ASSETS.len()];
                        let dest = match ct {
                            "text/css" => "style",
                            "text/javascript" => "script",
                            "font/woff2" => "font",
                            _ => "image",
                        };
                        seq += 1;
                        let status = if cached { 304 } else { 200 };
                        g.request(
                            ts + 80_000 + a as i64 * 15_000,
                            client,
                            &ip,
                            site,
                            asset,
                            None,
                            status,
                            (status == 200).then_some(ct),
                            Some(dest),
                            Some(&page_url),
                            &conn_id,
                            seq,
                        );
                    }
                    let stay = g.rng.range(10, 240);
                    // The page's recorder comes with the page's other files, then reports. A
                    // regular always moves something; most others do.
                    if regular.is_some() || n_assets > 0 {
                        if !cached {
                            seq += 1;
                            g.request(
                                ts + 90_000,
                                client,
                                &ip,
                                site,
                                "/-/hand.js",
                                None,
                                200,
                                Some("text/javascript"),
                                Some("script"),
                                Some(&page_url),
                                &conn_id,
                                seq,
                            );
                        }
                        let what = match g.rng.below(100) {
                            _ if regular.is_some() => Recorded::Hand,
                            0..=79 => Recorded::Hand,
                            80..=94 => Recorded::Still,
                            _ => Recorded::Scrolled,
                        };
                        let pieces = recording(&mut g.rng, path, what, mobile, stay * 1000 - 200);
                        seq = g.post_recording(
                            ts, client, &ip, site, &page_url, &conn_id, seq, pieces,
                        );
                    }
                    prev = Some(page_url);
                    ts += stay * 1_000_000;
                    path = *g.rng.pick(site.pages);
                }
                let lingered = g.rng.below(90_000_000);
                g.close(
                    opened - 50_000,
                    &ip,
                    &conn_id,
                    seq,
                    (ts - opened) as u64 + lingered,
                );
                ts += g.rng.range(45, 300) * MIN_US;
            }
        }

        // Programs that say they are a browser and connect like what they are: one page, no
        // files, from a datacenter.
        let datacenters: &[&str] = &["5.9.", "185.191.", "47.82.", "165.227."];
        for _ in 0..(10 + g.rng.below(8)) {
            let dressed = Client {
                ua: g.rng.pick(BROWSERS).ua,
                ..agent("", g.rng.pick(&[GO_JA4, GO_JA4, PY_JA4, CURL_JA4]))
            };
            let net = *g.rng.pick(datacenters);
            let ip = ip_in(&mut g.rng, net);
            let site = g.rng.pick(SITES);
            let ts = day_start + g.rng.range(0, DAY_US / 1_000_000) * 1_000_000;
            let conn_id = g.id(ts);
            for page in 0..(1 + g.rng.below(3)) {
                let path = *g.rng.pick(site.pages);
                g.request(
                    ts + i64::from(page as u32) * 700_000,
                    &dressed,
                    &ip,
                    site,
                    path,
                    None,
                    200,
                    Some("text/html"),
                    None,
                    None,
                    &conn_id,
                    page as u32 + 1,
                );
            }
        }
        // Chrome saying it is Safari on an iPhone: a real browser engine, the wrong one.
        let iphone = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1";
        let chrome = &BROWSERS[0];
        for _ in 0..(2 + g.rng.below(3)) {
            let wrong_engine = Client {
                ua: iphone,
                platform: None,
                mobile: None,
                brands: chrome.brands,
                ja4: CHROME_JA4,
                h2: Some(CHROME_H2),
                syn: LINUX_SYN,
            };
            let net = *g.rng.pick(datacenters);
            let ip = ip_in(&mut g.rng, net);
            let site = g.rng.pick(SITES);
            let ts = day_start + g.rng.range(0, DAY_US / 1_000_000) * 1_000_000;
            let conn_id = g.id(ts);
            let path = *g.rng.pick(site.pages);
            g.request(
                ts,
                &wrong_engine,
                &ip,
                site,
                path,
                None,
                200,
                Some("text/html"),
                Some("document"),
                None,
                &conn_id,
                1,
            );
            let (asset, ct) = ASSETS[0];
            g.request(
                ts + 60_000,
                &wrong_engine,
                &ip,
                site,
                asset,
                None,
                200,
                Some(ct),
                Some("style"),
                None,
                &conn_id,
                2,
            );
        }
        // Real browsers that reach the site through a proxy and move nothing, or that say
        // software is driving them.
        for n in 0..(6 + g.rng.below(4)) {
            let net = *g.rng.pick(datacenters);
            let ip = ip_in(&mut g.rng, net);
            let site = g.rng.pick(SITES);
            let ts = day_start + g.rng.range(0, DAY_US / 1_000_000) * 1_000_000;
            let conn_id = g.id(ts);
            let path = *g.rng.pick(site.pages);
            let page_url = format!("https://{}{}", site.host, path);
            let what = match n {
                0 | 1 => Recorded::Automated,
                2 => Recorded::Scrolled,
                _ => Recorded::Still,
            };
            g.proxied = what != Recorded::Automated;
            g.request(
                ts,
                chrome,
                &ip,
                site,
                path,
                None,
                200,
                Some("text/html"),
                Some("document"),
                None,
                &conn_id,
                1,
            );
            let mut seq = 1;
            for (a, (asset, ct)) in ASSETS.iter().take(3).enumerate() {
                seq += 1;
                g.request(
                    ts + 80_000 + a as i64 * 15_000,
                    chrome,
                    &ip,
                    site,
                    asset,
                    None,
                    200,
                    Some(ct),
                    Some("script"),
                    Some(&page_url),
                    &conn_id,
                    seq,
                );
            }
            seq += 1;
            g.request(
                ts + 130_000,
                chrome,
                &ip,
                site,
                "/-/hand.js",
                None,
                200,
                Some("text/javascript"),
                Some("script"),
                Some(&page_url),
                &conn_id,
                seq,
            );
            let stay = g.rng.range(2, 20) * 1000;
            let pieces = recording(&mut g.rng, path, what, false, stay);
            seq = g.post_recording(ts, chrome, &ip, site, &page_url, &conn_id, seq, pieces);
            g.proxied = false;
            g.close(
                ts - 50_000,
                &ip,
                &conn_id,
                seq,
                stay as u64 * 1000 + 400_000,
            );
        }

        // Crawlers walk pages and the files crawlers ask for, no assets.
        for (client, nets, per_day) in CRAWLERS {
            let net = g.rng.pick(nets).to_owned();
            let ip = ip_in(&mut g.rng, net);
            for _ in 0..*per_day {
                let site = g.rng.pick(SITES);
                let ts = day_start + g.rng.range(0, DAY_US / 1_000_000) * 1_000_000;
                let conn_id = g.id(ts);
                let (path, ct, status) = match g.rng.below(10) {
                    0 => ("/robots.txt", "text/plain", 200),
                    1 => ("/sitemap.xml", "application/xml", 200),
                    2 => ("/old-page/", "text/html", 404),
                    _ => (*g.rng.pick(site.pages), "text/html", 200),
                };
                g.request(
                    ts,
                    client,
                    &ip,
                    site,
                    path,
                    None,
                    status,
                    Some(ct),
                    None,
                    None,
                    &conn_id,
                    1,
                );
            }
        }

        for (client, nets, per_day, preview) in ON_DEMAND {
            for _ in 0..*per_day {
                let net = g.rng.pick(nets).to_owned();
                let ip = ip_in(&mut g.rng, net);
                let site = g.rng.pick(SITES);
                let ts = day_start + g.rng.range(0, DAY_US / 1_000_000) * 1_000_000;
                let conn_id = g.id(ts);
                let path = *g.rng.pick(site.pages);
                g.request(
                    ts,
                    client,
                    &ip,
                    site,
                    path,
                    None,
                    200,
                    Some("text/html"),
                    None,
                    None,
                    &conn_id,
                    1,
                );
                if *preview {
                    g.request(
                        ts + 400_000,
                        client,
                        &ip,
                        site,
                        "/assets/og-image.png",
                        None,
                        200,
                        Some("image/png"),
                        None,
                        None,
                        &conn_id,
                        2,
                    );
                }
            }
        }

        // Monitors: an uptime check every half hour on one site, the server's own check hourly.
        let uptime = agent(
            "Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)",
            GO_JA4,
        );
        let door = agent("door/0.1.0 health", CURL_JA4);
        for slot in 0..48 {
            let ts = day_start + slot * 30 * MIN_US + 7_000_000;
            let conn_id = g.id(ts);
            g.request(
                ts,
                &uptime,
                "165.227.10.20",
                &SITES[1],
                "/",
                None,
                200,
                Some("text/html"),
                None,
                None,
                &conn_id,
                1,
            );
            if slot % 2 == 0 {
                let conn_id = g.id(ts);
                g.request(
                    ts + 1_000_000,
                    &door,
                    "198.51.100.11",
                    &SITES[0],
                    "/",
                    None,
                    200,
                    Some("text/html"),
                    None,
                    None,
                    &conn_id,
                    1,
                );
            }
        }

        // Scanners looking for software these sites do not run.
        for _ in 0..(18 + g.rng.below(12)) {
            let net = g
                .rng
                .pick(&["5.9.", "185.191.", "47.82.", "165.227."])
                .to_owned();
            let ip = ip_in(&mut g.rng, net);
            let ua = *g.rng.pick(PROBE_UAS);
            let client = Client {
                ua,
                ..agent("", GO_JA4)
            };
            let site = g.rng.pick(SITES);
            let ts = day_start + g.rng.range(0, DAY_US / 1_000_000) * 1_000_000;
            let conn_id = g.id(ts);
            for (i, path) in PROBE_PATHS
                .iter()
                .take(1 + g.rng.below(4) as usize)
                .enumerate()
            {
                g.request(
                    ts + i as i64 * 300_000,
                    &client,
                    &ip,
                    site,
                    path,
                    None,
                    404,
                    Some("text/html"),
                    None,
                    None,
                    &conn_id,
                    i as u32 + 1,
                );
            }
            g.connection(ts + 5_000_000, &ip, "no_data", None);
        }
        for _ in 0..(20 + g.rng.below(10)) {
            let net = g.rng.pick(&["5.9.", "185.191.", "47.82."]).to_owned();
            let ip = ip_in(&mut g.rng, net);
            let ts = day_start + g.rng.range(0, DAY_US / 1_000_000) * 1_000_000;
            let (outcome, first) = *g.rng.pick(&[
                ("no_data", None),
                ("not_tls", Some("474554202f20485454502f312e310d0a")),
                ("handshake_failed", None),
                ("hello_timeout", None),
                ("not_tls", Some("5353482d322e302d476f0d0a")),
            ]);
            g.connection(ts, &ip, outcome, first);
        }
    }
    g.out
        .sort_by(|a, b| a.ts.cmp(&b.ts).then_with(|| a.id.cmp(&b.id)));
    g.out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixture_database_is_deterministic_and_varied() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.sqlite3");
        let b = dir.path().join("b.sqlite3");
        let sa = write_database(&a).unwrap();
        let sb = write_database(&b).unwrap();
        assert_eq!(sa, sb);
        assert!(sa.requests > 2_000, "{sa:?}");
        assert!(sa.connections > 100, "{sa:?}");

        let conn = rusqlite::Connection::open(&a).unwrap();
        let classes: Vec<String> = conn
            .prepare("SELECT DISTINCT agent_class FROM requests ORDER BY 1")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for want in [
            "ai_search",
            "ai_train",
            "ai_user",
            "automated",
            "bot",
            "browser",
            "human",
            "monitor",
            "pretender",
            "preview",
            "probe",
            "tool",
        ] {
            assert!(
                classes.iter().any(|c| c == want),
                "missing {want} in {classes:?}"
            );
        }
        let (sites, days, countries, visits): (i64, i64, i64, i64) = conn
            .query_row(
                "SELECT count(DISTINCT site), count(DISTINCT day), count(DISTINCT country), (SELECT count(*) FROM visits) FROM requests",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(sites, 5);
        let verdicts: Vec<(String, String, i64)> = conn
            .prepare(
                "SELECT crawler_verdict, agent_class, count(*) FROM requests \
                 WHERE crawler_verdict IS NOT NULL GROUP BY 1, 2 ORDER BY 1, 2",
            )
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for want in ["real", "impostor", "unchecked"] {
            assert!(verdicts.iter().any(|v| v.0 == want), "{verdicts:?}");
        }
        assert!(
            verdicts
                .iter()
                .all(|v| (v.0 == "impostor") == (v.1 == "probe")),
            "{verdicts:?}"
        );
        // A regular's stand-in is new every day.
        let most_days: i64 = conn
            .query_row(
                "SELECT max(days) FROM (SELECT net, ua, site, count(DISTINCT day) AS days, \
                 count(DISTINCT visitor) AS marks FROM requests WHERE agent_class = 'human' \
                 GROUP BY 1, 2, 3 HAVING days = marks)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(most_days >= 4, "{most_days}");
        let missing: i64 = conn
            .query_row(
                "SELECT count(*) FROM requests WHERE net IS NULL OR visitor IS NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(missing, 0);
        assert!(days >= 7);
        assert!(countries >= 5);
        assert!(visits > 300);
        let digest = |p: &Path| -> Vec<(String, Option<String>, Option<String>)> {
            let c = rusqlite::Connection::open(p).unwrap();
            c.prepare("SELECT id, visit_id, os_guess FROM requests ORDER BY id")
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        assert_eq!(digest(&a), digest(&b));
    }
}
