//! A deterministic, realistic analysis database for development, screenshots and tests.
//!
//! Several sites, a few thousand requests over 30 days ending at `now`: people on phones and
//! computers from many places, AI agents of all three kinds, link previews, search engines,
//! monitors, tools and probes, range requests against a video and an audiobook, abandoned
//! downloads, connections that never sent a request, NULLs where real data has them, and a
//! few hostile strings to prove escaping. Like real records, nothing holds a full address: each
//! client is an address block and a daily visitor stand-in, and some crawlers are impostors.

use std::collections::BTreeMap;
use std::path::Path;

use rusqlite::types::Value as Sql;
use rusqlite::{Connection, params_from_iter};
use serde_json::{Value, json};

/// The analysis schema the UI reads.
pub const SCHEMA: &str = crate::ask::SCHEMA;

/// A path, user agent and referrer that would run script if shown unescaped.
pub const HOSTILE_PATH: &str = "/<script>alert('path')</script>";
pub const HOSTILE_UA: &str = "\"><img src=x onerror=alert('ua')>";
pub const HOSTILE_REFERER: &str = "https://evil.example/\"><script>alert('ref')</script>";

/// Ids worth opening, for tests and the preview.
#[derive(Debug, Clone, Default)]
pub struct Summary {
    pub requests: usize,
    pub visits: usize,
    pub connections: usize,
    pub sites: Vec<String>,
    /// A visit by a person that played the audiobook.
    pub person_visit: String,
    /// The request record carrying the hostile strings.
    pub hostile_record: String,
    /// A record from the `connections` table.
    pub connection_record: String,
}

/// Creates an empty analysis database at `path`.
pub fn create_empty(path: &Path) -> rusqlite::Result<()> {
    let conn = Connection::open(path)?;
    conn.execute_batch(SCHEMA)
}

/// Builds the fixture at `path` (which should not exist yet), ending at `now_us`.
pub fn build(path: &Path, now_us: i64) -> rusqlite::Result<Summary> {
    let mut conn = Connection::open(path)?;
    conn.execute_batch(SCHEMA)?;
    let tx = conn.transaction()?;
    let mut g = Gen {
        rng: Rng(0x5eed_d00d_2026),
        now: now_us,
        seq: 0,
        rows: Vec::new(),
        conns: Vec::new(),
        summary: Summary::default(),
    };
    g.people();
    g.machines();
    g.silent_connections();
    g.hostile();
    g.write(&tx)?;
    tx.commit()?;
    g.summary.sites = SITES.iter().map(|s| s.name.to_string()).collect();
    Ok(g.summary)
}

// ------------------------------------------------------------------ randomness

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn f(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
    fn range(&mut self, lo: i64, hi: i64) -> i64 {
        if hi <= lo {
            return lo;
        }
        lo + (self.next() % (hi - lo) as u64) as i64
    }
    fn chance(&mut self, p: f64) -> bool {
        self.f() < p
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        let i = (self.next() % items.len().max(1) as u64) as usize;
        &items[i.min(items.len() - 1)]
    }
    fn weighted<'a, T>(&mut self, items: &'a [(T, u32)]) -> &'a T {
        let total: u32 = items.iter().map(|x| x.1).sum();
        let mut r = (self.next() % total.max(1) as u64) as u32;
        for (item, w) in items {
            if r < *w {
                return item;
            }
            r -= w;
        }
        &items[items.len() - 1].0
    }
}

// ------------------------------------------------------------------ the world

struct File {
    path: &'static str,
    content_type: &'static str,
    size: i64,
    kind: &'static str,
}

struct Site {
    name: &'static str,
    host: &'static str,
    weight: u32,
    pages: &'static [(&'static str, u32)],
    files: &'static [File],
}

const SITES: &[Site] = &[
    Site {
        name: "shortbigwords",
        host: "shortbigwords.com",
        weight: 30,
        pages: &[
            ("/", 40),
            ("/books/moon-socks/", 25),
            ("/books/the-tiny-giant/", 18),
            ("/buy/", 12),
            ("/read-aloud/", 8),
            ("/about/", 5),
        ],
        files: &[
            File {
                path: "/media/moon-socks-audiobook.m4a",
                content_type: "audio/mp4",
                size: 61_400_000,
                kind: "media",
            },
            File {
                path: "/media/coloring-pages.pdf",
                content_type: "application/pdf",
                size: 4_200_000,
                kind: "download",
            },
        ],
    },
    Site {
        name: "sleepylighthouse",
        host: "sleepylighthouse.com",
        weight: 18,
        pages: &[
            ("/", 45),
            ("/the-book/", 25),
            ("/trailer/", 18),
            ("/buy/", 12),
        ],
        files: &[File {
            path: "/media/trailer.mp4",
            content_type: "video/mp4",
            size: 48_000_000,
            kind: "media",
        }],
    },
    Site {
        name: "calipers",
        host: "calipers.dev",
        weight: 16,
        pages: &[
            ("/", 40),
            ("/specs/", 20),
            ("/order/", 14),
            ("/manual/", 10),
            ("/blog/2026-11-build-log/", 16),
        ],
        files: &[
            File {
                path: "/downloads/calipers-manual.pdf",
                content_type: "application/pdf",
                size: 8_600_000,
                kind: "download",
            },
            File {
                path: "/downloads/firmware-1.4.bin",
                content_type: "application/octet-stream",
                size: 1_200_000,
                kind: "download",
            },
        ],
    },
    Site {
        name: "door",
        host: "door.derekbreden.com",
        weight: 14,
        pages: &[
            ("/", 40),
            ("/docs/", 25),
            ("/docs/install/", 20),
            ("/releases/", 15),
        ],
        files: &[File {
            path: "/releases/door-0.1.0-x86_64-linux.tar.gz",
            content_type: "application/gzip",
            size: 9_800_000,
            kind: "download",
        }],
    },
    Site {
        name: "derekbreden",
        host: "derekbreden.com",
        weight: 14,
        pages: &[
            ("/", 50),
            ("/projects/", 20),
            ("/writing/agent-work-is-hours/", 25),
            ("/contact/", 5),
        ],
        files: &[],
    },
    Site {
        name: "harness",
        host: "harness.derekbreden.com",
        weight: 8,
        pages: &[("/", 50), ("/rules/", 30), ("/memory/", 20)],
        files: &[],
    },
];

#[derive(Clone, Copy)]
struct Profile {
    browser: &'static str,
    version: &'static str,
    os: &'static str,
    os_version: Option<&'static str>,
    device: &'static str,
    ua: &'static str,
    ja4: &'static str,
    ja3: &'static str,
    h2: Option<&'static str>,
    os_guess: &'static str,
    ttl: i64,
    window: i64,
    mss: i64,
    options: &'static str,
    chromium: bool,
}

const SAFARI_JA4: &str = "t13d2014h2_a09f3c656075_14788d8d241b";
const CHROME_JA4: &str = "t13d1516h2_8daaf6152771_02713d6af862";
const FIREFOX_JA4: &str = "t13d1715h2_5b57614c22b0_3d5424432f57";
const SAFARI_H2: &str = "2:0;3:100;4:2097152;9:1|10420225|0";
const CHROME_H2: &str = "1:65536;2:0;4:6291456;6:262144|15663105|0";
const FIREFOX_H2: &str = "1:65536;2:0;4:131072;5:16384|12517377|0";
const APPLE_SYN: &str = "mss,nop,ws,nop,nop,ts,sok,eol";
const LINUX_SYN: &str = "mss,sok,ts,nop,ws";
const WIN_SYN: &str = "mss,nop,ws,nop,nop,sok";

const PROFILES: &[(Profile, u32)] = &[
    (
        Profile {
            browser: "Safari",
            version: "18.1",
            os: "iOS",
            os_version: Some("18.1"),
            device: "mobile",
            ua: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
            ja4: SAFARI_JA4,
            ja3: "773906b0efdefa24a7f2b8eb6985bf37",
            h2: Some(SAFARI_H2),
            os_guess: "Mac OS X",
            ttl: 52,
            window: 65535,
            mss: 1380,
            options: APPLE_SYN,
            chromium: false,
        },
        34,
    ),
    (
        Profile {
            browser: "Chrome",
            version: "131.0.0.0",
            os: "Android",
            os_version: Some("14"),
            device: "mobile",
            ua: "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
            ja4: CHROME_JA4,
            ja3: "cd08e31494f9531f560d64c695473da9",
            h2: Some(CHROME_H2),
            os_guess: "Linux 2.2.x-3.x",
            ttl: 54,
            window: 65535,
            mss: 1400,
            options: LINUX_SYN,
            chromium: true,
        },
        16,
    ),
    (
        Profile {
            browser: "Safari",
            version: "18.1",
            os: "macOS",
            os_version: None,
            device: "desktop",
            ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
            ja4: SAFARI_JA4,
            ja3: "773906b0efdefa24a7f2b8eb6985bf37",
            h2: Some(SAFARI_H2),
            os_guess: "Mac OS X",
            ttl: 53,
            window: 65535,
            mss: 1460,
            options: APPLE_SYN,
            chromium: false,
        },
        12,
    ),
    (
        Profile {
            browser: "Chrome",
            version: "131.0.0.0",
            os: "macOS",
            os_version: None,
            device: "desktop",
            ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            ja4: CHROME_JA4,
            ja3: "cd08e31494f9531f560d64c695473da9",
            h2: Some(CHROME_H2),
            os_guess: "Mac OS X",
            ttl: 53,
            window: 65535,
            mss: 1460,
            options: APPLE_SYN,
            chromium: true,
        },
        10,
    ),
    (
        Profile {
            browser: "Chrome",
            version: "131.0.0.0",
            os: "Windows",
            os_version: None,
            device: "desktop",
            ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            ja4: CHROME_JA4,
            ja3: "cd08e31494f9531f560d64c695473da9",
            h2: Some(CHROME_H2),
            os_guess: "Windows NT kernel",
            ttl: 116,
            window: 64240,
            mss: 1460,
            options: WIN_SYN,
            chromium: true,
        },
        10,
    ),
    (
        Profile {
            browser: "Edge",
            version: "131.0.0.0",
            os: "Windows",
            os_version: None,
            device: "desktop",
            ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
            ja4: CHROME_JA4,
            ja3: "cd08e31494f9531f560d64c695473da9",
            h2: Some(CHROME_H2),
            os_guess: "Windows NT kernel",
            ttl: 115,
            window: 64240,
            mss: 1460,
            options: WIN_SYN,
            chromium: true,
        },
        5,
    ),
    (
        Profile {
            browser: "Firefox",
            version: "133.0",
            os: "Windows",
            os_version: None,
            device: "desktop",
            ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
            ja4: FIREFOX_JA4,
            ja3: "b5001237acdf006056b409cc433726b0",
            h2: Some(FIREFOX_H2),
            os_guess: "Windows NT kernel",
            ttl: 116,
            window: 64240,
            mss: 1460,
            options: WIN_SYN,
            chromium: false,
        },
        4,
    ),
    (
        Profile {
            browser: "Safari",
            version: "18.1",
            os: "iPadOS",
            os_version: Some("18.1"),
            device: "tablet",
            ua: "Mozilla/5.0 (iPad; CPU OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
            ja4: SAFARI_JA4,
            ja3: "773906b0efdefa24a7f2b8eb6985bf37",
            h2: Some(SAFARI_H2),
            os_guess: "Mac OS X",
            ttl: 52,
            window: 65535,
            mss: 1380,
            options: APPLE_SYN,
            chromium: false,
        },
        5,
    ),
    (
        Profile {
            browser: "Firefox",
            version: "133.0",
            os: "Linux",
            os_version: None,
            device: "desktop",
            ua: "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
            ja4: FIREFOX_JA4,
            ja3: "b5001237acdf006056b409cc433726b0",
            h2: Some(FIREFOX_H2),
            os_guess: "Linux 2.2.x-3.x",
            ttl: 55,
            window: 64240,
            mss: 1460,
            options: LINUX_SYN,
            chromium: false,
        },
        2,
    ),
    // A scraper dressed as Windows Chrome whose packets come from Linux.
    (
        Profile {
            browser: "Chrome",
            version: "120.0.0.0",
            os: "Windows",
            os_version: None,
            device: "desktop",
            ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            ja4: "t13d1311h2_e8f1e7e78f70_d339722ba4af",
            ja3: "3fed133de60c35724739b913924b6c24",
            h2: Some("1:65536;3:1000;4:6291456|15663105|0"),
            os_guess: "Linux 2.2.x-3.x",
            ttl: 49,
            window: 29200,
            mss: 1460,
            options: LINUX_SYN,
            chromium: true,
        },
        2,
    ),
];

#[derive(Clone, Copy)]
struct Place {
    country: &'static str,
    region: Option<&'static str>,
    city: Option<&'static str>,
    lat: f64,
    lon: f64,
    tz: &'static str,
    continent: &'static str,
    asn: i64,
    org: &'static str,
    net: &'static str,
    prefix: &'static str,
    rtt_ms: i64,
    lang: &'static str,
}

const PLACES: &[(Place, u32)] = &[
    (
        Place {
            country: "US",
            region: Some("Nebraska"),
            city: Some("Omaha"),
            lat: 41.26,
            lon: -95.94,
            tz: "America/Chicago",
            continent: "NA",
            asn: 7922,
            org: "Comcast Cable",
            net: "residential",
            prefix: "73.12",
            rtt_ms: 28,
            lang: "en-US,en;q=0.9",
        },
        12,
    ),
    (
        Place {
            country: "US",
            region: Some("Nebraska"),
            city: Some("Lincoln"),
            lat: 40.81,
            lon: -96.70,
            tz: "America/Chicago",
            continent: "NA",
            asn: 21928,
            org: "T-Mobile USA",
            net: "mobile",
            prefix: "172.58",
            rtt_ms: 46,
            lang: "en-US,en;q=0.9",
        },
        8,
    ),
    (
        Place {
            country: "US",
            region: Some("Texas"),
            city: Some("Austin"),
            lat: 30.27,
            lon: -97.74,
            tz: "America/Chicago",
            continent: "NA",
            asn: 11427,
            org: "Charter Communications",
            net: "residential",
            prefix: "70.112",
            rtt_ms: 34,
            lang: "en-US,en;q=0.9",
        },
        9,
    ),
    (
        Place {
            country: "US",
            region: Some("New York"),
            city: Some("Brooklyn"),
            lat: 40.65,
            lon: -73.95,
            tz: "America/New_York",
            continent: "NA",
            asn: 701,
            org: "Verizon Fios",
            net: "residential",
            prefix: "100.2",
            rtt_ms: 38,
            lang: "en-US,en;q=0.9",
        },
        8,
    ),
    (
        Place {
            country: "US",
            region: Some("Washington"),
            city: Some("Seattle"),
            lat: 47.61,
            lon: -122.33,
            tz: "America/Los_Angeles",
            continent: "NA",
            asn: 7018,
            org: "AT&T Services",
            net: "residential",
            prefix: "107.77",
            rtt_ms: 52,
            lang: "en-US,en;q=0.9",
        },
        6,
    ),
    (
        Place {
            country: "US",
            region: Some("Illinois"),
            city: Some("Chicago"),
            lat: 41.88,
            lon: -87.63,
            tz: "America/Chicago",
            continent: "NA",
            asn: 6167,
            org: "Verizon Wireless",
            net: "mobile",
            prefix: "174.204",
            rtt_ms: 41,
            lang: "en-US,en;q=0.9",
        },
        6,
    ),
    (
        Place {
            country: "US",
            region: None,
            city: None,
            lat: 37.75,
            lon: -97.82,
            tz: "America/Chicago",
            continent: "NA",
            asn: 7922,
            org: "Comcast Cable",
            net: "residential",
            prefix: "98.40",
            rtt_ms: 40,
            lang: "en-US,en;q=0.9",
        },
        4,
    ),
    (
        Place {
            country: "CA",
            region: Some("Ontario"),
            city: Some("Toronto"),
            lat: 43.65,
            lon: -79.38,
            tz: "America/Toronto",
            continent: "NA",
            asn: 812,
            org: "Rogers Communications",
            net: "residential",
            prefix: "99.230",
            rtt_ms: 44,
            lang: "en-CA,en;q=0.9,fr-CA;q=0.8",
        },
        5,
    ),
    (
        Place {
            country: "GB",
            region: Some("England"),
            city: Some("London"),
            lat: 51.51,
            lon: -0.13,
            tz: "Europe/London",
            continent: "EU",
            asn: 2856,
            org: "British Telecommunications",
            net: "residential",
            prefix: "86.150",
            rtt_ms: 96,
            lang: "en-GB,en;q=0.9",
        },
        7,
    ),
    (
        Place {
            country: "DE",
            region: Some("Berlin"),
            city: Some("Berlin"),
            lat: 52.52,
            lon: 13.40,
            tz: "Europe/Berlin",
            continent: "EU",
            asn: 3320,
            org: "Deutsche Telekom",
            net: "residential",
            prefix: "91.64",
            rtt_ms: 108,
            lang: "de-DE,de;q=0.9,en;q=0.8",
        },
        5,
    ),
    (
        Place {
            country: "NL",
            region: Some("North Holland"),
            city: Some("Amsterdam"),
            lat: 52.37,
            lon: 4.90,
            tz: "Europe/Amsterdam",
            continent: "EU",
            asn: 1136,
            org: "KPN",
            net: "residential",
            prefix: "145.53",
            rtt_ms: 102,
            lang: "nl-NL,nl;q=0.9,en;q=0.8",
        },
        3,
    ),
    (
        Place {
            country: "FR",
            region: Some("Auvergne-Rhône-Alpes"),
            city: Some("Lyon"),
            lat: 45.76,
            lon: 4.84,
            tz: "Europe/Paris",
            continent: "EU",
            asn: 3215,
            org: "Orange",
            net: "mobile",
            prefix: "90.110",
            rtt_ms: 112,
            lang: "fr-FR,fr;q=0.9,en;q=0.7",
        },
        3,
    ),
    (
        Place {
            country: "AU",
            region: Some("Victoria"),
            city: Some("Melbourne"),
            lat: -37.81,
            lon: 144.96,
            tz: "Australia/Melbourne",
            continent: "OC",
            asn: 1221,
            org: "Telstra",
            net: "residential",
            prefix: "101.160",
            rtt_ms: 196,
            lang: "en-AU,en;q=0.9",
        },
        4,
    ),
    (
        Place {
            country: "NZ",
            region: Some("Auckland"),
            city: Some("Auckland"),
            lat: -36.85,
            lon: 174.76,
            tz: "Pacific/Auckland",
            continent: "OC",
            asn: 9500,
            org: "One New Zealand",
            net: "mobile",
            prefix: "121.98",
            rtt_ms: 182,
            lang: "en-NZ,en;q=0.9",
        },
        1,
    ),
    (
        Place {
            country: "IN",
            region: Some("Karnataka"),
            city: Some("Bengaluru"),
            lat: 12.97,
            lon: 77.59,
            tz: "Asia/Kolkata",
            continent: "AS",
            asn: 55836,
            org: "Reliance Jio",
            net: "mobile",
            prefix: "49.36",
            rtt_ms: 232,
            lang: "en-IN,en;q=0.9,hi;q=0.8",
        },
        4,
    ),
    (
        Place {
            country: "JP",
            region: Some("Tokyo"),
            city: Some("Tokyo"),
            lat: 35.68,
            lon: 139.69,
            tz: "Asia/Tokyo",
            continent: "AS",
            asn: 2516,
            org: "KDDI",
            net: "residential",
            prefix: "106.72",
            rtt_ms: 142,
            lang: "ja-JP,ja;q=0.9",
        },
        3,
    ),
    (
        Place {
            country: "BR",
            region: Some("São Paulo"),
            city: Some("São Paulo"),
            lat: -23.55,
            lon: -46.63,
            tz: "America/Sao_Paulo",
            continent: "SA",
            asn: 28573,
            org: "Claro NXT",
            net: "residential",
            prefix: "177.33",
            rtt_ms: 151,
            lang: "pt-BR,pt;q=0.9,en;q=0.8",
        },
        3,
    ),
    (
        Place {
            country: "IE",
            region: Some("Leinster"),
            city: Some("Dublin"),
            lat: 53.35,
            lon: -6.26,
            tz: "Europe/Dublin",
            continent: "EU",
            asn: 2110,
            org: "Eir",
            net: "residential",
            prefix: "86.40",
            rtt_ms: 92,
            lang: "en-IE,en;q=0.9",
        },
        2,
    ),
    (
        Place {
            country: "US",
            region: Some("Virginia"),
            city: Some("Ashburn"),
            lat: 39.04,
            lon: -77.49,
            tz: "America/New_York",
            continent: "NA",
            asn: 16509,
            org: "Amazon.com",
            net: "hosting",
            prefix: "3.80",
            rtt_ms: 30,
            lang: "en-US,en;q=0.9",
        },
        2,
    ),
];

/// (host, full referer, referer_kind, sec-fetch-site).
type Referrer = (&'static str, &'static str, &'static str, &'static str);

/// Referrers with weights. An empty host means typed or bookmarked.
const REFERRERS: &[(Referrer, u32)] = &[
    (("", "", "", "none"), 30),
    (
        (
            "www.google.com",
            "https://www.google.com/",
            "search",
            "cross-site",
        ),
        22,
    ),
    (
        (
            "duckduckgo.com",
            "https://duckduckgo.com/",
            "search",
            "cross-site",
        ),
        4,
    ),
    (
        (
            "www.bing.com",
            "https://www.bing.com/",
            "search",
            "cross-site",
        ),
        2,
    ),
    (
        (
            "l.instagram.com",
            "https://l.instagram.com/",
            "social",
            "cross-site",
        ),
        9,
    ),
    (
        (
            "m.facebook.com",
            "https://m.facebook.com/",
            "social",
            "cross-site",
        ),
        5,
    ),
    (
        (
            "news.ycombinator.com",
            "https://news.ycombinator.com/item?id=42345678",
            "social",
            "cross-site",
        ),
        5,
    ),
    (
        (
            "www.reddit.com",
            "https://www.reddit.com/r/picturebooks/comments/1h2k3l/",
            "social",
            "cross-site",
        ),
        4,
    ),
    (
        (
            "github.com",
            "https://github.com/derekbreden/door",
            "other",
            "cross-site",
        ),
        4,
    ),
    (
        ("chatgpt.com", "https://chatgpt.com/", "ai", "cross-site"),
        4,
    ),
    (
        (
            "www.perplexity.ai",
            "https://www.perplexity.ai/",
            "ai",
            "cross-site",
        ),
        2,
    ),
    (
        (
            "mail.google.com",
            "https://mail.google.com/",
            "email",
            "cross-site",
        ),
        3,
    ),
    (("t.co", "https://t.co/", "social", "cross-site"), 2),
    (
        (
            "www.goodreads.com",
            "https://www.goodreads.com/book/show/123456",
            "other",
            "cross-site",
        ),
        2,
    ),
];

struct Agent {
    class: &'static str,
    name: &'static str,
    ua: &'static str,
    org: &'static str,
    asn: i64,
    country: &'static str,
    prefix: &'static str,
    ja4: &'static str,
    http: &'static str,
    weight: u32,
    /// (operator, verdict) for a crawler whose operator publishes the addresses it crawls from.
    crawler: Option<(&'static str, &'static str)>,
}

const GO_JA4: &str = "t13d1312h2_f57a46bbacb6_e7c285222651";
const PY_JA4: &str = "t13d1012h1_5d1e2bbe5ac8_b9d25b4b6e4f";
const CURL_JA4: &str = "t13d3112h2_e8f1e7e78f70_6bebaf5329ac";
const NODE_JA4: &str = "t13d5911h1_a33745022dd6_1f22a2ca17c4";

const AGENTS: &[Agent] = &[
    // Crawler names used from addresses their operators do not list.
    Agent {
        class: "probe",
        name: "Googlebot",
        ua: "Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.69 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        org: "Hetzner Online",
        asn: 24940,
        country: "DE",
        prefix: "88.99",
        ja4: PY_JA4,
        http: "HTTP/1.1",
        weight: 5,
        crawler: Some(("Google", "impostor")),
    },
    Agent {
        class: "probe",
        name: "GPTBot",
        ua: "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.2; +https://openai.com/gptbot",
        org: "DigitalOcean",
        asn: 14061,
        country: "US",
        prefix: "159.65",
        ja4: CURL_JA4,
        http: "HTTP/1.1",
        weight: 3,
        crawler: Some(("OpenAI", "impostor")),
    },
    Agent {
        class: "ai_user",
        name: "ChatGPT-User",
        ua: "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot",
        org: "Microsoft Corporation",
        asn: 8075,
        country: "US",
        prefix: "20.171",
        ja4: CURL_JA4,
        http: "HTTP/1.1",
        weight: 14,
        crawler: Some(("OpenAI", "real")),
    },
    Agent {
        class: "ai_user",
        name: "Claude-User",
        ua: "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-User/1.0; +Claude-User@anthropic.com)",
        org: "Google LLC",
        asn: 396982,
        country: "US",
        prefix: "34.162",
        ja4: NODE_JA4,
        http: "HTTP/1.1",
        weight: 7,
        crawler: Some(("Anthropic", "real")),
    },
    Agent {
        class: "ai_user",
        name: "Perplexity-User",
        ua: "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Perplexity-User/1.0; +https://perplexity.ai/perplexity-user)",
        org: "Amazon.com",
        asn: 16509,
        country: "US",
        prefix: "44.221",
        ja4: PY_JA4,
        http: "HTTP/1.1",
        weight: 5,
        crawler: Some(("Perplexity", "real")),
    },
    Agent {
        class: "ai_search",
        name: "OAI-SearchBot",
        ua: "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot",
        org: "Microsoft Corporation",
        asn: 8075,
        country: "US",
        prefix: "20.42",
        ja4: CURL_JA4,
        http: "HTTP/1.1",
        weight: 8,
        crawler: Some(("OpenAI", "real")),
    },
    Agent {
        class: "ai_search",
        name: "Claude-SearchBot",
        ua: "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-SearchBot/1.0; +Claude-SearchBot@anthropic.com)",
        org: "Google LLC",
        asn: 396982,
        country: "US",
        prefix: "34.82",
        ja4: NODE_JA4,
        http: "HTTP/1.1",
        weight: 5,
        crawler: Some(("Anthropic", "real")),
    },
    Agent {
        class: "ai_search",
        name: "PerplexityBot",
        ua: "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)",
        org: "Amazon.com",
        asn: 16509,
        country: "US",
        prefix: "54.90",
        ja4: PY_JA4,
        http: "HTTP/1.1",
        weight: 4,
        crawler: Some(("Perplexity", "real")),
    },
    Agent {
        class: "ai_train",
        name: "GPTBot",
        ua: "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.2; +https://openai.com/gptbot",
        org: "Microsoft Corporation",
        asn: 8075,
        country: "US",
        prefix: "52.230",
        ja4: CURL_JA4,
        http: "HTTP/1.1",
        weight: 16,
        crawler: Some(("OpenAI", "real")),
    },
    Agent {
        class: "ai_train",
        name: "ClaudeBot",
        ua: "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
        org: "Amazon.com",
        asn: 16509,
        country: "US",
        prefix: "3.12",
        ja4: NODE_JA4,
        http: "HTTP/1.1",
        weight: 14,
        crawler: Some(("Anthropic", "real")),
    },
    Agent {
        class: "ai_train",
        name: "CCBot",
        ua: "CCBot/2.0 (https://commoncrawl.org/faq/)",
        org: "Amazon.com",
        asn: 16509,
        country: "US",
        prefix: "18.97",
        ja4: GO_JA4,
        http: "HTTP/1.1",
        weight: 6,
        crawler: None,
    },
    Agent {
        class: "ai_train",
        name: "Bytespider",
        ua: "Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36 (compatible; Bytespider; spider-feedback@bytedance.com)",
        org: "ByteDance",
        asn: 396986,
        country: "SG",
        prefix: "47.128",
        ja4: GO_JA4,
        http: "HTTP/1.1",
        weight: 7,
        crawler: None,
    },
    Agent {
        class: "ai_train",
        name: "meta-externalagent",
        ua: "meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)",
        org: "Facebook",
        asn: 32934,
        country: "US",
        prefix: "57.141",
        ja4: GO_JA4,
        http: "HTTP/2",
        weight: 5,
        crawler: None,
    },
    Agent {
        class: "bot",
        name: "Googlebot",
        ua: "Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.69 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        org: "Google LLC",
        asn: 15169,
        country: "US",
        prefix: "66.249",
        ja4: CHROME_JA4,
        http: "HTTP/2",
        weight: 16,
        crawler: Some(("Google", "real")),
    },
    Agent {
        class: "bot",
        name: "bingbot",
        ua: "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm) Chrome/116.0.1938.76 Safari/537.36",
        org: "Microsoft Corporation",
        asn: 8075,
        country: "US",
        prefix: "40.77",
        ja4: CHROME_JA4,
        http: "HTTP/2",
        weight: 8,
        crawler: Some(("Microsoft", "real")),
    },
    Agent {
        class: "bot",
        name: "Applebot",
        ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)",
        org: "Apple Inc.",
        asn: 714,
        country: "US",
        prefix: "17.241",
        ja4: SAFARI_JA4,
        http: "HTTP/2",
        weight: 5,
        crawler: Some(("Apple", "real")),
    },
    Agent {
        class: "bot",
        name: "AhrefsBot",
        ua: "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)",
        org: "Ahrefs Pte Ltd",
        asn: 16276,
        country: "FR",
        prefix: "51.222",
        ja4: GO_JA4,
        http: "HTTP/1.1",
        weight: 5,
        crawler: None,
    },
    Agent {
        class: "preview",
        name: "Slackbot",
        ua: "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
        org: "Amazon.com",
        asn: 16509,
        country: "US",
        prefix: "3.91",
        ja4: GO_JA4,
        http: "HTTP/1.1",
        weight: 4,
        crawler: None,
    },
    Agent {
        class: "preview",
        name: "facebookexternalhit",
        ua: "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
        org: "Facebook",
        asn: 32934,
        country: "US",
        prefix: "69.171",
        ja4: GO_JA4,
        http: "HTTP/2",
        weight: 6,
        crawler: None,
    },
    Agent {
        class: "preview",
        name: "iMessage",
        ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_11_1) AppleWebKit/601.2.4 (KHTML, like Gecko) Version/9.0.1 Safari/601.2.4 facebookexternalhit/1.1 Facebot Twitterbot/1.0",
        org: "T-Mobile USA",
        asn: 21928,
        country: "US",
        prefix: "172.56",
        ja4: SAFARI_JA4,
        http: "HTTP/2",
        weight: 6,
        crawler: None,
    },
    Agent {
        class: "preview",
        name: "Discordbot",
        ua: "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)",
        org: "Google LLC",
        asn: 396982,
        country: "US",
        prefix: "35.227",
        ja4: PY_JA4,
        http: "HTTP/1.1",
        weight: 3,
        crawler: None,
    },
    Agent {
        class: "preview",
        name: "WhatsApp",
        ua: "WhatsApp/2.24.25.78 A",
        org: "Facebook",
        asn: 32934,
        country: "GB",
        prefix: "31.13",
        ja4: CHROME_JA4,
        http: "HTTP/2",
        weight: 3,
        crawler: None,
    },
    Agent {
        class: "monitor",
        name: "UptimeRobot",
        ua: "Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)",
        org: "Hetzner Online",
        asn: 24940,
        country: "DE",
        prefix: "216.144",
        ja4: GO_JA4,
        http: "HTTP/1.1",
        weight: 0,
        crawler: None,
    },
    Agent {
        class: "tool",
        name: "curl",
        ua: "curl/8.7.1",
        org: "Comcast Cable",
        asn: 7922,
        country: "US",
        prefix: "73.12",
        ja4: CURL_JA4,
        http: "HTTP/2",
        weight: 4,
        crawler: None,
    },
    Agent {
        class: "tool",
        name: "python-requests",
        ua: "python-requests/2.32.3",
        org: "DigitalOcean",
        asn: 14061,
        country: "US",
        prefix: "159.203",
        ja4: PY_JA4,
        http: "HTTP/1.1",
        weight: 4,
        crawler: None,
    },
    Agent {
        class: "tool",
        name: "Go-http-client",
        ua: "Go-http-client/1.1",
        org: "OVH SAS",
        asn: 16276,
        country: "FR",
        prefix: "51.75",
        ja4: GO_JA4,
        http: "HTTP/1.1",
        weight: 3,
        crawler: None,
    },
    Agent {
        class: "tool",
        name: "Feedly",
        ua: "Feedly/1.0 (+https://feedly.com/poller.html; 3 subscribers; )",
        org: "Amazon.com",
        asn: 16509,
        country: "US",
        prefix: "52.4",
        ja4: GO_JA4,
        http: "HTTP/1.1",
        weight: 3,
        crawler: None,
    },
];

const PROBE_PATHS: &[&str] = &[
    "/wp-login.php",
    "/.env",
    "/xmlrpc.php",
    "/.git/config",
    "/wp-admin/setup-config.php",
    "/phpmyadmin/index.php",
    "/admin/.env",
    "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
    "/actuator/env",
    "/cgi-bin/luci/;stok=/locale",
    "/.aws/credentials",
    "/server-status",
];

const PROBE_NETS: &[(&str, i64, &str, &str)] = &[
    ("DigitalOcean", 14061, "US", "164.92"),
    ("OVH SAS", 16276, "FR", "51.68"),
    ("Tencent Building", 132203, "CN", "43.153"),
    ("Hetzner Online", 24940, "DE", "88.198"),
    ("Censys, Inc.", 398324, "US", "167.94"),
    ("Alibaba Cloud", 45102, "SG", "47.236"),
];

// ------------------------------------------------------------------ rows

#[derive(Default, Clone)]
struct Row {
    id: String,
    ts: i64,
    node: &'static str,
    site: Option<String>,
    host: Option<String>,
    method: String,
    path: String,
    query: Option<String>,
    scheme: &'static str,
    http: String,
    status: i64,
    resp_bytes: i64,
    completed: bool,
    ttfb: i64,
    total: i64,
    content_type: Option<String>,
    kind: String,
    client: String,
    port: i64,
    conn_id: String,
    conn_seq: i64,
    ua: Option<String>,
    referer: Option<String>,
    referer_host: Option<String>,
    referer_kind: Option<String>,
    lang: Option<String>,
    sfs: Option<String>,
    sfm: Option<String>,
    sfd: Option<String>,
    sfu: Option<String>,
    range: Option<String>,
    conditional: bool,
    utm: Option<(String, String, String)>,
    class: Option<String>,
    name: Option<String>,
    browser: Option<String>,
    browser_version: Option<String>,
    os: Option<String>,
    os_version: Option<String>,
    device: Option<String>,
    place: Option<Place>,
    asn: Option<i64>,
    org: Option<String>,
    net_kind: Option<String>,
    country: Option<String>,
    /// (operator, verdict) when the user agent named a crawler whose operator lists its addresses.
    crawler: Option<(&'static str, &'static str)>,
    tls: bool,
    ja4: Option<String>,
    ja3: Option<String>,
    h2: Option<String>,
    syn: Option<(i64, i64, i64, String, String)>,
    rtt: Option<i64>,
    visit: Option<String>,
    chromium: bool,
    size: Option<i64>,
}

struct SilentConn {
    id: String,
    ts: i64,
    client: String,
    outcome: &'static str,
    sni: Option<&'static str>,
    ja4: Option<&'static str>,
    bytes_in: i64,
    duration: i64,
    country: Option<&'static str>,
    asn: Option<i64>,
    org: Option<&'static str>,
    error: Option<&'static str>,
    first_bytes: Option<&'static str>,
}

struct Gen {
    rng: Rng,
    now: i64,
    seq: u64,
    rows: Vec<Row>,
    conns: Vec<SilentConn>,
    summary: Summary,
}

const MIN: i64 = 60_000_000;
const HOUR: i64 = 60 * MIN;
const DAY: i64 = 24 * HOUR;

/// The address block of a generated client (see [`Gen::client`]).
fn block_of(client: &str) -> &str {
    client.split('|').next().unwrap_or("")
}

fn fnv(s: &str) -> u64 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
    })
}

fn day_text(ts: i64) -> String {
    let (y, m, d) = crate::fmt::civil(ts.div_euclid(DAY));
    format!("{y:04}-{m:02}-{d:02}")
}

/// A visitor stand-in shaped like the server's: 32 hex characters, the same for one client,
/// user agent and site on one UTC day, unrelated from one day to the next.
fn stand_in(ts: i64, site: &str, client: &str, ua: &str) -> String {
    let text = format!("{}|{site}|{client}|{ua}", day_text(ts));
    format!("{:016x}{:016x}", fnv(&text), fnv(&format!("{text}|2")))
}

impl Gen {
    fn uuid(&mut self, ts: i64) -> String {
        self.seq += 1;
        let ms = (ts / 1000).max(0) as u64;
        let r = self.rng.next();
        format!(
            "{:08x}-{:04x}-7{:03x}-{:04x}-{:012x}",
            (ms >> 16) & 0xffff_ffff,
            ms & 0xffff,
            self.seq & 0xfff,
            0x8000 | (r & 0x3fff),
            (r >> 16) & 0xffff_ffff_ffff
        )
    }

    /// A start time in the last 30 days, denser towards now and in waking hours (US time).
    fn when(&mut self) -> i64 {
        loop {
            let back = (self.rng.f().powf(1.35) * 30.0 * DAY as f64) as i64;
            let ts = self.now - back - self.rng.range(0, HOUR);
            let hour_utc = (ts.rem_euclid(DAY) / HOUR) as usize;
            // Central time hour weights.
            let local = (hour_utc + 24 - 6) % 24;
            let w = [
                2, 1, 1, 1, 1, 2, 4, 6, 7, 7, 7, 7, 8, 8, 7, 7, 8, 9, 10, 11, 11, 9, 6, 3,
            ][local];
            if self.rng.range(0, 11) < w {
                return ts;
            }
        }
    }

    /// One client: the address block it is in, as the server records it, and after a `|` a
    /// tag that tells it apart from others in the same block. No full address is ever made.
    fn client(&mut self, prefix: &str) -> String {
        let tag = self.rng.next() & 0xffff_ffff;
        if self.rng.chance(0.08) && !prefix.starts_with("1") {
            return format!("2600:1700:{:x}00::/40|{tag:x}", self.rng.range(0x10, 0xff));
        }
        format!("{prefix}.{}.0/24|{tag:x}", self.rng.range(0, 255))
    }

    fn base(&mut self, ts: i64, site: &Site) -> Row {
        let id = self.uuid(ts);
        Row {
            id,
            ts,
            node: if self.rng.chance(0.7) { "ash" } else { "fra" },
            site: Some(site.name.into()),
            host: Some(site.host.into()),
            method: "GET".into(),
            scheme: "https",
            http: "HTTP/2".into(),
            status: 200,
            completed: true,
            kind: "page".into(),
            tls: true,
            ..Row::default()
        }
    }

    fn page_bytes(&mut self) -> i64 {
        self.rng.range(9_000, 42_000)
    }

    // ---------------------------------------------------------------- people

    fn people(&mut self) {
        for _ in 0..560 {
            let start = self.when();
            self.person_visit(start);
        }
        // A burst: the door project on Hacker News eight days ago.
        let spike = self.now - 8 * DAY - 5 * HOUR;
        for _ in 0..70 {
            let ts = spike + (self.rng.f().powf(2.0) * 14.0 * HOUR as f64) as i64;
            self.person_visit_at(ts, Some(3), Some(6));
        }
    }

    fn person_visit(&mut self, start: i64) {
        self.person_visit_at(start, None, None);
    }

    fn person_visit_at(&mut self, start: i64, force_site: Option<usize>, force_ref: Option<usize>) {
        let site_index = match force_site {
            Some(s) => s.min(SITES.len() - 1),
            None => {
                let weights: Vec<(usize, u32)> = SITES
                    .iter()
                    .enumerate()
                    .map(|(i, s)| (i, s.weight))
                    .collect();
                *self.rng.weighted(&weights)
            }
        };
        let site = &SITES[site_index];
        let profile = *self.rng.weighted(PROFILES);
        let place = *self.rng.weighted(PLACES);
        let geo_known = !self.rng.chance(0.04);
        let client = self.client(place.prefix);
        let visit_id = self.uuid(start);
        let referrer = match force_ref {
            Some(r) => REFERRERS[r.min(REFERRERS.len() - 1)].0,
            None => *self.rng.weighted(REFERRERS),
        };
        let utm = match referrer.0 {
            "l.instagram.com" if self.rng.chance(0.5) => Some((
                "instagram".to_string(),
                "social".to_string(),
                "moon-socks-launch".to_string(),
            )),
            "mail.google.com" => Some((
                "newsletter".into(),
                "email".into(),
                "december-letter".into(),
            )),
            _ => None,
        };
        let sec_fetch_known = !self.rng.chance(0.06);
        let syn_known = !self.rng.chance(0.1);
        let conn_id = self.uuid(start);
        let port = self.rng.range(49152, 65535);

        let page_count = 1 + (self.rng.f().powf(2.2) * 6.0) as usize;
        let entry = *self.rng.weighted(site.pages);
        let mut paths = vec![entry.to_string()];
        for _ in 1..page_count {
            let p = *self.rng.weighted(site.pages);
            paths.push(p.to_string());
        }
        // A link somewhere points at a page that moved.
        if site.name == "shortbigwords" && self.rng.chance(0.06) {
            paths[0] = "/books/moon-sock/".into();
        }
        if site.name == "calipers" && self.rng.chance(0.05) {
            paths.push("/manual.pdf".into());
        }

        let mut ts = start;
        let mut seq = 0;
        let mut prev_path: Option<String> = None;
        for (n, path) in paths.iter().enumerate() {
            let mut r = self.base(ts, site);
            seq += 1;
            r.path = path.clone();
            r.content_type = Some("text/html".into());
            r.resp_bytes = self.page_bytes();
            r.status = if path == "/books/moon-sock/" || path == "/manual.pdf" {
                404
            } else {
                200
            };
            if r.status == 404 {
                r.kind = "error".into();
                r.resp_bytes = 1_840;
            }
            r.sfm = Some("navigate".into());
            r.sfd = Some("document".into());
            r.sfu = Some("?1".into());
            if n == 0 {
                r.sfs = Some(referrer.3.into());
                if !referrer.0.is_empty() {
                    r.referer = Some(referrer.1.into());
                    r.referer_host = Some(referrer.0.into());
                    r.referer_kind = Some(referrer.2.into());
                }
                if path == "/books/moon-sock/" {
                    r.referer = Some("https://kidlitreviews.example/2026/11/bedtime-picks/".into());
                    r.referer_host = Some("kidlitreviews.example".into());
                    r.referer_kind = Some("other".into());
                    r.sfs = Some("cross-site".into());
                }
                if let Some(u) = &utm {
                    r.query = Some(format!(
                        "utm_source={}&utm_medium={}&utm_campaign={}",
                        u.0, u.1, u.2
                    ));
                    r.utm = Some(u.clone());
                }
            } else {
                r.sfs = Some("same-origin".into());
                r.referer = prev_path
                    .as_ref()
                    .map(|p| format!("https://{}{}", site.host, p));
                r.referer_host = Some(site.host.into());
                r.referer_kind = Some("self".into());
            }
            if !sec_fetch_known {
                r.sfs = None;
                r.sfm = None;
                r.sfd = None;
                r.sfu = None;
            }
            self.person_fill(
                &mut r, &profile, &place, geo_known, &client, port, &conn_id, seq, &visit_id,
                syn_known,
            );
            r.ttfb = self.rng.range(400, 4_000) + if self.rng.chance(0.01) { 900_000 } else { 0 };
            r.total = r.ttfb + self.rng.range(1_000, 40_000);
            self.rows.push(r);

            // Assets on first view; conditional revalidation later.
            if n == 0 || self.rng.chance(0.2) {
                for (asset, ct, size) in [
                    ("/style.css", "text/css", 14_200),
                    ("/app.js", "text/javascript", 6_100),
                    ("/images/cover.jpg", "image/jpeg", 184_000),
                ] {
                    ts += self.rng.range(20_000, 300_000);
                    let mut a = self.base(ts, site);
                    seq += 1;
                    a.path = asset.into();
                    a.kind = "asset".into();
                    a.content_type = Some(ct.into());
                    if n > 0 {
                        a.status = 304;
                        a.conditional = true;
                        a.resp_bytes = 0;
                    } else {
                        a.resp_bytes = size;
                    }
                    a.sfs = Some("same-origin".into());
                    a.sfm = Some("no-cors".into());
                    a.sfd = Some(
                        if ct == "text/css" {
                            "style"
                        } else if ct == "image/jpeg" {
                            "image"
                        } else {
                            "script"
                        }
                        .into(),
                    );
                    a.referer = Some(format!("https://{}{}", site.host, path));
                    a.referer_host = Some(site.host.into());
                    a.referer_kind = Some("self".into());
                    self.person_fill(
                        &mut a, &profile, &place, geo_known, &client, port, &conn_id, seq,
                        &visit_id, syn_known,
                    );
                    a.ttfb = self.rng.range(200, 2_000);
                    a.total = a.ttfb + self.rng.range(500, 30_000);
                    self.rows.push(a);
                }
            }

            // Files and media from the pages that offer them.
            for f in site.files {
                let wants = match (site.name, f.path, path.as_str()) {
                    ("shortbigwords", p, "/read-aloud/" | "/books/moon-socks/")
                        if p.ends_with(".m4a") =>
                    {
                        self.rng.chance(0.55)
                    }
                    ("shortbigwords", p, "/") if p.ends_with(".pdf") => self.rng.chance(0.12),
                    ("sleepylighthouse", _, "/trailer/" | "/") => {
                        self.rng.chance(if path == "/" { 0.2 } else { 0.8 })
                    }
                    ("calipers", p, "/manual/") if p.ends_with(".pdf") => self.rng.chance(0.7),
                    ("calipers", p, "/releases/" | "/specs/") if p.ends_with(".bin") => {
                        self.rng.chance(0.2)
                    }
                    ("door", _, "/releases/" | "/docs/install/") => self.rng.chance(0.6),
                    _ => false,
                };
                if wants {
                    ts += self.rng.range(3_000_000, 40_000_000);
                    let (t, s) = self.media(
                        ts, site, f, path, &profile, &place, geo_known, &client, port, &conn_id,
                        seq, &visit_id, syn_known,
                    );
                    ts = t;
                    seq = s;
                    if self.summary.person_visit.is_empty() && f.path.ends_with(".m4a") {
                        self.summary.person_visit = visit_id.clone();
                    }
                }
            }
            prev_path = Some(path.clone());
            ts += self.rng.range(8_000_000, 150_000_000);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn person_fill(
        &mut self,
        r: &mut Row,
        p: &Profile,
        place: &Place,
        geo: bool,
        client: &str,
        port: i64,
        conn_id: &str,
        seq: i64,
        visit: &str,
        syn_known: bool,
    ) {
        r.client = client.into();
        r.port = port;
        r.conn_id = conn_id.into();
        r.conn_seq = seq;
        r.ua = Some(p.ua.into());
        r.lang = Some(place.lang.into());
        r.class = Some("human".into());
        r.browser = Some(p.browser.into());
        r.browser_version = if self.rng.chance(0.97) {
            Some(p.version.into())
        } else {
            None
        };
        r.os = Some(p.os.into());
        r.os_version = p.os_version.map(Into::into);
        r.device = Some(p.device.into());
        r.chromium = p.chromium;
        if geo {
            r.place = Some(*place);
            r.country = Some(place.country.into());
            r.asn = Some(place.asn);
            r.org = Some(place.org.into());
            r.net_kind = Some(place.net.into());
        }
        r.ja4 = Some(p.ja4.into());
        r.ja3 = Some(p.ja3.into());
        r.h2 = p.h2.map(Into::into);
        if syn_known {
            r.syn = Some((p.ttl, p.window, p.mss, p.options.into(), p.os_guess.into()));
            r.rtt = Some(place.rtt_ms * 1000 + self.rng.range(-4_000, 12_000));
        }
        r.visit = Some(visit.into());
    }

    #[allow(clippy::too_many_arguments)]
    fn media(
        &mut self,
        mut ts: i64,
        site: &Site,
        f: &File,
        page: &str,
        p: &Profile,
        place: &Place,
        geo: bool,
        client: &str,
        port: i64,
        conn_id: &str,
        mut seq: i64,
        visit: &str,
        syn_known: bool,
    ) -> (i64, i64) {
        let ranged = f.kind == "media";
        // How much of the file this person ends up taking.
        let share =
            match self
                .rng
                .weighted(&[(0u8, 30), (1, 22), (2, 18), (3, 12), (4, 8), (5, 10)])
            {
                0 => self.rng.f() * 0.1,
                1 => 0.1 + self.rng.f() * 0.15,
                2 => 0.25 + self.rng.f() * 0.25,
                3 => 0.5 + self.rng.f() * 0.25,
                4 => 0.75 + self.rng.f() * 0.2,
                _ => 1.0,
            };
        let wanted = (f.size as f64 * share) as i64;
        let mut fetches: Vec<(Option<String>, i64, i64, bool)> = Vec::new(); // (range, status, bytes, completed)
        if ranged {
            if p.browser == "Safari" {
                fetches.push((Some("bytes=0-1".into()), 206, 2, true));
            }
            if share >= 0.999 {
                fetches.push((Some("bytes=0-".into()), 206, f.size, true));
            } else if self.rng.chance(0.3) && wanted > 4_000_000 {
                // Skipped ahead: two separate spans.
                let first = wanted / 2;
                fetches.push((Some("bytes=0-".into()), 206, first, false));
                let jump = (f.size as f64 * (0.4 + self.rng.f() * 0.3)) as i64;
                fetches.push((
                    Some(format!("bytes={jump}-")),
                    206,
                    (wanted - first).min(f.size - jump),
                    false,
                ));
            } else {
                fetches.push((Some("bytes=0-".into()), 206, wanted.max(65_536), false));
            }
        } else {
            let done = share >= 0.999 || self.rng.chance(0.6);
            fetches.push((
                None,
                200,
                if done { f.size } else { wanted.max(10_000) },
                done,
            ));
        }
        for (range, status, bytes, completed) in fetches {
            let mut r = self.base(ts, site);
            seq += 1;
            r.path = f.path.into();
            r.kind = f.kind.into();
            r.content_type = Some(f.content_type.into());
            r.status = status;
            r.resp_bytes = bytes;
            r.completed = completed;
            r.range = range;
            r.size = Some(f.size);
            r.sfs = Some("same-origin".into());
            r.sfm = Some(if ranged { "no-cors" } else { "navigate" }.into());
            r.sfd = Some(
                if ranged {
                    if f.content_type.starts_with("video") {
                        "video"
                    } else {
                        "audio"
                    }
                } else {
                    "document"
                }
                .into(),
            );
            r.referer = Some(format!("https://{}{}", site.host, page));
            r.referer_host = Some(site.host.into());
            r.referer_kind = Some("self".into());
            self.person_fill(
                &mut r, p, place, geo, client, port, conn_id, seq, visit, syn_known,
            );
            r.ttfb = self.rng.range(600, 5_000);
            let secs = (bytes / 400_000).max(1);
            r.total = r.ttfb + secs * 1_000_000;
            self.rows.push(r);
            ts += self.rng.range(1_000_000, 4_000_000) + secs * 1_000_000;
        }
        (ts, seq)
    }

    // ---------------------------------------------------------------- machines

    #[allow(clippy::too_many_arguments)]
    fn machine_row(
        &mut self,
        ts: i64,
        site: &Site,
        a: &Agent,
        client: &str,
        conn: &str,
        seq: i64,
        visit: &str,
        path: &str,
    ) -> Row {
        let mut r = self.base(ts, site);
        r.path = path.into();
        r.http = a.http.into();
        r.client = client.into();
        r.port = self.rng.range(32768, 60999);
        r.conn_id = conn.into();
        r.conn_seq = seq;
        r.ua = Some(a.ua.into());
        r.class = Some(a.class.into());
        r.name = Some(a.name.into());
        // The operators' lists were first fetched four weeks ago; earlier requests are unchecked.
        r.crawler = a.crawler.map(|(operator, verdict)| {
            (
                operator,
                if ts < self.now - 28 * DAY && verdict == "real" {
                    "unchecked"
                } else {
                    verdict
                },
            )
        });
        r.country = Some(a.country.into());
        r.asn = Some(a.asn);
        r.org = Some(a.org.into());
        r.net_kind = Some(
            if a.class == "preview" && a.name == "iMessage" {
                "mobile"
            } else {
                "hosting"
            }
            .into(),
        );
        r.ja4 = Some(a.ja4.into());
        r.ja3 = Some("e7d705a3286e19ea42f587b344ee6865".into());
        if a.http == "HTTP/2" {
            r.h2 = Some(
                if a.ja4 == CHROME_JA4 {
                    CHROME_H2
                } else {
                    "3:100;4:65535|1073741823|0"
                }
                .into(),
            );
        }
        if !self.rng.chance(0.08) {
            r.syn = Some((54, 64240, 1460, LINUX_SYN.into(), "Linux 2.2.x-3.x".into()));
            r.rtt =
                Some(self.rng.range(8_000, 40_000) + if a.country == "US" { 0 } else { 90_000 });
        }
        r.visit = Some(visit.into());
        r.content_type = Some("text/html".into());
        r.resp_bytes = self.page_bytes();
        r.ttfb = self.rng.range(300, 3_000);
        r.total = r.ttfb + self.rng.range(500, 9_000);
        r
    }

    fn machines(&mut self) {
        let sessions: Vec<(usize, u32)> = AGENTS
            .iter()
            .enumerate()
            .map(|(i, a)| (i, a.weight))
            .collect();
        for _ in 0..330 {
            let ai = *self.rng.weighted(&sessions);
            let a = &AGENTS[ai];
            let start = self.when();
            let weights: Vec<(usize, u32)> = SITES
                .iter()
                .enumerate()
                .map(|(i, s)| (i, s.weight))
                .collect();
            let site = &SITES[*self.rng.weighted(&weights)];
            let client = self.client(a.prefix);
            let visit = self.uuid(start);
            let conn = self.uuid(start);
            let mut paths: Vec<String> = match a.class {
                "ai_user" => vec![self.rng.weighted(site.pages).to_string()],
                "preview" => vec![
                    self.rng.weighted(site.pages).to_string(),
                    "/images/cover.jpg".into(),
                ],
                "ai_search" | "bot" => {
                    let mut v = vec!["/robots.txt".to_string()];
                    for _ in 0..self.rng.range(1, 5) {
                        v.push(self.rng.weighted(site.pages).to_string());
                    }
                    if self.rng.chance(0.3) {
                        v.push("/sitemap.xml".into());
                    }
                    v
                }
                "ai_train" => {
                    let mut v = vec!["/robots.txt".to_string()];
                    for (p, _) in site.pages {
                        v.push((*p).to_string());
                    }
                    for f in site.files {
                        if self.rng.chance(0.4) {
                            v.push(f.path.into());
                        }
                    }
                    v.push("/images/cover.jpg".into());
                    v
                }
                _ => {
                    let mut v = vec![self.rng.weighted(site.pages).to_string()];
                    if a.name == "Feedly" {
                        v = vec!["/feed.xml".into()];
                    }
                    v
                }
            };
            if a.class == "ai_user" && self.rng.chance(0.3) {
                paths.push(self.rng.weighted(site.pages).to_string());
            }
            let mut ts = start;
            for (n, path) in paths.iter().enumerate() {
                let mut r =
                    self.machine_row(ts, site, a, &client, &conn, n as i64 + 1, &visit, path);
                match path.as_str() {
                    "/robots.txt" => {
                        r.kind = "data".into();
                        r.content_type = Some("text/plain".into());
                        r.resp_bytes = 212;
                    }
                    "/sitemap.xml" | "/feed.xml" => {
                        r.kind = "data".into();
                        r.content_type = Some("application/xml".into());
                        r.resp_bytes = 3_400;
                    }
                    "/images/cover.jpg" => {
                        r.kind = "asset".into();
                        r.content_type = Some("image/jpeg".into());
                        r.resp_bytes = 184_000;
                    }
                    p => {
                        if let Some(f) = site.files.iter().find(|f| f.path == p) {
                            r.kind = f.kind.into();
                            r.content_type = Some(f.content_type.into());
                            r.resp_bytes = f.size;
                            r.size = Some(f.size);
                            if a.name == "Bytespider" {
                                r.completed = false;
                                r.resp_bytes = f.size / 7;
                            }
                        }
                    }
                }
                if a.class == "tool" && self.rng.chance(0.3) {
                    r.scheme = "http";
                    r.tls = false;
                    r.ja4 = None;
                    r.ja3 = None;
                    r.h2 = None;
                    r.http = "HTTP/1.1".into();
                    r.status = 308;
                    r.kind = "redirect".into();
                    r.resp_bytes = 0;
                }
                self.rows.push(r);
                ts += self.rng.range(
                    400_000,
                    if a.class == "ai_train" {
                        3_000_000
                    } else {
                        20_000_000
                    },
                );
            }
        }

        // Uptime checks every three hours on two sites.
        let monitor = AGENTS.iter().find(|a| a.class == "monitor");
        if let Some(a) = monitor {
            for site in [&SITES[0], &SITES[2]] {
                let mut ts = self.now - 30 * DAY + self.rng.range(0, HOUR);
                let client = self.client(a.prefix);
                while ts < self.now {
                    let visit = self.uuid(ts);
                    let conn = self.uuid(ts);
                    let mut r = self.machine_row(ts, site, a, &client, &conn, 1, &visit, "/");
                    r.method = "HEAD".into();
                    r.resp_bytes = 0;
                    self.rows.push(r);
                    ts += 3 * HOUR;
                }
            }
        }

        // Probes, in bursts from hosting networks.
        for _ in 0..55 {
            let (org, asn, country, prefix) = *self.rng.pick(PROBE_NETS);
            let start = self.when();
            let site = &SITES[self.rng.range(0, SITES.len() as i64) as usize];
            let client = self.client(prefix);
            let visit = self.uuid(start);
            let conn = self.uuid(start);
            let mut ts = start;
            let n = self.rng.range(2, 9);
            let fake_browser = self.rng.chance(0.5);
            for k in 0..n {
                let path = *self.rng.pick(PROBE_PATHS);
                let mut r = self.base(ts, site);
                r.path = path.into();
                r.http = "HTTP/1.1".into();
                r.status = 404;
                r.kind = "error".into();
                r.content_type = Some("text/html".into());
                r.resp_bytes = 1_840;
                r.client = client.clone();
                r.port = self.rng.range(32768, 60999);
                r.conn_id = conn.clone();
                r.conn_seq = k + 1;
                r.class = Some(
                    if self.rng.chance(0.9) {
                        "probe"
                    } else {
                        "unknown"
                    }
                    .into(),
                );
                if fake_browser {
                    r.ua = Some(PROFILES[4].0.ua.into());
                    r.os = Some("Windows".into());
                    r.browser = Some("Chrome".into());
                    r.device = Some("desktop".into());
                } else if self.rng.chance(0.5) {
                    r.ua =
                        Some("Mozlila/5.0 (Linux; Android 7.0; SM-G892A Bulid/NRD90M; wv)".into());
                }
                r.country = Some(country.into());
                r.asn = Some(asn);
                r.org = Some(org.into());
                r.net_kind = Some("hosting".into());
                r.ja4 = Some(
                    if fake_browser {
                        "t13d1311h1_e8f1e7e78f70_d339722ba4af"
                    } else {
                        GO_JA4
                    }
                    .into(),
                );
                r.syn = Some((47, 29200, 1460, LINUX_SYN.into(), "Linux 2.2.x-3.x".into()));
                r.rtt = Some(self.rng.range(20_000, 240_000));
                r.visit = if self.rng.chance(0.15) {
                    None
                } else {
                    Some(visit.clone())
                };
                r.ttfb = self.rng.range(200, 1_500);
                r.total = r.ttfb + 300;
                if k == 0 && self.rng.chance(0.3) {
                    r.method = "POST".into();
                }
                self.rows.push(r);
                ts += self.rng.range(100_000, 900_000);
            }
        }
        // One slow answer and two server errors from the proxy.
        if let Some(last) = self
            .rows
            .iter_mut()
            .rev()
            .find(|r| r.class.as_deref() == Some("human") && r.kind == "page")
        {
            last.ttfb = 2_400_000;
            last.total = 2_480_000;
        }
        for k in 0..2 {
            let ts = self.now - (3 + k) * DAY;
            let site = &SITES[3];
            let mut r = self.base(ts, site);
            r.path = "/api/stars".into();
            r.status = 502;
            r.kind = "error".into();
            r.content_type = Some("text/plain".into());
            r.resp_bytes = 24;
            r.client = "73.12.4.0/24|errors".into();
            r.conn_id = self.uuid(ts);
            r.conn_seq = 1;
            r.class = Some("human".into());
            r.ua = Some(PROFILES[3].0.ua.into());
            r.browser = Some("Chrome".into());
            r.os = Some("macOS".into());
            r.device = Some("desktop".into());
            r.ttfb = 5_000_000;
            r.total = 5_000_100;
            r.visit = Some(self.uuid(ts));
            self.rows.push(r);
        }
    }

    fn silent_connections(&mut self) {
        type Outcome = (&'static str, Option<&'static str>, Option<&'static str>);
        let outcomes: &[(Outcome, u32)] = &[
            (("no_data", None, None), 35),
            (
                (
                    "not_tls",
                    None,
                    Some("474554202f20485454502f312e310d0a486f73743a20"),
                ),
                12,
            ),
            (("not_tls", None, Some("5353482d322e302d476f0d0a")), 6),
            (
                (
                    "handshake_failed",
                    Some("no shared signature algorithms"),
                    None,
                ),
                8,
            ),
            (("handshake_failed", Some("unknown server name"), None), 7),
            (("hello_timeout", None, None), 9),
            (("handshake_timeout", None, None), 4),
            (("closed_before_request", None, None), 15),
            (("http_error", Some("invalid HTTP header parsed"), None), 4),
        ];
        for _ in 0..260 {
            let ((outcome, error, first), _) = {
                let o = *self
                    .rng
                    .weighted(&outcomes.iter().map(|x| (x.0, x.1)).collect::<Vec<_>>());
                (o, 0)
            };
            let ts = self.when();
            let id = self.uuid(ts);
            let (org, asn, country, prefix) = *self.rng.pick(PROBE_NETS);
            let client = self.client(prefix);
            let known = !self.rng.chance(0.05);
            let with_hello = matches!(
                outcome,
                "closed_before_request" | "handshake_failed" | "http_error"
            );
            self.conns.push(SilentConn {
                id,
                ts,
                client,
                outcome,
                sni: if with_hello {
                    Some(if error == Some("unknown server name") {
                        "198.51.100.1"
                    } else {
                        SITES[self.rng.range(0, 6) as usize].host
                    })
                } else {
                    None
                },
                ja4: if with_hello { Some(GO_JA4) } else { None },
                bytes_in: match outcome {
                    "no_data" | "hello_timeout" => 0,
                    "not_tls" => 22,
                    _ => self.rng.range(300, 1_900),
                },
                duration: self.rng.range(5_000, 10_000_000),
                country: if known { Some(country) } else { None },
                asn: if known { Some(asn) } else { None },
                org: if known { Some(org) } else { None },
                error,
                first_bytes: first,
            });
        }
        if let Some(c) = self.conns.first() {
            self.summary.connection_record = c.id.clone();
        }
    }

    fn hostile(&mut self) {
        let ts = self.now - 20 * MIN;
        let site = &SITES[0];
        let mut r = self.base(ts, site);
        r.path = HOSTILE_PATH.into();
        r.query = Some("q=<b>bold</b>&x=\"quote\"".into());
        r.status = 404;
        r.kind = "page".into();
        r.content_type = Some("text/html".into());
        r.resp_bytes = 1_840;
        r.client = "203.0.113.0/24|hostile".into();
        r.port = 40000;
        r.conn_id = self.uuid(ts);
        r.conn_seq = 1;
        r.ua = Some(HOSTILE_UA.into());
        r.referer = Some(HOSTILE_REFERER.into());
        r.referer_host = Some("evil.example\"><script>alert('host')</script>".into());
        r.referer_kind = Some("other".into());
        r.class = Some("human".into());
        r.browser = Some("<b>Browser</b>".into());
        r.os = Some("<i>OS</i>".into());
        r.device = Some("mobile".into());
        r.country = Some("US".into());
        r.org = Some("<script>alert('org')</script>".into());
        r.ja4 = Some("<ja4>".into());
        r.utm = Some(("<u>src</u>".into(), "m".into(), "<c>".into()));
        r.visit = Some(self.uuid(ts));
        r.ttfb = 900;
        r.total = 1_200;
        self.summary.hostile_record = r.id.clone();
        self.rows.push(r);
        let mut probe = self.rows.last().cloned().unwrap_or_default();
        probe.id = self.uuid(ts + 1);
        probe.ts = ts + 1;
        probe.class = Some("bot".into());
        probe.name = Some("<img src=x onerror=alert('agent')>".into());
        probe.visit = Some(self.uuid(ts + 1));
        self.rows.push(probe);
    }

    // ---------------------------------------------------------------- writing

    fn raw(&self, r: &Row) -> Value {
        let mut headers: Vec<(String, String)> = Vec::new();
        if let Some(h) = &r.host
            && r.http != "HTTP/2"
        {
            headers.push(("host".into(), h.clone()));
        }
        if let Some(ua) = &r.ua {
            headers.push(("user-agent".into(), ua.clone()));
        }
        headers.push((
            "accept".into(),
            if r.kind == "page" {
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8".into()
            } else {
                "*/*".into()
            },
        ));
        if let Some(l) = &r.lang {
            headers.push(("accept-language".into(), l.clone()));
        }
        headers.push(("accept-encoding".into(), "gzip, deflate, br, zstd".into()));
        if r.chromium {
            headers.push((
                "sec-ch-ua".into(),
                "\"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\"".into(),
            ));
            headers.push((
                "sec-ch-ua-mobile".into(),
                if r.device.as_deref() == Some("mobile") {
                    "?1"
                } else {
                    "?0"
                }
                .into(),
            ));
            headers.push((
                "sec-ch-ua-platform".into(),
                format!("\"{}\"", r.os.clone().unwrap_or_default()),
            ));
        }
        for (k, v) in [
            ("sec-fetch-site", &r.sfs),
            ("sec-fetch-mode", &r.sfm),
            ("sec-fetch-dest", &r.sfd),
            ("sec-fetch-user", &r.sfu),
            ("referer", &r.referer),
            ("range", &r.range),
        ] {
            if let Some(v) = v {
                headers.push((k.into(), v.clone()));
            }
        }
        if r.conditional {
            headers.push(("if-none-match".into(), "\"5f2a-18c\"".into()));
        }
        let mut resp_headers: Vec<(String, String)> = vec![("server".into(), "door".into())];
        if let Some(ct) = &r.content_type {
            resp_headers.push(("content-type".into(), ct.clone()));
        }
        if r.status == 206 {
            let start = r
                .range
                .as_deref()
                .and_then(|h| crate::overview::parse_range(h, r.size))
                .map(|x| x.0)
                .unwrap_or(0);
            let size = r.size.unwrap_or(0);
            let end = (size - 1).max(start);
            resp_headers.push((
                "content-range".into(),
                format!("bytes {start}-{end}/{size}"),
            ));
            resp_headers.push(("content-length".into(), (end - start + 1).to_string()));
        } else {
            resp_headers.push((
                "content-length".into(),
                r.size.unwrap_or(r.resp_bytes).to_string(),
            ));
        }
        resp_headers.push(("accept-ranges".into(), "bytes".into()));
        let mut v = json!({
            "v": 2,
            "kind": "request",
            "id": r.id,
            "node": r.node,
            "ts": r.ts,
            "conn": {
                "id": r.conn_id, "net": block_of(&r.client), "port": r.port, "local_ip": "198.51.100.1",
                "local_port": if r.tls { 443 } else { 80 }, "accepted_ts": r.ts - 40_000, "seq": r.conn_seq
            },
            "visitor": Self::visitor(r),
            "req": {
                "method": r.method, "scheme": r.scheme, "authority": r.host, "path": r.path,
                "version": r.http, "headers": headers, "body_bytes": 0
            },
            "resp": {
                "status": r.status, "headers": resp_headers, "body_bytes": r.resp_bytes,
                "ttfb_us": r.ttfb, "total_us": r.total, "completed": r.completed
            },
            "route": { "site": r.site, "handler": "static" }
        });
        if let Some(q) = &r.query {
            v["req"]["query"] = json!(q);
        }
        let place = r.place.as_ref();
        let mut origin = serde_json::Map::new();
        for (k, val) in [
            ("country", r.country.as_ref().map(|c| json!(c))),
            ("region", place.and_then(|p| p.region).map(|x| json!(x))),
            ("city", place.and_then(|p| p.city).map(|x| json!(x))),
            ("lat", place.map(|p| json!(p.lat))),
            ("lon", place.map(|p| json!(p.lon))),
            ("timezone", place.map(|p| json!(p.tz))),
            ("continent", place.map(|p| json!(p.continent))),
            ("asn", r.asn.map(|x| json!(x))),
            ("as_org", r.org.as_ref().map(|x| json!(x))),
        ] {
            if let Some(val) = val {
                origin.insert(k.into(), val);
            }
        }
        if !origin.is_empty() {
            v["origin"] = Value::Object(origin);
        }
        if let (Some((operator, verdict)), Some(name)) = (r.crawler, &r.name) {
            v["crawler"] = json!({ "name": name, "operator": operator, "verdict": verdict });
        }
        if let Some((ttl, win, mss, opts, _)) = &r.syn {
            v["syn"] = json!({
                "ip_version": if r.client.contains(':') { 6 } else { 4 }, "ttl": ttl, "df": true, "ecn": false,
                "window": win, "mss": mss, "wscale": 6, "sack": true, "timestamps": opts.contains("ts"),
                "options": opts, "raw": "4500003c1c4640003406b1e6c0a80000c0a800c7d4310050a6b9c55a00000000a002ffff6a2d0000020405b40402080a00b8d0e60000000001030306"
            });
        }
        if r.tls {
            let alpn = if r.http == "HTTP/2" { "h2" } else { "http/1.1" };
            v["tls"] = json!({
                "version": "TLSv1.3", "cipher": "TLS13_AES_128_GCM_SHA256", "alpn": alpn, "sni": r.host,
                "handshake_us": 38_000,
                "hello": {
                    "record_version": 0x0301, "legacy_version": 0x0303, "versions": [0x0a0a, 0x0304, 0x0303],
                    "ciphers": [0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8],
                    "extensions": [0x0a0a, 0, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27, 17513, 0xfe0d, 0x1a1a, 21],
                    "groups": [0x0a0a, 0x11ec, 0x001d, 0x0017, 0x0018], "ec_point_formats": [0],
                    "sig_algs": [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601],
                    "alpn": ["h2", "http/1.1"], "sni": r.host, "compression": [0], "session_id_len": 32,
                    "key_shares": [0x0a0a, 0x11ec, 0x001d], "psk_modes": [1], "cert_compression": [2],
                    "grease": true, "ech": false, "len": 1_786,
                    "ja3": "771,4865-4866-4867-49195,0-23-65281-10-11,29-23-24,0",
                    "ja3_hash": r.ja3, "ja4": r.ja4,
                    "raw_sha256": "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4"
                }
            });
        }
        if let Some(fp) = &r.h2 {
            v["h2"] = json!({ "settings": [[1, 65536], [2, 0], [4, 6291456], [6, 262144]], "window_update": 15663105, "priorities": [], "fingerprint": fp });
        }
        if let Some(rtt) = r.rtt {
            v["tcp"] = json!({
                "rtt_us": rtt, "rttvar_us": rtt / 4, "min_rtt_us": rtt * 9 / 10, "total_retrans": 0, "lost": 0,
                "snd_mss": 1448, "snd_cwnd": 10, "bytes_acked": r.resp_bytes, "bytes_received": 612, "delivery_rate": 2_400_000
            });
        }
        v
    }

    fn visitor(r: &Row) -> String {
        stand_in(
            r.ts,
            r.site.as_deref().unwrap_or(""),
            &r.client,
            r.ua.as_deref().unwrap_or(""),
        )
    }

    fn write(&mut self, tx: &rusqlite::Transaction<'_>) -> rusqlite::Result<()> {
        self.rows.sort_by_key(|r| r.ts);
        // Recompute connection sequence by connection, in time order.
        let mut seqs: BTreeMap<String, i64> = BTreeMap::new();
        for r in &mut self.rows {
            let s = seqs.entry(r.conn_id.clone()).or_default();
            *s += 1;
            r.conn_seq = *s;
        }
        const COLS: &str = "id, ts, day, node, site, handler, host, method, path, query, scheme, http_version, status, \
            req_bytes, resp_bytes, resp_completed, ttfb_us, total_us, content_type, kind, net, visitor, port, conn_id, conn_seq, \
            ua, referer, referer_host, accept_language, sec_fetch_site, sec_fetch_mode, sec_fetch_dest, sec_fetch_user, \
            range_header, conditional, utm_source, utm_medium, utm_campaign, agent_class, agent_name, browser, \
            browser_version, os, device, country, region, city, lat, lon, timezone, asn, as_org, network_kind, \
            tls_version, tls_cipher, alpn, sni, ja3_hash, ja4, h2_fingerprint, syn_ttl, syn_window, syn_mss, syn_options, \
            os_guess, rtt_us, visit_id, raw, os_version, referer_kind, accept, accept_encoding, local_port, continent, \
            tls_handshake_us, tls_ech, min_rtt_us, total_retrans, crawler_verdict, crawler_operator";
        let n = COLS.split(',').count();
        let sql = format!(
            "INSERT INTO requests ({COLS}) VALUES ({})",
            (1..=n)
                .map(|i| format!("?{i}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        let mut stmt = tx.prepare(&sql)?;
        let t = |s: &Option<String>| s.clone().map(Sql::Text).unwrap_or(Sql::Null);
        let ts_ = |s: &str| Sql::Text(s.to_string());
        let i = |v: i64| Sql::Integer(v);
        let oi = |v: Option<i64>| v.map(Sql::Integer).unwrap_or(Sql::Null);
        for r in &self.rows {
            let raw = self.raw(r).to_string();
            let (y, m, d) = crate::fmt::civil(r.ts.div_euclid(DAY));
            let place = r.place.as_ref();
            let vals: Vec<Sql> = vec![
                ts_(&r.id),
                i(r.ts),
                Sql::Text(format!("{y:04}-{m:02}-{d:02}")),
                ts_(r.node),
                t(&r.site),
                ts_("static"),
                t(&r.host),
                ts_(&r.method),
                ts_(&r.path),
                t(&r.query),
                ts_(r.scheme),
                ts_(&r.http),
                i(r.status),
                i(0),
                i(r.resp_bytes),
                i(r.completed as i64),
                i(r.ttfb),
                i(r.total),
                t(&r.content_type),
                ts_(&r.kind),
                ts_(block_of(&r.client)),
                Sql::Text(Self::visitor(r)),
                i(r.port),
                ts_(&r.conn_id),
                i(r.conn_seq),
                t(&r.ua),
                t(&r.referer),
                t(&r.referer_host),
                t(&r.lang),
                t(&r.sfs),
                t(&r.sfm),
                t(&r.sfd),
                t(&r.sfu),
                t(&r.range),
                i(r.conditional as i64),
                t(&r.utm.as_ref().map(|u| u.0.clone())),
                t(&r.utm.as_ref().map(|u| u.1.clone())),
                t(&r.utm.as_ref().map(|u| u.2.clone())),
                t(&r.class),
                t(&r.name),
                t(&r.browser),
                t(&r.browser_version),
                t(&r.os),
                t(&r.device),
                t(&r.country),
                t(&place.and_then(|p| p.region.map(String::from))),
                t(&place.and_then(|p| p.city.map(String::from))),
                place.map(|p| Sql::Real(p.lat)).unwrap_or(Sql::Null),
                place.map(|p| Sql::Real(p.lon)).unwrap_or(Sql::Null),
                t(&place.map(|p| p.tz.to_string())),
                oi(r.asn),
                t(&r.org),
                t(&r.net_kind),
                if r.tls { ts_("TLSv1.3") } else { Sql::Null },
                if r.tls {
                    ts_("TLS13_AES_128_GCM_SHA256")
                } else {
                    Sql::Null
                },
                if r.tls {
                    ts_(if r.http == "HTTP/2" { "h2" } else { "http/1.1" })
                } else {
                    Sql::Null
                },
                if r.tls { t(&r.host) } else { Sql::Null },
                t(&r.ja3),
                t(&r.ja4),
                t(&r.h2),
                oi(r.syn.as_ref().map(|s| s.0)),
                oi(r.syn.as_ref().map(|s| s.1)),
                oi(r.syn.as_ref().map(|s| s.2)),
                t(&r.syn.as_ref().map(|s| s.3.clone())),
                t(&r.syn.as_ref().map(|s| s.4.clone())),
                oi(r.rtt),
                t(&r.visit),
                Sql::Text(raw),
                t(&r.os_version),
                t(&r.referer_kind),
                ts_(if r.kind == "page" {
                    "text/html,application/xhtml+xml"
                } else {
                    "*/*"
                }),
                ts_("gzip, deflate, br"),
                i(if r.tls { 443 } else { 80 }),
                t(&place.map(|p| p.continent.to_string())),
                if r.tls { i(38_000) } else { Sql::Null },
                if r.tls { i(0) } else { Sql::Null },
                oi(r.rtt.map(|v| v * 9 / 10)),
                oi(r.rtt.map(|_| 0)),
                t(&r.crawler.map(|c| c.1.to_string())),
                t(&r.crawler.map(|c| c.0.to_string())),
            ];
            stmt.execute(params_from_iter(vals))?;
        }
        drop(stmt);

        // Visits from the requests.
        struct V {
            site: Option<String>,
            block: String,
            visitor: String,
            verdict: Option<&'static str>,
            ua: Option<String>,
            class: Option<String>,
            name: Option<String>,
            first: i64,
            last: i64,
            requests: i64,
            pages: i64,
            entry: Option<String>,
            exit: Option<String>,
            referer: Option<String>,
            referer_host: Option<String>,
            referer_kind: Option<String>,
            utm: Option<(String, String, String)>,
            country: Option<String>,
            region: Option<String>,
            city: Option<String>,
            browser: Option<String>,
            os: Option<String>,
            device: Option<String>,
            assets: bool,
            asn: Option<i64>,
            org: Option<String>,
            net_kind: Option<String>,
            bytes: i64,
            probes: i64,
        }
        let mut visits: BTreeMap<String, V> = BTreeMap::new();
        for r in &self.rows {
            let Some(id) = &r.visit else { continue };
            let v = visits.entry(id.clone()).or_insert_with(|| V {
                site: r.site.clone(),
                block: block_of(&r.client).to_string(),
                visitor: Self::visitor(r),
                verdict: None,
                ua: r.ua.clone(),
                class: r.class.clone(),
                name: r.name.clone(),
                first: r.ts,
                last: r.ts,
                requests: 0,
                pages: 0,
                entry: None,
                exit: None,
                referer: r
                    .referer
                    .clone()
                    .filter(|_| r.referer_kind.as_deref() != Some("self")),
                referer_host: r
                    .referer_host
                    .clone()
                    .filter(|_| r.referer_kind.as_deref() != Some("self")),
                referer_kind: r.referer_kind.clone(),
                utm: r.utm.clone(),
                country: r.country.clone(),
                region: r.place.and_then(|p| p.region.map(String::from)),
                city: r.place.and_then(|p| p.city.map(String::from)),
                browser: r.browser.clone(),
                os: r.os.clone(),
                device: r.device.clone(),
                assets: false,
                asn: r.asn,
                org: r.org.clone(),
                net_kind: r.net_kind.clone(),
                bytes: 0,
                probes: 0,
            });
            v.requests += 1;
            v.last = v.last.max(r.ts);
            if let Some((_, verdict)) = r.crawler
                && (v.verdict.is_none() || verdict == "impostor")
            {
                v.verdict = Some(verdict);
            }
            v.bytes += r.resp_bytes;
            if r.class.as_deref() == Some("probe") {
                v.probes += 1;
            }
            if r.kind == "asset" {
                v.assets = true;
            }
            if r.kind == "page" || (r.kind == "error" && r.class.as_deref() == Some("human")) {
                if r.kind == "page" {
                    v.pages += 1;
                }
                if v.entry.is_none() {
                    v.entry = Some(r.path.clone());
                }
                v.exit = Some(r.path.clone());
            }
            if v.entry.is_none() && r.kind != "asset" {
                v.entry = Some(r.path.clone());
                v.exit = Some(r.path.clone());
            }
        }
        let mut stmt = tx.prepare(
            "INSERT INTO visits (id, site, net, ua, agent_class, agent_name, started_ts, last_ts, requests, pages, \
             entry_path, exit_path, entry_referer, entry_referer_host, utm_source, utm_campaign, country, region, city, \
             browser, os, device, loaded_assets, utm_medium, entry_referer_kind, asn, as_org, network_kind, resp_bytes, \
             probe_requests, visitor, crawler_verdict) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, \
             ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32)",
        )?;
        for (id, v) in &visits {
            stmt.execute(params_from_iter(vec![
                Sql::Text(id.clone()),
                t(&v.site),
                Sql::Text(v.block.clone()),
                t(&v.ua),
                t(&v.class),
                t(&v.name),
                Sql::Integer(v.first),
                Sql::Integer(v.last),
                Sql::Integer(v.requests),
                Sql::Integer(v.pages),
                t(&v.entry),
                t(&v.exit),
                t(&v.referer),
                t(&v.referer_host),
                t(&v.utm.as_ref().map(|u| u.0.clone())),
                t(&v.utm.as_ref().map(|u| u.2.clone())),
                t(&v.country),
                t(&v.region),
                t(&v.city),
                t(&v.browser),
                t(&v.os),
                t(&v.device),
                Sql::Integer(v.assets as i64),
                t(&v.utm.as_ref().map(|u| u.1.clone())),
                t(&v.referer_kind),
                oi(v.asn),
                t(&v.org),
                t(&v.net_kind),
                Sql::Integer(v.bytes),
                Sql::Integer(v.probes),
                Sql::Text(v.visitor.clone()),
                t(&v.verdict.map(String::from)),
            ]))?;
        }
        drop(stmt);

        let mut stmt = tx.prepare(
            "INSERT INTO connections (id, ts, day, node, net, port, local_port, outcome, sni, ja4, bytes_in, duration_us, \
             country, asn, as_org, raw, error, first_bytes, visitor) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, \
             ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
        )?;
        for c in &self.conns {
            let (y, m, d) = crate::fmt::civil(c.ts.div_euclid(DAY));
            let visitor = stand_in(c.ts, "", &c.client, "");
            let mut raw = json!({
                "v": 2, "kind": "connection", "id": c.id, "node": "ash", "ts": c.ts,
                "conn": { "id": c.id, "net": block_of(&c.client), "port": 51000, "local_ip": "198.51.100.1", "local_port": 443, "accepted_ts": c.ts, "seq": 0 },
                "visitor": visitor,
                "end": { "outcome": c.outcome, "duration_us": c.duration, "bytes_in": c.bytes_in }
            });
            if let (Some(country), Some(asn), Some(org)) = (c.country, c.asn, c.org) {
                raw["origin"] = json!({ "country": country, "asn": asn, "as_org": org });
            }
            if let Some(e) = c.error {
                raw["end"]["error"] = json!(e);
            }
            if let Some(f) = c.first_bytes {
                raw["end"]["first_bytes"] = json!(f);
            }
            if let Some(j) = c.ja4 {
                raw["tls"] = json!({ "version": "", "cipher": "", "handshake_us": 0, "sni": c.sni, "hello": { "ja4": j, "sni": c.sni } });
            }
            stmt.execute(params_from_iter(vec![
                Sql::Text(c.id.clone()),
                Sql::Integer(c.ts),
                Sql::Text(format!("{y:04}-{m:02}-{d:02}")),
                Sql::Text("ash".into()),
                Sql::Text(block_of(&c.client).into()),
                Sql::Integer(51000),
                Sql::Integer(443),
                Sql::Text(c.outcome.into()),
                c.sni.map(|s| Sql::Text(s.into())).unwrap_or(Sql::Null),
                c.ja4.map(|s| Sql::Text(s.into())).unwrap_or(Sql::Null),
                Sql::Integer(c.bytes_in),
                Sql::Integer(c.duration),
                c.country.map(|s| Sql::Text(s.into())).unwrap_or(Sql::Null),
                oi(c.asn),
                c.org.map(|s| Sql::Text(s.into())).unwrap_or(Sql::Null),
                Sql::Text(raw.to_string()),
                c.error.map(|s| Sql::Text(s.into())).unwrap_or(Sql::Null),
                c.first_bytes
                    .map(|s| Sql::Text(s.into()))
                    .unwrap_or(Sql::Null),
                Sql::Text(visitor),
            ]))?;
        }
        drop(stmt);
        tx.execute(
            "INSERT INTO ingested_objects (key, records, ingested_ts) VALUES ('fixture', ?1, ?2)",
            rusqlite::params![(self.rows.len() + self.conns.len()) as i64, self.now],
        )?;
        tx.execute(
            "INSERT INTO meta (k, v) VALUES ('source', 'door-ui fixture')",
            [],
        )?;
        self.summary.requests = self.rows.len();
        self.summary.visits = visits.len();
        self.summary.connections = self.conns.len();
        Ok(())
    }
}
