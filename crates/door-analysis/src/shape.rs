//! What a connection's own shape says about the program that opened it, set against the
//! browser its user agent names.
//!
//! A user agent is a line of text anyone can send. How a program opens an encrypted connection
//! and an HTTP/2 session comes from the libraries it was built with, and each browser engine
//! has a shape no other program has unless it was built to copy it. So a visitor that says it
//! is Chrome and connects the way Go's standard library does is not Chrome.
//!
//! An engine is recognised by what only it sends, not by a list of known fingerprints, so a
//! new browser version is still recognised:
//!
//! | Engine | TLS hello | HTTP/2 opening |
//! | --- | --- | --- |
//! | Chromium | GREASE values and the application-settings extension | window 6291456, then +15663105 |
//! | Firefox | no GREASE, delegated credentials and record size limit, 15 to 18 ciphers | window 131072, then +12517377 |
//! | WebKit | GREASE values, no application settings, certificates compressed with zlib only | window 2097152, then +10420225 |

use door_record::{H2, Hello, Record};

/// The engine a browser is built on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    Chromium,
    Firefox,
    WebKit,
}

impl Engine {
    /// As stored in `requests.conn_engine`.
    pub fn name(self) -> &'static str {
        match self {
            Engine::Chromium => "chromium",
            Engine::Firefox => "firefox",
            Engine::WebKit => "webkit",
        }
    }

    /// What a reader calls a browser built on it.
    pub fn browser(self) -> &'static str {
        match self {
            Engine::Chromium => "Chrome",
            Engine::Firefox => "Firefox",
            Engine::WebKit => "Safari",
        }
    }
}

/// `requests.claim`: the connection has the shape of the engine the user agent's browser is
/// built on.
pub const MATCH: &str = "match";
/// `requests.claim`: the connection has the shape of a browser engine, but not the one the
/// user agent names.
pub const OTHER: &str = "other";
/// `requests.claim`: the connection has the shape of no browser engine.
pub const NONE: &str = "none";

/// `requests.via`: the encrypted session ends where the TCP connection does.
pub const DIRECT: &str = "direct";
/// `requests.via`: the TCP connection ends at something much nearer than the program holding
/// the encrypted session, so a proxy or relay sits between.
pub const PROXY: &str = "proxy";

const APPLICATION_SETTINGS: [u16; 2] = [17513, 17613];
const RECORD_SIZE_LIMIT: u16 = 28;
const DELEGATED_CREDENTIALS: u16 = 34;
const ZLIB: u16 = 1;

fn is_grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff
}

/// The browser engine this TLS hello has the shape of.
pub fn tls_engine(hello: &Hello) -> Option<Engine> {
    let has = |extension: u16| hello.extensions.contains(&extension);
    let application_settings = APPLICATION_SETTINGS.iter().any(|e| has(*e));
    if hello.grease {
        if application_settings {
            return Some(Engine::Chromium);
        }
        if hello.cert_compression == [ZLIB] {
            return Some(Engine::WebKit);
        }
        return None;
    }
    let ciphers = hello.ciphers.iter().filter(|c| !is_grease(**c)).count();
    (has(DELEGATED_CREDENTIALS) && has(RECORD_SIZE_LIMIT) && (15..=18).contains(&ciphers))
        .then_some(Engine::Firefox)
}

/// The value of one setting and the window increase in an HTTP/2 fingerprint
/// (`settings|window_update|priorities`).
fn h2_parts(fingerprint: &str) -> (Option<u32>, Option<u32>, bool) {
    let mut parts = fingerprint.split('|');
    let settings = parts.next().unwrap_or("");
    let window_update = parts.next().and_then(|w| w.parse().ok());
    let setting = |id: &str| {
        settings.split(';').find_map(|pair| {
            let (key, value) = pair.split_once(':')?;
            (key == id).then(|| value.parse().ok()).flatten()
        })
    };
    (setting("4"), window_update, setting("3") == Some(100u32))
}

/// The browser engine this HTTP/2 opening has the shape of.
pub fn h2_engine(h2: &H2) -> Option<Engine> {
    match h2_parts(&h2.fingerprint) {
        (Some(6_291_456), Some(15_663_105), _) => Some(Engine::Chromium),
        (Some(131_072), Some(12_517_377), _) => Some(Engine::Firefox),
        (Some(2_097_152), Some(10_420_225), _) => Some(Engine::WebKit),
        (Some(4_194_304), Some(10_485_760), true) => Some(Engine::WebKit),
        _ => None,
    }
}

/// The browser engine the connection as a whole has the shape of: its TLS hello's, unless it
/// then opened HTTP/2 the way another program does.
pub fn connection_engine(rec: &Record) -> Option<Engine> {
    let hello = rec.tls.as_ref()?.hello.as_ref()?;
    let engine = tls_engine(hello)?;
    match &rec.h2 {
        Some(h2) if h2_engine(h2) != Some(engine) => None,
        _ => Some(engine),
    }
}

/// The engine a browser of this name on this system is built on. `None` for a name that is
/// not a current browser.
pub fn claimed_engine(browser: Option<&str>, os: Option<&str>) -> Option<Engine> {
    let browser = browser?;
    // Every browser on an iPhone or iPad is WebKit underneath.
    if matches!(os, Some("iOS" | "iPadOS")) {
        return Some(Engine::WebKit);
    }
    match browser {
        "Internet Explorer" => None,
        "Firefox" => Some(Engine::Firefox),
        "Safari" | "iOS WebView" => Some(Engine::WebKit),
        "DuckDuckGo" if os == Some("macOS") => Some(Engine::WebKit),
        _ => Some(Engine::Chromium),
    }
}

/// How the connection compares with the browser the user agent names: [`MATCH`], [`OTHER`] or
/// [`NONE`]. `None` for a plain HTTP request, which has nothing to judge by. A hello this
/// server could not read is no browser's.
pub fn claim(rec: &Record, browser: Option<&str>, os: Option<&str>) -> Option<&'static str> {
    rec.tls.as_ref()?;
    Some(
        match (connection_engine(rec), claimed_engine(browser, os)) {
            (Some(found), Some(named)) if found == named => MATCH,
            (Some(_), _) => OTHER,
            (None, _) => NONE,
        },
    )
}

/// Cipher lists that belong to well-known libraries, by the second part of the JA4.
const LIBRARIES: [(&str, &str); 2] = [("f57a46bbacb6", "Go"), ("61a7ad8aa9b6", "Rust")];
/// Window increases that belong to well-known HTTP/2 libraries.
const H2_LIBRARIES: [(u32, &str); 3] = [
    (1_073_741_824, "Go"),
    (1_048_510_465, "curl"),
    (5_177_345, "Rust"),
];

/// A plain name for the program the connection has the shape of: a browser engine's, a
/// library's, or `None` when it is like nothing this module knows. A hint for a reader, not
/// evidence: only [`connection_engine`] decides anything.
pub fn software(rec: &Record) -> Option<&'static str> {
    let hello = rec.tls.as_ref()?.hello.as_ref()?;
    if let Some(engine) = connection_engine(rec) {
        return Some(engine.browser());
    }
    let by_h2 = rec.h2.as_ref().and_then(|h2| {
        let (_, window_update, _) = h2_parts(&h2.fingerprint);
        H2_LIBRARIES
            .iter()
            .find(|(w, _)| Some(*w) == window_update)
            .map(|(_, name)| *name)
    });
    if by_h2.is_some() {
        return by_h2;
    }
    let cipher_hash = hello.ja4.split('_').nth(1).unwrap_or("");
    if let Some((_, name)) = LIBRARIES.iter().find(|(hash, _)| *hash == cipher_hash) {
        return Some(name);
    }
    let ciphers = hello.ciphers.iter().filter(|c| !is_grease(**c)).count();
    (!hello.grease && ciphers >= 25).then_some("OpenSSL")
}

/// A handshake this much longer than the round trip, and at least [`PROXY_RATIO`] times it,
/// did not come from the machine the TCP connection ends at.
const PROXY_GAP_US: u64 = 150_000;
const PROXY_RATIO: f64 = 2.5;

/// Whether the TCP connection ends at the program holding the encrypted session ([`DIRECT`])
/// or at something nearer ([`PROXY`]). The handshake needs one round trip to the program that
/// holds the keys; the kernel's round-trip time is to whatever the TCP connection ends at.
/// `None` when either time is missing.
pub fn via(rec: &Record) -> Option<&'static str> {
    let handshake = rec.tls.as_ref()?.handshake_us;
    let tcp = rec.tcp.as_ref()?;
    let round_trip = u64::from(if tcp.min_rtt_us > 0 {
        tcp.min_rtt_us
    } else {
        tcp.rtt_us
    });
    if handshake == 0 || round_trip == 0 {
        return None;
    }
    let far = handshake.saturating_sub(round_trip) >= PROXY_GAP_US
        && handshake as f64 >= round_trip as f64 * PROXY_RATIO;
    Some(if far { PROXY } else { DIRECT })
}

#[cfg(test)]
pub(crate) mod tests {
    use door_record::{Conn, Kind, TcpStats, Tls};

    use super::*;

    pub(crate) const CHROME_CIPHERS: [u16; 16] = [
        0x4a4a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
        0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
    ];

    pub(crate) fn chrome_hello() -> Hello {
        Hello {
            ciphers: CHROME_CIPHERS.to_vec(),
            extensions: vec![
                0x1a1a, 0, 5, 10, 11, 13, 16, 18, 23, 27, 35, 43, 45, 51, 17613, 65037, 65281,
            ],
            cert_compression: vec![2],
            grease: true,
            ja4: "t13d1516h2_8daaf6152771_d8a2da3f94cd".into(),
            ..Hello::default()
        }
    }

    pub(crate) fn safari_hello() -> Hello {
        Hello {
            ciphers: (0..21)
                .map(|i| if i == 0 { 0x2a2a } else { 0x1300 + i })
                .collect(),
            extensions: vec![0x3a3a, 0, 5, 10, 11, 13, 16, 18, 23, 27, 43, 45, 51, 65281],
            cert_compression: vec![1],
            grease: true,
            ja4: "t13d2013h2_a09f3c656075_7f0f34a4126d".into(),
            ..Hello::default()
        }
    }

    pub(crate) fn firefox_hello() -> Hello {
        Hello {
            ciphers: (0..17).map(|i| 0x1301 + i).collect(),
            extensions: vec![0, 5, 10, 11, 13, 16, 21, 23, 28, 34, 35, 43, 45, 51, 65281],
            grease: false,
            ja4: "t13d1715h2_5b57614c22b0_3d5424432f57".into(),
            ..Hello::default()
        }
    }

    pub(crate) fn go_hello() -> Hello {
        Hello {
            ciphers: (0..13).map(|i| 0xc02b + i).collect(),
            extensions: vec![0, 5, 10, 11, 13, 16, 18, 23, 43, 45, 51, 65281],
            grease: false,
            ja4: "t13d1312h2_f57a46bbacb6_e7c285222651".into(),
            ..Hello::default()
        }
    }

    pub(crate) fn h2(fingerprint: &str) -> H2 {
        H2 {
            fingerprint: fingerprint.into(),
            ..H2::default()
        }
    }

    pub(crate) const CHROME_H2: &str = "1:65536;2:0;4:6291456;6:262144|15663105|0";
    pub(crate) const SAFARI_H2: &str = "2:0;3:100;4:2097152;9:1|10420225|0";
    pub(crate) const FIREFOX_H2: &str =
        "1:65536;4:131072;5:16384|12517377|3:0:0:201,5:0:0:101,7:0:0:1";
    pub(crate) const GO_H2: &str = "2:0;4:4194304;6:10485760|1073741824|0";

    fn record(hello: Option<Hello>, h2_fingerprint: Option<&str>) -> Record {
        Record {
            v: door_record::SCHEMA_VERSION,
            kind: Kind::Request,
            id: "r".into(),
            node: "ash".into(),
            ts: 0,
            conn: Conn {
                id: "c".into(),
                net: "203.0.113.0/24".into(),
                port: 1,
                local_ip: "198.51.100.1".into(),
                local_port: 443,
                accepted_ts: 0,
                seq: 1,
            },
            visitor: None,
            origin: None,
            crawler: None,
            syn: None,
            tls: hello.map(|hello| Tls {
                hello: Some(hello),
                ..Tls::default()
            }),
            h2: h2_fingerprint.map(h2),
            req: None,
            resp: None,
            route: None,
            tcp: None,
            end: None,
            hand: None,
        }
    }

    #[test]
    fn each_engine_is_known_by_what_only_it_sends() {
        assert_eq!(tls_engine(&chrome_hello()), Some(Engine::Chromium));
        assert_eq!(tls_engine(&safari_hello()), Some(Engine::WebKit));
        assert_eq!(tls_engine(&firefox_hello()), Some(Engine::Firefox));
        assert_eq!(tls_engine(&go_hello()), None);
        assert_eq!(tls_engine(&Hello::default()), None);

        // Chrome's cipher list without what else Chrome sends is a copy of Chrome.
        let copy = Hello {
            grease: false,
            extensions: vec![0, 5, 10, 11, 13, 16, 18, 23, 35, 43, 45, 51],
            cert_compression: Vec::new(),
            ..chrome_hello()
        };
        assert_eq!(tls_engine(&copy), None);
        // A client with Firefox's two extensions and 35 ciphers is not Firefox.
        let wide = Hello {
            ciphers: (0..35).map(|i| 0x1301 + i).collect(),
            ..firefox_hello()
        };
        assert_eq!(tls_engine(&wide), None);

        assert_eq!(h2_engine(&h2(CHROME_H2)), Some(Engine::Chromium));
        assert_eq!(h2_engine(&h2(SAFARI_H2)), Some(Engine::WebKit));
        assert_eq!(h2_engine(&h2(FIREFOX_H2)), Some(Engine::Firefox));
        assert_eq!(
            h2_engine(&h2("1:65536;2:0;4:131072;5:16384|12517377|0")),
            Some(Engine::Firefox)
        );
        assert_eq!(
            h2_engine(&h2("4:4194304;3:100|10485760|0")),
            Some(Engine::WebKit)
        );
        assert_eq!(h2_engine(&h2(GO_H2)), None);
        assert_eq!(h2_engine(&h2("")), None);
    }

    #[test]
    fn a_connection_is_an_engine_only_when_both_layers_agree() {
        let chrome = record(Some(chrome_hello()), Some(CHROME_H2));
        assert_eq!(connection_engine(&chrome), Some(Engine::Chromium));
        // Over HTTP/1.1 there is only the hello to go by.
        let chrome_h1 = record(Some(chrome_hello()), None);
        assert_eq!(connection_engine(&chrome_h1), Some(Engine::Chromium));
        // Chrome's hello followed by Go's HTTP/2 is a Go program dressed as Chrome.
        let dressed = record(Some(chrome_hello()), Some(GO_H2));
        assert_eq!(connection_engine(&dressed), None);
        assert_eq!(software(&dressed), Some("Go"));
        assert_eq!(connection_engine(&record(None, None)), None);
    }

    #[test]
    fn a_claim_is_checked_against_the_engine_the_named_browser_runs_on() {
        assert_eq!(
            claimed_engine(Some("Chrome"), Some("Windows")),
            Some(Engine::Chromium)
        );
        assert_eq!(
            claimed_engine(Some("Edge"), Some("Android")),
            Some(Engine::Chromium)
        );
        assert_eq!(
            claimed_engine(Some("Chrome"), Some("iOS")),
            Some(Engine::WebKit)
        );
        assert_eq!(
            claimed_engine(Some("Firefox"), Some("iPadOS")),
            Some(Engine::WebKit)
        );
        assert_eq!(
            claimed_engine(Some("Firefox"), Some("Linux")),
            Some(Engine::Firefox)
        );
        assert_eq!(
            claimed_engine(Some("Safari"), Some("macOS")),
            Some(Engine::WebKit)
        );
        assert_eq!(
            claimed_engine(Some("DuckDuckGo"), Some("macOS")),
            Some(Engine::WebKit)
        );
        assert_eq!(
            claimed_engine(Some("DuckDuckGo"), Some("Android")),
            Some(Engine::Chromium)
        );
        assert_eq!(
            claimed_engine(Some("Internet Explorer"), Some("Windows")),
            None
        );
        assert_eq!(claimed_engine(None, Some("Windows")), None);

        let chrome = record(Some(chrome_hello()), Some(CHROME_H2));
        assert_eq!(claim(&chrome, Some("Chrome"), Some("macOS")), Some(MATCH));
        assert_eq!(claim(&chrome, Some("Brave"), Some("Windows")), Some(MATCH));
        // Chrome saying it is Safari on an iPhone.
        assert_eq!(claim(&chrome, Some("Safari"), Some("iOS")), Some(OTHER));
        assert_eq!(claim(&chrome, Some("Internet Explorer"), None), Some(OTHER));
        let go = record(Some(go_hello()), None);
        assert_eq!(claim(&go, Some("Safari"), Some("iOS")), Some(NONE));
        assert_eq!(software(&go), Some("Go"));
        let safari = record(Some(safari_hello()), Some(SAFARI_H2));
        assert_eq!(claim(&safari, Some("Chrome"), Some("iOS")), Some(MATCH));
        assert_eq!(software(&safari), Some("Safari"));
        // Nothing to judge a plain HTTP request by.
        assert_eq!(claim(&record(None, None), Some("Chrome"), None), None);
        // A hello that could not be read is no browser's.
        let mut unread = record(Some(chrome_hello()), None);
        unread.tls.as_mut().unwrap().hello = None;
        assert_eq!(claim(&unread, Some("Chrome"), None), Some(NONE));
    }

    #[test]
    fn libraries_are_named_where_they_are_known() {
        let curl = Hello {
            ciphers: (0..31).map(|i| 0x1301 + i).collect(),
            ja4: "t13d3112h2_e8f1e7e78f70_6bebaf5329ac".into(),
            ..Hello::default()
        };
        let over_h2 = record(
            Some(curl.clone()),
            Some("3:100;4:10485760;2:0|1048510465|0"),
        );
        assert_eq!(software(&over_h2), Some("curl"));
        assert_eq!(software(&record(Some(curl), None)), Some("OpenSSL"));
        let rust = Hello {
            ciphers: (0..10).map(|i| 0x1301 + i).collect(),
            ja4: "t13d1011h2_61a7ad8aa9b6_3ee2bdf7b2a4".into(),
            ..Hello::default()
        };
        assert_eq!(software(&record(Some(rust), None)), Some("Rust"));
        let unknown = Hello {
            ciphers: vec![0x1301, 0x1302],
            ja4: "t13d0205h1_000000000000_000000000000".into(),
            ..Hello::default()
        };
        assert_eq!(software(&record(Some(unknown), None)), None);
    }

    #[test]
    fn a_handshake_far_longer_than_the_round_trip_came_through_a_proxy() {
        let timed = |handshake_us: u64, min_rtt_us: u32| {
            let mut rec = record(Some(chrome_hello()), None);
            if let Some(tls) = rec.tls.as_mut() {
                tls.handshake_us = handshake_us;
            }
            rec.tcp = Some(TcpStats {
                min_rtt_us,
                rtt_us: min_rtt_us + 500,
                ..TcpStats::default()
            });
            via(&rec)
        };
        // Measured on the first day: proxies.
        assert_eq!(timed(569_000, 900), Some(PROXY));
        assert_eq!(timed(231_600, 8_000), Some(PROXY));
        assert_eq!(timed(213_000, 53_000), Some(PROXY));
        // And direct lines a long way off.
        assert_eq!(timed(198_000, 192_800), Some(DIRECT));
        assert_eq!(timed(221_400, 194_600), Some(DIRECT));
        assert_eq!(timed(85_000, 60_000), Some(DIRECT));
        // A handshake that needed a second round trip is still direct.
        assert_eq!(timed(430_000, 200_000), Some(DIRECT));
        assert_eq!(timed(0, 900), None);
        assert_eq!(via(&record(Some(chrome_hello()), None)), None);
        let mut only_smoothed = record(Some(chrome_hello()), None);
        only_smoothed.tls.as_mut().unwrap().handshake_us = 400_000;
        only_smoothed.tcp = Some(TcpStats {
            rtt_us: 1_000,
            ..TcpStats::default()
        });
        assert_eq!(via(&only_smoothed), Some(PROXY));
    }
}
