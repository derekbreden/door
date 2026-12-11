//! The record the server writes for every connection and every request it handles.
//!
//! One [`Record`] is one line of JSON. A `request` record carries the whole request and the
//! answer; a `connection` record is written for a connection that closed without a request
//! (a port scan, a failed handshake, a client that connected and left).
//!
//! A record never holds a client's full address. It holds the block of addresses the client
//! was in ([`Conn::net`]), a stand-in that only groups one day's requests ([`Record::visitor`]),
//! and the answers that were looked up from the full address while the connection was open
//! ([`Record::origin`], [`Record::crawler`]). [`address`] holds the cut they all share.

#![forbid(unsafe_code)]

pub mod address;

use serde::{Deserialize, Serialize};

pub use address::net_of;

pub const SCHEMA_VERSION: u16 = 2;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub v: u16,
    pub kind: Kind,
    /// UUID v7, unique per record and sortable by time.
    pub id: String,
    /// Name of the machine that handled it.
    pub node: String,
    /// Unix microseconds: when the request head arrived, or when the connection was accepted.
    pub ts: i64,
    pub conn: Conn,
    /// Stand-in for the visitor: a keyed hash of the full address, the user agent and the
    /// site, under a key that is replaced every day and then destroyed. Records with the
    /// same value came from one address and one browser, to one site, on one day. It cannot
    /// be turned back into an address, and one visitor's values on two days are unrelated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visitor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crawler: Option<Crawler>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syn: Option<Syn>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<Tls>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h2: Option<H2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub req: Option<Req>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resp: Option<Resp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<Route>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp: Option<TcpStats>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<ConnEnd>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Request,
    Connection,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Conn {
    /// UUID v7 shared by every record from the same connection.
    pub id: String,
    /// The block of addresses the client was in, as written by [`address::net_of`]:
    /// `203.0.113.0/24` or `2001:db8:ab00::/40`.
    #[serde(default)]
    pub net: String,
    /// The client's full address, present only in memory after reading a record written
    /// before version 2. It is never serialized.
    #[serde(rename = "ip", default, skip_serializing)]
    pub v1_ip: Option<String>,
    pub port: u16,
    pub local_ip: String,
    pub local_port: u16,
    /// Unix microseconds when the connection was accepted.
    pub accepted_ts: i64,
    /// 1 for the first request on the connection, 0 on a `connection` record.
    pub seq: u32,
}

/// Where the client's address was and whose network it was on, looked up from the full
/// address while the connection was open.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Origin {
    /// ISO 3166-1 alpha-2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    /// Of the city, not of the client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lat: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lon: Option<f64>,
    /// IANA name, e.g. `America/Chicago`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    /// Two-letter continent code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_org: Option<String>,
}

impl Origin {
    pub fn is_empty(&self) -> bool {
        *self == Origin::default()
    }
}

/// A crawler the user agent named whose operator publishes the addresses it crawls from,
/// and whether the client's address was one of them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Crawler {
    /// The crawler as its operator writes it, e.g. `Googlebot`.
    pub name: String,
    /// Who runs it, e.g. `Google`.
    pub operator: String,
    /// [`Crawler::REAL`], [`Crawler::IMPOSTOR`] or [`Crawler::UNCHECKED`].
    pub verdict: String,
}

impl Crawler {
    /// The address is in the operator's published list.
    pub const REAL: &'static str = "real";
    /// The address is not in the operator's published list.
    pub const IMPOSTOR: &'static str = "impostor";
    /// The operator's list had not been fetched when the request arrived.
    pub const UNCHECKED: &'static str = "unchecked";
}

/// Facts from the client's first TCP packet, read back from the kernel on Linux.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Syn {
    pub ip_version: u8,
    /// IPv4 time-to-live or IPv6 hop limit as received.
    pub ttl: u8,
    /// IPv4 don't-fragment flag. Always false for IPv6.
    pub df: bool,
    /// The SYN asked for explicit congestion notification (ECE and CWR set).
    pub ecn: bool,
    pub window: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mss: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wscale: Option<u8>,
    pub sack: bool,
    pub timestamps: bool,
    /// TCP option kinds in the order sent, e.g. `mss,nop,ws,nop,nop,ts,sok,eol`.
    pub options: String,
    /// The saved IP and TCP headers, hex encoded, with the host part of the source address
    /// blanked by [`address::mask_packet_source_hex`].
    pub raw: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Tls {
    /// Negotiated protocol version, e.g. `TLSv1.3`.
    pub version: String,
    /// Negotiated cipher suite, e.g. `TLS13_AES_128_GCM_SHA256`.
    pub cipher: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alpn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    /// Microseconds from accepting the connection to finishing the handshake.
    pub handshake_us: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hello: Option<Hello>,
}

/// What the client offered in its TLS ClientHello, before anything was negotiated.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Hello {
    pub record_version: u16,
    pub legacy_version: u16,
    /// From the supported_versions extension, GREASE values included.
    pub versions: Vec<u16>,
    pub ciphers: Vec<u16>,
    /// Extension types in the order sent, GREASE values included.
    pub extensions: Vec<u16>,
    pub groups: Vec<u16>,
    pub ec_point_formats: Vec<u8>,
    pub sig_algs: Vec<u16>,
    pub alpn: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    pub compression: Vec<u8>,
    pub session_id_len: u8,
    /// Groups the client sent key shares for.
    pub key_shares: Vec<u16>,
    pub psk_modes: Vec<u8>,
    pub cert_compression: Vec<u16>,
    /// Any GREASE value appeared in ciphers, extensions, groups or versions.
    pub grease: bool,
    /// An encrypted client hello extension was present.
    pub ech: bool,
    /// Length in bytes of the ClientHello handshake message.
    pub len: u32,
    /// The JA3 string (not hashed).
    pub ja3: String,
    /// MD5 of the JA3 string, lowercase hex.
    pub ja3_hash: String,
    /// The JA4 TLS client fingerprint.
    pub ja4: String,
    /// SHA-256 of the raw ClientHello handshake message, lowercase hex.
    pub raw_sha256: String,
}

/// What the client sent when opening an HTTP/2 connection.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct H2 {
    /// SETTINGS parameters as (id, value) in the order sent.
    pub settings: Vec<(u16, u32)>,
    /// Increment of the first connection-level WINDOW_UPDATE, if one was sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_update: Option<u32>,
    /// PRIORITY frames sent before the first request, as `stream:exclusive:depends_on:weight`.
    pub priorities: Vec<String>,
    /// Compact fingerprint: `settings|window_update|priorities`, e.g. `1:65536;4:6291456|15663105|0`.
    pub fingerprint: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Req {
    pub method: String,
    /// `http` or `https`.
    pub scheme: String,
    /// The Host header or HTTP/2 `:authority`, lowercased, port included when sent.
    pub authority: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    /// `HTTP/1.0`, `HTTP/1.1` or `HTTP/2`.
    pub version: String,
    /// Every request header as (name, value). Names are lowercase. Credentials are replaced
    /// by their length, and addresses in [`address::FORWARDING_HEADERS`] by their blocks.
    pub headers: Vec<(String, String)>,
    /// Bytes of request body read.
    pub body_bytes: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Resp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    /// Bytes of response body handed to the connection.
    pub body_bytes: u64,
    /// Microseconds from the request head to the response head.
    pub ttfb_us: u64,
    /// Microseconds from the request head to the end of the response body.
    pub total_us: u64,
    /// False when the client went away before the whole body was sent.
    pub completed: bool,
}

/// Which configured site answered and how.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Route {
    pub site: String,
    /// `static`, `redirect`, `proxy`, `analysis`, `acme`, `health`, `none`.
    pub handler: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Kernel counters for the connection, sampled when the record is written (Linux).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TcpStats {
    pub rtt_us: u32,
    pub rttvar_us: u32,
    pub min_rtt_us: u32,
    pub total_retrans: u32,
    pub lost: u32,
    pub snd_mss: u32,
    pub snd_cwnd: u32,
    pub bytes_acked: u64,
    pub bytes_received: u64,
    /// Bytes per second.
    pub delivery_rate: u64,
}

/// How a connection that never produced a request ended.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ConnEnd {
    /// `no_data`, `not_tls`, `hello_timeout`, `handshake_failed`, `handshake_timeout`,
    /// `closed_before_request`, `http_error`.
    pub outcome: String,
    pub duration_us: u64,
    pub bytes_in: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// First bytes the client sent when they were not a TLS hello, hex encoded (at most 64 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_bytes: Option<String>,
}

impl Record {
    /// First value of a request header, by lowercase name.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.req
            .as_ref()?
            .headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// The record as one line of JSON, newline included.
    pub fn to_line(&self) -> String {
        let mut line = serde_json::to_string(self).expect("a record always serializes");
        line.push('\n');
        line
    }

    /// Reads one line. A record written before version 2 comes back in the current shape:
    /// its block filled in, its captured packet and forwarding headers cut the same way, and
    /// its full address only in [`Conn::v1_ip`], which is never written out again.
    pub fn from_line(line: &str) -> Result<Record, serde_json::Error> {
        let mut record: Record = serde_json::from_str(line.trim_end())?;
        if record.v < 2 {
            record.reshape_v1();
        }
        Ok(record)
    }

    fn reshape_v1(&mut self) {
        if self.conn.net.is_empty()
            && let Some(addr) = self
                .conn
                .v1_ip
                .as_deref()
                .and_then(|ip| ip.trim().parse().ok())
        {
            self.conn.net = address::net_of(addr);
        }
        if let Some(syn) = &mut self.syn {
            address::mask_packet_source_hex(&mut syn.raw);
        }
        if let Some(req) = &mut self.req {
            for (name, value) in &mut req.headers {
                if address::FORWARDING_HEADERS.contains(&name.as_str()) {
                    *value = address::shorten_in_text(value);
                }
            }
        }
        self.v = SCHEMA_VERSION;
    }
}

/// Unix microseconds now.
pub fn now_micros() -> i64 {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    since.as_micros() as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Record {
        Record {
            v: SCHEMA_VERSION,
            kind: Kind::Request,
            id: "0193b2f0-0000-7000-8000-000000000001".into(),
            node: "ash".into(),
            ts: 1_796_000_000_000_000,
            conn: Conn {
                id: "0193b2f0-0000-7000-8000-000000000000".into(),
                net: "203.0.113.0/24".into(),
                v1_ip: None,
                port: 51234,
                local_ip: "198.51.100.1".into(),
                local_port: 443,
                accepted_ts: 1_795_999_999_900_000,
                seq: 1,
            },
            visitor: Some("5f0c3a9d2b7e41c8a6d0f3b1e2c4a597".into()),
            origin: Some(Origin {
                country: Some("US".into()),
                city: Some("Omaha".into()),
                asn: Some(64500),
                as_org: Some("Example Net".into()),
                ..Origin::default()
            }),
            crawler: None,
            syn: None,
            tls: Some(Tls {
                version: "TLSv1.3".into(),
                cipher: "TLS13_AES_128_GCM_SHA256".into(),
                alpn: Some("h2".into()),
                sni: Some("example.com".into()),
                handshake_us: 41_000,
                hello: None,
            }),
            h2: None,
            req: Some(Req {
                method: "GET".into(),
                scheme: "https".into(),
                authority: "example.com".into(),
                path: "/".into(),
                query: None,
                version: "HTTP/2".into(),
                headers: vec![("user-agent".into(), "test".into())],
                body_bytes: 0,
            }),
            resp: Some(Resp {
                status: 200,
                headers: vec![("content-type".into(), "text/html".into())],
                body_bytes: 1234,
                ttfb_us: 900,
                total_us: 1500,
                completed: true,
            }),
            route: Some(Route {
                site: "example".into(),
                handler: "static".into(),
                detail: None,
            }),
            tcp: None,
            end: None,
        }
    }

    #[test]
    fn round_trips_as_one_line() {
        let record = sample();
        let line = record.to_line();
        assert!(line.ends_with('\n'));
        assert_eq!(line.matches('\n').count(), 1);
        assert_eq!(Record::from_line(&line).unwrap(), record);
    }

    #[test]
    fn header_lookup_uses_lowercase_names() {
        let record = sample();
        assert_eq!(record.header("user-agent"), Some("test"));
        assert_eq!(record.header("referer"), None);
    }

    #[test]
    fn absent_parts_are_left_out_of_the_json() {
        let line = sample().to_line();
        assert!(!line.contains("\"syn\""));
        assert!(!line.contains("\"end\""));
        assert!(!line.contains("\"crawler\""));
        assert!(!line.contains("\"region\""));
    }

    /// A version 1 line as the first builds wrote it.
    const V1_LINE: &str = concat!(
        r#"{"v":1,"kind":"request","id":"0193b2f0-0000-7000-8000-000000000001","node":"ash","ts":1796000000000000,"#,
        r#""conn":{"id":"0193b2f0-0000-7000-8000-000000000000","ip":"203.0.113.9","port":51234,"local_ip":"198.51.100.1","local_port":443,"accepted_ts":1795999999900000,"seq":1},"#,
        r#""syn":{"ip_version":4,"ttl":52,"df":true,"ecn":false,"window":65535,"mss":1460,"wscale":6,"sack":true,"timestamps":true,"options":"mss,nop,ws,nop,nop,ts,sok,eol","raw":"4500003c1c4640004006b1e6cb007109c6336401c350"},"#,
        r#""req":{"method":"GET","scheme":"https","authority":"example.com","path":"/","version":"HTTP/2","headers":[["user-agent","test"],["x-forwarded-for","192.0.2.43, 203.0.113.9"]],"body_bytes":0}}"#
    );

    #[test]
    fn a_version_1_record_is_read_into_the_current_shape() {
        let record = Record::from_line(V1_LINE).unwrap();
        assert_eq!(record.v, SCHEMA_VERSION);
        assert_eq!(record.conn.net, "203.0.113.0/24");
        assert_eq!(record.conn.v1_ip.as_deref(), Some("203.0.113.9"));
        assert_eq!(record.visitor, None);
        assert_eq!(
            record.header("x-forwarded-for"),
            Some("192.0.2.0/24, 203.0.113.0/24")
        );
        assert!(record.syn.unwrap().raw.contains("cb007100c6336401"));
    }

    #[test]
    fn a_full_address_is_never_written_out() {
        let line = Record::from_line(V1_LINE).unwrap().to_line();
        assert!(!line.contains("203.0.113.9"));
        assert!(!line.contains("192.0.2.43"));
        assert!(!line.contains("cb007109"));
        assert!(!line.contains("\"ip\""));
        assert!(line.contains(r#""net":"203.0.113.0/24""#));

        let again = Record::from_line(&line).unwrap();
        assert_eq!(again.conn.v1_ip, None);
        assert_eq!(again.conn.net, "203.0.113.0/24");
    }

    #[test]
    fn a_current_record_is_read_as_written() {
        let mut record = sample();
        record.req.as_mut().unwrap().headers.push((
            "x-forwarded-for".into(),
            "left exactly as the writer stored it".into(),
        ));
        assert_eq!(Record::from_line(&record.to_line()).unwrap(), record);
    }
}
