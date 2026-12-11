//! The record the server writes for every connection and every request it handles.
//!
//! One [`Record`] is one line of JSON. A `request` record carries the whole request and the
//! answer; a `connection` record is written for a connection that closed without a request
//! (a port scan, a failed handshake, a client that connected and left).

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

pub const SCHEMA_VERSION: u16 = 1;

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
    pub ip: String,
    pub port: u16,
    pub local_ip: String,
    pub local_port: u16,
    /// Unix microseconds when the connection was accepted.
    pub accepted_ts: i64,
    /// 1 for the first request on the connection, 0 on a `connection` record.
    pub seq: u32,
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
    /// The saved IP and TCP headers, hex encoded.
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
    /// Every request header as (name, value). Names are lowercase.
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

    pub fn from_line(line: &str) -> Result<Record, serde_json::Error> {
        serde_json::from_str(line.trim_end())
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
                ip: "203.0.113.9".into(),
                port: 51234,
                local_ip: "198.51.100.1".into(),
                local_port: 443,
                accepted_ts: 1_795_999_999_900_000,
                seq: 1,
            },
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
    }
}
