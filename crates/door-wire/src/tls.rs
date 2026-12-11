//! The TLS ClientHello: finding it at the start of a connection, parsing it, and its JA3 and
//! JA4 fingerprints.

use door_record::Hello;
use md5::Md5;
use sha2::{Digest, Sha256};

use crate::WireError;
use crate::hex;
use crate::reader::Reader;

const CONTENT_HANDSHAKE: u8 = 0x16;
const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
/// Largest ClientHello handshake message (header included) this parser accepts.
const MAX_HELLO: usize = 64 * 1024;
/// TLSPlaintext records may carry at most 2^14 bytes; a little slack for clients that round up.
const MAX_RECORD: usize = 16384 + 2048;

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_EC_POINT_FORMATS: u16 = 0x000b;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_ALPN: u16 = 0x0010;
const EXT_COMPRESS_CERTIFICATE: u16 = 0x001b;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 0x002d;
const EXT_KEY_SHARE: u16 = 0x0033;
const EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;

/// How far the first bytes of a connection are from holding a whole ClientHello.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloProgress {
    /// Could still be a ClientHello; read more.
    NeedMore,
    /// Cannot be a TLS handshake record carrying a ClientHello.
    NotTls,
    /// The hello is complete after the first `len` bytes (the end of the record that finished it).
    Complete { len: usize },
}

/// Whether `buf`, the first bytes of a TCP connection, holds a complete ClientHello.
///
/// The hello may span several handshake records. Gives up with `NotTls` at the first byte that
/// rules out a ClientHello, and for hellos larger than 64 KiB.
pub fn hello_progress(buf: &[u8]) -> HelloProgress {
    match assemble(buf) {
        Assembly::NeedMore => HelloProgress::NeedMore,
        Assembly::NotTls => HelloProgress::NotTls,
        Assembly::Done { consumed, .. } => HelloProgress::Complete { len: consumed },
    }
}

/// Parses the ClientHello at the start of `buf` (TLS records as they came off the wire).
pub fn parse_client_hello(buf: &[u8]) -> Result<Hello, WireError> {
    match assemble(buf) {
        Assembly::NeedMore => Err(WireError::Truncated),
        Assembly::NotTls => Err(WireError::NotTls),
        Assembly::Done {
            record_version,
            message,
            ..
        } => parse_message(record_version, &message),
    }
}

enum Assembly {
    NeedMore,
    NotTls,
    Done {
        record_version: u16,
        /// The whole handshake message, its 4-byte header included.
        message: Vec<u8>,
        consumed: usize,
    },
}

/// Walks handshake records, joining their payloads until the ClientHello message is whole.
fn assemble(buf: &[u8]) -> Assembly {
    let mut message: Vec<u8> = Vec::new();
    let mut record_version = None;
    let mut rest = Reader::new(buf);
    loop {
        let Some(content_type) = rest.u8() else {
            return Assembly::NeedMore;
        };
        if content_type != CONTENT_HANDSHAKE {
            return Assembly::NotTls;
        }
        let Some(major) = rest.u8() else {
            return Assembly::NeedMore;
        };
        if major != 3 {
            return Assembly::NotTls;
        }
        let Some(minor) = rest.u8() else {
            return Assembly::NeedMore;
        };
        if minor > 4 {
            return Assembly::NotTls;
        }
        let version = u16::from_be_bytes([major, minor]);
        let Some(len) = rest.u16() else {
            return Assembly::NeedMore;
        };
        let len = usize::from(len);
        if len == 0 || len > MAX_RECORD {
            return Assembly::NotTls;
        }
        let record_version = *record_version.get_or_insert(version);
        let Some(payload) = rest.take(len) else {
            // Judge what has arrived of this record so a non-hello is rejected early.
            let mut seen = message;
            seen.extend_from_slice(rest.rest());
            return match check(&seen) {
                Check::NotTls => Assembly::NotTls,
                Check::Partial | Check::Whole(_) => Assembly::NeedMore,
            };
        };
        let consumed = buf.len().saturating_sub(rest.rest().len());
        message.extend_from_slice(payload);
        match check(&message) {
            Check::NotTls => return Assembly::NotTls,
            Check::Partial => {}
            Check::Whole(total) => {
                message.truncate(total);
                return Assembly::Done {
                    record_version,
                    message,
                    consumed,
                };
            }
        }
    }
}

enum Check {
    NotTls,
    Partial,
    /// The handshake message is whole; its length with header.
    Whole(usize),
}

fn check(message: &[u8]) -> Check {
    let mut r = Reader::new(message);
    match r.u8() {
        None => return Check::Partial,
        Some(HANDSHAKE_CLIENT_HELLO) => {}
        Some(_) => return Check::NotTls,
    }
    let Some(body_len) = r.u24() else {
        return Check::Partial;
    };
    let total = (body_len as usize).saturating_add(4);
    if total > MAX_HELLO {
        Check::NotTls
    } else if message.len() >= total {
        Check::Whole(total)
    } else {
        Check::Partial
    }
}

fn is_grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff
}

fn parse_message(record_version: u16, message: &[u8]) -> Result<Hello, WireError> {
    let truncated = WireError::Malformed("truncated field");
    let mut r = Reader::new(message);
    if r.u8() != Some(HANDSHAKE_CLIENT_HELLO) {
        return Err(WireError::NotTls);
    }
    let body_len = r.u24().ok_or(truncated)?;
    let mut body = r
        .take(body_len as usize)
        .map(Reader::new)
        .ok_or(truncated)?;

    let legacy_version = body.u16().ok_or(truncated)?;
    body.take(32).ok_or(truncated)?;
    let session_id = body.vec8().ok_or(truncated)?;
    let session_id_len = session_id.rest().len();
    if session_id_len > 32 {
        return Err(WireError::Malformed("session id longer than 32 bytes"));
    }
    let ciphers = body
        .vec16()
        .ok_or(truncated)?
        .u16s()
        .ok_or(WireError::Malformed("odd cipher suite list"))?;
    let compression = body.vec8().ok_or(truncated)?.rest().to_vec();

    let mut hello = Hello {
        record_version,
        legacy_version,
        ciphers,
        compression,
        session_id_len: u8::try_from(session_id_len).unwrap_or(u8::MAX),
        len: u32::try_from(message.len()).unwrap_or(u32::MAX),
        ..Hello::default()
    };
    let mut first_alpn: Option<Vec<u8>> = None;

    // A hello may end after compression methods: it then has no extensions at all.
    if !body.is_empty() {
        let mut exts = body
            .vec16()
            .ok_or(WireError::Malformed("extension block overruns the hello"))?;
        while !exts.is_empty() {
            let ty = exts.u16().ok_or(truncated)?;
            let data = exts
                .vec16()
                .ok_or(WireError::Malformed("extension overruns the hello"))?;
            hello.extensions.push(ty);
            // An extension whose contents do not parse leaves its field empty: the hello is
            // still worth recording, and the TLS library will refuse it if it matters.
            read_extension(&mut hello, &mut first_alpn, ty, data);
        }
    }

    hello.grease = hello
        .ciphers
        .iter()
        .chain(&hello.extensions)
        .chain(&hello.groups)
        .chain(&hello.versions)
        .any(|&v| is_grease(v));
    hello.ech = hello.extensions.contains(&EXT_ENCRYPTED_CLIENT_HELLO);
    hello.ja3 = ja3(&hello);
    hello.ja3_hash = hex::encode(&Md5::digest(hello.ja3.as_bytes()));
    hello.ja4 = ja4(&hello, first_alpn.as_deref());
    hello.raw_sha256 = hex::encode(&Sha256::digest(message));
    Ok(hello)
}

fn read_extension(hello: &mut Hello, first_alpn: &mut Option<Vec<u8>>, ty: u16, data: Reader) {
    match ty {
        EXT_SERVER_NAME => {
            if hello.sni.is_none() {
                hello.sni = server_name(data);
            }
        }
        EXT_SUPPORTED_GROUPS => {
            if let Some(v) = data.clone_vec16().and_then(Reader::u16s) {
                hello.groups = v;
            }
        }
        EXT_EC_POINT_FORMATS => {
            if let Some(v) = data.clone_vec8() {
                hello.ec_point_formats = v.rest().to_vec();
            }
        }
        EXT_SIGNATURE_ALGORITHMS => {
            if let Some(v) = data.clone_vec16().and_then(Reader::u16s) {
                hello.sig_algs = v;
            }
        }
        EXT_ALPN => {
            if let Some(protocols) = alpn(data) {
                *first_alpn = protocols.first().map(|p| p.to_vec());
                hello.alpn = protocols
                    .iter()
                    .map(|p| String::from_utf8_lossy(p).into_owned())
                    .collect();
            }
        }
        EXT_SUPPORTED_VERSIONS => {
            if let Some(v) = data.clone_vec8().and_then(Reader::u16s) {
                hello.versions = v;
            }
        }
        EXT_PSK_KEY_EXCHANGE_MODES => {
            if let Some(v) = data.clone_vec8() {
                hello.psk_modes = v.rest().to_vec();
            }
        }
        EXT_COMPRESS_CERTIFICATE => {
            if let Some(v) = data.clone_vec8().and_then(Reader::u16s) {
                hello.cert_compression = v;
            }
        }
        EXT_KEY_SHARE => {
            if let Some(v) = key_share_groups(data) {
                hello.key_shares = v;
            }
        }
        _ => {}
    }
}

impl<'a> Reader<'a> {
    fn clone_vec8(mut self) -> Option<Reader<'a>> {
        self.vec8()
    }

    fn clone_vec16(mut self) -> Option<Reader<'a>> {
        self.vec16()
    }
}

/// The first host_name entry of a server_name extension.
fn server_name(mut data: Reader) -> Option<String> {
    let mut list = data.vec16()?;
    while !list.is_empty() {
        let name_type = list.u8()?;
        let name = list.vec16()?;
        if name_type == 0 {
            return Some(String::from_utf8_lossy(name.rest()).into_owned());
        }
    }
    None
}

fn alpn<'a>(mut data: Reader<'a>) -> Option<Vec<&'a [u8]>> {
    let mut list = data.vec16()?;
    let mut out = Vec::new();
    while !list.is_empty() {
        out.push(list.vec8()?.rest());
    }
    Some(out)
}

fn key_share_groups(mut data: Reader) -> Option<Vec<u16>> {
    let mut list = data.vec16()?;
    let mut out = Vec::new();
    while !list.is_empty() {
        out.push(list.u16()?);
        list.vec16()?;
    }
    Some(out)
}

fn join_decimal<T: ToString>(values: impl Iterator<Item = T>) -> String {
    values.map(|v| v.to_string()).collect::<Vec<_>>().join("-")
}

/// `SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats`, decimal values
/// joined by `-`, GREASE removed.
fn ja3(h: &Hello) -> String {
    let keep = |v: &&u16| !is_grease(**v);
    format!(
        "{},{},{},{},{}",
        h.legacy_version,
        join_decimal(h.ciphers.iter().filter(keep)),
        join_decimal(h.extensions.iter().filter(keep)),
        join_decimal(h.groups.iter().filter(keep)),
        join_decimal(h.ec_point_formats.iter()),
    )
}

/// The JA4 TLS client fingerprint (FoxIO, BSD 3-Clause), as specified in
/// <https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md>. Always `t`: this
/// parser only sees TLS over TCP.
fn ja4(h: &Hello, first_alpn: Option<&[u8]>) -> String {
    let version = if h.extensions.contains(&EXT_SUPPORTED_VERSIONS) {
        h.versions
            .iter()
            .copied()
            .filter(|&v| !is_grease(v))
            .max()
            .unwrap_or(h.legacy_version)
    } else {
        h.legacy_version
    };
    let version = match version {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        0xfeff => "d1",
        0xfefd => "d2",
        0xfefc => "d3",
        _ => "00",
    };
    let sni = if h.extensions.contains(&EXT_SERVER_NAME) {
        'd'
    } else {
        'i'
    };
    let mut ciphers: Vec<u16> = h
        .ciphers
        .iter()
        .copied()
        .filter(|&v| !is_grease(v))
        .collect();
    let extensions: Vec<u16> = h
        .extensions
        .iter()
        .copied()
        .filter(|&v| !is_grease(v))
        .collect();

    let a = format!(
        "t{version}{sni}{:02}{:02}{}",
        ciphers.len().min(99),
        extensions.len().min(99),
        ja4_alpn(first_alpn),
    );

    ciphers.sort_unstable();
    let b = truncated_sha256(&hex_list(&ciphers));

    let mut sorted: Vec<u16> = extensions
        .into_iter()
        .filter(|&v| v != EXT_SERVER_NAME && v != EXT_ALPN)
        .collect();
    sorted.sort_unstable();
    let c = if sorted.is_empty() {
        truncated_sha256("")
    } else {
        let mut input = hex_list(&sorted);
        let sig_algs: Vec<u16> = h
            .sig_algs
            .iter()
            .copied()
            .filter(|&v| !is_grease(v))
            .collect();
        if !sig_algs.is_empty() {
            input.push('_');
            input.push_str(&hex_list(&sig_algs));
        }
        truncated_sha256(&input)
    };
    format!("{a}_{b}_{c}")
}

/// First and last character of the first ALPN value, or of its hex form when either end is not
/// an ASCII letter or digit; `00` when there is none.
fn ja4_alpn(first: Option<&[u8]>) -> String {
    let Some(value) = first else {
        return "00".into();
    };
    let (Some(&head), Some(&tail)) = (value.first(), value.last()) else {
        return "00".into();
    };
    if head.is_ascii_alphanumeric() && tail.is_ascii_alphanumeric() {
        return [char::from(head), char::from(tail)].iter().collect();
    }
    let hex = hex::encode(value);
    let mut chars = hex.chars();
    match (chars.next(), chars.next_back()) {
        (Some(a), Some(b)) => [a, b].iter().collect(),
        _ => "00".into(),
    }
}

fn hex_list(values: &[u16]) -> String {
    values
        .iter()
        .map(|v| format!("{v:04x}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// First 12 hex characters of SHA-256, or twelve zeros for an empty list.
fn truncated_sha256(input: &str) -> String {
    if input.is_empty() {
        return "000000000000".into();
    }
    let digest = Sha256::digest(input.as_bytes());
    hex::encode(digest.get(..6).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fuzz::Rng;
    use crate::hello_builder::{HelloSpec, ext};

    fn fixture(name: &str) -> Vec<u8> {
        let path = format!("{}/tests/fixtures/{name}.hex", env!("CARGO_MANIFEST_DIR"));
        let text = std::fs::read_to_string(&path).unwrap();
        decode_hex(text.trim())
    }

    pub(crate) fn decode_hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    const FIXTURES: &[&str] = &[
        "curl_sni_h2",
        "curl_ip",
        "curl_http11",
        "libressl_s_client",
        "openssl3_alpn",
        "openssl3_nosni",
        "openssl3_tls12",
        "python_ssl",
    ];

    fn complete(name: &str) -> (Vec<u8>, Hello) {
        let bytes = fixture(name);
        let HelloProgress::Complete { len } = hello_progress(&bytes) else {
            panic!("{name}: hello not complete");
        };
        assert_eq!(len, bytes.len(), "{name}: the capture holds only the hello");
        let hello = parse_client_hello(&bytes).unwrap();
        (bytes, hello)
    }

    /// The JA4 specification's worked example.
    fn spec_example() -> HelloSpec {
        let ciphers = vec![
            0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
            0x009c, 0x009d, 0x002f, 0x0035,
        ];
        let sig_algs = [
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ];
        let order = [
            0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012,
            0x002b, 0xff01, 0x000b, 0x000a, 0x0015,
        ];
        let extensions = order
            .iter()
            .map(|&ty| match ty {
                0x0000 => ext::sni("example.com"),
                0x0010 => ext::alpn(&[b"h2", b"http/1.1"]),
                0x000d => ext::u16_list(0x000d, &sig_algs),
                0x002b => ext::versions(&[0x0304, 0x0303]),
                0x000a => ext::u16_list(0x000a, &[0x001d, 0x0017, 0x0018]),
                0x000b => ext::u8_list(0x000b, &[0]),
                0x0033 => ext::key_share(&[(0x001d, 32)]),
                0x002d => ext::u8_list(0x002d, &[1]),
                0x001b => ext::u8_u16_list(0x001b, &[2]),
                other => ext::empty(other),
            })
            .collect();
        HelloSpec {
            ciphers,
            extensions,
            ..HelloSpec::default()
        }
    }

    #[test]
    fn ja4_matches_the_specification_example() {
        let hello = parse_client_hello(&spec_example().records(16384)).unwrap();
        assert_eq!(hello.ja4, "t13d1516h2_8daaf6152771_e5627efa2ab1");
        assert_eq!(hello.sni.as_deref(), Some("example.com"));
        assert_eq!(hello.alpn, ["h2", "http/1.1"]);
        assert_eq!(hello.key_shares, [0x001d]);
        assert_eq!(hello.cert_compression, [2]);
        assert!(!hello.grease);
    }

    #[test]
    fn ja4_without_signature_algorithms_hashes_extensions_alone() {
        let mut spec = spec_example();
        spec.extensions.retain(|(ty, _)| *ty != 0x000d);
        spec.extensions.push(ext::empty(0x000d));
        let hello = parse_client_hello(&spec.records(16384)).unwrap();
        assert!(hello.sig_algs.is_empty());
        assert!(hello.ja4.ends_with("_6d807ffa2a79"), "{}", hello.ja4);
    }

    #[test]
    fn grease_is_ignored_by_fingerprints_but_reported() {
        let plain = parse_client_hello(&spec_example().records(16384)).unwrap();
        let mut spec = spec_example();
        spec.ciphers.insert(0, 0x2a2a);
        spec.extensions.insert(0, ext::empty(0x9a9a));
        spec.extensions.push(ext::empty(0xfafa));
        for (ty, data) in &mut spec.extensions {
            if *ty == 0x002b {
                *data = ext::versions(&[0x7a7a, 0x0304, 0x0303]).1;
            }
        }
        let greased = parse_client_hello(&spec.records(16384)).unwrap();
        assert!(greased.grease);
        assert_eq!(greased.versions, [0x7a7a, 0x0304, 0x0303]);
        assert_eq!(greased.ja4, plain.ja4);
        assert_eq!(greased.ja3, plain.ja3);
        assert_eq!(greased.ja3_hash, plain.ja3_hash);
        assert_ne!(greased.raw_sha256, plain.raw_sha256);
    }

    #[test]
    fn ja3_string_and_hash() {
        let spec = HelloSpec {
            legacy_version: 0x0303,
            ciphers: vec![0x0a0a, 0x1301, 0xc02f],
            extensions: vec![
                ext::empty(0x1a1a),
                ext::u16_list(0x000a, &[0x2a2a, 0x001d, 0x0017]),
                ext::u8_list(0x000b, &[0, 1]),
                ext::empty(0x0017),
            ],
            ..HelloSpec::default()
        };
        let hello = parse_client_hello(&spec.records(16384)).unwrap();
        assert_eq!(hello.ja3, "771,4865-49199,10-11-23,29-23,0-1");
        assert_eq!(hello.ja3_hash, md5_hex("771,4865-49199,10-11-23,29-23,0-1"));
        assert_eq!(hello.ja3_hash.len(), 32);
        assert!(hello.ja4.starts_with("t12i020300_"), "{}", hello.ja4);
    }

    fn md5_hex(s: &str) -> String {
        hex::encode(&Md5::digest(s.as_bytes()))
    }

    #[test]
    fn md5_and_sha256_known_answers() {
        assert_eq!(md5_hex(""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(
            hex::encode(&Sha256::digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn ja4_alpn_rules_from_the_specification() {
        let cases: &[(&[u8], &str)] = &[
            (b"h2", "h2"),
            (b"http/1.1", "h1"),
            (b"h", "hh"),
            (&[0xab], "ab"),
            (&[0x20], "20"),
            (&[0xab, 0xcd], "ad"),
            (&[0x20, 0x61], "21"),
            (&[0x30, 0xab], "3b"),
            (&[0x61, 0x20], "60"),
            (&[0x30, 0x31, 0xab, 0xcd], "3d"),
            (&[0x30, 0xab, 0xcd, 0x31], "01"),
            (b"", "00"),
        ];
        for (value, want) in cases {
            assert_eq!(ja4_alpn(Some(value)), *want, "{value:?}");
        }
        assert_eq!(ja4_alpn(None), "00");
    }

    #[test]
    fn hello_without_sni_or_extensions() {
        let spec = HelloSpec {
            legacy_version: 0x0301,
            ciphers: vec![0x002f, 0x0035],
            extensions: vec![],
            no_extension_block: true,
            ..HelloSpec::default()
        };
        let hello = parse_client_hello(&spec.records(16384)).unwrap();
        assert_eq!(hello.sni, None);
        assert!(hello.extensions.is_empty());
        assert!(hello.ja4.starts_with("t10i020000_"), "{}", hello.ja4);
        assert!(hello.ja4.ends_with("_000000000000"), "{}", hello.ja4);
        assert_eq!(hello.ja3, "769,47-53,,,");
    }

    #[test]
    fn hello_split_across_records() {
        let spec = spec_example();
        let whole = spec.records(16384);
        let message_len = spec.message().len();
        let one = parse_client_hello(&whole).unwrap();
        for chunk in [1, 7, 50, 100, message_len - 1] {
            let mut bytes = spec.records(chunk);
            let records_len = bytes.len();
            bytes.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
            assert_eq!(
                hello_progress(&bytes),
                HelloProgress::Complete { len: records_len },
                "chunk {chunk}"
            );
            for cut in 0..records_len {
                assert_eq!(
                    hello_progress(&bytes[..cut]),
                    HelloProgress::NeedMore,
                    "{chunk} {cut}"
                );
            }
            let split = parse_client_hello(&bytes).unwrap();
            assert_eq!(split, one, "chunk {chunk}");
        }
    }

    #[test]
    fn not_tls_is_recognised_early() {
        assert_eq!(hello_progress(b"G"), HelloProgress::NotTls);
        assert_eq!(hello_progress(b"GET / HTTP/1.1\r\n"), HelloProgress::NotTls);
        assert_eq!(hello_progress(&[0x16, 0x02]), HelloProgress::NotTls);
        assert_eq!(hello_progress(&[0x16, 0x03, 0x09]), HelloProgress::NotTls);
        assert_eq!(
            hello_progress(&[0x16, 0x03, 0x01, 0x00, 0x00]),
            HelloProgress::NotTls
        );
        // A ServerHello is a handshake, but not a ClientHello.
        assert_eq!(
            hello_progress(&[0x16, 0x03, 0x03, 0x00, 0x40, 0x02]),
            HelloProgress::NotTls
        );
        // A hello claiming more than 64 KiB.
        assert_eq!(
            hello_progress(&[0x16, 0x03, 0x01, 0x00, 0x40, 0x01, 0x01, 0x00, 0x01]),
            HelloProgress::NotTls
        );
        // A different record type in the middle of the hello.
        let spec = spec_example();
        let mut bytes = spec.records(100);
        bytes.truncate(105);
        bytes.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x01, 0x00]);
        assert_eq!(hello_progress(&bytes), HelloProgress::NotTls);
        assert_eq!(parse_client_hello(&bytes), Err(WireError::NotTls));
        assert_eq!(hello_progress(&[]), HelloProgress::NeedMore);
        assert_eq!(hello_progress(&[0x16, 0x03]), HelloProgress::NeedMore);
        assert_eq!(parse_client_hello(&[0x16, 0x03]), Err(WireError::Truncated));
    }

    #[test]
    fn fixtures_parse() {
        for name in FIXTURES {
            let (bytes, hello) = complete(name);
            assert_eq!(hello.ja3_hash.len(), 32);
            assert_eq!(hello.raw_sha256.len(), 64);
            assert_eq!(hello.len as usize + 5, bytes.len(), "{name}: one record");
            assert_eq!(hello.compression, [0]);
            assert!(!hello.ciphers.is_empty());
            assert!(hello.ja4.starts_with('t'));
            assert_eq!(hello.ja4.len(), 36, "{name}: {}", hello.ja4);
        }
    }

    /// JA4 and JA3 hashes for the fixtures, computed by an independent Python script.
    const FIXTURE_FINGERPRINTS: &[(&str, &str, &str)] = &[
        (
            "curl_http11",
            "t13d4907h1_0d8feac7bc37_7395dae3b2f3",
            "375c6162a492dfbf2795909110ce8424",
        ),
        (
            "curl_ip",
            "t13i4906h2_0d8feac7bc37_7395dae3b2f3",
            "4f2655722e37c542ebeaf1eed48cbbbb",
        ),
        (
            "curl_sni_h2",
            "t13d4907h2_0d8feac7bc37_7395dae3b2f3",
            "375c6162a492dfbf2795909110ce8424",
        ),
        (
            "libressl_s_client",
            "t13d490700_0d8feac7bc37_460f73f9cefb",
            "6de2ec44c1eaa7a8dc77095db71e25cf",
        ),
        (
            "openssl3_alpn",
            "t13d3012h2_1d37bd780c83_8e6e362c5eac",
            "bb4bfd0ec15f5be2c4225880b93a8b18",
        ),
        (
            "openssl3_nosni",
            "t13i301000_1d37bd780c83_8e6e362c5eac",
            "afff01903e7daf79afab4226ff5bf67f",
        ),
        (
            "openssl3_tls12",
            "t12d270800_a2460661a67a_36cef8aed422",
            "1c9a15ffefdbe3d51d703fde3c4086eb",
        ),
        (
            "python_ssl",
            "t12d3806h2_10ed599f3404_67a080e8974e",
            "a90d7be7e610500140ab790873da8a2e",
        ),
    ];

    #[test]
    fn fixture_fingerprints() {
        for (name, ja4, ja3_hash) in FIXTURE_FINGERPRINTS {
            let (_, h) = complete(name);
            assert_eq!(h.ja4, *ja4, "{name}");
            assert_eq!(h.ja3_hash, *ja3_hash, "{name}");
        }
    }

    #[test]
    fn fixture_fields() {
        let (_, h) = complete("curl_sni_h2");
        assert_eq!(h.sni.as_deref(), Some("example.test"));
        assert_eq!(h.alpn, ["h2", "http/1.1"]);
        assert!(
            h.ja4.starts_with("t12d") || h.ja4.starts_with("t13d"),
            "{}",
            h.ja4
        );

        let (_, h) = complete("curl_ip");
        assert_eq!(h.sni, None);
        assert!(!h.extensions.contains(&0));
        assert_eq!(&h.ja4[3..4], "i");

        let (_, h) = complete("curl_http11");
        assert_eq!(h.alpn, ["http/1.1"]);
        assert_eq!(&h.ja4[8..10], "h1");

        let (_, h) = complete("libressl_s_client");
        assert_eq!(h.sni.as_deref(), Some("libressl.test"));
        assert!(h.alpn.is_empty());
        assert_eq!(&h.ja4[8..10], "00");

        let (_, h) = complete("openssl3_alpn");
        assert_eq!(h.sni.as_deref(), Some("openssl.test"));
        assert_eq!(h.alpn, ["h2", "http/1.1"]);
        assert_eq!(h.versions, [0x0304, 0x0303]);
        assert_eq!(h.legacy_version, 0x0303);
        assert_eq!(h.session_id_len, 32);
        assert!(h.key_shares.contains(&0x001d));
        assert_eq!(h.psk_modes, [1]);
        assert!(h.sig_algs.contains(&0x0804));
        assert!(!h.grease);
        assert!(h.ja4.starts_with("t13d"), "{}", h.ja4);
        assert!(h.ja4[4..8].chars().all(|c| c.is_ascii_digit()));
        assert_eq!(
            h.ja4[..10],
            format!("t13d{:02}{:02}h2", h.ciphers.len(), h.extensions.len())
        );

        let (_, h) = complete("openssl3_nosni");
        assert_eq!(h.sni, None);
        assert!(h.alpn.is_empty());
        assert!(h.ja4.starts_with("t13i"), "{}", h.ja4);

        let (_, h) = complete("openssl3_tls12");
        assert_eq!(h.sni.as_deref(), Some("tls12.test"));
        assert!(h.versions.is_empty());
        assert!(!h.extensions.contains(&0x002b));
        assert!(h.ja4.starts_with("t12d"), "{}", h.ja4);
        assert!(h.ja3.starts_with("771,"));

        let (_, h) = complete("python_ssl");
        assert_eq!(h.sni.as_deref(), Some("python.test"));
        assert_eq!(h.alpn, ["h2", "http/1.1"]);
    }

    #[test]
    fn every_prefix_and_mutation_is_safe() {
        let mut rng = Rng::new(0x5eed);
        let mut inputs: Vec<Vec<u8>> = FIXTURES.iter().map(|n| fixture(n)).collect();
        inputs.push(spec_example().records(37));
        for bytes in &inputs {
            for cut in 0..=bytes.len() {
                let _ = hello_progress(&bytes[..cut]);
                let _ = parse_client_hello(&bytes[..cut]);
            }
            for _ in 0..500 {
                let mut m = bytes.clone();
                for _ in 0..1 + rng.below(4) {
                    let i = rng.below(m.len());
                    m[i] = rng.byte();
                }
                let _ = hello_progress(&m);
                let _ = parse_client_hello(&m);
            }
        }
    }

    #[test]
    fn random_buffers_are_safe() {
        let mut rng = Rng::new(42);
        for round in 0..4000 {
            let len = rng.below(600);
            let mut buf: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
            if round % 2 == 0 {
                // Get past the record header checks so the hello parser sees the noise.
                let body = u16::try_from(len).unwrap_or(0);
                let head = [0x16, 0x03, 0x01, (body >> 8) as u8, body as u8, 0x01, 0x00];
                buf.splice(0..0, head);
            }
            let _ = hello_progress(&buf);
            let _ = parse_client_hello(&buf);
        }
    }
}
