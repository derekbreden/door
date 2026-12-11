//! The client's first TCP packet, as Linux saves it with `TCP_SAVED_SYN`.

use door_record::Syn;

use crate::hex;
use crate::reader::Reader;

const PROTO_TCP: u8 = 6;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_ECE: u8 = 0x40;
const TCP_FLAG_CWR: u8 = 0x80;

/// Parses the saved IP header (IPv4 with any options, or IPv6 with any hop-by-hop, routing or
/// destination-options headers) and the TCP header with its options that follows it.
///
/// `None` when the bytes are not a TCP SYN or are cut short.
///
/// The packet's source is the client's address, so the copy kept in [`Syn::raw`] has the
/// host part of that address blanked, the same cut a record's `conn.net` uses.
pub fn parse_syn(headers: &[u8]) -> Option<Syn> {
    let version = headers.first()? >> 4;
    let (ttl, df, tcp) = match version {
        4 => ipv4(headers)?,
        6 => ipv6(headers)?,
        _ => return None,
    };

    let mut r = Reader::new(tcp);
    r.take(12)?; // ports, sequence and acknowledgement numbers
    let data_offset = usize::from(r.u8()? >> 4) * 4;
    let flags = r.u8()?;
    let window = r.u16()?;
    if data_offset < 20 || flags & TCP_FLAG_SYN == 0 {
        return None;
    }
    let options = tcp.get(20..data_offset)?;

    let mut raw = hex::encode(headers);
    door_record::address::mask_packet_source_hex(&mut raw);
    let mut syn = Syn {
        ip_version: version,
        ttl,
        df,
        ecn: flags & (TCP_FLAG_ECE | TCP_FLAG_CWR) == TCP_FLAG_ECE | TCP_FLAG_CWR,
        window,
        raw,
        ..Syn::default()
    };
    read_options(&mut syn, options);
    Some(syn)
}

fn ipv4(headers: &[u8]) -> Option<(u8, bool, &[u8])> {
    let mut r = Reader::new(headers);
    let header_len = usize::from(r.u8()? & 0x0f) * 4;
    r.take(5)?; // DSCP/ECN, total length, identification
    let flags = r.u8()?;
    r.u8()?; // rest of the fragment offset
    let ttl = r.u8()?;
    let protocol = r.u8()?;
    if header_len < 20 || protocol != PROTO_TCP {
        return None;
    }
    Some((ttl, flags & 0x40 != 0, headers.get(header_len..)?))
}

fn ipv6(headers: &[u8]) -> Option<(u8, bool, &[u8])> {
    let mut r = Reader::new(headers);
    r.take(6)?; // version, traffic class, flow label, payload length
    let mut next = r.u8()?;
    let hop_limit = r.u8()?;
    r.take(32)?; // addresses
    // Skip extension headers that a SYN may plausibly carry. A fragmented SYN is not parsed.
    for _ in 0..8 {
        match next {
            PROTO_TCP => return Some((hop_limit, false, r.rest())),
            0 | 43 | 60 => {
                next = r.u8()?;
                let len = usize::from(r.u8()?) * 8 + 6;
                r.take(len)?;
            }
            _ => return None,
        }
    }
    None
}

fn read_options(syn: &mut Syn, options: &[u8]) {
    let mut names: Vec<String> = Vec::new();
    let mut r = Reader::new(options);
    while let Some(kind) = r.u8() {
        match kind {
            0 => {
                names.push("eol".into());
                break;
            }
            1 => {
                names.push("nop".into());
                continue;
            }
            _ => {}
        }
        // A length that is missing, too small or past the header ends option parsing; the kinds
        // seen so far are still worth keeping.
        let Some(len) = r.u8() else {
            names.push(format!("k{kind}"));
            break;
        };
        let Some(body) = usize::from(len).checked_sub(2).and_then(|n| r.take(n)) else {
            names.push(format!("k{kind}"));
            break;
        };
        let mut body = Reader::new(body);
        let name = match kind {
            2 => {
                syn.mss = body.u16();
                "mss".into()
            }
            3 => {
                syn.wscale = body.u8();
                "ws".into()
            }
            4 => {
                syn.sack = true;
                "sok".into()
            }
            5 => "sack".into(),
            8 => {
                syn.timestamps = true;
                "ts".into()
            }
            other => format!("k{other}"),
        };
        names.push(name);
    }
    syn.options = names.join(",");
}

/// A conservative operating-system family guess from the SYN, or `None` when the packet does
/// not match one of the well-known default stacks below. Middleboxes that rewrite MSS or strip
/// options, and tuned or proxied clients, fall through to `None` rather than a wrong answer.
///
/// The initial TTL is the received TTL rounded up to 64, 128 or 255.
///
/// - Linux (and Android, which runs the same TCP stack with the same defaults, so the two
///   cannot be told apart here): initial TTL 64, options exactly `mss,sok,ts,nop,ws`, and a
///   window that is a whole number of MSS-sized segments (Linux sizes its initial receive
///   window in segments, e.g. 64240 = 44 × 1460).
/// - Windows (Vista and later): initial TTL 128, options exactly `mss,nop,ws,nop,nop,sok` (no
///   timestamps by default), window scale 8, and a window of 64240, 65535, 8192 or a whole
///   number of segments.
/// - macOS and iOS (shared XNU stack): initial TTL 64, options exactly
///   `mss,nop,ws,nop,nop,ts,sok,eol`, and a window of 65535.
pub fn guess_os(syn: &Syn) -> Option<&'static str> {
    let initial_ttl: u16 = match syn.ttl {
        0..=64 => 64,
        65..=128 => 128,
        _ => 255,
    };
    let whole_segments = syn
        .mss
        .filter(|&mss| mss > 0)
        .is_some_and(|mss| syn.window.is_multiple_of(mss));
    match (initial_ttl, syn.options.as_str()) {
        (64, "mss,sok,ts,nop,ws") if whole_segments && syn.window > 0 => Some("Linux or Android"),
        (128, "mss,nop,ws,nop,nop,sok")
            if syn.wscale == Some(8)
                && (matches!(syn.window, 8192 | 64240 | 65535) || whole_segments) =>
        {
            Some("Windows")
        }
        (64, "mss,nop,ws,nop,nop,ts,sok,eol") if syn.window == 65535 => Some("macOS or iOS"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fuzz::Rng;

    fn tcp(window: u16, flags: u8, options: &[u8]) -> Vec<u8> {
        assert_eq!(options.len() % 4, 0);
        let mut t = vec![0xc3, 0x50, 0x01, 0xbb, 1, 2, 3, 4, 0, 0, 0, 0];
        t.push(u8::try_from((20 + options.len()) / 4).unwrap() << 4);
        t.push(flags);
        t.extend_from_slice(&window.to_be_bytes());
        t.extend_from_slice(&[0, 0, 0, 0]);
        t.extend_from_slice(options);
        t
    }

    fn ipv4(ttl: u8, df: bool, ip_options: &[u8], tcp: &[u8]) -> Vec<u8> {
        let ihl = u8::try_from((20 + ip_options.len()) / 4).unwrap();
        let mut h = vec![
            0x40 | ihl,
            0,
            0,
            0,
            0x12,
            0x34,
            if df { 0x40 } else { 0 },
            0,
            ttl,
            6,
        ];
        h.extend_from_slice(&[0, 0, 203, 0, 113, 9, 198, 51, 100, 1]);
        h.extend_from_slice(ip_options);
        h.extend_from_slice(tcp);
        h
    }

    fn ipv6(hop_limit: u8, extension: Option<&[u8]>, tcp: &[u8]) -> Vec<u8> {
        let next = if extension.is_some() { 0 } else { 6 };
        let mut h = vec![0x60, 0, 0, 0, 0, 40, next, hop_limit];
        h.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        h.extend_from_slice(&[0; 12]);
        h.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        h.extend_from_slice(&[0; 11]);
        h.push(1);
        if let Some(ext) = extension {
            h.extend_from_slice(ext);
        }
        h.extend_from_slice(tcp);
        h
    }

    // mss 1460, sackOK, timestamps, nop, wscale 7
    const LINUX: &[u8] = &[
        2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7,
    ];
    // mss 1460, nop, wscale 8, nop, nop, sackOK
    const WINDOWS: &[u8] = &[2, 4, 0x05, 0xb4, 1, 3, 3, 8, 1, 1, 4, 2];
    // mss 1460, nop, wscale 6, nop, nop, timestamps, sackOK, eol, eol
    const MACOS: &[u8] = &[
        2, 4, 0x05, 0xb4, 1, 3, 3, 6, 1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 4, 2, 0, 0,
    ];

    #[test]
    fn linux_ipv4() {
        let raw = ipv4(57, true, &[], &tcp(64240, 0x02, LINUX));
        let syn = parse_syn(&raw).unwrap();
        assert_eq!(syn.ip_version, 4);
        assert_eq!(syn.ttl, 57);
        assert!(syn.df);
        assert!(!syn.ecn);
        assert_eq!(syn.window, 64240);
        assert_eq!(syn.mss, Some(1460));
        assert_eq!(syn.wscale, Some(7));
        assert!(syn.sack);
        assert!(syn.timestamps);
        assert_eq!(syn.options, "mss,sok,ts,nop,ws");
        assert_eq!(guess_os(&syn), Some("Linux or Android"));
    }

    #[test]
    fn the_kept_packet_does_not_hold_the_clients_address() {
        let mut v4 = ipv4(57, true, &[], &tcp(64240, 0x02, LINUX));
        v4[12..16].copy_from_slice(&[203, 0, 113, 9]);
        let kept = parse_syn(&v4).unwrap().raw;
        assert!(!kept.contains("cb007109"));
        assert!(kept.contains("cb007100"));
        // Everything but the last part of the source address is as it arrived.
        let mut expected = v4.clone();
        expected[15] = 0;
        assert_eq!(kept, hex::encode(&expected));

        let mut v6 = ipv6(64, None, &tcp(65535, 0x02, MACOS));
        let source = [
            0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, 0, 0x12, 0, 1, 0, 2, 0, 3, 0, 4,
        ];
        v6[8..24].copy_from_slice(&source);
        let kept = parse_syn(&v6).unwrap().raw;
        let mut expected = v6.clone();
        expected[13..24].fill(0);
        assert_eq!(kept, hex::encode(&expected));
        assert!(!kept.contains("abcd0012"));
    }

    #[test]
    fn linux_ipv4_with_ip_options_and_ecn() {
        // A record-route option padded with an end-of-options byte.
        let ip_options = [7, 7, 4, 0, 0, 0, 0, 0];
        let raw = ipv4(64, true, &ip_options, &tcp(65483, 0xc2, LINUX));
        let syn = parse_syn(&raw).unwrap();
        assert!(syn.ecn);
        assert_eq!(syn.options, "mss,sok,ts,nop,ws");
        // 65483 is not a whole number of 1460-byte segments.
        assert_eq!(guess_os(&syn), None);
    }

    #[test]
    fn windows_ipv4() {
        let syn = parse_syn(&ipv4(113, true, &[], &tcp(64240, 0x02, WINDOWS))).unwrap();
        assert_eq!(syn.options, "mss,nop,ws,nop,nop,sok");
        assert_eq!(syn.wscale, Some(8));
        assert!(!syn.timestamps);
        assert_eq!(guess_os(&syn), Some("Windows"));
    }

    #[test]
    fn macos_ipv6() {
        let syn = parse_syn(&ipv6(52, None, &tcp(65535, 0x02, MACOS))).unwrap();
        assert_eq!(syn.ip_version, 6);
        assert_eq!(syn.ttl, 52);
        assert!(!syn.df);
        assert_eq!(syn.options, "mss,nop,ws,nop,nop,ts,sok,eol");
        assert_eq!(syn.wscale, Some(6));
        assert_eq!(guess_os(&syn), Some("macOS or iOS"));
    }

    #[test]
    fn ipv6_with_hop_by_hop_header() {
        let hop_by_hop = [6, 0, 1, 4, 0, 0, 0, 0];
        let syn = parse_syn(&ipv6(60, Some(&hop_by_hop), &tcp(64800, 0x02, LINUX))).unwrap();
        assert_eq!(syn.ttl, 60);
        assert_eq!(syn.mss, Some(1460));
        assert_eq!(syn.options, "mss,sok,ts,nop,ws");
    }

    #[test]
    fn unknown_and_sack_options_are_named() {
        // mss, sack block (kind 5), kind 30 (MPTCP) of length 4, eol
        let opts = [
            2, 4, 0x05, 0xb4, 5, 10, 0, 0, 0, 1, 0, 0, 0, 2, 30, 4, 0, 0, 0, 0,
        ];
        let syn = parse_syn(&ipv4(64, false, &[], &tcp(1024, 0x02, &opts))).unwrap();
        assert_eq!(syn.options, "mss,sack,k30,eol");
        assert!(!syn.sack);
        assert_eq!(guess_os(&syn), None);
    }

    #[test]
    fn rejects_what_is_not_a_tcp_syn() {
        assert_eq!(parse_syn(&[]), None);
        assert_eq!(parse_syn(&ipv4(64, true, &[], &tcp(1, 0x10, &[]))), None);
        let mut udp = ipv4(64, true, &[], &tcp(1, 0x02, &[]));
        udp[9] = 17;
        assert_eq!(parse_syn(&udp), None);
        assert_eq!(parse_syn(&[0x50; 60]), None);
    }

    #[test]
    fn truncations_and_noise_are_safe() {
        let samples = [
            ipv4(57, true, &[], &tcp(64240, 0x02, LINUX)),
            ipv6(
                52,
                Some(&[6, 0, 1, 4, 0, 0, 0, 0]),
                &tcp(65535, 0x02, MACOS),
            ),
        ];
        for raw in &samples {
            for cut in 0..raw.len() {
                assert_eq!(parse_syn(&raw[..cut]), None, "cut {cut}");
            }
        }
        let mut rng = Rng::new(7);
        for _ in 0..3000 {
            let mut raw = samples[rng.below(2)].clone();
            for _ in 0..1 + rng.below(4) {
                let i = rng.below(raw.len());
                raw[i] = rng.byte();
            }
            if let Some(syn) = parse_syn(&raw) {
                let _ = guess_os(&syn);
            }
            let noise: Vec<u8> = (0..rng.below(120)).map(|_| rng.byte()).collect();
            let _ = parse_syn(&noise);
        }
    }
}
