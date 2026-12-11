//! Keeping a client's full address out of anything that is written down.
//!
//! A record names the block of addresses a client was in, never the client's own address.
//! Everything here applies that one cut, so the block in `conn.net`, the captured first
//! packet and any address a proxy wrote into a header all agree.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Bytes of an IPv4 address a record keeps: a /24.
const V4_KEPT: usize = 3;
/// Bytes of an IPv6 address a record keeps: a /40. An end site is assigned between a /48 and
/// a /64, so a /40 always spans at least 256 of them, as a /24 spans 256 addresses.
const V6_KEPT: usize = 5;

/// The block of addresses a record names in place of `addr`: `203.0.113.0/24` or
/// `2001:db8:ab00::/40`. An IPv4 address carried inside an IPv6 one is treated as IPv4.
pub fn net_of(addr: IpAddr) -> String {
    match addr.to_canonical() {
        IpAddr::V4(v4) => {
            let mut octets = v4.octets();
            octets.iter_mut().skip(V4_KEPT).for_each(|b| *b = 0);
            format!("{}/{}", Ipv4Addr::from(octets), V4_KEPT * 8)
        }
        IpAddr::V6(v6) => {
            let mut octets = v6.octets();
            octets.iter_mut().skip(V6_KEPT).for_each(|b| *b = 0);
            format!("{}/{}", Ipv6Addr::from(octets), V6_KEPT * 8)
        }
    }
}

/// The first address of a block written by [`net_of`], for looking the block up again when
/// location data or crawler lists improve.
pub fn net_base(net: &str) -> Option<IpAddr> {
    net.split('/').next()?.trim().parse().ok()
}

/// Request headers in which a proxy writes the address of the client it forwarded for.
pub const FORWARDING_HEADERS: [&str; 17] = [
    "forwarded",
    "x-forwarded-for",
    "x-forwarded",
    "forwarded-for",
    "x-real-ip",
    "x-client-ip",
    "client-ip",
    "true-client-ip",
    "cf-connecting-ip",
    "cf-connecting-ipv6",
    "x-cluster-client-ip",
    "fastly-client-ip",
    "x-originating-ip",
    "x-remote-ip",
    "x-remote-addr",
    "x-envoy-external-address",
    "via",
];

fn is_address_char(c: char) -> bool {
    c.is_ascii_hexdigit() || c == '.' || c == ':'
}

/// `run` rewritten when it is an address, or an IPv4 address with a port.
fn shorten_run(run: &str) -> Option<String> {
    // Punctuation that ends a sentence or a `for=` pair is not part of the address.
    let core = run.trim_end_matches(['.', ':']);
    let tail = run.get(core.len()..).unwrap_or("");
    if let Ok(addr) = core.parse::<IpAddr>() {
        return Some(format!("{}{tail}", net_of(addr)));
    }
    let (host, port) = core.rsplit_once(':')?;
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let v4 = host.parse::<Ipv4Addr>().ok()?;
    Some(format!("{}:{port}{tail}", net_of(IpAddr::V4(v4))))
}

/// `text` with every address in it replaced by its block. Meant for the values of
/// [`FORWARDING_HEADERS`]; elsewhere a dotted version number can look like an address.
pub fn shorten_in_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    let mut rest = text;
    while !rest.is_empty() {
        let gap = rest.find(is_address_char).unwrap_or(rest.len());
        let (before, from_run) = rest.split_at(gap);
        out.push_str(before);
        let run_len = from_run
            .find(|c| !is_address_char(c))
            .unwrap_or(from_run.len());
        let (run, after) = from_run.split_at(run_len);
        match shorten_run(run) {
            Some(shortened) => out.push_str(&shortened),
            None => out.push_str(run),
        }
        rest = after;
    }
    out
}

/// Blanks the host part of the source address in a captured IP header given as hex, with
/// the same cut as [`net_of`]. The header checksum is left as captured, so it no longer
/// matches the header.
pub fn mask_packet_source_hex(hex: &mut String) {
    let (kept_until, field_end) = match hex.as_bytes().first() {
        Some(b'4') => (12 + V4_KEPT, 16),
        Some(b'6') => (8 + V6_KEPT, 24),
        _ => return,
    };
    if !hex.is_ascii() {
        return;
    }
    let from = kept_until * 2;
    let to = (field_end * 2).min(hex.len());
    if from < to {
        hex.replace_range(from..to, &"0".repeat(to - from));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(addr: &str) -> String {
        net_of(addr.parse().unwrap())
    }

    #[test]
    fn an_ipv4_address_keeps_its_first_three_parts() {
        assert_eq!(net("203.0.113.9"), "203.0.113.0/24");
        assert_eq!(net("203.0.113.255"), "203.0.113.0/24");
        assert_eq!(net("8.8.8.8"), "8.8.8.0/24");
    }

    #[test]
    fn an_ipv6_address_keeps_its_first_forty_bits() {
        assert_eq!(net("2001:db8:abcd:12:1:2:3:4"), "2001:db8:ab00::/40");
        assert_eq!(net("2a01:4ff:f0:dd23::1"), "2a01:4ff::/40");
        // Two households on one provider that hands each a /48 land in the same block.
        assert_eq!(net("2001:db8:ab01::1"), net("2001:db8:abfe::1"));
    }

    #[test]
    fn an_ipv4_address_inside_ipv6_is_cut_as_ipv4() {
        assert_eq!(net("::ffff:203.0.113.9"), "203.0.113.0/24");
    }

    #[test]
    fn a_block_gives_back_its_first_address() {
        assert_eq!(net_base("203.0.113.0/24"), "203.0.113.0".parse().ok());
        assert_eq!(
            net_base("2001:db8:ab00::/40"),
            "2001:db8:ab00::".parse().ok()
        );
        assert_eq!(net_base(""), None);
        assert_eq!(net_base("not an address"), None);
    }

    #[test]
    fn addresses_in_forwarding_headers_are_cut() {
        assert_eq!(
            shorten_in_text("203.0.113.9, 198.51.100.77"),
            "203.0.113.0/24, 198.51.100.0/24"
        );
        assert_eq!(
            shorten_in_text("for=192.0.2.43;proto=https;by=\"[2001:db8:cafe::17]:4711\""),
            "for=192.0.2.0/24;proto=https;by=\"[2001:db8:ca00::/40]:4711\""
        );
        assert_eq!(shorten_in_text("192.0.2.43:8080"), "192.0.2.0/24:8080");
        assert_eq!(shorten_in_text("2001:db8:cafe::17"), "2001:db8:ca00::/40");
        assert_eq!(
            shorten_in_text("seen at 192.0.2.43."),
            "seen at 192.0.2.0/24."
        );
    }

    #[test]
    fn text_without_addresses_is_unchanged() {
        for text in [
            "",
            "1.1 varnish, 1.1 squid.example.com",
            "unknown",
            "for=_hidden;proto=https",
            "café → naïve",
        ] {
            assert_eq!(shorten_in_text(text), text);
        }
    }

    #[test]
    fn the_source_address_in_a_captured_ipv4_header_is_cut() {
        // version/ihl, tos, length, id, flags, ttl, proto, checksum, src 203.0.113.9, dst 198.51.100.1
        let mut hex = "4500003c1c4640004006b1e6cb007109c6336401c350".to_string();
        mask_packet_source_hex(&mut hex);
        assert_eq!(hex, "4500003c1c4640004006b1e6cb007100c6336401c350");
    }

    #[test]
    fn the_source_address_in_a_captured_ipv6_header_is_cut() {
        let src = "20010db8abcd00120001000200030004";
        let dst = "2a0104ff00f0dd230000000000000001";
        let mut hex = format!("6000000000280640{src}{dst}c350");
        mask_packet_source_hex(&mut hex);
        let kept = "20010db8ab";
        let blanked = "0".repeat(src.len() - kept.len());
        assert_eq!(hex, format!("6000000000280640{kept}{blanked}{dst}c350"));
    }

    #[test]
    fn a_short_or_unknown_capture_is_left_or_cut_as_far_as_it_goes() {
        let mut empty = String::new();
        mask_packet_source_hex(&mut empty);
        assert_eq!(empty, "");

        let mut other = "f00dfeed".to_string();
        mask_packet_source_hex(&mut other);
        assert_eq!(other, "f00dfeed");

        // An IPv4 header cut off inside the source address.
        let mut cut = "4500003c1c4640004006b1e6cb0071".to_string();
        mask_packet_source_hex(&mut cut);
        assert_eq!(cut, "4500003c1c4640004006b1e6cb0071");
        let mut cut = "4500003c1c4640004006b1e6cb00719".to_string();
        mask_packet_source_hex(&mut cut);
        assert_eq!(cut, "4500003c1c4640004006b1e6cb00710");
    }
}
