//! `/records/{id}`: one whole record, readable on a phone.

use std::fmt::Write as _;

use rusqlite::{Connection, params};
use serde_json::Value;

use crate::db::{self, DbError, s};
use crate::fmt::{self, esc, int, url};
use crate::html::{self, card, kv};

/// Names for TLS numbers that appear in a ClientHello.
fn tls_name(key: &str, v: u64) -> Option<&'static str> {
    if (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff) {
        return Some("GREASE");
    }
    match key {
        "versions" | "record_version" | "legacy_version" => match v {
            0x0304 => Some("TLS 1.3"),
            0x0303 => Some("TLS 1.2"),
            0x0302 => Some("TLS 1.1"),
            0x0301 => Some("TLS 1.0"),
            _ => None,
        },
        "groups" | "key_shares" => match v {
            0x001d => Some("x25519"),
            0x0017 => Some("secp256r1"),
            0x0018 => Some("secp384r1"),
            0x0019 => Some("secp521r1"),
            0x11ec => Some("X25519MLKEM768"),
            0x6399 => Some("X25519Kyber768"),
            0x0100 => Some("ffdhe2048"),
            _ => None,
        },
        "ciphers" => match v {
            0x1301 => Some("AES_128_GCM_SHA256"),
            0x1302 => Some("AES_256_GCM_SHA384"),
            0x1303 => Some("CHACHA20_POLY1305_SHA256"),
            0xc02b => Some("ECDHE_ECDSA_AES_128_GCM"),
            0xc02f => Some("ECDHE_RSA_AES_128_GCM"),
            0xc02c => Some("ECDHE_ECDSA_AES_256_GCM"),
            0xc030 => Some("ECDHE_RSA_AES_256_GCM"),
            0xcca9 => Some("ECDHE_ECDSA_CHACHA20"),
            0xcca8 => Some("ECDHE_RSA_CHACHA20"),
            0x00ff => Some("renegotiation SCSV"),
            _ => None,
        },
        "extensions" => match v {
            0 => Some("server_name"),
            5 => Some("status_request"),
            10 => Some("supported_groups"),
            11 => Some("ec_point_formats"),
            13 => Some("signature_algorithms"),
            16 => Some("alpn"),
            18 => Some("signed_cert_timestamp"),
            21 => Some("padding"),
            23 => Some("extended_master_secret"),
            27 => Some("compress_certificate"),
            35 => Some("session_ticket"),
            41 => Some("pre_shared_key"),
            43 => Some("supported_versions"),
            45 => Some("psk_key_exchange_modes"),
            51 => Some("key_share"),
            17513 | 17613 => Some("application_settings"),
            0xfe0d => Some("encrypted_client_hello"),
            0xff01 => Some("renegotiation_info"),
            _ => None,
        },
        _ => None,
    }
}

const HEX_KEYS: [&str; 9] = [
    "versions",
    "ciphers",
    "extensions",
    "groups",
    "key_shares",
    "sig_algs",
    "cert_compression",
    "record_version",
    "legacy_version",
];

fn scalar(key: &str, v: &Value) -> String {
    match v {
        Value::Null => "<span class=\"faint\">none</span>".into(),
        Value::Bool(b) => if *b { "yes" } else { "no" }.into(),
        Value::Number(n) => {
            if let Some(u) = n.as_u64().filter(|_| HEX_KEYS.contains(&key)) {
                match tls_name(key, u) {
                    Some(name) => format!("<span class=\"mono\">0x{u:04x}</span> {name}"),
                    None => format!("<span class=\"mono\">0x{u:04x}</span>"),
                }
            } else if key.ends_with("_ts") || key == "ts" {
                n.as_i64()
                    .map(|t| {
                        format!(
                            "{} <span class=\"faint\">{}</span>",
                            fmt::time_el(t),
                            int(t)
                        )
                    })
                    .unwrap_or_else(|| n.to_string())
            } else if key.ends_with("_us") {
                n.as_i64()
                    .map(|t| {
                        format!(
                            "{} <span class=\"faint\">({} µs)</span>",
                            fmt::micros(t),
                            int(t)
                        )
                    })
                    .unwrap_or_else(|| n.to_string())
            } else if key.contains("bytes") {
                n.as_i64()
                    .map(|b| {
                        format!(
                            "{} <span class=\"faint\">({})</span>",
                            int(b),
                            fmt::bytes(b)
                        )
                    })
                    .unwrap_or_else(|| n.to_string())
            } else {
                n.as_i64().map(int).unwrap_or_else(|| n.to_string())
            }
        }
        Value::String(s) => {
            if s.len() > 40 && !s.contains(' ') {
                format!("<span class=\"mono\">{}</span>", esc(s))
            } else {
                esc(s)
            }
        }
        _ => String::new(),
    }
}

/// Renders any JSON value as nested lists. Arrays of `[name, value]` pairs (headers, HTTP/2
/// settings) become two-column tables; arrays of numbers become wrapped lists.
pub fn value(key: &str, v: &Value) -> String {
    match v {
        Value::Object(map) => {
            let mut h = String::from("<dl class=\"kv\">");
            for (k, v) in map {
                let _ = write!(h, "<div><dt>{}</dt><dd>{}</dd></div>", esc(k), value(k, v));
            }
            h.push_str("</dl>");
            h
        }
        Value::Array(items) if items.is_empty() => "<span class=\"faint\">none</span>".into(),
        Value::Array(items)
            if items
                .iter()
                .all(|i| matches!(i, Value::Array(p) if p.len() == 2)) =>
        {
            let mut h = String::from("<div class=\"scroll\"><table class=\"t\">");
            for i in items {
                let (a, b) = match i {
                    Value::Array(p) => (
                        p.first().unwrap_or(&Value::Null),
                        p.get(1).unwrap_or(&Value::Null),
                    ),
                    _ => continue,
                };
                let a = match a {
                    Value::String(s) => esc(s),
                    other => esc(&other.to_string()),
                };
                let _ = write!(
                    h,
                    "<tr><th>{a}</th><td class=\"mono\">{}</td></tr>",
                    match b {
                        Value::String(s) => esc(s),
                        other => esc(&other.to_string()),
                    }
                );
            }
            h.push_str("</table></div>");
            h
        }
        Value::Array(items) if items.iter().all(|i| !i.is_object() && !i.is_array()) => {
            let parts: Vec<String> = items.iter().map(|i| scalar(key, i)).collect();
            if HEX_KEYS.contains(&key) {
                format!("<div class=\"small\">{}</div>", parts.join("<br>"))
            } else {
                parts.join(", ")
            }
        }
        Value::Array(items) => {
            let mut h = String::new();
            for (n, i) in items.iter().enumerate() {
                let _ = write!(h, "<h3>{}</h3>{}", n + 1, value(key, i));
            }
            h
        }
        other => scalar(key, other),
    }
}

fn header<'a>(v: &'a Value, path: &[&str], name: &str) -> Option<&'a str> {
    let mut cur = v;
    for p in path {
        cur = cur.get(p)?;
    }
    cur.as_array()?.iter().find_map(|pair| {
        let k = pair.get(0)?.as_str()?;
        if k.eq_ignore_ascii_case(name) {
            pair.get(1)?.as_str()
        } else {
            None
        }
    })
}

pub fn page(conn: &Connection, id: &str, now: i64) -> Result<(String, String), DbError> {
    let found = db::one(
        conn,
        "SELECT raw, visit_id, conn_id, 'request' FROM requests WHERE id = ?1 \
         UNION ALL SELECT raw, NULL, NULL, 'connection' FROM connections WHERE id = ?1 LIMIT 1",
        params![id],
        |r| {
            Ok((
                s(r, 0).unwrap_or_default(),
                s(r, 1),
                s(r, 2),
                s(r, 3).unwrap_or_default(),
            ))
        },
    )?;
    let Some((raw, visit_id, conn_id, table)) = found else {
        return Err(DbError::NotFound(format!("No record with the id {id}.")));
    };
    let v: Value = serde_json::from_str(&raw).unwrap_or(Value::String(raw.clone()));
    let mut h = String::new();
    let ts = v.get("ts").and_then(Value::as_i64);
    let title = if table == "request" {
        let method = v
            .pointer("/req/method")
            .and_then(Value::as_str)
            .unwrap_or("");
        let path = v.pointer("/req/path").and_then(Value::as_str).unwrap_or("");
        format!("{method} {}", fmt::clip(path, 80))
    } else {
        "A connection without a request".to_string()
    };
    let mut sub = String::new();
    if let Some(t) = ts {
        let _ = write!(sub, "{} · {}", fmt::time_el(t), fmt::ago(now, t));
    }
    if let Some(node) = v.get("node").and_then(Value::as_str) {
        let _ = write!(sub, " · answered by {}", esc(node));
    }
    h.push_str(&html::head(&title, &sub, None));

    let mut links = Vec::new();
    if let Some(vid) = &visit_id {
        links.push(format!(
            "<a href=\"/visits/{}\">The whole visit →</a>",
            url(vid)
        ));
    }
    let mut siblings = String::new();
    if let Some(cid) = &conn_id {
        let others = db::rows(
            conn,
            "SELECT id, path, status FROM requests WHERE conn_id = ?1 AND id != ?2 ORDER BY ts LIMIT 50",
            params![cid, id],
            |r| {
                Ok((
                    s(r, 0).unwrap_or_default(),
                    s(r, 1).unwrap_or_default(),
                    s(r, 2),
                ))
            },
        )?;
        if !others.is_empty() {
            let _ = write!(
                siblings,
                "<details class=\"fold\"><summary><span>Other requests on the same connection <span class=\"muted\">{}</span></span></summary><ul class=\"bl\">",
                others.len()
            );
            for (oid, p, st) in others {
                let _ = write!(
                    siblings,
                    "<li><div class=\"r\"><a class=\"k\" href=\"/records/{}\">{}</a><span class=\"v\">{}</span></div></li>",
                    url(&oid),
                    esc(&p),
                    esc(st.as_deref().unwrap_or(""))
                );
            }
            siblings.push_str("</ul></details>");
        }
    }

    let get = |p: &str| v.pointer(p).filter(|x| !x.is_null());
    let text = |p: &str| {
        get(p).map(|x| match x {
            Value::String(s) => esc(s),
            other => esc(&other.to_string()),
        })
    };
    let summary = kv(&[
        ("Address block", get("/conn/net").and_then(Value::as_str).filter(|n| !n.is_empty()).map(|net| {
            format!(
                "<span class=\"mono\">{}</span>{}<div class=\"small faint\">The full address is not kept.</div>",
                esc(net),
                get("/conn/port").map(|p| format!("<span class=\"faint\"> port {p}</span>")).unwrap_or_default()
            )
        })),
        ("Same-day visitor mark", get("/visitor").and_then(Value::as_str).map(html::visitor_mark)),
        ("Crawler", get("/crawler/name").and_then(Value::as_str).map(|name| {
            format!(
                "{} {}",
                esc(name),
                html::crawler_mark(
                    get("/crawler/verdict").and_then(Value::as_str),
                    get("/crawler/operator").and_then(Value::as_str),
                )
            )
        })),
        ("Host", text("/req/authority")),
        ("Status", text("/resp/status")),
        ("Sent", get("/resp/body_bytes").and_then(Value::as_i64).map(fmt::bytes)),
        ("Finished sending", get("/resp/completed").and_then(Value::as_bool).map(|c| if c { "yes".into() } else { "<span class=\"warn\">no, the visitor left</span>".into() })),
        ("First byte after", get("/resp/ttfb_us").and_then(Value::as_i64).map(fmt::micros)),
        ("User agent", header(&v, &["req", "headers"], "user-agent").map(|u| format!("<span class=\"mono\">{}</span>", esc(u)))),
        ("Came from", header(&v, &["req", "headers"], "referer").map(|u| format!("<span class=\"mono\">{}</span>", esc(u)))),
        ("Secure connection", text("/tls/version")),
        ("JA4", get("/tls/hello/ja4").and_then(Value::as_str).map(|j| format!("<a class=\"mono\" href=\"/connections?ja4={}\">{}</a>", url(j), esc(j)))),
        ("Round trip", get("/tcp/rtt_us").and_then(Value::as_i64).map(fmt::micros)),
        ("Ended", get("/end/outcome").and_then(Value::as_str).map(|o| esc(crate::connections::outcome_label(o)))),
        ("Error", text("/end/error")),
    ]);
    let mut top = summary;
    if !links.is_empty() {
        let _ = write!(top, "<p class=\"more\">{}</p>", links.join(" · "));
    }
    top.push_str(&siblings);
    h.push_str(&card("In short", "", &top));

    let sections: [(&str, &str, &str); 11] = [
        (
            "req",
            "Request",
            "Everything the visitor asked, every header included.",
        ),
        ("resp", "Answer", "What the server sent back."),
        ("route", "Which site answered", ""),
        (
            "tls",
            "Secure connection and TLS hello",
            "What the client offered before anything was agreed.",
        ),
        ("h2", "HTTP/2 opening", ""),
        (
            "syn",
            "First TCP packet",
            "Read back from the kernel: the shape of the very first packet.",
        ),
        (
            "tcp",
            "Connection counters",
            "Kernel measurements when the record was written.",
        ),
        ("end", "How the connection ended", ""),
        ("conn", "Connection", ""),
        (
            "origin",
            "Where the address was",
            "Looked up from the full address while the connection was open.",
        ),
        (
            "crawler",
            "Crawler check",
            "Whether the address was in the list the crawler's operator publishes.",
        ),
    ];
    let mut body = String::new();
    for (key, title, explain) in sections {
        let Some(part) = v.get(key).filter(|x| !x.is_null()) else {
            continue;
        };
        let open = if matches!(key, "req" | "resp" | "end") {
            " open"
        } else {
            ""
        };
        let _ = write!(
            body,
            "<details class=\"fold\"{open}><summary><span>{title}</span></summary>{}{}</details>",
            if explain.is_empty() {
                String::new()
            } else {
                format!("<p class=\"small muted\">{explain}</p>")
            },
            value(key, part)
        );
    }
    let pretty = serde_json::to_string_pretty(&v).unwrap_or(raw);
    let _ = write!(
        body,
        "<details class=\"fold\"><summary><span>The record exactly as stored <span class=\"muted\">{}</span></span></summary><pre>{}</pre></details>",
        fmt::bytes(pretty.len() as i64),
        esc(&pretty)
    );
    h.push_str(&card("Everything recorded", "", &body));
    Ok((title, h))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_numbers_get_names() {
        assert_eq!(tls_name("versions", 0x0304), Some("TLS 1.3"));
        assert_eq!(tls_name("ciphers", 0x1a1a), Some("GREASE"));
        assert_eq!(tls_name("extensions", 0), Some("server_name"));
        assert_eq!(tls_name("groups", 0x9999), None);
    }

    #[test]
    fn values_render_escaped() {
        let v: Value = serde_json::json!({
            "headers": [["user-agent", "<script>x</script>"], ["x-<b>", "1"]],
            "ciphers": [4865, 2570],
            "ok": true
        });
        let h = value("", &v);
        assert!(!h.contains("<script>"));
        assert!(!h.contains("x-<b>"));
        assert!(h.contains("0x1301"));
        assert!(h.contains("GREASE"));
    }
}
