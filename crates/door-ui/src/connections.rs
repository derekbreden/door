//! `/connections`: the wire-level view.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use rusqlite::{Connection, params};

use crate::chart;
use crate::db::{self, DbError, Range, rows, s, z};
use crate::fmt::{self, esc, int, url};
use crate::html::{self, Item, bars, card, empty};
use crate::visits::os_family;

/// (fingerprint, connections, who presented it with counts, the most common visitor kind).
type Fingerprint = (String, i64, Vec<(String, i64)>, Option<String>);
/// (connections, by software name, by visitor kind).
type Tally = (i64, BTreeMap<String, i64>, BTreeMap<String, i64>);

const CONN: &str = "COUNT(DISTINCT COALESCE(conn_id, id))";

/// Plain words for how a connection without a request ended.
pub fn outcome_label(o: &str) -> &str {
    match o {
        "no_data" => "Connected and sent nothing",
        "not_tls" => "Spoke something other than TLS",
        "hello_timeout" => "Too slow to say hello",
        "handshake_failed" => "Secure handshake failed",
        "handshake_timeout" => "Secure handshake too slow",
        "closed_before_request" => "Left before asking for anything",
        "http_error" => "Sent a request that made no sense",
        other => other,
    }
}

fn spread(values: &mut [i64]) -> (i64, i64) {
    values.sort_unstable();
    let pick = |q: f64| -> i64 {
        if values.is_empty() {
            return 0;
        }
        let i = ((values.len() - 1) as f64 * q).round() as usize;
        values.get(i).copied().unwrap_or(0)
    };
    (pick(0.5), pick(0.9))
}

pub fn page(
    conn: &Connection,
    range: Range,
    ja4: Option<&str>,
    now: i64,
) -> Result<(String, String), DbError> {
    let w = range.window(now);
    let p = params![w.start, w.end];
    let scope = "ts >= ?1 AND ts < ?2";
    let mut h = String::new();

    let total_conns = db::one(
        conn,
        &format!("SELECT {CONN} FROM requests WHERE {scope}"),
        p,
        |r| Ok(z(r, 0)),
    )?
    .unwrap_or(0);
    let silent = db::one(
        conn,
        "SELECT COUNT(*) FROM connections WHERE ts >= ?1 AND ts < ?2",
        p,
        |r| Ok(z(r, 0)),
    )?
    .unwrap_or(0);
    h.push_str(&html::head(
        "Connections",
        &format!(
            "{} connections asked for something {}, and {} connected without asking for anything.",
            int(total_conns),
            range.phrase(),
            int(silent)
        ),
        Some(("/connections", range)),
    ));

    // TLS and HTTP versions, counted in connections.
    let tls = rows(
        conn,
        &format!(
            "SELECT COALESCE(tls_version, CASE WHEN scheme = 'http' THEN 'none' END), {CONN} FROM requests \
             WHERE {scope} GROUP BY 1 ORDER BY 2 DESC"
        ),
        p,
        |r| Ok((s(r, 0), z(r, 1))),
    )?;
    let http = rows(
        conn,
        &format!(
            "SELECT http_version, {CONN} FROM requests WHERE {scope} GROUP BY 1 ORDER BY 2 DESC"
        ),
        p,
        |r| Ok((s(r, 0), z(r, 1))),
    )?;
    let shade = ["people", "c2", "c3", "machine", "machine", "machine"];
    let named = |v: &[(Option<String>, i64)], none: &str| -> Vec<(String, i64)> {
        v.iter()
            .map(|(k, c)| {
                (
                    match k.as_deref() {
                        Some("none") => "Not encrypted (plain http)".to_string(),
                        Some(k) => k.to_string(),
                        None => none.to_string(),
                    },
                    *c,
                )
            })
            .collect()
    };
    let tls_named = named(&tls, "Not recorded");
    let http_named = named(&http, "Not recorded");
    let parts = |v: &[(String, i64)]| -> String {
        let p: Vec<(&str, &str, i64)> = v
            .iter()
            .enumerate()
            .map(|(i, (k, c))| (shade.get(i).copied().unwrap_or("machine"), k.as_str(), *c))
            .collect();
        chart::shares(&p)
    };
    let mut versions = String::new();
    if total_conns == 0 {
        versions.push_str(&empty(&format!("No connections {}.", range.phrase())));
    } else {
        versions.push_str("<h3>Encryption</h3>");
        versions.push_str(&parts(&tls_named));
        versions.push_str("<h3>HTTP</h3>");
        versions.push_str(&parts(&http_named));
    }
    h.push_str("<div class=\"cols\">");
    h.push_str(&card("Versions", "Counted in connections.", &versions));

    // Guessed versus claimed operating system.
    let os = rows(
        conn,
        &format!(
            "SELECT os, os_guess, {CONN}, SUM(agent_class IN ('human', 'browser')) > 0 FROM requests \
             WHERE {scope} AND os_guess IS NOT NULL GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 30"
        ),
        p,
        |r| Ok((s(r, 0), s(r, 1), z(r, 2), z(r, 3) == 1)),
    )?;
    let mut t = String::new();
    if os.is_empty() {
        t.push_str(&empty(
            "No first-packet readings in this time. They come from Linux servers only.",
        ));
    } else {
        let mismatches: i64 = os
            .iter()
            .filter(|(c, g, _, _)| {
                matches!((c.as_deref().and_then(os_family), g.as_deref().and_then(os_family)), (Some(a), Some(b)) if a != b)
            })
            .map(|x| x.2)
            .sum();
        let _ = write!(
            t,
            "<p class=\"small\">{} of {} connections came from software whose first packet looks like a different system than the one it claims{}.</p>",
            int(mismatches),
            int(os.iter().map(|x| x.2).sum()),
            if mismatches > 0 {
                " — often a scraper pretending to be a browser, sometimes a VPN or proxy"
            } else {
                ""
            }
        );
        t.push_str("<div class=\"scroll\"><table class=\"t\"><tr><th>Claims</th><th>First packet looks like</th><th class=\"n\">Connections</th></tr>");
        for (claimed, guessed, c, _) in &os {
            let mismatch = matches!(
                (claimed.as_deref().and_then(os_family), guessed.as_deref().and_then(os_family)),
                (Some(a), Some(b)) if a != b
            );
            let _ = write!(
                t,
                "<tr{}><td>{}</td><td>{}{}</td><td class=\"n\">{}</td></tr>",
                if mismatch { " class=\"hi\"" } else { "" },
                claimed
                    .as_deref()
                    .map(esc)
                    .unwrap_or_else(|| "<span class=\"muted\">nothing</span>".into()),
                esc(guessed.as_deref().unwrap_or("")),
                if mismatch {
                    " <span class=\"warn\">≠</span>"
                } else {
                    ""
                },
                int(*c)
            );
        }
        t.push_str("</table></div>");
    }
    h.push_str(&card(
        "Claimed system versus first packet",
        "The browser says which system it runs on; the shape of its first TCP packet says what really sent it.",
        &t,
    ));
    h.push_str("</div>");

    // JA4 fingerprints with the software presenting them.
    let fp = |col: &str, filter: Option<&str>| -> Result<Vec<Fingerprint>, DbError> {
        let mut by: BTreeMap<String, Tally> = BTreeMap::new();
        for (k, who, class, c) in rows(
            conn,
            &format!(
                "SELECT {col}, CASE WHEN agent_class IN ('human', 'browser') THEN COALESCE(browser, 'unknown browser') \
                 ELSE COALESCE(agent_name, browser, agent_class, 'unknown') END, agent_class, {CONN} FROM requests \
                 WHERE {scope} AND {col} IS NOT NULL AND (?3 IS NULL OR {col} = ?3) GROUP BY 1, 2, 3"
            ),
            params![w.start, w.end, filter],
            |r| {
                Ok((
                    s(r, 0).unwrap_or_default(),
                    s(r, 1).unwrap_or_default(),
                    s(r, 2),
                    z(r, 3),
                ))
            },
        )? {
            let e = by.entry(k).or_default();
            e.0 += c;
            *e.1.entry(who).or_default() += c;
            *e.2.entry(class.unwrap_or_default()).or_default() += c;
        }
        let mut v: Vec<_> = by
            .into_iter()
            .map(|(k, (total, who, classes))| {
                let mut who: Vec<(String, i64)> = who.into_iter().collect();
                who.sort_by_key(|x| std::cmp::Reverse(x.1));
                let main = classes
                    .into_iter()
                    .max_by_key(|x| x.1)
                    .map(|x| x.0)
                    .filter(|c| !c.is_empty());
                (k, total, who, main)
            })
            .collect();
        v.sort_by_key(|x| std::cmp::Reverse(x.1));
        v.truncate(15);
        Ok(v)
    };
    let render_fp = |list: &[Fingerprint], link: bool| -> String {
        let items: Vec<Item> = list
            .iter()
            .map(|(k, total, who, class)| {
                let names: Vec<String> = who
                    .iter()
                    .take(5)
                    .map(|(n, c)| format!("{} <span class=\"faint\">{}</span>", esc(n), int(*c)))
                    .collect();
                let more = if who.len() > 5 {
                    format!(" and {} more", who.len() - 5)
                } else {
                    String::new()
                };
                let mut it = Item::new(format!("<span class=\"mono\">{}</span>", esc(k)), *total)
                    .title(k)
                    .extra(format!(
                        "{}{}{more}",
                        if matches!(class.as_deref(), Some("human" | "browser")) {
                            "<span class=\"tag\"><i class=\"b-people\"></i>Mostly real browsers</span> "
                        } else {
                            ""
                        },
                        names.join(", ")
                    ));
                if link {
                    it = it.href(format!(
                        "/connections?range={}&amp;ja4={}",
                        range.key(),
                        url(k)
                    ));
                }
                it
            })
            .collect();
        bars(
            &items,
            "people",
            &format!("No fingerprints {}.", range.phrase()),
        )
    };
    let ja4s = fp("ja4", ja4)?;
    let mut sub = String::from(
        "JA4 summarises the TLS hello: the same software produces the same fingerprint, whatever it calls itself. Counted in connections.",
    );
    if let Some(j) = ja4 {
        let _ = write!(
            sub,
            " Showing <span class=\"mono\">{}</span> only — <a href=\"/connections?range={}\">show all</a>.",
            esc(j),
            range.key()
        );
    }
    h.push_str("<div class=\"cols\">");
    h.push_str(&card(
        "TLS fingerprints",
        &sub,
        &render_fp(&ja4s, ja4.is_none()),
    ));
    let h2 = fp("h2_fingerprint", None)?;
    h.push_str(&card(
        "HTTP/2 fingerprints",
        "The settings a client sends when it opens HTTP/2. Browsers differ; scripts give themselves away.",
        &render_fp(&h2, false),
    ));
    h.push_str("</div>");

    // Round-trip time by country.
    let mut by_country: BTreeMap<String, Vec<i64>> = BTreeMap::new();
    for (c, rtt) in rows(
        conn,
        "SELECT country, rtt_us FROM requests WHERE ts >= ?1 AND ts < ?2 AND rtt_us IS NOT NULL \
         AND rtt_us > 0 AND COALESCE(conn_seq, 1) = 1 LIMIT 200000",
        p,
        |r| Ok((s(r, 0).unwrap_or_default(), z(r, 1))),
    )? {
        by_country.entry(c).or_default().push(rtt);
    }
    let mut rtts: Vec<(String, usize, i64, i64)> = by_country
        .into_iter()
        .map(|(c, mut v)| {
            let n = v.len();
            let (m, p90) = spread(&mut v);
            (c, n, m, p90)
        })
        .collect();
    rtts.sort_by_key(|x| std::cmp::Reverse(x.1));
    rtts.truncate(15);
    let max_rtt = rtts.iter().map(|x| x.2).max().unwrap_or(0);
    let mut rt = String::new();
    if rtts.is_empty() {
        rt.push_str(&empty("No round-trip times recorded in this time."));
    } else {
        rt.push_str("<ul class=\"bl\">");
        for (c, n, m, p90) in &rtts {
            let label = if c.is_empty() {
                "<span class=\"muted\">Unknown place</span>".to_string()
            } else {
                format!("{} {}", fmt::flag(c), esc(&fmt::country(c)))
            };
            let _ = write!(
                rt,
                "<li><div class=\"r\"><span class=\"k\">{label}</span><span class=\"v\">{}</span></div><div class=\"x\">typical; slowest tenth {} · {} connections</div>{}</li>",
                fmt::micros(*m),
                fmt::micros(*p90),
                int(*n as i64),
                chart::bar(*m, max_rtt, "c2")
            );
        }
        rt.push_str("</ul>");
    }

    // Connections that never asked for anything.
    let outcomes = rows(
        conn,
        "SELECT outcome, COUNT(*), COUNT(DISTINCT net) FROM connections WHERE ts >= ?1 AND ts < ?2 GROUP BY 1 ORDER BY 2 DESC",
        p,
        |r| Ok((s(r, 0), z(r, 1), z(r, 2))),
    )?;
    let nets = rows(
        conn,
        "SELECT as_org, country, COUNT(*) FROM connections WHERE ts >= ?1 AND ts < ?2 GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 8",
        p,
        |r| Ok((s(r, 0), s(r, 1), z(r, 2))),
    )?;
    let recent = rows(
        conn,
        "SELECT id, ts, net, country, as_org, outcome, sni, bytes_in FROM connections WHERE ts >= ?1 AND ts < ?2 ORDER BY ts DESC LIMIT 15",
        p,
        |r| {
            Ok((
                s(r, 0).unwrap_or_default(),
                z(r, 1),
                s(r, 2),
                s(r, 3),
                s(r, 4),
                s(r, 5),
                s(r, 6),
                z(r, 7),
            ))
        },
    )?;
    let mut sc = String::new();
    if outcomes.is_empty() {
        sc.push_str(&empty(&format!(
            "Every connection asked for something {}.",
            range.phrase()
        )));
    } else {
        let items: Vec<Item> = outcomes
            .iter()
            .map(|(o, c, blocks)| {
                Item::new(esc(outcome_label(o.as_deref().unwrap_or("unknown"))), *c).extra(format!(
                    "{} {}",
                    int(*blocks),
                    if *blocks == 1 {
                        "address block"
                    } else {
                        "address blocks"
                    }
                ))
            })
            .collect();
        sc.push_str(&bars(&items, "machine", ""));
        sc.push_str("<h3>Networks they came from</h3>");
        let items: Vec<Item> = nets
            .iter()
            .map(|(org, c, n)| {
                let label = format!(
                    "{} {}",
                    c.as_deref().map(fmt::flag).unwrap_or_default(),
                    esc(org.as_deref().unwrap_or("Unknown network"))
                );
                Item::new(label, *n)
            })
            .collect();
        sc.push_str(&bars(&items, "machine", ""));
        sc.push_str("<details class=\"fold\"><summary><span>Latest ones</span></summary><ul class=\"feed\">");
        for (id, ts, block, c, org, o, sni, bytes) in &recent {
            let _ = write!(
                sc,
                "<li><div class=\"when\">{}</div><div class=\"what\"><div class=\"p\"><a href=\"/records/{}\">{}</a></div><div class=\"who\">{} {} · <span class=\"mono\">{}</span>{}</div></div></li>",
                fmt::ago_el(now, *ts),
                url(id),
                esc(outcome_label(o.as_deref().unwrap_or("unknown"))),
                c.as_deref().map(fmt::flag).unwrap_or_default(),
                esc(org.as_deref().unwrap_or("unknown network")),
                esc(block.as_deref().unwrap_or("?")),
                {
                    let mut extra = String::new();
                    if let Some(s) = sni {
                        let _ = write!(extra, " · asked for {}", esc(s));
                    }
                    if *bytes > 0 {
                        let _ = write!(extra, " · sent {}", fmt::bytes(*bytes));
                    }
                    extra
                }
            );
        }
        sc.push_str("</ul></details>");
    }
    h.push_str("<div class=\"cols\">");
    h.push_str(&card(
        "Round trip by country",
        "How long a packet takes to get there and back.",
        &rt,
    ));
    h.push_str(&card(
        "Connections that never asked for anything",
        "Port scanners, broken clients and handshakes that went nowhere.",
        &sc,
    ));
    h.push_str("</div>");
    Ok(("Connections".into(), h))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spread_picks_median_and_tail() {
        let mut v = vec![5, 1, 3, 2, 4, 6, 7, 8, 9, 10];
        assert_eq!(spread(&mut v), (6, 9));
        assert_eq!(spread(&mut []), (0, 0));
    }
}
