//! `/trouble`: missing pages, probes, slow answers, abandoned downloads, server errors.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use rusqlite::{Connection, params};

use crate::db::{self, DbError, Range, n, rows, s, z};
use crate::fmt::{self, esc, int, url};
use crate::html::{self, Item, bars, card, empty};

const SCOPE: &str = "ts >= ?1 AND ts < ?2 AND (?3 IS NULL OR site = ?3)";

pub fn page(
    conn: &Connection,
    range: Range,
    site: Option<&str>,
    now: i64,
) -> Result<(String, String), DbError> {
    let w = range.window(now);
    let p = params![w.start, w.end, site];
    let mut h = String::new();

    let base = match site {
        Some(s) => format!("/trouble?site={}", url(s)),
        None => "/trouble".into(),
    };

    // Missing pages, real browsers first: a reader who lands on a missing page often leaves
    // before moving anything, so browsers no hand was seen on count here with people.
    let missing = rows(
        conn,
        &format!(
            "SELECT site, path, COUNT(*), SUM(agent_class IN ('human', 'browser')), MAX(ts) FROM requests WHERE {SCOPE} \
             AND status = 404 AND COALESCE(agent_class, '') != 'probe' GROUP BY site, path \
             HAVING SUM(agent_class IN ('human', 'browser')) > 0 ORDER BY 4 DESC, 3 DESC LIMIT 20"
        ),
        p,
        |r| {
            Ok((
                s(r, 0),
                s(r, 1).unwrap_or_default(),
                z(r, 2),
                z(r, 3),
                z(r, 4),
            ))
        },
    )?;
    let mut linked: BTreeMap<(String, String), Vec<(String, i64)>> = BTreeMap::new();
    for (si, pa, rf, c) in rows(
        conn,
        &format!(
            "SELECT site, path, referer, COUNT(*) FROM requests WHERE {SCOPE} AND status = 404 \
             AND referer IS NOT NULL AND COALESCE(agent_class, '') != 'probe' GROUP BY 1, 2, 3 ORDER BY 4 DESC LIMIT 500"
        ),
        p,
        |r| {
            Ok((
                s(r, 0).unwrap_or_default(),
                s(r, 1).unwrap_or_default(),
                s(r, 2).unwrap_or_default(),
                z(r, 3),
            ))
        },
    )? {
        let e = linked.entry((si, pa)).or_default();
        if e.len() < 4 {
            e.push((rf, c));
        }
    }
    let machine_only = db::one(
        conn,
        &format!(
            "SELECT COUNT(*) FROM (SELECT 1 FROM requests WHERE {SCOPE} AND status = 404 \
             AND COALESCE(agent_class, '') != 'probe' GROUP BY site, path HAVING SUM(agent_class IN ('human', 'browser')) = 0)"
        ),
        p,
        |r| Ok(z(r, 0)),
    )?
    .unwrap_or(0);
    let probes_total = db::one(
        conn,
        &format!("SELECT COUNT(*), COUNT(DISTINCT net) FROM requests WHERE {SCOPE} AND agent_class = 'probe'"),
        p,
        |r| Ok((z(r, 0), z(r, 1))),
    )?
    .unwrap_or((0, 0));
    let slow_count = db::one(
        conn,
        &format!("SELECT COUNT(*) FROM requests WHERE {SCOPE} AND ttfb_us >= 500000"),
        p,
        |r| Ok(z(r, 0)),
    )?
    .unwrap_or(0);
    let abandoned_count = db::one(
        conn,
        &format!("SELECT COUNT(*) FROM requests WHERE {SCOPE} AND resp_completed = 0"),
        p,
        |r| Ok(z(r, 0)),
    )?
    .unwrap_or(0);
    let errors = rows(
        conn,
        &format!(
            "SELECT site, path, status, COUNT(*), MAX(ts), MAX(id) FROM requests WHERE {SCOPE} AND status >= 500 \
             GROUP BY 1, 2, 3 ORDER BY 4 DESC LIMIT 15"
        ),
        p,
        |r| {
            Ok((
                s(r, 0),
                s(r, 1).unwrap_or_default(),
                z(r, 2),
                z(r, 3),
                z(r, 4),
                s(r, 5).unwrap_or_default(),
            ))
        },
    )?;
    let missing_people: i64 = missing.iter().map(|m| m.3).sum();

    h.push_str(&html::head(
        "Trouble",
        &format!(
            "What went wrong {}{}.",
            range.phrase(),
            site.map(|s| format!(" on {}", esc(s))).unwrap_or_default()
        ),
        Some((&base, range)),
    ));
    let r = range.key();
    h.push_str("<div class=\"tiles four\">");
    h.push_str(&html::tile(
        missing_people,
        "times a browser hit a missing page",
        "people",
        Some("#missing"),
        None,
    ));
    h.push_str(&html::tile(
        probes_total.0,
        "probe requests",
        "machine",
        Some("#probes"),
        Some(format!(
            "<div class=\"d\">from {} address blocks</div>",
            int(probes_total.1)
        )),
    ));
    h.push_str(&html::tile(
        slow_count,
        "answers slower than half a second",
        "machine",
        Some("#slow"),
        None,
    ));
    h.push_str(&html::tile(
        abandoned_count,
        "downloads left before the end",
        "machine",
        Some("#abandoned"),
        None,
    ));
    h.push_str("</div>");
    let _ = r;

    let mut m = String::new();
    if missing.is_empty() {
        m.push_str(&empty(&format!(
            "Nobody hit a missing page {}.",
            range.phrase()
        )));
    } else {
        m.push_str("<ul class=\"bl\">");
        let max = missing.iter().map(|x| x.2).max().unwrap_or(0);
        for (si, pa, c, people, last) in &missing {
            let refs = linked
                .get(&(si.clone().unwrap_or_default(), pa.clone()))
                .map(|v| {
                    v.iter()
                        .map(|(rf, c)| {
                            format!(
                                "<span class=\"mono\">{}</span> ({})",
                                esc(&fmt::clip(rf, 100)),
                                int(*c)
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("<br>")
                })
                .unwrap_or_default();
            let _ = write!(
                m,
                "<li><div class=\"r\"><a class=\"k\" title=\"{}\" href=\"/visits?range={}&amp;site={}&amp;path={}\">{}<span class=\"faint\"> · {}</span></a><span class=\"v\">{}</span></div>\
                 <div class=\"x\">{} by browsers · last {}{}</div>{}</li>",
                esc(pa),
                range.key(),
                url(si.as_deref().unwrap_or("")),
                url(pa),
                esc(pa),
                esc(si.as_deref().unwrap_or("")),
                int(*c),
                int(*people),
                fmt::ago_el(now, *last),
                if refs.is_empty() {
                    String::new()
                } else {
                    format!("<br>linked from {refs}")
                },
                crate::chart::bar(*c, max, if *people > 0 { "people" } else { "machine" })
            );
        }
        m.push_str("</ul>");
    }
    if machine_only > 0 {
        let _ = write!(
            m,
            "<p class=\"small muted\">Plus {} missing {} asked for only by machines.</p>",
            int(machine_only),
            if machine_only == 1 {
                "address"
            } else {
                "addresses"
            }
        );
    }
    h.push_str(&html::with_id("missing", &card(
            "Missing pages",
            "Pages that were asked for but don't exist, with the pages that linked to them. Probes are left out.",
            &m
        )
    ));

    let probe_paths: Vec<Item> = rows(
        conn,
        &format!(
            "SELECT path, COUNT(*), COUNT(DISTINCT net) FROM requests WHERE {SCOPE} AND agent_class = 'probe' \
             GROUP BY path ORDER BY 2 DESC LIMIT 15"
        ),
        p,
        |r| Ok((s(r, 0).unwrap_or_default(), z(r, 1), z(r, 2))),
    )?
    .into_iter()
    .map(|(pa, c, blocks)| {
        Item::new(format!("<span class=\"mono\">{}</span>", esc(&pa)), c)
            .title(&pa)
            .extra(format!("{} {}", int(blocks), if blocks == 1 { "address block" } else { "address blocks" }))
    })
    .collect();
    let probe_nets: Vec<Item> = rows(
        conn,
        &format!(
            "SELECT as_org, country, COUNT(*), COUNT(DISTINCT net) FROM requests WHERE {SCOPE} AND agent_class = 'probe' \
             GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 10"
        ),
        p,
        |r| Ok((s(r, 0), s(r, 1), z(r, 2), z(r, 3))),
    )?
    .into_iter()
    .map(|(org, c, n, blocks)| {
        Item::new(
            format!(
                "{} {}",
                c.as_deref().map(fmt::flag).unwrap_or_default(),
                esc(org.as_deref().unwrap_or("Unknown network"))
            ),
            n,
        )
        .extra(format!("{} {}", int(blocks), if blocks == 1 { "address block" } else { "address blocks" }))
    })
    .collect();
    let mut pr = String::from("<h3>What they tried</h3>");
    pr.push_str(&bars(
        &probe_paths,
        "machine",
        &format!("No probes {}.", range.phrase()),
    ));
    if !probe_nets.is_empty() {
        pr.push_str("<h3>Where they came from</h3>");
        pr.push_str(&bars(&probe_nets, "machine", ""));
    }

    let slow = rows(
        conn,
        &format!(
            "SELECT id, site, path, ttfb_us, total_us, agent_class, agent_name, ts, resp_bytes, crawler_verdict, \
             crawler_operator FROM requests WHERE {SCOPE} AND ttfb_us IS NOT NULL ORDER BY ttfb_us DESC LIMIT 15"
        ),
        p,
        |r| {
            Ok((
                (
                    s(r, 0).unwrap_or_default(),
                    s(r, 1),
                    s(r, 2).unwrap_or_default(),
                    z(r, 3),
                    n(r, 4),
                ),
                (s(r, 5), s(r, 6), s(r, 9), s(r, 10)),
                z(r, 7),
                n(r, 8),
            ))
        },
    )?;
    let page_count = db::one(
        conn,
        &format!(
            "SELECT COUNT(*) FROM requests WHERE {SCOPE} AND kind = 'page' AND ttfb_us IS NOT NULL"
        ),
        p,
        |r| Ok(z(r, 0)),
    )?
    .unwrap_or(0);
    let pct = |q: f64| -> Result<Option<i64>, DbError> {
        let off = ((page_count - 1).max(0) as f64 * q) as i64;
        db::one(
            conn,
            &format!(
                "SELECT ttfb_us FROM requests WHERE {SCOPE} AND kind = 'page' AND ttfb_us IS NOT NULL ORDER BY ttfb_us LIMIT 1 OFFSET ?4"
            ),
            params![w.start, w.end, site, off],
            |r| Ok(z(r, 0)),
        )
    };
    let mut sl = String::new();
    if page_count > 0 {
        let (p50, p95) = (pct(0.5)?.unwrap_or(0), pct(0.95)?.unwrap_or(0));
        let _ = write!(
            sl,
            "<p class=\"small\">Pages usually start arriving in <b>{}</b>; one in twenty takes <b>{}</b> or more.</p>",
            fmt::micros(p50),
            fmt::micros(p95)
        );
    }
    if slow.is_empty() {
        sl.push_str(&empty(&format!("Nothing was answered {}.", range.phrase())));
    } else {
        let max = slow.iter().map(|x| x.0.3).max().unwrap_or(0);
        sl.push_str("<ul class=\"bl\">");
        for ((id, si, pa, ttfb, total), (class, name, verdict, operator), ts, bytes) in &slow {
            let _ = write!(
                sl,
                "<li><div class=\"r\"><a class=\"k\" title=\"{}\" href=\"/records/{}\">{}<span class=\"faint\"> · {}</span></a><span class=\"v\">{}</span></div>\
                 <div class=\"x\">{} {}{}{}</div>{}</li>",
                esc(pa),
                url(id),
                esc(pa),
                esc(si.as_deref().unwrap_or("")),
                fmt::micros(*ttfb),
                html::agent_tag(
                    class.as_deref(),
                    name.as_deref(),
                    verdict.as_deref(),
                    operator.as_deref()
                ),
                fmt::ago_el(now, *ts),
                total
                    .map(|t| format!(" · finished in {}", fmt::micros(t)))
                    .unwrap_or_default(),
                bytes
                    .map(|b| format!(" · {}", fmt::bytes(b)))
                    .unwrap_or_default(),
                crate::chart::bar(*ttfb, max, "machine")
            );
        }
        sl.push_str("</ul>");
    }

    let abandoned = rows(
        conn,
        &format!(
            "SELECT site, path, COUNT(*), SUM(agent_class IN ('human', 'browser')), SUM(resp_bytes), MAX(content_type) FROM requests \
             WHERE {SCOPE} AND resp_completed = 0 GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 15"
        ),
        p,
        |r| {
            Ok((
                s(r, 0),
                s(r, 1).unwrap_or_default(),
                z(r, 2),
                z(r, 3),
                z(r, 4),
                s(r, 5),
            ))
        },
    )?;
    let items: Vec<Item> = abandoned
        .iter()
        .map(|(si, pa, c, people, bytes, ct)| {
            Item::new(
                format!(
                    "{}<span class=\"faint\"> · {}</span>",
                    esc(pa),
                    esc(si.as_deref().unwrap_or(""))
                ),
                *c,
            )
            .title(pa)
            .extra(format!(
                "{} by browsers · {} sent before they left{}",
                int(*people),
                fmt::bytes(*bytes),
                ct.as_deref()
                    .map(|c| format!(" · {}", esc(c)))
                    .unwrap_or_default()
            ))
        })
        .collect();

    h.push_str("<div class=\"cols\">");
    h.push_str(&html::with_id(
        "probes",
        &card(
            "Probes",
            "Scanners trying known weak spots. A static site has none of these, so they all fail.",
            &pr,
        ),
    ));
    h.push_str(&html::with_id(
        "slow",
        &card(
            "Slowest answers",
            "Time until the first byte of the answer left the server.",
            &sl,
        ),
    ));
    h.push_str("</div><div class=\"cols\">");
    h.push_str(&html::with_id("abandoned", &card(
            "Left before the end",
            "Answers the visitor stopped receiving part-way. Normal for video and audio; worth a look for pages.",
            &bars(&items, "machine", &format!("Everything sent {} was received in full.", range.phrase()))
        )
    ));
    let mut er = String::new();
    if errors.is_empty() {
        er.push_str(&empty(&format!("No server errors {}.", range.phrase())));
    } else {
        let items: Vec<Item> = errors
            .iter()
            .map(|(si, pa, st, c, last, id)| {
                Item::new(
                    format!(
                        "<span class=\"warn\">{st}</span> {}<span class=\"faint\"> · {}</span>",
                        esc(pa),
                        esc(si.as_deref().unwrap_or(""))
                    ),
                    *c,
                )
                .title(pa)
                .href(format!("/records/{}", url(id)))
                .extra(format!("last {}", fmt::ago_el(now, *last)))
            })
            .collect();
        er.push_str(&bars(&items, "bad", ""));
    }
    h.push_str(&card("Server errors", "Answers with a 5xx status.", &er));
    h.push_str("</div>");
    Ok(("Trouble".into(), h))
}
