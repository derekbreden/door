//! `/machines`: every non-human visitor by kind and name, and what each read.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use rusqlite::{Connection, params};

use crate::chart::{self, Series};
use crate::db::{self, DbError, Range, rows, s, z};
use crate::fmt::{self, esc, int, url};
use crate::html::{self, card, empty};

/// (agent_class, agent_name, crawler_verdict, crawler_operator). A crawler's name used from its
/// operator's addresses and the same name used from elsewhere are different rows.
type AgentKey = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

struct Agent {
    class: Option<String>,
    name: Option<String>,
    verdict: Option<String>,
    operator: Option<String>,
    fetches: i64,
    /// Distinct address blocks it came from.
    blocks: i64,
    sites: i64,
    last: i64,
    first: i64,
    pages: i64,
    failed: i64,
    paths: Vec<(String, String, i64)>,
}

/// Sections in the order shown: (anchor, title, explanation, classes).
const SECTIONS: [(&str, &str, &str, &[&str]); 10] = [
    (
        "ai_user",
        "AI fetching a page for someone",
        "An assistant such as ChatGPT, Claude or Perplexity read the page right then, because a person asked it something. Each of these is a real person reaching you through an AI.",
        &["ai_user"],
    ),
    (
        "ai_search",
        "AI search indexers",
        "These build the index AI assistants search when answering questions. Being here is how pages get cited later.",
        &["ai_search"],
    ),
    (
        "ai_train",
        "AI training crawlers",
        "These collect pages to train future AI models. Nobody is waiting on the other end.",
        &["ai_train"],
    ),
    (
        "preview",
        "Link previews",
        "Someone pasted a link into a chat, post or message, and the app fetched the page to draw a preview card.",
        &["preview"],
    ),
    (
        "bot",
        "Search engines and other crawlers",
        "Classic search engines, SEO tools and other crawlers.",
        &["bot"],
    ),
    (
        "monitor",
        "Uptime monitors",
        "Services checking that the site is up.",
        &["monitor"],
    ),
    (
        "tool",
        "Tools and scripts",
        "Command-line tools, code libraries and feed readers.",
        &["tool"],
    ),
    (
        "pretender",
        "Pretenders",
        "They say they are a browser and connect like something else: a program with a browser's name. Each is listed by the program its connection looks like, when that is known.",
        &["pretender"],
    ),
    (
        "automated",
        "Automated browsers",
        "Real browsers that said software was driving them, or whose pointer events a script made.",
        &["automated"],
    ),
    (
        "probe",
        "Probes",
        "Automated scanners trying known weak spots such as login pages and leaked config files, and anything using a crawler's name from addresses its operator does not list. They never find anything on a static site, but they are counted here.",
        &["probe"],
    ),
];

pub fn page(conn: &Connection, range: Range, now: i64) -> Result<(String, String), DbError> {
    let w = range.window(now);
    let mut agents = rows(
        conn,
        "SELECT agent_class, agent_name, crawler_verdict, crawler_operator, COUNT(*), COUNT(DISTINCT net), \
         COUNT(DISTINCT site), MAX(ts), MIN(ts), SUM(kind = 'page'), SUM(status >= 400) FROM requests \
         WHERE ts >= ?1 AND ts < ?2 AND (agent_class IS NULL OR agent_class NOT IN ('human', 'browser')) \
         GROUP BY 1, 2, 3, 4 ORDER BY 5 DESC",
        params![w.start, w.end],
        |r| {
            Ok(Agent {
                class: s(r, 0),
                name: s(r, 1),
                verdict: s(r, 2),
                operator: s(r, 3),
                fetches: z(r, 4),
                blocks: z(r, 5),
                sites: z(r, 6),
                last: z(r, 7),
                first: z(r, 8),
                pages: z(r, 9),
                failed: z(r, 10),
                paths: Vec::new(),
            })
        },
    )?;
    let mut paths: BTreeMap<AgentKey, Vec<(String, String, i64)>> = BTreeMap::new();
    for (key, site, path, count) in rows(
        conn,
        "SELECT agent_class, agent_name, crawler_verdict, crawler_operator, site, path, COUNT(*) FROM requests \
         WHERE ts >= ?1 AND ts < ?2 AND (agent_class IS NULL OR agent_class NOT IN ('human', 'browser')) \
         GROUP BY 1, 2, 3, 4, 5, 6 ORDER BY 7 DESC LIMIT 20000",
        params![w.start, w.end],
        |r| {
            Ok((
                (s(r, 0), s(r, 1), s(r, 2), s(r, 3)),
                s(r, 4).unwrap_or_default(),
                s(r, 5).unwrap_or_default(),
                z(r, 6),
            ))
        },
    )? {
        let list = paths.entry(key).or_default();
        if list.len() < 12 {
            list.push((site, path, count));
        }
    }
    for a in &mut agents {
        let key = (
            a.class.clone(),
            a.name.clone(),
            a.verdict.clone(),
            a.operator.clone(),
        );
        if let Some(p) = paths.remove(&key) {
            a.paths = p;
        }
    }

    // Time series by kind.
    let keys = ["ai_user", "ai_search", "ai_train", "preview", "other"];
    let mut series: Vec<Vec<i64>> = vec![vec![0; w.buckets]; keys.len()];
    {
        let mut stmt = conn.prepare_cached(&format!(
            "SELECT ts, {} FROM requests WHERE ts >= ?1 AND ts < ?2 AND (agent_class IS NULL OR agent_class NOT IN ('human', 'browser'))",
            db::GROUP_SQL
        ))?;
        let mut q = stmt.query(params![w.chart_start, w.end])?;
        while let Some(r) = q.next()? {
            let g = s(r, 1).unwrap_or_default();
            let k = keys.iter().position(|k| *k == g).unwrap_or(4);
            if let (Some(i), Some(row)) = (w.slot(z(r, 0)), series.get_mut(k))
                && let Some(v) = row.get_mut(i)
            {
                *v += 1;
            }
        }
    }
    let total_of = |cls: &[&str]| -> i64 {
        agents
            .iter()
            .filter(|a| cls.contains(&a.class.as_deref().unwrap_or("unknown")))
            .map(|a| a.fetches)
            .sum()
    };

    let mut h = String::new();
    let all: i64 = agents.iter().map(|a| a.fetches).sum();
    h.push_str(&html::head(
        "Machines",
        &format!(
            "{} fetches by {} different machines {}.",
            int(all),
            int(agents.len() as i64),
            range.phrase()
        ),
        Some(("/machines", range)),
    ));

    h.push_str("<div class=\"ai3\">");
    for (key, label, sub) in [
        (
            "ai_user",
            "AI fetching for someone",
            "a person asked an assistant, and it read your page",
        ),
        (
            "ai_search",
            "AI search indexers",
            "building the index AI answers draw on",
        ),
        (
            "ai_train",
            "AI training crawlers",
            "collecting pages to train models",
        ),
    ] {
        let class = html::color(Some(key));
        let _ = write!(
            h,
            "<a class=\"tile {class}\" href=\"#{key}\"><div class=\"n\">{}</div><div class=\"l\"><b>{label}</b></div><div class=\"d\">{sub}</div></a>",
            int(total_of(&[key]))
        );
    }
    h.push_str("</div>");

    let labels: Vec<String> = (0..w.buckets)
        .map(|i| {
            let t = w.bucket_start(i);
            match range {
                Range::Day => fmt::hour_minute(t),
                Range::Week => format!("{} {}", fmt::day_month(t), fmt::hour_minute(t)),
                _ => fmt::day_month(t),
            }
        })
        .collect();
    let axis: Vec<String> = (0..w.buckets)
        .map(|i| {
            let t = w.bucket_start(i);
            if range == Range::Day {
                fmt::hour_minute(t)
            } else {
                fmt::day_month(t)
            }
        })
        .collect();
    let names = [
        "AI for someone",
        "AI search",
        "AI training",
        "previews",
        "other machines",
    ];
    let classes = ["ai-user", "ai-search", "ai-train", "preview", "machine"];
    let mut legend = String::from("<ul class=\"legend\">");
    let mut ser = Vec::new();
    for (i, values) in series.into_iter().enumerate() {
        let (Some(class), Some(name)) = (classes.get(i), names.get(i)) else {
            continue;
        };
        let _ = write!(
            legend,
            "<li><i class=\"sw b-{class}\"></i>{name} <b>{}</b></li>",
            int(values.iter().sum())
        );
        ser.push(Series {
            class,
            name,
            values,
        });
    }
    legend.push_str("</ul>");
    if all == 0 {
        h.push_str(&card(
            "Machines over time",
            "",
            &empty(&format!("No machines came {}.", range.phrase())),
        ));
    } else {
        h.push_str(&card(
            "Machines over time",
            "Every fetch by a machine, by kind.",
            &format!(
                "{legend}{}",
                chart::stacked(&ser, &labels, &axis, "Machine fetches over time by kind")
            ),
        ));
    }

    for (key, title, explain, classes) in SECTIONS {
        let list: Vec<&Agent> = agents
            .iter()
            .filter(|a| classes.contains(&a.class.as_deref().unwrap_or("")))
            .collect();
        h.push_str(&section(key, title, explain, &list, range, now));
    }
    let known: Vec<&str> = SECTIONS.iter().flat_map(|s| s.3.iter().copied()).collect();
    let rest: Vec<&Agent> = agents
        .iter()
        .filter(|a| !known.contains(&a.class.as_deref().unwrap_or("")))
        .collect();
    if !rest.is_empty() {
        h.push_str(&section(
            "unknown",
            "Not recognised",
            "Software that did not say clearly what it is.",
            &rest,
            range,
            now,
        ));
    }
    Ok(("Machines".into(), h))
}

fn section(
    key: &str,
    title: &str,
    explain: &str,
    list: &[&Agent],
    range: Range,
    now: i64,
) -> String {
    let class = html::color(Some(key));
    let mut h = format!(
        "<section class=\"card\" id=\"{key}\"><h2><i class=\"sw b-{class}\"></i>{}</h2><p class=\"sub\">{}</p>",
        esc(title),
        esc(explain)
    );
    if key == "bot" {
        h.push_str("<span id=\"other\"></span>");
    }
    if list.is_empty() {
        h.push_str(&empty(&format!("None {}.", range.phrase())));
        h.push_str("</section>");
        return h;
    }
    let max = list.iter().map(|a| a.fetches).max().unwrap_or(0);
    h.push_str("<ul class=\"bl\">");
    for a in list {
        let name = a
            .name
            .clone()
            .unwrap_or_else(|| html::kind_label(a.class.as_deref()).to_string());
        let href = match &a.name {
            Some(n) => format!("/visits?range={}&amp;agent={}", range.key(), url(n)),
            None => format!("/visits?range={}&amp;kind=other", range.key()),
        };
        let mut extra = format!(
            "{} {} · {} {} · {} {}",
            int(a.pages),
            if a.pages == 1 { "page" } else { "pages" },
            int(a.blocks),
            if a.blocks == 1 {
                "address block"
            } else {
                "address blocks"
            },
            int(a.sites),
            if a.sites == 1 { "site" } else { "sites" },
        );
        if a.failed > 0 {
            let _ = write!(extra, " · {} not found or refused", int(a.failed));
        }
        let _ = write!(extra, " · last {}", fmt::ago_el(now, a.last));
        if a.first < a.last && range != Range::Day {
            let _ = write!(extra, ", first {}", fmt::ago(now, a.first));
        }
        let mut read = String::new();
        if !a.paths.is_empty() {
            read.push_str("<details class=\"fold read\"><summary><span>What it read</span></summary><ul class=\"bl\">");
            for (site, path, count) in &a.paths {
                let _ = write!(
                    read,
                    "<li><div class=\"r\"><span class=\"k\" title=\"{}\">{}<span class=\"faint\"> · {}</span></span><span class=\"v\">{}</span></div></li>",
                    esc(path),
                    esc(path),
                    esc(site),
                    int(*count)
                );
            }
            read.push_str("</ul></details>");
        }
        let mark = html::crawler_mark(a.verdict.as_deref(), a.operator.as_deref());
        if !mark.is_empty() {
            extra = format!("{mark} {extra}");
        }
        let _ = write!(
            h,
            "<li><div class=\"r\"><a class=\"k\" href=\"{href}\"><b>{}</b></a><span class=\"v\">{}</span></div>\
             <div class=\"x\">{extra}</div>{}{read}</li>",
            esc(&name),
            int(a.fetches),
            chart::bar(a.fetches, max, class)
        );
    }
    h.push_str("</ul></section>");
    h
}
