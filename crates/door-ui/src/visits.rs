//! `/visits` and `/visits/{id}`.

use std::fmt::Write as _;

use rusqlite::{Connection, params};

use crate::db::{self, DbError, Range, n, rows, s, z};
use crate::fmt::{self, esc, int, url};
use crate::html::{self, card, empty, kv};

/// The visitor-kind filter: (key, label, SQL condition on `agent_class`).
pub const KINDS: [(&str, &str, &str); 10] = [
    ("all", "Everyone", "1"),
    ("people", "People", "agent_class = 'human'"),
    (
        "browser",
        "Browsers, no hand seen",
        "agent_class = 'browser'",
    ),
    ("pretender", "Pretenders", "agent_class = 'pretender'"),
    (
        "automated",
        "Automated browsers",
        "agent_class = 'automated'",
    ),
    ("ai_user", "AI for someone", "agent_class = 'ai_user'"),
    ("ai_search", "AI search", "agent_class = 'ai_search'"),
    ("ai_train", "AI training", "agent_class = 'ai_train'"),
    ("preview", "Link previews", "agent_class = 'preview'"),
    (
        "other",
        "Other machines",
        "(agent_class IS NULL OR agent_class NOT IN ('human','browser','pretender','automated','ai_user','ai_search','ai_train','preview'))",
    ),
];

pub struct Filter {
    pub range: Range,
    pub site: Option<String>,
    pub kind: &'static str,
    pub agent: Option<String>,
    pub from: Option<String>,
    pub path: Option<String>,
    pub before: Option<i64>,
}

impl Filter {
    fn query(&self, skip: &str) -> String {
        let mut parts: Vec<String> = Vec::new();
        if skip != "range" {
            parts.push(format!("range={}", self.range.key()));
        }
        if skip != "site"
            && let Some(s) = &self.site
        {
            parts.push(format!("site={}", url(s)));
        }
        if skip != "kind" && self.kind != "all" {
            parts.push(format!("kind={}", self.kind));
        }
        for (k, v) in [
            ("agent", &self.agent),
            ("from", &self.from),
            ("path", &self.path),
        ] {
            if skip != k
                && let Some(v) = v
            {
                parts.push(format!("{k}={}", url(v)));
            }
        }
        parts.join("&amp;")
    }
}

pub fn kind_key(v: Option<&str>) -> &'static str {
    KINDS
        .iter()
        .find(|k| Some(k.0) == v)
        .map(|k| k.0)
        .unwrap_or("all")
}

struct VisitRow {
    id: String,
    site: Option<String>,
    agent_class: Option<String>,
    agent_name: Option<String>,
    started: i64,
    last: i64,
    requests: i64,
    pages: i64,
    entry_path: Option<String>,
    referer_host: Option<String>,
    utm_source: Option<String>,
    country: Option<String>,
    city: Option<String>,
    browser: Option<String>,
    os: Option<String>,
    device: Option<String>,
    crawler_verdict: Option<String>,
    crawler_operator: Option<String>,
    /// Why a visit that says it is a browser is the kind it is.
    why: Option<String>,
}

/// A visit that says it is a browser, whatever it turned out to be.
fn says_browser(agent_class: Option<&str>) -> bool {
    matches!(
        agent_class,
        Some("human" | "browser" | "automated" | "pretender")
    )
}

/// The text with its first letter in upper case.
fn capitalized(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

pub fn list(
    conn: &Connection,
    f: &Filter,
    sites: &[db::Site],
    now: i64,
) -> Result<(String, String), DbError> {
    let w = f.range.window(now);
    let cond = KINDS
        .iter()
        .find(|k| k.0 == f.kind)
        .map(|k| k.2)
        .unwrap_or("1");
    let filter = format!(
        "started_ts >= ?1 AND started_ts < ?2 AND (?3 IS NULL OR site = ?3) AND {cond} \
         AND (?4 IS NULL OR agent_name = ?4) AND (?5 IS NULL OR entry_referer_host = ?5) \
         AND (?6 IS NULL OR id IN (SELECT visit_id FROM requests WHERE path = ?6 AND ts >= ?1 AND (?3 IS NULL OR site = ?3)))"
    );
    let total = db::one(
        conn,
        &format!("SELECT COUNT(*) FROM visits WHERE {filter}"),
        params![w.start, w.end, f.site, f.agent, f.from, f.path],
        |r| Ok(z(r, 0)),
    )?
    .unwrap_or(0);
    let list = rows(
        conn,
        &format!(
            "SELECT id, site, agent_class, agent_name, started_ts, last_ts, requests, pages, entry_path, \
             entry_referer_host, utm_source, country, city, browser, os, device, crawler_verdict, \
             (SELECT crawler_operator FROM requests WHERE visit_id = visits.id AND crawler_operator IS NOT NULL LIMIT 1), \
             why FROM visits \
             WHERE {filter} AND (?7 IS NULL OR started_ts < ?7) ORDER BY started_ts DESC LIMIT 101"
        ),
        params![w.start, w.end, f.site, f.agent, f.from, f.path, f.before],
        |r| {
            Ok(VisitRow {
                id: s(r, 0).unwrap_or_default(),
                site: s(r, 1),
                agent_class: s(r, 2),
                agent_name: s(r, 3),
                started: z(r, 4),
                last: z(r, 5),
                requests: z(r, 6),
                pages: z(r, 7),
                entry_path: s(r, 8),
                referer_host: s(r, 9),
                utm_source: s(r, 10),
                country: s(r, 11),
                city: s(r, 12),
                browser: s(r, 13),
                os: s(r, 14),
                device: s(r, 15),
                crawler_verdict: s(r, 16),
                crawler_operator: s(r, 17),
                why: s(r, 18),
            })
        },
    )?;

    let mut h = String::new();
    let mut sub = format!(
        "{} {} {}",
        int(total),
        if total == 1 { "visit" } else { "visits" },
        f.range.phrase()
    );
    if let Some(a) = &f.agent {
        let _ = write!(sub, " by {}", esc(a));
    }
    if let Some(p) = &f.path {
        let _ = write!(sub, " that read <span class=\"mono\">{}</span>", esc(p));
    }
    if let Some(r) = &f.from {
        let _ = write!(sub, " arriving from {}", esc(r));
    }
    sub.push('.');
    let rest = f.query("range");
    let base = if rest.is_empty() {
        "/visits".to_string()
    } else {
        format!("/visits?{rest}")
    };
    h.push_str(&html::head("Visits", &sub, Some((&base, f.range))));

    h.push_str("<div class=\"pillrow\">");
    for (key, label, _) in KINDS {
        let mut ff = f.query("kind");
        if key != "all" {
            let _ = write!(ff, "&amp;kind={key}");
        }
        let _ = write!(
            h,
            "<a class=\"pill{}\" href=\"/visits?{ff}\">{label}</a>",
            if key == f.kind { " on" } else { "" }
        );
    }
    h.push_str("</div>");
    if sites.len() > 1 {
        h.push_str("<div class=\"pillrow\">");
        let _ = write!(
            h,
            "<a class=\"pill{}\" href=\"/visits?{}\">All sites</a>",
            if f.site.is_none() { " on" } else { "" },
            f.query("site")
        );
        for s in sites {
            let _ = write!(
                h,
                "<a class=\"pill{}\" href=\"/visits?{}&amp;site={}\">{}</a>",
                if f.site.as_deref() == Some(s.name.as_str()) {
                    " on"
                } else {
                    ""
                },
                f.query("site"),
                url(&s.name),
                esc(s.label())
            );
        }
        h.push_str("</div>");
    }
    if f.agent.is_some() || f.path.is_some() || f.from.is_some() {
        let mut clear = format!("range={}", f.range.key());
        if let Some(s) = &f.site {
            let _ = write!(clear, "&amp;site={}", url(s));
        }
        if f.kind != "all" {
            let _ = write!(clear, "&amp;kind={}", f.kind);
        }
        let _ = write!(
            h,
            "<p class=\"small\"><a href=\"/visits?{clear}\">Clear the page, machine and source filters</a></p>"
        );
    }

    let mut body = String::new();
    if list.is_empty() {
        body.push_str(&empty(&format!("No visits match {}.", f.range.phrase())));
    } else {
        body.push_str("<ul class=\"feed\">");
        for v in list.iter().take(100) {
            let tag = html::agent_tag(
                v.agent_class.as_deref(),
                v.agent_name.as_deref(),
                v.crawler_verdict.as_deref(),
                v.crawler_operator.as_deref(),
            );
            let mut who: Vec<String> = Vec::new();
            if let Some(p) = html::place(v.country.as_deref(), None, v.city.as_deref()) {
                who.push(esc(&p));
            }
            let dev: Vec<&str> = [
                html::device(v.device.as_deref()),
                v.browser.as_deref(),
                v.os.as_deref(),
            ]
            .into_iter()
            .flatten()
            .collect();
            if says_browser(v.agent_class.as_deref()) && !dev.is_empty() {
                who.push(esc(&dev.join(" · ")));
            }
            let why = v
                .why
                .as_deref()
                .filter(|_| says_browser(v.agent_class.as_deref()))
                .map(|w| format!("<div class=\"who muted\">{}</div>", esc(&capitalized(w))))
                .unwrap_or_default();
            let mut what = format!(
                "{} {}",
                int(v.pages),
                if v.pages == 1 { "page" } else { "pages" }
            );
            if v.requests > v.pages {
                let _ = write!(what, " · {} fetches", int(v.requests));
            }
            if v.last - v.started >= 1_000_000 {
                let _ = write!(what, " · {}", fmt::span(v.last - v.started));
            }
            if let Some(r) = &v.referer_host {
                let _ = write!(what, " · from {}", esc(r));
            }
            if let Some(u) = &v.utm_source {
                let _ = write!(what, " · campaign {}", esc(u));
            }
            let _ = write!(
                body,
                "<li><div class=\"when\">{}</div><div class=\"what\"><div class=\"p\"><a href=\"/visits/{}\">{}</a>{}</div>\
                 <div class=\"who\">{tag} {}</div>{why}<div class=\"who\">{what}</div></div></li>",
                fmt::ago_el(now, v.started),
                url(&v.id),
                esc(&fmt::clip(
                    v.entry_path.as_deref().unwrap_or("(no page)"),
                    120
                )),
                v.site
                    .as_deref()
                    .map(|s| format!("<span class=\"faint\"> · {}</span>", esc(s)))
                    .unwrap_or_default(),
                who.join(" · ")
            );
        }
        body.push_str("</ul>");
        if list.len() > 100
            && let Some(last) = list.get(99)
        {
            let _ = write!(
                body,
                "<p class=\"more\"><a href=\"/visits?{}&amp;before={}\">Older visits →</a></p>",
                f.query(""),
                last.started
            );
        }
    }
    h.push_str(&format!("<section class=\"card\">{body}</section>"));
    Ok(("Visits".into(), h))
}

struct Req {
    id: String,
    ts: i64,
    method: Option<String>,
    path: Option<String>,
    query: Option<String>,
    status: Option<i64>,
    kind: Option<String>,
    resp_bytes: Option<i64>,
    completed: Option<i64>,
    ttfb: Option<i64>,
    range: Option<String>,
    referer: Option<String>,
}

/// Plain words for a network kind.
pub fn network_kind(k: &str) -> &str {
    match k {
        "residential" => "home internet",
        "mobile" => "mobile network",
        "hosting" => "data centre or cloud",
        "business" => "business network",
        "education" => "school or university",
        other => other,
    }
}

/// The operating system family a name belongs to, for comparing a claim with a guess.
pub fn os_family(name: &str) -> Option<&'static str> {
    let l = name.to_ascii_lowercase();
    if l.contains("windows") {
        Some("windows")
    } else if l.contains("mac")
        || l.contains("ios")
        || l.contains("ipad")
        || l.contains("apple")
        || l.contains("darwin")
    {
        Some("apple")
    } else if l.contains("android")
        || l.contains("linux")
        || l.contains("chrome os")
        || l.contains("chromeos")
    {
        Some("linux")
    } else if l.contains("bsd") {
        Some("bsd")
    } else {
        None
    }
}

pub fn detail(conn: &Connection, id: &str, now: i64) -> Result<(String, String), DbError> {
    let reqs = rows(
        conn,
        "SELECT id, ts, method, path, query, status, kind, resp_bytes, resp_completed, ttfb_us, range_header, referer \
         FROM requests WHERE visit_id = ?1 ORDER BY ts LIMIT 2000",
        params![id],
        |r| {
            Ok(Req {
                id: s(r, 0).unwrap_or_default(),
                ts: z(r, 1),
                method: s(r, 2),
                path: s(r, 3),
                query: s(r, 4),
                status: n(r, 5),
                kind: s(r, 6),
                resp_bytes: n(r, 7),
                completed: n(r, 8),
                ttfb: n(r, 9),
                range: s(r, 10),
                referer: s(r, 11),
            })
        },
    )?;
    // Who: the first non-empty value of each column across the visit's requests.
    let who = db::one(
        conn,
        "SELECT MAX(site), MAX(agent_class), MAX(agent_name), MAX(country), MAX(region), MAX(city), MAX(as_org), MAX(asn), \
         MAX(network_kind), MAX(net), MAX(device), MAX(browser), MAX(browser_version), MAX(os), MAX(os_guess), \
         MAX(accept_language), MIN(rtt_us), MAX(tls_version), MAX(tls_cipher), MAX(alpn), MAX(ja4), MAX(ja3_hash), \
         MAX(http_version), MAX(h2_fingerprint), MAX(syn_ttl), MAX(syn_window), MAX(syn_mss), MAX(syn_options), MAX(ua), \
         MAX(timezone), COUNT(DISTINCT conn_id), MAX(sni), MAX(lat), MAX(lon), MIN(visitor), MAX(crawler_operator), \
         CASE MAX(CASE crawler_verdict WHEN 'impostor' THEN 3 WHEN 'real' THEN 2 WHEN 'unchecked' THEN 1 END) \
           WHEN 3 THEN 'impostor' WHEN 2 THEN 'real' WHEN 1 THEN 'unchecked' END, \
         MAX(tls_handshake_us), MIN(min_rtt_us), \
         (SELECT software FROM requests r WHERE r.visit_id = ?1 AND software IS NOT NULL \
            ORDER BY claim IN ('other', 'none') DESC, ts LIMIT 1) \
         FROM requests WHERE visit_id = ?1",
        params![id],
        |r| Ok((0..40).map(|i| s(r, i)).collect::<Vec<Option<String>>>()),
    )?
    .unwrap_or_default();
    // Why it is the kind it is, and how its connections compared with what it says.
    let (why, claim, via) = db::one(
        conn,
        "SELECT why, claim, via FROM visits WHERE id = ?1",
        params![id],
        |r| Ok((s(r, 0), s(r, 1), s(r, 2))),
    )?
    .unwrap_or_default();
    let open = db::one(
        conn,
        "SELECT MAX(duration_us), COUNT(*) FROM closes WHERE conn_id IN \
         (SELECT DISTINCT conn_id FROM requests WHERE visit_id = ?1)",
        params![id],
        |r| Ok((n(r, 0), z(r, 1))),
    )?
    .unwrap_or((None, 0));
    let visit = db::one(
        conn,
        "SELECT site, agent_class, agent_name, started_ts, last_ts, requests, pages, entry_referer, utm_source, utm_campaign, loaded_assets \
         FROM visits WHERE id = ?1",
        params![id],
        |r| {
            Ok((
                s(r, 0),
                s(r, 1),
                s(r, 2),
                n(r, 3),
                n(r, 4),
                n(r, 5),
                n(r, 6),
                s(r, 7),
                s(r, 8),
                s(r, 9),
                n(r, 10),
            ))
        },
    )?;
    if reqs.is_empty() && visit.is_none() {
        return Err(DbError::NotFound(format!("No visit with the id {id}.")));
    }
    let g = |i: usize| who.get(i).cloned().flatten();
    let (
        v_site,
        v_class,
        v_name,
        started,
        last,
        v_requests,
        v_pages,
        entry_referer,
        utm_source,
        utm_campaign,
        loaded,
    ) = visit.unwrap_or((
        None, None, None, None, None, None, None, None, None, None, None,
    ));
    let site = v_site.or(g(0));
    let class = v_class.or(g(1));
    let name = v_name.or(g(2));
    let started = started.or(reqs.first().map(|r| r.ts)).unwrap_or(0);
    let last = last.or(reqs.last().map(|r| r.ts)).unwrap_or(started);
    let pages = v_pages.unwrap_or(
        reqs.iter()
            .filter(|r| r.kind.as_deref() == Some("page"))
            .count() as i64,
    );
    let requests = v_requests.unwrap_or(reqs.len() as i64);

    let place = html::place(g(3).as_deref(), g(4).as_deref(), g(5).as_deref());
    let what = match class.as_deref() {
        Some("human") => Some("A person"),
        Some("browser") => Some("A browser"),
        Some("automated") => Some("An automated browser"),
        Some("pretender") => Some("A pretender"),
        _ => None,
    };
    let title = match (what, &place) {
        (Some(what), Some(p)) => format!(
            "{what} in {}",
            p.trim_start_matches(|c: char| !c.is_ascii_alphanumeric())
        ),
        (Some(what), None) => what.to_string(),
        (None, _) => name
            .clone()
            .unwrap_or_else(|| html::kind_label(class.as_deref()).to_string()),
    };
    let mut h = String::new();
    let sub = format!(
        "{}{} · {} · {} {} in {}",
        site.as_deref()
            .map(|s| format!("{} · ", esc(s)))
            .unwrap_or_default(),
        fmt::time_el(started),
        fmt::ago(now, started),
        int(pages),
        if pages == 1 { "page" } else { "pages" },
        if last > started {
            fmt::span(last - started)
        } else {
            "a moment".into()
        }
    );
    h.push_str(&html::head(&title, &sub, None));

    let claimed = g(13);
    let guessed = g(14);
    let mismatch = match (
        claimed.as_deref().and_then(os_family),
        guessed.as_deref().and_then(os_family),
    ) {
        (Some(a), Some(b)) => a != b,
        _ => false,
    };
    let network = {
        let mut parts = Vec::new();
        if let Some(o) = g(6) {
            parts.push(esc(&o));
        }
        if let Some(a) = g(7) {
            parts.push(format!("<span class=\"muted\">AS{}</span>", esc(&a)));
        }
        if let Some(k) = g(8) {
            parts.push(format!(
                "<span class=\"tag\">{}</span>",
                esc(network_kind(&k))
            ));
        }
        (!parts.is_empty()).then(|| parts.join(" "))
    };
    let browser = match (g(11), g(12)) {
        (Some(b), Some(v)) => Some(esc(&format!("{b} {v}"))),
        (Some(b), None) => Some(esc(&b)),
        _ => None,
    };
    let who_html = kv(&[
        (
            "Kind",
            Some(html::agent_tag(class.as_deref(), name.as_deref(), g(36).as_deref(), g(35).as_deref())),
        ),
        (
            "Why",
            why.filter(|_| says_browser(class.as_deref()))
                .map(|w| esc(&format!("{}.", capitalized(&w)))),
        ),
        ("Place", place.map(|p| esc(&p))),
        ("Time zone", g(29).map(|t| esc(&t))),
        ("Network", network),
        (
            "Address block",
            g(9).map(|net| {
                format!(
                    "<span class=\"mono\">{}</span><div class=\"small faint\">The full address is not kept.</div>",
                    esc(&net)
                )
            }),
        ),
        ("Same-day visitor mark", g(34).map(|v| html::visitor_mark(&v))),
        ("Device", html::device(g(10).as_deref()).map(|d| d.to_string())),
        ("Browser", browser),
        ("System it claims", claimed.as_deref().map(esc)),
        (
            "System its first packet suggests",
            guessed.as_deref().map(|gs| {
                if mismatch {
                    format!("<span class=\"warn\">{} — does not match</span>", esc(gs))
                } else {
                    esc(gs)
                }
            }),
        ),
        ("Languages", g(15).map(|l| esc(&l))),
        ("Round trip", g(16).and_then(|v| v.parse::<i64>().ok()).map(fmt::micros)),
        ("Arrived from", entry_referer.map(|r| format!("<span class=\"mono\">{}</span>", esc(&r)))),
        (
            "Campaign",
            match (utm_source, utm_campaign) {
                (None, None) => None,
                (a, b) => Some(esc(&[a, b].into_iter().flatten().collect::<Vec<_>>().join(" · "))),
            },
        ),
        (
            "Loaded images and styles",
            loaded.map(|l| if l == 1 { "yes, like a real browser".into() } else { "no".into() }),
        ),
    ]);
    let mut cols = String::from("<div class=\"cols\">");
    cols.push_str(&card("Who", "", &who_html));
    let ja4 = g(20).map(|j| {
        format!(
            "<a class=\"mono\" href=\"/connections?ja4={}\">{}</a>",
            url(&j),
            esc(&j)
        )
    });
    let syn = match (g(24), g(25), g(26)) {
        (None, None, None) => None,
        (ttl, win, mss) => Some(format!(
            "TTL {} · window {} · MSS {}{}",
            esc(ttl.as_deref().unwrap_or("?")),
            esc(win.as_deref().unwrap_or("?")),
            esc(mss.as_deref().unwrap_or("?")),
            g(27)
                .map(|o| format!("<br><span class=\"mono\">{}</span>", esc(&o)))
                .unwrap_or_default()
        )),
    };
    let software = g(39);
    let connects_like = match (claim.as_deref(), software.as_deref()) {
        (Some("match"), Some(sw)) => Some(format!("{}, the browser it names", esc(sw))),
        (Some("match"), None) => Some("the browser it names".to_string()),
        (Some("other"), Some(sw)) => Some(format!(
            "<span class=\"warn\">{}, which is not the browser it names</span>",
            esc(sw)
        )),
        (Some("none"), Some(sw)) => Some(format!(
            "<span class=\"warn\">{}, not a browser</span>",
            esc(sw)
        )),
        (Some("other" | "none"), None) => {
            Some("<span class=\"warn\">no browser this server knows</span>".to_string())
        }
        (_, sw) => sw.map(esc),
    };
    let timing = match (
        g(37).and_then(|v| v.parse::<i64>().ok()),
        g(38).and_then(|v| v.parse::<i64>().ok()),
    ) {
        (Some(handshake), Some(round_trip)) => format!(
            ": the handshake took {} on a round trip of {}",
            fmt::micros(handshake),
            fmt::micros(round_trip)
        ),
        _ => String::new(),
    };
    let reached = match via.as_deref() {
        Some("proxy") => Some(format!(
            "<span class=\"warn\">through a proxy or relay</span>{timing}"
        )),
        Some("direct") => Some(format!("directly{timing}")),
        _ => None,
    };
    let stayed_open = open.0.map(|longest| {
        if open.1 > 1 {
            format!(
                "{} at the longest, of {} connections",
                fmt::span(longest),
                open.1
            )
        } else {
            fmt::span(longest)
        }
    });
    let wire = kv(&[
        ("Connects like", connects_like),
        ("Reached the site", reached),
        ("Connection stayed open", stayed_open),
        ("Secure connection", g(17).map(|v| esc(&v))),
        (
            "Cipher",
            g(18).map(|v| format!("<span class=\"mono\">{}</span>", esc(&v))),
        ),
        ("Protocol offered", g(19).map(|v| esc(&v))),
        ("HTTP version", g(22).map(|v| esc(&v))),
        ("Server name asked for", g(31).map(|v| esc(&v))),
        ("JA4 fingerprint", ja4),
        (
            "JA3 hash",
            g(21).map(|v| format!("<span class=\"mono\">{}</span>", esc(&v))),
        ),
        (
            "HTTP/2 fingerprint",
            g(23).map(|v| format!("<span class=\"mono\">{}</span>", esc(&v))),
        ),
        ("First packet", syn),
        ("Connections used", g(30)),
    ]);
    cols.push_str(&card(
        "Connection fingerprint",
        "How its software spoke on the wire.",
        &wire,
    ));
    cols.push_str("</div>");
    h.push_str(&cols);
    h.push_str(&crate::hands::for_visit(conn, id)?);

    let site_host = db::one(
        conn,
        "SELECT MAX(host) FROM requests WHERE visit_id = ?1",
        params![id],
        |r| Ok(s(r, 0)),
    )?
    .flatten();
    let mut tl = String::new();
    if reqs.is_empty() {
        tl.push_str(&empty(
            "The requests of this visit are not in the database.",
        ));
    } else {
        tl.push_str("<ol class=\"timeline\">");
        for r in &reqs {
            let page = r.kind.as_deref() == Some("page");
            let mut meta: Vec<String> = Vec::new();
            if let Some(st) = r.status {
                meta.push(if st >= 400 {
                    format!("<span class=\"warn\">{st}</span>")
                } else {
                    st.to_string()
                });
            }
            if let Some(k) = &r.kind {
                meta.push(esc(k));
            }
            if let Some(b) = r.resp_bytes {
                meta.push(fmt::bytes(b));
            }
            if let Some(rg) = &r.range {
                meta.push(format!("asked for <span class=\"mono\">{}</span>", esc(rg)));
            }
            if r.completed == Some(0) {
                meta.push("<span class=\"warn\">left before it finished</span>".into());
            }
            if let Some(t) = r.ttfb {
                meta.push(format!("answered in {}", fmt::micros(t)));
            }
            let own = site_host.as_deref().is_some_and(|h| {
                r.referer.as_deref().is_some_and(|rf| {
                    rf.starts_with(&format!("https://{h}"))
                        || rf.starts_with(&format!("http://{h}"))
                })
            });
            if let Some(rf) = r.referer.as_ref().filter(|_| !own) {
                meta.push(format!(
                    "from <span class=\"mono\">{}</span>",
                    esc(&fmt::clip(rf, 90))
                ));
            }
            let full = match &r.query {
                Some(q) => format!("{}?{}", r.path.as_deref().unwrap_or(""), q),
                None => r.path.clone().unwrap_or_default(),
            };
            let _ = write!(
                tl,
                "<li{}><div class=\"t\">+{} · {}</div><div class=\"p\"><a href=\"/records/{}\">{}{}</a></div><div class=\"m\">{}</div></li>",
                if page { " class=\"page\"" } else { "" },
                fmt::span(r.ts - started),
                fmt::time_el(r.ts),
                url(&r.id),
                r.method
                    .as_deref()
                    .filter(|m| *m != "GET")
                    .map(|m| format!("<span class=\"muted\">{} </span>", esc(m)))
                    .unwrap_or_default(),
                esc(&fmt::clip(&full, 200)),
                meta.join(" · ")
            );
        }
        tl.push_str("</ol>");
    }
    h.push_str(&card(
        "What it did",
        &format!(
            "{} fetches in order. Filled dots are pages; tap any line for the full record.",
            int(requests)
        ),
        &tl,
    ));
    if let Some(ua) = g(28) {
        h.push_str(&card(
            "What its browser calls itself",
            "The User-Agent header, exactly as sent.",
            &format!("<pre>{}</pre>", esc(&ua)),
        ));
    }
    Ok((title, h))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_families() {
        assert_eq!(os_family("iOS"), Some("apple"));
        assert_eq!(os_family("Mac OS X"), Some("apple"));
        assert_eq!(os_family("Windows 10"), Some("windows"));
        assert_eq!(os_family("Linux 2.2.x-3.x"), Some("linux"));
        assert_eq!(os_family("Android"), Some("linux"));
        assert_eq!(os_family("Plan 9"), None);
    }

    #[test]
    fn kind_keys_are_whitelisted() {
        assert_eq!(kind_key(Some("people")), "people");
        assert_eq!(kind_key(Some("'; DROP TABLE x")), "all");
        assert_eq!(kind_key(None), "all");
    }
}
