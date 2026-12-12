//! The overview (`/`) and one-site (`/sites/{site}`) pages and their JSON.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use rusqlite::{Connection, params};
use serde::Serialize;

use crate::chart::{self, Buckets, Line};
use crate::db::{self, DbError, Range, Window, n, rows, s, z};
use crate::fmt::{self, esc, int, url};
use crate::html::{self, Item, bars, card, empty};

/// One person on one day: the visitor stand-in, which binds an address, a browser and a site
/// for one UTC day. A request without one stands for a person of its own.
const PERSON: &str = "COALESCE(visitor, visit_id, id)";
const SCOPE: &str = "ts >= ?1 AND ts < ?2 AND (?3 IS NULL OR site = ?3)";

#[derive(Debug, Default, Clone, Copy, Serialize)]
pub struct Totals {
    /// Distinct people who came, counted per day: someone who returns on another day counts
    /// again, because nothing that identifies them across days is kept. A person is a browser
    /// in which a hand was seen.
    pub people: i64,
    /// Browsers on whose pages no hand was seen, counted the same way. They are not counted
    /// as people and not as machines.
    pub browsers: i64,
    /// Their visits (runs of activity with no 30-minute gap).
    pub visits: i64,
    /// Pages people read.
    pub pages: i64,
    /// Fetches by AI assistants acting for a person right then.
    pub ai_user: i64,
    /// Fetches by AI search indexers.
    pub ai_search: i64,
    /// Fetches by AI training crawlers.
    pub ai_train: i64,
    /// Link-preview fetches when a link was shared.
    pub previews: i64,
    /// Everything else: search engines, monitors, tools, probes, automated browsers,
    /// pretenders, unknown.
    pub other: i64,
}

#[derive(Debug, Serialize)]
pub struct TimeSeries {
    pub bucket_seconds: i64,
    /// Unix seconds at the start of each bucket.
    pub starts: Vec<i64>,
    /// Pages and files fetched by people (images, styles and scripts left out).
    pub people: Vec<i64>,
    /// The same for browsers on whose pages no hand was seen.
    pub browsers: Vec<i64>,
    /// Everything fetched by machines.
    pub machines: Vec<i64>,
}

/// Every recorded request and every connection that ended without one, split into the five
/// kinds the first chart draws. Each vector holds one value per chart bucket, and `people`,
/// `browsers`, `ai`, `other_machines` and `probes` add up to `everything` in every bucket.
#[derive(Debug, Clone, Serialize)]
pub struct Lines {
    pub everything: Vec<i64>,
    /// `agent_class = 'human'`: browsers in which a hand was seen.
    pub people: Vec<i64>,
    /// `agent_class = 'browser'`: browsers on whose pages no hand was seen.
    pub browsers: Vec<i64>,
    /// AI assistants, search indexers and training crawlers.
    pub ai: Vec<i64>,
    /// Search engines, link previews, monitors, tools, automated browsers, pretenders,
    /// unknown and unclassified.
    pub other_machines: Vec<i64>,
    /// Probes, plus every connection that ended without a request.
    pub probes: Vec<i64>,
}

impl Lines {
    fn new(buckets: usize) -> Lines {
        Lines {
            everything: vec![0; buckets],
            people: vec![0; buckets],
            browsers: vec![0; buckets],
            ai: vec![0; buckets],
            other_machines: vec![0; buckets],
            probes: vec![0; buckets],
        }
    }

    /// Adds `count` to bucket `i` of the line `kind` from [`LINE_SQL`], and to `everything`.
    fn add(&mut self, kind: i64, i: usize, count: i64) {
        let line = match kind {
            1 => &mut self.people,
            2 => &mut self.ai,
            4 => &mut self.probes,
            5 => &mut self.browsers,
            _ => &mut self.other_machines,
        };
        if let (Some(v), Some(all)) = (line.get_mut(i), self.everything.get_mut(i)) {
            *v += count;
            *all += count;
        }
    }

    pub fn total(&self) -> i64 {
        self.everything.iter().sum()
    }
}

/// Which of [`Lines`] a request belongs to: 1 people, 2 AI, 3 other machines, 4 probes,
/// 5 browsers no hand was seen on.
const LINE_SQL: &str = "CASE WHEN agent_class = 'human' THEN 1 \
    WHEN agent_class = 'browser' THEN 5 \
    WHEN agent_class IN ('ai_user','ai_search','ai_train') THEN 2 \
    WHEN agent_class = 'probe' THEN 4 ELSE 3 END";

/// Everything recorded over the range, for the first chart.
#[derive(Debug, Serialize)]
pub struct Recorded {
    pub bucket_seconds: i64,
    /// Unix seconds at the start of each bucket.
    pub starts: Vec<i64>,
    #[serde(flatten)]
    pub lines: Lines,
}

/// One domain's share of [`Recorded`].
#[derive(Debug, Serialize)]
pub struct DomainActivity {
    /// The site name used in addresses (`/sites/{site}`); `none` for requests to hosts the
    /// server does not answer for and connections that never made a request.
    pub site: String,
    /// What the page calls it: the site's most requested host, e.g. `shortbigwords.com`.
    pub domain: String,
    pub total: i64,
    /// People, counted per day as in [`Totals`].
    pub people: i64,
    /// Pages people read.
    pub pages: i64,
    #[serde(flatten)]
    pub lines: Lines,
}

#[derive(Debug, Serialize)]
pub struct SiteCard {
    pub site: String,
    pub people: i64,
    pub pages: i64,
    pub machine_fetches: i64,
    pub trend: Vec<i64>,
}

#[derive(Debug, Serialize)]
pub struct PageRow {
    pub site: Option<String>,
    pub path: Option<String>,
    pub reads: i64,
    pub people: i64,
}

#[derive(Debug, Serialize)]
pub struct Count {
    pub label: Option<String>,
    pub count: i64,
}

#[derive(Debug, Serialize)]
pub struct Campaign {
    pub source: Option<String>,
    pub medium: Option<String>,
    pub campaign: Option<String>,
    pub people: i64,
}

#[derive(Debug, Serialize)]
pub struct City {
    pub city: Option<String>,
    pub region: Option<String>,
    pub country: Option<String>,
    pub people: i64,
}

#[derive(Debug, Default, Serialize)]
pub struct Arrivals {
    /// Typed the address, used a bookmark, or opened from an app (`Sec-Fetch-Site: none`).
    pub typed_or_bookmarked: i64,
    /// Followed a link on another site (`cross-site`).
    pub linked: i64,
    /// The browser did not say.
    pub unknown: i64,
}

#[derive(Debug, Serialize)]
pub struct Activity {
    pub id: String,
    pub ts: i64,
    pub site: Option<String>,
    pub path: Option<String>,
    pub status: Option<i64>,
    pub kind: Option<String>,
    pub agent_class: Option<String>,
    pub agent_name: Option<String>,
    pub browser: Option<String>,
    pub os: Option<String>,
    pub device: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub referer_host: Option<String>,
    pub visit_id: Option<String>,
    pub host: Option<String>,
    /// `real`, `impostor` or `unchecked` when the user agent named a crawler whose operator
    /// publishes its addresses.
    pub crawler_verdict: Option<String>,
    pub crawler_operator: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct FileRow {
    pub path: Option<String>,
    pub content_type: Option<String>,
    pub fetches: i64,
    pub people: i64,
    pub bytes: i64,
    pub abandoned: i64,
}

#[derive(Debug, Serialize)]
pub struct MediaProgress {
    pub path: String,
    /// Size of the whole file in bytes, when it could be worked out.
    pub size: Option<i64>,
    /// People (visits) who fetched any of it.
    pub people: i64,
    /// Median share of the file delivered per visit, 0 to 1.
    pub median_share: f64,
    /// Visits per share band: under 10%, 10–25%, 25–50%, 50–75%, 75–95%, 95% or more.
    pub bands: [i64; 6],
}

#[derive(Debug, Serialize)]
pub struct Overview {
    pub range: &'static str,
    /// A line for the page saying since when hands have been recorded, when that is inside
    /// the range.
    #[serde(skip)]
    pub recording_note: String,
    pub site: Option<String>,
    /// The filtered site's domain, when there is a filter.
    pub domain: Option<String>,
    pub generated_ts: i64,
    pub totals: Totals,
    pub previous: Option<Totals>,
    pub series: TimeSeries,
    /// Everything recorded, for the first chart.
    pub activity: Recorded,
    /// The same split by domain, busiest first, then `none`. Empty with a filter.
    pub domains: Vec<DomainActivity>,
    pub sites: Vec<SiteCard>,
    pub top_pages: Vec<PageRow>,
    pub linking_sites: Vec<Count>,
    /// People by the kind of site that sent them: `search`, `social`, `ai`, `email`, `other`.
    pub source_kinds: Vec<Count>,
    pub arrivals: Arrivals,
    pub campaigns: Vec<Campaign>,
    pub countries: Vec<Count>,
    pub cities: Vec<City>,
    pub devices: Vec<Count>,
    pub browsers: Vec<Count>,
    pub systems: Vec<Count>,
    pub latest: Vec<Activity>,
    /// Only for one site.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_pages: Option<Vec<Count>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_pages: Option<Vec<Count>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pages_per_visit: Option<Vec<Count>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files: Option<Vec<FileRow>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media: Option<Vec<MediaProgress>>,
}

fn totals(conn: &Connection, start: i64, end: i64, site: Option<&str>) -> Result<Totals, DbError> {
    let sql = format!(
        "SELECT COUNT(DISTINCT CASE WHEN agent_class = 'human' THEN {PERSON} END), \
         COUNT(DISTINCT CASE WHEN agent_class = 'human' THEN COALESCE(visit_id, {PERSON}) END), \
         SUM(agent_class = 'human' AND kind = 'page'), \
         SUM(agent_class = 'ai_user' AND COALESCE(kind, '') != 'asset'), \
         SUM(agent_class = 'ai_search'), SUM(agent_class = 'ai_train'), SUM(agent_class = 'preview'), \
         SUM(agent_class IS NULL OR agent_class NOT IN ('human','browser','ai_user','ai_search','ai_train','preview')), \
         COUNT(DISTINCT CASE WHEN agent_class = 'browser' THEN {PERSON} END) \
         FROM requests WHERE {SCOPE}"
    );
    Ok(db::one(conn, &sql, params![start, end, site], |r| {
        Ok(Totals {
            people: z(r, 0),
            visits: z(r, 1),
            pages: z(r, 2),
            ai_user: z(r, 3),
            ai_search: z(r, 4),
            ai_train: z(r, 5),
            previews: z(r, 6),
            other: z(r, 7),
            browsers: z(r, 8),
        })
    })?
    .unwrap_or_default())
}

fn counts(
    conn: &Connection,
    sql: &str,
    w: &Window,
    site: Option<&str>,
) -> Result<Vec<Count>, DbError> {
    rows(conn, sql, params![w.start, w.end, site], |r| {
        Ok(Count {
            label: s(r, 0),
            count: z(r, 1),
        })
    })
}

/// Everything recorded in the chart window, in total and per domain. With a `site` filter
/// only that site counts and the per-domain list is empty; connections that never made a
/// request count with no site (`none`).
fn recorded(
    conn: &Connection,
    w: &Window,
    site: Option<&str>,
    known: &[db::Site],
) -> Result<(Recorded, Vec<DomainActivity>), DbError> {
    let (start, end) = (w.chart_start, w.chart_end());
    let slot = |b: i64| usize::try_from(b).ok().filter(|i| *i < w.buckets);
    let mut all = Lines::new(w.buckets);
    let mut per: Vec<(String, Lines)> = Vec::new();
    let mut add = |name: String, kind: i64, i: usize, count: i64| {
        all.add(kind, i, count);
        if site.is_none() {
            match per.iter_mut().find(|p| p.0 == name) {
                Some(p) => p.1.add(kind, i, count),
                None => {
                    let mut l = Lines::new(w.buckets);
                    l.add(kind, i, count);
                    per.push((name, l));
                }
            }
        }
    };
    let sql = format!(
        "SELECT CASE WHEN site IS NULL OR site = '' THEN '{}' ELSE site END, (ts - ?1) / ?3, \
         {LINE_SQL}, COUNT(*) FROM requests WHERE ts >= ?1 AND ts < ?2 \
         AND (?4 IS NULL OR site = ?4) GROUP BY 1, 2, 3",
        db::NO_SITE
    );
    {
        let mut stmt = conn.prepare_cached(&sql)?;
        let mut q = stmt.query(params![start, end, w.bucket, site])?;
        while let Some(r) = q.next()? {
            if let Some(i) = slot(z(r, 1)) {
                add(s(r, 0).unwrap_or_default(), z(r, 2), i, z(r, 3));
            }
        }
    }
    if site.is_none_or(|s| s == db::NO_SITE) {
        let mut stmt = conn.prepare_cached(
            "SELECT (ts - ?1) / ?3, COUNT(*) FROM connections WHERE ts >= ?1 AND ts < ?2 GROUP BY 1",
        )?;
        let mut q = stmt.query(params![start, end, w.bucket])?;
        while let Some(r) = q.next()? {
            if let Some(i) = slot(z(r, 0)) {
                add(db::NO_SITE.to_string(), 4, i, z(r, 1));
            }
        }
    }
    let mut domains = Vec::new();
    if site.is_none() && !per.is_empty() {
        let people: BTreeMap<String, (i64, i64)> = rows(
            conn,
            &format!(
                "SELECT site, COUNT(DISTINCT CASE WHEN agent_class = 'human' THEN {PERSON} END), \
                 SUM(agent_class = 'human' AND kind = 'page') FROM requests \
                 WHERE ts >= ?1 AND ts < ?2 AND site IS NOT NULL GROUP BY site"
            ),
            params![start, end],
            |r| Ok((s(r, 0).unwrap_or_default(), (z(r, 1), z(r, 2)))),
        )?
        .into_iter()
        .collect();
        for (name, lines) in per {
            let total = lines.total();
            if total <= 0 {
                continue;
            }
            let (people, pages) = people.get(&name).copied().unwrap_or((0, 0));
            let domain = match known.iter().find(|k| k.name == name) {
                Some(k) => k.label().to_string(),
                None if name == db::NO_SITE => db::NO_SITE_LABEL.to_string(),
                None => name.clone(),
            };
            domains.push(DomainActivity {
                site: name,
                domain,
                total,
                people,
                pages,
                lines,
            });
        }
        domains.sort_by(|a, b| {
            (a.site == db::NO_SITE)
                .cmp(&(b.site == db::NO_SITE))
                .then(b.total.cmp(&a.total))
                .then_with(|| a.domain.cmp(&b.domain))
        });
    }
    Ok((
        Recorded {
            bucket_seconds: w.bucket / 1_000_000,
            starts: (0..w.buckets)
                .map(|i| w.bucket_start(i) / 1_000_000)
                .collect(),
            lines: all,
        },
        domains,
    ))
}

/// Gathers everything the overview or a site page shows.
pub fn gather(
    conn: &Connection,
    site: Option<&str>,
    range: Range,
    now: i64,
) -> Result<Overview, DbError> {
    let w = range.window(now);
    let p = params![w.start, w.end, site];
    let totals = totals(conn, w.start, w.end, site)?;
    let previous = Some(self::totals(conn, w.previous.0, w.previous.1, site)?);
    let known = db::sites(conn)?;
    let (activity, domains) = recorded(conn, &w, site, &known)?;

    let mut people = vec![0i64; w.buckets];
    let mut browsers = vec![0i64; w.buckets];
    let mut machines = vec![0i64; w.buckets];
    let sql = "SELECT ts, CASE agent_class WHEN 'human' THEN 1 WHEN 'browser' THEN 2 ELSE 0 END FROM requests \
         WHERE ts >= ?4 AND ts < ?2 AND (?3 IS NULL OR site = ?3) AND COALESCE(kind, '') != 'asset'"
        .to_string();
    {
        let mut stmt = conn.prepare_cached(&sql)?;
        let mut q = stmt.query(params![w.start, w.end, site, w.chart_start])?;
        while let Some(r) = q.next()? {
            if let Some(i) = w.slot(z(r, 0)) {
                let target = match z(r, 1) {
                    1 => &mut people,
                    2 => &mut browsers,
                    _ => &mut machines,
                };
                if let Some(slot) = target.get_mut(i) {
                    *slot += 1;
                }
            }
        }
    }
    let series = TimeSeries {
        bucket_seconds: w.bucket / 1_000_000,
        starts: (0..w.buckets)
            .map(|i| w.bucket_start(i) / 1_000_000)
            .collect(),
        people,
        browsers,
        machines,
    };

    let mut sites: Vec<SiteCard> = rows(
        conn,
        &format!(
            "SELECT site, COUNT(DISTINCT CASE WHEN agent_class = 'human' THEN {PERSON} END), \
             SUM(agent_class = 'human' AND kind = 'page'), \
             SUM({MACHINE}) \
             FROM requests WHERE {SCOPE} AND site IS NOT NULL GROUP BY site ORDER BY 2 DESC, 4 DESC",
            MACHINE = db::MACHINE_SQL
        ),
        p,
        |r| {
            Ok(SiteCard {
                site: s(r, 0).unwrap_or_default(),
                people: z(r, 1),
                pages: z(r, 2),
                machine_fetches: z(r, 3),
                trend: vec![0; w.buckets],
            })
        },
    )?;
    {
        let index: BTreeMap<String, usize> = sites
            .iter()
            .enumerate()
            .map(|(i, c)| (c.site.clone(), i))
            .collect();
        let mut stmt = conn.prepare_cached(
            "SELECT site, ts FROM requests WHERE ts >= ?1 AND ts < ?2 AND (?3 IS NULL OR site = ?3) \
             AND agent_class = 'human' AND kind = 'page'",
        )?;
        let mut q = stmt.query(params![w.chart_start, w.end, site])?;
        while let Some(r) = q.next()? {
            let (Some(name), Some(i)) = (s(r, 0), w.slot(z(r, 1))) else {
                continue;
            };
            if let Some(card) = index.get(&name).and_then(|&k| sites.get_mut(k))
                && let Some(v) = card.trend.get_mut(i)
            {
                *v += 1;
            }
        }
    }

    let top_pages = rows(
        conn,
        &format!(
            "SELECT site, path, COUNT(*), COUNT(DISTINCT {PERSON}) FROM requests \
             WHERE {SCOPE} AND agent_class = 'human' AND kind = 'page' \
             GROUP BY site, path ORDER BY 3 DESC, 4 DESC LIMIT 12"
        ),
        p,
        |r| {
            Ok(PageRow {
                site: s(r, 0),
                path: s(r, 1),
                reads: z(r, 2),
                people: z(r, 3),
            })
        },
    )?;

    let linking_sites = counts(
        conn,
        &format!(
            "SELECT referer_host, COUNT(DISTINCT {PERSON}) FROM requests \
             WHERE {SCOPE} AND agent_class = 'human' AND kind = 'page' \
             AND referer_host IS NOT NULL AND referer_host != '' \
             AND referer_host != COALESCE(host, '') AND 'www.' || referer_host != COALESCE(host, '') \
             AND referer_host != 'www.' || COALESCE(host, '') \
             GROUP BY referer_host ORDER BY 2 DESC LIMIT 12"
        ),
        &w,
        site,
    )?;

    let source_kinds = counts(
        conn,
        &format!(
            "SELECT referer_kind, COUNT(DISTINCT {PERSON}) FROM requests WHERE {SCOPE} \
             AND agent_class = 'human' AND kind = 'page' AND referer_kind IS NOT NULL \
             AND referer_kind != 'self' GROUP BY 1 ORDER BY 2 DESC"
        ),
        &w,
        site,
    )?;
    let mut arrivals = Arrivals::default();
    for c in counts(
        conn,
        &format!(
            "SELECT sec_fetch_site, COUNT(*) FROM requests WHERE {SCOPE} AND agent_class = 'human' \
             AND kind = 'page' AND (sec_fetch_mode IS NULL OR sec_fetch_mode = 'navigate') \
             AND (sec_fetch_site IS NULL OR sec_fetch_site NOT IN ('same-origin', 'same-site')) \
             GROUP BY sec_fetch_site"
        ),
        &w,
        site,
    )? {
        match c.label.as_deref() {
            Some("none") => arrivals.typed_or_bookmarked += c.count,
            Some("cross-site") => arrivals.linked += c.count,
            _ => arrivals.unknown += c.count,
        }
    }

    let campaigns = rows(
        conn,
        &format!(
            "SELECT utm_source, utm_medium, utm_campaign, COUNT(DISTINCT {PERSON}) FROM requests \
             WHERE {SCOPE} AND agent_class = 'human' \
             AND (utm_source IS NOT NULL OR utm_medium IS NOT NULL OR utm_campaign IS NOT NULL) \
             GROUP BY 1, 2, 3 ORDER BY 4 DESC LIMIT 10"
        ),
        p,
        |r| {
            Ok(Campaign {
                source: s(r, 0),
                medium: s(r, 1),
                campaign: s(r, 2),
                people: z(r, 3),
            })
        },
    )?;

    let countries = counts(
        conn,
        &format!(
            "SELECT country, COUNT(DISTINCT {PERSON}) FROM requests WHERE {SCOPE} \
             AND agent_class = 'human' GROUP BY country ORDER BY 2 DESC LIMIT 12"
        ),
        &w,
        site,
    )?;
    let cities = rows(
        conn,
        &format!(
            "SELECT city, MAX(region), country, COUNT(DISTINCT {PERSON}) FROM requests WHERE {SCOPE} \
             AND agent_class = 'human' AND city IS NOT NULL GROUP BY city, country ORDER BY 4 DESC LIMIT 12"
        ),
        p,
        |r| {
            Ok(City {
                city: s(r, 0),
                region: s(r, 1),
                country: s(r, 2),
                people: z(r, 3),
            })
        },
    )?;

    let mut devices: BTreeMap<String, i64> = BTreeMap::new();
    let mut browsers: BTreeMap<String, i64> = BTreeMap::new();
    let mut systems: BTreeMap<String, i64> = BTreeMap::new();
    for (d, b, o, c) in rows(
        conn,
        &format!(
            "SELECT device, browser, os, COUNT(DISTINCT {PERSON}) FROM requests WHERE {SCOPE} \
             AND agent_class = 'human' GROUP BY 1, 2, 3"
        ),
        p,
        |r| Ok((s(r, 0), s(r, 1), s(r, 2), z(r, 3))),
    )? {
        *devices
            .entry(html::device(d.as_deref()).unwrap_or("unknown").to_string())
            .or_default() += c;
        *browsers
            .entry(b.unwrap_or_else(|| "unknown".into()))
            .or_default() += c;
        *systems
            .entry(o.unwrap_or_else(|| "unknown".into()))
            .or_default() += c;
    }
    let sorted = |m: BTreeMap<String, i64>| {
        let mut v: Vec<Count> = m
            .into_iter()
            .map(|(k, c)| Count {
                label: Some(k),
                count: c,
            })
            .collect();
        v.sort_by_key(|x| std::cmp::Reverse(x.count));
        v.truncate(10);
        v
    };

    let latest = latest(conn, site, 25)?;

    let mut out = Overview {
        range: range.key(),
        recording_note: crate::hands::since_note(conn, w.start)?,
        site: site.map(str::to_string),
        domain: site.map(|name| {
            known
                .iter()
                .find(|k| k.name == name)
                .map_or_else(|| name.to_string(), |k| k.label().to_string())
        }),
        generated_ts: now / 1_000_000,
        totals,
        previous,
        series,
        activity,
        domains,
        sites,
        top_pages,
        linking_sites,
        source_kinds,
        arrivals,
        campaigns,
        countries,
        cities,
        devices: sorted(devices),
        browsers: sorted(browsers),
        systems: sorted(systems),
        latest,
        entry_pages: None,
        exit_pages: None,
        pages_per_visit: None,
        files: None,
        media: None,
    };

    if site.is_some() {
        let vscope = "started_ts >= ?1 AND started_ts < ?2 AND site = ?3 AND agent_class = 'human'";
        out.entry_pages = Some(counts(
            conn,
            &format!(
                "SELECT entry_path, COUNT(*) FROM visits WHERE {vscope} GROUP BY 1 ORDER BY 2 DESC LIMIT 10"
            ),
            &w,
            site,
        )?);
        out.exit_pages = Some(counts(
            conn,
            &format!(
                "SELECT exit_path, COUNT(*) FROM visits WHERE {vscope} GROUP BY 1 ORDER BY 2 DESC LIMIT 10"
            ),
            &w,
            site,
        )?);
        out.pages_per_visit = Some(counts(
            conn,
            &format!(
                "SELECT CASE WHEN pages <= 1 THEN '1' WHEN pages = 2 THEN '2' WHEN pages = 3 THEN '3' \
                 WHEN pages <= 5 THEN '4–5' WHEN pages <= 10 THEN '6–10' ELSE '11+' END AS b, COUNT(*) \
                 FROM visits WHERE {vscope} GROUP BY b"
            ),
            &w,
            site,
        )?);
        out.files = Some(rows(
            conn,
            &format!(
                "SELECT path, MAX(content_type), COUNT(*), COUNT(DISTINCT {PERSON}), SUM(resp_bytes), \
                 SUM(resp_completed = 0) FROM requests WHERE {SCOPE} AND agent_class = 'human' AND ({FILE_SQL}) \
                 GROUP BY path ORDER BY 4 DESC, 3 DESC LIMIT 20"
            ),
            p,
            |r| {
                Ok(FileRow {
                    path: s(r, 0),
                    content_type: s(r, 1),
                    fetches: z(r, 2),
                    people: z(r, 3),
                    bytes: z(r, 4),
                    abandoned: z(r, 5),
                })
            },
        )?);
        out.media = Some(media_progress(conn, &w, site)?);
    }
    Ok(out)
}

const FILE_SQL: &str = "kind IN ('download', 'media') OR content_type LIKE 'audio/%' \
    OR content_type LIKE 'video/%' OR content_type = 'application/pdf' \
    OR content_type IN ('application/zip', 'application/gzip', 'application/x-tar', 'application/epub+zip', 'application/octet-stream')";

const MEDIA_SQL: &str = "content_type LIKE 'audio/%' OR content_type LIKE 'video/%' \
    OR content_type = 'application/pdf' OR kind = 'media' \
    OR lower(path) LIKE '%.pdf' OR lower(path) LIKE '%.mp4' OR lower(path) LIKE '%.m4a' \
    OR lower(path) LIKE '%.mp3' OR lower(path) LIKE '%.webm' OR lower(path) LIKE '%.mov'";

/// Latest activity, assets left out.
pub fn latest(conn: &Connection, site: Option<&str>, limit: i64) -> Result<Vec<Activity>, DbError> {
    rows(
        conn,
        "SELECT id, ts, site, path, status, kind, agent_class, agent_name, browser, os, device, \
         country, city, referer_host, visit_id, host, crawler_verdict, crawler_operator FROM requests \
         WHERE (?1 IS NULL OR site = ?1) AND COALESCE(kind, '') != 'asset' ORDER BY ts DESC LIMIT ?2",
        params![site, limit],
        |r| {
            Ok(Activity {
                id: s(r, 0).unwrap_or_default(),
                ts: z(r, 1),
                site: s(r, 2),
                path: s(r, 3),
                status: n(r, 4),
                kind: s(r, 5),
                agent_class: s(r, 6),
                agent_name: s(r, 7),
                browser: s(r, 8),
                os: s(r, 9),
                device: s(r, 10),
                country: s(r, 11),
                city: s(r, 12),
                referer_host: s(r, 13),
                visit_id: s(r, 14),
                host: s(r, 15),
                crawler_verdict: s(r, 16),
                crawler_operator: s(r, 17),
            })
        },
    )
}

/// Parses the first range of a `Range: bytes=...` header into (start, end inclusive),
/// resolving suffix ranges against `size` when known.
pub fn parse_range(header: &str, size: Option<i64>) -> Option<(i64, Option<i64>)> {
    let spec = header.trim().strip_prefix("bytes=")?;
    let first = spec.split(',').next()?.trim();
    let (a, b) = first.split_once('-')?;
    let (a, b) = (a.trim(), b.trim());
    if a.is_empty() {
        let suffix: i64 = b.parse().ok()?;
        let size = size?;
        return Some(((size - suffix).max(0), Some(size - 1)));
    }
    let start: i64 = a.parse().ok()?;
    let end = if b.is_empty() { None } else { b.parse().ok() };
    if start < 0 || end.is_some_and(|e| e < start) {
        return None;
    }
    Some((start, end))
}

/// Total size from a `Content-Range: bytes a-b/total` response header.
fn content_range_total(v: &str) -> Option<i64> {
    v.rsplit('/').next()?.trim().parse().ok()
}

/// Share of a file covered by the union of byte intervals.
pub fn covered(mut spans: Vec<(i64, i64)>, size: i64) -> f64 {
    if size <= 0 {
        return 0.0;
    }
    spans.sort();
    let mut total = 0i64;
    let mut cur: Option<(i64, i64)> = None;
    for (a, b) in spans {
        let (a, b) = (a.clamp(0, size), b.clamp(0, size));
        if b <= a {
            continue;
        }
        match cur {
            Some((ca, cb)) if a <= cb => cur = Some((ca, cb.max(b))),
            Some((ca, cb)) => {
                total += cb - ca;
                cur = Some((a, b));
            }
            None => cur = Some((a, b)),
        }
    }
    if let Some((ca, cb)) = cur {
        total += cb - ca;
    }
    (total as f64 / size as f64).clamp(0.0, 1.0)
}

pub fn band(share: f64) -> usize {
    match share {
        s if s < 0.10 => 0,
        s if s < 0.25 => 1,
        s if s < 0.50 => 2,
        s if s < 0.75 => 3,
        s if s < 0.95 => 4,
        _ => 5,
    }
}

pub const BANDS: [&str; 6] = ["<10%", "10–25", "25–50", "50–75", "75–95", "95%+"];

struct Fetch {
    visit: String,
    range: Option<String>,
    status: i64,
    bytes: i64,
    completed: bool,
    resp_headers: Option<String>,
}

/// How much of each audio, video or PDF file people actually received, per visit.
fn media_progress(
    conn: &Connection,
    w: &Window,
    site: Option<&str>,
) -> Result<Vec<MediaProgress>, DbError> {
    let sql = format!(
        "SELECT path, COALESCE(visit_id, {PERSON}), range_header, status, resp_bytes, resp_completed, \
         json_extract(raw, '$.resp.headers') FROM requests WHERE {SCOPE} AND agent_class = 'human' \
         AND path IS NOT NULL AND ({MEDIA_SQL}) ORDER BY ts LIMIT 50000"
    );
    let mut by_path: BTreeMap<String, Vec<Fetch>> = BTreeMap::new();
    for (path, f) in rows(conn, &sql, params![w.start, w.end, site], |r| {
        Ok((
            s(r, 0).unwrap_or_default(),
            Fetch {
                visit: s(r, 1).unwrap_or_default(),
                range: s(r, 2),
                status: z(r, 3),
                bytes: z(r, 4),
                completed: n(r, 5) != Some(0),
                resp_headers: s(r, 6),
            },
        ))
    })? {
        by_path.entry(path).or_default().push(f);
    }
    let mut out = Vec::new();
    for (path, fetches) in by_path {
        let mut size: Option<i64> = None;
        for f in &fetches {
            let Some(h) = f.resp_headers.as_deref() else {
                continue;
            };
            let Ok(serde_json::Value::Array(pairs)) = serde_json::from_str::<serde_json::Value>(h)
            else {
                continue;
            };
            for pair in pairs {
                let (Some(k), Some(v)) = (
                    pair.get(0).and_then(|v| v.as_str()),
                    pair.get(1).and_then(|v| v.as_str()),
                ) else {
                    continue;
                };
                if k.eq_ignore_ascii_case("content-range") {
                    size = size.max(content_range_total(v));
                } else if k.eq_ignore_ascii_case("content-length") && f.status == 200 {
                    size = size.max(v.trim().parse().ok());
                }
            }
        }
        if size.is_none() {
            size = fetches
                .iter()
                .filter(|f| f.status == 200 && f.completed)
                .map(|f| f.bytes)
                .max();
        }
        let mut spans: BTreeMap<&str, Vec<(i64, i64)>> = BTreeMap::new();
        let mut furthest = 0i64;
        for f in &fetches {
            if !(200..300).contains(&f.status) {
                continue;
            }
            let start = match (&f.range, f.status) {
                (Some(r), 206) => parse_range(r, size).map(|x| x.0).unwrap_or(0),
                _ => 0,
            };
            let end = start.saturating_add(f.bytes.max(0));
            furthest = furthest.max(end);
            spans
                .entry(f.visit.as_str())
                .or_default()
                .push((start, end));
        }
        let size_known = size;
        let total = size.unwrap_or(furthest);
        if spans.is_empty() || total <= 0 {
            continue;
        }
        let mut bands = [0i64; 6];
        let mut shares: Vec<f64> = Vec::new();
        for (_, v) in spans {
            let share = covered(v, total);
            if let Some(b) = bands.get_mut(band(share)) {
                *b += 1;
            }
            shares.push(share);
        }
        shares.sort_by(|a, b| a.total_cmp(b));
        let median = shares.get(shares.len() / 2).copied().unwrap_or(0.0);
        out.push(MediaProgress {
            path,
            size: size_known,
            people: shares.len() as i64,
            median_share: median,
            bands,
        });
    }
    out.sort_by_key(|x| std::cmp::Reverse(x.people));
    out.truncate(12);
    Ok(out)
}

// ---------------------------------------------------------------- rendering

pub fn render_tiles(o: &Overview, range: Range, site_q: &str) -> String {
    let t = &o.totals;
    let prev = o.previous;
    let note = |now: i64, f: fn(&Totals) -> i64| prev.map(|p| html::delta(now, f(&p), range));
    let r = range.key();
    let mut h = String::from("<div class=\"tiles\">");
    h.push_str(&html::tile(
        t.people,
        "people came",
        "people",
        Some(&format!("/visits?kind=people&amp;range={r}{site_q}")),
        Some(format!(
            "<div class=\"d\">in {} visit{}</div>",
            int(t.visits),
            if t.visits == 1 { "" } else { "s" }
        ))
        .map(|v| v + &note(t.people, |p| p.people).unwrap_or_default()),
    ));
    h.push_str(&html::tile(
        t.pages,
        "pages they read",
        "people",
        Some(&format!("/visits?kind=people&amp;range={r}{site_q}")),
        note(t.pages, |p| p.pages),
    ));
    h.push_str(&html::tile(
        t.browsers,
        "browsers where no hand was seen",
        "browser",
        Some(&format!("/hands?range={r}{site_q}")),
        note(t.browsers, |p| p.browsers),
    ));
    h.push_str(&html::tile(
        t.ai_user,
        "times an AI read a page for someone",
        "ai-user",
        Some(&format!("/machines?range={r}#ai_user")),
        note(t.ai_user, |p| p.ai_user),
    ));
    h.push_str(&html::tile(
        t.ai_train + t.ai_search,
        "AI crawler fetches",
        "ai-train",
        Some(&format!("/machines?range={r}#ai_train")),
        Some(format!(
            "<div class=\"d\">{} training · {} search</div>",
            int(t.ai_train),
            int(t.ai_search)
        )),
    ));
    h.push_str(&html::tile(
        t.previews,
        "link previews (someone shared a link)",
        "preview",
        Some(&format!("/machines?range={r}#preview")),
        note(t.previews, |p| p.previews),
    ));
    h.push_str(&html::tile(
        t.other,
        "everything else: bots, probes, tools, pretenders",
        "machine",
        Some(&format!("/machines?range={r}#other")),
        note(t.other, |p| p.other),
    ));
    h.push_str("</div>");
    h
}

/// The lines of the first chart, in legend order: (class, name, values).
fn named_lines(l: &Lines) -> [(&'static str, &'static str, &[i64]); 6] {
    [
        ("all", "Everything", &l.everything),
        ("people", "People", &l.people),
        ("browser", "Browsers, no hand seen", &l.browsers),
        ("ai", "AI", &l.ai),
        ("other", "Other machines", &l.other_machines),
        ("probe", "Probes and scanners", &l.probes),
    ]
}

/// A [`chart::lines`] chart of `l`: everything underneath, people on top.
fn line_chart(l: &Lines, o: &Overview, small: bool, aria: &str) -> String {
    let named = named_lines(l);
    let order = [0, 4, 3, 5, 2, 1];
    let lines: Vec<Line<'_>> = order
        .iter()
        .filter_map(|&i| named.get(i))
        .map(|(class, name, values)| Line {
            class,
            name,
            values,
        })
        .collect();
    chart::lines(
        &lines,
        Buckets {
            start: o.activity.starts.first().copied().unwrap_or(0),
            seconds: o.activity.bucket_seconds,
        },
        small,
        aria,
    )
}

/// The first chart: every request and silent connection over the range, four ways.
pub fn activity_chart(o: &Overview, range: Range) -> String {
    let l = &o.activity.lines;
    let domain = o.domain.as_deref();
    let no_site = o.site.as_deref() == Some(db::NO_SITE);
    let title = match domain {
        None => "All recorded activity".to_string(),
        Some(_) if no_site => "Recorded activity that reached no site".to_string(),
        Some(d) => format!("Recorded activity on {d}"),
    };
    let (what, rest) = match domain {
        None => (
            "Every request and every connection the servers recorded, across all sites".to_string(),
            "",
        ),
        Some(_) if no_site => (
            "Requests for names the server does not answer for".to_string(),
            " Connections that never asked for anything count here too.",
        ),
        Some(d) => (
            format!("Every request {} answered", esc(d)),
            " Other sites are left out.",
        ),
    };
    let sub = format!(
        "{what}, including images, styles and scripts.{rest} One point is {}.",
        range.point()
    );
    let mut h = format!(
        "<section class=\"card lead\"><h1>{}</h1><p class=\"sub\">{sub}</p>",
        esc(&title)
    );
    if l.total() == 0 {
        h.push_str(&empty(&format!("Nothing was recorded {}.", range.phrase())));
        h.push_str("</section>");
        return h;
    }
    let named = named_lines(l);
    let legend: Vec<(&str, &str, i64)> = named
        .iter()
        .map(|(c, n, v)| (*c, *n, v.iter().sum()))
        .collect();
    h.push_str(&chart::line_legend(&legend));
    h.push_str(&line_chart(
        l,
        o,
        false,
        &format!("{title}, {}, as lines for everything, people, browsers no hand was seen on, AI, other machines, and probes and scanners", range.phrase()),
    ));
    h.push_str(
        "<details class=\"fold read\"><summary>Show the numbers</summary><div class=\"scroll\">\
         <table class=\"t\"><tr><th>Starting</th>",
    );
    for (_, name, _) in &named {
        let _ = write!(h, "<th class=\"n\">{name}</th>");
    }
    h.push_str("</tr>");
    for (i, start) in o.activity.starts.iter().enumerate().rev() {
        let _ = write!(h, "<tr><td>{}</td>", fmt::time_el(start * 1_000_000));
        for (_, _, v) in &named {
            let _ = write!(
                h,
                "<td class=\"n\">{}</td>",
                int(v.get(i).copied().unwrap_or(0))
            );
        }
        h.push_str("</tr>");
    }
    h.push_str("</table></div></details></section>");
    h
}

/// One small chart per domain, busiest first, under the first chart.
fn domain_grid(o: &Overview, range: Range) -> String {
    if o.domains.is_empty() {
        return String::new();
    }
    let mut h = String::from(
        "<section class=\"card\" id=\"domains\"><h2>By domain</h2><p class=\"sub\">The same lines for each \
         domain, busiest first. Each chart has its own scale, marked on its left edge: compare the \
         shapes, not the heights.</p><ul class=\"legend ll\">",
    );
    for (class, name, _) in named_lines(&o.activity.lines) {
        let _ = write!(h, "<li>{}{name}</li>", chart::line_key(class));
    }
    h.push_str("</ul><div class=\"doms\">");
    for d in &o.domains {
        let _ = write!(
            h,
            "<article class=\"dom\"><div class=\"dh\"><a class=\"dn\" href=\"/sites/{}?range={}\">{}</a>\
             <span class=\"dt\" title=\"Everything recorded {}\">{}</span></div>\
             <div class=\"ds\">{} {} · {} {}</div>{}</article>",
            url(&d.site),
            range.key(),
            esc(&d.domain),
            range.phrase(),
            int(d.total),
            int(d.people),
            if d.people == 1 { "person" } else { "people" },
            int(d.pages),
            if d.pages == 1 { "page" } else { "pages" },
            line_chart(
                &d.lines,
                o,
                true,
                &format!("Recorded activity for {} {}", d.domain, range.phrase())
            )
        );
    }
    h.push_str("</div></section>");
    h
}

fn top_pages(o: &Overview, range: Range, one_site: bool) -> String {
    let items: Vec<Item> = o
        .top_pages
        .iter()
        .map(|p| {
            let path = p.path.as_deref().unwrap_or("(no path)");
            let site = p.site.as_deref().unwrap_or("");
            let label = if one_site {
                esc(path)
            } else {
                format!("{}<span class=\"faint\"> · {}</span>", esc(path), esc(site))
            };
            Item::new(label, p.reads)
                .title(path)
                .href(format!(
                    "/visits?kind=people&amp;range={}&amp;site={}&amp;path={}",
                    range.key(),
                    url(site),
                    url(path)
                ))
                .extra(format!(
                    "{} {}",
                    int(p.people),
                    if p.people == 1 { "person" } else { "people" }
                ))
        })
        .collect();
    card(
        "Pages people read",
        "Most read first. Tap a page to see who read it.",
        &bars(
            &items,
            "people",
            &format!("No pages were read {}.", range.phrase()),
        ),
    )
}

fn sources(o: &Overview, range: Range, site_q: &str) -> String {
    let a = &o.arrivals;
    let mut body = String::new();
    let split = chart::shares(&[
        ("people", "Followed a link", a.linked),
        ("c2", "Typed or bookmarked", a.typed_or_bookmarked),
        ("machine", "Browser didn't say", a.unknown),
    ]);
    if split.is_empty() {
        body.push_str(&empty(&format!("Nobody arrived {}.", range.phrase())));
    } else {
        body.push_str("<h3>How they arrived</h3>");
        body.push_str(&split);
    }
    let kind = |k: &str| {
        o.source_kinds
            .iter()
            .filter(|c| c.label.as_deref() == Some(k))
            .map(|c| c.count)
            .sum::<i64>()
    };
    let known = ["search", "social", "ai", "email"];
    let rest: i64 = o
        .source_kinds
        .iter()
        .filter(|c| !known.contains(&c.label.as_deref().unwrap_or("")))
        .map(|c| c.count)
        .sum();
    let kinds = chart::shares(&[
        ("people", "Search engines", kind("search")),
        ("c2", "Social and forums", kind("social")),
        ("ai-user", "AI answers", kind("ai")),
        ("c3", "Email", kind("email")),
        ("machine", "Other sites", rest),
    ]);
    if !kinds.is_empty() {
        body.push_str("<h3>Kinds of sites that sent them</h3>");
        body.push_str(&kinds);
    }
    let items: Vec<Item> = o
        .linking_sites
        .iter()
        .map(|c| {
            let host = c.label.as_deref().unwrap_or("");
            Item::new(esc(host), c.count).title(host).href(format!(
                "/visits?kind=people&amp;range={}{site_q}&amp;from={}",
                range.key(),
                url(host)
            ))
        })
        .collect();
    body.push_str("<h3>Sites that sent people</h3>");
    body.push_str(&bars(
        &items,
        "people",
        "No other site sent anyone in this time.",
    ));
    if !o.campaigns.is_empty() {
        body.push_str("<h3>Campaign tags</h3>");
        let items: Vec<Item> = o
            .campaigns
            .iter()
            .map(|c| {
                let parts: Vec<&str> = [
                    c.source.as_deref(),
                    c.medium.as_deref(),
                    c.campaign.as_deref(),
                ]
                .into_iter()
                .flatten()
                .collect();
                Item::new(esc(&parts.join(" · ")), c.people)
            })
            .collect();
        body.push_str(&bars(&items, "people", ""));
    }
    card("Where people came from", "Counted in people.", &body)
}

fn places(o: &Overview, range: Range) -> String {
    let countries: Vec<Item> = o
        .countries
        .iter()
        .map(|c| match c.label.as_deref() {
            Some(code) => Item::new(
                format!("{} {}", fmt::flag(code), esc(&fmt::country(code))),
                c.count,
            ),
            None => Item::new("<span class=\"muted\">Unknown place</span>", c.count),
        })
        .collect();
    let cities: Vec<Item> = o
        .cities
        .iter()
        .map(|c| {
            let label = html::place(c.country.as_deref(), c.region.as_deref(), c.city.as_deref())
                .unwrap_or_default();
            Item::new(esc(&label), c.people)
        })
        .collect();
    let empty_text = format!("Nobody came {}.", range.phrase());
    let mut body = String::from("<h3>Countries</h3>");
    body.push_str(&bars(&countries, "people", &empty_text));
    body.push_str("<h3>Cities</h3>");
    body.push_str(&bars(&cities, "people", "No city could be placed."));
    card(
        "Where people are",
        "Counted in people, from where their network is.",
        &body,
    )
}

fn devices(o: &Overview, range: Range) -> String {
    let list = |v: &[Count]| -> Vec<Item> {
        v.iter()
            .map(|c| {
                let l = c.label.as_deref().unwrap_or("unknown");
                Item::new(
                    if l == "unknown" {
                        "<span class=\"muted\">not known</span>".to_string()
                    } else {
                        esc(l)
                    },
                    c.count,
                )
            })
            .collect()
    };
    let total: i64 = o.devices.iter().map(|c| c.count).sum();
    if total == 0 {
        return card(
            "Devices",
            "",
            &empty(&format!("Nobody came {}.", range.phrase())),
        );
    }
    let get = |k: &str| {
        o.devices
            .iter()
            .filter(|c| c.label.as_deref() == Some(k))
            .map(|c| c.count)
            .sum::<i64>()
    };
    let other = total - get("phone") - get("computer") - get("tablet");
    let mut body = chart::shares(&[
        ("people", "Phones", get("phone")),
        ("c2", "Computers", get("computer")),
        ("c3", "Tablets", get("tablet")),
        ("machine", "Other or unknown", other),
    ]);
    body.push_str("<div class=\"cols\"><div><h3>Browsers</h3>");
    body.push_str(&bars(&list(&o.browsers), "people", ""));
    body.push_str("</div><div><h3>Systems</h3>");
    body.push_str(&bars(&list(&o.systems), "people", ""));
    body.push_str("</div></div>");
    card("Devices", "Counted in people.", &body)
}

/// The live list body, also served alone for the page script to refresh.
pub fn render_latest(items: &[Activity], now: i64) -> String {
    if items.is_empty() {
        return empty("Nothing has happened yet. New activity appears here within seconds.");
    }
    let mut h = String::from("<ul class=\"feed\">");
    for a in items {
        let path = a.path.as_deref().unwrap_or("(no path)");
        let tag = html::agent_tag(
            a.agent_class.as_deref(),
            a.agent_name.as_deref(),
            a.crawler_verdict.as_deref(),
            a.crawler_operator.as_deref(),
        );
        let mut who: Vec<String> = Vec::new();
        if let Some(p) = html::place(a.country.as_deref(), None, a.city.as_deref()) {
            who.push(esc(&p));
        }
        if a.agent_class.as_deref() == Some("human") {
            let dev: Vec<&str> = [html::device(a.device.as_deref()), a.browser.as_deref()]
                .into_iter()
                .flatten()
                .collect();
            if !dev.is_empty() {
                who.push(esc(&dev.join(", ")));
            }
        }
        let bare = |h: &str| h.trim_start_matches("www.").to_ascii_lowercase();
        if let Some(r) = a
            .referer_host
            .as_ref()
            .filter(|r| a.host.as_deref().map(bare) != Some(bare(r)))
        {
            who.push(format!("from {}", esc(r)));
        }
        if let Some(st) = a.status.filter(|s| *s >= 400) {
            who.push(format!("<span class=\"warn\">{st}</span>"));
        }
        let link = match &a.visit_id {
            Some(v) => format!("/visits/{}", url(v)),
            None => format!("/records/{}", url(&a.id)),
        };
        let _ = write!(
            h,
            "<li><div class=\"when\">{}</div><div class=\"what\"><div class=\"p\"><a href=\"{link}\">{}</a>{}</div><div class=\"who\">{tag} {}</div></div></li>",
            fmt::ago_el(now, a.ts),
            esc(&fmt::clip(path, 140)),
            a.site
                .as_deref()
                .map(|s| format!("<span class=\"faint\"> · {}</span>", esc(s)))
                .unwrap_or_default(),
            who.join(" · ")
        );
    }
    h.push_str("</ul>");
    h
}

fn live(o: &Overview, now: i64) -> String {
    let src = match &o.site {
        Some(s) => format!("/live?site={}", url(s)),
        None => "/live".into(),
    };
    card_live(&src, &render_latest(&o.latest, now))
}

fn card_live(src: &str, inner: &str) -> String {
    format!(
        "<section class=\"card wide\"><h2>Happening now</h2><p class=\"sub\">The latest pages and files fetched by anyone. Updates every 10 seconds.</p><div data-live=\"{src}\">{inner}</div></section>"
    )
}

fn files(o: &Overview, range: Range) -> String {
    let Some(files) = &o.files else {
        return String::new();
    };
    let items: Vec<Item> = files
        .iter()
        .map(|f| {
            let path = f.path.as_deref().unwrap_or("");
            let mut extra = format!("{} fetches · {} sent", int(f.fetches), fmt::bytes(f.bytes));
            if f.abandoned > 0 {
                let _ = write!(extra, " · {} stopped early", int(f.abandoned));
            }
            if let Some(ct) = &f.content_type {
                let _ = write!(extra, " · {}", esc(ct));
            }
            Item::new(esc(path), f.people).title(path).extra(extra)
        })
        .collect();
    card(
        "Files people downloaded",
        "Counted in people.",
        &bars(
            &items,
            "people",
            &format!("No files were downloaded {}.", range.phrase()),
        ),
    )
}

fn media(o: &Overview, range: Range) -> String {
    let Some(media) = &o.media else {
        return String::new();
    };
    if media.is_empty() {
        return card(
            "How far people got",
            "For audio, video and PDF files: the share of each file actually delivered to each visit.",
            &empty(&format!(
                "No audio, video or PDF was fetched by people {}.",
                range.phrase()
            )),
        );
    }
    let mut body = String::new();
    for m in media {
        let bins: Vec<(String, i64)> = BANDS
            .iter()
            .zip(m.bands.iter())
            .map(|(l, c)| ((*l).to_string(), *c))
            .collect();
        let _ = write!(
            body,
            "<h3 class=\"mono\" title=\"{}\">{}</h3><p class=\"small muted\">{} {} · typically got {}{}</p>{}",
            esc(&m.path),
            esc(&fmt::clip(&m.path, 80)),
            int(m.people),
            if m.people == 1 { "visit" } else { "visits" },
            fmt::pct(m.median_share, 1.0),
            m.size
                .map(|s| format!(" of {}", fmt::bytes(s)))
                .unwrap_or_else(
                    || " (file size unknown, measured against the furthest byte sent)".into()
                ),
            chart::histogram(&bins, "people")
        );
    }
    card(
        "How far people got",
        "For audio, video and PDF files: how much of each file was delivered per visit. Bars count visits.",
        &body,
    )
}

fn entry_exit(o: &Overview, range: Range) -> String {
    let list = |v: &Option<Vec<Count>>| -> Vec<Item> {
        v.iter()
            .flatten()
            .map(|c| {
                let p = c.label.as_deref().unwrap_or("(unknown)");
                Item::new(esc(p), c.count).title(p)
            })
            .collect()
    };
    let e = format!("No activity {}.", range.phrase());
    let mut h = String::from("<div class=\"cols\">");
    h.push_str(&card(
        "Where visits began",
        "The first page of each visit.",
        &bars(&list(&o.entry_pages), "people", &e),
    ));
    h.push_str(&card(
        "Where visits ended",
        "The last page before they left.",
        &bars(&list(&o.exit_pages), "people", &e),
    ));
    h.push_str("</div>");
    if let Some(ppv) = &o.pages_per_visit {
        let order = ["1", "2", "3", "4–5", "6–10", "11+"];
        let bins: Vec<(String, i64)> = order
            .iter()
            .map(|k| {
                (
                    (*k).to_string(),
                    ppv.iter()
                        .filter(|c| c.label.as_deref() == Some(*k))
                        .map(|c| c.count)
                        .sum(),
                )
            })
            .collect();
        if bins.iter().any(|b| b.1 > 0) {
            h.push_str(&card(
                "Pages per visit",
                "How many pages each visit read.",
                &chart::histogram(&bins, "people"),
            ));
        }
    }
    h
}

/// The overview or site page body: the range switch, the activity chart and the split by
/// domain first, then the numbers and the rest.
pub fn render(o: &Overview, range: Range, now: i64) -> String {
    let site_q = o
        .site
        .as_deref()
        .map(|s| format!("&amp;site={}", url(s)))
        .unwrap_or_default();
    let one = o.site.is_some();
    let base = match &o.site {
        Some(s) => format!("/sites/{}", url(s)),
        None => "/".to_string(),
    };
    let mut h = format!(
        "<div class=\"ranges\">{}</div>",
        html::range_switch(&base, range)
    );
    h.push_str(&activity_chart(o, range));
    if one {
        let _ = write!(
            h,
            "<p class=\"more\"><a href=\"/?range={}#domains\">← All sites, side by side</a></p>",
            range.key()
        );
    } else {
        h.push_str(&domain_grid(o, range));
    }
    let t = &o.totals;
    let sub =
        if t.people + t.pages + t.ai_user + t.ai_search + t.ai_train + t.previews + t.other == 0 {
            format!("No activity {}.", range.phrase())
        } else {
            format!(
                "{} {} read {} {} {}.",
                int(t.people),
                if t.people == 1 { "person" } else { "people" },
                int(t.pages),
                if t.pages == 1 { "page" } else { "pages" },
                range.phrase()
            )
        };
    let _ = write!(h, "<p class=\"lede\">{}</p>", esc(&sub));
    h.push_str(&render_tiles(o, range, &site_q));
    h.push_str(&html::people_note());
    h.push_str(&o.recording_note);
    h.push_str("<div class=\"cols\">");
    h.push_str(&top_pages(o, range, one));
    h.push_str(&sources(o, range, &site_q));
    h.push_str("</div>");
    if one {
        h.push_str(&entry_exit(o, range));
        h.push_str("<div class=\"cols\">");
        h.push_str(&files(o, range));
        h.push_str(&media(o, range));
        h.push_str("</div>");
    }
    h.push_str("<div class=\"cols\">");
    h.push_str(&places(o, range));
    h.push_str(&devices(o, range));
    h.push_str("</div>");
    h.push_str(&live(o, now));
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_headers() {
        assert_eq!(parse_range("bytes=0-", None), Some((0, None)));
        assert_eq!(parse_range("bytes=100-199", None), Some((100, Some(199))));
        assert_eq!(
            parse_range("bytes=-500", Some(1000)),
            Some((500, Some(999)))
        );
        assert_eq!(parse_range("bytes=-500", None), None);
        assert_eq!(parse_range("bytes=5-1", None), None);
        assert_eq!(parse_range("items=0-1", None), None);
        assert_eq!(parse_range("bytes=0-1, 5-9", None), Some((0, Some(1))));
    }

    #[test]
    fn coverage_merges_overlaps() {
        assert_eq!(covered(vec![(0, 50), (25, 75)], 100), 0.75);
        assert_eq!(covered(vec![(0, 10), (90, 200)], 100), 0.2);
        assert_eq!(covered(vec![], 100), 0.0);
        assert_eq!(covered(vec![(0, 10)], 0), 0.0);
        assert_eq!(band(0.05), 0);
        assert_eq!(band(0.96), 5);
        assert_eq!(content_range_total("bytes 0-99/1234"), Some(1234));
        assert_eq!(content_range_total("bytes */*"), None);
    }
}
