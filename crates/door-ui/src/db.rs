//! Read-only access to the analysis database, time ranges, and small query helpers.

use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, Params, Row};

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("the analysis database has not been built yet ({0})")]
    Missing(PathBuf),
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("the query took longer than {0} seconds and was stopped")]
    TimedOut(u64),
    #[error("{0}")]
    Rejected(String),
    #[error("{0}")]
    NotFound(String),
    #[error("the database worker stopped unexpectedly")]
    Worker,
}

/// Opens the database for reading only. Writes are refused twice over: by the open flags and
/// by `query_only`.
pub fn open(path: &Path) -> Result<Connection, DbError> {
    if !path.exists() {
        return Err(DbError::Missing(path.to_path_buf()));
    }
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(Duration::from_secs(3))?;
    conn.execute_batch("PRAGMA query_only = 1;")?;
    Ok(conn)
}

/// Runs `f` on a blocking thread with its own read-only connection. A watchdog interrupts the
/// connection once `limit` has passed so a heavy query cannot hold the server.
pub async fn run<T, F>(path: PathBuf, limit: Duration, f: F) -> Result<T, DbError>
where
    T: Send + 'static,
    F: FnOnce(&Connection) -> Result<T, DbError> + Send + 'static,
{
    tokio::task::spawn_blocking(move || with_deadline(&path, limit, f))
        .await
        .map_err(|_| DbError::Worker)?
}

/// The blocking body of [`run`], usable directly from tests and blocking code.
pub fn with_deadline<T, F>(path: &Path, limit: Duration, f: F) -> Result<T, DbError>
where
    F: FnOnce(&Connection) -> Result<T, DbError>,
{
    let conn = open(path)?;
    let handle = conn.get_interrupt_handle();
    let (done, wait) = mpsc::channel::<()>();
    let watchdog = std::thread::spawn(move || {
        if let Err(mpsc::RecvTimeoutError::Timeout) = wait.recv_timeout(limit) {
            handle.interrupt();
            true
        } else {
            false
        }
    });
    let result = f(&conn);
    drop(done);
    let fired = watchdog.join().unwrap_or(false);
    match result {
        Err(DbError::Sqlite(e)) if fired || is_interrupt(&e) => {
            Err(DbError::TimedOut(limit.as_secs().max(1)))
        }
        other => other,
    }
}

fn is_interrupt(e: &rusqlite::Error) -> bool {
    matches!(
        e,
        rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::OperationInterrupted
    )
}

/// Collects every row of a query through `f`.
pub fn rows<T, P, F>(conn: &Connection, sql: &str, params: P, f: F) -> Result<Vec<T>, DbError>
where
    P: Params,
    F: FnMut(&Row<'_>) -> rusqlite::Result<T>,
{
    let mut stmt = conn.prepare_cached(sql)?;
    let out = stmt.query_map(params, f)?.collect::<Result<Vec<_>, _>>()?;
    Ok(out)
}

/// The first row of a query through `f`, or `None`.
pub fn one<T, P, F>(conn: &Connection, sql: &str, params: P, f: F) -> Result<Option<T>, DbError>
where
    P: Params,
    F: FnMut(&Row<'_>) -> rusqlite::Result<T>,
{
    Ok(rows(conn, sql, params, f)?.into_iter().next())
}

/// A text column that may be NULL or hold something other than text.
pub fn s(row: &Row<'_>, i: usize) -> Option<String> {
    match row.get_ref(i).ok()? {
        ValueRef::Text(t) => Some(String::from_utf8_lossy(t).into_owned()),
        ValueRef::Integer(n) => Some(n.to_string()),
        ValueRef::Real(r) => Some(r.to_string()),
        ValueRef::Blob(b) => Some(String::from_utf8_lossy(b).into_owned()),
        ValueRef::Null => None,
    }
    .filter(|v| !v.is_empty())
}

/// An integer column that may be NULL.
pub fn n(row: &Row<'_>, i: usize) -> Option<i64> {
    match row.get_ref(i).ok()? {
        ValueRef::Integer(n) => Some(n),
        ValueRef::Real(r) => Some(r as i64),
        ValueRef::Text(t) => std::str::from_utf8(t).ok()?.trim().parse().ok(),
        _ => None,
    }
}

/// An integer column, zero when NULL.
pub fn z(row: &Row<'_>, i: usize) -> i64 {
    n(row, i).unwrap_or(0)
}

/// Unix microseconds now.
pub fn now_us() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as i64)
        .unwrap_or(0)
}

pub const HOUR: i64 = 3_600_000_000;
pub const DAY: i64 = 24 * HOUR;

/// The time-range switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Range {
    Month,
    Week,
    Day,
}

impl Range {
    /// In the order the switch shows them.
    pub const ALL: [Range; 3] = [Range::Month, Range::Week, Range::Day];

    /// Reads the `range` query value; anything missing or unrecognised means the last 30 days.
    pub fn parse(value: Option<&str>) -> Range {
        match value.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
            Some("24h" | "1d" | "day" | "today") => Range::Day,
            Some("7d" | "week" | "1w") => Range::Week,
            _ => Range::Month,
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Range::Day => "24h",
            Range::Week => "7d",
            Range::Month => "30d",
        }
    }

    /// For the switch: `1 day`.
    pub fn short(self) -> &'static str {
        match self {
            Range::Day => "1 day",
            Range::Week => "7 days",
            Range::Month => "30 days",
        }
    }

    /// For sentences: `in the last 24 hours`.
    pub fn phrase(self) -> &'static str {
        match self {
            Range::Day => "in the last 24 hours",
            Range::Week => "in the last 7 days",
            Range::Month => "in the last 30 days",
        }
    }

    /// What one chart point stands for: `an hour`.
    pub fn point(self) -> &'static str {
        match self {
            Range::Day => "an hour",
            Range::Week => "six hours",
            Range::Month => "a day",
        }
    }

    /// The window and chart buckets for this range. The last bucket holds `now`.
    pub fn window(self, now: i64) -> Window {
        let (bucket, count) = match self {
            Range::Day => (HOUR, 24),
            Range::Week => (6 * HOUR, 28),
            Range::Month => (DAY, 30),
        };
        let end = (now.div_euclid(bucket) + 1) * bucket;
        let start = end - bucket * count;
        Window {
            start,
            end: i64::MAX / 2,
            chart_start: start,
            bucket,
            buckets: count as usize,
            previous: (start - (end - start), start),
        }
    }
}

/// A resolved time window. `start`/`end` bound the query; chart buckets begin at
/// `chart_start`. `previous` is the window of equal length just before, for comparisons.
#[derive(Debug, Clone, Copy)]
pub struct Window {
    pub start: i64,
    pub end: i64,
    pub chart_start: i64,
    pub bucket: i64,
    pub buckets: usize,
    pub previous: (i64, i64),
}

impl Window {
    /// The chart bucket a timestamp falls in, if any.
    pub fn slot(&self, ts: i64) -> Option<usize> {
        if ts < self.chart_start || self.bucket <= 0 {
            return None;
        }
        let i = ((ts - self.chart_start) / self.bucket) as usize;
        (i < self.buckets).then_some(i)
    }

    pub fn bucket_start(&self, i: usize) -> i64 {
        self.chart_start + self.bucket * i as i64
    }

    /// Where the last chart bucket ends.
    pub fn chart_end(&self) -> i64 {
        self.chart_start + self.bucket * self.buckets as i64
    }
}

/// The site name requests for hosts this server does not answer for are recorded under.
pub const NO_SITE: &str = "none";

/// A site as the pages name it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    /// The configured name, as stored in `requests.site` and used in addresses.
    pub name: String,
    /// What people call it: its most requested host, e.g. `shortbigwords.com`.
    pub domain: String,
}

impl Site {
    /// The domain, or plain words for the requests that reached no site.
    pub fn label(&self) -> &str {
        if self.name == NO_SITE {
            NO_SITE_LABEL
        } else {
            &self.domain
        }
    }
}

/// How the pages name requests and connections that reached none of the sites.
pub const NO_SITE_LABEL: &str = "No site: scanners trying the address";

/// Hosts a site's requests named, with how many named each.
type HostCounts = Vec<(String, i64)>;

/// Every site that has answered at least one request, most active first, each with its domain.
pub fn sites(conn: &Connection) -> Result<Vec<Site>, DbError> {
    let pairs = rows(
        conn,
        "SELECT site, host, COUNT(*) FROM requests WHERE site IS NOT NULL AND site != '' GROUP BY site, host",
        [],
        |r| Ok((s(r, 0), s(r, 1), z(r, 2))),
    )?;
    let mut by_site: Vec<(String, i64, HostCounts)> = Vec::new();
    for (site, host, n) in pairs {
        let Some(site) = site else { continue };
        let at = match by_site.iter().position(|e| e.0 == site) {
            Some(i) => i,
            None => {
                by_site.push((site, 0, Vec::new()));
                by_site.len() - 1
            }
        };
        if let Some(e) = by_site.get_mut(at) {
            e.1 += n;
            if let Some(h) = host {
                e.2.push((h, n));
            }
        }
    }
    by_site.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    Ok(by_site
        .into_iter()
        .map(|(name, _, hosts)| Site {
            domain: domain(&hosts).unwrap_or_else(|| name.clone()),
            name,
        })
        .collect())
}

/// A site's domain from the hosts its requests named and how often: the most requested name,
/// without a port, counting `www.example.com` as `example.com`.
pub fn domain(hosts: &[(String, i64)]) -> Option<String> {
    let mut tally: Vec<(String, i64)> = Vec::new();
    for (host, n) in hosts {
        let bare = without_port(host)
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let bare = bare.strip_prefix("www.").unwrap_or(&bare).to_string();
        if bare.is_empty() {
            continue;
        }
        match tally.iter_mut().find(|t| t.0 == bare) {
            Some(t) => t.1 += n,
            None => tally.push((bare, *n)),
        }
    }
    tally
        .into_iter()
        .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)))
        .map(|t| t.0)
}

fn without_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    match host.rsplit_once(':') {
        Some((name, port)) if !name.contains(':') && port.bytes().all(|b| b.is_ascii_digit()) => {
            name
        }
        _ => host,
    }
}

/// SQL expression grouping `agent_class` into what the pages show.
pub const GROUP_SQL: &str = "CASE \
    WHEN agent_class = 'human' THEN 'people' \
    WHEN agent_class = 'browser' THEN 'browser' \
    WHEN agent_class IN ('ai_user','ai_search','ai_train','preview') THEN agent_class \
    ELSE 'other' END";

/// SQL condition for a request or visit that is known to be a machine's: everything but
/// people and the browsers no hand was seen on, which may be either.
pub const MACHINE_SQL: &str = "(agent_class IS NULL OR agent_class NOT IN ('human', 'browser'))";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_parsing() {
        assert_eq!(Range::parse(None), Range::Month);
        assert_eq!(Range::parse(Some("24h")), Range::Day);
        assert_eq!(Range::parse(Some("1d")), Range::Day);
        assert_eq!(Range::parse(Some(" 7D ")), Range::Week);
        assert_eq!(Range::parse(Some("30d")), Range::Month);
        assert_eq!(Range::parse(Some("all")), Range::Month);
        assert_eq!(Range::parse(Some("<script>")), Range::Month);
        for r in Range::ALL {
            assert_eq!(Range::parse(Some(r.key())), r);
        }
        assert_eq!(Range::ALL.map(Range::short), ["30 days", "7 days", "1 day"]);
    }

    #[test]
    fn windows_cover_now() {
        let now = 1_800_000_123_000_000;
        for r in Range::ALL {
            let w = r.window(now);
            assert_eq!(w.slot(now), Some(w.buckets - 1), "{r:?}");
            assert!(w.chart_end() > now);
            assert_eq!(w.previous.1, w.start);
        }
        let w = Range::Day.window(now);
        assert_eq!(w.buckets, 24);
        assert!(w.slot(now - 25 * HOUR).is_none());
        assert_eq!(Range::Month.window(now).buckets, 30);
        assert_eq!(Range::Week.window(now).bucket, 6 * HOUR);
    }

    #[test]
    fn domains_prefer_the_bare_name() {
        let h = |v: &[(&str, i64)]| -> Vec<(String, i64)> {
            v.iter().map(|(a, b)| (a.to_string(), *b)).collect()
        };
        assert_eq!(
            domain(&h(&[
                ("shortbigwords.com", 295),
                ("shortbigwords.com:443", 10),
                ("www.shortbigwords.com", 8)
            ]))
            .as_deref(),
            Some("shortbigwords.com")
        );
        assert_eq!(
            domain(&h(&[("www.example.org", 9), ("example.org:443", 2)])).as_deref(),
            Some("example.org")
        );
        assert_eq!(
            domain(&h(&[("a.example.com", 3), ("b.example.com", 5)])).as_deref(),
            Some("b.example.com")
        );
        assert_eq!(
            domain(&h(&[("[2001:db8::1]:443", 1)])).as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(domain(&[]), None);
    }
}
