//! A short rolling list of full client addresses, kept only on this machine.
//!
//! Records name only the block a client was in. To trace and block an attacker or a runaway
//! scraper, this machine also keeps which connection came from which full address, for a
//! short while, in files under one directory. The files never go to the object store and are
//! deleted by the hour in their name once they are older than the time kept.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::now_micros;

const MICROS_PER_SEC: i64 = 1_000_000;
const HOUR_SECS: i64 = 3_600;
const QUEUE: usize = 8_192;
const FLUSH_EVERY: Duration = Duration::from_secs(2);

/// One remembered connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecentEntry {
    /// Unix microseconds the connection was noted.
    pub ts: i64,
    /// The connection's id as the records give it.
    pub conn_id: String,
    /// The client's full address.
    pub addr: IpAddr,
}

/// Counts since start.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct RecentStatus {
    /// Connections handed to the writer.
    pub noted: u64,
    /// Connections not remembered: the writer had fallen behind or stopped, or a write failed.
    pub dropped: u64,
    /// Hours the list keeps.
    pub keep_hours: u64,
}

enum Msg {
    Entry(RecentEntry),
    Stop,
}

struct Inner {
    tx: mpsc::Sender<Msg>,
    noted: AtomicU64,
    dropped: AtomicU64,
    task: Mutex<Option<JoinHandle<()>>>,
}

/// The rolling list of recent connections. Clones share one writer.
#[derive(Clone)]
pub struct Recent {
    inner: Option<Arc<Inner>>,
    keep: Duration,
}

impl std::fmt::Debug for Recent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Recent")
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

impl Recent {
    /// One file per UTC hour in `dir`. A file is deleted once its hour ended more than `keep`
    /// ago, at start and whenever the hour turns, so nothing older than `keep` plus an hour
    /// is ever on disk. Outside a Tokio runtime this remembers nothing, like [`Recent::off`].
    pub fn start(dir: PathBuf, keep: Duration) -> Recent {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            tracing::warn!("recent addresses started outside a runtime; remembering nothing");
            return Recent { inner: None, keep };
        };
        let (tx, rx) = mpsc::channel(QUEUE);
        let inner = Arc::new(Inner {
            tx,
            noted: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            task: Mutex::new(None),
        });
        let worker = Arc::clone(&inner);
        let handle = runtime.spawn(async move { write_loop(dir, keep, rx, &worker).await });
        *inner.task.lock().unwrap_or_else(PoisonError::into_inner) = Some(handle);
        Recent {
            inner: Some(inner),
            keep,
        }
    }

    /// Remembers nothing.
    pub fn off() -> Recent {
        Recent {
            inner: None,
            keep: Duration::ZERO,
        }
    }

    /// Remembers that connection `conn_id` came from `addr`. Never blocks: when the writer
    /// falls behind, the line is dropped and counted.
    pub fn note(&self, ts_micros: i64, conn_id: &str, addr: IpAddr) {
        let Some(inner) = &self.inner else {
            return;
        };
        let entry = RecentEntry {
            ts: ts_micros,
            conn_id: conn_id.to_string(),
            addr: addr.to_canonical(),
        };
        match inner.tx.try_send(Msg::Entry(entry)) {
            Ok(()) => inner.noted.fetch_add(1, Ordering::Relaxed),
            Err(_) => inner.dropped.fetch_add(1, Ordering::Relaxed),
        };
    }

    /// Counts of connections noted and dropped, and the hours kept.
    pub fn status(&self) -> RecentStatus {
        let keep_hours = self.keep.as_secs() / 3_600;
        match &self.inner {
            Some(inner) => RecentStatus {
                noted: inner.noted.load(Ordering::Relaxed),
                dropped: inner.dropped.load(Ordering::Relaxed),
                keep_hours,
            },
            None => RecentStatus {
                keep_hours,
                ..RecentStatus::default()
            },
        }
    }

    /// Writes out what is buffered and stops the writer. Later notes are dropped.
    pub async fn shutdown(&self) {
        let Some(inner) = &self.inner else {
            return;
        };
        let _ = inner.tx.send(Msg::Stop).await;
        let handle = inner
            .task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(handle) = handle {
            let _ = handle.await;
        }
    }
}

/// `YYYY-MM-DDTHH` of the UTC hour a moment falls in.
fn hour_name(ts_micros: i64) -> Option<String> {
    let at =
        time::OffsetDateTime::from_unix_timestamp(ts_micros.div_euclid(MICROS_PER_SEC)).ok()?;
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour()
    ))
}

/// Unix seconds at which the hour named by a file `YYYY-MM-DDTHH.tsv` begins.
fn hour_of_file(name: &str) -> Option<i64> {
    let stem = name.strip_suffix(".tsv")?;
    let b = stem.as_bytes();
    if b.len() != 13
        || b.get(4) != Some(&b'-')
        || b.get(7) != Some(&b'-')
        || b.get(10) != Some(&b'T')
    {
        return None;
    }
    let digits = |from: usize, to: usize| -> Option<u32> {
        let part = stem.get(from..to)?;
        if !part.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        part.parse().ok()
    };
    let year = i32::try_from(digits(0, 4)?).ok()?;
    let month = time::Month::try_from(u8::try_from(digits(5, 7)?).ok()?).ok()?;
    let day = u8::try_from(digits(8, 10)?).ok()?;
    let hour = i64::from(digits(11, 13)?);
    if hour >= 24 {
        return None;
    }
    let date = time::Date::from_calendar_date(year, month, day).ok()?;
    date.midnight()
        .assume_utc()
        .unix_timestamp()
        .checked_add(hour.checked_mul(HOUR_SECS)?)
}

/// Deletes the hour files in `dir` whose hour ended more than `keep` before `now_micros`.
/// Files with other names are left alone. Returns how many were deleted.
fn prune(dir: &Path, keep: Duration, now_micros: i64) -> std::io::Result<usize> {
    let now = now_micros.div_euclid(MICROS_PER_SEC);
    let keep = i64::try_from(keep.as_secs()).unwrap_or(i64::MAX);
    let mut deleted = 0;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(start) = name.to_str().and_then(hour_of_file) else {
            continue;
        };
        let ended = start.saturating_add(HOUR_SECS);
        if now.saturating_sub(ended) > keep {
            std::fs::remove_file(entry.path())?;
            deleted += 1;
        }
    }
    Ok(deleted)
}

fn prepare_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        builder.mode(0o700);
        builder.create(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
    }
    #[cfg(not(unix))]
    {
        builder.create(dir)
    }
}

fn prune_logged(dir: &Path, keep: Duration) {
    match prune(dir, keep, now_micros()) {
        Ok(0) => {}
        Ok(n) => tracing::info!(files = n, "deleted old recent-address files"),
        Err(err) => tracing::warn!(error = %err, "could not delete old recent-address files"),
    }
}

/// The hour file being appended to.
struct Open {
    hour: String,
    file: tokio::io::BufWriter<tokio::fs::File>,
}

async fn open_hour(dir: &Path, hour: &str) -> std::io::Result<Open> {
    let mut options = tokio::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    options.mode(0o600);
    let file = options.open(dir.join(format!("{hour}.tsv"))).await?;
    Ok(Open {
        hour: hour.to_string(),
        file: tokio::io::BufWriter::new(file),
    })
}

fn line(entry: &RecentEntry) -> String {
    let conn_id: String = entry
        .conn_id
        .chars()
        .map(|c| if c.is_control() { '_' } else { c })
        .collect();
    format!("{}\t{}\t{}\n", entry.ts, conn_id, entry.addr)
}

async fn write_entry(
    dir: &Path,
    open: &mut Option<Open>,
    entry: &RecentEntry,
) -> std::io::Result<()> {
    let Some(hour) = hour_name(entry.ts) else {
        return Err(std::io::Error::other("time out of range"));
    };
    if open.as_ref().is_none_or(|o| o.hour != hour) {
        if let Some(mut old) = open.take() {
            old.file.flush().await?;
        }
        *open = Some(open_hour(dir, &hour).await?);
    }
    match open {
        Some(o) => o.file.write_all(line(entry).as_bytes()).await,
        None => Ok(()),
    }
}

async fn flush(open: &mut Option<Open>) {
    if let Some(o) = open
        && let Err(err) = o.file.flush().await
    {
        tracing::warn!(error = %err, "could not write recent addresses");
    }
}

async fn write_loop(dir: PathBuf, keep: Duration, mut rx: mpsc::Receiver<Msg>, inner: &Inner) {
    if let Err(err) = prepare_dir(&dir) {
        tracing::error!(error = %err, dir = %dir.display(), "cannot create the recent-address directory");
    }
    prune_logged(&dir, keep);
    let mut pruned_hour = hour_name(now_micros());
    let mut open: Option<Open> = None;
    let mut tick = tokio::time::interval(FLUSH_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            msg = rx.recv() => match msg {
                Some(Msg::Entry(entry)) => {
                    if let Err(err) = write_entry(&dir, &mut open, &entry).await {
                        inner.dropped.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(error = %err, "could not write a recent address");
                    }
                }
                Some(Msg::Stop) | None => break,
            },
            _ = tick.tick() => {
                flush(&mut open).await;
                let hour = hour_name(now_micros());
                if hour != pruned_hour {
                    pruned_hour = hour;
                    open = None;
                    prune_logged(&dir, keep);
                }
            }
        }
    }
    flush(&mut open).await;
    rx.close();
}

/// Every remembered connection still on disk in `dir`, oldest first. Lines that do not parse
/// are skipped, and so are files whose names are not hour files. A missing directory holds
/// nothing.
pub fn read_recent(dir: &Path) -> std::io::Result<Vec<RecentEntry>> {
    let listing = match std::fs::read_dir(dir) {
        Ok(listing) => listing,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    let mut files = Vec::new();
    for entry in listing {
        let entry = entry?;
        if let Some(name) = entry.file_name().to_str()
            && hour_of_file(name).is_some()
        {
            files.push((name.to_string(), entry.path()));
        }
    }
    files.sort();
    let mut out = Vec::new();
    for (_, path) in files {
        let bytes = std::fs::read(&path)?;
        let text = String::from_utf8_lossy(&bytes);
        out.extend(text.lines().filter_map(parse_line));
    }
    out.sort_by_key(|e| e.ts);
    Ok(out)
}

fn parse_line(line: &str) -> Option<RecentEntry> {
    let mut parts = line.split('\t');
    let ts = parts.next()?.parse().ok()?;
    let conn_id = parts.next()?.to_string();
    let addr = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(RecentEntry { ts, conn_id, addr })
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: i64 = HOUR_SECS * MICROS_PER_SEC;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn hour_names_round_trip() {
        // 2026-12-11T12:34:56Z
        let ts = 1_796_992_496 * MICROS_PER_SEC;
        assert_eq!(hour_name(ts).as_deref(), Some("2026-12-11T12"));
        assert_eq!(hour_of_file("2026-12-11T12.tsv"), Some(1_796_990_400));
        for bad in [
            "2026-12-11T24.tsv",
            "2026-13-11T12.tsv",
            "2026-12-11T12.txt",
            "2026-12-11 12.tsv",
            "+026-12-11T12.tsv",
            "notes.tsv",
            "2026-12-11T1.tsv",
        ] {
            assert_eq!(hour_of_file(bad), None, "{bad}");
        }
    }

    #[tokio::test]
    async fn notes_come_back_in_order_across_hour_files() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("recent");
        let recent = Recent::start(dir.clone(), Duration::from_secs(48 * 3_600));
        let now = now_micros();
        let earlier = now - HOUR;
        recent.note(earlier, "c1", ip("203.0.113.9"));
        recent.note(earlier + 1, "c2", ip("::ffff:198.51.100.7"));
        recent.note(now, "c3", ip("2001:db8::1"));
        recent.note(now + 1, "c\t4\n", ip("192.0.2.1"));
        recent.shutdown().await;
        recent.note(now + 2, "late", ip("192.0.2.2"));

        let got = read_recent(&dir).unwrap();
        let ids: Vec<&str> = got.iter().map(|e| e.conn_id.as_str()).collect();
        assert_eq!(ids, ["c1", "c2", "c3", "c_4_"]);
        assert_eq!(got[1].addr, ip("198.51.100.7"));
        assert_eq!(got[2].addr, ip("2001:db8::1"));
        assert_eq!(got[0].ts, earlier);
        let mut expected = vec![
            format!("{}.tsv", hour_name(earlier).unwrap()),
            format!("{}.tsv", hour_name(now).unwrap()),
        ];
        expected.dedup();
        assert_eq!(names(&dir), expected);
        assert_eq!(
            recent.status(),
            RecentStatus {
                noted: 4,
                dropped: 1,
                keep_hours: 48
            }
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&dir), 0o700);
            for name in names(&dir) {
                assert_eq!(mode(&dir.join(name)), 0o600);
            }
        }
    }

    #[test]
    fn old_hour_files_are_deleted_and_others_kept() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        for name in [
            "2026-12-09T10.tsv",
            "2026-12-09T11.tsv",
            "2026-12-09T12.tsv",
            "2026-12-11T12.tsv",
            "notes.txt",
            "1999-01-01T00.tsv.bak",
        ] {
            std::fs::write(dir.join(name), "").unwrap();
        }
        // 2026-12-11T12:30Z with 48 hours kept: 2026-12-09T11 ended at 12:00, 48.5 hours ago.
        let now = (1_796_990_400 + 1_800) * MICROS_PER_SEC;
        assert_eq!(prune(dir, Duration::from_secs(48 * 3_600), now).unwrap(), 2);
        assert_eq!(
            names(dir),
            [
                "1999-01-01T00.tsv.bak",
                "2026-12-09T12.tsv",
                "2026-12-11T12.tsv",
                "notes.txt"
            ]
        );
    }

    #[test]
    fn junk_lines_and_unknown_files_are_ignored() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        std::fs::write(
            dir.join("2026-12-11T12.tsv"),
            "5\tb\t192.0.2.5\nnot a line\n7\tc\tnot-an-ip\n8\td\t192.0.2.8\textra\n\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("2026-12-11T11.tsv"),
            b"3\ta\t2001:db8::3\n\xff\xfe\n",
        )
        .unwrap();
        std::fs::write(dir.join("other.tsv"), "1\tz\t192.0.2.1\n").unwrap();
        let got = read_recent(dir).unwrap();
        assert_eq!(
            got,
            vec![
                RecentEntry {
                    ts: 3,
                    conn_id: "a".into(),
                    addr: ip("2001:db8::3")
                },
                RecentEntry {
                    ts: 5,
                    conn_id: "b".into(),
                    addr: ip("192.0.2.5")
                },
            ]
        );
        assert_eq!(read_recent(&dir.join("missing")).unwrap(), Vec::new());
    }

    #[tokio::test]
    async fn off_writes_nothing() {
        let recent = Recent::off();
        recent.note(now_micros(), "c1", ip("192.0.2.1"));
        recent.shutdown().await;
        assert_eq!(recent.status(), RecentStatus::default());
    }
}
