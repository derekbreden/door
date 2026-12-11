//! Builds the SQLite analysis database from the record batches in object storage.
//!
//! Batches are zstd-compressed NDJSON at `{prefix}/dt=YYYY-MM-DD/hh=HH/{node}-{unix_millis}-{random}.ndjson.zst`.
//! [`Analysis::start`] opens the database and polls the store; each new object is written in
//! one short transaction, so readers in other processes always see whole batches. The layout of
//! the database is `schema.sql` ([`SCHEMA`]), the contract with the analysis site. A database
//! built to an earlier layout is emptied when opened and rebuilt from the store.
//!
//! Nothing in the database holds a visitor's full address. Records written before version 2
//! still carry one in memory ([`door_record::Conn::v1_ip`]); ingest uses it only for a location
//! lookup and a stand-in that lasts as long as the process, and stores the record re-serialized
//! without it.

#![forbid(unsafe_code)]

mod agent;
mod derive;
pub mod fixtures;
mod geo;
mod ingest;
mod ua;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::TryStreamExt;
use object_store::path::Path as StorePath;
use object_store::{ObjectStore, ObjectStoreExt};
use rusqlite::Connection;

pub use agent::{AgentClass, classify_agent, classify_user_agent, is_probe_path};
pub use derive::{os_guess, referer_kind, request_kind};
pub use geo::{
    ASN_FILE, CITY_FILE, GEO_ATTRIBUTION, GEO_ATTRIBUTION_URL, GeoInfo, Locator, ensure_geo_files,
    network_kind,
};
pub use ingest::VISIT_GAP_US;
pub use ua::{UaInfo, parse_user_agent};

/// The database layout.
pub const SCHEMA: &str = include_str!("../schema.sql");

#[derive(Debug, thiserror::Error)]
pub enum AnalysisError {
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("object store: {0}")]
    Store(#[from] object_store::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("download {url}: {message}")]
    Download { url: String, message: String },
    #[error("background task: {0}")]
    Task(String),
}

#[derive(Debug, Clone)]
pub struct AnalysisOptions {
    pub db_path: PathBuf,
    /// Key prefix of the record batches, default `records/v1`.
    pub prefix: String,
    /// Time between polls of the store, default 15 s.
    pub poll: Duration,
    /// Location lookups for records that arrived without an answer: those written before
    /// version 2, and any whose lookup found nothing. Whoever owns it keeps it fresh with
    /// [`Locator::refresh`]; `None` leaves such records unplaced.
    pub locator: Option<Arc<Locator>>,
}

impl AnalysisOptions {
    pub fn new(db_path: impl Into<PathBuf>) -> AnalysisOptions {
        AnalysisOptions {
            db_path: db_path.into(),
            prefix: "records/v1".into(),
            poll: Duration::from_secs(15),
            locator: None,
        }
    }
}

/// How ingest is going.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    pub objects_ingested: u64,
    /// Records in the ingested objects, duplicates included.
    pub records: u64,
    /// Unix microseconds of the newest record in the database.
    pub newest_record_ts: Option<i64>,
    /// Unix microseconds when the last poll finished.
    pub last_poll_ts: Option<i64>,
    /// The last poll's error, cleared by a poll without one.
    pub last_error: Option<String>,
}

/// What one ingest pass did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IngestReport {
    /// Day prefixes listed.
    pub days_listed: usize,
    pub objects: u64,
    pub records: u64,
    pub requests: u64,
    pub connections: u64,
    /// Records already in the database.
    pub duplicates: u64,
    /// Lines that were not records.
    pub bad_lines: u64,
    /// Objects that could not be fetched; retried next pass.
    pub failed_objects: u64,
}

struct Writer {
    conn: Connection,
    locator: Option<Arc<Locator>>,
}

struct Inner {
    store: Arc<dyn ObjectStore>,
    options: AnalysisOptions,
    writer: Arc<Mutex<Writer>>,
    status: Mutex<Status>,
    pass: tokio::sync::Mutex<()>,
    stopping: AtomicBool,
    stop_tx: tokio::sync::watch::Sender<bool>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

/// The analysis database and the loop that keeps it current.
pub struct Analysis {
    inner: Arc<Inner>,
}

impl Analysis {
    /// Opens (creating if needed) the database and starts the background ingest loop.
    pub async fn start(
        store: Arc<dyn ObjectStore>,
        options: AnalysisOptions,
    ) -> Result<Arc<Analysis>, AnalysisError> {
        let analysis = Analysis::open(store, options).await?;
        let inner = analysis.inner.clone();
        let mut stop_rx = inner.stop_tx.subscribe();
        let handle = tokio::spawn(async move {
            loop {
                if let Err(err) = inner.ingest_once().await {
                    tracing::warn!(%err, "analysis ingest failed");
                }
                tokio::select! {
                    _ = tokio::time::sleep(inner.options.poll) => {}
                    _ = stop_rx.changed() => {}
                }
                if inner.stopping.load(Ordering::Relaxed) {
                    break;
                }
            }
        });
        if let Ok(mut task) = analysis.inner.task.lock() {
            *task = Some(handle);
        }
        Ok(Arc::new(analysis))
    }

    /// Opens the database without starting the loop; [`Analysis::ingest_once`] drives it.
    pub async fn open(
        store: Arc<dyn ObjectStore>,
        options: AnalysisOptions,
    ) -> Result<Analysis, AnalysisError> {
        let db_path = options.db_path.clone();
        let locator = options.locator.clone();
        let (writer, status) = tokio::task::spawn_blocking(move || -> Result<_, AnalysisError> {
            let conn = ingest::open_db(&db_path)?;
            let (objects_ingested, records) = ingest::ingested_totals(&conn)?;
            let newest_record_ts = ingest::newest_ts(&conn)?;
            Ok((
                Writer { conn, locator },
                Status {
                    objects_ingested,
                    records,
                    newest_record_ts,
                    ..Status::default()
                },
            ))
        })
        .await
        .map_err(|e| AnalysisError::Task(e.to_string()))??;
        let (stop_tx, _) = tokio::sync::watch::channel(false);
        Ok(Analysis {
            inner: Arc::new(Inner {
                store,
                options,
                writer: Arc::new(Mutex::new(writer)),
                status: Mutex::new(status),
                pass: tokio::sync::Mutex::new(()),
                stopping: AtomicBool::new(false),
                stop_tx,
                task: Mutex::new(None),
            }),
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.inner.options.db_path
    }

    pub fn status(&self) -> Status {
        self.inner
            .status
            .lock()
            .map(|s| s.clone())
            .unwrap_or_default()
    }

    /// One pass over the store: lists the recent days and ingests every object not yet ingested,
    /// oldest first. Passes never overlap.
    pub async fn ingest_once(&self) -> Result<IngestReport, AnalysisError> {
        self.inner.ingest_once().await
    }

    /// Stops the loop after the object being written, and waits for it.
    pub async fn shutdown(&self) {
        self.inner.stopping.store(true, Ordering::Relaxed);
        let _ = self.inner.stop_tx.send(true);
        let handle = self.inner.task.lock().ok().and_then(|mut t| t.take());
        if let Some(handle) = handle {
            let _ = handle.await;
        }
    }
}

impl Inner {
    async fn with_writer<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Writer) -> Result<T, AnalysisError> + Send + 'static,
    ) -> Result<T, AnalysisError> {
        let writer = self.writer.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = writer
                .lock()
                .map_err(|_| AnalysisError::Task("writer lock poisoned".into()))?;
            f(&mut guard)
        })
        .await
        .map_err(|e| AnalysisError::Task(e.to_string()))?
    }

    async fn ingest_once(&self) -> Result<IngestReport, AnalysisError> {
        let _pass = self.pass.lock().await;
        let result = self.pass_inner().await;
        let totals = self
            .with_writer(|w| {
                Ok((
                    ingest::ingested_totals(&w.conn)?,
                    ingest::newest_ts(&w.conn)?,
                ))
            })
            .await;
        if let Ok(mut status) = self.status.lock() {
            if let Ok(((objects, records), newest)) = totals {
                status.objects_ingested = objects;
                status.records = records;
                status.newest_record_ts = newest;
            }
            status.last_poll_ts = Some(door_record::now_micros());
            status.last_error = match &result {
                Ok(report) if report.failed_objects > 0 => Some(format!(
                    "{} objects could not be fetched",
                    report.failed_objects
                )),
                Ok(_) => None,
                Err(err) => Some(err.to_string()),
            };
        }
        result
    }

    async fn pass_inner(&self) -> Result<IngestReport, AnalysisError> {
        let mut report = IngestReport::default();
        let newest = self.with_writer(|w| ingest::newest_ts(&w.conn)).await?;
        let prefix = self.options.prefix.trim_matches('/').to_string();
        let days = self.days_to_list(&prefix, newest).await?;
        report.days_listed = days.len();

        let mut pending: Vec<(u64, String)> = Vec::new();
        for day in days {
            let day_prefix = format!("{prefix}/dt={day}/");
            let listed: Vec<object_store::ObjectMeta> = self
                .store
                .list(Some(&StorePath::from(day_prefix.as_str())))
                .try_collect()
                .await?;
            let known = {
                let day_prefix = day_prefix.clone();
                self.with_writer(move |w| ingest::ingested_keys(&w.conn, &day_prefix))
                    .await?
            };
            for meta in listed {
                let key = meta.location.to_string();
                if key.ends_with(".ndjson.zst") && !known.contains(&key) {
                    pending.push((key_millis(&key).unwrap_or(u64::MAX), key));
                }
            }
        }
        pending.sort();

        for (_, key) in pending {
            if self.stopping.load(Ordering::Relaxed) {
                break;
            }
            let bytes = match self.store.get(&StorePath::from(key.as_str())).await {
                Ok(got) => match got.bytes().await {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        tracing::warn!(%key, %err, "batch object unreadable");
                        report.failed_objects += 1;
                        continue;
                    }
                },
                Err(err) => {
                    tracing::warn!(%key, %err, "batch object unreadable");
                    report.failed_objects += 1;
                    continue;
                }
            };
            let key_for_write = key.clone();
            let result = self
                .with_writer(move |w| {
                    let Writer { conn, locator } = w;
                    ingest::ingest_object(
                        conn,
                        locator.as_deref(),
                        &key_for_write,
                        &bytes,
                        door_record::now_micros(),
                    )
                })
                .await?;
            if result.bad_lines > 0 {
                tracing::warn!(%key, bad_lines = result.bad_lines, "skipped lines that are not records");
            }
            report.objects += 1;
            report.records += result.records;
            report.requests += result.requests;
            report.connections += result.connections;
            report.duplicates += result.duplicates;
            report.bad_lines += result.bad_lines;
        }
        Ok(report)
    }

    /// The UTC days to list: from the day before the newest record through today. With an
    /// empty database, or a newest record far from today, the `dt=` prefixes are discovered by
    /// listing one level of the store instead.
    async fn days_to_list(
        &self,
        prefix: &str,
        newest: Option<i64>,
    ) -> Result<Vec<String>, AnalysisError> {
        let today = door_record::now_micros().div_euclid(86_400_000_000);
        let from = newest.map(|ts| ts.div_euclid(86_400_000_000) - 1);
        if let Some(from) = from
            && (0..=7).contains(&(today - from))
        {
            return Ok((from..=today)
                .map(|d| derive::day_of(d * 86_400_000_000))
                .collect());
        }
        let listed = self
            .store
            .list_with_delimiter(Some(&StorePath::from(prefix)))
            .await?;
        let mut days: Vec<String> = listed
            .common_prefixes
            .iter()
            .filter_map(|p| {
                p.filename()
                    .and_then(|f| f.strip_prefix("dt="))
                    .map(str::to_string)
            })
            .filter(|day| match (derive::days_from_day(day), from) {
                (Some(d), Some(from)) => d >= from,
                (Some(_), None) => true,
                (None, _) => false,
            })
            .collect();
        days.sort();
        Ok(days)
    }
}

/// The unix milliseconds in a batch key's file name, `{node}-{unix_millis}-{random}.ndjson.zst`.
fn key_millis(key: &str) -> Option<u64> {
    let name = key.rsplit('/').next()?;
    let stem = name.strip_suffix(".ndjson.zst")?;
    let mut parts = stem.rsplitn(3, '-');
    let _random = parts.next()?;
    parts.next()?.parse().ok()
}

#[cfg(test)]
mod tests;
