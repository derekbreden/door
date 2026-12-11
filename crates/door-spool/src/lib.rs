//! Writing records to a local spool and shipping them to the object store in batches.
//!
//! [`Spool::push`] hands a record's line to a writer thread over a bounded channel. The writer
//! appends lines to an open batch file in the spool directory (`<stem>.open`), syncs it to disk
//! at least once a second, and renames it to `<stem>.ready` once it reaches the size or age
//! limit. An uploader task compresses each ready file with zstd and puts it in the store, then
//! deletes it. A crash leaves `.open` and `.ready` files behind; the next [`Spool::start`] drops
//! any torn final line and ships them.
//!
//! A batch's object key is fixed by its file name (creation time, a random part, and the first
//! record's time), so a file uploaded again after a crash between the put and the delete lands
//! on the same key instead of a second copy.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path as FsPath, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use door_record::Record;
use futures_util::TryStreamExt;
use object_store::path::Path;
use object_store::{ObjectStore, ObjectStoreExt, PutPayload};
use tokio::sync::Notify;

const OPEN_EXT: &str = "open";
const READY_EXT: &str = "ready";
const OBJECT_SUFFIX: &str = ".ndjson.zst";
const ZSTD_LEVEL: i32 = 3;
/// Lines waiting for the writer. Past this, `push` drops instead of waiting.
const CHANNEL_CAPACITY: usize = 8192;
const SYNC_INTERVAL: Duration = Duration::from_secs(1);
/// How many queued lines the writer appends before flushing them to the file.
const DRAIN_LIMIT: usize = 1024;
const INITIAL_BACKOFF: Duration = if cfg!(test) {
    Duration::from_millis(20)
} else {
    Duration::from_secs(1)
};
const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// Repeated errors of one kind are logged at most this often.
const LOG_EVERY: Duration = Duration::from_secs(10);

#[derive(Debug, Clone)]
pub struct SpoolOptions {
    /// Local spool directory.
    pub dir: PathBuf,
    /// Machine name, used in object keys.
    pub node: String,
    /// Key prefix in the store.
    pub prefix: String,
    /// A batch is closed once its uncompressed lines reach this many bytes.
    pub max_batch_bytes: usize,
    /// A batch is closed this long after its first line was written.
    pub max_batch_age: Duration,
    /// Bytes on disk past which new records are dropped.
    pub max_spool_bytes: u64,
}

impl SpoolOptions {
    /// Options with the default limits: `records/v1`, 4 MiB, 15 s, 2 GiB.
    pub fn new(dir: impl Into<PathBuf>, node: impl Into<String>) -> SpoolOptions {
        SpoolOptions {
            dir: dir.into(),
            node: node.into(),
            prefix: "records/v1".into(),
            max_batch_bytes: 4 * 1024 * 1024,
            max_batch_age: Duration::from_secs(15),
            max_spool_bytes: 2 * 1024 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpoolStats {
    /// Records written to a spool file.
    pub records_accepted: u64,
    /// Records lost: the queue or the spool was full, or the file could not be written.
    pub records_dropped: u64,
    pub batches_uploaded: u64,
    pub upload_failures: u64,
    /// Bytes of batch files in the spool directory, shipped or not yet.
    pub bytes_on_disk: u64,
    /// How old the oldest record not yet in the store is, by its own timestamp.
    pub oldest_unshipped_age: Option<Duration>,
}

/// One decoded batch object.
#[derive(Debug, Clone, Default)]
pub struct Batch {
    pub records: Vec<Record>,
    /// Lines that were not a record (torn, not UTF-8, or not valid JSON).
    pub bad_lines: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum SpoolError {
    #[error("{action} {path}: {source}")]
    Io {
        action: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    #[error("object store: {0}")]
    Store(#[from] object_store::Error),
    #[error("decompressing {key}: {source}")]
    Decode { key: String, source: io::Error },
    #[error("not a YYYY-MM-DD day: {0:?}")]
    BadDay(String),
    #[error("background task failed: {0}")]
    Task(String),
}

fn io_err<'a>(action: &'static str, path: &'a FsPath) -> impl FnOnce(io::Error) -> SpoolError + 'a {
    move |source| SpoolError::Io {
        action,
        path: path.to_path_buf(),
        source,
    }
}

/// Writes records to the spool and ships them. Clones share one spool.
#[derive(Clone)]
pub struct Spool {
    inner: Arc<Inner>,
}

struct Inner {
    tx: SyncSender<Msg>,
    shared: Arc<Shared>,
    max_spool_bytes: u64,
    uploader: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        // Without a shutdown, files stay as they are for the next start; only stop the uploader.
        self.shared.close();
    }
}

enum Msg {
    Line { ts: i64, line: String },
    Shutdown(tokio::sync::oneshot::Sender<()>),
}

/// State the writer thread, the uploader task and every `Spool` handle share.
struct Shared {
    dir: PathBuf,
    accepted: AtomicU64,
    dropped: AtomicU64,
    uploaded: AtomicU64,
    failures: AtomicU64,
    bytes_on_disk: AtomicU64,
    /// Batch files on disk not yet in the store, by stem, with their first record's time.
    unshipped: Mutex<BTreeMap<String, i64>>,
    /// A batch became ready.
    ready: Notify,
    /// Shutdown or close: stop waiting.
    wake: Notify,
    closed: AtomicBool,
    last_drop_log_ms: AtomicI64,
}

impl Shared {
    fn new(dir: PathBuf) -> Shared {
        Shared {
            dir,
            accepted: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            uploaded: AtomicU64::new(0),
            failures: AtomicU64::new(0),
            bytes_on_disk: AtomicU64::new(0),
            unshipped: Mutex::new(BTreeMap::new()),
            ready: Notify::new(),
            wake: Notify::new(),
            closed: AtomicBool::new(false),
            last_drop_log_ms: AtomicI64::new(i64::MIN),
        }
    }

    fn unshipped(&self) -> MutexGuard<'_, BTreeMap<String, i64>> {
        self.unshipped.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn add_disk(&self, n: u64) {
        self.bytes_on_disk.fetch_add(n, Ordering::Relaxed);
    }

    fn sub_disk(&self, n: u64) {
        let _ = self
            .bytes_on_disk
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(n))
            });
    }

    fn drop_record(&self, why: &'static str) {
        let total = self
            .dropped
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        let now = now_millis();
        let last = self.last_drop_log_ms.load(Ordering::Relaxed);
        let every = LOG_EVERY.as_millis() as i64;
        if now.saturating_sub(last) >= every
            && self
                .last_drop_log_ms
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            tracing::warn!(why, dropped_total = total, "spool dropped a record");
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.wake.notify_one();
        self.ready.notify_one();
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
}

impl Spool {
    /// Recovers files left by an earlier run, then starts the writer and the uploader.
    pub async fn start(
        store: Arc<dyn ObjectStore>,
        options: SpoolOptions,
    ) -> Result<Spool, SpoolError> {
        tokio::fs::create_dir_all(&options.dir)
            .await
            .map_err(io_err("creating spool directory", &options.dir))?;
        let shared = Arc::new(Shared::new(options.dir.clone()));

        let recovering = shared.clone();
        let recovered = tokio::task::spawn_blocking(move || recover(&recovering))
            .await
            .map_err(|e| SpoolError::Task(e.to_string()))??;
        if recovered > 0 {
            tracing::info!(
                files = recovered,
                bytes = shared.bytes_on_disk.load(Ordering::Relaxed),
                dir = %options.dir.display(),
                "recovered unshipped batches from the spool"
            );
        }

        let (tx, rx) = std::sync::mpsc::sync_channel(CHANNEL_CAPACITY);
        let writer = Writer {
            shared: shared.clone(),
            max_batch_bytes: options.max_batch_bytes.max(1),
            max_batch_age: options.max_batch_age,
            current: None,
            last_error_log: None,
        };
        std::thread::Builder::new()
            .name("door-spool-writer".into())
            .spawn(move || writer.run(rx))
            .map_err(io_err("starting spool writer for", &options.dir))?;

        let uploader = Uploader {
            store,
            shared: shared.clone(),
            prefix: options.prefix.trim_matches('/').to_string(),
            node: key_safe(&options.node),
        };
        let handle = tokio::spawn(uploader.run());
        if recovered > 0 {
            shared.ready.notify_one();
        }

        Ok(Spool {
            inner: Arc::new(Inner {
                tx,
                shared,
                max_spool_bytes: options.max_spool_bytes,
                uploader: Mutex::new(Some(handle)),
            }),
        })
    }

    /// Queues a record for the spool. Never blocks and never fails; what it cannot take is
    /// counted in [`SpoolStats::records_dropped`].
    pub fn push(&self, record: &Record) {
        let shared = &self.inner.shared;
        if shared.bytes_on_disk.load(Ordering::Relaxed) >= self.inner.max_spool_bytes {
            shared.drop_record("spool directory is full");
            return;
        }
        let msg = Msg::Line {
            ts: record.ts,
            line: record.to_line(),
        };
        match self.inner.tx.try_send(msg) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => shared.drop_record("write queue is full"),
            Err(TrySendError::Disconnected(_)) => shared.drop_record("writer has stopped"),
        }
    }

    pub fn stats(&self) -> SpoolStats {
        let shared = &self.inner.shared;
        let oldest = shared.unshipped().values().copied().min();
        let oldest_unshipped_age = oldest.map(|ts| {
            let age_us = door_record::now_micros().saturating_sub(ts).max(0);
            Duration::from_micros(age_us as u64)
        });
        SpoolStats {
            records_accepted: shared.accepted.load(Ordering::Relaxed),
            records_dropped: shared.dropped.load(Ordering::Relaxed),
            batches_uploaded: shared.uploaded.load(Ordering::Relaxed),
            upload_failures: shared.failures.load(Ordering::Relaxed),
            bytes_on_disk: shared.bytes_on_disk.load(Ordering::Relaxed),
            oldest_unshipped_age,
        }
    }

    /// Closes the open batch and uploads what it can before `deadline`. Whatever is left stays
    /// on disk for the next start.
    pub async fn shutdown(self, deadline: Duration) {
        let end = tokio::time::Instant::now() + deadline;
        let shared = self.inner.shared.clone();

        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        let tx = self.inner.tx.clone();
        // The queue may be full; wait for room rather than lose the shutdown.
        let send = tokio::task::spawn_blocking(move || tx.send(Msg::Shutdown(reply_tx)).is_ok());
        let closed_batch = match tokio::time::timeout_at(end, send).await {
            Ok(Ok(true)) => tokio::time::timeout_at(end, reply_rx).await.is_ok(),
            _ => false,
        };
        if !closed_batch {
            tracing::warn!("spool writer did not close its batch before the deadline");
        }

        shared.ready.notify_one();
        shared.wake.notify_one();
        let drained = tokio::time::timeout_at(end, async {
            while !shared.unshipped().is_empty() {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .is_ok();

        shared.close();
        let handle = self
            .inner
            .uploader
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(handle) = handle {
            // An interrupted put is repeated to the same key on the next start.
            handle.abort();
            let _ = handle.await;
        }
        let left = shared.unshipped().len();
        if drained {
            tracing::info!(stats = ?self.stats(), "spool shut down with everything shipped");
        } else {
            tracing::warn!(
                batches_left = left,
                bytes_left = shared.bytes_on_disk.load(Ordering::Relaxed),
                "spool shut down with batches left on disk for the next start"
            );
        }
    }
}

/// A batch file's name: `{created_millis}_{random:012x}_{first_ts_micros}.{open|ready}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct BatchName {
    created_millis: i64,
    random: u64,
    first_ts: i64,
}

impl BatchName {
    fn new(first_ts: i64) -> BatchName {
        // The low bits of a v7 UUID are random.
        let random = (uuid::Uuid::now_v7().as_u128() as u64) & 0xffff_ffff_ffff;
        BatchName {
            created_millis: now_millis(),
            random,
            first_ts,
        }
    }

    fn stem(&self) -> String {
        format!(
            "{}_{:012x}_{}",
            self.created_millis, self.random, self.first_ts
        )
    }

    fn parse(stem: &str) -> Option<BatchName> {
        let mut parts = stem.splitn(3, '_');
        let created_millis = parts.next()?.parse().ok()?;
        let random = u64::from_str_radix(parts.next()?, 16).ok()?;
        let first_ts = parts.next()?.parse().ok()?;
        Some(BatchName {
            created_millis,
            random,
            first_ts,
        })
    }

    fn path(&self, dir: &FsPath, ext: &str) -> PathBuf {
        dir.join(format!("{}.{ext}", self.stem()))
    }

    /// `{prefix}/dt=YYYY-MM-DD/hh=HH/{node}-{created_millis}-{random}.ndjson.zst`, dated by the
    /// first record's time in UTC.
    fn object_key(&self, prefix: &str, node: &str) -> Path {
        let when = time::OffsetDateTime::from_unix_timestamp_nanos(
            i128::from(self.first_ts).saturating_mul(1000),
        )
        .or_else(|_| {
            time::OffsetDateTime::from_unix_timestamp_nanos(
                i128::from(self.created_millis).saturating_mul(1_000_000),
            )
        })
        .unwrap_or_else(|_| time::OffsetDateTime::now_utc());
        let file = format!(
            "dt={:04}-{:02}-{:02}/hh={:02}/{node}-{}-{:012x}{OBJECT_SUFFIX}",
            when.year(),
            u8::from(when.month()),
            when.day(),
            when.hour(),
            self.created_millis,
            self.random,
        );
        if prefix.is_empty() {
            Path::from(file)
        } else {
            Path::from(format!("{prefix}/{file}"))
        }
    }
}

fn split_name(path: &FsPath) -> Option<(BatchName, &str)> {
    let ext = path.extension()?.to_str()?;
    let stem = path.file_stem()?.to_str()?;
    Some((BatchName::parse(stem)?, ext))
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// The node name as it may appear in an object key.
fn key_safe(node: &str) -> String {
    let safe: String = node
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if safe.is_empty() { "node".into() } else { safe }
}

fn sync_dir(dir: &FsPath) {
    if let Err(e) = File::open(dir).and_then(|d| d.sync_all()) {
        tracing::debug!(error = %e, "syncing spool directory");
    }
}

/// Turns every `.open` file into a `.ready` one (dropping a torn final line) and accounts for
/// all batch files on disk. Returns how many there are.
fn recover(shared: &Shared) -> Result<usize, SpoolError> {
    let dir = &shared.dir;
    let entries = fs::read_dir(dir).map_err(io_err("reading spool directory", dir))?;
    let mut count = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        let Some((name, ext)) = split_name(&path) else {
            continue;
        };
        let ready = match ext {
            OPEN_EXT => match recover_open(&path, &name, dir) {
                Ok(Some(ready)) => ready,
                Ok(None) => continue,
                Err(e) => {
                    tracing::error!(error = %e, "recovering spool file; leaving it in place");
                    continue;
                }
            },
            READY_EXT => path,
            _ => continue,
        };
        let size = fs::metadata(&ready).map(|m| m.len()).unwrap_or(0);
        shared.add_disk(size);
        shared.unshipped().insert(name.stem(), name.first_ts);
        count += 1;
    }
    sync_dir(dir);
    Ok(count)
}

/// Cuts a recovered open file back to its last whole line and marks it ready. `None` when
/// nothing whole was left and the file was removed.
fn recover_open(
    path: &FsPath,
    name: &BatchName,
    dir: &FsPath,
) -> Result<Option<PathBuf>, SpoolError> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(io_err("opening", path))?;
    let mut data = Vec::new();
    file.read_to_end(&mut data)
        .map_err(io_err("reading", path))?;
    let keep = whole_lines_len(&data);
    if keep < data.len() {
        tracing::warn!(
            file = %path.display(),
            torn_bytes = data.len() - keep,
            "dropping a torn final line from a recovered spool file"
        );
        file.set_len(keep as u64)
            .map_err(io_err("truncating", path))?;
        file.sync_all().map_err(io_err("syncing", path))?;
    }
    drop(file);
    if keep == 0 {
        fs::remove_file(path).map_err(io_err("removing", path))?;
        return Ok(None);
    }
    let ready = name.path(dir, READY_EXT);
    fs::rename(path, &ready).map_err(io_err("renaming", path))?;
    Ok(Some(ready))
}

/// Length of `data` up to and including its last newline.
fn whole_lines_len(data: &[u8]) -> usize {
    data.iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |i| i.saturating_add(1))
}

struct OpenBatch {
    name: BatchName,
    path: PathBuf,
    file: BufWriter<File>,
    bytes: usize,
    opened: Instant,
    last_sync: Instant,
    synced: bool,
}

/// Runs on its own thread so file writes and syncs never stall the async runtime.
struct Writer {
    shared: Arc<Shared>,
    max_batch_bytes: usize,
    max_batch_age: Duration,
    current: Option<OpenBatch>,
    last_error_log: Option<Instant>,
}

impl Writer {
    fn run(mut self, rx: Receiver<Msg>) {
        loop {
            let msg = match &self.current {
                None => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
                Some(batch) => rx.recv_timeout(self.next_deadline(batch)),
            };
            match msg {
                Ok(Msg::Line { ts, line }) => {
                    self.append(ts, &line);
                    for _ in 0..DRAIN_LIMIT {
                        match rx.try_recv() {
                            Ok(Msg::Line { ts, line }) => self.append(ts, &line),
                            Ok(Msg::Shutdown(reply)) => {
                                self.rotate();
                                let _ = reply.send(());
                                return;
                            }
                            Err(_) => break,
                        }
                    }
                    self.flush();
                }
                Ok(Msg::Shutdown(reply)) => {
                    self.rotate();
                    let _ = reply.send(());
                    return;
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    // Every handle is gone without a shutdown: leave the file open on disk,
                    // as a crash would, for the next start to recover.
                    self.flush();
                    self.sync();
                    return;
                }
            }
            self.tick();
        }
    }

    fn next_deadline(&self, batch: &OpenBatch) -> Duration {
        let now = Instant::now();
        let age_at = batch.opened + self.max_batch_age;
        let at = if batch.synced {
            age_at
        } else {
            age_at.min(batch.last_sync + SYNC_INTERVAL)
        };
        at.saturating_duration_since(now)
    }

    fn tick(&mut self) {
        let Some(batch) = &self.current else {
            return;
        };
        if batch.opened.elapsed() >= self.max_batch_age {
            self.rotate();
        } else if !batch.synced && batch.last_sync.elapsed() >= SYNC_INTERVAL {
            self.sync();
        }
    }

    fn log_error(&mut self, what: &str, error: &io::Error) {
        let due = self
            .last_error_log
            .is_none_or(|at| at.elapsed() >= LOG_EVERY);
        if due {
            self.last_error_log = Some(Instant::now());
            tracing::error!(error = %error, dir = %self.shared.dir.display(), "spool {what}");
        }
    }

    fn open(&mut self, first_ts: i64) -> Option<&mut OpenBatch> {
        if self.current.is_none() {
            let name = BatchName::new(first_ts);
            let path = name.path(&self.shared.dir, OPEN_EXT);
            match OpenOptions::new().create_new(true).append(true).open(&path) {
                Ok(file) => {
                    self.shared.unshipped().insert(name.stem(), first_ts);
                    let now = Instant::now();
                    self.current = Some(OpenBatch {
                        name,
                        path,
                        file: BufWriter::with_capacity(256 * 1024, file),
                        bytes: 0,
                        opened: now,
                        last_sync: now,
                        synced: true,
                    });
                }
                Err(e) => {
                    self.log_error("could not create a batch file", &e);
                    return None;
                }
            }
        }
        self.current.as_mut()
    }

    fn append(&mut self, ts: i64, line: &str) {
        let Some(batch) = self.open(ts) else {
            self.shared.drop_record("batch file could not be created");
            return;
        };
        match batch.file.write_all(line.as_bytes()) {
            Ok(()) => {
                batch.bytes = batch.bytes.saturating_add(line.len());
                batch.synced = false;
                let full = batch.bytes >= self.max_batch_bytes;
                self.shared.accepted.fetch_add(1, Ordering::Relaxed);
                self.shared.add_disk(line.len() as u64);
                if full {
                    self.rotate();
                }
            }
            Err(e) => {
                self.shared.drop_record("batch file could not be written");
                self.log_error("could not write a batch file", &e);
                // Close the batch so a partly written line can only be its last.
                self.rotate();
            }
        }
    }

    fn flush(&mut self) {
        let Some(batch) = self.current.as_mut() else {
            return;
        };
        if let Err(e) = batch.file.flush() {
            self.log_error("could not flush a batch file", &e);
        }
    }

    fn sync(&mut self) {
        let Some(batch) = self.current.as_mut() else {
            return;
        };
        let result = batch
            .file
            .flush()
            .and_then(|()| batch.file.get_ref().sync_data());
        batch.last_sync = Instant::now();
        batch.synced = true;
        if let Err(e) = result {
            self.log_error("could not sync a batch file", &e);
        }
    }

    /// Closes the open batch and marks it ready for the uploader.
    fn rotate(&mut self) {
        let Some(mut batch) = self.current.take() else {
            return;
        };
        let result = batch
            .file
            .flush()
            .and_then(|()| batch.file.get_ref().sync_data());
        if let Err(e) = result {
            self.log_error("could not sync a batch file", &e);
        }
        drop(batch.file);
        let dir = self.shared.dir.clone();
        if batch.bytes == 0 {
            if fs::remove_file(&batch.path).is_ok() {
                self.shared.unshipped().remove(&batch.name.stem());
            }
            return;
        }
        let ready = batch.name.path(&dir, READY_EXT);
        match fs::rename(&batch.path, &ready) {
            Ok(()) => {
                sync_dir(&dir);
                tracing::debug!(file = %ready.display(), bytes = batch.bytes, "batch ready");
                self.shared.ready.notify_one();
            }
            Err(e) => self.log_error("could not mark a batch ready; the next start ships it", &e),
        }
    }
}

struct Uploader {
    store: Arc<dyn ObjectStore>,
    shared: Arc<Shared>,
    prefix: String,
    node: String,
}

impl Uploader {
    async fn run(self) {
        let mut backoff = INITIAL_BACKOFF;
        loop {
            if self.shared.is_closed() {
                return;
            }
            let ready = match self.ready_files().await {
                Ok(ready) => ready,
                Err(e) => {
                    tracing::error!(error = %e, "listing ready batches");
                    Vec::new()
                }
            };
            if ready.is_empty() {
                tokio::select! {
                    _ = self.shared.ready.notified() => {}
                    _ = self.shared.wake.notified() => {}
                    // A rename the writer could not report is still picked up.
                    _ = tokio::time::sleep(Duration::from_secs(30)) => {}
                }
                continue;
            }
            let mut failed = false;
            for name in ready {
                if self.shared.is_closed() {
                    return;
                }
                match self.ship(&name).await {
                    Ok(()) => backoff = INITIAL_BACKOFF,
                    Err(e) => {
                        self.shared.failures.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(
                            error = %e,
                            batch = %name.stem(),
                            retry_in = ?backoff,
                            "batch upload failed; it stays on disk"
                        );
                        failed = true;
                        break;
                    }
                }
            }
            if failed {
                tokio::select! {
                    _ = tokio::time::sleep(backoff) => {}
                    _ = self.shared.wake.notified() => {}
                }
                backoff = backoff.saturating_mul(2).min(MAX_BACKOFF);
            }
        }
    }

    async fn ready_files(&self) -> Result<Vec<BatchName>, SpoolError> {
        let dir = self.shared.dir.clone();
        tokio::task::spawn_blocking(move || {
            let entries = fs::read_dir(&dir).map_err(io_err("reading spool directory", &dir))?;
            let mut names: Vec<BatchName> = entries
                .flatten()
                .filter_map(|entry| {
                    let path = entry.path();
                    let (name, ext) = split_name(&path)?;
                    (ext == READY_EXT).then_some(name)
                })
                .collect();
            names.sort();
            Ok(names)
        })
        .await
        .map_err(|e| SpoolError::Task(e.to_string()))?
    }

    async fn ship(&self, name: &BatchName) -> Result<(), SpoolError> {
        let path = name.path(&self.shared.dir, READY_EXT);
        let mut data = match tokio::fs::read(&path).await {
            Ok(data) => data,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                self.shared.unshipped().remove(&name.stem());
                return Ok(());
            }
            Err(e) => return Err(io_err("reading", &path)(e)),
        };
        let on_disk = data.len() as u64;
        data.truncate(whole_lines_len(&data));
        if !data.is_empty() {
            let lines = data.iter().filter(|&&b| b == b'\n').count();
            let raw_bytes = data.len();
            let compressed =
                tokio::task::spawn_blocking(move || zstd::bulk::compress(&data, ZSTD_LEVEL))
                    .await
                    .map_err(|e| SpoolError::Task(e.to_string()))?
                    .map_err(io_err("compressing", &path))?;
            let key = name.object_key(&self.prefix, &self.node);
            let compressed_bytes = compressed.len();
            self.store.put(&key, PutPayload::from(compressed)).await?;
            tracing::info!(
                %key,
                lines,
                raw_bytes,
                compressed_bytes,
                "uploaded batch"
            );
        }
        match tokio::fs::remove_file(&path).await {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            // Shipped but still on disk: the next attempt puts it to the same key again.
            Err(e) => return Err(io_err("removing shipped batch", &path)(e)),
        }
        self.shared.sub_disk(on_disk);
        self.shared.unshipped().remove(&name.stem());
        self.shared.uploaded.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

/// Fetches one batch object and decodes its records. Lines that are not records are skipped
/// and counted.
pub async fn read_batch(store: &dyn ObjectStore, key: &Path) -> Result<Batch, SpoolError> {
    let compressed = store.get(key).await?.bytes().await?;
    let raw = tokio::task::spawn_blocking(move || zstd::stream::decode_all(&compressed[..]))
        .await
        .map_err(|e| SpoolError::Task(e.to_string()))?
        .map_err(|source| SpoolError::Decode {
            key: key.to_string(),
            source,
        })?;
    Ok(decode_lines(&raw))
}

fn decode_lines(raw: &[u8]) -> Batch {
    let mut batch = Batch::default();
    for line in raw.split(|&b| b == b'\n') {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        match std::str::from_utf8(line).ok().map(Record::from_line) {
            Some(Ok(record)) => batch.records.push(record),
            _ => batch.bad_lines += 1,
        }
    }
    batch
}

/// Lists the batch keys under `prefix` for one UTC day (`YYYY-MM-DD`), sorted.
pub async fn list_day(
    store: &dyn ObjectStore,
    prefix: &str,
    day: &str,
) -> Result<Vec<Path>, SpoolError> {
    let format = time::macros::format_description!("[year]-[month]-[day]");
    if day.len() != 10 || time::Date::parse(day, format).is_err() {
        return Err(SpoolError::BadDay(day.to_string()));
    }
    let prefix = prefix.trim_matches('/');
    let dir = if prefix.is_empty() {
        Path::from(format!("dt={day}"))
    } else {
        Path::from(format!("{prefix}/dt={day}"))
    };
    let mut keys: Vec<Path> = store
        .list(Some(&dir))
        .map_ok(|meta| meta.location)
        .try_filter(|key| std::future::ready(key.as_ref().ends_with(OBJECT_SUFFIX)))
        .try_collect()
        .await?;
    keys.sort();
    Ok(keys)
}

#[cfg(test)]
mod tests;
