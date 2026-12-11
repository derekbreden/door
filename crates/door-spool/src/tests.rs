use super::*;

use std::sync::atomic::AtomicUsize;

use door_record::{Conn, Kind, SCHEMA_VERSION};
use futures_util::stream::BoxStream;
use object_store::memory::InMemory;
use object_store::{
    CopyOptions, GetOptions, GetResult, ListResult, MultipartUpload, ObjectMeta,
    PutMultipartOptions, PutOptions, PutResult,
};

/// 2026-12-11T13:20:00Z in microseconds.
const TS: i64 = 1_796_947_200_000_000 + 13 * 3_600_000_000 + 20 * 60_000_000;

fn record(n: u32, ts: i64) -> Record {
    Record {
        v: SCHEMA_VERSION,
        kind: Kind::Connection,
        id: format!("rec-{n:06}"),
        node: "test".into(),
        ts,
        conn: Conn {
            id: format!("conn-{n}"),
            net: "203.0.113.0/24".into(),
            v1_ip: None,
            port: 40000,
            local_ip: "198.51.100.1".into(),
            local_port: 443,
            accepted_ts: ts,
            seq: 0,
        },
        visitor: None,
        origin: None,
        crawler: None,
        syn: None,
        tls: None,
        h2: None,
        req: None,
        resp: None,
        route: None,
        tcp: None,
        end: None,
    }
}

fn options(dir: &FsPath) -> SpoolOptions {
    let mut options = SpoolOptions::new(dir, "ash");
    options.max_batch_age = Duration::from_secs(3600);
    options
}

async fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn all_keys(store: &dyn ObjectStore) -> Vec<Path> {
    let mut keys: Vec<Path> = store
        .list(None)
        .map_ok(|m| m.location)
        .try_collect()
        .await
        .unwrap();
    keys.sort();
    keys
}

/// Every record id in the store, sorted, with duplicates kept.
async fn stored_ids(store: &dyn ObjectStore) -> Vec<String> {
    let mut ids = Vec::new();
    for key in all_keys(store).await {
        let batch = read_batch(store, &key).await.unwrap();
        assert_eq!(batch.bad_lines, 0, "{key}");
        ids.extend(batch.records.into_iter().map(|r| r.id));
    }
    ids.sort();
    ids
}

fn spool_files(dir: &FsPath) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// An in-memory store whose puts fail while `failures_left` is above zero.
#[derive(Debug)]
struct FlakyStore {
    inner: InMemory,
    failures_left: AtomicUsize,
    puts: AtomicUsize,
}

impl FlakyStore {
    fn new(failures: usize) -> FlakyStore {
        FlakyStore {
            inner: InMemory::new(),
            failures_left: AtomicUsize::new(failures),
            puts: AtomicUsize::new(0),
        }
    }
}

impl std::fmt::Display for FlakyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "FlakyStore")
    }
}

#[async_trait::async_trait]
impl ObjectStore for FlakyStore {
    async fn put_opts(
        &self,
        location: &Path,
        payload: PutPayload,
        opts: PutOptions,
    ) -> object_store::Result<PutResult> {
        self.puts.fetch_add(1, Ordering::SeqCst);
        let failing = self
            .failures_left
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok();
        if failing {
            return Err(object_store::Error::Generic {
                store: "flaky",
                source: "injected failure".into(),
            });
        }
        self.inner.put_opts(location, payload, opts).await
    }

    async fn put_multipart_opts(
        &self,
        location: &Path,
        opts: PutMultipartOptions,
    ) -> object_store::Result<Box<dyn MultipartUpload>> {
        self.inner.put_multipart_opts(location, opts).await
    }

    async fn get_opts(
        &self,
        location: &Path,
        options: GetOptions,
    ) -> object_store::Result<GetResult> {
        self.inner.get_opts(location, options).await
    }

    fn delete_stream(
        &self,
        locations: BoxStream<'static, object_store::Result<Path>>,
    ) -> BoxStream<'static, object_store::Result<Path>> {
        self.inner.delete_stream(locations)
    }

    fn list(&self, prefix: Option<&Path>) -> BoxStream<'static, object_store::Result<ObjectMeta>> {
        self.inner.list(prefix)
    }

    async fn list_with_delimiter(&self, prefix: Option<&Path>) -> object_store::Result<ListResult> {
        self.inner.list_with_delimiter(prefix).await
    }

    async fn copy_opts(
        &self,
        from: &Path,
        to: &Path,
        options: CopyOptions,
    ) -> object_store::Result<()> {
        self.inner.copy_opts(from, to, options).await
    }
}

#[test]
fn batch_names_round_trip_and_key_is_dated_by_first_record() {
    let name = BatchName {
        created_millis: 1_797_100_000_123,
        random: 0xabc,
        first_ts: TS,
    };
    assert_eq!(BatchName::parse(&name.stem()), Some(name));
    assert_eq!(
        name.object_key("records/v1", "ash").as_ref(),
        "records/v1/dt=2026-12-11/hh=13/ash-1797100000123-000000000abc.ndjson.zst"
    );
    assert_eq!(BatchName::parse("nonsense"), None);
    assert_eq!(key_safe("a/b c"), "a_b_c");
}

#[tokio::test]
async fn batches_by_size() {
    let dir = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let line_len = record(0, TS).to_line().len();
    let mut opts = options(dir.path());
    // Two lines fill a batch.
    opts.max_batch_bytes = line_len * 2 - 1;
    let spool = Spool::start(store.clone(), opts).await.unwrap();
    for n in 0..10 {
        spool.push(&record(n, TS));
    }
    wait_for("5 batches", || spool.stats().batches_uploaded == 5).await;

    let keys = list_day(store.as_ref(), "records/v1", "2026-12-11")
        .await
        .unwrap();
    assert_eq!(keys.len(), 5);
    for key in &keys {
        assert!(
            key.as_ref()
                .starts_with("records/v1/dt=2026-12-11/hh=13/ash-")
        );
        assert_eq!(
            read_batch(store.as_ref(), key).await.unwrap().records.len(),
            2
        );
    }
    let expected: Vec<String> = (0..10).map(|n| record(n, TS).id).collect();
    assert_eq!(stored_ids(store.as_ref()).await, expected);

    let stats = spool.stats();
    assert_eq!(stats.records_accepted, 10);
    assert_eq!(stats.records_dropped, 0);
    assert_eq!(stats.bytes_on_disk, 0);
    assert_eq!(stats.oldest_unshipped_age, None);
    assert!(spool_files(dir.path()).is_empty());
    spool.shutdown(Duration::from_secs(5)).await;
}

#[tokio::test]
async fn batches_by_age() {
    let dir = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let mut opts = options(dir.path());
    opts.max_batch_age = Duration::from_millis(200);
    let spool = Spool::start(store.clone(), opts).await.unwrap();
    let started = Instant::now();
    for n in 0..3 {
        spool.push(&record(n, TS));
    }
    wait_for("the batch to age out", || {
        spool.stats().batches_uploaded == 1
    })
    .await;
    assert!(started.elapsed() >= Duration::from_millis(200));
    let keys = all_keys(store.as_ref()).await;
    assert_eq!(keys.len(), 1);
    assert_eq!(
        read_batch(store.as_ref(), &keys[0])
            .await
            .unwrap()
            .records
            .len(),
        3
    );
    spool.shutdown(Duration::from_secs(5)).await;
}

#[tokio::test]
async fn shutdown_ships_the_open_batch() {
    let dir = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let spool = Spool::start(store.clone(), options(dir.path()))
        .await
        .unwrap();
    for n in 0..4 {
        spool.push(&record(n, TS));
    }
    spool.shutdown(Duration::from_secs(5)).await;
    assert_eq!(stored_ids(store.as_ref()).await.len(), 4);
    assert!(spool_files(dir.path()).is_empty());
}

#[tokio::test]
async fn crash_recovery_ships_everything_exactly_once() {
    let dir = tempfile::tempdir().unwrap();

    // First run: the store is down, so everything stays on disk; then the process "dies".
    let down = Arc::new(FlakyStore::new(usize::MAX));
    let line_len = record(0, TS).to_line().len() as u64;
    let mut opts = options(dir.path());
    opts.max_batch_bytes = record(0, TS).to_line().len() * 3;
    let spool = Spool::start(down.clone(), opts.clone()).await.unwrap();
    for n in 0..7 {
        spool.push(&record(n, TS));
    }
    wait_for("records on disk", || {
        spool.stats().bytes_on_disk == 7 * line_len
    })
    .await;
    wait_for("an upload attempt", || down.puts.load(Ordering::SeqCst) > 0).await;
    let stats = spool.stats();
    assert!(stats.oldest_unshipped_age.is_some());
    drop(spool);
    tokio::time::sleep(Duration::from_millis(100)).await;

    let files = spool_files(dir.path());
    assert!(files.iter().any(|f| f.ends_with(".ready")), "{files:?}");
    assert!(files.iter().any(|f| f.ends_with(".open")), "{files:?}");
    assert!(all_keys(down.as_ref()).await.is_empty());

    // Second run against a working store.
    let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let spool = Spool::start(store.clone(), opts.clone()).await.unwrap();
    assert_eq!(spool.stats().bytes_on_disk, 7 * line_len);
    wait_for("recovered batches to ship", || {
        spool.stats().batches_uploaded == 3
    })
    .await;
    let expected: Vec<String> = (0..7).map(|n| record(n, TS).id).collect();
    assert_eq!(stored_ids(store.as_ref()).await, expected);
    assert!(spool_files(dir.path()).is_empty());
    spool.shutdown(Duration::from_secs(5)).await;

    // A third start finds nothing left to send.
    let spool = Spool::start(store.clone(), opts).await.unwrap();
    spool.shutdown(Duration::from_secs(5)).await;
    assert_eq!(stored_ids(store.as_ref()).await, expected);
}

#[tokio::test]
async fn reupload_after_crash_before_delete_lands_on_the_same_key() {
    let dir = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let name = BatchName::new(TS);
    let body = format!("{}{}", record(1, TS).to_line(), record(2, TS).to_line());
    let ready = name.path(dir.path(), READY_EXT);
    fs::write(&ready, &body).unwrap();
    // As if the put had succeeded and the process died before deleting the file.
    let key = name.object_key("records/v1", "ash");
    let compressed = zstd::bulk::compress(body.as_bytes(), ZSTD_LEVEL).unwrap();
    store.put(&key, compressed.into()).await.unwrap();

    let spool = Spool::start(store.clone(), options(dir.path()))
        .await
        .unwrap();
    wait_for("the batch to ship", || spool.stats().batches_uploaded == 1).await;
    assert_eq!(all_keys(store.as_ref()).await, vec![key]);
    assert_eq!(stored_ids(store.as_ref()).await.len(), 2);
    spool.shutdown(Duration::from_secs(5)).await;
}

#[tokio::test]
async fn upload_failures_retry_without_losing_the_batch() {
    let dir = tempfile::tempdir().unwrap();
    let flaky = Arc::new(FlakyStore::new(3));
    let spool = Spool::start(flaky.clone(), options(dir.path()))
        .await
        .unwrap();
    for n in 0..5 {
        spool.push(&record(n, TS));
    }
    // Shut down through a clone so the original can still report its counters.
    spool.clone().shutdown(Duration::from_secs(10)).await;
    let stats = spool.stats();
    assert_eq!(stats.upload_failures, 3);
    assert_eq!(stats.batches_uploaded, 1);
    assert_eq!(flaky.puts.load(Ordering::SeqCst), 4);
    let expected: Vec<String> = (0..5).map(|n| record(n, TS).id).collect();
    assert_eq!(stored_ids(flaky.as_ref()).await, expected);
    assert!(spool_files(dir.path()).is_empty());
}

#[tokio::test]
async fn shutdown_deadline_leaves_batches_for_the_next_start() {
    let dir = tempfile::tempdir().unwrap();
    let down = Arc::new(FlakyStore::new(usize::MAX));
    let spool = Spool::start(down.clone(), options(dir.path()))
        .await
        .unwrap();
    for n in 0..3 {
        spool.push(&record(n, TS));
    }
    spool.shutdown(Duration::from_millis(300)).await;
    let files = spool_files(dir.path());
    assert_eq!(files.len(), 1, "{files:?}");
    assert!(files[0].ends_with(".ready"));

    let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let spool = Spool::start(store.clone(), options(dir.path()))
        .await
        .unwrap();
    spool.shutdown(Duration::from_secs(5)).await;
    assert_eq!(stored_ids(store.as_ref()).await.len(), 3);
}

#[tokio::test]
async fn torn_final_line_is_dropped_on_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let name = BatchName::new(TS);
    let whole = format!("{}{}", record(1, TS).to_line(), record(2, TS).to_line());
    let torn = record(3, TS).to_line();
    let content = format!("{whole}{}", &torn[..torn.len() / 2]);
    fs::write(name.path(dir.path(), OPEN_EXT), content).unwrap();
    // An open file holding nothing but a torn line is removed.
    let empty = BatchName::new(TS);
    fs::write(empty.path(dir.path(), OPEN_EXT), "{\"v\":1,\"ki").unwrap();
    // Files the spool did not write are left alone.
    fs::write(dir.path().join("notes.txt"), "keep me").unwrap();

    let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let spool = Spool::start(store.clone(), options(dir.path()))
        .await
        .unwrap();
    wait_for("the batch to ship", || spool.stats().batches_uploaded == 1).await;
    let keys = all_keys(store.as_ref()).await;
    assert_eq!(keys.len(), 1);
    let batch = read_batch(store.as_ref(), &keys[0]).await.unwrap();
    assert_eq!(batch.bad_lines, 0);
    let ids: Vec<String> = batch.records.into_iter().map(|r| r.id).collect();
    assert_eq!(ids, vec![record(1, TS).id, record(2, TS).id]);
    assert_eq!(spool_files(dir.path()), vec!["notes.txt".to_string()]);
    spool.shutdown(Duration::from_secs(5)).await;
}

#[tokio::test]
async fn full_spool_drops_new_records() {
    let dir = tempfile::tempdir().unwrap();
    let down = Arc::new(FlakyStore::new(usize::MAX));
    let line_len = record(0, TS).to_line().len() as u64;
    let mut opts = options(dir.path());
    opts.max_spool_bytes = line_len * 2;
    let spool = Spool::start(down, opts).await.unwrap();
    spool.push(&record(0, TS));
    spool.push(&record(1, TS));
    wait_for("two records on disk", || {
        spool.stats().bytes_on_disk == 2 * line_len
    })
    .await;
    spool.push(&record(2, TS));
    let stats = spool.stats();
    assert_eq!(stats.records_accepted, 2);
    assert_eq!(stats.records_dropped, 1);
    spool.shutdown(Duration::from_millis(100)).await;
}

async fn put_batch(store: &dyn ObjectStore, key: &str, body: &str) {
    let compressed = zstd::bulk::compress(body.as_bytes(), ZSTD_LEVEL).unwrap();
    store
        .put(&Path::from(key), compressed.into())
        .await
        .unwrap();
}

#[tokio::test]
async fn read_batch_and_list_day_round_trip() {
    let store = InMemory::new();
    let good = format!("{}{}", record(1, TS).to_line(), record(2, TS).to_line());
    let with_bad = format!(
        "{}not json\n\n{}{{\"v\":1",
        record(3, TS).to_line(),
        record(4, TS).to_line()
    );
    put_batch(
        &store,
        "records/v1/dt=2026-12-11/hh=13/ash-2-b.ndjson.zst",
        &good,
    )
    .await;
    put_batch(
        &store,
        "records/v1/dt=2026-12-11/hh=02/ash-1-a.ndjson.zst",
        &with_bad,
    )
    .await;
    put_batch(
        &store,
        "records/v1/dt=2026-12-12/hh=00/ash-3-c.ndjson.zst",
        &good,
    )
    .await;
    put_batch(&store, "records/v1/dt=2026-12-11/hh=13/stray.txt", &good).await;
    put_batch(
        &store,
        "other/dt=2026-12-11/hh=13/ash-4-d.ndjson.zst",
        &good,
    )
    .await;

    let keys = list_day(&store, "records/v1/", "2026-12-11").await.unwrap();
    let keys: Vec<&str> = keys.iter().map(|k| k.as_ref()).collect();
    assert_eq!(
        keys,
        vec![
            "records/v1/dt=2026-12-11/hh=02/ash-1-a.ndjson.zst",
            "records/v1/dt=2026-12-11/hh=13/ash-2-b.ndjson.zst",
        ]
    );

    let batch = read_batch(&store, &Path::from(keys[0])).await.unwrap();
    assert_eq!(batch.records, vec![record(3, TS), record(4, TS)]);
    assert_eq!(batch.bad_lines, 2);
    let batch = read_batch(&store, &Path::from(keys[1])).await.unwrap();
    assert_eq!(batch.records, vec![record(1, TS), record(2, TS)]);
    assert_eq!(batch.bad_lines, 0);

    assert!(matches!(
        list_day(&store, "records/v1", "2026-13-01").await,
        Err(SpoolError::BadDay(_))
    ));
    assert!(matches!(
        list_day(&store, "records/v1", "../x").await,
        Err(SpoolError::BadDay(_))
    ));
    assert!(matches!(
        read_batch(&store, &Path::from("records/v1/missing")).await,
        Err(SpoolError::Store(_))
    ));
    store
        .put(
            &Path::from("garbage.ndjson.zst"),
            b"not zstd".to_vec().into(),
        )
        .await
        .unwrap();
    assert!(matches!(
        read_batch(&store, &Path::from("garbage.ndjson.zst")).await,
        Err(SpoolError::Decode { .. })
    ));
}

#[tokio::test]
async fn works_with_the_local_store() {
    let dir = tempfile::tempdir().unwrap();
    let store = door_store::open(&door_store::StoreConfig::Local {
        dir: dir.path().join("objects"),
    })
    .await
    .unwrap();
    let spool = Spool::start(store.clone(), options(&dir.path().join("spool")))
        .await
        .unwrap();
    for n in 0..3 {
        spool.push(&record(n, TS));
    }
    spool.shutdown(Duration::from_secs(5)).await;
    let keys = list_day(store.as_ref(), "records/v1", "2026-12-11")
        .await
        .unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(
        read_batch(store.as_ref(), &keys[0])
            .await
            .unwrap()
            .records
            .len(),
        3
    );
}
