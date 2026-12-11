//! What a machine says about itself at `/-/health` on its own hostname.

use std::net::{IpAddr, Ipv4Addr};

use serde_json::{Value, json};

use crate::serve::{App, Handler};

/// Records waiting longer than this to reach the store mean the machine is not healthy.
const MAX_UNSHIPPED_SECS: u64 = 300;

pub fn report(app: &App) -> Value {
    let mut sites = serde_json::Map::new();
    let mut every_site_ready = true;
    for entry in app.sites.values() {
        if let Handler::Static(site) = &entry.handler {
            let revision = site.revision();
            every_site_ready &= revision.is_some();
            sites.insert(entry.name.clone(), json!(revision));
        }
    }

    let spool = app.spool.stats();
    let unshipped_secs = spool.oldest_unshipped_age.map(|age| age.as_secs());
    let shipping = unshipped_secs.is_none_or(|secs| secs < MAX_UNSHIPPED_SECS);

    let certs: Vec<Value> = app
        .certs
        .all()
        .into_iter()
        .map(|cert| json!({ "names": cert.names, "not_after": cert.not_after, "self_signed": cert.self_signed }))
        .collect();

    let analysis = app.analysis.as_ref().map(|analysis| {
        let status = analysis.status();
        json!({
            "objects": status.objects_ingested,
            "records": status.records,
            "newest_ts": status.newest_record_ts,
            "last_poll_ts": status.last_poll_ts,
            "last_error": status.last_error,
        })
    });

    json!({
        "node": &*app.node,
        "build": app.build,
        "healthy": every_site_ready && shipping,
        "uptime_s": app.started.elapsed().as_secs(),
        "sites": sites,
        "spool": {
            "accepted": spool.records_accepted,
            "dropped": spool.records_dropped,
            "batches_uploaded": spool.batches_uploaded,
            "upload_failures": spool.upload_failures,
            "bytes_on_disk": spool.bytes_on_disk,
            "oldest_unshipped_s": unshipped_secs,
        },
        "certs": certs,
        "analysis": analysis,
        "addresses": {
            // Whether the location files are loaded, judged by an address every edition knows.
            "location": app.locator.origin(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))).is_some(),
            "visitor_key": app.keys.status(),
            "crawler_lists": app.crawlers.status(),
            "recent": app.recent.status(),
        },
    })
}
