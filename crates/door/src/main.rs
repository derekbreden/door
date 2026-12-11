//! door: answers for a set of websites, records every connection and request in full, and
//! serves a private analysis site over those records.

mod config;
mod health;
mod record;
mod reshape;
mod serve;

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use tokio::sync::{mpsc, watch};

use crate::config::{Config, Secrets};
use crate::serve::{App, Handler, SiteEntry};

/// How long a machine remembers the full addresses of its recent connections. They are kept
/// on that machine only, so that an attacker or a runaway scraper can be traced and blocked
/// while it is happening, and are stored nowhere else.
const RECENT_KEEP: Duration = Duration::from_secs(48 * 3600);
/// Where they are kept, under the data directory.
const RECENT_DIR: &str = "recent";

/// The release tag this binary was built as. Set by the release build.
pub const BUILD: &str = match option_env!("DOOR_BUILD") {
    Some(build) => build,
    None => "dev",
};

#[derive(Parser)]
#[command(name = "door", version = BUILD, about = "Answers for websites and records every request in full")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the server.
    Serve {
        /// A configuration file to use instead of the one built into this binary.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Install the latest release if it is newer. Exits 10 after installing one.
    SelfUpdate {
        /// A configuration file to use instead of the one built into this binary.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Issue a certificate by DNS through Cloudflare and share it with every machine.
    /// Needs CLOUDFLARE_API_TOKEN. Use it before pointing a hostname at these machines.
    Issue {
        /// A configuration file to use instead of the one built into this binary.
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(required = true)]
        names: Vec<String>,
    },
    /// Read the configuration and report whether it is valid.
    Check {
        /// A configuration file to use instead of the one built into this binary.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Show the full addresses this machine still remembers: the busiest ones, or the one a
    /// connection came from. A machine keeps them for 48 hours and they are stored nowhere
    /// else.
    Recent {
        /// A configuration file to use instead of the one built into this binary.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Show the address of one connection, by its id or the start of its id.
        #[arg(long)]
        conn: Option<String>,
        /// How many addresses to list.
        #[arg(long, default_value_t = 30)]
        top: usize,
    },
    /// Count the stored records that were written before version 2 and still hold a full
    /// address. With --write, rewrite them in place without it. That cannot be undone.
    Reshape {
        /// A configuration file to use instead of the one built into this binary.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Rewrite the batches. Without this, only count.
        #[arg(long)]
        write: bool,
    },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();
    // Several dependencies could each pick a TLS provider; this process uses aws-lc-rs,
    // which offers browsers the post-quantum key exchange they now ask for first.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    match cli.command {
        Command::Serve { config } => runtime.block_on(serve(config)),
        Command::SelfUpdate { config } => runtime.block_on(self_update(config)),
        Command::Issue { config, names } => runtime.block_on(issue(config, names)),
        Command::Check { config } => {
            let config = Config::load(config.as_deref())?;
            println!(
                "ok: {} sites, analysis on {}",
                config.sites.len(),
                config
                    .analysis
                    .as_ref()
                    .map_or("(none)", |a| a.host.as_str())
            );
            Ok(())
        }
        Command::Recent { config, conn, top } => recent(config, conn, top),
        Command::Reshape { config, write } => runtime.block_on(reshape(config, write)),
    }
}

fn when(ts_micros: i64) -> String {
    const FORMAT: &[time::format_description::BorrowedFormatItem<'_>] =
        time::macros::format_description!("[year]-[month]-[day] [hour]:[minute]:[second]");
    time::OffsetDateTime::from_unix_timestamp(ts_micros.div_euclid(1_000_000))
        .ok()
        .and_then(|at| at.format(FORMAT).ok())
        .unwrap_or_else(|| ts_micros.to_string())
}

fn recent(config_path: Option<PathBuf>, conn: Option<String>, top: usize) -> anyhow::Result<()> {
    let config = Config::load(config_path.as_deref())?;
    let dir = config.data_dir.join(RECENT_DIR);
    let entries =
        door_address::read_recent(&dir).with_context(|| format!("reading {}", dir.display()))?;
    if let Some(prefix) = conn {
        let matches: Vec<_> = entries
            .iter()
            .filter(|entry| entry.conn_id.starts_with(&prefix))
            .collect();
        if matches.is_empty() {
            println!("no remembered connection has an id starting with {prefix}");
        }
        for entry in matches {
            println!("{}  {}  {}", when(entry.ts), entry.conn_id, entry.addr);
        }
        return Ok(());
    }
    let mut by_address: HashMap<IpAddr, (u64, i64, i64)> = HashMap::new();
    for entry in &entries {
        let seen = by_address
            .entry(entry.addr)
            .or_insert((0, entry.ts, entry.ts));
        seen.0 += 1;
        seen.1 = seen.1.min(entry.ts);
        seen.2 = seen.2.max(entry.ts);
    }
    let mut rows: Vec<_> = by_address.into_iter().collect();
    rows.sort_by(|a, b| b.1.0.cmp(&a.1.0).then(a.0.cmp(&b.0)));
    println!(
        "{} connections from {} addresses remembered (kept {} hours, times in UTC)",
        entries.len(),
        rows.len(),
        RECENT_KEEP.as_secs() / 3600
    );
    println!(
        "{:>11}  {:<19}  {:<19}  address",
        "connections", "first", "last"
    );
    for (address, (count, first, last)) in rows.into_iter().take(top) {
        println!("{count:>11}  {}  {}  {address}", when(first), when(last));
    }
    Ok(())
}

/// The key prefix the spool ships record batches under.
const RECORDS_PREFIX: &str = "records/v1";

async fn reshape(config_path: Option<PathBuf>, write: bool) -> anyhow::Result<()> {
    let config = Config::load(config_path.as_deref())?;
    let secrets = Secrets::from_env()?;
    let store = open_store(&config, &secrets).await?;
    let geo_dir = config.data_dir.join("geo");
    let locator = Arc::new(
        tokio::task::spawn_blocking(move || door_analysis::Locator::open(&geo_dir)).await?,
    );
    let with = reshape::Replacements {
        locator,
        crawlers: door_address::Crawlers::start(config.data_dir.join("crawlers")),
        keys: door_address::VisitorKeys::local(),
    };
    let lists = with.crawlers.status();
    println!(
        "crawler lists held: {} of {}; location data loaded: {}",
        lists.lists,
        lists.expected,
        with.locator.origin(IpAddr::from([8, 8, 8, 8])).is_some()
    );
    let counts = reshape::reshape_store(store.as_ref(), RECORDS_PREFIX, &with, write).await?;
    with.crawlers.shutdown().await;
    println!(
        "{} batches, {} records; {} records in {} batches were written before version 2{}",
        counts.objects,
        counts.records,
        counts.old_records,
        counts.objects_with_old_records,
        if write {
            " and have been rewritten without the address"
        } else {
            " and still hold a full address (nothing was changed)"
        }
    );
    if counts.unreadable_lines > 0 {
        println!(
            "{} lines are not records and were left as they are",
            counts.unreadable_lines
        );
    }
    Ok(())
}

async fn open_store(
    config: &Config,
    secrets: &Secrets,
) -> anyhow::Result<Arc<dyn door_store::object_store::ObjectStore>> {
    let store_config = match &config.store {
        config::Store::Memory => door_store::StoreConfig::Memory,
        config::Store::Local { dir } => door_store::StoreConfig::Local { dir: dir.clone() },
        config::Store::R2 { account_id, bucket } => door_store::StoreConfig::R2 {
            account_id: account_id.clone(),
            bucket: bucket.clone(),
            token: secrets
                .r2_token
                .clone()
                .context("DOOR_R2_TOKEN is not set")?,
        },
    };
    Ok(door_store::open(&store_config).await?)
}

async fn open_certs(
    config: &Config,
    secrets: &Secrets,
    store: Arc<dyn door_store::object_store::ObjectStore>,
) -> anyhow::Result<Arc<door_acme::Certs>> {
    // Certificates are shared between machines only when there is a key to seal them with.
    let share_key = secrets.derive("share");
    let certs = door_acme::Certs::load(door_acme::CertsOptions {
        dir: config.data_dir.join("certs"),
        store: share_key.map(|_| store),
        share_key,
    })
    .await?;
    Ok(certs)
}

async fn open_acme(
    config: &Config,
    certs: Arc<door_acme::Certs>,
) -> anyhow::Result<Arc<door_acme::Acme>> {
    let acme = door_acme::Acme::start(
        certs,
        door_acme::AcmeOptions {
            directory_url: config.acme.directory.clone(),
            contact: config.acme.contact.clone(),
            renew_before: Duration::from_secs(30 * 24 * 3600),
        },
    )
    .await?;
    Ok(acme)
}

async fn serve(config_path: Option<PathBuf>) -> anyhow::Result<()> {
    let config = Config::load(config_path.as_deref())?;
    let secrets = Secrets::from_env()?;
    let node: Arc<str> = config.node_name()?.into();
    tokio::fs::create_dir_all(&config.data_dir).await?;
    tracing::info!(node = %node, build = BUILD, "starting");

    let store = open_store(&config, &secrets).await?;
    let spool = door_spool::Spool::start(
        store.clone(),
        door_spool::SpoolOptions::new(config.data_dir.join("spool"), node.to_string()),
    )
    .await?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // Everything that needs a client's full address while its connection is open. None of
    // it writes the address anywhere but the short list in `recent`, which stays here.
    let geo_dir = config.data_dir.join("geo");
    tokio::fs::create_dir_all(&geo_dir).await?;
    let locator = Arc::new(
        tokio::task::spawn_blocking({
            let geo_dir = geo_dir.clone();
            move || door_analysis::Locator::open(&geo_dir)
        })
        .await?,
    );
    tokio::spawn(keep_location_current(
        geo_dir,
        locator.clone(),
        shutdown_rx.clone(),
    ));
    let keys = match secrets.derive("visitors") {
        Some(seal_key) => {
            let keys = door_address::VisitorKeys::start(store.clone(), seal_key);
            // Until the day's shared key arrives a machine makes stand-ins the other machine
            // would not, so give it a moment before the first connection is accepted.
            for _ in 0..30 {
                if keys.status().shared {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            keys
        }
        None => {
            tracing::warn!(
                "visitor stand-ins will differ between machines: DOOR_SECRET is not set"
            );
            door_address::VisitorKeys::local()
        }
    };
    let crawlers = door_address::Crawlers::start(config.data_dir.join("crawlers"));
    let recent = door_address::Recent::start(config.data_dir.join(RECENT_DIR), RECENT_KEEP);

    let certs = open_certs(&config, &secrets, store.clone()).await?;
    let acme = if config.acme.enabled && secrets.derive("share").is_some() {
        Some(open_acme(&config, certs.clone()).await?)
    } else {
        tracing::warn!("certificates will not be issued: ACME is off or DOOR_SECRET is not set");
        None
    };

    let mut sites: HashMap<String, Arc<SiteEntry>> = HashMap::new();
    let mut cert_groups: Vec<Vec<String>> = Vec::new();

    for site in &config.sites {
        let handler = if let Some(source) = &site.source {
            let mut options = door_sites::StaticOptions::default();
            if let Some(value) = &site.cache_html {
                options.cache_control_html = value.clone();
            }
            if let Some(value) = &site.cache_other {
                options.cache_control_other = value.clone();
            }
            let synced = door_sites::SyncedSite::start(
                &site.name,
                door_sites::Source {
                    repo: source.repo.clone(),
                    git_ref: source.git_ref.clone(),
                    subdir: source.dir.clone(),
                },
                &config.data_dir,
                options,
                Duration::from_secs(60),
            )
            .await
            .with_context(|| format!("starting site {}", site.name))?;
            Handler::Static(synced)
        } else if let Some(redirect) = &site.redirect {
            Handler::Redirect {
                to: redirect.to.trim_end_matches('/').to_string(),
                status: http::StatusCode::from_u16(redirect.status)?,
                keep_path: redirect.keep_path,
            }
        } else {
            bail!("site {} has neither a source nor a redirect", site.name);
        };
        let entry = Arc::new(SiteEntry {
            name: site.name.clone(),
            handler,
        });
        for host in &site.hosts {
            sites.insert(host.clone(), entry.clone());
        }
        cert_groups.push(site.hosts.clone());
    }

    if let Some(node_host) = config.node_host(&node) {
        sites.insert(
            node_host.clone(),
            Arc::new(SiteEntry {
                name: "node".to_string(),
                handler: Handler::Node,
            }),
        );
        cert_groups.push(vec![node_host]);
    }

    let mut analysis = None;
    if let Some(section) = &config.analysis {
        let auth_secret = secrets
            .derive("auth")
            .context("the analysis site needs DOOR_SECRET in the environment")?;
        let started = door_analysis::Analysis::start(
            store.clone(),
            door_analysis::AnalysisOptions {
                locator: Some(locator.clone()),
                ..door_analysis::AnalysisOptions::new(config.data_dir.join("analysis.sqlite3"))
            },
        )
        .await?;
        let ui = door_ui::router(door_ui::UiOptions {
            db_path: started.db_path().to_path_buf(),
            title: section
                .title
                .clone()
                .unwrap_or_else(|| section.host.clone()),
            geo_attribution: Some(door_analysis::GEO_ATTRIBUTION.to_string()),
        });
        let auth = door_auth::Auth::new(door_auth::AuthOptions {
            rp_id: section
                .rp_id
                .clone()
                .unwrap_or_else(|| section.host.clone()),
            origin: format!("https://{}", section.host),
            rp_name: section
                .title
                .clone()
                .unwrap_or_else(|| section.host.clone()),
            secret: auth_secret,
            store: store.clone(),
            bootstrap_code: secrets.bootstrap_code.clone(),
            session_ttl: Duration::from_secs(30 * 24 * 3600),
        })
        .await?;
        sites.insert(
            section.host.clone(),
            Arc::new(SiteEntry {
                name: "analysis".to_string(),
                handler: Handler::Analysis(auth.protect(ui)),
            }),
        );
        cert_groups.push(vec![section.host.clone()]);
        analysis = Some(started);
    }

    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_cert_resolver(certs.resolver());
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let app = Arc::new(App {
        node: node.clone(),
        build: BUILD,
        started: Instant::now(),
        spool: spool.clone(),
        sites,
        certs: certs.clone(),
        acme: acme.clone(),
        analysis: analysis.clone(),
        tls: Arc::new(tls),
        locator,
        keys: keys.clone(),
        crawlers: crawlers.clone(),
        recent: recent.clone(),
    });

    let (alive_tx, mut alive_rx) = mpsc::channel::<()>(1);

    for (addrs, is_tls) in [(&config.listen.http, false), (&config.listen.https, true)] {
        for addr in addrs {
            let (listener, save_error) =
                door_net::bind(*addr, true).with_context(|| format!("binding {addr}"))?;
            if let Some(error) = save_error {
                tracing::warn!(%addr, %error, "the kernel will not keep first packets on this listener");
            }
            tracing::info!(%addr, tls = is_tls, "listening");
            tokio::spawn(serve::accept_loop(
                app.clone(),
                listener,
                is_tls,
                shutdown_rx.clone(),
                alive_tx.clone(),
            ));
        }
    }
    drop(alive_tx);

    // Certificates another machine issued, or that were issued ahead of a hostname moving
    // here, arrive through the shared store.
    tokio::spawn({
        let certs = certs.clone();
        let mut shutdown = shutdown_rx.clone();
        async move {
            loop {
                tokio::select! {
                    _ = shutdown.changed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(60)) => {
                        if let Err(error) = certs.refresh_from_store().await {
                            tracing::warn!(%error, "could not refresh certificates from the store");
                        }
                    }
                }
            }
        }
    });
    if let Some(acme) = &acme {
        acme.spawn_renewals(cert_groups);
    }

    wait_for_signal().await;
    tracing::info!("stopping: finishing open requests");
    let _ = shutdown_tx.send(true);
    let drained = tokio::time::timeout(Duration::from_secs(20), alive_rx.recv()).await;
    if drained.is_err() {
        tracing::warn!("some connections were still open after 20 seconds");
    }
    if let Some(analysis) = &analysis {
        analysis.shutdown().await;
    }
    drop(app);
    recent.shutdown().await;
    keys.shutdown().await;
    crawlers.shutdown().await;
    spool.shutdown(Duration::from_secs(8)).await;
    tracing::info!("stopped");
    Ok(())
}

/// Downloads the location files when they are missing or a month old, and has the locator
/// pick up whatever is on disk. A failed download is tried again in ten minutes.
async fn keep_location_current(
    geo_dir: PathBuf,
    locator: Arc<door_analysis::Locator>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut next_download = Instant::now();
    loop {
        if Instant::now() >= next_download {
            next_download = match door_analysis::ensure_geo_files(&geo_dir).await {
                Ok(()) => Instant::now() + Duration::from_secs(24 * 3600),
                Err(error) => {
                    tracing::warn!(%error, "location database is not available yet");
                    Instant::now() + Duration::from_secs(600)
                }
            };
        }
        let reopening = locator.clone();
        let _ = tokio::task::spawn_blocking(move || reopening.refresh()).await;
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = tokio::time::sleep(Duration::from_secs(60)) => {}
        }
    }
}

async fn wait_for_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = match signal(SignalKind::terminate()) {
        Ok(terminate) => terminate,
        Err(error) => {
            tracing::error!(%error, "cannot listen for SIGTERM");
            let _ = tokio::signal::ctrl_c().await;
            return;
        }
    };
    tokio::select! {
        _ = terminate.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}

async fn self_update(config_path: Option<PathBuf>) -> anyhow::Result<()> {
    let config = Config::load(config_path.as_deref())?;
    let node = config.node_name()?;
    let wait_for = match (&config.update.first, &config.nodes_domain) {
        (Some(first), Some(domain)) if first != &node => Some(door_update::Canary {
            health_url: format!("https://{first}.{domain}/-/health"),
            healthy_for: Duration::from_secs(config.update.healthy_minutes * 60),
        }),
        _ => None,
    };
    let options = door_update::UpdateOptions {
        repo: config.update.repo.clone(),
        asset: config.update.asset.clone(),
        install_dir: config.update.install_dir.clone(),
        current_build: BUILD.to_string(),
        state_dir: PathBuf::from(door_update::DEFAULT_STATE_DIR),
        wait_for,
        github_api: door_update::DEFAULT_GITHUB_API.to_string(),
    };
    let outcome = door_update::check_and_install(&options).await?;
    match &outcome {
        door_update::Outcome::UpToDate => {}
        door_update::Outcome::Waiting(reason) => println!("waiting: {reason}"),
        door_update::Outcome::Installed { from, to } => println!("installed {to} (was {from})"),
    }
    std::process::exit(outcome.exit_code());
}

async fn issue(config_path: Option<PathBuf>, names: Vec<String>) -> anyhow::Result<()> {
    let config = Config::load(config_path.as_deref())?;
    let secrets = Secrets::from_env()?;
    if secrets.derive("share").is_none() {
        bail!("DOOR_SECRET is not set, so the certificate could not be shared with the machines");
    }
    let token = std::env::var("CLOUDFLARE_API_TOKEN").context("CLOUDFLARE_API_TOKEN is not set")?;
    tokio::fs::create_dir_all(&config.data_dir).await?;
    let store = open_store(&config, &secrets).await?;
    let certs = open_certs(&config, &secrets, store).await?;
    let acme = open_acme(&config, certs).await?;
    let dns = door_acme::CloudflareDns::new(token);
    let info = acme.issue_dns01(&names, &dns).await?;
    println!("issued and shared: {info:?}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The server names a crawler when it checks its address; the analysis names it again
    /// from the user agent. The two tables are separate and must not drift apart.
    #[test]
    fn crawler_names_agree_with_the_analysis() {
        let known = door_address::known_crawlers();
        assert!(known.len() >= 10);
        for (name, _operator, user_agent) in known {
            let class = door_analysis::classify_user_agent(user_agent);
            assert_eq!(class.name.as_deref(), Some(name), "{user_agent}");
        }
    }

    #[test]
    fn times_print_in_utc() {
        assert_eq!(when(0), "1970-01-01 00:00:00");
        assert_eq!(when(1_796_000_000_000_000), "2026-11-30 00:53:20");
    }
}
