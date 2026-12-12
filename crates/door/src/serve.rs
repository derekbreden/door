//! The server loop: accepting connections, the TLS handshake, HTTP, and routing each request
//! to the site that answers for its host.

use std::collections::HashMap;
use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use door_acme::{Acme, Certs};
use door_address::{Crawlers, VisitorKeys};
use door_analysis::{Analysis, Locator};
use door_net::{ConnHandle, FirstOutcome, Prefixed, Progress, Tap, read_first};
use door_record::{Route, Tls};
use door_sites::SyncedSite;
use door_spool::Spool;
use http::header::{CONTENT_TYPE, HeaderValue, STRICT_TRANSPORT_SECURITY};
use http::{Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

use crate::record::{
    Body, ConnCtx, CountBody, Pending, RecordBody, full, header_value, host_of, request_facts,
};

const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
/// A ClientHello is capped at 64 KiB by the parser; allow for record headers on top.
const HELLO_LIMIT: usize = 72 * 1024;
/// Plaintext kept from the start of each connection, enough for an HTTP/2 preface.
const HEAD_CAPTURE: usize = 16 * 1024;

pub enum Handler {
    Static(Arc<SyncedSite>),
    Redirect {
        to: String,
        status: StatusCode,
        keep_path: bool,
    },
    Analysis(axum::Router),
    /// This machine's own hostname: health and nothing else.
    Node,
}

pub struct SiteEntry {
    pub name: String,
    pub handler: Handler,
    /// The site's pages load the recorder of pointer movement and scrolling, so this server
    /// answers for the recorder's script and takes what it posts. See [`crate::hand`].
    pub hand: bool,
}

pub struct App {
    pub node: Arc<str>,
    pub build: &'static str,
    pub started: Instant,
    pub spool: Spool,
    pub sites: HashMap<String, Arc<SiteEntry>>,
    pub certs: Arc<Certs>,
    pub acme: Option<Arc<Acme>>,
    pub analysis: Option<Arc<Analysis>>,
    pub tls: Arc<rustls::ServerConfig>,
    /// Where an address is and whose network it is on.
    pub locator: Arc<Locator>,
    /// The day's key for visitor stand-ins.
    pub keys: Arc<VisitorKeys>,
    /// The address lists crawler operators publish.
    pub crawlers: Arc<Crawlers>,
}

impl App {
    /// Writes the record of a connection's end.
    fn record_connection(&self, ctx: &ConnCtx, outcome: &str, error: Option<String>, first: &[u8]) {
        let visitor = self.keys.visitor(ctx.accepted_ts, "", ctx.peer.ip(), "");
        self.spool
            .push(&ctx.connection_record(outcome, error, first, visitor));
    }
}

/// Accepts connections until `shutdown` flips. Each connection holds a clone of `alive`, so
/// the caller can wait for the last one to finish by waiting for the channel to close.
pub async fn accept_loop(
    app: Arc<App>,
    listener: TcpListener,
    tls: bool,
    mut shutdown: watch::Receiver<bool>,
    alive: mpsc::Sender<()>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    let app = app.clone();
                    let shutdown = shutdown.clone();
                    let alive = alive.clone();
                    tokio::spawn(async move {
                        connection(app, stream, peer, tls, shutdown).await;
                        drop(alive);
                    });
                }
                Err(error) => {
                    // Out of descriptors or a connection reset before accept: wait a moment
                    // rather than spin.
                    tracing::warn!(%error, "accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }
}

fn version_name(version: rustls::ProtocolVersion) -> String {
    match version {
        rustls::ProtocolVersion::TLSv1_2 => "TLSv1.2".to_string(),
        rustls::ProtocolVersion::TLSv1_3 => "TLSv1.3".to_string(),
        other => format!("{other:?}"),
    }
}

fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

/// What the analysis site is told about who is asking: the first address of the client's
/// block, which is all its sign-in rate limit needs and all that outlives the connection.
fn block_of(peer: SocketAddr) -> SocketAddr {
    let start = door_record::address::net_base(&door_record::net_of(peer.ip()))
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    SocketAddr::new(start, 0)
}

async fn connection(
    app: Arc<App>,
    mut stream: TcpStream,
    peer: SocketAddr,
    tls: bool,
    shutdown: watch::Receiver<bool>,
) {
    let accepted_at = Instant::now();
    let accepted_ts = door_record::now_micros();
    let _ = stream.set_nodelay(true);
    let local = stream.local_addr().unwrap_or(peer);
    let peer = canonical(peer);
    let syn = door_net::kernel::saved_syn(&stream).and_then(|raw| door_wire::parse_syn(&raw));
    let handle = ConnHandle::new(&stream);
    let mut ctx = ConnCtx::new(
        app.node.clone(),
        peer,
        canonical(local),
        accepted_ts,
        accepted_at,
        if tls { "https" } else { "http" },
        app.locator.origin(peer.ip()),
        syn,
        handle,
    );

    if !tls {
        let (tapped, tap) = Tap::new(stream, HEAD_CAPTURE);
        ctx.tap = Some(tap);
        serve_http(app, Arc::new(ctx), tapped, shutdown).await;
        return;
    }

    let first =
        read_first(
            &mut stream,
            HELLO_LIMIT,
            HELLO_TIMEOUT,
            |buf| match door_wire::hello_progress(buf) {
                door_wire::HelloProgress::NeedMore => Progress::NeedMore,
                door_wire::HelloProgress::NotTls => Progress::Reject,
                door_wire::HelloProgress::Complete { len } => Progress::Complete(len),
            },
        )
        .await;
    let outcome = match first.outcome {
        FirstOutcome::Complete(_) => None,
        FirstOutcome::Rejected | FirstOutcome::TooLarge => Some("not_tls"),
        FirstOutcome::Eof | FirstOutcome::Failed if first.bytes.is_empty() => Some("no_data"),
        FirstOutcome::Eof | FirstOutcome::Failed => Some("hello_incomplete"),
        FirstOutcome::TimedOut => Some("hello_timeout"),
    };
    if let Some(outcome) = outcome {
        app.record_connection(&ctx, outcome, None, &first.bytes);
        return;
    }
    let hello = door_wire::parse_client_hello(&first.bytes).ok();

    let acceptor = TlsAcceptor::from(app.tls.clone());
    let handshake = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        acceptor.accept(Prefixed::new(first.bytes, stream)),
    )
    .await;
    let tls_stream = match handshake {
        Ok(Ok(tls_stream)) => tls_stream,
        failed => {
            let (outcome, error) = match failed {
                Ok(Err(error)) => ("handshake_failed", Some(error.to_string())),
                _ => ("handshake_timeout", None),
            };
            ctx.tls = Some(Tls {
                sni: hello.as_ref().and_then(|h| h.sni.clone()),
                handshake_us: accepted_at.elapsed().as_micros() as u64,
                hello,
                ..Tls::default()
            });
            app.record_connection(&ctx, outcome, error, &[]);
            return;
        }
    };

    let (_, session) = tls_stream.get_ref();
    ctx.tls = Some(Tls {
        version: session
            .protocol_version()
            .map(version_name)
            .unwrap_or_default(),
        cipher: session
            .negotiated_cipher_suite()
            .map(|s| format!("{:?}", s.suite()))
            .unwrap_or_default(),
        alpn: session
            .alpn_protocol()
            .map(|p| String::from_utf8_lossy(p).into_owned()),
        sni: session.server_name().map(str::to_string),
        handshake_us: accepted_at.elapsed().as_micros() as u64,
        hello,
    });
    let (tapped, tap) = Tap::new(tls_stream, HEAD_CAPTURE);
    ctx.tap = Some(tap);
    serve_http(app, Arc::new(ctx), tapped, shutdown).await;
}

async fn serve_http<S>(app: Arc<App>, ctx: Arc<ConnCtx>, io: S, mut shutdown: watch::Receiver<bool>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = service_fn({
        let app = app.clone();
        let ctx = ctx.clone();
        move |req: Request<Incoming>| {
            let app = app.clone();
            let ctx = ctx.clone();
            async move { Ok::<_, Infallible>(handle(app, ctx, req).await) }
        }
    });
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT);
    builder
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(Some(Duration::from_secs(20)))
        .keep_alive_timeout(Duration::from_secs(20))
        .max_concurrent_streams(128);
    let conn = builder.serve_connection_with_upgrades(TokioIo::new(io), service);
    tokio::pin!(conn);

    let mut draining = false;
    let result = loop {
        tokio::select! {
            result = conn.as_mut() => break result,
            _ = shutdown.changed(), if !draining => {
                draining = true;
                conn.as_mut().graceful_shutdown();
            }
        }
    };
    // A connection's end is recorded whether or not it carried a request: how long a browser
    // kept its connection open is part of what a visit looked like.
    let carried_requests = ctx.requests.load(Ordering::Relaxed) > 0;
    let (outcome, error) = match &result {
        Err(error) => ("http_error", Some(error.to_string())),
        Ok(()) if !carried_requests => ("closed_before_request", None),
        Ok(()) if draining => ("drained", None),
        Ok(()) => ("closed", None),
    };
    app.record_connection(&ctx, outcome, error, &[]);
}

async fn handle(app: Arc<App>, ctx: Arc<ConnCtx>, req: Request<Incoming>) -> Response<RecordBody> {
    let started = Instant::now();
    let ts = door_record::now_micros();
    let seq = ctx.requests.fetch_add(1, Ordering::Relaxed) + 1;
    let facts = request_facts(&req, ctx.scheme);
    let host = host_of(&facts.authority);
    let (parts, body) = req.into_parts();
    let (body, req_body) = CountBody::new(body);
    let req = Request::from_parts(parts, body);

    let mut hand = None;
    let (route, mut response) = route(&app, &ctx, &host, req, &mut hand).await;
    if ctx.scheme == "https" && route.handler != "none" {
        response
            .headers_mut()
            .entry(STRICT_TRANSPORT_SECURITY)
            .or_insert(HeaderValue::from_static("max-age=31536000"));
    }
    // The last uses of the full address for this request: what goes in the record is the
    // stand-in and the verdict.
    let user_agent = header_value(&facts.headers, "user-agent");
    let visitor = app.keys.visitor(ts, &route.site, ctx.peer.ip(), user_agent);
    let crawler = app.crawlers.check(user_agent, ctx.peer.ip());
    let pending = Pending {
        spool: app.spool.clone(),
        ctx,
        seq,
        ts,
        started,
        req: facts,
        req_body,
        route,
        visitor,
        crawler,
        hand,
    };
    RecordBody::wrap(response, pending)
}

fn named(site: &str, handler: &str, detail: Option<&str>) -> Route {
    Route {
        site: site.to_string(),
        handler: handler.to_string(),
        detail: detail.map(str::to_string),
    }
}

fn text(status: StatusCode, body: impl Into<bytes::Bytes>) -> Response<Body> {
    let mut response = Response::new(full(body));
    *response.status_mut() = status;
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

fn path_and_query<B>(req: &Request<B>) -> &str {
    req.uri().path_and_query().map_or("/", |pq| pq.as_str())
}

/// Answers the request. A piece of a recording the request posted is left in `hand`, for
/// its record.
async fn route(
    app: &App,
    ctx: &ConnCtx,
    host: &str,
    req: Request<CountBody<Incoming>>,
    hand: &mut Option<String>,
) -> (Route, Response<Body>) {
    // Certificate authorities check this path over plain HTTP on whatever host they are
    // validating, so it is answered before the host is looked at.
    if let Some(token) = req
        .uri()
        .path()
        .strip_prefix("/.well-known/acme-challenge/")
        && let Some(body) = app
            .acme
            .as_ref()
            .and_then(|acme| acme.http01_response(token))
    {
        return (named("door", "acme", None), text(StatusCode::OK, body));
    }

    let Some(entry) = app.sites.get(host) else {
        let status = if ctx.scheme == "https" {
            StatusCode::MISDIRECTED_REQUEST
        } else {
            StatusCode::NOT_FOUND
        };
        return (
            named("none", "none", None),
            text(status, "No site here by that name.\n"),
        );
    };

    if ctx.scheme == "http" {
        let location = format!("https://{host}{}", path_and_query(&req));
        let status = if req.method() == http::Method::GET || req.method() == http::Method::HEAD {
            StatusCode::MOVED_PERMANENTLY
        } else {
            StatusCode::PERMANENT_REDIRECT
        };
        return (
            named(&entry.name, "redirect", Some("https")),
            door_sites::redirect(status, &location),
        );
    }

    match &entry.handler {
        Handler::Static(_) if req.uri().path() == crate::privacy::PATH => (
            named(&entry.name, "privacy", None),
            crate::privacy::respond(host, entry.hand),
        ),
        Handler::Static(_) if entry.hand && req.uri().path() == crate::hand::SCRIPT_PATH => (
            named(&entry.name, "hand", Some("script")),
            crate::hand::script(&req),
        ),
        Handler::Static(_) if entry.hand && req.uri().path() == crate::hand::POST_PATH => {
            let earlier = ctx.hand_posts.fetch_add(1, Ordering::Relaxed);
            let (response, piece) = crate::hand::accept(req, earlier).await;
            *hand = piece;
            (named(&entry.name, "hand", Some("piece")), response)
        }
        Handler::Static(site) => {
            let revision = site.revision();
            (
                named(&entry.name, "static", revision.as_deref()),
                site.respond(&req).await,
            )
        }
        Handler::Redirect {
            to,
            status,
            keep_path,
        } => {
            let location = if *keep_path {
                format!("{to}{}", path_and_query(&req))
            } else {
                to.clone()
            };
            (
                named(&entry.name, "redirect", Some(to)),
                door_sites::redirect(*status, &location),
            )
        }
        Handler::Analysis(router) => {
            let (mut parts, body) = req.into_parts();
            parts
                .extensions
                .insert(axum::extract::ConnectInfo(block_of(ctx.peer)));
            let req = Request::from_parts(parts, axum::body::Body::new(body));
            let response = match router.clone().oneshot(req).await {
                Ok(response) => response,
                Err(never) => match never {},
            };
            let response = response.map(|body| body.map_err(io::Error::other).boxed_unsync());
            (named(&entry.name, "analysis", None), response)
        }
        Handler::Node => {
            if req.uri().path() == "/-/health" {
                let body =
                    serde_json::to_vec_pretty(&crate::health::report(app)).unwrap_or_default();
                let mut response = Response::new(full(body));
                response
                    .headers_mut()
                    .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                response.headers_mut().insert(
                    http::header::CACHE_CONTROL,
                    HeaderValue::from_static("no-store"),
                );
                (named(&entry.name, "health", None), response)
            } else {
                (
                    named(&entry.name, "none", None),
                    text(StatusCode::NOT_FOUND, "Not found.\n"),
                )
            }
        }
    }
}
