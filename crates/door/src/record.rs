//! Turning a connection, a request and its answer into records.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Instant;

use bytes::Bytes;
use door_net::{ConnHandle, TapState};
use door_record::{Conn, ConnEnd, H2, Kind, Record, Req, Resp, Route, SCHEMA_VERSION, Syn, Tls};
use door_spool::Spool;
use http::{HeaderMap, Request, Response, Version};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::{BodyExt, Full};

/// The one response body type every handler produces.
pub type Body = door_sites::Body;

pub fn full(bytes: impl Into<Bytes>) -> Body {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed_unsync()
}

/// Request headers whose values are credentials. Their values are never written to a record.
const SECRET_REQUEST_HEADERS: [&str; 3] = ["cookie", "authorization", "proxy-authorization"];
const SECRET_RESPONSE_HEADERS: [&str; 1] = ["set-cookie"];
/// Paths whose query strings carry sign-in codes.
const SECRET_QUERY_PREFIX: &str = "/-/auth/";

/// Everything known about one connection, shared by the records of all its requests.
pub struct ConnCtx {
    pub id: String,
    pub node: Arc<str>,
    pub peer: SocketAddr,
    pub local: SocketAddr,
    pub accepted_ts: i64,
    pub accepted_at: Instant,
    pub scheme: &'static str,
    pub syn: Option<Syn>,
    pub tls: Option<Tls>,
    pub tap: Option<Arc<TapState>>,
    pub handle: ConnHandle,
    pub requests: AtomicU32,
    h2: OnceLock<Option<H2>>,
}

impl ConnCtx {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        node: Arc<str>,
        peer: SocketAddr,
        local: SocketAddr,
        accepted_ts: i64,
        accepted_at: Instant,
        scheme: &'static str,
        syn: Option<Syn>,
        handle: ConnHandle,
    ) -> ConnCtx {
        ConnCtx {
            id: uuid::Uuid::now_v7().to_string(),
            node,
            peer,
            local,
            accepted_ts,
            accepted_at,
            scheme,
            syn,
            tls: None,
            tap: None,
            handle,
            requests: AtomicU32::new(0),
            h2: OnceLock::new(),
        }
    }

    pub fn conn(&self, seq: u32) -> Conn {
        Conn {
            id: self.id.clone(),
            ip: self.peer.ip().to_string(),
            port: self.peer.port(),
            local_ip: self.local.ip().to_string(),
            local_port: self.local.port(),
            accepted_ts: self.accepted_ts,
            seq,
        }
    }

    /// What the client sent when it opened HTTP/2, read from the first bytes of the
    /// connection the first time it is asked for.
    fn h2(&self) -> Option<H2> {
        self.h2
            .get_or_init(|| {
                let head = self.tap.as_ref()?.head();
                door_wire::parse_h2_preface(&head)
            })
            .clone()
    }

    /// The record for a connection that ended without a single request.
    pub fn connection_record(&self, outcome: &str, error: Option<String>, first: &[u8]) -> Record {
        let bytes_in = match &self.tap {
            Some(tap) => tap.bytes_read().max(first.len() as u64),
            None => first.len() as u64,
        };
        let first_bytes = if matches!(outcome, "not_tls") && !first.is_empty() {
            Some(hex::encode(&first[..first.len().min(64)]))
        } else {
            None
        };
        Record {
            v: SCHEMA_VERSION,
            kind: Kind::Connection,
            id: uuid::Uuid::now_v7().to_string(),
            node: self.node.to_string(),
            ts: self.accepted_ts,
            conn: self.conn(0),
            syn: self.syn.clone(),
            tls: self.tls.clone(),
            h2: None,
            req: None,
            resp: None,
            route: None,
            tcp: self.handle.tcp_stats(),
            end: Some(ConnEnd {
                outcome: outcome.to_string(),
                duration_us: self.accepted_at.elapsed().as_micros() as u64,
                bytes_in,
                error,
                first_bytes,
            }),
        }
    }
}

fn header_pairs(headers: &HeaderMap, secret: &[&str]) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| {
            let name = name.as_str().to_string();
            let value = if secret.contains(&name.as_str()) {
                format!("[redacted {} bytes]", value.len())
            } else {
                String::from_utf8_lossy(value.as_bytes()).into_owned()
            };
            (name, value)
        })
        .collect()
}

/// The request as it will be recorded. The body size is filled in when the answer is done.
pub fn request_facts<B>(req: &Request<B>, scheme: &str) -> Req {
    let authority = req
        .uri()
        .authority()
        .map(|a| a.as_str().to_string())
        .or_else(|| {
            req.headers()
                .get(http::header::HOST)
                .map(|h| String::from_utf8_lossy(h.as_bytes()).into_owned())
        })
        .unwrap_or_default()
        .to_ascii_lowercase();
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(|q| {
        if path.starts_with(SECRET_QUERY_PREFIX) {
            "[redacted]".to_string()
        } else {
            q.to_string()
        }
    });
    let version = match req.version() {
        Version::HTTP_09 => "HTTP/0.9",
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_11 => "HTTP/1.1",
        Version::HTTP_2 => "HTTP/2",
        Version::HTTP_3 => "HTTP/3",
        _ => "HTTP/?",
    };
    Req {
        method: req.method().as_str().to_string(),
        scheme: scheme.to_string(),
        authority,
        path,
        query,
        version: version.to_string(),
        headers: header_pairs(req.headers(), &SECRET_REQUEST_HEADERS),
        body_bytes: 0,
    }
}

/// The hostname of an authority, without any port, lowercased.
pub fn host_of(authority: &str) -> String {
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else {
        authority
            .rsplit_once(':')
            .map_or(authority, |(host, port)| {
                if port.bytes().all(|b| b.is_ascii_digit()) {
                    host
                } else {
                    authority
                }
            })
    };
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// Counts the bytes of a request body as a handler reads it.
pub struct CountBody<B> {
    inner: B,
    count: Arc<AtomicU64>,
}

impl<B> CountBody<B> {
    pub fn new(inner: B) -> (Self, Arc<AtomicU64>) {
        let count = Arc::new(AtomicU64::new(0));
        (
            CountBody {
                inner,
                count: count.clone(),
            },
            count,
        )
    }
}

impl<B> HttpBody for CountBody<B>
where
    B: HttpBody<Data = Bytes> + Unpin,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &polled {
            if let Some(data) = frame.data_ref() {
                self.count.fetch_add(data.len() as u64, Ordering::Relaxed);
            }
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// What is needed to write a request's record once its answer has been sent.
pub struct Pending {
    pub spool: Spool,
    pub ctx: Arc<ConnCtx>,
    pub seq: u32,
    pub ts: i64,
    pub started: Instant,
    pub req: Req,
    pub req_body: Arc<AtomicU64>,
    pub route: Route,
}

/// A response body that writes the request's record when the body ends or is dropped.
pub struct RecordBody {
    inner: Body,
    sent: u64,
    /// The body length the response promised, when it promised one.
    expected: Option<u64>,
    /// The response can carry no body (HEAD, 204, 304), so an unpolled body is complete.
    bodiless: bool,
    resp: Resp,
    pending: Option<Pending>,
}

impl RecordBody {
    /// Wraps the response and remembers what its record will need.
    pub fn wrap(response: Response<Body>, pending: Pending) -> Response<RecordBody> {
        let (parts, inner) = response.into_parts();
        // Handlers that build a body in memory leave the length header to hyper, so the
        // body's own exact size stands in for it.
        let expected = parts
            .headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .or_else(|| inner.size_hint().exact());
        let bodiless =
            pending.req.method == "HEAD" || matches!(parts.status.as_u16(), 100..=199 | 204 | 304);
        let resp = Resp {
            status: parts.status.as_u16(),
            headers: header_pairs(&parts.headers, &SECRET_RESPONSE_HEADERS),
            body_bytes: 0,
            ttfb_us: pending.started.elapsed().as_micros() as u64,
            total_us: 0,
            completed: false,
        };
        let body = RecordBody {
            inner,
            sent: 0,
            expected,
            bodiless,
            resp,
            pending: Some(pending),
        };
        Response::from_parts(parts, body)
    }

    fn finish(&mut self, reached_end: bool) {
        let Some(pending) = self.pending.take() else {
            return;
        };
        // hyper stops polling a body once it reports its end or its promised length has
        // been produced, so reaching `None` is only one of the ways a body completes.
        let completed = reached_end
            || self.bodiless
            || self.expected == Some(self.sent)
            || self.inner.is_end_stream();
        let mut resp = std::mem::take(&mut self.resp);
        resp.body_bytes = self.sent;
        resp.total_us = pending.started.elapsed().as_micros() as u64;
        resp.completed = completed;
        let mut req = pending.req;
        req.body_bytes = pending.req_body.load(Ordering::Relaxed);
        let ctx = &pending.ctx;
        let record = Record {
            v: SCHEMA_VERSION,
            kind: Kind::Request,
            id: uuid::Uuid::now_v7().to_string(),
            node: ctx.node.to_string(),
            ts: pending.ts,
            conn: ctx.conn(pending.seq),
            syn: ctx.syn.clone(),
            tls: ctx.tls.clone(),
            h2: if req.version == "HTTP/2" {
                ctx.h2()
            } else {
                None
            },
            req: Some(req),
            resp: Some(resp),
            route: Some(pending.route),
            tcp: ctx.handle.tcp_stats(),
            end: None,
        };
        pending.spool.push(&record);
    }
}

impl HttpBody for RecordBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let this = &mut *self;
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    this.sent += data.len() as u64;
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(error))) => {
                this.finish(false);
                Poll::Ready(Some(Err(error)))
            }
            Poll::Ready(None) => {
                this.finish(true);
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for RecordBody {
    fn drop(&mut self) {
        self.finish(false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_lose_ports_dots_and_case() {
        assert_eq!(host_of("Example.COM:8443"), "example.com");
        assert_eq!(host_of("example.com."), "example.com");
        assert_eq!(host_of("[2001:db8::1]:443"), "2001:db8::1");
        assert_eq!(host_of("example.com"), "example.com");
        assert_eq!(host_of(""), "");
    }

    #[test]
    fn credentials_and_sign_in_codes_never_reach_a_record() {
        let req = Request::builder()
            .method("GET")
            .uri("https://example.com/-/auth/enrol?code=hunter2")
            .header("cookie", "door_session=abcdef")
            .header("authorization", "Bearer xyz")
            .header("user-agent", "test")
            .body(())
            .unwrap();
        let facts = request_facts(&req, "https");
        let text = format!("{facts:?}");
        assert!(!text.contains("hunter2"));
        assert!(!text.contains("abcdef"));
        assert!(!text.contains("xyz"));
        assert_eq!(facts.query.as_deref(), Some("[redacted]"));
        assert!(
            facts
                .headers
                .contains(&("cookie".to_string(), "[redacted 19 bytes]".to_string()))
        );
        assert!(
            facts
                .headers
                .contains(&("user-agent".to_string(), "test".to_string()))
        );
        assert_eq!(facts.authority, "example.com");
    }

    #[test]
    fn ordinary_queries_are_kept() {
        let req = Request::builder()
            .uri("/buy?utm_source=post")
            .header("host", "Books.example")
            .body(())
            .unwrap();
        let facts = request_facts(&req, "http");
        assert_eq!(facts.query.as_deref(), Some("utm_source=post"));
        assert_eq!(facts.authority, "books.example");
        assert_eq!(facts.version, "HTTP/1.1");
    }
}
