//! The recorder every hosted page loads, and the place it posts what it recorded.
//!
//! [`TAG`] is written into each HTML page a site serves. The script it names ([`SCRIPT_PATH`])
//! records how the pointer moves and how the page is scrolled, and posts that in pieces to
//! [`POST_PATH`] on the same site. A piece is kept exactly as it arrived, in the record of the
//! request that posted it; nothing here reads it. The analysis reads the pieces and decides
//! what they show, so what counts as a hand can change without a page being loaded again.

use std::io::Write;
use std::sync::OnceLock;
use std::time::Duration;

use bytes::Bytes;
use http::header::{
    ACCEPT_ENCODING, ALLOW, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, ETAG,
    HeaderValue, IF_NONE_MATCH, VARY, X_CONTENT_TYPE_OPTIONS,
};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Limited};

use crate::record::{Body, full};

pub const SCRIPT_PATH: &str = "/-/hand.js";
pub const POST_PATH: &str = "/-/hand";
/// What is written into an HTML page so that it loads the recorder.
pub const TAG: &str = r#"<script src="/-/hand.js" defer></script>"#;
/// A posted piece larger than this is refused. The recorder sends pieces well under it.
pub const MAX_PIECE: usize = 64 * 1024;
/// Pieces one connection may post. One page view posts 60 at the very most and usually three,
/// and a browser keeps one connection for a whole visit.
pub const MAX_POSTS: u32 = 600;
/// How long a piece may take to arrive.
const BODY_TIMEOUT: Duration = Duration::from_secs(10);

const SCRIPT: &str = include_str!("hand.js");

struct Script {
    etag: HeaderValue,
    gzip: Bytes,
}

fn prepared() -> &'static Script {
    static PREPARED: OnceLock<Script> = OnceLock::new();
    PREPARED.get_or_init(|| {
        let digest = ring::digest::digest(&ring::digest::SHA256, SCRIPT.as_bytes());
        let tag = hex::encode(digest.as_ref().get(..12).unwrap_or_default());
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        let gzip = encoder
            .write_all(SCRIPT.as_bytes())
            .and_then(|()| encoder.finish())
            .unwrap_or_default();
        Script {
            etag: HeaderValue::from_str(&format!("\"{tag}\""))
                .unwrap_or_else(|_| HeaderValue::from_static("\"hand\"")),
            gzip: Bytes::from(gzip),
        }
    })
}

fn bare(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(full(Bytes::new()));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn accepts_gzip<B>(req: &Request<B>) -> bool {
    req.headers()
        .get_all(ACCEPT_ENCODING)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|coding| {
            let mut parts = coding.split(';');
            let name = parts.next().unwrap_or("").trim();
            let refused = parts.any(|p| matches!(p.trim(), "q=0" | "q=0.0" | "q=0.00" | "q=0.000"));
            name.eq_ignore_ascii_case("gzip") && !refused
        })
}

/// Answers a request for the recorder script.
pub fn script<B>(req: &Request<B>) -> Response<Body> {
    let head = match *req.method() {
        Method::GET => false,
        Method::HEAD => true,
        _ => {
            let mut response = bare(StatusCode::METHOD_NOT_ALLOWED);
            response
                .headers_mut()
                .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
            return response;
        }
    };
    let prepared = prepared();
    let unchanged = req
        .headers()
        .get(IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            let own = prepared.etag.to_str().unwrap_or("");
            value
                .split(',')
                .map(|tag| tag.trim().trim_start_matches("W/"))
                .any(|tag| tag == own || tag == "*")
        });
    let gzip = !prepared.gzip.is_empty() && accepts_gzip(req);
    let body: Bytes = if gzip {
        prepared.gzip.clone()
    } else {
        Bytes::from_static(SCRIPT.as_bytes())
    };
    let mut response = Response::new(full(if head || unchanged {
        Bytes::new()
    } else {
        body.clone()
    }));
    let headers = response.headers_mut();
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600"),
    );
    headers.insert(ETAG, prepared.etag.clone());
    headers.insert(VARY, HeaderValue::from_static("Accept-Encoding"));
    if unchanged {
        *response.status_mut() = StatusCode::NOT_MODIFIED;
        return response;
    }
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/javascript; charset=utf-8"),
    );
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(CONTENT_LENGTH, HeaderValue::from(body.len()));
    if gzip {
        headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    }
    response
}

/// Takes a posted piece. `earlier` is how many pieces this connection has posted before this
/// one. The second value is the piece to keep, when it was taken.
pub async fn accept<B>(req: Request<B>, earlier: u32) -> (Response<Body>, Option<String>)
where
    B: http_body::Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    if req.method() != Method::POST {
        let mut response = bare(StatusCode::METHOD_NOT_ALLOWED);
        response
            .headers_mut()
            .insert(ALLOW, HeaderValue::from_static("POST"));
        return (response, None);
    }
    if earlier >= MAX_POSTS {
        return (bare(StatusCode::TOO_MANY_REQUESTS), None);
    }
    let declared = req
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok());
    if declared.is_some_and(|length| length > MAX_PIECE) {
        return (bare(StatusCode::PAYLOAD_TOO_LARGE), None);
    }
    let collecting = Limited::new(req.into_body(), MAX_PIECE).collect();
    let bytes = match tokio::time::timeout(BODY_TIMEOUT, collecting).await {
        Err(_) => return (bare(StatusCode::REQUEST_TIMEOUT), None),
        Ok(Ok(collected)) => collected.to_bytes(),
        Ok(Err(error)) => {
            let too_large = error
                .downcast_ref::<http_body_util::LengthLimitError>()
                .is_some();
            let status = if too_large {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            };
            return (bare(status), None);
        }
    };
    match String::from_utf8(bytes.to_vec()) {
        Ok(piece) if !piece.trim().is_empty() => (bare(StatusCode::NO_CONTENT), Some(piece)),
        _ => (bare(StatusCode::BAD_REQUEST), None),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use http_body_util::Full;

    use super::*;

    fn get(headers: &[(&str, &str)]) -> Request<()> {
        let mut builder = Request::builder().method("GET").uri(SCRIPT_PATH);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder.body(()).unwrap()
    }

    fn post(body: &'static [u8]) -> Request<Full<Bytes>> {
        Request::builder()
            .method("POST")
            .uri(POST_PATH)
            .body(Full::new(Bytes::from_static(body)))
            .unwrap()
    }

    async fn bytes_of(response: Response<Body>) -> Vec<u8> {
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec()
    }

    #[test]
    fn the_tag_names_the_script_and_the_script_posts_to_its_own_site() {
        assert!(TAG.contains(&format!("src=\"{SCRIPT_PATH}\"")));
        assert!(SCRIPT.contains(&format!("var POST = \"{POST_PATH}\"")));
        // Nothing is stored in the browser, and nothing is sent anywhere but this site.
        let code: String = SCRIPT
            .split("*/")
            .last()
            .unwrap_or("")
            .lines()
            .map(|line| line.split("//").next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n");
        for forbidden in [
            "cookie",
            "localStorage",
            "sessionStorage",
            "indexedDB",
            "http:",
            "https:",
            "fetch(",
            "XMLHttpRequest",
            "WebSocket",
        ] {
            assert!(!code.contains(forbidden), "the recorder uses {forbidden}");
        }
        assert_eq!(code.matches("sendBeacon(").count(), 1);
        // It reads which scrolling key was pressed and never a typed character.
        assert!(!SCRIPT.contains(".value"));
        assert!(!SCRIPT.contains("keypress") && !SCRIPT.contains("\"input\""));
    }

    #[tokio::test]
    async fn the_script_is_served_plain_gzipped_and_revalidated() {
        let plain = script(&get(&[]));
        assert_eq!(plain.status(), StatusCode::OK);
        assert_eq!(
            plain.headers().get(CONTENT_TYPE).unwrap(),
            "text/javascript; charset=utf-8"
        );
        assert!(plain.headers().get(CONTENT_ENCODING).is_none());
        let etag = plain.headers().get(ETAG).unwrap().clone();
        assert_eq!(bytes_of(plain).await, SCRIPT.as_bytes());

        let zipped = script(&get(&[("accept-encoding", "br, gzip")]));
        assert_eq!(zipped.headers().get(CONTENT_ENCODING).unwrap(), "gzip");
        let packed = bytes_of(zipped).await;
        assert!(packed.len() < SCRIPT.len() / 2);
        let mut text = String::new();
        flate2::read::GzDecoder::new(&packed[..])
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, SCRIPT);
        let refused = script(&get(&[("accept-encoding", "gzip;q=0, br")]));
        assert!(refused.headers().get(CONTENT_ENCODING).is_none());

        let again = script(&get(&[("if-none-match", etag.to_str().unwrap())]));
        assert_eq!(again.status(), StatusCode::NOT_MODIFIED);
        assert!(bytes_of(again).await.is_empty());

        let head = script(
            &Request::builder()
                .method("HEAD")
                .uri(SCRIPT_PATH)
                .body(())
                .unwrap(),
        );
        assert_eq!(head.status(), StatusCode::OK);
        assert_eq!(
            head.headers().get(CONTENT_LENGTH).unwrap(),
            &SCRIPT.len().to_string()
        );
        assert!(bytes_of(head).await.is_empty());
        let wrong = script(
            &Request::builder()
                .method("POST")
                .uri(SCRIPT_PATH)
                .body(())
                .unwrap(),
        );
        assert_eq!(wrong.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    async fn a_piece_is_kept_exactly_as_posted() {
        let (response, piece) = accept(post(br#"{"v":1,"p":"abc","n":0}"#), 0).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(piece.as_deref(), Some(r#"{"v":1,"p":"abc","n":0}"#));
        // What it says is not judged here: that is the analysis's work.
        let (response, piece) = accept(post(b"not json at all"), 0).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(piece.as_deref(), Some("not json at all"));
    }

    #[tokio::test]
    async fn what_is_not_a_piece_is_refused() {
        let wrong_method = Request::builder()
            .method("GET")
            .uri(POST_PATH)
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (response, piece) = accept(wrong_method, 0).await;
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(response.headers().get(ALLOW).unwrap(), "POST");
        assert!(piece.is_none());

        let (response, piece) = accept(post(b""), 0).await;
        assert_eq!((response.status(), piece), (StatusCode::BAD_REQUEST, None));
        let (response, piece) = accept(post(&[0xff, 0xfe, 0x00]), 0).await;
        assert_eq!((response.status(), piece), (StatusCode::BAD_REQUEST, None));

        let big: &'static [u8] = Box::leak(vec![b'a'; MAX_PIECE + 1].into_boxed_slice());
        let (response, piece) = accept(post(big), 0).await;
        assert_eq!(
            (response.status(), piece),
            (StatusCode::PAYLOAD_TOO_LARGE, None)
        );
        let at_the_limit: &'static [u8] = Box::leak(vec![b'a'; MAX_PIECE].into_boxed_slice());
        let (response, piece) = accept(post(at_the_limit), 0).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(piece.map(|p| p.len()), Some(MAX_PIECE));

        let (response, piece) = accept(post(b"{}"), MAX_POSTS).await;
        assert_eq!(
            (response.status(), piece),
            (StatusCode::TOO_MANY_REQUESTS, None)
        );
    }
}
