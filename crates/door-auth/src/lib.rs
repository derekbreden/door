//! Passkey sign-in and sessions for the private analysis site.
//!
//! The site has exactly one user, the owner. He signs in with a passkey (Face ID or Touch ID);
//! there are no passwords. Several stateless machines serve the same hostname, so everything a
//! later request needs travels either in a cookie sealed with the shared secret or in the
//! shared object store:
//!
//! - `auth/passkeys.json`: registered passkeys (public keys only), updated with conditional
//!   puts and cached for 30 seconds.
//! - `auth/revoked.json`: signed-out sessions and the "sign out everywhere" time, cached for
//!   30 seconds.
//! - `auth/tickets/`: one-time enrolment links for adding a device, stored as hashes.
//!
//! Secrets never travel in a query string: the bootstrap code is pasted into the form at
//! `/-/auth/enrol` and sent in a POST body, and the add-a-device link carries its ticket in
//! the URL fragment (`/-/auth/enrol#ticket=...`), which browsers do not send to servers.
//!
//! The ceremony challenge travels in the encrypted `door_ceremony` cookie (five minutes) so
//! either machine can finish what the other started. The session is the signed
//! `door_session` cookie, renewed when more than a day old.
//!
//! Rate limiting of the `/-/auth/` endpoints is in memory and therefore per machine.

#![forbid(unsafe_code)]

mod crypto;
mod limit;
mod pages;
mod routes;
mod store;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use webauthn_rs::prelude::{Url, Webauthn, WebauthnBuilder};

use crate::crypto::{Keys, SessionClaims};
use crate::limit::RateLimiter;
use crate::store::{JsonDoc, PasskeyFile, RevokedFile, Tickets};

pub(crate) const SESSION_COOKIE: &str = "door_session";
pub(crate) const CEREMONY_COOKIE: &str = "door_ceremony";
pub(crate) const CEREMONY_TTL_SECS: u64 = 300;
/// A session cookie older than this is re-issued on the next request.
pub(crate) const RENEW_AFTER_SECS: u64 = 24 * 60 * 60;
const MIN_BOOTSTRAP_CODE_LEN: usize = 16;

/// How the sign-in layer is set up. Every machine must be given the same values.
pub struct AuthOptions {
    /// WebAuthn relying party id, for example `derekbreden.com`.
    pub rp_id: String,
    /// The exact origin pages are served from, for example `https://derekbreden.com`.
    pub origin: String,
    /// Name shown by the browser when making a passkey.
    pub rp_name: String,
    /// Signs session cookies and encrypts ceremony cookies; the same on every machine.
    pub secret: [u8; 32],
    /// Shared store holding passkey public keys, revocations and enrolment tickets.
    pub store: Arc<dyn object_store::ObjectStore>,
    /// Lets the owner create the very first passkey by pasting it at `/-/auth/enrol`. Ignored
    /// once any passkey exists. At least 16 characters.
    pub bootstrap_code: Option<String>,
    /// How long a session lasts without use; each day of use extends it. Usually 30 days.
    pub session_ttl: Duration,
}

impl AuthOptions {
    /// The default session lifetime: 30 days, sliding.
    pub const DEFAULT_SESSION_TTL: Duration = Duration::from_secs(30 * 24 * 60 * 60);
}

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("auth configuration: {0}")]
    Config(String),
    #[error("object store: {0}")]
    Store(#[from] object_store::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("stored document {0} could not be read")]
    Corrupt(String),
    #[error("too many concurrent updates to the shared store")]
    Conflict,
    #[error("no randomness available")]
    Random,
    #[error("encryption failed")]
    Crypto,
    #[error("webauthn: {0}")]
    Webauthn(#[from] webauthn_rs::prelude::WebauthnError),
}

/// Put into request extensions for the protected router, so pages can tell who signed in.
#[derive(Debug, Clone)]
pub struct SignedIn {
    /// Credential id (base64url) of the passkey used to sign in.
    pub credential_id: String,
    /// Unix seconds of the passkey sign-in.
    pub signed_in_at: u64,
}

/// Passkey sign-in for one owner, shared by every request on this machine.
pub struct Auth {
    pub(crate) webauthn: Webauthn,
    pub(crate) keys: Keys,
    pub(crate) origin: String,
    pub(crate) rp_name: String,
    pub(crate) secure_cookies: bool,
    pub(crate) bootstrap_code: Option<String>,
    pub(crate) session_ttl: u64,
    pub(crate) passkeys: JsonDoc<PasskeyFile>,
    pub(crate) revoked: JsonDoc<RevokedFile>,
    pub(crate) tickets: Tickets,
    pub(crate) limiter: RateLimiter,
    /// Ceremony cookies already finished on this machine, by hash, with their expiry. Across
    /// machines a ceremony cookie could be replayed within its five minutes; this closes the
    /// window on one machine.
    pub(crate) used_ceremonies: Mutex<HashMap<[u8; 32], u64>>,
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Auth {
    pub async fn new(options: AuthOptions) -> Result<Arc<Auth>, AuthError> {
        let origin_url = Url::parse(&options.origin)
            .map_err(|_| AuthError::Config("origin is not a URL".into()))?;
        let origin = origin_url.origin().ascii_serialization();
        if origin != options.origin.trim_end_matches('/') {
            return Err(AuthError::Config(
                "origin must be scheme, host and optional port only".into(),
            ));
        }
        let secure_cookies = match origin_url.scheme() {
            "https" => true,
            // Plain http is only for trying things on this computer.
            "http" if matches!(origin_url.host_str(), Some("localhost" | "127.0.0.1")) => false,
            _ => return Err(AuthError::Config("origin must be https".into())),
        };
        let webauthn = WebauthnBuilder::new(&options.rp_id, &origin_url)?
            .rp_name(&options.rp_name)
            .build()?;
        if let Some(code) = &options.bootstrap_code
            && code.chars().count() < MIN_BOOTSTRAP_CODE_LEN
        {
            return Err(AuthError::Config(format!(
                "bootstrap code must be at least {MIN_BOOTSTRAP_CODE_LEN} characters"
            )));
        }
        let session_ttl = options.session_ttl.as_secs();
        if session_ttl < 60 * 60 {
            return Err(AuthError::Config(
                "session_ttl must be at least an hour".into(),
            ));
        }
        let auth = Arc::new(Auth {
            webauthn,
            keys: Keys::derive(&options.secret)?,
            origin,
            rp_name: options.rp_name,
            secure_cookies,
            bootstrap_code: options.bootstrap_code.filter(|c| !c.is_empty()),
            session_ttl,
            passkeys: JsonDoc::new(options.store.clone(), store::PASSKEYS_PATH),
            revoked: JsonDoc::new(options.store.clone(), store::REVOKED_PATH),
            tickets: Tickets::new(options.store),
            // A sign-in takes three requests; this allows a burst of ten sign-ins and then one
            // request every two seconds.
            limiter: RateLimiter::new(30, 0.5),
            used_ceremonies: Mutex::new(HashMap::new()),
        });
        match auth.passkeys.get().await {
            Ok(file) => tracing::info!(passkeys = file.passkeys.len(), "door-auth ready"),
            Err(e) => tracing::warn!(error = %e, "door-auth could not read passkeys yet"),
        }
        Ok(auth)
    }

    /// Wraps a router: requests without a valid session get a redirect to the sign-in page
    /// (HTML requests) or a 401 JSON answer (everything else). The sign-in routes live under
    /// `/-/auth/` and are added here.
    pub fn protect(self: &Arc<Self>, inner: Router) -> Router {
        let guarded = inner.layer(middleware::from_fn_with_state(
            self.clone(),
            require_session,
        ));
        Router::new()
            .nest("/-/auth", routes::router(self.clone()))
            .merge(guarded)
    }

    pub(crate) fn session_cookie(&self, value: &str, max_age: u64) -> String {
        let secure = if self.secure_cookies { "; Secure" } else { "" };
        format!(
            "{SESSION_COOKIE}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure}"
        )
    }

    pub(crate) fn ceremony_cookie(&self, value: &str, max_age: u64) -> String {
        let secure = if self.secure_cookies { "; Secure" } else { "" };
        format!(
            "{CEREMONY_COOKIE}={value}; Path=/-/auth/; Max-Age={max_age}; HttpOnly; SameSite=Strict{secure}"
        )
    }

    /// A `Set-Cookie` value starting a new session for the passkey `cred`.
    pub(crate) fn new_session(&self, cred: &str, now: u64) -> Result<String, AuthError> {
        let claims = SessionClaims {
            cred: cred.to_string(),
            auth: now,
            iat: now,
            exp: now.saturating_add(self.session_ttl),
            sid: crypto::random_token()?,
        };
        Ok(self.session_cookie(&self.keys.sign_session(&claims)?, self.session_ttl))
    }

    /// A `Set-Cookie` value extending `claims` from `now`.
    pub(crate) fn renewed_session(
        &self,
        claims: &SessionClaims,
        now: u64,
    ) -> Result<String, AuthError> {
        let renewed = SessionClaims {
            iat: now,
            exp: now.saturating_add(self.session_ttl),
            ..claims.clone()
        };
        Ok(self.session_cookie(&self.keys.sign_session(&renewed)?, self.session_ttl))
    }

    /// The valid session carried by these request headers, if any. Checks the signature and
    /// lifetime, the revocation list, and that the passkey that signed in still exists.
    pub(crate) async fn session(
        &self,
        headers: &HeaderMap,
        now: u64,
    ) -> Result<Option<SessionClaims>, AuthError> {
        for value in cookie_values(headers, SESSION_COOKIE) {
            if let Some(claims) = self.keys.verify_session(&value, now) {
                return self.still_valid(claims).await;
            }
        }
        Ok(None)
    }

    async fn still_valid(&self, claims: SessionClaims) -> Result<Option<SessionClaims>, AuthError> {
        let revoked = self.revoked.get().await?;
        if claims.auth < revoked.not_before || revoked.sids.iter().any(|r| r.sid == claims.sid) {
            return Ok(None);
        }
        if self.passkeys.get().await?.find(&claims.cred).is_some() {
            return Ok(Some(claims));
        }
        // A passkey just added on another machine is not in this machine's cache yet. Only a
        // correctly signed cookie gets this far, so the extra read cannot be forced by strangers.
        let fresh = self.passkeys.get_fresh().await?;
        Ok(fresh.find(&claims.cred).is_some().then_some(claims))
    }

    /// Whether the setup-code form is offered: a code is configured and no passkey exists.
    pub(crate) async fn bootstrap_open(&self) -> Result<bool, AuthError> {
        if self.bootstrap_code.is_none() {
            return Ok(false);
        }
        Ok(self.passkeys.get_fresh().await?.passkeys.is_empty())
    }

    /// Whether `code` may create the first passkey: a code is configured, it matches (compared
    /// in constant time), and no passkey exists yet.
    pub(crate) async fn bootstrap_allowed(&self, code: &str) -> Result<bool, AuthError> {
        let Some(expected) = &self.bootstrap_code else {
            return Ok(false);
        };
        let matches = crypto::secret_eq(code, expected);
        // Always read the store so a wrong code costs the same as a right one.
        let passkeys = self.passkeys.get_fresh().await?;
        Ok(matches && passkeys.passkeys.is_empty())
    }

    /// Records that a ceremony cookie has been used; `false` if it already was on this machine.
    pub(crate) fn mark_ceremony_used(&self, cookie: &str, exp: u64, now: u64) -> bool {
        let Ok(mut used) = self.used_ceremonies.lock() else {
            return true;
        };
        used.retain(|_, e| *e > now);
        if used.len() > 10_000 {
            used.clear();
        }
        used.insert(crypto::sha256(cookie.as_bytes()), exp)
            .is_none()
    }
}

/// Values of every cookie called `name` in the request. Bounded, so a hostile header cannot
/// make this expensive.
pub(crate) fn cookie_values(headers: &HeaderMap, name: &str) -> Vec<String> {
    let mut out = Vec::new();
    for header_value in headers.get_all(header::COOKIE).iter().take(8) {
        let Ok(s) = header_value.to_str() else {
            continue;
        };
        for pair in s.split(';').take(64) {
            if let Some((k, v)) = pair.split_once('=')
                && k.trim() == name
            {
                out.push(v.trim().trim_matches('"').to_string());
                if out.len() >= 4 {
                    return out;
                }
            }
        }
    }
    out
}

/// Headers every response from this layer carries.
pub(crate) fn harden(headers: &mut HeaderMap) {
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if !headers.contains_key(header::CONTENT_SECURITY_POLICY) {
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
        );
    }
}

pub(crate) fn json_error(status: StatusCode, message: &str) -> Response {
    let mut resp = (status, axum::Json(serde_json::json!({ "error": message }))).into_response();
    harden(resp.headers_mut());
    resp
}

/// Whether a request wants a page rather than data.
fn wants_html(method: &Method, headers: &HeaderMap) -> bool {
    (method == Method::GET || method == Method::HEAD)
        && headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|a| a.contains("text/html"))
}

/// Keeps a post-sign-in destination on this site: a path, never another host, never an auth
/// route, never something odd.
pub(crate) fn safe_next(next: &str) -> String {
    let ok = next.starts_with('/')
        && !next.starts_with("//")
        && !next.starts_with("/\\")
        && !next.starts_with("/-/auth/")
        && next.len() <= 2048
        && !next.chars().any(|c| c.is_control() || c == '\\');
    if ok {
        next.to_string()
    } else {
        "/".to_string()
    }
}

pub(crate) fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub(crate) fn redirect(location: &str) -> Response {
    let mut resp = StatusCode::SEE_OTHER.into_response();
    if let Ok(v) = HeaderValue::from_str(location) {
        resp.headers_mut().insert(header::LOCATION, v);
    }
    harden(resp.headers_mut());
    resp
}

fn sign_in_redirect(req: &Request) -> Response {
    let target = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let next = safe_next(target);
    if next == "/" {
        redirect("/-/auth/signin")
    } else {
        redirect(&format!("/-/auth/signin?next={}", percent_encode(&next)))
    }
}

async fn require_session(State(auth): State<Arc<Auth>>, mut req: Request, next: Next) -> Response {
    let now = now();
    match auth.session(req.headers(), now).await {
        Ok(Some(claims)) => {
            req.extensions_mut().insert(SignedIn {
                credential_id: claims.cred.clone(),
                signed_in_at: claims.auth,
            });
            let mut resp = next.run(req).await;
            if now.saturating_sub(claims.iat) > RENEW_AFTER_SECS {
                match auth.renewed_session(&claims, now) {
                    Ok(cookie) => {
                        if let Ok(v) = HeaderValue::from_str(&cookie) {
                            resp.headers_mut().append(header::SET_COOKIE, v);
                        }
                    }
                    Err(e) => tracing::warn!(error = %e, "could not renew session"),
                }
            }
            resp
        }
        Ok(None) => {
            if wants_html(req.method(), req.headers()) {
                sign_in_redirect(&req)
            } else {
                json_error(StatusCode::UNAUTHORIZED, "Sign in required.")
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "session check failed");
            json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Sign-in is unavailable for a moment. Try again shortly.",
            )
        }
    }
}
