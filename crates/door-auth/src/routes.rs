//! The `/-/auth/` routes: sign in, enrol a passkey, manage devices, sign out.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Form, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::{Deserialize, Serialize};
use webauthn_rs::prelude::{
    DiscoverableAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Uuid,
};

use crate::crypto::{SessionClaims, b64};
use crate::pages::{self, DeviceRow};
use crate::store::{MAX_REVOKED_SIDS, RevokedSid, StoredPasskey, Tickets};
use crate::{
    Auth, AuthError, CEREMONY_COOKIE, CEREMONY_TTL_SECS, cookie_values, harden, json_error, now,
    redirect, safe_next,
};

const BODY_LIMIT: usize = 64 * 1024;
const CEREMONY_PURPOSE: &str = "door_ceremony";

pub(crate) fn router(auth: Arc<Auth>) -> Router {
    Router::new()
        .route("/signin", get(sign_in_page))
        .route("/signin/start", post(sign_in_start))
        .route("/signin/finish", post(sign_in_finish))
        .route("/enrol", get(enrol_page))
        .route("/enrol/start", post(enrol_start))
        .route("/enrol/finish", post(enrol_finish))
        .route("/devices", get(devices_page))
        .route("/devices/remove", post(devices_remove))
        .route("/devices/link", post(devices_link))
        .route("/signout", post(sign_out))
        .route("/signout-everywhere", post(sign_out_everywhere))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .layer(middleware::from_fn_with_state(auth.clone(), guard))
        .with_state(auth)
}

/// Rate limits, refuses cross-site writes, and adds the security headers.
async fn guard(State(auth): State<Arc<Auth>>, req: Request, next: Next) -> Response {
    if let Some(ConnectInfo(addr)) = req.extensions().get::<ConnectInfo<SocketAddr>>()
        && !auth.limiter.allow(addr.ip(), Instant::now())
    {
        // The journal outlives the short list of recent addresses, so no address goes in it.
        tracing::info!("auth rate limit reached");
        let mut resp = json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts. Wait a minute and try again.",
        );
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("30"));
        return resp;
    }
    if req.method() != Method::GET
        && req.method() != Method::HEAD
        && !same_origin(&auth, req.headers())
    {
        return json_error(
            StatusCode::FORBIDDEN,
            "This request did not come from this site.",
        );
    }
    let mut resp = next.run(req).await;
    harden(resp.headers_mut());
    resp
}

/// Cookies are SameSite already; this also stops a write that arrives from another origin.
fn same_origin(auth: &Auth, headers: &HeaderMap) -> bool {
    match headers.get(header::ORIGIN).map(|v| v.to_str()) {
        Some(Ok(origin)) => origin == auth.origin,
        Some(Err(_)) => false,
        None => headers
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s == "same-origin"),
    }
}

#[derive(Serialize, Deserialize)]
struct Ceremony {
    exp: u64,
    step: Step,
}

#[derive(Serialize, Deserialize)]
enum Step {
    Register {
        state: PasskeyRegistration,
        grant: Grant,
        label: String,
    },
    SignIn {
        state: DiscoverableAuthentication,
    },
}

#[derive(Serialize, Deserialize, Clone)]
enum Grant {
    Bootstrap,
    Ticket { hash: String },
}

fn with_cookie(mut resp: Response, cookie: &str) -> Response {
    if let Ok(v) = HeaderValue::from_str(cookie) {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
    resp
}

fn internal(e: AuthError) -> Response {
    tracing::warn!(error = %e, "auth request failed");
    json_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "Something went wrong on the server. Try again shortly.",
    )
}

fn json_ok(value: serde_json::Value) -> Response {
    axum::Json(value).into_response()
}

fn seal_ceremony(auth: &Auth, step: Step, now: u64) -> Result<String, AuthError> {
    let ceremony = Ceremony {
        exp: now.saturating_add(CEREMONY_TTL_SECS),
        step,
    };
    let sealed = auth
        .keys
        .seal(CEREMONY_PURPOSE, &serde_json::to_vec(&ceremony)?)?;
    Ok(auth.ceremony_cookie(&sealed, CEREMONY_TTL_SECS))
}

/// Opens the ceremony cookie, once. Returns the error response to send if it cannot be used.
fn take_ceremony(auth: &Auth, headers: &HeaderMap, now: u64) -> Result<Ceremony, Response> {
    let expired = || {
        json_error(
            StatusCode::BAD_REQUEST,
            "This attempt took too long or was already used. Start again.",
        )
    };
    for value in cookie_values(headers, CEREMONY_COOKIE) {
        let Some(plain) = auth.keys.open(CEREMONY_PURPOSE, &value) else {
            continue;
        };
        let Ok(ceremony) = serde_json::from_slice::<Ceremony>(&plain) else {
            continue;
        };
        if ceremony.exp <= now || !auth.mark_ceremony_used(&value, ceremony.exp, now) {
            return Err(expired());
        }
        return Ok(ceremony);
    }
    Err(expired())
}

fn parse_json<T: serde::de::DeserializeOwned>(body: &Bytes) -> Result<T, Response> {
    serde_json::from_slice(body)
        .map_err(|_| json_error(StatusCode::BAD_REQUEST, "The request was not understood."))
}

fn clean_label(label: &str) -> String {
    let cleaned: String = label
        .chars()
        .filter(|c| !c.is_control())
        .take(60)
        .collect::<String>()
        .trim()
        .to_string();
    if cleaned.is_empty() {
        "Passkey".to_string()
    } else {
        cleaned
    }
}

// ----- sign in -----

async fn sign_in_page(Query(q): Query<HashMap<String, String>>) -> Response {
    let next = safe_next(q.get("next").map(String::as_str).unwrap_or("/"));
    pages::sign_in(&next)
}

async fn sign_in_start(State(auth): State<Arc<Auth>>) -> Response {
    let now = now();
    let (rcr, state) = match auth.webauthn.start_discoverable_authentication() {
        Ok(v) => v,
        Err(e) => return internal(e.into()),
    };
    let mut options = match serde_json::to_value(&rcr) {
        Ok(v) => v,
        Err(e) => return internal(e.into()),
    };
    // webauthn-rs asks for conditional (autofill) mediation; this page uses a button instead.
    if let Some(o) = options.as_object_mut() {
        o.remove("mediation");
    }
    match seal_ceremony(&auth, Step::SignIn { state }, now) {
        Ok(cookie) => with_cookie(json_ok(options), &cookie),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct SignInFinish {
    credential: PublicKeyCredential,
    #[serde(default)]
    next: Option<String>,
}

async fn sign_in_finish(
    State(auth): State<Arc<Auth>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let now = now();
    let req: SignInFinish = match parse_json(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let ceremony = match take_ceremony(&auth, &headers, now) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Step::SignIn { state } = ceremony.step else {
        return json_error(StatusCode::BAD_REQUEST, "Start signing in again.");
    };
    let not_recognised = || {
        json_error(
            StatusCode::UNAUTHORIZED,
            "That passkey is not registered for this site.",
        )
    };
    // A discoverable credential reports whose it is; it must be the owner's.
    if let Some(handle) = &req.credential.response.user_handle
        && handle.as_slice() != auth.keys.owner_handle().as_slice()
    {
        return not_recognised();
    }
    let cred_id = b64(req.credential.get_credential_id());
    // Read fresh: a passkey removed on another machine must stop working at once.
    let file = match auth.passkeys.get_fresh().await {
        Ok(f) => f,
        Err(e) => return internal(e),
    };
    let Some(stored) = file.find(&cred_id) else {
        return not_recognised();
    };
    let result = match auth.webauthn.finish_discoverable_authentication_v2(
        &req.credential,
        state,
        &stored.passkey,
    ) {
        Ok(r) => r,
        Err(e) => {
            tracing::info!(error = %e, "passkey sign-in refused");
            return json_error(
                StatusCode::UNAUTHORIZED,
                "Sign-in could not be verified. Try again.",
            );
        }
    };
    let updated = auth
        .passkeys
        .update(|f| {
            if let Some(p) = f.passkeys.iter_mut().find(|p| p.id == cred_id) {
                p.passkey.update_credential(&result);
                p.last_used = Some(now);
            }
            Ok(())
        })
        .await;
    if let Err(e) = updated {
        // The signature counter guards against cloned authenticators; do not skip saving it.
        if result.needs_update() {
            return internal(e);
        }
        tracing::warn!(error = %e, "could not record passkey use");
    }
    let session = match auth.new_session(&cred_id, now) {
        Ok(c) => c,
        Err(e) => return internal(e),
    };
    let next = safe_next(req.next.as_deref().unwrap_or("/"));
    tracing::info!("owner signed in");
    let resp = with_cookie(json_ok(serde_json::json!({ "next": next })), &session);
    with_cookie(resp, &auth.ceremony_cookie("", 0))
}

// ----- enrol -----

async fn enrol_page(State(auth): State<Arc<Auth>>, headers: HeaderMap) -> Response {
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let first = match auth.bootstrap_open().await {
        Ok(open) => open,
        Err(e) => {
            tracing::warn!(error = %e, "enrol page");
            return pages::message(
                StatusCode::SERVICE_UNAVAILABLE,
                "Try again shortly",
                "The server could not check the passkeys just now.",
            );
        }
    };
    pages::enrol(pages::guess_label(ua), first)
}

#[derive(Deserialize)]
struct EnrolStart {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    ticket: Option<String>,
    #[serde(default)]
    label: String,
}

async fn enrol_start(State(auth): State<Arc<Auth>>, body: Bytes) -> Response {
    let now = now();
    let req: EnrolStart = match parse_json(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let unusable = || {
        json_error(
            StatusCode::FORBIDDEN,
            "This link does not work. It may have expired or been used already.",
        )
    };
    let grant = if let Some(code) = &req.code {
        match auth.bootstrap_allowed(code).await {
            Ok(true) => Grant::Bootstrap,
            Ok(false) => return unusable(),
            Err(e) => return internal(e),
        }
    } else if let Some(ticket) = &req.ticket {
        let Some(hash) = Tickets::hash(ticket) else {
            return unusable();
        };
        match auth.tickets.is_valid(&hash, now).await {
            Ok(true) => Grant::Ticket { hash },
            Ok(false) => return unusable(),
            Err(e) => return internal(e),
        }
    } else {
        return unusable();
    };
    let existing = match auth.passkeys.get_fresh().await {
        Ok(f) => f,
        Err(e) => return internal(e),
    };
    let exclude: Vec<_> = existing
        .passkeys
        .iter()
        .map(|p| p.passkey.cred_id().clone())
        .collect();
    let user = Uuid::from_bytes(auth.keys.owner_handle());
    let (ccr, state) = match auth.webauthn.start_passkey_registration(
        user,
        &auth.rp_name,
        &auth.rp_name,
        (!exclude.is_empty()).then_some(exclude),
    ) {
        Ok(v) => v,
        Err(e) => return internal(e.into()),
    };
    let mut options = match serde_json::to_value(&ccr) {
        Ok(v) => v,
        Err(e) => return internal(e.into()),
    };
    require_resident_key(&mut options);
    let step = Step::Register {
        state,
        grant,
        label: clean_label(&req.label),
    };
    match seal_ceremony(&auth, step, now) {
        Ok(cookie) => with_cookie(json_ok(options), &cookie),
        Err(e) => internal(e),
    }
}

/// Asks the browser for a discoverable credential, so signing in needs no username. webauthn-rs
/// leaves this off for passkeys (security keys have little room); it does not check it when
/// finishing, so changing the request is safe.
pub(crate) fn require_resident_key(options: &mut serde_json::Value) {
    let Some(pk) = options
        .get_mut("publicKey")
        .and_then(serde_json::Value::as_object_mut)
    else {
        return;
    };
    let sel = pk
        .entry("authenticatorSelection")
        .or_insert_with(|| serde_json::json!({ "userVerification": "required" }));
    if let Some(sel) = sel.as_object_mut() {
        sel.insert("residentKey".into(), "required".into());
        sel.insert("requireResidentKey".into(), true.into());
    }
}

#[derive(Deserialize)]
struct EnrolFinish {
    credential: RegisterPublicKeyCredential,
}

async fn enrol_finish(State(auth): State<Arc<Auth>>, headers: HeaderMap, body: Bytes) -> Response {
    let now = now();
    let req: EnrolFinish = match parse_json(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let ceremony = match take_ceremony(&auth, &headers, now) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Step::Register {
        state,
        grant,
        label,
    } = ceremony.step
    else {
        return json_error(StatusCode::BAD_REQUEST, "Start again.");
    };
    let passkey = match auth
        .webauthn
        .finish_passkey_registration(&req.credential, &state)
    {
        Ok(p) => p,
        Err(e) => {
            tracing::info!(error = %e, "passkey registration refused");
            return json_error(
                StatusCode::BAD_REQUEST,
                "The new passkey could not be verified. Try again.",
            );
        }
    };
    if let Grant::Ticket { hash } = &grant {
        match auth.tickets.consume(hash, now).await {
            Ok(true) => {}
            Ok(false) => {
                return json_error(
                    StatusCode::FORBIDDEN,
                    "This link was already used or has expired. Make a new one.",
                );
            }
            Err(e) => return internal(e),
        }
    }
    let id = b64(passkey.cred_id());
    let entry = StoredPasskey {
        id: id.clone(),
        label,
        created: now,
        last_used: Some(now),
        passkey,
    };
    let added = auth
        .passkeys
        .update(|f| {
            if matches!(grant, Grant::Bootstrap) && !f.passkeys.is_empty() {
                return Ok(false);
            }
            if f.find(&id).is_none() {
                f.passkeys.push(entry.clone());
            }
            Ok(true)
        })
        .await;
    match added {
        Ok(true) => {}
        Ok(false) => {
            return json_error(
                StatusCode::FORBIDDEN,
                "A passkey already exists. Sign in with it, then add devices from there.",
            );
        }
        Err(e) => return internal(e),
    }
    tracing::info!(first = matches!(grant, Grant::Bootstrap), "passkey added");
    let session = match auth.new_session(&id, now) {
        Ok(c) => c,
        Err(e) => return internal(e),
    };
    let resp = with_cookie(json_ok(serde_json::json!({ "next": "/" })), &session);
    with_cookie(resp, &auth.ceremony_cookie("", 0))
}

// ----- devices -----

async fn signed_in(auth: &Auth, headers: &HeaderMap) -> Result<SessionClaims, Response> {
    match auth.session(headers, now()).await {
        Ok(Some(c)) => Ok(c),
        Ok(None) => Err(redirect("/-/auth/signin?next=/")),
        Err(e) => Err(internal(e)),
    }
}

async fn render_devices(auth: &Auth, claims: &SessionClaims, link: Option<String>) -> Response {
    let file = match auth.passkeys.get_fresh().await {
        Ok(f) => f,
        Err(e) => return internal(e),
    };
    let rows: Vec<DeviceRow> = file
        .passkeys
        .iter()
        .map(|p| DeviceRow {
            id: p.id.clone(),
            label: p.label.clone(),
            created: p.created,
            last_used: p.last_used,
            current: p.id == claims.cred,
        })
        .collect();
    match link {
        Some(url) => {
            let svg = pages::qr_svg(&url).unwrap_or_default();
            pages::devices(&rows, Some((&url, &svg)))
        }
        None => pages::devices(&rows, None),
    }
}

async fn devices_page(State(auth): State<Arc<Auth>>, headers: HeaderMap) -> Response {
    match signed_in(&auth, &headers).await {
        Ok(claims) => render_devices(&auth, &claims, None).await,
        Err(resp) => resp,
    }
}

async fn devices_link(State(auth): State<Arc<Auth>>, headers: HeaderMap) -> Response {
    let claims = match signed_in(&auth, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let ticket = match auth.tickets.create(now()).await {
        Ok(t) => t,
        Err(e) => return internal(e),
    };
    tracing::info!("enrolment link created");
    let url = format!("{}/-/auth/enrol#ticket={ticket}", auth.origin);
    render_devices(&auth, &claims, Some(url)).await
}

async fn devices_remove(
    State(auth): State<Arc<Auth>>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    if let Err(resp) = signed_in(&auth, &headers).await {
        return resp;
    }
    let Some(id) = form.get("id").cloned() else {
        return redirect("/-/auth/devices");
    };
    let removed = auth
        .passkeys
        .update(|f| {
            // Keep at least one, or nobody could sign in until the bootstrap code is used.
            if f.passkeys.len() <= 1 {
                return Ok(false);
            }
            let before = f.passkeys.len();
            f.passkeys.retain(|p| p.id != id);
            Ok(f.passkeys.len() != before)
        })
        .await;
    match removed {
        Ok(true) => tracing::info!("passkey removed"),
        Ok(false) => {}
        Err(e) => return internal(e),
    }
    redirect("/-/auth/devices")
}

// ----- sign out -----

async fn sign_out(State(auth): State<Arc<Auth>>, headers: HeaderMap) -> Response {
    let now = now();
    if let Ok(Some(claims)) = auth.session(&headers, now).await {
        let until = claims.exp.max(now).saturating_add(auth.session_ttl);
        let result = auth
            .revoked
            .update(|r| {
                r.sids.retain(|s| s.until > now);
                if r.sids.len() >= MAX_REVOKED_SIDS {
                    // Too many to track one by one: sign out every session instead.
                    r.not_before = now.saturating_add(1);
                    r.sids.clear();
                } else if !r.sids.iter().any(|s| s.sid == claims.sid) {
                    r.sids.push(RevokedSid {
                        sid: claims.sid.clone(),
                        until,
                    });
                }
                Ok(())
            })
            .await;
        if let Err(e) = result {
            return internal(e);
        }
        tracing::info!("owner signed out");
    }
    with_cookie(redirect("/-/auth/signin"), &auth.session_cookie("", 0))
}

async fn sign_out_everywhere(State(auth): State<Arc<Auth>>, headers: HeaderMap) -> Response {
    let now = now();
    if let Err(resp) = signed_in(&auth, &headers).await {
        return resp;
    }
    let result = auth
        .revoked
        .update(|r| {
            // Sessions signed in during this very second are included.
            r.not_before = now.saturating_add(1);
            r.sids.retain(|s| s.until > now);
            Ok(())
        })
        .await;
    if let Err(e) = result {
        return internal(e);
    }
    tracing::info!("owner signed out everywhere");
    with_cookie(redirect("/-/auth/signin"), &auth.session_cookie("", 0))
}
