//! End-to-end tests through the router, with a software authenticator standing in for Face ID.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::routing::get;
use http_body_util::BodyExt;
use object_store::ObjectStore;
use object_store::memory::InMemory;
use tower::ServiceExt;
use webauthn_authenticator_rs::WebauthnAuthenticator;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;

use crate::crypto::SessionClaims;
use crate::{Auth, AuthOptions, now};

const ORIGIN: &str = "https://door.example";
const CODE: &str = "bootstrap-code-for-tests-0123456789";

async fn auth_with(store: Arc<dyn ObjectStore>, secret: [u8; 32]) -> Arc<Auth> {
    Auth::new(AuthOptions {
        rp_id: "door.example".into(),
        origin: ORIGIN.into(),
        rp_name: "door.example".into(),
        secret,
        store,
        bootstrap_code: Some(CODE.into()),
        session_ttl: AuthOptions::DEFAULT_SESSION_TTL,
    })
    .await
    .expect("auth")
}

fn app(auth: &Arc<Auth>) -> Router {
    auth.protect(
        Router::new()
            .route("/", get(|| async { "hello" }))
            .route("/api/data", get(|| async { "secret data" })),
    )
}

struct Resp {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: String,
}

impl Resp {
    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).expect("json body")
    }
    /// `name=value` for the first Set-Cookie called `name`.
    fn cookie(&self, name: &str) -> Option<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|v| v.starts_with(&format!("{name}=")))
            .and_then(|v| v.split(';').next())
            .map(str::to_string)
    }
}

async fn send(app: &Router, req: Request<Body>) -> Resp {
    let resp = app.clone().oneshot(req).await.expect("infallible");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    Resp {
        status,
        headers,
        body: String::from_utf8_lossy(&bytes).into_owned(),
    }
}

fn get_html(path: &str, cookie: Option<&str>) -> Request<Body> {
    let mut b = Request::get(path).header(header::ACCEPT, "text/html,*/*");
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    b.body(Body::empty()).expect("request")
}

fn post_json(path: &str, cookie: Option<&str>, body: &serde_json::Value) -> Request<Body> {
    let mut b = Request::post(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    b.body(Body::from(body.to_string())).expect("request")
}

fn post_form(path: &str, cookie: &str, body: &str) -> Request<Body> {
    Request::post(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body.to_string()))
        .expect("request")
}

fn origin() -> url::Url {
    url::Url::parse(ORIGIN).expect("url")
}

/// Runs enrolment with the soft authenticator; returns the session cookie.
async fn enrol(
    app: &Router,
    soft: &mut SoftPasskey,
    grant: serde_json::Value,
) -> Result<String, Resp> {
    let mut body = grant;
    body["label"] = "Test device".into();
    let start = send(app, post_json("/-/auth/enrol/start", None, &body)).await;
    if start.status != StatusCode::OK {
        return Err(start);
    }
    let ceremony = start.cookie("door_ceremony").expect("ceremony cookie");
    let mut options = start.json();
    let sel = &options["publicKey"]["authenticatorSelection"];
    assert_eq!(sel["residentKey"], "required");
    assert_eq!(sel["requireResidentKey"], true);
    assert_eq!(sel["userVerification"], "required");
    // The soft authenticator cannot store resident keys; real platform authenticators do.
    options["publicKey"]["authenticatorSelection"]["requireResidentKey"] = false.into();
    options["publicKey"]["authenticatorSelection"]["residentKey"] = "discouraged".into();
    let ccr = serde_json::from_value(options).expect("ccr");
    let cred = soft
        .do_registration(origin(), ccr)
        .expect("soft registration");
    let finish = send(
        app,
        post_json(
            "/-/auth/enrol/finish",
            Some(&ceremony),
            &serde_json::json!({ "credential": cred }),
        ),
    )
    .await;
    if finish.status != StatusCode::OK {
        return Err(finish);
    }
    Ok(finish.cookie("door_session").expect("session cookie"))
}

/// Runs sign-in with the soft authenticator. Returns the finish response and the request that
/// produced it, so it can be replayed.
async fn sign_in(
    app: &Router,
    soft: &mut SoftPasskey,
    cred_ids: &[String],
) -> (Resp, Request<Body>, String, serde_json::Value) {
    let start = send(
        app,
        post_json("/-/auth/signin/start", None, &serde_json::json!({})),
    )
    .await;
    assert_eq!(start.status, StatusCode::OK, "{}", start.body);
    let ceremony = start.cookie("door_ceremony").expect("ceremony cookie");
    let mut options = start.json();
    assert!(options.get("mediation").is_none());
    assert_eq!(options["publicKey"]["userVerification"], "required");
    assert_eq!(
        options["publicKey"]["allowCredentials"],
        serde_json::json!([])
    );
    // A real authenticator discovers its own credential; the soft one must be told.
    options["publicKey"]["allowCredentials"] = cred_ids
        .iter()
        .map(|id| serde_json::json!({ "type": "public-key", "id": id }))
        .collect();
    let rcr = serde_json::from_value(options).expect("rcr");
    let cred = soft
        .do_authentication(origin(), rcr)
        .expect("soft authentication");
    let body = serde_json::json!({ "credential": cred, "next": "/api/data" });
    let resp = send(
        app,
        post_json("/-/auth/signin/finish", Some(&ceremony), &body),
    )
    .await;
    let replay = post_json("/-/auth/signin/finish", Some(&ceremony), &body);
    (resp, replay, ceremony, body)
}

async fn stored_ids(auth: &Auth) -> Vec<String> {
    auth.passkeys
        .get_fresh()
        .await
        .expect("passkeys")
        .passkeys
        .iter()
        .map(|p| p.id.clone())
        .collect()
}

#[tokio::test]
async fn protect_redirects_pages_and_refuses_api_without_a_session() {
    let auth = auth_with(Arc::new(InMemory::new()), [1; 32]).await;
    let app = app(&auth);

    let r = send(&app, get_html("/", None)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.headers[header::LOCATION], "/-/auth/signin");

    let r = send(&app, get_html("/reports?day=2026-12-11&x=a%20b", None)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(
        r.headers[header::LOCATION],
        "/-/auth/signin?next=/reports%3Fday%3D2026-12-11%26x%3Da%2520b"
    );

    // Unknown routes are hidden too.
    let r = send(&app, get_html("/nope", None)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);

    let r = send(
        &app,
        Request::get("/api/data")
            .header(header::ACCEPT, "application/json")
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.json()["error"], "Sign in required.");
    assert!(!r.body.contains("secret data"));

    // A forged or garbage session cookie is the same as none.
    let r = send(&app, get_html("/", Some("door_session=abc.def"))).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);

    // The sign-in page is reachable and locked down.
    let r = send(&app, get_html("/-/auth/signin?next=//evil.example", None)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("Sign in with Face ID or Touch ID"));
    assert!(r.body.contains("data-next=\"/\""));
    assert_eq!(r.headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(r.headers[header::REFERRER_POLICY], "no-referrer");
    assert_eq!(r.headers[header::X_FRAME_OPTIONS], "DENY");
    let csp = r.headers[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .expect("csp");
    assert!(csp.contains("default-src 'none'"));
    let nonce = csp
        .split("'nonce-")
        .nth(1)
        .and_then(|s| s.split('\'').next())
        .expect("nonce");
    assert!(r.body.contains(&format!("<script nonce=\"{nonce}\">")));
    assert!(!r.body.contains("http://") && !r.body.contains("https://"));
}

#[tokio::test]
async fn cross_site_posts_are_refused() {
    let auth = auth_with(Arc::new(InMemory::new()), [1; 32]).await;
    let app = app(&auth);
    let req = Request::post("/-/auth/signin/start")
        .header(header::ORIGIN, "https://evil.example")
        .body(Body::from("{}"))
        .expect("req");
    assert_eq!(send(&app, req).await.status, StatusCode::FORBIDDEN);
    let req = Request::post("/-/auth/signin/start")
        .body(Body::from("{}"))
        .expect("req");
    assert_eq!(send(&app, req).await.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn bootstrap_rules() {
    let auth = auth_with(Arc::new(InMemory::new()), [2; 32]).await;
    let app = app(&auth);

    // The setup page asks for the code; it never carries it.
    let r = send(&app, get_html("/-/auth/enrol", None)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("data-first=\"1\""));
    assert!(r.body.contains("Setup code"));
    assert!(!r.body.contains(CODE));

    // Wrong or missing code: no ceremony.
    let r = send(
        &app,
        post_json(
            "/-/auth/enrol/start",
            None,
            &serde_json::json!({ "label": "x" }),
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = send(
        &app,
        post_json(
            "/-/auth/enrol/start",
            None,
            &serde_json::json!({ "code": "nope" }),
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.cookie("door_ceremony").is_none());
    assert!(!auth.bootstrap_allowed("").await.expect("check"));
    assert!(
        !auth
            .bootstrap_allowed(&CODE[..CODE.len() - 1])
            .await
            .expect("check")
    );

    // Right code with no passkey: accepted.
    assert!(auth.bootstrap_allowed(CODE).await.expect("check"));

    // Two ceremonies started with the code; the first to finish wins.
    let mut soft = SoftPasskey::new(true);
    let start_a = send(
        &app,
        post_json(
            "/-/auth/enrol/start",
            None,
            &serde_json::json!({ "code": CODE }),
        ),
    )
    .await;
    assert_eq!(start_a.status, StatusCode::OK);
    let session = enrol(&app, &mut soft, serde_json::json!({ "code": CODE }))
        .await
        .map_err(|r| r.body)
        .expect("first passkey");
    assert!(send(&app, get_html("/", Some(&session))).await.status == StatusCode::OK);

    // Once a passkey exists the code stops working, even for a ceremony already started.
    assert!(!auth.bootstrap_allowed(CODE).await.expect("check"));
    let r = send(&app, get_html("/-/auth/enrol", None)).await;
    assert!(r.body.contains("data-first=\"0\""));
    let err = enrol(
        &app,
        &mut SoftPasskey::new(true),
        serde_json::json!({ "code": CODE }),
    )
    .await
    .expect_err("code must stop working");
    assert_eq!(err.status, StatusCode::FORBIDDEN);
    let mut options = start_a.json();
    options["publicKey"]["authenticatorSelection"]["requireResidentKey"] = false.into();
    let cred = SoftPasskey::new(true)
        .do_registration(origin(), serde_json::from_value(options).expect("ccr"))
        .expect("soft");
    let late = send(
        &app,
        post_json(
            "/-/auth/enrol/finish",
            Some(&start_a.cookie("door_ceremony").expect("cookie")),
            &serde_json::json!({ "credential": cred }),
        ),
    )
    .await;
    assert_eq!(late.status, StatusCode::FORBIDDEN);
    assert_eq!(stored_ids(&auth).await.len(), 1);

    // No code configured: never.
    let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let no_code = Auth::new(AuthOptions {
        rp_id: "door.example".into(),
        origin: ORIGIN.into(),
        rp_name: "door.example".into(),
        secret: [2; 32],
        store,
        bootstrap_code: None,
        session_ttl: AuthOptions::DEFAULT_SESSION_TTL,
    })
    .await
    .expect("auth");
    assert!(!no_code.bootstrap_allowed("").await.expect("check"));
    assert!(!no_code.bootstrap_allowed(CODE).await.expect("check"));
}

#[test]
fn bootstrap_uses_the_constant_time_compare() {
    // The comparison in `bootstrap_allowed` is `crypto::secret_eq`, which hashes both sides
    // and compares with `subtle`; this guards against someone swapping in `==`.
    let src = include_str!("lib.rs");
    let body = src
        .split("pub(crate) async fn bootstrap_allowed")
        .nth(1)
        .and_then(|s| s.split("\n    }\n").next())
        .expect("function");
    assert!(body.contains("crypto::secret_eq(code, expected)"));
    assert!(!body.contains("== expected") && !body.contains("expected =="));
}

#[tokio::test]
async fn register_then_sign_in_with_a_software_passkey() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    // Two machines sharing the store and the secret.
    let machine_a = auth_with(store.clone(), [3; 32]).await;
    let machine_b = auth_with(store.clone(), [3; 32]).await;
    let app_a = app(&machine_a);
    let app_b = app(&machine_b);
    let mut soft = SoftPasskey::new(true);

    let session = enrol(&app_a, &mut soft, serde_json::json!({ "code": CODE }))
        .await
        .map_err(|r| r.body)
        .expect("enrol");
    let ids = stored_ids(&machine_a).await;
    assert_eq!(ids.len(), 1);

    // The session works on either machine.
    for app in [&app_a, &app_b] {
        let r = send(app, get_html("/", Some(&session))).await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.body, "hello");
    }

    // Sign in: start on A, finish on B.
    let start = send(
        &app_a,
        post_json("/-/auth/signin/start", None, &serde_json::json!({})),
    )
    .await;
    let ceremony = start.cookie("door_ceremony").expect("cookie");
    let mut options = start.json();
    options["publicKey"]["allowCredentials"] =
        serde_json::json!([{ "type": "public-key", "id": ids[0] }]);
    let cred = soft
        .do_authentication(origin(), serde_json::from_value(options).expect("rcr"))
        .expect("soft");
    let finish = send(
        &app_b,
        post_json(
            "/-/auth/signin/finish",
            Some(&ceremony),
            &serde_json::json!({ "credential": cred, "next": "/api/data" }),
        ),
    )
    .await;
    assert_eq!(finish.status, StatusCode::OK, "{}", finish.body);
    assert_eq!(finish.json()["next"], "/api/data");
    let session2 = finish.cookie("door_session").expect("session");
    let set = finish
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("door_session="))
        .expect("set-cookie")
        .to_string();
    for attr in [
        "Path=/",
        "HttpOnly",
        "SameSite=Lax",
        "Secure",
        "Max-Age=2592000",
    ] {
        assert!(set.contains(attr), "{set}");
    }
    let r = send(&app_a, get_html("/api/data", Some(&session2))).await;
    assert_eq!(r.body, "secret data");

    // Replaying the same finished ceremony on the same machine is refused.
    let (ok, replay, _, _) = sign_in(&app_a, &mut soft, &ids).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
    let again = send(&app_a, replay).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);
    assert!(again.cookie("door_session").is_none());

    // The last-used time was recorded.
    let file = machine_a.passkeys.get_fresh().await.expect("file");
    assert!(file.passkeys[0].last_used.is_some());

    // A tampered assertion is refused.
    let start = send(
        &app_a,
        post_json("/-/auth/signin/start", None, &serde_json::json!({})),
    )
    .await;
    let ceremony = start.cookie("door_ceremony").expect("cookie");
    let mut options = start.json();
    options["publicKey"]["allowCredentials"] =
        serde_json::json!([{ "type": "public-key", "id": ids[0] }]);
    let cred = soft
        .do_authentication(origin(), serde_json::from_value(options).expect("rcr"))
        .expect("soft");
    let mut body = serde_json::json!({ "credential": cred });
    let sig = body["credential"]["response"]["signature"]
        .as_str()
        .expect("sig")
        .to_string();
    let flipped = match sig.strip_prefix('A') {
        Some(rest) => format!("B{rest}"),
        None => format!("A{}", &sig[1..]),
    };
    body["credential"]["response"]["signature"] = flipped.into();
    let r = send(
        &app_a,
        post_json("/-/auth/signin/finish", Some(&ceremony), &body),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.cookie("door_session").is_none());

    // An assertion from a passkey that is not registered is refused.
    let mut stranger = SoftPasskey::new(true);
    let other_store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let other = auth_with(other_store, [3; 32]).await;
    let other_app = app(&other);
    enrol(
        &other_app,
        &mut stranger,
        serde_json::json!({ "code": CODE }),
    )
    .await
    .map_err(|r| r.body)
    .expect("enrol elsewhere");
    let stranger_ids = stored_ids(&other).await;
    let (r, _, _, _) = sign_in(&app_a, &mut stranger, &stranger_ids).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn devices_link_adds_a_second_passkey_once() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let auth = auth_with(store, [4; 32]).await;
    let app = app(&auth);
    let mut phone = SoftPasskey::new(true);
    let session = enrol(&app, &mut phone, serde_json::json!({ "code": CODE }))
        .await
        .map_err(|r| r.body)
        .expect("enrol");

    // Devices needs a session.
    let r = send(&app, get_html("/-/auth/devices", None)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let r = send(&app, get_html("/-/auth/devices", Some(&session))).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("Test device"));
    assert!(r.body.contains("cannot be removed"));

    let r = send(&app, post_form("/-/auth/devices/link", &session, "")).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("<svg"));
    assert!(!r.body.contains("?ticket="));
    let link_start = r.body.find("/-/auth/enrol#ticket=").expect("link");
    let ticket: String = r.body[link_start + "/-/auth/enrol#ticket=".len()..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    assert_eq!(ticket.len(), 43);

    // The page is the same for everyone; the browser reads the ticket from the fragment.
    let r = send(&app, get_html("/-/auth/enrol", None)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("Add this device"));
    assert!(!r.body.contains(&ticket));

    let mut laptop = SoftPasskey::new(true);
    let laptop_session = enrol(&app, &mut laptop, serde_json::json!({ "ticket": ticket }))
        .await
        .map_err(|r| r.body)
        .expect("second passkey");
    assert_eq!(stored_ids(&auth).await.len(), 2);
    assert_eq!(
        send(&app, get_html("/", Some(&laptop_session)))
            .await
            .status,
        StatusCode::OK
    );

    // The ticket is spent.
    let err = enrol(
        &app,
        &mut SoftPasskey::new(true),
        serde_json::json!({ "ticket": ticket }),
    )
    .await
    .expect_err("ticket reused");
    assert_eq!(err.status, StatusCode::FORBIDDEN);

    // Removing the laptop's passkey ends the laptop's session.
    let phone_id = stored_ids_first(&auth).await;
    let laptop_id = stored_ids(&auth)
        .await
        .into_iter()
        .find(|id| *id != phone_id)
        .expect("laptop id");
    let r = send(
        &app,
        post_form(
            "/-/auth/devices/remove",
            &session,
            &format!("id={laptop_id}"),
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(stored_ids(&auth).await.len(), 1);
    assert_eq!(
        send(&app, get_html("/", Some(&laptop_session)))
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        send(&app, get_html("/", Some(&session))).await.status,
        StatusCode::OK
    );

    // The last passkey stays.
    let only = stored_ids_first(&auth).await;
    send(
        &app,
        post_form("/-/auth/devices/remove", &session, &format!("id={only}")),
    )
    .await;
    assert_eq!(stored_ids(&auth).await.len(), 1);
}

async fn stored_ids_first(auth: &Auth) -> String {
    stored_ids(auth)
        .await
        .into_iter()
        .next()
        .expect("one passkey")
}

#[tokio::test]
async fn sign_out_and_sign_out_everywhere() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let machine_a = auth_with(store.clone(), [5; 32]).await;
    let app_a = app(&machine_a);
    let mut soft = SoftPasskey::new(true);
    let first = enrol(&app_a, &mut soft, serde_json::json!({ "code": CODE }))
        .await
        .map_err(|r| r.body)
        .expect("enrol");
    let ids = stored_ids(&machine_a).await;
    let (r, _, _, _) = sign_in(&app_a, &mut soft, &ids).await;
    let second = r.cookie("door_session").expect("second session");

    // Signing out one session leaves the other.
    let r = send(&app_a, post_form("/-/auth/signout", &first, "")).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let cleared = r.cookie("door_session").expect("cleared");
    assert_eq!(cleared, "door_session=");
    assert_eq!(
        send(&app_a, get_html("/", Some(&first))).await.status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        send(&app_a, get_html("/", Some(&second))).await.status,
        StatusCode::OK
    );

    // A machine that started after the sign-out sees the revocation too.
    let machine_b = auth_with(store.clone(), [5; 32]).await;
    let app_b = app(&machine_b);
    assert_eq!(
        send(&app_b, get_html("/", Some(&first))).await.status,
        StatusCode::SEE_OTHER
    );

    // Everywhere: all sessions signed in until now stop working.
    let r = send(&app_a, post_form("/-/auth/signout-everywhere", &second, "")).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(
        send(&app_a, get_html("/", Some(&second))).await.status,
        StatusCode::SEE_OTHER
    );
    let machine_c = auth_with(store, [5; 32]).await;
    assert_eq!(
        send(&app(&machine_c), get_html("/", Some(&second)))
            .await
            .status,
        StatusCode::SEE_OTHER
    );
}

#[tokio::test]
async fn sessions_expire_renew_and_resist_tampering() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let auth = auth_with(store, [6; 32]).await;
    let app = app(&auth);
    let mut soft = SoftPasskey::new(true);
    let cookie = enrol(&app, &mut soft, serde_json::json!({ "code": CODE }))
        .await
        .map_err(|r| r.body)
        .expect("enrol");
    let value = cookie.trim_start_matches("door_session=");
    let t = now();
    let claims = auth.keys.verify_session(value, t).expect("valid");
    assert_eq!(claims.exp, claims.iat + 30 * 24 * 3600);

    // A fresh cookie is not re-issued.
    let r = send(&app, get_html("/", Some(&cookie))).await;
    assert!(r.cookie("door_session").is_none());

    // A two-day-old cookie still works and is renewed with the same session id.
    let old = SessionClaims {
        iat: t - 2 * 86_400,
        auth: t - 2 * 86_400,
        exp: t + 28 * 86_400,
        ..claims.clone()
    };
    let old_cookie = format!(
        "door_session={}",
        auth.keys.sign_session(&old).expect("sign")
    );
    let r = send(&app, get_html("/", Some(&old_cookie))).await;
    assert_eq!(r.status, StatusCode::OK);
    let renewed = r.cookie("door_session").expect("renewed");
    let renewed_claims = auth
        .keys
        .verify_session(renewed.trim_start_matches("door_session="), t)
        .expect("valid");
    assert_eq!(renewed_claims.sid, claims.sid);
    assert_eq!(renewed_claims.auth, old.auth);
    assert!(renewed_claims.exp >= t + 30 * 86_400 - 5);

    // Expired.
    let expired = SessionClaims {
        iat: t - 31 * 86_400,
        exp: t - 86_400,
        ..claims.clone()
    };
    let expired_cookie = format!(
        "door_session={}",
        auth.keys.sign_session(&expired).expect("sign")
    );
    assert_eq!(
        send(&app, get_html("/", Some(&expired_cookie)))
            .await
            .status,
        StatusCode::SEE_OTHER
    );

    // Tampered: change the payload, keep the tag.
    let (_, tag) = value.split_once('.').expect("dot");
    let forged = SessionClaims {
        exp: t + 999 * 86_400,
        ..claims.clone()
    };
    let forged_payload = crate::crypto::b64(&serde_json::to_vec(&forged).expect("json"));
    let forged_cookie = format!("door_session={forged_payload}.{tag}");
    assert_eq!(
        send(&app, get_html("/", Some(&forged_cookie))).await.status,
        StatusCode::SEE_OTHER
    );

    // Signed with another machine's different secret: refused.
    let stranger = auth_with(Arc::new(InMemory::new()), [9; 32]).await;
    let foreign = format!(
        "door_session={}",
        stranger.keys.sign_session(&claims).expect("sign")
    );
    assert_eq!(
        send(&app, get_html("/", Some(&foreign))).await.status,
        StatusCode::SEE_OTHER
    );

    // A valid cookie for a credential that is not registered: refused.
    let ghost = SessionClaims {
        cred: "Z2hvc3Q".into(),
        ..claims
    };
    let ghost_cookie = format!(
        "door_session={}",
        auth.keys.sign_session(&ghost).expect("sign")
    );
    assert_eq!(
        send(&app, get_html("/", Some(&ghost_cookie))).await.status,
        StatusCode::SEE_OTHER
    );
}

#[tokio::test]
async fn ceremony_cookie_tamper_and_expiry() {
    let auth = auth_with(Arc::new(InMemory::new()), [7; 32]).await;
    let app = app(&auth);
    let start = send(
        &app,
        post_json("/-/auth/signin/start", None, &serde_json::json!({})),
    )
    .await;
    let cookie = start.cookie("door_ceremony").expect("cookie");
    let set = start
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("door_ceremony="))
        .expect("set-cookie")
        .to_string();
    for attr in [
        "Path=/-/auth/",
        "Max-Age=300",
        "HttpOnly",
        "SameSite=Strict",
        "Secure",
    ] {
        assert!(set.contains(attr), "{set}");
    }
    let value = cookie.trim_start_matches("door_ceremony=");
    let plain = auth.keys.open("door_ceremony", value).expect("opens");
    let parsed: serde_json::Value = serde_json::from_slice(&plain).expect("json");
    assert!(parsed["step"]["SignIn"].is_object());
    let exp = parsed["exp"].as_u64().expect("exp");
    assert!(exp > now() + 290 && exp <= now() + 300);

    // A tampered cookie gives a clear "start again".
    let mut chars: Vec<char> = value.chars().collect();
    chars[30] = if chars[30] == 'A' { 'B' } else { 'A' };
    let tampered: String = chars.into_iter().collect();
    let body = serde_json::json!({ "credential": {
        "id": "AA", "rawId": "AA", "type": "public-key",
        "response": { "authenticatorData": "AA", "clientDataJSON": "AA", "signature": "AA", "userHandle": null }
    }});
    let r = send(
        &app,
        post_json(
            "/-/auth/signin/finish",
            Some(&format!("door_ceremony={tampered}")),
            &body,
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(
        r.json()["error"]
            .as_str()
            .expect("msg")
            .contains("Start again")
    );

    // An expired one, sealed correctly, is refused too.
    let expired = serde_json::json!({ "exp": now() - 1, "step": parsed["step"] });
    let sealed = auth
        .keys
        .seal("door_ceremony", expired.to_string().as_bytes())
        .expect("seal");
    let r = send(
        &app,
        post_json(
            "/-/auth/signin/finish",
            Some(&format!("door_ceremony={sealed}")),
            &body,
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // Hostile bodies never panic.
    for junk in ["", "{", "[]", "{\"credential\":5}", &"x".repeat(70_000)] {
        let req = Request::post("/-/auth/signin/finish")
            .header(header::ORIGIN, ORIGIN)
            .header(header::COOKIE, &cookie)
            .body(Body::from(junk.to_string()))
            .expect("req");
        let r = send(&app, req).await;
        assert!(r.status.is_client_error(), "{junk:.10}: {}", r.status);
    }
}

#[tokio::test]
async fn options_are_validated() {
    let base = || AuthOptions {
        rp_id: "door.example".into(),
        origin: ORIGIN.into(),
        rp_name: "door.example".into(),
        secret: [1; 32],
        store: Arc::new(InMemory::new()),
        bootstrap_code: None,
        session_ttl: Duration::from_secs(86_400),
    };
    assert!(Auth::new(base()).await.is_ok());
    let mut o = base();
    o.origin = "http://door.example".into();
    assert!(Auth::new(o).await.is_err());
    let mut o = base();
    o.rp_id = "other.example".into();
    assert!(Auth::new(o).await.is_err());
    let mut o = base();
    o.bootstrap_code = Some("short".into());
    assert!(Auth::new(o).await.is_err());
    let mut o = base();
    o.origin = "https://door.example/path".into();
    assert!(Auth::new(o).await.is_err());
    let mut o = base();
    o.rp_id = "localhost".into();
    o.origin = "http://localhost:8788".into();
    let local = Auth::new(o).await.expect("localhost");
    assert!(!local.session_cookie("x", 1).contains("Secure"));
}

#[test]
fn next_is_kept_on_site() {
    use crate::safe_next;
    assert_eq!(safe_next("/reports?x=1"), "/reports?x=1");
    for bad in [
        "//evil.example",
        "/\\evil.example",
        "https://evil.example",
        "evil",
        "/-/auth/signout",
        "/a\nb",
        "",
    ] {
        assert_eq!(safe_next(bad), "/", "{bad:?}");
    }
}
