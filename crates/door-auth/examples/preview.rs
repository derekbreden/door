//! Try the sign-in flow in a real browser on this computer:
//!
//! ```text
//! cargo run -p door-auth --example preview -- --port 8788
//! ```
//!
//! Serves a protected "hello" page on http://localhost:<port> with relying party `localhost`,
//! an in-memory store and a fresh random secret, and prints the setup page address and the bootstrap code
//! to paste there for the first passkey. Everything is forgotten when it stops.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::Extension;
use axum::response::Html;
use axum::routing::get;
use door_auth::{Auth, AuthOptions, SignedIn};
use object_store::memory::InMemory;

fn random_hex(n: usize) -> String {
    let mut buf = vec![0u8; n];
    getrandom::fill(&mut buf).unwrap_or_else(|_| panic!("no randomness"));
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

async fn hello(Extension(who): Extension<SignedIn>) -> Html<String> {
    Html(format!(
        "<!doctype html><meta name=viewport content=\"width=device-width\">\
<h1>Hello</h1><p>You are signed in (passkey {}…).</p>\
<p><a href=\"/-/auth/devices\">Devices</a></p>",
        who.credential_id.chars().take(8).collect::<String>()
    ))
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter("door_auth=debug,info")
        .init();
    let mut port: u16 = 8788;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--port" {
            port = args
                .next()
                .and_then(|p| p.parse().ok())
                .unwrap_or_else(|| panic!("--port needs a number"));
        }
    }
    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret).unwrap_or_else(|_| panic!("no randomness"));
    let code = random_hex(16);
    let origin = format!("http://localhost:{port}");
    let auth = Auth::new(AuthOptions {
        rp_id: "localhost".into(),
        origin: origin.clone(),
        rp_name: "door preview".into(),
        secret,
        store: Arc::new(InMemory::new()),
        bootstrap_code: Some(code.clone()),
        session_ttl: AuthOptions::DEFAULT_SESSION_TTL,
    })
    .await
    .unwrap_or_else(|e| panic!("auth: {e}"));
    let app = auth.protect(Router::new().route("/", get(hello)));
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .unwrap_or_else(|e| panic!("bind {port}: {e}"));
    // This is a throwaway local preview, so its bootstrap code is printed on purpose.
    println!("door-auth preview on {origin}");
    println!("Make the first passkey: open {origin}/-/auth/enrol and paste this setup code:");
    println!("{code}");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .unwrap_or_else(|e| panic!("serve: {e}"));
}
