//! Serves the analysis site on localhost for looking at and screenshotting.
//!
//! `cargo run -p door-ui --example preview -- [--db path] [--port 8787]`
//!
//! Without `--db` it builds the fixture database, ending now, in a temporary directory.

use std::net::SocketAddr;
use std::path::PathBuf;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut db: Option<PathBuf> = None;
    let mut port: u16 = 8787;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--db" => db = args.next().map(PathBuf::from),
            "--port" => port = args.next().and_then(|p| p.parse().ok()).unwrap_or(port),
            "-h" | "--help" => {
                println!("usage: preview [--db path] [--port 8787]");
                return Ok(());
            }
            other => return Err(format!("unknown argument {other}").into()),
        }
    }
    let _keep;
    let path = match db {
        Some(p) => p,
        None => {
            let dir = tempfile::tempdir()?;
            let p = dir.path().join("fixture.sqlite3");
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_micros() as i64;
            let s = door_ui::fixture::build(&p, now)?;
            println!(
                "fixture: {} requests, {} visits, {} connections without a request",
                s.requests, s.visits, s.connections
            );
            println!("a person's visit: /visits/{}", s.person_visit);
            println!("hostile record:   /records/{}", s.hostile_record);
            _keep = dir;
            p
        }
    };
    let app = door_ui::router(door_ui::UiOptions {
        db_path: path.clone(),
        title: "derekbreden.com".into(),
        geo_attribution: Some("Location data: fixture (no real lookups).".into()),
    });
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    println!("serving {} on http://{addr}", path.display());
    axum::serve(listener, app).await?;
    Ok(())
}
