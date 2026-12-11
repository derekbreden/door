//! Writes the synthetic analysis database: `cargo run -p door-analysis --example fixture_db -- PATH [now]`.
//! With `now`, the week ends at the current time instead of the fixed fixture date.

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(path) = args.next() else {
        eprintln!("usage: fixture_db PATH [now]");
        std::process::exit(2);
    };
    let path = std::path::PathBuf::from(path);
    let result = match args.next().as_deref() {
        Some("now") => {
            door_analysis::fixtures::write_database_ending(&path, door_record::now_micros())
        }
        _ => door_analysis::fixtures::write_database(&path),
    };
    match result {
        Ok(summary) => println!("{}: {summary:?}", path.display()),
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    }
}
