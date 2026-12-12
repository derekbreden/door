# door

One Rust program that answers for Derek's sites, records every connection and request in full
except for the visitor's address, and serves a private analysis site over those records. It runs on small Linux machines that
visitors connect to directly; nothing else sits in front of it.

## Layout

| Crate | What it holds |
| --- | --- |
| `door-record` | The record written for every connection and request, the cut that keeps a full address out of it, and the format of what a page's recorder posts. The shared vocabulary. |
| `door-address` | What needs a client's full address while its connection is open: the daily visitor stand-in and crawler address lists. |
| `door-wire` | Parsers for what arrives on the wire: TLS ClientHello (with JA3 and JA4), the first TCP packet, the HTTP/2 preface. No I/O. |
| `door-net` | Accepting connections: reading the first TCP packet and kernel counters on Linux, reading the ClientHello before TLS starts. |
| `door-sites` | Serving a static site from a directory the way GitHub Pages does, and keeping that directory in step with a GitHub repository. |
| `door-store` | The object store (Cloudflare R2, a local directory, or memory). |
| `door-spool` | Writing records to disk and shipping them to the object store in batches. |
| `door-analysis` | Building the SQLite analysis database from record files: classification, location, visits, and deciding from a connection's shape and a page's recording who is a person. |
| `door-ui` | The private analysis site: pages and JSON over the analysis database. |
| `door-auth` | Passkey sign-in and sessions for the analysis site. |
| `door-acme` | Certificates: storage, selection by server name, issuing and renewing with ACME. |
| `door-update` | A machine replacing its own binary with the latest release. |
| `door` | The binary: configuration, wiring, the HTTP server loop, the recorder script every hosted page loads. |

`crates/door-analysis/schema.sql` is the contract between `door-analysis` (writes) and `door-ui`
(reads). Add columns freely; never rename or repurpose one.

## Working here

- Rust is at `/opt/homebrew/opt/rustup/bin` and is not on `PATH`:
  `export PATH=/opt/homebrew/opt/rustup/bin:$PATH`.
- Several agents work in this workspace at once. Stay inside the crate you were given. Keep
  its `Cargo.toml` valid at every moment: a broken manifest stops every other crate from
  building. Do not edit the root `Cargo.toml`; a dependency only your crate needs goes in your
  crate's manifest with an explicit version.
- Build and test one crate at a time: `cargo test -p <crate>`, `cargo clippy -p <crate>`.
  This Mac has 8 GB of memory, so never start a second cargo command while one is running and
  never use `cargo build --release` locally.
- Many dependencies here are newer than a model's memory of them. Read the version actually
  in use before calling it: sources are under `~/.cargo/registry/src/` after `cargo fetch`.
- Do not commit. The session that started you commits.
- Never print a secret. Keys come from the environment; print lengths or booleans only.

## A client's full address

A client's full IP address is known only while that client is connected. Nothing keeps it
afterwards: not a record, the analysis database, the object store, the machine's log, a file,
or a table in memory. `README.md` says what is kept instead and why.

- The full address exists in `door`'s `ConnCtx::peer` while a connection is open. Nowhere else.
- Anything new that would write or remember an address (a log line, a column, a header copied
  into a record, an error message, a rate limit, a cache key) uses
  `door_record::net_of(address)` instead, or nothing.

## The page recorder

The page reports what happened and the server decides what it means.

- `crates/door/src/hand.js` sends raw pointer, touch, wheel and scroll events. It never sums,
  scores or decides anything, never reads what is typed, and stores nothing in the browser.
- What counts as a hand is `door_analysis::hand::clears_bar`. A change to it, or to
  `door_analysis::shape`, needs `DB_VERSION` raised in `crates/door-analysis/src/ingest.rs`, so
  that every past recording is judged by the new rule.
- A change to what the script sends is also a change to `door_record::hand`, which describes
  the format, and to the wording of `crates/door/src/privacy.rs`, which tells visitors.

## Code

- `#![forbid(unsafe_code)]` in every crate except `door-net`, where each `unsafe` block carries
  a `// SAFETY:` line.
- Nothing a remote client can send may panic the server. No `unwrap`, `expect`, indexing or
  unchecked arithmetic on data that came off the wire.
- Comments say why, not what. Documentation describes the code as it is.
- Errors: `thiserror` types in library crates, `anyhow` only in the binary.
- Tests sit beside the code they test and run without network access.
