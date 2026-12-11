# door

One Rust program that answers for a set of websites, records every connection and request in
full, and serves a private analysis site over those records.

Visitors connect straight to the machines running it. Nothing sits in front, so the program
sees what a proxy would hide: the client's first TCP packet, the TLS hello before anything is
negotiated, the HTTP/2 preface, and how many bytes of each answer actually arrived.

## What gets recorded

One JSON record per request, and one per connection that never sent a request:

- **The first packet**: time-to-live, window, TCP options in order, and an operating-system
  guess from them.
- **The TLS hello**: every cipher, extension, group and signature algorithm offered, with JA3
  and JA4 fingerprints, then what was negotiated.
- **The HTTP/2 preface**: settings, window update and priorities.
- **The request**: method, host, path, query, and every header. Credentials are redacted
  before anything is written.
- **The answer**: status, headers, bytes sent, time to first byte, total time, and whether the
  visitor left before it finished.
- **Kernel counters** for the connection: round-trip time, retransmits, bytes acknowledged,
  delivery rate.
- **Where it came from**: country, region, city, time zone and network owner.

Records are appended to disk, shipped to object storage in compressed batches every few
seconds, and kept there. The analysis database is a cache rebuilt from those batches.

## A visitor's address is not kept

The full IP address is known only while the visitor is connected. It is never written
anywhere: not to a record, not to a log, not to a file on the machine.

| The address is needed for | What a record holds instead |
| --- | --- |
| Location and network owner | The answers, looked up when the connection arrives |
| Telling a real crawler from an impostor | The verdict, from the address lists Google, OpenAI, Anthropic and others publish |
| Grouping requests into visits | A stand-in: a keyed hash of address, browser and site. The key is random, shared by the machines for one day, then destroyed, so a stand-in cannot be turned back into an address or linked to another day |
| Re-sorting old traffic when location data or crawler lists improve | The block the address was in: a /24 for IPv4, a /40 for IPv6 |

The same cut is applied to every other place an address could ride along: the captured first
packet, the addresses a proxy writes into forwarding headers, and the first bytes of a
connection that was not TLS. The machine's log never names a client address.

Every hosted site answers `/-/privacy` with a plain page saying this to its visitors. The server
writes that page, so it describes what the server does.

The cost: one visitor cannot be recognised across days, so a person who returns on another day
is counted again. And once a connection has closed nobody can say which address it came from,
so an attacker or a runaway scraper can be told apart only by its block and what it sent.

## How it runs

```
visitors ──▶ health-checked DNS ──▶ machines running door ──▶ object storage (records)
                                          │
                                          └─▶ private analysis site, signed in with a passkey
```

- Machines hold no state that matters. A lost machine is replaced by a new one.
- Certificates come from Let's Encrypt, are renewed by the program, and are shared between
  machines through object storage, sealed with a key only the machines hold.
- Static sites are kept in step with their GitHub repositories and served the way GitHub Pages
  serves them.
- Old `derekbreden.github.io/<project>/` links forward here. Each project page's repository
  names its address to GitHub Pages: a `CNAME` file where Pages publishes a branch, the
  custom-domain setting where a workflow publishes. GitHub answers the old address with a
  redirect to that name. Its "DNS check unsuccessful" warning on those settings is expected,
  because the names point at these machines and not at GitHub.
- Every push to `main` is built and released by GitHub Actions. One machine takes a new build
  first; the others follow once it has run healthily for ten minutes.

## Layout

[`AGENTS.md`](AGENTS.md) lists the crates and the rules for working in them.
[`config/door.toml`](config/door.toml) is what the machines run. [`deploy/`](deploy) holds the
systemd units and first-boot setup, and [`ops/`](ops) the scripts that create machines and DNS
records.

## Commands

```sh
door serve --config /etc/door/door.toml         # run the server
door self-update --config /etc/door/door.toml   # install the latest release (exit 10 if it did)
door issue --config door.toml NAME...           # issue a certificate by DNS before a hostname moves here
door check --config door.toml                   # validate a configuration file
```
