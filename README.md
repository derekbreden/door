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

The full IP address is used while the connection is open and is never written to a record.

| The address is needed for | What a record holds instead |
| --- | --- |
| Location and network owner | The answers, looked up when the connection arrives |
| Telling a real crawler from an impostor | The verdict, from the address lists Google, OpenAI, Anthropic and others publish |
| Grouping requests into visits | A stand-in: a keyed hash of address, browser and site. The key is random, shared by the machines for one day, then destroyed, so a stand-in cannot be turned back into an address or linked to another day |
| Re-sorting old traffic when location data or crawler lists improve | The block the address was in: a /24 for IPv4, a /40 for IPv6 |
| Tracing and blocking an attacker or a runaway scraper | Nothing. Each machine remembers the addresses of its own connections for 48 hours in a local file that is never shipped; `door recent` reads it |

The same cut is applied to every other place an address could ride along: the captured first
packet, the addresses a proxy writes into forwarding headers, and the first bytes of a
connection that was not TLS. The machine's log never names a client address.

The cost: one visitor cannot be recognised across days, so a person who returns on another day
is counted again, and after 48 hours nobody can say exactly which address did something.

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
door recent                                     # on a machine: the busiest addresses it still remembers
door recent --conn ID                           # on a machine: the address one connection came from
door reshape [--write]                          # count, or rewrite, stored records from before the address was left out
```
