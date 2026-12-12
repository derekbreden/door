-- The analysis database. It is a cache built from the record files in object storage and can be
-- deleted and rebuilt at any time. door-analysis writes it; door-ui only reads it.
--
-- No column holds a visitor's full address. `net` is the block the address was in, `visitor`
-- a stand-in that only groups one day's requests, and the location columns were looked up from
-- the full address while the connection was open.

CREATE TABLE IF NOT EXISTS requests (
  id               TEXT PRIMARY KEY,   -- record id (UUID v7)
  ts               INTEGER NOT NULL,   -- unix microseconds
  day              TEXT NOT NULL,      -- YYYY-MM-DD in UTC
  node             TEXT NOT NULL,
  site             TEXT,               -- configured site name
  handler          TEXT,               -- static | privacy | redirect | proxy | analysis | acme | health | none
  host             TEXT,
  method           TEXT,
  path             TEXT,
  query            TEXT,
  scheme           TEXT,
  http_version     TEXT,
  status           INTEGER,
  req_bytes        INTEGER,
  resp_bytes       INTEGER,
  resp_completed   INTEGER,            -- 0 when the client left before the body finished
  ttfb_us          INTEGER,
  total_us         INTEGER,
  content_type     TEXT,               -- response content type without parameters
  kind             TEXT,               -- page | asset | media | download | data | redirect | error | other

  net              TEXT,               -- address block: 203.0.113.0/24 or 2001:db8:ab00::/40
  visitor          TEXT,               -- same value: same address, user agent and site on one UTC day
  port             INTEGER,
  conn_id          TEXT,
  conn_seq         INTEGER,

  ua               TEXT,
  referer          TEXT,
  referer_host     TEXT,
  accept_language  TEXT,
  sec_fetch_site   TEXT,
  sec_fetch_mode   TEXT,
  sec_fetch_dest   TEXT,
  sec_fetch_user   TEXT,
  range_header     TEXT,
  conditional      INTEGER,            -- 1 when the request carried If-None-Match or If-Modified-Since
  utm_source       TEXT,
  utm_medium       TEXT,
  utm_campaign     TEXT,

  agent_class      TEXT,               -- human | browser | automated | pretender | bot | ai_train | ai_search | ai_user | preview | monitor | tool | probe | unknown. The first four all say they are a browser, and a request has the one its visit earned: human when a page of the visit recorded a hand, automated when its browser said software was driving it, pretender when it connected like no browser, browser otherwise. probe: attack paths, hosts this server does not answer for, or a crawler name used from addresses its operator does not list
  agent_name       TEXT,               -- GPTBot, Googlebot, Slackbot, curl, ... ; for a pretender the program it connects like, when known; NULL for browsers
  crawler_verdict  TEXT,               -- real | impostor | unchecked; NULL unless the user agent named a crawler whose operator publishes its addresses
  crawler_operator TEXT,               -- who runs that crawler: Google, OpenAI, ...
  browser          TEXT,
  browser_version  TEXT,
  os               TEXT,
  device           TEXT,               -- desktop | mobile | tablet | tv | other

  country          TEXT,               -- ISO 3166-1 alpha-2
  region           TEXT,
  city             TEXT,
  lat              REAL,
  lon              REAL,
  timezone         TEXT,
  asn              INTEGER,
  as_org           TEXT,
  network_kind     TEXT,               -- residential | mobile | hosting | business | education | unknown

  tls_version      TEXT,
  tls_cipher       TEXT,
  alpn             TEXT,
  sni              TEXT,
  ja3_hash         TEXT,
  ja4              TEXT,
  h2_fingerprint   TEXT,
  syn_ttl          INTEGER,
  syn_window       INTEGER,
  syn_mss          INTEGER,
  syn_options      TEXT,
  os_guess         TEXT,               -- operating system family inferred from the first TCP packet
  rtt_us           INTEGER,

  visit_id         TEXT,
  raw              TEXT NOT NULL,      -- the whole record as JSON

  os_version       TEXT,               -- iOS and Android versions; others freeze theirs
  referer_kind     TEXT,               -- self | search | ai | social | email | other
  utm_term         TEXT,
  utm_content      TEXT,
  accept           TEXT,
  accept_encoding  TEXT,
  sec_ch_ua        TEXT,
  sec_ch_ua_platform TEXT,
  sec_ch_ua_mobile TEXT,
  local_port       INTEGER,
  route_detail     TEXT,
  tls_handshake_us INTEGER,
  tls_ech          INTEGER,            -- 1 when the ClientHello carried encrypted client hello
  continent        TEXT,
  min_rtt_us       INTEGER,
  total_retrans    INTEGER,
  syn_df           INTEGER,
  syn_wscale       INTEGER,

  conn_engine      TEXT,               -- chromium | firefox | webkit: the browser engine the connection has the shape of; NULL for none
  claim            TEXT,               -- match | other | none: how that compares with the browser the user agent names; NULL unless it names a browser over https
  via              TEXT,               -- direct | proxy: proxy when the handshake took far longer than the round trip, so something sits between
  software         TEXT                -- Chrome, Firefox, Safari, Go, Rust, curl, OpenSSL: the program the connection looks like, when known
);

CREATE INDEX IF NOT EXISTS requests_ts ON requests (ts);
CREATE INDEX IF NOT EXISTS requests_day_site ON requests (day, site);
CREATE INDEX IF NOT EXISTS requests_site_path ON requests (site, path, ts);
CREATE INDEX IF NOT EXISTS requests_visit ON requests (visit_id);
CREATE INDEX IF NOT EXISTS requests_visitor_ts ON requests (visitor, ts);
CREATE INDEX IF NOT EXISTS requests_net_ts ON requests (net, ts);
CREATE INDEX IF NOT EXISTS requests_agent ON requests (agent_class, ts);

CREATE TABLE IF NOT EXISTS connections (
  id            TEXT PRIMARY KEY,
  ts            INTEGER NOT NULL,
  day           TEXT NOT NULL,
  node          TEXT NOT NULL,
  net           TEXT,                  -- address block, as in requests
  visitor       TEXT,                  -- daily stand-in for the address alone
  port          INTEGER,
  local_port    INTEGER,
  outcome       TEXT,                  -- see door_record::ConnEnd::outcome
  sni           TEXT,
  ja4           TEXT,
  bytes_in      INTEGER,
  duration_us   INTEGER,
  country       TEXT,
  asn           INTEGER,
  as_org        TEXT,
  raw           TEXT NOT NULL,

  region        TEXT,
  city          TEXT,
  network_kind  TEXT,
  error         TEXT,
  first_bytes   TEXT,                  -- hex of what a non-TLS client sent first
  ja3_hash      TEXT,
  syn_ttl       INTEGER,
  syn_window    INTEGER,
  syn_options   TEXT,
  os_guess      TEXT
);

CREATE INDEX IF NOT EXISTS connections_ts ON connections (ts);

-- The end of each connection that carried requests: how long it stayed open. (A connection
-- without a request is a row of `connections` instead.)
CREATE TABLE IF NOT EXISTS closes (
  conn_id       TEXT PRIMARY KEY,      -- requests.conn_id
  ts            INTEGER NOT NULL,      -- when the connection was accepted
  day           TEXT NOT NULL,
  node          TEXT NOT NULL,
  outcome       TEXT,                  -- closed | drained | http_error
  requests      INTEGER,
  duration_us   INTEGER,               -- from accepting the connection to its end
  bytes_in      INTEGER,
  error         TEXT,
  raw           TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS closes_ts ON closes (ts);

-- A visit is a run of requests with one visitor stand-in (one address, user agent and site on
-- one day) with no gap longer than 30 minutes. A request without a stand-in is a visit of its own.
-- What a page's recorder reports counts as activity too: last_ts is the later of the last
-- request and the last piece of a recording.
CREATE TABLE IF NOT EXISTS visits (
  id                  TEXT PRIMARY KEY,
  site                TEXT,
  net                 TEXT,
  visitor             TEXT,
  ua                  TEXT,
  agent_class         TEXT,
  agent_name          TEXT,
  crawler_verdict     TEXT,              -- impostor when any request was; otherwise real, then unchecked
  started_ts          INTEGER NOT NULL,
  last_ts             INTEGER NOT NULL,
  requests            INTEGER NOT NULL,
  pages               INTEGER NOT NULL,  -- requests of kind = page
  entry_path          TEXT,
  exit_path           TEXT,
  entry_referer       TEXT,
  entry_referer_host  TEXT,
  utm_source          TEXT,
  utm_campaign        TEXT,
  country             TEXT,
  region              TEXT,
  city                TEXT,
  browser             TEXT,
  os                  TEXT,
  device              TEXT,
  loaded_assets       INTEGER,           -- 1 when the visit fetched page assets, a sign of a real browser

  utm_medium          TEXT,
  entry_referer_kind  TEXT,              -- self | search | ai | social | email | other
  asn                 INTEGER,
  as_org              TEXT,
  network_kind        TEXT,
  resp_bytes          INTEGER,
  probe_requests      INTEGER,           -- requests whose agent_class is probe
  entry_ts            INTEGER,           -- ts of the request entry_path came from
  exit_ts             INTEGER,           -- ts of the request exit_path came from
  utm_ts              INTEGER,           -- ts of the request the utm values came from

  -- What decides the class of a visit that says it is a browser.
  why                 TEXT,              -- the reason for agent_class in plain words; NULL when the user agent alone decided it
  views               INTEGER,           -- page views whose recorder reported (rows of `hands`)
  hand                INTEGER,           -- 1 when one of them cleared the bar: a device was used
  automated           INTEGER,           -- 1 when one of them was automated, scripted or junk
  claim               TEXT,              -- match | other | none over the visit's https requests: match if any did
  via                 TEXT,              -- proxy when any request came through one, else direct
  software            TEXT,              -- the program its connections look like
  claim_match         INTEGER,           -- https requests whose connection matched the browser named
  claim_other         INTEGER,
  claim_none          INTEGER,
  proxied             INTEGER,           -- requests that came through a proxy
  direct              INTEGER,
  last_request_ts     INTEGER            -- ts of the visit's last request; last_ts is this or the last piece of a recording, whichever is later
);

CREATE INDEX IF NOT EXISTS visits_started ON visits (started_ts);
CREATE INDEX IF NOT EXISTS visits_site ON visits (site, started_ts);
CREATE INDEX IF NOT EXISTS visits_key ON visits (visitor, last_ts);

-- One piece of a page view's recording of pointer movement and scrolling, as the page's
-- recorder posted it (door_record::hand describes the format). `json_extract(raw, '$.hand')`
-- is the piece itself.
CREATE TABLE IF NOT EXISTS hand_pieces (
  id        TEXT PRIMARY KEY,           -- record id of the request that posted it
  ts        INTEGER NOT NULL,           -- when it arrived
  node      TEXT NOT NULL,
  site      TEXT,
  visitor   TEXT NOT NULL,
  view      TEXT NOT NULL,              -- the page view's own random mark; '!' and the record id for a post that is not a piece
  seq       INTEGER NOT NULL,           -- the piece's number, 0 first
  conn_id   TEXT,
  raw       TEXT NOT NULL               -- the whole record
);

CREATE INDEX IF NOT EXISTS hand_pieces_view ON hand_pieces (visitor, view, seq);

-- One page view as its recorder reported it, measured again from all its pieces whenever one
-- arrives. Lengths are whole CSS pixels and times milliseconds.
CREATE TABLE IF NOT EXISTS hands (
  visitor       TEXT NOT NULL,
  view          TEXT NOT NULL,
  site          TEXT,
  path          TEXT,
  visit_id      TEXT,                   -- the visit the page view belongs to, once its page request is known
  first_ts      INTEGER NOT NULL,       -- arrival of its first piece
  last_ts       INTEGER NOT NULL,       -- arrival of its latest piece
  verdict       TEXT NOT NULL,          -- hand | automated | scripted | scrolled | still | junk; only hand clears the bar
  note          TEXT,                   -- the verdict's reason in plain words
  pieces        INTEGER,
  events        INTEGER,
  dropped       INTEGER,                -- events the recorder left out after reaching its limit
  unread        INTEGER,                -- events that could not be read
  webdriver     INTEGER,                -- 1 when the browser said software was driving it
  framed        INTEGER,                -- 1 when the page was inside another page's frame
  width         INTEGER,                -- of the window
  height        INTEGER,
  doc_height    INTEGER,
  open_ms       INTEGER,                -- from the page starting to load to the last thing reported
  visible_ms    INTEGER,                -- how much of that the page was in front
  moves         INTEGER,                -- samples of a mouse or pen moving
  move_ms       INTEGER,                -- time the pointer or a finger was in motion
  distance      INTEGER,                -- how far the pointer travelled
  presses       INTEGER,                -- mouse or pen buttons pressed
  touches       INTEGER,                -- fingers put down
  touch_moves   INTEGER,                -- samples of a finger moving
  wheels        INTEGER,
  keys          INTEGER,                -- scroll keys pressed
  scrolls       INTEGER,                -- times the page itself scrolled
  scrolls_alone INTEGER,                -- of those, the ones with no input shortly before
  depth         INTEGER,                -- percent of the document that came into view
  untrusted     INTEGER,                -- input events a script made rather than a device
  PRIMARY KEY (visitor, view)
);

CREATE INDEX IF NOT EXISTS hands_visit ON hands (visit_id);
CREATE INDEX IF NOT EXISTS hands_first ON hands (first_ts);

CREATE TABLE IF NOT EXISTS ingested_objects (
  key          TEXT PRIMARY KEY,
  records      INTEGER NOT NULL,
  ingested_ts  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS meta (
  k TEXT PRIMARY KEY,
  v TEXT
);
