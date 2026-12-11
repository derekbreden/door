//! Whether a client that names a crawler comes from an address its operator publishes.
//!
//! The verdict goes into the record in place of the address. Matching follows the agent table
//! in `door-analysis` (lowercase substring, first match wins, same canonical names), so the
//! two never name a crawler differently.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, UNIX_EPOCH};

use door_record::Crawler;
use futures_util::StreamExt;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::{now_micros, random_u64};

const MICROS_PER_SEC: i64 = 1_000_000;
const HOUR_MICROS: i64 = 3_600 * MICROS_PER_SEC;
const DAY_MICROS: i64 = 24 * HOUR_MICROS;
/// A list older than this no longer counts: it might call a real crawler an impostor.
const FRESH_MICROS: i64 = 7 * DAY_MICROS;
const REFRESH_MICROS: i64 = DAY_MICROS;
const RETRY_MICROS: i64 = HOUR_MICROS;
const MAX_BODY: usize = 5 * 1024 * 1024;
const FETCH_TIMEOUT: Duration = Duration::from_secs(30);
const WAKE_EVERY: Duration = Duration::from_secs(60);

/// A published address list: (list key, operator, URL).
struct ListDef {
    key: &'static str,
    operator: &'static str,
    url: &'static str,
}

const LISTS: &[ListDef] = &[
    ListDef {
        key: "google-common",
        operator: "Google",
        url: "https://developers.google.com/static/crawling/ipranges/common-crawlers.json",
    },
    ListDef {
        key: "google-special",
        operator: "Google",
        url: "https://developers.google.com/static/crawling/ipranges/special-crawlers.json",
    },
    ListDef {
        key: "google-user",
        operator: "Google",
        url: "https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers.json",
    },
    ListDef {
        key: "google-user-google",
        operator: "Google",
        url: "https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers-google.json",
    },
    ListDef {
        key: "google-agents",
        operator: "Google",
        url: "https://developers.google.com/static/crawling/ipranges/user-triggered-agents.json",
    },
    ListDef {
        key: "bing",
        operator: "Microsoft",
        url: "https://www.bing.com/toolbox/bingbot.json",
    },
    ListDef {
        key: "openai-gptbot",
        operator: "OpenAI",
        url: "https://openai.com/gptbot.json",
    },
    ListDef {
        key: "openai-searchbot",
        operator: "OpenAI",
        url: "https://openai.com/searchbot.json",
    },
    ListDef {
        key: "openai-user",
        operator: "OpenAI",
        url: "https://openai.com/chatgpt-user.json",
    },
    ListDef {
        key: "anthropic",
        operator: "Anthropic",
        url: "https://claude.com/crawling/bots.json",
    },
    ListDef {
        key: "perplexity-bot",
        operator: "Perplexity",
        url: "https://www.perplexity.com/perplexitybot.json",
    },
    ListDef {
        key: "perplexity-user",
        operator: "Perplexity",
        url: "https://www.perplexity.com/perplexity-user.json",
    },
    ListDef {
        key: "apple",
        operator: "Apple",
        url: "https://search.developer.apple.com/applebot.json",
    },
    ListDef {
        key: "duckduckbot",
        operator: "DuckDuckGo",
        url: "https://duckduckgo.com/duckduckbot.json",
    },
    ListDef {
        key: "duckassistbot",
        operator: "DuckDuckGo",
        url: "https://duckduckgo.com/duckassistbot.json",
    },
    ListDef {
        key: "commoncrawl",
        operator: "Common Crawl",
        url: "https://index.commoncrawl.org/ccbot.json",
    },
    ListDef {
        key: "ahrefs",
        operator: "Ahrefs",
        url: "https://api.ahrefs.com/v3/public/crawler-ip-ranges",
    },
    ListDef {
        key: "mistral",
        operator: "Mistral",
        url: "https://mistral.ai/mistralai-user-ips.json",
    },
];

/// In place of an operator: the agent is run by one of the operators above, but that
/// operator's pages do not say its requests come from the published lists, so there is
/// nothing to check it against. It stays in the table so that its user agent is never
/// mistaken for a crawler lower down (adidxbot's user agent links to `bingbot.htm`).
const NOT_CHECKED: &str = "";

/// A crawler a user agent can name: (lowercase substring, name, operator, a user agent
/// naming it). Names and order follow `AGENTS` in `door-analysis/src/agent.rs`. The ones
/// that can be checked are those each operator's own pages document alongside its lists.
const AGENTS: &[(&str, &str, &str, &str)] = &[
    (
        "chatgpt-user",
        "ChatGPT-User",
        "OpenAI",
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot",
    ),
    (
        "claude-user",
        "Claude-User",
        "Anthropic",
        "Mozilla/5.0 (compatible; Claude-User/1.0)",
    ),
    (
        "perplexity-user",
        "Perplexity-User",
        "Perplexity",
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Perplexity-User/1.0)",
    ),
    (
        "mistralai-user",
        "MistralAI-User",
        "Mistral",
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; MistralAI-User/1.0)",
    ),
    (
        "duckassistbot",
        "DuckAssistBot",
        "DuckDuckGo",
        "DuckAssistBot/1.2",
    ),
    (
        "gemini-deep-research",
        "Gemini-Deep-Research",
        NOT_CHECKED,
        "Mozilla/5.0 (compatible; Gemini-Deep-Research)",
    ),
    (
        "google-notebooklm",
        "Google-NotebookLM",
        "Google",
        "Mozilla/5.0 (compatible; Google-NotebookLM)",
    ),
    (
        "oai-searchbot",
        "OAI-SearchBot",
        "OpenAI",
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; OAI-SearchBot/1.0",
    ),
    (
        "claude-searchbot",
        "Claude-SearchBot",
        "Anthropic",
        "Mozilla/5.0 (compatible; Claude-SearchBot/1.0)",
    ),
    (
        "perplexitybot",
        "PerplexityBot",
        "Perplexity",
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; PerplexityBot/1.0)",
    ),
    (
        "gptbot",
        "GPTBot",
        "OpenAI",
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2)",
    ),
    (
        "claudebot",
        "ClaudeBot",
        "Anthropic",
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0)",
    ),
    (
        "claude-web",
        "Claude-Web",
        NOT_CHECKED,
        "Mozilla/5.0 (compatible; Claude-Web/1.0)",
    ),
    (
        "anthropic-ai",
        "anthropic-ai",
        NOT_CHECKED,
        "anthropic-ai/1.0",
    ),
    (
        "ccbot",
        "CCBot",
        "Common Crawl",
        "CCBot/2.0 (https://commoncrawl.org/faq/)",
    ),
    (
        "google-cloudvertexbot",
        "Google-CloudVertexBot",
        "Google",
        "Mozilla/5.0 (compatible; Google-CloudVertexBot)",
    ),
    (
        "google-pagerenderer",
        "Google-PageRenderer",
        NOT_CHECKED,
        "Mozilla/5.0 (compatible; Google-PageRenderer)",
    ),
    (
        "googlebot-image",
        "Googlebot-Image",
        "Google",
        "Googlebot-Image/1.0",
    ),
    (
        "googlebot-video",
        "Googlebot-Video",
        "Google",
        "Googlebot-Video/1.0",
    ),
    (
        "googlebot-news",
        "Googlebot-News",
        "Google",
        "Googlebot-News",
    ),
    (
        "googlebot",
        "Googlebot",
        "Google",
        "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    ),
    (
        "google-inspectiontool",
        "Google-InspectionTool",
        "Google",
        "Mozilla/5.0 (compatible; Google-InspectionTool/1.0)",
    ),
    (
        "googleother",
        "GoogleOther",
        "Google",
        "Mozilla/5.0 (compatible; GoogleOther)",
    ),
    (
        "storebot-google",
        "Storebot-Google",
        "Google",
        "Mozilla/5.0 (X11; Linux x86_64; Storebot-Google/1.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    ),
    (
        "adsbot-google",
        "AdsBot-Google",
        "Google",
        "AdsBot-Google (+http://www.google.com/adsbot.html)",
    ),
    (
        "mediapartners-google",
        "Mediapartners-Google",
        "Google",
        "Mediapartners-Google",
    ),
    (
        "apis-google",
        "APIs-Google",
        "Google",
        "APIs-Google (+https://developers.google.com/webmasters/APIs-Google.html)",
    ),
    (
        "feedfetcher-google",
        "FeedFetcher-Google",
        "Google",
        "FeedFetcher-Google; (+http://www.google.com/feedfetcher.html)",
    ),
    (
        "google-read-aloud",
        "Google-Read-Aloud",
        "Google",
        "Mozilla/5.0 (compatible; Google-Read-Aloud)",
    ),
    (
        "google-site-verification",
        "Google-Site-Verification",
        "Google",
        "Mozilla/5.0 (compatible; Google-Site-Verification/1.0)",
    ),
    ("google-safety", "Google-Safety", "Google", "Google-Safety"),
    (
        "googleproducer",
        "GoogleProducer",
        "Google",
        "GoogleProducer; (+http://goo.gl/7y4SX)",
    ),
    (
        "google favicon",
        "Google Favicon",
        NOT_CHECKED,
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/49.0.2623.75 Safari/537.36 Google Favicon",
    ),
    // Above bingbot: its user agent links to `bingbot.htm`.
    (
        "adidxbot",
        "adidxbot",
        NOT_CHECKED,
        "Mozilla/5.0 (compatible; adidxbot/2.0; +http://www.bing.com/bingbot.htm)",
    ),
    (
        "bingbot",
        "bingbot",
        "Microsoft",
        "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
    ),
    (
        "bingpreview",
        "BingPreview",
        NOT_CHECKED,
        "Mozilla/5.0 (compatible; BingPreview/1.0b)",
    ),
    (
        "msnbot",
        "msnbot",
        NOT_CHECKED,
        "msnbot/2.0b (+http://search.msn.com/msnbot.htm)",
    ),
    (
        "duckduckbot",
        "DuckDuckBot",
        "DuckDuckGo",
        "DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)",
    ),
    (
        "duckduckgo-favicons-bot",
        "DuckDuckGo-Favicons-Bot",
        NOT_CHECKED,
        "Mozilla/5.0 (compatible; DuckDuckGo-Favicons-Bot/1.0)",
    ),
    (
        "applebot",
        "Applebot",
        "Apple",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/13.1.1 Safari/605.1.15 (Applebot/0.1)",
    ),
    (
        "ahrefsbot",
        "AhrefsBot",
        "Ahrefs",
        "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)",
    ),
    (
        "ahrefssiteaudit",
        "AhrefsSiteAudit",
        "Ahrefs",
        "Mozilla/5.0 (compatible; AhrefsSiteAudit/6.1; +http://ahrefs.com/robot/site-audit)",
    ),
];

/// Every crawler this crate can check, as (name, operator, a user agent that names it).
pub fn known_crawlers() -> Vec<(&'static str, &'static str, &'static str)> {
    AGENTS
        .iter()
        .filter(|&&(_, _, operator, _)| operator != NOT_CHECKED)
        .map(|&(_, name, operator, ua)| (name, operator, ua))
        .collect()
}

/// The crawler a user agent names, as (name, operator), when its operator publishes addresses.
fn named_crawler(user_agent: &str) -> Option<(&'static str, &'static str)> {
    let lower = user_agent.trim().to_ascii_lowercase();
    // door-analysis names these before its table, so they are never a listed crawler.
    if lower.starts_with("door/")
        || (lower.contains("facebookexternalhit") && lower.contains("twitterbot"))
    {
        return None;
    }
    AGENTS
        .iter()
        .find(|(needle, ..)| lower.contains(needle))
        .filter(|&&(_, _, operator, _)| operator != NOT_CHECKED)
        .map(|&(_, name, operator, _)| (name, operator))
}

/// A block of addresses, kept as base and mask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Net {
    V4(u32, u32),
    V6(u128, u128),
}

impl Net {
    /// `66.249.64.0/27`, `2001:4860:4801:10::/64`, or a bare address standing for itself.
    fn parse(text: &str) -> Option<Net> {
        let text = text.trim();
        let (addr, len) = match text.split_once('/') {
            Some((addr, len)) => (addr, Some(len.trim().parse::<u32>().ok()?)),
            None => (text, None),
        };
        match addr.trim().parse::<IpAddr>().ok()?.to_canonical() {
            IpAddr::V4(v4) => {
                let len = match (len, addr.contains(':')) {
                    (None, _) => 32,
                    // An IPv4 block written as IPv4-mapped IPv6.
                    (Some(len), true) => len.checked_sub(96)?,
                    (Some(len), false) => len,
                };
                if len > 32 {
                    return None;
                }
                let mask = u32::MAX.checked_shl(32 - len).unwrap_or(0);
                Some(Net::V4(u32::from(v4) & mask, mask))
            }
            IpAddr::V6(v6) => {
                let len = len.unwrap_or(128);
                if len > 128 {
                    return None;
                }
                let mask = u128::MAX.checked_shl(128 - len).unwrap_or(0);
                Some(Net::V6(u128::from(v6) & mask, mask))
            }
        }
    }

    fn contains(&self, addr: IpAddr) -> bool {
        match (self, addr.to_canonical()) {
            (Net::V4(base, mask), IpAddr::V4(v4)) => u32::from(v4) & mask == *base,
            (Net::V6(base, mask), IpAddr::V6(v6)) => u128::from(v6) & mask == *base,
            _ => false,
        }
    }
}

/// Every prefix in a published list. Entries that do not parse are skipped.
fn parse_list(body: &[u8]) -> Vec<Net> {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let Some(prefixes) = value.get("prefixes").and_then(|p| p.as_array()) else {
        return Vec::new();
    };
    prefixes
        .iter()
        .flat_map(|entry| {
            ["ipv4Prefix", "ipv6Prefix"]
                .into_iter()
                .filter_map(|field| entry.get(field)?.as_str())
                .filter_map(Net::parse)
                .collect::<Vec<_>>()
        })
        .collect()
}

#[derive(Debug, thiserror::Error)]
enum FetchError {
    #[error("{0}")]
    Http(#[from] reqwest::Error),
    #[error("HTTP status {0}")]
    Status(u16),
    #[error("body larger than {MAX_BODY} bytes")]
    TooLarge,
    #[error("no address prefixes in the list")]
    Empty,
    #[error("cache: {0}")]
    Io(#[from] std::io::Error),
}

struct Held {
    /// Unix microseconds of the fetch.
    fetched: i64,
    nets: Vec<Net>,
}

impl Held {
    fn fresh(&self, now: i64) -> bool {
        now.saturating_sub(self.fetched) < FRESH_MICROS
    }
}

/// Published crawler address lists, refreshed in the background.
pub struct Crawlers {
    held: RwLock<HashMap<&'static str, Held>>,
    last_error: Mutex<Option<String>>,
    dir: Option<PathBuf>,
    stop: Notify,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for Crawlers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Crawlers")
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

/// How many lists are held and how current they are.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CrawlerStatus {
    /// Lists held and less than 7 days old.
    pub lists: usize,
    /// Lists this build knows how to fetch.
    pub expected: usize,
    /// Address prefixes in the lists counted in `lists`.
    pub prefixes: usize,
    /// Unix microseconds of the oldest held list's fetch, counting lists too old to be used.
    pub oldest_fetch_ts: Option<i64>,
    /// The most recent failed fetch, as `list key: reason`; cleared by a pass with no failure.
    pub last_error: Option<String>,
}

impl Crawlers {
    /// Loads whatever lists are cached in `dir`, then fetches missing or old ones in the
    /// background now and once a day. Outside a Tokio runtime only the cache is used.
    pub fn start(dir: PathBuf) -> Arc<Crawlers> {
        let crawlers = Arc::new(Self::new(Some(dir.clone())));
        let loaded = crawlers.load_cache(&dir);
        tracing::info!(loaded, dir = %dir.display(), "loaded cached crawler address lists");
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                let worker = Arc::clone(&crawlers);
                let handle = runtime.spawn(async move { worker.run().await });
                *crawlers.task.lock().unwrap_or_else(PoisonError::into_inner) = Some(handle);
            }
            Err(_) => tracing::warn!("crawler lists started outside a runtime; not fetching"),
        }
        crawlers
    }

    /// No lists and no fetching: every known crawler is `unchecked`.
    pub fn empty() -> Arc<Crawlers> {
        Arc::new(Self::new(None))
    }

    /// Lists given directly as (list key, JSON text), no fetching. For tests. Keys this crate
    /// does not know are ignored; each list counts as fetched now.
    pub fn from_lists(lists: &[(&str, &str)]) -> Arc<Crawlers> {
        let crawlers = Self::new(None);
        let now = now_micros();
        for (key, text) in lists {
            crawlers.hold(key, parse_list(text.as_bytes()), now);
        }
        Arc::new(crawlers)
    }

    fn new(dir: Option<PathBuf>) -> Crawlers {
        Crawlers {
            held: RwLock::new(HashMap::new()),
            last_error: Mutex::new(None),
            dir,
            stop: Notify::new(),
            task: Mutex::new(None),
        }
    }

    /// Keeps `nets` as list `key`, fetched at `fetched`, unless the key is unknown or the
    /// list is empty.
    fn hold(&self, key: &str, nets: Vec<Net>, fetched: i64) -> bool {
        let Some(def) = LISTS.iter().find(|d| d.key == key) else {
            return false;
        };
        if nets.is_empty() {
            return false;
        }
        self.held
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(def.key, Held { fetched, nets });
        true
    }

    /// `None` unless the user agent names a crawler whose operator publishes its addresses.
    pub fn check(&self, user_agent: &str, addr: IpAddr) -> Option<Crawler> {
        self.check_at(user_agent, addr, now_micros())
    }

    fn check_at(&self, user_agent: &str, addr: IpAddr, now: i64) -> Option<Crawler> {
        let (name, operator) = named_crawler(user_agent)?;
        let held = self.held.read().unwrap_or_else(PoisonError::into_inner);
        let mut every_list_fresh = true;
        let mut real = false;
        for def in LISTS.iter().filter(|d| d.operator == operator) {
            match held.get(def.key).filter(|h| h.fresh(now)) {
                Some(list) => real = real || list.nets.iter().any(|n| n.contains(addr)),
                None => every_list_fresh = false,
            }
        }
        let verdict = if real {
            Crawler::REAL
        } else if every_list_fresh {
            Crawler::IMPOSTOR
        } else {
            Crawler::UNCHECKED
        };
        Some(Crawler {
            name: name.to_string(),
            operator: operator.to_string(),
            verdict: verdict.to_string(),
        })
    }

    /// Lists held, prefixes, the oldest fetch and the last error.
    pub fn status(&self) -> CrawlerStatus {
        self.status_at(now_micros())
    }

    fn status_at(&self, now: i64) -> CrawlerStatus {
        let held = self.held.read().unwrap_or_else(PoisonError::into_inner);
        let fresh = held.values().filter(|h| h.fresh(now));
        CrawlerStatus {
            lists: fresh.clone().count(),
            expected: LISTS.len(),
            prefixes: fresh.map(|h| h.nets.len()).sum(),
            oldest_fetch_ts: held.values().map(|h| h.fetched).min(),
            last_error: self
                .last_error
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        }
    }

    /// Stops background fetching and waits for it to finish.
    pub async fn shutdown(&self) {
        self.stop.notify_one();
        let handle = self
            .task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(handle) = handle {
            let _ = handle.await;
        }
    }

    /// Reads `dir/{key}.json` for every list; a file's modification time is its fetch time.
    /// Returns how many lists were loaded.
    fn load_cache(&self, dir: &Path) -> usize {
        let mut loaded = 0;
        for def in LISTS {
            let path = cache_path(dir, def.key);
            let Ok(body) = std::fs::read(&path) else {
                continue;
            };
            let fetched = std::fs::metadata(&path)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .and_then(|d| i64::try_from(d.as_micros()).ok())
                .unwrap_or(0);
            if self.hold(def.key, parse_list(&body), fetched) {
                loaded += 1;
            }
        }
        loaded
    }

    async fn run(&self) {
        let client = match reqwest::Client::builder()
            .user_agent(concat!(
                "door/",
                env!("CARGO_PKG_VERSION"),
                " (crawler address lists)"
            ))
            .timeout(FETCH_TIMEOUT)
            .build()
        {
            Ok(client) => client,
            Err(err) => {
                self.set_error(Some(format!("http client: {err}")));
                return;
            }
        };
        let now = now_micros();
        let mut due: HashMap<&'static str, i64> = {
            let held = self.held.read().unwrap_or_else(PoisonError::into_inner);
            LISTS
                .iter()
                .map(|def| {
                    let at = held
                        .get(def.key)
                        .map(|h| h.fetched.saturating_add(REFRESH_MICROS))
                        .filter(|&at| at > now)
                        .unwrap_or(now);
                    (def.key, at)
                })
                .collect()
        };
        loop {
            tokio::select! {
                biased;
                () = self.stop.notified() => return,
                () = self.fetch_due(&client, &mut due) => {}
            }
            tokio::select! {
                biased;
                () = self.stop.notified() => return,
                () = tokio::time::sleep(WAKE_EVERY) => {}
            }
        }
    }

    /// Fetches every list whose time has come and sets when each is next due.
    async fn fetch_due(&self, client: &reqwest::Client, due: &mut HashMap<&'static str, i64>) {
        let mut failed = None;
        for def in LISTS {
            let now = now_micros();
            if due.get(def.key).is_some_and(|&at| at > now) {
                continue;
            }
            let next = match self.fetch(client, def).await {
                Ok(count) => {
                    tracing::info!(
                        list = def.key,
                        prefixes = count,
                        "fetched crawler addresses"
                    );
                    let spread = i64::try_from(random_u64() % 3_600).unwrap_or(0);
                    now.saturating_add(REFRESH_MICROS)
                        .saturating_add(spread.saturating_mul(MICROS_PER_SEC))
                }
                Err(err) => {
                    tracing::warn!(list = def.key, error = %err, "could not fetch crawler addresses");
                    failed = Some(format!("{}: {err}", def.key));
                    now.saturating_add(RETRY_MICROS)
                }
            };
            due.insert(def.key, next);
        }
        if failed.is_some() || self.last_error_is_set() {
            self.set_error(failed);
        }
    }

    async fn fetch(&self, client: &reqwest::Client, def: &ListDef) -> Result<usize, FetchError> {
        let rsp = client.get(def.url).send().await?;
        let status = rsp.status();
        if !status.is_success() {
            return Err(FetchError::Status(status.as_u16()));
        }
        if rsp
            .content_length()
            .is_some_and(|len| len > MAX_BODY as u64)
        {
            return Err(FetchError::TooLarge);
        }
        let mut body = Vec::new();
        let mut stream = rsp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            if body.len().saturating_add(chunk.len()) > MAX_BODY {
                return Err(FetchError::TooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        self.accept(def.key, &body, now_micros()).await
    }

    /// Takes a fetched body for list `key`: parses it, caches it on disk and holds it. A body
    /// with no prefixes is refused and the previous copy kept.
    async fn accept(&self, key: &str, body: &[u8], now: i64) -> Result<usize, FetchError> {
        let nets = parse_list(body);
        let count = nets.len();
        if count == 0 {
            return Err(FetchError::Empty);
        }
        if let Some(dir) = &self.dir {
            tokio::fs::create_dir_all(dir).await?;
            let tmp = dir.join(format!(".{key}.json.tmp"));
            tokio::fs::write(&tmp, body).await?;
            tokio::fs::rename(&tmp, cache_path(dir, key)).await?;
        }
        self.hold(key, nets, now);
        Ok(count)
    }

    fn last_error_is_set(&self) -> bool {
        self.last_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    fn set_error(&self, error: Option<String>) {
        *self
            .last_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = error;
    }
}

fn cache_path(dir: &Path, key: &str) -> PathBuf {
    dir.join(format!("{key}.json"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOGLE: &str = r#"{"creationTime": "2026-12-10T23:00:00.000000", "prefixes": [
        {"ipv4Prefix": "66.249.64.0/27"},
        {"ipv6Prefix": "2001:4860:4801:10::/64"},
        {"ipv4Prefix": "192.0.2.7"},
        {"ipv4Prefix": "not an address"},
        {"ipv4Prefix": "10.0.0.0/33"},
        {"ipv6Prefix": 5},
        {"somethingElse": "1.2.3.4"},
        "junk"
    ]}"#;
    const GOOGLE_SPECIAL: &str = r#"{"prefixes": [{"ipv4Prefix": "66.249.90.0/27"}]}"#;
    const GOOGLE_USER: &str = r#"{"prefixes": [{"ipv4Prefix": "74.125.0.0/24"}]}"#;
    const GOOGLE_USER_GOOGLE: &str = r#"{"prefixes": [{"ipv6Prefix": "2001:4860:1::/48"}]}"#;
    const GOOGLE_AGENTS: &str = r#"{"prefixes": [{"ipv4Prefix": "192.178.0.0/28"}]}"#;
    const GOOGLEBOT: &str =
        "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn all_google() -> Arc<Crawlers> {
        Crawlers::from_lists(&[
            ("google-common", GOOGLE),
            ("google-special", GOOGLE_SPECIAL),
            ("google-user", GOOGLE_USER),
            ("google-user-google", GOOGLE_USER_GOOGLE),
            ("google-agents", GOOGLE_AGENTS),
        ])
    }

    fn verdict(c: &Crawlers, ua: &str, addr: &str) -> Option<String> {
        c.check(ua, ip(addr)).map(|c| c.verdict)
    }

    #[test]
    fn parses_prefixes_bare_addresses_and_skips_junk() {
        let nets = parse_list(GOOGLE.as_bytes());
        assert_eq!(nets.len(), 3);
        assert!(nets[0].contains(ip("66.249.64.31")));
        assert!(!nets[0].contains(ip("66.249.64.32")));
        assert!(nets[1].contains(ip("2001:4860:4801:10::abcd")));
        assert!(!nets[1].contains(ip("2001:4860:4801:11::1")));
        assert!(nets[2].contains(ip("192.0.2.7")));
        assert!(!nets[2].contains(ip("192.0.2.8")));
        assert!(nets[0].contains(ip("::ffff:66.249.64.1")));
        assert!(parse_list(b"{}").is_empty());
        assert!(parse_list(b"not json").is_empty());
        assert!(parse_list(br#"{"prefixes": 3}"#).is_empty());
        assert_eq!(
            Net::parse("0.0.0.0/0").map(|n| n.contains(ip("8.8.8.8"))),
            Some(true)
        );
        assert_eq!(Net::parse("::ffff:10.0.0.0/104"), Net::parse("10.0.0.0/8"));
        assert_eq!(Net::parse("::/129"), None);
    }

    #[test]
    fn real_impostor_and_unchecked() {
        let c = all_google();
        assert_eq!(
            verdict(&c, GOOGLEBOT, "66.249.64.5").as_deref(),
            Some(Crawler::REAL)
        );
        assert_eq!(
            verdict(&c, GOOGLEBOT, "2001:4860:4801:10::5").as_deref(),
            Some(Crawler::REAL)
        );
        assert_eq!(
            verdict(&c, GOOGLEBOT, "203.0.113.5").as_deref(),
            Some(Crawler::IMPOSTOR)
        );
        assert_eq!(
            verdict(&c, GOOGLEBOT, "2001:db8::5").as_deref(),
            Some(Crawler::IMPOSTOR)
        );
        let got = c.check(GOOGLEBOT, ip("66.249.64.5")).unwrap();
        assert_eq!(
            (got.name.as_str(), got.operator.as_str()),
            ("Googlebot", "Google")
        );

        let ua = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2)";
        assert_eq!(
            verdict(&c, ua, "66.249.64.5").as_deref(),
            Some(Crawler::UNCHECKED)
        );
        assert_eq!(
            verdict(&Crawlers::empty(), GOOGLEBOT, "66.249.64.5").as_deref(),
            Some(Crawler::UNCHECKED)
        );
    }

    #[test]
    fn an_operators_lists_are_checked_together() {
        let c = all_google();
        // In the user-triggered list, still a real Googlebot address.
        assert_eq!(
            verdict(&c, GOOGLEBOT, "74.125.0.9").as_deref(),
            Some(Crawler::REAL)
        );
        assert_eq!(
            verdict(&c, "Mozilla/5.0 (compatible; GoogleOther)", "66.249.64.9").as_deref(),
            Some(Crawler::REAL)
        );

        // One list missing: not an impostor, only unchecked.
        let partial = Crawlers::from_lists(&[
            ("google-common", GOOGLE),
            ("google-special", GOOGLE_SPECIAL),
            ("google-user", GOOGLE_USER),
            ("google-agents", GOOGLE_AGENTS),
        ]);
        assert_eq!(
            verdict(&partial, GOOGLEBOT, "66.249.64.5").as_deref(),
            Some(Crawler::REAL)
        );
        assert_eq!(
            verdict(&partial, GOOGLEBOT, "203.0.113.5").as_deref(),
            Some(Crawler::UNCHECKED)
        );
        // An empty list is not held.
        let with_empty = Crawlers::from_lists(&[
            ("google-common", GOOGLE),
            ("google-special", GOOGLE_SPECIAL),
            ("google-user", GOOGLE_USER),
            ("google-user-google", r#"{"prefixes": []}"#),
            ("google-agents", GOOGLE_AGENTS),
        ]);
        assert_eq!(
            verdict(&with_empty, GOOGLEBOT, "203.0.113.5").as_deref(),
            Some(Crawler::UNCHECKED)
        );
    }

    #[test]
    fn a_stale_list_does_not_count() {
        let c = all_google();
        let now = now_micros();
        let addr = ip("203.0.113.5");
        let fresh = c.check_at(GOOGLEBOT, addr, now + FRESH_MICROS - DAY_MICROS);
        assert_eq!(fresh.unwrap().verdict, Crawler::IMPOSTOR);
        let later = now + FRESH_MICROS + 1;
        assert_eq!(
            c.check_at(GOOGLEBOT, addr, later).unwrap().verdict,
            Crawler::UNCHECKED
        );
        let real = c.check_at(GOOGLEBOT, ip("66.249.64.5"), later).unwrap();
        assert_eq!(real.verdict, Crawler::UNCHECKED);
        let status = c.status_at(later);
        assert_eq!((status.lists, status.prefixes), (0, 0));
        assert!(status.oldest_fetch_ts.is_some());
    }

    #[test]
    fn browsers_and_unknown_agents_are_not_checked() {
        let c = all_google();
        for ua in [
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            "Mozilla/5.0 (compatible; SomeOtherBot/1.0)",
            "curl/8.4.0",
            "",
            "door/0.1.0",
            "facebookexternalhit/1.1 Facebot Twitterbot/1.0",
        ] {
            assert_eq!(c.check(ua, ip("66.249.64.5")), None, "{ua}");
        }
    }

    #[test]
    fn every_known_crawler_is_recognised_by_name() {
        let c = Crawlers::empty();
        let known = known_crawlers();
        let not_checked = AGENTS.iter().filter(|a| a.2 == NOT_CHECKED).count();
        assert_eq!(known.len() + not_checked, AGENTS.len());
        for (name, operator, ua) in known {
            let got = c
                .check(ua, ip("192.0.2.1"))
                .unwrap_or_else(|| panic!("{ua}"));
            assert_eq!(got.name, name, "{ua}");
            assert_eq!(got.operator, operator, "{ua}");
            assert!(LISTS.iter().any(|d| d.operator == operator), "{operator}");
            assert_eq!(got.verdict, Crawler::UNCHECKED);
        }
        for def in LISTS {
            assert!(AGENTS.iter().any(|a| a.2 == def.operator), "{}", def.key);
        }
    }

    #[test]
    fn an_agent_its_operator_does_not_document_is_never_checked() {
        let c = all_google();
        for &(_, name, operator, ua) in AGENTS.iter().filter(|a| a.2 == NOT_CHECKED) {
            assert_eq!(operator, NOT_CHECKED);
            assert_eq!(c.check(ua, ip("203.0.113.5")), None, "{name}");
        }
        // adidxbot's real user agent links to bingbot.htm; it must not be read as bingbot
        // and judged against bingbot's list.
        let adidxbot = "Mozilla/5.0 (compatible; adidxbot/2.0; +http://www.bing.com/bingbot.htm)";
        assert_eq!(c.check(adidxbot, ip("203.0.113.5")), None);
    }

    #[tokio::test]
    async fn accepted_lists_are_cached_and_load_again() {
        let dir = tempfile::tempdir().unwrap();
        let c = Crawlers::new(Some(dir.path().to_path_buf()));
        let now = now_micros();
        assert_eq!(
            c.accept("google-common", GOOGLE.as_bytes(), now)
                .await
                .unwrap(),
            3
        );
        assert!(matches!(
            c.accept("google-common", b"{\"prefixes\": []}", now).await,
            Err(FetchError::Empty)
        ));
        assert!(matches!(
            c.accept("google-special", b"<html>", now).await,
            Err(FetchError::Empty)
        ));
        assert_eq!(c.status_at(now).prefixes, 3, "the previous copy is kept");
        let cached = std::fs::read_to_string(dir.path().join("google-common.json")).unwrap();
        assert_eq!(cached, GOOGLE);
        assert!(!dir.path().join("google-special.json").exists());
        std::fs::write(dir.path().join("bing.json"), "garbage").unwrap();
        std::fs::write(dir.path().join("unknown.json"), GOOGLE).unwrap();

        let again = Crawlers::new(None);
        assert_eq!(again.load_cache(dir.path()), 1);
        let status = again.status();
        assert_eq!(
            (status.lists, status.expected, status.prefixes),
            (1, LISTS.len(), 3)
        );
        let fetched = status.oldest_fetch_ts.unwrap();
        assert!((fetched - now).abs() < 60 * MICROS_PER_SEC);
        assert_eq!(
            again.check(GOOGLEBOT, ip("66.249.64.5")).unwrap().verdict,
            Crawler::REAL
        );
    }

    #[tokio::test]
    async fn start_loads_the_cache_and_shuts_down() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("apple.json"),
            r#"{"prefixes":[{"ipv4Prefix":"17.0.0.0/8"}]}"#,
        )
        .unwrap();
        let c = Crawlers::start(dir.path().to_path_buf());
        assert_eq!(c.status().lists, 1);
        let ua = known_crawlers()
            .into_iter()
            .find(|k| k.0 == "Applebot")
            .unwrap()
            .2;
        assert_eq!(verdict(&c, ua, "17.1.2.3").as_deref(), Some(Crawler::REAL));
        // Shut down before the task gets to the network.
        c.shutdown().await;
    }
}
