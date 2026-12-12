//! Who is asking: people, crawlers, AI fetches, link previews, monitors, tools and probes.
//!
//! A user agent can only say that a visitor is a browser ([`BROWSER`]). Whether a person was
//! using it is decided from what its visit did: a visit becomes [`HUMAN`] when a page of it
//! recorded a hand, [`AUTOMATED`] when its browser said software was driving it, and
//! [`PRETENDER`] when it connected like no browser at all. Those three are never the answer
//! of a function here; the visit decides them.
//!
//! The table is matched case-insensitively against the user agent, first match wins, so more
//! specific entries sit above the ones they would otherwise be mistaken for (TelegramBot says
//! "like TwitterBot"; Claude-SearchBot must not land on a generic rule).

use crate::ua;

/// The class and, for a named agent, its canonical name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentClass {
    /// `browser | bot | ai_train | ai_search | ai_user | preview | monitor | tool | probe | unknown`
    pub class: &'static str,
    /// GPTBot, Googlebot, Slackbot, curl, ... ; `None` for browsers.
    pub name: Option<String>,
}

impl AgentClass {
    fn named(class: &'static str, name: &str) -> AgentClass {
        AgentClass {
            class,
            name: Some(name.to_string()),
        }
    }
}

/// A browser whose visit recorded a hand: a person.
pub const HUMAN: &str = "human";
/// Says it is a browser, and nothing yet says otherwise: no hand has been recorded.
pub const BROWSER: &str = "browser";
/// A browser that says software is driving it, or whose pointer events a script made.
pub const AUTOMATED: &str = "automated";
/// Says it is a browser and connects like something else.
pub const PRETENDER: &str = "pretender";
pub const BOT: &str = "bot";
pub const AI_TRAIN: &str = "ai_train";
pub const AI_SEARCH: &str = "ai_search";
pub const AI_USER: &str = "ai_user";
pub const PREVIEW: &str = "preview";
pub const MONITOR: &str = "monitor";
pub const TOOL: &str = "tool";
pub const PROBE: &str = "probe";
pub const UNKNOWN: &str = "unknown";

/// (lowercase substring, class, name)
const AGENTS: &[(&str, &str, &str)] = &[
    // A person asked an assistant, and the assistant fetched the page for them.
    ("chatgpt-user", AI_USER, "ChatGPT-User"),
    ("claude-user", AI_USER, "Claude-User"),
    ("perplexity-user", AI_USER, "Perplexity-User"),
    ("mistralai-user", AI_USER, "MistralAI-User"),
    ("duckassistbot", AI_USER, "DuckAssistBot"),
    ("meta-externalfetcher", AI_USER, "meta-externalfetcher"),
    ("gemini-deep-research", AI_USER, "Gemini-Deep-Research"),
    ("google-notebooklm", AI_USER, "Google-NotebookLM"),
    ("amzn-user", AI_USER, "Amzn-User"),
    ("novaact", AI_USER, "NovaAct"),
    ("firecrawlagent", AI_USER, "FirecrawlAgent"),
    // Indexing for AI answers.
    ("oai-searchbot", AI_SEARCH, "OAI-SearchBot"),
    ("claude-searchbot", AI_SEARCH, "Claude-SearchBot"),
    ("perplexitybot", AI_SEARCH, "PerplexityBot"),
    ("youbot", AI_SEARCH, "YouBot"),
    ("amzn-searchbot", AI_SEARCH, "Amzn-SearchBot"),
    ("phindbot", AI_SEARCH, "PhindBot"),
    ("iaskspider", AI_SEARCH, "iAskSpider"),
    ("linerbot", AI_SEARCH, "LinerBot"),
    ("andibot", AI_SEARCH, "Andibot"),
    ("bravebot", AI_SEARCH, "Bravebot"),
    ("azureai-searchbot", AI_SEARCH, "AzureAI-SearchBot"),
    // Collecting training data.
    ("gptbot", AI_TRAIN, "GPTBot"),
    ("claudebot", AI_TRAIN, "ClaudeBot"),
    ("claude-web", AI_TRAIN, "Claude-Web"),
    ("anthropic-ai", AI_TRAIN, "anthropic-ai"),
    ("ccbot", AI_TRAIN, "CCBot"),
    ("bytespider", AI_TRAIN, "Bytespider"),
    ("tiktokspider", AI_TRAIN, "TikTokSpider"),
    ("amazonbot", AI_TRAIN, "Amazonbot"),
    ("meta-externalagent", AI_TRAIN, "meta-externalagent"),
    ("facebookbot", AI_TRAIN, "FacebookBot"),
    ("diffbot", AI_TRAIN, "Diffbot"),
    (
        "cohere-training-data-crawler",
        AI_TRAIN,
        "cohere-training-data-crawler",
    ),
    ("cohere-ai", AI_TRAIN, "cohere-ai"),
    ("omgilibot", AI_TRAIN, "Omgilibot"),
    ("omgili", AI_TRAIN, "Omgili"),
    ("petalbot", AI_TRAIN, "PetalBot"),
    ("google-cloudvertexbot", AI_TRAIN, "Google-CloudVertexBot"),
    ("ai2bot", AI_TRAIN, "AI2Bot"),
    ("imagesiftbot", AI_TRAIN, "ImagesiftBot"),
    ("timpibot", AI_TRAIN, "Timpibot"),
    ("velenpublicwebcrawler", AI_TRAIN, "VelenPublicWebCrawler"),
    ("webzio-extended", AI_TRAIN, "Webzio-Extended"),
    ("img2dataset", AI_TRAIN, "img2dataset"),
    ("pangubot", AI_TRAIN, "PanguBot"),
    ("friendlycrawler", AI_TRAIN, "FriendlyCrawler"),
    ("icc-crawler", AI_TRAIN, "ICC-Crawler"),
    ("kangaroo bot", AI_TRAIN, "Kangaroo Bot"),
    ("sbintuitionsbot", AI_TRAIN, "SBIntuitionsBot"),
    ("brightbot", AI_TRAIN, "Brightbot"),
    ("quillbot", AI_TRAIN, "QuillBot"),
    ("deepseekbot", AI_TRAIN, "DeepSeekBot"),
    // Someone pasted a link into a conversation or a post. iMessage is matched before this
    // table because its user agent names both facebookexternalhit and Twitterbot.
    ("slackbot-linkexpanding", PREVIEW, "Slackbot-LinkExpanding"),
    ("slack-imgproxy", PREVIEW, "Slack-ImgProxy"),
    ("slackbot", PREVIEW, "Slackbot"),
    ("telegrambot", PREVIEW, "TelegramBot"),
    ("twitterbot", PREVIEW, "Twitterbot"),
    ("facebookexternalhit", PREVIEW, "facebookexternalhit"),
    ("facebookcatalog", PREVIEW, "facebookcatalog"),
    ("facebot", PREVIEW, "Facebot"),
    ("discordbot", PREVIEW, "Discordbot"),
    ("whatsapp", PREVIEW, "WhatsApp"),
    ("linkedinbot", PREVIEW, "LinkedInBot"),
    ("pinterestbot", PREVIEW, "Pinterestbot"),
    ("pinterest/0.", PREVIEW, "Pinterestbot"),
    ("mastodon", PREVIEW, "Mastodon"),
    ("pleroma", PREVIEW, "Pleroma"),
    ("akkoma", PREVIEW, "Akkoma"),
    ("misskey", PREVIEW, "Misskey"),
    ("bluesky cardyb", PREVIEW, "Bluesky Cardyb"),
    ("cardyb", PREVIEW, "Bluesky Cardyb"),
    ("skypeuripreview", PREVIEW, "Skype URI preview"),
    ("embedly", PREVIEW, "Embedly"),
    ("redditbot", PREVIEW, "redditbot"),
    ("iframely", PREVIEW, "Iframely"),
    ("snap url preview", PREVIEW, "Snapchat"),
    ("mattermost-bot", PREVIEW, "Mattermost"),
    ("vkshare", PREVIEW, "vkShare"),
    ("google-pagerenderer", PREVIEW, "Google-PageRenderer"),
    // Monitors. Several say "bot", so they sit above the generic crawler words.
    ("uptimerobot", MONITOR, "UptimeRobot"),
    ("pingdom", MONITOR, "Pingdom"),
    ("statuscake", MONITOR, "StatusCake"),
    (
        "cloudflare-traffic-manager",
        MONITOR,
        "Cloudflare-Traffic-Manager",
    ),
    (
        "cloudflare-healthchecks",
        MONITOR,
        "Cloudflare-Healthchecks",
    ),
    ("better uptime", MONITOR, "Better Uptime"),
    ("betteruptime", MONITOR, "Better Uptime"),
    ("site24x7", MONITOR, "Site24x7"),
    ("uptime-kuma", MONITOR, "Uptime Kuma"),
    ("freshping", MONITOR, "Freshping"),
    ("datadog", MONITOR, "Datadog"),
    ("newrelicpinger", MONITOR, "New Relic"),
    ("checkly", MONITOR, "Checkly"),
    ("hetrixtools", MONITOR, "HetrixTools"),
    ("updown.io", MONITOR, "updown.io"),
    ("ohdear", MONITOR, "Oh Dear"),
    ("elb-healthchecker", MONITOR, "ELB-HealthChecker"),
    ("kube-probe", MONITOR, "kube-probe"),
    // Ordinary crawlers with names worth keeping.
    ("googlebot-image", BOT, "Googlebot-Image"),
    ("googlebot-video", BOT, "Googlebot-Video"),
    ("googlebot-news", BOT, "Googlebot-News"),
    ("googlebot", BOT, "Googlebot"),
    ("google-inspectiontool", BOT, "Google-InspectionTool"),
    ("googleother", BOT, "GoogleOther"),
    ("storebot-google", BOT, "Storebot-Google"),
    ("adsbot-google", BOT, "AdsBot-Google"),
    ("mediapartners-google", BOT, "Mediapartners-Google"),
    ("apis-google", BOT, "APIs-Google"),
    ("feedfetcher-google", BOT, "FeedFetcher-Google"),
    ("google-read-aloud", BOT, "Google-Read-Aloud"),
    ("google-site-verification", BOT, "Google-Site-Verification"),
    ("google-safety", BOT, "Google-Safety"),
    ("googleproducer", BOT, "GoogleProducer"),
    ("google favicon", BOT, "Google Favicon"),
    // Above bingbot: its user agent links to `bingbot.htm`.
    ("adidxbot", BOT, "adidxbot"),
    ("bingbot", BOT, "bingbot"),
    ("bingpreview", BOT, "BingPreview"),
    ("msnbot", BOT, "msnbot"),
    ("duckduckbot", BOT, "DuckDuckBot"),
    ("duckduckgo-favicons-bot", BOT, "DuckDuckGo-Favicons-Bot"),
    ("yandexbot", BOT, "YandexBot"),
    ("baiduspider", BOT, "Baiduspider"),
    ("applebot", BOT, "Applebot"),
    ("ahrefsbot", BOT, "AhrefsBot"),
    ("ahrefssiteaudit", BOT, "AhrefsSiteAudit"),
    ("semrushbot", BOT, "SemrushBot"),
    ("siteauditbot", BOT, "SiteAuditBot"),
    ("mj12bot", BOT, "MJ12bot"),
    ("dotbot", BOT, "DotBot"),
    ("dataforseobot", BOT, "DataForSeoBot"),
    ("seznambot", BOT, "SeznamBot"),
    ("qwantify", BOT, "Qwantify"),
    ("qwantbot", BOT, "Qwantbot"),
    ("mojeekbot", BOT, "MojeekBot"),
    ("yahoo! slurp", BOT, "Yahoo! Slurp"),
    ("sogou", BOT, "Sogou"),
    ("360spider", BOT, "360Spider"),
    ("coccocbot", BOT, "coccocbot"),
    ("yeti/", BOT, "Yeti"),
    ("archive.org_bot", BOT, "archive.org_bot"),
    ("ia_archiver", BOT, "ia_archiver"),
    ("barkrowler", BOT, "Barkrowler"),
    ("blexbot", BOT, "BLEXBot"),
    ("serpstatbot", BOT, "serpstatbot"),
    ("censysinspect", BOT, "CensysInspect"),
    ("expanse", BOT, "Expanse"),
    ("internetmeasurement", BOT, "InternetMeasurement"),
    ("zgrab", BOT, "zgrab"),
    ("masscan", BOT, "masscan"),
    ("nmap", BOT, "Nmap"),
    ("nuclei", BOT, "Nuclei"),
    ("feedly", BOT, "Feedly"),
    ("feedbin", BOT, "Feedbin"),
    ("newsblur", BOT, "NewsBlur"),
    ("inoreader", BOT, "Inoreader"),
    ("theoldreader", BOT, "The Old Reader"),
    ("netnewswire", BOT, "NetNewsWire"),
    ("feedparser", BOT, "feedparser"),
    ("chrome-lighthouse", TOOL, "Lighthouse"),
    ("headlesschrome", BOT, "HeadlessChrome"),
    // Programs and libraries run by hand or from scripts.
    ("curl/", TOOL, "curl"),
    ("wget", TOOL, "Wget"),
    ("python-requests", TOOL, "python-requests"),
    ("python-urllib", TOOL, "python-urllib"),
    ("python-httpx", TOOL, "httpx"),
    ("httpx", TOOL, "httpx"),
    ("aiohttp", TOOL, "aiohttp"),
    ("go-http-client", TOOL, "Go-http-client"),
    ("node-fetch", TOOL, "node-fetch"),
    ("undici", TOOL, "undici"),
    ("axios", TOOL, "axios"),
    ("okhttp", TOOL, "okhttp"),
    ("apache-httpclient", TOOL, "Apache-HttpClient"),
    ("java/", TOOL, "Java"),
    ("java-http-client", TOOL, "Java"),
    ("libwww-perl", TOOL, "libwww-perl"),
    ("ruby", TOOL, "Ruby"),
    ("scrapy", TOOL, "Scrapy"),
    ("postmanruntime", TOOL, "PostmanRuntime"),
    ("insomnia", TOOL, "Insomnia"),
    ("httpie", TOOL, "HTTPie"),
    ("guzzlehttp", TOOL, "GuzzleHttp"),
    ("reqwest", TOOL, "reqwest"),
    ("dart:io", TOOL, "Dart"),
    ("dart/", TOOL, "Dart"),
    ("deno/", TOOL, "Deno"),
    ("bun/", TOOL, "Bun"),
    ("fasthttp", TOOL, "fasthttp"),
    ("colly", TOOL, "colly"),
    ("winhttp", TOOL, "WinHttp"),
    ("cfnetwork", TOOL, "CFNetwork"),
    ("faraday", TOOL, "Faraday"),
    ("php/", TOOL, "PHP"),
    ("powershell", TOOL, "PowerShell"),
];

/// Words that mark an ordinary crawler when nothing more specific matched.
const CRAWLER_WORDS: &[&str] = &[
    "bot", "crawler", "spider", "headless", "crawl", "slurp", "scanner",
];

/// Phone brands whose model names contain a crawler word.
const DEVICE_FALSE_POSITIVES: &[&str] = &["cubot"];

/// Paths that only an attack scanner asks a static site for.
const PROBE_PATHS: &[&str] = &[
    "wp-login.php",
    "xmlrpc.php",
    "/wp-admin",
    "/wp-content/",
    "/wp-includes/",
    "wlwmanifest.xml",
    "/.env",
    "/.git/",
    "/.git",
    "/.svn/",
    "/.hg/",
    "/.ds_store",
    "/.aws/",
    "/.ssh/",
    "/.htaccess",
    "/.htpasswd",
    "/.vscode/",
    "/.idea/",
    "phpmyadmin",
    "/pma/",
    "/myadmin",
    "/cgi-bin/",
    "/vendor/phpunit",
    "eval-stdin.php",
    "/actuator",
    "/phpinfo",
    "info.php",
    "/shell.php",
    "/config.php",
    "/setup.php",
    "/install.php",
    "/admin.php",
    "/boaform/",
    "/hnap1",
    "/solr/",
    "/console/",
    "/manager/html",
    "/owa/",
    "/ecp/",
    "/autodiscover/",
    "/remote/login",
    "/global-protect/",
    "/+cscoe+/",
    "/telescope/",
    "/_ignition/",
    "/server-status",
    "/druid/",
    "/jenkins",
    "/geoserver",
    "/developmentserver/",
    "/containers/json",
    "/sftp-config.json",
    "/config.json",
    "/docker-compose",
    "/backup.sql",
    "/dump.sql",
    "/database.sql",
    "/wp-config",
    "/web.config",
    "/etc/passwd",
    "../",
    "%2e%2e",
    "/aws.yml",
    "/.well-known/security.txt.php",
    "/cdn-cgi/trace",
];

/// Whether the path is a known attack probe.
pub fn is_probe_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    PROBE_PATHS.iter().any(|p| lower.contains(p))
        || lower.ends_with(".php")
        || lower.ends_with(".asp")
        || lower.ends_with(".aspx")
        || lower.ends_with(".jsp")
        || lower.ends_with(".cgi")
}

/// Classifies who made a request from its user agent, method and path.
pub fn classify_agent(user_agent: Option<&str>, method: &str, path: &str) -> AgentClass {
    let method_probe =
        method.eq_ignore_ascii_case("CONNECT") || method.eq_ignore_ascii_case("TRACE");
    if method_probe || is_probe_path(path) {
        let name = user_agent.and_then(|ua| classify_user_agent(ua).name);
        return AgentClass { class: PROBE, name };
    }
    match user_agent {
        Some(ua) => classify_user_agent(ua),
        None => AgentClass {
            class: UNKNOWN,
            name: None,
        },
    }
}

/// Classifies a user agent alone, without looking at what it asked for.
pub fn classify_user_agent(user_agent: &str) -> AgentClass {
    let trimmed = user_agent.trim();
    if trimmed.is_empty() || trimmed == "-" {
        return AgentClass {
            class: UNKNOWN,
            name: None,
        };
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("door/") {
        return AgentClass::named(MONITOR, "door");
    }
    if lower.contains("facebookexternalhit") && lower.contains("twitterbot") {
        return AgentClass::named(PREVIEW, "iMessage");
    }
    for (needle, class, name) in AGENTS {
        if lower.contains(needle) {
            return AgentClass::named(class, name);
        }
    }
    if !DEVICE_FALSE_POSITIVES.iter().any(|d| lower.contains(d)) {
        for word in CRAWLER_WORDS {
            if let Some(at) = lower.find(word) {
                return AgentClass {
                    class: BOT,
                    name: token_around(trimmed, at),
                };
            }
        }
    }
    let info = ua::parse_user_agent(trimmed, None, None);
    if info.browser.is_some() && looks_like_browser(&lower) {
        return AgentClass {
            class: BROWSER,
            name: None,
        };
    }
    AgentClass {
        class: UNKNOWN,
        name: None,
    }
}

/// Real browsers send a Mozilla/5.0 prefix and a rendering engine token.
fn looks_like_browser(lower: &str) -> bool {
    (lower.starts_with("mozilla/5.0") || lower.starts_with("opera/"))
        && (lower.contains("applewebkit")
            || lower.contains("gecko/")
            || lower.contains("trident/")
            || lower.contains("presto/"))
}

/// The product token containing byte offset `at`, without its version, e.g. `FooBot` from
/// `Mozilla/5.0 (compatible; FooBot/2.1; +https://foo.example)`.
fn token_around(ua: &str, at: usize) -> Option<String> {
    let is_sep =
        |c: char| c.is_whitespace() || matches!(c, ';' | '(' | ')' | ',' | '+' | '[' | ']');
    let start = ua.get(..at)?.rfind(is_sep).map(|i| i + 1).unwrap_or(0);
    let rest = ua.get(start..)?;
    let end = rest.find(is_sep).unwrap_or(rest.len());
    let token = rest.get(..end)?;
    let token = token
        .split('/')
        .next()
        .unwrap_or(token)
        .trim_matches(|c: char| !c.is_alphanumeric());
    if token.is_empty() || token.len() > 40 || token.contains("http") {
        None
    } else {
        Some(token.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn class(ua: &str) -> (&'static str, Option<String>) {
        let c = classify_agent(Some(ua), "GET", "/");
        (c.class, c.name)
    }

    fn check(ua: &str, want_class: &str, want_name: Option<&str>) {
        let (c, n) = class(ua);
        assert_eq!(c, want_class, "class for {ua}");
        assert_eq!(n.as_deref(), want_name, "name for {ua}");
    }

    #[test]
    fn ai_crawlers_and_fetchers() {
        check(
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)",
            AI_TRAIN,
            Some("GPTBot"),
        );
        check(
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot",
            AI_USER,
            Some("ChatGPT-User"),
        );
        check(
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot",
            AI_SEARCH,
            Some("OAI-SearchBot"),
        );
        check(
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
            AI_TRAIN,
            Some("ClaudeBot"),
        );
        check(
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-User/1.0; +Claude-User@anthropic.com)",
            AI_USER,
            Some("Claude-User"),
        );
        check(
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-SearchBot/1.0; +Claude-SearchBot@anthropic.com)",
            AI_SEARCH,
            Some("Claude-SearchBot"),
        );
        check(
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)",
            AI_SEARCH,
            Some("PerplexityBot"),
        );
        check(
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Perplexity-User/1.0; +https://perplexity.ai/perplexity-user)",
            AI_USER,
            Some("Perplexity-User"),
        );
        check(
            "CCBot/2.0 (https://commoncrawl.org/faq/)",
            AI_TRAIN,
            Some("CCBot"),
        );
        check(
            "Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36 (compatible; Bytespider; spider-feedback@bytedance.com)",
            AI_TRAIN,
            Some("Bytespider"),
        );
        check(
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Amazonbot/0.1; +https://developer.amazon.com/support/amazonbot) Chrome/119.0.6045.214 Safari/537.36",
            AI_TRAIN,
            Some("Amazonbot"),
        );
        check(
            "meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)",
            AI_TRAIN,
            Some("meta-externalagent"),
        );
        check(
            "meta-externalfetcher/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)",
            AI_USER,
            Some("meta-externalfetcher"),
        );
        check(
            "Mozilla/5.0 (Linux; Android 7.0;) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36 (compatible; PetalBot;+https://webmaster.petalsearch.com/site/petalbot)",
            AI_TRAIN,
            Some("PetalBot"),
        );
        check(
            "Mozilla/5.0 (compatible; Diffbot/0.1; +http://www.diffbot.com)",
            AI_TRAIN,
            Some("Diffbot"),
        );
        check(
            "DuckAssistBot/1.2; (+http://duckduckgo.com/duckassistbot.html)",
            AI_USER,
            Some("DuckAssistBot"),
        );
        check(
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; MistralAI-User/1.0; +https://docs.mistral.ai/robots)",
            AI_USER,
            Some("MistralAI-User"),
        );
        check(
            "Mozilla/5.0 (compatible; YouBot (+http://www.you.com))",
            AI_SEARCH,
            Some("YouBot"),
        );
    }

    #[test]
    fn link_previews() {
        check(
            "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
            PREVIEW,
            Some("Slackbot-LinkExpanding"),
        );
        check(
            "Slack-ImgProxy (+https://api.slack.com/robots)",
            PREVIEW,
            Some("Slack-ImgProxy"),
        );
        check("Twitterbot/1.0", PREVIEW, Some("Twitterbot"));
        check(
            "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
            PREVIEW,
            Some("facebookexternalhit"),
        );
        check(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_11_1) AppleWebKit/601.2.4 (KHTML, like Gecko) Version/9.0.1 Safari/601.2.4 facebookexternalhit/1.1 Facebot Twitterbot/1.0",
            PREVIEW,
            Some("iMessage"),
        );
        check(
            "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)",
            PREVIEW,
            Some("Discordbot"),
        );
        check("WhatsApp/2.23.20.0 A", PREVIEW, Some("WhatsApp"));
        check(
            "TelegramBot (like TwitterBot)",
            PREVIEW,
            Some("TelegramBot"),
        );
        check(
            "LinkedInBot/1.0 (compatible; Mozilla/5.0; Apache-HttpClient +http://www.linkedin.com)",
            PREVIEW,
            Some("LinkedInBot"),
        );
        check(
            "Pinterestbot/1.0 (+http://www.pinterest.com/bot.html)",
            PREVIEW,
            Some("Pinterestbot"),
        );
        check(
            "Mastodon/4.2.10 (http.rb/5.1.1; +https://mastodon.social/)",
            PREVIEW,
            Some("Mastodon"),
        );
        check(
            "Mozilla/5.0 (compatible; Bluesky Cardyb/1.1; +mailto:support@bsky.app)",
            PREVIEW,
            Some("Bluesky Cardyb"),
        );
        check(
            "Mozilla/5.0 (Windows NT 6.1; WOW64) SkypeUriPreview Preview/0.5 skype-url-preview@microsoft.com",
            PREVIEW,
            Some("Skype URI preview"),
        );
        check(
            "Mozilla/5.0 (compatible; Embedly/0.2; +http://support.embed.ly/)",
            PREVIEW,
            Some("Embedly"),
        );
        check(
            "Mozilla/5.0 (compatible; redditbot/1.0; +http://www.reddit.com/feedback)",
            PREVIEW,
            Some("redditbot"),
        );
    }

    #[test]
    fn crawlers_monitors_and_tools() {
        check(
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
            BOT,
            Some("Googlebot"),
        );
        check(
            "Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.69 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
            BOT,
            Some("Googlebot"),
        );
        check("Googlebot-Image/1.0", BOT, Some("Googlebot-Image"));
        check(
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm) Chrome/116.0.1938.76 Safari/537.36",
            BOT,
            Some("bingbot"),
        );
        // Microsoft's ad crawler links to bingbot's page and is not bingbot.
        check(
            "Mozilla/5.0 (compatible; adidxbot/2.0; +http://www.bing.com/bingbot.htm)",
            BOT,
            Some("adidxbot"),
        );
        check(
            "DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)",
            BOT,
            Some("DuckDuckBot"),
        );
        check(
            "Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)",
            BOT,
            Some("YandexBot"),
        );
        check(
            "Mozilla/5.0 (compatible; Baiduspider/2.0; +http://www.baidu.com/search/spider.html)",
            BOT,
            Some("Baiduspider"),
        );
        check(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)",
            BOT,
            Some("Applebot"),
        );
        check(
            "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)",
            BOT,
            Some("AhrefsBot"),
        );
        check(
            "Mozilla/5.0 (compatible; SemrushBot/7~bl; +http://www.semrush.com/bot.html)",
            BOT,
            Some("SemrushBot"),
        );
        check(
            "Mozilla/5.0 (compatible; MJ12bot/v1.4.8; http://mj12bot.com/)",
            BOT,
            Some("MJ12bot"),
        );
        check(
            "Mozilla/5.0 (compatible; DotBot/1.2; +https://opensiteexplorer.org/dotbot; help@moz.com)",
            BOT,
            Some("DotBot"),
        );
        check(
            "Mozilla/5.0 (compatible; Odd-CrawlerThing/3.1; +https://example.org)",
            BOT,
            Some("Odd-CrawlerThing"),
        );
        check(
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/120.0.0.0 Safari/537.36",
            BOT,
            Some("HeadlessChrome"),
        );
        check(
            "Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)",
            MONITOR,
            Some("UptimeRobot"),
        );
        check(
            "Pingdom.com_bot_version_1.4_(http://www.pingdom.com/)",
            MONITOR,
            Some("Pingdom"),
        );
        check(
            "Mozilla/5.0 (compatible; StatusCake)",
            MONITOR,
            Some("StatusCake"),
        );
        check(
            "Mozilla/5.0 (compatible; Cloudflare-Traffic-Manager/1.0; +https://www.cloudflare.com/traffic-manager/; pool-id: 0123456789abcdef)",
            MONITOR,
            Some("Cloudflare-Traffic-Manager"),
        );
        check("door/0.1.0 health", MONITOR, Some("door"));
        check("curl/8.7.1", TOOL, Some("curl"));
        check("Wget/1.21.4", TOOL, Some("Wget"));
        check("python-requests/2.31.0", TOOL, Some("python-requests"));
        check("Python-urllib/3.11", TOOL, Some("python-urllib"));
        check("Python/3.12 aiohttp/3.9.5", TOOL, Some("aiohttp"));
        check("python-httpx/0.27.0", TOOL, Some("httpx"));
        check("Go-http-client/2.0", TOOL, Some("Go-http-client"));
        check(
            "node-fetch/1.0 (+https://github.com/bitinn/node-fetch)",
            TOOL,
            Some("node-fetch"),
        );
        check("undici", TOOL, Some("undici"));
        check("axios/1.7.2", TOOL, Some("axios"));
        check("okhttp/4.12.0", TOOL, Some("okhttp"));
        check("Java/17.0.2", TOOL, Some("Java"));
        check("libwww-perl/6.72", TOOL, Some("libwww-perl"));
        check("Ruby", TOOL, Some("Ruby"));
        check("Scrapy/2.11.2 (+https://scrapy.org)", TOOL, Some("Scrapy"));
        check("PostmanRuntime/7.39.0", TOOL, Some("PostmanRuntime"));
    }

    #[test]
    fn browsers_and_unknowns() {
        check(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            BROWSER,
            None,
        );
        check(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
            BROWSER,
            None,
        );
        check(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
            BROWSER,
            None,
        );
        check(
            "Mozilla/5.0 (Linux; Android 10; CUBOT X30) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36",
            BROWSER,
            None,
        );
        check("", UNKNOWN, None);
        check("Mozilla/5.0", UNKNOWN, None);
        check("something odd", UNKNOWN, None);
        assert_eq!(classify_agent(None, "GET", "/").class, UNKNOWN);
    }

    #[test]
    fn probes_win_over_user_agents() {
        let chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
        for path in [
            "/wp-login.php",
            "/xmlrpc.php",
            "/.env",
            "/.git/config",
            "/phpmyadmin/",
            "/cgi-bin/luci",
            "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
            "/actuator/health",
        ] {
            assert_eq!(
                classify_agent(Some(chrome), "GET", path).class,
                PROBE,
                "{path}"
            );
        }
        assert_eq!(
            classify_agent(Some(chrome), "CONNECT", "example.com:443").class,
            PROBE
        );
        assert_eq!(classify_agent(Some("curl/8.0"), "TRACE", "/").class, PROBE);
        assert_eq!(
            classify_agent(Some("curl/8.0"), "GET", "/.env")
                .name
                .as_deref(),
            Some("curl")
        );
        assert_eq!(
            classify_agent(Some(chrome), "GET", "/blog/environment/").class,
            BROWSER
        );
    }
}
