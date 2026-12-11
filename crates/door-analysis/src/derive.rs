//! Small derivations from one record: what kind of resource, where the visitor came from, the
//! UTC day, the operating system a SYN packet suggests.

use door_record::Syn;

/// What kind of thing a request fetched:
/// `page | asset | media | download | data | redirect | error | other`.
///
/// A page is a successful GET for HTML loaded as a top-level document. `Sec-Fetch-Dest`, when
/// the client sent it, decides what the browser meant to load; otherwise the response content
/// type, and failing that the path's extension, decide.
pub fn request_kind(
    status: u16,
    method: &str,
    path: &str,
    content_type: Option<&str>,
    sec_fetch_dest: Option<&str>,
) -> &'static str {
    match status {
        400..=599 => return "error",
        300..=399 if status != 304 => return "redirect",
        200..=299 | 304 => {}
        _ => return "other",
    }
    if !method.eq_ignore_ascii_case("GET") {
        return "other";
    }
    let by_type = content_type
        .map(|ct| {
            ct.split(';')
                .next()
                .unwrap_or(ct)
                .trim()
                .to_ascii_lowercase()
        })
        .filter(|ct| !ct.is_empty())
        .and_then(|ct| kind_of_content_type(&ct))
        .or_else(|| kind_of_extension(path));

    match sec_fetch_dest
        .map(|d| d.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("document") => match by_type {
            Some("page") | None => "page",
            Some(other) => other,
        },
        Some(
            "image" | "style" | "script" | "font" | "manifest" | "worker" | "sharedworker"
            | "serviceworker" | "paintworklet" | "audioworklet" | "xslt" | "webidentity",
        ) => "asset",
        Some("audio" | "video" | "track") => "media",
        Some("empty" | "json" | "report") => match by_type {
            Some("download") => "download",
            Some("media") => "media",
            _ => "data",
        },
        Some("iframe" | "frame" | "embed" | "object") => "other",
        // No header, or a value this code does not know: trust the content.
        _ => match by_type {
            Some(kind) => kind,
            None => "other",
        },
    }
}

fn kind_of_content_type(ct: &str) -> Option<&'static str> {
    Some(match ct {
        "text/html" | "application/xhtml+xml" => "page",
        "text/css"
        | "text/javascript"
        | "application/javascript"
        | "application/x-javascript"
        | "application/wasm"
        | "application/manifest+json"
        | "image/x-icon"
        | "image/vnd.microsoft.icon" => "asset",
        "application/json"
        | "application/ld+json"
        | "application/xml"
        | "text/xml"
        | "application/rss+xml"
        | "application/atom+xml"
        | "application/feed+json"
        | "text/csv"
        | "text/plain"
        | "application/geo+json"
        | "text/markdown" => "data",
        "application/pdf"
        | "application/zip"
        | "application/octet-stream"
        | "application/gzip"
        | "application/x-gzip"
        | "application/x-tar"
        | "application/x-7z-compressed"
        | "application/x-apple-diskimage"
        | "application/epub+zip"
        | "application/vnd.android.package-archive"
        | "application/x-msdownload"
        | "application/x-msi"
        | "application/zstd" => "download",
        _ if ct.starts_with("image/")
            || ct.starts_with("font/")
            || ct.starts_with("application/font") =>
        {
            "asset"
        }
        _ if ct.starts_with("audio/") || ct.starts_with("video/") => "media",
        _ if ct.starts_with("application/vnd.") => "download",
        _ => return None,
    })
}

fn kind_of_extension(path: &str) -> Option<&'static str> {
    let last = path.rsplit('/').next().unwrap_or("");
    if last.is_empty() {
        return Some("page");
    }
    let Some((_, ext)) = last.rsplit_once('.') else {
        // GitHub Pages serves `/about` from `about.html`.
        return Some("page");
    };
    Some(match ext.to_ascii_lowercase().as_str() {
        "html" | "htm" | "xhtml" => "page",
        "css" | "js" | "mjs" | "map" | "png" | "jpg" | "jpeg" | "gif" | "webp" | "avif" | "svg"
        | "ico" | "woff" | "woff2" | "ttf" | "otf" | "eot" | "wasm" | "webmanifest" | "bmp" => {
            "asset"
        }
        "mp4" | "webm" | "mov" | "m4v" | "mp3" | "m4a" | "ogg" | "oga" | "wav" | "flac" | "aac"
        | "vtt" | "m3u8" | "ts" => "media",
        "json" | "xml" | "rss" | "atom" | "txt" | "csv" | "md" => "data",
        "pdf" | "zip" | "gz" | "tgz" | "tar" | "7z" | "dmg" | "pkg" | "exe" | "msi" | "apk"
        | "epub" | "deb" | "rpm" | "zst" | "stl" | "step" | "3mf" => "download",
        _ => return None,
    })
}

/// Content type without parameters, lowercased.
pub fn bare_content_type(value: &str) -> Option<String> {
    let bare = value
        .split(';')
        .next()
        .unwrap_or(value)
        .trim()
        .to_ascii_lowercase();
    (!bare.is_empty()).then_some(bare)
}

/// Host of an absolute URL, lowercased, without port or credentials.
pub fn url_host(url: &str) -> Option<String> {
    let url = url.trim();
    let rest = match url.find("://") {
        Some(at) => url.get(at + 3..)?,
        None => url.strip_prefix("//")?,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(v6) = host_port.strip_prefix('[') {
        v6.split(']').next().unwrap_or(v6)
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

/// Host without `www.` and without a port, for comparing a referer with the site itself.
fn base_host(host: &str) -> &str {
    let host = if host.starts_with('[') {
        host
    } else {
        host.split(':').next().unwrap_or(host)
    };
    host.strip_prefix("www.").unwrap_or(host)
}

/// Where a referer points: `self | search | ai | social | email | other`, `None` without one.
pub fn referer_kind(
    referer_host: Option<&str>,
    request_host: Option<&str>,
) -> Option<&'static str> {
    let host = referer_host?;
    if let Some(own) = request_host
        && base_host(host).eq_ignore_ascii_case(base_host(own))
    {
        return Some("self");
    }
    let h = base_host(host);
    let ends = |suffixes: &[&str]| {
        suffixes
            .iter()
            .any(|s| h == *s || h.ends_with(&format!(".{s}")))
    };
    const AI: &[&str] = &[
        "chatgpt.com",
        "chat.openai.com",
        "openai.com",
        "claude.ai",
        "perplexity.ai",
        "gemini.google.com",
        "bard.google.com",
        "copilot.microsoft.com",
        "chat.mistral.ai",
        "you.com",
        "phind.com",
        "poe.com",
        "chat.deepseek.com",
        "kagi.com",
        "meta.ai",
        "grok.com",
        "x.ai",
        "notebooklm.google.com",
        "chat.qwen.ai",
        "duck.ai",
    ];
    const SEARCH: &[&str] = &[
        "google.com",
        "bing.com",
        "duckduckgo.com",
        "search.yahoo.com",
        "yahoo.com",
        "yandex.ru",
        "yandex.com",
        "baidu.com",
        "ecosia.org",
        "search.brave.com",
        "startpage.com",
        "qwant.com",
        "naver.com",
        "seznam.cz",
        "mojeek.com",
        "yahoo.co.jp",
    ];
    const SOCIAL: &[&str] = &[
        "t.co",
        "x.com",
        "twitter.com",
        "facebook.com",
        "l.facebook.com",
        "lm.facebook.com",
        "m.facebook.com",
        "instagram.com",
        "l.instagram.com",
        "linkedin.com",
        "lnkd.in",
        "reddit.com",
        "old.reddit.com",
        "out.reddit.com",
        "news.ycombinator.com",
        "bsky.app",
        "mastodon.social",
        "threads.net",
        "threads.com",
        "pinterest.com",
        "youtube.com",
        "tiktok.com",
        "lobste.rs",
        "discord.com",
        "slack.com",
        "t.me",
        "web.telegram.org",
        "whatsapp.com",
        "tumblr.com",
        "substack.com",
    ];
    const EMAIL: &[&str] = &[
        "mail.google.com",
        "outlook.live.com",
        "outlook.office.com",
        "outlook.office365.com",
        "mail.yahoo.com",
        "mail.proton.me",
        "app.fastmail.com",
    ];
    Some(if ends(AI) {
        "ai"
    } else if ends(EMAIL) {
        "email"
    } else if ends(SEARCH) || h.starts_with("google.") || h.contains(".google.") {
        "search"
    } else if ends(SOCIAL) {
        "social"
    } else {
        "other"
    })
}

/// First value of a query parameter, percent-decoded.
pub fn query_param(query: Option<&str>, name: &str) -> Option<String> {
    let query = query?.trim_start_matches('?');
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if percent_decode(k).eq_ignore_ascii_case(name) {
            let v = percent_decode(v);
            let v = v.trim();
            return (!v.is_empty()).then(|| v.chars().take(200).collect());
        }
    }
    None
}

/// Decodes `%XX` escapes and `+` as space; bad escapes are kept as written.
pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = bytes
                    .get(i + 1..i + 3)
                    .and_then(|h| std::str::from_utf8(h).ok())
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                if let Some(v) = hex {
                    out.push(v);
                    i += 3;
                    continue;
                }
                out.push(b'%');
            }
            _ => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `YYYY-MM-DD` in UTC for unix microseconds.
pub fn day_of(ts_us: i64) -> String {
    let days = ts_us.div_euclid(86_400_000_000);
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Days since 1970-01-01 for a `YYYY-MM-DD` string.
pub fn days_from_day(day: &str) -> Option<i64> {
    let mut parts = day.splitn(3, '-');
    let y: i64 = parts.next()?.parse().ok()?;
    let m: i64 = parts.next()?.parse().ok()?;
    let d: i64 = parts.next()?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    Some(days_from_civil(y, m, d))
}

/// Howard Hinnant's algorithm.
pub fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The operating system family a client's SYN suggests, or `None` when it does not match a
/// well-known stack closely. The initial TTL is the observed TTL rounded up to 64, 128 or 255;
/// TCP option order is the strongest signal and differs between the major stacks:
///
/// | family  | TTL | options                              |
/// |---------|-----|--------------------------------------|
/// | Linux   | 64  | `mss,sok,ts,nop,ws` (Android too)    |
/// | Apple   | 64  | `mss,nop,ws,nop,nop,ts,sok,eol`      |
/// | FreeBSD | 64  | `mss,nop,ws,sok,ts`                  |
/// | Windows | 128 | `mss,nop,ws,nop,nop,sok` (`ts` rare) |
pub fn os_guess(syn: &Syn) -> Option<&'static str> {
    if syn.window == 0 || syn.mss.is_none() {
        return None;
    }
    let initial_ttl = match syn.ttl {
        0 => return None,
        1..=64 => 64,
        65..=128 => 128,
        _ => 255,
    };
    let opts: Vec<&str> = syn
        .options
        .split(',')
        .map(str::trim)
        .filter(|o| !o.is_empty())
        .collect();
    let mut end = opts.len();
    while end > 0 && opts.get(end - 1) == Some(&"eol") {
        end -= 1;
    }
    let opts = opts.get(..end).unwrap_or(&[]).join(",");
    match (initial_ttl, opts.as_str()) {
        (64, "mss,sok,ts,nop,ws") => Some("Linux"),
        (64, "mss,nop,ws,nop,nop,ts,sok") => Some("Apple"),
        (64, "mss,nop,ws,sok,ts") => Some("FreeBSD"),
        (128, "mss,nop,ws,nop,nop,sok")
        | (128, "mss,nop,ws,sok,ts")
        | (128, "mss,nop,ws,nop,nop,ts,nop,nop,sok") => Some("Windows"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds() {
        assert_eq!(
            request_kind(
                200,
                "GET",
                "/",
                Some("text/html; charset=utf-8"),
                Some("document")
            ),
            "page"
        );
        assert_eq!(
            request_kind(200, "GET", "/", Some("text/html"), None),
            "page"
        );
        assert_eq!(
            request_kind(304, "GET", "/about", None, Some("document")),
            "page"
        );
        assert_eq!(
            request_kind(200, "GET", "/frag", Some("text/html"), Some("iframe")),
            "other"
        );
        assert_eq!(
            request_kind(200, "GET", "/x", Some("text/html"), Some("empty")),
            "data"
        );
        assert_eq!(
            request_kind(200, "HEAD", "/", Some("text/html"), None),
            "other"
        );
        assert_eq!(
            request_kind(200, "POST", "/", Some("text/html"), Some("document")),
            "other"
        );
        assert_eq!(
            request_kind(200, "GET", "/style.css", Some("text/css"), Some("style")),
            "asset"
        );
        assert_eq!(
            request_kind(200, "GET", "/a.png", Some("image/png"), Some("image")),
            "asset"
        );
        assert_eq!(
            request_kind(200, "GET", "/a.png", Some("image/png"), None),
            "asset"
        );
        assert_eq!(
            request_kind(206, "GET", "/v.mp4", Some("video/mp4"), Some("video")),
            "media"
        );
        assert_eq!(
            request_kind(200, "GET", "/v.mp4", Some("video/mp4"), Some("document")),
            "media"
        );
        assert_eq!(
            request_kind(
                200,
                "GET",
                "/book.pdf",
                Some("application/pdf"),
                Some("document")
            ),
            "download"
        );
        assert_eq!(
            request_kind(200, "GET", "/feed.xml", Some("application/rss+xml"), None),
            "data"
        );
        assert_eq!(
            request_kind(200, "GET", "/api", Some("application/json"), Some("empty")),
            "data"
        );
        assert_eq!(request_kind(301, "GET", "/old", None, None), "redirect");
        assert_eq!(
            request_kind(404, "GET", "/missing", Some("text/html"), Some("document")),
            "error"
        );
        assert_eq!(request_kind(500, "GET", "/", None, None), "error");
        assert_eq!(request_kind(200, "GET", "/robots.txt", None, None), "data");
        assert_eq!(request_kind(304, "GET", "/main.js", None, None), "asset");
        assert_eq!(request_kind(200, "GET", "/blog/post", None, None), "page");
        assert_eq!(request_kind(101, "GET", "/", None, None), "other");
    }

    #[test]
    fn hosts_and_referers() {
        assert_eq!(
            url_host("https://www.Google.com/search?q=x").as_deref(),
            Some("www.google.com")
        );
        assert_eq!(
            url_host("http://user:pw@example.org:8080/a").as_deref(),
            Some("example.org")
        );
        assert_eq!(
            url_host("https://[2001:db8::1]:443/").as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(
            url_host("android-app://com.slack/").as_deref(),
            Some("com.slack")
        );
        assert_eq!(url_host("not a url"), None);
        assert_eq!(
            referer_kind(Some("www.example.com"), Some("example.com:443")),
            Some("self")
        );
        assert_eq!(
            referer_kind(Some("www.google.com"), Some("example.com")),
            Some("search")
        );
        assert_eq!(
            referer_kind(Some("www.google.co.uk"), Some("example.com")),
            Some("search")
        );
        assert_eq!(
            referer_kind(Some("chatgpt.com"), Some("example.com")),
            Some("ai")
        );
        assert_eq!(
            referer_kind(Some("t.co"), Some("example.com")),
            Some("social")
        );
        assert_eq!(referer_kind(Some("mail.google.com"), None), Some("email"));
        assert_eq!(referer_kind(Some("blog.example.net"), None), Some("other"));
        assert_eq!(referer_kind(None, None), None);
    }

    #[test]
    fn query_params() {
        let q = Some("utm_source=news%20letter&utm_medium=email&UTM_CAMPAIGN=launch+day&x=%zz");
        assert_eq!(query_param(q, "utm_source").as_deref(), Some("news letter"));
        assert_eq!(
            query_param(q, "utm_campaign").as_deref(),
            Some("launch day")
        );
        assert_eq!(query_param(q, "x").as_deref(), Some("%zz"));
        assert_eq!(query_param(q, "missing"), None);
        assert_eq!(query_param(Some("utm_source="), "utm_source"), None);
        assert_eq!(percent_decode("%e2%9c%93%"), "\u{2713}%");
    }

    #[test]
    fn days() {
        assert_eq!(day_of(0), "1970-01-01");
        assert_eq!(day_of(1_796_000_000_000_000), "2026-11-30");
        assert_eq!(day_of(-1), "1969-12-31");
        assert_eq!(days_from_day("2026-11-30"), Some(1_796_000_000 / 86_400));
        assert_eq!(days_from_day("2026-13-01"), None);
        for d in [-1000, 0, 365, 20_000, 30_000] {
            let (y, m, dd) = civil_from_days(d);
            assert_eq!(days_from_civil(y, m, dd), d);
        }
    }

    #[test]
    fn syn_guesses() {
        let syn = |ttl, options: &str| Syn {
            ip_version: 4,
            ttl,
            window: 64240,
            mss: Some(1460),
            options: options.into(),
            ..Syn::default()
        };
        assert_eq!(os_guess(&syn(52, "mss,sok,ts,nop,ws")), Some("Linux"));
        assert_eq!(
            os_guess(&syn(50, "mss,nop,ws,nop,nop,ts,sok,eol,eol")),
            Some("Apple")
        );
        assert_eq!(
            os_guess(&syn(116, "mss,nop,ws,nop,nop,sok")),
            Some("Windows")
        );
        assert_eq!(os_guess(&syn(116, "mss,sok,ts,nop,ws")), None);
        assert_eq!(os_guess(&syn(240, "mss")), None);
        assert_eq!(os_guess(&Syn::default()), None);
    }
}
