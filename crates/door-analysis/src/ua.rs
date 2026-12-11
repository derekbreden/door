//! Browser, operating system and device from a user agent, without a regex database.

/// What a user agent says about the browser and the machine it runs on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UaInfo {
    /// Chrome, Edge, Firefox, Safari, Opera, Samsung Internet, Instagram, ...
    pub browser: Option<String>,
    /// Major version of the browser.
    pub version: Option<String>,
    /// Windows, macOS, iOS, iPadOS, Android, Linux, ChromeOS, ...
    pub os: Option<String>,
    /// Version of the operating system when the user agent tells it truthfully (iOS, Android).
    pub os_version: Option<String>,
    /// `desktop | mobile | tablet | tv | other`
    pub device: &'static str,
}

/// (token that identifies it, name reported, token holding the version)
/// In-app browsers come first: they also carry the Safari or Chrome token of their engine.
const BROWSERS: &[(&str, &str, &str)] = &[
    ("Instagram", "Instagram", "Instagram "),
    ("FBAN/", "Facebook", "FBAV/"),
    ("FBAV/", "Facebook", "FBAV/"),
    ("FB_IAB", "Facebook", "FBAV/"),
    ("LinkedInApp", "LinkedIn", "LinkedInApp/"),
    ("musical_ly", "TikTok", "musical_ly_"),
    ("BytedanceWebview", "TikTok", "BytedanceWebview/"),
    ("TikTok", "TikTok", "TikTok "),
    ("Snapchat", "Snapchat", "Snapchat/"),
    ("[Pinterest/", "Pinterest", "Pinterest/"),
    (" Line/", "Line", "Line/"),
    ("Twitter for iPhone", "X", ""),
    ("Twitter for iPad", "X", ""),
    ("TwitterAndroid", "X", ""),
    ("GSA/", "Google App", "GSA/"),
    ("Edg/", "Edge", "Edg/"),
    ("EdgA/", "Edge", "EdgA/"),
    ("EdgiOS/", "Edge", "EdgiOS/"),
    ("Edge/", "Edge", "Edge/"),
    ("OPR/", "Opera", "OPR/"),
    ("OPiOS/", "Opera", "OPiOS/"),
    ("OPT/", "Opera", "OPT/"),
    ("Opera/", "Opera", "Version/"),
    ("SamsungBrowser/", "Samsung Internet", "SamsungBrowser/"),
    ("YaBrowser/", "Yandex Browser", "YaBrowser/"),
    ("Vivaldi/", "Vivaldi", "Vivaldi/"),
    ("DuckDuckGo/", "DuckDuckGo", "DuckDuckGo/"),
    ("Ddg/", "DuckDuckGo", "Ddg/"),
    ("UCBrowser/", "UC Browser", "UCBrowser/"),
    ("MiuiBrowser/", "Mi Browser", "MiuiBrowser/"),
    ("HuaweiBrowser/", "Huawei Browser", "HuaweiBrowser/"),
    ("Whale/", "Whale", "Whale/"),
    ("Silk/", "Silk", "Silk/"),
    ("Firefox/", "Firefox", "Firefox/"),
    ("FxiOS/", "Firefox", "FxiOS/"),
    ("HeadlessChrome/", "Headless Chrome", "HeadlessChrome/"),
    ("CriOS/", "Chrome", "CriOS/"),
    ("Chromium/", "Chromium", "Chromium/"),
    ("Chrome/", "Chrome", "Chrome/"),
    ("MSIE ", "Internet Explorer", "MSIE "),
    ("Trident/", "Internet Explorer", "rv:"),
];

/// Reads browser, OS and device from a user agent. `Sec-CH-UA-Platform` and `Sec-CH-UA-Mobile`
/// client hints, when the browser sent them, override what the user agent string claims: Chrome
/// freezes the OS part of its user agent, and "request desktop site" on Android lies in it.
pub fn parse_user_agent(
    user_agent: &str,
    sec_ch_ua_platform: Option<&str>,
    sec_ch_ua_mobile: Option<&str>,
) -> UaInfo {
    let ua = user_agent.trim();
    let mut info = UaInfo {
        device: "other",
        ..UaInfo::default()
    };

    for (token, name, version_token) in BROWSERS {
        if ua.contains(token) {
            info.browser = Some((*name).to_string());
            info.version = version_after(ua, version_token);
            break;
        }
    }
    if info.browser.is_none() && ua.contains("AppleWebKit") {
        if ua.contains("Safari/") && ua.contains("Version/") {
            info.browser = Some("Safari".into());
            info.version = version_after(ua, "Version/");
        } else if ua.contains("; wv)") || (ua.contains("Android") && ua.contains("Version/")) {
            info.browser = Some("Android WebView".into());
        } else if ua.contains("iPhone") || ua.contains("iPad") || ua.contains("iPod") {
            info.browser = Some("iOS WebView".into());
        }
    }

    let (os, os_version) = os_from(ua);
    info.os = os.map(str::to_string);
    info.os_version = os_version;
    info.device = device_from(ua, info.os.as_deref());

    if let Some(platform) = sec_ch_ua_platform.map(|p| p.trim().trim_matches('"')) {
        let hinted = match platform {
            "Windows" => Some("Windows"),
            "macOS" => Some("macOS"),
            "Android" => Some("Android"),
            "iOS" => Some("iOS"),
            "Chrome OS" | "Chromium OS" | "ChromeOS" => Some("ChromeOS"),
            "Linux" => Some("Linux"),
            _ => None,
        };
        if let Some(hinted) = hinted {
            if info.os.as_deref() != Some(hinted) {
                info.os_version = None;
            }
            info.os = Some(hinted.into());
        }
    }
    match sec_ch_ua_mobile.map(str::trim) {
        Some("?1") => info.device = "mobile",
        Some("?0") => {
            info.device = match info.os.as_deref() {
                Some("Android") if info.device != "tv" => "tablet",
                Some("Windows" | "macOS" | "Linux" | "ChromeOS") => "desktop",
                _ => info.device,
            }
        }
        _ => {}
    }
    info
}

/// The major version following `token`, e.g. `131` from `Chrome/131.0.6778.86`.
fn version_after(ua: &str, token: &str) -> Option<String> {
    if token.is_empty() {
        return None;
    }
    let at = ua.find(token)?;
    let rest = ua.get(at + token.len()..)?;
    let major: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .take(6)
        .collect();
    (!major.is_empty()).then_some(major)
}

fn os_from(ua: &str) -> (Option<&'static str>, Option<String>) {
    if ua.contains("Windows Phone") {
        return (Some("Windows Phone"), None);
    }
    if ua.contains("iPad") {
        return (Some("iPadOS"), apple_version(ua));
    }
    if ua.contains("iPhone") || ua.contains("iPod") {
        return (Some("iOS"), apple_version(ua));
    }
    if ua.contains("AppleTV") || ua.contains("tvOS") {
        return (Some("tvOS"), None);
    }
    if ua.contains("Windows") {
        return (Some("Windows"), None);
    }
    if ua.contains("CrOS") {
        return (Some("ChromeOS"), None);
    }
    if ua.contains("Android") {
        return (Some("Android"), version_after(ua, "Android "));
    }
    if ua.contains("Macintosh") || ua.contains("Mac OS X") {
        // Every browser freezes the macOS version at 10.15.7, so it says nothing.
        return (Some("macOS"), None);
    }
    if ua.contains("Tizen") {
        return (Some("Tizen"), None);
    }
    if ua.contains("Web0S") || ua.contains("webOS") {
        return (Some("webOS"), None);
    }
    if ua.contains("PlayStation") {
        return (Some("PlayStation"), None);
    }
    if ua.contains("Xbox") {
        return (Some("Xbox"), None);
    }
    if ua.contains("Linux") || ua.contains("X11") {
        return (Some("Linux"), None);
    }
    (None, None)
}

/// `17.5` from `CPU iPhone OS 17_5 like Mac OS X`.
fn apple_version(ua: &str) -> Option<String> {
    let at = ua.find(" OS ")?;
    let rest = ua.get(at + 4..)?;
    let version: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '_')
        .take(10)
        .collect();
    let mut parts = version.split('_').filter(|p| !p.is_empty());
    let major = parts.next()?;
    Some(match parts.next() {
        Some(minor) => format!("{major}.{minor}"),
        None => major.to_string(),
    })
}

fn device_from(ua: &str, os: Option<&str>) -> &'static str {
    const TV: &[&str] = &[
        "SmartTV",
        "SMART-TV",
        "Smart TV",
        "SmartTv",
        "Web0S",
        "webOS.TV",
        "AppleTV",
        "tvOS",
        "CrKey",
        "BRAVIA",
        "Roku",
        "GoogleTV",
        "Android TV",
        "AndroidTV",
        "HbbTV",
        "AFTB",
        "AFTM",
        "AFTS",
        "AFTT",
        "AFTK",
        "AFTA",
        "AFTR",
        "PlayStation",
        "Xbox",
    ];
    if TV.iter().any(|t| ua.contains(t)) || (ua.contains("Tizen") && ua.contains("TV")) {
        return "tv";
    }
    match os {
        Some("iPadOS") => "tablet",
        Some("iOS") => "mobile",
        Some("Windows Phone") => "mobile",
        Some("Android") => {
            if ua.contains("Mobile") {
                "mobile"
            } else {
                "tablet"
            }
        }
        Some("Windows" | "macOS" | "Linux" | "ChromeOS") => {
            if ua.contains("Kindle") || ua.contains("Silk/") {
                "tablet"
            } else if ua.contains("Mobile") && ua.contains("Firefox") {
                // Firefox OS and similar phone builds without an OS name.
                "mobile"
            } else {
                "desktop"
            }
        }
        _ => {
            if ua.contains("Mobi") {
                "mobile"
            } else {
                "other"
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(ua: &str) -> (Option<String>, Option<String>, Option<String>, &'static str) {
        let i = parse_user_agent(ua, None, None);
        (i.browser, i.version, i.os, i.device)
    }

    fn check(
        ua: &str,
        browser: Option<&str>,
        version: Option<&str>,
        os: Option<&str>,
        device: &str,
    ) {
        let (b, v, o, d) = p(ua);
        assert_eq!(b.as_deref(), browser, "browser for {ua}");
        assert_eq!(v.as_deref(), version, "version for {ua}");
        assert_eq!(o.as_deref(), os, "os for {ua}");
        assert_eq!(d, device, "device for {ua}");
    }

    #[test]
    fn common_browsers() {
        check(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            Some("Chrome"),
            Some("131"),
            Some("macOS"),
            "desktop",
        );
        check(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.2903.86",
            Some("Edge"),
            Some("131"),
            Some("Windows"),
            "desktop",
        );
        check(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
            Some("Firefox"),
            Some("133"),
            Some("Windows"),
            "desktop",
        );
        check(
            "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
            Some("Firefox"),
            Some("128"),
            Some("Linux"),
            "desktop",
        );
        check(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
            Some("Safari"),
            Some("18"),
            Some("macOS"),
            "desktop",
        );
        check(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
            Some("Safari"),
            Some("18"),
            Some("iOS"),
            "mobile",
        );
        check(
            "Mozilla/5.0 (iPad; CPU OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1",
            Some("Safari"),
            Some("17"),
            Some("iPadOS"),
            "tablet",
        );
        check(
            "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
            Some("Chrome"),
            Some("131"),
            Some("Android"),
            "mobile",
        );
        check(
            "Mozilla/5.0 (Linux; Android 14; SM-X710) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            Some("Chrome"),
            Some("131"),
            Some("Android"),
            "tablet",
        );
        check(
            "Mozilla/5.0 (Linux; Android 14; SAMSUNG SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/26.0 Chrome/122.0.0.0 Mobile Safari/537.36",
            Some("Samsung Internet"),
            Some("26"),
            Some("Android"),
            "mobile",
        );
        check(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 OPR/115.0.0.0",
            Some("Opera"),
            Some("115"),
            Some("Windows"),
            "desktop",
        );
        check(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0.6778.73 Mobile/15E148 Safari/604.1",
            Some("Chrome"),
            Some("131"),
            Some("iOS"),
            "mobile",
        );
        check(
            "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            Some("Chrome"),
            Some("131"),
            Some("ChromeOS"),
            "desktop",
        );
    }

    #[test]
    fn in_app_browsers() {
        check(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 Instagram 339.0.3.12.91 (iPhone14,5; iOS 17_5; en_US; en; scale=3.00; 1170x2532; 618120587)",
            Some("Instagram"),
            Some("339"),
            Some("iOS"),
            "mobile",
        );
        check(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 [FBAN/FBIOS;FBAV/470.0.0.38.109;FBBV/628456789;FBDV/iPhone14,5;FBMD/iPhone;FBSN/iOS;FBSV/17.5;FBSS/3;FBID/phone;FBLC/en_US;FBOP/5]",
            Some("Facebook"),
            Some("470"),
            Some("iOS"),
            "mobile",
        );
        check(
            "Mozilla/5.0 (Linux; Android 13; Pixel 7 Build/TQ3A.230805.001; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/131.0.6778.81 Mobile Safari/537.36 [FB_IAB/FB4A;FBAV/490.0.0.38.109;]",
            Some("Facebook"),
            Some("490"),
            Some("Android"),
            "mobile",
        );
        check(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 [LinkedInApp]/9.30.1",
            Some("LinkedIn"),
            None,
            Some("iOS"),
            "mobile",
        );
        check(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 musical_ly_36.5.0 JsSdk/2.0 NetType/WIFI Channel/App Store ByteLocale/en Region/US",
            Some("TikTok"),
            Some("36"),
            Some("iOS"),
            "mobile",
        );
        check(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 Snapchat/13.17.0.39 (like Safari/8618.2.12.10.6, panda)",
            Some("Snapchat"),
            Some("13"),
            Some("iOS"),
            "mobile",
        );
        check(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 [Pinterest/iOS]",
            Some("Pinterest"),
            None,
            Some("iOS"),
            "mobile",
        );
        check(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 Safari Line/14.10.0",
            Some("Line"),
            Some("14"),
            Some("iOS"),
            "mobile",
        );
        check(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 Twitter for iPhone/10.70",
            Some("X"),
            None,
            Some("iOS"),
            "mobile",
        );
        check(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",
            Some("iOS WebView"),
            None,
            Some("iOS"),
            "mobile",
        );
    }

    #[test]
    fn tvs_and_others() {
        check(
            "Mozilla/5.0 (SMART-TV; Linux; Tizen 7.0) AppleWebKit/537.36 (KHTML, like Gecko) 76.0.3809.146/7.0 TV Safari/537.36",
            None,
            None,
            Some("Tizen"),
            "tv",
        );
        check(
            "Mozilla/5.0 (Linux; Android 9; AFTSSS) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36",
            Some("Chrome"),
            Some("120"),
            Some("Android"),
            "tv",
        );
        check("curl/8.7.1", None, None, None, "other");
        check("", None, None, None, "other");
    }

    #[test]
    fn client_hints_refine() {
        let ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
        let i = parse_user_agent(ua, Some("\"Android\""), Some("?1"));
        assert_eq!(i.os.as_deref(), Some("Android"));
        assert_eq!(i.device, "mobile");
        let i = parse_user_agent(ua, Some("\"Android\""), Some("?0"));
        assert_eq!(i.device, "tablet");
        let i = parse_user_agent(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            Some("\"Windows\""),
            Some("?0"),
        );
        assert_eq!((i.os.as_deref(), i.device), (Some("Windows"), "desktop"));
        let i = parse_user_agent(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1.1 Mobile/15E148 Safari/604.1",
            None,
            None,
        );
        assert_eq!(i.os_version.as_deref(), Some("18.1"));
    }
}
