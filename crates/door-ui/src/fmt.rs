//! Turning values into text a person reads: escaping, numbers, sizes, durations and times.

use std::fmt::Write as _;

/// Escapes text for HTML element content and quoted attribute values.
pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            // Control characters other than tab and newline make pages unreadable and can
            // confuse terminals when the page source is copied; show them as a symbol.
            c if c.is_control() && c != '\n' && c != '\t' => out.push('\u{fffd}'),
            c => out.push(c),
        }
    }
    out
}

/// Percent-encodes a value for use inside a URL query or path segment.
pub fn url(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => {
                let _ = write!(out, "%{b:02X}");
            }
        }
    }
    out
}

/// `1234567` becomes `1,234,567`.
pub fn int(n: i64) -> String {
    let digits = n.unsigned_abs().to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3 + 1);
    if n < 0 {
        out.push('-');
    }
    let first = digits.len() % 3;
    for (i, c) in digits.chars().enumerate() {
        if i != 0 && (i + 3 - first).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Short form for large counts in tight places: `950`, `12.3k`, `4.1M`.
pub fn compact(n: i64) -> String {
    let a = n.unsigned_abs() as f64;
    let sign = if n < 0 { "-" } else { "" };
    if a < 1_000.0 {
        format!("{n}")
    } else if a < 10_000.0 {
        format!("{sign}{:.1}k", a / 1_000.0)
    } else if a < 1_000_000.0 {
        format!("{sign}{:.0}k", a / 1_000.0)
    } else if a < 10_000_000.0 {
        format!("{sign}{:.1}M", a / 1_000_000.0)
    } else {
        format!("{sign}{:.0}M", a / 1_000_000.0)
    }
}

/// Bytes for a person: `812 B`, `14 KB`, `3.2 MB`.
pub fn bytes(n: i64) -> String {
    let a = n.max(0) as f64;
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = a;
    let mut unit = 0;
    while v >= 1000.0 && unit < UNITS.len() - 1 {
        v /= 1000.0;
        unit += 1;
    }
    let name = UNITS.get(unit).copied().unwrap_or("B");
    if unit == 0 || v >= 100.0 {
        format!("{v:.0} {name}")
    } else {
        format!("{v:.1} {name}")
    }
}

/// Microseconds as a short duration: `0.4 ms`, `120 ms`, `1.8 s`, `4 min`.
pub fn micros(us: i64) -> String {
    let us = us.max(0);
    if us < 1_000 {
        format!("{:.1} ms", us as f64 / 1_000.0)
    } else if us < 1_000_000 {
        format!("{} ms", us / 1_000)
    } else if us < 60_000_000 {
        format!("{:.1} s", us as f64 / 1_000_000.0)
    } else if us < 3_600_000_000 {
        format!("{} min", us / 60_000_000)
    } else {
        format!("{:.1} h", us as f64 / 3_600_000_000.0)
    }
}

/// A span of time in words: `40 s`, `3 min`, `2 h 5 min`, `3 days`.
pub fn span(us: i64) -> String {
    let s = us.max(0) / 1_000_000;
    if s < 60 {
        format!("{s} s")
    } else if s < 3_600 {
        format!("{} min", s / 60)
    } else if s < 86_400 {
        let m = (s % 3_600) / 60;
        if m == 0 {
            format!("{} h", s / 3_600)
        } else {
            format!("{} h {} min", s / 3_600, m)
        }
    } else {
        let d = s / 86_400;
        if d == 1 {
            "1 day".into()
        } else {
            format!("{d} days")
        }
    }
}

/// How long ago `ts` was, relative to `now` (both unix microseconds).
pub fn ago(now: i64, ts: i64) -> String {
    let d = now.saturating_sub(ts);
    if d < 0 {
        return "just now".into();
    }
    let s = d / 1_000_000;
    if s < 45 {
        "just now".into()
    } else if s < 3_600 {
        format!("{} min ago", (s + 30) / 60)
    } else if s < 86_400 {
        format!("{} h ago", s / 3_600)
    } else if s < 2 * 86_400 {
        "yesterday".into()
    } else if s < 60 * 86_400 {
        format!("{} days ago", s / 86_400)
    } else {
        date(ts)
    }
}

/// A share as a percentage with sensible precision: `0.4%`, `12%`.
pub fn pct(part: f64, whole: f64) -> String {
    if whole <= 0.0 {
        return "–".into();
    }
    let p = part / whole * 100.0;
    if p > 0.0 && p < 1.0 {
        format!("{p:.1}%")
    } else {
        format!("{p:.0}%")
    }
}

/// Days since 1970-01-01 to a civil (year, month, day), proleptic Gregorian.
pub fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Inverse of [`civil`].
#[cfg(test)]
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = m as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn month(m: u32) -> &'static str {
    MONTHS
        .get((m as usize).saturating_sub(1))
        .copied()
        .unwrap_or("?")
}

/// `11 Dec 2026` (UTC).
pub fn date(ts: i64) -> String {
    let (y, m, d) = civil(ts.div_euclid(86_400_000_000));
    format!("{d} {} {y}", month(m))
}

/// `11 Dec` (UTC).
pub fn day_month(ts: i64) -> String {
    let (_, m, d) = civil(ts.div_euclid(86_400_000_000));
    format!("{d} {}", month(m))
}

/// `14:05` (UTC).
pub fn hour_minute(ts: i64) -> String {
    let secs = ts.div_euclid(1_000_000).rem_euclid(86_400);
    format!("{:02}:{:02}", secs / 3_600, (secs % 3_600) / 60)
}

/// `2026-12-11T14:05:09Z`, for `datetime` attributes and the JSON API.
pub fn iso(ts: i64) -> String {
    let (y, m, d) = civil(ts.div_euclid(86_400_000_000));
    let secs = ts.div_euclid(1_000_000).rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3_600,
        (secs % 3_600) / 60,
        secs % 60
    )
}

/// A `<time>` element showing `11 Dec 14:05` in UTC; the page script rewrites it into the
/// viewer's own time zone and notes the offset once in the footer.
pub fn time_el(ts: i64) -> String {
    format!(
        "<time datetime=\"{}\" data-t=\"dm\">{} {}</time>",
        iso(ts),
        day_month(ts),
        hour_minute(ts)
    )
}

/// A `<time>` element showing how long ago, with the exact time in its tooltip.
pub fn ago_el(now: i64, ts: i64) -> String {
    format!(
        "<time datetime=\"{}\" title=\"{} UTC\">{}</time>",
        iso(ts),
        esc(&format!("{} {}", date(ts), hour_minute(ts))),
        ago(now, ts)
    )
}

/// The flag emoji for an ISO 3166-1 alpha-2 code, or an empty string.
pub fn flag(code: &str) -> String {
    let b = code.as_bytes();
    if b.len() != 2 || !b.iter().all(|c| c.is_ascii_alphabetic()) {
        return String::new();
    }
    code.to_ascii_uppercase()
        .chars()
        .filter_map(|c| char::from_u32(0x1F1E6 + (c as u32 - 'A' as u32)))
        .collect()
}

/// The English name of a country, falling back to its code.
pub fn country(code: &str) -> String {
    const NAMES: &[(&str, &str)] = &[
        ("US", "United States"),
        ("CA", "Canada"),
        ("MX", "Mexico"),
        ("BR", "Brazil"),
        ("AR", "Argentina"),
        ("CL", "Chile"),
        ("CO", "Colombia"),
        ("GB", "United Kingdom"),
        ("IE", "Ireland"),
        ("FR", "France"),
        ("DE", "Germany"),
        ("NL", "Netherlands"),
        ("BE", "Belgium"),
        ("CH", "Switzerland"),
        ("AT", "Austria"),
        ("ES", "Spain"),
        ("PT", "Portugal"),
        ("IT", "Italy"),
        ("SE", "Sweden"),
        ("NO", "Norway"),
        ("DK", "Denmark"),
        ("FI", "Finland"),
        ("PL", "Poland"),
        ("CZ", "Czechia"),
        ("UA", "Ukraine"),
        ("RU", "Russia"),
        ("RO", "Romania"),
        ("GR", "Greece"),
        ("TR", "Türkiye"),
        ("IL", "Israel"),
        ("AE", "United Arab Emirates"),
        ("SA", "Saudi Arabia"),
        ("EG", "Egypt"),
        ("NG", "Nigeria"),
        ("KE", "Kenya"),
        ("ZA", "South Africa"),
        ("IN", "India"),
        ("PK", "Pakistan"),
        ("BD", "Bangladesh"),
        ("CN", "China"),
        ("HK", "Hong Kong"),
        ("TW", "Taiwan"),
        ("JP", "Japan"),
        ("KR", "South Korea"),
        ("SG", "Singapore"),
        ("MY", "Malaysia"),
        ("TH", "Thailand"),
        ("VN", "Vietnam"),
        ("ID", "Indonesia"),
        ("PH", "Philippines"),
        ("AU", "Australia"),
        ("NZ", "New Zealand"),
    ];
    let upper = code.to_ascii_uppercase();
    NAMES
        .iter()
        .find(|(c, _)| *c == upper)
        .map(|(_, n)| (*n).to_string())
        .unwrap_or(upper)
}

/// Truncates to at most `max` characters, adding an ellipsis when shortened.
pub fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_markup_and_quotes() {
        assert_eq!(
            esc("<script>alert('x')</script>&\""),
            "&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;&amp;&quot;"
        );
        assert_eq!(esc("a\u{0}b\u{1b}c"), "a\u{fffd}b\u{fffd}c");
    }

    #[test]
    fn url_encoding_covers_everything_unsafe() {
        assert_eq!(url("a b/c?d=e&f\"<"), "a%20b%2Fc%3Fd%3De%26f%22%3C");
        assert_eq!(url("ok-_.~9"), "ok-_.~9");
    }

    #[test]
    fn thousands_separators() {
        assert_eq!(int(0), "0");
        assert_eq!(int(999), "999");
        assert_eq!(int(1_000), "1,000");
        assert_eq!(int(1_234_567), "1,234,567");
        assert_eq!(int(-12_345), "-12,345");
        assert_eq!(int(i64::MIN), "-9,223,372,036,854,775,808");
    }

    #[test]
    fn compact_counts() {
        assert_eq!(compact(950), "950");
        assert_eq!(compact(1_260), "1.3k");
        assert_eq!(compact(12_300), "12k");
        assert_eq!(compact(4_100_000), "4.1M");
    }

    #[test]
    fn sizes_and_durations() {
        assert_eq!(bytes(812), "812 B");
        assert_eq!(bytes(14_200), "14.2 KB");
        assert_eq!(bytes(3_200_000), "3.2 MB");
        assert_eq!(bytes(-5), "0 B");
        assert_eq!(micros(400), "0.4 ms");
        assert_eq!(micros(120_000), "120 ms");
        assert_eq!(micros(1_800_000), "1.8 s");
        assert_eq!(span(40_000_000), "40 s");
        assert_eq!(span(7_500_000_000), "2 h 5 min");
        assert_eq!(span(3 * 86_400_000_000), "3 days");
    }

    #[test]
    fn relative_times() {
        let now = 1_800_000_000_000_000;
        assert_eq!(ago(now, now), "just now");
        assert_eq!(ago(now, now + 5_000_000), "just now");
        assert_eq!(ago(now, now - 180_000_000), "3 min ago");
        assert_eq!(ago(now, now - 5 * 3_600_000_000), "5 h ago");
        assert_eq!(ago(now, now - 30 * 3_600_000_000), "yesterday");
        assert_eq!(ago(now, now - 4 * 86_400_000_000), "4 days ago");
    }

    #[test]
    fn calendar_round_trip() {
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(civil(days_from_civil(2026, 12, 11)), (2026, 12, 11));
        assert_eq!(civil(days_from_civil(2024, 2, 29)), (2024, 2, 29));
        assert_eq!(iso(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            date(days_from_civil(2026, 12, 11) * 86_400_000_000),
            "11 Dec 2026"
        );
    }

    #[test]
    fn percentages_and_flags() {
        assert_eq!(pct(1.0, 4.0), "25%");
        assert_eq!(pct(1.0, 300.0), "0.3%");
        assert_eq!(pct(1.0, 0.0), "–");
        assert_eq!(flag("us"), "🇺🇸");
        assert_eq!(flag("U1"), "");
        assert_eq!(country("gb"), "United Kingdom");
        assert_eq!(country("ZZ"), "ZZ");
        assert_eq!(clip("abcdef", 4), "abc…");
    }
}
