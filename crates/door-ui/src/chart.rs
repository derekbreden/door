//! Inline SVG charts. Bars and lines stretch with `preserveAspectRatio="none"`; every piece of
//! text sits in HTML beside the SVG so it stays legible at any width. Colours come from CSS
//! classes so both colour schemes apply. Inline `style` attributes are refused by the page's
//! Content-Security-Policy, so positions come from classes and the grid, never from `style`.

use std::fmt::Write as _;

use crate::fmt::{compact, esc, int, iso};

/// One stacked series: CSS colour class (`people`, `machine`, `ai-user` ...), its name, values.
pub struct Series<'a> {
    pub class: &'a str,
    pub name: &'a str,
    pub values: Vec<i64>,
}

/// A rounded axis maximum: 1, 2, 5 × 10ⁿ.
pub fn nice_max(v: i64) -> i64 {
    if v <= 0 {
        return 1;
    }
    let mut step = 1i64;
    loop {
        for m in [1, 2, 5] {
            let c = step.saturating_mul(m);
            if c >= v {
                return c;
            }
        }
        if step > i64::MAX / 100 {
            return v;
        }
        step *= 10;
    }
}

/// Stacked vertical bars over time. `x_labels` name each bucket in its tooltip; `axis` holds
/// the shorter labels spread under the chart. `aria` describes the chart for screen readers.
pub fn stacked(series: &[Series<'_>], x_labels: &[String], axis: &[String], aria: &str) -> String {
    let n = series.iter().map(|s| s.values.len()).max().unwrap_or(0);
    if n == 0 {
        return String::new();
    }
    let totals: Vec<i64> = (0..n)
        .map(|i| {
            series
                .iter()
                .map(|s| s.values.get(i).copied().unwrap_or(0))
                .sum()
        })
        .collect();
    let max = nice_max(totals.iter().copied().max().unwrap_or(0));
    let slot = 10.0;
    let width = n as f64 * slot;
    let mut svg = String::new();
    let _ = write!(
        svg,
        "<svg viewBox=\"0 0 {width} 100\" preserveAspectRatio=\"none\" role=\"img\" aria-label=\"{}\">",
        esc(aria)
    );
    for y in [0.0, 50.0] {
        let _ = write!(
            svg,
            "<line class=\"grid\" x1=\"0\" x2=\"{width}\" y1=\"{y}\" y2=\"{y}\" vector-effect=\"non-scaling-stroke\"/>"
        );
    }
    let _ = write!(
        svg,
        "<line class=\"axis\" x1=\"0\" x2=\"{width}\" y1=\"100\" y2=\"100\" vector-effect=\"non-scaling-stroke\"/>"
    );
    for i in 0..n {
        let x = i as f64 * slot + slot * 0.12;
        let w = slot * 0.76;
        let mut y = 100.0;
        let mut tip = x_labels.get(i).cloned().unwrap_or_default();
        let _ = write!(svg, "<g>");
        for s in series {
            let v = s.values.get(i).copied().unwrap_or(0);
            let _ = write!(tip, " · {} {}", int(v), s.name);
            if v <= 0 {
                continue;
            }
            let h = (v as f64 / max as f64 * 100.0).max(0.8);
            y -= h;
            let _ = write!(
                svg,
                "<rect class=\"f-{}\" x=\"{x:.2}\" y=\"{y:.2}\" width=\"{w:.2}\" height=\"{h:.2}\"/>",
                s.class
            );
        }
        // A full-height transparent target so the tooltip shows anywhere in the column.
        let _ = write!(
            svg,
            "<rect class=\"hit\" x=\"{:.2}\" y=\"0\" width=\"{slot}\" height=\"100\"><title>{}</title></rect></g>",
            i as f64 * slot,
            esc(&tip)
        );
    }
    svg.push_str("</svg>");
    let mut html = String::from("<div class=\"chart\">");
    let _ = write!(
        html,
        "<span class=\"y y0\">{}</span><span class=\"y y1\">{}</span>{svg}",
        compact(max),
        compact(max / 2)
    );
    html.push_str(&x_axis(axis, 5));
    html.push_str("</div>");
    html
}

/// A row of evenly spread labels under a chart.
fn x_axis(labels: &[String], want: usize) -> String {
    let n = labels.len();
    let mut out = String::from("<div class=\"xl\">");
    if n > 0 {
        let k = want.min(n).max(1);
        let mut last = usize::MAX;
        for j in 0..k {
            let i = if k == 1 { 0 } else { j * (n - 1) / (k - 1) };
            if i == last {
                continue;
            }
            last = i;
            let _ = write!(
                out,
                "<span>{}</span>",
                esc(labels.get(i).map(String::as_str).unwrap_or(""))
            );
        }
    }
    out.push_str("</div>");
    out
}

/// One line of a [`lines`] chart: CSS class suffix (`all`, `people`, `ai`, `other`, `probe`),
/// its name, and one value per bucket.
pub struct Line<'a> {
    pub class: &'a str,
    pub name: &'a str,
    pub values: &'a [i64],
}

/// The buckets a [`lines`] chart covers.
#[derive(Clone, Copy)]
pub struct Buckets {
    /// Unix seconds at the start of the first bucket.
    pub start: i64,
    /// Seconds per bucket.
    pub seconds: i64,
}

/// A tick value: in full under 10,000, short above.
fn tick(v: i64) -> String {
    if v < 10_000 { int(v) } else { compact(v) }
}

/// Lines over time on one scale from zero, one point per bucket at the bucket's middle. Lines
/// are drawn in the order given, so the first sits underneath. `small` makes the short
/// version used for each domain (two y labels, three times). The page script adds the
/// crosshair and the readout for pointer, touch and keyboard from the `data-` attributes.
pub fn lines(lines: &[Line<'_>], buckets: Buckets, small: bool, aria: &str) -> String {
    let n = lines.iter().map(|l| l.values.len()).max().unwrap_or(0);
    if n == 0 {
        return String::new();
    }
    let top = lines
        .iter()
        .flat_map(|l| l.values.iter().copied())
        .max()
        .unwrap_or(0);
    let max = nice_max(top);
    let mut h = format!(
        "<figure class=\"lc{}\" data-s=\"{}\" data-b=\"{}\" data-m=\"{max}\">",
        if small { " sm" } else { "" },
        buckets.start,
        buckets.seconds
    );
    let _ = write!(
        h,
        "<div class=\"plot\" tabindex=\"0\" role=\"img\" aria-label=\"{}\">\
         <svg viewBox=\"0 0 1000 100\" preserveAspectRatio=\"none\" aria-hidden=\"true\">",
        esc(aria)
    );
    let mid = !small && max >= 2 && max % 2 == 0;
    let mut grid = vec![0.0];
    if mid {
        grid.push(50.0);
    }
    for y in grid {
        let _ = write!(
            h,
            "<line class=\"lg\" x1=\"0\" x2=\"1000\" y1=\"{y}\" y2=\"{y}\"/>"
        );
    }
    h.push_str("<line class=\"la\" x1=\"0\" x2=\"1000\" y1=\"100\" y2=\"100\"/>");
    let step = 1000.0 / n as f64;
    for l in lines {
        let mut d = String::new();
        let mut csv = String::new();
        for i in 0..n {
            let v = l.values.get(i).copied().unwrap_or(0).max(0);
            let x = (i as f64 + 0.5) * step;
            let y = 100.0 - v as f64 / max as f64 * 100.0;
            let _ = write!(d, "{}{x:.1},{y:.2}", if i == 0 { "M" } else { "L" });
            if i > 0 {
                csv.push(',');
            }
            let _ = write!(csv, "{v}");
        }
        let _ = write!(
            h,
            "<path class=\"ln ln-{}\" d=\"{d}\" data-k=\"{}\" data-n=\"{}\" data-v=\"{csv}\"/>",
            l.class,
            l.class,
            esc(l.name)
        );
    }
    h.push_str("</svg>");
    let _ = write!(h, "<span class=\"yv yt\">{}</span>", tick(max));
    if mid {
        let _ = write!(h, "<span class=\"yv ym\">{}</span>", tick(max / 2));
    }
    h.push_str("<span class=\"yv yb\">0</span></div>");
    h.push_str(&time_axis(n, buckets, if small { 3 } else { 5 }));
    h.push_str("</figure>");
    h
}

/// The times under a [`lines`] chart: one grid cell per bucket, `want` of them labelled,
/// written in UTC and rewritten by the page script into the viewer's time zone.
fn time_axis(n: usize, b: Buckets, want: usize) -> String {
    let hourly = b.seconds < 6 * 3_600;
    let k = want.min(n).max(2);
    let marks: Vec<usize> = (0..k).map(|j| j * (n - 1) / (k - 1)).collect();
    let mut h = String::from("<div class=\"xa\" aria-hidden=\"true\">");
    for i in 0..n {
        if let Some(j) = marks.iter().position(|&m| m == i) {
            let ts = (b.start + b.seconds * i as i64).saturating_mul(1_000_000);
            let text = if hourly {
                crate::fmt::hour_minute(ts)
            } else {
                crate::fmt::day_month(ts)
            };
            // Every other inner label gives way on a phone.
            let _ = write!(
                h,
                "<span{}><time datetime=\"{}\" data-t=\"{}\">{text}</time></span>",
                if k > 3 && j % 2 == 1 && j + 1 < k {
                    " class=\"m\""
                } else {
                    ""
                },
                iso(ts),
                if hourly { "h" } else { "d" }
            );
        } else {
            h.push_str("<span></span>");
        }
    }
    h.push_str("</div>");
    h
}

/// A short stroke drawn the way a [`lines`] line is, for legends.
pub fn line_key(class: &str) -> String {
    format!(
        "<svg class=\"key\" viewBox=\"0 0 24 10\" aria-hidden=\"true\"><line class=\"ln ln-{class}\" x1=\"2\" x2=\"22\" y1=\"5\" y2=\"5\"/></svg>"
    )
}

/// A legend for [`lines`]: each line's key, name and total. Items are (class, name, total).
pub fn line_legend(items: &[(&str, &str, i64)]) -> String {
    let mut h = String::from("<ul class=\"legend ll\">");
    for (class, name, total) in items {
        let _ = write!(
            h,
            "<li>{}{} <b>{}</b></li>",
            line_key(class),
            esc(name),
            int(*total)
        );
    }
    h.push_str("</ul>");
    h
}

/// A thin horizontal bar showing `value` against `max`.
pub fn bar(value: i64, max: i64, class: &str) -> String {
    let w = if max > 0 {
        (value.max(0) as f64 / max as f64 * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };
    let w = if value > 0 { w.max(0.8) } else { w };
    format!(
        "<svg class=\"bar\" viewBox=\"0 0 100 4\" preserveAspectRatio=\"none\" aria-hidden=\"true\">\
         <rect class=\"track\" width=\"100\" height=\"4\"/><rect class=\"f-{class}\" width=\"{w:.2}\" height=\"4\"/></svg>"
    )
}

/// One bar split into shares, with a legend. Parts are (colour class, name, value).
pub fn shares(parts: &[(&str, &str, i64)]) -> String {
    let total: i64 = parts.iter().map(|p| p.2.max(0)).sum();
    if total <= 0 {
        return String::new();
    }
    let mut svg = String::from(
        "<svg class=\"share\" viewBox=\"0 0 1000 10\" preserveAspectRatio=\"none\" aria-hidden=\"true\">",
    );
    let mut x = 0.0;
    for (class, name, v) in parts {
        if *v <= 0 {
            continue;
        }
        let w = *v as f64 / total as f64 * 1000.0;
        let _ = write!(
            svg,
            "<rect class=\"f-{class}\" x=\"{x:.2}\" y=\"0\" width=\"{:.2}\" height=\"10\"><title>{}</title></rect>",
            (w - 3.0).max(1.0),
            esc(name)
        );
        x += w;
    }
    svg.push_str("</svg><ul class=\"legend\">");
    for (class, name, v) in parts {
        if *v <= 0 {
            continue;
        }
        let _ = write!(
            svg,
            "<li><i class=\"sw b-{class}\"></i>{} <b>{}</b> <span class=\"muted\">{}</span></li>",
            esc(name),
            int(*v),
            crate::fmt::pct(*v as f64, total as f64)
        );
    }
    svg.push_str("</ul>");
    svg
}

/// Vertical bars with a label under each, for small distributions.
pub fn histogram(bins: &[(String, i64)], class: &str) -> String {
    let n = bins.len();
    if n == 0 {
        return String::new();
    }
    let max = bins.iter().map(|b| b.1).max().unwrap_or(0).max(1) as f64;
    let mut svg = format!(
        "<svg class=\"hist\" viewBox=\"0 0 {} 60\" preserveAspectRatio=\"none\" aria-hidden=\"true\">",
        n * 10
    );
    let mut counts = String::from("<div class=\"hl\">");
    let mut labels = String::from("<div class=\"hl lbl\">");
    for (i, (label, v)) in bins.iter().enumerate() {
        let h = (*v as f64 / max * 58.0).max(if *v > 0 { 1.5 } else { 0.0 });
        let _ = write!(
            svg,
            "<rect class=\"track\" x=\"{}\" y=\"0\" width=\"8.4\" height=\"60\"/><rect class=\"f-{class}\" x=\"{}\" y=\"{:.2}\" width=\"8.4\" height=\"{h:.2}\"/>",
            i * 10 + 1,
            i * 10 + 1,
            60.0 - h
        );
        let _ = write!(counts, "<span>{}</span>", int(*v));
        let _ = write!(labels, "<span>{}</span>", esc(label));
    }
    svg.push_str("</svg>");
    counts.push_str("</div>");
    labels.push_str("</div>");
    format!("<div class=\"histo\">{counts}{svg}{labels}</div>")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nice_maxima() {
        assert_eq!(nice_max(0), 1);
        assert_eq!(nice_max(1), 1);
        assert_eq!(nice_max(3), 5);
        assert_eq!(nice_max(7), 10);
        assert_eq!(nice_max(120), 200);
        assert_eq!(nice_max(i64::MAX), i64::MAX);
    }

    #[test]
    fn charts_escape_labels() {
        let html = stacked(
            &[Series {
                class: "people",
                name: "people",
                values: vec![1, 2],
            }],
            &["<a>".into(), "b".into()],
            &["<a>".into(), "b".into()],
            "x",
        );
        assert!(!html.contains("<a>"));
        assert!(html.contains("&lt;a&gt;"));
        assert!(shares(&[("people", "p", 0)]).is_empty());
    }

    fn points(html: &str, class: &str) -> Vec<(f64, f64)> {
        let at = html.find(&format!("ln-{class}\" d=\"M")).unwrap();
        let d = &html[at + class.len() + 9..];
        let d = &d[..d.find('"').unwrap()];
        d.split(['M', 'L'])
            .filter(|p| !p.is_empty())
            .map(|p| {
                let (x, y) = p.split_once(',').unwrap();
                (x.parse().unwrap(), y.parse().unwrap())
            })
            .collect()
    }

    const B: Buckets = Buckets {
        start: 1_800_000_000,
        seconds: 3_600,
    };

    #[test]
    fn line_charts_draw_ordinary_series() {
        let a = [0, 4, 10, 6];
        let b = [0, 1, 2, 3];
        let html = lines(
            &[
                Line {
                    class: "all",
                    name: "Everything",
                    values: &a,
                },
                Line {
                    class: "people",
                    name: "People",
                    values: &b,
                },
            ],
            B,
            false,
            "Activity",
        );
        let p = points(&html, "all");
        assert_eq!(p.len(), 4);
        assert_eq!(p[0], (125.0, 100.0));
        assert_eq!(p[2], (625.0, 0.0), "the peak reaches the top of a 10 scale");
        assert!(html.contains("data-m=\"10\""));
        assert!(html.contains("<span class=\"yv yt\">10</span>"));
        assert!(html.contains("<span class=\"yv ym\">5</span>"));
        assert!(html.contains("data-v=\"0,1,2,3\"") && html.contains("data-n=\"People\""));
        assert!(html.find("ln-all").unwrap() < html.find("ln-people").unwrap());
        assert!(html.contains("tabindex=\"0\"") && html.contains("aria-label=\"Activity\""));
        assert_eq!(html.matches("<time ").count(), 4);
        assert!(!html.contains("NaN") && !html.contains("inf"));
        assert!(!html.contains("style="), "the CSP refuses style attributes");
    }

    #[test]
    fn line_charts_survive_all_zero_series() {
        let z = [0; 30];
        let html = lines(
            &[Line {
                class: "all",
                name: "Everything",
                values: &z,
            }],
            Buckets {
                start: 0,
                seconds: 86_400,
            },
            true,
            "x",
        );
        assert!(points(&html, "all").iter().all(|p| p.1 == 100.0));
        assert!(html.contains("<span class=\"yv yt\">1</span>"));
        assert!(!html.contains("NaN") && !html.contains("inf"));
        assert_eq!(html.matches("<time ").count(), 3);
        assert_eq!(html.matches("<span").count(), 2 + 30);
        assert!(lines(&[], B, false, "x").is_empty());
    }

    #[test]
    fn line_charts_show_a_single_busy_bucket() {
        let mut v = [0; 30];
        v[29] = 7;
        let html = lines(
            &[Line {
                class: "probe",
                name: "Probes <&>",
                values: &v,
            }],
            Buckets {
                start: 0,
                seconds: 86_400,
            },
            false,
            "x",
        );
        let p = points(&html, "probe");
        assert_eq!(p.len(), 30);
        assert!(p[..29].iter().all(|p| p.1 == 100.0));
        assert!(
            (p[29].1 - 30.0).abs() < 0.01,
            "7 of a 10 scale: {:?}",
            p[29]
        );
        assert!(html.contains("data-n=\"Probes &lt;&amp;&gt;\""));
        assert!(html.contains("<span class=\"yv ym\">5</span>"));
    }
}
