//! Inline SVG charts. Bars stretch with `preserveAspectRatio="none"`; every piece of text sits
//! in HTML beside the SVG so it stays legible at any width. Colours come from CSS classes so
//! both colour schemes apply.

use std::fmt::Write as _;

use crate::fmt::{compact, esc, int};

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

/// A small trend line with a soft area beneath.
pub fn sparkline(values: &[i64], class: &str) -> String {
    let n = values.len();
    if n < 2 {
        return String::new();
    }
    let max = values.iter().copied().max().unwrap_or(0).max(1) as f64;
    let step = 100.0 / (n - 1) as f64;
    let mut pts = String::new();
    for (i, v) in values.iter().enumerate() {
        let y = 30.0 - (*v as f64 / max) * 27.0;
        let _ = write!(pts, "{:.2},{y:.2} ", i as f64 * step);
    }
    format!(
        "<svg class=\"spark\" viewBox=\"0 0 100 31\" preserveAspectRatio=\"none\" aria-hidden=\"true\">\
         <polygon class=\"a-{class}\" points=\"0,31 {pts}100,31\"/>\
         <polyline class=\"s-{class}\" points=\"{pts}\" fill=\"none\" vector-effect=\"non-scaling-stroke\"/></svg>"
    )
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
        assert!(sparkline(&[1], "people").is_empty());
        assert!(shares(&[("people", "p", 0)]).is_empty());
    }
}
