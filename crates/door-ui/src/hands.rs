//! `/hands`: who is a person, and the recordings that say so. Also the drawing of one page
//! view's recording, shown on a visit's page.
//!
//! A page view's recording is what its recorder posted ([`door_record::hand`]): where the
//! pointer and fingers went, when the wheel turned, how the page scrolled. The analysis has
//! already measured and judged each one (`hands` rows); this module shows the judgement and
//! draws the recording itself from the pieces, so the judgement can be checked by eye.

use std::fmt::Write as _;

use door_record::hand::{Event, Piece, What, parse};
use rusqlite::{Connection, Row, params};

use crate::db::{self, DbError, Range, rows, s, z};
use crate::fmt::{self, esc, int, url};
use crate::html::{self, Item, card, empty};

/// Points a full drawing keeps, and a small one.
const DETAIL: usize = 1_500;
const THUMB: usize = 220;
/// A pointer sample this long after the one before starts a new stroke (tenths of a ms).
const STROKE_GAP: i64 = 4_000;
/// The longest pause a replay keeps between two samples (ms).
const REPLAY_PAUSE: i64 = 500;

/// One `hands` row.
pub struct View {
    visitor: String,
    view: String,
    site: Option<String>,
    path: Option<String>,
    visit_id: Option<String>,
    first_ts: i64,
    verdict: String,
    note: Option<String>,
    pieces: i64,
    dropped: i64,
    width: i64,
    height: i64,
    open_ms: i64,
    visible_ms: i64,
    scrolls: i64,
    depth: i64,
    untrusted: i64,
}

const VIEW_COLS: &str = "visitor, view, site, path, visit_id, first_ts, verdict, note, pieces, dropped, width, height, \
    open_ms, visible_ms, scrolls, depth, untrusted";

fn view_of(r: &Row<'_>) -> rusqlite::Result<View> {
    Ok(View {
        visitor: s(r, 0).unwrap_or_default(),
        view: s(r, 1).unwrap_or_default(),
        site: s(r, 2),
        path: s(r, 3),
        visit_id: s(r, 4),
        first_ts: z(r, 5),
        verdict: s(r, 6).unwrap_or_default(),
        note: s(r, 7),
        pieces: z(r, 8),
        dropped: z(r, 9),
        width: z(r, 10),
        height: z(r, 11),
        open_ms: z(r, 12),
        visible_ms: z(r, 13),
        scrolls: z(r, 14),
        depth: z(r, 15),
        untrusted: z(r, 16),
    })
}

/// Plain words for a recording's verdict.
pub fn verdict_label(verdict: &str) -> &'static str {
    match verdict {
        "hand" => "A hand was seen",
        "automated" => "The browser said software was driving it",
        "scripted" => "A script made the pointer events",
        "scrolled" => "The page scrolled with no hand",
        "still" => "Nothing moved",
        "junk" => "Not a recording",
        _ => "Unknown",
    }
}

/// The same in a word or two, for a small drawing's caption.
fn verdict_short(verdict: &str) -> &'static str {
    match verdict {
        "hand" => "A hand",
        "automated" => "Automated",
        "scripted" => "Made by a script",
        "scrolled" => "Scrolled, no hand",
        "still" => "Nothing moved",
        "junk" => "Not a recording",
        _ => "Unknown",
    }
}

fn verdict_color(verdict: &str) -> &'static str {
    match verdict {
        "hand" => "people",
        "automated" | "scripted" | "junk" => "bad",
        _ => "machine",
    }
}

/// The pieces of one page view, in order, each number once.
fn pieces(conn: &Connection, visitor: &str, view: &str) -> Result<Vec<Piece>, DbError> {
    let bodies = rows(
        conn,
        "SELECT json_extract(raw, '$.hand') FROM hand_pieces WHERE visitor = ?1 AND view = ?2 ORDER BY seq, id LIMIT 200",
        params![visitor, view],
        |r| Ok(s(r, 0)),
    )?;
    let mut out: Vec<Piece> = bodies
        .into_iter()
        .flatten()
        .filter_map(|body| parse(&body).ok())
        .collect();
    out.dedup_by_key(|p| p.number);
    Ok(out)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Pointer,
    Touch,
    /// Made by a script, not a device.
    Script,
}

/// A run of samples with no long pause: (time in tenths of a ms, x and y in tenths of a pixel).
struct Stroke {
    kind: Kind,
    points: Vec<(i64, i64, i64)>,
}

/// What a recording holds, laid out for drawing.
#[derive(Default)]
struct Laid {
    strokes: Vec<Stroke>,
    /// Where a button went down or a finger landed.
    presses: Vec<(i64, i64)>,
    /// When the page scrolled, and to where (tenths of a pixel).
    scroll: Vec<(i64, i64)>,
    wheels: Vec<i64>,
    keys: Vec<i64>,
    /// Spans the page was hidden.
    hidden: Vec<(i64, i64)>,
    end: i64,
}

fn lay_out(pieces: &[Piece]) -> Laid {
    let mut events: Vec<Event> = pieces
        .iter()
        .flat_map(|p| p.events.iter().copied())
        .collect();
    events.sort_by_key(|e| e.at);
    let mut laid = Laid {
        end: pieces
            .iter()
            .map(|p| p.sent_ms.saturating_mul(10))
            .max()
            .unwrap_or(0)
            .max(events.last().map_or(0, |e| e.at)),
        ..Laid::default()
    };
    let mut hidden_since: Option<i64> = None;
    let extend =
        |strokes: &mut Vec<Stroke>, kind: Kind, fresh: bool, point: (i64, i64, i64)| match strokes
            .last_mut()
        {
            Some(stroke)
                if !fresh
                    && stroke.kind == kind
                    && stroke
                        .points
                        .last()
                        .is_some_and(|last| point.0 - last.0 <= STROKE_GAP) =>
            {
                stroke.points.push(point)
            }
            _ => strokes.push(Stroke {
                kind,
                points: vec![point],
            }),
        };
    for event in &events {
        let kind = |device: Kind| if event.trusted { device } else { Kind::Script };
        match event.what {
            What::Move { x, y, .. } => extend(
                &mut laid.strokes,
                kind(Kind::Pointer),
                false,
                (event.at, x, y),
            ),
            What::TouchStart { x, y, .. } => {
                laid.presses.push((x, y));
                extend(&mut laid.strokes, kind(Kind::Touch), true, (event.at, x, y));
            }
            What::TouchMove { x, y } => extend(
                &mut laid.strokes,
                kind(Kind::Touch),
                false,
                (event.at, x, y),
            ),
            What::Down { x, y, .. } => laid.presses.push((x, y)),
            What::Wheel { .. } => laid.wheels.push(event.at),
            What::Key { .. } => laid.keys.push(event.at),
            What::Scroll { y, .. } => laid.scroll.push((event.at, y)),
            What::Hidden => hidden_since = hidden_since.or(Some(event.at)),
            What::Shown => {
                if let Some(since) = hidden_since.take() {
                    laid.hidden.push((since, event.at));
                }
            }
            _ => {}
        }
    }
    if let Some(since) = hidden_since {
        laid.hidden.push((since, laid.end.max(since)));
    }
    laid
}

/// A tenths value as a decimal number: 1234 is `123.4`.
fn tenths(v: i64) -> String {
    let sign = if v < 0 { "-" } else { "" };
    let v = v.unsigned_abs();
    if v.is_multiple_of(10) {
        format!("{sign}{}", v / 10)
    } else {
        format!("{sign}{}.{}", v / 10, v % 10)
    }
}

/// Keeps every `step`th point of a stroke, and always its first and last.
fn thinned(points: &[(i64, i64, i64)], step: usize) -> impl Iterator<Item = &(i64, i64, i64)> {
    let last = points.len().saturating_sub(1);
    points
        .iter()
        .enumerate()
        .filter(move |(i, _)| i % step.max(1) == 0 || *i == last)
        .map(|(_, p)| p)
}

/// The window with the strokes drawn in it. `None` when nothing moved in the recording.
fn window_svg(v: &View, laid: &Laid, limit: usize, label: &str) -> Option<String> {
    let total: usize = laid.strokes.iter().map(|s| s.points.len()).sum();
    if total == 0 && laid.presses.is_empty() {
        return None;
    }
    let step = total.div_ceil(limit.max(1)).max(1);
    let reach = |pick: fn(&(i64, i64, i64)) -> i64| {
        laid.strokes
            .iter()
            .flat_map(|s| s.points.iter().map(pick))
            .max()
            .unwrap_or(0)
    };
    // The window as the recorder reported it; without that, the area the samples cover.
    let width = if v.width > 0 {
        v.width.saturating_mul(10)
    } else {
        reach(|p| p.1).saturating_add(200)
    }
    .clamp(1_000, 10_000_000);
    let height = if v.height > 0 {
        v.height.saturating_mul(10)
    } else {
        reach(|p| p.2).saturating_add(200)
    }
    .clamp(1_000, 10_000_000);
    let mut h = format!(
        "<svg class=\"hd-win\" viewBox=\"0 0 {w} {hh}\" role=\"img\" aria-label=\"{}\">\
         <rect class=\"hd-frame\" x=\"0\" y=\"0\" width=\"{w}\" height=\"{hh}\"/>",
        esc(label),
        w = tenths(width),
        hh = tenths(height),
    );
    for stroke in &laid.strokes {
        let class = match stroke.kind {
            Kind::Pointer => "hd-path",
            Kind::Touch => "hd-path hd-touch",
            Kind::Script => "hd-path hd-fake",
        };
        let _ = write!(h, "<polyline class=\"{class}\" points=\"");
        for (i, (_, x, y)) in thinned(&stroke.points, step).enumerate() {
            let _ = write!(
                h,
                "{}{},{}",
                if i == 0 { "" } else { " " },
                tenths(*x),
                tenths(*y)
            );
        }
        // A stroke of one sample is a point: give the line somewhere to go.
        if let [(_, x, y)] = stroke.points.as_slice() {
            let _ = write!(h, " {},{}", tenths(x.saturating_add(5)), tenths(*y));
        }
        h.push_str("\"/>");
    }
    let radius = tenths((width.max(height) / 130).max(20));
    for (x, y) in laid.presses.iter().take(60) {
        let _ = write!(
            h,
            "<circle class=\"hd-press\" cx=\"{}\" cy=\"{}\" r=\"{radius}\"/>",
            tenths(*x),
            tenths(*y)
        );
    }
    let _ = write!(
        h,
        "<circle class=\"hd-dot\" cx=\"0\" cy=\"0\" r=\"{}\"/></svg>",
        tenths((width.max(height) / 90).max(30))
    );
    Some(h)
}

/// When things happened: the page's scroll position as a line, and rows of marks for the
/// pointer or finger moving, the wheel turning and scroll keys.
fn timeline_svg(laid: &Laid) -> Option<String> {
    let moving = laid.strokes.iter().any(|s| s.points.len() > 1);
    if laid.end <= 0
        || !(moving || !laid.scroll.is_empty() || !laid.wheels.is_empty() || !laid.keys.is_empty())
    {
        return None;
    }
    let x = |at: i64| (at.clamp(0, laid.end) as f64 / laid.end as f64 * 1000.0).round() as i64;
    let mut h = String::from(
        "<svg class=\"hd-time\" viewBox=\"0 0 1000 100\" preserveAspectRatio=\"none\" role=\"img\" \
         aria-label=\"When the page scrolled and when the pointer, wheel and keys were used\">",
    );
    for (from, to) in &laid.hidden {
        let _ = write!(
            h,
            "<rect class=\"hd-hidden\" x=\"{}\" y=\"0\" width=\"{}\" height=\"100\"/>",
            x(*from),
            (x(*to) - x(*from)).max(1)
        );
    }
    h.push_str("<line class=\"hd-rule\" x1=\"0\" x2=\"1000\" y1=\"62\" y2=\"62\"/>");
    if !laid.scroll.is_empty() {
        let deepest = laid.scroll.iter().map(|p| p.1).max().unwrap_or(0).max(1);
        let y =
            |pos: i64| 3 + (pos.clamp(0, deepest) as f64 / deepest as f64 * 52.0).round() as i64;
        let mut at_y = y(0);
        let _ = write!(h, "<polyline class=\"hd-scroll\" points=\"0,{at_y}");
        let step = laid.scroll.len().div_ceil(600).max(1);
        for (i, (at, pos)) in laid.scroll.iter().enumerate() {
            if i % step != 0 && i + 1 != laid.scroll.len() {
                continue;
            }
            let _ = write!(h, " {},{at_y} {},{}", x(*at), x(*at), y(*pos));
            at_y = y(*pos);
        }
        let _ = write!(h, " 1000,{at_y}\"/>");
    }
    for stroke in laid.strokes.iter().filter(|s| s.points.len() > 1) {
        let (Some(first), Some(last)) = (stroke.points.first(), stroke.points.last()) else {
            continue;
        };
        let class = match stroke.kind {
            Kind::Pointer => "hd-moving",
            Kind::Touch => "hd-moving hd-touch-fill",
            Kind::Script => "hd-moving hd-fake-fill",
        };
        let _ = write!(
            h,
            "<rect class=\"{class}\" x=\"{}\" y=\"68\" width=\"{}\" height=\"8\"/>",
            x(first.0),
            (x(last.0) - x(first.0)).max(2)
        );
    }
    for at in laid.wheels.iter().take(2_000) {
        let _ = write!(
            h,
            "<rect class=\"hd-wheel\" x=\"{}\" y=\"80\" width=\"2\" height=\"8\"/>",
            x(*at)
        );
    }
    for at in laid.keys.iter().take(2_000) {
        let _ = write!(
            h,
            "<rect class=\"hd-key\" x=\"{}\" y=\"92\" width=\"3\" height=\"8\"/>",
            x(*at)
        );
    }
    h.push_str("</svg>");
    Some(h)
}

/// The samples a replay follows: `ms,x,y;...` with long pauses cut short, in pixels.
fn replay(laid: &Laid, limit: usize) -> String {
    let mut all: Vec<&(i64, i64, i64)> =
        laid.strokes.iter().flat_map(|s| s.points.iter()).collect();
    all.sort_by_key(|p| p.0);
    let step = all.len().div_ceil(limit.max(1)).max(1);
    let mut out = String::new();
    let (mut clock, mut before) = (0i64, None::<i64>);
    for (i, (at, x, y)) in all.iter().enumerate() {
        let gap = before.map_or(0, |b| ((at - b) / 10).clamp(0, REPLAY_PAUSE));
        clock += gap;
        before = Some(*at);
        if i % step != 0 && i + 1 != all.len() {
            continue;
        }
        let _ = write!(
            out,
            "{}{clock},{},{}",
            if out.is_empty() { "" } else { ";" },
            x / 10,
            y / 10
        );
    }
    out
}

/// The text with its first letter in upper case.
fn capitalized(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

fn duration(ms: i64) -> String {
    if ms < 1_000 {
        "under a second".into()
    } else {
        fmt::span(ms * 1_000)
    }
}

/// One page view's recording in full: the judgement, the drawing, the timeline and the facts.
fn figure(v: &View, pieces: &[Piece]) -> String {
    let laid = lay_out(pieces);
    let mut h = String::new();
    let _ = write!(
        h,
        "<div class=\"hd\" data-play=\"{}\"><p class=\"hd-head\"><span class=\"tag\"><i class=\"b-{}\"></i>{}</span> \
         <span class=\"mono\">{}</span></p>",
        replay(&laid, DETAIL),
        verdict_color(&v.verdict),
        verdict_label(&v.verdict),
        esc(v.path.as_deref().unwrap_or("(page not named)")),
    );
    if let Some(note) = v.note.as_deref().filter(|n| !n.is_empty()) {
        let _ = write!(h, "<p>{}.</p>", esc(&capitalized(note)));
    }
    match window_svg(
        v,
        &laid,
        DETAIL,
        "Where the pointer and fingers went in the window",
    ) {
        Some(svg) => {
            h.push_str(&svg);
            if laid.strokes.iter().map(|s| s.points.len()).sum::<usize>() > 1 {
                h.push_str(
                    "<p><button class=\"hd-play\" type=\"button\">Play it back</button></p>",
                );
            }
        }
        None => h.push_str(&empty("No pointer or finger moved on this page.")),
    }
    if let Some(svg) = timeline_svg(&laid) {
        h.push_str(&svg);
        h.push_str(
            "<p class=\"small muted hd-keyrow\"><span><i class=\"hd-k hd-k-scroll\"></i>how far down the page was</span>\
             <span><i class=\"hd-k hd-k-move\"></i>pointer or finger moving</span>\
             <span><i class=\"hd-k hd-k-wheel\"></i>wheel</span>\
             <span><i class=\"hd-k hd-k-key\"></i>scroll keys</span>\
             <span><i class=\"hd-k hd-k-hidden\"></i>page hidden</span></p>",
        );
    }
    let mut facts = vec![format!(
        "Open {}, in front {}",
        duration(v.open_ms),
        duration(v.visible_ms)
    )];
    if v.width > 0 {
        facts.push(format!("window {} × {}", int(v.width), int(v.height)));
    }
    if v.scrolls > 0 || v.depth > 0 {
        facts.push(format!("reached {}% of the page", v.depth));
    }
    if v.untrusted > 0 {
        facts.push(format!("{} events made by a script", int(v.untrusted)));
    }
    if v.dropped > 0 {
        facts.push(format!(
            "{} later events left out by the recorder's limit",
            int(v.dropped)
        ));
    }
    facts.push(format!(
        "{} {}",
        int(v.pieces),
        if v.pieces == 1 { "piece" } else { "pieces" }
    ));
    let _ = write!(
        h,
        "<p class=\"small muted\">{}.</p></div>",
        facts.join(" · ")
    );
    h
}

/// The recordings of a visit's page views, for the visit's page. Empty when it has none.
pub fn for_visit(conn: &Connection, visit_id: &str) -> Result<String, DbError> {
    let views = rows(
        conn,
        &format!(
            "SELECT {VIEW_COLS} FROM hands WHERE visit_id = ?1 ORDER BY first_ts, view LIMIT 40"
        ),
        params![visit_id],
        view_of,
    )?;
    if views.is_empty() {
        return Ok(String::new());
    }
    let mut body = String::new();
    for v in &views {
        body.push_str(&figure(v, &pieces(conn, &v.visitor, &v.view)?));
    }
    Ok(card(
        "What its pages recorded",
        "Each page loads a small script that reports how the pointer moved and the page scrolled. \
         The server decides from that whether a hand was there.",
        &body,
    ))
}

/// A line saying since when pages have recorded hands, when that is later than `start`: before
/// then no visit could show one, so none counts as a person.
pub fn since_note(conn: &Connection, start: i64) -> Result<String, DbError> {
    let first = db::one(conn, "SELECT MIN(first_ts) FROM hands", [], |r| {
        Ok(db::n(r, 0))
    })?
    .flatten();
    Ok(match first {
        Some(first) if first > start => format!(
            "<p class=\"small muted\">Pages have recorded hands since {}. Nothing before that could show one, \
             so earlier visits by browsers count as browsers where no hand was seen.</p>",
            fmt::time_el(first)
        ),
        Some(_) => String::new(),
        None => "<p class=\"small muted\">No page has sent a recording yet, so nothing can count as a person.</p>"
            .to_string(),
    })
}

/// A share of `whole` as a whole percent.
fn share(part: i64, whole: i64) -> String {
    if whole <= 0 {
        String::new()
    } else {
        format!("{}%", (part * 100 + whole / 2) / whole)
    }
}

pub fn page(
    conn: &Connection,
    range: Range,
    site: Option<&str>,
    now: i64,
) -> Result<(String, String), DbError> {
    let w = range.window(now);
    let p = params![w.start, w.end, site];
    const SCOPE: &str = "started_ts >= ?1 AND started_ts < ?2 AND (?3 IS NULL OR site = ?3)";
    const WHO: &str = "COALESCE(visitor, id)";
    let ladder = db::one(
        conn,
        &format!(
            "SELECT COUNT(DISTINCT CASE WHEN agent_class IN ('human','browser','automated','pretender') THEN {WHO} END), \
             COUNT(DISTINCT CASE WHEN agent_class IN ('human','browser','automated') THEN {WHO} END), \
             COUNT(DISTINCT CASE WHEN agent_class IN ('human','browser','automated') AND views > 0 THEN {WHO} END), \
             COUNT(DISTINCT CASE WHEN agent_class = 'human' THEN {WHO} END), \
             COUNT(DISTINCT CASE WHEN agent_class = 'pretender' THEN {WHO} END), \
             COUNT(DISTINCT CASE WHEN agent_class = 'automated' THEN {WHO} END), \
             COUNT(DISTINCT CASE WHEN agent_class = 'browser' THEN {WHO} END) \
             FROM visits WHERE {SCOPE}"
        ),
        p,
        |r| Ok((z(r, 0), z(r, 1), z(r, 2), z(r, 3), z(r, 4), z(r, 5), z(r, 6))),
    )?
    .unwrap_or_default();
    let (said, connected, reported, hand, pretenders, automated, browsers) = ladder;

    let site_q = site
        .map(|s| format!("&amp;site={}", url(s)))
        .unwrap_or_default();
    let r = range.key();
    let mut h = html::head(
        "Who is a person",
        &format!(
            "Everything that said it was a browser {}, by how far it got. Counted per day, like people.",
            range.phrase()
        ),
        Some((
            &match site {
                Some(s) => format!("/hands?site={}", url(s)),
                None => "/hands".to_string(),
            },
            range,
        )),
    );

    let steps = [
        (
            "Said it was a browser",
            said,
            format!("/visits?range={r}{site_q}"),
        ),
        (
            "Connected like that browser",
            connected,
            format!("/visits?range={r}{site_q}"),
        ),
        (
            "Its page ran and reported",
            reported,
            format!("/visits?kind=browser&amp;range={r}{site_q}"),
        ),
        (
            "A hand was seen: a person",
            hand,
            format!("/visits?kind=people&amp;range={r}{site_q}"),
        ),
    ];
    let items: Vec<Item> = steps
        .iter()
        .map(|(label, count, href)| {
            Item::new(*label, *count)
                .href(href.clone())
                .extra(share(*count, said))
        })
        .collect();
    let mut ladder_html = html::bars(
        &items,
        "people",
        &format!("Nothing said it was a browser {}.", range.phrase()),
    );
    if said > 0 {
        let _ = write!(
            ladder_html,
            "<p class=\"small muted\">The other {} did not connect like the browser they named: \
             <a href=\"/visits?kind=pretender&amp;range={r}{site_q}\">pretenders</a>. \
             {} said software was driving them or sent a script's pointer events: \
             <a href=\"/visits?kind=automated&amp;range={r}{site_q}\">automated</a>.</p>",
            int(pretenders),
            int(automated),
        );
    }
    ladder_html.push_str(
        "<p class=\"small muted\">The bar for a hand: the pointer moved, a button or a scroll key was pressed, \
         a finger touched, or the wheel turned, in a browser that does not say software is driving it. A page \
         that only scrolled does not clear it. The recordings are kept, so the bar can be raised and every \
         past visit judged again.</p>",
    );
    ladder_html.push_str(&since_note(conn, w.start)?);
    h.push_str(&card(
        "How far each got",
        "Each step is harder to fake than the one before.",
        &ladder_html,
    ));

    // The latest recordings in which something moved.
    let recent = rows(
        conn,
        &format!(
            "SELECT {VIEW_COLS} FROM hands WHERE first_ts >= ?1 AND first_ts < ?2 AND (?3 IS NULL OR site = ?3) \
             AND moves + touch_moves + untrusted > 0 ORDER BY first_ts DESC LIMIT 12"
        ),
        p,
        view_of,
    )?;
    let mut grid = String::new();
    if recent.is_empty() {
        grid.push_str(&empty(&format!(
            "No page recorded a pointer or a finger {}.",
            range.phrase()
        )));
    } else {
        grid.push_str("<div class=\"hd-grid\">");
        for v in &recent {
            let laid = lay_out(&pieces(conn, &v.visitor, &v.view)?);
            let Some(svg) = window_svg(v, &laid, THUMB, "Where the pointer and fingers went")
            else {
                continue;
            };
            let caption = format!(
                "<span class=\"tag\" title=\"{}\"><i class=\"b-{}\"></i>{}</span><div class=\"small mono\">{}</div>\
                 <div class=\"small muted\">{} · {}</div>",
                verdict_label(&v.verdict),
                verdict_color(&v.verdict),
                verdict_short(&v.verdict),
                esc(&fmt::clip(v.path.as_deref().unwrap_or(""), 40)),
                esc(v.site.as_deref().unwrap_or("")),
                fmt::ago_el(now, v.first_ts),
            );
            match &v.visit_id {
                Some(id) => {
                    let _ = write!(
                        grid,
                        "<a class=\"hd-cell\" href=\"/visits/{}\">{svg}{caption}</a>",
                        url(id)
                    );
                }
                None => {
                    let _ = write!(grid, "<div class=\"hd-cell\">{svg}{caption}</div>");
                }
            }
        }
        grid.push_str("</div>");
    }
    h.push_str(&card(
        "Latest recordings",
        "Where the pointer or a finger went in the window. Open one to play it back.",
        &grid,
    ));

    // Browsers on whose pages no hand was seen: why, and where they came from.
    let reasons = rows(
        conn,
        &format!(
            "SELECT CASE WHEN views > 0 AND why LIKE 'page scrolled%' THEN 'The page scrolled with nothing pressed, turned or touched' \
             WHEN views > 0 THEN 'The page was open and nothing moved' \
             ELSE 'No recording came from its pages' END, COUNT(DISTINCT {WHO}) \
             FROM visits WHERE {SCOPE} AND agent_class = 'browser' GROUP BY 1 ORDER BY 2 DESC"
        ),
        p,
        |r| Ok((s(r, 0).unwrap_or_default(), z(r, 1))),
    )?;
    let wheres = rows(
        conn,
        &format!(
            "SELECT CASE WHEN via = 'proxy' THEN 'Through a proxy or relay' \
             WHEN network_kind = 'hosting' THEN 'Straight from a data centre' \
             WHEN network_kind IN ('residential', 'mobile') THEN 'Straight from a home or phone line' \
             ELSE 'Straight from another kind of network' END, COUNT(DISTINCT {WHO}) \
             FROM visits WHERE {SCOPE} AND agent_class = 'browser' GROUP BY 1 ORDER BY 2 DESC"
        ),
        p,
        |r| Ok((s(r, 0).unwrap_or_default(), z(r, 1))),
    )?;
    let to_items = |list: &[(String, i64)], href: &str| -> Vec<Item> {
        list.iter()
            .map(|(label, count)| {
                Item::new(esc(label), *count)
                    .href(href.to_string())
                    .extra(share(*count, browsers))
            })
            .collect()
    };
    let browser_href = format!("/visits?kind=browser&amp;range={r}{site_q}");
    let mut no_hand = String::new();
    if browsers == 0 {
        no_hand.push_str(&empty(&format!(
            "Every browser {} showed a hand, or there were none.",
            range.phrase()
        )));
    } else {
        no_hand.push_str("<h3>What its pages said</h3>");
        no_hand.push_str(&html::bars(
            &to_items(&reasons, &browser_href),
            "browser",
            "",
        ));
        no_hand.push_str("<h3>How it reached the site</h3>");
        no_hand.push_str(&html::bars(
            &to_items(&wheres, &browser_href),
            "browser",
            "",
        ));
        no_hand.push_str(
            "<p class=\"small muted\">A reader who looks at the top of a page and leaves moves nothing, and so does \
             a browser run by software that never touches the page. These are not counted as people and not \
             as machines.</p>",
        );
    }
    h.push_str("<div class=\"cols\">");
    h.push_str(&card(
        "Browsers where no hand was seen",
        "They connect like the browser they name.",
        &no_hand,
    ));

    let named = |class: &str| -> Result<Vec<(String, i64, i64)>, DbError> {
        rows(
            conn,
            &format!(
                "SELECT COALESCE(why, 'no reason recorded'), COUNT(DISTINCT {WHO}), SUM(requests) \
                 FROM visits WHERE {SCOPE} AND agent_class = ?4 GROUP BY 1 ORDER BY 2 DESC, 3 DESC LIMIT 14"
            ),
            params![w.start, w.end, site, class],
            |r| Ok((s(r, 0).unwrap_or_default(), z(r, 1), z(r, 2))),
        )
    };
    let list = |found: Vec<(String, i64, i64)>, kind: &str, none: &str| -> String {
        let items: Vec<Item> = found
            .iter()
            .map(|(why, count, requests)| {
                Item::new(esc(&capitalized(why)), *count)
                    .href(format!("/visits?kind={kind}&amp;range={r}{site_q}"))
                    .extra(format!("{} fetches", int(*requests)))
            })
            .collect();
        html::bars(&items, "machine", none)
    };
    h.push_str(&card(
        "Pretenders",
        "They say they are a browser and connect like something else.",
        &list(
            named("pretender")?,
            "pretender",
            &format!("Nothing pretended to be a browser {}.", range.phrase()),
        ),
    ));
    h.push_str("</div>");
    h.push_str(&card(
        "Automated browsers",
        "Real browsers that said software was driving them, or whose pointer events a script made.",
        &list(
            named("automated")?,
            "automated",
            &format!(
                "No browser gave itself away as automated {}.",
                range.phrase()
            ),
        ),
    ));
    h.push_str(&html::people_note());
    Ok(("Who is a person".into(), h))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(width: i64, height: i64) -> View {
        View {
            visitor: "v".into(),
            view: "a1".into(),
            site: None,
            path: Some("/".into()),
            visit_id: None,
            first_ts: 0,
            verdict: "hand".into(),
            note: Some("pointer moved 2 s over 300 px".into()),
            pieces: 2,
            dropped: 0,
            width,
            height,
            open_ms: 9_000,
            visible_ms: 9_000,
            scrolls: 1,
            depth: 40,
            untrusted: 0,
        }
    }

    fn sample() -> Vec<Piece> {
        vec![
            parse(r#"{"v":1,"p":"a1","n":0,"u":"/","t":300,"b":0,"dh":40000,"w":12800,"h":8000}"#).unwrap(),
            parse(
                r#"{"v":1,"p":"a1","n":1,"u":"/","t":9000,"b":0,"dh":40000,"e":"M20000,4000,3000;m80,300,5;M80,300,0;D900,0,0,0;U900,0,0,0;W2000,0,1200,0;S160,0,1200;K9000,2;!M30000,100,100;!M100,500,500;H10000;F5000"}"#,
            )
            .unwrap(),
        ]
    }

    #[test]
    fn tenths_are_written_as_decimals() {
        assert_eq!(tenths(1234), "123.4");
        assert_eq!(tenths(1230), "123");
        assert_eq!(tenths(-5), "-0.5");
        assert_eq!(tenths(0), "0");
    }

    #[test]
    fn a_recording_is_laid_out_as_strokes_marks_and_scrolls() {
        let laid = lay_out(&sample());
        // The pointer's three samples are one stroke; the script's two are another.
        assert_eq!(laid.strokes.len(), 2);
        assert!(laid.strokes[0].kind == Kind::Pointer && laid.strokes[0].points.len() == 3);
        assert!(laid.strokes[1].kind == Kind::Script && laid.strokes[1].points.len() == 2);
        assert_eq!(laid.presses, vec![(4600, 3005)]);
        assert_eq!((laid.wheels.len(), laid.keys.len()), (1, 1));
        assert_eq!(laid.scroll, vec![(23_960 + 160, 1200)]);
        assert_eq!(laid.hidden.len(), 1);
        assert_eq!(laid.end, 90_000);
    }

    #[test]
    fn the_drawing_fits_the_window_and_runs_no_script() {
        let v = view(1280, 800);
        let laid = lay_out(&sample());
        let svg = window_svg(&v, &laid, DETAIL, "label").unwrap();
        assert!(svg.starts_with("<svg class=\"hd-win\" viewBox=\"0 0 1280 800\""));
        assert!(
            svg.contains("<polyline class=\"hd-path\" points=\"400,300 430,300.5 460,300.5\"/>")
        );
        assert!(svg.contains("class=\"hd-path hd-fake\""));
        assert!(svg.contains("<circle class=\"hd-press\" cx=\"460\" cy=\"300.5\""));
        let whole = figure(&v, &sample());
        assert!(whole.contains("A hand was seen"));
        assert!(whole.contains("Pointer moved 2 s over 300 px."));
        assert!(whole.contains("hd-play"));
        assert!(whole.contains("window 1,280 × 800"));
        assert!(
            !whole.contains("<script") && !whole.contains("style=") && !whole.contains("onclick")
        );
        // The replay cuts the long pauses to half a second.
        let play = replay(&laid, DETAIL);
        assert_eq!(
            play,
            "0,400,300;8,430,300;16,460,300;516,470,310;526,520,360"
        );
    }

    #[test]
    fn a_recording_with_no_window_size_is_drawn_to_fit_its_samples() {
        let laid = lay_out(&sample());
        let svg = window_svg(&view(0, 0), &laid, DETAIL, "x").unwrap();
        assert!(svg.contains("viewBox=\"0 0 "));
        assert!(!svg.contains("viewBox=\"0 0 0 "));
        // Nothing moved: nothing to draw.
        let still = lay_out(&sample()[..1]);
        assert!(window_svg(&view(1280, 800), &still, DETAIL, "x").is_none());
        assert!(timeline_svg(&still).is_none());
        assert!(figure(&view(1280, 800), &sample()[..1]).contains("No pointer or finger moved"));
    }

    #[test]
    fn a_long_stroke_is_thinned_but_keeps_its_ends() {
        let points: Vec<(i64, i64, i64)> = (0..1000).map(|i| (i, i, i)).collect();
        let kept: Vec<i64> = thinned(&points, 100).map(|p| p.0).collect();
        assert_eq!(kept.first(), Some(&0));
        assert_eq!(kept.last(), Some(&999));
        assert_eq!(kept.len(), 11);
    }
}
