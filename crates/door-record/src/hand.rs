//! The pieces a page's recorder posts ([`Record::hand`](crate::Record::hand)): their format,
//! and how one is read.
//!
//! A piece is a JSON object. Every number in it is a whole count of tenths, of a millisecond
//! for times and of a CSS pixel for everything else, except `t`.
//!
//! | Field | Meaning |
//! | --- | --- |
//! | `v` | Format version, 1 |
//! | `p` | The page view's own random mark, made by the recorder and kept in memory only; the same on every piece of one page view |
//! | `n` | The piece's number, 0 first |
//! | `u` | The page's path |
//! | `t` | Milliseconds from the page starting to load to the piece being sent |
//! | `b` | The time the piece's first event counts from |
//! | `dh` | Height of the whole document |
//! | `w`, `h` | Size of the window (piece 0) |
//! | `sx`, `sy` | Where the page was scrolled to when the recorder started (piece 0) |
//! | `wd` | 1 when the browser says software is driving it (piece 0) |
//! | `vs` | 1 when the page was visible when the recorder started (piece 0) |
//! | `fr` | 1 when the page was inside another page's frame (piece 0) |
//! | `e` | The events, separated by `;` |
//! | `x` | Events the recorder left out after reaching its limit |
//! | `end` | 1 when the piece was sent because the page was being hidden or left |
//!
//! An event is a letter followed by numbers separated by commas. The first number is the time
//! since the event before it. A position is the change since the last position in the same
//! piece, starting from 0, so each piece can be read without the others. A `!` before the
//! letter marks an event a script made rather than a device.
//!
//! | Event | Numbers after the time | Meaning |
//! | --- | --- | --- |
//! | `M`, `m` | x, y | The mouse moved. `m` is a further sample the browser had folded into the same moment |
//! | `N`, `n` | x, y | The same for a pen |
//! | `D`, `U` | x, y, button, pen | A mouse or pen button went down, came up |
//! | `T` | x, y, touches | A finger touched; how many are now down |
//! | `V` | x, y | The first finger moved |
//! | `E` | touches | A finger lifted; how many are still down |
//! | `W` | x, y, unit, zoom | The wheel or trackpad turned by that much; unit 0 pixels, 1 lines, 2 pages; zoom 1 for a pinch |
//! | `S` | x, y | The page scrolled |
//! | `s` | top | Something inside the page scrolled to there |
//! | `K` | key | A key that scrolls was pressed outside any field: 1 space, 2 page down, 3 page up, 4 down, 5 up, 6 home, 7 end, 8 left, 9 right |
//! | `Z` | width, height | The window was resized |
//! | `H`, `F` | | The page was hidden, shown again |

use serde_json::{Map, Value};

/// The format version this module reads.
pub const VERSION: i64 = 1;
/// Events read from one piece; the recorder sends far fewer.
const MAX_EVENTS: usize = 40_000;
/// The longest path kept from a piece.
const MAX_PATH: usize = 1024;

/// One posted piece of a page view's recording.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Piece {
    pub view: String,
    pub number: u32,
    pub path: String,
    /// Milliseconds from the page starting to load to the piece being sent.
    pub sent_ms: i64,
    /// Height of the whole document, in tenths of a pixel.
    pub doc_height: i64,
    /// What only the first piece says.
    pub start: Option<Start>,
    pub events: Vec<Event>,
    /// Events that could not be read.
    pub unread: u32,
    /// Events the recorder left out after reaching its limit.
    pub dropped: u32,
    /// The piece was sent because the page was being hidden or left.
    pub end: bool,
}

/// What the recorder saw when it started. Sizes and positions are tenths of a pixel.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Start {
    pub width: i64,
    pub height: i64,
    pub scroll_x: i64,
    pub scroll_y: i64,
    /// The browser says software is driving it.
    pub webdriver: bool,
    pub visible: bool,
    pub framed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Event {
    /// Tenths of a millisecond since the page started to load.
    pub at: i64,
    /// False for an event a script made rather than a device.
    pub trusted: bool,
    pub what: What,
}

/// What happened. Positions are where the pointer, finger or page ended up, in tenths of a
/// pixel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum What {
    Move {
        pen: bool,
        /// A further sample the browser had folded into the same moment as the one before.
        folded: bool,
        x: i64,
        y: i64,
    },
    Down {
        x: i64,
        y: i64,
        button: i64,
        pen: bool,
    },
    Up {
        x: i64,
        y: i64,
        button: i64,
        pen: bool,
    },
    TouchStart {
        x: i64,
        y: i64,
        touches: i64,
    },
    TouchMove {
        x: i64,
        y: i64,
    },
    TouchEnd {
        touches: i64,
    },
    Wheel {
        x: i64,
        y: i64,
        /// 0 pixels, 1 lines, 2 pages.
        unit: i64,
        zoom: bool,
    },
    Scroll {
        x: i64,
        y: i64,
    },
    InnerScroll {
        top: i64,
    },
    Key {
        key: i64,
    },
    Resize {
        width: i64,
        height: i64,
    },
    Hidden,
    Shown,
}

impl What {
    /// Something a hand does to a device: moving or pressing a pointer, touching, turning a
    /// wheel, pressing a key. A page scrolling is what follows from one, or from a script.
    pub fn is_input(&self) -> bool {
        !matches!(
            self,
            What::Scroll { .. }
                | What::InnerScroll { .. }
                | What::Resize { .. }
                | What::Hidden
                | What::Shown
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PieceError {
    #[error("not a JSON object")]
    NotJson,
    #[error("no format version")]
    Version,
    /// A format this reader is too old for.
    #[error("a newer format version")]
    Newer,
    #[error("no page view mark")]
    NoView,
}

fn int(map: &Map<String, Value>, key: &str) -> Option<i64> {
    let value = map.get(key)?;
    value.as_i64().or_else(|| {
        value
            .as_f64()
            .filter(|f| f.is_finite() && f.abs() < 1e15)
            .map(|f| f.round() as i64)
    })
}

fn flag(map: &Map<String, Value>, key: &str) -> bool {
    match map.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(_) => int(map, key).is_some_and(|n| n != 0),
        None => false,
    }
}

/// Reads one piece as the recorder posted it.
pub fn parse(body: &str) -> Result<Piece, PieceError> {
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(body.trim()) else {
        return Err(PieceError::NotJson);
    };
    match int(&map, "v") {
        Some(VERSION) => {}
        Some(version) if version > VERSION => return Err(PieceError::Newer),
        _ => return Err(PieceError::Version),
    }
    let view = map.get("p").and_then(Value::as_str).unwrap_or("");
    if view.is_empty() || view.len() > 32 || !view.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(PieceError::NoView);
    }
    let number = int(&map, "n")
        .and_then(|n| u32::try_from(n).ok())
        .ok_or(PieceError::NoView)?;
    let mut path = map
        .get("u")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if path.len() > MAX_PATH {
        let mut cut = MAX_PATH;
        while !path.is_char_boundary(cut) {
            cut -= 1;
        }
        path.truncate(cut);
    }
    let start = (number == 0 || map.contains_key("w")).then(|| Start {
        width: int(&map, "w").unwrap_or(0),
        height: int(&map, "h").unwrap_or(0),
        scroll_x: int(&map, "sx").unwrap_or(0),
        scroll_y: int(&map, "sy").unwrap_or(0),
        webdriver: flag(&map, "wd"),
        visible: !map.contains_key("vs") || flag(&map, "vs"),
        framed: flag(&map, "fr"),
    });
    let base = int(&map, "b").unwrap_or(0).max(0);
    let (events, unread) = events(map.get("e").and_then(Value::as_str).unwrap_or(""), base);
    Ok(Piece {
        view: view.to_string(),
        number,
        path,
        sent_ms: int(&map, "t").unwrap_or(0).max(0),
        doc_height: int(&map, "dh").unwrap_or(0).max(0),
        start,
        events,
        unread,
        dropped: int(&map, "x")
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or(0),
        end: flag(&map, "end"),
    })
}

/// Reads a piece's events, counting from `base`. The second value is how many could not be
/// read.
fn events(text: &str, base: i64) -> (Vec<Event>, u32) {
    let mut out = Vec::new();
    let mut unread = 0u32;
    let mut at = base;
    let (mut px, mut py, mut sx, mut sy) = (0i64, 0i64, 0i64, 0i64);
    for token in text.split(';') {
        if token.is_empty() {
            continue;
        }
        if out.len() >= MAX_EVENTS {
            unread = unread.saturating_add(1);
            continue;
        }
        let (trusted, token) = match token.strip_prefix('!') {
            Some(rest) => (false, rest),
            None => (true, token),
        };
        let mut chars = token.chars();
        let Some(letter) = chars.next() else {
            unread = unread.saturating_add(1);
            continue;
        };
        let mut numbers = [0i64; 5];
        let mut count = 0;
        let mut good = true;
        for part in chars.as_str().split(',') {
            match (part.parse::<i64>(), numbers.get_mut(count)) {
                (Ok(n), Some(slot)) if n.abs() < 1_000_000_000_000 => {
                    *slot = n;
                    count += 1;
                }
                _ => {
                    good = false;
                    break;
                }
            }
        }
        if !good || count == 0 {
            unread = unread.saturating_add(1);
            continue;
        }
        let [dt, a, b, c, d] = numbers;
        at = at.saturating_add(dt.max(0));
        let moved = |px: &mut i64, py: &mut i64| {
            *px = px.saturating_add(a);
            *py = py.saturating_add(b);
            (*px, *py)
        };
        let what = match (letter, count) {
            ('M' | 'm' | 'N' | 'n', 3) => {
                let (x, y) = moved(&mut px, &mut py);
                What::Move {
                    pen: matches!(letter, 'N' | 'n'),
                    folded: letter.is_ascii_lowercase(),
                    x,
                    y,
                }
            }
            ('D' | 'U', 3..=5) => {
                let (x, y) = moved(&mut px, &mut py);
                let pen = d == 1;
                if letter == 'D' {
                    What::Down {
                        x,
                        y,
                        button: c,
                        pen,
                    }
                } else {
                    What::Up {
                        x,
                        y,
                        button: c,
                        pen,
                    }
                }
            }
            ('T', 3 | 4) => {
                let (x, y) = moved(&mut px, &mut py);
                What::TouchStart {
                    x,
                    y,
                    touches: if count == 4 { c } else { 1 },
                }
            }
            ('V', 3) => {
                let (x, y) = moved(&mut px, &mut py);
                What::TouchMove { x, y }
            }
            ('E', 1 | 2) => What::TouchEnd { touches: a },
            ('W', 3..=5) => What::Wheel {
                x: a,
                y: b,
                unit: c,
                zoom: d == 1,
            },
            ('S', 3) => {
                sx = sx.saturating_add(a);
                sy = sy.saturating_add(b);
                What::Scroll { x: sx, y: sy }
            }
            ('s', 2) => What::InnerScroll { top: a },
            ('K', 2) => What::Key { key: a },
            ('Z', 3) => What::Resize {
                width: a,
                height: b,
            },
            ('H', 1) => What::Hidden,
            ('F', 1) => What::Shown,
            _ => {
                unread = unread.saturating_add(1);
                continue;
            }
        };
        out.push(Event { at, trusted, what });
    }
    (out, unread)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_first_piece_says_how_the_page_started() {
        let piece = parse(
            r#"{"v":1,"p":"k3j9x0a1","n":0,"u":"/books/","t":412,"b":0,"dh":54000,"w":12800,"h":7200,"sx":0,"sy":300,"wd":0,"vs":1,"fr":0}"#,
        )
        .unwrap();
        assert_eq!(piece.view, "k3j9x0a1");
        assert_eq!((piece.number, piece.path.as_str()), (0, "/books/"));
        assert_eq!((piece.sent_ms, piece.doc_height), (412, 54_000));
        assert_eq!(
            piece.start,
            Some(Start {
                width: 12_800,
                height: 7_200,
                scroll_x: 0,
                scroll_y: 300,
                webdriver: false,
                visible: true,
                framed: false,
            })
        );
        assert!(piece.events.is_empty() && !piece.end);
    }

    #[test]
    fn events_count_time_and_position_from_the_one_before() {
        let piece = parse(
            r#"{"v":1,"p":"a1","n":2,"u":"/","t":9000,"b":50000,"dh":0,"e":"M100,4000,3000;m80,25,-10;D500,0,0,0;U900,0,0,0;W2000,0,1200,0;S160,0,1100;S160,0,90;K30000,1;!M10,5,5;H40000","end":1}"#,
        )
        .unwrap();
        let ev = |at, what| Event {
            at,
            trusted: true,
            what,
        };
        assert_eq!(
            piece.events,
            vec![
                ev(
                    50_100,
                    What::Move {
                        pen: false,
                        folded: false,
                        x: 4000,
                        y: 3000
                    }
                ),
                ev(
                    50_180,
                    What::Move {
                        pen: false,
                        folded: true,
                        x: 4025,
                        y: 2990
                    }
                ),
                ev(
                    50_680,
                    What::Down {
                        x: 4025,
                        y: 2990,
                        button: 0,
                        pen: false
                    }
                ),
                ev(
                    51_580,
                    What::Up {
                        x: 4025,
                        y: 2990,
                        button: 0,
                        pen: false
                    }
                ),
                ev(
                    53_580,
                    What::Wheel {
                        x: 0,
                        y: 1200,
                        unit: 0,
                        zoom: false
                    }
                ),
                ev(53_740, What::Scroll { x: 0, y: 1100 }),
                ev(53_900, What::Scroll { x: 0, y: 1190 }),
                ev(83_900, What::Key { key: 1 }),
                Event {
                    at: 83_910,
                    trusted: false,
                    what: What::Move {
                        pen: false,
                        folded: false,
                        x: 4030,
                        y: 2995
                    }
                },
                ev(123_910, What::Hidden),
            ]
        );
        assert!(piece.end && piece.start.is_none());
        assert_eq!((piece.unread, piece.dropped), (0, 0));
        assert!(piece.events[0].what.is_input() && !piece.events[5].what.is_input());
    }

    #[test]
    fn touch_and_pen_and_the_rest_are_read() {
        let piece = parse(
            r#"{"v":1,"p":"a1","n":1,"e":"T10,1000,5000,1;V160,0,-400;E90,0;N5,10,10;n5,1,1;D5,0,0,0,1;W9,0,-30,1,1;s4,880;Z7,3900,8440;F1","x":7}"#,
        )
        .unwrap();
        let kinds: Vec<What> = piece.events.iter().map(|e| e.what).collect();
        assert_eq!(
            kinds,
            vec![
                What::TouchStart {
                    x: 1000,
                    y: 5000,
                    touches: 1
                },
                What::TouchMove { x: 1000, y: 4600 },
                What::TouchEnd { touches: 0 },
                What::Move {
                    pen: true,
                    folded: false,
                    x: 1010,
                    y: 4610
                },
                What::Move {
                    pen: true,
                    folded: true,
                    x: 1011,
                    y: 4611
                },
                What::Down {
                    x: 1011,
                    y: 4611,
                    button: 0,
                    pen: true
                },
                What::Wheel {
                    x: 0,
                    y: -30,
                    unit: 1,
                    zoom: true
                },
                What::InnerScroll { top: 880 },
                What::Resize {
                    width: 3900,
                    height: 8440
                },
                What::Shown,
            ]
        );
        assert_eq!(piece.dropped, 7);
    }

    #[test]
    fn what_cannot_be_read_is_counted_not_guessed() {
        let piece = parse(
            r#"{"v":1,"p":"a1","n":1,"e":"M10,1,1;Q5,1;M,1,1;M5,x,1;M5,1;;M5,1,1,1,1,1,1;M10,2,2"}"#,
        )
        .unwrap();
        assert_eq!(piece.events.len(), 2);
        assert_eq!(piece.unread, 5);
        // Time still runs through an event whose numbers could be read: `Q5,1` and `M5,1`.
        assert_eq!(piece.events[1].at, 30);
        assert_eq!(
            piece.events[1].what,
            What::Move {
                pen: false,
                folded: false,
                x: 3,
                y: 3
            }
        );
    }

    #[test]
    fn what_is_not_a_piece_is_refused() {
        assert_eq!(parse("hello"), Err(PieceError::NotJson));
        assert_eq!(parse("[1,2]"), Err(PieceError::NotJson));
        assert_eq!(parse(r#"{"v":2,"p":"a","n":0}"#), Err(PieceError::Newer));
        assert_eq!(parse(r#"{"v":0,"p":"a","n":0}"#), Err(PieceError::Version));
        assert_eq!(parse(r#"{"p":"a","n":0}"#), Err(PieceError::Version));
        assert_eq!(parse(r#"{"v":1,"n":0}"#), Err(PieceError::NoView));
        assert_eq!(parse(r#"{"v":1,"p":"a b","n":0}"#), Err(PieceError::NoView));
        assert_eq!(
            parse(r#"{"v":1,"p":"abc","n":-1}"#),
            Err(PieceError::NoView)
        );
        let long = format!(r#"{{"v":1,"p":"{}","n":0}}"#, "a".repeat(33));
        assert_eq!(parse(&long), Err(PieceError::NoView));
    }

    #[test]
    fn numbers_written_as_fractions_are_rounded_and_long_paths_cut() {
        let path = "/é".repeat(600);
        let body =
            format!(r#"{{"v":1.0,"p":"a1","n":0.0,"u":"{path}","t":12.6,"w":100.4,"wd":true}}"#);
        let piece = parse(&body).unwrap();
        assert_eq!(piece.sent_ms, 13);
        assert!(piece.path.len() <= MAX_PATH && piece.path.starts_with("/é/é"));
        let start = piece.start.unwrap();
        assert_eq!(start.width, 100);
        assert!(start.webdriver && start.visible);
    }
}
