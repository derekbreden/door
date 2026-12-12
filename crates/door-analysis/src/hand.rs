//! Deciding what a page view's recording shows.
//!
//! The recorder on a page sends what the pointer, fingers, wheel and scroll keys did and how
//! the page scrolled ([`door_record::hand`]). It decides nothing. [`measure`] reads all the
//! pieces of one page view and [`clears_bar`] is the bar a view must clear for its visitor to
//! count as a person. Because the pieces are kept as they arrived, raising the bar and
//! rebuilding the database judges every past recording by the new bar.

use door_record::hand::{Event, Piece, What};

/// A device was used: the view clears the bar.
pub const HAND: &str = "hand";
/// The browser itself says software is driving it.
pub const AUTOMATED: &str = "automated";
/// Pointer or key events were made by a script and none by a device.
pub const SCRIPTED: &str = "scripted";
/// The page scrolled, and nothing was pressed, turned or touched.
pub const SCROLLED: &str = "scrolled";
/// The page was open and nothing happened.
pub const STILL: &str = "still";
/// What was posted is not something the recorder sends.
pub const JUNK: &str = "junk";

/// Pointer samples this close together are one continuous movement.
const MOVING_GAP: i64 = 1_000;
/// A scroll this soon after an input was caused by it (a wheel's glide runs on for a while).
const CAUSE_WINDOW: i64 = 30_000;
/// Scrolls this soon after the page opens are the browser going to where the page was left.
const OPENING: i64 = 15_000;

/// What one page view's recorder reported. Lengths are whole pixels and times milliseconds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Seen {
    /// [`HAND`], [`AUTOMATED`], [`SCRIPTED`], [`SCROLLED`], [`STILL`] or [`JUNK`].
    pub verdict: &'static str,
    /// The verdict's reason in plain words.
    pub note: String,
    pub path: Option<String>,
    pub pieces: i64,
    pub events: i64,
    /// Events the recorder left out after reaching its limit.
    pub dropped: i64,
    /// Events that could not be read.
    pub unread: i64,
    pub webdriver: bool,
    pub framed: bool,
    pub width: i64,
    pub height: i64,
    pub doc_height: i64,
    /// From the page starting to load to the last thing the recorder reported.
    pub open_ms: i64,
    /// How much of that the page was in front.
    pub visible_ms: i64,
    /// Samples of a mouse or pen moving.
    pub moves: i64,
    /// Time the pointer or a finger was in motion.
    pub move_ms: i64,
    /// How far the pointer travelled.
    pub distance: i64,
    /// Mouse or pen buttons pressed.
    pub presses: i64,
    /// Fingers put down.
    pub touches: i64,
    /// Samples of a finger moving.
    pub touch_moves: i64,
    pub wheels: i64,
    /// Scroll keys pressed.
    pub keys: i64,
    /// Times the page itself scrolled.
    pub scrolls: i64,
    /// Of those, the ones with no input shortly before.
    pub scrolls_alone: i64,
    /// Percent of the document that came into view.
    pub depth: i64,
    /// Input events a script made rather than a device.
    pub untrusted: i64,
}

impl Seen {
    /// Events made by a device: every kind of input the recorder reports.
    pub fn inputs(&self) -> i64 {
        self.moves + self.presses + self.touches + self.touch_moves + self.wheels + self.keys
    }
}

/// The bar a page view must clear for its visitor to count as a person: a device was used at
/// least once (the pointer moved, a button or a scroll key was pressed, a finger touched, the
/// wheel turned) in a browser that does not say software is driving it. A page that only
/// scrolled, with nothing pressed, turned or touched, does not clear it: that is what a
/// script scrolling a page looks like.
pub fn clears_bar(seen: &Seen) -> bool {
    !seen.webdriver && seen.inputs() > 0
}

/// What a post that could not be read as a piece counts as.
pub fn junk() -> Seen {
    Seen {
        verdict: JUNK,
        note: "posted something the recorder never sends".into(),
        pieces: 1,
        ..Seen::default()
    }
}

/// Tenths rounded to whole units. Nothing a page posts can make this overflow.
fn whole(tenths: i64) -> i64 {
    tenths.saturating_add(5).div_euclid(10)
}

fn px(tenths: i64) -> i64 {
    whole(tenths)
}

fn ms(tenths: i64) -> i64 {
    whole(tenths)
}

/// Measures one page view from its pieces, in any order. A piece number that appears twice
/// is read once.
pub fn measure(pieces: &[Piece]) -> Seen {
    let mut ordered: Vec<&Piece> = pieces.iter().collect();
    ordered.sort_by_key(|p| p.number);
    ordered.dedup_by_key(|p| p.number);
    let mut seen = Seen {
        pieces: ordered.len() as i64,
        ..Seen::default()
    };
    let start = ordered.iter().find_map(|p| p.start);
    let mut events: Vec<Event> = Vec::new();
    let mut last_sent = 0i64;
    for piece in &ordered {
        events.extend(piece.events.iter().copied());
        seen.dropped += i64::from(piece.dropped);
        seen.unread += i64::from(piece.unread);
        seen.doc_height = seen.doc_height.max(px(piece.doc_height));
        last_sent = last_sent.max(piece.sent_ms);
        if seen.path.is_none() && !piece.path.is_empty() {
            seen.path = Some(piece.path.clone());
        }
    }
    events.sort_by_key(|e| e.at);
    seen.events = events.len() as i64;
    if let Some(start) = start {
        seen.webdriver = start.webdriver;
        seen.framed = start.framed;
        seen.width = px(start.width);
        seen.height = px(start.height);
    }
    // The recorder started when it sent piece 0; without that piece, when the first one left.
    let began = ordered
        .first()
        .map_or(0, |p| p.sent_ms.saturating_mul(10))
        .min(events.first().map_or(i64::MAX, |e| e.at));
    let ended = last_sent
        .saturating_mul(10)
        .max(events.last().map_or(0, |e| e.at));
    seen.open_ms = ms(ended);

    let mut visible = start.is_none_or(|s| s.visible);
    let mut visible_since = began;
    let mut visible_total = 0i64;
    let mut pointer: Option<(i64, i64)> = None;
    let mut last_motion: Option<i64> = None;
    let mut last_input: Option<i64> = None;
    let mut travelled = 0f64;
    let mut moving = 0i64;
    let mut height = start.map_or(0, |s| s.height);
    let mut deepest = start.map_or(0, |s| s.scroll_y);
    for event in &events {
        let device = event.trusted && event.what.is_input();
        if event.what.is_input() && !event.trusted {
            seen.untrusted += 1;
        }
        match event.what {
            What::Move { x, y, .. } if event.trusted => {
                seen.moves += 1;
                if let Some((px0, py0)) = pointer {
                    let (dx, dy) = ((x - px0) as f64, (y - py0) as f64);
                    travelled += (dx * dx + dy * dy).sqrt();
                }
                pointer = Some((x, y));
            }
            What::Down { .. } if event.trusted => seen.presses += 1,
            What::TouchStart { .. } if event.trusted => seen.touches += 1,
            What::TouchMove { .. } if event.trusted => seen.touch_moves += 1,
            What::Wheel { .. } if event.trusted => seen.wheels += 1,
            What::Key { .. } if event.trusted => seen.keys += 1,
            What::Scroll { y, .. } => {
                seen.scrolls += 1;
                deepest = deepest.max(y);
                let caused = last_input.is_some_and(|t| event.at - t <= CAUSE_WINDOW);
                if !caused && event.at - began > OPENING {
                    seen.scrolls_alone += 1;
                }
            }
            What::Resize { height: h, .. } => height = h,
            What::Hidden => {
                if visible {
                    visible_total += (event.at - visible_since).max(0);
                }
                visible = false;
            }
            What::Shown => {
                if !visible {
                    visible_since = event.at;
                }
                visible = true;
            }
            _ => {}
        }
        if event.trusted && matches!(event.what, What::Move { .. } | What::TouchMove { .. }) {
            if let Some(before) = last_motion
                && event.at - before <= MOVING_GAP
            {
                moving += event.at - before;
            }
            last_motion = Some(event.at);
        }
        if device {
            last_input = Some(event.at);
        }
    }
    if visible {
        visible_total += (ended - visible_since).max(0);
    }
    seen.visible_ms = ms(visible_total);
    seen.move_ms = ms(moving);
    seen.distance = px(travelled.round() as i64);
    let document = seen.doc_height.saturating_mul(10);
    if document > 0 && height > 0 {
        seen.depth = (deepest.saturating_add(height).saturating_mul(100) / document).clamp(0, 100);
    }

    seen.verdict = if seen.webdriver {
        AUTOMATED
    } else if seen.inputs() > 0 {
        HAND
    } else if seen.untrusted > 0 {
        SCRIPTED
    } else if seen.scrolls > 0 {
        SCROLLED
    } else {
        STILL
    };
    seen.note = note(&seen);
    seen
}

fn times(n: i64) -> String {
    match n {
        1 => "once".into(),
        2 => "twice".into(),
        n => format!("{} times", grouped(n)),
    }
}

fn grouped(n: i64) -> String {
    let digits = n.abs().to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    if n < 0 { format!("-{out}") } else { out }
}

fn seconds(ms: i64) -> String {
    if ms < 950 {
        "under a second".into()
    } else if ms < 59_500 {
        format!("{:.0} s", ms as f64 / 1000.0)
    } else if ms < 3_600_000 {
        format!("{} min {} s", ms / 60_000, (ms % 60_000) / 1000)
    } else {
        format!("{} h {} min", ms / 3_600_000, (ms % 3_600_000) / 60_000)
    }
}

/// What a device did, in plain words: "pointer moved 4 s over 1,830 px, wheel turned 14 times".
fn what_the_hand_did(seen: &Seen) -> String {
    let mut parts = Vec::new();
    if seen.moves > 0 {
        parts.push(format!(
            "pointer moved {} over {} px",
            seconds(seen.move_ms),
            grouped(seen.distance)
        ));
    }
    if seen.touches + seen.touch_moves > 0 {
        parts.push(format!("touched {}", times(seen.touches.max(1))));
    }
    if seen.wheels > 0 {
        parts.push(format!("wheel turned {}", times(seen.wheels)));
    }
    if seen.keys > 0 {
        parts.push(format!("scroll keys pressed {}", times(seen.keys)));
    }
    if seen.presses > 0 {
        parts.push(format!("clicked {}", times(seen.presses)));
    }
    parts.join(", ")
}

fn note(seen: &Seen) -> String {
    match seen.verdict {
        HAND => what_the_hand_did(seen),
        AUTOMATED => {
            let did = what_the_hand_did(seen);
            if did.is_empty() {
                "its browser says software is driving it".into()
            } else {
                format!("its browser says software is driving it ({did})")
            }
        }
        SCRIPTED => format!(
            "pointer events made by a script {}, none by a device",
            times(seen.untrusted)
        ),
        SCROLLED => format!(
            "page scrolled {} with nothing pressed, turned or touched",
            times(seen.scrolls)
        ),
        _ => format!("page open {}, nothing moved", seconds(seen.open_ms)),
    }
}

#[cfg(test)]
mod tests {
    use door_record::hand::parse;

    use super::*;

    fn view(pieces: &[&str]) -> Seen {
        let parsed: Vec<Piece> = pieces.iter().map(|p| parse(p).unwrap()).collect();
        measure(&parsed)
    }

    const HELLO: &str = r#"{"v":1,"p":"a1","n":0,"u":"/books/","t":400,"b":0,"dh":40000,"w":12800,"h":8000,"sx":0,"sy":0,"wd":0,"vs":1,"fr":0}"#;

    #[test]
    fn a_page_that_only_opened_is_still() {
        let seen = view(&[HELLO]);
        assert_eq!(seen.verdict, STILL);
        assert!(!clears_bar(&seen));
        assert_eq!(seen.note, "page open under a second, nothing moved");
        assert_eq!(
            (seen.width, seen.height, seen.doc_height),
            (1280, 800, 4000)
        );
        assert_eq!(seen.path.as_deref(), Some("/books/"));
        assert_eq!((seen.pieces, seen.events, seen.open_ms), (1, 0, 400));
        // The first screen of a 4000 pixel page is a fifth of it.
        assert_eq!(seen.depth, 20);
    }

    #[test]
    fn a_pointer_that_moved_clears_the_bar() {
        let seen = view(&[
            HELLO,
            r#"{"v":1,"p":"a1","n":1,"u":"/books/","t":3000,"b":0,"dh":40000,"e":"M10000,4000,3000;m80,300,0;M80,300,0;M80,0,400;D5000,0,0,0;U900,0,0,0"}"#,
        ]);
        assert_eq!(seen.verdict, HAND);
        assert!(clears_bar(&seen));
        assert_eq!((seen.moves, seen.presses, seen.inputs()), (4, 1, 5));
        // 30 + 30 + 40 pixels in 24 milliseconds.
        assert_eq!((seen.distance, seen.move_ms), (100, 24));
        assert_eq!(
            seen.note,
            "pointer moved under a second over 100 px, clicked once"
        );
        assert_eq!(seen.open_ms, 3000);
    }

    #[test]
    fn a_finger_a_wheel_or_a_scroll_key_clears_it_too() {
        let finger = view(&[
            HELLO,
            r#"{"v":1,"p":"a1","n":1,"t":2000,"b":0,"dh":40000,"e":"T9000,1000,6000,1;V160,0,-500;V160,0,-600;S10,0,1100;E100,0;S160,0,600"}"#,
        ]);
        assert_eq!(finger.verdict, HAND);
        assert_eq!((finger.touches, finger.touch_moves), (1, 2));
        assert_eq!((finger.scrolls, finger.scrolls_alone), (2, 0));
        assert_eq!(finger.note, "touched once");
        // Scrolled 170 pixels down an 800 pixel window on a 4000 pixel page.
        assert_eq!(finger.depth, 24);

        let wheel = view(&[
            HELLO,
            r#"{"v":1,"p":"a1","n":1,"t":2000,"b":0,"dh":40000,"e":"W9000,0,1200,0;S160,0,1200;W300,0,1200,0;S160,0,1200;K90000,2;S200,0,7000"}"#,
        ]);
        assert_eq!(wheel.verdict, HAND);
        assert_eq!((wheel.wheels, wheel.keys, wheel.scrolls_alone), (2, 1, 0));
        assert_eq!(wheel.note, "wheel turned twice, scroll keys pressed once");
    }

    #[test]
    fn a_page_that_scrolls_with_no_input_does_not_clear_it() {
        let seen = view(&[
            HELLO,
            r#"{"v":1,"p":"a1","n":1,"t":9000,"b":0,"dh":40000,"e":"S20000,0,8000;S5000,0,8000;S5000,0,16000"}"#,
        ]);
        assert_eq!(seen.verdict, SCROLLED);
        assert!(!clears_bar(&seen));
        assert_eq!((seen.scrolls, seen.scrolls_alone, seen.depth), (3, 3, 100));
        assert_eq!(
            seen.note,
            "page scrolled 3 times with nothing pressed, turned or touched"
        );
        // A scroll as the page opens is the browser returning to where the page was left.
        let reopened = view(&[
            HELLO,
            r#"{"v":1,"p":"a1","n":1,"t":900,"b":0,"dh":40000,"e":"S6000,0,9000"}"#,
        ]);
        assert_eq!((reopened.scrolls, reopened.scrolls_alone), (1, 0));
        assert_eq!(reopened.verdict, SCROLLED);
    }

    #[test]
    fn events_a_script_made_do_not_clear_it() {
        let seen = view(&[
            HELLO,
            r#"{"v":1,"p":"a1","n":1,"t":2000,"b":0,"dh":40000,"e":"!M9000,100,100;!M100,50,50;!D100,0,0,0"}"#,
        ]);
        assert_eq!(seen.verdict, SCRIPTED);
        assert!(!clears_bar(&seen));
        assert_eq!((seen.untrusted, seen.inputs()), (3, 0));
        assert_eq!(
            seen.note,
            "pointer events made by a script 3 times, none by a device"
        );
    }

    #[test]
    fn a_browser_that_says_it_is_driven_never_clears_it() {
        let seen = view(&[
            r#"{"v":1,"p":"a1","n":0,"u":"/","t":300,"b":0,"dh":9000,"w":8000,"h":6000,"wd":1,"vs":1}"#,
            r#"{"v":1,"p":"a1","n":1,"t":900,"b":0,"dh":9000,"e":"M5000,100,100;M100,2000,1000;D100,0,0,0;U500,0,0,0"}"#,
        ]);
        assert_eq!(seen.verdict, AUTOMATED);
        assert!(!clears_bar(&seen));
        assert!(
            seen.note
                .starts_with("its browser says software is driving it (pointer moved")
        );
    }

    #[test]
    fn time_in_front_stops_while_the_page_is_hidden() {
        let seen = view(&[
            HELLO,
            r#"{"v":1,"p":"a1","n":1,"t":10400,"b":0,"dh":40000,"e":"H104000","end":1}"#,
            r#"{"v":1,"p":"a1","n":2,"t":70400,"b":104000,"dh":40000,"e":"F500000;M100000,10,10;H0","end":1}"#,
        ]);
        // In front from 0.4 s to 10.4 s, hidden for 50 s, then in front for another 10 s.
        assert_eq!(seen.open_ms, 70_400);
        assert_eq!(seen.visible_ms, 20_000);
        assert_eq!(seen.verdict, HAND);
    }

    #[test]
    fn pieces_out_of_order_twice_or_missing_still_measure() {
        let a =
            r#"{"v":1,"p":"a1","n":1,"t":2000,"b":0,"dh":40000,"e":"M10000,100,100;M80,30,40"}"#;
        let b = r#"{"v":1,"p":"a1","n":2,"t":4000,"b":10080,"dh":41000,"e":"M20000,500,500;M80,0,100","x":4}"#;
        let in_order = view(&[HELLO, a, b]);
        assert_eq!(view(&[b, a, HELLO, a]), in_order);
        assert_eq!(
            (in_order.moves, in_order.dropped, in_order.doc_height),
            (4, 4, 4100)
        );
        // Without the first piece there is no window size, and the page counts as seen.
        let headless = view(&[a]);
        assert_eq!((headless.width, headless.verdict), (0, HAND));
        assert_eq!(headless.depth, 0);
        assert_eq!(measure(&[]).verdict, STILL);
    }

    /// What the recorder really posted from a Chromium window on a test page of this
    /// project: three hovers, a click, a wheel turn, Page Down and space, text typed into a
    /// field, then a script scrolling the page and making a pointer event of its own.
    #[test]
    fn a_real_recording_from_a_browser_is_read_whole() {
        let seen = view(&[
            r#"{"v":1,"p":"8kqtjc6z1taq","n":0,"u":"/","t":969,"b":0,"dh":47920,"w":10240,"h":7680,"sx":0,"sy":0,"wd":0,"vs":1,"fr":0}"#,
            r#"{"v":1,"p":"8kqtjc6z1taq","n":1,"u":"/","t":1138,"b":0,"dh":47920,"e":"H11372","end":1}"#,
            r#"{"v":1,"p":"8kqtjc6z1taq","n":2,"u":"/","t":5198,"b":11372,"dh":47920,"e":"F591"}"#,
            r#"{"v":1,"p":"8kqtjc6z1taq","n":3,"u":"/","t":21788,"b":11963,"dh":47920,"e":"M125752,1280,1540;M218,2560,1280;M61,2820,1790;D225,-1280,-390,0;U152,0,0,0;W111,0,5000,0;S321,0,5000;K905,2;K92,1;S648,0,3255;S670,0,6950;S669,0,4590;S664,0,165;S27467,0,-18285;!M7120,-4680,-3420;S0,0,23325;s2,3000"}"#,
        ]);
        assert_eq!(seen.verdict, HAND);
        assert!(clears_bar(&seen));
        assert_eq!((seen.pieces, seen.events, seen.unread), (4, 19, 0));
        assert_eq!(
            (seen.width, seen.height, seen.doc_height),
            (1024, 768, 4792)
        );
        assert_eq!(
            (seen.moves, seen.presses, seen.wheels, seen.keys),
            (3, 1, 1, 2)
        );
        // Nothing typed into the field was sent, so there is nothing of it to count.
        assert_eq!(seen.inputs(), 7);
        // The script's own pointer event is told apart from the device's.
        assert_eq!(seen.untrusted, 1);
        // Seven scrolls: five that followed the wheel and the keys, two a script made.
        assert_eq!((seen.scrolls, seen.scrolls_alone), (7, 2));
        // 286 pixels to the second hover and 334 to the third.
        assert_eq!(seen.distance, 620);
        assert_eq!(seen.depth, 68);
        assert_eq!(
            seen.note,
            "pointer moved under a second over 620 px, wheel turned once, scroll keys pressed twice, clicked once"
        );
    }

    #[test]
    fn junk_is_its_own_verdict() {
        let seen = junk();
        assert_eq!(seen.verdict, JUNK);
        assert!(!clears_bar(&seen));
    }

    #[test]
    fn counts_and_times_read_as_words() {
        assert_eq!(times(1), "once");
        assert_eq!(times(2), "twice");
        assert_eq!(times(1234), "1,234 times");
        assert_eq!(grouped(1_000_000), "1,000,000");
        assert_eq!(seconds(400), "under a second");
        assert_eq!(seconds(4_200), "4 s");
        assert_eq!(seconds(192_000), "3 min 12 s");
        assert_eq!(seconds(7_500_000), "2 h 5 min");
    }
}
