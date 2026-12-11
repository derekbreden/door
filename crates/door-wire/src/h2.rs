//! The HTTP/2 client connection preface and the frames sent before the first request.

use door_record::H2;

use crate::reader::Reader;

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// Bytes examined before giving up on seeing a HEADERS frame.
const EXAMINE_LIMIT: usize = 16 * 1024;

const FRAME_HEADERS: u8 = 0x1;
const FRAME_PRIORITY: u8 = 0x2;
const FRAME_SETTINGS: u8 = 0x4;
const FRAME_WINDOW_UPDATE: u8 = 0x8;
const FLAG_ACK: u8 = 0x1;

/// How far the first bytes of a cleartext or decrypted connection are from holding the HTTP/2
/// preface and the frames before the first request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrefaceProgress {
    /// Could still be an HTTP/2 preface; read more.
    NeedMore,
    /// Does not start with the HTTP/2 connection preface.
    NotH2,
    /// Done examining: `len` bytes come before the first HEADERS frame, or before the frame
    /// that crossed the 16 KiB examination limit.
    Complete { len: usize },
}

struct Frame<'a> {
    ty: u8,
    flags: u8,
    stream: u32,
    payload: &'a [u8],
}

enum Step<'a> {
    Frame(Frame<'a>),
    /// A HEADERS frame header begins at the current offset.
    Headers,
    /// The next frame is not wholly in the buffer.
    Partial,
}

fn next_frame<'a>(r: &mut Reader<'a>) -> Step<'a> {
    let mut peek = *r;
    let (Some(len), Some(ty), Some(flags), Some(stream)) =
        (peek.u24(), peek.u8(), peek.u8(), peek.u32())
    else {
        return Step::Partial;
    };
    if ty == FRAME_HEADERS {
        return Step::Headers;
    }
    let Some(payload) = peek.take(len as usize) else {
        return Step::Partial;
    };
    *r = peek;
    Step::Frame(Frame {
        ty,
        flags,
        stream: stream & 0x7fff_ffff,
        payload,
    })
}

/// Whether `buf` holds the HTTP/2 preface and every frame before the first HEADERS frame.
pub fn h2_preface_progress(buf: &[u8]) -> PrefaceProgress {
    let seen = buf.len().min(PREFACE.len());
    if buf.get(..seen) != PREFACE.get(..seen) {
        return PrefaceProgress::NotH2;
    }
    let Some(frames) = buf.get(PREFACE.len()..) else {
        return PrefaceProgress::NeedMore;
    };
    let mut r = Reader::new(frames);
    loop {
        let offset = buf.len().saturating_sub(r.rest().len());
        if offset >= EXAMINE_LIMIT {
            return PrefaceProgress::Complete { len: offset };
        }
        match next_frame(&mut r) {
            Step::Frame(_) => {}
            Step::Headers => return PrefaceProgress::Complete { len: offset },
            Step::Partial if buf.len() >= EXAMINE_LIMIT => {
                return PrefaceProgress::Complete { len: offset };
            }
            Step::Partial => return PrefaceProgress::NeedMore,
        }
    }
}

/// Reads the SETTINGS, connection-level WINDOW_UPDATE and PRIORITY frames a client sent after
/// the preface, up to the first HEADERS frame or the first frame not wholly in `buf`.
///
/// `None` when `buf` does not start with the whole preface.
pub fn parse_h2_preface(buf: &[u8]) -> Option<H2> {
    let frames = buf.strip_prefix(PREFACE)?;
    let mut h2 = H2::default();
    let mut r = Reader::new(frames);
    let mut examined = PREFACE.len();
    while examined < EXAMINE_LIMIT {
        let Step::Frame(frame) = next_frame(&mut r) else {
            break;
        };
        examined = buf.len().saturating_sub(r.rest().len());
        match frame.ty {
            FRAME_SETTINGS if frame.flags & FLAG_ACK == 0 && frame.stream == 0 => {
                let mut p = Reader::new(frame.payload);
                while let (Some(id), Some(value)) = (p.u16(), p.u32()) {
                    h2.settings.push((id, value));
                }
            }
            FRAME_WINDOW_UPDATE if frame.stream == 0 && h2.window_update.is_none() => {
                h2.window_update = Reader::new(frame.payload).u32().map(|v| v & 0x7fff_ffff);
            }
            FRAME_PRIORITY => {
                let mut p = Reader::new(frame.payload);
                if let (Some(dependency), Some(weight)) = (p.u32(), p.u8()) {
                    h2.priorities.push(format!(
                        "{}:{}:{}:{}",
                        frame.stream,
                        dependency >> 31,
                        dependency & 0x7fff_ffff,
                        u16::from(weight) + 1,
                    ));
                }
            }
            _ => {}
        }
    }
    h2.fingerprint = fingerprint(&h2);
    Some(h2)
}

/// `settings|window_update|priorities`: settings as `id:value` joined by `;`, the window update
/// increment or `00` when none was sent, and priorities joined by `,` or `0` when none were sent
/// (the layout of the Akamai HTTP/2 fingerprint, without its pseudo-header part).
/// A PRIORITY weight is written as the weight it means, 1 to 256 (the byte sent plus one).
fn fingerprint(h2: &H2) -> String {
    let settings = h2
        .settings
        .iter()
        .map(|(id, value)| format!("{id}:{value}"))
        .collect::<Vec<_>>()
        .join(";");
    let window = h2
        .window_update
        .map_or_else(|| "00".to_string(), |v| v.to_string());
    let priorities = if h2.priorities.is_empty() {
        "0".to_string()
    } else {
        h2.priorities.join(",")
    };
    format!("{settings}|{window}|{priorities}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fuzz::Rng;

    const FRAME_HEADER: usize = 9;

    fn frame(ty: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let len = u32::try_from(payload.len()).unwrap().to_be_bytes();
        let mut f = vec![len[1], len[2], len[3], ty, flags];
        f.extend_from_slice(&stream.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    fn settings(params: &[(u16, u32)]) -> Vec<u8> {
        let mut p = Vec::new();
        for (id, v) in params {
            p.extend_from_slice(&id.to_be_bytes());
            p.extend_from_slice(&v.to_be_bytes());
        }
        frame(FRAME_SETTINGS, 0, 0, &p)
    }

    fn chrome() -> (Vec<u8>, usize) {
        let mut b = PREFACE.to_vec();
        b.extend(settings(&[(1, 65536), (2, 0), (4, 6291456), (6, 262144)]));
        b.extend(frame(FRAME_WINDOW_UPDATE, 0, 0, &15663105u32.to_be_bytes()));
        let before = b.len();
        b.extend(frame(
            FRAME_HEADERS,
            0x25,
            1,
            &[0x80, 0, 0, 0, 0xff, 0x82, 0x84],
        ));
        (b, before)
    }

    fn decode_hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn chrome_like_preface() {
        let (b, before) = chrome();
        assert_eq!(
            h2_preface_progress(&b),
            PrefaceProgress::Complete { len: before }
        );
        let h2 = parse_h2_preface(&b).unwrap();
        assert_eq!(h2.settings, [(1, 65536), (2, 0), (4, 6291456), (6, 262144)]);
        assert_eq!(h2.window_update, Some(15663105));
        assert!(h2.priorities.is_empty());
        assert_eq!(h2.fingerprint, "1:65536;2:0;4:6291456;6:262144|15663105|0");
    }

    #[test]
    fn curl_preface_captured_locally() {
        let path = format!(
            "{}/tests/fixtures/h2_curl_prior_knowledge.hex",
            env!("CARGO_MANIFEST_DIR")
        );
        let b = decode_hex(std::fs::read_to_string(path).unwrap().trim());
        let PrefaceProgress::Complete { len } = h2_preface_progress(&b) else {
            panic!("incomplete");
        };
        assert_eq!(b.get(len + 3), Some(&FRAME_HEADERS));
        let h2 = parse_h2_preface(&b).unwrap();
        assert_eq!(h2.settings, [(3, 100), (4, 10485760), (2, 0)]);
        assert_eq!(h2.window_update, Some(1048510465));
        assert_eq!(h2.fingerprint, "3:100;4:10485760;2:0|1048510465|0");
    }

    #[test]
    fn priorities_and_missing_window_update() {
        let mut b = PREFACE.to_vec();
        b.extend(settings(&[(1, 65536), (3, 1000), (4, 6291456)]));
        b.extend(frame(FRAME_SETTINGS, FLAG_ACK, 0, &[]));
        b.extend(frame(FRAME_WINDOW_UPDATE, 0, 3, &100u32.to_be_bytes()));
        b.extend(frame(FRAME_PRIORITY, 0, 3, &[0, 0, 0, 0, 200]));
        b.extend(frame(FRAME_PRIORITY, 0, 5, &[0x80, 0, 0, 3, 100]));
        b.extend(frame(FRAME_HEADERS, 0x05, 13, &[0x82]));
        let h2 = parse_h2_preface(&b).unwrap();
        assert_eq!(h2.window_update, None);
        assert_eq!(h2.priorities, ["3:0:0:201", "5:1:3:101"]);
        assert_eq!(
            h2.fingerprint,
            "1:65536;3:1000;4:6291456|00|3:0:0:201,5:1:3:101"
        );
    }

    #[test]
    fn progress_at_every_split() {
        let (b, before) = chrome();
        for cut in 0..b.len() {
            let want = if cut < before + FRAME_HEADER {
                PrefaceProgress::NeedMore
            } else {
                PrefaceProgress::Complete { len: before }
            };
            assert_eq!(h2_preface_progress(&b[..cut]), want, "cut {cut}");
            let parsed = parse_h2_preface(&b[..cut]);
            assert_eq!(parsed.is_some(), cut >= PREFACE.len(), "cut {cut}");
        }
    }

    #[test]
    fn not_h2() {
        assert_eq!(
            h2_preface_progress(b"GET / HTTP/1.1\r\n"),
            PrefaceProgress::NotH2
        );
        assert_eq!(
            h2_preface_progress(b"PRI * HTTP/1.1"),
            PrefaceProgress::NotH2
        );
        assert_eq!(h2_preface_progress(b"PRI"), PrefaceProgress::NeedMore);
        assert_eq!(parse_h2_preface(b"GET / HTTP/1.1\r\n\r\n"), None);
    }

    #[test]
    fn gives_up_after_sixteen_kib() {
        let mut b = PREFACE.to_vec();
        b.extend(settings(&[(4, 1)]));
        let first = b.len();
        b.extend(frame(0x0, 0, 1, &[0; 20000]));
        assert_eq!(h2_preface_progress(&b[..10000]), PrefaceProgress::NeedMore);
        assert_eq!(
            h2_preface_progress(&b[..EXAMINE_LIMIT]),
            PrefaceProgress::Complete { len: first }
        );
        let mut many = PREFACE.to_vec();
        while many.len() < EXAMINE_LIMIT + 100 {
            many.extend(frame(0x0, 0, 1, &[0; 1000]));
        }
        let PrefaceProgress::Complete { len } = h2_preface_progress(&many) else {
            panic!("not complete");
        };
        assert!(len >= EXAMINE_LIMIT);
        assert_eq!(parse_h2_preface(&many).unwrap().settings, []);
    }

    #[test]
    fn noise_is_safe() {
        let (chrome, _) = chrome();
        let mut rng = Rng::new(99);
        for _ in 0..3000 {
            let mut b = chrome.clone();
            for _ in 0..1 + rng.below(4) {
                let i = PREFACE.len() + rng.below(b.len() - PREFACE.len());
                b[i] = rng.byte();
            }
            let cut = rng.below(b.len() + 1);
            let _ = h2_preface_progress(&b[..cut]);
            let _ = parse_h2_preface(&b[..cut]);
        }
    }
}
