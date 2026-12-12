//! The page every hosted site answers at [`PATH`]: what this server records about a visit.
//!
//! The server writes it, not the site, so it describes what the server does and changes
//! with it. A site's own pages link here. It is only answered for sites this server serves
//! from files: nothing here is true of a site that sets its own cookies.

use http::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderValue};
use http::{Response, StatusCode};

use crate::record::{Body, full};

pub const PATH: &str = "/-/privacy";

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// What the page says about the recorder ([`crate::hand`]) on a site whose pages load it.
const HAND: &str = r#"
<h2>How the pointer moved and the page was scrolled</h2>
<p>Pages on this site load one small script from this site itself. While a page is open it notes how the pointer moved, how the page was scrolled and where it was clicked or tapped, each with its timing, and sends that to this server. Software that reads web pages rarely moves the way a hand does, so this is how the site's owner tells readers from machines. It is used for nothing else, and never to recognise a person.</p>
<ul>
<li>Nothing you type is recorded. The only keys noted are the ones that scroll a page, such as the space bar and the arrow keys, and never inside a form field.</li>
<li>The size of the window is noted, and whether the browser itself says that software is driving it.</li>
<li>The script stores nothing in your browser and sends nothing to anyone else.</li>
<li>The recording is kept under the same scrambled mark as the rest of the visit, so it cannot be tied to your address or to another day.</li>
</ul>
"#;

/// The page as HTML for the site answering on `host`; `hand` says whether that site's pages
/// load the recorder. The page itself loads nothing: no script, no stylesheet, no font, no
/// image.
pub fn html(host: &str, hand: bool) -> String {
    let host = escape(host);
    let hand = if hand { HAND } else { "" };
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex">
<meta name="color-scheme" content="light dark">
<title>What {host} records</title>
<style>
body{{margin:0;font:17px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:CanvasText;background:Canvas}}
main{{max-width:40rem;margin:0 auto;padding:2.5rem 1.25rem 4rem}}
h1{{font-size:1.75rem;line-height:1.2;margin:0 0 .75rem}}
h2{{font-size:1.15rem;margin:2.25rem 0 .5rem}}
p,ul{{margin:.6rem 0}}
ul{{padding-left:1.25rem}}
li{{margin:.35rem 0}}
a{{color:LinkText}}
.lede{{font-size:1.1rem}}
.small{{font-size:.9rem;opacity:.75;margin-top:2.5rem}}
</style>
</head>
<body>
<main>
<p><a href="/">&larr; {host}</a></p>
<h1>What this site records</h1>
<p class="lede">{host} runs on a server its owner operates. A web server sees every request a browser sends it. This page says what this one keeps, and what it does not.</p>

<h2>Your IP address is not kept</h2>
<p>The server knows your address only while your browser is connected, because that is how a page reaches you. When the connection closes the address is gone. It is not written to a record, a log or a file.</p>
<p>Four things worked out from it are kept in its place:</p>
<ul>
<li>the city, time zone and internet provider it points to;</li>
<li>the block it belongs to: the address with its last part removed, which hundreds of addresses share;</li>
<li>for a visitor that says it is a search engine or an AI crawler, whether it really came from that company's published addresses;</li>
<li>a scrambled mark that lets your requests be counted as one visit. The key that makes the marks is destroyed every day, so a mark cannot be turned back into an address, and one day's visit cannot be tied to the next.</li>
</ul>

<h2>What is kept about each request</h2>
<ul>
<li>the time, and the page or file that was asked for;</li>
<li>what your browser sent with the request, such as its name and version, its languages, and the page that linked you here if there was one;</li>
<li>technical details of the connection, such as the encryption your browser offered, how long the answer took and how long the connection stayed open.</li>
</ul>
{hand}
<h2>No cookies, nothing that follows you</h2>
<p>This server sets no cookies on this site, stores nothing in your browser and keeps no mark that lasts from one day to the next. It does not know that you came back.</p>

<h2>Who sees the records</h2>
<p>Only the person who runs this site. The records are kept on the server and in the storage service it uses. They are not sold, not passed to anyone else and not used for advertising. They show which pages are read, where readers come from, and which requests come from machines instead of people.</p>

<h2>Other companies</h2>
<p>This page covers this server only. If a page here loads something from another company, or you follow a link to one, for example to pay, that company sees your request and its own policy applies.</p>

<p class="small">The server writes this page itself. Its <a href="https://github.com/derekbreden/door#a-visitors-address-is-not-kept">source code is public</a>.</p>
</main>
</body>
</html>
"#
    )
}

pub fn respond(host: &str, hand: bool) -> Response<Body> {
    let mut response = Response::new(full(html(host, hand)));
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_names_the_site_and_loads_nothing() {
        for hand in [false, true] {
            let page = html("books.example", hand);
            assert!(page.contains("<title>What books.example records</title>"));
            assert!(page.contains("Your IP address is not kept"));
            for load in [
                "<script", "<link", "<img", "<iframe", "@import", "url(", " src=",
            ] {
                assert!(
                    !page.contains(load),
                    "the page must not load anything: {load}"
                );
            }
        }
    }

    #[test]
    fn the_recorder_is_described_only_where_pages_load_it() {
        let with = html("books.example", true);
        assert!(with.contains("How the pointer moved and the page was scrolled"));
        assert!(with.contains("Nothing you type is recorded"));
        let without = html("books.example", false);
        assert!(!without.contains("pointer"));
        assert!(!without.contains("{hand}") && !with.contains("{hand}"));
    }

    #[test]
    fn a_host_cannot_inject_markup() {
        let page = html("<script>alert(1)</script>\"'&", true);
        assert!(!page.contains("<script>"));
        assert!(page.contains("&lt;script&gt;alert(1)&lt;/script&gt;&quot;&#39;&amp;"));
    }

    #[test]
    fn it_is_answered_as_a_cacheable_html_page() {
        let response = respond("books.example", true);
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(CONTENT_TYPE).unwrap(),
            "text/html; charset=utf-8"
        );
        assert!(response.headers().contains_key(CACHE_CONTROL));
        assert_eq!(PATH, "/-/privacy");
    }
}
