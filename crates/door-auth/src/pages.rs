//! The sign-in, enrolment and devices pages: self-contained HTML with one inline style and at
//! most one inline script, both allowed by a per-response nonce.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

use crate::crypto::{b64, random_bytes};

/// HTML-escapes text for element content and quoted attribute values.
pub(crate) fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

const STYLE: &str = r#"
:root{color-scheme:light dark;--bg:#f6f6f4;--card:#fff;--fg:#1b1b1b;--muted:#666;--line:#e3e3df;--accent:#0b57d0;--accent-fg:#fff;--bad:#b3261e;--good:#1e7a34}
@media (prefers-color-scheme:dark){:root{--bg:#121212;--card:#1d1d1d;--fg:#ececec;--muted:#a0a0a0;--line:#333;--accent:#8ab4f8;--accent-fg:#0b1a33;--bad:#f2b8b5;--good:#8fd19e}}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;min-height:100vh;background:var(--bg);color:var(--fg);font:17px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;display:flex;justify-content:center;padding:max(24px,env(safe-area-inset-top)) 16px 32px}
main{width:100%;max-width:440px}
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:24px;margin-top:8vh}
h1{font-size:1.45rem;margin:0 0 8px}
h2{font-size:1.05rem;margin:24px 0 8px}
p{margin:0 0 16px}
.muted{color:var(--muted);font-size:.93rem}
button,.button{appearance:none;display:block;width:100%;border:0;border-radius:12px;padding:15px 16px;font:inherit;font-weight:600;background:var(--accent);color:var(--accent-fg);cursor:pointer;text-align:center;text-decoration:none}
button.secondary{background:transparent;color:var(--accent);border:1px solid var(--line)}
button.danger{background:transparent;color:var(--bad);border:1px solid var(--line);padding:8px 12px;width:auto;font-size:.9rem}
button:disabled{opacity:.55;cursor:default}
label{display:block;font-weight:600;margin:0 0 6px}
input[type=text],input[type=password]{width:100%;font:inherit;padding:12px;border-radius:10px;border:1px solid var(--line);background:var(--bg);color:var(--fg);margin:0 0 16px}
#msg{min-height:1.5em;margin:16px 0 0}
#msg.bad{color:var(--bad)}
#msg.good{color:var(--good)}
ul.keys{list-style:none;padding:0;margin:0}
ul.keys li{display:flex;gap:12px;align-items:center;justify-content:space-between;border-top:1px solid var(--line);padding:12px 0}
ul.keys li:first-child{border-top:0}
.k-name{font-weight:600;word-break:break-word}
.qr{background:#fff;border-radius:12px;padding:12px;margin:0 auto 16px;max-width:280px}
.qr svg{display:block;width:100%;height:auto}
.link{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.82rem;word-break:break-all;background:var(--bg);border:1px solid var(--line);border-radius:10px;padding:10px;margin:0 0 16px;user-select:all;-webkit-user-select:all}
form{margin:0}
[hidden]{display:none!important}
.spaced{margin-top:20px}
.row{display:flex;gap:8px;margin-top:16px}
.row form{flex:1}
"#;

/// The one script. It reads what to do from `data-` attributes on `<main>`.
const SCRIPT: &str = r#"
(function(){
"use strict";
var main=document.querySelector("main");
var btn=document.getElementById("go");
var msg=document.getElementById("msg");
function say(t,kind){msg.textContent=t;msg.className=kind||"";}
function toBytes(s){s=s.replace(/-/g,"+").replace(/_/g,"/");while(s.length%4)s+="=";var b=atob(s),u=new Uint8Array(b.length);for(var i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u.buffer;}
function toB64(buf){if(!buf)return null;var u=new Uint8Array(buf),s="";for(var i=0;i<u.length;i++)s+=String.fromCharCode(u[i]);return btoa(s).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");}
function post(path,body){return fetch(path,{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json","Accept":"application/json"},body:JSON.stringify(body||{})}).then(function(r){return r.json().catch(function(){return {};}).then(function(j){if(!r.ok){throw new Error(j.error||("The server answered "+r.status+"."));}return j;});});}
function explain(e){
 var n=e&&e.name;
 if(n==="NotAllowedError")return "That was cancelled or timed out. Try again when you are ready.";
 if(n==="InvalidStateError")return "This device already has a passkey for this site. Use Sign in instead.";
 if(n==="SecurityError")return "This page's address does not match the site's passkey settings.";
 if(n==="NotSupportedError")return "This device cannot make a passkey here.";
 if(n==="AbortError")return "That was stopped before it finished. Try again.";
 return (e&&e.message)||"Something went wrong. Try again.";
}
if(!window.PublicKeyCredential||!navigator.credentials){
 btn.disabled=true;
 say("This browser does not support passkeys. Use Safari or Chrome on your iPhone, iPad or Mac.","bad");
 return;
}
var mode=main.getAttribute("data-mode");
function signIn(){
 return post("/-/auth/signin/start",{}).then(function(o){
  var pk=o.publicKey;
  pk.challenge=toBytes(pk.challenge);
  (pk.allowCredentials||[]).forEach(function(c){c.id=toBytes(c.id);});
  return navigator.credentials.get({publicKey:pk});
 }).then(function(c){
  if(!c)throw new Error("No passkey was chosen.");
  var r=c.response;
  return post("/-/auth/signin/finish",{credential:{id:c.id,rawId:toB64(c.rawId),type:c.type,
   response:{authenticatorData:toB64(r.authenticatorData),clientDataJSON:toB64(r.clientDataJSON),signature:toB64(r.signature),userHandle:toB64(r.userHandle)},
   extensions:(c.getClientExtensionResults?c.getClientExtensionResults():{})},next:main.getAttribute("data-next")||"/"});
 });
}
var ticket=null;
if(mode==="enrol"){
 // The ticket rides in the URL fragment, which browsers never send to the server.
 var m=/^#ticket=([A-Za-z0-9_-]{43})$/.exec(location.hash||"");
 if(m){ticket=m[1];history.replaceState(null,"",location.pathname);}
 var show=ticket?"ticket":(main.getAttribute("data-first")==="1"?"code":"closed");
 Array.prototype.forEach.call(document.querySelectorAll("[data-show]"),function(el){
  el.hidden=el.getAttribute("data-show").split(" ").indexOf(show)<0;
 });
 if(show==="closed")return;
}
function enrol(){
 var label=(document.getElementById("label")||{}).value||"";
 var body={label:label};
 if(ticket){body.ticket=ticket;}
 else{
  var code=((document.getElementById("code")||{}).value||"").trim();
  if(!code)return Promise.reject(new Error("Paste the setup code first."));
  body.code=code;
 }
 return post("/-/auth/enrol/start",body).then(function(o){
  var pk=o.publicKey;
  pk.challenge=toBytes(pk.challenge);
  pk.user.id=toBytes(pk.user.id);
  (pk.excludeCredentials||[]).forEach(function(c){c.id=toBytes(c.id);});
  return navigator.credentials.create({publicKey:pk});
 }).then(function(c){
  if(!c)throw new Error("No passkey was made.");
  var r=c.response;
  return post("/-/auth/enrol/finish",{credential:{id:c.id,rawId:toB64(c.rawId),type:c.type,
   response:{attestationObject:toB64(r.attestationObject),clientDataJSON:toB64(r.clientDataJSON),transports:(r.getTransports?r.getTransports():null)},
   extensions:(c.getClientExtensionResults?c.getClientExtensionResults():{})}});
 });
}
btn.addEventListener("click",function(){
 btn.disabled=true;
 say(mode==="enrol"?"Follow the prompt to make your passkey…":"Follow the prompt to sign in…");
 (mode==="enrol"?enrol():signIn()).then(function(j){
  say(mode==="enrol"?"Passkey saved. Opening the site…":"Signed in. Opening the site…","good");
  location.replace(j.next||"/");
 }).catch(function(e){say(explain(e),"bad");btn.disabled=false;});
});
})();
"#;

/// Builds a full HTML response with the security headers and a fresh nonce.
pub(crate) fn page(
    status: StatusCode,
    title: &str,
    main_attrs: &str,
    body: &str,
    script: bool,
) -> Response {
    let nonce = random_bytes::<18>().map(|b| b64(&b)).unwrap_or_default();
    let script_tag = if script && !nonce.is_empty() {
        format!("<script nonce=\"{nonce}\">{SCRIPT}</script>")
    } else {
        String::new()
    };
    let html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1,viewport-fit=cover\">\
<meta name=\"robots\" content=\"noindex,nofollow\">\
<title>{title}</title><style nonce=\"{nonce}\">{STYLE}</style></head>\
<body><main{main_attrs}><div class=\"card\">{body}</div></main>{script_tag}</body></html>",
        title = esc(title),
    );
    let csp = format!(
        "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; \
img-src data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    );
    let mut resp = (status, html).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    if let Ok(v) = HeaderValue::from_str(&csp) {
        h.insert(header::CONTENT_SECURITY_POLICY, v);
    }
    resp
}

pub(crate) fn sign_in(next: &str) -> Response {
    let body = "<h1>Sign in</h1>\
<p>This site is private. Sign in with Face ID or Touch ID.</p>\
<button id=\"go\" type=\"button\">Sign in with Face ID or Touch ID</button>\
<p id=\"msg\" role=\"status\" aria-live=\"polite\"></p>";
    page(
        StatusCode::OK,
        "Sign in",
        &format!(" data-mode=\"signin\" data-next=\"{}\"", esc(next)),
        body,
        true,
    )
}

/// The one enrolment page. Which part shows is decided in the browser: with a `#ticket=`
/// fragment it adds a device; otherwise, while no passkey exists, it asks for the setup code.
/// Neither secret ever appears in a URL the server sees.
pub(crate) fn enrol(label_guess: &str, first: bool) -> Response {
    let attr = format!(" data-mode=\"enrol\" data-first=\"{}\"", u8::from(first));
    let body = format!(
        "<div data-show=\"code\" hidden><h1>Create your passkey</h1><p>This makes the first \
passkey for this site. After this, you sign in with Face ID or Touch ID.</p>\
<label for=\"code\">Setup code</label>\
<input id=\"code\" type=\"password\" autocomplete=\"off\" autocapitalize=\"off\" spellcheck=\"false\"></div>\
<div data-show=\"ticket\" hidden><h1>Add this device</h1><p>This makes a passkey on this \
device so you can sign in here with Face ID or Touch ID.</p></div>\
<div data-show=\"closed\" hidden><h1>This link does not work</h1>\
<p>It may have expired, been used already, or been typed wrong.</p>\
<p class=\"muted\">On a device that is already signed in, open Devices and make a new link.</p></div>\
<div data-show=\"code ticket\" hidden><label for=\"label\">Name for this passkey</label>\
<input id=\"label\" type=\"text\" maxlength=\"60\" autocomplete=\"off\" value=\"{}\">\
<button id=\"go\" type=\"button\">Create passkey</button></div>\
<p id=\"msg\" role=\"status\" aria-live=\"polite\"></p>",
        esc(label_guess)
    );
    page(StatusCode::OK, "Create passkey", &attr, &body, true)
}

pub(crate) fn message(status: StatusCode, title: &str, text: &str) -> Response {
    page(
        status,
        title,
        "",
        &format!("<h1>{}</h1><p>{}</p>", esc(title), esc(text)),
        false,
    )
}

pub(crate) struct DeviceRow {
    pub id: String,
    pub label: String,
    pub created: u64,
    pub last_used: Option<u64>,
    pub current: bool,
}

pub(crate) fn devices(rows: &[DeviceRow], link: Option<(&str, &str)>) -> Response {
    let mut body = String::from("<h1>Devices</h1>");
    if let Some((url, svg)) = link {
        body.push_str(&format!(
            "<h2>Add a device</h2>\
<p>Open this link on the new device, or scan the code with its camera. \
It works once, within 15 minutes.</p>\
<div class=\"qr\" role=\"img\" aria-label=\"QR code for the link\">{svg}</div>\
<div class=\"link\">{}</div>",
            esc(url)
        ));
    }
    body.push_str("<h2>Passkeys</h2><ul class=\"keys\">");
    for r in rows {
        let used = r
            .last_used
            .map(format_time)
            .unwrap_or_else(|| "never".to_string());
        let this = if r.current { " · this sign-in" } else { "" };
        let remove = if rows.len() > 1 {
            format!(
                "<form method=\"post\" action=\"/-/auth/devices/remove\">\
<input type=\"hidden\" name=\"id\" value=\"{}\">\
<button class=\"danger\" type=\"submit\">Remove</button></form>",
                esc(&r.id)
            )
        } else {
            String::new()
        };
        body.push_str(&format!(
            "<li><div><div class=\"k-name\">{}</div>\
<div class=\"muted\">Added {} · last used {}{this}</div></div>{remove}</li>",
            esc(&r.label),
            format_time(r.created),
            used,
        ));
    }
    body.push_str("</ul>");
    if rows.len() <= 1 {
        body.push_str(
            "<p class=\"muted\">The last passkey cannot be removed; add another device first.</p>",
        );
    }
    body.push_str(
        "<form method=\"post\" action=\"/-/auth/devices/link\" class=\"spaced\">\
<button type=\"submit\">Make a link for a new device</button></form>\
<div class=\"row\"><form method=\"post\" action=\"/-/auth/signout\">\
<button class=\"secondary\" type=\"submit\">Sign out</button></form>\
<form method=\"post\" action=\"/-/auth/signout-everywhere\">\
<button class=\"secondary\" type=\"submit\">Sign out everywhere</button></form></div>",
    );
    page(StatusCode::OK, "Devices", "", &body, false)
}

/// Renders `text` as a QR code in inline SVG, black on white so phones can read it in dark mode.
pub(crate) fn qr_svg(text: &str) -> Option<String> {
    use qrcode::render::svg;
    let code = qrcode::QrCode::with_error_correction_level(text, qrcode::EcLevel::M).ok()?;
    let image = code
        .render::<svg::Color>()
        .min_dimensions(240, 240)
        .dark_color(svg::Color("#000"))
        .light_color(svg::Color("#fff"))
        .build();
    let start = image.find("<svg")?;
    image.get(start..).map(str::to_string)
}

/// `YYYY-MM-DD HH:MM UTC` from unix seconds.
pub(crate) fn format_time(unix: u64) -> String {
    let secs = i64::try_from(unix).unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Howard Hinnant's days-to-civil.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        rem / 3600,
        (rem % 3600) / 60
    )
}

/// A friendly default name for a new passkey, guessed from the browser's User-Agent.
pub(crate) fn guess_label(user_agent: &str) -> &'static str {
    if user_agent.contains("iPhone") {
        "iPhone"
    } else if user_agent.contains("iPad") {
        "iPad"
    } else if user_agent.contains("Macintosh") {
        // iPadOS Safari also says Macintosh; the owner can rename it.
        "Mac"
    } else if user_agent.contains("Android") {
        "Android"
    } else if user_agent.contains("Windows") {
        "Windows"
    } else {
        "Passkey"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes() {
        assert_eq!(
            esc("<a href=\"x\">'&'</a>"),
            "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;"
        );
    }

    #[test]
    fn dates() {
        assert_eq!(format_time(0), "1970-01-01 00:00 UTC");
        assert_eq!(format_time(1_765_456_200), "2025-12-11 12:30 UTC");
    }

    #[test]
    fn qr_is_inline_svg() {
        let svg = qr_svg("https://example.com/-/auth/enrol#ticket=abc").expect("qr");
        assert!(svg.starts_with("<svg"));
        assert!(svg.ends_with("</svg>"));
    }
}
