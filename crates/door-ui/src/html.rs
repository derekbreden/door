//! The page frame, the stylesheet, the script, and small shared components.

use std::fmt::Write as _;

use crate::db::{Range, Site};
use crate::fmt::{ago, esc, int, url};

pub const CSS: &str = r#"
:root{--bg:#f4f4f1;--card:#fff;--text:#17181b;--muted:#62666e;--faint:#8b8f97;--line:#e3e3de;--soft:#ecece7;
--accent:#2b5fe3;--people:#2b5fe3;--browser:#0b8bb5;--machine:#a6a9b0;--ai-user:#5b21b6;--ai-search:#8b5cf6;--ai-train:#c4b0fa;
--preview:#13897c;--ai:#7b1fa2;--probe:#e8590c;--bad:#c2341f;--good:#17803d;--radius:14px;color-scheme:light dark}
@media (prefers-color-scheme:dark){:root{--bg:#0f1012;--card:#1a1b1f;--text:#ecedf0;--muted:#a3a7af;--faint:#767a83;
--line:#2a2c32;--soft:#24262b;--accent:#7aa2ff;--people:#7aa2ff;--browser:#58c4e6;--machine:#5d6169;--ai-user:#d4c2ff;--ai-search:#a184f5;
--ai-train:#6446c0;--preview:#3fc7b4;--ai:#b24bd6;--probe:#e76624;--bad:#ff7a66;--good:#4bd683}}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--text);font:16px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,Roboto,"Helvetica Neue",sans-serif}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
h1{font-size:26px;line-height:1.2;margin:0;letter-spacing:-.02em}
h2{font-size:17px;margin:0 0 4px;letter-spacing:-.01em}
h3{font-size:15px;margin:14px 0 6px}
p{margin:6px 0}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px}
.muted{color:var(--muted)}
.faint{color:var(--faint)}
.small{font-size:13.5px}
.num{font-variant-numeric:tabular-nums}
.top{position:sticky;top:0;z-index:10;background:var(--bg);border-bottom:1px solid var(--line)}
.top .row{display:flex;flex-wrap:wrap;align-items:center;gap:6px 12px;max-width:1180px;margin:0 auto;padding:10px 16px 0}
.brand{font-weight:700;color:var(--text);font-size:17px;flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.brand:hover{text-decoration:none}
nav.pages{order:3;width:100%;display:flex;gap:2px;overflow-x:auto;scrollbar-width:none;margin:0 -8px;padding:0 0 8px}
nav.pages::-webkit-scrollbar{display:none}
nav.pages a{padding:6px 11px;border-radius:999px;color:var(--muted);white-space:nowrap;font-size:15px}
nav.pages a:hover{text-decoration:none;color:var(--text)}
nav.pages a.on{background:var(--text);color:var(--bg)}
.menu{position:relative}
.menu summary{list-style:none;cursor:pointer;padding:6px 12px;border:1px solid var(--line);border-radius:999px;font-size:14px;background:var(--card);white-space:nowrap;max-width:46vw;overflow:hidden;text-overflow:ellipsis}
.menu summary::-webkit-details-marker{display:none}
.menu summary:after{content:" ▾";color:var(--faint)}
.menu .pop{position:absolute;right:0;top:calc(100% + 6px);background:var(--card);border:1px solid var(--line);border-radius:12px;padding:6px;min-width:220px;max-height:70vh;overflow:auto;box-shadow:0 12px 32px rgba(0,0,0,.18);z-index:20}
.menu .pop a{display:block;padding:9px 12px;border-radius:8px;color:var(--text);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.menu .pop a:hover,.menu .pop a.on{background:var(--soft);text-decoration:none}
main{max-width:1180px;margin:0 auto;padding:18px 16px 8px}
.head{display:flex;flex-wrap:wrap;align-items:flex-end;justify-content:space-between;gap:12px;margin-bottom:16px}
.head p{margin:4px 0 0;color:var(--muted)}
.seg{display:inline-flex;background:var(--soft);border-radius:11px;padding:3px;gap:2px;max-width:100%;overflow-x:auto}
.seg a{padding:6px 11px;border-radius:8px;color:var(--muted);font-size:14px;white-space:nowrap}
.seg a:hover{text-decoration:none;color:var(--text)}
.seg a.on{background:var(--card);color:var(--text);font-weight:600;box-shadow:0 1px 2px rgba(0,0,0,.12)}
.tiles{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}
.tile{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:13px 14px 12px;color:var(--text);display:block;min-width:0}
a.tile:hover{text-decoration:none;border-color:var(--faint)}
.tile .n{font-size:30px;font-weight:700;letter-spacing:-.03em;line-height:1.1;font-variant-numeric:tabular-nums}
.tile .l{font-size:14px;color:var(--muted);margin-top:4px;line-height:1.3}
.tile .d{font-size:12.5px;color:var(--faint);margin-top:4px}
.tile .d.up{color:var(--good)}.tile .d.down{color:var(--bad)}
.tile.lead .n{color:var(--people)}
.card{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:16px;margin-top:14px;min-width:0}
.card>h2+p{margin-top:0}
.card .sub{color:var(--muted);font-size:14px;margin:0 0 10px}
.cols{display:grid;grid-template-columns:minmax(0,1fr);gap:0 14px}
.legend{display:flex;flex-wrap:wrap;gap:4px 14px;list-style:none;margin:8px 0 0;padding:0;font-size:13.5px;color:var(--muted)}
.legend b{color:var(--text);font-weight:600}
.sw{display:inline-block;width:10px;height:10px;border-radius:3px;margin-right:6px;vertical-align:-1px}
.chart{position:relative;margin-top:12px;padding-left:0}
.chart svg{display:block;width:100%;height:180px;overflow:visible}
.chart .y{position:absolute;left:0;font-size:11.5px;color:var(--faint);background:var(--card);padding:0 4px 0 0;line-height:1;transform:translateY(-50%)}
.chart .y0{top:0}.chart .y1{top:90px}
.xl{display:flex;justify-content:space-between;font-size:12px;color:var(--faint);margin-top:6px;gap:6px}
.grid{stroke:var(--line);stroke-width:1;stroke-dasharray:3 3}
.axis{stroke:var(--faint);stroke-width:1}
.hit{fill:transparent}.hit:hover{fill:var(--text);fill-opacity:.06}
.track{fill:var(--soft)}
.f-people{fill:var(--people)}.f-browser{fill:var(--browser)}.f-machine{fill:var(--machine)}.f-ai-user{fill:var(--ai-user)}.f-ai-search{fill:var(--ai-search)}
.f-ai-train{fill:var(--ai-train)}.f-preview{fill:var(--preview)}.f-bad{fill:var(--bad)}.f-good{fill:var(--good)}
.b-people{background:var(--people)}.b-browser{background:var(--browser)}.b-machine{background:var(--machine)}.b-ai-user{background:var(--ai-user)}.b-ai-search{background:var(--ai-search)}
.b-ai-train{background:var(--ai-train)}
.f-c2{fill:color-mix(in srgb,var(--people) 50%,var(--card))}.f-c3{fill:color-mix(in srgb,var(--people) 35%,var(--card))}
.b-c2{background:color-mix(in srgb,var(--people) 50%,var(--card))}.b-c3{background:color-mix(in srgb,var(--people) 35%,var(--card))}.b-preview{background:var(--preview)}.b-bad{background:var(--bad)}.b-good{background:var(--good)}
svg.bar{display:block;width:100%;height:4px;margin-top:6px;border-radius:2px}
svg.share{display:block;width:100%;height:14px;border-radius:4px;margin-top:6px}
.histo svg{display:block;width:100%;height:84px}
.hl{display:flex;font-size:12px;color:var(--muted);font-variant-numeric:tabular-nums}
.hl span{flex:1;text-align:center;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;padding:2px 1px}
.hl.lbl span{color:var(--faint)}
.ranges{margin:0 0 12px}
.card.lead{margin-top:0}
.card.lead h1{font-size:21px;margin:0 0 4px;letter-spacing:-.01em}
.lede{margin:22px 0 10px;color:var(--muted)}
.ll{margin:6px 0 2px}.ll li{display:flex;align-items:center}.ll li b{margin-left:5px}
svg.key{width:24px;height:10px;margin-right:6px;flex:none;overflow:visible}
.lc{margin:10px 0 0 34px;position:relative}
.lc .plot{position:relative;height:190px;touch-action:pan-y;cursor:crosshair;outline:none}
.lc .plot:focus-visible{box-shadow:0 0 0 2px var(--accent);border-radius:4px}
.lc.sm{margin-top:8px}.lc.sm .plot{height:76px}
.lc svg{display:block;width:100%;height:100%;overflow:visible}
.lg{stroke:var(--line);stroke-width:1;vector-effect:non-scaling-stroke}
.la{stroke:var(--faint);stroke-width:1;vector-effect:non-scaling-stroke}
.ln{fill:none;stroke-width:2;stroke-linejoin:round;stroke-linecap:round;vector-effect:non-scaling-stroke}
.ln-all{stroke:var(--text);stroke-width:2.5}.ln-people{stroke:var(--people)}.ln-browser{stroke:var(--browser);stroke-dasharray:10 3 2 3}
.ln-ai{stroke:var(--ai);stroke-dasharray:7 4}.ln-other{stroke:var(--machine);stroke-width:3;stroke-dasharray:.1 4.5}
.ln-probe{stroke:var(--probe);stroke-dasharray:3 3}
.yv{position:absolute;right:100%;padding-right:6px;font-size:11.5px;line-height:1;color:var(--faint);transform:translateY(-50%);white-space:nowrap;font-variant-numeric:tabular-nums}
.yt{top:0}.ym{top:50%}.yb{top:100%}
.xa{display:grid;grid-auto-flow:column;grid-auto-columns:minmax(0,1fr);margin-top:6px;font-size:12px;color:var(--faint);height:16px}
.xa span{display:flex;justify-content:center;white-space:nowrap;min-width:0}
.xa span:first-child{justify-content:flex-start}@media (max-width:479px){.xa .m{visibility:hidden}}.xa span:last-child{justify-content:flex-end}
.lc .x{position:absolute;top:0;bottom:0;width:1px;background:var(--muted);pointer-events:none;display:none}
.lc .pt{position:absolute;width:9px;height:9px;margin:-4.5px 0 0 -4.5px;border-radius:50%;border:2px solid var(--card);pointer-events:none;display:none;box-sizing:content-box}
.pt-all{background:var(--text)}.pt-people{background:var(--people)}.pt-browser{background:var(--browser)}.pt-ai{background:var(--ai)}.pt-other{background:var(--machine)}.pt-probe{background:var(--probe)}
.lc .tip{position:absolute;top:0;z-index:5;background:var(--card);border:1px solid var(--line);border-radius:10px;box-shadow:0 6px 20px rgba(0,0,0,.16);padding:8px 10px;font-size:13px;line-height:1.35;pointer-events:none;display:none;min-width:150px;white-space:nowrap}
.lc.sm .tip{top:-6px}
.tip .tt{color:var(--muted);font-size:12px;margin-bottom:4px}
.tip div.r{display:flex;align-items:center;gap:6px}.tip b{min-width:3ch;text-align:right;font-variant-numeric:tabular-nums}
.tip .key{width:16px;margin:0}
.lc.on .x,.lc.on .pt,.lc.on .tip,.lc .pt.lone{display:block}
.lc .pt.lone{width:5px;height:5px;margin:-4px 0 0 -4px;border-width:1.5px}
.doms{display:grid;grid-template-columns:minmax(0,1fr);gap:10px;margin-top:12px}
.dom{border:1px solid var(--line);border-radius:12px;padding:12px 12px 8px;min-width:0}
.dh{display:flex;align-items:baseline;gap:10px}
.dn{flex:1;min-width:0;font-weight:650;overflow-wrap:anywhere;color:var(--text)}
.dt{font-weight:700;font-size:18px;font-variant-numeric:tabular-nums;white-space:nowrap}
.ds{font-size:13px;color:var(--muted);margin-top:1px}
.bl{list-style:none;margin:6px 0 0;padding:0}
.bl li{padding:9px 0;border-top:1px solid var(--line);min-width:0}
.bl li:first-child{border-top:0}
.bl .r{display:flex;gap:10px;align-items:baseline;min-width:0}
.bl .k{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bl .k.wrap{white-space:normal;overflow-wrap:anywhere}
.bl .v{font-variant-numeric:tabular-nums;font-weight:650;white-space:nowrap}
.bl .x{font-size:13px;color:var(--muted);margin-top:2px;overflow-wrap:anywhere}
.bl .x .tag{margin-right:4px}
a.k{color:var(--text)}
.tag{display:inline-flex;max-width:100%;overflow:hidden;text-overflow:ellipsis;align-items:center;gap:6px;font-size:12.5px;line-height:1.5;padding:1px 9px 1px 7px;border-radius:999px;background:var(--soft);color:var(--text);white-space:nowrap;vertical-align:1px}
.tag i{width:8px;height:8px;border-radius:50%;flex:none}
.tag.bad{color:var(--bad)}.tag.good{color:var(--good)}
.feed{list-style:none;margin:6px 0 0;padding:0}
.feed li{display:flex;gap:12px;padding:10px 0;border-top:1px solid var(--line);min-width:0}
.feed li:first-child{border-top:0}
.feed .when{flex:none;width:68px;font-size:13px;color:var(--faint);padding-top:2px}
.feed .what{flex:1;min-width:0}
.feed .p{overflow-wrap:anywhere;font-weight:600}
.feed .p .faint,.bl .k .faint{font-weight:400;font-size:14px}
.feed .p a{color:var(--text)}
.feed .who{font-size:13px;color:var(--muted);margin-top:3px;overflow-wrap:anywhere}
.empty{color:var(--muted);padding:22px 8px;text-align:center;font-size:15px}
.scroll{overflow-x:auto;-webkit-overflow-scrolling:touch;margin:0 -4px;padding:0 4px}
table.t{border-collapse:collapse;width:100%;font-size:14px}
table.t th,table.t td{text-align:left;padding:8px 10px 8px 0;border-top:1px solid var(--line);vertical-align:top}
table.t th{font-weight:600;color:var(--muted);font-size:12.5px;border-top:0;white-space:nowrap}
table.t td.n,table.t th.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
table.t td{overflow-wrap:anywhere}
table.t tr.hi td{background:color-mix(in srgb,var(--bad) 10%,transparent)}
dl.kv{display:grid;grid-template-columns:minmax(0,1fr);gap:0;margin:6px 0 0}
dl.kv>div{display:flex;gap:12px;padding:8px 0;border-top:1px solid var(--line);min-width:0}
dl.kv>div:first-child{border-top:0}
dl.kv dt{flex:0 0 38%;color:var(--muted);font-size:14px;overflow-wrap:anywhere}
@media (max-width:639px){dl.kv>div{flex-direction:column;gap:2px;padding:9px 0}dl.kv dt{flex:none;font-size:13px}}
dl.kv dd{margin:0;flex:1;min-width:0;overflow-wrap:anywhere}
.warn{color:var(--bad);font-weight:600}
details.fold{border-top:1px solid var(--line);padding:2px 0}
details.fold:first-of-type{border-top:0}
details.fold>summary{cursor:pointer;padding:10px 0;font-weight:600;list-style:none;display:flex;justify-content:space-between;gap:10px}
details.fold>summary::-webkit-details-marker{display:none}
details.fold>summary:after{content:"+";color:var(--faint);font-weight:400}
details.fold[open]>summary:after{content:"–"}
details.fold>summary .muted{font-weight:400}
details.fold.read{border:0;padding:0}details.fold.read>summary{font-weight:500;font-size:14px;color:var(--accent);padding:6px 0 0;justify-content:flex-start;gap:6px}
details.fold.read>summary:after{color:var(--accent)}
pre{white-space:pre-wrap;overflow-wrap:anywhere;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px;background:var(--soft);padding:12px;border-radius:10px;margin:8px 0;max-height:70vh;overflow:auto}
.timeline{list-style:none;margin:8px 0 0;padding:0 0 0 14px;border-left:2px solid var(--line)}
.timeline li{position:relative;padding:8px 0 10px 10px;min-width:0}
.timeline li:before{content:"";position:absolute;left:-21px;top:14px;width:10px;height:10px;border-radius:50%;background:var(--card);border:2px solid var(--faint)}
.timeline li.page:before{border-color:var(--people);background:var(--people)}
.timeline .t{font-size:12.5px;color:var(--faint)}
.timeline .p{overflow-wrap:anywhere;font-weight:550}
.timeline .m{font-size:13px;color:var(--muted)}
.pillrow{display:flex;flex-wrap:nowrap;overflow-x:auto;scrollbar-width:none;gap:6px;margin:10px -16px;padding:0 16px}.pillrow::-webkit-scrollbar{display:none}
@media (min-width:640px){.pillrow{flex-wrap:wrap;margin:10px 0;padding:0}}
.pill{padding:6px 12px;border-radius:999px;border:1px solid var(--line);color:var(--text);font-size:14px;background:var(--card);white-space:nowrap}
.pill.on{background:var(--text);color:var(--bg);border-color:var(--text)}
.pill:hover{text-decoration:none;border-color:var(--faint)}
.ai3{display:grid;grid-template-columns:minmax(0,1fr);gap:10px}
.ai3 .tile{border-left:5px solid var(--machine)}
.ai3 .tile.ai-user{border-left-color:var(--ai-user)}.ai3 .tile.ai-search{border-left-color:var(--ai-search)}.ai3 .tile.ai-train{border-left-color:var(--ai-train)}
textarea{width:100%;min-height:150px;font:14px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;padding:12px;border-radius:10px;border:1px solid var(--line);background:var(--card);color:var(--text);resize:vertical}
button,.btn{font:inherit;font-size:15px;font-weight:600;padding:9px 18px;border-radius:10px;border:0;background:var(--accent);color:#fff;cursor:pointer}
.err{background:color-mix(in srgb,var(--bad) 12%,var(--card));border:1px solid color-mix(in srgb,var(--bad) 40%,transparent);color:var(--text);padding:12px 14px;border-radius:10px;margin-top:12px;overflow-wrap:anywhere}
.more{margin-top:12px;font-size:14px}
footer{max-width:1180px;margin:0 auto;padding:18px 16px 40px;color:var(--faint);font-size:13px;line-height:1.6}
@media (min-width:640px){.tiles{grid-template-columns:repeat(3,minmax(0,1fr))}.doms{grid-template-columns:repeat(2,minmax(0,1fr))}
.ai3{grid-template-columns:repeat(3,minmax(0,1fr))}dl.kv dt{flex-basis:30%}}
@media (min-width:960px){nav.pages{order:0;width:auto;flex:1;margin:0;padding:0;justify-content:center}.top .row{padding:10px 20px}
.brand{flex:0 1 auto;max-width:260px}.top{padding-bottom:10px}main{padding:24px 20px 8px}footer{padding:18px 20px 40px}
.cols{grid-template-columns:repeat(2,minmax(0,1fr))}.cols>.wide{grid-column:1/-1}.doms{grid-template-columns:repeat(3,minmax(0,1fr))}
dl.kv{grid-template-columns:repeat(2,minmax(0,1fr));column-gap:28px}dl.kv>div:nth-child(2){border-top:0}h1{font-size:30px}}
@media (min-width:1100px){.tiles{grid-template-columns:repeat(6,minmax(0,1fr))}.tiles.four{grid-template-columns:repeat(4,minmax(0,1fr))}}
.hd{margin:6px 0 22px;padding-top:12px;border-top:1px solid var(--line)}
.hd:first-child{border-top:0;padding-top:0}
.hd-head{display:flex;flex-wrap:wrap;gap:6px 10px;align-items:center}
svg.hd-win{display:block;width:100%;height:auto;max-height:340px;margin:8px 0}
.hd-frame{fill:var(--soft);stroke:var(--line);stroke-width:1;vector-effect:non-scaling-stroke}
.hd-path{fill:none;stroke:var(--people);stroke-width:1.75;stroke-linejoin:round;stroke-linecap:round;vector-effect:non-scaling-stroke}
.hd-touch{stroke:var(--preview);stroke-width:3}
.hd-fake{stroke:var(--bad);stroke-dasharray:5 4}
.hd-press{fill:var(--probe);fill-opacity:.75}
.hd-dot{fill:var(--text);display:none}
.hd.playing .hd-dot{display:block}
.hd-play{font:inherit;font-size:14px;padding:6px 14px;border-radius:999px;border:1px solid var(--line);background:var(--card);color:var(--text);cursor:pointer}
.hd-play:hover{border-color:var(--accent)}
svg.hd-time{display:block;width:100%;height:76px;margin-top:10px}
.hd-rule{stroke:var(--line);stroke-width:1;vector-effect:non-scaling-stroke}
.hd-scroll{fill:none;stroke:var(--text);stroke-width:1.5;vector-effect:non-scaling-stroke}
.hd-moving{fill:var(--people)}.hd-touch-fill{fill:var(--preview)}.hd-fake-fill{fill:var(--bad)}
.hd-wheel{fill:var(--ai)}.hd-key{fill:var(--probe)}.hd-hidden{fill:var(--text);fill-opacity:.08}
.hd-keyrow{display:flex;flex-wrap:wrap;gap:4px 14px}
.hd-k{display:inline-block;width:14px;height:8px;margin-right:5px;border-radius:2px;vertical-align:baseline}
.hd-k-scroll{height:2px;background:var(--text);vertical-align:middle}.hd-k-move{background:var(--people)}
.hd-k-wheel{background:var(--ai)}.hd-k-key{background:var(--probe)}.hd-k-hidden{background:var(--text);opacity:.15}
.hd-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(140px,1fr));gap:14px}
.hd-cell{display:block;color:inherit;min-width:0}
.hd-cell:hover{text-decoration:none}
.hd-cell svg.hd-win{max-height:150px;margin:0 0 6px}
.hd-cell .mono{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
"#;

pub const JS: &str = r#"
(function(){
var M=["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"];
function p(n){return n<10?"0"+n:""+n}
function hm(d){return p(d.getHours())+":"+p(d.getMinutes())}
function dm(d){return d.getDate()+" "+M[d.getMonth()]}
function local(root){
  root.querySelectorAll("time[data-t]").forEach(function(el){
    var d=new Date(el.getAttribute("datetime"));if(isNaN(d))return;var k=el.getAttribute("data-t");
    el.textContent=k==="h"?hm(d):k==="d"?dm(d):dm(d)+" "+hm(d);
    el.removeAttribute("data-t");
  });
}
var tz=document.getElementById("tz");
if(tz){var o=-new Date().getTimezoneOffset();var s=o<0?"−":"+";o=Math.abs(o);
  tz.textContent="Times are in your time zone (UTC"+s+Math.floor(o/60)+(o%60?":"+p(o%60):"")+").";}
local(document);
document.querySelectorAll("[data-live]").forEach(function(box){
  var src=box.getAttribute("data-live");
  setInterval(function(){
    if(document.hidden)return;
    fetch(src,{credentials:"same-origin",cache:"no-store"}).then(function(r){return r.ok?r.text():null})
      .then(function(t){if(t!==null){box.innerHTML=t;local(box);}}).catch(function(){});
  },10000);
});
document.querySelectorAll("figure.lc").forEach(function(f){
  var plot=f.querySelector(".plot"),s0=+f.getAttribute("data-s"),b=+f.getAttribute("data-b"),m=+f.getAttribute("data-m")||1;
  var ls=[].map.call(f.querySelectorAll("path[data-v]"),function(e){
    return{k:e.getAttribute("data-k"),n:e.getAttribute("data-n"),v:e.getAttribute("data-v").split(",").map(Number)}});
  var O={all:0,people:1,browser:2,ai:3,other:4,probe:5};ls.sort(function(a,c){return O[a.k]-O[c.k]});
  var n=ls.length?ls[0].v.length:0,cur=-1;if(!n)return;
  function el(c,t){var e=document.createElement(t||"div");e.className=c;plot.appendChild(e);return e}
  var x=el("x"),tip=el("tip");
  ls.forEach(function(l){l.v.forEach(function(v,i){
    if(v>0&&!(l.v[i-1]>0)&&!(l.v[i+1]>0)){var d=el("pt lone pt-"+l.k);d.style.left=(i+.5)/n*100+"%";d.style.top=(100-v/m*100)+"%"}})});
  ls.forEach(function(l){l.dot=el("pt pt-"+l.k)});
  function show(i){
    cur=i=Math.max(0,Math.min(n-1,i));var at=(i+.5)/n*100,a=new Date((s0+b*i)*1e3),z=new Date((s0+b*(i+1))*1e3);
    x.style.left=at+"%";
    tip.textContent="";var t=document.createElement("div");t.className="tt";
    t.textContent=b<86400?dm(a)+", "+hm(a)+"–"+hm(z):dm(a)+" "+hm(a)+" – "+dm(z)+" "+hm(z);tip.appendChild(t);
    ls.forEach(function(l){var v=l.v[i]||0;l.dot.style.left=at+"%";l.dot.style.top=(100-v/m*100)+"%";
      var r=document.createElement("div");r.className="r";
      r.innerHTML='<svg class="key" viewBox="0 0 24 10"><line class="ln ln-'+l.k.replace(/[^a-z]/g,"")+'" x1="2" x2="22" y1="5" y2="5"/></svg>';
      var bv=document.createElement("b");bv.textContent=v.toLocaleString();r.appendChild(bv);
      var nm=document.createElement("span");nm.textContent=l.n;r.appendChild(nm);tip.appendChild(r)});
    f.classList.add("on");
    var w=plot.clientWidth,tw=tip.offsetWidth,px=at/100*w;
    tip.style.left=Math.max(-30,Math.min(w-tw,px+12>w-tw?px-tw-12:px+12))+"px";
  }
  function hide(){f.classList.remove("on");cur=-1}
  function pick(e){var r=plot.getBoundingClientRect();show(Math.floor((e.clientX-r.left)/r.width*n))}
  plot.addEventListener("pointermove",pick);plot.addEventListener("pointerdown",pick);
  plot.addEventListener("pointerleave",function(e){if(e.pointerType==="mouse")hide()});
  plot.addEventListener("focus",function(){show(cur<0?n-1:cur)});plot.addEventListener("blur",hide);
  plot.addEventListener("keydown",function(e){
    var d={ArrowLeft:-1,ArrowRight:1}[e.key];if(e.key==="Escape")hide();
    if(e.key==="Home")d=-n;if(e.key==="End")d=n;if(d){e.preventDefault();show((cur<0?n-1:cur)+d)}});
  document.addEventListener("pointerdown",function(e){if(!plot.contains(e.target))hide()});
});
document.addEventListener("click",function(e){
  document.querySelectorAll("details.menu[open]").forEach(function(d){if(!d.contains(e.target))d.removeAttribute("open")});
});
var ta=document.querySelector("textarea[name=sql]");
if(ta)ta.addEventListener("keydown",function(e){if(e.key==="Enter"&&(e.metaKey||e.ctrlKey)){e.preventDefault();ta.form.submit();}});
})();
document.addEventListener("click",function(e){
  var b=e.target.closest?e.target.closest(".hd-play"):null;if(!b)return;
  var f=b.closest(".hd"),d=f.querySelector(".hd-dot");
  var p=(f.getAttribute("data-play")||"").split(";").map(function(s){return s.split(",").map(Number)});
  if(!d||p.length<2||f.classList.contains("playing"))return;
  f.classList.add("playing");
  var T=p[p.length-1][0]||1,k=Math.max(1,T/20000),t0=performance.now(),i=0;
  function step(now){
    var t=(now-t0)*k;while(i<p.length-2&&p[i+1][0]<=t)i++;
    var a=p[i],c=p[i+1],u=c[0]>a[0]?Math.min(1,Math.max(0,(t-a[0])/(c[0]-a[0]))):1;
    d.setAttribute("cx",a[1]+(c[1]-a[1])*u);d.setAttribute("cy",a[2]+(c[2]-a[2])*u);
    if(t<T+400)requestAnimationFrame(step);else f.classList.remove("playing");
  }
  requestAnimationFrame(step);
});
"#;

/// Which header link is highlighted.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Nav {
    Overview,
    People,
    Visits,
    Machines,
    Connections,
    Trouble,
    Ask,
    None,
}

/// What every page frame needs.
pub struct Frame<'a> {
    pub title: &'a str,
    pub geo_attribution: Option<&'a str>,
    pub sites: &'a [Site],
    pub now: i64,
    pub newest: Option<i64>,
    pub site: Option<&'a str>,
    pub range: Range,
}

/// Wraps a page body in the document, header and footer.
pub fn page(frame: &Frame<'_>, nav: Nav, page_title: &str, body: &str) -> String {
    let mut h = String::with_capacity(body.len() + CSS.len() + 4096);
    let _ = write!(
        h,
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1,viewport-fit=cover\">\
         <meta name=\"referrer\" content=\"no-referrer\"><meta name=\"robots\" content=\"noindex,nofollow\">\
         <title>{} · {}</title><style>{CSS}</style></head><body>",
        esc(page_title),
        esc(frame.title)
    );
    let r = frame.range.key();
    let _ = write!(
        h,
        "<header class=\"top\"><div class=\"row\"><a class=\"brand\" href=\"/?range={r}\">{}</a><nav class=\"pages\">",
        esc(frame.title)
    );
    let links = [
        (Nav::Overview, "/", "Overview"),
        (Nav::People, "/hands", "People"),
        (Nav::Visits, "/visits", "Visits"),
        (Nav::Machines, "/machines", "Machines"),
        (Nav::Connections, "/connections", "Connections"),
        (Nav::Trouble, "/trouble", "Trouble"),
        (Nav::Ask, "/ask", "Ask"),
    ];
    for (n, href, label) in links {
        let _ = write!(
            h,
            "<a href=\"{href}?range={r}{}\"{}>{label}</a>",
            match (frame.site, n) {
                (Some(s), Nav::Visits | Nav::Trouble | Nav::People) => {
                    format!("&amp;site={}", url(s))
                }
                _ => String::new(),
            },
            if n == nav { " class=\"on\"" } else { "" }
        );
    }
    h.push_str("</nav>");
    h.push_str(&site_menu(frame));
    h.push_str("</div></header><main>");
    h.push_str(body);
    h.push_str("</main><footer>");
    let _ = write!(
        h,
        "<div id=\"tz\">Times are UTC.</div><div>{}</div>",
        match frame.newest {
            Some(ts) => format!(
                "Newest record {}{}.",
                ago(frame.now, ts),
                if frame.now - ts > 2 * crate::db::HOUR {
                    " — the database may be behind"
                } else {
                    ""
                }
            ),
            None => "No records yet.".into(),
        }
    );
    if let Some(a) = frame.geo_attribution {
        let _ = write!(h, "<div>{}</div>", esc(a));
    }
    let _ = write!(h, "</footer><script>{JS}</script></body></html>");
    h
}

fn site_menu(frame: &Frame<'_>) -> String {
    let r = frame.range.key();
    let mut h = String::from("<details class=\"menu\"><summary>");
    let current = frame
        .site
        .map(|name| {
            frame
                .sites
                .iter()
                .find(|s| s.name == name)
                .map_or(name, Site::label)
        })
        .unwrap_or("All sites");
    h.push_str(&esc(current));
    h.push_str("</summary><div class=\"pop\">");
    let _ = write!(
        h,
        "<a href=\"/?range={r}\"{}>All sites</a>",
        if frame.site.is_none() {
            " class=\"on\""
        } else {
            ""
        }
    );
    for s in frame.sites {
        let _ = write!(
            h,
            "<a href=\"/sites/{}?range={r}\"{}>{}</a>",
            url(&s.name),
            if frame.site == Some(s.name.as_str()) {
                " class=\"on\""
            } else {
                ""
            },
            esc(s.label())
        );
    }
    if frame.sites.is_empty() {
        h.push_str("<div class=\"empty\">No sites have answered yet.</div>");
    }
    h.push_str("</div></details>");
    h
}

/// Page heading with an optional subtitle and range switch. `base` is the page URL with its
/// other query parameters, used to build the switch links.
pub fn head(title: &str, subtitle: &str, switch: Option<(&str, Range)>) -> String {
    let mut h = String::from("<div class=\"head\"><div>");
    let _ = write!(h, "<h1>{}</h1>", esc(title));
    if !subtitle.is_empty() {
        let _ = write!(h, "<p>{subtitle}</p>");
    }
    h.push_str("</div>");
    if let Some((base, current)) = switch {
        h.push_str(&range_switch(base, current));
    }
    h.push_str("</div>");
    h
}

pub fn range_switch(base: &str, current: Range) -> String {
    let sep = if base.contains('?') { "&amp;" } else { "?" };
    let mut h = String::from("<nav class=\"seg\" aria-label=\"Time range\">");
    for r in Range::ALL {
        let _ = write!(
            h,
            "<a href=\"{base}{sep}range={}\"{}>{}</a>",
            r.key(),
            if r == current { " class=\"on\"" } else { "" },
            r.short()
        );
    }
    h.push_str("</nav>");
    h
}

/// The colour class used for a visitor kind everywhere.
pub fn color(agent_class: Option<&str>) -> &'static str {
    match agent_class {
        Some("human") => "people",
        Some("browser") => "browser",
        Some("ai_user") => "ai-user",
        Some("ai_search") => "ai-search",
        Some("ai_train") => "ai-train",
        Some("preview") => "preview",
        _ => "machine",
    }
}

/// Plain words for a visitor kind.
pub fn kind_label(agent_class: Option<&str>) -> &'static str {
    match agent_class {
        Some("human") => "Person",
        Some("browser") => "Browser, no hand seen",
        Some("automated") => "Automated browser",
        Some("pretender") => "Pretender",
        Some("ai_user") => "AI fetching for someone",
        Some("ai_search") => "AI search indexer",
        Some("ai_train") => "AI training crawler",
        Some("preview") => "Link preview",
        Some("bot") => "Search engine or crawler",
        Some("monitor") => "Uptime monitor",
        Some("tool") => "Tool or script",
        Some("probe") => "Probe looking for holes",
        _ => "Unknown",
    }
}

/// What a visitor kind means, for the kinds whose name alone does not say.
pub fn kind_meaning(agent_class: Option<&str>) -> &'static str {
    match agent_class {
        Some("human") => {
            "A browser in which a hand was seen: the pointer moved, a finger touched, the wheel turned or a scroll key was pressed"
        }
        Some("browser") => "A browser that connects like one, on whose pages no hand was seen",
        Some("automated") => {
            "A browser that says software is driving it, or whose pointer events a script made"
        }
        Some("pretender") => "Says it is a browser and connects like something else",
        other => kind_label(other),
    }
}

/// A coloured badge naming the visitor: the agent name when known, else its kind. A visitor
/// that says it is a browser is named by what it turned out to be.
pub fn tag(agent_class: Option<&str>, agent_name: Option<&str>) -> String {
    let label = match (agent_class, agent_name) {
        (Some("pretender"), Some(n)) => format!("Pretender: {n}"),
        (Some("human" | "browser" | "automated" | "pretender"), _) => {
            kind_label(agent_class).to_string()
        }
        (_, Some(n)) => n.to_string(),
        (c, None) => kind_label(c).to_string(),
    };
    format!(
        "<span class=\"tag\" title=\"{}\"><i class=\"b-{}\"></i>{}</span>",
        kind_meaning(agent_class),
        color(agent_class),
        esc(&label)
    )
}

/// What a crawler verdict says, as a small badge next to the agent's name: whether the request
/// came from the addresses the crawler's operator publishes. Empty when there is no verdict.
pub fn crawler_mark(verdict: Option<&str>, operator: Option<&str>) -> String {
    let list = match operator.filter(|o| !o.is_empty()) {
        Some(op) => format!("{}’s published addresses", esc(op)),
        None => "its operator’s published addresses".to_string(),
    };
    match verdict {
        Some("real") => format!(
            "<span class=\"tag good\" title=\"Checked when the request arrived\"><i class=\"b-good\"></i>from {list}</span>"
        ),
        Some("impostor") => format!(
            "<span class=\"tag bad\" title=\"The name is borrowed\"><i class=\"b-bad\"></i>not from {list}</span>"
        ),
        Some("unchecked") => format!(
            "<span class=\"tag\" title=\"The list had not been fetched yet\"><i class=\"b-machine\"></i>not checked against {list}</span>"
        ),
        _ => String::new(),
    }
}

/// [`tag`] followed by the [`crawler_mark`], when there is one.
pub fn agent_tag(
    agent_class: Option<&str>,
    agent_name: Option<&str>,
    verdict: Option<&str>,
    operator: Option<&str>,
) -> String {
    let mark = crawler_mark(verdict, operator);
    if mark.is_empty() {
        tag(agent_class, agent_name)
    } else {
        format!("{} {mark}", tag(agent_class, agent_name))
    }
}

/// A visitor stand-in shortened to its first 8 characters (the whole value on hover), with
/// what it means.
pub fn visitor_mark(v: &str) -> String {
    let short: String = v.chars().take(8).collect();
    format!(
        "<span class=\"mono\" title=\"{}\">{}</span><div class=\"small faint\">The same mark means the same \
         address, browser and site on that day; it changes every day.</div>",
        esc(v),
        esc(&short)
    )
}

/// The plain-words caveat shown once on a page that counts people over a span of time.
pub fn people_note() -> String {
    "<p class=\"small muted\">A person is a browser in which a hand was seen: the pointer moved, a finger \
     touched, the wheel turned or a scroll key was pressed. People are counted per day: someone who comes \
     back on another day counts again, because nothing that identifies them is kept.</p>"
        .to_string()
}

/// Plain words for a device class.
pub fn device(d: Option<&str>) -> Option<&'static str> {
    match d? {
        "mobile" => Some("phone"),
        "desktop" => Some("computer"),
        "tablet" => Some("tablet"),
        "tv" => Some("TV"),
        _ => None,
    }
}

/// `🇺🇸 Austin, US` from what is known, or `None`.
pub fn place(country: Option<&str>, region: Option<&str>, city: Option<&str>) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    if let Some(c) = city {
        parts.push(c.to_string());
    } else if let Some(r) = region {
        parts.push(r.to_string());
    }
    if let Some(c) = country {
        parts.push(crate::fmt::country(c));
    }
    if parts.is_empty() {
        return None;
    }
    let flag = country.map(crate::fmt::flag).unwrap_or_default();
    Some(
        format!("{flag} {}", parts.join(", "))
            .trim_start()
            .to_string(),
    )
}

/// A list of labelled counts with bars. Each item is (label HTML, optional link, count,
/// optional detail HTML). Labels are already escaped by the caller.
pub struct Item {
    pub label: String,
    pub href: Option<String>,
    pub count: i64,
    pub extra: Option<String>,
    pub title: Option<String>,
}

impl Item {
    pub fn new(label: impl Into<String>, count: i64) -> Item {
        Item {
            label: label.into(),
            href: None,
            count,
            extra: None,
            title: None,
        }
    }
    pub fn href(mut self, href: impl Into<String>) -> Item {
        self.href = Some(href.into());
        self
    }
    pub fn extra(mut self, extra: impl Into<String>) -> Item {
        self.extra = Some(extra.into());
        self
    }
    pub fn title(mut self, title: &str) -> Item {
        self.title = Some(esc(title));
        self
    }
}

pub fn bars(items: &[Item], class: &str, empty: &str) -> String {
    if items.is_empty() {
        return format!("<div class=\"empty\">{}</div>", esc(empty));
    }
    let max = items.iter().map(|i| i.count).max().unwrap_or(0);
    let mut h = String::from("<ul class=\"bl\">");
    for i in items {
        let title = i
            .title
            .as_ref()
            .map(|t| format!(" title=\"{t}\""))
            .unwrap_or_default();
        let label = match &i.href {
            Some(href) => format!("<a class=\"k\" href=\"{href}\"{title}>{}</a>", i.label),
            None => format!("<span class=\"k\"{title}>{}</span>", i.label),
        };
        let _ = write!(
            h,
            "<li><div class=\"r\">{label}<span class=\"v\">{}</span></div>{}{}</li>",
            int(i.count),
            i.extra
                .as_ref()
                .map(|e| format!("<div class=\"x\">{e}</div>"))
                .unwrap_or_default(),
            crate::chart::bar(i.count, max, class)
        );
    }
    h.push_str("</ul>");
    h
}

/// A card with a heading, an optional one-line explanation, and content.
pub fn card(title: &str, sub: &str, body: &str) -> String {
    card_with(title, sub, body, "")
}

pub fn card_with(title: &str, sub: &str, body: &str, class: &str) -> String {
    let mut h = format!("<section class=\"card {class}\"><h2>{}</h2>", esc(title));
    if !sub.is_empty() {
        let _ = write!(h, "<p class=\"sub\">{sub}</p>");
    }
    h.push_str(body);
    h.push_str("</section>");
    h
}

/// Gives the first section in `html` an id, for in-page links.
pub fn with_id(id: &str, html: &str) -> String {
    html.replacen("<section ", &format!("<section id=\"{id}\" "), 1)
}

pub fn empty(text: &str) -> String {
    format!("<div class=\"empty\">{}</div>", esc(text))
}

/// A number tile. `delta` is (current, previous) for a comparison line.
pub fn tile(n: i64, label: &str, class: &str, href: Option<&str>, note: Option<String>) -> String {
    let inner = format!(
        "<div class=\"n\">{}</div><div class=\"l\"><i class=\"sw b-{class}\"></i>{}</div>{}",
        int(n),
        esc(label),
        note.unwrap_or_default()
    );
    match href {
        Some(href) => format!("<a class=\"tile\" href=\"{href}\">{inner}</a>"),
        None => format!("<div class=\"tile\">{inner}</div>"),
    }
}

/// `▲ 12% vs previous 7 days`.
pub fn delta(now: i64, before: i64, range: Range) -> String {
    let span = match range {
        Range::Day => "day before",
        Range::Week => "week before",
        Range::Month => "30 days before",
    };
    if before == 0 && now == 0 {
        return format!("<div class=\"d\">none {span} either</div>");
    }
    if before == 0 {
        return format!("<div class=\"d\">none {span}</div>");
    }
    let change = (now - before) as f64 / before as f64 * 100.0;
    let (arrow, class) = if change >= 0.5 {
        ("▲", "up")
    } else if change <= -0.5 {
        ("▼", "down")
    } else {
        ("=", "")
    };
    format!(
        "<div class=\"d {class}\">{arrow} {:.0}% vs {span}</div>",
        change.abs()
    )
}

/// A key/value list; values are HTML.
pub fn kv(pairs: &[(&str, Option<String>)]) -> String {
    let mut h = String::from("<dl class=\"kv\">");
    for (k, v) in pairs {
        let Some(v) = v else { continue };
        let _ = write!(h, "<div><dt>{}</dt><dd>{v}</dd></div>", esc(k));
    }
    h.push_str("</dl>");
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_escape_agent_names() {
        let t = tag(Some("bot"), Some("<img src=x onerror=alert(1)>"));
        assert!(!t.contains("<img"));
        assert!(t.contains("&lt;img"));
    }

    #[test]
    fn crawler_marks_name_the_operator() {
        assert!(
            crawler_mark(Some("real"), Some("Google"))
                .contains("from Google’s published addresses")
        );
        let fake = crawler_mark(Some("impostor"), Some("<b>Google</b>"));
        assert!(fake.contains("not from &lt;b&gt;Google&lt;/b&gt;’s published addresses"));
        assert!(fake.contains("tag bad"));
        assert_eq!(crawler_mark(None, Some("Google")), "");
        assert_eq!(
            agent_tag(Some("bot"), Some("x"), None, None),
            tag(Some("bot"), Some("x"))
        );
    }

    #[test]
    fn places_read_naturally() {
        assert_eq!(
            place(Some("US"), Some("Texas"), Some("Austin")).as_deref(),
            Some("🇺🇸 Austin, United States")
        );
        assert_eq!(place(None, None, None), None);
    }
}
