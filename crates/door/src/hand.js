/* Records how the pointer moves and how this page is scrolled, and sends it to this site's own
   server, which uses it to tell people from software. Nothing typed is recorded and nothing
   is stored in the browser. What the server keeps: /-/privacy */
(function (w, d, n) {
  "use strict";
  if (w.__doorHand || !n.sendBeacon || !w.performance || !w.JSON) return;
  w.__doorHand = 1;

  var POST = "/-/hand";
  var PIECE = 24000; // characters of events that make a piece worth sending at once
  var HOLD = 48000; // characters of unsent events kept while the browser will not take a piece
  var RETRY = 2000; // ms before a piece is offered again after the browser refused one
  var BUDGET = 400000; // characters of events one page view may send
  var PIECES = 60; // posts one page view may make
  var WAITS = [2000, 4000, 8000, 16000, 30000]; // ms before each of the next pieces is sent

  var view = ""; // this page view's own random mark; lives in memory only
  var piece = 0;
  var buf = [];
  var len = 0;
  var used = 0;
  var dropped = 0;
  var timer = 0;
  var wait = 0; // no piece is offered again before this time, after the browser refused one
  // Every number sent is a whole count of tenths: of a millisecond for times, of a CSS pixel
  // for everything else. Each event carries its change since the one before it.
  var base = 0; // time the piece being filled starts from
  var last = 0; // time of the last event
  var px = 0, py = 0; // last pointer or touch position
  var sx = 0, sy = 0; // last scroll position of the page

  function q(v) {
    return Math.round(v * 10) || 0;
  }

  function stamp(e) {
    var t = e.timeStamp;
    t = t > 0 && t < 1e11 ? q(t) : q(w.performance.now());
    return t < last ? last : t;
  }

  function put(e, letter, rest) {
    if (piece > PIECES || used + len > BUDGET || len > HOLD) {
      dropped++;
      return;
    }
    var t = stamp(e);
    var s = (e.isTrusted === false ? "!" : "") + letter + (t - last) + rest;
    last = t;
    buf.push(s);
    len += s.length + 1;
    if (len >= PIECE && w.performance.now() >= wait) send(0);
    else if (!timer) timer = w.setTimeout(send, WAITS[Math.min(piece, WAITS.length) - 1] || WAITS[0], 0);
  }

  function at(p) {
    var x = q(p.clientX), y = q(p.clientY);
    var s = "," + (x - px) + "," + (y - py);
    px = x;
    py = y;
    return s;
  }

  // M and N are a mouse and a pen; a lower-case letter is a further sample the browser had
  // folded into the same moment.
  function move(e) {
    if (e.pointerType === "touch") return;
    var letter = e.pointerType === "pen" ? "N" : "M";
    var folded = e.getCoalescedEvents ? e.getCoalescedEvents() : [];
    if (folded.length < 2) return put(e, letter, at(e));
    for (var i = 0; i < folded.length; i++) put(folded[i], i ? letter.toLowerCase() : letter, at(folded[i]));
  }

  function press(e) {
    if (e.pointerType === "touch") return;
    var up = e.type.slice(-2) === "up";
    put(e, up ? "U" : "D", at(e) + "," + (e.button || 0) + (e.pointerType === "pen" ? ",1" : ""));
  }

  function touch(e) {
    var p;
    if (e.type === "touchmove") {
      p = e.touches[0];
      if (p) put(e, "V", at(p));
    } else if (e.type === "touchstart") {
      p = e.changedTouches[0];
      if (p) put(e, "T", at(p) + "," + e.touches.length);
    } else put(e, "E", "," + e.touches.length);
  }

  function wheel(e) {
    put(e, "W", "," + q(e.deltaX) + "," + q(e.deltaY) + "," + (e.deltaMode || 0) + (e.ctrlKey ? ",1" : ""));
  }

  // S is the page itself scrolling; s is something inside the page scrolling.
  function scroll(e) {
    var t = e.target;
    if (!t || t === d || t === w || t === d.documentElement || t === d.body) {
      var x = q(w.pageXOffset), y = q(w.pageYOffset);
      put(e, "S", "," + (x - sx) + "," + (y - sy));
      sx = x;
      sy = y;
    } else if (typeof t.scrollTop === "number") put(e, "s", "," + q(t.scrollTop));
  }

  // Only the keys that scroll a page, and never one pressed in a field: nothing typed is read.
  var KEYS = { " ": 1, Spacebar: 1, PageDown: 2, PageUp: 3, ArrowDown: 4, Down: 4, ArrowUp: 5, Up: 5, Home: 6, End: 7, ArrowLeft: 8, Left: 8, ArrowRight: 9, Right: 9 };
  function key(e) {
    var t = e.target;
    var k = KEYS.hasOwnProperty(e.key) ? KEYS[e.key] : 0;
    if (!k || (t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName || "")))) return;
    put(e, "K", "," + k);
  }

  function size(e) {
    put(e, "Z", "," + q(w.innerWidth) + "," + q(w.innerHeight));
  }

  function shown(e) {
    var hidden = d.visibilityState === "hidden";
    put(e, hidden ? "H" : "F", "");
    if (hidden) send(1);
  }

  function leaving() {
    if (buf.length) send(1);
  }

  function send(end) {
    if (timer) {
      w.clearTimeout(timer);
      timer = 0;
    }
    if (piece && !buf.length && !end) return;
    var o = {
      v: 1,
      p: view,
      n: piece,
      u: String(w.location.pathname).slice(0, 512),
      t: Math.round(w.performance.now()),
      b: base,
      dh: q(d.documentElement ? d.documentElement.scrollHeight : 0)
    };
    if (!piece) {
      o.w = q(w.innerWidth);
      o.h = q(w.innerHeight);
      o.sx = q(w.pageXOffset);
      o.sy = q(w.pageYOffset);
      o.wd = n.webdriver ? 1 : 0;
      o.vs = d.visibilityState === "hidden" ? 0 : 1;
      o.fr = w.top === w ? 0 : 1;
    }
    if (buf.length) o.e = buf.join(";");
    if (dropped) o.x = dropped;
    if (end) o.end = 1;
    // False means the browser's queue is full: keep the events and offer them again later.
    if (!n.sendBeacon(POST, JSON.stringify(o))) {
      wait = w.performance.now() + RETRY;
      return;
    }
    piece++;
    used += len;
    buf = [];
    len = 0;
    base = last;
    px = py = sx = sy = 0;
  }

  function start() {
    var a = [Math.random() * 4294967296, Math.random() * 4294967296];
    if (w.crypto && w.crypto.getRandomValues && w.Uint32Array) {
      a = new w.Uint32Array(2);
      w.crypto.getRandomValues(a);
    }
    view = Math.floor(a[0]).toString(36) + Math.floor(a[1]).toString(36);
    var o = { capture: true, passive: true };
    var pointer = w.PointerEvent ? "pointer" : "mouse";
    w.addEventListener(pointer + "move", move, o);
    w.addEventListener(pointer + "down", press, o);
    w.addEventListener(pointer + "up", press, o);
    w.addEventListener("touchstart", touch, o);
    w.addEventListener("touchmove", touch, o);
    w.addEventListener("touchend", touch, o);
    w.addEventListener("touchcancel", touch, o);
    w.addEventListener("wheel", wheel, o);
    w.addEventListener("scroll", scroll, o);
    w.addEventListener("keydown", key, o);
    w.addEventListener("resize", size, o);
    d.addEventListener("visibilitychange", shown, o);
    w.addEventListener("pagehide", leaving, o);
    send(0);
  }

  // A page the browser loads ahead of time has not been seen yet: wait until it is shown.
  if (d.prerendering) d.addEventListener("prerenderingchange", start, { once: true });
  else start();
})(window, document, navigator);
