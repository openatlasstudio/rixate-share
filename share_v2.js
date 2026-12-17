// Rixate Share v2: files up to 10 GB, encrypted in the browser in chunks (protocol: docs/protocol.md).
// Link: /share/f/<sid>#<K>, K = 32 random bytes (base64url) that never leave the browser (the #fragment is not sent).
// Extra password: K' = SHA-256(K || PBKDF2-SHA256(password, salt, 310000)), else K' = K (the v1 idea).
// check = b64u(HKDF-SHA256(K, info "rixate-share-v2 check")[:16]): the server keeps only sha256(check), so a damaged link is
// refused without burning the send, and the check says nothing about K.
// Manifest {v:2, files:[{name, type, size, chunks}]}: AES-256-GCM with HKDF(K', "manifest"), random IV in front.
// Chunk j of file i: AES-256-GCM with key HKDF(K', "file " + i), IV = 4 zero bytes + uint64 big-endian j,
// AAD = "v2|i|j|last" (last = 1 for the final chunk) -> reordered, swapped, missing or cut-off chunks fail to decrypt.
// Files are read per chunk with File.slice and written per chunk on download, so a whole file is not held in memory.
// Without a service worker the download falls back to a Blob: a zip above 500 MB is refused there, a single file above
// 500 MB is still attempted in memory with a warning.
(function () {
  "use strict";
  var root = document.getElementById("share");
  var S = window.crypto && window.crypto.subtle;
  var enc = new TextEncoder(), dec = new TextDecoder();
  var ITER = 310000, TAG = 16, ZERO = new Uint8Array(0);
  var CHUNK = root ? +root.dataset.chunk || 8388608 : 8388608;
  var MAX_SEND = root ? +root.dataset.maxSend || 10737418240 : 10737418240;
  var BIG_SEND = root ? +root.dataset.bigSend || 2147483648 : 2147483648;
  var MAX_FILES = root ? +root.dataset.maxFiles || 20 : 20;
  var MAX_REASON = root ? +root.dataset.maxReason || 500 : 500;
  var BLOB_MAX = 500 * 1024 * 1024;
  var UP_PARALLEL = 3, BACKOFF = [1000, 3000, 8000], PAUSE_RETRY = 15000;

  // Bytes
  function b64u(bytes) {
    var s = "", i, step = 0x8000;
    for (i = 0; i < bytes.length; i += step) s += String.fromCharCode.apply(null, bytes.subarray(i, i + step));
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function unb64u(str) {
    if (typeof str !== "string" || !/^[A-Za-z0-9_-]*$/.test(str)) throw new Error("b64");
    str = str.replace(/-/g, "+").replace(/_/g, "/");
    while (str.length % 4) str += "=";
    var bin = atob(str), out = new Uint8Array(bin.length), i;
    for (i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function concat() {
    var n = 0, i, off = 0;
    for (i = 0; i < arguments.length; i++) n += arguments[i].length;
    var out = new Uint8Array(n);
    for (i = 0; i < arguments.length; i++) { out.set(arguments[i], off); off += arguments[i].length; }
    return out;
  }
  function rnd(n) { return crypto.getRandomValues(new Uint8Array(n)); }

  // Crypto
  function hkdf(info) { return { name: "HKDF", hash: "SHA-256", salt: ZERO, info: enc.encode(info) }; }
  function hkdfBase(k) { return S.importKey("raw", k, "HKDF", false, ["deriveBits", "deriveKey"]); }
  function aesFrom(base, info) {
    return S.deriveKey(hkdf(info), base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }
  async function checkOf(K) {
    var bits = await S.deriveBits(hkdf("rixate-share-v2 check"), await hkdfBase(K), 128);
    return b64u(new Uint8Array(bits));
  }
  async function mixPassword(K, pw, salt) {
    if (!pw) return K;
    var pk = await S.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
    var bits = await S.deriveBits({ name: "PBKDF2", salt: salt, iterations: ITER, hash: "SHA-256" }, pk, 256);
    return new Uint8Array(await S.digest("SHA-256", concat(K, new Uint8Array(bits))));
  }
  async function keyring(Kp, n) {
    var base = await hkdfBase(Kp), files = [], i;
    for (i = 0; i < n; i++) files.push(await aesFrom(base, "file " + i));
    return { manifest: await aesFrom(base, "manifest"), files: files, base: base };
  }
  function chunkIv(j) {
    var iv = new Uint8Array(12), dv = new DataView(iv.buffer);
    dv.setUint32(4, Math.floor(j / 4294967296)); dv.setUint32(8, j >>> 0);
    return iv;
  }
  function chunkAad(i, j, last) { return enc.encode("v2|" + i + "|" + j + "|" + (last ? 1 : 0)); }
  async function encChunk(key, i, j, last, plain) {
    return new Uint8Array(await S.encrypt({ name: "AES-GCM", iv: chunkIv(j), additionalData: chunkAad(i, j, last) }, key, plain));
  }
  async function decChunk(key, i, j, last, ct) {
    return new Uint8Array(await S.decrypt({ name: "AES-GCM", iv: chunkIv(j), additionalData: chunkAad(i, j, last) }, key, ct));
  }
  async function sealManifest(key, obj) {
    var iv = rnd(12);
    var ct = await S.encrypt({ name: "AES-GCM", iv: iv }, key, enc.encode(JSON.stringify(obj)));
    return concat(iv, new Uint8Array(ct));
  }
  async function openManifest(key, bytes) {
    if (bytes.length < 12 + TAG) throw new Error("manifest");
    var plain = await S.decrypt({ name: "AES-GCM", iv: bytes.subarray(0, 12) }, key, bytes.subarray(12));
    return JSON.parse(dec.decode(plain));
  }
  function chunksOf(size) { return Math.max(1, Math.ceil(size / CHUNK)); }
  // The manifest must agree with what the server says about the stored chunks; anything else is refused.
  function manifestOk(m, files) {
    if (!m || m.v !== 2 || !Array.isArray(m.files) || !Array.isArray(files) || m.files.length !== files.length || !files.length) return false;
    return m.files.every(function (f, i) {
      return f && typeof f.name === "string" && Number.isSafeInteger(f.size) && f.size >= 0 && f.chunks === chunksOf(f.size)
        && files[i].chunks === f.chunks && files[i].cipher_size === f.size + TAG * f.chunks;
    });
  }

  // Zip (store only, data descriptors, UTF-8 names)
  var CRC_T = (function () {
    var t = new Int32Array(256), c, n, k;
    for (n = 0; n < 256; n++) { c = n; for (k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; t[n] = c; }
    return t;
  })();
  function crc32(crc, buf) {
    var c = crc ^ -1, i, n = buf.length;
    for (i = 0; i < n; i++) c = CRC_T[(c ^ buf[i]) & 255] ^ (c >>> 8);
    return (c ^ -1) >>> 0;
  }
  function dos(d) {
    var y = Math.max(1980, d.getFullYear());
    return { time: (d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1),
             date: ((y - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate() };
  }
  function rec(n) { var b = new Uint8Array(n); return { b: b, v: new DataView(b.buffer) }; }
  var FLAGS = 0x0808;                                     // bit 3: sizes in data descriptor, bit 11: UTF-8 names
  var M32 = 0xFFFFFFFF;
  function u64(v, o, n) { v.setUint32(o, n % 4294967296, true); v.setUint32(o + 4, Math.floor(n / 4294967296), true); }
  // ZIP64 is used for the whole archive when any size/offset reaches 4 GiB or there are > 65535 entries
  // (window.__rixZip64 = true forces it: a test hook for the end-to-end tests, so ZIP64 can be checked with small files).
  function needZip64(entries, force) {
    if (force || window.__rixZip64 === true || entries.length > 65535) return true;
    var tot = 22;
    for (var k = 0; k < entries.length; k++) {
      var l = enc.encode(entries[k].name).length;
      if (entries[k].size >= M32) return true;
      tot += 30 + l + entries[k].size + 16 + 46 + l;
    }
    return tot >= M32;
  }
  function zipLocal(name, t, z) {
    var r = rec(30 + name.length + (z ? 20 : 0)), v = r.v;
    v.setUint32(0, 0x04034b50, true); v.setUint16(4, z ? 45 : 20, true); v.setUint16(6, FLAGS, true); v.setUint16(8, 0, true);
    v.setUint16(10, t.time, true); v.setUint16(12, t.date, true);   // crc + sizes 0: they follow in the descriptor
    v.setUint16(26, name.length, true); r.b.set(name, 30);
    if (z) {                                               // sizes unknown yet: markers + zip64 extra with zeros
      v.setUint32(18, M32, true); v.setUint32(22, M32, true);
      var o = 30 + name.length; v.setUint16(28, 20, true); v.setUint16(o, 1, true); v.setUint16(o + 2, 16, true);
    }
    return r.b;
  }
  function zipDesc(crc, size, z) {
    var r = rec(z ? 24 : 16), v = r.v;
    v.setUint32(0, 0x08074b50, true); v.setUint32(4, crc, true);
    if (z) { u64(v, 8, size); u64(v, 16, size); } else { v.setUint32(8, size, true); v.setUint32(12, size, true); }
    return r.b;
  }
  function zipCentral(name, t, crc, size, off, z) {
    var r = rec(46 + name.length + (z ? 28 : 0)), v = r.v;
    v.setUint32(0, 0x02014b50, true); v.setUint16(4, z ? 45 : 20, true); v.setUint16(6, z ? 45 : 20, true); v.setUint16(8, FLAGS, true);
    v.setUint16(10, 0, true); v.setUint16(12, t.time, true); v.setUint16(14, t.date, true);
    v.setUint32(16, crc, true); v.setUint16(28, name.length, true);
    r.b.set(name, 46);
    if (z) {
      v.setUint32(20, M32, true); v.setUint32(24, M32, true); v.setUint32(42, M32, true);
      var o = 46 + name.length; v.setUint16(30, 28, true);
      v.setUint16(o, 1, true); v.setUint16(o + 2, 24, true); u64(v, o + 4, size); u64(v, o + 12, size); u64(v, o + 20, off);
    } else { v.setUint32(20, size, true); v.setUint32(24, size, true); v.setUint32(42, off, true); }
    return r.b;
  }
  function zipEnd(count, cdSize, cdOff, z) {
    if (!z) {
      var r = rec(22), v = r.v;
      v.setUint32(0, 0x06054b50, true); v.setUint16(8, count, true); v.setUint16(10, count, true);
      v.setUint32(12, cdSize, true); v.setUint32(16, cdOff, true);
      return r.b;
    }
    var w = rec(56 + 20 + 22), x = w.v;                    // zip64 end record + locator + classic end record with markers
    x.setUint32(0, 0x06064b50, true); u64(x, 4, 44); x.setUint16(12, 45, true); x.setUint16(14, 45, true);
    u64(x, 24, count); u64(x, 32, count); u64(x, 40, cdSize); u64(x, 48, cdOff);
    x.setUint32(56, 0x07064b50, true); u64(x, 64, cdOff + cdSize); x.setUint32(72, 1, true);
    x.setUint32(76, 0x06054b50, true); x.setUint16(84, 0xFFFF, true); x.setUint16(86, 0xFFFF, true);
    x.setUint32(88, M32, true); x.setUint32(92, M32, true);
    return w.b;
  }
  function zipSize(entries, force) {
    var z = needZip64(entries, force);
    return entries.reduce(function (n, e) {
      var l = enc.encode(e.name).length;
      return n + 30 + l + e.size + 16 + 46 + l + (z ? 20 + 8 + 28 : 0);
    }, 0) + (z ? 56 + 20 + 22 : 22);
  }
  // entries: [{name, size}], dataOf(k) -> async iterator of Uint8Array (the file's bytes). ZIP64 when needed (see needZip64).
  // Every piece may be transferred (detached) by the consumer once yielded, so lengths are read before each yield.
  async function* zipStream(entries, dataOf, when, force) {
    var t = dos(when || new Date()), off = 0, cd = [], k, z = needZip64(entries, force), dl = z ? 24 : 16;
    for (k = 0; k < entries.length; k++) {
      var name = enc.encode(entries[k].name), head = zipLocal(name, t, z), headLen = head.length, crc = 0, n = 0, part;
      yield head;
      for await (part of dataOf(k)) { crc = crc32(crc, part); n += part.length; yield part; }
      if (n !== entries[k].size) throw new Error("size");
      yield zipDesc(crc, n, z);
      cd.push(zipCentral(name, t, crc, n, off, z));
      off += headLen + n + dl;
    }
    var cdSize = 0;
    for (k = 0; k < cd.length; k++) cdSize += cd[k].length;
    for (k = 0; k < cd.length; k++) yield cd[k];
    yield zipEnd(cd.length, cdSize, off, z);
  }

  // File names
  var RESERVED = /^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\.|$)/i;
  function cleanName(s, fallback) {
    s = String(s == null ? "" : s).split(/[\\/]/).pop();
    s = s.replace(/[\u0000-\u001f\u007f-\u009f‎‏‪-‮⁦-⁩﻿]/g, "");  // control + bidi tricks
    s = s.replace(/[<>:"|?*]/g, "_").replace(/^[\s.]+|[\s.]+$/g, "");
    if (RESERVED.test(s)) s = "_" + s;
    if (s.length > 180) {
      var dot = s.lastIndexOf("."), ext = dot > 0 && s.length - dot <= 12 ? s.slice(dot) : "";
      s = s.slice(0, 180 - ext.length) + ext;
    }
    return s || fallback || "file";
  }
  function uniqueNames(names, fallback) {
    var seen = {}, out = [];
    names.forEach(function (raw) {
      var n = cleanName(raw, fallback), dot = n.lastIndexOf("."), base = dot > 0 ? n.slice(0, dot) : n, ext = dot > 0 ? n.slice(dot) : "";
      var c = n, k = 2;
      while (seen[c.toLowerCase()]) c = base + " (" + (k++) + ")" + ext;
      seen[c.toLowerCase()] = 1;
      out.push(c);
    });
    return out;
  }

  // test hook for the end-to-end tests
  window.RixShareV2 = { b64u: b64u, unb64u: unb64u, checkOf: checkOf, mixPassword: mixPassword, keyring: keyring,
    encChunk: encChunk, decChunk: decChunk, sealManifest: sealManifest, openManifest: openManifest, manifestOk: manifestOk,
    crc32: crc32, zipStream: zipStream, zipSize: zipSize, cleanName: cleanName, uniqueNames: uniqueNames, CHUNK: CHUNK };
  if (!root) return;

  // Page helpers
  var T = JSON.parse(document.getElementById("share2-i18n").textContent);
  var R = window.RixShare || {};
  var LOC = T.lang === "en" ? "en-GB" : "nl-NL";
  var $ = function (id) { return document.getElementById(id); };
  function show(el, on) { if (el) el.hidden = !on; }
  function fill(s, o) { return String(s).replace(/\{(\w+)\}/g, function (m, k) { return k in o ? o[k] : m; }); }
  function size(n) {
    var G = 1073741824, M = 1048576, o = { maximumFractionDigits: 1 };
    if (n >= G) return (n / G).toLocaleString(LOC, o) + " GB";
    if (n >= M) return (n / M).toLocaleString(LOC, o) + " MB";
    return (n ? Math.max(1, Math.round(n / 1024)) : 0) + " kB";
  }
  function count(n) { return n === 1 ? T.one_file : fill(T.n_files, { n: n }); }
  function when(v) {
    var d = typeof v === "number" ? new Date(v < 1e12 ? v * 1000 : v) : new Date(String(v || ""));
    if (isNaN(d)) return "";
    return d.toLocaleDateString(LOC, { day: "numeric", month: "long", year: "numeric" }) + ", " +
      d.toLocaleTimeString(LOC, { hour: "2-digit", minute: "2-digit" });
  }
  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  function sleep(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }
  function apiError(code, status) { var e = new Error(code); e.code = code; e.status = status; return e; }
  async function errorOf(r) {
    var code = "server";
    try { var j = await r.json(); if (j && typeof j.error === "string") code = j.error; } catch (e) { /* no JSON */ }
    return apiError(code, r.status);
  }
  async function postJSON(url, body, signal) {
    var r;
    try {
      r = await fetch(url, { method: "POST", credentials: "omit", cache: "no-store", signal: signal,
        headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    } catch (e) { if (e && e.name === "AbortError") throw e; throw apiError("network", 0); }
    if (!r.ok) throw await errorOf(r);
    return r.json();
  }
  var busy = false;
  window.addEventListener("beforeunload", function (e) { if (busy) { e.preventDefault(); e.returnValue = ""; } });

  var mode = root.dataset.mode, kind = root.dataset.kind;
  if (mode === "create") initSend();
  else if (mode === "open" && kind === "v2") initOpen();
  else if (mode === "status") initStatus();

  // Sending
  function initSend() {
    var form = $("share-form"), input = $("share-files-in"), drop = $("share-drop"), err = $("share-error");
    var submit = $("share2-submit"), files = [];
    if (!form || !input) return;

    function fail(msg) { err.textContent = msg; show(err, !!msg); }
    T.ttl = T.ttl || {}; T.ttl["30d"] = T.t_ttl30;
    var team = null, priv = false;                       // team: confirmed company (info + token) / priv: "send as private person" for this send
    function teamOn() { return !!team && !priv; }
    function total() { return files.reduce(function (n, f) { return n + f.size; }, 0); }
    function problem() {
      if (files.length > MAX_FILES) return fill(T.err_count, { max: MAX_FILES });
      if (total() > MAX_SEND) return T.err_total;
      return "";
    }
    // above BIG_SEND the 7-day option is off (the server refuses it: ttl_big)
    function ttlRule() {
      var sel = $("share-ttl"), note = $("share-ttl-note");
      if (!sel) return;
      var big = form.dataset.kind === "files" && total() > BIG_SEND, tm = teamOn();
      // private: no 7 days above BIG_SEND; Team: no 30 days above BIG_SEND (7 days stays)
      Array.prototype.forEach.call(sel.options, function (o) { if (o.value === (tm ? "30d" : "7d")) o.disabled = big; });
      if (big && sel.value === (tm ? "30d" : "7d")) sel.value = tm ? "7d" : "24h";
      if (note) note.textContent = tm ? T.t_ttl_note : T.ttl_big;
      show(note, big);
    }
    function render() {
      var list = $("share-flist"), has = files.length > 0, sum = total(), p = problem();
      list.textContent = "";
      files.forEach(function (f, i) {
        var li = el("li"), rm = el("button", "share-rm", "×");
        rm.type = "button"; rm.setAttribute("aria-label", fill(T.remove, { name: f.name }));
        rm.addEventListener("click", function () {
          files.splice(i, 1); render();
          var next = list.querySelector(".share-rm") || (files.length ? null : drop);
          if (next) next.focus();
        });
        li.appendChild(el("span", "share-fname", f.name)); li.appendChild(el("span", "share-fsize", size(f.size))); li.appendChild(rm);
        list.appendChild(li);
      });
      show(list, has); show($("share-total"), has); show($("share-add"), has); show(drop, !has);
      var pct = Math.min(100, Math.round(sum / MAX_SEND * 100));
      var txt = $("share-total-txt"), parts = T.total.split("{size}");
      txt.textContent = "";
      txt.appendChild(document.createTextNode(parts[0]));
      txt.appendChild(el("strong", null, size(sum)));
      txt.appendChild(document.createTextNode(fill(parts[1] || "", { max: size(MAX_SEND) })));
      $("share-total-pct").textContent = pct + "%";
      $("share-total-bar").style.width = pct + "%";
      $("share-total-bar").parentNode.classList.toggle("is-warn", sum > MAX_SEND);
      $("share-files-foot").textContent = has ? count(files.length) + " · " + size(sum) : T.foot_none;
      submit.disabled = !has || !!p;
      ttlRule();
      fail(p);
    }
    function add(list, folderSeen) {
      var known = {};
      files.forEach(function (f) { known[f.name + "|" + f.size + "|" + f.lastModified] = 1; });
      Array.prototype.forEach.call(list, function (f) {
        var id = f.name + "|" + f.size + "|" + f.lastModified;
        if (!known[id]) { known[id] = 1; files.push(f); }
      });
      show($("share-limit"), false);
      render();
      if (folderSeen && !problem()) fail(T.err_folder);
    }
    input.addEventListener("change", function () { add(input.files); input.value = ""; });
    form.querySelectorAll("label.share-drop").forEach(function (lab) {
      lab.addEventListener("keydown", function (e) {
        if (e.key === "Enter" || e.key === " ") { e.preventDefault(); input.click(); }
      });
    });
    var box = $("share-files-box");
    ["dragenter", "dragover"].forEach(function (t) {
      box.addEventListener(t, function (e) { e.preventDefault(); drop.classList.add("is-over"); });
    });
    ["dragleave", "drop"].forEach(function (t) {
      box.addEventListener(t, function () { drop.classList.remove("is-over"); });
    });
    box.addEventListener("drop", function (e) {
      e.preventDefault();
      var dt = e.dataTransfer, folder = false, picked = [];
      if (!dt) return;
      if (dt.items && dt.items.length) {
        Array.prototype.forEach.call(dt.items, function (it) {
          if (it.kind !== "file") return;
          var entry = it.webkitGetAsEntry && it.webkitGetAsEntry();
          if (entry && entry.isDirectory) { folder = true; return; }
          var f = it.getAsFile(); if (f) picked.push(f);
        });
      } else picked = Array.prototype.slice.call(dt.files || []);
      add(picked, folder);
    });
    form.addEventListener("share-kind", function () {
      if (form.dataset.kind === "files") render(); else { show($("share-limit"), false); ttlRule(); }
    });

    form.addEventListener("submit", function (e) {
      if (form.dataset.kind !== "files") return;
      e.preventDefault();
      fail("");
      show($("share-limit"), false);
      if (!S || !window.ReadableStream) return fail(R.T ? R.T.nocrypto : "");
      if (!files.length) return fail(T.err_nofiles);
      if (problem()) return fail(problem());
      send(files.slice(), $("share-ttl").value, $("share-pw").value, teamOn() ? team.token : null);
    });

    async function send(list, ttl, pw, tk) {
      var ctl = new AbortController(), started = null, cancelled = false;
      var done = list.map(function () { return 0; }), sum = total(), t0 = Date.now(), lastLive = 0;
      var fileDone = list.map(function () { return false; }), chunkLeft = list.map(function (f) { return chunksOf(f.size); });
      var upList = $("share-up-list"), bars = [], labels = [], one = list.length === 1;
      upList.textContent = "";
      list.forEach(function (f) {
        var li = el("li"), lab = el("span", "share-fsize", size(f.size) + (one ? "" : " · " + T.st_wait)), bar = el("div", "share-bar"), i = el("i");
        bar.appendChild(i); li.appendChild(el("span", "share-fname", f.name)); li.appendChild(lab); li.appendChild(el("span"));
        // one file: only the total bar below is shown; the file row keeps name + size
        if (!one) li.appendChild(bar);
        upList.appendChild(li); bars.push(one ? null : i); labels.push(lab);
      });
      show(form, false); show($("share-up"), true); $("share-up-h").focus();
      busy = true;
      var raf = 0;
      function paint() {
        raf = 0;
        var sent = done.reduce(function (a, b) { return a + b; }, 0), pct = sum ? Math.floor(sent / sum * 100) : 100;
        if (!one) list.forEach(function (f, i) {
          var p = fileDone[i] ? 100 : f.size ? Math.floor(done[i] / f.size * 100) : 0;
          bars[i].style.width = p + "%";
          labels[i].textContent = size(f.size) + " · " + (fileDone[i] ? T.st_done : p ? p + "%" : T.st_wait);
        });
        $("share-up-total").textContent = fill(T.up_total, { done: size(sent), total: size(sum) });
        $("share-up-pct").textContent = pct + "%";
        $("share-up-bar").style.width = pct + "%";
        $("share-up-progress").setAttribute("aria-valuenow", String(pct));
        var now = Date.now();
        if (now - lastLive > 5000 || pct === 100) {
          lastLive = now;
          var cur = fileDone.indexOf(false), parts = one ? [] : [fill(T.up_file, { i: (cur < 0 ? list.length : cur + 1), n: list.length })];
          var secs = now - t0 > 3000 && sent ? (sum - sent) / (sent / ((now - t0) / 1000)) : -1;
          if (secs >= 0) parts.push(secs < 60 ? T.eta_lt : secs < 105 ? T.eta_1 : fill(T.eta_n, { n: Math.round(secs / 60) }));
          var line = parts.join(" · ");
          if (one && line) line = line.charAt(0).toUpperCase() + line.slice(1);      // capitalise the first letter
          $("share-up-live").textContent = line;
        }
      }
      function tick() { if (!raf) raf = requestAnimationFrame(paint); }
      paint();

      $("share-up-cancel").onclick = function () { cancelled = true; ctl.abort(); };
      try {
        var K = rnd(32), salt = pw ? rnd(16) : null;
        var Kp = await mixPassword(K, pw, salt);
        var keys = await keyring(Kp, list.length);
        var meta = list.map(function (f) {
          return { name: f.name.slice(0, 255), type: (f.type || "application/octet-stream").slice(0, 100), size: f.size, chunks: chunksOf(f.size) };
        });
        var manifest = await sealManifest(keys.manifest, { v: 2, files: meta });
        var body = { ttl: ttl, has_password: !!pw, check: await checkOf(K), manifest: b64u(manifest),
          files: meta.map(function (m) { return { chunks: m.chunks, cipher_size: m.size + TAG * m.chunks }; }) };
        if (pw) body.pw_salt = b64u(salt);
        if (tk) body.team_token = tk;
        if (cancelled) throw apiError("cancelled", 0);
        started = await postJSON("/share/api/v2/start", body, ctl.signal);
        var sid = started.sid, upTok = started.upload_token;

        // A failed PUT (network, 5xx, 408, 429) never ends the send: after the quick retries we show up_paused and keep
        // trying (browser 'online' event or every PAUSE_RETRY ms) until the server says it is gone or the user cancels.
        var paused = 0;
        var setPaused = function (d) { paused += d; show($("share-up-paused"), paused > 0); };
        var waitOnline = function () {
          return new Promise(function (res) {
            var tm, fin = function () { clearTimeout(tm); window.removeEventListener("online", fin); ctl.signal.removeEventListener("abort", fin); res(); };
            tm = setTimeout(fin, PAUSE_RETRY);
            window.addEventListener("online", fin); ctl.signal.addEventListener("abort", fin);
          });
        };
        var putResilient = async function (make) {
          var isPaused = false;
          try {
            for (var a = 0; ; a++) {
              var r = null;
              try { r = await make(); } catch (e) { if (e && e.name === "AbortError") throw e; }
              if (r && r.ok) return r;
              if (r && (r.status === 507 || !(r.status >= 500 || r.status === 408 || r.status === 429))) throw await errorOf(r);
              if (a < BACKOFF.length) await sleep(BACKOFF[a]);
              else { if (!isPaused) { isPaused = true; setPaused(1); } await waitOnline(); }
              if (ctl.signal.aborted) { var ab = new Error("aborted"); ab.name = "AbortError"; throw ab; }
            }
          } finally { if (isPaused) setPaused(-1); }
        };
        var putOne = async function (i, j) {
          var f = list[i], from = j * CHUNK, to = Math.min(f.size, from + CHUNK), plain;
          try { plain = new Uint8Array(await f.slice(from, to).arrayBuffer()); } catch (e) { throw apiError("read", 0); }
          if (plain.length !== to - from) throw apiError("read", 0);
          var ct = await encChunk(keys.files[i], i, j, j === meta[i].chunks - 1, plain);
          // IV = chunk index, so a resent chunk must be the same plaintext. Same key + IV + plaintext
          // gives the same GCM tag; a different tag means the file changed on disk -> stop instead of reusing the IV.
          var tag = b64u(ct.subarray(ct.length - TAG)), key = i + "/" + j;
          if (sentTag[key] && sentTag[key] !== tag) throw apiError("read", 0);
          sentTag[key] = tag;
          await putResilient(function () {
            return fetch("/share/api/v2/" + sid + "/" + i + "/" + j, { method: "PUT", credentials: "omit", cache: "no-store",
              signal: ctl.signal, headers: { "Content-Type": "application/octet-stream", "X-Upload-Token": upTok }, body: ct });
          });
          return plain.length;
        };
        var tasks = [], next = 0, sentTag = {};
        meta.forEach(function (m, i) { for (var j = 0; j < m.chunks; j++) tasks.push([i, j]); });
        var worker = async function () {
          while (next < tasks.length) {
            var t = tasks[next++], n = await putOne(t[0], t[1]);
            done[t[0]] += n;
            if (--chunkLeft[t[0]] === 0) fileDone[t[0]] = true;
            tick();
          }
        };
        var pool = [];
        for (var w = 0; w < UP_PARALLEL; w++) pool.push(worker());
        try { await Promise.all(pool); } catch (e) { ctl.abort(); throw e; }

        $("share-up-live").textContent = T.finishing;
        var fin = null;
        for (var round = 0; !fin; round++) {
          try { fin = await postJSON("/share/api/v2/" + sid + "/finish", { upload_token: upTok }, ctl.signal); } catch (e) {
            if (e.code !== "incomplete" || round >= 2) throw e;
            var miss = (await missingOf(sid, upTok)) || [];
            for (var q = 0; q < miss.length; q++) await putOne(miss[q][0], miss[q][1]);
          }
        }
        busy = false;
        ready(list, ttl, !!pw, sid, K, started.status_token, fin.expires_at || started.expires_hint);
        if (tk) refreshInfo();
      } catch (e) {
        busy = false;
        if (started) {                                     // free the reserved space; nothing half-sent stays behind
          postJSON("/share/api/v2/" + started.sid + "/delete", { status_token: started.status_token }).catch(function () {});
        }
        show($("share-up"), false); show(form, true);
        var code = cancelled ? "cancelled" : (e && e.code) || (e && e.name === "AbortError" ? "network" : "upload");
        if (tk && (code === "token_invalid" || code === "team_off")) { forget(); team = null; applyTeam(true); }
        render();
        if (code === "limit_sends" && !tk) show($("share-limit"), true); else fail(messageOf(code, tk));
        submit.focus();
      }
    }

    // Team accounts
    // The browser keeps {token, expires_at} in localStorage 'rx_share_team' (90 days). Everything works without storage.
    var TKEY = "rx_share_team", teamEmail = "", base30 = $("share-ttl") ? $("share-ttl").value : "24h";
    function stored() { try { return JSON.parse(localStorage.getItem(TKEY) || "null"); } catch (e) { return null; } }
    function keep(tok, exp) { try { localStorage.setItem(TKEY, JSON.stringify({ token: tok, expires_at: exp || "" })); } catch (e) { /* no storage */ } }
    function forget() { try { localStorage.removeItem(TKEY); } catch (e) { /* no storage */ } }
    function initials(name) {
      var w = String(name || "").split(/\s+/).filter(Boolean).slice(0, 2);
      return w.map(function (x) { return Array.from(x)[0].toUpperCase(); }).join("") || "?";
    }
    function teamName() { return team ? (team.company || team.domain) : ""; }
    function gb(n) { return (n / 1073741824).toLocaleString(LOC, { maximumFractionDigits: 1 }) + " GB"; }
    function teamErr(id, e) {
      var box = $(id), code = e && e.code;
      box.textContent = code === "network" ? T.err_net : T["t_err_" + code] || (R.T || {}).err_server || T.err_upload;
      show(box, true);
    }
    function applyTeam(resetTtl) {
      var on = teamOn(), sel = $("share-ttl");
      show($("team-bar"), !!team);
      show($("team-entry"), !team);
      if (team) {
        var lg = $("team-logo"); lg.textContent = "";
        if (on && team.logo_url && String(team.logo_url).indexOf("/share/team-logo/") === 0) {
          var im = el("img"); im.src = team.logo_url; im.alt = ""; im.width = 40; im.height = 40; lg.appendChild(im);
        } else lg.textContent = on ? initials(teamName()) : "?";
        $("team-bar-b").textContent = on ? fill(T.t_bar_b, { company: teamName() }) : T.t_bar_b_priv;
        $("team-bar-sub").textContent = on ? fill(T.t_bar_sub, { domain: team.domain }) : T.t_bar_sub_priv;
        $("team-priv").textContent = on ? T.t_bar_priv : T.t_bar_team;
      }
      show($("team-limits"), on); show($("team-recv-note"), on);
      if (on) {
        var L = team.limits || {}, U = team.usage || {}, st = U.stored_bytes || 0, mx = L.stored_bytes || 0;
        $("team-lim-h").textContent = fill(T.t_lim_h, { company: teamName(), size: String(team.size || "").toUpperCase() });
        $("team-lim").textContent = fill(T.t_lim, { sent: U.sent_today || 0, max: L.sends_per_day || 0, stored: gb(st), smax: gb(mx) });
        var bb = $("team-lim-bar"), pct = mx ? Math.min(100, Math.round(st / mx * 100)) : 0;
        bb.firstElementChild.style.width = pct + "%"; bb.classList.toggle("is-warn", pct >= 85);
        bb.setAttribute("aria-label", fill(T.t_lim_aria, { stored: gb(st), smax: gb(mx) }));
        $("team-recv").textContent = fill(T.t_recv, { domain: team.domain });
      }
      // storage periods: 30 days only for a company send; the company default is preselected
      if (sel) {
        Array.prototype.slice.call(sel.options).forEach(function (o) { if (o.value === "30d") sel.removeChild(o); else o.textContent = (T.ttl || {})[o.value] || o.value; });
        if (on) {
          var o30 = el("option", null, T.t_ttl30); o30.value = "30d"; sel.appendChild(o30);
          var dflt = team.default_ttl;
          Array.prototype.forEach.call(sel.options, function (o) { if (o.value === dflt) o.textContent = fill(T.t_ttl_def, { ttl: o.textContent }); });
          if (resetTtl && dflt) sel.value = dflt;
        } else if (resetTtl || sel.value === "30d") sel.value = base30;
      }
      ttlRule();
    }
    function setTeam(info, token) { team = Object.assign({}, info, { token: token }); priv = false; }
    async function refreshInfo() {
      if (!team) return;
      try { var r = await postJSON("/share/api/team/info", { token: team.token }); var p = priv; setTeam(r, team.token); priv = p; applyTeam(false); }
      catch (e) { if (e.code === "token_invalid" || e.code === "team_off") { forget(); team = null; applyTeam(true); } }
    }
    function panel(step) {
      show($("team-panel"), !!step);
      ["1", "2", "3"].forEach(function (n) { show($("team-s" + n), n === step); });
      var f = { "1": "team-email", "2": "team-code", "3": "team-go3" }[step];
      if (f) $(f).focus();
    }
    async function codeRequest(again) {
      var mail = $("team-email").value.trim();
      show($("team-e1"), false); show($("team-e2"), false); show($("team-resent"), false);
      if (!mail) return teamErr("team-e1", { code: "bad_email" });
      var b = $(again ? "team-again" : "team-go1"); b.disabled = true;
      try {
        await postJSON("/share/api/team/code_request", { email: mail, lang: LOC.slice(0, 2) });
        teamEmail = mail;
        $("team-s2-text").textContent = fill(T.t_s2_text, { email: mail });
        if (again) show($("team-resent"), true); else { $("team-code").value = ""; panel("2"); }
      } catch (e) { teamErr(again ? "team-e2" : "team-e1", e); }
      b.disabled = false;
    }
    async function codeCheck() {
      var code = $("team-code").value.replace(/\s+/g, "");
      show($("team-e2"), false);
      if (!/^\d{6}$/.test(code)) return teamErr("team-e2", { code: "code_wrong" });
      var b = $("team-go2"); b.disabled = true;
      try {
        var r = await postJSON("/share/api/team/code_check", { email: teamEmail, code: code });
        keep(r.token, r.expires_at);
        setTeam(r, r.token); applyTeam(true);
        $("team-ok-b").textContent = fill(T.t_ok_b, { company: teamName() });
        $("team-ok-t").textContent = fill(T.t_ok, { domain: team.domain });
        panel("3");
        refreshInfo();
      } catch (e) { teamErr("team-e2", e); }
      b.disabled = false;
    }
    function initTeam() {
      if (!$("team-panel")) return;
      $("team-open").addEventListener("click", function () { show($("team-entry"), false); panel("1"); });
      $("team-cancel").addEventListener("click", function () { panel(""); show($("team-entry"), !team); $("team-open").focus(); });
      $("team-go1").addEventListener("click", function () { codeRequest(false); });
      $("team-again").addEventListener("click", function () { codeRequest(true); });
      $("team-change").addEventListener("click", function () { panel("1"); });
      $("team-go2").addEventListener("click", codeCheck);
      $("team-go3").addEventListener("click", function () { panel(""); submit.focus(); });
      $("team-email").addEventListener("keydown", function (e) { if (e.key === "Enter") { e.preventDefault(); codeRequest(false); } });
      $("team-code").addEventListener("keydown", function (e) { if (e.key === "Enter") { e.preventDefault(); codeCheck(); } });
      $("team-priv").addEventListener("click", function () { priv = !priv; applyTeam(true); });
      $("team-out").addEventListener("click", function () {
        var tok = team && team.token;
        forget(); team = null; priv = false; applyTeam(true);
        if (tok) postJSON("/share/api/team/logout", { token: tok }).catch(function () {});
      });
      show($("team-entry"), true);
      var sv = stored(), exp = sv && sv.expires_at ? Date.parse(sv.expires_at) : NaN;
      if (!sv || typeof sv.token !== "string" || !sv.token) { if (sv) forget(); return; }
      if (!isNaN(exp) && exp <= Date.now()) { forget(); return; }
      postJSON("/share/api/team/info", { token: sv.token }).then(function (r) {
        setTeam(r, sv.token); applyTeam(true);
      }).catch(function (e) { if (e.code === "token_invalid" || e.code === "team_off") forget(); });
    }
    initTeam();
    async function missingOf(sid, upTok) {
      try {
        var r = await fetch("/share/api/v2/" + sid + "/finish", { method: "POST", credentials: "omit", cache: "no-store",
          headers: { "Content-Type": "application/json" }, body: JSON.stringify({ upload_token: upTok }) });
        var j = await r.json();
        return r.status === 409 && Array.isArray(j.missing) ? j.missing : null;
      } catch (e) { return null; }
    }
    function messageOf(code, tk) {
      var RT = R.T || {};
      if (tk) {
        var tt = T["t_err_" + code];
        if (tt) return tt;
      }
      return { cancelled: T.cancelled, limit_bytes: T.err_day_bytes, ttl_big: T.err_ttl_big, full: RT.err_full, too_big: T.err_total,
        limited: RT.err_limit, gone: T.err_slow, bad_token: T.err_slow, network: T.err_net, read: T.err_read }[code] || T.err_upload;
    }
    function ready(list, ttl, hasPw, sid, K, statusTok, expires) {
      var base = location.origin + root.dataset.base;
      var link = base + "/f/" + sid + "#" + b64u(K), status = base + "/status/" + sid + "#" + statusTok;
      files = []; render(); $("share-pw").value = "";
      show($("share-up"), false); show($("share-ready"), true);
      var sum = list.reduce(function (n, f) { return n + f.size; }, 0);
      var sumEl = $("share-ready-sum");
      sumEl.textContent = fill(T.ready_sum, { files: count(list.length) + " · " + size(sum), until: when(expires), ttl: (T.ttl || {})[ttl] || ttl });
      show(sumEl, true);
      var inp = $("share-link"), copyBtn = $("share-copy");
      inp.value = link; inp.focus(); inp.select();
      copyBtn.addEventListener("click", function () { R.copy(link, inp, copyBtn, R.T.copy); });
      $("share-another").textContent = T.another;
      if (R.sendButtons) R.sendButtons(link, hasPw, list.length === 1);
      var sInp = $("share-status-link"), sCopy = $("share-status-copy");
      sInp.value = status; $("share-status-view").href = status;
      sCopy.addEventListener("click", function () { R.copy(status, sInp, sCopy, T.status_copy); });
      show($("share-statusbox"), true);
      var del = $("share-delete");
      del.addEventListener("click", function () {
        del.disabled = true;
        postJSON("/share/api/v2/" + sid + "/delete", { status_token: statusTok }).then(function () {
          inp.value = ""; show(copyBtn, false); show(del, false); show($("share-send"), false);
          $("share-ready-note").textContent = R.T.deleted;
        }, function () { del.disabled = false; });
      });
    }
  }

  // Opening (receiver)
  function initOpen() {
    var sid = root.dataset.sid, view = $("s2-view"), K = null, store = "rixshare2:" + sid;
    try { K = location.hash.length > 1 ? unb64u(location.hash.slice(1)) : null; } catch (e) { K = null; }
    var swP = registerSw();
    initReport(sid, K);
    // a corrected link pasted into the same tab only changes the #fragment: start again with the new key
    window.addEventListener("hashchange", function () { if (location.hash.length > 1 && !busy) location.reload(); });
    if (!K || K.length !== 32) { show($("share-nokey"), true); view.disabled = true; return; }
    if (!S || !window.ReadableStream) { $("share-nokey").textContent = (R.T || {}).nocrypto || ""; show($("share-nokey"), true); view.disabled = true; return; }
    var saved = null;
    try { saved = JSON.parse(sessionStorage.getItem(store) || "null"); } catch (e) { saved = null; }
    if (saved && saved.download_token) { afterClaim(saved); return; }

    function gone() {
      show($("s2-open"), false); show($("s2-pwform"), false); show($("s2-files"), false); show($("share-gone"), true);
      show($("s2-abuse"), false); show($("s2-report"), false); show($("s2-org"), false);
      try { sessionStorage.removeItem(store); } catch (e) { /* private mode */ }
    }
    // show progress at once (opening can take a moment on a slow device)
    function busyBtn(b, on) {
      if (!b) return;
      if (on) { b.dataset.label = b.dataset.label || b.textContent; b.textContent = T.opening || b.textContent; }
      else if (b.dataset.label) { b.textContent = b.dataset.label; }
      b.disabled = on; b.setAttribute("aria-busy", on ? "true" : "false");
    }
    view.addEventListener("click", async function () {
      busyBtn(view, true);
      show($("share-nokey"), false);
      try {
        var got = await postJSON("/share/api/v2/" + encodeURIComponent(sid) + "/open", { check: await checkOf(K) });
        try { sessionStorage.setItem(store, JSON.stringify(got)); } catch (e) { /* private mode: only this page */ }
        await afterClaim(got);
        busyBtn(view, false);
      } catch (e) {
        busyBtn(view, false);
        if (e.code === "gone" || e.code === "not_found") return gone();
        $("share-nokey").textContent = e.code === "wrong_key" ? T.bad_link : e.code === "limited" ? T.err_limit : e.code === "network" ? T.err_net : (R.T || {}).err_server;
        show($("share-nokey"), true);
        view.disabled = e.code === "wrong_key";
      }
    });

    async function afterClaim(got) {
      var bytes;
      try { bytes = unb64u(got.manifest); } catch (e) { bytes = new Uint8Array(0); }
      async function unlock(pw) {
        var salt = pw ? unb64u(got.pw_salt || "") : null;
        var keys = await keyring(await mixPassword(K, pw, salt), (got.files || []).length);
        var m = await openManifest(keys.manifest, bytes);
        if (!manifestOk(m, got.files)) throw new Error("manifest");
        return { keys: keys, m: m };
      }
      if (!got.has_password) {
        try { return showFiles(got, await unlock("")); } catch (e) {
          show($("s2-open"), true); $("share-nokey").textContent = T.bad_link; show($("share-nokey"), true); view.disabled = true; return;
        }
      }
      show($("s2-open"), false); show($("s2-pwform"), true);
      var pin = $("s2-pw-in"); pin.focus();
      $("s2-pwform").addEventListener("submit", async function (e) {
        e.preventDefault();
        show($("s2-pw-error"), false);
        var btn = e.target.querySelector("button"); busyBtn(btn, true);
        try { showFiles(got, await unlock(pin.value)); } catch (e2) { show($("s2-pw-error"), true); pin.select(); }
        busyBtn(btn, false);
      });
    }

    function showFiles(got, ctx) {
      var files = ctx.m.files, keys = ctx.keys, tok = got.download_token;
      var names = uniqueNames(files.map(function (f) { return f.name; }), T.fallback_name);
      var fetched = files.map(function (f) { return new Uint8Array(f.chunks); });
      var progress = files.map(function () { return 0; }), saved = files.map(function () { return false; });
      var allSize = files.reduce(function (n, f) { return n + f.size; }, 0), finished = false, running = false;
      var kept = {};                                      // Blob saves stay in this tab for 'save again'

      show($("s2-open"), false); show($("s2-pwform"), false); show($("s2-files"), true);
      var h = $("s2-files-h"); h.textContent = count(files.length) + " · " + size(allSize); h.focus();
      var list = $("s2-flist"), btns = [], labs = [], bars = [], all = $("s2-all");
      files.forEach(function (f, i) {
        var li = el("li"), lab = el("span", "share-fsize", size(f.size)), b = el("button", "btn btn-outline", T.dl_one);
        var bar = el("div", "share-bar"), fillI = el("i");
        b.type = "button"; b.setAttribute("aria-label", T.dl_one + ": " + names[i]);
        b.addEventListener("click", function () { run(i); });
        bar.appendChild(fillI); bar.hidden = true;
        li.appendChild(el("span", "share-fname", names[i])); li.appendChild(lab); li.appendChild(b); li.appendChild(bar);
        list.appendChild(li); btns.push(b); labs.push(lab); bars.push(fillI);
      });
      if (files.length === 1) { show(all.parentNode, false); btns[0].className = "btn btn-grad"; }
      all.addEventListener("click", function () { run(-1); });
      var swReg = null;
      swP.then(function (reg) {
        swReg = reg;
        if (!reg && files.length > 1 && zipSize(entries()) > BLOB_MAX) { all.disabled = true; note(T.nosw); }
      });
      function note(t) { var n = $("s2-note"); n.textContent = t; show(n, !!t); }
      function entries() { return files.map(function (f, i) { return { name: names[i], size: f.size }; }); }
      function setBusy(on) {
        running = on; busy = on;
        btns.forEach(function (b) { b.disabled = on || finished; });
        all.disabled = on || finished || (!swReg && zipSize(entries()) > BLOB_MAX);
        $("s2-live").textContent = on ? T.dl_busy : "";
      }
      function paint(i) {
        var f = files[i], p = f.size ? Math.floor(progress[i] / f.size * 100) : 100;
        bars[i].parentNode.hidden = false; bars[i].style.width = p + "%";
        labs[i].textContent = size(f.size) + " · " + (p >= 100 ? T.dl_saved : p + "%");
      }

      async function getChunk(i, j) {
        var want = j < files[i].chunks - 1 ? CHUNK + TAG : files[i].size + TAG * files[i].chunks - (files[i].chunks - 1) * (CHUNK + TAG);
        for (var a = 0; ; a++) {
          var r = null, buf = null;
          try {
            r = await fetch("/share/api/v2/" + sid + "/" + i + "/" + j, { credentials: "omit", cache: "no-store", headers: { "X-Download-Token": tok } });
            if (r.ok) buf = new Uint8Array(await r.arrayBuffer());
          } catch (e) { r = null; }
          if (r && (r.status === 403 || r.status === 404)) throw apiError("gone", r.status);
          if (buf && buf.length === want) return buf;
          if (a < BACKOFF.length) { await sleep(BACKOFF[a]); continue; }
          // long sends: after the quick retries keep waiting (browser 'online' event or every PAUSE_RETRY ms) for ~10 min
          if (a >= BACKOFF.length + 40) throw apiError("network", 0);
          await new Promise(function (res) {
            var tm, fin = function () { clearTimeout(tm); window.removeEventListener("online", fin); res(); };
            tm = setTimeout(fin, PAUSE_RETRY); window.addEventListener("online", fin);
          });
        }
      }
      // Decrypted bytes of file i, chunk by chunk, with two chunks fetched ahead.
      async function* plainOf(i) {
        var n = files[i].chunks, q = [], next = 0, j;
        progress[i] = 0;
        var top = function () { while (q.length < 2 && next < n) { var p = getChunk(i, next++); p.catch(function () {}); q.push(p); } };
        top();
        for (j = 0; j < n; j++) {
          var ct = await q.shift(); top();
          var pt;
          try { pt = await decChunk(keys.files[i], i, j, j === n - 1, ct); } catch (e) { throw apiError("damaged", 0); }
          fetched[i][j] = 1; progress[i] += pt.length; paint(i);
          yield pt;
        }
        if (progress[i] !== files[i].size) throw apiError("damaged", 0);
      }
      function wrap(gen) {                                // async iterator -> object with next()/return() for the sinks
        var it = gen[Symbol.asyncIterator]();
        return { next: function () { return it.next(); }, stop: function () { try { it.return(); } catch (e) { /* done */ } } };
      }
      async function run(which) {
        if (running || finished) return;
        show($("s2-error"), false);
        setBusy(true);
        var name = which < 0 ? T.zip_name : names[which];
        var len = which < 0 ? zipSize(entries()) : files[which].size;
        var make = function () { return wrap(which < 0 ? zipStream(entries(), plainOf) : plainOf(which)); };
        try {
          var viaSw = false;
          if (swReg && swReg.active) {
            try { await swDownload(swReg, name, len, make()); viaSw = true; } catch (e) { if (e.code !== "nostart") throw e; }
          }
          if (!viaSw) {
            if (len > BLOB_MAX && (which < 0 || swReg)) throw apiError("nosave", 0);
            if (len > BLOB_MAX) note(T.nosw_big);
            kept[name] = await blobDownload(name, make());
          }
          if (which < 0) saved.fill(true); else saved[which] = true;
          await maybeDone();
        } catch (e) {
          var c = e && e.code, m = { gone: T.err_dl_gone, damaged: T.err_damaged, network: T.err_dl_net, nosave: T.err_save, cancel: "" }[c];
          var box = $("s2-error"); box.textContent = m == null ? T.err_dl_net : m; show(box, !!box.textContent);
          if (c === "gone") {
            finished = true;
            try { sessionStorage.removeItem(store); } catch (e2) { /* ignore */ }
            try { history.replaceState(null, "", location.pathname); } catch (e2) { /* keep going */ }
          }
        }
        setBusy(false);
      }
      async function maybeDone() {
        if (finished || !fetched.every(function (f) { return f.every(function (x) { return x === 1; }); })) return;
        finished = true;
        try { await postJSON("/share/api/v2/" + sid + "/done", { download_token: tok }); } catch (e) { /* purge does it later */ }
        try { sessionStorage.removeItem(store); } catch (e) { /* ignore */ }
        try { history.replaceState(null, "", location.pathname); } catch (e) { /* keep going */ }
        show($("s2-done"), true); show($("s2-abuse"), false); show($("s2-report"), false);
        all.disabled = true; btns.forEach(function (b) { b.disabled = true; });
        // The server copy is gone now; if the browser failed to store a Blob save, it can be saved again from memory.
        var again = $("s2-again"), keptNames = Object.keys(kept);
        if (!again || !keptNames.length) return;
        keptNames.forEach(function (n) {
          var b = el("button", "btn btn-outline", keptNames.length > 1 ? T.save_again + ": " + n : T.save_again);
          b.type = "button"; b.addEventListener("click", function () { saveBlob(n, kept[n]); });
          $("s2-again-btns").appendChild(b);
        });
        show(again, true);
      }
    }
  }

  // Download sinks
  function registerSw() {
    if (!("serviceWorker" in navigator) || !window.ReadableStream || !window.MessageChannel) return Promise.resolve(null);
    return navigator.serviceWorker.register("/share/dl-sw.js", { scope: "/share/dl/" }).then(function (reg) {
      if (reg.active) return reg;
      var w = reg.installing || reg.waiting;
      if (!w) return null;
      return new Promise(function (res) {
        var t = setTimeout(function () { res(reg.active ? reg : null); }, 8000);
        w.addEventListener("statechange", function () {
          if (w.state === "activated") { clearTimeout(t); res(reg); }
          if (w.state === "redundant") { clearTimeout(t); res(null); }
        });
      });
    }).catch(function () { return null; });
  }
  // The page hands the bytes to our own service worker, which answers a download URL with them as a stream (the
  // StreamSaver idea, written here). If the worker does not see the request within 8 s nothing has been read yet,
  // and the caller falls back to a Blob.
  function swDownload(reg, name, len, src) {
    return new Promise(function (resolve, reject) {
      var ch = new MessageChannel(), id = b64u(rnd(12)), started = false, over = false, frame = el("iframe");
      var ping = setInterval(function () { if (reg.active) reg.active.postMessage({ t: "ping" }); }, 10000);
      var timer = setTimeout(function () { if (!started) end(apiError("nostart", 0)); }, 8000);
      function end(e) {
        if (over) return;
        over = true; clearInterval(ping); clearTimeout(timer);
        setTimeout(function () { ch.port1.close(); frame.remove(); }, 60000);
        if (e) { src.stop(); reject(e); } else resolve();
      }
      ch.port1.onmessage = function (ev) {
        var m = ev.data || {};
        if (m.t === "start") { started = true; clearTimeout(timer); }
        else if (m.t === "cancel") end(apiError("cancel", 0));
        else if (m.t === "pull" && !over) {
          src.next().then(function (r) {
            if (r.done) { ch.port1.postMessage({ t: "end" }); end(null); }
            else ch.port1.postMessage({ t: "data", d: r.value }, [r.value.buffer]);
          }, function (e) { ch.port1.postMessage({ t: "error" }); end(e); });
        }
      };
      reg.active.postMessage({ t: "reg", id: id, name: name, size: len }, [ch.port2]);
      frame.hidden = true; frame.title = "download";
      frame.src = "/share/dl/" + id + "/" + encodeURIComponent(name);
      document.body.appendChild(frame);
    });
  }
  async function blobDownload(name, src) {
    var parts = [];
    for (;;) { var r = await src.next(); if (r.done) break; parts.push(r.value); }
    var blob = new Blob(parts, { type: "application/octet-stream" });
    saveBlob(name, blob);
    return blob;
  }
  function saveBlob(name, blob) {
    var url = URL.createObjectURL(blob);
    var a = el("a"); a.href = url; a.download = name; a.hidden = true;
    document.body.appendChild(a); a.click();
    setTimeout(function () { URL.revokeObjectURL(url); a.remove(); }, 120000);
  }

  // Abuse report
  function initReport(sid, K) {
    var btn = $("s2-abuse-btn"), box = $("s2-report"), form = $("s2-repform");
    if (!btn || !box) return;
    btn.addEventListener("click", function () {
      var open = box.hidden;
      show(box, open); btn.setAttribute("aria-expanded", String(open));
      if (open) { $("s2-why").focus(); box.scrollIntoView({ block: "nearest" }); }
    });
    $("s2-rep-back").addEventListener("click", function () { show(box, false); btn.setAttribute("aria-expanded", "false"); btn.focus(); });
    form.addEventListener("submit", async function (e) {
      e.preventDefault();
      var err = $("s2-rep-error"), more = $("s2-more").value.trim();
      var reason = ($("s2-why").value + (more ? ": " + more : "")).slice(0, MAX_REASON);
      show(err, false);
      form.querySelector("button[type=submit]").disabled = true;
      try {
        // the same key check as /open: the id alone (visible in logs and proxies) cannot delete a send
        var check = K && K.length === 32 ? await checkOf(K) : "";
        await postJSON("/share/api/v2/" + encodeURIComponent(sid) + "/report", { reason: reason, check: check });
        done(T.rep_thanks, true);
      } catch (e2) {
        if (e2.code === "gone" || e2.code === "not_found") done(T.rep_gone, false);
        else if (e2.code === "wrong_key") { err.textContent = T.rep_key || T.rep_err; show(err, true); }   // a cut-off link: retrying does not help
        else { err.textContent = T.rep_err; show(err, true); form.querySelector("button[type=submit]").disabled = false; }
      }
    });
    function done(msg, blocked) {
      show(form, false); var p = $("s2-rep-done"); p.textContent = msg; show(p, true);
      show($("s2-abuse"), false);
      if (blocked) {
        show($("s2-open"), false); show($("s2-pwform"), false); show($("s2-files"), false);
        try { sessionStorage.removeItem("rixshare2:" + sid); } catch (e) { /* ignore */ }
      }
      p.setAttribute("tabindex", "-1"); p.focus();
    }
  }

  // Status page (sender)
  function initStatus() {
    var sid = root.dataset.sid, tok = location.hash.slice(1), del = $("s2-st-del");
    function fail(msg) { show($("s2-st-loading"), false); var e = $("s2-st-error"); e.textContent = msg; show(e, true); }
    if (!tok) return fail(T.st_missing);
    function row(dl, k, v) { dl.appendChild(el("dt", null, k)); dl.appendChild(el("dd", null, v)); }
    async function load() {
      var st;
      try { st = await postJSON("/share/api/v2/" + encodeURIComponent(sid) + "/status", { status_token: tok }); } catch (e) {
        show($("s2-st-box"), false); show(del, false);
        return fail(e.code === "network" ? T.err_net : e.code === "limited" ? T.err_limit : T.st_unknown);
      }
      var state = st.state === "reported" ? "deleted" : st.state;
      show($("s2-st-loading"), false); show($("s2-st-error"), false);
      var pill = $("s2-st-pill");
      pill.textContent = (T.pill || {})[state] || state;
      pill.className = "share-pill" + (state === "opened" || state === "downloaded" ? " is-yes" : "");
      var dl = $("s2-st-kv"), gone = ["downloaded", "deleted", "expired"].indexOf(state) >= 0;
      dl.textContent = "";
      if (st.opened_at) row(dl, T.k_opened, when(st.opened_at));
      if (st.done_at && state === "downloaded") row(dl, T.k_done, when(st.done_at));
      row(dl, T.k_content, count(st.files || 0) + " · " + size(st.total_size || 0) + (gone ? " " + T.removed : ""));
      row(dl, T.k_sent, when(st.created_at));
      if (st.expires_at && (state === "ready" || state === "expired")) row(dl, state === "ready" ? T.k_expires : T.k_expired, when(st.expires_at));
      $("s2-st-text").textContent = (T.say || {})[state] || "";
      show($("s2-st-box"), true);
      show(del, ["uploading", "ready", "opened"].indexOf(state) >= 0);
    }
    del.addEventListener("click", async function () {
      if (!window.confirm(T.st_confirm)) return;
      del.disabled = true;
      try { await postJSON("/share/api/v2/" + encodeURIComponent(sid) + "/delete", { status_token: tok }); } catch (e) { /* load() shows the state */ }
      del.disabled = false;
      load();
    });
    load();
  }
})();
