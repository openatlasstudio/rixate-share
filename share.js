// Share a secret: all encryption happens here, in the browser (Web Crypto, AES-256-GCM).
// Link format: /share/s/<id>#<key>. The key (32 random bytes, base64url) is only in the fragment, which browsers never
// send to a server. With an extra password the AES key is SHA-256(key || PBKDF2-SHA256(password, salt, 310000)).
// Blob (base64url): version byte (1 = no password, 2 = password) | salt (16, only v2) | iv (12) | ciphertext + tag.
(function () {
  "use strict";
  var root = document.getElementById("share");
  if (!root) return;
  var T = JSON.parse(document.getElementById("share-i18n").textContent);
  var subtle = window.crypto && window.crypto.subtle;
  var ITER = 310000;
  var $ = function (id) { return document.getElementById(id); };
  var enc = new TextEncoder(), dec = new TextDecoder();

  function b64u(bytes) {
    var s = "", i;
    for (i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function unb64u(str) {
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
  function aesKey(raw, password, salt) {
    if (!password) return subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
    return subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]).then(function (pk) {
      return subtle.deriveBits({ name: "PBKDF2", salt: salt, iterations: ITER, hash: "SHA-256" }, pk, 256);
    }).then(function (bits) {
      return subtle.digest("SHA-256", concat(raw, new Uint8Array(bits)));
    }).then(function (mixed) {
      return subtle.importKey("raw", mixed, "AES-GCM", false, ["encrypt", "decrypt"]);
    });
  }
  // A check value derived from the key (SHA-256 of a label + key, first 22 base64url characters). The server
  // stores only a hash of it and refuses to open a secret whose link key does not match, so a damaged link does not burn
  // the secret. It reveals nothing about the key itself.
  function keyCheck(raw) {
    return subtle.digest("SHA-256", concat(enc.encode("rixate-share-check:"), raw)).then(function (d) {
      return b64u(new Uint8Array(d)).slice(0, 22);
    });
  }
  function copy(text, input, btn, label) {
    function done() { btn.textContent = T.copied; setTimeout(function () { btn.textContent = label; }, 1800); }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, function () { if (input) { input.select(); } });
    } else if (input) { input.select(); }
  }
  function fmt(n) { return n.toLocaleString(T.lang === "nl" ? "nl-NL" : "en-GB"); }
  function show(el, on) { if (el) el.hidden = !on; }
  function size(n) {
    var mb = n / 1048576;
    return mb >= 1 ? mb.toLocaleString(T.lang === "nl" ? "nl-NL" : "en-GB", { maximumFractionDigits: 1 }) + " MB" : Math.max(1, Math.round(n / 1024)) + " kB";
  }
  // File blob (older v1 file links): version 3 (no password) or 4 (password) | salt (16, only v4) |
  // iv (12) | AES-GCM of [2-byte header length | header JSON {n: name, t: type} | file bytes]. The name is encrypted too.
  function unpackFile(plain) {
    var p = new Uint8Array(plain), len = (p[0] << 8) | p[1];
    var head = JSON.parse(dec.decode(p.slice(2, 2 + len)));
    return { name: String(head.n || "bestand"), type: String(head.t || "application/octet-stream"), bytes: p.slice(2 + len) };
  }

  // Create
  // Share v2: the files tab is handled by share_v2.js (chunked upload, up to 10 GB); this part does the tabs and text.
  var form = $("share-form");
  if (form) {
    var text = $("share-text"), counter = $("share-counter"), err = $("share-error"), max = +root.dataset.max;
    var updateCount = function () { counter.textContent = T.counter.replace("{n}", fmt(text.value.length)).replace("{max}", fmt(max)); };
    text.addEventListener("input", updateCount);
    updateCount();
    var fail = function (msg) { err.textContent = msg; show(err, true); $("share-submit").disabled = false; };
    document.querySelectorAll(".share-kind-btn").forEach(function (b) {
      b.addEventListener("click", function () {
        var kind = b.dataset.kind;
        form.dataset.kind = kind;
        document.querySelectorAll(".share-kind-btn").forEach(function (x) { x.setAttribute("aria-pressed", String(x === b)); });
        form.querySelectorAll("[data-for]").forEach(function (el) { show(el, el.dataset.for === kind); });
        show(err, false);
        form.dispatchEvent(new CustomEvent("share-kind"));
      });
    });
    // Files is the default tab; a link with ?soort=tekst (text) opens the text tab.
    if (/[?&]soort=tekst(&|$)/.test(location.search)) { var tb = document.querySelector('.share-kind-btn[data-kind="text"]'); if (tb) tb.click(); }
    form.addEventListener("submit", function (e) {
      e.preventDefault();
      if (form.dataset.kind !== "text") return;          // files: share_v2.js
      show(err, false);
      var value = text.value, pw = $("share-pw").value, ttl = $("share-ttl").value;
      if (!subtle) return fail(T.nocrypto);
      if (!value.trim()) return fail(T.err_empty);
      if (value.length > max) return fail(T.err_long);
      $("share-submit").disabled = true;
      var raw = crypto.getRandomValues(new Uint8Array(32));
      var salt = crypto.getRandomValues(new Uint8Array(16));
      var iv = crypto.getRandomValues(new Uint8Array(12));
      var check = "";
      Promise.all([aesKey(raw, pw, salt), keyCheck(raw)]).then(function (kp) {
        check = kp[1];
        return subtle.encrypt({ name: "AES-GCM", iv: iv }, kp[0], enc.encode(value));
      }).then(function (ct) {
        var v = 1 + (pw ? 1 : 0);
        var blob = pw ? concat(new Uint8Array([v]), salt, iv, new Uint8Array(ct)) : concat(new Uint8Array([v]), iv, new Uint8Array(ct));
        return fetch("/share/api", { method: "POST", headers: { "Content-Type": "application/json" }, credentials: "omit",
          body: JSON.stringify({ ct: b64u(blob), ttl: ttl, pw: !!pw, check: check }) });
      }).then(function (r) {
        if (r.status === 429) throw new Error("limited");
        if (!r.ok) throw new Error("server");
        return r.json();
      }).then(function (made) {
        var link = location.origin + root.dataset.base + "/s/" + made.id + "#" + b64u(raw);
        text.value = ""; $("share-pw").value = "";
        sendButtons(link, !!pw, false);
        show(form, false);
        show($("share-ready"), true);
        var input = $("share-link");
        input.value = link;
        input.focus(); input.select();
        var copyBtn = $("share-copy");
        copyBtn.addEventListener("click", function () { copy(link, input, copyBtn, T.copy); });
        $("share-delete").addEventListener("click", function () {
          fetch("/share/api/" + made.id + "/delete", { method: "POST", headers: { "Content-Type": "application/json" },
            credentials: "omit", body: JSON.stringify({ "delete": made["delete"] }) }).then(function () {
            input.value = ""; show(copyBtn, false); show($("share-delete"), false); show($("share-send"), false);
            $("share-ready-note").textContent = T.deleted;
          });
        });
      }).catch(function (e2) {
        fail(e2 && e2.message === "limited" ? T.err_limit : T.err_server);
      });
    });
  }

  // Send the finished link by mail, WhatsApp or Teams, or with the device's own share sheet. Nothing goes to Rixate.
  // Mail and WhatsApp use the apps on this device (mailto:, whatsapp://), so the link is handed over locally. Teams has
  // no local link format for an open message, so its button opens Microsoft's share page with the full link; Microsoft
  // receives the link including the key.
  function sendButtons(link, hasPw, isFile) {
    var intro = isFile ? T.send_text_file : T.send_text;
    var msg = intro + "\n\n" + link + (hasPw ? "\n\n" + T.send_pw : "");
    $("share-mail").href = "mailto:?subject=" + encodeURIComponent(T.send_subject) + "&body=" + encodeURIComponent(msg);
    $("share-wa").href = "whatsapp://send?text=" + encodeURIComponent(msg);
    $("share-teams").href = "https://teams.microsoft.com/share?href=" + encodeURIComponent(link) + "&msgText=" + encodeURIComponent(intro);
    // Telegram through its own app (tg://, like whatsapp://), not t.me: the link never passes a Telegram web server
    $("share-tg").href = "tg://msg_url?url=" + encodeURIComponent(link) + "&text=" + encodeURIComponent(intro + (hasPw ? "\n\n" + T.send_pw : ""));
    // Discord, Slack and Signal have no share link: copy the ready message to paste there
    var cm = $("share-copymsg");
    if (cm && !cm.dataset.bound) {
      cm.dataset.bound = "1";
      cm.addEventListener("click", function () { copy(cm.dataset.msg, $("share-link"), cm, T.send_copy); });
    }
    if (cm) cm.dataset.msg = msg;
    qrSetup(link);
    var nat = $("share-native");
    if (navigator.share) {
      show(nat, true);
      nat.addEventListener("click", function () {
        navigator.share({ title: T.send_subject, text: msg }).catch(function () { /* closed by the user */ });
      });
    }
  }

  // QR code of the link, to open it on a phone. Drawn here as SVG by static/js/qrcode.js (MIT, no network):
  // the key after # stays in this browser. Made only when the button is clicked; a new link clears the old code.
  var qrLink = "";
  function qrSetup(link) {
    var btn = $("share-qr-btn"), box = $("share-qr"), holder = $("share-qr-code");
    if (!btn || !box || !holder) return;
    if (typeof window.qrcode !== "function") { show(btn, false); return; }
    qrLink = link;
    while (holder.firstChild) holder.removeChild(holder.firstChild);
    show(box, false); btn.setAttribute("aria-expanded", "false");
    if (btn.dataset.bound) return;
    btn.dataset.bound = "1";
    btn.addEventListener("click", function () {
      var open = box.hidden;
      if (open && !holder.firstChild) holder.appendChild(qrSvg(qrLink));
      show(box, open); btn.setAttribute("aria-expanded", open ? "true" : "false");
    });
  }
  function qrSvg(text) {
    var q = window.qrcode(0, "M");
    q.addData(text, "Byte"); q.make();
    var n = q.getModuleCount(), pad = 4, full = n + 2 * pad, d = "";
    for (var r = 0; r < n; r++) for (var c = 0; c < n; c++) if (q.isDark(r, c)) d += "M" + (c + pad) + " " + (r + pad) + "h1v1h-1z";
    var ns = "http://www.w3.org/2000/svg", svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 " + full + " " + full); svg.setAttribute("shape-rendering", "crispEdges");
    svg.setAttribute("aria-hidden", "true"); svg.setAttribute("focusable", "false");
    var bg = document.createElementNS(ns, "rect");
    bg.setAttribute("width", full); bg.setAttribute("height", full); bg.setAttribute("fill", "#fff");
    var p = document.createElementNS(ns, "path");
    p.setAttribute("d", d); p.setAttribute("fill", "#000");
    svg.appendChild(bg); svg.appendChild(p);
    return svg;
  }

  window.RixShare = { copy: copy, sendButtons: sendButtons, show: show, T: T };

  // Open
  var showBtn = $("share-show");
  if (showBtn) {
    var keyStr = location.hash.slice(1), raw = null;
    try { raw = keyStr ? unb64u(keyStr) : null; } catch (e) { raw = null; }
    if (!raw || raw.length !== 32) { show($("share-nokey"), true); showBtn.disabled = true; return; }
    if (!subtle) { $("share-nokey").textContent = T.nocrypto; show($("share-nokey"), true); showBtn.disabled = true; return; }
    var isFileLink = root.dataset.kind === "file";
    var reveal = function (plain) {
      show($("share-open"), false); show($("share-pwform"), false);
      if (isFileLink) {
        var f = unpackFile(plain);
        var url = URL.createObjectURL(new Blob([f.bytes], { type: "application/octet-stream" }));   // never shown inline
        var a = $("share-file-again");
        a.href = url; a.download = f.name;
        $("share-file-done").textContent = T.file_done.replace("{name}", f.name).replace("{size}", size(f.bytes.length));
        show($("share-shown"), true);
        a.click();
      } else {
        var pre = $("share-secret");
        pre.textContent = dec.decode(plain);
        show($("share-shown"), true);
        var btn = $("share-copy-secret");
        btn.addEventListener("click", function () { copy(pre.textContent, null, btn, T.copy_secret); });
      }
      try { history.replaceState(null, "", location.pathname); } catch (e) { /* keep going */ }
    };
    var decrypt = function (blob, pw) {
      var v = blob[0], withPw = v === 2 || v === 4, salt = withPw ? blob.slice(1, 17) : null, rest = withPw ? blob.slice(17) : blob.slice(1);
      return aesKey(raw, pw, salt).then(function (key) {
        return subtle.decrypt({ name: "AES-GCM", iv: rest.slice(0, 12) }, key, rest.slice(12));
      });
    };
    // show progress at once (opening can take a moment on a slow device)
    var busyBtn = function (b, on) {
      if (!b) return;
      if (on) { b.dataset.label = b.dataset.label || b.textContent; b.textContent = T.opening || b.textContent; }
      else if (b.dataset.label) { b.textContent = b.dataset.label; }
      b.disabled = on; b.setAttribute("aria-busy", on ? "true" : "false");
    };
    showBtn.addEventListener("click", function () {
      busyBtn(showBtn, true);
      var openUrl = "/share/api/" + (isFileLink ? "f/" : "") + encodeURIComponent(root.dataset.sid) + "/open";
      keyCheck(raw).then(function (check) {
        return fetch(openUrl, { method: "POST", credentials: "omit", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ check: check }) });
      })
        .then(function (r) {
          if (r.status === 404) { show($("share-open"), false); show($("share-gone"), true); return null; }
          if (r.status === 409) {           // the link's key does not fit: the secret was not opened and is still there
            show($("share-open"), false); $("share-nokey").textContent = T.bad_link; show($("share-nokey"), true); return null;
          }
          if (!r.ok) throw new Error("server");
          return isFileLink ? r.arrayBuffer().then(function (b) { return { blob: new Uint8Array(b) }; }) : r.json();
        }).then(function (got) {
          busyBtn(showBtn, false);
          if (!got) { showBtn.disabled = true; return; }   // gone or a wrong link: nothing to retry
          var blob = got.blob || unb64u(got.ct);
          if (blob[0] !== 2 && blob[0] !== 4) {
            return decrypt(blob, null).then(reveal, function () {
              $("share-nokey").textContent = T.bad_link; show($("share-nokey"), true);
            });
          }
          // password: the ciphertext is gone from the server now, so it stays in this page while the visitor retries
          show($("share-open"), false); show($("share-pwform"), true);
          $("share-pw-in").focus();
          $("share-pwform").addEventListener("submit", function (e) {
            e.preventDefault();
            show($("share-pw-error"), false);
            var pb = e.target.querySelector("button");
            busyBtn(pb, true);
            decrypt(blob, $("share-pw-in").value).then(function (plain) { busyBtn(pb, false); reveal(plain); },
              function () { busyBtn(pb, false); show($("share-pw-error"), true); });
          });
        }).catch(function () { busyBtn(showBtn, false); });
    });
  }
})();
