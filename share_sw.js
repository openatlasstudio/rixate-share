// Rixate Share v2 download worker, served at /share/dl-sw.js with scope /share/dl/ (separate from the push worker /sw.js).
// The share page decrypts the files itself and hands the plain bytes to this worker over a MessageChannel; the worker
// answers the hidden download request /share/dl/<id>/<name> with them as a stream, so a large file never has to fit in
// memory. Pull-based: the worker asks for the next piece only when the browser has written the previous one. This
// worker sees no keys and talks to no server; it only answers URLs the page registered a moment before.
"use strict";
var pending = new Map();

self.addEventListener("install", function () { self.skipWaiting(); });
self.addEventListener("activate", function (event) { event.waitUntil(self.clients.claim()); });

self.addEventListener("message", function (event) {
  var m = event.data || {};
  if (m.t !== "reg" || typeof m.id !== "string" || !/^[A-Za-z0-9_-]{8,40}$/.test(m.id) || !event.ports[0]) return;
  pending.set(m.id, { port: event.ports[0], name: String(m.name || "download"), size: m.size });
  setTimeout(function () { pending.delete(m.id); }, 60000);
});

function disposition(name) {
  var ascii = name.replace(/[^\x20-\x7e]/g, "_").replace(/["\\%;]/g, "_") || "download";
  var utf = encodeURIComponent(name).replace(/['()*]/g, function (c) { return "%" + c.charCodeAt(0).toString(16).toUpperCase(); });
  return "attachment; filename=\"" + ascii + "\"; filename*=UTF-8''" + utf;
}

self.addEventListener("fetch", function (event) {
  var url = new URL(event.request.url);
  if (url.origin !== self.location.origin || url.pathname.indexOf("/share/dl/") !== 0) return;
  var id = url.pathname.split("/")[3] || "", job = pending.get(id);
  if (!job) {
    event.respondWith(new Response("Not found", { status: 404, headers: { "Content-Type": "text/plain; charset=utf-8" } }));
    return;
  }
  pending.delete(id);
  var port = job.port, waiting = null;
  port.onmessage = function (ev) { var w = waiting; waiting = null; if (w) w(ev.data || {}); };
  var stream = new ReadableStream({
    start: function () { port.postMessage({ t: "start" }); },
    pull: function (ctrl) {
      return new Promise(function (resolve) {
        waiting = function (m) {
          if (m.t === "data" && m.d) ctrl.enqueue(m.d);
          else if (m.t === "end") { ctrl.close(); port.close(); }
          else { ctrl.error(new Error("failed")); port.close(); }    // decrypt or network error: the download fails
          resolve();
        };
        port.postMessage({ t: "pull" });
      });
    },
    cancel: function () { port.postMessage({ t: "cancel" }); port.close(); }
  }, { highWaterMark: 1 });
  var headers = { "Content-Type": "application/octet-stream", "Content-Disposition": disposition(job.name),
                  "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store" };
  if (typeof job.size === "number" && job.size >= 0) headers["Content-Length"] = String(job.size);
  event.respondWith(new Response(stream, { headers: headers }));
});
