// Turns a stream of decrypted bytes into a normal download, so a large file never has to fit in memory. The page
// announces a download and then opens its address in a hidden frame. This worker asks the page for the next part when
// the browser has written the previous one. It sees no keys and never contacts a server.
const downloads = new Map();

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));

self.addEventListener("message", ({ data, ports }) => {
  if (data.t !== "reg") return;         // anything else only keeps this worker awake
  downloads.set(data.id, { name: data.name, size: data.size, port: ports[0] });
  setTimeout(() => downloads.delete(data.id), 60000);
});

self.addEventListener("fetch", (event) => {
  const { origin, pathname } = new URL(event.request.url);
  if (origin !== self.location.origin || !pathname.startsWith("/share/dl/")) return;
  const id = pathname.split("/")[3];
  const download = downloads.get(id);
  downloads.delete(id);
  event.respondWith(download ? respond(download) : new Response("Not found", { status: 404 }));
});

function respond({ name, size, port }) {
  const stream = new ReadableStream({
    start: () => port.postMessage({ t: "start" }),
    pull: (controller) => new Promise((resolve) => {
      port.onmessage = ({ data }) => {
        if (data.t === "data") {
          controller.enqueue(data.d);
        } else {
          if (data.t === "end") controller.close();
          else controller.error(new Error("the page could not read the file"));
          port.close();
        }
        resolve();
      };
      port.postMessage({ t: "pull" });
    }),
    cancel: () => {
      port.postMessage({ t: "cancel" });
      port.close();
    },
  }, { highWaterMark: 1 });
  return new Response(stream, {
    headers: {
      "Content-Type": "application/octet-stream",
      "Content-Disposition": disposition(name),
      "Content-Length": String(size),
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

function disposition(name) {
  const ascii = name.replace(/[^\x20-\x7e]|["\\%;]/g, "_");
  const encoded = encodeURIComponent(name).replace(/['()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
  return `attachment; filename="${ascii}"; filename*=UTF-8''${encoded}`;
}
