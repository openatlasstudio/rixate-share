// Saves a stream of bytes as a file. With a service worker (sw.js) the browser writes it to disk while it comes in.
// Without one, the whole file is first collected in memory.
import { ApiError } from "./api.js";
import { randomBytes, toBase64url } from "./bytes.js";
import { element } from "./page.js";

const START_TIME = 8000;

export const MAX_IN_MEMORY = 500 * 1024 * 1024;

// Resolves to null when this browser does not allow a service worker, as in a private window of Firefox.
export async function findWorker() {
  try {
    const registration = await navigator.serviceWorker.register("/share/dl-sw.js", { scope: "/share/dl/" });
    return registration.active ?? await activated(registration.installing ?? registration.waiting);
  } catch {
    return null;
  }
}

function activated(worker) {
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(null), START_TIME);
    worker.addEventListener("statechange", () => {
      if (worker.state !== "activated" && worker.state !== "redundant") return;
      clearTimeout(timer);
      resolve(worker.state === "activated" ? worker : null);
    });
  });
}

// Rejects with "not_started" when the browser did not begin the download. Nothing has been read from `parts` then.
export function saveWithWorker(worker, name, size, parts) {
  return new Promise((resolve, reject) => {
    const id = toBase64url(randomBytes(12));
    const { port1: port, port2 } = new MessageChannel();
    const frame = element("iframe");
    const awake = setInterval(() => worker.postMessage({ t: "ping" }), 10000);
    const timer = setTimeout(() => finish(new ApiError("not_started")), START_TIME);
    let finished = false;

    function finish(error) {
      if (finished) return;
      finished = true;
      clearInterval(awake);
      clearTimeout(timer);
      setTimeout(() => {                // the browser may still be writing the last part
        port.close();
        frame.remove();
      }, 60000);
      if (error) {
        parts.return();
        reject(error);
      } else {
        resolve();
      }
    }

    async function sendPart() {
      try {
        const { done, value } = await parts.next();
        if (finished) return;
        if (done) {
          port.postMessage({ t: "end" });
          finish();
        } else {
          port.postMessage({ t: "data", d: value }, [value.buffer]);
        }
      } catch (error) {
        port.postMessage({ t: "error" });
        finish(error);
      }
    }

    port.onmessage = ({ data }) => {
      if (data.t === "start") clearTimeout(timer);
      if (data.t === "pull") sendPart();
      if (data.t === "cancel") finish(new ApiError("stopped"));
    };
    worker.postMessage({ t: "reg", id, name, size }, [port2]);
    frame.hidden = true;
    frame.src = `/share/dl/${id}`;
    document.body.append(frame);
  });
}

export async function saveFromMemory(name, parts) {
  const collected = [];
  for await (const part of parts) collected.push(part);
  const blob = new Blob(collected, { type: "application/octet-stream" });
  saveBlob(name, blob);
  return blob;
}

export function saveBlob(name, blob) {
  const link = element("a");
  link.href = URL.createObjectURL(blob);
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 120000);
}
