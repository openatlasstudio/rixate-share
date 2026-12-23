// Encrypts files and sends them in chunks.
import { ApiError, errorFrom, isSlowRetry, post, waitToRetry } from "./api.js";
import { randomBytes, toBase64url } from "./bytes.js";
import {
  CHUNK, KEY, TAG, chunkCount, deriveKeys, filesCheck, newSalt, sealChunk, sealManifest, withPassword,
} from "./crypto.js";

const API = "/share/api/v2";
const PARALLEL = 3;

export const deleteFiles = (id, statusToken) => post(`${API}/${id}/delete`, { status_token: statusToken });

// Resolves to the finished send. Rejects with an ApiError and has what was uploaded deleted.
//   onSent(i, bytes)   part of file i has arrived
//   onPause(paused)    the connection is gone, or back again
//   onFinishing()      everything has been sent
export async function upload(files, { keep, opens, password }, { signal, onSent, onPause, onFinishing }) {
  const key = randomBytes(KEY);
  const salt = password ? newSalt() : null;
  const keys = await deriveKeys(await withPassword(key, password, salt), files.length);
  const described = files.map((file) => ({
    name: file.name.slice(0, 255),
    type: (file.type || "application/octet-stream").slice(0, 100),
    size: file.size,
    chunks: chunkCount(file.size),
  }));
  const send = await post(`${API}/start`, {
    ttl: keep,
    opens,
    has_password: Boolean(password),
    pw_salt: salt ? toBase64url(salt) : undefined,
    check: await filesCheck(key),
    manifest: toBase64url(await sealManifest(keys.manifest, { v: 2, files: described })),
    files: described.map(({ chunks, size }) => ({ chunks, cipher_size: size + TAG * chunks })),
  });

  const stop = new AbortController();
  const stopNow = () => stop.abort();
  signal.addEventListener("abort", stopNow);
  try {
    if (signal.aborted) throw new ApiError("cancelled");
    const chunks = new ChunkSender(files, keys.files, send, stop.signal, onPause);
    await chunks.sendAll(onSent);
    onFinishing();
    const { expires_at: expiresAt } = await finish(send, chunks);
    return { id: send.sid, key, statusToken: send.status_token, expiresAt };
  } catch (error) {
    stop.abort();
    deleteFiles(send.sid, send.status_token).catch(() => {});
    throw signal.aborted ? new ApiError("cancelled") : error;
  } finally {
    signal.removeEventListener("abort", stopNow);
  }
}

async function finish(send, chunks) {
  const body = { upload_token: send.upload_token };
  const request = () => post(`${API}/${send.sid}/finish`, body, chunks.signal).catch((error) => {
    if (error.code === "network" || error.code === "server") return null;
    throw error;
  });
  for (let round = 0; ; round++) {
    try {
      return await chunks.untilAnswered(request);
    } catch (error) {
      if (error.code !== "incomplete" || round === 3) throw error;
      for (const [i, j] of error.details.missing) await chunks.send(i, j);
    }
  }
}

class ChunkSender {
  constructor(files, keys, send, signal, onPause) {
    Object.assign(this, { files, keys, upload: send, signal, onPause });
    this.tags = new Map();
    this.waiting = 0;
  }

  async sendAll(onSent) {
    const todo = this.files.flatMap((file, i) =>
      Array.from({ length: chunkCount(file.size) }, (_, j) => [i, j]));
    const work = async () => {
      while (todo.length) {
        const [i, j] = todo.shift();
        onSent(i, await this.send(i, j));
      }
    };
    await Promise.all(Array.from({ length: PARALLEL }, work));
  }

  async send(i, j) {
    const plain = await this.read(i, j);
    const last = j === chunkCount(this.files[i].size) - 1;
    const sealed = await sealChunk(this.keys[i], i, j, last, plain);
    this.checkUnchanged(`${i}/${j}`, toBase64url(sealed.subarray(-TAG)));
    await this.put(`${API}/${this.upload.sid}/${i}/${j}`, sealed);
    return plain.length;
  }

  async read(i, j) {
    const file = this.files[i];
    const start = j * CHUNK;
    const end = Math.min(file.size, start + CHUNK);
    const plain = await file.slice(start, end).arrayBuffer().catch(() => null);
    if (plain?.byteLength !== end - start) throw new ApiError("read");
    return new Uint8Array(plain);
  }

  // The same key and IV must never encrypt two different contents. If a chunk is sent again and its tag differs, the
  // file on disk has changed.
  checkUnchanged(chunk, tag) {
    if ((this.tags.get(chunk) ?? tag) !== tag) throw new ApiError("read");
    this.tags.set(chunk, tag);
  }

  put(url, body) {
    return this.untilAnswered(async () => {
      const response = await fetch(url, {
        method: "PUT",
        headers: { "Content-Type": "application/octet-stream", "X-Upload-Token": this.upload.upload_token },
        body,
        signal: this.signal,
        credentials: "omit",
        cache: "no-store",
      }).catch(() => null);
      if (!response || isTemporary(response.status)) return null;
      if (!response.ok) throw await errorFrom(response);
      return response;
    });
  }

  // A lost connection does not end the upload. Repeats a request until it resolves to something else than null, the
  // server refuses it or the sender cancels.
  async untilAnswered(request) {
    let paused = false;
    try {
      for (let attempt = 0; ; attempt++) {
        const answer = await request();
        this.signal.throwIfAborted();
        if (answer) return answer;
        if (isSlowRetry(attempt) && !paused) {
          paused = true;
          this.pause(1);
        }
        await waitToRetry(attempt, this.signal);
        this.signal.throwIfAborted();
      }
    } finally {
      if (paused) this.pause(-1);
    }
  }

  pause(change) {
    this.waiting += change;
    this.onPause(this.waiting > 0);
  }
}

// 507 means that the disk is full, which does not pass in a few seconds.
const isTemporary = (status) => status === 408 || status === 429 || (status >= 500 && status !== 507);
