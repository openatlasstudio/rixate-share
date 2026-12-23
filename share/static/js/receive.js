// Downloads chunks and decrypts them.
import { ApiError, isSlowRetry, post, waitToRetry } from "./api.js";
import { fromBase64url } from "./bytes.js";
import { CHUNK, TAG, deriveKeys, openChunk, openManifest, withPassword } from "./crypto.js";

const API = "/share/api/v2";
const AHEAD = 2;
const MAX_RETRIES = 43;                 // three quick ones and about ten minutes of slow ones

// `opened` is the answer of the server when the link was opened.
export async function unlock(id, opened, key, password) {
  const salt = opened.has_password ? fromBase64url(opened.pw_salt) : null;
  const keys = await deriveKeys(await withPassword(key, password, salt), opened.files.length);
  const files = await openManifest(keys.manifest, fromBase64url(opened.manifest), opened.files);
  return new Received(id, opened.download_token, files, keys.files);
}

class Received {
  constructor(id, token, files, keys) {
    Object.assign(this, { id, token, files, keys });
  }

  // The contents of file i in parts. One chunk is being saved while the next ones are on their way.
  async* read(i) {
    const { chunks } = this.files[i];
    const coming = [];
    let next = 0;
    for (let j = 0; j < chunks; j++) {
      while (coming.length < AHEAD && next < chunks) {
        const chunk = this.fetchChunk(i, next++);
        chunk.catch(() => {});          // handled when it is this chunk's turn
        coming.push(chunk);
      }
      const sealed = await coming.shift();
      let plain;
      try {
        plain = await openChunk(this.keys[i], i, j, j === chunks - 1, sealed);
      } catch {
        throw new ApiError("damaged");
      }
      yield plain;
    }
  }

  async fetchChunk(i, j) {
    const { size, chunks } = this.files[i];
    const expected = (j < chunks - 1 ? CHUNK : size - CHUNK * (chunks - 1)) + TAG;
    for (let attempt = 0; attempt < MAX_RETRIES; attempt++) {
      try {
        const response = await fetch(`${API}/${this.id}/${i}/${j}`, {
          headers: { "X-Download-Token": this.token }, credentials: "omit", cache: "no-store",
        });
        if (response.status === 403 || response.status === 404) throw new ApiError("download_gone");
        const sealed = new Uint8Array(await response.arrayBuffer());
        if (response.ok && sealed.length === expected) return sealed;
      } catch (error) {
        if (error instanceof ApiError) throw error;
      }
      await waitToRetry(attempt);
    }
    throw new ApiError("download");
  }

  // Tells the server that everything has arrived. Resolves to what happened to the files there: "deleted", "kept" for
  // other recipients, or "unconfirmed". In that last case they go when their time is up.
  async done() {
    for (let attempt = 0; ; attempt++) {
      try {
        const { deleted } = await post(`${API}/${this.id}/done`, { download_token: this.token });
        return deleted ? "deleted" : "kept";
      } catch ({ code }) {
        if (code === "gone" || code === "not_found") return "deleted";
        if (isSlowRetry(attempt)) return "unconfirmed";
      }
      await waitToRetry(attempt);
    }
  }
}
