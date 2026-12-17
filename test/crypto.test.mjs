// Crypto tests for share_v2.js. Run with Node 20 or newer:  node --test
// No dependencies. The expected values were computed with a separate implementation (Python, the `cryptography`
// package), so these tests check share_v2.js against it, not against itself.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

function load() {
  const window = {};
  const ctx = {
    window, crypto: globalThis.crypto, TextEncoder, TextDecoder, btoa, atob, DataView, Uint8Array, Math, JSON,
    document: { getElementById: () => null },
  };
  window.crypto = globalThis.crypto;
  vm.runInNewContext(readFileSync(new URL("../share_v2.js", import.meta.url), "utf8"), ctx);
  return window.RixShareV2;
}
const R = load();
const hex = (b) => Buffer.from(b).toString("hex");
const unhex = (h) => new Uint8Array(Buffer.from(h, "hex"));
const range = (a, b) => Uint8Array.from({ length: b - a }, (_, i) => a + i);

const K = range(0, 32);
const SALT = range(100, 116);
const PW = "correct horse battery";
const PLAIN = new TextEncoder().encode("Rixate Share test chunk");

const V = {
  check: "uTDyx9fzvuS0CPoLEwzMLw",
  kp: "77097f97775b2dc8bc60dccb7ce099684c6f2661890e3615acf2416cee0545e9",
  chunkFile0: "d0cfa2efc3e5aab10b7de4de83c4f1b8cadded94fa02d06a6038e03ec85469afb8b97cbbc0f067",
  chunkFile1j5: "ed162e7d4dcf8470d441d03eff1d801d736e60ecd977520b7f445ab60c52a749f3442db79752e9",
  manifest: "c8c9cacbcccdcecfd0d1d2d377c08d95fa04020dc98f536faef7183d9b43a7481e7f91a7a974c7a091f4a36d1cbd3103c748c0c07f3254c5eb1d15a8b4539b18d1f8318166443c3ebda03ec722c5c5c818e60856fe2aa1293514e3a97105917cf298482e18e6ea",
};

test("check value (HKDF-SHA256, 16 bytes)", async () => {
  assert.equal(await R.checkOf(K), V.check);
});

test("password mixing (PBKDF2-SHA256, 310000 rounds, then SHA-256)", async () => {
  assert.equal(hex(await R.mixPassword(K, PW, SALT)), V.kp);
  assert.equal(await R.mixPassword(K, "", SALT), K);
});

test("chunk encryption matches the reference (HKDF file key, IV = index, AAD)", async () => {
  const ring = await R.keyring(K, 1);
  assert.equal(hex(await R.encChunk(ring.files[0], 0, 0, true, PLAIN)), V.chunkFile0);
  const ringPw = await R.keyring(await R.mixPassword(K, PW, SALT), 2);
  assert.equal(hex(await R.encChunk(ringPw.files[1], 1, 5, false, PLAIN)), V.chunkFile1j5);
});

test("a manifest sealed by the reference opens", async () => {
  const ring = await R.keyring(K, 1);
  const m = await R.openManifest(ring.manifest, unhex(V.manifest));
  assert.deepEqual(m, { v: 2, files: [{ name: "a.txt", type: "text/plain", size: 23, chunks: 1 }] });
});

test("manifest must match the stored chunks", () => {
  const m = { v: 2, files: [{ name: "a.txt", type: "text/plain", size: 23, chunks: 1 }] };
  assert.equal(R.manifestOk(m, [{ chunks: 1, cipher_size: 39 }]), true);
  assert.equal(R.manifestOk(m, [{ chunks: 1, cipher_size: 40 }]), false);
  assert.equal(R.manifestOk(m, [{ chunks: 2, cipher_size: 39 }]), false);
  assert.equal(R.manifestOk(m, []), false);
  assert.equal(R.manifestOk({ ...m, v: 1 }, [{ chunks: 1, cipher_size: 39 }]), false);
});

test("moved, swapped or cut-off chunks fail to decrypt", async () => {
  const ring = await R.keyring(K, 2);
  const ct = unhex(V.chunkFile0);
  assert.equal(hex(await R.decChunk(ring.files[0], 0, 0, true, ct)), hex(PLAIN));
  await assert.rejects(R.decChunk(ring.files[0], 0, 1, true, ct));   // other position
  await assert.rejects(R.decChunk(ring.files[0], 0, 0, false, ct));  // not marked as last: truncation
  await assert.rejects(R.decChunk(ring.files[1], 1, 0, true, ct));   // other file
});

test("wrong password and damaged data fail", async () => {
  const good = await R.keyring(await R.mixPassword(K, PW, SALT), 2);
  const bad = await R.keyring(await R.mixPassword(K, PW + "x", SALT), 2);
  const sealed = await R.sealManifest(good.manifest, { v: 2, files: [] });
  await assert.rejects(R.openManifest(bad.manifest, sealed));
  const ct = unhex(V.chunkFile1j5);
  ct[3] ^= 1;
  await assert.rejects(R.decChunk(good.files[1], 1, 5, false, ct));
  await assert.rejects(R.openManifest(good.manifest, new Uint8Array(20)));
});

test("encrypting the same chunk again gives the same bytes", async () => {
  // A retried upload re-encrypts the chunk; the page compares the GCM tag with the first attempt to make sure the
  // same key and IV never protect different data.
  const ring = await R.keyring(K, 1);
  const a = await R.encChunk(ring.files[0], 0, 3, false, PLAIN);
  const b = await R.encChunk(ring.files[0], 0, 3, false, PLAIN);
  assert.equal(hex(a), hex(b));
  const c = await R.encChunk(ring.files[0], 0, 3, false, new TextEncoder().encode("Rixate Share test chunK"));
  assert.notEqual(hex(a.subarray(-16)), hex(c.subarray(-16)));
});
