// The expected values were computed with the Python package `cryptography`, so these tests compare two implementations.
import assert from "node:assert/strict";
import { test } from "node:test";
import { fromBase64url, toBase64url, toBytes } from "../../share/static/js/bytes.js";
import {
  CHUNK, chunkCount, deriveKeys, filesCheck, openChunk, openManifest, openText, sealChunk, sealManifest, sealText,
  textCheck, textHasPassword, withPassword,
} from "../../share/static/js/crypto.js";

const hex = (bytes) => Buffer.from(bytes).toString("hex");
const unhex = (text) => new Uint8Array(Buffer.from(text, "hex"));
const range = (from, to) => Uint8Array.from({ length: to - from }, (_, i) => from + i);

const KEY = range(0, 32);
const SALT = range(100, 116);
const PASSWORD = "correct horse battery";
const PLAIN = toBytes("Rixate Share test chunk");
const FILE = { name: "a.txt", type: "text/plain", size: 23, chunks: 1 };
const STORED = [{ chunks: 1, cipher_size: 39 }];

const CHUNK_0 = "d0cfa2efc3e5aab10b7de4de83c4f1b8cadded94fa02d06a6038e03ec85469afb8b97cbbc0f067";
const CHUNK_1_5 = "ed162e7d4dcf8470d441d03eff1d801d736e60ecd977520b7f445ab60c52a749f3442db79752e9";
const MANIFEST = "c8c9cacbcccdcecfd0d1d2d377c08d95fa04020dc98f536faef7183d9b43a7481e7f91a7a974c7a091f4a36d1cbd3103c748"
  + "c0c07f3254c5eb1d15a8b4539b18d1f8318166443c3ebda03ec722c5c5c818e60856fe2aa1293514e3a97105917cf298482e18e6ea";

test("check values", async () => {
  assert.equal(await filesCheck(KEY), "uTDyx9fzvuS0CPoLEwzMLw");
  assert.equal(await textCheck(KEY), "KgaejQPgtW3xw7yX-jZw2Z");
});

test("password", async () => {
  assert.equal(hex(await withPassword(KEY, PASSWORD, SALT)),
    "77097f97775b2dc8bc60dccb7ce099684c6f2661890e3615acf2416cee0545e9");
  assert.equal(await withPassword(KEY, "", SALT), KEY);
});

test("chunks", async () => {
  const keys = await deriveKeys(KEY, 1);
  assert.equal(hex(await sealChunk(keys.files[0], 0, 0, true, PLAIN)), CHUNK_0);
  const withPw = await deriveKeys(await withPassword(KEY, PASSWORD, SALT), 2);
  assert.equal(hex(await sealChunk(withPw.files[1], 1, 5, false, PLAIN)), CHUNK_1_5);
});

test("a chunk that was moved, swapped, cut off or damaged does not open", async () => {
  const keys = await deriveKeys(KEY, 2);
  const sealed = unhex(CHUNK_0);
  assert.equal(hex(await openChunk(keys.files[0], 0, 0, true, sealed)), hex(PLAIN));
  await assert.rejects(openChunk(keys.files[0], 0, 1, true, sealed));
  await assert.rejects(openChunk(keys.files[0], 0, 0, false, sealed));
  await assert.rejects(openChunk(keys.files[1], 1, 0, true, sealed));
  await assert.rejects(openChunk(keys.files[0], 0, 0, true, sealed.subarray(1)));
  sealed[3] ^= 1;
  await assert.rejects(openChunk(keys.files[0], 0, 0, true, sealed));
});

test("manifest", async () => {
  const keys = await deriveKeys(KEY, 1);
  assert.deepEqual(await openManifest(keys.manifest, unhex(MANIFEST), STORED), [FILE]);
  const sealed = await sealManifest(keys.manifest, { v: 2, files: [FILE] });
  assert.deepEqual(await openManifest(keys.manifest, sealed, STORED), [FILE]);
  const other = await deriveKeys(await withPassword(KEY, PASSWORD, SALT), 1);
  await assert.rejects(openManifest(other.manifest, sealed, STORED));
  await assert.rejects(openManifest(keys.manifest, new Uint8Array(20), STORED));
});

test("a manifest that does not fit the stored files is refused", async () => {
  const keys = await deriveKeys(KEY, 1);
  const open = async (manifest, stored) =>
    openManifest(keys.manifest, await sealManifest(keys.manifest, manifest), stored);
  const good = { v: 2, files: [FILE] };
  await assert.rejects(open(good, [{ chunks: 1, cipher_size: 40 }]));
  await assert.rejects(open(good, [{ chunks: 2, cipher_size: 39 }]));
  await assert.rejects(open(good, []));
  await assert.rejects(open(good, [...STORED, ...STORED]));
  for (const bad of [null, {}, { v: 1, files: [FILE] }, { v: 2, files: [] }, { v: 2, files: [null] }]) {
    await assert.rejects(open(bad, STORED));
  }
  for (const change of [{ name: 5 }, { size: -1 }, { size: "23" }, { chunks: 2 }]) {
    await assert.rejects(open({ v: 2, files: [{ ...FILE, ...change }] }, STORED));
  }
});

test("number of chunks", () => {
  assert.deepEqual([0, 1, CHUNK, CHUNK + 1, 3 * CHUNK].map(chunkCount), [1, 1, 1, 2, 3]);
});

test("text", async () => {
  const text = "Wachtwoord: é€😀\n";
  const plain = await sealText(KEY, text, "");
  assert.equal(textHasPassword(plain), false);
  assert.equal(await openText(KEY, plain), text);
  await assert.rejects(openText(range(1, 33), plain));

  const sealed = await sealText(KEY, text, PASSWORD);
  assert.equal(textHasPassword(sealed), true);
  assert.equal(await openText(KEY, sealed, PASSWORD), text);
  await assert.rejects(openText(KEY, sealed, "something else"));
  await assert.rejects(openText(KEY, sealed, ""));
});

test("texts that Python encrypted", async () => {
  assert.equal(await openText(KEY, unhex("01c8c9cacbcccdcecfd0d1d2d3431119baf2a9db731c5d6ddb32b0ae041b8200d449431ff4fd65ac60")), "Rixate Share");
  assert.equal(await openText(KEY, unhex(
    "026465666768696a6b6c6d6e6f70717273c8c9cacbcccdcecfd0d1d2d30efde24a9beee5623bb9caa2713ef46dfcbd2ff5e481204f185b3cec"), PASSWORD), "Rixate Share");
});

test("base64url", () => {
  for (let length = 0; length < 70; length++) {
    const bytes = crypto.getRandomValues(new Uint8Array(length));
    assert.equal(toBase64url(bytes), Buffer.from(bytes).toString("base64url"));
    assert.deepEqual(fromBase64url(toBase64url(bytes)), bytes);
  }
  const large = new Uint8Array(200_000).fill(251);
  assert.equal(toBase64url(large), Buffer.from(large).toString("base64url"));
  for (const bad of ["a+b", "a/b", "ab==", "a b", "abcde"]) assert.throws(() => fromBase64url(bad));
});
