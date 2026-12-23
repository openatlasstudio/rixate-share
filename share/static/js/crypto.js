// All encryption and decryption. docs/protocol.md describes the formats.
import { concat, randomBytes, toBase64url, toBytes, toText } from "./bytes.js";

const subtle = globalThis.crypto?.subtle;
const PASSWORD_ROUNDS = 310000;
const IV = 12;
const SALT = 16;

export const KEY = 32;
export const TAG = 16;
export const CHUNK = 8 * 1024 * 1024;

export const isSupported = Boolean(subtle && globalThis.ReadableStream);

export const newSalt = () => randomBytes(SALT);

// With a password, the link alone is no longer enough to get the key.
export async function withPassword(key, password, salt) {
  if (!password) return key;
  const base = await subtle.importKey("raw", toBytes(password), "PBKDF2", false, ["deriveBits"]);
  const params = { name: "PBKDF2", hash: "SHA-256", salt, iterations: PASSWORD_ROUNDS };
  const stretched = new Uint8Array(await subtle.deriveBits(params, base, 256));
  return new Uint8Array(await subtle.digest("SHA-256", concat(key, stretched)));
}


// Text

const PLAIN_TEXT = 1;
const TEXT_WITH_PASSWORD = 2;

const textKey = (key) => subtle.importKey("raw", key, "AES-GCM", false, ["encrypt", "decrypt"]);

// The server compares this value before it hands out a text, so a damaged link does not use it up.
export async function textCheck(key) {
  const hash = await subtle.digest("SHA-256", concat(toBytes("rixate-share-check:"), key));
  return toBase64url(new Uint8Array(hash)).slice(0, 22);
}

export async function sealText(key, text, password) {
  const salt = password ? newSalt() : new Uint8Array(0);
  const iv = randomBytes(IV);
  const secret = await textKey(await withPassword(key, password, salt));
  const sealed = await subtle.encrypt({ name: "AES-GCM", iv }, secret, toBytes(text));
  const version = password ? TEXT_WITH_PASSWORD : PLAIN_TEXT;
  return concat(Uint8Array.of(version), salt, iv, new Uint8Array(sealed));
}

export const textHasPassword = (blob) => blob[0] === TEXT_WITH_PASSWORD;

export async function openText(key, blob, password) {
  const saltEnd = textHasPassword(blob) ? 1 + SALT : 1;
  const iv = blob.subarray(saltEnd, saltEnd + IV);
  const secret = await textKey(await withPassword(key, password, blob.subarray(1, saltEnd)));
  return toText(await subtle.decrypt({ name: "AES-GCM", iv }, secret, blob.subarray(saltEnd + IV)));
}


// Files

const hkdf = (info) => ({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: toBytes(info) });
const hkdfBase = (key) => subtle.importKey("raw", key, "HKDF", false, ["deriveBits", "deriveKey"]);

export const chunkCount = (size) => Math.max(1, Math.ceil(size / CHUNK));

export async function filesCheck(key) {
  const bits = await subtle.deriveBits(hkdf("rixate-share-v2 check"), await hkdfBase(key), 128);
  return toBase64url(new Uint8Array(bits));
}

// One key for the manifest and one for every file.
export async function deriveKeys(key, count) {
  const base = await hkdfBase(key);
  const derive = (info) =>
    subtle.deriveKey(hkdf(info), base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  return {
    manifest: await derive("manifest"),
    files: await Promise.all(Array.from({ length: count }, (_, i) => derive(`file ${i}`))),
  };
}

// The position is part of what is authenticated, so a chunk that was moved, swapped or cut off does not decrypt.
function chunkParams(i, j, last) {
  const iv = new Uint8Array(IV);
  new DataView(iv.buffer).setBigUint64(4, BigInt(j));
  return { name: "AES-GCM", iv, additionalData: toBytes(`v2|${i}|${j}|${last ? 1 : 0}`) };
}

export async function sealChunk(fileKey, i, j, last, plain) {
  return new Uint8Array(await subtle.encrypt(chunkParams(i, j, last), fileKey, plain));
}

export async function openChunk(fileKey, i, j, last, sealed) {
  return new Uint8Array(await subtle.decrypt(chunkParams(i, j, last), fileKey, sealed));
}

export async function sealManifest(manifestKey, manifest) {
  const iv = randomBytes(IV);
  const sealed = await subtle.encrypt({ name: "AES-GCM", iv }, manifestKey, toBytes(JSON.stringify(manifest)));
  return concat(iv, new Uint8Array(sealed));
}

// `stored` is what the server says it has: the number of chunks and the encrypted size of every file.
export async function openManifest(manifestKey, sealed, stored) {
  const params = { name: "AES-GCM", iv: sealed.subarray(0, IV) };
  const manifest = JSON.parse(toText(await subtle.decrypt(params, manifestKey, sealed.subarray(IV))));
  if (!isValid(manifest, stored)) throw new Error("the manifest does not match the files");
  return manifest.files;
}

function isValid(manifest, stored) {
  return manifest?.v === 2 && Array.isArray(manifest.files) && manifest.files.length > 0
    && manifest.files.length === stored.length
    && manifest.files.every((file, i) =>
      typeof file?.name === "string" && Number.isSafeInteger(file.size) && file.size >= 0
      && file.chunks === chunkCount(file.size) && file.chunks === stored[i].chunks
      && stored[i].cipher_size === file.size + TAG * file.chunks);
}
