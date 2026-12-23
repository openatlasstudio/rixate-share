import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { crc32, zip, zipSize } from "../../share/static/js/zip.js";

const large = Uint8Array.from({ length: 300_000 }, (_, i) => (i * 31 + 7) & 255);
const contents = [
  ["één.txt", [new TextEncoder().encode("hello")]],
  ["large.bin", [large.subarray(0, 100_000), large.subarray(100_000, 250_000), large.subarray(250_000)]],
  ["empty.txt", [new Uint8Array(0)]],
];
const listOf = (all) => all.map(([name, parts]) => ({ name, size: parts.reduce((sum, part) => sum + part.length, 0) }));

async function* read(i) {
  for (const part of contents[i][1]) yield part.slice();
}

// Python opens the archive, because its zipfile module checks more than most programs do.
const CHECK = `
import json, sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
assert z.testzip() is None
print(json.dumps([[i.filename, i.file_size, i.extract_version, z.read(i)[:5].hex()] for i in z.infolist()]))
`;

async function inspect(zip64, files = listOf(contents), readFile = read) {
  const parts = [];
  for await (const part of zip(files, readFile, zip64)) {
    parts.push(part.slice());
    structuredClone(part.buffer, { transfer: [part.buffer] });      // what happens on the way to the service worker
  }
  const archive = Buffer.concat(parts);
  assert.equal(archive.length, zipSize(files, zip64));
  const folder = mkdtempSync(join(tmpdir(), "share-"));
  try {
    writeFileSync(join(folder, "test.zip"), archive);
    const python = process.env.PYTHON ?? "python3";
    return JSON.parse(execFileSync(python, ["-c", CHECK, join(folder, "test.zip")], { encoding: "utf8" }));
  } finally {
    rmSync(folder, { recursive: true });
  }
}

const expected = (version) => [
  ["één.txt", 5, version, "68656c6c6f"],
  ["large.bin", 300_000, version, "0726456483"],
  ["empty.txt", 0, version, ""],
];

test("an ordinary archive", async () => assert.deepEqual(await inspect(false), expected(20)));
test("a ZIP64 archive", async () => assert.deepEqual(await inspect(true), expected(45)));

test("names of every length", async () => {
  const files = Array.from({ length: 20 }, (_, i) => ({ name: "abcdefghijklmnopqrst".slice(0, i + 1), size: 1 }));
  async function* oneByte(i) {
    yield Uint8Array.of(i);
  }
  for (const zip64 of [false, true]) {
    assert.deepEqual((await inspect(zip64, files, oneByte)).map(([name]) => name), files.map((file) => file.name));
  }
});

test("ZIP64 is used from 4 GB", () => {
  const around = 30 + 16 + 46 + 2 + 22;
  const size = 0xffffffff - around;
  assert.equal(zipSize([{ name: "a", size: size - 1 }]), 0xffffffff - 1);
  assert.equal(zipSize([{ name: "a", size }]), size + 50 + 24 + 74 + 2 + 98);
});

test("a file with another size than announced is an error", async () => {
  const wrong = [{ name: "a", size: 6 }];
  await assert.rejects(async () => {
    for await (const part of zip(wrong, read)) assert.ok(part);
  });
});

test("checksum", () => {
  assert.equal(crc32(0, new TextEncoder().encode("123456789")), 0xcbf43926);
});
