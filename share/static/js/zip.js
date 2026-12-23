// Writes a zip file as a stream, without compression. The checksum of a file is only known after its contents, so it
// goes in a data descriptor behind them. ZIP64 is used when the archive does not fit in 4 GB.
import { toBytes } from "./bytes.js";

const MAX32 = 0xffffffff;
const FLAGS = 0x0808;                   // sizes in a data descriptor, names in UTF-8

const CRC_TABLE = Int32Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c;
});

export function crc32(crc, bytes) {
  let c = ~crc;
  for (let i = 0; i < bytes.length; i++) c = CRC_TABLE[(c ^ bytes[i]) & 255] ^ (c >>> 8);
  return ~c >>> 0;
}

// A field is a name in bytes, or a little-endian number as [number of bytes, value].
function record(...fields) {
  const isName = (field) => field instanceof Uint8Array;
  const bytes = new Uint8Array(fields.reduce((sum, field) => sum + (isName(field) ? field.length : field[0]), 0));
  const view = new DataView(bytes.buffer);
  let at = 0;
  for (const field of fields) {
    if (isName(field)) {
      bytes.set(field, at);
      at += field.length;
      continue;
    }
    const [size, value] = field;
    if (size === 2) view.setUint16(at, value, true);
    else if (size === 4) view.setUint32(at, value, true);
    else view.setBigUint64(at, BigInt(value), true);
    at += size;
  }
  return bytes;
}

function timestamp(date) {
  const time = (date.getHours() << 11) | (date.getMinutes() << 5) | (date.getSeconds() >> 1);
  const day = ((Math.max(1980, date.getFullYear()) - 1980) << 9) | ((date.getMonth() + 1) << 5) | date.getDate();
  return [[2, time], [2, day]];
}

function fileHeader(name, when, zip64) {
  const size = zip64 ? MAX32 : 0;
  const extra = zip64 ? [[2, 1], [2, 16], [8, 0], [8, 0]] : [];
  return record([4, 0x04034b50], [2, zip64 ? 45 : 20], [2, FLAGS], [2, 0], ...when,
    [4, 0], [4, size], [4, size], [2, name.length], [2, zip64 ? 20 : 0], name, ...extra);
}

function descriptor(crc, size, zip64) {
  const width = zip64 ? 8 : 4;
  return record([4, 0x08074b50], [4, crc], [width, size], [width, size]);
}

function directoryEntry({ name, crc, size, offset }, when, zip64) {
  const version = zip64 ? 45 : 20;
  const extra = zip64 ? [[2, 1], [2, 24], [8, size], [8, size], [8, offset]] : [];
  const short = (value) => [4, zip64 ? MAX32 : value];
  return record([4, 0x02014b50], [2, version], [2, version], [2, FLAGS], [2, 0], ...when,
    [4, crc], short(size), short(size), [2, name.length], [2, zip64 ? 28 : 0], [2, 0], [2, 0], [2, 0], [4, 0],
    short(offset), name, ...extra);
}

function endOfDirectory(count, size, offset, zip64) {
  if (!zip64) {
    return record([4, 0x06054b50], [2, 0], [2, 0], [2, count], [2, count], [4, size], [4, offset], [2, 0]);
  }
  return record(
    [4, 0x06064b50], [8, 44], [2, 45], [2, 45], [4, 0], [4, 0], [8, count], [8, count], [8, size], [8, offset],
    [4, 0x07064b50], [4, 0], [8, offset + size], [4, 1],
    [4, 0x06054b50], [2, 0], [2, 0], [2, 0xffff], [2, 0xffff], [4, MAX32], [4, MAX32], [2, 0]);
}

function totalSize(files, zip64) {
  const perFile = zip64 ? 50 + 24 + 74 : 30 + 16 + 46;
  const end = zip64 ? 98 : 22;
  return files.reduce((sum, file) => sum + perFile + 2 * toBytes(file.name).length + file.size, end);
}

const needsZip64 = (files) => totalSize(files, false) >= MAX32;

export function zipSize(files, zip64 = needsZip64(files)) {
  return totalSize(files, zip64);
}

// `read(i)` gives the contents of file i in parts. A part may be handed over to another thread as soon as it has been
// yielded, which empties it. So everything we need from it is read before that.
export async function* zip(files, read, zip64 = needsZip64(files)) {
  const when = timestamp(new Date());
  const entries = [];
  let offset = 0;
  for (const [i, file] of files.entries()) {
    const name = toBytes(file.name);
    const header = fileHeader(name, when, zip64);
    const entry = { name, crc: 0, size: 0, offset };
    offset += header.length;
    yield header;
    for await (const part of read(i)) {
      entry.crc = crc32(entry.crc, part);
      entry.size += part.length;
      yield part;
    }
    if (entry.size !== file.size) throw new Error("unexpected file size");
    const end = descriptor(entry.crc, entry.size, zip64);
    offset += entry.size + end.length;
    yield end;
    entries.push(entry);
  }
  let size = 0;
  for (const entry of entries) {
    const bytes = directoryEntry(entry, when, zip64);
    size += bytes.length;
    yield bytes;
  }
  yield endOfDirectory(entries.length, size, offset, zip64);
}
