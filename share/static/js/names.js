// File names come from the sender. Make them harmless before they are shown or saved.
const DEVICE = /^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\.|$)/i;
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/g;
const INVISIBLE = /[\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g;     // can make "exe.pdf" out of "fdp.exe"
const HALF = /\p{Surrogate}/gu;          // half of an emoji, left over when a name was cut off
const MAX_LENGTH = 180;

function split(name) {
  const dot = name.lastIndexOf(".");
  return dot > 0 ? [name.slice(0, dot), name.slice(dot)] : [name, ""];
}

export function cleanName(name, fallback) {
  let clean = String(name).split(/[\\/]/).pop()
    .replace(CONTROL, "").replace(INVISIBLE, "").replace(HALF, "")
    .replace(/[<>:"|?*]/g, "_")
    .replace(/^[\s.]+|[\s.]+$/g, "");
  if (DEVICE.test(clean)) clean = `_${clean}`;
  if (clean.length > MAX_LENGTH) {
    const [, extension] = split(clean);
    const end = extension.length <= 12 ? extension : "";
    clean = clean.slice(0, MAX_LENGTH - end.length).replace(HALF, "") + end;
  }
  return clean || fallback;
}

export function uniqueNames(names, fallback) {
  const used = new Set();
  return names.map((name) => {
    const clean = cleanName(name, fallback);
    const [base, extension] = split(clean);
    let unique = clean;
    for (let n = 2; used.has(unique.toLowerCase()); n++) unique = `${base} (${n})${extension}`;
    used.add(unique.toLowerCase());
    return unique;
  });
}
