import assert from "node:assert/strict";
import { test } from "node:test";
import { cleanName, uniqueNames } from "../../share/static/js/names.js";

test("dangerous names become harmless", () => {
  const names = {
    "../../etc/passwd": "passwd",
    "C:\\x\\Rapport.pdf": "Rapport.pdf",
    "a\u202Egpj.exe": "agpj.exe",
    "CON.txt": "_CON.txt",
    "con": "_con",
    "contract.pdf": "contract.pdf",
    " .hidden ": "hidden",
    "a<b>:c?.txt": "a_b__c_.txt",
    "line\nbreak.txt": "linebreak.txt",
    "één bestand.txt": "één bestand.txt",
    "half \ud83d.txt": "half .txt",
    "": "file",
    "...": "file",
  };
  for (const [name, clean] of Object.entries(names)) assert.equal(cleanName(name, "file"), clean);
});

test("a long name keeps its extension", () => {
  const name = cleanName(`${"x".repeat(300)}.docx`, "file");
  assert.equal(name.length, 180);
  assert.ok(name.endsWith("x.docx"));
  assert.equal(cleanName(`a.${"x".repeat(300)}`, "file").length, 180);
  assert.equal(cleanName(`${"x".repeat(175)}😀.txt`, "file"), `${"x".repeat(175)}.txt`);
  assert.equal(cleanName(`${"x".repeat(174)}😀.txt`, "file"), `${"x".repeat(174)}😀.txt`);
});

test("names in one send are unique, also on a disk that ignores case", () => {
  assert.deepEqual(uniqueNames(["a.txt", "A.TXT", "a (2).txt", "a.txt", "b", "b"], "file"),
    ["a.txt", "A (2).TXT", "a (2) (2).txt", "a (3).txt", "b", "b (2)"]);
});
