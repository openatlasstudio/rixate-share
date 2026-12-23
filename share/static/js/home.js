// The form to send files or a text.
import { ApiError, post } from "./api.js";
import { randomBytes, toBase64url } from "./bytes.js";
import { KEY, chunkCount, isSupported, sealText, textCheck } from "./crypto.js";
import { showLink } from "./link.js";
import {
  byId, copy, dateTime, element, fileCount, fileSize, fill, keepTabOpen, limits, number, percentage, progressBar,
  setProgress, show, showMessage, totalSize, words,
} from "./page.js";
import { deleteFiles, upload } from "./upload.js";

const form = byId("form");
const picker = byId("picker");
const text = byId("text");
const create = byId("create");
const error = byId("error");
const base = location.origin + form.dataset.base;

let kind = "files";
let files = [];

const chosen = (name) => form.elements[name].value;


// Files or text

function showKind(name) {
  kind = name;
  for (const tab of form.querySelectorAll("[data-kind]")) {
    tab.setAttribute("aria-pressed", String(tab.dataset.kind === kind));
  }
  show(byId("files-part"), kind === "files");
  show(byId("text-part"), kind === "text");
  update();
}

function update() {
  const isText = kind === "text";
  const tooBig = totalSize(files) > limits.send;
  const problem = isText ? ""
    : files.length > limits.files ? words.errors.too_many_files
    : tooBig ? words.errors.too_big
    : "";
  create.disabled = !isText && (!files.length || Boolean(problem));
  show(byId("choose-first"), !isText && !files.length);
  showMessage(error, problem);
  updateKeep(!isText && totalSize(files) > limits.big);
}

function updateKeep(isBig) {
  const longest = form.querySelector('[name="keep"][value="7d"]');
  if (isBig && longest.checked) form.querySelector('[name="keep"][value="24h"]').checked = true;
  longest.disabled = isBig;
  show(byId("keep-note"), isBig);
}

for (const tab of form.querySelectorAll("[data-kind]")) {
  tab.addEventListener("click", () => showKind(tab.dataset.kind));
}
form.addEventListener("change", () => show(byId("opens-note"), chosen("opens") !== "1"));


// Choosing files

function add(added) {
  const id = (file) => `${file.name}|${file.size}|${file.lastModified}`;
  const known = new Set(files.map(id));
  files = files.concat(added.filter((file) => !known.has(id(file))));
  listFiles();
}

function remove(index) {
  files.splice(index, 1);
  listFiles();
  (byId("picked").querySelector("button") ?? byId("drop")).focus();
}

function listFiles() {
  byId("picked").replaceChildren(...files.map((file, i) => {
    const button = element("button", "remove", "×");
    button.type = "button";
    button.setAttribute("aria-label", fill(words.form.remove, { name: file.name }));
    button.addEventListener("click", () => remove(i));
    const row = element("li");
    row.append(element("span", "name", file.name), element("span", "size", fileSize(file.size)), button);
    return row;
  }));
  const some = files.length > 0;
  show(byId("drop"), !some);
  for (const id of ["picked", "total", "add"]) show(byId(id), some);
  const size = totalSize(files);
  byId("total-text").textContent = fill(words.form.total, { size: fileSize(size), max: fileSize(limits.send) });
  setProgress(byId("total-bar"), Math.min(100, percentage(size, limits.send)));
  byId("total-bar").classList.toggle("over", size > limits.send);
  update();
}

for (const id of ["drop", "add"]) byId(id).addEventListener("click", () => picker.click());
picker.addEventListener("change", () => {
  add([...picker.files]);
  picker.value = "";
});

const dropArea = byId("files-part");
dropArea.addEventListener("dragover", (event) => {
  event.preventDefault();
  byId("drop").classList.add("over");
});
dropArea.addEventListener("dragleave", () => byId("drop").classList.remove("over"));
dropArea.addEventListener("drop", (event) => {
  event.preventDefault();
  byId("drop").classList.remove("over");
  const items = [...event.dataTransfer.items].filter((item) => item.kind === "file");
  const isFolder = (item) => item.webkitGetAsEntry()?.isDirectory;
  add(items.filter((item) => !isFolder(item)).map((item) => item.getAsFile()));
  if (items.some(isFolder) && error.hidden) showMessage(error, words.errors.folder);
});


// Text

function countCharacters() {
  byId("counter").textContent = fill(words.form.counter, { n: number(text.value.length), max: number(limits.text) });
}
text.addEventListener("input", countCharacters);


// Sending

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  showMessage(error, "");
  const options = { keep: chosen("keep"), opens: Number(chosen("opens")), password: chosen("password") };
  try {
    if (!isSupported) throw new ApiError("no_crypto");
    create.disabled = true;
    await (kind === "text" ? sendText(options) : sendFiles(options));
    form.reset();
    show(form, false);
  } catch (problem) {
    show(form);
    update();
    showMessage(error, messageFor(problem.code));
    create.focus();
  }
});

function messageFor(code) {
  if (code === "gone" || code === "bad_token") return words.errors.slow;
  if (code === "long_text") return fill(words.errors.long_text, { max: number(limits.text) });
  return words.errors[code] ?? (kind === "text" ? words.errors.server : words.errors.upload);
}

function summary(first, opens) {
  return opens > 1 ? `${first} · ${fill(words.ready.times, { n: opens })}` : first;
}

async function sendText({ keep, opens, password }) {
  if (!text.value.trim()) throw new ApiError("empty_text");
  if (text.value.length > limits.text) throw new ApiError("long_text");
  const key = randomBytes(KEY);
  const blob = await sealText(key, text.value, password);
  const made = await post("/share/api", {
    ct: toBase64url(blob), ttl: keep, opens, pw: Boolean(password), check: await textCheck(key),
  });
  showLink({
    link: `${base}/s/${made.id}#${toBase64url(key)}`,
    summary: summary(fill(words.ready.summary_text, { until: dateTime(made.expires_at) }), opens),
    opens,
    expiresAt: made.expires_at,
    hasPassword: Boolean(password),
    remove: () => post(`/share/api/${made.id}/delete`, { delete: made.delete }),
  });
}

async function sendFiles(options) {
  const sending = files;
  const cancel = new AbortController();
  const progress = new UploadProgress(sending);
  byId("cancel").onclick = () => cancel.abort();
  show(form, false);
  show(byId("upload"));
  byId("upload-title").focus();
  keepTabOpen(true);
  try {
    const send = await upload(sending, options, {
      signal: cancel.signal,
      onSent: (i, bytes) => progress.add(i, bytes),
      onPause: (paused) => show(byId("paused"), paused),
      onFinishing: () => { byId("upload-now").textContent = words.upload.finishing; },
    });
    showFilesLink(sending, options, send);
  } finally {
    keepTabOpen(false);
    show(byId("upload"), false);
  }
}

function showFilesLink(sent, { opens, password }, { id, key, statusToken, expiresAt }) {
  const contents = `${fileCount(sent.length)} · ${fileSize(totalSize(sent))}`;
  showLink({
    link: `${base}/f/${id}#${toBase64url(key)}`,
    summary: summary(fill(words.ready.summary, { files: contents, until: dateTime(expiresAt) }), opens),
    opens,
    expiresAt,
    hasPassword: Boolean(password),
    remove: () => deleteFiles(id, statusToken),
  });
  const status = byId("status-link");
  status.value = `${base}/status/${id}#${statusToken}`;
  byId("status-view").href = status.value;
  byId("status-copy").addEventListener("click", (event) => copy(status.value, event.currentTarget, status));
  show(byId("status-box"));
}

class UploadProgress {
  constructor(sending) {
    this.files = sending;
    this.total = totalSize(sending);
    this.sent = sending.map(() => 0);
    this.chunksLeft = sending.map((file) => chunkCount(file.size));
    this.started = Date.now();
    this.announced = 0;
    // With one file, the bar for the total says it all.
    this.rows = sending.map((file) => {
      const row = element("li");
      row.append(element("span", "name", file.name), element("span", "size"));
      if (sending.length > 1) row.append(progressBar());
      return row;
    });
    byId("uploading").replaceChildren(...this.rows);
    byId("upload-now").textContent = "";
    sending.forEach((_, i) => this.showFile(i));
    this.showTotal();
  }

  add(i, bytes) {
    this.sent[i] += bytes;
    this.chunksLeft[i]--;
    this.showFile(i);
    this.showTotal();
  }

  showFile(i) {
    const { size } = this.files[i];
    const [, label, bar] = this.rows[i].children;
    if (!bar) {
      label.textContent = fileSize(size);
      return;
    }
    const percent = this.chunksLeft[i] ? percentage(this.sent[i], size) : 100;
    const state = !this.chunksLeft[i] ? words.upload.done : percent ? `${percent}%` : words.upload.waiting;
    label.textContent = `${fileSize(size)} · ${state}`;
    setProgress(bar, percent);
  }

  showTotal() {
    const sent = this.sent.reduce((a, b) => a + b);
    const percent = this.chunksLeft.some(Boolean) ? percentage(sent, this.total || 1) : 100;
    const bar = byId("upload-bar");
    byId("upload-total").textContent = fill(words.upload.total, { done: fileSize(sent), total: fileSize(this.total) });
    byId("upload-percent").textContent = `${percent}%`;
    bar.setAttribute("aria-valuenow", percent);
    setProgress(bar, percent);
    // A screen reader reads this line aloud, so do not change it all the time.
    if (Date.now() - this.announced > 5000) {
      this.announced = Date.now();
      byId("upload-now").textContent = this.describe(sent);
    }
  }

  describe(sent) {
    const parts = [];
    if (this.files.length > 1) {
      const current = this.chunksLeft.findIndex(Boolean);
      parts.push(fill(words.upload.file, { i: current + 1 || this.files.length, n: this.files.length }));
    }
    const seconds = (Date.now() - this.started) / 1000;
    if (sent && seconds > 3) {
      const left = Math.round((this.total - sent) / (sent / seconds) / 60);
      parts.push(left > 1 ? fill(words.upload.minutes, { n: left })
        : left === 1 ? words.upload.one_minute : words.upload.seconds);
    }
    const line = parts.join(" · ");
    return line.charAt(0).toUpperCase() + line.slice(1);
  }
}

countCharacters();
const wanted = new URLSearchParams(location.search);
showKind(wanted.get("type") === "text" || wanted.get("soort") === "tekst" ? "text" : "files");
