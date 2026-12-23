// The page where somebody downloads files that were sent to them.
import { ApiError, post } from "./api.js";
import { randomBytes, toBase64url } from "./bytes.js";
import { filesCheck, isSupported } from "./crypto.js";
import { keyFromLink } from "./key.js";
import { uniqueNames } from "./names.js";
import {
  byId, element, fileCount, fileSize, keepTabOpen, percentage, progressBar, setProgress, show, showMessage, totalSize,
  whileBusy, words,
} from "./page.js";
import { unlock } from "./receive.js";
import { initReport } from "./report.js";
import { MAX_IN_MEMORY, findWorker, saveBlob, saveFromMemory, saveWithWorker } from "./save.js";
import { zip, zipSize } from "./zip.js";

const view = byId("view");
const error = byId("error");
const { id } = view.dataset;
const key = keyFromLink();
const findingWorker = findWorker();
const token = toBase64url(randomBytes(16));     // for this visit, so opening can be repeated after a lost answer

// Opening the link gives this tab a token to download with. The tab remembers it, so the page can be reloaded.
const REMEMBER = `share:${id}`;

initReport(id, key, () => {
  withStorage((storage) => storage.removeItem(REMEMBER));
  for (const part of ["closed", "password-form", "files"]) show(byId(part), false);
});

const openedBefore = withStorage((storage) => JSON.parse(storage.getItem(REMEMBER)));
if (!isSupported || !key) {
  showMessage(error, isSupported ? words.open.no_key : words.errors.no_crypto);
} else {
  view.disabled = false;
  if (openedBefore) start(openedBefore);
}

view.addEventListener("click", () => whileBusy(view, words.open.opening, open));

async function open() {
  showMessage(error, "");
  let opened;
  try {
    const answer = await post(`/share/api/v2/${id}/open`, { check: await filesCheck(key), download_token: token });
    opened = { ...answer, download_token: token };
  } catch ({ code }) {
    if (code === "gone") {
      for (const part of ["closed", "report-line"]) show(byId(part), false);
      show(byId("gone"));
      byId("gone-title").focus();
    } else {
      showMessage(error, code === "wrong_key" ? words.open.wrong_key : words.errors[code] ?? words.errors.server);
    }
    return;
  }
  withStorage((storage) => storage.setItem(REMEMBER, JSON.stringify(opened)));
  await start(opened);
}

// A browser that blocks cookies also blocks this storage. Then only a reload no longer works.
function withStorage(action) {
  try {
    return action(sessionStorage);
  } catch {
    return null;
  }
}

async function start(opened) {
  if (opened.has_password) {
    askPassword(opened);
    return;
  }
  try {
    showFiles(await unlock(id, opened, key));
  } catch {
    showMessage(error, words.open.wrong_key);
  }
}

function askPassword(opened) {
  const form = byId("password-form");
  const input = byId("password");
  show(byId("closed"), false);
  show(form);
  input.focus();
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    show(byId("password-error"), false);
    whileBusy(byId("unlock"), words.open.opening, async () => {
      try {
        showFiles(await unlock(id, opened, key, input.value));
      } catch {
        show(byId("password-error"));
        input.select();
      }
    });
  });
}

function showFiles(received) {
  const names = uniqueNames(received.files.map((file) => file.name), words.files.fallback_name);
  const files = received.files.map((file, i) => ({ name: names[i], size: file.size }));
  const rows = files.map((file, i) => fileRow(file, () => download(i)));
  const all = byId("download-all");
  const complete = new Set();
  const inMemory = new Map();           // kept in this tab, for when saving fails
  const canZip = () => files.length === 1 || Boolean(worker) || zipSize(files) <= MAX_IN_MEMORY;
  let worker = null;
  let running = false;
  let finished = false;

  byId("file-list").replaceChildren(...rows);
  byId("files-title").textContent = `${fileCount(files.length)} · ${fileSize(totalSize(files))}`;
  show(byId("closed"), false);
  show(byId("password-form"), false);
  show(byId("files"));
  byId("files-title").focus();
  if (files.length === 1) {
    show(all, false);
    rows[0].querySelector("button").classList.add("primary");
  }
  all.addEventListener("click", () => download());
  findingWorker.then((found) => {
    worker = found;
    updateButtons();
    if (!canZip()) showMessage(byId("files-note"), words.files.no_large_zip);
  });

  function updateButtons() {
    for (const row of rows) row.querySelector("button").disabled = running || finished;
    all.disabled = running || finished || !canZip();
    byId("files-busy").textContent = running ? words.files.busy : "";
    keepTabOpen(running);
  }

  function showProgress(i, percent) {
    const [, label, , bar] = rows[i].children;
    const saved = complete.has(i);
    const state = percent !== undefined ? `${percent}%` : saved ? words.files.saved : "";
    label.textContent = [fileSize(files[i].size), state].filter(Boolean).join(" · ");
    setProgress(bar, percent ?? 100);
    show(bar, Boolean(state));
  }

  async function* read(i) {
    let read = 0;
    for await (const part of received.read(i)) {
      read += part.length;
      showProgress(i, percentage(read, files[i].size));
      yield part;
    }
  }

  // One file, or all of them in a zip file.
  async function download(i) {
    const isZip = i === undefined;
    const included = isZip ? [...files.keys()] : [i];
    const name = isZip ? words.files.zip_name : files[i].name;
    const size = isZip ? zipSize(files) : files[i].size;
    const parts = () => isZip ? zip(files, read) : read(i);
    running = true;
    updateButtons();
    showMessage(byId("files-error"), "");
    try {
      if (!worker || !await savedByWorker(name, size, parts())) {
        if (worker && size > MAX_IN_MEMORY) throw new ApiError("not_saved");
        if (size > MAX_IN_MEMORY) showMessage(byId("files-note"), words.files.large_file);
        inMemory.set(name, await saveFromMemory(name, parts()));
      }
      included.forEach((n) => complete.add(n));     // only now, because a zip file can fail halfway
      if (complete.size === files.length) await finish();
    } catch (problem) {
      if (problem.code === "download_gone") {
        finished = true;
        withStorage((storage) => storage.removeItem(REMEMBER));
      }
      if (problem.code !== "stopped") {
        showMessage(byId("files-error"), words.errors[problem.code] ?? words.errors.download);
      }
    }
    running = false;
    included.forEach((n) => showProgress(n));
    updateButtons();
  }

  async function savedByWorker(name, size, parts) {
    try {
      await saveWithWorker(worker, name, size, parts);
      return true;
    } catch (problem) {
      if (problem.code === "not_started") return false;
      throw problem;
    }
  }

  async function finish() {
    finished = true;
    const outcome = await received.done();
    withStorage((storage) => storage.removeItem(REMEMBER));
    history.replaceState(null, "", location.pathname);
    byId("done-text").textContent = words.files[outcome];
    show(byId("done"));
    show(byId("report-line"), false);
    for (const [name, blob] of inMemory) {
      const label = inMemory.size > 1 ? `${words.files.save_again}: ${name}` : words.files.save_again;
      const button = element("button", "button", label);
      button.type = "button";
      button.addEventListener("click", () => saveBlob(name, blob));
      byId("save-again").append(button);
    }
    show(byId("save-again-box"), inMemory.size > 0);
  }
}

function fileRow({ name, size }, onDownload) {
  const button = element("button", "button", words.files.download);
  button.type = "button";
  button.setAttribute("aria-label", `${words.files.download}: ${name}`);
  button.addEventListener("click", onDownload);
  const bar = progressBar();
  show(bar, false);
  const row = element("li");
  row.append(element("span", "name", name), element("span", "size", fileSize(size)), button, bar);
  return row;
}
