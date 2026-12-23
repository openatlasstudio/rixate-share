// Small helpers that all pages use.
const locale = document.documentElement.lang === "nl" ? "nl-NL" : "en-GB";

export const byId = (id) => document.getElementById(id);

const { words, limits } = JSON.parse(byId("page-data").textContent);
export { words, limits };

export function show(element, visible = true) {
  element.hidden = !visible;
}

export function showMessage(element, text) {
  element.textContent = text;
  show(element, Boolean(text));
}

export function element(tag, className = "", text = "") {
  const result = document.createElement(tag);
  result.className = className;
  result.textContent = text;
  return result;
}

export function fill(text, values) {
  return text.replace(/\{(\w+)\}/g, (match, name) => values[name] ?? match);
}

export const number = (n) => n.toLocaleString(locale);

export function fileSize(bytes) {
  const round = (n) => n.toLocaleString(locale, { maximumFractionDigits: 1 });
  if (bytes >= 2 ** 30) return `${round(bytes / 2 ** 30)} GB`;
  if (bytes >= 2 ** 20) return `${round(bytes / 2 ** 20)} MB`;
  return `${Math.ceil(bytes / 1024)} kB`;
}

export const fileCount = (n) => n === 1 ? words.units.one_file : fill(words.units.files, { n });

export const totalSize = (files) => files.reduce((sum, file) => sum + file.size, 0);

export function dateTime(seconds) {
  const date = new Date(seconds * 1000);
  const day = date.toLocaleDateString(locale, { day: "numeric", month: "long", year: "numeric" });
  return `${day}, ${date.toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit" })}`;
}

export function progressBar() {
  const bar = element("div", "bar");
  bar.append(element("i"));
  return bar;
}

export function setProgress(bar, percent) {
  bar.firstElementChild.style.width = `${percent}%`;
}

export const percentage = (part, whole) => whole ? Math.floor(part / whole * 100) : 100;

// Deriving a key from a password takes a moment on a slow phone, so show that something happens.
export async function whileBusy(button, text, task) {
  const label = button.textContent;
  button.textContent = text;
  button.disabled = true;
  try {
    return await task();
  } finally {
    button.textContent = label;
    button.disabled = false;
  }
}

export async function copy(text, button, input) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    input?.select();
    return;
  }
  const label = button.dataset.label ??= button.textContent;
  button.textContent = words.ready.copied;
  setTimeout(() => { button.textContent = label; }, 1800);
}

let working = false;

// Ask before the tab closes during an upload or a download.
export function keepTabOpen(on) {
  working = on;
}

window.addEventListener("beforeunload", (event) => {
  if (working) event.preventDefault();
});

document.addEventListener("click", (event) => {
  const link = event.target.closest("[data-language]");
  if (!link) return;
  const secure = location.protocol === "https:" ? "; secure" : "";
  document.cookie = `rx_lang=${link.dataset.language}; path=/; max-age=31536000; samesite=lax${secure}`;
  if (link.dataset.keepKey !== undefined) link.hash = location.hash;
});
