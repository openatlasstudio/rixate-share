// The page where somebody opens a text that was sent to them.
import { post } from "./api.js";
import { fromBase64url } from "./bytes.js";
import { isSupported, openText, textCheck, textHasPassword } from "./crypto.js";
import { keyFromLink } from "./key.js";
import { byId, copy, show, showMessage, whileBusy, words } from "./page.js";

const button = byId("show");
const error = byId("error");
const key = keyFromLink();

if (isSupported && key) {
  button.disabled = false;
} else {
  showMessage(error, isSupported ? words.open.no_key : words.errors.no_crypto);
}

button.addEventListener("click", () => whileBusy(button, words.open.opening, open));

async function open() {
  showMessage(error, "");
  let answer;
  try {
    answer = await post(`/share/api/${button.dataset.id}/open`, { check: await textCheck(key) });
  } catch ({ code }) {
    if (code === "gone") {
      show(byId("closed"), false);
      show(byId("gone"));
      byId("gone-title").focus();
    } else {
      showMessage(error, code === "wrong_key" ? words.open.wrong_key : words.errors[code] ?? words.errors.server);
    }
    return;
  }
  // The server may have deleted its copy, so this page now holds the only one.
  const blob = fromBase64url(answer.ct);
  if (textHasPassword(blob)) {
    askPassword(blob, answer.left);
    return;
  }
  try {
    showText(await openText(key, blob), answer.left);
  } catch {
    showMessage(error, words.open.wrong_key);
  }
}

function askPassword(blob, left) {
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
        showText(await openText(key, blob, input.value), left);
      } catch {
        show(byId("password-error"));
        input.select();
      }
    });
  });
}

function showText(text, left) {
  show(byId("closed"), false);
  show(byId("password-form"), false);
  byId("content").textContent = text;
  show(byId("deleted"), left === 0);
  show(byId("opened"));
  byId("content").focus();
  byId("copy").addEventListener("click", (event) => copy(text, event.currentTarget));
  history.replaceState(null, "", location.pathname);
}
