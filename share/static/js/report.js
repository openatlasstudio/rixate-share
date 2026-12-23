// Lets somebody who received files report them, which deletes the files.
import { post } from "./api.js";
import { filesCheck } from "./crypto.js";
import { byId, limits, show, showMessage, words } from "./page.js";

export function initReport(id, key, onDeleted) {
  const toggle = byId("report-open");
  const box = byId("report");
  const form = byId("report-form");
  const send = byId("report-send");

  function open(visible) {
    show(box, visible);
    toggle.setAttribute("aria-expanded", String(visible));
    (visible ? byId("reason") : toggle).focus();
  }

  function finish(message) {
    const result = byId("report-result");
    show(form, false);
    show(byId("report-line"), false);
    showMessage(result, message);
    result.focus();
  }

  toggle.addEventListener("click", () => open(box.hidden));
  byId("report-back").addEventListener("click", () => open(false));
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const more = byId("explanation").value.trim();
    const reason = [byId("reason").value, more].filter(Boolean).join(": ").slice(0, limits.reason);
    showMessage(byId("report-error"), "");
    send.disabled = true;
    try {
      await post(`/share/api/v2/${id}/report`, { reason, check: key ? await filesCheck(key) : "" });
      onDeleted();
      finish(words.report.thanks);
    } catch ({ code }) {
      if (code === "gone" || code === "not_found") {
        finish(words.report.gone);
      } else {
        const messages = { wrong_key: words.report.no_key, limited: words.errors.limited };
        showMessage(byId("report-error"), messages[code] ?? words.report.failed);
        send.disabled = false;
      }
    }
  });
}
