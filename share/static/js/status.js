// The private page where the sender sees whether the link has been opened.
import { ApiError, post } from "./api.js";
import { byId, dateTime, element, fileCount, fileSize, fill, show, showMessage, words } from "./page.js";

const remove = byId("delete");
const token = location.hash.slice(1);
const request = (action) => post(`/share/api/v2/${remove.dataset.id}/${action}`, { status_token: token });

async function load() {
  try {
    if (!token) throw new ApiError("missing");
    showStatus(await request("status"));
  } catch ({ code }) {
    show(byId("result"), false);
    show(remove, false);
    showMessage(byId("error"), code === "missing" ? words.status.missing : words.errors[code] ?? words.status.unknown);
  }
  show(byId("loading"), false);
}

function showStatus(status) {
  const { state, opens, max_opens: max } = status;
  const texts = words.status;
  const active = ["uploading", "ready", "opened"].includes(state);
  const partly = max > 1 && opens > 0;
  const label = byId("state");
  label.textContent = partly && state !== "deleted" ? fill(texts.partly, { n: opens, max }) : texts.states[state];
  label.classList.toggle("opened", opens > 0);

  const contents = `${fileCount(status.files)} · ${fileSize(status.total_size)}`;
  const facts = [
    [texts.opened_at, status.opened_at],
    [texts.last_opened_at, opens > 1 && status.last_opened_at],
    [texts.done_at, status.done_at],
    [texts.content, active ? contents : `${contents} ${texts.removed}`],
    [texts.sent_at, status.created_at],
    [texts.expires_at, state === "ready" && status.expires_at],
    [texts.expired_at, state === "expired" && status.expires_at],
  ];
  byId("facts").replaceChildren(...facts.filter(([, value]) => value).flatMap(([name, value]) =>
    [element("dt", "", name), element("dd", "", typeof value === "number" ? dateTime(value) : value)]));
  byId("advice").textContent = texts.texts[partly && state === "ready" ? "partly" : state];
  show(byId("result"));
  show(remove, active);
}

remove.addEventListener("click", async () => {
  if (!window.confirm(words.status.confirm)) return;
  remove.disabled = true;
  await request("delete").catch(() => {});      // the new status shows whether it worked
  remove.disabled = false;
  load();
});
window.addEventListener("hashchange", () => location.reload());

load();
