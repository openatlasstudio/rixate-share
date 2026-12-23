// The panel with the finished link: copy it, pass it on or delete it.
import { byId, copy, dateTime, fill, show, words } from "./page.js";
import qrcode from "./vendor/qrcode.js";

const SVG = "http://www.w3.org/2000/svg";

export function showLink({ link, summary, opens, expiresAt, hasPassword, remove }) {
  const input = byId("link");
  input.value = link;
  byId("summary").textContent = summary;
  show(byId("ready"));
  byId("ready-title").focus();

  byId("copy").addEventListener("click", (event) => copy(link, event.currentTarget, input));
  byId("delete").addEventListener("click", async (event) => {
    const button = event.currentTarget;
    let note = words.ready.deleted;
    button.disabled = true;
    try {
      await remove();
    } catch ({ code }) {
      if (code !== "gone") {
        button.disabled = false;
        byId("ready-note").textContent = words.ready.delete_failed;
        return;
      }
      note = words.ready.already_over;
    }
    for (const id of ["link", "copy", "delete", "pass-on", "status-box"]) show(byId(id), false);
    byId("ready-note").textContent = note;
  });
  passOn(link, opens, expiresAt, hasPassword);
}

// The buttons hand the link to an app on this device. Only Teams has no such address: its button opens a page of
// Microsoft with the whole link in it.
function passOn(link, opens, expiresAt, hasPassword) {
  const { subject, message, message_many: many, message_password: password } = words.send;
  const intro = opens > 1 ? fill(many, { until: dateTime(expiresAt) }) : message;
  const after = hasPassword ? `\n\n${password}` : "";
  const full = `${intro}\n\n${link}${after}`;
  const encode = encodeURIComponent;
  byId("send-mail").href = `mailto:?subject=${encode(subject)}&body=${encode(full)}`;
  byId("send-whatsapp").href = `whatsapp://send?text=${encode(full)}`;
  byId("send-telegram").href = `tg://msg_url?url=${encode(link)}&text=${encode(intro + after)}`;
  byId("send-teams").href = `https://teams.microsoft.com/share?href=${encode(link)}&msgText=${encode(intro)}`;
  byId("send-copy").addEventListener("click", (event) => copy(full, event.currentTarget));

  if (navigator.share) {
    show(byId("send-native"));
    byId("send-native").addEventListener("click", () => {
      navigator.share({ title: subject, text: full }).catch(() => {});      // closed without choosing an app
    });
  }

  const button = byId("send-qr");
  const box = byId("qr");
  button.addEventListener("click", () => {
    if (!byId("qr-code").firstChild) byId("qr-code").append(qrImage(link));
    show(box, box.hidden);
    button.setAttribute("aria-expanded", String(!box.hidden));
  });
}

function qrImage(text) {
  const code = qrcode(0, "M");
  code.addData(text);
  code.make();
  const count = code.getModuleCount();
  const margin = 4;
  let dots = "";
  for (let y = 0; y < count; y++) {
    for (let x = 0; x < count; x++) {
      if (code.isDark(y, x)) dots += `M${x + margin} ${y + margin}h1v1h-1z`;
    }
  }
  const image = document.createElementNS(SVG, "svg");
  image.setAttribute("viewBox", `0 0 ${count + 2 * margin} ${count + 2 * margin}`);
  image.setAttribute("shape-rendering", "crispEdges");
  const path = document.createElementNS(SVG, "path");
  path.setAttribute("d", dots);
  image.append(path);
  return image;
}
