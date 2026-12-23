import { fromBase64url } from "./bytes.js";
import { KEY } from "./crypto.js";

// The key is the part of the address after the #. A browser never sends that part to the server.
export function keyFromLink() {
  try {
    const key = fromBase64url(location.hash.slice(1));
    return key.length === KEY ? key : null;
  } catch {
    return null;
  }
}

// Pasting the right link in a tab with a damaged one only changes the part after the #, which does not load the page.
window.addEventListener("hashchange", () => {
  if (location.hash) location.reload();
});
