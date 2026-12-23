const QUICK_RETRIES = [1000, 3000, 8000];
const SLOW_RETRY = 15000;

// `code` is the error the server gave, or "network" when there was no answer.
export class ApiError extends Error {
  constructor(code, details = {}) {
    super(code);
    this.code = code;
    this.details = details;
  }
}

export async function errorFrom(response) {
  const details = await response.json().catch(() => ({}));
  return new ApiError(details.error ?? "server", details);
}

export async function post(path, body, signal) {
  let response;
  try {
    response = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal,
      credentials: "omit",
      cache: "no-store",
    });
  } catch {
    throw new ApiError("network");
  }
  if (!response.ok) throw await errorFrom(response);
  return response.json();
}

export const isSlowRetry = (attempt) => attempt >= QUICK_RETRIES.length;

// A few quick retries, then every 15 seconds or as soon as the browser is back online.
export function waitToRetry(attempt, signal) {
  return new Promise((resolve) => {
    const slow = isSlowRetry(attempt);
    const timer = setTimeout(finish, slow ? SLOW_RETRY : QUICK_RETRIES[attempt]);
    function finish() {
      clearTimeout(timer);
      window.removeEventListener("online", finish);
      signal?.removeEventListener("abort", finish);
      resolve();
    }
    if (slow) window.addEventListener("online", finish);
    signal?.addEventListener("abort", finish);
  });
}
