// Tiny safe wrappers: the app must keep working if the browser blocks storage.
const safe = (fn, fallback) => { try { return fn(); } catch { return fallback; } };
export const remember = {
  get: (k) => safe(() => window.localStorage.getItem(k), null),
  set: (k, v) => safe(() => window.localStorage.setItem(k, v), null),
};
// The access key is kept only for the life of the browser tab.
export const session = {
  get: (k) => safe(() => window.sessionStorage.getItem(k), null),
  set: (k, v) => safe(() => window.sessionStorage.setItem(k, v), null),
};
