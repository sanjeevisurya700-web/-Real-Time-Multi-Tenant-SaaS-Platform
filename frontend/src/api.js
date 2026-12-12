// Access token lives ONLY in memory (not localStorage) => not readable by XSS-injected storage scraping.
// The refresh token is an httpOnly, SameSite=Strict cookie the JS cannot read at all.
let accessToken = null;
let onAuthLost = () => {};
let onToken = () => {};
export const setAccessToken = (t) => { accessToken = t; onToken(t); };
export const getAccessToken = () => accessToken;
export const bindAuth = ({ lost, token }) => { onAuthLost = lost; onToken = token; };

export class ApiError extends Error {
  constructor(status, body) { super(body?.message || `HTTP ${status}`); this.status = status; this.code = body?.error; this.details = body?.details; }
}

let refreshing = null;
export function refresh() {
  refreshing ??= fetch('/api/auth/refresh', { method: 'POST', credentials: 'include', headers: { 'X-Requested-With': 'XMLHttpRequest' } })
    .then(async (r) => { if (!r.ok) throw new ApiError(r.status, await r.json().catch(() => ({}))); const d = await r.json(); setAccessToken(d.accessToken); return d; })
    .finally(() => { refreshing = null; });
  return refreshing;
}

export async function api(path, { method = 'GET', body, form, headers = {}, raw = false, retry = true } = {}) {
  const h = { 'X-Requested-With': 'XMLHttpRequest', ...headers };
  if (accessToken) h.Authorization = `Bearer ${accessToken}`;
  let payload;
  if (form) payload = form;
  else if (body !== undefined) { h['Content-Type'] = 'application/json'; payload = JSON.stringify(body); }
  const res = await fetch(path, { method, headers: h, body: payload, credentials: 'include' });
  if (res.status === 401 && retry && !path.startsWith('/api/auth/')) {
    try { await refresh(); return api(path, { method, body, form, headers, raw, retry: false }); }
    catch { onAuthLost(); throw new ApiError(401, { message: 'Session expired' }); }
  }
  if (raw) return res;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new ApiError(res.status, data);
  return data;
}

export const qs = (o) => {
  const p = new URLSearchParams();
  Object.entries(o).forEach(([k, v]) => v !== '' && v != null && p.set(k, v));
  return p.toString();
};
