import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { io } from 'socket.io-client';
import { api, bindAuth, refresh, setAccessToken, getAccessToken } from './api.js';

const Ctx = createContext(null);
export const useSession = () => useContext(Ctx);

/** Holds auth state, the Socket.IO connection and the live notification feed. */
export function SessionProvider({ children }) {
  const [session, setSession] = useState(undefined); // undefined = booting, null = logged out
  const [notes, setNotes] = useState({ items: [], unread: 0 });
  const [toasts, setToasts] = useState([]);
  const sock = useRef(null);
  const listeners = useRef(new Set());

  const apply = (d) => setSession({ user: d.user, org: d.org, role: d.role, permissions: d.permissions });
  const has = (p) => !!session && (session.permissions.includes('*') || session.permissions.includes(p));

  const toast = useCallback((t) => {
    const id = Math.random();
    setToasts((x) => [...x, { id, ...t }]);
    setTimeout(() => setToasts((x) => x.filter((y) => y.id !== id)), 6000);
  }, []);

  const loadNotes = useCallback(async (orgId) => {
    const d = await api(`/api/orgs/${orgId}/notifications?limit=15`);
    setNotes({ items: d.data, unread: d.unread });
  }, []);

  const logout = useCallback(async () => {
    await fetch('/api/auth/logout', { method: 'POST', credentials: 'include', headers: { 'X-Requested-With': 'XMLHttpRequest' } }).catch(() => {});
    setAccessToken(null); sock.current?.close(); setSession(null);
  }, []);

  useEffect(() => {
    bindAuth({ lost: () => { setAccessToken(null); sock.current?.close(); setSession(null); }, token: () => {} });
    refresh().then(apply).catch(() => setSession(null));
  }, []);

  // (re)connect the socket whenever we have a logged-in session
  const orgId = session?.org?.id;
  useEffect(() => {
    if (!orgId) return;
    loadNotes(orgId).catch(() => {});
    const s = io({ auth: (cb) => cb({ token: getAccessToken() }), transports: ['websocket'] });
    sock.current = s;
    s.on('connect_error', async (e) => { if (e.message === 'unauthorized') { try { await refresh(); s.connect(); } catch { /* handled by api layer */ } } });
    s.on('disconnect', (reason) => { if (reason === 'io server disconnect') refresh().then(() => s.connect()).catch(() => { setAccessToken(null); setSession(null); }); });
    s.on('notification', (n) => { setNotes((x) => ({ items: [n, ...x.items].slice(0, 15), unread: x.unread + 1 })); toast({ title: n.title, text: n.message, kind: n.type }); });
    s.on('security:alert', (a) => toast({ title: 'Security alert', text: `Blocked cross-tenant attempt by ${a.by}`, kind: 'security' }));
    s.onAny((ev, payload) => listeners.current.forEach((fn) => fn(ev, payload)));
    return () => s.close();
  }, [orgId, loadNotes, toast]);

  const subscribe = useCallback((fn) => { listeners.current.add(fn); return () => listeners.current.delete(fn); }, []);

  return (
    <Ctx.Provider value={{ session, has, apply, logout, notes, setNotes, loadNotes, subscribe, toast }}>
      {children}
      <div className="toasts">{toasts.map((t) => <div key={t.id} className={`toast ${t.kind || ''}`}><b>{t.title}</b><div>{t.text}</div></div>)}</div>
    </Ctx.Provider>
  );
}

/** Re-run `fn` when the server pushes one of the given real-time events. */
export function useRealtime(prefixes, fn) {
  const { subscribe } = useSession();
  useEffect(() => subscribe((ev) => { if (prefixes.some((p) => ev.startsWith(p))) fn(); }), [subscribe]); // eslint-disable-line
}
