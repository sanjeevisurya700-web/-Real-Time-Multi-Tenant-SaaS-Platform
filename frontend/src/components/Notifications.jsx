import React, { useState } from 'react';
import { api } from '../api.js';
import { useSession } from '../session.jsx';

export default function Notifications() {
  const { session, notes, setNotes } = useSession();
  const [open, setOpen] = useState(false);
  const base = `/api/orgs/${session.org.id}/notifications`;
  const readAll = async () => { await api(`${base}/read-all`, { method: 'POST' }); setNotes((x) => ({ unread: 0, items: x.items.map((n) => ({ ...n, readAt: n.readAt || new Date() })) })); };
  return (
    <div className="bell">
      <button onClick={() => setOpen(!open)} aria-label="Notifications">🔔{notes.unread > 0 && <span className="badge">{notes.unread}</span>}</button>
      {open && (
        <div className="dropdown card">
          <div className="row between"><b>Notifications</b><a className="link" onClick={readAll}>Mark all read</a></div>
          {notes.items.length === 0 && <p className="muted">Nothing yet.</p>}
          {notes.items.map((n) => (
            <div key={n._id} className={`note ${n.readAt ? '' : 'unread'} ${n.type}`}>
              <b>{n.title}</b><div>{n.message}</div><small>{new Date(n.createdAt).toLocaleString()}</small>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
