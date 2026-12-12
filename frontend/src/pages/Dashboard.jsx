import React, { useCallback, useEffect, useState } from 'react';
import { api } from '../api.js';
import { useRealtime, useSession } from '../session.jsx';

export default function Dashboard() {
  const { session } = useSession();
  const [d, setD] = useState(null);
  const load = useCallback(() => api(`/api/orgs/${session.org.id}/dashboard`).then(setD), [session.org.id]);
  useEffect(() => { load(); }, [load]);
  useRealtime(['employee:', 'project:', 'finance:', 'document:'], load);
  const tiles = d && [['Employees', d.employees], ['Projects', d.projects], ['Active projects', d.activeProjects], ['Pending finance', d.pendingFinance], ['Documents', d.documents], ['Users', d.users]].filter((t) => t[1] !== undefined);
  return (
    <section>
      <h2>Welcome, {session.user.name}</h2>
      <p className="muted">Organization <b>{session.org.name}</b> · role <b>{session.role.name}</b> · org id <code>{session.org.id}</code></p>
      <div className="stats">{tiles?.map(([l, v]) => <div key={l} className="card stat"><small>{l}</small><b>{v}</b></div>)}</div>
      <div className="card"><b>Live:</b> these numbers update in real time over Socket.IO when anyone in your organization changes data.</div>
    </section>
  );
}
