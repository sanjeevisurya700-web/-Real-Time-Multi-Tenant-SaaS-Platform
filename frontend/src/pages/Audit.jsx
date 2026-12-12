import React, { useState } from 'react';
import { Pager, useList } from '../components/ResourcePage.jsx';
import { useSession } from '../session.jsx';

export default function Audit() {
  const { session } = useSession();
  const list = useList(`/api/orgs/${session.org.id}/audit-logs`, { limit: 15 }, ['security:']);
  const [open, setOpen] = useState(null);
  return (
    <section>
      <h2>Audit log</h2>
      <p className="muted">Append-only record of sensitive activity in <b>{session.org.name}</b> only.</p>
      <div className="toolbar card">
        <input placeholder="Search action / user / resource…" value={list.params.q || ''} onChange={(e) => list.set({ q: e.target.value })} />
        <select value={list.params.status || ''} onChange={(e) => list.set({ status: e.target.value })}><option value="">Status: all</option><option>success</option><option>denied</option><option>failure</option></select>
        <input type="date" value={list.params.from || ''} onChange={(e) => list.set({ from: e.target.value })} className="narrow" />
        <input type="date" value={list.params.to || ''} onChange={(e) => list.set({ to: e.target.value })} className="narrow" />
        <button onClick={() => list.set({ action: 'SECURITY_CROSS_TENANT_ATTEMPT' })}>Cross-tenant attempts</button>
        <button onClick={() => list.set({ action: '', status: '', q: '' })}>Reset</button>
      </div>
      <div className="card table-wrap"><table>
        <thead><tr><th>Time</th><th>Action</th><th>Status</th><th>Actor</th><th>Resource</th><th>IP</th></tr></thead>
        <tbody>{list.data.map((a) => (
          <React.Fragment key={a._id}>
            <tr onClick={() => setOpen(open === a._id ? null : a._id)} className="clickable">
              <td>{new Date(a.createdAt).toLocaleString()}</td><td><code>{a.action}</code></td><td><span className={`pill ${a.status}`}>{a.status}</span></td>
              <td>{a.actorEmail || '—'}</td><td>{a.resource} {a.resourceId?.slice(-6)}</td><td>{a.ip}</td></tr>
            {open === a._id && <tr><td colSpan="6"><pre>{JSON.stringify({ meta: a.meta, userAgent: a.userAgent }, null, 2)}</pre></td></tr>}
          </React.Fragment>))}
        </tbody>
      </table></div>
      <Pager meta={list.meta} onPage={list.setPage} />
    </section>
  );
}
