import React, { useEffect, useState } from 'react';
import { api } from '../api.js';
import { Pager, useList } from '../components/ResourcePage.jsx';
import { useSession } from '../session.jsx';

export default function Team() {
  const { session, has } = useSession();
  const base = `/api/orgs/${session.org.id}`;
  const users = useList(`${base}/users`, {}, ['user:']);
  const [roles, setRoles] = useState({ data: [], catalog: {} });
  const [nu, setNu] = useState({ name: '', email: '', password: '', roleId: '' });
  const [nr, setNr] = useState({ name: '', permissions: [] });
  const [msg, setMsg] = useState('');
  const loadRoles = () => api(`${base}/roles`).then(setRoles);
  useEffect(() => { loadRoles(); }, []); // eslint-disable-line
  const run = async (fn) => { setMsg(''); try { await fn(); users.reload(); loadRoles(); } catch (e) { setMsg(e.details?.map((d) => `${d.path}: ${d.message}`).join(' · ') || e.message); } };

  return (
    <section>
      <h2>Team &amp; roles</h2>
      {msg && <div className="error">{msg}</div>}
      <div className="card table-wrap"><table>
        <thead><tr><th>Name</th><th>Email</th><th>Role</th><th>Status</th><th>Last login</th><th /></tr></thead>
        <tbody>{users.data.map((u) => (
          <tr key={u.id}><td>{u.name}</td><td>{u.email}</td>
            <td>{has('users:write') && u.id !== session.user.id
              ? <select value={u.role?._id} onChange={(e) => run(() => api(`${base}/users/${u.id}`, { method: 'PATCH', body: { roleId: e.target.value } }))}>{roles.data.map((r) => <option key={r._id} value={r._id}>{r.name}</option>)}</select> : u.role?.name}</td>
            <td><span className={`pill ${u.status}`}>{u.status}</span></td><td>{u.lastLoginAt ? new Date(u.lastLoginAt).toLocaleString() : '—'}</td>
            <td className="actions">{u.id !== session.user.id && has('users:write') && <button onClick={() => run(() => api(`${base}/users/${u.id}`, { method: 'PATCH', body: { status: u.status === 'active' ? 'suspended' : 'active' } }))}>{u.status === 'active' ? 'Suspend' : 'Activate'}</button>}
              {u.id !== session.user.id && has('sessions:manage') && <button onClick={() => run(async () => { const r = await api(`${base}/users/${u.id}/revoke-sessions`, { method: 'POST' }); setMsg(`Revoked ${r.revoked} session(s)`); })}>Revoke sessions</button>}
              {u.id !== session.user.id && has('users:write') && <button className="danger" onClick={() => confirm('Delete user?') && run(() => api(`${base}/users/${u.id}`, { method: 'DELETE' }))}>Delete</button>}</td></tr>
        ))}</tbody>
      </table></div>
      <Pager meta={users.meta} onPage={users.setPage} />

      {has('users:write') && (
        <form className="card grid" onSubmit={(e) => { e.preventDefault(); run(async () => { await api(`${base}/users`, { method: 'POST', body: nu }); setNu({ name: '', email: '', password: '', roleId: '' }); }); }}>
          <h3>Add user</h3>
          <input placeholder="Name" value={nu.name} onChange={(e) => setNu({ ...nu, name: e.target.value })} required />
          <input placeholder="Email" type="email" value={nu.email} onChange={(e) => setNu({ ...nu, email: e.target.value })} required />
          <input placeholder="Initial password (10+ chars, Aa1)" type="password" value={nu.password} onChange={(e) => setNu({ ...nu, password: e.target.value })} required />
          <select value={nu.roleId} onChange={(e) => setNu({ ...nu, roleId: e.target.value })} required><option value="">Role…</option>{roles.data.map((r) => <option key={r._id} value={r._id}>{r.name}</option>)}</select>
          <button className="primary">Create</button>
        </form>
      )}

      <h3>Roles &amp; permissions <small className="muted">(defined per organization)</small></h3>
      <div className="roles">{roles.data.map((r) => (
        <div key={r._id} className="card"><b>{r.name}</b> {r.isSystem && <span className="pill">system</span>}
          <div className="perms">{r.permissions.includes('*') ? <span className="pill approved">all permissions</span> : r.permissions.map((p) => <span key={p} className="pill">{p}</span>)}</div>
          {has('roles:manage') && !r.isSystem && <button className="danger" onClick={() => run(() => api(`${base}/roles/${r._id}`, { method: 'DELETE' }))}>Delete role</button>}
        </div>))}</div>
      {has('roles:manage') && (
        <form className="card" onSubmit={(e) => { e.preventDefault(); run(async () => { await api(`${base}/roles`, { method: 'POST', body: nr }); setNr({ name: '', permissions: [] }); }); }}>
          <h3>Create custom role</h3>
          <input placeholder="Role name" value={nr.name} onChange={(e) => setNr({ ...nr, name: e.target.value })} required />
          <div className="perm-grid">{Object.entries(roles.catalog).map(([p, label]) => (
            <label key={p} className="check"><input type="checkbox" checked={nr.permissions.includes(p)} onChange={(e) => setNr({ ...nr, permissions: e.target.checked ? [...nr.permissions, p] : nr.permissions.filter((x) => x !== p) })} />{label} <code>{p}</code></label>))}</div>
          <button className="primary">Create role</button>
        </form>
      )}
    </section>
  );
}
