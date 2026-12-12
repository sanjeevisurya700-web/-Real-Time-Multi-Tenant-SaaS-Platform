import React, { useEffect, useRef, useState } from 'react';
import { api } from '../api.js';
import { Pager, useList } from '../components/ResourcePage.jsx';
import { useSession } from '../session.jsx';

const size = (n) => (n > 1048576 ? `${(n / 1048576).toFixed(1)} MB` : `${Math.ceil(n / 1024)} KB`);

export default function Documents() {
  const { session, has } = useSession();
  const base = `/api/orgs/${session.org.id}`;
  const list = useList(`${base}/documents`, {}, ['document:']);
  const [roles, setRoles] = useState([]);
  const [vis, setVis] = useState('org');
  const [allowed, setAllowed] = useState([]);
  const [err, setErr] = useState('');
  const file = useRef();
  useEffect(() => { if (has('users:read')) api(`${base}/roles`).then((d) => setRoles(d.data)).catch(() => {}); }, []); // eslint-disable-line

  const upload = async (e) => {
    e.preventDefault(); setErr('');
    const f = file.current.files[0]; if (!f) return;
    const form = new FormData();
    form.append('visibility', vis); form.append('allowedRoles', allowed.join(',')); form.append('file', f);
    try { await api(`${base}/documents`, { method: 'POST', form }); file.current.value = ''; list.reload(); }
    catch (x) { setErr(x.message); }
  };
  // Downloads go through the authenticated API (Bearer header) - there is no public file URL.
  const download = async (d) => {
    const res = await api(`${base}/documents/${d._id}/download`, { raw: true });
    if (!res.ok) return alert((await res.json()).message);
    const url = URL.createObjectURL(await res.blob());
    const a = Object.assign(document.createElement('a'), { href: url, download: d.originalName }); a.click(); URL.revokeObjectURL(url);
  };
  const del = async (d) => { if (confirm(`Delete "${d.title}"?`)) { await api(`${base}/documents/${d._id}`, { method: 'DELETE' }); list.reload(); } };

  return (
    <section>
      <h2>Confidential documents</h2>
      <p className="muted">Files are validated (type allow-list + magic bytes), encrypted at rest with a per-organization key, and only served through authenticated, access-checked requests.</p>
      {has('documents:write') && (
        <form className="card toolbar" onSubmit={upload}>
          <input type="file" ref={file} required />
          <select value={vis} onChange={(e) => setVis(e.target.value)}>
            <option value="org">Visible to whole organization</option><option value="restricted">Restricted to roles</option><option value="private">Private (only me + admins)</option>
          </select>
          {vis === 'restricted' && <select multiple value={allowed} onChange={(e) => setAllowed([...e.target.selectedOptions].map((o) => o.value))}>{roles.map((r) => <option key={r._id} value={r._id}>{r.name}</option>)}</select>}
          <button className="primary">Upload</button>
        </form>
      )}
      {err && <div className="error">{err}</div>}
      <div className="toolbar card">
        <input placeholder="Search documents…" value={list.params.q || ''} onChange={(e) => list.set({ q: e.target.value })} />
        <select value={list.params.visibility || ''} onChange={(e) => list.set({ visibility: e.target.value })}><option value="">Visibility: all</option><option>org</option><option>restricted</option><option>private</option></select>
        <select value={list.params.sort || ''} onChange={(e) => list.set({ sort: e.target.value })}><option value="">Sort: newest</option><option>title</option><option>size</option></select>
      </div>
      <div className="card table-wrap"><table>
        <thead><tr><th>Title</th><th>File</th><th>Size</th><th>Visibility</th><th>Uploaded by</th><th>Date</th><th /></tr></thead>
        <tbody>{list.data.map((d) => (
          <tr key={d._id}><td>{d.title}</td><td>{d.originalName}</td><td>{size(d.size)}</td><td><span className={`pill ${d.visibility}`}>{d.visibility}</span></td>
            <td>{d.uploadedBy?.name}</td><td>{new Date(d.createdAt).toLocaleDateString()}</td>
            <td className="actions"><button onClick={() => download(d)}>Download</button>{has('documents:delete') && <button className="danger" onClick={() => del(d)}>Delete</button>}</td></tr>
        ))}{list.data.length === 0 && <tr><td colSpan="7" className="muted">No documents.</td></tr>}</tbody>
      </table></div>
      <Pager meta={list.meta} onPage={list.setPage} />
    </section>
  );
}
