import React, { useCallback, useEffect, useState } from 'react';
import { api, qs } from '../api.js';
import { useRealtime, useSession } from '../session.jsx';

export function Pager({ meta, onPage }) {
  if (!meta) return null;
  return (
    <div className="pager">
      <span>{meta.total} result{meta.total === 1 ? '' : 's'}</span>
      <button disabled={meta.page <= 1} onClick={() => onPage(meta.page - 1)}>‹ Prev</button>
      <span>Page {meta.page} / {meta.totalPages}</span>
      <button disabled={!meta.hasNext} onClick={() => onPage(meta.page + 1)}>Next ›</button>
    </div>
  );
}

/** List state: search + filters + sort + pagination, reloaded on matching real-time events. */
export function useList(path, initial = {}, events = []) {
  const [params, setParams] = useState({ page: 1, limit: 10, ...initial });
  const [state, setState] = useState({ data: [], meta: null, loading: true, error: '' });
  const load = useCallback(async () => {
    try { const d = await api(`${path}?${qs(params)}`); setState({ data: d.data, meta: d.meta, loading: false, error: '' }); }
    catch (e) { setState((s) => ({ ...s, loading: false, error: e.message })); }
  }, [path, params]);
  useEffect(() => { load(); }, [load]);
  useRealtime(events, load);
  const set = (patch) => setParams((p) => ({ ...p, page: 1, ...patch }));
  return { ...state, params, set, setPage: (page) => setParams((p) => ({ ...p, page })), reload: load };
}

function Field({ f, value, onChange }) {
  const common = { value: value ?? '', onChange: (e) => onChange(e.target.value), required: f.required };
  if (f.type === 'select') return <select {...common}>{!f.required && <option value="">—</option>}{f.options.map((o) => <option key={o}>{o}</option>)}</select>;
  return <input type={f.type || 'text'} step={f.type === 'number' ? 'any' : undefined} {...common} />;
}

export default function ResourcePage({ title, resource, columns, filters = [], sorts = [], fields, perm, summary, actions }) {
  const { session, has } = useSession();
  const path = `/api/orgs/${session.org.id}/${resource}`;
  const list = useList(path, {}, [`${resource.replace(/s$/, '')}:`, resource]);
  const [editing, setEditing] = useState(null);
  const [err, setErr] = useState('');
  const canWrite = has(`${perm}:write`), canDelete = has(`${perm}:delete`);
  const visibleFields = fields.filter((f) => !f.perm || has(f.perm));

  const save = async (e) => {
    e.preventDefault(); setErr('');
    const body = {};
    for (const f of visibleFields) {
      let v = editing.values[f.name];
      if (v === '' || v === undefined) { if (editing.id) continue; else continue; }
      if (f.type === 'number') v = Number(v);
      if (f.csv) v = String(v).split(',').map((s) => s.trim()).filter(Boolean);
      body[f.name] = v;
    }
    try {
      await api(editing.id ? `${path}/${editing.id}` : path, { method: editing.id ? 'PATCH' : 'POST', body });
      setEditing(null); list.reload();
    } catch (x) { setErr(x.details?.map((d) => `${d.path}: ${d.message}`).join(' · ') || x.message); }
  };
  const del = async (id) => { if (confirm('Delete this record?')) { await api(`${path}/${id}`, { method: 'DELETE' }); list.reload(); } };
  const edit = (row) => setEditing({ id: row?._id, values: Object.fromEntries(visibleFields.map((f) => [f.name, row ? (f.csv ? (row[f.name] || []).join(', ') : f.type === 'date' ? String(row[f.name] || '').slice(0, 10) : row[f.name]) : f.default ?? ''])) });

  return (
    <section>
      <div className="row between"><h2>{title}</h2>{canWrite && <button className="primary" onClick={() => edit(null)}>+ New</button>}</div>
      {summary}
      <div className="toolbar card">
        <input placeholder="Search…" value={list.params.q || ''} onChange={(e) => list.set({ q: e.target.value })} />
        {filters.map((f) => f.options
          ? <select key={f.param} value={list.params[f.param] || ''} onChange={(e) => list.set({ [f.param]: e.target.value })}><option value="">{f.label}: all</option>{f.options.map((o) => <option key={o}>{o}</option>)}</select>
          : <input key={f.param} type={f.type || 'text'} placeholder={f.label} value={list.params[f.param] || ''} onChange={(e) => list.set({ [f.param]: e.target.value })} className="narrow" />)}
        <select value={list.params.sort || ''} onChange={(e) => list.set({ sort: e.target.value })}><option value="">Sort: default</option>{sorts.map((s) => <option key={s}>{s}</option>)}</select>
        <select value={list.params.order || 'desc'} onChange={(e) => list.set({ order: e.target.value })}><option value="asc">asc</option><option value="desc">desc</option></select>
      </div>
      {list.error && <div className="error">{list.error}</div>}
      <div className="card table-wrap">
        <table>
          <thead><tr>{columns.map((c) => <th key={c.key}>{c.label}</th>)}<th /></tr></thead>
          <tbody>
            {list.data.map((r) => (
              <tr key={r._id}>
                {columns.map((c) => <td key={c.key}>{c.render ? c.render(r) : String(r[c.key] ?? '')}</td>)}
                <td className="actions">
                  {actions?.(r, list.reload)}
                  {canWrite && <button onClick={() => edit(r)}>Edit</button>}
                  {canDelete && <button className="danger" onClick={() => del(r._id)}>Delete</button>}
                </td>
              </tr>
            ))}
            {!list.loading && list.data.length === 0 && <tr><td colSpan={columns.length + 1} className="muted">No records match.</td></tr>}
          </tbody>
        </table>
      </div>
      <Pager meta={list.meta} onPage={list.setPage} />
      {editing && (
        <div className="modal"><form className="card" onSubmit={save}>
          <h3>{editing.id ? 'Edit' : 'New'} {title.toLowerCase().replace(/s$/, '')}</h3>
          {visibleFields.map((f) => (
            <label key={f.name}>{f.label}
              <Field f={{ ...f, required: f.required && !editing.id }} value={editing.values[f.name]} onChange={(v) => setEditing({ ...editing, values: { ...editing.values, [f.name]: v } })} />
            </label>
          ))}
          {err && <div className="error">{err}</div>}
          <div className="row end"><button type="button" onClick={() => setEditing(null)}>Cancel</button><button className="primary">Save</button></div>
        </form></div>
      )}
    </section>
  );
}
