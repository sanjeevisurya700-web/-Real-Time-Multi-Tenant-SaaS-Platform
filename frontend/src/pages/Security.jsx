import React, { useEffect, useState } from 'react';
import { api, getAccessToken } from '../api.js';
import { useSession } from '../session.jsx';

function Sessions() {
  const { logout, session } = useSession();
  const [list, setList] = useState([]);
  const [pw, setPw] = useState({ currentPassword: '', newPassword: '' });
  const [msg, setMsg] = useState('');
  const load = () => api('/api/auth/sessions').then((d) => setList(d.data));
  useEffect(() => { load(); }, []);
  return (
    <div className="card">
      <h3>Your active sessions</h3>
      <table><thead><tr><th>Device</th><th>IP</th><th>Last used</th><th /></tr></thead><tbody>
        {list.map((s) => <tr key={s._id}><td>{(s.userAgent || '').slice(0, 60)} {s.current && <span className="pill approved">this device</span>}</td><td>{s.ip}</td><td>{new Date(s.lastUsedAt).toLocaleString()}</td>
          <td className="actions">{!s.current && <button className="danger" onClick={async () => { await api(`/api/auth/sessions/${s._id}`, { method: 'DELETE' }); load(); }}>Revoke</button>}</td></tr>)}
      </tbody></table>
      <div className="row"><button onClick={async () => { await api('/api/auth/logout-all', { method: 'POST' }); logout(); }}>Sign out everywhere</button></div>
      <h3>Change password</h3>
      <form className="row" onSubmit={async (e) => { e.preventDefault(); try { const r = await api('/api/auth/change-password', { method: 'POST', body: pw }); setMsg(`Password changed. ${r.otherSessionsRevoked} other session(s) revoked.`); setPw({ currentPassword: '', newPassword: '' }); load(); } catch (x) { setMsg(x.details?.map((d) => d.message).join(', ') || x.message); } }}>
        <input type="password" placeholder="Current password" value={pw.currentPassword} onChange={(e) => setPw({ ...pw, currentPassword: e.target.value })} required />
        <input type="password" placeholder="New password" value={pw.newPassword} onChange={(e) => setPw({ ...pw, newPassword: e.target.value })} required />
        <button>Change</button>
      </form>
      {msg && <p className="muted">{msg}</p>}
      <small className="muted">Signed in to <b>{session.org.name}</b>. Access token: 15 min, in memory only. Refresh token: httpOnly cookie, rotated on every use; reuse of an old one kills the session.</small>
    </div>
  );
}

/**
 * SECURITY LAB: act as the attacker. These requests are sent with YOUR real token, exactly as a
 * tampered client would. The browser UI never lets you do this - the API must refuse it anyway.
 */
function Lab() {
  const { session } = useSession();
  const own = session.org.id;
  const [victim, setVictim] = useState(null);
  const [log, setLog] = useState([]);
  const [custom, setCustom] = useState({ method: 'GET', url: `/api/orgs/${own}/employees`, headers: '{}', body: '' });
  useEffect(() => { api('/api/demo/victim').then((d) => setVictim(d.victim)).catch(() => setVictim(false)); }, []);
  const V = victim?.orgId || '000000000000000000000000';
  const E = victim?.employeeId || '000000000000000000000000';

  const attacks = [
    ['Change org id in URL', 'GET', `/api/orgs/${V}/employees`],
    ['Change org id in URL (POST create)', 'POST', `/api/orgs/${V}/employees`, { name: 'Backdoor', email: 'b@evil.test', department: 'X', position: 'Y' }],
    ['Own URL + ?orgId=<victim>', 'GET', `/api/orgs/${own}/employees?orgId=${V}`],
    ['Own URL + X-Org-Id header', 'GET', `/api/orgs/${own}/employees`, undefined, { 'X-Org-Id': V }],
    ['Own URL + {"org": victim} in body', 'POST', `/api/orgs/${own}/employees`, { name: 'Mass', email: 'm@evil.test', department: 'X', position: 'Y', org: V }],
    ['Own URL + {"org": {"$ne": null}}', 'POST', `/api/orgs/${own}/employees`, { name: 'Inj', email: 'i@evil.test', department: 'X', position: 'Y', org: { $ne: null } }],
    ['IDOR: victim employee id under own org', 'GET', `/api/orgs/${own}/employees/${E}`],
    ['IDOR: delete victim employee', 'DELETE', `/api/orgs/${own}/employees/${E}`],
    ['NoSQL operator in filter', 'GET', `/api/orgs/${own}/employees?department[$ne]=x`],
  ];
  const fire = async (label, method, url, body, headers = {}) => {
    const h = { Authorization: `Bearer ${getAccessToken()}`, 'X-Requested-With': 'XMLHttpRequest', ...headers };
    if (body !== undefined) h['Content-Type'] = 'application/json';
    const res = await fetch(url, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
    const text = await res.text();
    setLog((l) => [{ label, method, url, status: res.status, text, t: new Date().toLocaleTimeString() }, ...l].slice(0, 30));
  };
  const blocked = (s) => s >= 400;

  return (
    <div className="card">
      <h3>🧪 Security lab — attack your own backend</h3>
      <p className="muted">You are logged in as <b>{session.user.email}</b> (org <code>{own}</code>). {victim ? <>Target org: <b>{victim.orgName}</b> <code>{victim.orgId}</code></> : victim === false ? 'Start the API with DEMO_MODE=true to get a victim organization id automatically — or paste any id into the custom request below.' : '…'}</p>
      <div className="attacks">{attacks.map(([label, m, u, b, h]) => <button key={label} onClick={() => fire(label, m, u, b, h)}><code>{m}</code> {label}</button>)}</div>
      <h4>Custom request (edit the org id yourself)</h4>
      <div className="row">
        <select value={custom.method} onChange={(e) => setCustom({ ...custom, method: e.target.value })}>{['GET', 'POST', 'PATCH', 'DELETE'].map((m) => <option key={m}>{m}</option>)}</select>
        <input style={{ flex: 1 }} value={custom.url} onChange={(e) => setCustom({ ...custom, url: e.target.value })} />
      </div>
      <div className="row"><input style={{ flex: 1 }} placeholder='extra headers as JSON, e.g. {"X-Org-Id":"..."}' value={custom.headers} onChange={(e) => setCustom({ ...custom, headers: e.target.value })} />
        <input style={{ flex: 1 }} placeholder="JSON body (optional)" value={custom.body} onChange={(e) => setCustom({ ...custom, body: e.target.value })} />
        <button className="primary" onClick={() => { try { fire('custom', custom.method, custom.url, custom.body ? JSON.parse(custom.body) : undefined, JSON.parse(custom.headers || '{}')); } catch (e) { alert('Bad JSON: ' + e.message); } }}>Send</button></div>
      <div className="log">{log.map((l, i) => (
        <div key={i} className={`logrow ${blocked(l.status) ? 'ok' : 'bad'}`}>
          <div><b>{blocked(l.status) ? '🛡 BLOCKED' : '⚠ ALLOWED'}</b> <code>{l.status}</code> <code>{l.method} {l.url}</code> <small>{l.t}</small></div>
          <pre>{l.text.slice(0, 400)}</pre>
        </div>))}</div>
    </div>
  );
}

export default function Security() {
  return <section><h2>Security</h2><Sessions /><Lab /></section>;
}
