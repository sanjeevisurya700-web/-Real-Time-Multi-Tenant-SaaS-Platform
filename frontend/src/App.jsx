import React, { useState } from 'react';
import { NavLink, Navigate, Route, Routes } from 'react-router-dom';
import { SessionProvider, useSession } from './session.jsx';
import { api, setAccessToken } from './api.js';
import Notifications from './components/Notifications.jsx';
import Dashboard from './pages/Dashboard.jsx';
import { Employees, Projects, Finance } from './pages/Resources.jsx';
import Documents from './pages/Documents.jsx';
import Team from './pages/Team.jsx';
import Audit from './pages/Audit.jsx';
import Security from './pages/Security.jsx';

function AuthScreen() {
  const { apply } = useSession();
  const [mode, setMode] = useState('login');
  const [f, setF] = useState({ orgSlug: 'acme', email: 'alice@acme.test', password: 'Passw0rd!Demo1', orgName: '', name: '' });
  const [err, setErr] = useState('');
  const set = (k) => (e) => setF({ ...f, [k]: e.target.value });
  const submit = async (e) => {
    e.preventDefault(); setErr('');
    try {
      const body = mode === 'login' ? { orgSlug: f.orgSlug, email: f.email, password: f.password } : { orgName: f.orgName, name: f.name, email: f.email, password: f.password };
      const d = await api(`/api/auth/${mode === 'login' ? 'login' : 'register'}`, { method: 'POST', body });
      setAccessToken(d.accessToken); apply(d);
    } catch (x) { setErr(x.details?.map((d) => `${d.path}: ${d.message}`).join(' · ') || x.message); }
  };
  return (
    <div className="auth">
      <form className="card auth-card" onSubmit={submit}>
        <h1>Tenantly</h1>
        <p className="muted">{mode === 'login' ? 'Sign in to your organization' : 'Create a new organization'}</p>
        {mode === 'login' ? <label>Organization slug<input value={f.orgSlug} onChange={set('orgSlug')} required /></label> : (
          <>
            <label>Organization name<input value={f.orgName} onChange={set('orgName')} required /></label>
            <label>Your name<input value={f.name} onChange={set('name')} required /></label>
          </>
        )}
        <label>Email<input type="email" value={f.email} onChange={set('email')} required /></label>
        <label>Password<input type="password" value={f.password} onChange={set('password')} required /></label>
        {err && <div className="error">{err}</div>}
        <button className="primary">{mode === 'login' ? 'Sign in' : 'Create organization'}</button>
        <a className="link" onClick={() => setMode(mode === 'login' ? 'register' : 'login')}>{mode === 'login' ? 'New here? Register an organization' : 'Have an account? Sign in'}</a>
        {mode === 'login' && <p className="hint">Demo (seeded): <code>acme</code> / <code>alice@acme.test</code> or <code>globex</code> / <code>gina@globex.test</code> — password <code>Passw0rd!Demo1</code></p>}
      </form>
    </div>
  );
}

function Shell() {
  const { session, has, logout } = useSession();
  const nav = [
    ['/', 'Dashboard', true], ['/employees', 'Employees', has('employees:read')], ['/projects', 'Projects', has('projects:read')],
    ['/finance', 'Finance', has('finance:read')], ['/documents', 'Documents', has('documents:read')],
    ['/team', 'Team & roles', has('users:read')], ['/audit', 'Audit log', has('audit:read')], ['/security', 'Security', true],
  ];
  return (
    <div className="shell">
      <aside>
        <div className="brand">Tenantly</div>
        <div className="org">{session.org.name}<small>{session.org.slug}</small></div>
        <nav>{nav.filter((n) => n[2]).map(([to, label]) => <NavLink key={to} to={to} end={to === '/'}>{label}</NavLink>)}</nav>
        <div className="me">
          <div><b>{session.user.name}</b><small>{session.role.name}</small></div>
          <button onClick={logout}>Sign out</button>
        </div>
      </aside>
      <main>
        <header><span /><Notifications /></header>
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/employees" element={<Employees />} />
          <Route path="/projects" element={<Projects />} />
          <Route path="/finance" element={<Finance />} />
          <Route path="/documents" element={<Documents />} />
          <Route path="/team" element={<Team />} />
          <Route path="/audit" element={<Audit />} />
          <Route path="/security" element={<Security />} />
          <Route path="*" element={<Navigate to="/" />} />
        </Routes>
      </main>
    </div>
  );
}

function Gate() {
  const { session } = useSession();
  if (session === undefined) return <div className="boot">Loading…</div>;
  return session ? <Shell /> : <AuthScreen />;
}

export default function App() {
  return <SessionProvider><Gate /></SessionProvider>;
}
