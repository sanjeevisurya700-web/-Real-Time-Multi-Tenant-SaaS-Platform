import React, { useEffect, useState } from 'react';
import ResourcePage from '../components/ResourcePage.jsx';
import { api } from '../api.js';
import { useRealtime, useSession } from '../session.jsx';

const money = (n) => (n ?? 0).toLocaleString(undefined, { style: 'currency', currency: 'USD', maximumFractionDigits: 0 });
const date = (d) => (d ? new Date(d).toLocaleDateString() : '');
const pill = (v) => <span className={`pill ${v}`}>{v}</span>;

export function Employees() {
  const { has } = useSession();
  const columns = [
    { key: 'name', label: 'Name' }, { key: 'email', label: 'Email' }, { key: 'department', label: 'Department' },
    { key: 'position', label: 'Position' }, { key: 'status', label: 'Status', render: (r) => pill(r.status) },
    { key: 'hireDate', label: 'Hired', render: (r) => date(r.hireDate) },
    ...(has('employees:salary') ? [{ key: 'salary', label: 'Salary', render: (r) => money(r.salary) }] : []),
  ];
  return (
    <ResourcePage title="Employees" resource="employees" perm="employees" columns={columns}
      filters={[{ param: 'department', label: 'Department' }, { param: 'status', label: 'Status', options: ['active', 'on_leave', 'terminated'] }, { param: 'skill', label: 'Skill' }, { param: 'hiredAfter', label: 'Hired after', type: 'date' }]}
      sorts={['name', 'department', 'position', 'hireDate', ...(has('employees:salary') ? ['salary'] : [])]}
      fields={[
        { name: 'name', label: 'Name', required: true }, { name: 'email', label: 'Email', type: 'email', required: true },
        { name: 'department', label: 'Department', required: true }, { name: 'position', label: 'Position', required: true },
        { name: 'phone', label: 'Phone' }, { name: 'status', label: 'Status', type: 'select', options: ['active', 'on_leave', 'terminated'], default: 'active', required: true },
        { name: 'hireDate', label: 'Hire date', type: 'date' }, { name: 'skills', label: 'Skills (comma separated)', csv: true },
        { name: 'salary', label: 'Salary', type: 'number', perm: 'employees:salary' },
      ]} />
  );
}

export function Projects() {
  return (
    <ResourcePage title="Projects" resource="projects" perm="projects"
      columns={[
        { key: 'name', label: 'Name' }, { key: 'status', label: 'Status', render: (r) => pill(r.status) },
        { key: 'owner', label: 'Owner', render: (r) => r.owner?.name || '—' }, { key: 'budget', label: 'Budget', render: (r) => money(r.budget) },
        { key: 'tags', label: 'Tags', render: (r) => (r.tags || []).join(', ') }, { key: 'endDate', label: 'Due', render: (r) => date(r.endDate) },
      ]}
      filters={[{ param: 'status', label: 'Status', options: ['planning', 'active', 'on_hold', 'completed'] }, { param: 'tag', label: 'Tag' }, { param: 'minBudget', label: 'Min budget', type: 'number' }]}
      sorts={['name', 'status', 'budget', 'startDate', 'endDate']}
      fields={[
        { name: 'name', label: 'Name', required: true }, { name: 'description', label: 'Description' },
        { name: 'status', label: 'Status', type: 'select', options: ['planning', 'active', 'on_hold', 'completed'], default: 'planning', required: true },
        { name: 'budget', label: 'Budget', type: 'number' }, { name: 'startDate', label: 'Start', type: 'date' }, { name: 'endDate', label: 'End', type: 'date' },
        { name: 'tags', label: 'Tags (comma separated)', csv: true },
      ]} />
  );
}

export function Finance() {
  const { session, has } = useSession();
  const [sum, setSum] = useState(null);
  const load = () => api(`/api/orgs/${session.org.id}/finance/summary`).then(setSum).catch(() => {});
  useEffect(() => { load(); }, []); // eslint-disable-line
  useRealtime(['finance:'], load);
  const decide = (a) => async (r, reload) => { await api(`/api/orgs/${session.org.id}/finance/${r._id}/${a}`, { method: 'POST' }).catch((e) => alert(e.message)); reload(); };
  return (
    <ResourcePage title="Finance" resource="finance" perm="finance"
      summary={sum && <div className="stats">
        <div className="card stat"><small>Income (approved)</small><b>{money(sum.income)}</b></div>
        <div className="card stat"><small>Expenses (approved)</small><b>{money(sum.expense)}</b></div>
        <div className="card stat"><small>Net</small><b>{money(sum.net)}</b></div></div>}
      columns={[
        { key: 'date', label: 'Date', render: (r) => date(r.date) }, { key: 'type', label: 'Type', render: (r) => pill(r.type) },
        { key: 'category', label: 'Category' }, { key: 'description', label: 'Description' },
        { key: 'amount', label: 'Amount', render: (r) => money(r.amount) }, { key: 'status', label: 'Status', render: (r) => pill(r.status) },
      ]}
      filters={[{ param: 'type', label: 'Type', options: ['income', 'expense'] }, { param: 'status', label: 'Status', options: ['pending', 'approved', 'rejected'] }, { param: 'category', label: 'Category' }, { param: 'minAmount', label: 'Min amount', type: 'number' }, { param: 'from', label: 'From', type: 'date' }, { param: 'to', label: 'To', type: 'date' }]}
      sorts={['date', 'amount', 'category', 'status']}
      fields={[
        { name: 'type', label: 'Type', type: 'select', options: ['income', 'expense'], default: 'expense', required: true },
        { name: 'category', label: 'Category', required: true }, { name: 'description', label: 'Description' },
        { name: 'amount', label: 'Amount', type: 'number', required: true }, { name: 'date', label: 'Date', type: 'date' },
      ]}
      actions={(r, reload) => has('finance:approve') && r.status === 'pending' && (<><button onClick={() => decide('approve')(r, reload)}>Approve</button><button onClick={() => decide('reject')(r, reload)}>Reject</button></>)} />
  );
}
