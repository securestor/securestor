import React, { useState } from 'react';
import { platformApi } from './platformApi';
import { Badge, Loaded, Page, Pager, Panel, RefreshButton, Table, button, input, td, useLoad, when } from './ui';

const LIMIT = 50;
const KINDS = { '': 'All activity', administrators: 'Administrators', license: 'License', tenants: 'Tenant lifecycle', access: 'Access to tenants' };
const ACTIONS = {
  'administrator.granted': 'Gave platform access', 'administrator.revoked': 'Removed platform access',
  'cli.grant_super_admin': 'Gave platform access', 'cli.revoke_super_admin': 'Removed platform access', 'cli.reset_password': 'Reset a password',
  'license.activated': 'Activated a license', 'license.removed': 'Removed the license',
  'lifecycle.suspended': 'Suspended a tenant', 'lifecycle.active': 'Reactivated a tenant', 'lifecycle.pending_deletion': 'Scheduled a tenant for deletion', 'lifecycle.purged': 'Deleted a tenant',
  'POST /api/v1/tenants': 'Created a tenant', 'PUT /api/v1/tenants/:tenantId': 'Edited a tenant',
  'GET /api/v1/tenants/:tenantId': 'Opened a tenant', 'GET /api/v1/admin/tenants/:tenantId/settings': "Opened a tenant's settings",
  'GET /api/v1/admin/tenants/:tenantId/export': "Exported a tenant's data",
};
export const actionText = (action) => ACTIONS[action] || action.replace(' /api/v1/', ' /');

export const actorText = (e) => e.actor || (e.action.startsWith('cli.') ? 'Command line on the server' : 'System or deleted account');

const Activity = () => {
  const [kind, setKind] = useState('');
  const [offset, setOffset] = useState(0);
  const state = useLoad(() => platformApi.activity({ kind, limit: LIMIT, offset }), [kind, offset]);
  return (
    <Panel title="Platform activity" description="What platform administrators did, with their reasons." flush
      actions={<span className="flex flex-wrap gap-2">
        <select aria-label="Kind of activity" className={`${input} !w-auto`} value={kind} onChange={(e) => { setKind(e.target.value); setOffset(0); }}>
          {Object.entries(KINDS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>
        <RefreshButton onClick={state.reload} loading={state.loading} /></span>}>
      <Loaded state={state}>
        {(d) => (
          <>
            <Table label="Platform activity" columns={['When', 'Who', 'What', 'Tenant', 'Details']} empty="Nothing recorded.">
              {d.entries.map((e, i) => (
                // eslint-disable-next-line react/no-array-index-key
                <tr key={`${e.time}-${i}`}><td className={`${td} whitespace-nowrap`}>{when(e.time)}</td><td className={td}>{actorText(e)}</td>
                  <td className={td}>{actionText(e.action)}{e.status >= 400 && <span className="ml-2"><Badge tone="amber">Refused ({e.status})</Badge></span>}</td>
                  <td className={td}>{e.tenant || e.tenant_id || ''}</td><td className={`${td} max-w-md break-words`}>{e.detail}</td></tr>
              ))}
            </Table>
            <Pager offset={offset} limit={LIMIT} total={d.total} onChange={setOffset} />
          </>
        )}
      </Loaded>
    </Panel>
  );
};

const NO_FILTER = { tenant_id: '', action: '', from: '', to: '' };
const nextDay = (d) => new Date(new Date(`${d}T00:00:00`).getTime() + 86400000).toISOString();

const TenantLogs = () => {
  const tenants = useLoad(() => platformApi.tenants({ limit: 100, sort: 'name' }));
  const [filter, setFilter] = useState(NO_FILTER);
  const [offset, setOffset] = useState(0);
  const change = (k) => (e) => { setFilter({ ...filter, [k]: e.target.value }); setOffset(0); };
  const state = useLoad(() => platformApi.auditLogs({
    tenant_id: filter.tenant_id, action: filter.action.trim(),
    start_date: filter.from && new Date(`${filter.from}T00:00:00`).toISOString(), end_date: filter.to && nextDay(filter.to), limit: LIMIT, offset,
  }), [filter, offset]);
  return (
    <Panel title="Audit logs of all tenants" flush actions={<RefreshButton onClick={state.reload} loading={state.loading} />}>
      <div className="flex flex-wrap items-end gap-3 border-b border-gray-200 p-4 dark:border-gray-700">
        <select aria-label="Tenant" className={`${input} !w-auto max-w-xs`} value={filter.tenant_id} onChange={change('tenant_id')}>
          <option value="">Every tenant</option>
          {(tenants.data?.tenants || []).map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
        </select>
        <input aria-label="Action" placeholder="Action, for example download" className={`${input} !w-56`} value={filter.action} onChange={change('action')} />
        <label className="flex items-center gap-2 text-sm text-gray-600 dark:text-gray-300">From <input type="date" className={`${input} !w-auto`} value={filter.from} onChange={change('from')} /></label>
        <label className="flex items-center gap-2 text-sm text-gray-600 dark:text-gray-300">To <input type="date" className={`${input} !w-auto`} value={filter.to} onChange={change('to')} /></label>
        <button type="button" className={button} onClick={() => { setFilter(NO_FILTER); setOffset(0); }}>Clear</button>
      </div>
      <Loaded state={state}>
        {(d) => (
          <>
            <Table label="Audit logs" columns={['When', 'Tenant', 'Who', 'Action', 'Resource', 'Result']} empty="No entries match.">
              {d.logs.map((l) => (
                <tr key={l.id}><td className={`${td} whitespace-nowrap`}>{when(l.timestamp)}</td><td className={td}>{d.tenant_names[l.tenant_id] || l.tenant_id}</td><td className={td}>{l.username}</td><td className={td}>{l.action}</td>
                  <td className={`${td} break-all`}>{l.resource_type}{l.resource_id && <span className="block text-xs text-gray-500">{l.resource_id}</span>}</td>
                  <td className={td}><Badge tone={l.success ? 'green' : 'red'}>{l.success ? 'Done' : 'Failed'}</Badge></td></tr>
              ))}
            </Table>
            <Pager offset={offset} limit={LIMIT} total={d.total} onChange={setOffset} />
          </>
        )}
      </Loaded>
    </Panel>
  );
};

const PlatformAudit = () => {
  const [tab, setTab] = useState('activity');
  const tabs = { activity: 'Platform activity', logs: 'All audit logs' };
  return (
    <Page title="Activity & Audit Logs" subtitle="Records across the whole installation.">
      <div role="tablist" className="flex gap-6 border-b border-gray-200 dark:border-gray-700">
        {Object.entries(tabs).map(([id, label]) => (
          <button key={id} role="tab" type="button" aria-selected={tab === id} onClick={() => setTab(id)}
            className={`-mb-px border-b-2 pb-2 text-sm font-medium ${tab === id ? 'border-blue-600 text-blue-600 dark:text-blue-400' : 'border-transparent text-gray-500 hover:text-gray-700 dark:text-gray-400'}`}>{label}</button>
        ))}
      </div>
      {tab === 'activity' ? <Activity /> : <TenantLogs />}
    </Page>
  );
};
export default PlatformAudit;
