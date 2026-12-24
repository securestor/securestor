import React, { useEffect, useState } from 'react';
import { ShieldCheck, UserPlus } from 'lucide-react';
import { useToast } from '../../context/ToastContext';
import { useCurrentUser } from '../../hooks/useCurrentUser';
import { platformApi } from './platformApi';
import { Badge, Drawer, Field, Loaded, MIN_REASON, Page, Panel, RefreshButton, Table, button, count, danger, input, primary, td, useLoad, when } from './ui';

const MFA = { off: 'Each tenant decides', admins: 'Required for administrators', all: 'Required for everyone' };

const GrantDrawer = ({ onClose, onDone }) => {
  const { showSuccess, showError } = useToast();
  const [search, setSearch] = useState('');
  const [found, setFound] = useState(null);
  const [error, setError] = useState('');
  const [person, setPerson] = useState(null);
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (search.trim().length < 2) { setFound(null); setError(''); return undefined; }
    let live = true;
    const timer = setTimeout(async () => {
      try {
        const { users } = await platformApi.users(search.trim());
        if (live) { setFound(users); setError(''); }
      } catch (e) { if (live) { setFound(null); setError(e.message); } }
    }, 250);
    return () => { live = false; clearTimeout(timer); };
  }, [search]);
  const grant = async () => {
    setBusy(true);
    try {
      await platformApi.grantAdministrator(person.id, reason.trim());
      showSuccess(`${person.username} is now a platform administrator`);
      onDone();
    } catch (e) { showError(e.message); } finally { setBusy(false); }
  };
  return (
    <Drawer title="Add platform administrator" subtitle="They can manage every tenant, the license and other administrators." onClose={onClose}
      footer={<div className="flex justify-end gap-2"><button type="button" className={button} onClick={onClose}>Cancel</button>
        <button type="button" className={primary} disabled={busy || !person || reason.trim().length < MIN_REASON} onClick={grant}>Give access</button></div>}>
      {person ? (
        <div className="flex items-center justify-between gap-3 rounded-lg border border-gray-200 p-3 text-sm dark:border-gray-700">
          <div className="min-w-0"><p className="truncate font-medium text-gray-900 dark:text-white">{person.username}</p><p className="truncate text-gray-500 dark:text-gray-400">{person.email} · {person.tenant_name}</p></div>
          <button type="button" className={button} onClick={() => setPerson(null)}>Change</button>
        </div>
      ) : (
        <div>
          <Field label="Person" hint="Search by name or email, in every tenant." error={error}><input className={input} value={search} onChange={(e) => setSearch(e.target.value)} /></Field>
          {found && (
            <ul className="mt-2 divide-y divide-gray-100 rounded-lg border border-gray-200 dark:divide-gray-700 dark:border-gray-700" aria-label="People found">
              {found.length === 0 && <li className="p-3 text-sm text-gray-500">Nobody found.</li>}
              {found.map((u) => (
                <li key={u.id}><button type="button" disabled={u.is_platform_admin} onClick={() => setPerson(u)} className="w-full p-3 text-left text-sm hover:bg-gray-50 disabled:opacity-50 dark:hover:bg-gray-700">
                  <span className="font-medium text-gray-900 dark:text-white">{u.username}</span>{u.is_platform_admin && ' (already an administrator)'}
                  <span className="block truncate text-gray-500 dark:text-gray-400">{u.email} · {u.tenant_name}</span></button></li>
              ))}
            </ul>
          )}
        </div>
      )}
      {person && !person.mfa_enabled && <p className="text-sm text-amber-700 dark:text-amber-300">This person does not use two-step sign-in yet.</p>}
      <Field label="Reason" hint={`At least ${MIN_REASON} characters. Kept in the activity log.`}><textarea rows={3} className={input} value={reason} onChange={(e) => setReason(e.target.value)} /></Field>
    </Drawer>
  );
};

const RevokeDrawer = ({ person, onClose, onDone }) => {
  const { showSuccess, showError } = useToast();
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const revoke = async () => {
    setBusy(true);
    try {
      await platformApi.revokeAdministrator(person.id, reason.trim());
      showSuccess(`${person.username} is no longer a platform administrator`);
      onDone();
    } catch (e) { showError(e.message); } finally { setBusy(false); }
  };
  return (
    <Drawer title="Remove platform access" subtitle={person.username} onClose={onClose}
      footer={<div className="flex justify-end gap-2"><button type="button" className={button} onClick={onClose}>Cancel</button>
        <button type="button" className={danger} disabled={busy || reason.trim().length < MIN_REASON} onClick={revoke}>Remove access</button></div>}>
      <p className="text-sm text-gray-700 dark:text-gray-300">This takes effect at once. The person keeps their account and roles in {person.tenant_name}.</p>
      <Field label="Reason" hint={`At least ${MIN_REASON} characters. Kept in the activity log.`}><textarea rows={3} className={input} value={reason} onChange={(e) => setReason(e.target.value)} /></Field>
    </Drawer>
  );
};

const PlatformSecurity = () => {
  const state = useLoad(platformApi.security);
  const { user } = useCurrentUser();
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState(null);
  const [integrity, setIntegrity] = useState({ data: null, error: '', loading: false });
  const verify = async () => {
    setIntegrity({ data: null, error: '', loading: true });
    try { setIntegrity({ data: await platformApi.auditIntegrity(), error: '', loading: false }); } catch (e) { setIntegrity({ data: null, error: e.message, loading: false }); }
  };
  const done = () => { setAdding(false); setRemoving(null); state.reload(); };
  return (
    <Page title="Administrators & Security" subtitle="Who runs the installation, and the protections that cover every tenant."
      actions={<><RefreshButton onClick={state.reload} loading={state.loading} /><button type="button" className={primary} onClick={() => setAdding(true)}><UserPlus className="h-4 w-4" aria-hidden="true" /> Add administrator</button></>}>
      <Loaded state={state}>
        {(s) => (
          <>
            <Panel title="Platform administrators" flush>
              <Table label="Platform administrators" columns={['Person', 'Tenant', 'Two-step sign-in', 'Last sign-in', '']} empty="There are no platform administrators.">
                {s.administrators.map((p) => (
                  <tr key={p.id}>
                    <td className={td}><span className="font-medium text-gray-900 dark:text-white">{p.username}</span>{!p.is_active && <span className="ml-2"><Badge>Deactivated</Badge></span>}<span className="block text-gray-500 dark:text-gray-400">{p.email}</span></td>
                    <td className={td}>{p.tenant_name}</td>
                    <td className={td}><Badge tone={p.mfa_enabled ? 'green' : 'amber'}>{p.mfa_enabled ? 'On' : 'Off'}</Badge></td>
                    <td className={td}>{when(p.last_login_at) || 'Never'}</td>
                    <td className={`${td} text-right`}>{user?.id === p.id ? <span className="text-gray-500">You</span>
                      : <button type="button" className={button} onClick={() => setRemoving(p)} aria-label={`Remove ${p.username}`}>Remove</button>}</td>
                  </tr>
                ))}
              </Table>
            </Panel>
            <div className="grid gap-6 lg:grid-cols-2">
              <Panel title="Two-step sign-in">
                <p className="text-sm font-medium text-gray-900 dark:text-white">{MFA[s.mfa_minimum] || MFA.off}</p>
                <p className="mt-1 text-sm text-gray-600 dark:text-gray-400">The minimum for every tenant. It is set with MFA_MINIMUM_POLICY (off, admins or all) when the server starts.</p>
              </Panel>
              {s.tenant_isolation && (
                <Panel title="Tenant isolation" actions={<Badge tone={s.tenant_isolation.unprotected.length ? 'red' : 'green'}>{s.tenant_isolation.unprotected.length ? 'Incomplete' : 'Complete'}</Badge>}>
                  <p className="text-sm text-gray-700 dark:text-gray-300">The database itself separates tenants in {count(s.tenant_isolation.protected)} tables. Strict mode is {s.tenant_isolation.strict ? 'on' : 'off'}.</p>
                  {s.tenant_isolation.unprotected.length > 0 && <p className="mt-2 break-words text-sm text-red-700 dark:text-red-300">Not protected: {s.tenant_isolation.unprotected.join(', ')}</p>}
                </Panel>
              )}
            </div>
            <Panel title="Audit log integrity" description="Recomputes every tenant's audit log to find changed or removed entries."
              actions={<button type="button" className={button} onClick={verify} disabled={integrity.loading}><ShieldCheck className="h-4 w-4" aria-hidden="true" /> {integrity.loading ? 'Checking...' : 'Check now'}</button>}>
              {integrity.error && <p role="alert" className="text-sm text-red-700 dark:text-red-300">{integrity.error}</p>}
              {!integrity.data && !integrity.error && <p className="text-sm text-gray-600 dark:text-gray-400">{integrity.loading ? 'This can take a while with large logs.' : 'Not checked since you opened this page.'}</p>}
              {integrity.data && (
                <div className="space-y-2 text-sm text-gray-700 dark:text-gray-300" role="status">
                  <p className="font-medium">{integrity.data.intact ? `All ${count(integrity.data.tenants.length)} audit logs are intact.` : 'Some audit logs were changed.'}</p>
                  {integrity.data.tenants.filter((t) => !t.intact).map((t) => <p key={t.tenant_id} className="text-red-700 dark:text-red-300">{t.tenant}: {(t.problems || []).join('; ')}</p>)}
                </div>
              )}
            </Panel>
          </>
        )}
      </Loaded>
      {adding && <GrantDrawer onClose={() => setAdding(false)} onDone={done} />}
      {removing && <RevokeDrawer person={removing} onClose={() => setRemoving(null)} onDone={done} />}
    </Page>
  );
};
export default PlatformSecurity;
