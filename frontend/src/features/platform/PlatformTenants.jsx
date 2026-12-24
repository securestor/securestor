import React, { useEffect, useState } from 'react';
import { Download, Plus, Search } from 'lucide-react';
import { useToast } from '../../context/ToastContext';
import { downloadJson } from '../../services/tenantAdminApi';
import PlatformTenantSettingsModal from '../../components/PlatformTenantSettingsModal';
import { platformApi, tenantAdminApi } from './platformApi';
import { Badge, Drawer, Field, Loaded, MIN_REASON, Page, Pager, Panel, RefreshButton, Table, button, count, danger, input, primary, sectionTitle, size, td, useLoad, when } from './ui';

const LIMIT = 25;
export const STATUS = {
  active: { tone: 'green', label: 'Active' }, suspended: { tone: 'amber', label: 'Suspended' }, pending_deletion: { tone: 'red', label: 'To be deleted' },
};
const PLANS = ['free', 'basic', 'premium', 'enterprise'];
const SLUG = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/;

export const tenantErrors = (f, creating) => {
  const e = {};
  if (!f.name.trim()) e.name = 'Enter a name';
  if (!SLUG.test(f.slug) || f.slug.length > 63) e.slug = 'Use lowercase letters, digits and hyphens, up to 63 characters';
  if (creating || f.contact_email) if (!/^\S+@\S+\.\S+$/.test(f.contact_email)) e.contact_email = 'Enter an email address';
  // An existing tenant may have no user limit (0); a new one always gets one.
  const whole = (v, min) => v !== '' && Number.isInteger(Number(v)) && Number(v) >= min;
  if (!whole(f.max_users, creating ? 1 : 0)) e.max_users = creating ? 'At least 1' : 'A whole number, or 0 for unlimited';
  if (!whole(f.max_repositories, 0)) e.max_repositories = 'A whole number, or 0 for unlimited';
  return e;
};

const TenantForm = ({ tenant, onClose, onDone }) => {
  const creating = !tenant;
  const { showSuccess, showError } = useToast();
  const [f, setF] = useState({
    name: tenant?.name || '', slug: tenant?.slug || '', description: tenant?.description || '', contact_email: tenant?.contact_email || '',
    plan: tenant?.plan || 'basic', max_users: tenant?.max_users ?? 100, max_repositories: tenant?.max_repositories ?? 50,
  });
  const [errors, setErrors] = useState({});
  const [busy, setBusy] = useState(false);
  const [admin, setAdmin] = useState(null);
  const set = (k) => (e) => setF({ ...f, [k]: e.target.value });
  const save = async (e) => {
    e.preventDefault();
    const found = tenantErrors(f, creating);
    setErrors(found);
    if (Object.keys(found).length) return;
    const body = { ...f, name: f.name.trim(), max_users: Number(f.max_users), max_repositories: Number(f.max_repositories) };
    setBusy(true);
    try {
      if (creating) {
        const made = await platformApi.createTenant({ ...body, admin_email: body.contact_email });
        showSuccess(`Tenant ${body.name} created`);
        if (made.admin?.temporary_password) setAdmin(made.admin); else onDone();
      } else {
        await platformApi.updateTenant(tenant.id, body);
        showSuccess(`Tenant ${body.name} saved`);
        onDone();
      }
    } catch (err) { showError(err.message); } finally { setBusy(false); }
  };
  if (admin) {
    return (
      <Drawer title="Tenant administrator" onClose={onDone} footer={<div className="flex justify-end"><button type="button" className={primary} onClick={onDone}>Done</button></div>}>
        <p className="text-sm text-gray-700 dark:text-gray-300">Pass this on securely. The password is shown only now and must be changed at the first sign-in.</p>
        <div className="space-y-1 rounded-lg border border-gray-200 p-3 font-mono text-sm text-gray-900 dark:border-gray-700 dark:text-white">
          <p>Username: {admin.username}</p><p>Password: <span className="select-all">{admin.temporary_password}</span></p>
        </div>
      </Drawer>
    );
  }
  return (
    <Drawer title={creating ? 'New tenant' : `Edit ${tenant.name}`} onClose={onClose}
      footer={<div className="flex justify-end gap-2"><button type="button" className={button} onClick={onClose}>Cancel</button><button type="submit" form="tenant-form" className={primary} disabled={busy}>{creating ? 'Create tenant' : 'Save'}</button></div>}>
      <form id="tenant-form" noValidate onSubmit={save} className="space-y-4">
        <Field label="Name" error={errors.name}><input className={input} maxLength={255} value={f.name} onChange={set('name')} /></Field>
        <Field label="Slug" error={errors.slug} hint={creating ? 'Used in the address of the tenant.' : 'Changing it changes the address people use.'}><input className={input} maxLength={63} value={f.slug} onChange={set('slug')} /></Field>
        <Field label="Contact email" error={errors.contact_email} hint={creating ? "Becomes the tenant's first administrator." : ''}><input type="email" className={input} value={f.contact_email} onChange={set('contact_email')} /></Field>
        <Field label="Description"><textarea rows={2} className={input} value={f.description} onChange={set('description')} /></Field>
        <Field label="Plan" hint="A label for your own records. The limits below are what is enforced.">
          <select className={input} value={f.plan} onChange={set('plan')}>{[...new Set([...PLANS, f.plan])].map((p) => <option key={p}>{p}</option>)}</select></Field>
        <div className="grid grid-cols-2 gap-4">
          <Field label="User limit" error={errors.max_users}><input type="number" min={creating ? 1 : 0} className={input} value={f.max_users} onChange={set('max_users')} /></Field>
          <Field label="Repository limit" error={errors.max_repositories} hint="0 means unlimited."><input type="number" min="0" className={input} value={f.max_repositories} onChange={set('max_repositories')} /></Field>
        </div>
      </form>
    </Drawer>
  );
};

const LifecycleDrawer = ({ tenant, onClose, onChanged }) => {
  const { showSuccess, showError } = useToast();
  const state = useLoad(() => tenantAdminApi.getTenantLifecycle(tenant.id), [tenant.id]);
  const [reason, setReason] = useState('');
  const [grace, setGrace] = useState(30);
  const [confirm, setConfirm] = useState('');
  const [busy, setBusy] = useState(false);
  const run = async (action, message) => {
    setBusy(true);
    try {
      await action();
      showSuccess(message);
      setReason(''); setConfirm('');
      state.reload(); onChanged();
    } catch (e) { showError(e.message); } finally { setBusy(false); }
  };
  const reasonOk = reason.trim().length >= MIN_REASON;
  const graceOk = Number.isInteger(Number(grace)) && grace >= 1 && grace <= 365;
  return (
    <Drawer title={tenant.name} subtitle="Suspend, reactivate, delete or export" onClose={onClose}>
      <Loaded state={state}>
        {(l) => (
          <>
            <div className="space-y-2 text-sm text-gray-700 dark:text-gray-300">
              <Badge tone={STATUS[l.status]?.tone}>{STATUS[l.status]?.label || l.status}</Badge>
              {l.suspension_reason && <p>Reason: {l.suspension_reason}</p>}
              {l.status === 'pending_deletion' && <p className="text-red-700 dark:text-red-300">All data is deleted for good after {when(l.purge_after)}. Until then the tenant is read-only.</p>}
            </div>
            {l.status === 'suspended' && <button type="button" className={primary} disabled={busy} onClick={() => run(() => tenantAdminApi.reactivateTenant(tenant.id), 'Tenant reactivated')}>Reactivate</button>}
            {l.status === 'pending_deletion' && <button type="button" className={primary} disabled={busy} onClick={() => run(() => tenantAdminApi.cancelDeletion(tenant.id), 'Deletion cancelled')}>Cancel deletion</button>}
            {l.status !== 'pending_deletion' && (
              <>
                <Field label="Reason" hint={`At least ${MIN_REASON} characters. Kept in the activity log.`}><textarea rows={2} className={input} value={reason} onChange={(e) => setReason(e.target.value)} /></Field>
                {l.status === 'active' && (
                  <section className="space-y-2"><h3 className={sectionTitle}>Suspend</h3>
                    <p className="text-sm text-gray-600 dark:text-gray-400">Nobody in the tenant can sign in or use its artifacts. Nothing is deleted.</p>
                    <button type="button" className={button} disabled={busy || !reasonOk} onClick={() => run(() => tenantAdminApi.suspendTenant(tenant.id, reason.trim()), 'Tenant suspended')}>Suspend tenant</button></section>
                )}
                <section className="space-y-3 border-t border-gray-200 pt-4 dark:border-gray-700"><h3 className={sectionTitle}>Delete</h3>
                  <Field label="Days until deletion" error={graceOk ? '' : 'Between 1 and 365'}><input type="number" min="1" max="365" className={`${input} !w-28`} value={grace} onChange={(e) => setGrace(Number(e.target.value))} /></Field>
                  <Field label={`Type ${tenant.name} to confirm`}><input className={input} value={confirm} onChange={(e) => setConfirm(e.target.value)} /></Field>
                  <button type="button" className={danger} disabled={busy || !reasonOk || !graceOk || confirm !== tenant.name}
                    onClick={() => run(() => tenantAdminApi.requestDeletion(tenant.id, reason.trim(), grace), 'Deletion scheduled')}>Schedule deletion</button></section>
              </>
            )}
            <section className="space-y-2 border-t border-gray-200 pt-4 dark:border-gray-700"><h3 className={sectionTitle}>Export</h3>
              <p className="text-sm text-gray-600 dark:text-gray-400">Settings, people, repositories and artifact details as JSON. The tenant can see that you exported it.</p>
              <button type="button" className={button} disabled={busy} onClick={async () => {
                try { downloadJson(await tenantAdminApi.exportTenant(tenant.id), `tenant-${tenant.slug}-export.json`); } catch (e) { showError(e.message); }
              }}><Download className="h-4 w-4" aria-hidden="true" /> Export data</button></section>
          </>
        )}
      </Loaded>
    </Drawer>
  );
};

const PlatformTenants = () => {
  const { showError } = useToast();
  const [text, setText] = useState('');
  const [q, setQ] = useState({ search: '', status: '', sort: '', offset: 0 });
  const [dialog, setDialog] = useState(null); // {kind: new|edit|lifecycle|settings, tenant}
  useEffect(() => {
    const t = setTimeout(() => setQ((s) => (s.search === text.trim() ? s : { ...s, search: text.trim(), offset: 0 })), 300);
    return () => clearTimeout(t);
  }, [text]);
  const state = useLoad(() => platformApi.tenants({ ...q, limit: LIMIT }), [q]);
  const pick = (k) => (e) => setQ({ ...q, [k]: e.target.value, offset: 0 });
  const close = () => setDialog(null);
  const c = state.data?.counts;
  return (
    <Page title="Tenants" subtitle={c ? `${count(c.total)} in total: ${c.active} active, ${c.suspended} suspended, ${c.pending_deletion} to be deleted.` : 'Every organization on this installation.'}
      actions={<><RefreshButton onClick={state.reload} loading={state.loading} />
        <button type="button" className={button} onClick={() => platformApi.exportTenants().catch((e) => showError(e.message))}><Download className="h-4 w-4" aria-hidden="true" /> Export usage (CSV)</button>
        <button type="button" className={primary} onClick={() => setDialog({ kind: 'new' })}><Plus className="h-4 w-4" aria-hidden="true" /> New tenant</button></>}>
      <Panel flush>
        <div className="flex flex-wrap gap-3 border-b border-gray-200 p-4 dark:border-gray-700">
          <div className="relative min-w-[14rem] flex-1"><Search className="absolute left-2.5 top-2 h-4 w-4 text-gray-400" aria-hidden="true" />
            <input aria-label="Search tenants" placeholder="Search by name, slug or email" className={`${input} pl-8`} value={text} onChange={(e) => setText(e.target.value)} /></div>
          <select aria-label="Status" className={`${input} !w-auto`} value={q.status} onChange={pick('status')}><option value="">Any status</option>{Object.entries(STATUS).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}</select>
          <select aria-label="Sort by" className={`${input} !w-auto`} value={q.sort} onChange={pick('sort')}><option value="">Newest first</option><option value="name">Name</option><option value="storage">Most storage</option><option value="artifacts">Most artifacts</option><option value="users">Most users</option></select>
        </div>
        <Loaded state={state}>
          {(d) => (
            <>
              <Table label="Tenants" columns={['Tenant', 'Status', 'Plan', 'Users', 'Repositories', 'Artifacts', 'Storage', '']} empty="No tenants match.">
                {d.tenants.map((t) => (
                  <tr key={t.id}>
                    <td className={td}><span className="font-medium text-gray-900 dark:text-white">{t.name}</span><span className="block text-xs text-gray-500 dark:text-gray-400">{t.slug}</span></td>
                    <td className={td}><Badge tone={STATUS[t.status]?.tone}>{STATUS[t.status]?.label || t.status}</Badge></td><td className={td}>{t.plan}</td>
                    <td className={td}>{count(t.users)} / {t.max_users > 0 ? count(t.max_users) : 'unlimited'}</td><td className={td}>{count(t.repositories)} / {t.max_repositories > 0 ? count(t.max_repositories) : 'unlimited'}</td>
                    <td className={td}>{count(t.artifacts)}</td><td className={`${td} whitespace-nowrap`}>{size(t.storage_bytes)}</td>
                    <td className={`${td} whitespace-nowrap text-right`}>{[['edit', 'Edit'], ['settings', 'Settings'], ['lifecycle', 'Manage']].map(([kind, label]) => (
                      <button key={kind} type="button" aria-label={`${label} ${t.name}`} className="ml-3 font-medium text-blue-600 hover:underline dark:text-blue-400" onClick={() => setDialog({ kind, tenant: t })}>{label}</button>))}</td>
                  </tr>
                ))}
              </Table>
              <Pager offset={q.offset} limit={LIMIT} total={d.total} onChange={(offset) => setQ({ ...q, offset })} />
            </>
          )}
        </Loaded>
      </Panel>
      {(dialog?.kind === 'new' || dialog?.kind === 'edit') && <TenantForm tenant={dialog.tenant} onClose={close} onDone={() => { close(); state.reload(); }} />}
      {dialog?.kind === 'lifecycle' && <LifecycleDrawer tenant={dialog.tenant} onClose={close} onChanged={state.reload} />}
      {dialog?.kind === 'settings' && <PlatformTenantSettingsModal tenant={dialog.tenant} onClose={close} />}
    </Page>
  );
};
export default PlatformTenants;
