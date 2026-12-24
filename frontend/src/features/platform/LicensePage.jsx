import React, { useState } from 'react';
import { AlertTriangle, Check, Download, FileUp, Lock, Trash2 } from 'lucide-react';
import { useToast } from '../../context/ToastContext';
import { notifyLicenseChanged } from '../../context/LicenseContext';
import { PlanBadge } from '../../components/license/PlanBadge';
import { licenseApi } from './platformApi';
import { Badge, Drawer, Facts, Field, Loaded, MIN_REASON, Page, Panel, RESOURCES, RefreshButton, Table, UsageRow, button, count, danger, day, input, limitText, primary, sectionTitle, size, td, useLoad, when } from './ui';

// keyFrom accepts a license key, or an offline license file that has one.
export const keyFrom = (text) => {
  const t = text.trim();
  if (!t.startsWith('{')) return t;
  try { return String(JSON.parse(t).license_key || '').trim(); } catch { return ''; }
};

export const licenseState = (l) => {
  if (l.community) return { tone: 'gray', label: 'Free edition', text: 'This installation runs the free community edition. It has no limits and does not expire.' };
  if (l.status === 'revoked') return { tone: 'red', label: 'Cannot be verified', text: 'This server cannot verify the license, so the installation is read-only. Activate a valid license, or remove this one to continue with the community edition.' };
  if (l.read_only) return { tone: 'red', label: 'Expired', text: 'The license has expired and the installation is read-only. Activate a new license, or remove this one to continue with the community edition.' };
  if (l.in_grace_period) return { tone: 'amber', label: 'Grace period', text: `The license has expired. Everything keeps working until ${day(l.grace_ends_at)}, then the installation becomes read-only.` };
  if (l.days_until_expiry <= 30) return { tone: 'amber', label: 'Expires soon', text: `The license expires in ${l.days_until_expiry} day${l.days_until_expiry === 1 ? '' : 's'}.` };
  return { tone: 'green', label: 'Active', text: '' };
};

const words = (code) => { const s = code.replace(/_/g, ' '); return s.charAt(0).toUpperCase() + s.slice(1); };

const PreviewDrawer = ({ preview, names, onClose, onActivate, busy }) => {
  const l = preview.license;
  const list = (title, codes) => codes.length > 0 && (
    <section><h3 className={sectionTitle}>{title}</h3><ul className="mt-2 list-inside list-disc text-sm text-gray-700 dark:text-gray-300">{codes.map((c) => <li key={c}>{names[c] || words(c)}</li>)}</ul></section>
  );
  return (
    <Drawer wide title={preview.already_active ? 'This license is already in use' : 'Check before you activate'} subtitle={`${l.plan} for ${l.customer_name}`} onClose={onClose}
      footer={<div className="flex justify-end gap-2"><button type="button" className={button} onClick={onClose}>{preview.already_active ? 'Close' : 'Cancel'}</button>
        {!preview.already_active && <button type="button" className={primary} disabled={busy} onClick={onActivate}>Activate license</button>}</div>}>
      {preview.warnings.length > 0 && (
        <ul className="space-y-1 rounded-lg border border-amber-200 bg-amber-50 p-3 text-sm text-amber-900 dark:border-amber-700 dark:bg-amber-900/20 dark:text-amber-200" aria-label="Warnings">
          {preview.warnings.map((w) => <li key={w} className="flex gap-2"><AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />{w}</li>)}
        </ul>
      )}
      <Facts rows={[['Plan', `${preview.current_plan} → ${l.plan}`], ['Valid until', day(l.expires_at)], ['Grace period', `${l.grace_period_days} days`], ['Issued by', l.issuer]]} />
      <section><h3 className={sectionTitle}>Limits</h3>
        <Table label="Limits" columns={['', 'In use', 'Now', 'New license']}>
          {preview.limits.map((r) => (
            <tr key={r.resource}><td className={td}>{RESOURCES[r.resource] || r.resource}</td><td className={td}>{limitText(r.resource, r.used)}</td><td className={td}>{limitText(r.resource, r.from)}</td>
              <td className={td}>{limitText(r.resource, r.to)} {r.exceeded && <Badge tone="red">{r.enforced ? 'Too low: new ones are refused' : 'Too low'}</Badge>}</td></tr>
          ))}
        </Table></section>
      {list('Features you gain', preview.features_gained)}
      {list('Features you lose', preview.features_lost)}
    </Drawer>
  );
};

const RemoveDrawer = ({ license, onClose, onDone }) => {
  const { showSuccess, showError } = useToast();
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const remove = async () => {
    setBusy(true);
    try { await licenseApi.remove(reason.trim()); showSuccess('License removed'); onDone(); } catch (e) { showError(e.message); } finally { setBusy(false); }
  };
  return (
    <Drawer title="Remove license" subtitle={`${license.plan} for ${license.customer_name}`} onClose={onClose}
      footer={<div className="flex justify-end gap-2"><button type="button" className={button} onClick={onClose}>Cancel</button><button type="button" className={danger} disabled={busy || reason.trim().length < MIN_REASON} onClick={remove}>Remove license</button></div>}>
      <p className="text-sm text-gray-700 dark:text-gray-300">The installation continues with the free community edition. Paid features stop at once. No artifacts or settings are deleted, and you can activate the same key again.</p>
      <Field label="Reason" hint={`At least ${MIN_REASON} characters. Kept in the license history.`}><textarea rows={3} className={input} value={reason} onChange={(e) => setReason(e.target.value)} /></Field>
    </Drawer>
  );
};

const load = async () => {
  const [license, entitlements, catalog, usage, history, audit, notices] = await Promise.all([
    licenseApi.current(), licenseApi.entitlements(), licenseApi.features(), licenseApi.usage(), licenseApi.history(), licenseApi.audit(), licenseApi.notifications(),
  ]);
  return { license, entitlements, catalog: catalog.features || [], usage, history: history.licenses, audit: audit.logs, notices: notices.notifications || [] };
};

const LicensePage = ({ open }) => {
  const { showSuccess, showError } = useToast();
  const state = useLoad(load);
  const [key, setKey] = useState('');
  const [keyError, setKeyError] = useState('');
  const [preview, setPreview] = useState(null);
  const [removing, setRemoving] = useState(false);
  const [busy, setBusy] = useState(false);

  const changed = () => { setPreview(null); setRemoving(false); setKey(''); state.reload(); notifyLicenseChanged(); };
  const check = async () => {
    const k = keyFrom(key);
    if (!k) { setKeyError('This file has no license key.'); return; }
    setBusy(true); setKeyError('');
    try { setPreview(await licenseApi.preview(k)); } catch (e) { setKeyError(e.message); } finally { setBusy(false); }
  };
  const activate = async () => {
    setBusy(true);
    try { const l = await licenseApi.activate(keyFrom(key)); showSuccess(`${l.plan} license activated`); changed(); } catch (e) { showError(e.message); } finally { setBusy(false); }
  };
  const readFile = async (e) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    if (file.size > 1 << 20) { setKeyError('This file is too large to be a license.'); return; }
    setKey(await file.text()); setKeyError('');
  };
  const dismiss = async (id) => {
    try { await licenseApi.dismissNotification(id); state.reload(); } catch (e) { showError(e.message); }
  };

  return (
    <Page title="License" subtitle="The license covers the whole installation, for every tenant." actions={<RefreshButton onClick={state.reload} loading={state.loading} />}>
      <Loaded state={state}>
        {({ license: l, entitlements, catalog, usage, history, audit, notices }) => {
          const st = licenseState(l);
          const byCode = Object.fromEntries(catalog.map((f) => [f.feature_code, f]));
          const names = Object.fromEntries(catalog.map((f) => [f.feature_code, f.feature_name]));
          const features = Object.entries(entitlements.features || {}).filter(([, f]) => f.required_tier !== 'ultimate' || f.available)
            .sort(([a, x], [b, y]) => (x.required_plan === y.required_plan ? (names[a] || a).localeCompare(names[b] || b) : x.required_plan === 'Team' ? -1 : 1));
          return (
            <>
              {notices.length > 0 && (
                <ul className="space-y-2" aria-label="License messages">
                  {notices.map((n) => (
                    <li key={n.notification_id} className="flex items-start justify-between gap-3 rounded-lg border border-amber-200 bg-amber-50 px-4 py-2 text-sm text-amber-900 dark:border-amber-700 dark:bg-amber-900/20 dark:text-amber-200">
                      <span><strong>{n.title}.</strong> {n.message}</span><button type="button" className="shrink-0 font-medium underline" onClick={() => dismiss(n.notification_id)}>Dismiss</button></li>
                  ))}
                </ul>
              )}
              <Panel title={`${l.plan} plan`} actions={<span className="flex flex-wrap items-center gap-2"><Badge tone={st.tone}>{st.label}</Badge>
                {!l.community && (
                  <>
                    <button type="button" className={button} onClick={() => licenseApi.downloadOfflineFile().catch((e) => showError(e.message))} title="Lets a server start with its license while the database is unavailable. Contains the license key."><Download className="h-4 w-4" aria-hidden="true" /> Offline file</button>
                    <button type="button" className={button} onClick={() => setRemoving(true)}><Trash2 className="h-4 w-4" aria-hidden="true" /> Remove</button>
                  </>
                )}</span>}>
                {st.text && <p className="mb-4 text-sm text-gray-700 dark:text-gray-300">{st.text}</p>}
                {!l.community && (
                  <Facts rows={[['Customer', l.customer_name], ['Email', l.customer_email], ['Valid until', day(l.expires_at)], ['Grace period', `${l.grace_period_days} days`],
                    ['Activated', l.activated_at ? `${when(l.activated_at)}${l.activated_by ? ` by ${l.activated_by}` : ''}` : ''], ['Issued', `${day(l.issued_at)} by ${l.issuer}`], ['License ID', l.license_id]]} />
                )}
              </Panel>
              <Panel title={l.community ? 'Activate a license' : 'Replace the license'} description="The key is checked first and you see what changes. Nothing changes until you confirm.">
                {!l.can_verify && <p role="note" className="mb-3 text-sm text-amber-800 dark:text-amber-300">This SecureStor build contains no trusted license key, so it cannot accept paid licenses. Contact your SecureStor supplier.</p>}
                <Field label="License key" error={keyError}><textarea rows={3} spellCheck={false} className={`${input} break-all font-mono text-xs`} value={key} onChange={(e) => { setKey(e.target.value); setKeyError(''); }} /></Field>
                <div className="mt-3 flex flex-wrap gap-2">
                  <button type="button" className={primary} disabled={busy || !key.trim()} onClick={check}>{busy && !preview ? 'Checking...' : 'Check key'}</button>
                  <label className={`${button} cursor-pointer focus-within:ring-2 focus-within:ring-blue-500`}><FileUp className="h-4 w-4" aria-hidden="true" /> Load from file<input type="file" className="sr-only" onChange={readFile} /></label>
                </div>
              </Panel>
              <div className="grid gap-6 lg:grid-cols-2">
                <Panel title="Limits" actions={<button type="button" className="text-sm font-medium text-blue-600 hover:underline dark:text-blue-400" onClick={() => open('usage-dashboard')}>Usage over time</button>}>
                  <div className="space-y-4">{usage.items.map((u) => <UsageRow key={u.resource} item={u} storageBytes={usage.current_storage_bytes} />)}</div>
                </Panel>
                <Panel title="Paid features" description="Everything not listed is included in every plan.">
                  <ul className="space-y-3">
                    {features.map(([code, f]) => (
                      <li key={code} className="flex gap-3 text-sm">{f.available ? <Check className="mt-0.5 h-4 w-4 shrink-0 text-green-600" aria-hidden="true" /> : <Lock className="mt-0.5 h-4 w-4 shrink-0 text-gray-400" aria-hidden="true" />}
                        <div><p className={f.available ? 'font-medium text-gray-900 dark:text-white' : 'text-gray-600 dark:text-gray-400'}>{names[code] || words(code)} {!f.available && <PlanBadge plan={f.required_plan} />}<span className="sr-only">{f.available ? ' included' : ' not available'}</span></p>
                          {byCode[code]?.description && <p className="text-xs text-gray-500 dark:text-gray-400">{byCode[code].description}</p>}</div></li>
                    ))}
                  </ul>
                </Panel>
              </div>
              <Panel title="License history" flush>
                <Table label="License history" columns={['Plan', 'Customer', 'Valid', 'Activated', 'Replaced or removed']} empty="No licenses yet.">
                  {history.map((h) => (
                    <tr key={h.license_id}><td className={td}>{h.plan} {!h.deactivated_at && ['active', 'expired'].includes(h.status) && <Badge tone="blue">In use</Badge>}</td><td className={td}>{h.community ? '' : h.customer_name}</td>
                      <td className={td}>{h.community ? 'No expiry' : `${day(h.issued_at)} – ${day(h.expires_at)}`}</td><td className={td}>{when(h.activated_at)}{h.activated_by && ` by ${h.activated_by}`}</td><td className={td}>{when(h.deactivated_at)}</td></tr>
                  ))}
                </Table>
              </Panel>
              <Panel title="Changes" flush>
                <Table label="License changes" columns={['When', 'Who', 'What']} empty="No changes recorded.">
                  {audit.map((e) => <tr key={e.audit_id}><td className={`${td} whitespace-nowrap`}>{when(e.created_at)}</td><td className={td}>{e.username || 'System or deleted account'}</td><td className={`${td} break-words`}>{e.event_message}</td></tr>)}
                </Table>
              </Panel>
              <p className="text-xs text-gray-500 dark:text-gray-400">Usage counted {when(usage.last_calculated_at)}: {count(usage.current_artifacts)} artifacts, {size(usage.current_storage_bytes)}.</p>
              {preview && <PreviewDrawer preview={preview} names={names} busy={busy} onClose={() => setPreview(null)} onActivate={activate} />}
              {removing && <RemoveDrawer license={l} onClose={() => setRemoving(false)} onDone={changed} />}
            </>
          );
        }}
      </Loaded>
    </Page>
  );
};
export default LicensePage;
