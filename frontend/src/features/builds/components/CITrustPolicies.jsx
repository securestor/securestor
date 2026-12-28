import React, { useCallback, useEffect, useState } from 'react';
import { Plus, Trash2, Pencil, X, ShieldCheck } from 'lucide-react';
import { buildsService, PROVIDERS, CI_ROLES, setupSnippet } from '../buildsService';
import { useTenant } from '../../../context/TenantContext';
import { confirmAction } from '../../../components/common/ConfirmDialog/confirmAction';
import { useToast } from '../../../context/ToastContext';

const input = 'w-full rounded-md border border-gray-300 bg-white px-3 py-1.5 text-sm dark:border-gray-600 dark:bg-gray-700 dark:text-white';

const emptyForm = (provider = 'github') => ({
  name: '',
  provider,
  issuer: PROVIDERS[provider].issuer,
  audience: 'securestor',
  rules: PROVIDERS[provider].rules.map((r) => ({ claim: r.claim, pattern: '' })),
  role: 'developer',
  ttl: 900,
  enabled: true,
});

const formOf = (p) => ({
  name: p.name,
  provider: p.provider,
  issuer: p.issuer,
  audience: p.audience,
  rules: Object.entries(p.claim_rules || {}).map(([claim, pattern]) => ({ claim, pattern })),
  role: p.role,
  ttl: p.token_ttl_seconds,
  enabled: p.enabled,
});

function PolicyForm({ policy, onSaved, onCancel }) {
  const [form, setForm] = useState(policy ? formOf(policy) : emptyForm());
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);
  const set = (key) => (e) => setForm((f) => ({ ...f, [key]: e.target.type === 'checkbox' ? e.target.checked : e.target.value }));

  const setProvider = (e) => {
    const provider = e.target.value;
    setForm((f) => ({ ...emptyForm(provider), name: f.name, audience: f.audience, role: f.role, ttl: f.ttl, enabled: f.enabled }));
  };
  const setRule = (i, key) => (e) => setForm((f) => ({
    ...f, rules: f.rules.map((r, j) => (j === i ? { ...r, [key]: e.target.value } : r)),
  }));

  const submit = async (e) => {
    e.preventDefault();
    setError('');
    const claimRules = {};
    form.rules.filter((r) => r.claim.trim() && r.pattern.trim()).forEach((r) => { claimRules[r.claim.trim()] = r.pattern.trim(); });
    const body = {
      name: form.name.trim(), provider: form.provider, issuer: form.issuer.trim(), audience: form.audience.trim(),
      claim_rules: claimRules, role: form.role, token_ttl_seconds: Number(form.ttl), enabled: form.enabled,
    };
    setSaving(true);
    try {
      const saved = policy ? await buildsService.updatePolicy(policy.id, body) : await buildsService.createPolicy(body);
      onSaved(saved);
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  };

  const hints = PROVIDERS[form.provider].rules;
  return (
    <form onSubmit={submit} aria-label={policy ? 'Edit CI trust policy' : 'New CI trust policy'}
      className="space-y-3 rounded-lg border border-blue-200 bg-blue-50/40 p-4 dark:border-blue-800 dark:bg-gray-800">
      <div className="flex items-center justify-between">
        <h3 className="font-semibold text-gray-900 dark:text-white">{policy ? `Edit ${policy.name}` : 'New CI trust policy'}</h3>
        <button type="button" onClick={onCancel} aria-label="Cancel" className="text-gray-500 hover:text-gray-800"><X className="h-5 w-5" /></button>
      </div>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <label className="text-sm">Name
          <input className={input} value={form.name} onChange={set('name')} disabled={!!policy} required placeholder="firmware-main" />
        </label>
        <label className="text-sm">CI system
          <select className={input} value={form.provider} onChange={setProvider} aria-label="CI system">
            {Object.entries(PROVIDERS).map(([id, p]) => <option key={id} value={id}>{p.label}</option>)}
          </select>
        </label>
        <label className="text-sm">Issuer
          <input className={input} value={form.issuer} onChange={set('issuer')} placeholder="https://gitlab.example.com" required={form.provider !== 'github' && form.provider !== 'gitlab'} />
          {PROVIDERS[form.provider].issuerHint && <span className="mt-0.5 block text-xs text-gray-500">{PROVIDERS[form.provider].issuerHint}</span>}
        </label>
        <label className="text-sm">Audience
          <input className={input} value={form.audience} onChange={set('audience')} required />
        </label>
        <label className="text-sm">Role of the CI account
          <select className={input} value={form.role} onChange={set('role')} aria-label="Role of the CI account">
            {CI_ROLES.map((r) => <option key={r.id} value={r.id}>{r.label}</option>)}
          </select>
        </label>
        <label className="text-sm">Token lifetime (seconds)
          <input className={input} type="number" min={60} max={3600} value={form.ttl} onChange={set('ttl')} />
        </label>
      </div>
      <fieldset>
        <legend className="text-sm font-medium">Claims the CI token must carry</legend>
        <p className="text-xs text-gray-500">
          Every rule must match; <code>*</code> matches any run of characters. Pin the repository or project
          ({hints[0].claim}) to an exact name.
        </p>
        {form.rules.map((r, i) => (
          <div key={i} className="mt-2 flex gap-2">
            <input className={input} aria-label={`Claim ${i + 1}`} value={r.claim} onChange={setRule(i, 'claim')} placeholder="claim" />
            <input className={input} aria-label={`Pattern ${i + 1}`} value={r.pattern} onChange={setRule(i, 'pattern')}
              placeholder={hints.find((h) => h.claim === r.claim)?.placeholder || 'value or pattern'} />
            <button type="button" aria-label={`Remove rule ${i + 1}`} className="text-gray-500 hover:text-red-600"
              onClick={() => setForm((f) => ({ ...f, rules: f.rules.filter((_, j) => j !== i) }))}><X className="h-4 w-4" /></button>
          </div>
        ))}
        <button type="button" className="mt-2 text-sm text-blue-600 hover:underline"
          onClick={() => setForm((f) => ({ ...f, rules: [...f.rules, { claim: '', pattern: '' }] }))}>Add rule</button>
      </fieldset>
      {PROVIDERS[form.provider].note && <p className="text-xs text-amber-700 dark:text-amber-300">{PROVIDERS[form.provider].note}</p>}
      <label className="flex items-center gap-2 text-sm">
        <input type="checkbox" checked={form.enabled} onChange={set('enabled')} /> Enabled
      </label>
      {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
      <div className="flex gap-2">
        <button type="submit" disabled={saving} className="rounded-md bg-blue-600 px-3 py-1.5 text-sm text-white hover:bg-blue-700 disabled:opacity-50">
          {policy ? 'Save policy' : 'Create policy'}
        </button>
        <button type="button" onClick={onCancel} className="rounded-md border px-3 py-1.5 text-sm">Cancel</button>
      </div>
    </form>
  );
}

function Snippet({ policy, tenant }) {
  return (
    <pre className="mt-2 overflow-x-auto rounded bg-gray-900 p-3 text-xs text-gray-100">{setupSnippet(policy, window.location.origin, tenant)}</pre>
  );
}

export function CITrustPolicies() {
  const { tenantSlug } = useTenant();
  const [policies, setPolicies] = useState([]);
  const [error, setError] = useState('');
  const [editing, setEditing] = useState(null); // 'new' or a policy
  const [shown, setShown] = useState(null);
  const { showDeleted } = useToast();

  const load = useCallback(() => buildsService.policies().then(setPolicies).catch((e) => setError(e.message)), []);
  useEffect(() => { load(); }, [load]);

  const remove = async (p) => {
    if (!(await confirmAction({ action: 'delete', title: `Delete the policy "${p.name}"?`, message: `Pipelines using it can no longer sign in, and its account ${p.service_username} is deactivated.` }))) return;
    try {
      await buildsService.deletePolicy(p.id);
      showDeleted(`Policy "${p.name}" deleted`);
      load();
    } catch (e) {
      setError(e.message);
    }
  };

  return (
    <div className="space-y-4 p-6">
      <div className="flex items-start justify-between">
        <div>
          <h1 className="text-2xl font-semibold text-gray-900 dark:text-white">CI trust policies</h1>
          <p className="mt-1 max-w-3xl text-sm text-gray-600 dark:text-gray-300">
            Let pipelines sign in with the identity token their CI system issues to each job, instead of a stored API key.
            A policy names the CI system, the repository and branches it trusts, and the role its account gets.
            Builds reported this way are marked CI verified.
          </p>
        </div>
        {!editing && (
          <button type="button" onClick={() => setEditing('new')}
            className="inline-flex items-center gap-1 rounded-md bg-blue-600 px-3 py-1.5 text-sm text-white hover:bg-blue-700">
            <Plus className="h-4 w-4" /> New policy
          </button>
        )}
      </div>
      {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
      {editing && (
        <PolicyForm
          key={editing === 'new' ? 'new' : editing.id}
          policy={editing === 'new' ? null : editing}
          onCancel={() => setEditing(null)}
          onSaved={(p) => { setEditing(null); setShown(p.id); load(); }}
        />
      )}
      <ul className="space-y-3">
        {policies.map((p) => (
          <li key={p.id} className="rounded-lg border border-gray-200 bg-white p-4 dark:border-gray-700 dark:bg-gray-800">
            <div className="flex items-start justify-between gap-4">
              <div>
                <div className="flex items-center gap-2">
                  <ShieldCheck className="h-4 w-4 text-emerald-600" aria-hidden="true" />
                  <span className="font-medium text-gray-900 dark:text-white">{p.name}</span>
                  <span className="text-xs text-gray-500">{PROVIDERS[p.provider]?.label || p.provider}</span>
                  {!p.enabled && <span className="rounded-full bg-gray-100 px-2 text-xs text-gray-600">disabled</span>}
                </div>
                <p className="mt-1 text-sm text-gray-600 dark:text-gray-300">
                  {Object.entries(p.claim_rules).map(([k, v]) => `${k} = ${v}`).join(' · ')}
                </p>
                <p className="mt-1 text-xs text-gray-500">
                  Signs in as {p.service_username} ({p.role}), tokens last {Math.round(p.token_ttl_seconds / 60)} min ·{' '}
                  {p.last_used_at ? `last used ${new Date(p.last_used_at).toLocaleString()}` : 'never used'}
                </p>
              </div>
              <div className="flex shrink-0 gap-2">
                <button type="button" onClick={() => setShown(shown === p.id ? null : p.id)} className="text-sm text-blue-600 hover:underline">
                  {shown === p.id ? 'Hide setup' : 'Setup'}
                </button>
                <button type="button" aria-label={`Edit ${p.name}`} onClick={() => setEditing(p)} className="text-gray-500 hover:text-gray-800">
                  <Pencil className="h-4 w-4" />
                </button>
                <button type="button" aria-label={`Delete ${p.name}`} onClick={() => remove(p)} className="text-gray-500 hover:text-red-600">
                  <Trash2 className="h-4 w-4" />
                </button>
              </div>
            </div>
            {shown === p.id && <Snippet policy={p} tenant={tenantSlug || '<tenant>'} />}
          </li>
        ))}
        {policies.length === 0 && !editing && (
          <li className="rounded-lg border border-dashed border-gray-300 p-6 text-center text-sm text-gray-500">
            No CI trust policies. Pipelines can still use API keys, but their builds are not CI verified.
          </li>
        )}
      </ul>
    </div>
  );
}

export default CITrustPolicies;
