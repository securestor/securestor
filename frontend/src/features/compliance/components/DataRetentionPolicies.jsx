import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle, Archive, Clock, Eye, History, Lock, Pencil, Play, Plus, RefreshCw, ShieldCheck, Trash2,
} from 'lucide-react';
import { useToast } from '../../../context/ToastContext';
import complianceAPI from '../../../services/api/complianceAPI';
import repositoryAPI from '../../../services/api/repositoryAPI';
import { Drawer, button, danger, input, primary, sectionTitle, when } from '../../lifecycles/components/ui';
import { IfAllowed } from '../../access/IfAllowed';
import { ACCESS } from '../../access/screenAccess';

// Retention rules decide which artifact versions may be deleted: older than
// an age, beyond the newest N versions, or both. A rule starts in report
// mode (it lists what it would delete); switched to delete mode it deletes on
// its daily run. Versions under a legal hold are never deleted; released and
// promoted versions are kept unless the rule says otherwise.

export const PROTECTION_LABELS = {
  legal_hold: 'Under legal hold',
  release: 'In a product release',
  promoted_build: 'In a promoted build',
};

const OUTCOME_LABELS = {
  deleted: 'Deleted',
  would_delete: 'Would delete',
  protected: 'Kept (protected)',
  failed: 'Failed',
  deferred: 'Left for the next run',
};

const ARTIFACT_TYPES = ['docker', 'maven', 'npm', 'pypi', 'helm', 'nuget', 'generic'];

export function humanBytes(n) {
  if (!n) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
  return i === 0 ? `${v} B` : `${v.toFixed(1)} ${units[i]}`;
}

// describeRule says in words what a rule does.
export function describeRule(rule) {
  const parts = [];
  if (rule.max_age_days) parts.push(`older than ${rule.max_age_days} day${rule.max_age_days === 1 ? '' : 's'}`);
  if (rule.keep_latest) parts.push(`beyond the newest ${rule.keep_latest} of each artifact`);
  if (!parts.length) return '';
  let where = rule.repository_name ? ` in ${rule.repository_name}` : ' in every repository';
  if (rule.artifact_types?.length) where += ` (${rule.artifact_types.join(', ')})`;
  if (rule.name_pattern) where += ` named ${rule.name_pattern}`;
  return `Versions ${parts.join(' and ')}${where}.`;
}

function ModeBadge({ rule }) {
  if (!rule.enabled) {
    return <span className="inline-flex rounded-full bg-gray-100 px-2 py-0.5 text-xs font-medium text-gray-600 dark:bg-gray-700 dark:text-gray-300">Paused</span>;
  }
  return rule.mode === 'delete' ? (
    <span className="inline-flex items-center gap-1 rounded-full bg-red-100 px-2 py-0.5 text-xs font-medium text-red-800 dark:bg-red-900/40 dark:text-red-200">
      <Trash2 className="h-3 w-3" aria-hidden="true" /> Deletes
    </span>
  ) : (
    <span className="inline-flex items-center gap-1 rounded-full bg-blue-100 px-2 py-0.5 text-xs font-medium text-blue-800 dark:bg-blue-900/40 dark:text-blue-200">
      <Eye className="h-3 w-3" aria-hidden="true" /> Report only
    </span>
  );
}

function RunStatus({ run }) {
  const tone = { completed: 'text-emerald-700 dark:text-emerald-300', failed: 'text-red-700 dark:text-red-300', running: 'text-blue-700 dark:text-blue-300' };
  return <span className={`text-xs font-medium ${tone[run.status] || ''}`}>{run.status}</span>;
}

// runSummary says in a line what a run did.
export function runSummary(run) {
  if (run.status === 'failed') return run.error || 'The run failed.';
  const done = run.mode === 'delete'
    ? `${run.deleted} deleted (${humanBytes(run.bytes_freed)})`
    : `${run.matched - run.protected} would be deleted`;
  const extra = [];
  if (run.protected) extra.push(`${run.protected} protected`);
  if (run.deferred) extra.push(`${run.deferred} left for the next run`);
  if (run.failed) extra.push(`${run.failed} failed`);
  return extra.length ? `${done}; ${extra.join(', ')}` : done;
}

const DataRetentionPolicies = () => {
  const { showSuccess, showError } = useToast();
  const [rules, setRules] = useState([]);
  const [runs, setRuns] = useState([]);
  const [state, setState] = useState({ loading: true, error: '' });
  const [editing, setEditing] = useState(null); // null, {} for new, or a rule
  const [runId, setRunId] = useState(null);
  const [confirming, setConfirming] = useState(null);

  const load = useCallback(async () => {
    setState((s) => ({ ...s, loading: true }));
    try {
      const [r, h] = await Promise.all([
        complianceAPI.getRetentionRules(),
        complianceAPI.getRetentionRuns({ limit: 20 }).catch(() => ({ runs: [] })),
      ]);
      setRules(r.rules || []);
      setRuns(h.runs || []);
      setState({ loading: false, error: '' });
    } catch (err) {
      setRules([]);
      setState({ loading: false, error: err.message });
    }
  }, []);
  useEffect(() => { load(); }, [load]);

  const runNow = async (rule, confirm = false) => {
    try {
      const { run } = await complianceAPI.runRetentionRule(rule.id, confirm);
      setConfirming(null);
      showSuccess(`${rule.name}: ${runSummary(run)}`);
      load();
      setRunId(run.id);
    } catch (err) {
      if (err.code === 'confirm_required') { setConfirming(rule); return; }
      showError(err.status === 403 ? 'Only security administrators can run retention rules.' : err.message);
    }
  };

  const deleting = rules.filter((r) => r.enabled && r.mode === 'delete').length;

  return (
    <div className="mx-auto max-w-6xl space-y-5 p-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2 text-2xl font-semibold text-gray-900 dark:text-white">
            <Archive className="h-6 w-6 text-blue-600" aria-hidden="true" /> Data retention
          </h1>
          <p className="mt-1 max-w-2xl text-sm text-gray-600 dark:text-gray-400">
            Rules that decide how long artifact versions are kept. A new rule only reports what it would delete; switch it
            to delete once the preview looks right. Rules run daily. Versions under a legal hold are never deleted.
          </p>
        </div>
        <div className="flex gap-2">
          <button type="button" className={button} onClick={load} aria-label="Refresh">
            <RefreshCw className={`h-4 w-4 ${state.loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          </button>
          <IfAllowed need={ACCESS.MANAGE_SECURITY}>
            <button type="button" className={primary} onClick={() => setEditing({})}>
              <Plus className="h-4 w-4" aria-hidden="true" /> New rule
            </button>
          </IfAllowed>
        </div>
      </header>

      <dl className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {[
          ['Rules', rules.length],
          ['Deleting', deleting],
          ['Report only', rules.filter((r) => r.enabled && r.mode === 'report').length],
          ['Freed by the last runs', humanBytes(runs.reduce((n, r) => n + (r.bytes_freed || 0), 0))],
        ].map(([label, value]) => (
          <div key={label} className="rounded-lg border border-gray-200 bg-white px-4 py-3 dark:border-gray-700 dark:bg-gray-800">
            <dt className="text-xs text-gray-500 dark:text-gray-400">{label}</dt>
            <dd className="mt-1 text-xl font-semibold text-gray-900 dark:text-white">{value}</dd>
          </div>
        ))}
      </dl>

      {state.error && <p role="alert" className="rounded-md bg-red-50 px-3 py-2 text-sm text-red-800 dark:bg-red-900/30 dark:text-red-200">{state.error}</p>}

      {!state.loading && !state.error && rules.length === 0 && (
        <div className="rounded-lg border border-dashed border-gray-300 px-6 py-10 text-center dark:border-gray-600">
          <Clock className="mx-auto h-8 w-8 text-gray-400" aria-hidden="true" />
          <h2 className="mt-2 font-medium text-gray-900 dark:text-white">No retention rules</h2>
          <p className="mt-1 text-sm text-gray-500">Everything is kept until someone deletes it. Add a rule to clean up old versions.</p>
          <IfAllowed need={ACCESS.MANAGE_SECURITY}>
            <button type="button" className={`${primary} mt-4`} onClick={() => setEditing({})}><Plus className="h-4 w-4" aria-hidden="true" /> New rule</button>
          </IfAllowed>
        </div>
      )}

      {rules.length > 0 && (
        <ul className="divide-y divide-gray-200 rounded-lg border border-gray-200 bg-white dark:divide-gray-700 dark:border-gray-700 dark:bg-gray-800" aria-label="Retention rules">
          {rules.map((rule) => (
            <li key={rule.id} className="flex flex-wrap items-center gap-4 px-4 py-3">
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <span className="font-medium text-gray-900 dark:text-white">{rule.name}</span>
                  <ModeBadge rule={rule} />
                </div>
                <p className="mt-0.5 text-sm text-gray-600 dark:text-gray-400">{describeRule(rule)}</p>
                <p className="mt-0.5 text-xs text-gray-500">
                  {rule.last_run_at ? `Last run ${when(rule.last_run_at)}${rule.last_run ? `: ${runSummary({ ...rule.last_run, mode: rule.mode, status: 'completed' })}` : ''}` : 'Not run yet'}
                </p>
              </div>
              <div className="flex gap-2">
                <IfAllowed need={ACCESS.MANAGE_SECURITY}>
                  <button type="button" className={button} onClick={() => runNow(rule)} disabled={!rule.enabled} aria-label={`Run ${rule.name} now`}>
                    <Play className="h-4 w-4" aria-hidden="true" /> Run now
                  </button>
                </IfAllowed>
                <IfAllowed need={ACCESS.MANAGE_SECURITY}>
                  <button type="button" className={button} onClick={() => setEditing(rule)} aria-label={`Edit ${rule.name}`}>
                    <Pencil className="h-4 w-4" aria-hidden="true" /> Edit
                  </button>
                </IfAllowed>
              </div>
            </li>
          ))}
        </ul>
      )}

      <section aria-labelledby="runs-title" className="space-y-2">
        <h2 id="runs-title" className={`${sectionTitle} flex items-center gap-1.5`}><History className="h-3.5 w-3.5" aria-hidden="true" /> Recent runs</h2>
        {runs.length === 0 ? (
          <p className="text-sm text-gray-500">No runs yet.</p>
        ) : (
          <div className="overflow-x-auto rounded-lg border border-gray-200 dark:border-gray-700">
            <table className="min-w-full divide-y divide-gray-200 text-sm dark:divide-gray-700">
              <thead className="bg-gray-50 text-left text-xs text-gray-500 dark:bg-gray-800 dark:text-gray-400">
                <tr><th className="px-3 py-2">Started</th><th className="px-3 py-2">Rule</th><th className="px-3 py-2">Trigger</th><th className="px-3 py-2">Status</th><th className="px-3 py-2">Outcome</th><th className="px-3 py-2"><span className="sr-only">Details</span></th></tr>
              </thead>
              <tbody className="divide-y divide-gray-100 bg-white dark:divide-gray-700 dark:bg-gray-900">
                {runs.map((run) => (
                  <tr key={run.id}>
                    <td className="whitespace-nowrap px-3 py-2 text-gray-600 dark:text-gray-300">{when(run.started_at)}</td>
                    <td className="px-3 py-2 text-gray-900 dark:text-white">{run.rule_name}</td>
                    <td className="px-3 py-2 text-gray-600 dark:text-gray-300">{run.trigger === 'manual' ? `By ${run.triggered_by || 'a user'}` : 'Daily schedule'}</td>
                    <td className="px-3 py-2"><RunStatus run={run} /></td>
                    <td className="px-3 py-2 text-gray-600 dark:text-gray-300">{runSummary(run)}</td>
                    <td className="px-3 py-2 text-right"><button type="button" className="text-sm text-blue-600 hover:underline" onClick={() => setRunId(run.id)}>Details</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {editing && (
        <RuleDrawer rule={editing.id ? editing : null} onClose={() => setEditing(null)}
          onSaved={(msg) => { setEditing(null); showSuccess(msg); load(); }} />
      )}
      {runId && <RunDrawer runId={runId} onClose={() => setRunId(null)} />}
      {confirming && (
        <Drawer title={`Run ${confirming.name} now?`} subtitle="This rule deletes artifacts." onClose={() => setConfirming(null)}
          footer={(
            <div className="flex justify-end gap-2">
              <button type="button" className={button} onClick={() => setConfirming(null)}>Cancel</button>
              <button type="button" className={danger} onClick={() => runNow(confirming, true)}><Trash2 className="h-4 w-4" aria-hidden="true" /> Delete now</button>
            </div>
          )}>
          <p className="text-sm text-gray-700 dark:text-gray-300">
            {describeRule(confirming)} Deleted versions and their content cannot be recovered. Versions under a legal hold
            are kept. At most {confirming.max_deletions_per_run} versions are deleted in one run.
          </p>
        </Drawer>
      )}
    </div>
  );
};

const emptyForm = {
  name: '', description: '', mode: 'report', enabled: true, repository_id: '', artifact_types: [], name_pattern: '',
  max_age_days: '90', keep_latest: '', protect_released: true, protect_promoted: true, max_deletions_per_run: '500',
};

export function ruleBody(form) {
  const num = (v) => (v === '' || v === null || v === undefined ? undefined : Number(v));
  return {
    name: form.name.trim(), description: form.description.trim(), mode: form.mode, enabled: form.enabled,
    repository_id: form.repository_id || undefined, artifact_types: form.artifact_types, name_pattern: form.name_pattern.trim(),
    max_age_days: num(form.max_age_days), keep_latest: num(form.keep_latest),
    protect_released: form.protect_released, protect_promoted: form.protect_promoted,
    max_deletions_per_run: num(form.max_deletions_per_run),
  };
}

export function RuleDrawer({ rule, onClose, onSaved }) {
  const [form, setForm] = useState(() => (rule ? {
    ...emptyForm, ...rule,
    repository_id: rule.repository_id || '',
    max_age_days: rule.max_age_days ? String(rule.max_age_days) : '',
    keep_latest: rule.keep_latest ? String(rule.keep_latest) : '',
    max_deletions_per_run: String(rule.max_deletions_per_run || 500),
    artifact_types: rule.artifact_types || [],
    description: rule.description || '',
    name_pattern: rule.name_pattern || '',
  } : emptyForm));
  const [repositories, setRepositories] = useState([]);
  const [preview, setPreview] = useState(null);
  const [previewError, setPreviewError] = useState('');
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);
  const [removing, setRemoving] = useState(false);
  const set = (k) => (e) => setForm((f) => ({ ...f, [k]: e.target.type === 'checkbox' ? e.target.checked : e.target.value }));

  useEffect(() => {
    repositoryAPI.listRepositories()
      .then((d) => setRepositories(Array.isArray(d) ? d : d?.repositories || []))
      .catch(() => setRepositories([]));
  }, []);

  const missing = [];
  if (!form.name.trim()) missing.push('a name');
  if (!form.max_age_days && !form.keep_latest) missing.push('an age limit or a number of versions to keep');

  // The preview follows the form, a moment after typing stops.
  const body = ruleBody(form);
  const key = JSON.stringify({ ...body, name: '', description: '', enabled: true });
  useEffect(() => {
    if (!form.max_age_days && !form.keep_latest) { setPreview(null); return undefined; }
    const t = setTimeout(() => {
      complianceAPI.previewRetentionRule({ ...JSON.parse(key), name: 'preview' })
        .then((d) => { setPreview(d.preview); setPreviewError(''); })
        .catch((err) => { setPreview(null); setPreviewError(err.message); });
    }, 400);
    return () => clearTimeout(t);
  }, [key, form.max_age_days, form.keep_latest]);

  const save = async (e) => {
    e.preventDefault();
    if (missing.length) return;
    setSaving(true);
    setError('');
    try {
      if (rule) await complianceAPI.updateRetentionRule(rule.id, body);
      else await complianceAPI.createRetentionRule(body);
      onSaved(rule ? `Rule ${body.name} saved.` : `Rule ${body.name} created.`);
    } catch (err) {
      setError(err.status === 403 ? 'Only security administrators can change retention rules.' : err.message);
      setSaving(false);
    }
  };

  const remove = async () => {
    setSaving(true);
    try {
      await complianceAPI.deleteRetentionRule(rule.id);
      onSaved(`Rule ${rule.name} deleted. Its past runs are kept.`);
    } catch (err) {
      setError(err.message);
      setSaving(false);
    }
  };

  const toggleType = (t) => setForm((f) => ({
    ...f, artifact_types: f.artifact_types.includes(t) ? f.artifact_types.filter((x) => x !== t) : [...f.artifact_types, t],
  }));

  return (
    <Drawer wide title={rule ? `Edit ${rule.name}` : 'New retention rule'} subtitle="The preview shows what the rule matches now." onClose={onClose}
      footer={(
        <div className="flex items-center justify-between gap-2">
          <div>
            {rule && !removing && <button type="button" className={button} onClick={() => setRemoving(true)}><Trash2 className="h-4 w-4" aria-hidden="true" /> Delete rule</button>}
            {rule && removing && <button type="button" className={danger} onClick={remove} disabled={saving}>Confirm delete</button>}
          </div>
          <div className="flex items-center gap-2">
            {missing.length > 0 && <span className="text-xs text-gray-500">Needs {missing.join(' and ')}</span>}
            <button type="button" className={button} onClick={onClose}>Cancel</button>
            <button type="submit" form="retention-rule" className={form.mode === 'delete' ? danger : primary} disabled={saving || missing.length > 0}>
              {saving ? 'Saving…' : rule ? 'Save' : 'Create rule'}
            </button>
          </div>
        </div>
      )}>
      <form id="retention-rule" onSubmit={save} className="grid gap-6 md:grid-cols-2">
        <div className="space-y-4">
          <label className="block text-sm">
            <span className="font-medium text-gray-700 dark:text-gray-300">Name</span>
            <input className={`${input} mt-1`} value={form.name} onChange={set('name')} placeholder="Nightly builds: keep 30 days" />
          </label>
          <label className="block text-sm">
            <span className="font-medium text-gray-700 dark:text-gray-300">Description</span>
            <input className={`${input} mt-1`} value={form.description} onChange={set('description')} placeholder="Optional" />
          </label>

          <fieldset className="space-y-2">
            <legend className={sectionTitle}>Applies to</legend>
            <label className="block text-sm">
              <span className="text-gray-700 dark:text-gray-300">Repository</span>
              <select className={`${input} mt-1`} value={form.repository_id} onChange={set('repository_id')}>
                <option value="">Every repository</option>
                {repositories.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
              </select>
            </label>
            <div className="text-sm">
              <span className="text-gray-700 dark:text-gray-300">Artifact types</span>
              <div className="mt-1 flex flex-wrap gap-1.5">
                {ARTIFACT_TYPES.map((t) => (
                  <button key={t} type="button" aria-pressed={form.artifact_types.includes(t)} onClick={() => toggleType(t)}
                    className={`rounded-full border px-2 py-0.5 text-xs ${form.artifact_types.includes(t) ? 'border-blue-600 bg-blue-600 text-white' : 'border-gray-300 text-gray-600 dark:border-gray-600 dark:text-gray-300'}`}>
                    {t}
                  </button>
                ))}
              </div>
              <p className="mt-1 text-xs text-gray-500">None chosen means every type.</p>
            </div>
            <label className="block text-sm">
              <span className="text-gray-700 dark:text-gray-300">Name pattern</span>
              <input className={`${input} mt-1`} value={form.name_pattern} onChange={set('name_pattern')} placeholder="e.g. app-* (empty for every name)" />
            </label>
          </fieldset>

          <fieldset className="space-y-2">
            <legend className={sectionTitle}>Delete versions</legend>
            <div className="grid grid-cols-2 gap-3">
              <label className="block text-sm">
                <span className="text-gray-700 dark:text-gray-300">Older than (days)</span>
                <input type="number" min="1" className={`${input} mt-1`} value={form.max_age_days} onChange={set('max_age_days')} />
              </label>
              <label className="block text-sm">
                <span className="text-gray-700 dark:text-gray-300">Keep newest</span>
                <input type="number" min="1" className={`${input} mt-1`} value={form.keep_latest} onChange={set('keep_latest')} placeholder="versions" />
              </label>
            </div>
            <p className="text-xs text-gray-500">With both, a version is deleted only when it is old enough and not among the newest.</p>
          </fieldset>

          <fieldset className="space-y-1.5 text-sm">
            <legend className={sectionTitle}>Always keep</legend>
            <p className="flex items-center gap-2 text-gray-700 dark:text-gray-300"><Lock className="h-4 w-4 text-amber-600" aria-hidden="true" /> Versions under a legal hold</p>
            <label className="flex items-center gap-2 text-gray-700 dark:text-gray-300">
              <input type="checkbox" checked={form.protect_released} onChange={set('protect_released')} /> Versions in a product release
            </label>
            <label className="flex items-center gap-2 text-gray-700 dark:text-gray-300">
              <input type="checkbox" checked={form.protect_promoted} onChange={set('protect_promoted')} /> Versions in a promoted build
            </label>
          </fieldset>

          <fieldset className="space-y-2">
            <legend className={sectionTitle}>When it runs</legend>
            <div className="grid grid-cols-2 gap-2" role="radiogroup" aria-label="Mode">
              {[
                ['report', 'Report only', 'Lists what it would delete. Nothing is removed.'],
                ['delete', 'Delete', 'Deletes matching versions on its daily run.'],
              ].map(([id, label, help]) => (
                <label key={id} className={`cursor-pointer rounded-md border p-2 text-sm ${form.mode === id ? (id === 'delete' ? 'border-red-500 bg-red-50 dark:bg-red-900/20' : 'border-blue-500 bg-blue-50 dark:bg-blue-900/20') : 'border-gray-300 dark:border-gray-600'}`}>
                  <input type="radio" name="mode" value={id} checked={form.mode === id} onChange={set('mode')} className="sr-only" />
                  <span className="font-medium text-gray-900 dark:text-white">{label}</span>
                  <span className="block text-xs text-gray-500">{help}</span>
                </label>
              ))}
            </div>
            <div className="grid grid-cols-2 gap-3">
              <label className="block text-sm">
                <span className="text-gray-700 dark:text-gray-300">At most per run</span>
                <input type="number" min="1" max="10000" className={`${input} mt-1`} value={form.max_deletions_per_run} onChange={set('max_deletions_per_run')} />
              </label>
              <label className="mt-6 flex items-center gap-2 text-sm text-gray-700 dark:text-gray-300">
                <input type="checkbox" checked={form.enabled} onChange={set('enabled')} /> Enabled
              </label>
            </div>
          </fieldset>
          {error && <p role="alert" className="text-sm text-red-700 dark:text-red-300">{error}</p>}
        </div>

        <PreviewPanel preview={preview} error={previewError} mode={form.mode} />
      </form>
    </Drawer>
  );
}

function PreviewPanel({ preview, error, mode }) {
  if (error) return <div className="rounded-lg border border-red-200 p-4 text-sm text-red-700">{error}</div>;
  if (!preview) {
    return <div className="rounded-lg border border-dashed border-gray-300 p-4 text-sm text-gray-500 dark:border-gray-600">Set an age limit or a number of versions to keep to see what the rule matches.</div>;
  }
  const protectedTotal = Object.values(preview.protected || {}).reduce((a, b) => a + b, 0);
  return (
    <section aria-label="Preview" className="space-y-3 rounded-lg border border-gray-200 p-4 dark:border-gray-700">
      <h3 className={sectionTitle}>Matches now</h3>
      <p className="text-2xl font-semibold text-gray-900 dark:text-white">
        {preview.would_delete} <span className="text-sm font-normal text-gray-500">version{preview.would_delete === 1 ? '' : 's'}, {humanBytes(preview.bytes_to_free)}</span>
      </p>
      <p className="text-xs text-gray-500">
        {mode === 'delete'
          ? `The next run deletes ${preview.next_run_would_delete}${preview.next_run_would_delete < preview.would_delete ? '; later runs take the rest' : ''}.`
          : 'Report only: these are listed, not deleted.'}
      </p>
      {protectedTotal > 0 && (
        <ul className="space-y-1 text-sm">
          {Object.entries(preview.protected).map(([why, n]) => (
            <li key={why} className="flex items-center gap-2 text-gray-700 dark:text-gray-300">
              <ShieldCheck className="h-4 w-4 text-emerald-600" aria-hidden="true" /> {n} kept: {PROTECTION_LABELS[why] || why}
            </li>
          ))}
        </ul>
      )}
      {preview.sample?.length > 0 && (
        <ul className="max-h-80 divide-y divide-gray-100 overflow-y-auto text-sm dark:divide-gray-700" aria-label="Matching versions">
          {preview.sample.map((c) => (
            <li key={c.artifact_id} className="flex items-center gap-2 py-1">
              {c.protection ? <ShieldCheck className="h-3.5 w-3.5 text-emerald-600" aria-label={PROTECTION_LABELS[c.protection]} /> : <Trash2 className="h-3.5 w-3.5 text-red-500" aria-hidden="true" />}
              <span className="flex-1 truncate text-gray-900 dark:text-white">{c.name} <span className="text-gray-500">{c.version}</span></span>
              <span className="text-xs text-gray-400">{c.repository}</span>
              <span className="w-16 text-right text-xs text-gray-500">{humanBytes(c.size)}</span>
            </li>
          ))}
        </ul>
      )}
      {preview.truncated && <p className="text-xs text-gray-500">Showing the first {preview.sample.length}.</p>}
      {preview.would_delete > 1000 && (
        <p className="flex items-start gap-1.5 text-xs text-amber-700 dark:text-amber-300"><AlertTriangle className="mt-0.5 h-3.5 w-3.5" aria-hidden="true" /> A large first clean-up: check the list before switching to delete.</p>
      )}
    </section>
  );
}

export function RunDrawer({ runId, onClose }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState('');
  const [filter, setFilter] = useState('');
  useEffect(() => {
    complianceAPI.getRetentionRun(runId).then(setData).catch((err) => setError(err.message));
  }, [runId]);
  const run = data?.run;
  const items = (data?.items || []).filter((i) => !filter || i.outcome === filter);
  return (
    <Drawer wide title={run ? `Run of ${run.rule_name}` : 'Retention run'} subtitle={run ? when(run.started_at) : ''} onClose={onClose}>
      {error && <p role="alert" className="text-sm text-red-700">{error}</p>}
      {run && (
        <>
          <dl className="grid grid-cols-3 gap-3 text-sm sm:grid-cols-6">
            {[['Matched', run.matched], ['Deleted', run.deleted], ['Freed', humanBytes(run.bytes_freed)], ['Protected', run.protected], ['Deferred', run.deferred], ['Failed', run.failed]].map(([k, v]) => (
              <div key={k}><dt className="text-xs text-gray-500">{k}</dt><dd className="font-semibold text-gray-900 dark:text-white">{v}</dd></div>
            ))}
          </dl>
          <p className="text-sm text-gray-600 dark:text-gray-300">
            {run.mode === 'delete' ? 'Delete mode' : 'Report only'} · {run.trigger === 'manual' ? `run by ${run.triggered_by || 'a user'}` : 'daily schedule'} · <RunStatus run={run} />
            {run.error && <span className="block text-red-700">{run.error}</span>}
          </p>
          <div className="flex flex-wrap gap-1.5">
            {['', ...Object.keys(OUTCOME_LABELS)].map((o) => (
              <button key={o || 'all'} type="button" aria-pressed={filter === o} onClick={() => setFilter(o)}
                className={`rounded-full border px-2 py-0.5 text-xs ${filter === o ? 'border-blue-600 bg-blue-600 text-white' : 'border-gray-300 text-gray-600 dark:border-gray-600 dark:text-gray-300'}`}>
                {o ? OUTCOME_LABELS[o] : 'All'}
              </button>
            ))}
          </div>
          {items.length === 0 ? <p className="text-sm text-gray-500">Nothing here.</p> : (
            <table className="min-w-full text-sm">
              <thead className="text-left text-xs text-gray-500"><tr><th className="py-1">Version</th><th className="py-1">Size</th><th className="py-1">Outcome</th><th className="py-1">Why</th></tr></thead>
              <tbody className="divide-y divide-gray-100 dark:divide-gray-700">
                {items.map((i) => (
                  <tr key={i.artifact_id}>
                    <td className="py-1 text-gray-900 dark:text-white">{i.name} <span className="text-gray-500">{i.version}</span></td>
                    <td className="py-1 text-gray-500">{humanBytes(i.size)}</td>
                    <td className="py-1">{OUTCOME_LABELS[i.outcome] || i.outcome}</td>
                    <td className="py-1 text-gray-500">{PROTECTION_LABELS[i.reason] || i.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </>
      )}
    </Drawer>
  );
}

export default DataRetentionPolicies;
