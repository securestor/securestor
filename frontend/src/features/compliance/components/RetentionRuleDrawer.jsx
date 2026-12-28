import React, { useEffect, useState } from 'react';
import { AlertTriangle, ChevronDown, Eye, Info, Lock, ShieldCheck, Trash2 } from 'lucide-react';
import complianceAPI from '../../../services/api/complianceAPI';
import repositoryAPI from '../../../services/api/repositoryAPI';
import { Drawer, button, danger, input, primary, sectionTitle } from '../../lifecycles/components/ui';
import { PROTECTION_LABELS, describeRule, explainNothing, humanBytes, ruleBody, suggestName, typeLabel } from './retentionRules';

// The form of a retention rule: which artifacts, when a version may go, and
// what to do with it. The preview beside it follows every change and says why
// a rule matches nothing.

const emptyForm = {
  name: '', description: '', mode: 'report', enabled: true, repository_id: '', artifact_types: [], name_pattern: '',
  age_on: true, max_age_days: '90', keep_on: false, keep_latest: '10',
  protect_released: true, protect_promoted: true, max_deletions_per_run: '500',
};

const formOf = (rule) => (rule ? {
  ...emptyForm, ...rule,
  repository_id: rule.repository_id || '',
  age_on: Boolean(rule.max_age_days),
  max_age_days: String(rule.max_age_days || emptyForm.max_age_days),
  keep_on: Boolean(rule.keep_latest),
  keep_latest: String(rule.keep_latest || emptyForm.keep_latest),
  max_deletions_per_run: String(rule.max_deletions_per_run || 500),
  artifact_types: rule.artifact_types || [],
  description: rule.description || '',
  name_pattern: rule.name_pattern || '',
} : emptyForm);

const label = 'font-medium text-gray-700 dark:text-gray-300';
const hint = 'mt-1 text-xs text-gray-500 dark:text-gray-400';
const link = 'font-medium text-blue-700 underline-offset-2 hover:underline dark:text-blue-300';
const chip = (on) => `rounded-full border px-2.5 py-1 text-xs ${on ? 'border-blue-600 bg-blue-600 text-white' : 'border-gray-300 text-gray-700 hover:bg-gray-50 dark:border-gray-600 dark:text-gray-300 dark:hover:bg-gray-700'}`;

function Step({ n, title, children }) {
  return (
    <fieldset className="space-y-3">
      <legend className="flex items-center gap-2 text-sm font-semibold text-gray-900 dark:text-white">
        <span aria-hidden="true" className="flex h-5 w-5 items-center justify-center rounded-full bg-blue-100 text-xs text-blue-800 dark:bg-blue-900/60 dark:text-blue-100">{n}</span>
        {title}
      </legend>
      {children}
    </fieldset>
  );
}

// Limit is a condition that can be switched on, with its number.
function Limit({ on, onToggle, before, after, value, onChange, name, max }) {
  return (
    <div className={`flex flex-wrap items-center gap-2 rounded-md border px-3 py-2 text-sm ${on ? 'border-blue-500 bg-blue-50 dark:bg-blue-900/20' : 'border-gray-300 dark:border-gray-600'}`}>
      <label className="flex items-center gap-2 text-gray-900 dark:text-white">
        <input type="checkbox" checked={on} onChange={onToggle} /> {before}
      </label>
      <input type="number" min="1" max={max} aria-label={name} disabled={!on} value={value} onChange={onChange}
        className={`${input} !w-20 disabled:opacity-50`} />
      <span className="text-gray-700 dark:text-gray-300">{after}</span>
    </div>
  );
}

export function RuleDrawer({ rule, onClose, onSaved }) {
  const [form, setForm] = useState(() => formOf(rule));
  const [named, setNamed] = useState(Boolean(rule)); // the user has named the rule
  const [repositories, setRepositories] = useState([]);
  const [preview, setPreview] = useState(null);
  const [previewError, setPreviewError] = useState('');
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);
  const [removing, setRemoving] = useState(false);
  const change = (values) => setForm((f) => ({ ...f, ...values }));
  const set = (k) => (e) => change({ [k]: e.target.type === 'checkbox' ? e.target.checked : e.target.value });

  useEffect(() => {
    repositoryAPI.listRepositories()
      .then((d) => setRepositories(Array.isArray(d) ? d : d?.repositories || []))
      .catch(() => setRepositories([]));
  }, []);

  const repositoryName = repositories.find((r) => r.id === form.repository_id)?.name || (form.repository_id && rule?.repository_name) || '';
  const limits = { max_age_days: form.age_on ? form.max_age_days : '', keep_latest: form.keep_on ? form.keep_latest : '' };
  const draft = ruleBody({ ...form, ...limits });
  const body = { ...draft, name: named ? draft.name : suggestName(draft, repositoryName) };
  const ready = (form.age_on || form.keep_on) && (!form.age_on || draft.max_age_days > 0) && (!form.keep_on || draft.keep_latest > 0);

  const missing = [];
  if (!form.age_on && !form.keep_on) missing.push('at least one condition in step 2');
  else if (!ready) missing.push('a number in step 2');
  else if (!body.name) missing.push('a name');

  // A virtual repository only shows what others hold
  const choices = repositories.filter((r) => r.repository_type !== 'virtual' || r.id === form.repository_id);
  const types = [...new Set([...repositories.map((r) => r.type), ...form.artifact_types])].filter(Boolean).sort();

  // The preview follows the form, a moment after typing stops.
  const key = ready ? JSON.stringify({ ...draft, name: 'preview', description: '', enabled: true }) : '';
  useEffect(() => {
    if (!key) { setPreview(null); setPreviewError(''); return undefined; }
    let current = true; // an answer to an older form is dropped
    const t = setTimeout(() => {
      complianceAPI.previewRetentionRule(JSON.parse(key))
        .then((d) => { if (current) { setPreview(d.preview); setPreviewError(''); } })
        .catch((err) => { if (current) { setPreview(null); setPreviewError(err.message); } });
    }, 400);
    return () => { current = false; clearTimeout(t); };
  }, [key]);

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

  const toggleType = (t) => change({
    artifact_types: form.artifact_types.includes(t) ? form.artifact_types.filter((x) => x !== t) : [...form.artifact_types, t],
  });
  const names = preview?.scope?.names || [];

  return (
    <Drawer wide title={rule ? `Edit ${rule.name}` : 'New retention rule'} subtitle="Choose what to clean up. Nothing is deleted while a rule only reports." onClose={onClose}
      footer={(
        <div className="space-y-2">
          {error && <p role="alert" className="text-sm text-red-700 dark:text-red-300">{error}</p>}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              {rule && !removing && <button type="button" className={button} onClick={() => setRemoving(true)}><Trash2 className="h-4 w-4" aria-hidden="true" /> Delete rule</button>}
              {rule && removing && <button type="button" className={danger} onClick={remove} disabled={saving}>Confirm delete</button>}
            </div>
            <div className="flex items-center gap-2">
              {missing.length > 0 && <span className="text-xs text-gray-500 dark:text-gray-400">Needs {missing.join(' and ')}</span>}
              <button type="button" className={button} onClick={onClose}>Cancel</button>
              <button type="submit" form="retention-rule" className={form.mode === 'delete' ? danger : primary} disabled={saving || missing.length > 0}>
                {saving ? 'Saving…' : rule ? 'Save' : 'Create rule'}
              </button>
            </div>
          </div>
        </div>
      )}>
      <form id="retention-rule" onSubmit={save} className="grid gap-6 md:grid-cols-2">
        <div className="space-y-6">
          <Step n={1} title="Which artifacts?">
            <label className="block text-sm">
              <span className={label}>Repository</span>
              <select className={`${input} mt-1`} value={form.repository_id} onChange={(e) => change({ repository_id: e.target.value, artifact_types: [] })}>
                <option value="">Every repository</option>
                {choices.map((r) => <option key={r.id} value={r.id}>{r.name}{r.type ? ` (${typeLabel(r.type)})` : ''}</option>)}
              </select>
            </label>
            {!form.repository_id && types.length > 1 && (
              <div className="text-sm">
                <span className={label}>Types</span>
                <div className="mt-1 flex flex-wrap gap-1.5">
                  <button type="button" aria-pressed={form.artifact_types.length === 0} onClick={() => change({ artifact_types: [] })} className={chip(form.artifact_types.length === 0)}>All</button>
                  {types.map((t) => (
                    <button key={t} type="button" aria-pressed={form.artifact_types.includes(t)} onClick={() => toggleType(t)} className={chip(form.artifact_types.includes(t))}>
                      {typeLabel(t)}
                    </button>
                  ))}
                </div>
              </div>
            )}
            {form.repository_id && form.artifact_types.length > 0 && (
              <p className="rounded-md bg-amber-50 px-3 py-2 text-xs text-amber-900 dark:bg-amber-900/20 dark:text-amber-100">
                Limited to {form.artifact_types.map(typeLabel).join(', ')}. A repository holds one type, so this is not needed.{' '}
                <button type="button" className={link} onClick={() => change({ artifact_types: [] })}>Remove the limit</button>
              </p>
            )}
            <div className="text-sm">
              <label htmlFor="retention-pattern" className={label}>Artifact name <span className="font-normal text-gray-500 dark:text-gray-400">(optional)</span></label>
              <input id="retention-pattern" className={`${input} mt-1`} value={form.name_pattern} onChange={set('name_pattern')} placeholder="Every name" aria-describedby="retention-pattern-hint" />
              <p id="retention-pattern-hint" className={hint}>The full name, or a pattern such as app-*.</p>
              {names.length > 0 && (
                <div className="mt-1.5 flex flex-wrap gap-1.5" role="group" aria-label="Names to choose from">
                  {names.map((n) => (
                    <button key={n.name} type="button" aria-pressed={form.name_pattern === n.name} title={n.name}
                      onClick={() => change({ name_pattern: form.name_pattern === n.name ? '' : n.name })} className={`${chip(form.name_pattern === n.name)} max-w-full truncate`}>
                      {n.name} ({n.versions})
                    </button>
                  ))}
                </div>
              )}
            </div>
          </Step>

          <Step n={2} title="When may a version go?">
            <Limit on={form.age_on} onToggle={set('age_on')} before="Older than" after="days" name="Age limit in days" max="36500"
              value={form.max_age_days} onChange={set('max_age_days')} />
            <Limit on={form.keep_on} onToggle={set('keep_on')} before="Not among the newest" after="versions" name="Newest versions to keep" max="10000"
              value={form.keep_latest} onChange={set('keep_latest')} />
            <p className={hint}>
              {form.age_on && form.keep_on ? 'Both must be true, so the newest versions stay however old they are. ' : ''}
              Age counts from the upload. Versions count per artifact name.
            </p>
          </Step>

          <Step n={3} title="What should happen?">
            <div className="grid grid-cols-2 gap-2" role="radiogroup" aria-label="Mode">
              {[
                ['report', Eye, 'Report only', 'Lists them every day. Nothing is deleted.'],
                ['delete', Trash2, 'Delete', 'Deletes them every day. This cannot be undone.'],
              ].map(([id, Icon, title, help]) => (
                <label key={id} className={`cursor-pointer rounded-md border p-2.5 text-sm focus-within:ring-2 focus-within:ring-blue-500 ${form.mode === id ? (id === 'delete' ? 'border-red-500 bg-red-50 dark:bg-red-900/20' : 'border-blue-500 bg-blue-50 dark:bg-blue-900/20') : 'border-gray-300 dark:border-gray-600'}`}>
                  <input type="radio" name="mode" value={id} checked={form.mode === id} onChange={set('mode')} className="sr-only" />
                  <span className="flex items-center gap-1.5 font-medium text-gray-900 dark:text-white"><Icon className="h-4 w-4" aria-hidden="true" /> {title}</span>
                  <span className="mt-0.5 block text-xs text-gray-600 dark:text-gray-400">{help}</span>
                </label>
              ))}
            </div>
            <label className="flex items-center gap-2 text-sm text-gray-700 dark:text-gray-300">
              <input type="checkbox" checked={form.enabled} onChange={set('enabled')} /> Run this rule every day
            </label>
          </Step>

          <label className="block text-sm">
            <span className={label}>Rule name</span>
            <input className={`${input} mt-1`} value={named ? form.name : body.name} maxLength={200}
              onChange={(e) => { setNamed(true); change({ name: e.target.value }); }} />
          </label>

          <details className="group rounded-md border border-gray-200 px-3 py-2 text-sm dark:border-gray-700">
            <summary className="flex cursor-pointer list-none items-center justify-between font-medium text-gray-700 dark:text-gray-300">
              More options <ChevronDown className="h-4 w-4 transition group-open:rotate-180" aria-hidden="true" />
            </summary>
            <div className="mt-3 space-y-3">
              <div className="space-y-1.5">
                <p className={sectionTitle}>Always keep</p>
                <p className="flex items-center gap-2 text-gray-700 dark:text-gray-300"><Lock className="h-4 w-4 text-amber-600" aria-hidden="true" /> Versions under a legal hold</p>
                <label className="flex items-center gap-2 text-gray-700 dark:text-gray-300">
                  <input type="checkbox" checked={form.protect_released} onChange={set('protect_released')} /> Versions in any product release (those that must stay available are always kept)
                </label>
                <label className="flex items-center gap-2 text-gray-700 dark:text-gray-300">
                  <input type="checkbox" checked={form.protect_promoted} onChange={set('protect_promoted')} /> Versions in a promoted build
                </label>
              </div>
              <label className="block">
                <span className={label}>Delete at most, per run</span>
                <input type="number" min="1" max="10000" className={`${input} mt-1`} value={form.max_deletions_per_run} onChange={set('max_deletions_per_run')} />
                <span className={`${hint} block`}>Later runs take the rest.</span>
              </label>
              <label className="block">
                <span className={label}>Description</span>
                <input className={`${input} mt-1`} value={form.description} onChange={set('description')} placeholder="Optional" />
              </label>
            </div>
          </details>
        </div>

        <PreviewPanel preview={preview} error={previewError} ready={Boolean(key)} body={body} repositoryName={repositoryName}
          onClearTypes={() => change({ artifact_types: [] })} onClearName={() => change({ name_pattern: '' })} />
      </form>
    </Drawer>
  );
}

function PreviewPanel({ preview, error, ready, body, repositoryName, onClearTypes, onClearName }) {
  const box = 'h-fit space-y-3 rounded-lg border border-gray-200 bg-gray-50 p-4 md:sticky md:top-0 dark:border-gray-700 dark:bg-gray-900/40';
  if (error) return <div role="alert" className="h-fit rounded-lg border border-red-200 p-4 text-sm text-red-700 dark:border-red-800 dark:text-red-300">{error}</div>;
  if (!ready) return <div className={`${box} text-sm text-gray-500 dark:text-gray-400`}>Choose when a version may go to see what the rule matches.</div>;
  if (!preview) return <div className={`${box} text-sm text-gray-500 dark:text-gray-400`}>Checking…</div>;
  const nothing = explainNothing(preview, body, repositoryName);
  const deletes = body.mode === 'delete';
  return (
    <section aria-label="Preview" className={box}>
      <div>
        <h3 className={sectionTitle}>What the rule {deletes ? 'deletes' : 'lists'}</h3>
        <p className="mt-1 text-sm text-gray-700 dark:text-gray-300">{describeRule({ ...body, artifact_types: body.artifact_types.map(typeLabel), repository_name: repositoryName })}</p>
      </div>
      <div aria-live="polite" className="space-y-3">
        {nothing ? (
          <div className="flex gap-2 rounded-md border border-blue-200 bg-blue-50 px-3 py-2 text-sm text-blue-900 dark:border-blue-800 dark:bg-blue-900/20 dark:text-blue-100">
            <Info className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            <div className="min-w-0 break-words">
              <p className="font-medium">{nothing.title}</p>
              <p className="mt-0.5 text-xs">{nothing.text}</p>
              {nothing.fix === 'clear_types' && <button type="button" className={`${link} mt-1 text-xs`} onClick={onClearTypes}>Include every type</button>}
              {(nothing.fix === 'clear_name' || nothing.fix === 'pick_name') && <button type="button" className={`${link} mt-1 text-xs`} onClick={onClearName}>Include every name</button>}
              {nothing.fix === 'pick_name' && <p className="mt-0.5 text-xs">Or choose one of the names in step 1.</p>}
            </div>
          </div>
        ) : (
          <>
            <p className="text-2xl font-semibold text-gray-900 dark:text-white">
              {preview.would_delete} <span className="text-sm font-normal text-gray-500 dark:text-gray-400">version{preview.would_delete === 1 ? '' : 's'}{preview.scope ? ` of ${preview.scope.named}` : ''}, {humanBytes(preview.bytes_to_free)}</span>
            </p>
            <p className={`text-xs ${deletes ? 'font-medium text-red-700 dark:text-red-300' : 'text-gray-500 dark:text-gray-400'}`}>
              {deletes
                ? `The next run deletes ${preview.next_run_would_delete}${preview.next_run_would_delete < preview.would_delete ? '; later runs take the rest' : ''}. Deleted files cannot be recovered.`
                : 'Report only: these are listed, not deleted.'}
            </p>
          </>
        )}
      </div>
      {Object.keys(preview.protected || {}).length > 0 && (
        <ul className="space-y-1 text-sm">
          {Object.entries(preview.protected).map(([why, n]) => (
            <li key={why} className="flex items-center gap-2 text-gray-700 dark:text-gray-300">
              <ShieldCheck className="h-4 w-4 text-emerald-600" aria-hidden="true" /> {n} kept: {PROTECTION_LABELS[why] || why}
            </li>
          ))}
        </ul>
      )}
      {preview.sample?.length > 0 && (
        <ul className="max-h-80 divide-y divide-gray-200 overflow-y-auto text-sm dark:divide-gray-700" aria-label="Matching versions">
          {preview.sample.map((c) => (
            <li key={c.artifact_id} className="flex items-center gap-2 py-1.5">
              {c.protection ? <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-emerald-600" aria-label={PROTECTION_LABELS[c.protection]} /> : <Trash2 className="h-3.5 w-3.5 shrink-0 text-red-500" aria-hidden="true" />}
              <span className="min-w-0 flex-1">
                <span className="block truncate text-gray-900 dark:text-white" title={`${c.name} ${c.version}`}>{c.name} <span className="text-gray-500 dark:text-gray-400">{c.version}</span></span>
                <span className="block truncate text-xs text-gray-500 dark:text-gray-400">
                  {c.created_at ? `Added ${new Date(c.created_at).toLocaleDateString()}` : ''}{!repositoryName && c.repository ? ` · ${c.repository}` : ''}
                </span>
              </span>
              <span className="shrink-0 text-right text-xs text-gray-500 dark:text-gray-400">{humanBytes(c.size)}</span>
            </li>
          ))}
        </ul>
      )}
      {preview.truncated && <p className="text-xs text-gray-500 dark:text-gray-400">Showing the first {preview.sample.length}.</p>}
      {preview.would_delete > 1000 && (
        <p className="flex items-start gap-1.5 text-xs text-amber-700 dark:text-amber-300"><AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" /> A large first clean-up: check the list before switching to delete.</p>
      )}
    </section>
  );
}
