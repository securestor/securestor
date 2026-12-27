import React, { useCallback, useEffect, useState } from 'react';
import {
  Archive, Clock, Eye, History, Pencil, Play, Plus, RefreshCw, Trash2,
} from 'lucide-react';
import { useToast } from '../../../context/ToastContext';
import complianceAPI from '../../../services/api/complianceAPI';
import { Drawer, button, danger, primary, sectionTitle, when } from '../../lifecycles/components/ui';
import { IfAllowed } from '../../access/IfAllowed';
import { ACCESS } from '../../access/screenAccess';
import { RuleDrawer } from './RetentionRuleDrawer';
import { PROTECTION_LABELS, describeRule, humanBytes, runSummary } from './retentionRules';

export { humanBytes }; // used by the erasure screen

// Retention rules decide which artifact versions may be deleted: older than
// an age, beyond the newest N versions, or both. A rule starts in report
// mode (it lists what it would delete); switched to delete mode it deletes on
// its daily run. Versions under a legal hold are never deleted; released and
// promoted versions are kept unless the rule says otherwise.

const OUTCOME_LABELS = {
  deleted: 'Deleted',
  would_delete: 'Would delete',
  protected: 'Kept (protected)',
  failed: 'Failed',
  deferred: 'Left for the next run',
};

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
      {runId && (
        <RunDrawer runId={runId} rules={rules} onClose={() => setRunId(null)}
          onOpenRule={(rule) => { setRunId(null); setEditing(rule); }} />
      )}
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

export function RunDrawer({ runId, rules = [], onClose, onOpenRule }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState('');
  const [filter, setFilter] = useState('');
  useEffect(() => {
    complianceAPI.getRetentionRun(runId).then(setData).catch((err) => setError(err.message));
  }, [runId]);
  const run = data?.run;
  const rule = rules.find((r) => r.id === run?.rule_id);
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
          <div className={run.matched === 0 ? 'hidden' : 'flex flex-wrap gap-1.5'}>
            {['', ...Object.keys(OUTCOME_LABELS)].map((o) => (
              <button key={o || 'all'} type="button" aria-pressed={filter === o} onClick={() => setFilter(o)}
                className={`rounded-full border px-2 py-0.5 text-xs ${filter === o ? 'border-blue-600 bg-blue-600 text-white' : 'border-gray-300 text-gray-600 dark:border-gray-600 dark:text-gray-300'}`}>
                {o ? OUTCOME_LABELS[o] : 'All'}
              </button>
            ))}
          </div>
          {run.matched === 0 ? (
            <div className="rounded-lg border border-dashed border-gray-300 px-4 py-6 text-center text-sm text-gray-600 dark:border-gray-600 dark:text-gray-300">
              <p>No version met the rule’s conditions, so nothing {run.mode === 'delete' ? 'was deleted' : 'is listed'}.</p>
              {rule && <IfAllowed need={ACCESS.MANAGE_SECURITY}><button type="button" className={`${button} mt-3`} onClick={() => onOpenRule(rule)}>See why in the rule</button></IfAllowed>}
            </div>
          ) : items.length === 0 ? <p className="text-sm text-gray-500">No version has this outcome.</p> : (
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
