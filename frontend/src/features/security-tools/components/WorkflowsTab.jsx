import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity, AlertTriangle, BarChart3, Clock, Copy, Edit, History, ListChecks, Lock, Play, Plus, Power, PowerOff, RefreshCw,
  Search, ShieldCheck, Trash2, X,
} from 'lucide-react';
import repositoryAPI from '../../../services/api/repositoryAPI';
import workflowService from '../services/workflowService';
import { WorkflowEditor } from './WorkflowEditor';
import { WorkflowDryRun } from './WorkflowDryRun';
import {
  FAILURE_POLICIES, describeCondition, describeGate, describeScope, describeTriggers, duplicateOf, emptyDefinition,
} from './workflowModel';
import { confirmAction } from '../../../components/common/ConfirmDialog/confirmAction';
import { useToast } from '../../../context/ToastContext';

const TRIGGER_LABELS = { schedule: 'Schedule', vulnerability_data: 'New vulnerability data', manual: 'Run now' };
const RUN_STATUS_STYLE = {
  completed: 'bg-green-50 text-green-700',
  partial: 'bg-amber-50 text-amber-700',
  failed: 'bg-red-50 text-red-700',
  running: 'bg-blue-50 text-blue-700',
};

const RunsPanel = ({ workflow }) => {
  const [runs, setRuns] = useState(null);
  const [error, setError] = useState(null);
  const load = useCallback(() => {
    setError(null);
    workflowService.runs(workflow.id).then(setRuns).catch((e) => setError(e.message));
  }, [workflow.id]);
  useEffect(() => { load(); }, [load]);
  if (error) return <p className="text-sm text-red-700">{error}</p>;
  if (!runs) return <p className="text-sm text-gray-500">Loading…</p>;
  return (
    <div className="space-y-2">
      <div className="flex justify-end">
        <button type="button" onClick={load} className="flex items-center gap-1 rounded px-2 py-1 text-xs text-gray-600 hover:bg-gray-100">
          <RefreshCw className="h-3.5 w-3.5" /> Refresh
        </button>
      </div>
      {runs.length === 0 ? (
        <p className="text-sm text-gray-500">No trigger runs yet.</p>
      ) : (
        <table className="w-full text-left text-xs">
          <thead className="text-gray-500">
            <tr><th className="py-1">Started</th><th>Trigger</th><th>Version</th><th>Queued</th><th>Skipped</th><th>Status</th></tr>
          </thead>
          <tbody className="divide-y divide-gray-100">
            {runs.map((r) => (
              <tr key={r.id} title={r.detail || ''}>
                <td className="py-1.5">{formatDate(r.started_at)}</td>
                <td>{TRIGGER_LABELS[r.trigger] || r.trigger}</td>
                <td>v{r.workflow_version}</td>
                <td>{r.queued}</td>
                <td>{r.skipped}</td>
                <td><span className={`rounded px-1.5 py-0.5 ${RUN_STATUS_STYLE[r.status] || ''}`}>{r.status}</span>
                  {r.detail && <span className="block text-gray-500">{r.detail}</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <p className="text-xs text-gray-500">Queued rescans appear in the scan history of each artifact, tagged with this workflow.</p>
    </div>
  );
};

const Modal = ({ title, onClose, children, wide }) => (
  <div className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-black/40 p-4" role="dialog" aria-modal="true" aria-label={title}>
    <div className={`my-10 w-full ${wide ? 'max-w-3xl' : 'max-w-xl'} rounded-xl bg-white shadow-xl`}>
      <header className="flex items-center justify-between border-b border-gray-200 px-5 py-3">
        <h2 className="text-base font-semibold text-gray-900">{title}</h2>
        <button type="button" onClick={onClose} className="rounded p-1 text-gray-500 hover:bg-gray-100" aria-label="Close"><X className="h-5 w-5" /></button>
      </header>
      <div className="px-5 py-4">{children}</div>
    </div>
  </div>
);

const formatDate = (v) => (v ? new Date(v).toLocaleString() : '—');

const StatisticsPanel = ({ workflow }) => {
  const [period, setPeriod] = useState('30d');
  const [stats, setStats] = useState(null);
  const [error, setError] = useState(null);
  useEffect(() => {
    let live = true;
    setStats(null);
    setError(null);
    workflowService.statistics(workflow.id, period)
      .then((s) => live && setStats(s))
      .catch((e) => live && setError(e.message));
    return () => { live = false; };
  }, [workflow.id, period]);
  return (
    <div className="space-y-3">
      <div className="flex gap-1" role="group" aria-label="Period">
        {['7d', '30d', '90d', 'all'].map((p) => (
          <button key={p} type="button" onClick={() => setPeriod(p)} aria-pressed={period === p}
            className={`rounded px-2.5 py-1 text-xs ${period === p ? 'bg-blue-600 text-white' : 'bg-gray-100 text-gray-700'}`}>{p}</button>
        ))}
      </div>
      {error && <p className="text-sm text-red-700">{error}</p>}
      {!stats && !error && <p className="text-sm text-gray-500">Loading…</p>}
      {stats && (
        <dl className="grid grid-cols-2 gap-3 text-sm md:grid-cols-4">
          {[
            ['Scans', stats.total_runs],
            ['Succeeded', `${Math.round(stats.success_rate)}%`],
            ['Failed', stats.failed_runs],
            ['Avg duration', `${Math.round(stats.avg_execution_time)}s`],
          ].map(([k, v]) => (
            <div key={k} className="rounded-md bg-gray-50 p-3">
              <dt className="text-xs text-gray-500">{k}</dt>
              <dd className="text-lg font-semibold text-gray-900">{v}</dd>
            </div>
          ))}
          <div className="col-span-2 text-xs text-gray-500 md:col-span-4">Last scan: {formatDate(stats.last_run)}</div>
        </dl>
      )}
      <p className="text-xs text-gray-500">Counts scans that ran this workflow, from the scan records.</p>
    </div>
  );
};

const HistoryPanel = ({ workflow, onDuplicate }) => {
  const [versions, setVersions] = useState(null);
  const [error, setError] = useState(null);
  useEffect(() => {
    workflowService.versions(workflow.id).then(setVersions).catch((e) => setError(e.message));
  }, [workflow.id]);
  if (error) return <p className="text-sm text-red-700">{error}</p>;
  if (!versions) return <p className="text-sm text-gray-500">Loading…</p>;
  return (
    <ol className="divide-y divide-gray-100">
      {versions.map((v) => (
        <li key={v.version} className="flex items-start justify-between gap-3 py-3 text-sm">
          <div>
            <p className="font-medium text-gray-900">Version {v.version}{v.version === workflow.version ? ' (current)' : ''}</p>
            <p className="text-xs text-gray-500">{formatDate(v.changed_at)}{v.change_note ? ` · ${v.change_note}` : ''}</p>
            <p className="mt-1 text-xs text-gray-600">
              {v.definition.steps.map((s) => s.scanner).join(', ')} · {describeScope(v.definition.scope)}
              {v.definition.enabled ? '' : ' · disabled'}
            </p>
          </div>
          {v.version !== workflow.version && (
            <button type="button" onClick={() => onDuplicate(v.definition, v.version)}
              className="whitespace-nowrap rounded px-2 py-1 text-xs text-blue-700 hover:bg-blue-50">Restore as draft</button>
          )}
        </li>
      ))}
    </ol>
  );
};

const WorkflowCard = ({ workflow, repoNames, busy, onEdit, onDuplicate, onToggle, onDelete, onHistory, onStats, onDryRun, onRun, onRuns }) => {
  const triggers = describeTriggers(workflow.triggers);
  const downloadGate = describeGate(workflow.gates?.download);
  const promotionGate = describeGate(workflow.gates?.promotion);
  const policy = FAILURE_POLICIES.find((p) => p.value === workflow.execution?.failure_policy);
  return (
    <article className={`rounded-lg border bg-white p-4 ${workflow.enabled ? 'border-gray-200' : 'border-dashed border-gray-300 opacity-80'}`}
      aria-label={workflow.name}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="font-semibold text-gray-900">{workflow.name}</h3>
            {workflow.system ? (
              <span className="flex items-center gap-1 rounded-full bg-gray-100 px-2 py-0.5 text-xs text-gray-600"><Lock className="h-3 w-3" /> Built-in</span>
            ) : (
              <>
                <span className={`rounded-full px-2 py-0.5 text-xs ${workflow.enabled ? 'bg-green-50 text-green-700' : 'bg-gray-100 text-gray-600'}`}>
                  {workflow.enabled ? 'Enabled' : 'Disabled'}
                </span>
                <span className="text-xs text-gray-500">v{workflow.version} · priority {workflow.priority}</span>
              </>
            )}
          </div>
          {workflow.description && <p className="mt-1 text-sm text-gray-600">{workflow.description}</p>}
          <p className="mt-1 text-xs text-gray-500">Scans: {describeScope(workflow.scope, repoNames)}</p>
        </div>
        <div className="flex flex-wrap items-center gap-1">
          <IconButton label="Dry run" icon={Play} onClick={onDryRun} />
          <IconButton label="Statistics" icon={BarChart3} onClick={onStats} />
          {!workflow.system && <IconButton label="Version history" icon={History} onClick={onHistory} />}
          {!workflow.system && <IconButton label="Trigger runs" icon={ListChecks} onClick={onRuns} />}
          {!workflow.system && <IconButton label="Run now" icon={RefreshCw} onClick={onRun} disabled={busy || !workflow.enabled} />}
          <IconButton label="Duplicate" icon={Copy} onClick={onDuplicate} />
          {!workflow.system && (
            <>
              <IconButton label="Edit" icon={Edit} onClick={onEdit} />
              <IconButton label={workflow.enabled ? 'Disable' : 'Enable'} icon={workflow.enabled ? PowerOff : Power} onClick={onToggle} disabled={busy} />
              <IconButton label="Delete" icon={Trash2} onClick={onDelete} disabled={busy} danger />
            </>
          )}
        </div>
      </div>
      <ol className="mt-3 flex flex-wrap gap-2">
        {(workflow.steps || []).map((s, i) => (
          <li key={s.scanner} className="rounded-md border border-gray-200 bg-gray-50 px-2 py-1 text-xs text-gray-700" title={describeCondition(s.when)}>
            <span className="text-gray-400">{i + 1}.</span> {s.scanner}
            {s.required && <span className="ml-1 font-semibold text-gray-900">*</span>}
            {s.when && <span className="ml-1 text-blue-600">(conditional)</span>}
          </li>
        ))}
      </ol>
      {!workflow.system && (
        <p className="mt-2 text-xs text-gray-500">
          {workflow.execution?.max_concurrency} at once · {workflow.execution?.timeout_seconds}s limit · {policy?.label}
          {workflow.steps?.some((s) => s.required) && ' · * required'}
        </p>
      )}
      {(triggers || downloadGate || promotionGate) && (
        <ul className="mt-2 flex flex-wrap gap-2 text-xs">
          {triggers && (
            <li className="flex items-center gap-1 rounded-full bg-indigo-50 px-2 py-0.5 text-indigo-700">
              <Clock className="h-3 w-3" aria-hidden="true" /> Rescans {triggers}
            </li>
          )}
          {downloadGate && (
            <li className="flex items-center gap-1 rounded-full bg-rose-50 px-2 py-0.5 text-rose-700">
              <ShieldCheck className="h-3 w-3" aria-hidden="true" /> Download: {downloadGate}
            </li>
          )}
          {promotionGate && (
            <li className="flex items-center gap-1 rounded-full bg-rose-50 px-2 py-0.5 text-rose-700">
              <ShieldCheck className="h-3 w-3" aria-hidden="true" /> Promotion: {promotionGate}
            </li>
          )}
        </ul>
      )}
    </article>
  );
};

const IconButton = ({ label, icon: Icon, onClick, disabled, danger }) => (
  <button type="button" onClick={onClick} disabled={disabled} aria-label={label} title={label}
    className={`rounded p-1.5 disabled:opacity-40 ${danger ? 'text-red-500 hover:bg-red-50' : 'text-gray-500 hover:bg-gray-100'}`}>
    <Icon className="h-4 w-4" />
  </button>
);

/**
 * Lists the tenant's scan workflows and the built-in ones, and opens the
 * editor, dry run, history and statistics for each.
 */
export const WorkflowsTab = ({ workflows = [], system = [], onRefresh }) => {
  const [scanners, setScanners] = useState([]);
  const [vulnerabilityData, setVulnerabilityData] = useState(null);
  const [notice, setNotice] = useState(null);
  const [repositories, setRepositories] = useState([]);
  const [query, setQuery] = useState('');
  const [editor, setEditor] = useState(null); // { workflow, initial, key }
  const [panel, setPanel] = useState(null); // { kind, workflow }
  const [busyId, setBusyId] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    workflowService.catalog()
      .then((c) => { setScanners(c.scanners); setVulnerabilityData(c.vulnerabilityData); })
      .catch(() => setScanners([]));
    repositoryAPI.listRepositories().then((d) => setRepositories(d?.repositories || [])).catch(() => setRepositories([]));
  }, []);

  const repoNames = useMemo(
    () => Object.fromEntries(repositories.map((r) => [String(r.id), r.name])),
    [repositories],
  );

  const matches = useCallback((w) => {
    const q = query.trim().toLowerCase();
    if (!q) return true;
    return [w.name, w.description, ...(w.steps || []).map((s) => s.scanner), ...(w.scope?.artifact_types || [])]
      .some((v) => (v || '').toLowerCase().includes(q));
  }, [query]);

  const { showDeleted } = useToast();
  const act = async (workflow, fn) => {
    setBusyId(workflow.id);
    setError(null);
    try {
      await fn();
      await onRefresh();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusyId(null);
    }
  };

  const runNow = async (w) => {
    setBusyId(w.id);
    setError(null);
    setNotice(null);
    try {
      const res = await workflowService.run(w.id);
      setNotice(`Rescanning up to ${res?.max_artifacts ?? w.triggers?.max_artifacts_per_run ?? 200} artifacts covered by "${w.name}". See Trigger runs for progress.`);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusyId(null);
    }
  };

  const remove = async (w) => {
    if (!(await confirmAction({ action: 'delete', title: `Delete "${w.name}" and its version history?`, message: 'Scans that ran it keep its name and version.' }))) return;
    act(w, async () => {
      await workflowService.remove(w.id);
      showDeleted(`Workflow "${w.name}" deleted`);
    });
  };

  const onSaved = async (saved, { keepOpen } = {}) => {
    if (keepOpen) setEditor({ workflow: saved, key: `${saved.id}-${saved.version}` });
    else setEditor(null);
    await onRefresh();
  };

  const mine = workflows.filter(matches);
  const builtIn = system.filter(matches);

  return (
    <div className="space-y-6">
      <div className="rounded-lg border border-blue-100 bg-blue-50 p-4 text-sm text-blue-900">
        <p className="font-medium">How scans pick a workflow</p>
        <p className="mt-1 text-blue-800">
          Every scan runs one workflow: your enabled workflow whose scope matches the artifact (lowest priority number first,
          then the most specific scope), or else the built-in workflow for its type. Each scan records which workflow and
          version it ran. A workflow can also rescan its artifacts on a schedule or when new vulnerability data arrives,
          and its gates can block downloads and CI/CD promotion.
        </p>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="relative w-full max-w-sm">
          <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-gray-400" aria-hidden="true" />
          <input aria-label="Search workflows" className="w-full rounded-md border border-gray-300 py-2 pl-8 pr-3 text-sm"
            placeholder="Search by name, scanner or type" value={query} onChange={(e) => setQuery(e.target.value)} />
        </div>
        <button type="button" onClick={() => setEditor({ workflow: null, initial: emptyDefinition(), key: 'new' })}
          className="flex items-center gap-2 rounded-md bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700">
          <Plus className="h-4 w-4" /> New workflow
        </button>
      </div>

      {notice && (
        <p className="rounded-md border border-blue-200 bg-blue-50 p-3 text-sm text-blue-800" role="status">{notice}</p>
      )}
      {error && (
        <p className="flex items-center gap-2 rounded-md border border-red-200 bg-red-50 p-3 text-sm text-red-800" role="alert">
          <AlertTriangle className="h-4 w-4" /> {error}
        </p>
      )}

      <section aria-labelledby="my-workflows">
        <h2 id="my-workflows" className="mb-3 text-sm font-semibold uppercase tracking-wide text-gray-500">Your workflows</h2>
        {mine.length === 0 ? (
          <div className="rounded-lg border border-dashed border-gray-300 p-8 text-center text-sm text-gray-600">
            <Activity className="mx-auto mb-2 h-8 w-8 text-gray-400" />
            {workflows.length === 0
              ? 'No workflows yet: every scan uses the built-in workflow for its type. Create one, or duplicate a built-in workflow below.'
              : 'No workflow matches your search.'}
          </div>
        ) : (
          <div className="space-y-3">
            {mine.map((w) => (
              <WorkflowCard key={w.id} workflow={w} repoNames={repoNames} busy={busyId === w.id}
                onEdit={() => setEditor({ workflow: w, key: `${w.id}-${w.version}` })}
                onDuplicate={() => setEditor({ workflow: null, initial: duplicateOf(w), key: `dup-${w.id}` })}
                onToggle={() => act(w, () => workflowService.setEnabled(w.id, !w.enabled))}
                onDelete={() => remove(w)}
                onHistory={() => setPanel({ kind: 'history', workflow: w })}
                onStats={() => setPanel({ kind: 'stats', workflow: w })}
                onDryRun={() => setPanel({ kind: 'dry-run', workflow: w })}
                onRuns={() => setPanel({ kind: 'runs', workflow: w })}
                onRun={() => runNow(w)} />
            ))}
          </div>
        )}
      </section>

      <section aria-labelledby="system-workflows">
        <h2 id="system-workflows" className="mb-1 text-sm font-semibold uppercase tracking-wide text-gray-500">Built-in workflows</h2>
        <p className="mb-3 text-xs text-gray-500">Read-only. Duplicate one to change it.</p>
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
          {builtIn.map((w) => (
            <WorkflowCard key={w.id} workflow={w} repoNames={repoNames}
              onDuplicate={() => setEditor({ workflow: null, initial: duplicateOf(w), key: `dup-${w.id}` })}
              onStats={() => setPanel({ kind: 'stats', workflow: w })}
              onDryRun={() => setPanel({ kind: 'dry-run', workflow: w })} />
          ))}
        </div>
      </section>

      {editor && (
        <WorkflowEditor key={editor.key} workflow={editor.workflow} initial={editor.initial} restore={editor.restore} scanners={scanners}
          repositories={repositories} vulnerabilityData={vulnerabilityData} onClose={() => setEditor(null)} onSaved={onSaved} />
      )}

      {panel?.kind === 'history' && (
        <Modal title={`${panel.workflow.name}: version history`} onClose={() => setPanel(null)} wide>
          <HistoryPanel workflow={panel.workflow} onDuplicate={(definition, version) => {
            setPanel(null);
            setEditor({
              workflow: panel.workflow,
              key: `${panel.workflow.id}-restore-${version}`,
              restore: { version, definition },
            });
          }} />
        </Modal>
      )}
      {panel?.kind === 'runs' && (
        <Modal title={`${panel.workflow.name}: trigger runs`} onClose={() => setPanel(null)} wide>
          <RunsPanel workflow={panel.workflow} />
        </Modal>
      )}
      {panel?.kind === 'stats' && (
        <Modal title={`${panel.workflow.name}: statistics`} onClose={() => setPanel(null)}>
          <StatisticsPanel workflow={panel.workflow} />
        </Modal>
      )}
      {panel?.kind === 'dry-run' && (
        <Modal title={`${panel.workflow.name}: dry run`} onClose={() => setPanel(null)}>
          <WorkflowDryRun workflowId={panel.workflow.id} />
        </Modal>
      )}
    </div>
  );
};

export default WorkflowsTab;
