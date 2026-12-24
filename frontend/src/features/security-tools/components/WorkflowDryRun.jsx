import React, { useEffect, useRef, useState } from 'react';
import { CheckCircle, MinusCircle, Play, Search, XCircle } from 'lucide-react';
import artifactAPI from '../../../services/api/artifactAPI';
import workflowService from '../services/workflowService';
import { OUTCOME_LABELS, cleanDefinition } from './workflowModel';
import { shortLabel, shortName, shortVersion } from '../../../utils/shorten';

const OUTCOME_STYLE = {
  run: { Icon: CheckCircle, className: 'text-green-600' },
  skipped: { Icon: MinusCircle, className: 'text-gray-400' },
  unavailable: { Icon: XCircle, className: 'text-red-600' },
};

/** The plan a dry run returned, one row per step. */
export const PlanTable = ({ plan }) => (
  <ul className="divide-y divide-gray-100 rounded-md border border-gray-200" aria-label="Dry run plan">
    {plan.map((p) => {
      const { Icon, className } = OUTCOME_STYLE[p.outcome] || OUTCOME_STYLE.skipped;
      return (
        <li key={p.scanner} className="flex items-start gap-2 px-3 py-2 text-xs">
          <Icon className={`mt-0.5 h-4 w-4 flex-shrink-0 ${className}`} aria-hidden="true" />
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-x-2">
              <span className="font-medium text-gray-900">{p.scanner}</span>
              <span className={className}>{OUTCOME_LABELS[p.outcome] || p.outcome}</span>
              {p.required && <span className="rounded bg-gray-100 px-1.5 text-[10px] uppercase text-gray-600">required</span>}
            </div>
            {p.reason && <p className="text-gray-500">{p.reason}</p>}
          </div>
          {p.outcome === 'run' && <span className="text-gray-400">{p.timeout_seconds}s</span>}
        </li>
      );
    })}
  </ul>
);

const Verdict = ({ result }) => {
  if (!result.in_scope) {
    return <p className="text-xs text-amber-700">This artifact is outside the workflow&apos;s scope, so its scans will not run it.</p>;
  }
  if (result.blocking?.length) {
    return (
      <p className="text-xs text-red-700">
        Scans would fail: required {result.blocking.map((b) => b.scanner).join(', ')} {result.blocking.length === 1 ? 'is' : 'are'} not installed.
      </p>
    );
  }
  if (result.would_run) return <p className="text-xs text-green-700">This artifact&apos;s next scan runs this workflow.</p>;
  return (
    <p className="text-xs text-gray-600">
      In scope{result.enabled ? '' : ' (but disabled)'}. Its next scan currently runs{' '}
      <span className="font-medium">{result.chosen?.name}</span>{result.chosen?.system ? ' (built-in)' : ''}.
    </p>
  );
};

/**
 * Plans a workflow against a real artifact without scanning it. Pass
 * definition (an unsaved draft) or workflowId (a saved or built-in workflow).
 */
const GATE_STYLE = {
  pass: 'border-green-200 bg-green-50 text-green-800',
  warn: 'border-amber-200 bg-amber-50 text-amber-800',
  block: 'border-red-200 bg-red-50 text-red-800',
};

/** What the workflow's download and promotion gates decide for the artifact now. */
export const GateResults = ({ gates }) => {
  const active = (gates || []).filter((g) => g.mode && g.mode !== 'off');
  if (!active.length) return null;
  return (
    <ul className="space-y-1" aria-label="Gate results">
      {active.map((g) => {
        const tone = g.passed ? 'pass' : g.blocked ? 'block' : 'warn';
        const verb = g.passed ? 'passes' : g.blocked ? 'blocked' : 'warning';
        return (
          <li key={g.kind} className={`rounded-md border px-3 py-2 text-xs ${GATE_STYLE[tone]}`}>
            <span className="font-medium capitalize">{g.kind} gate {verb}</span>
            {!g.passed && g.reasons?.length > 0 && <span>: {g.reasons.join('; ')}</span>}
          </li>
        );
      })}
    </ul>
  );
};

export const WorkflowDryRun = ({ definition, workflowId, editing }) => {
  const [query, setQuery] = useState('');
  const [matches, setMatches] = useState([]);
  const [artifact, setArtifact] = useState(null);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [running, setRunning] = useState(false);
  const searchAbort = useRef(null);

  useEffect(() => {
    const q = query.trim();
    if (q.length < 2 || (artifact && q === artifact.name)) {
      setMatches([]);
      return undefined;
    }
    const timer = setTimeout(async () => {
      searchAbort.current?.abort();
      const controller = new AbortController();
      searchAbort.current = controller;
      try {
        const page = await artifactAPI.fetchArtifacts({ search: q, limit: 8 }, { signal: controller.signal });
        setMatches(page.artifacts);
      } catch (err) {
        if (err.name !== 'AbortError') setMatches([]);
      }
    }, 250);
    return () => clearTimeout(timer);
  }, [query, artifact]);

  useEffect(() => () => searchAbort.current?.abort(), []);

  const pick = (a) => {
    setArtifact(a);
    setQuery(a.name);
    setMatches([]);
    setResult(null);
  };

  const run = async () => {
    if (!artifact) return;
    setRunning(true);
    setError(null);
    try {
      const data = workflowId
        ? await workflowService.dryRunSaved(workflowId, artifact.id)
        : await workflowService.dryRun(cleanDefinition(definition), artifact.id, editing);
      setResult(data);
    } catch (err) {
      setResult(null);
      setError(err.fields?.length ? 'Fix the highlighted fields first.' : err.message);
    } finally {
      setRunning(false);
    }
  };

  return (
    <aside className="h-fit space-y-3 rounded-lg border border-gray-200 bg-gray-50 p-4">
      <div>
        <h3 className="text-sm font-semibold text-gray-900">Dry run</h3>
        <p className="text-xs text-gray-500">See what this workflow would do with an existing artifact. Nothing is scanned.</p>
      </div>
      <div className="relative">
        <label htmlFor="dry-run-artifact" className="sr-only">Artifact to dry run</label>
        <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-gray-400" aria-hidden="true" />
        <input id="dry-run-artifact" className="w-full rounded-md border border-gray-300 py-2 pl-8 pr-3 text-sm" placeholder="Search artifacts…"
          value={query} autoComplete="off" onChange={(e) => { setQuery(e.target.value); setArtifact(null); }} />
        {matches.length > 0 && (
          <ul className="absolute z-10 mt-1 max-h-56 w-full overflow-y-auto rounded-md border border-gray-200 bg-white shadow" role="listbox">
            {matches.map((a) => (
              <li key={a.id}>
                <button type="button" role="option" aria-selected="false" onClick={() => pick(a)}
                  title={`${a.name} ${a.version}`} className="block w-full break-words px-3 py-2 text-left text-xs hover:bg-blue-50">
                  <span className="font-medium text-gray-900">{shortName(a.name)}</span>
                  <span className="text-gray-500"> {shortVersion(a.version)} · {a.type} · {a.repository}</span>
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>
      <button type="button" onClick={run} disabled={!artifact || running}
        className="flex w-full items-center justify-center gap-2 rounded-md bg-gray-900 px-3 py-2 text-sm font-medium text-white hover:bg-gray-800 disabled:opacity-40">
        <Play className="h-4 w-4" /> {running ? 'Planning…' : 'Dry run'}
      </button>
      {error && <p className="text-xs text-red-700" role="alert">{error}</p>}
      {result && (
        <div className="space-y-2" data-testid="dry-run-result">
          <p className="break-words text-xs text-gray-600">
            <span className="font-medium text-gray-900" title={`${result.artifact?.name} ${result.artifact?.version}`}>{shortLabel(result.artifact?.name, result.artifact?.version, ' ')}</span> · {result.artifact?.type}
          </p>
          <Verdict result={result} />
          <PlanTable plan={result.plan || []} />
          <GateResults gates={result.gates} />
        </div>
      )}
    </aside>
  );
};

export default WorkflowDryRun;
