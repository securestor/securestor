import React, { useEffect, useState } from 'react';
import { Inbox, RotateCcw, Search } from 'lucide-react';
import { lifecyclesService, buildLabel, gateRules, nextStageFor, ago, waitingCount } from '../lifecyclesService';
import {
  Drawer, GateChecklist, PromotionBadge, Verdict, button, danger, input, primary, sectionTitle, when,
} from './ui';
import { useCurrentUser } from '../../../hooks/useCurrentUser';
import { ACCESS } from '../../access/screenAccess';

// ---- promote ------------------------------------------------------------------

export function PromotePanel({ build, lifecycle, onClose, onDone }) {
  const [stage, setStage] = useState(nextStageFor(lifecycle, build)?.name || '');
  const [check, setCheck] = useState(null);
  const [note, setNote] = useState('');
  const [override, setOverride] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let live = true;
    setCheck(null);
    setOverride(false);
    if (stage) lifecyclesService.check(build.id, stage).then((c) => live && setCheck(c)).catch((e) => live && setError(e.message));
    return () => { live = false; };
  }, [build.id, stage]);

  const submit = async (e) => {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      const p = await lifecyclesService.promote(build.id, { stage, reason: note.trim(), override });
      setResult(p);
      onDone();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const blocked = check?.status === 'failed';
  const footer = result ? (
    <button type="button" className={primary} onClick={onClose}>Done</button>
  ) : (
    <div className="flex gap-2">
      <button type="submit" form="promote-form" className={primary}
        disabled={busy || !stage || (blocked && !override) || (override && !note.trim())}>
        {override ? 'Override and promote' : 'Promote'}
      </button>
      <button type="button" className={button} onClick={onClose}>Cancel</button>
    </div>
  );

  return (
    <Drawer title={`Promote ${buildLabel(build)}`} subtitle={build.version || lifecycle.name} onClose={onClose} footer={footer}>
      <form id="promote-form" onSubmit={submit} className="space-y-5">
        <fieldset>
          <legend className={sectionTitle}>To stage</legend>
          <div className="mt-2 flex flex-wrap gap-2" role="radiogroup" aria-label="Stage">
            {lifecycle.stages.map((s) => {
              const reached = build.stages.includes(s.name);
              const on = stage === s.name;
              return (
                <button key={s.id} type="button" role="radio" aria-checked={on} onClick={() => setStage(s.name)} disabled={!!result || reached}
                  title={reached ? `Already in ${s.name}` : undefined}
                  className={`rounded-full px-3 py-1 text-sm ring-1 disabled:cursor-not-allowed ${reached ? 'opacity-60' : ''} ${on
                    ? 'bg-blue-600 text-white ring-blue-600'
                    : 'bg-white text-gray-700 ring-gray-300 hover:bg-gray-50 dark:bg-gray-800 dark:text-gray-200 dark:ring-gray-600'}`}>
                  {s.name}{reached && <span className="ml-1 opacity-75">✓</span>}
                </button>
              );
            })}
          </div>
        </fieldset>

        <section aria-label="Gate check" className="space-y-3">
          <h3 className={sectionTitle}>Gate check</h3>
          {!check && !error && <p className="text-sm text-gray-500">Checking the gate…</p>}
          {check && (
            <>
              <Verdict status={check.status} waitingFor={check.waiting_for} />
              <GateChecklist checks={check.checks} />
            </>
          )}
        </section>

        {blocked && !result && (
          <label className="flex items-start gap-2 rounded-lg border border-amber-200 bg-amber-50 p-3 text-sm text-amber-900 dark:border-amber-800 dark:bg-amber-900/20 dark:text-amber-100">
            <input type="checkbox" className="mt-0.5" checked={override} onChange={(e) => setOverride(e.target.checked)} />
            <span>
              <span className="font-medium">Override the failed checks</span>
              <span className="block text-xs">Administrators only. Approvals still apply, and the override is recorded with your reason.</span>
            </span>
          </label>
        )}

        {!result && (
          <label className="block text-sm font-medium text-gray-700 dark:text-gray-200">
            {override ? 'Reason (required)' : 'Note (optional)'}
            <input className={`${input} mt-1`} value={note} onChange={(e) => setNote(e.target.value)}
              placeholder={override ? 'Why the checks may be skipped' : 'Shown in the history'} />
          </label>
        )}

        {error && <p role="alert" className="rounded-md bg-red-50 p-2 text-sm text-red-700 dark:bg-red-900/30 dark:text-red-200">{error}</p>}
        {result && (
          <div role="status" className="space-y-2 text-sm">
            <p>Promotion to <strong>{result.stage}</strong>: <PromotionBadge status={result.status} /></p>
            {result.waiting_for?.length > 0 && <p className="text-gray-600 dark:text-gray-300">Waiting for {result.waiting_for.join(', ')}.</p>}
          </div>
        )}
      </form>
    </Drawer>
  );
}

// ---- stage details ------------------------------------------------------------

// ProjectInStage: a project's current build in a stage, and its rollback.
function ProjectInStage({ project, stage, lifecycle, canRollBack, onChange }) {
  const { name, current, previous } = project;
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState('');
  const [error, setError] = useState('');
  const rollback = async (e) => {
    e.preventDefault();
    setError('');
    try {
      await lifecyclesService.rollback(lifecycle.id, stage.name, { build: name, reason: reason.trim() });
      setOpen(false);
      setReason('');
      onChange();
    } catch (err) {
      setError(err.message);
    }
  };
  return (
    <li className="rounded-lg border border-gray-200 p-3 dark:border-gray-700">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="break-words font-semibold text-gray-900 dark:text-white">{buildLabel(current.build)} {current.build.version && <span className="font-normal text-gray-500">{current.build.version}</span>}</p>
          <p className="text-xs text-gray-500">Since {when(current.since)} · {current.kind === 'promote' ? 'promoted' : current.kind}</p>
          {previous && <p className="mt-1 text-xs text-gray-500">Before: {buildLabel(previous.build)}</p>}
        </div>
        {canRollBack && previous && !open && (
          <button type="button" className={`${button} shrink-0`} onClick={() => setOpen(true)} aria-label={`Roll back ${name} in ${stage.name}`}>
            <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" /> Roll back
          </button>
        )}
      </div>
      {open && (
        <form onSubmit={rollback} className="mt-3 space-y-2" aria-label={`Roll back ${name}`}>
          <p className="text-sm text-gray-700 dark:text-gray-200">
            {buildLabel(previous.build)} becomes current again. {buildLabel(current.build)} leaves {stage.name} and the stages after it.
          </p>
          <label className="block text-sm font-medium text-gray-700 dark:text-gray-200">Reason
            <input className={`${input} mt-1`} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Boot loop on rev B" />
          </label>
          <div className="flex gap-2">
            <button type="submit" className={danger} disabled={!reason.trim()}>Roll back to #{previous.build.number}</button>
            <button type="button" className={button} onClick={() => setOpen(false)}>Cancel</button>
          </div>
        </form>
      )}
      {error && <p role="alert" className="mt-2 text-sm text-red-600">{error}</p>}
    </li>
  );
}

const SEARCH_FROM = 6; // projects in a stage before a search box helps

export function StagePanel({ column, lifecycle, previousName, onClose, onChange }) {
  const { stage, pending, projects } = column;
  // Rolling a stage back: artifact admins and admins. Cancelling a promotion:
  // whoever may promote.
  const { can } = useCurrentUser();
  const canRollBack = can(ACCESS.MANAGE_REPOSITORIES);
  const canCancel = can(ACCESS.CONTRIBUTE);
  const [query, setQuery] = useState('');
  const [error, setError] = useState('');
  const shown = projects.filter((p) => p.name.toLowerCase().includes(query.trim().toLowerCase()));

  const cancel = async (p) => {
    setError('');
    try {
      await lifecyclesService.cancel(p.id);
      onChange();
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <Drawer title={`Stage ${stage.name}`} subtitle={lifecycle.name} onClose={onClose}>
      <section aria-label="In this stage">
        <h3 className={sectionTitle}>In this stage</h3>
        {projects.length === 0 && <p className="mt-2 text-sm text-gray-500">No build has entered this stage yet.</p>}
        {projects.length >= SEARCH_FROM && (
          <div className="relative mt-2">
            <Search className="absolute left-2.5 top-2.5 h-3.5 w-3.5 text-gray-400" aria-hidden="true" />
            <input type="search" className={`${input} pl-8`} value={query} onChange={(e) => setQuery(e.target.value)}
              placeholder={`Search ${projects.length} projects`} aria-label={`Search projects in ${stage.name}`} />
          </div>
        )}
        {projects.length > 0 && (
          <ul aria-label={`Projects in ${stage.name}`} className="mt-2 space-y-2">
            {shown.map((p) => (
              <ProjectInStage key={p.name} project={p} stage={stage} lifecycle={lifecycle} canRollBack={canRollBack} onChange={onChange} />
            ))}
          </ul>
        )}
        {projects.length > 0 && shown.length === 0 && <p className="mt-2 text-sm text-gray-500">No project matches “{query.trim()}”.</p>}
        {column.project_count > projects.length && (
          <p className="mt-2 text-xs text-gray-500">The latest {projects.length} of {column.project_count} projects. Choose a project on the page to see another one.</p>
        )}
        {stage.views?.length > 0 && <p className="mt-2 text-xs text-gray-500">Served by {stage.views.map((v) => v.name).join(', ')}</p>}
      </section>

      <section aria-label="Gate rules">
        <h3 className={sectionTitle}>Gate</h3>
        <ul className="mt-2 list-disc space-y-1 pl-5 text-sm text-gray-700 dark:text-gray-200">
          {gateRules(stage, previousName, { full: true }).map((r) => <li key={r.kind}>{r.label}</li>)}
        </ul>
      </section>

      {pending.length > 0 && (
        <section aria-label="Waiting at the gate">
          <h3 className={sectionTitle}>Waiting at the gate</h3>
          <ul className="mt-2 space-y-3">
            {pending.map((p) => (
              <li key={p.id} className="rounded-lg border border-amber-200 p-3 dark:border-amber-800">
                <div className="flex items-center justify-between">
                  <span className="font-medium">{buildLabel(p.build)}</span>
                  {canCancel && (
                    <button type="button" className="text-xs text-gray-500 hover:text-red-600" onClick={() => cancel(p)}
                      aria-label={`Cancel promotion of ${buildLabel(p.build)} to ${stage.name}`}>Cancel</button>
                  )}
                </div>
                <p className="mb-2 text-xs text-gray-500">Asked by {p.requested_by?.name || 'automation'} · {ago(p.created_at)}</p>
                <GateChecklist checks={p.checks.filter((c) => c.status !== 'pass')} />
              </li>
            ))}
          </ul>
          {waitingCount(column) > pending.length && (
            <p className="mt-2 text-xs text-gray-500">The newest {pending.length} of {waitingCount(column)} waiting promotions.</p>
          )}
        </section>
      )}

      {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
    </Drawer>
  );
}

// ---- approvals ----------------------------------------------------------------

function Decide({ promotion, onDone }) {
  const [comment, setComment] = useState('');
  const [error, setError] = useState('');
  const label = `${buildLabel(promotion.build)} to ${promotion.stage}`;
  const decide = async (decision) => {
    setError('');
    try {
      await lifecyclesService.decide(promotion.id, decision, comment.trim());
      onDone();
    } catch (e) {
      setError(e.message);
    }
  };
  return (
    <div className="mt-3 space-y-2">
      <input className={input} value={comment} onChange={(e) => setComment(e.target.value)} placeholder="Comment (optional)" aria-label={`Comment on ${label}`} />
      <div className="flex gap-2">
        <button type="button" className={primary} onClick={() => decide('approve')} aria-label={`Approve ${label}`}>Approve</button>
        <button type="button" className={button} onClick={() => decide('reject')} aria-label={`Reject ${label}`}>Reject</button>
      </div>
      {error && <p role="alert" className="text-xs text-red-600">{error}</p>}
    </div>
  );
}

// ApprovalsInbox is a one-line banner that opens the promotions waiting for
// the signed-in user's decision.
export function ApprovalsInbox({ refreshKey, onChange }) {
  const [list, setList] = useState([]);
  const [open, setOpen] = useState(false);
  const load = React.useCallback(() => lifecyclesService.awaitingMe().then(setList).catch(() => setList([])), []);
  useEffect(() => { load(); }, [load, refreshKey]);
  useEffect(() => { if (open && list.length === 0) setOpen(false); }, [open, list.length]);
  if (!list.length) return null;
  return (
    <>
      <button type="button" onClick={() => setOpen(true)}
        className="flex w-full items-center gap-3 rounded-xl border border-blue-200 bg-blue-50 px-4 py-2.5 text-left text-sm text-blue-900 hover:bg-blue-100 dark:border-blue-800 dark:bg-blue-900/30 dark:text-blue-100">
        <Inbox className="h-4 w-4 shrink-0" aria-hidden="true" />
        <span className="flex-1">
          <strong>{list.length}</strong> promotion{list.length > 1 ? 's' : ''} waiting for your approval
        </span>
        <span className="font-medium">Review</span>
      </button>
      {open && (
        <Drawer title="Your approvals" subtitle="Promotions that wait for your decision" onClose={() => setOpen(false)}>
          <ul className="space-y-4" aria-label="Awaiting my approval">
            {list.map((p) => (
              <li key={p.id} className="rounded-lg border border-gray-200 p-4 dark:border-gray-700">
                <p className="font-semibold text-gray-900 dark:text-white">{buildLabel(p.build)} → {p.stage}</p>
                <p className="mb-3 text-xs text-gray-500">{p.lifecycle} · asked by {p.requested_by?.name || 'automation'} · {ago(p.created_at)}</p>
                <GateChecklist checks={p.checks} />
                <Decide promotion={p} onDone={() => { load(); onChange(); }} />
              </li>
            ))}
          </ul>
        </Drawer>
      )}
    </>
  );
}
