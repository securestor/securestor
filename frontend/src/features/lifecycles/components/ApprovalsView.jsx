import React, { useCallback, useEffect, useRef, useState } from 'react';
import { ChevronDown, ChevronRight, Search } from 'lucide-react';
import { lifecyclesService, APPROVALS_PAGE, ago, buildLabel } from '../lifecyclesService';
import { GateChecklist, button, input, primary, when } from './ui';

// The promotions that wait for the signed-in user's decision, the longest
// waiting first. Several can be decided at once, with one comment.

const failing = (p) => p.checks.filter((c) => c.status === 'fail' || c.status === 'warn' || c.status === 'overridden');
const AT_ONCE = 4; // decisions sent at the same time

function Row({ promotion: p, selected, onSelect, error }) {
  const [open, setOpen] = useState(false);
  const label = `${buildLabel(p.build)} to ${p.stage}`;
  const attention = failing(p);
  return (
    <li className="px-4 py-3">
      <div className="flex items-start gap-3">
        <input type="checkbox" className="mt-1" checked={selected} onChange={onSelect} aria-label={`Select ${label}`} />
        <div className="min-w-0 flex-1">
          <p className="break-words font-medium text-gray-900 dark:text-white">{buildLabel(p.build)} → {p.stage}</p>
          <p className="text-xs text-gray-500 dark:text-gray-400">
            {p.lifecycle}{p.team && <> · {p.team}</>} · asked by {p.requested_by?.name || 'automation'} · <span title={when(p.created_at)}>{ago(p.created_at)}</span>
          </p>
          {p.reason && <p className="mt-1 text-xs text-gray-600 dark:text-gray-300">“{p.reason}”</p>}
          {p.kind === 'override' && <p className="mt-1 text-xs font-medium text-purple-700 dark:text-purple-300">An administrator overrode the gate</p>}
          {error && <p role="alert" className="mt-1 text-xs text-red-600">{error}</p>}
          {open && <div className="mt-3"><GateChecklist checks={p.checks} label={`Checks of ${label}`} /></div>}
        </div>
        <button type="button" onClick={() => setOpen(!open)} aria-expanded={open} aria-label={`${open ? 'Hide' : 'Show'} checks of ${label}`}
          className={`inline-flex shrink-0 items-center gap-1 text-sm hover:underline ${attention.length ? 'text-amber-700 dark:text-amber-300' : 'text-blue-600 dark:text-blue-300'}`}>
          {open ? <ChevronDown className="h-4 w-4" aria-hidden="true" /> : <ChevronRight className="h-4 w-4" aria-hidden="true" />}
          {attention.length ? `${attention.length} to look at` : 'Checks'}
        </button>
      </div>
    </li>
  );
}

export default function ApprovalsView({ search = '', refreshKey, onChange }) {
  const [text, setText] = useState(search); // a notification names the project
  const [q, setQ] = useState(search);
  const [offset, setOffset] = useState(0);
  const [data, setData] = useState(null);
  const [selected, setSelected] = useState(() => new Set());
  const [errors, setErrors] = useState({}); // by promotion
  const [comment, setComment] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [done, setDone] = useState('');

  useEffect(() => { setText(search); setQ(search); }, [search]);
  useEffect(() => {
    const t = setTimeout(() => { setQ(text.trim()); }, 300);
    return () => clearTimeout(t);
  }, [text]);
  useEffect(() => { setOffset(0); }, [q]);

  const latest = useRef(0);
  const load = useCallback(() => {
    latest.current += 1;
    const request = latest.current;
    const mine = (fn) => (v) => { if (request === latest.current) fn(v); };
    return lifecyclesService.awaitingMe({ q, offset })
      .then(mine((d) => {
        setData(d);
        setError('');
        // Only what is on the screen can be decided.
        setSelected((s) => new Set(d.promotions.filter((p) => s.has(p.id)).map((p) => p.id)));
        if (d.promotions.length === 0 && offset > 0) setOffset(Math.max(0, offset - APPROVALS_PAGE));
      }))
      .catch(mine((e) => setError(e.message)));
  }, [q, offset]);
  useEffect(() => { load(); return () => { latest.current += 1; }; }, [load, refreshKey]);

  const list = data?.promotions || [];
  const chosen = list.filter((p) => selected.has(p.id));
  const all = list.length > 0 && chosen.length === list.length;
  const toggle = (id) => setSelected((s) => { const n = new Set(s); if (!n.delete(id)) n.add(id); return n; });

  const decide = async (decision) => {
    setBusy(true);
    setDone('');
    setErrors({});
    const failed = {};
    const queue = [...chosen];
    const total = queue.length;
    const worker = async () => {
      for (let p = queue.shift(); p; p = queue.shift()) {
        try {
          // eslint-disable-next-line no-await-in-loop -- a few at a time, on purpose
          await lifecyclesService.decide(p.id, decision, comment.trim());
        } catch (e) {
          failed[p.id] = e.message;
        }
      }
    };
    await Promise.all(Array.from({ length: AT_ONCE }, worker));
    const bad = Object.keys(failed).length;
    setErrors(failed);
    setDone(`${total - bad} ${decision === 'approve' ? 'approved' : 'rejected'}${bad ? `, ${bad} not` : ''}.`);
    if (!bad) setComment('');
    setBusy(false);
    onChange(); // loads the list and the count again
  };

  return (
    <section aria-label="Approvals" className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative w-full sm:w-64">
          <Search className="absolute left-2.5 top-2.5 h-3.5 w-3.5 text-gray-400" aria-hidden="true" />
          <input type="search" className={`${input} pl-8`} value={text} maxLength={200} onChange={(e) => setText(e.target.value)}
            placeholder="Search projects" aria-label="Search projects" />
        </div>
        {data && <p className="ml-auto text-sm text-gray-500 dark:text-gray-400">{data.total} waiting for your approval</p>}
      </div>
      {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
      <p role="status" className="text-sm text-gray-700 empty:hidden dark:text-gray-200">{done}</p>
      {!data && !error && <p className="text-sm text-gray-500">Loading…</p>}
      {data && list.length === 0 && (
        <p className="rounded-xl border border-dashed border-gray-300 p-8 text-center text-sm text-gray-600 dark:border-gray-600 dark:text-gray-300">
          {q ? 'Nothing that waits for you matches.' : 'Nothing waits for your approval.'}
        </p>
      )}
      {list.length > 0 && (
        <div className="rounded-xl border border-gray-200 bg-white dark:border-gray-700 dark:bg-gray-800">
          <div className="flex flex-wrap items-center gap-2 border-b border-gray-200 px-4 py-2 dark:border-gray-700">
            <label className="mr-2 flex items-center gap-3 text-sm text-gray-700 dark:text-gray-200">
              <input type="checkbox" checked={all} aria-label="Select all on this page"
                onChange={() => setSelected(all ? new Set() : new Set(list.map((p) => p.id)))} />
              {chosen.length ? `${chosen.length} selected` : 'Select all'}
            </label>
            <input className={`${input} !w-auto min-w-[12rem] flex-1`} value={comment} maxLength={2000} onChange={(e) => setComment(e.target.value)}
              placeholder="Comment (optional)" aria-label="Comment" />
            <button type="button" className={primary} disabled={busy || !chosen.length} onClick={() => decide('approve')}>Approve{chosen.length > 1 ? ` ${chosen.length}` : ''}</button>
            <button type="button" className={button} disabled={busy || !chosen.length} onClick={() => decide('reject')}>Reject{chosen.length > 1 ? ` ${chosen.length}` : ''}</button>
          </div>
          <ul aria-label="Awaiting my approval" className="divide-y divide-gray-100 dark:divide-gray-700">
            {list.map((p) => <Row key={p.id} promotion={p} selected={selected.has(p.id)} onSelect={() => toggle(p.id)} error={errors[p.id]} />)}
          </ul>
        </div>
      )}
      {data && data.total > APPROVALS_PAGE && (
        <nav aria-label="Approval pages" className="flex items-center justify-end gap-2 text-sm text-gray-600 dark:text-gray-300">
          <button type="button" className={button} disabled={busy || offset === 0} onClick={() => setOffset(offset - APPROVALS_PAGE)}>Previous</button>
          {offset + 1}–{offset + list.length} of {data.total}
          <button type="button" className={button} disabled={busy || offset + list.length >= data.total} onClick={() => setOffset(offset + APPROVALS_PAGE)}>Next</button>
        </nav>
      )}
    </section>
  );
}
