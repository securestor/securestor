import React, { useCallback, useEffect, useRef, useState } from 'react';
import { ChevronLeft, ChevronRight, Clock, Search } from 'lucide-react';
import { lifecyclesService, PROJECTS_PAGE, ago, buildLabel } from '../lifecyclesService';
import { AtRisk, button, input, when } from './ui';

// Every project and where it is: one row each, with its current build in each
// stage of its lifecycle. The filters are in the URL, so a view can be shared.

const FILTERS = [
  { id: '', label: 'All' },
  { id: 'waiting', label: 'Waiting for approval or checks' },
  { id: 'unreleased', label: 'Newer build not released' },
  { id: 'at_risk', label: 'At risk' },
  { id: 'unassigned', label: 'No team' },
];

function StageCell({ project, stage, onOpen }) {
  const { current } = stage;
  const state = `${current ? `#${current.number}` : 'no build'}${stage.at_risk_since ? ', at risk' : ''}${stage.waiting ? `, ${stage.waiting} waiting` : ''}`;
  return (
    <button type="button" onClick={() => onOpen(stage.name)} aria-label={`${project.name} in ${stage.name}: ${state}`}
      title={current ? `${buildLabel(current)}${current.version ? ` · ${current.version}` : ''} since ${when(stage.since)}` : `No build in ${stage.name}`}
      className={`w-32 rounded-lg border px-2.5 py-1.5 text-left hover:border-blue-400 ${current
        ? 'border-gray-200 bg-white dark:border-gray-600 dark:bg-gray-800'
        : 'border-dashed border-gray-300 dark:border-gray-600'}`}>
      <span className="flex items-center justify-between gap-1 text-xs text-gray-500 dark:text-gray-400">
        <span className="truncate">{stage.name}</span>
        {stage.waiting > 0 && (
          <span className="inline-flex shrink-0 items-center gap-0.5 rounded-full bg-amber-100 px-1.5 text-amber-800 dark:bg-amber-900/40 dark:text-amber-200">
            <Clock className="h-3 w-3" aria-hidden="true" />{stage.waiting}
          </span>
        )}
      </span>
      {current ? (
        <>
          <span className="flex items-center justify-between gap-1">
            <span className="truncate text-sm font-semibold text-gray-900 dark:text-white">#{current.number}</span>
            {stage.at_risk_since && <AtRisk since={stage.at_risk_since} />}
          </span>
          <span className="block truncate text-xs text-gray-500 dark:text-gray-400">{ago(stage.since)}</span>
        </>
      ) : <span className="block pb-4 text-sm text-gray-400 dark:text-gray-500">No build</span>}
    </button>
  );
}

export default function ProjectsOverview({ lifecycles, teams, params, setParams, onOpen, refreshKey }) {
  const q = params.get('q') || '';
  const lifecycle = params.get('in') || '';
  const status = params.get('status') || '';
  const team = params.get('team') || '';
  const page = Math.max(1, Number.parseInt(params.get('page'), 10) || 1);
  const [data, setData] = useState(null);
  const [error, setError] = useState('');
  const [text, setText] = useState(q);

  // A new filter starts at the first page.
  const change = useCallback((next) => setParams((old) => {
    const p = new URLSearchParams(old);
    if (!('page' in next)) p.delete('page');
    Object.entries(next).forEach(([k, v]) => (v ? p.set(k, String(v)) : p.delete(k)));
    return p;
  }, { replace: true }), [setParams]);

  // Search when the typing pauses; follow the URL when it changes otherwise.
  // The timer uses the latest change(), so a filter chosen meanwhile stays.
  const search = useRef(change);
  search.current = change;
  useEffect(() => { setText(q); }, [q]);
  useEffect(() => {
    if (text.trim() === q) return undefined;
    const t = setTimeout(() => search.current({ q: text.trim() }), 300);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps -- only typing starts a search
  }, [text]);

  const latest = useRef(0);
  const load = useCallback(() => {
    latest.current += 1;
    const request = latest.current;
    const mine = (fn) => (v) => { if (request === latest.current) fn(v); };
    lifecyclesService.projects({ q, lifecycle, team, status, offset: (page - 1) * PROJECTS_PAGE })
      .then(mine((d) => { setData(d); setError(''); }))
      .catch(mine((e) => setError(e.message)));
  }, [q, lifecycle, team, status, page]);
  useEffect(() => { load(); }, [load, refreshKey]);
  useEffect(() => {
    const t = setInterval(() => { if (!document.hidden) load(); }, 30000);
    return () => { clearInterval(t); latest.current += 1; };
  }, [load]);

  const pages = Math.max(1, Math.ceil((data?.total || 0) / PROJECTS_PAGE));
  // Projects can go while a later page is open.
  useEffect(() => { if (data && page > pages) change({ page: pages > 1 ? pages : '' }); }, [data, page, pages, change]);
  const filtered = q || lifecycle || team || status;

  return (
    <section aria-label="Projects" className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative w-full sm:w-64">
          <Search className="absolute left-2.5 top-2.5 h-3.5 w-3.5 text-gray-400" aria-hidden="true" />
          <input type="search" className={`${input} pl-8`} value={text} maxLength={200} onChange={(e) => setText(e.target.value)}
            placeholder="Search projects" aria-label="Search projects" />
        </div>
        {lifecycles.length > 1 && (
          <select className={`${input} !w-auto max-w-[14rem]`} value={lifecycle} onChange={(e) => change({ in: e.target.value })} aria-label="Lifecycle">
            <option value="">All lifecycles</option>
            {lifecycles.map((l) => <option key={l.id} value={l.name}>{l.name}</option>)}
          </select>
        )}
        {(teams.length > 0 || team) && (
          <select className={`${input} !w-auto max-w-[14rem]`} value={team} onChange={(e) => change({ team: e.target.value })} aria-label="Team">
            <option value="">All teams</option>
            {team && !teams.some((t) => t.id === team) && <option value={team}>Unknown team</option>}
            {teams.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
          </select>
        )}
        <div role="group" aria-label="Show" className="flex flex-wrap gap-1">
          {FILTERS.filter((f) => f.id !== 'unassigned' || teams.length > 0 || status === f.id).map((f) => (
            <button key={f.id} type="button" aria-pressed={status === f.id} onClick={() => change({ status: f.id })}
              className={`rounded-full px-3 py-1 text-sm ${status === f.id
                ? 'bg-blue-600 text-white'
                : 'bg-gray-100 text-gray-700 hover:bg-gray-200 dark:bg-gray-700 dark:text-gray-200 dark:hover:bg-gray-600'}`}>
              {f.label}
            </button>
          ))}
        </div>
        {data && <p role="status" className="ml-auto text-sm text-gray-500 dark:text-gray-400">{data.total} project{data.total === 1 ? '' : 's'}</p>}
      </div>
      {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
      {!data && !error && <p className="text-sm text-gray-500">Loading…</p>}

      {data && data.total === 0 && (
        <div className="rounded-xl border border-dashed border-gray-300 p-8 text-center text-sm text-gray-600 dark:border-gray-600 dark:text-gray-300">
          {filtered ? (
            <>
              <p>No project matches.</p>
              <button type="button" className={`${button} mt-3`} onClick={() => { setText(''); change({ q: '', in: '', team: '', status: '' }); }}>Clear filters</button>
            </>
          ) : (
            <>
              <p className="font-medium text-gray-900 dark:text-white">No projects yet</p>
              <p className="mt-1">A project appears when a pipeline reports its first build:</p>
              <pre className="mx-auto mt-2 w-fit max-w-full overflow-x-auto rounded-md bg-gray-900 p-3 text-left text-xs text-gray-100">securestor-cli build start NAME --lifecycle {lifecycles[0]?.name || 'LIFECYCLE'}</pre>
            </>
          )}
        </div>
      )}

      {data && data.projects.length > 0 && (
        <div className="overflow-x-auto rounded-xl border border-gray-200 bg-white dark:border-gray-700 dark:bg-gray-800">
          <table className="w-full text-sm" aria-label="Projects">
            <thead className="bg-gray-50 text-left text-xs text-gray-500 dark:bg-gray-900/40 dark:text-gray-400">
              <tr>
                <th scope="col" className="px-4 py-2 font-medium">Project</th>
                <th scope="col" className="px-4 py-2 font-medium">Current build in each stage</th>
                <th scope="col" className="px-4 py-2 font-medium">Newest build</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-100 dark:divide-gray-700">
              {data.projects.map((p) => (
                <tr key={p.name} className="align-top">
                  <th scope="row" className="max-w-[16rem] px-4 py-3 text-left font-normal">
                    <button type="button" onClick={() => onOpen(p)} className="max-w-full break-words text-left font-medium text-blue-700 hover:underline dark:text-blue-300">{p.name}</button>
                    <span className="block truncate text-xs text-gray-500 dark:text-gray-400" title={p.lifecycle}>{p.lifecycle}{p.team && <> · {p.team.name}</>}</span>
                  </th>
                  <td className="px-4 py-3">
                    <div className="flex flex-wrap gap-2">
                      {p.stages.map((s) => <StageCell key={s.id} project={p} stage={s} onOpen={(stage) => onOpen(p, stage)} />)}
                    </div>
                  </td>
                  <td className="whitespace-nowrap px-4 py-3">
                    <span className="text-gray-900 dark:text-white">#{p.latest.number}</span>
                    {p.latest.status !== 'passed' && (
                      <span className="ml-1.5 rounded bg-gray-100 px-1.5 text-[11px] text-gray-600 dark:bg-gray-700 dark:text-gray-300">{p.latest.status}</span>
                    )}
                    <span className="block text-xs text-gray-500 dark:text-gray-400" title={when(p.latest.started_at)}>{ago(p.latest.started_at)}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {pages > 1 && (
        <nav aria-label="Project pages" className="flex items-center justify-end gap-2 text-sm text-gray-600 dark:text-gray-300">
          <button type="button" className={button} disabled={page <= 1} onClick={() => change({ page: page - 1 > 1 ? page - 1 : '' })} aria-label="Previous page">
            <ChevronLeft className="h-4 w-4" aria-hidden="true" />
          </button>
          Page {page} of {pages}
          <button type="button" className={button} disabled={page >= pages} onClick={() => change({ page: page + 1 })} aria-label="Next page">
            <ChevronRight className="h-4 w-4" aria-hidden="true" />
          </button>
        </nav>
      )}
    </section>
  );
}
