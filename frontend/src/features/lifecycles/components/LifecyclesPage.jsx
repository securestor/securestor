import React, { useCallback, useEffect, useRef, useState } from 'react';
import { History, Layers, Plus, RefreshCw, Settings2 } from 'lucide-react';
import { lifecyclesService, buildLabel, ago, waitingCount } from '../lifecyclesService';
import ReleaseTrack from './ReleaseTrack';
import BuildMatrix from './BuildMatrix';
import LifecycleEditor from './LifecycleEditor';
import { ApprovalsInbox, PromotePanel, StagePanel } from './Panels';
import { PromotionBadge, button, input, primary, sectionTitle, when } from './ui';
import { useCurrentUser } from '../../../hooks/useCurrentUser';
import { ACCESS } from '../../access/screenAccess';

// Lifecycles: the stages builds are promoted through. The page answers two
// questions first: what is in each stage, and what is waiting at which gate.

function HistoryList({ recent }) {
  if (!recent.length) return <p className="text-sm text-gray-500">No promotions yet.</p>;
  return (
    <ol aria-label="Recent promotions" className="relative space-y-4 border-l border-gray-200 pl-5 dark:border-gray-700">
      {recent.map((p) => (
        <li key={p.id} className="relative">
          <span aria-hidden="true" className="absolute -left-[1.6rem] top-1.5 h-2.5 w-2.5 rounded-full bg-gray-300 ring-4 ring-white dark:bg-gray-500 dark:ring-gray-900" />
          <div className="flex flex-wrap items-center gap-2 text-sm">
            <PromotionBadge status={p.status} />
            <span className="font-medium text-gray-900 dark:text-white">{buildLabel(p.build)} → {p.stage}</span>
            {p.kind !== 'promote' && <span className="rounded bg-gray-100 px-1.5 text-xs text-gray-600 dark:bg-gray-700 dark:text-gray-300">{p.kind}</span>}
          </div>
          <p className="text-xs text-gray-500 dark:text-gray-400">
            {p.requested_by?.name || 'automation'} · <span title={when(p.decided_at || p.created_at)}>{ago(p.decided_at || p.created_at)}</span>
            {p.reason && <> · “{p.reason}”</>}
          </p>
        </li>
      ))}
    </ol>
  );
}

function LifecycleView({ id, refreshKey, onChange, onEdit }) {
  const { can } = useCurrentUser();
  const canPromote = can(ACCESS.CONTRIBUTE);
  const [board, setBoard] = useState(null);
  const [error, setError] = useState('');
  const [tab, setTab] = useState('overview');
  const [promoting, setPromoting] = useState(null);
  const [stageOpen, setStageOpen] = useState(null);
  const [loadedAt, setLoadedAt] = useState(null);

  const [project, setProject] = useState(''); // '': every project that shares the lifecycle

  const latest = useRef(0);
  const load = useCallback(() => {
    latest.current += 1;
    const request = latest.current;
    // An answer for the project chosen before does not replace a newer one.
    const mine = (fn) => (v) => { if (request === latest.current) fn(v); };
    return lifecyclesService.board(id, project)
      .then(mine((b) => { setBoard(b); setError(''); setLoadedAt(Date.now()); }))
      .catch(mine((e) => setError(e.message)));
  }, [id, project]);
  useEffect(() => { load(); }, [load, refreshKey]);
  // Keep the board current while the page is open and visible.
  useEffect(() => {
    const t = setInterval(() => { if (!document.hidden) load(); }, 30000);
    return () => clearInterval(t);
  }, [load]);

  if (error && !board) return <p role="alert" className="text-sm text-red-600">{error}</p>;
  if (!board) return <p className="text-sm text-gray-500">Loading…</p>;
  const { lifecycle } = board;
  const changed = () => { load(); onChange(); };
  const stageIndex = stageOpen ? board.stages.findIndex((c) => c.stage.name === stageOpen) : -1;
  const waiting = board.stages.reduce((n, c) => n + waitingCount(c), 0);

  const tabClass = (t) => `inline-flex items-center gap-1.5 border-b-2 px-1 pb-2 text-sm font-medium ${tab === t
    ? 'border-blue-600 text-blue-700 dark:text-blue-300'
    : 'border-transparent text-gray-500 hover:text-gray-800 dark:hover:text-gray-200'}`;

  return (
    <div className="min-w-0 space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 className="text-xl font-semibold text-gray-900 dark:text-white">{lifecycle.name}</h2>
          <p className="text-sm text-gray-500 dark:text-gray-400">
            {lifecycle.description && <>{lifecycle.description} · </>}
            {lifecycle.stages.length} stages{board.projects.length > 1 && <> · {board.projects.length} projects</>} · {board.builds.length} recent builds{waiting > 0 && <> · <span className="text-amber-700 dark:text-amber-300">{waiting} waiting</span></>}
          </p>
        </div>
        <div className="flex items-center gap-2">
          {board.projects.length > 1 && (
            <select className={`${input} max-w-[14rem]`} value={project} onChange={(e) => setProject(e.target.value)} aria-label="Project">
              <option value="">All projects</option>
              {board.projects.map((p) => <option key={p} value={p}>{p}</option>)}
            </select>
          )}
          <button type="button" className={button} onClick={load} aria-label="Refresh" title={loadedAt ? `Updated ${ago(loadedAt)}` : undefined}>
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
          {onEdit && (
            <button type="button" className={button} onClick={() => onEdit(lifecycle)} aria-label={`Edit ${lifecycle.name}`}>
              <Settings2 className="h-3.5 w-3.5" aria-hidden="true" /> Edit
            </button>
          )}
        </div>
      </div>
      {error && <p role="alert" className="text-sm text-red-600">{error}</p>}

      <div role="tablist" aria-label="Lifecycle views" className="flex gap-6 border-b border-gray-200 dark:border-gray-700">
        <button type="button" role="tab" aria-selected={tab === 'overview'} className={tabClass('overview')} onClick={() => setTab('overview')}>
          <Layers className="h-4 w-4" aria-hidden="true" /> Overview
        </button>
        <button type="button" role="tab" aria-selected={tab === 'history'} className={tabClass('history')} onClick={() => setTab('history')}>
          <History className="h-4 w-4" aria-hidden="true" /> History
        </button>
      </div>

      {tab === 'overview' ? (
        <div className="space-y-6">
          <ReleaseTrack board={board} onOpenStage={setStageOpen} />
          <section aria-label="Builds by stage" className="space-y-2">
            <h3 className={sectionTitle}>Builds</h3>
            <BuildMatrix board={board} onPromote={canPromote ? setPromoting : undefined} />
          </section>
        </div>
      ) : (
        <HistoryList recent={board.recent} />
      )}

      {promoting && <PromotePanel build={promoting} lifecycle={lifecycle} onClose={() => setPromoting(null)} onDone={changed} />}
      {stageIndex >= 0 && (
        <StagePanel column={board.stages[stageIndex]} previousName={board.stages[stageIndex - 1]?.stage.name}
          lifecycle={lifecycle} onClose={() => setStageOpen(null)} onChange={changed} />
      )}
    </div>
  );
}

export function LifecyclesPage() {
  // Lifecycles are defined by artifact admins and admins
  const { can } = useCurrentUser();
  const canDefine = can(ACCESS.MANAGE_REPOSITORIES);
  const [lifecycles, setLifecycles] = useState([]);
  const [selected, setSelected] = useState(null);
  const [editing, setEditing] = useState(null); // 'new' or a lifecycle
  const [error, setError] = useState('');
  const [loaded, setLoaded] = useState(false);
  const [refreshKey, setRefreshKey] = useState(0);
  const refresh = () => setRefreshKey((k) => k + 1);

  const load = useCallback(() => lifecyclesService.list()
    .then((list) => {
      setLifecycles(list);
      setSelected((s) => (s && list.some((l) => l.id === s) ? s : list[0]?.id || null));
    })
    .catch((e) => setError(e.message))
    .finally(() => setLoaded(true)), []);
  useEffect(() => { load(); }, [load]);

  return (
    <div className="space-y-5 p-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold text-gray-900 dark:text-white">Lifecycles</h1>
          <p className="mt-1 max-w-2xl text-sm text-gray-600 dark:text-gray-300">
            Builds move from stage to stage. Each stage has a gate in front of it, and every promotion, override and rollback is recorded.
          </p>
        </div>
        {canDefine && (
          <button type="button" onClick={() => setEditing('new')} className={primary}>
            <Plus className="h-4 w-4" aria-hidden="true" /> New lifecycle
          </button>
        )}
      </div>
      {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
      <ApprovalsInbox refreshKey={refreshKey} onChange={refresh} />

      {loaded && lifecycles.length === 0 ? (
        <div className="rounded-xl border border-dashed border-gray-300 p-10 text-center dark:border-gray-600">
          <Layers className="mx-auto h-8 w-8 text-gray-400" aria-hidden="true" />
          <p className="mt-3 font-medium text-gray-900 dark:text-white">No lifecycles yet</p>
          <p className="mx-auto mt-1 max-w-md text-sm text-gray-500">
            A lifecycle is the path a product's builds take, such as dev, QA and release.{' '}
            {canDefine
              ? <>Create one, then report builds with <code>--lifecycle</code>.</>
              : 'An artifact administrator can create one.'}
          </p>
          {canDefine && (
            <button type="button" onClick={() => setEditing('new')} className={`${primary} mt-4`}>
              <Plus className="h-4 w-4" aria-hidden="true" /> Create a lifecycle
            </button>
          )}
        </div>
      ) : (
        <div className="flex flex-col gap-6 lg:flex-row">
          {lifecycles.length > 1 && (
            <nav aria-label="Lifecycles" className="lg:w-56 lg:shrink-0">
              <ul className="flex gap-2 overflow-x-auto lg:flex-col lg:gap-1">
                {lifecycles.map((l) => (
                  <li key={l.id}>
                    <button type="button" aria-current={selected === l.id ? 'page' : undefined} onClick={() => setSelected(l.id)}
                      className={`w-full whitespace-nowrap rounded-lg px-3 py-2 text-left text-sm ${selected === l.id
                        ? 'bg-blue-50 font-medium text-blue-800 dark:bg-blue-900/40 dark:text-blue-100'
                        : 'text-gray-700 hover:bg-gray-100 dark:text-gray-300 dark:hover:bg-gray-800'}`}>
                      {l.name}
                      <span className="block text-xs font-normal text-gray-500 dark:text-gray-400">{l.stages.map((s) => s.name).join(' → ')}</span>
                    </button>
                  </li>
                ))}
              </ul>
            </nav>
          )}
          {selected && (
            <div className="min-w-0 flex-1">
              <LifecycleView key={selected} id={selected} refreshKey={refreshKey} onChange={refresh} onEdit={canDefine ? (l) => setEditing(l) : undefined} />
            </div>
          )}
        </div>
      )}

      {editing && (
        <LifecycleEditor
          key={editing === 'new' ? 'new' : editing.id}
          lifecycle={editing === 'new' ? null : editing}
          onClose={() => setEditing(null)}
          onSaved={(l) => { setEditing(null); setSelected(l.id); load(); refresh(); }}
          onDeleted={() => { setEditing(null); setSelected(null); load(); }}
        />
      )}
    </div>
  );
}

export default LifecyclesPage;
