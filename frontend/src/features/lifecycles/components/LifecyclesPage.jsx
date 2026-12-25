import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { History, Layers, Plus, RefreshCw, Search, Settings2 } from 'lucide-react';
import { lifecyclesService, ago, waitingCount } from '../lifecyclesService';
import ReleaseTrack from './ReleaseTrack';
import BuildMatrix from './BuildMatrix';
import HistoryList from './HistoryList';
import ProjectsOverview from './ProjectsOverview';
import LifecycleEditor from './LifecycleEditor';
import ApprovalsView from './ApprovalsView';
import TeamsView from './TeamsView';
import { PromotePanel, StagePanel } from './Panels';
import { button, input, primary, sectionTitle } from './ui';
import { useCurrentUser } from '../../../hooks/useCurrentUser';
import { ACCESS } from '../../access/screenAccess';

// Lifecycles: the stages builds are promoted through. The page opens on every
// project and where it is; one lifecycle shows what is in each stage and what
// is waiting at which gate. The URL says what is open, so it can be shared:
//
//   /lifecycles?q=&in=LIFECYCLE&team=&status=&page=      the projects
//   /lifecycles?view=approvals&q=                        what waits for me
//   /lifecycles?view=teams
//   /lifecycles?lifecycle=NAME&project=NAME&stage=NAME   one lifecycle

function LifecycleView({ id, project, stage: stageOpen, onNavigate, refreshKey, onChange, onEdit }) {
  const { can } = useCurrentUser();
  const canPromote = can(ACCESS.CONTRIBUTE);
  const [board, setBoard] = useState(null);
  const [shownProject, setShownProject] = useState(''); // of the board on the screen
  const [error, setError] = useState('');
  const [tab, setTab] = useState('overview');
  const [promoting, setPromoting] = useState(null);
  const setStageOpen = (stage) => onNavigate({ stage });
  const [loadedAt, setLoadedAt] = useState(null);

  const latest = useRef(0);
  const load = useCallback(() => {
    latest.current += 1;
    const request = latest.current;
    // An answer for the project chosen before does not replace a newer one.
    const mine = (fn) => (v) => { if (request === latest.current) fn(v); };
    return lifecyclesService.board(id, project)
      .then(mine((b) => { setBoard(b); setShownProject(project); setError(''); setLoadedAt(Date.now()); }))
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
          {(board.projects.length > 1 || project) && (
            <select className={`${input} max-w-[14rem]`} value={project} onChange={(e) => onNavigate({ project: e.target.value })} aria-label="Project">
              <option value="">All projects</option>
              {project && !board.projects.includes(project) && <option value={project}>{project}</option>}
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
            <div className="flex items-center justify-between">
              <h3 className={sectionTitle}>Builds</h3>
              {(project || board.projects.length === 1) && (
                <Link to={`/builds?name=${encodeURIComponent(project || board.projects[0])}`} className="text-sm text-blue-600 hover:underline dark:text-blue-300">
                  All builds of {project || board.projects[0]}
                </Link>
              )}
            </div>
            <BuildMatrix board={board} onPromote={canPromote ? setPromoting : undefined} />
          </section>
        </div>
      ) : (
        <HistoryList key={board.lifecycle.id + shownProject} recent={board.recent} lifecycleId={lifecycle.id} project={shownProject} />
      )}

      {promoting && <PromotePanel build={promoting} lifecycle={lifecycle} onClose={() => setPromoting(null)} onDone={changed} />}
      {stageIndex >= 0 && (
        <StagePanel column={board.stages[stageIndex]} previousName={board.stages[stageIndex - 1]?.stage.name}
          lifecycle={lifecycle} onClose={() => setStageOpen(null)} onChange={changed} />
      )}
    </div>
  );
}

const VIEWS = [
  { id: 'projects', label: 'Projects' },
  { id: 'approvals', label: 'Approvals' },
  { id: 'lifecycles', label: 'Lifecycles' },
  { id: 'teams', label: 'Teams' },
];

const SEARCH_FROM = 8; // lifecycles before a search box helps

export function LifecyclesPage() {
  // Lifecycles are defined by artifact admins and admins
  const { can } = useCurrentUser();
  const canDefine = can(ACCESS.MANAGE_REPOSITORIES);
  const [lifecycles, setLifecycles] = useState([]);
  const [editing, setEditing] = useState(null); // 'new' or a lifecycle
  const [error, setError] = useState('');
  const [loaded, setLoaded] = useState(false);
  const [refreshKey, setRefreshKey] = useState(0);
  const refresh = () => setRefreshKey((k) => k + 1);

  const load = useCallback(() => lifecyclesService.list()
    .then(setLifecycles)
    .catch((e) => setError(e.message))
    .finally(() => setLoaded(true)), []);
  useEffect(() => { load(); }, [load]);

  const [params, setParams] = useSearchParams();
  const wanted = params.get('lifecycle') || '';
  const view = wanted ? 'lifecycles' : VIEWS.find((v) => v.id === params.get('view'))?.id || 'projects';
  const one = view === 'lifecycles';
  const selected = wanted ? lifecycles.find((l) => l.name === wanted || l.id === wanted) : lifecycles[0];
  const project = params.get('project') || '';
  const open = (next) => setParams(Object.fromEntries(Object.entries(next).filter(([, v]) => v)));
  // A step within the lifecycle: another project closes the stage's panel.
  const navigate = (next) => open({ lifecycle: selected.name, project, ...next });
  // How much waits for me, and the teams to filter by.
  const [waiting, setWaiting] = useState(0);
  const [teams, setTeams] = useState([]);
  useEffect(() => {
    const count = () => { if (!document.hidden) lifecyclesService.awaitingMe({ limit: 1 }).then((d) => setWaiting(d.total)).catch(() => {}); };
    count();
    lifecyclesService.teams().then(setTeams).catch(() => {});
    const t = setInterval(count, 60000);
    return () => clearInterval(t);
  }, [refreshKey]);
  const [find, setFind] = useState('');
  const listed = lifecycles.filter((l) => l.name.toLowerCase().includes(find.trim().toLowerCase()));

  const viewClass = (active) => `border-b-2 px-1 pb-2 text-sm font-medium ${active
    ? 'border-blue-600 text-blue-700 dark:text-blue-300'
    : 'border-transparent text-gray-500 hover:text-gray-800 dark:hover:text-gray-200'}`;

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
        <>
          <nav aria-label="Views" className="flex gap-6 border-b border-gray-200 dark:border-gray-700">
            {VIEWS.map((v) => (
              <button key={v.id} type="button" aria-current={view === v.id ? 'page' : undefined} className={viewClass(view === v.id)}
                onClick={() => { if (view !== v.id) open(v.id === 'projects' ? {} : { view: v.id }); }}>
                {v.label}{' '}
                {v.id === 'approvals' && waiting > 0 && (
                  <span className="ml-0.5 rounded-full bg-amber-100 px-1.5 text-xs font-semibold text-amber-800 dark:bg-amber-900/40 dark:text-amber-200">{waiting}</span>
                )}
              </button>
            ))}
          </nav>
          {view === 'approvals' && <ApprovalsView search={params.get('q') || ''} refreshKey={refreshKey} onChange={refresh} />}
          {view === 'teams' && <TeamsView canDefine={canDefine} onChange={refresh} onOpenProjects={(t) => open({ team: t.id })} />}
          {view === 'projects' && loaded && (
            <ProjectsOverview lifecycles={lifecycles} teams={teams} params={params} setParams={setParams} refreshKey={refreshKey}
              onOpen={(p, stage) => open({ lifecycle: p.lifecycle, project: p.name, stage })} />
          )}
          {one && (
            <div className="flex flex-col gap-6 lg:flex-row">
              {lifecycles.length > 1 && (
                <nav aria-label="Lifecycles" className="lg:w-56 lg:shrink-0">
                  {lifecycles.length >= SEARCH_FROM && (
                    <div className="relative mb-2">
                      <Search className="absolute left-2.5 top-2.5 h-3.5 w-3.5 text-gray-400" aria-hidden="true" />
                      <input type="search" className={`${input} pl-8`} value={find} onChange={(e) => setFind(e.target.value)}
                        placeholder={`Search ${lifecycles.length} lifecycles`} aria-label="Search lifecycles" />
                    </div>
                  )}
                  <ul className="flex gap-2 overflow-x-auto lg:max-h-[70vh] lg:flex-col lg:gap-1 lg:overflow-y-auto">
                    {listed.map((l) => (
                      <li key={l.id}>
                        <button type="button" aria-current={selected?.id === l.id ? 'page' : undefined} onClick={() => open({ lifecycle: l.name })}
                          className={`w-full whitespace-nowrap rounded-lg px-3 py-2 text-left text-sm ${selected?.id === l.id
                            ? 'bg-blue-50 font-medium text-blue-800 dark:bg-blue-900/40 dark:text-blue-100'
                            : 'text-gray-700 hover:bg-gray-100 dark:text-gray-300 dark:hover:bg-gray-800'}`}>
                          <span className="block truncate" title={l.name}>{l.name}</span>
                          <span className="block truncate text-xs font-normal text-gray-500 dark:text-gray-400">{l.stages.map((s) => s.name).join(' → ')}</span>
                        </button>
                      </li>
                    ))}
                  </ul>
                  {listed.length === 0 && <p className="px-3 text-sm text-gray-500">No lifecycle matches.</p>}
                </nav>
              )}
              {selected && (
                <div className="min-w-0 flex-1">
                  <LifecycleView key={selected.id} id={selected.id} project={project} stage={params.get('stage') || ''} onNavigate={navigate}
                    refreshKey={refreshKey} onChange={refresh} onEdit={canDefine ? (l) => setEditing(l) : undefined} />
                </div>
              )}
              {loaded && !selected && (
                <p className="text-sm text-gray-600 dark:text-gray-300">There is no lifecycle named “{wanted}”. It may have been renamed or deleted.</p>
              )}
            </div>
          )}
        </>
      )}

      {editing && (
        <LifecycleEditor
          key={editing === 'new' ? 'new' : editing.id}
          lifecycle={editing === 'new' ? null : editing}
          onClose={() => setEditing(null)}
          onSaved={(l) => { setEditing(null); load().then(() => open({ lifecycle: l.name })); refresh(); }}
          onDeleted={() => { setEditing(null); open({ view: 'lifecycles' }); load(); }}
        />
      )}
    </div>
  );
}

export default LifecyclesPage;
