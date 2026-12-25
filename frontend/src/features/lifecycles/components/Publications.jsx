import React, { useCallback, useEffect, useState } from 'react';
import { Package, Radio } from 'lucide-react';
import { lifecyclesService, ROLLOUT_LABELS, rolloutActions } from '../lifecyclesService';
import { button, input } from './ui';
import { useCurrentUser } from '../../../hooks/useCurrentUser';
import { ACCESS } from '../../access/screenAccess';

// What a stage hands on: releases of the project's product, and updates for devices.

// usePublications loads them once for a stage, by project. While something is still
// being made it looks again.
export function usePublications(lifecycle, stage) {
  const wanted = !!(stage.product_release || stage.ota_channel);
  const [byProject, setByProject] = useState({});
  const [error, setError] = useState('');
  const load = useCallback(async () => {
    if (!wanted) return;
    try {
      const list = await lifecyclesService.publications(lifecycle.id, stage.name);
      const next = {};
      list.forEach((p) => { (next[p.project] ||= []).push(p); });
      setByProject(next);
      setError('');
    } catch (e) {
      setError(e.message);
    }
  }, [wanted, lifecycle.id, stage.name]);
  useEffect(() => { load(); }, [load]);
  const pending = Object.values(byProject).some((l) => l.some((p) => p.status === 'pending'));
  useEffect(() => {
    if (!pending) return undefined;
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, [pending, load]);
  return { byProject, error, reload: load };
}

function RolloutRow({ rollout: r, canManage, onDone }) {
  const [percentage, setPercentage] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const actions = canManage ? rolloutActions(r.status) : [];
  const run = async (action, pct) => {
    setBusy(true);
    setError('');
    try {
      await lifecyclesService.rollout(r.release_id, action, pct);
      setPercentage('');
      await onDone();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };
  const name = `${r.artifact}${r.hw_target ? ` for ${r.hw_target}` : ''}`;
  const setsShare = actions.includes('start') || actions.includes('set_percentage');
  return (
    <li className="space-y-2">
      <p className="break-words text-sm text-gray-800 dark:text-gray-100">
        {name} <span className="text-gray-500">{r.version}</span> · {ROLLOUT_LABELS[r.status] || r.status}{['rolling_out', 'paused'].includes(r.status) && ` ${r.percentage}%`}
      </p>
      <p className="text-xs text-gray-500">
        {r.installed} installed · <span className={r.failed ? 'font-medium text-red-700 dark:text-red-300' : ''}>{r.failed} failed</span> · {r.offered + r.downloaded} on the way
      </p>
      {actions.length > 0 && (
        <div className="flex flex-wrap items-center gap-2">
          {setsShare && (
            <form className="flex items-center gap-2" onSubmit={(e) => { e.preventDefault(); run(actions.includes('start') ? 'start' : 'set_percentage', Number(percentage)); }}>
              <span className="w-20 shrink-0"><input className={input} type="number" min={Math.max(1, r.percentage)} max={100} value={percentage} required
                onChange={(e) => setPercentage(e.target.value)} placeholder={`${r.percentage || 5}%`} aria-label={`Share of devices for ${name}, in percent`} /></span>
              <button type="submit" className={`${button} whitespace-nowrap`} disabled={busy || !percentage}>{actions.includes('start') ? 'Start' : 'Set share'}</button>
            </form>
          )}
          {actions.includes('pause') && <button type="button" className={button} disabled={busy} onClick={() => run('pause')} aria-label={`Pause ${name}`}>Pause</button>}
          {actions.includes('resume') && <button type="button" className={button} disabled={busy} onClick={() => run('resume')} aria-label={`Resume ${name}`}>Resume</button>}
          {actions.includes('complete') && <button type="button" className={button} disabled={busy} onClick={() => run('complete')} aria-label={`Send ${name} to all devices`}>All devices</button>}
        </div>
      )}
      {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
    </li>
  );
}

export function Publications({ list, project, lifecycle, stage, onDone }) {
  const { can } = useCurrentUser();
  const [error, setError] = useState('');
  if (!list?.length) return null;
  const retry = async () => {
    setError('');
    try {
      await lifecyclesService.retryPublication(lifecycle.id, stage.name, project);
      await onDone();
    } catch (e) {
      setError(e.message);
    }
  };
  return (
    <div className="mt-3 space-y-3 border-t border-gray-100 pt-3 dark:border-gray-700">
      {list.map((p) => {
        const Icon = p.kind === 'product' ? Package : Radio;
        const text = p.kind === 'product' && p.products?.length
          ? p.products.map((r) => `${r.product} ${r.version}${r.status === 'withdrawn' ? ' (withdrawn)' : ''}`).join(', ')
          : p.detail;
        return (
          <section key={p.kind} aria-label={p.kind === 'product' ? 'Product release' : 'Device update'} className="flex gap-2">
            <Icon className="mt-0.5 h-4 w-4 shrink-0 text-gray-400" aria-hidden="true" />
            <div className="min-w-0 flex-1">
              <h4 className="text-xs font-semibold text-gray-500 dark:text-gray-400">
                {p.kind === 'product' ? 'Product release' : `Device update${stage.ota_channel ? ` · channel ${stage.ota_channel}` : ''}`}
              </h4>
              {p.status === 'pending' && <p className="text-sm text-gray-500">{p.detail || 'Being made…'}</p>}
              {p.status === 'failed' && (
                <div className="text-sm text-red-700 dark:text-red-300">
                  <p className="break-words">Not made: {p.detail}</p>
                  {can(ACCESS.CONTRIBUTE) && <button type="button" className="mt-1 text-blue-600 hover:underline dark:text-blue-400" onClick={retry}>Try again</button>}
                </div>
              )}
              {p.status === 'skipped' && (
                <p className="text-sm text-gray-500">{p.detail}.{p.kind === 'product' && ' Add it to one under Compliance → Products.'}</p>
              )}
              {p.status === 'done' && (p.kind === 'product' || !p.rollouts?.length) && <p className="break-words text-sm text-gray-800 dark:text-gray-100">{text}</p>}
              {p.rollouts?.length > 0 && (
                <ul className="mt-1 space-y-3">
                  {p.rollouts.map((r) => <RolloutRow key={r.release_id} rollout={r} canManage={can(ACCESS.TENANT_ADMIN)} onDone={onDone} />)}
                </ul>
              )}
            </div>
          </section>
        );
      })}
      {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
    </div>
  );
}
