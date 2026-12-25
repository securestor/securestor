import React, { useEffect, useRef, useState } from 'react';
import { lifecyclesService, BOARD_HISTORY, HISTORY_PAGE, buildLabel, ago } from '../lifecyclesService';
import { PromotionBadge, button, when } from './ui';

// Decided promotions, newest first. The board brings the latest ones and keeps
// them current; older ones are loaded when asked for. Give it a key per
// lifecycle and project, so that each starts its own list.
export default function HistoryList({ recent, lifecycleId, project }) {
  const [older, setOlder] = useState([]);
  const [more, setMore] = useState(recent.length >= BOARD_HISTORY);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  // What the board showed before stays in the list when newer ones push it out.
  const seen = useRef(new Map());
  [...recent, ...older].forEach((p) => seen.current.set(p.id, p));
  const all = [...seen.current.values()].sort((a, b) => (a.created_at < b.created_at ? 1 : -1));

  const save = (download) => async () => {
    setError('');
    try {
      await download();
    } catch (e) {
      if (alive.current) setError(e.message);
    }
  };

  const alive = useRef(true);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);
  const load = async () => {
    setLoading(true);
    setError('');
    try {
      const page = await lifecyclesService.history({ lifecycleId, project, before: all[all.length - 1].id });
      if (!alive.current) return;
      setOlder((o) => [...o, ...page]);
      setMore(page.length >= HISTORY_PAGE);
    } catch (e) {
      if (alive.current) setError(e.message);
    } finally {
      if (alive.current) setLoading(false);
    }
  };

  if (!all.length) return <p className="text-sm text-gray-500">No promotions yet.</p>;
  return (
    <div className="space-y-4">
      <ol aria-label="Recent promotions" className="relative space-y-4 border-l border-gray-200 pl-5 dark:border-gray-700">
        {all.map((p) => (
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
              {p.has_proof && (
                <> · <button type="button" className="text-blue-600 hover:underline dark:text-blue-400" onClick={save(() => lifecyclesService.downloadProof(p.id))}
                  aria-label={`Download proof of ${buildLabel(p.build)} to ${p.stage}`}>Signed proof</button></>
              )}
            </p>
          </li>
        ))}
      </ol>
      {all.some((p) => p.has_proof) && (
        <p className="text-xs text-gray-500 dark:text-gray-400">
          A signed proof shows anyone, without access to SecureStor, that these exact files entered the stage.{' '}
          <button type="button" className="text-blue-600 hover:underline dark:text-blue-400" onClick={save(lifecyclesService.downloadProofKeys)}>Download the public keys</button>
        </p>
      )}
      {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
      {more && (
        <button type="button" className={button} onClick={load} disabled={loading}>{loading ? 'Loading…' : 'Show older promotions'}</button>
      )}
    </div>
  );
}
