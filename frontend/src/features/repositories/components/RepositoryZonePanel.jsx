import React, { useCallback, useEffect, useState } from 'react';
import { useToast } from '../../../context/ToastContext';
import { useCurrentUser } from '../../../hooks/useCurrentUser';
import { useTranslation } from '../../../hooks/useTranslation';
import { formatBytes } from '../../../utils/formatters';
import { ACCESS } from '../../access/screenAccess';
import { useZones, zonesService } from '../zonesService';
import { ZoneBadge, zoneFacts } from './ZoneBadge';
import ZoneChoice from './ZoneChoice';

const WAITING = ['servers', 'unreachable', 'damaged', 'uploads', 'old_files', 'copies', 'error'];

const MoveState = ({ move }) => {
  const { t } = useTranslation('repositories');
  if (!move || move.state === 'replaced') return null;
  const open = move.state === 'open';
  const total = move.files_moved + (move.files_left || 0);
  const percent = total ? Math.floor((move.files_moved / total) * 100) : 0;
  const values = { from: move.from_name, to: move.to_name, files: move.files_moved.toLocaleString(), size: formatBytes(move.bytes_moved || 0, 1), left: (move.files_left || 0).toLocaleString() };
  return (
    <div role="status" className="space-y-2 rounded-lg border border-gray-200 bg-gray-50 p-4 text-sm text-gray-700">
      <p className="font-medium text-gray-900">{open ? t('zones.moving', values) : t('zones.moved', { ...values, when: new Date(move.finished_at).toLocaleString() })}</p>
      {open && move.files_left != null && (
        <div role="progressbar" aria-label={t('zones.progress')} aria-valuemin={0} aria-valuemax={100} aria-valuenow={percent} className="h-2 overflow-hidden rounded-full bg-gray-200">
          <div className="h-full bg-blue-600" style={{ width: `${percent}%` }} />
        </div>
      )}
      <p>{t('zones.movedFiles', values)}{open && move.files_left > 0 && ` ${t('zones.filesLeft', values)}`}</p>
      {open && move.waiting_for && <p className="text-amber-800">{t(`zones.waiting.${WAITING.includes(move.waiting_for) ? move.waiting_for : 'error'}`)}</p>}
      {open && <p>{t('zones.usable')}</p>}
    </div>
  );
};

// RepositoryZonePanel shows where the files of a repository are kept, and
// moves them to another storage zone while the repository is in use.
export const RepositoryZonePanel = ({ repository, onMoved }) => {
  const { t } = useTranslation('repositories');
  const { showError, showSuccess } = useToast();
  const { can, isSuperAdmin } = useCurrentUser();
  const canManage = can(ACCESS.MANAGE_REPOSITORIES);
  const { zones, failed: noZones } = useZones(canManage);
  const [state, setState] = useState(null);
  const [failed, setFailed] = useState(false);
  const [target, setTarget] = useState('');
  const [reason, setReason] = useState('');
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    try {
      setState(await zonesService.ofRepository(repository.id));
      setFailed(false);
    } catch {
      setFailed(true);
    }
  }, [repository.id]);
  useEffect(() => { load(); }, [load]);
  const moving = state?.move?.state === 'open';
  useEffect(() => {
    if (!moving) return undefined;
    const timer = setInterval(load, 5000);
    return () => clearInterval(timer);
  }, [moving, load]);

  if (!state) {
    return failed ? (
      <div role="alert" className="rounded-lg border border-gray-200 bg-white p-6 text-sm text-gray-700">
        <p>{t('zones.loadFailed')}</p>
        <button type="button" onClick={load} className="mt-2 font-medium underline">{t('zones.retry')}</button>
      </div>
    ) : <p className="p-6 text-sm text-gray-600">{t('zones.loading')}</p>;
  }

  const { zone } = state;
  const others = zones.filter((z) => z.allowed && z.id !== zone.id);
  const next = others.find((z) => z.id === target);
  const locked = zone.confined && !isSuperAdmin;
  const move = async (e) => {
    e.preventDefault();
    setSaving(true);
    try {
      setState(await zonesService.move(repository.id, target, reason.trim()));
      setTarget('');
      setReason('');
      showSuccess(t('zones.moveStarted'));
      onMoved?.();
    } catch (err) {
      showError(err.message || t('zones.moveFailed'));
    } finally {
      setSaving(false);
    }
  };

  return (
    <section className="space-y-6 rounded-lg border border-gray-200 bg-white p-6">
      <div>
        <h3 className="text-base font-semibold text-gray-900">{t('zones.repoTitle')}</h3>
        <div className="mt-2 flex flex-wrap items-center gap-2 text-sm text-gray-600"><ZoneBadge zone={zone} /><span>{zoneFacts(t, zone)}</span></div>
        {repository.repository_type === 'remote' && <p className="mt-2 text-sm text-gray-600">{t('zones.remoteHint')}</p>}
        {failed && <p role="alert" className="mt-2 text-sm text-red-700">{t('zones.loadFailed')}</p>}
      </div>
      <MoveState move={state.move} />
      {canManage && locked && <p className="text-sm text-gray-700">{t('zones.locked')}</p>}
      {canManage && noZones && <p role="alert" className="text-sm text-red-700">{t('zones.listFailed')}</p>}
      {canManage && !locked && others.length > 0 && (
        <form onSubmit={move} className="space-y-4 border-t border-gray-200 pt-6">
          <ZoneChoice zones={others} value={target} onChange={setTarget} legend={t('zones.moveTo')} disabled={saving} />
          {next && (
            <div className="space-y-3 rounded-md border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900">
              <p>{t('zones.moveNote')}</p>
              {next.remote && !zone.remote && <p>{t('zones.toCloud')}</p>}
              {next.confined && <p>{t('zones.toConfined')}</p>}
              {zone.remote && <p>{t('zones.versions')}</p>}
              {zone.confined && (
                <label className="block">
                  <span className="mb-1 block font-medium">{t('zones.reason')}</span>
                  <input required maxLength={1000} value={reason} onChange={(e) => setReason(e.target.value)} className="w-full rounded-md border border-gray-300 bg-white px-3 py-1.5 text-gray-900" />
                </label>
              )}
              <button type="submit" disabled={saving} className="rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50">
                {t('zones.move', { zone: next.name })}
              </button>
            </div>
          )}
        </form>
      )}
    </section>
  );
};

export default RepositoryZonePanel;
