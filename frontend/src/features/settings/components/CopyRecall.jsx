import React, { useCallback, useEffect, useRef, useState } from 'react';
import { CheckCircle2, Download, Loader2, Undo2, XCircle } from 'lucide-react';
import { useToast } from '../../../context/ToastContext';
import { useTranslation } from '../../../hooks/useTranslation';
import { confirmAction } from '../../../components/common/ConfirmDialog/confirmAction';
import { copiesService } from '../copiesService';

const STATE_ICON = { open: Loader2, done: CheckCircle2, cancelled: XCircle };
const STATE_COLOR = { open: 'text-blue-700 dark:text-blue-300', done: 'text-green-700 dark:text-green-300', cancelled: 'text-gray-600 dark:text-gray-400' };
const buttonClass =
  'inline-flex items-center gap-2 rounded-lg border border-gray-300 px-3 py-1.5 text-sm font-medium text-gray-700 hover:bg-gray-50 disabled:opacity-50 dark:border-gray-600 dark:text-gray-200 dark:hover:bg-gray-700';

const Target = ({ target, t }) => (
  <li>
    <span className="font-medium text-gray-900 dark:text-white">{target.name}</span>{' '}
    <span className="break-all text-gray-500 dark:text-gray-400">{target.location}</span>
    <span className="block text-gray-700 dark:text-gray-300">
      {target.done ? t('copies.targetDone', { files: target.files_removed, versions: target.older_versions_removed }) : target.error}
    </span>
    {target.done && target.older_versions === 'not_checked' && (
      <span className="block text-amber-800 dark:text-amber-300">{t('copies.versionsUnknown')}</span>
    )}
    {target.note && <span className="block text-amber-800 dark:text-amber-300">{target.note}</span>}
  </li>
);

// CopyRecall removes copies that were already made, of one repository or of
// the whole organisation, and shows the receipts. copied says that copying is
// still on, so nothing can be recalled.
export const CopyRecall = ({ repositoryId, copied }) => {
  const { t } = useTranslation('replication');
  const { showError } = useToast();
  const [recalls, setRecalls] = useState(null);
  const [forbidden, setForbidden] = useState(false);
  const [busy, setBusy] = useState(false);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);

  const load = useCallback(async () => {
    try {
      const response = await copiesService.recalls(repositoryId);
      if (mounted.current) setRecalls(response?.recalls || []);
    } catch (err) {
      if (!mounted.current) return;
      if (err.status === 403) setForbidden(true);
      else setRecalls((old) => old || []);
    }
  }, [repositoryId]);

  useEffect(() => { load(); }, [load]);

  const open = recalls?.find((r) => r.state === 'open' && (r.repository_id || null) === (repositoryId || null));
  const anyOpen = Boolean(recalls?.some((r) => r.state === 'open'));
  useEffect(() => {
    if (!anyOpen) return undefined;
    const timer = setInterval(load, 5000);
    return () => clearInterval(timer);
  }, [anyOpen, load]);

  const attempt = async (action, failure) => {
    setBusy(true);
    try {
      await action();
      await load();
    } catch (err) {
      showError(err.message || t(failure));
    } finally {
      if (mounted.current) setBusy(false);
    }
  };

  const recall = async () => {
    if (!(await confirmAction({ action: 'recall', title: t('copies.recallConfirmTitle'), message: t('copies.recallConfirm') }))) return;
    await attempt(() => copiesService.recall(repositoryId), 'copies.recallFailed');
  };

  if (forbidden) return <p className="text-sm text-gray-600 dark:text-gray-400">{t('copies.adminRecall')}</p>;

  return (
    <div>
      <h3 className="text-base font-semibold text-gray-900 dark:text-white">{t('copies.recallTitle')}</h3>
      <p className="mt-1 text-sm text-gray-600 dark:text-gray-400">{t('copies.recallIntro')}</p>
      <div className="mt-3 flex flex-wrap items-center gap-3">
        <button type="button" className={buttonClass} disabled={busy || copied || Boolean(open) || !recalls} onClick={recall}>
          <Undo2 className="h-4 w-4" aria-hidden="true" />
          {t('copies.recallButton')}
        </button>
        {copied && <span className="text-sm text-gray-600 dark:text-gray-400">{t('copies.recallNeedsOff')}</span>}
      </div>

      {recalls?.length > 0 && (
        <ul className="mt-4 divide-y divide-gray-200 rounded-lg border border-gray-200 dark:divide-gray-700 dark:border-gray-700" aria-live="polite">
          {recalls.map((r) => {
            const Icon = STATE_ICON[r.state] || CheckCircle2;
            return (
              <li key={r.id} className="p-4 text-sm">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className={`inline-flex items-center gap-2 font-medium ${STATE_COLOR[r.state] || ''}`}>
                    <Icon className={`h-4 w-4 ${r.state === 'open' ? 'animate-spin' : ''}`} aria-hidden="true" />
                    {t(`copies.state.${r.state}`)}
                  </span>
                  <span className="text-gray-600 dark:text-gray-400">
                    {r.repository_id ? r.repository_name : t('copies.wholeTenant')} · {new Date(r.finished_at || r.created_at).toLocaleString()}
                  </span>
                  {r.has_receipt && (
                    <button type="button" className={buttonClass} disabled={busy}
                      onClick={() => attempt(() => copiesService.downloadReceipt(r.id), 'copies.receiptFailed')}>
                      <Download className="h-4 w-4" aria-hidden="true" />
                      {t('copies.receipt')}
                    </button>
                  )}
                  {r.state === 'open' && (
                    <button type="button" className={buttonClass} disabled={busy}
                      onClick={() => attempt(() => copiesService.cancel(r.id), 'copies.cancelFailed')}>
                      {t('copies.cancel')}
                    </button>
                  )}
                </div>
                {r.state === 'open' && r.waiting_for && (
                  <p className="mt-2 text-amber-800 dark:text-amber-300">{t('copies.waiting', { what: r.waiting_for })}</p>
                )}
                {r.targets?.length > 0 && (
                  <ul className="mt-2 space-y-2">{r.targets.map((target) => <Target key={target.node_id + target.location} target={target} t={t} />)}</ul>
                )}
                {r.state === 'done' && !r.targets?.length && <p className="mt-2 text-gray-600 dark:text-gray-400">{t('copies.noTargets')}</p>}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
};

export default CopyRecall;
