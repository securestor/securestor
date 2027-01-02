import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { useToast } from '../../../context/ToastContext';
import { useTranslation } from '../../../hooks/useTranslation';
import { confirmAction } from '../../../components/common/ConfirmDialog/confirmAction';
import { repositoryPath } from '../../../routing/dashboardRoutes';
import { copiesService } from '../copiesService';
import CopyRecall from './CopyRecall';

// CopyControl is the organisation's switch for copying files to the storage nodes.
export const CopyControl = () => {
  const { t } = useTranslation('replication');
  const { showError, showSuccess } = useToast();
  const [state, setState] = useState(null);
  const [failed, setFailed] = useState(false);
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    setFailed(false);
    try {
      setState(await copiesService.get());
    } catch {
      setFailed(true);
    }
  }, []);
  useEffect(() => { load(); }, [load]);

  const change = async (enabled) => {
    if (!enabled && !(await confirmAction({ action: 'switchOff', title: t('copies.offTitle'), message: t('copies.offMessage') }))) return;
    setSaving(true);
    try {
      setState(await copiesService.setEnabled(enabled));
      showSuccess(t('copies.saved'));
    } catch (err) {
      showError(err.message || t('copies.saveFailed'));
    } finally {
      setSaving(false);
    }
  };

  return (
    <section aria-label={t('copies.title')} className="mb-6 rounded-lg border border-gray-200 bg-white p-6 shadow-sm dark:border-gray-700 dark:bg-gray-800">
      <h2 className="mb-2 text-xl font-semibold text-gray-900 dark:text-white">{t('copies.title')}</h2>
      <p className="text-sm text-gray-600 dark:text-gray-400">{t('copies.intro')}</p>
      {failed && (
        <div role="alert" className="mt-4 text-sm text-red-800 dark:text-red-300">
          {t('copies.loadFailed')}{' '}
          <button type="button" onClick={load} className="font-medium underline">{t('copies.retry')}</button>
        </div>
      )}
      {!failed && !state && <p className="mt-4 text-sm text-gray-600 dark:text-gray-400">{t('copies.loading')}</p>}
      {state && (
        <>
          <label className="mt-4 flex cursor-pointer items-start gap-3">
            <input
              type="checkbox"
              checked={state.enabled}
              disabled={saving}
              onChange={(e) => change(e.target.checked)}
              aria-describedby="copies-state"
              className="mt-0.5 h-5 w-5 rounded text-blue-600 focus:ring-2 focus:ring-blue-500"
            />
            <span className="text-sm font-medium text-gray-700 dark:text-gray-300">{t('copies.on')}</span>
          </label>
          <p id="copies-state" className="mt-1 pl-8 text-sm text-gray-600 dark:text-gray-400">
            {!state.enabled ? t('copies.offState') : state.targets?.length > 0 ? t('copies.onZones', { names: state.targets.join(', ') }) : state.nodes === 0 ? t('copies.noNodes') : t('copies.onState')}
          </p>
          {state.nodes_waiting > 0 && <p className="mt-1 pl-8 text-sm text-amber-800 dark:text-amber-300">{t('copies.nodesWaiting', { number: state.nodes_waiting })}</p>}
          {state.enabled && state.never?.length > 0 && (
            <p className="mt-3 text-sm text-gray-700 dark:text-gray-300">
              {t('copies.never')}:{' '}
              {state.never.map((r, i) => (
                <React.Fragment key={r.id}>
                  {i > 0 && ', '}
                  <Link to={`${repositoryPath(r.name)}?view=copies`} className="text-blue-700 underline dark:text-blue-300">{r.name}</Link>
                </React.Fragment>
              ))}
            </p>
          )}
          <div className="mt-6 border-t border-gray-200 pt-6 dark:border-gray-700">
            <CopyRecall copied={state.enabled} />
          </div>
        </>
      )}
    </section>
  );
};

export default CopyControl;
