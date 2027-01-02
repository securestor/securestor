import React, { useCallback, useEffect, useState } from 'react';
import { useToast } from '../../../context/ToastContext';
import { useTranslation } from '../../../hooks/useTranslation';
import CopyRecall from '../../settings/components/CopyRecall';
import { copiesService } from '../../settings/copiesService';

// RepositoryCopiesPanel decides whether a repository's files are copied to the
// storage nodes and to other storage zones.
export const RepositoryCopiesPanel = ({ repository }) => {
  const { t } = useTranslation('replication');
  const { showError, showSuccess } = useToast();
  const [state, setState] = useState(null);
  const [failed, setFailed] = useState(null);
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    setFailed(null);
    try {
      setState(await copiesService.getRepository(repository.id));
    } catch (err) {
      setFailed(err.status === 403 ? 'forbidden' : 'loadFailed');
    }
  }, [repository.id]);
  useEffect(() => { load(); }, [load]);

  const change = async (policy) => {
    setSaving(true);
    try {
      setState(await copiesService.setPolicy(repository.id, policy));
      showSuccess(t('copies.saved'));
    } catch (err) {
      showError(err.message || t('copies.saveFailed'));
    } finally {
      setSaving(false);
    }
  };

  if (failed) {
    return (
      <div role="alert" className="rounded-lg border border-gray-200 bg-white p-6 text-sm text-gray-700">
        <p>{t(`copies.${failed}`)}</p>
        {failed !== 'forbidden' && (
          <button type="button" onClick={load} className="mt-2 font-medium underline">{t('copies.retry')}</button>
        )}
      </div>
    );
  }
  if (!state) return <p className="p-6 text-sm text-gray-600">{t('copies.loading')}</p>;

  const options = [
    { policy: 'inherit', label: t('copies.inherit'), hint: !state.tenant_enabled ? t('copies.inheritOff') : state.targets?.length > 0 ? t('copies.inheritZones', { names: state.targets.join(', ') }) : state.nodes === 0 ? t('copies.noNodes') : t('copies.inheritOn') },
    { policy: 'never', label: t('copies.neverPolicy'), hint: t('copies.neverHint') },
  ];
  return (
    <section className="space-y-6 rounded-lg border border-gray-200 bg-white p-6">
      {state.zoned && <p className="rounded-md border border-blue-200 bg-blue-50 p-3 text-sm text-blue-900">{t('copies.zoned')}</p>}
      <fieldset disabled={saving}>
        <legend className="text-base font-semibold text-gray-900">{t('copies.repoTitle')}</legend>
        <p className="mt-1 text-sm text-gray-600">{t('copies.repoIntro')}</p>
        <div className="mt-4 space-y-3">
          {options.map((o) => (
            <label key={o.policy} className="flex cursor-pointer items-start gap-3 text-sm">
              <input type="radio" name="copy-policy" value={o.policy} checked={state.policy === o.policy}
                onChange={() => change(o.policy)} className="mt-0.5 h-4 w-4 text-blue-600" />
              <span>
                <span className="font-medium text-gray-900">{o.label}</span>
                <span className="block text-gray-600">{o.hint}</span>
              </span>
            </label>
          ))}
        </div>
      </fieldset>
      <div className="border-t border-gray-200 pt-6">
        <CopyRecall repositoryId={repository.id} copied={state.copied} />
      </div>
    </section>
  );
};

export default RepositoryCopiesPanel;
