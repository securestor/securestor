import React, { useCallback, useEffect, useState } from 'react';
import { useTranslation } from '../../../../hooks/useTranslation';
import { useToast } from '../../../../context/ToastContext';
import { findingsService, waiverErrorKey } from '../../services/findingsService';
import { shortLabel } from '../../../../utils/shorten';
import { confirmAction } from '../../../../components/common/ConfirmDialog/confirmAction';

const STATUS_STYLES = {
  active: 'bg-amber-50 text-amber-800 border-amber-200',
  expired: 'bg-gray-100 text-gray-700 border-gray-200',
  revoked: 'bg-gray-100 text-gray-500 border-gray-200 line-through',
};

const formatDate = (value) => {
  if (!value) return '';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? '' : date.toLocaleDateString();
};

// targetLabel says what a waiver covers, in the words of the dialog that made it.
export const targetLabel = (waiver, t) => {
  if (waiver.scope === 'artifact') {
    const name = waiver.artifact_name
      ? shortLabel(waiver.artifact_name, waiver.artifact_version)
      : t('waivers.deletedTarget');
    return t('waivers.scope.artifact', { artifact: name });
  }
  if (waiver.scope === 'repository') {
    return t('waivers.scope.repository', { repository: waiver.repository_name || t('waivers.deletedTarget') });
  }
  return t('waivers.scope.tenant');
};

// WaiversTable lists the tenant's risk waivers, newest first, and revokes them.
export const WaiversTable = ({ onChanged }) => {
  const { t } = useTranslation('security');
  const { showDeleted, showError } = useToast();
  const [status, setStatus] = useState('active');
  const [waivers, setWaivers] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await findingsService.listWaivers({ status, limit: 200 });
      setWaivers(data?.waivers || []);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, [status]);

  useEffect(() => { load(); }, [load]);

  const handleRevoke = async (waiver) => {
    if (!(await confirmAction({ action: 'revoke', title: t('waivers.revokeConfirm', { id: waiver.vulnerability_id }), message: t('waivers.revokeConfirmNote') }))) return;
    try {
      await findingsService.revokeWaiver(waiver.id);
      showDeleted(t('waivers.revoked', { id: waiver.vulnerability_id }));
      load();
      onChanged?.();
    } catch (err) {
      showError(t(waiverErrorKey(err)));
    }
  };

  return (
    <div className="rounded-lg border border-gray-200 bg-white">
      <div className="flex flex-wrap items-center gap-3 border-b border-gray-200 p-4">
        <label htmlFor="waiver-status" className="text-sm text-gray-700">{t('waivers.statusFilter')}</label>
        <select
          id="waiver-status"
          value={status}
          onChange={(e) => setStatus(e.target.value)}
          className="rounded-lg border border-gray-300 px-3 py-2 text-sm"
        >
          {['active', 'expired', 'revoked', 'all'].map((value) => (
            <option key={value} value={value}>{t(`waivers.status.${value}`)}</option>
          ))}
        </select>
        <p className="text-sm text-gray-600">{t('waivers.policyNote')}</p>
      </div>

      {loading && <p className="p-6 text-sm text-gray-600">{t('waivers.loading')}</p>}
      {!loading && error && (
        <p role="alert" className="m-4 rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-700">{t('waivers.loadFailed')}</p>
      )}
      {!loading && !error && waivers.length === 0 && (
        <p className="p-8 text-center text-sm text-gray-600">{t('waivers.empty')}</p>
      )}
      {!loading && !error && waivers.length > 0 && (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="bg-gray-50 text-left text-xs uppercase tracking-wider text-gray-500">
              <tr>
                <th className="px-4 py-3">{t('waivers.columns.vulnerability')}</th>
                <th className="px-4 py-3">{t('waivers.columns.appliesTo')}</th>
                <th className="px-4 py-3">{t('waivers.columns.reason')}</th>
                <th className="px-4 py-3">{t('waivers.columns.approvedBy')}</th>
                <th className="px-4 py-3">{t('waivers.columns.expires')}</th>
                <th className="px-4 py-3">{t('waivers.columns.status')}</th>
                <th className="px-4 py-3"><span className="sr-only">{t('waivers.columns.actions')}</span></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-100">
              {waivers.map((waiver) => (
                <tr key={waiver.id} className="align-top">
                  <td className="px-4 py-3 font-medium text-gray-900">{waiver.vulnerability_id}</td>
                  <td className="max-w-[20rem] break-words px-4 py-3 text-gray-700">{targetLabel(waiver, t)}</td>
                  <td className="max-w-sm px-4 py-3 text-gray-700">
                    <p className="whitespace-pre-line">{waiver.reason}</p>
                    {waiver.revoke_reason && (
                      <p className="mt-1 text-xs text-gray-500">{t('waivers.revokeReason', { reason: waiver.revoke_reason })}</p>
                    )}
                  </td>
                  <td className="px-4 py-3 text-gray-700">
                    <div>{waiver.created_by_name || '—'}</div>
                    <div className="text-xs text-gray-500">{formatDate(waiver.created_at)}</div>
                  </td>
                  <td className="px-4 py-3 text-gray-700">{formatDate(waiver.expires_at)}</td>
                  <td className="px-4 py-3">
                    <span className={`rounded-full border px-2 py-0.5 text-xs font-medium ${STATUS_STYLES[waiver.status] || STATUS_STYLES.expired}`}>
                      {t(`waivers.status.${waiver.status}`, { defaultValue: waiver.status })}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-right">
                    {waiver.status === 'active' && (
                      <button type="button" onClick={() => handleRevoke(waiver)} className="text-sm font-medium text-red-700 hover:underline">
                        {t('waivers.revoke')}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};

export default WaiversTable;
