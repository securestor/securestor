import React, { useState } from 'react';
import { ShieldCheck, ShieldOff } from 'lucide-react';
import { useTranslation } from '../../../../hooks/useTranslation';
import { useToast } from '../../../../context/ToastContext';
import { productsService, productErrorKey } from '../../services/productsService';
import { IfAllowed } from '../../../access/IfAllowed';
import { ACCESS } from '../../../access/screenAccess';

const MIN_REASON = 10;
const buttonClass = 'rounded-lg border border-gray-300 bg-white px-3 py-1.5 text-sm font-medium text-gray-700 hover:bg-gray-50 disabled:opacity-50';

const formatDay = (value) => new Date(value).toLocaleDateString(undefined, { timeZone: 'UTC' });

// ReleaseProtection says until when a release and its artifacts have to stay
// available. Administrators can lift that with a reason, and restore it.
export const ReleaseProtection = ({ productId, release, onChange }) => {
  const { t } = useTranslation('compliance');
  const { showSuccess, showError } = useToast();
  const [asking, setAsking] = useState(false);
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const lifted = Boolean(release.protection_lifted_at);

  if (!release.protected && !lifted) return null;

  const change = async (body, message) => {
    setBusy(true);
    try {
      await productsService.setProtection(productId, release.id, body);
      showSuccess(t(message));
      setAsking(false);
      setReason('');
      onChange();
    } catch (err) {
      showError(t(err?.status === 403 ? 'products.protection.forbidden' : productErrorKey(err)));
    } finally {
      setBusy(false);
    }
  };

  const Icon = lifted ? ShieldOff : ShieldCheck;
  return (
    <section
      aria-label={t('products.protection.title')}
      className={`rounded-xl border p-4 text-sm ${lifted ? 'border-amber-200 bg-amber-50 text-amber-900' : 'border-gray-200 bg-white text-gray-700'}`}
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <p className="flex min-w-0 flex-1 items-start gap-2 break-words">
          <Icon className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>
            {lifted
              ? t('products.protection.lifted', {
                date: new Date(release.protection_lifted_at).toLocaleDateString(), by: release.protection_lifted_by || '—', reason: release.protection_lift_reason,
              })
              : t('products.protection.active', { date: formatDay(release.keep_until) })}
          </span>
        </p>
        <IfAllowed need={ACCESS.TENANT_ADMIN}>
          {lifted ? (
            <button type="button" className={buttonClass} disabled={busy} onClick={() => change({ lifted: false }, 'products.protection.restoredDone')}>
              {t('products.protection.restore')}
            </button>
          ) : !asking && (
            <button type="button" className={buttonClass} onClick={() => setAsking(true)}>{t('products.protection.lift')}</button>
          )}
        </IfAllowed>
      </div>
      {asking && !lifted && (
        <form className="mt-3 space-y-2" onSubmit={(e) => { e.preventDefault(); change({ lifted: true, reason: reason.trim() }, 'products.protection.liftedDone'); }}>
          <label htmlFor="protection-reason" className="block font-medium text-gray-900">{t('products.protection.reason')}</label>
          <textarea
            id="protection-reason" rows={2} maxLength={4000} value={reason} onChange={(e) => setReason(e.target.value)}
            aria-describedby="protection-help" className="block w-full rounded-lg border border-gray-300 px-3 py-2 text-sm"
          />
          <p id="protection-help" className="text-xs text-gray-500">{t('products.protection.help')}</p>
          <div className="flex gap-2">
            <button type="submit" disabled={busy || reason.trim().length < MIN_REASON} className="rounded-lg bg-red-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-red-700 disabled:opacity-50">
              {t('products.protection.confirm')}
            </button>
            <button type="button" className={buttonClass} onClick={() => setAsking(false)}>{t('products.dialog.cancel')}</button>
          </div>
        </form>
      )}
    </section>
  );
};
