import React, { useState } from 'react';
import { useToast } from '../../../context/ToastContext';
import { useTranslation } from '../../../hooks/useTranslation';
import ZoneChoice from '../../repositories/components/ZoneChoice';
import { useZones, zonesService } from '../../repositories/zonesService';

// DefaultZone is the organisation's choice of the storage zone that new
// repositories get. It is shown when there is something to choose.
export const DefaultZone = () => {
  const { t } = useTranslation('repositories');
  const { showError, showSuccess } = useToast();
  const { zones, failed, reload, setZones } = useZones();
  const [saving, setSaving] = useState(false);
  const allowed = zones.filter((z) => z.allowed);
  if (!failed && allowed.length < 2) return null;

  const change = async (id) => {
    setSaving(true);
    try {
      setZones((await zonesService.setDefault(id)).zones);
      showSuccess(t('zones.defaultSaved'));
    } catch (err) {
      showError(err.message || t('zones.moveFailed'));
    } finally {
      setSaving(false);
    }
  };
  return (
    <section aria-label={t('zones.title')} className="mb-6 rounded-lg border border-gray-200 bg-white p-6 shadow-sm dark:border-gray-700 dark:bg-gray-800">
      <h2 className="mb-2 text-xl font-semibold text-gray-900 dark:text-white">{t('zones.title')}</h2>
      <p className="mb-4 text-sm text-gray-600 dark:text-gray-400">{t('zones.defaultIntro')}</p>
      {failed ? (
        <p role="alert" className="text-sm text-red-800 dark:text-red-300">
          {t('zones.listFailed')} <button type="button" onClick={reload} className="font-medium underline">{t('zones.retry')}</button>
        </p>
      ) : <ZoneChoice zones={allowed} value={allowed.find((z) => z.default)?.id} onChange={change} legend={t('zones.defaultLegend')} name="default-zone" disabled={saving} />}
    </section>
  );
};

export default DefaultZone;
