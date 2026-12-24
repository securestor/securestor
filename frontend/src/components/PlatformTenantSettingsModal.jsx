import React, { useEffect, useState } from 'react';
import { X, Info } from 'lucide-react';
import { useTranslation } from '../hooks/useTranslation';
import { tenantAdminApi } from '../services/tenantAdminApi';

const fieldKey = (key) => key.replace(/\./g, '_');

// Platform operators inspect a tenant's settings here; tenant admins change
// them in Administration → Tenant Settings.
const PlatformTenantSettingsModal = ({ tenant, onClose }) => {
  const { t } = useTranslation('settings');
  const [settings, setSettings] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    tenantAdminApi.getTenantSettings(tenant.id).then(setSettings).catch((e) => setError(e.message));
  }, [tenant.id]);

  const format = (def, value) => {
    if (typeof value === 'boolean') return value ? t('policies.values.on') : t('policies.values.off');
    if (Array.isArray(value)) return value.length ? value.join(', ') : t('policies.values.anyAddress');
    if (def.key === 'api_keys.max_lifetime_days' && value === 0) return t('policies.values.noLimit');
    return def.unit ? t(`policies.units.${def.unit}`, { count: value }) : String(value);
  };

  const groups = settings ? [...new Set(settings.schema.map((d) => d.group))] : [];

  return (
    <div className="fixed inset-0 !mt-0 bg-black/50 flex items-center justify-center z-50 p-4">
      <div className="bg-white dark:bg-gray-800 rounded-lg shadow-xl w-full max-w-3xl max-h-[90vh] overflow-hidden flex flex-col">
        <div className="flex items-center justify-between p-5 border-b border-gray-200 dark:border-gray-700">
          <div>
            <h3 className="text-lg font-semibold text-gray-900 dark:text-white">{t('policies.platform.title', { name: tenant.name })}</h3>
            {settings && <p className="text-sm text-gray-500 dark:text-gray-400">{t('policies.platform.readOnly', { version: settings.version })}</p>}
          </div>
          <button onClick={onClose} className="text-gray-400 hover:text-gray-600 dark:text-gray-300" aria-label={t('policies.platform.close')}>
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="p-5 overflow-y-auto space-y-6">
          <div className="flex gap-3 bg-blue-50 border border-blue-200 rounded-lg p-3 text-sm text-blue-800 dark:bg-blue-900/20 dark:border-blue-800 dark:text-blue-200">
            <Info className="h-4 w-4 mt-0.5 flex-shrink-0" />
            <span>{t('policies.platform.note')}</span>
          </div>

          {error && <div className="bg-red-50 border border-red-200 rounded-lg p-3 text-sm text-red-700">{error}</div>}
          {!settings && !error && (
            <div className="flex justify-center py-6">
              <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-blue-600" />
            </div>
          )}
          {groups.map((group) => (
            <section key={group} className="border border-gray-200 dark:border-gray-700 rounded-lg p-4">
              <h4 className="text-sm font-semibold text-gray-900 dark:text-white mb-2">{t(`policies.groups.${group}.title`)}</h4>
              {settings.schema
                .filter((d) => d.group === group)
                .map((d) => (
                  <div key={d.key} className="flex justify-between gap-4 py-1 text-sm">
                    <span className="text-gray-600 dark:text-gray-300">{t(`policies.fields.${fieldKey(d.key)}.label`)}</span>
                    <span className="text-gray-900 dark:text-white text-right break-all">
                      {format(d, settings.values[d.key])}
                      {!settings.overridden.includes(d.key) && (
                        <span className="ml-2 text-xs text-gray-400">({t('policies.platform.default')})</span>
                      )}
                    </span>
                  </div>
                ))}
            </section>
          ))}
        </div>
      </div>
    </div>
  );
};

export default PlatformTenantSettingsModal;
