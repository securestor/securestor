import React, { useMemo } from 'react';
import { Copy, KeyRound, ShieldCheck, Upload } from 'lucide-react';
import { getAPIBaseURL } from '../../../constants/apiConfig';
import { useDashboard } from '../../../context/DashboardContext/useDashboard';
import { useToast } from '../../../context/ToastContext';
import { useTranslation } from '../../../hooks/useTranslation';
import { buildSetupInstructions, registryOrigin } from '../utils/setupInstructions';

// RepositorySetupPanel shows how to push to and pull from one repository
// with the format's own client, so CI can be wired up without reading docs.
export const RepositorySetupPanel = ({ repository, onUpload }) => {
  const { t } = useTranslation('repositories');
  const { setActiveTab } = useDashboard();
  const { showSuccess, showError } = useToast();
  const origin = registryOrigin(getAPIBaseURL(), window.location.href);
  const { kind, steps, warning } = useMemo(() => buildSetupInstructions(repository, origin), [repository, origin]);

  const copy = async (code) => {
    try {
      await navigator.clipboard.writeText(code);
      showSuccess(t('setup.copied'));
    } catch {
      showError(t('setup.copyFailed'));
    }
  };

  if (kind === 'proxyUnsupported') {
    return (
      <div className="rounded-lg border border-amber-200 bg-amber-50 p-6">
        <h2 className="text-base font-semibold text-amber-900">{t('setup.proxyUnsupportedTitle')}</h2>
        <p className="mt-1 text-sm text-amber-800">
          {t('setup.proxyUnsupportedBody', { type: repository.type, source: repository.remote_url })}
        </p>
      </div>
    );
  }

  if (kind === 'remote') {
    return (
      <div className="rounded-lg border border-gray-200 bg-white p-6">
        <h2 className="text-base font-semibold text-gray-900">{t('setup.remoteTitle')}</h2>
        <p className="mt-1 text-sm text-gray-600">
          {t('setup.remoteBody', { source: repository.remote_url || repository.cloud_provider })}
        </p>
      </div>
    );
  }

  const proxy = kind === 'proxy';

  return (
    <div className="space-y-4">
      {proxy && (
        <div className="flex gap-3 rounded-lg border border-gray-200 bg-white p-4">
          <ShieldCheck className="mt-0.5 h-5 w-5 flex-shrink-0 text-green-700" aria-hidden="true" />
          <div>
            <h2 className="text-sm font-semibold text-gray-900">{t('setup.proxyTitle')}</h2>
            <p className="mt-1 text-sm text-gray-600">{t('setup.proxyBody', { source: repository.remote_url })}</p>
          </div>
        </div>
      )}

      <div className="flex flex-wrap items-start justify-between gap-4 rounded-lg border border-blue-200 bg-blue-50 p-4">
        <div className="flex gap-3">
          <KeyRound className="mt-0.5 h-5 w-5 flex-shrink-0 text-blue-700" aria-hidden="true" />
          <div>
            <h2 className="text-sm font-semibold text-blue-900">{t('setup.keyTitle')}</h2>
            <p className="mt-1 text-sm text-blue-800">{t('setup.keyBody')}</p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => setActiveTab('api-keys')}
          className="rounded-lg border border-blue-300 bg-white px-3 py-2 text-sm font-medium text-blue-800 hover:bg-blue-100"
        >
          {t('setup.createKey')}
        </button>
      </div>

      <p className="text-sm text-gray-600">
        {proxy
          ? t('setup.proxyIntro', { type: repository.type })
          : kind === 'native'
            ? t('setup.nativeIntro', { type: repository.type })
            : t('setup.restIntro')}
      </p>

      {warning && (
        <p role="note" className="rounded-lg border border-amber-200 bg-amber-50 p-4 text-sm text-amber-800">
          {t(`setup.warnings.${warning}`, { host: new URL(origin).hostname })}
        </p>
      )}

      <ol className="space-y-4">
        {steps.map((step, index) => (
          <li key={step.titleKey} className="rounded-lg border border-gray-200 bg-white">
            <div className="flex items-center justify-between border-b border-gray-100 px-4 py-2">
              <h3 className="text-sm font-medium text-gray-900">
                <span className="mr-2 text-gray-500">{index + 1}.</span>
                {t(`setup.steps.${step.titleKey}`)}
              </h3>
              <button
                type="button"
                onClick={() => copy(step.code)}
                className="inline-flex items-center gap-1 rounded px-2 py-1 text-xs font-medium text-gray-700 hover:bg-gray-100"
                aria-label={t('setup.copyStep', { step: t(`setup.steps.${step.titleKey}`) })}
              >
                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                {t('setup.copy')}
              </button>
            </div>
            <pre className="overflow-x-auto bg-gray-900 px-4 py-3 text-xs leading-relaxed text-gray-100"><code>{step.code}</code></pre>
          </li>
        ))}
      </ol>

      {/* Without onUpload the caller's role cannot upload */}
      {!proxy && onUpload && (
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-gray-200 bg-white p-4">
        <p className="text-sm text-gray-600">{t('setup.uploadHint')}</p>
        <button
          type="button"
          onClick={onUpload}
          className="inline-flex items-center gap-2 rounded-lg border border-gray-300 bg-white px-3 py-2 text-sm font-medium text-gray-700 hover:bg-gray-50"
        >
          <Upload className="h-4 w-4" aria-hidden="true" />
          {t('setup.uploadInBrowser')}
        </button>
      </div>
      )}
    </div>
  );
};

export default RepositorySetupPanel;
