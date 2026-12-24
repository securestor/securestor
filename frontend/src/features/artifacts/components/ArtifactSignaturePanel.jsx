import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { AlertTriangle, CheckCircle, Clock, FileSignature, RefreshCw, ShieldOff, XCircle } from 'lucide-react';
import { useTranslation } from '../../../hooks/useTranslation';
import { useToast } from '../../../context/ToastContext';
import { repositoryPath } from '../../../routing/dashboardRoutes';
import { attachSignature, verifyArtifactSignature, readSignatureFiles } from '../../../services/api/signingAPI';

const STATUS = {
  verified: { Icon: CheckCircle, className: 'text-green-700' },
  pending: { Icon: Clock, className: 'text-blue-700' },
  invalid: { Icon: XCircle, className: 'text-red-700' },
  error: { Icon: AlertTriangle, className: 'text-amber-700' },
  unsigned: { Icon: ShieldOff, className: 'text-gray-600' },
};

// The status as an icon and words, never colour alone.
export function SignatureStatus({ status, t, className = '' }) {
  const s = STATUS[status] || STATUS.unsigned;
  return (
    <span className={`inline-flex items-center gap-1 text-sm font-medium ${s.className} ${className}`}>
      <s.Icon className="h-4 w-4" aria-hidden="true" />
      {t(`versionPage.signature.status.${status}`, { defaultValue: status })}
    </span>
  );
}

// Whether the page header shows the signature at all: when the repository
// requires one, or the artifact has one.
export const showSignatureBadge = (state) => Boolean(state && state.signs_blob && (state.require_signature || state.status !== 'unsigned'));

/**
 * One artifact's signature: its status against the repository's trust
 * policy, attaching (or replacing) one from files, and checking it again.
 * Verification itself runs in the artifact's scan, on the decrypted file.
 */
const ArtifactSignaturePanel = ({ artifact, repositoryName, state, loadError, onChanged }) => {
  const { t } = useTranslation('artifacts');
  const { showSuccess } = useToast();
  const navigate = useNavigate();
  const [files, setFiles] = useState({ bundleFile: null, signatureFile: null, certificateFile: null });
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  const [formKey, setFormKey] = useState(0);

  if (loadError) {
    return (
      <div className="rounded-lg border border-gray-200 bg-white p-6 text-sm text-gray-700">
        <p>{t('versionPage.signature.errors.loadFailed')}</p>
        <button type="button" onClick={onChanged} className="mt-2 font-medium text-blue-700 hover:underline">{t('versionPage.signature.retry')}</button>
      </div>
    );
  }
  if (!state) return <p className="p-6 text-sm text-gray-600">{t('versionPage.loading')}</p>;

  const describe = (err, key) => (err?.status === 403
    ? t('versionPage.signature.errors.forbidden')
    : t(`versionPage.signature.errors.${key}`, { message: err?.message || '' }));

  const attach = async (e) => {
    e.preventDefault();
    setError('');
    let material;
    try {
      material = await readSignatureFiles(files);
    } catch (err) {
      setError(t(`versionPage.signature.errors.${err.message}`, { defaultValue: err.message }));
      return;
    }
    setBusy('attach');
    try {
      await attachSignature(artifact.id, material);
      await verifyArtifactSignature(artifact.id);
      showSuccess(t('versionPage.signature.attached'));
      setFiles({ bundleFile: null, signatureFile: null, certificateFile: null });
      setFormKey(k => k + 1);
      onChanged();
    } catch (err) {
      setError(describe(err, 'failed'));
    } finally {
      setBusy('');
    }
  };

  const reverify = async () => {
    setError('');
    setBusy('verify');
    try {
      await verifyArtifactSignature(artifact.id);
      showSuccess(t('versionPage.signature.verifyStarted'));
      onChanged();
    } catch (err) {
      setError(describe(err, 'verifyFailed'));
    } finally {
      setBusy('');
    }
  };

  const openTrust = repositoryName ? () => navigate(`${repositoryPath(repositoryName)}?view=trust`) : null;

  if (!state.signs_blob) {
    return (
      <section className="rounded-lg border border-gray-200 bg-white p-6 text-sm text-gray-700">
        <h2 className="mb-2 flex items-center gap-2 text-base font-semibold text-gray-900">
          <FileSignature className="h-5 w-5" aria-hidden="true" /> {t('versionPage.signature.title')}
        </h2>
        <p>{t('versionPage.signature.registry')}</p>
      </section>
    );
  }

  const ciSnippet = [
    `cosign sign-blob --bundle ${artifact.name}.bundle ${artifact.name}`,
    `securestor upload ${artifact.name} --repository ${repositoryName || '<repository>'} --name ${artifact.name} --version <version> --bundle ${artifact.name}.bundle`,
  ].join('\n');

  return (
    <div className="space-y-4">
      <section className="rounded-lg border border-gray-200 bg-white p-6" aria-labelledby="signature-status-title">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 id="signature-status-title" className="flex items-center gap-2 text-base font-semibold text-gray-900">
              <FileSignature className="h-5 w-5" aria-hidden="true" /> {t('versionPage.signature.title')}
            </h2>
            <SignatureStatus status={state.status} t={t} className="mt-2" />
          </div>
          <div className="flex gap-2">
            {state.has_signature && (
              <button
                type="button"
                onClick={reverify}
                disabled={busy !== '' || !state.verifier_available}
                className="flex items-center gap-1 rounded-lg border border-gray-300 px-3 py-1.5 text-sm font-medium text-gray-800 hover:bg-gray-50 disabled:opacity-50"
              >
                <RefreshCw className={`h-4 w-4 ${busy === 'verify' ? 'animate-spin' : ''}`} aria-hidden="true" /> {t('versionPage.signature.reverify')}
              </button>
            )}
            {openTrust && (
              <button type="button" onClick={openTrust} className="rounded-lg border border-gray-300 px-3 py-1.5 text-sm font-medium text-gray-800 hover:bg-gray-50">
                {t('versionPage.signature.openTrust')}
              </button>
            )}
          </div>
        </div>

        <p className="mt-3 text-sm text-gray-700">
          {state.require_signature ? t('versionPage.signature.required') : t('versionPage.signature.optional')}
        </p>
        {!state.trust_configured && (
          <p className="mt-2 rounded bg-amber-50 px-3 py-2 text-sm text-amber-900">{t('versionPage.signature.noTrust')}</p>
        )}
        {!state.verifier_available && (
          <p className="mt-2 rounded bg-amber-50 px-3 py-2 text-sm text-amber-900">{t('versionPage.signature.noVerifier')}</p>
        )}

        {(state.has_signature || state.verified_at) && (
          <dl className="mt-4 grid grid-cols-1 gap-x-6 gap-y-2 text-sm sm:grid-cols-[max-content_1fr]">
            {state.signature_kind && (<><dt className="text-gray-600">{t('versionPage.signature.recorded')}</dt><dd>{t(`versionPage.signature.kind.${state.signature_kind}`)}</dd></>)}
            {state.method && (<><dt className="text-gray-600">{t('versionPage.signature.method')}</dt><dd className="font-mono">{state.method}</dd></>)}
            {state.signed_by && (<><dt className="text-gray-600">{t('versionPage.signature.signedBy')}</dt><dd className="break-all">{state.signed_by}</dd></>)}
            {state.verified_at && (<><dt className="text-gray-600">{t('versionPage.signature.checkedAt')}</dt><dd>{new Date(state.verified_at).toLocaleString()}</dd></>)}
            {state.error && (<><dt className="text-gray-600">{t('versionPage.signature.detail')}</dt><dd className="whitespace-pre-wrap break-words text-red-800">{state.error}</dd></>)}
          </dl>
        )}
      </section>

      <form key={formKey} onSubmit={attach} className="rounded-lg border border-gray-200 bg-white p-6" aria-labelledby="signature-attach-title">
        <h3 id="signature-attach-title" className="text-base font-semibold text-gray-900">
          {state.has_signature ? t('versionPage.signature.replaceTitle') : t('versionPage.signature.attachTitle')}
        </h3>
        <p className="mt-1 text-sm text-gray-600">{t('versionPage.signature.attachHelp')}</p>
        <div className="mt-4 grid gap-4 sm:grid-cols-3">
          {[
            ['bundleFile', 'bundle', '.json,.bundle,.sigstore,application/json'],
            ['signatureFile', 'signatureFile', '.sig,.txt,.b64'],
            ['certificateFile', 'certificate', '.pem,.crt,.cert'],
          ].map(([field, label, accept]) => (
            <label key={field} className="text-sm">
              <span className="mb-1 block font-medium text-gray-900">{t(`versionPage.signature.${label}`)}</span>
              <input
                type="file"
                accept={accept}
                onChange={e => setFiles(prev => ({ ...prev, [field]: e.target.files?.[0] || null }))}
                className="block w-full text-sm text-gray-700 file:mr-2 file:rounded file:border-0 file:bg-gray-100 file:px-2 file:py-1"
              />
            </label>
          ))}
        </div>
        {error && <p role="alert" className="mt-3 rounded bg-red-50 px-3 py-2 text-sm text-red-800">{error}</p>}
        <button
          type="submit"
          disabled={busy !== ''}
          className="mt-4 rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50"
        >
          {busy === 'attach' ? t('versionPage.signature.attaching') : t('versionPage.signature.attach')}
        </button>
      </form>

      <section className="rounded-lg border border-gray-200 bg-white p-6">
        <h3 className="text-base font-semibold text-gray-900">{t('versionPage.signature.ciTitle')}</h3>
        <p className="mt-1 text-sm text-gray-600">{t('versionPage.signature.ciHelp')}</p>
        <pre className="mt-2 overflow-x-auto rounded bg-gray-900 p-3 text-xs text-gray-100"><code>{ciSnippet}</code></pre>
      </section>
    </div>
  );
};

export default ArtifactSignaturePanel;
