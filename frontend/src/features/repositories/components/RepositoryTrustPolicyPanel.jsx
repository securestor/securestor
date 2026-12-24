import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { AlertTriangle, CheckCircle2, Lock, ShieldCheck } from 'lucide-react';
import { useToast } from '../../../context/ToastContext';
import { useTranslation } from '../../../hooks/useTranslation';
import { policyProblems, signsBlob, toForm, toPayload, trustPolicyService } from '../utils/trustPolicy';

const inputClass =
  'mt-1 block w-full rounded-lg border border-gray-300 px-3 py-2 text-sm focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500';
const keyClass = `${inputClass} font-mono text-xs`;

const Section = ({ title, description, children }) => (
  <section className="rounded-lg border border-gray-200 bg-white p-6">
    <h2 className="text-base font-semibold text-gray-900">{title}</h2>
    {description && <p className="mt-1 text-sm text-gray-600">{description}</p>}
    <div className="mt-4 space-y-4">{children}</div>
  </section>
);

const FieldError = ({ id, message }) =>
  message ? (
    <p id={id} className="mt-1 text-sm text-red-700">
      {message}
    </p>
  ) : null;

const Check = ({ id, checked, onChange, label, hint, error }) => (
  <div>
    <div className="flex items-start gap-3">
      <input
        id={id}
        type="checkbox"
        checked={!!checked}
        onChange={(e) => onChange(e.target.checked)}
        aria-describedby={error ? `${id}-error` : undefined}
        className="mt-1 h-4 w-4 rounded border-gray-300 text-blue-600"
      />
      <label htmlFor={id} className="text-sm">
        <span className="font-medium text-gray-900">{label}</span>
        {hint && <span className="block text-gray-600">{hint}</span>}
      </label>
    </div>
    <FieldError id={`${id}-error`} message={error} />
  </div>
);

// VerifierStatus says whether the server can check provenance signatures.
const VerifierStatus = ({ info, t }) => {
  if (!info) return null;
  if (info.supported) {
    return (
      <div className="flex items-start gap-3 rounded-lg border border-green-200 bg-green-50 p-4 text-sm text-green-900">
        <CheckCircle2 className="mt-0.5 h-5 w-5 flex-shrink-0" aria-hidden="true" />
        <p>{t('trustPolicy.verifier.ok', { version: info.version, pq: info.post_quantum })}</p>
      </div>
    );
  }
  return (
    <div role="alert" className="flex items-start gap-3 rounded-lg border border-amber-300 bg-amber-50 p-4 text-sm text-amber-900">
      <AlertTriangle className="mt-0.5 h-5 w-5 flex-shrink-0" aria-hidden="true" />
      <div>
        <p className="font-medium">{t('trustPolicy.verifier.problemTitle')}</p>
        <p>{info.problem}</p>
        <p className="mt-1">{t('trustPolicy.verifier.problemHint', { min: info.min_version })}</p>
      </div>
    </div>
  );
};

// RepositoryTrustPolicyPanel edits which signatures a repository's artifacts
// and their build provenance must carry.
export const RepositoryTrustPolicyPanel = ({ repository }) => {
  const { t } = useTranslation('repositories');
  const { showSuccess, showError } = useToast();
  const [form, setForm] = useState(null);
  const [verifier, setVerifier] = useState(null);
  const [loadError, setLoadError] = useState(null);
  const [saving, setSaving] = useState(false);
  const [touched, setTouched] = useState(false);

  const load = useCallback(async () => {
    setLoadError(null);
    try {
      const policy = await trustPolicyService.get(repository.id);
      setForm(toForm(policy));
    } catch (err) {
      setLoadError(err.status === 403 ? 'forbidden' : err.message || 'failed');
    }
    try {
      setVerifier(await trustPolicyService.verifier());
    } catch {
      setVerifier(null);
    }
  }, [repository.id]);

  useEffect(() => {
    load();
  }, [load]);

  const problems = useMemo(() => (form ? policyProblems(form) : {}), [form]);
  const err = (field) => (touched && problems[field] ? t(problems[field]) : undefined);
  const set = (field) => (value) => setForm((f) => ({ ...f, [field]: value }));
  const onText = (field) => (e) => set(field)(e.target.value);

  if (loadError === 'forbidden') {
    return (
      <div className="flex items-start gap-3 rounded-lg border border-gray-200 bg-white p-6 text-sm text-gray-700">
        <Lock className="mt-0.5 h-5 w-5 flex-shrink-0 text-gray-500" aria-hidden="true" />
        <p>{t('trustPolicy.forbidden')}</p>
      </div>
    );
  }
  if (loadError) {
    return (
      <div role="alert" className="rounded-lg border border-red-200 bg-red-50 p-6 text-sm text-red-800">
        <p>{t('trustPolicy.loadFailed')}</p>
        <button type="button" onClick={load} className="mt-2 font-medium underline">
          {t('trustPolicy.retry')}
        </button>
      </div>
    );
  }
  if (!form) {
    return <p className="p-6 text-sm text-gray-600">{t('trustPolicy.loading')}</p>;
  }

  const save = async (e) => {
    e.preventDefault();
    setTouched(true);
    if (Object.keys(problems).length > 0) {
      showError(t('trustPolicy.fixErrors'));
      return;
    }
    setSaving(true);
    try {
      const saved = await trustPolicyService.save(repository.id, toPayload(form));
      setForm(toForm(saved));
      setTouched(false);
      showSuccess(t('trustPolicy.saved'));
    } catch (error) {
      showError(error.message || t('trustPolicy.saveFailed'));
    } finally {
      setSaving(false);
    }
  };

  const mode = form.provenance_mode;
  const blob = signsBlob(repository.type);

  return (
    <form onSubmit={save} noValidate className="space-y-4" aria-label={t('trustPolicy.title')}>
      <div className="flex items-start gap-3">
        <ShieldCheck className="mt-0.5 h-5 w-5 flex-shrink-0 text-blue-700" aria-hidden="true" />
        <p className="text-sm text-gray-600">{t('trustPolicy.intro')}</p>
      </div>

      <VerifierStatus info={verifier} t={t} />

      <Section title={t('trustPolicy.artifacts.title')} description={t('trustPolicy.artifacts.description')}>
        {blob ? (
          <Check
            id="tp-require-signature"
            checked={form.require_signature}
            onChange={set('require_signature')}
            label={t('trustPolicy.artifacts.requireSignature')}
            hint={t('trustPolicy.artifacts.requireSignatureHint')}
            error={err('require_signature')}
          />
        ) : (
          <p className="text-sm text-gray-600">{t('trustPolicy.artifacts.registrySigned')}</p>
        )}
        <Check
          id="tp-require-sbom"
          checked={form.require_sbom}
          onChange={set('require_sbom')}
          label={t('trustPolicy.artifacts.requireSBOM')}
        />
        <div>
          <label htmlFor="tp-cosign-key" className="text-sm font-medium text-gray-900">
            {t('trustPolicy.artifacts.publicKey')}
          </label>
          <textarea
            id="tp-cosign-key"
            rows={4}
            value={form.cosign_public_key}
            onChange={onText('cosign_public_key')}
            placeholder="-----BEGIN PUBLIC KEY-----"
            aria-describedby={err('cosign_public_key') ? 'tp-cosign-key-error' : undefined}
            className={keyClass}
          />
          <FieldError id="tp-cosign-key-error" message={err('cosign_public_key')} />
        </div>
        <div className="grid gap-4 md:grid-cols-2">
          <div>
            <label htmlFor="tp-cert-identity" className="text-sm font-medium text-gray-900">
              {t('trustPolicy.identity')}
            </label>
            <input id="tp-cert-identity" value={form.certificate_identity} onChange={onText('certificate_identity')}
              aria-describedby={err('certificate_identity') ? 'tp-cert-identity-error' : undefined}
              className={inputClass} />
            <FieldError id="tp-cert-identity-error" message={err('certificate_identity')} />
          </div>
          <div>
            <label htmlFor="tp-cert-issuer" className="text-sm font-medium text-gray-900">
              {t('trustPolicy.issuer')}
            </label>
            <input id="tp-cert-issuer" value={form.certificate_oidc_issuer} onChange={onText('certificate_oidc_issuer')}
              placeholder="https://token.actions.githubusercontent.com" className={inputClass} />
          </div>
        </div>
      </Section>

      <Section title={t('trustPolicy.provenance.title')} description={t('trustPolicy.provenance.description')}>
        <fieldset>
          <legend className="text-sm font-medium text-gray-900">{t('trustPolicy.provenance.signer')}</legend>
          <div className="mt-2 flex flex-wrap gap-4">
            {['none', 'key', 'keyless'].map((m) => (
              <label key={m} className="flex items-center gap-2 text-sm text-gray-800">
                <input type="radio" name="tp-provenance-mode" value={m} checked={mode === m}
                  onChange={() => set('provenance_mode')(m)} className="h-4 w-4 text-blue-600" />
                {t(`trustPolicy.provenance.modes.${m}`)}
              </label>
            ))}
          </div>
        </fieldset>

        {mode === 'none' && <p className="text-sm text-gray-600">{t('trustPolicy.provenance.noneHint')}</p>}

        {mode === 'key' && (
          <div>
            <label htmlFor="tp-prov-key" className="text-sm font-medium text-gray-900">
              {t('trustPolicy.provenance.publicKey')}
            </label>
            <textarea id="tp-prov-key" rows={4} value={form.provenance_public_key} onChange={onText('provenance_public_key')}
              placeholder="-----BEGIN PUBLIC KEY-----"
              aria-describedby={err('provenance_public_key') ? 'tp-prov-key-error' : undefined}
              className={keyClass} />
            <FieldError id="tp-prov-key-error" message={err('provenance_public_key')} />
          </div>
        )}

        {mode === 'keyless' && (
          <>
            <div className="grid gap-4 md:grid-cols-2">
              <div>
                <label htmlFor="tp-prov-identity" className="text-sm font-medium text-gray-900">
                  {t('trustPolicy.identity')}
                </label>
                <input id="tp-prov-identity" value={form.provenance_identity} onChange={onText('provenance_identity')}
                  placeholder="https://github.com/org/repo/.github/workflows/release.yml@refs/heads/main"
                  aria-describedby={err('provenance_identity') ? 'tp-prov-identity-error' : undefined}
                  className={inputClass} />
                <FieldError id="tp-prov-identity-error" message={err('provenance_identity')} />
              </div>
              <div>
                <label htmlFor="tp-prov-issuer" className="text-sm font-medium text-gray-900">
                  {t('trustPolicy.issuer')}
                </label>
                <input id="tp-prov-issuer" value={form.provenance_oidc_issuer} onChange={onText('provenance_oidc_issuer')}
                  placeholder="https://token.actions.githubusercontent.com" className={inputClass} />
              </div>
            </div>
            <p className="text-sm text-gray-600">{t('trustPolicy.provenance.keylessHint')}</p>
          </>
        )}

        {mode !== 'none' && (
          <div className="rounded-lg border border-indigo-200 bg-indigo-50 p-4">
            <label htmlFor="tp-prov-pq" className="text-sm font-medium text-indigo-950">
              {t('trustPolicy.provenance.pqKey')}
            </label>
            <p className="mt-1 text-sm text-indigo-900">{t('trustPolicy.provenance.pqHint')}</p>
            <textarea id="tp-prov-pq" rows={3} value={form.provenance_pq_public_key} onChange={onText('provenance_pq_public_key')}
              placeholder="-----BEGIN ML-DSA-65 PUBLIC KEY-----"
              aria-describedby={err('provenance_pq_public_key') ? 'tp-prov-pq-error' : undefined}
              className={keyClass} />
            <FieldError id="tp-prov-pq-error" message={err('provenance_pq_public_key')} />
            <code className="mt-2 block text-xs text-indigo-900">securestor pq-keygen --output-prefix ci-provenance</code>
          </div>
        )}
      </Section>

      <Section title={t('trustPolicy.transparency.title')}>
        <Check
          id="tp-ignore-tlog"
          checked={form.ignore_tlog}
          onChange={set('ignore_tlog')}
          label={t('trustPolicy.transparency.ignoreTlog')}
          hint={t('trustPolicy.transparency.ignoreTlogHint')}
        />
      </Section>

      <Section title={t('trustPolicy.rollout.title')} description={t('trustPolicy.rollout.description')}>
        <Check
          id="tp-anti-downgrade"
          checked={form.enforce_anti_downgrade}
          onChange={set('enforce_anti_downgrade')}
          label={t('trustPolicy.rollout.antiDowngrade')}
        />
        <div className="grid gap-4 md:grid-cols-2">
          <div>
            <label htmlFor="tp-halt-pct" className="text-sm font-medium text-gray-900">
              {t('trustPolicy.rollout.haltPct')}
            </label>
            <input id="tp-halt-pct" type="number" min={1} max={100} value={form.auto_halt_failure_pct}
              onChange={onText('auto_halt_failure_pct')}
              aria-describedby={err('auto_halt_failure_pct') ? 'tp-halt-pct-error' : undefined}
              className={inputClass} />
            <FieldError id="tp-halt-pct-error" message={err('auto_halt_failure_pct')} />
          </div>
          <div>
            <label htmlFor="tp-halt-min" className="text-sm font-medium text-gray-900">
              {t('trustPolicy.rollout.haltMin')}
            </label>
            <input id="tp-halt-min" type="number" min={1} value={form.auto_halt_min_reports}
              onChange={onText('auto_halt_min_reports')}
              aria-describedby={err('auto_halt_min_reports') ? 'tp-halt-min-error' : undefined}
              className={inputClass} />
            <FieldError id="tp-halt-min-error" message={err('auto_halt_min_reports')} />
          </div>
        </div>
      </Section>

      <div className="flex items-center justify-end gap-3">
        <p className="text-sm text-gray-600">{t('trustPolicy.reverifyNote')}</p>
        <button type="submit" disabled={saving}
          className="rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50">
          {saving ? t('trustPolicy.saving') : t('trustPolicy.save')}
        </button>
      </div>
    </form>
  );
};

export default RepositoryTrustPolicyPanel;
