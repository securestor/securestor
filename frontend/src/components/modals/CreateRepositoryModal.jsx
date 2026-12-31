import React, { useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Check, Database, Search, ShieldCheck } from 'lucide-react';
import { Modal } from './Modal';
import RepositoryAPI from '../../services/api/repositoryAPI';
import { api } from '../../services/api';
import { useToast } from '../../context/ToastContext';
import { useTranslation } from '../../hooks/useTranslation';
import { zoneFacts } from '../../features/repositories/components/ZoneBadge';
import ZoneChoice from '../../features/repositories/components/ZoneChoice';
import { useZones } from '../../features/repositories/zonesService';
import { repositoryPath } from '../../routing/dashboardRoutes';
import {
  FALLBACK_FORMATS,
  CLOUD_PROVIDERS,
  STEPS,
  groupFormats,
  storageKindsFor,
  suggestedRemoteURL,
  validateStep,
} from '../../features/repositories/utils/createRepository';

const INITIAL_FORM = {
  type: '',
  name: '',
  description: '',
  repositoryType: 'local',
  remoteUrl: '',
  username: '',
  password: '',
  cloudProvider: 's3',
  region: '',
  bucketName: '',
  accessKeyId: '',
  secretAccessKey: '',
  endpoint: '',
  githubToken: '',
  githubOrg: '',
  githubRepo: '',
  publicAccess: false,
  neverCopy: false,
  zoneId: '', // the organisation's default
  enableIndexing: true,
  enableEncryption: false,
  encryptionKey: '',
};

// Fields shown for each cloud provider, in order; required ones come from
// CLOUD_PROVIDERS.
const CLOUD_FIELDS = {
  s3: ['accessKeyId', 'secretAccessKey', 'bucketName', 'region'],
  's3-compatible': ['accessKeyId', 'secretAccessKey', 'bucketName', 'endpoint', 'region'],
  'aws-ecr': ['accessKeyId', 'secretAccessKey', 'region'],
  github: ['githubToken', 'githubOrg', 'githubRepo'],
};
const SECRET_FIELDS = ['secretAccessKey', 'githubToken', 'password'];
const FIELD_LABELS = {
  accessKeyId: 'create.cloudConfig.accessKeyIdLabel',
  secretAccessKey: 'create.cloudConfig.secretAccessKeyLabel',
  bucketName: 'create.cloudConfig.bucketNameLabel',
  region: 'create.cloudConfig.regionLabel',
  endpoint: 'create.cloudConfig.endpointLabel',
  githubToken: 'create.cloudConfig.githubTokenLabel',
  githubOrg: 'create.cloudConfig.githubOrgLabel',
  githubRepo: 'create.cloudConfig.githubRepoLabel',
};
const FIELD_PLACEHOLDERS = {
  bucketName: 'create.cloudConfig.bucketNamePlaceholder',
  region: 'create.cloudConfig.regionPlaceholder',
  endpoint: 'create.cloudConfig.endpointPlaceholder',
  githubToken: 'create.cloudConfig.githubTokenPlaceholder',
  githubOrg: 'create.cloudConfig.githubOrgPlaceholder',
  githubRepo: 'create.cloudConfig.githubRepoPlaceholder',
};
const PROVIDER_LABELS = {
  s3: 'create.cloudProviders.s3',
  's3-compatible': 'create.cloudProviders.s3Compatible',
  'aws-ecr': 'create.cloudProviders.awsEcr',
  github: 'create.cloudProviders.github',
};

const inputClass = (hasError) =>
  `w-full rounded-lg border px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-blue-500 ${
    hasError ? 'border-red-400' : 'border-gray-300'
  }`;

// CreateRepositoryModal is a three-step wizard: pick a format the server
// supports, name the repository and choose where it stores artifacts, then
// review what it will do. On success it opens the new repository on its
// "Set me up" tab.
export const CreateRepositoryModal = ({ isOpen, onClose, onSubmit }) => {
  const { t } = useTranslation('repositories');
  const { showError } = useToast();
  const navigate = useNavigate();
  const [form, setForm] = useState(INITIAL_FORM);
  const [step, setStep] = useState('format');
  const [errors, setErrors] = useState({});
  const [formats, setFormats] = useState(FALLBACK_FORMATS);
  const [query, setQuery] = useState('');
  const [saving, setSaving] = useState(false);
  const [connection, setConnection] = useState(null); // result of the connection test

  useEffect(() => {
    if (!isOpen) return undefined;
    let cancelled = false;
    api.get('/repository-types')
      .then(response => {
        if (!cancelled && Array.isArray(response?.types) && response.types.length > 0) {
          setFormats(response.types);
        }
      })
      .catch(() => { /* keep the built-in list */ });
    return () => { cancelled = true; };
  }, [isOpen]);

  // Asked only if there is a choice
  const { zones: allZones, failed: zonesFailed } = useZones(isOpen);
  const zones = allZones.filter(z => z.allowed);
  const zone = zones.find(z => z.id === form.zoneId) || zones.find(z => z.default);

  const groups = useMemo(() => groupFormats(formats, query), [formats, query]);
  const selectedFormat = formats.find(f => f.value === form.type);
  const stepIndex = STEPS.indexOf(step);

  const reset = () => {
    setForm(INITIAL_FORM);
    setStep('format');
    setErrors({});
    setQuery('');
    setSaving(false);
  };

  const close = () => {
    reset();
    setConnection(null);
    onClose();
  };

  const update = (field, value) => {
    setConnection(null);
    setForm(prev => {
      const next = { ...prev, [field]: value };
      // A format change can remove remote storage; fall back to local.
      if (field === 'type' && !storageKindsFor(value).includes(next.repositoryType)) {
        next.repositoryType = 'local';
      }
      // A remote repository reads from its format's public registry: fill
      // that in, unless the user typed something else.
      const untouched = !prev.remoteUrl || prev.remoteUrl === suggestedRemoteURL(prev.type);
      if (next.repositoryType === 'remote' && untouched && field !== 'remoteUrl') {
        next.remoteUrl = suggestedRemoteURL(next.type);
      }
      return next;
    });
    if (errors[field]) setErrors(prev => ({ ...prev, [field]: undefined }));
  };

  const goNext = () => {
    const stepErrors = validateStep(step, form);
    setErrors(stepErrors);
    if (Object.keys(stepErrors).length === 0) setStep(STEPS[stepIndex + 1]);
  };

  const goBack = () => setStep(STEPS[Math.max(0, stepIndex - 1)]);

  const handleCreate = async () => {
    for (const s of STEPS) {
      const stepErrors = validateStep(s, form);
      if (Object.keys(stepErrors).length) {
        setErrors(stepErrors);
        setStep(s);
        return;
      }
    }
    setSaving(true);
    try {
      const response = await RepositoryAPI.createRepository(form);
      if (onSubmit) await onSubmit(response);
      const name = response?.repository?.name || form.name;
      close();
      navigate(`${repositoryPath(name)}?view=setup`);
    } catch (error) {
      showError(t('errors.failedToCreate', { message: error.message }));
      setSaving(false);
    }
  };

  const testConnection = async () => {
    setConnection({ busy: true });
    try {
      setConnection(await RepositoryAPI.testConnection(form));
    } catch (error) {
      setConnection({ success: false, message: error.message });
    }
  };

  const fieldError = (field) => errors[field] && (
    <p className="mt-1 text-xs text-red-600" role="alert">{t(`validation.${errors[field]}`)}</p>
  );

  return (
    <Modal isOpen={isOpen} onClose={close} title={t('create.title')} size="lg">
      <div className="space-y-6">
        <ol className="flex items-center gap-2 text-sm" aria-label={t('create.wizard.progress')}>
          {STEPS.map((s, index) => (
            <li key={s} className="flex flex-1 items-center gap-2">
              <span
                className={`flex h-6 w-6 flex-shrink-0 items-center justify-center rounded-full text-xs font-semibold ${
                  index < stepIndex ? 'bg-blue-600 text-white'
                    : index === stepIndex ? 'border-2 border-blue-600 text-blue-700'
                      : 'border border-gray-300 text-gray-500'
                }`}
                aria-current={index === stepIndex ? 'step' : undefined}
              >
                {index < stepIndex ? <Check className="h-3.5 w-3.5" aria-hidden="true" /> : index + 1}
              </span>
              <span className={index === stepIndex ? 'font-medium text-gray-900' : 'text-gray-500'}>
                {t(`create.wizard.steps.${s}`)}
              </span>
              {index < STEPS.length - 1 && <span className="h-px flex-1 bg-gray-200" aria-hidden="true" />}
            </li>
          ))}
        </ol>

        {step === 'format' && (
          <section aria-labelledby="create-format-heading" className="space-y-4">
            <h3 id="create-format-heading" className="text-base font-semibold text-gray-900">{t('create.wizard.formatHeading')}</h3>
            <div className="relative">
              <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-gray-400" aria-hidden="true" />
              <input
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={t('create.wizard.searchFormats')}
                aria-label={t('create.wizard.searchFormats')}
                className="w-full rounded-lg border border-gray-300 py-2 pl-9 pr-3 text-sm focus:outline-none focus:ring-2 focus:ring-blue-500"
              />
            </div>
            {groups.length === 0 && (
              <p className="text-sm text-gray-600">{t('create.wizard.noFormats', { query })}</p>
            )}
            <div role="radiogroup" aria-label={t('create.typeLabel')} className="space-y-4">
              {groups.map(group => (
                <div key={group.category}>
                  <h4 className="mb-2 text-xs font-semibold uppercase tracking-wide text-gray-500">
                    {t(`create.wizard.categories.${group.category}`, { defaultValue: group.category })}
                  </h4>
                  <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                    {group.formats.map(format => {
                      const selected = form.type === format.value;
                      return (
                        <button
                          key={format.value}
                          type="button"
                          role="radio"
                          aria-checked={selected}
                          onClick={() => update('type', format.value)}
                          className={`rounded-lg border p-3 text-left transition focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 ${
                            selected ? 'border-blue-600 bg-blue-50' : 'border-gray-200 hover:border-gray-300 hover:bg-gray-50'
                          }`}
                        >
                          <div className="text-sm font-medium text-gray-900">{format.label}</div>
                          <div className="mt-0.5 text-xs text-gray-600">{format.description}</div>
                        </button>
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>
            {fieldError('type')}
          </section>
        )}

        {step === 'storage' && (
          <section aria-labelledby="create-storage-heading" className="space-y-5">
            <h3 id="create-storage-heading" className="text-base font-semibold text-gray-900">{t('create.wizard.storageHeading')}</h3>
            <div>
              <label htmlFor="repo-name" className="mb-1 block text-sm font-medium text-gray-700">{t('create.nameLabel')}</label>
              <input
                id="repo-name"
                type="text"
                value={form.name}
                onChange={(e) => update('name', e.target.value.toLowerCase())}
                placeholder={t('create.wizard.namePlaceholder', { type: form.type || 'docker' })}
                className={inputClass(errors.name)}
                aria-invalid={Boolean(errors.name)}
                autoFocus
              />
              <p className="mt-1 text-xs text-gray-500">{t('create.nameHelperText')}</p>
              {fieldError('name')}
            </div>

            <div>
              <label htmlFor="repo-description" className="mb-1 block text-sm font-medium text-gray-700">
                {t('create.descriptionLabel')} <span className="font-normal text-gray-500">{t('create.wizard.optional')}</span>
              </label>
              <textarea
                id="repo-description"
                rows={2}
                value={form.description}
                onChange={(e) => update('description', e.target.value)}
                className={inputClass(false)}
              />
            </div>

            <fieldset>
              <legend className="mb-2 text-sm font-medium text-gray-700">{t('create.repositoryTypeLabel')}</legend>
              <div className="grid gap-2 sm:grid-cols-3">
                {storageKindsFor(form.type).map(kind => (
                  <label
                    key={kind}
                    className={`cursor-pointer rounded-lg border p-3 ${
                      form.repositoryType === kind ? 'border-blue-600 bg-blue-50' : 'border-gray-200 hover:bg-gray-50'
                    }`}
                  >
                    <input
                      type="radio"
                      name="repositoryType"
                      value={kind}
                      checked={form.repositoryType === kind}
                      onChange={() => update('repositoryType', kind)}
                      className="sr-only"
                    />
                    <div className="text-sm font-medium text-gray-900">{t(`types.${kind}`)}</div>
                    <div className="mt-0.5 text-xs text-gray-600">{t(`create.repositoryTypes.${kind}Description`)}</div>
                  </label>
                ))}
              </div>
              {fieldError('repositoryType')}
            </fieldset>

            {form.repositoryType === 'remote' && (
              <div className="space-y-3 rounded-lg border border-gray-200 p-4">
                <div>
                  <label htmlFor="repo-remote-url" className="mb-1 block text-sm font-medium text-gray-700">{t('create.remoteUrlLabel')}</label>
                  <input
                    id="repo-remote-url"
                    type="url"
                    value={form.remoteUrl}
                    onChange={(e) => update('remoteUrl', e.target.value)}
                    placeholder={suggestedRemoteURL(form.type) || t('create.remoteUrlPlaceholder')}
                    aria-describedby="repo-remote-url-hint"
                    className={inputClass(errors.remoteUrl)}
                    aria-invalid={Boolean(errors.remoteUrl)}
                  />
                  {fieldError('remoteUrl')}
                  <p id="repo-remote-url-hint" className="mt-1 text-xs text-gray-500">{t('create.remoteUrlHint')}{form.type === 'terraform' && ` ${t('create.remoteUrlHintTerraform')}`}</p>
                  <div className="mt-2 flex items-center gap-3">
                    <button
                      type="button"
                      onClick={testConnection}
                      disabled={!form.remoteUrl || connection?.busy}
                      className="rounded-md border border-gray-300 px-3 py-1.5 text-sm font-medium text-gray-700 hover:bg-gray-50 disabled:opacity-50"
                    >
                      {connection?.busy ? t('create.testingConnection') : t('create.testConnection')}
                    </button>
                    {connection && !connection.busy && (
                      <span role="status" className={`text-sm ${connection.success ? 'text-green-700' : 'text-red-700'}`}>{connection.message}</span>
                    )}
                  </div>
                </div>
              </div>
            )}

            {zones.length > 1 && (
              <div>
                <ZoneChoice zones={zones} value={zone?.id} onChange={(id) => update('zoneId', id)} legend={t('zones.createLegend')} />
                {form.repositoryType === 'remote' && <p className="mt-2 text-xs text-gray-500">{t('zones.remoteHint')}</p>}
              </div>
            )}
            {zonesFailed && <p role="alert" className="text-sm text-amber-800">{t('zones.createFailed')}</p>}

            {form.repositoryType === 'cloud' && (
              <div className="space-y-3 rounded-lg border border-gray-200 p-4">
                <div>
                  <label htmlFor="repo-cloud-provider" className="mb-1 block text-sm font-medium text-gray-700">{t('create.cloudProviderLabel')}</label>
                  <select
                    id="repo-cloud-provider"
                    value={form.cloudProvider}
                    onChange={(e) => update('cloudProvider', e.target.value)}
                    className={inputClass(errors.cloudProvider)}
                  >
                    {Object.keys(CLOUD_PROVIDERS).map(provider => (
                      <option key={provider} value={provider}>{t(PROVIDER_LABELS[provider])}</option>
                    ))}
                  </select>
                  {fieldError('cloudProvider')}
                </div>
                <div className="grid gap-3 sm:grid-cols-2">
                  {(CLOUD_FIELDS[form.cloudProvider] || []).map(field => {
                    const required = CLOUD_PROVIDERS[form.cloudProvider]?.required.includes(field);
                    return (
                      <div key={field}>
                        <label htmlFor={`repo-${field}`} className="mb-1 block text-sm font-medium text-gray-700">
                          {t(FIELD_LABELS[field])}
                          {!required && <span className="ml-1 font-normal text-gray-500">{t('create.wizard.optional')}</span>}
                        </label>
                        <input
                          id={`repo-${field}`}
                          type={SECRET_FIELDS.includes(field) ? 'password' : 'text'}
                          autoComplete="off"
                          value={form[field]}
                          onChange={(e) => update(field, e.target.value)}
                          placeholder={FIELD_PLACEHOLDERS[field] ? t(FIELD_PLACEHOLDERS[field]) : undefined}
                          className={inputClass(errors[field])}
                          aria-invalid={Boolean(errors[field])}
                        />
                        {field === 'githubToken' && <p className="mt-1 text-xs text-gray-500">{t('create.cloudConfig.githubTokenHelp')}</p>}
                        {fieldError(field)}
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </section>
        )}

        {step === 'review' && (
          <section aria-labelledby="create-review-heading" className="space-y-5">
            <h3 id="create-review-heading" className="text-base font-semibold text-gray-900">{t('create.wizard.reviewHeading')}</h3>
            <dl className="grid gap-x-6 gap-y-3 rounded-lg border border-gray-200 p-4 text-sm sm:grid-cols-2">
              <div>
                <dt className="text-gray-500">{t('create.nameLabel')}</dt>
                <dd className="font-medium text-gray-900">{form.name}</dd>
              </div>
              <div>
                <dt className="text-gray-500">{t('create.typeLabel')}</dt>
                <dd className="font-medium text-gray-900">{selectedFormat?.label || form.type}</dd>
              </div>
              <div>
                <dt className="text-gray-500">{t('create.repositoryTypeLabel')}</dt>
                <dd className="font-medium text-gray-900">
                  {t(`types.${form.repositoryType}`)}
                  {form.repositoryType === 'remote' && <span className="block break-all font-normal text-gray-600">{form.remoteUrl}</span>}
                  {form.repositoryType === 'cloud' && <span className="block font-normal text-gray-600">{t(PROVIDER_LABELS[form.cloudProvider])}</span>}
                </dd>
              </div>
              {zones.length > 1 && zone && (
                <div>
                  <dt className="text-gray-500">{t('zones.createLegend')}</dt>
                  <dd className="font-medium text-gray-900">{zone.name}<span className="block font-normal text-gray-600">{zoneFacts(t, zone)}</span></dd>
                </div>
              )}
              {form.description && (
                <div>
                  <dt className="text-gray-500">{t('create.descriptionLabel')}</dt>
                  <dd className="text-gray-900">{form.description}</dd>
                </div>
              )}
            </dl>

            <div className="rounded-lg border border-green-200 bg-green-50 p-4">
              <h4 className="flex items-center gap-2 text-sm font-semibold text-green-900">
                <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                {t('create.wizard.securityHeading')}
              </h4>
              <ul className="mt-2 list-disc space-y-1 pl-6 text-sm text-green-900">
                <li>{t('create.wizard.securityScan')}</li>
                <li>{t('create.wizard.securityGate')}</li>
                <li>{t('create.wizard.securityAudit')}</li>
              </ul>
            </div>

            <fieldset className="space-y-3">
              <legend className="mb-1 text-sm font-medium text-gray-700">{t('create.wizard.options')}</legend>
              <label className="flex items-start gap-2">
                <input
                  type="checkbox"
                  checked={form.enableIndexing}
                  onChange={(e) => update('enableIndexing', e.target.checked)}
                  className="mt-0.5 rounded text-blue-600 focus:ring-blue-500"
                />
                <span className="text-sm text-gray-700">{t('create.indexingLabel')}</span>
              </label>
              <label className="flex items-start gap-2">
                <input
                  type="checkbox"
                  checked={form.publicAccess}
                  onChange={(e) => update('publicAccess', e.target.checked)}
                  className="mt-0.5 rounded text-blue-600 focus:ring-blue-500"
                />
                <span className="text-sm text-gray-700">
                  {t('create.publicAccessLabel')}
                  {form.publicAccess && (
                    <span className="mt-1 block text-xs font-medium text-amber-700">{t('create.wizard.publicWarning')}</span>
                  )}
                </span>
              </label>
              {!zone?.confined && <label className="flex items-start gap-2">
                <input
                  type="checkbox"
                  checked={form.neverCopy}
                  onChange={(e) => update('neverCopy', e.target.checked)}
                  className="mt-0.5 rounded text-blue-600 focus:ring-blue-500"
                />
                <span className="text-sm text-gray-700">
                  {t('create.neverCopyLabel')}
                  <span className="mt-1 block text-xs text-gray-500">{t('create.neverCopyHint')}</span>
                </span>
              </label>}
            </fieldset>
          </section>
        )}

        <div className="flex items-center justify-between border-t border-gray-200 pt-4">
          <button
            type="button"
            onClick={close}
            disabled={saving}
            className="rounded-lg px-4 py-2 text-sm text-gray-700 hover:bg-gray-100 disabled:opacity-50"
          >
            {t('create.cancelButton')}
          </button>
          <div className="flex gap-2">
            {stepIndex > 0 && (
              <button
                type="button"
                onClick={goBack}
                disabled={saving}
                className="rounded-lg border border-gray-300 bg-white px-4 py-2 text-sm font-medium text-gray-700 hover:bg-gray-50 disabled:opacity-50"
              >
                {t('create.wizard.back')}
              </button>
            )}
            {step !== 'review' ? (
              <button
                type="button"
                onClick={goNext}
                className="rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700"
              >
                {t('create.wizard.next')}
              </button>
            ) : (
              <button
                type="button"
                onClick={handleCreate}
                disabled={saving}
                className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50"
              >
                <Database className="h-4 w-4" aria-hidden="true" />
                {saving ? t('create.creating') : t('create.createButton')}
              </button>
            )}
          </div>
        </div>
      </div>
    </Modal>
  );
};
