import React from 'react';
import { Calendar, Copy, Database, FileText, Tag, User } from 'lucide-react';
import { useTranslation } from '../../../hooks/useTranslation';
import NuGetPackagePanel, { NUGET_METADATA_KEYS, isNuGetArtifact } from './NuGetPackagePanel';

const displayValue = (value, fallback) => {
  if (value === undefined || value === null || value === '') return fallback;
  return typeof value === 'object' ? JSON.stringify(value) : String(value);
};

const ArtifactDetailsPanel = ({
  artifact,
  onCopyChecksum,
  repositoryTarget,
  onOpenRepository,
  children,
  showSecuritySummary = true
}) => {
  const { t } = useTranslation('artifacts');
  const nuget = isNuGetArtifact(artifact);
  const rawMetadata = artifact.metadata && typeof artifact.metadata === 'object'
    ? artifact.metadata
    : {};
  // The NuGet panel shows the package's own metadata in readable form
  const metadata = nuget
    ? Object.fromEntries(Object.entries(rawMetadata).filter(([key]) => !NUGET_METADATA_KEYS.includes(key)))
    : rawMetadata;
  const tags = Array.isArray(artifact.tags) ? artifact.tags : [];
  const compliance = artifact.compliance || {};
  const vulnerabilities = artifact.vulnerabilities || {};
  const emptyValue = t('details.emptyValue');
  const repositoryName = repositoryTarget?.name
    || artifact.repository_name
    || artifact.repository?.name
    || artifact.repository;
  const uploadedDate = artifact.uploaded_at ? new Date(artifact.uploaded_at) : null;
  const uploadedAt = uploadedDate && !Number.isNaN(uploadedDate.getTime())
    ? uploadedDate.toLocaleString()
    : emptyValue;

  return (
    <div className="space-y-5">
      <section aria-labelledby="artifact-basic-info">
        <h4 id="artifact-basic-info" className="mb-3 flex items-center text-sm font-medium text-gray-900">
          <FileText className="mr-2 h-4 w-4" />
          {t('details.basicInfo')}
        </h4>
        <dl className="space-y-2 text-sm">
          <div className="flex justify-between gap-4">
            <dt className="shrink-0 text-gray-600">{t('metadata.version')}</dt>
            <dd className="min-w-0 break-words text-right font-medium text-gray-900">{displayValue(artifact.version, emptyValue)}</dd>
          </div>
          <div className="flex justify-between gap-4">
            <dt className="shrink-0 text-gray-600">{t('metadata.size')}</dt>
            <dd className="min-w-0 break-words text-right font-medium text-gray-900">
              {displayValue(artifact.size_formatted || artifact.size, emptyValue)}
            </dd>
          </div>
          <div className="flex justify-between gap-4">
            <dt className="flex shrink-0 items-center text-gray-600">
              <Database className="mr-1 h-4 w-4" />
              {t('metadata.repository')}
            </dt>
            <dd className="min-w-0 break-words text-right font-medium text-gray-900">
              {repositoryTarget && onOpenRepository ? (
                <button
                  type="button"
                  onClick={() => onOpenRepository(repositoryTarget)}
                  className="text-blue-700 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
                >
                  {displayValue(repositoryName, emptyValue)}
                </button>
              ) : (
                displayValue(repositoryName, emptyValue)
              )}
            </dd>
          </div>
          <div className="flex justify-between gap-4">
            <dt className="flex shrink-0 items-center text-gray-600">
              <User className="mr-1 h-4 w-4" />
              {t('metadata.uploadedBy')}
            </dt>
            <dd className="min-w-0 break-words text-right font-medium text-gray-900">
              {displayValue(artifact.uploaded_by || artifact.uploadedBy, emptyValue)}
            </dd>
          </div>
          <div className="flex justify-between gap-4">
            <dt className="flex shrink-0 items-center text-gray-600">
              <Calendar className="mr-1 h-4 w-4" />
              {t('metadata.uploadedAt')}
            </dt>
            <dd className="min-w-0 break-words text-right font-medium text-gray-900">
              {uploadedAt}
            </dd>
          </div>
          <div className="flex justify-between gap-4">
            <dt className="shrink-0 text-gray-600">{t('metadata.license')}</dt>
            <dd className="min-w-0 break-words text-right font-medium text-gray-900">{displayValue(artifact.license, emptyValue)}</dd>
          </div>
        </dl>
      </section>

      <section aria-labelledby="artifact-checksum">
        <h4 id="artifact-checksum" className="mb-2 text-sm font-medium text-gray-900">
          {t('metadata.checksum')}
        </h4>
        <div className="flex items-center gap-2 rounded bg-gray-50 p-2">
          <code className="min-w-0 flex-1 break-all text-xs text-gray-700">
            {displayValue(artifact.checksum, emptyValue)}
          </code>
          {artifact.checksum && onCopyChecksum && (
            <button
              type="button"
              onClick={() => onCopyChecksum(artifact.checksum)}
              className="shrink-0 rounded p-1 text-gray-500 hover:bg-white hover:text-blue-600 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
              aria-label={t('actions.copyChecksum')}
              title={t('actions.copyChecksum')}
            >
              <Copy className="h-4 w-4" />
            </button>
          )}
        </div>
      </section>

      {nuget && <NuGetPackagePanel artifact={artifact} />}

      <section aria-labelledby="artifact-metadata">
        <h4 id="artifact-metadata" className="mb-3 flex items-center text-sm font-medium text-gray-900">
          <Tag className="mr-2 h-4 w-4" />
          {t('details.metadata')}
        </h4>
        {Object.keys(metadata).length > 0 ? (
          <dl className="space-y-2 text-sm">
            {Object.entries(metadata).map(([key, value]) => (
              <div key={key} className="flex justify-between gap-4">
                <dt className="capitalize text-gray-600">{key.replace(/([A-Z])/g, ' $1')}</dt>
                <dd className="max-w-[60%] break-words text-right font-medium text-gray-900">
                  {displayValue(value, emptyValue)}
                </dd>
              </div>
            ))}
          </dl>
        ) : (
          <p className="text-sm text-gray-500">{t('details.noMetadata')}</p>
        )}
      </section>

      <section aria-labelledby="artifact-tags">
        <h4 id="artifact-tags" className="mb-2 text-sm font-medium text-gray-900">{t('metadata.tags')}</h4>
        {tags.length > 0 ? (
          <ul className="flex flex-wrap gap-2">
            {tags.map((tag, index) => {
              const label = typeof tag === 'object' ? tag.name || tag.key || JSON.stringify(tag) : String(tag);
              return (
                <li key={`${label}-${index}`} className="max-w-full break-words rounded bg-slate-100 px-2 py-1 text-xs text-slate-700">
                  {label}
                </li>
              );
            })}
          </ul>
        ) : (
          <p className="text-sm text-gray-500">{t('details.noTags')}</p>
        )}
      </section>

      {showSecuritySummary && (
        <section aria-labelledby="artifact-security-summary" className="border-t border-gray-200 pt-4">
          <h4 id="artifact-security-summary" className="mb-3 text-sm font-medium text-gray-900">
            {t('details.securityScan')}
          </h4>
          <dl className="space-y-2 text-sm">
            {compliance.status && (
              <div className="flex justify-between gap-4">
                <dt className="shrink-0 text-gray-600">{t('compliance.status')}</dt>
                <dd className="font-medium text-gray-900">{compliance.status}</dd>
              </div>
            )}
            {compliance.score !== undefined && compliance.score !== null && (
              <div className="flex justify-between gap-4">
                <dt className="shrink-0 text-gray-600">{t('compliance.score')}</dt>
                <dd className="font-medium text-gray-900">{compliance.score}%</dd>
              </div>
            )}
          </dl>
          {Object.keys(vulnerabilities).length > 0 && (
            <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
              {['critical', 'high', 'medium', 'low'].map(severity => (
                <div key={severity} className="rounded bg-gray-50 p-2 text-center">
                  <div className="font-semibold text-gray-900">{vulnerabilities[severity] || 0}</div>
                  <div className="text-xs text-gray-600">{t(`vulnerabilities.${severity}`)}</div>
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {children && <div className="border-t border-gray-200 pt-4">{children}</div>}
    </div>
  );
};

export default ArtifactDetailsPanel;
