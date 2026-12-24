import React, { useCallback, useEffect, useRef, useState } from 'react';
import { AlertTriangle, ChevronDown, ChevronUp, Download, Package, RefreshCw, Upload } from 'lucide-react';
import { useTranslation } from '../../../hooks/useTranslation';
import { useToast } from '../../../context/ToastContext';
import SBOMAPI, { MAX_SBOM_BYTES } from '../../../services/api/sbomAPI';

// Artifact types served by embedded repositories (see internal/artifacttypes in the API).
const EMBEDDED_TYPES = ['firmware', 'ota', 'sdk', 'fpga'];
const PAGE_SIZE = 25;

export const supportsSBOM = (artifact) => EMBEDDED_TYPES.includes(artifact?.type);

const FORMAT_LABELS = { cyclonedx: 'CycloneDX', spdx: 'SPDX' };

const ArtifactSBOMPanel = ({ artifact }) => {
  const { t } = useTranslation('artifacts');
  const { showError, showSuccess } = useToast();
  const fileInput = useRef(null);
  const requestId = useRef(0);

  const [sbom, setSbom] = useState(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [uploading, setUploading] = useState(false);

  const [showComponents, setShowComponents] = useState(false);
  const [components, setComponents] = useState([]);
  const [total, setTotal] = useState(0);
  const [search, setSearch] = useState('');
  const [offset, setOffset] = useState(0);
  // True until a fetch completes, so the empty state is never shown before the first load.
  const [componentsLoading, setComponentsLoading] = useState(true);
  const [componentsError, setComponentsError] = useState('');

  const artifactId = artifact?.id;

  const load = useCallback(async () => {
    const current = ++requestId.current;
    setLoading(true);
    setLoadError('');
    try {
      const summary = await SBOMAPI.getSBOM(artifactId);
      if (current === requestId.current) {
        setSbom(summary);
      }
    } catch (error) {
      if (current === requestId.current) {
        setSbom(null);
        setLoadError(error.message);
      }
    } finally {
      if (current === requestId.current) {
        setLoading(false);
      }
    }
  }, [artifactId]);

  // Switching artifacts must not show the previous artifact's SBOM or component list.
  useEffect(() => {
    setShowComponents(false);
    setComponents([]);
    setComponentsLoading(true);
    setSearch('');
    setOffset(0);
    load();
  }, [load]);

  useEffect(() => {
    if (!showComponents || !sbom) {
      return undefined;
    }
    let cancelled = false;
    setComponentsLoading(true);
    setComponentsError('');
    const timer = setTimeout(async () => {
      try {
        const page = await SBOMAPI.listComponents(artifactId, { q: search.trim(), limit: PAGE_SIZE, offset });
        if (!cancelled) {
          setComponents(page.components);
          setTotal(page.total);
        }
      } catch (error) {
        if (!cancelled) {
          setComponents([]);
          setComponentsError(error.message);
        }
      } finally {
        if (!cancelled) {
          setComponentsLoading(false);
        }
      }
    }, search ? 250 : 0);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [showComponents, sbom, artifactId, search, offset]);

  const handleFile = async (event) => {
    const file = event.target.files && event.target.files[0];
    // Reset so choosing the same file again still triggers a change event.
    event.target.value = '';
    if (!file) {
      return;
    }
    if (file.size > MAX_SBOM_BYTES) {
      showError(t('sbom.tooLarge', { size: MAX_SBOM_BYTES / (1024 * 1024) }));
      return;
    }
    setUploading(true);
    try {
      const summary = await SBOMAPI.uploadSBOM(artifactId, file);
      setSbom(summary);
      setLoadError('');
      setOffset(0);
      showSuccess(t('sbom.uploadSuccess'));
    } catch (error) {
      showError(`${t('sbom.uploadFailed')}: ${error.message}`);
    } finally {
      setUploading(false);
    }
  };

  const handleDownload = async () => {
    try {
      await SBOMAPI.downloadSBOM(artifactId);
    } catch (error) {
      showError(`${t('sbom.downloadFailed')}: ${error.message}`);
    }
  };

  const updatedAt = sbom && sbom.updated_at ? new Date(sbom.updated_at) : null;
  const formatLabel = sbom ? `${FORMAT_LABELS[sbom.format] || sbom.format} ${sbom.spec_version}` : '';
  const lastPage = Math.max(0, Math.ceil(total / PAGE_SIZE) - 1);

  return (
    <section aria-labelledby="artifact-sbom" className="border-t border-gray-200 pt-4">
      <h4 id="artifact-sbom" className="mb-3 flex items-center justify-between text-sm font-medium text-gray-900">
        <span className="flex items-center">
          <Package className="mr-2 h-4 w-4" />
          {t('sbom.title')}
        </span>
        <button
          type="button"
          onClick={load}
          disabled={loading}
          className="rounded p-1 text-gray-500 hover:bg-gray-100 hover:text-blue-600 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 disabled:opacity-40"
          aria-label={t('sbom.refresh')}
          title={t('sbom.refresh')}
        >
          <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
        </button>
      </h4>

      {loading && !sbom && (
        <p role="status" className="text-sm text-gray-500">{t('sbom.loading')}</p>
      )}

      {loadError && (
        <div role="alert" className="mb-3 rounded-md bg-red-50 p-3 text-sm text-red-700">
          {t('sbom.loadFailed')}: {loadError}
        </div>
      )}

      {!loading && !loadError && !sbom && (
        <div className="mb-3 text-sm text-gray-600">
          <p>{t('sbom.none')}</p>
          <p className="mt-1 text-xs text-gray-500">{t('sbom.noneHint')}</p>
        </div>
      )}

      {sbom && (
        <>
          <dl className="space-y-2 text-sm">
            <div className="flex justify-between gap-4">
              <dt className="text-gray-600">{t('sbom.format')}</dt>
              <dd className="text-right font-medium text-gray-900">{formatLabel}</dd>
            </div>
            <div className="flex justify-between gap-4">
              <dt className="text-gray-600">{t('sbom.source')}</dt>
              <dd className="break-all text-right font-medium text-gray-900">
                {sbom.source === 'extracted'
                  ? t('sbom.sourceExtracted', { path: sbom.source_path })
                  : t('sbom.sourceUploaded')}
              </dd>
            </div>
            <div className="flex justify-between gap-4">
              <dt className="text-gray-600">{t('sbom.components')}</dt>
              <dd className="text-right font-medium text-gray-900">{sbom.component_count}</dd>
            </div>
            {updatedAt && !Number.isNaN(updatedAt.getTime()) && (
              <div className="flex justify-between gap-4">
                <dt className="text-gray-600">{t('sbom.updatedAt')}</dt>
                <dd className="text-right font-medium text-gray-900">{updatedAt.toLocaleString()}</dd>
              </div>
            )}
            <div>
              <dt className="mb-1 text-gray-600">{t('sbom.sha256')}</dt>
              <dd>
                <code className="block break-all rounded bg-gray-50 p-2 text-xs text-gray-700">{sbom.sha256}</code>
              </dd>
            </div>
          </dl>

          {sbom.missing_version_count > 0 && (
            <div role="status" className="mt-3 flex items-start gap-2 rounded-md bg-amber-50 p-3 text-xs text-amber-800">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{t('sbom.missingVersion', { count: sbom.missing_version_count })}</span>
            </div>
          )}
        </>
      )}

      <div className="mt-3 grid grid-cols-2 gap-2">
        <input
          ref={fileInput}
          type="file"
          accept=".json,application/json"
          className="sr-only"
          tabIndex={-1}
          aria-label={t('sbom.fileInput')}
          onChange={handleFile}
        />
        <button
          type="button"
          onClick={() => fileInput.current && fileInput.current.click()}
          disabled={uploading}
          className="flex items-center justify-center rounded-lg border border-blue-200 bg-blue-50 px-3 py-2 text-sm font-medium text-blue-700 transition hover:bg-blue-100 disabled:cursor-not-allowed disabled:opacity-50"
        >
          <Upload className="mr-2 h-4 w-4" />
          {uploading ? t('sbom.uploading') : sbom ? t('sbom.replace') : t('sbom.upload')}
        </button>
        <button
          type="button"
          onClick={handleDownload}
          disabled={!sbom}
          className="flex items-center justify-center rounded-lg border border-gray-300 px-3 py-2 text-sm font-medium text-gray-700 transition hover:bg-gray-50 disabled:cursor-not-allowed disabled:opacity-40"
        >
          <Download className="mr-2 h-4 w-4" />
          {t('sbom.download')}
        </button>
      </div>

      {sbom && (
        <div className="mt-3">
          <button
            type="button"
            onClick={() => setShowComponents(open => !open)}
            aria-expanded={showComponents}
            aria-controls="artifact-sbom-components"
            className="flex w-full items-center justify-between rounded-lg border border-gray-200 px-3 py-2 text-sm font-medium text-gray-700 hover:bg-gray-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
          >
            <span>{showComponents ? t('sbom.hideComponents') : t('sbom.viewComponents')}</span>
            {showComponents ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
          </button>

          {showComponents && (
            <div id="artifact-sbom-components" className="mt-3 space-y-3">
              <div>
                <label htmlFor="artifact-sbom-search" className="sr-only">{t('sbom.searchLabel')}</label>
                <input
                  id="artifact-sbom-search"
                  type="search"
                  value={search}
                  onChange={event => {
                    setSearch(event.target.value);
                    setOffset(0);
                  }}
                  placeholder={t('sbom.searchPlaceholder')}
                  className="w-full rounded-lg border border-gray-300 px-3 py-2 text-sm placeholder-gray-400 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500"
                />
              </div>

              {componentsError && (
                <div role="alert" className="rounded-md bg-red-50 p-3 text-sm text-red-700">{componentsError}</div>
              )}

              <div className="overflow-x-auto rounded-lg border border-gray-200">
                <table className="min-w-full divide-y divide-gray-200 text-left text-xs">
                  <caption className="sr-only">{t('sbom.tableCaption')}</caption>
                  <thead className="bg-gray-50 text-gray-600">
                    <tr>
                      <th scope="col" className="px-3 py-2 font-medium">{t('sbom.colName')}</th>
                      <th scope="col" className="px-3 py-2 font-medium">{t('sbom.colVersion')}</th>
                      <th scope="col" className="px-3 py-2 font-medium">{t('sbom.colLicenses')}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-gray-100 bg-white text-gray-800">
                    {components.map((component, index) => (
                      <tr key={`${component.purl || component.name}-${component.version || ''}-${offset + index}`}>
                        <td className="break-all px-3 py-2 font-medium" title={component.purl || undefined}>{component.name}</td>
                        <td className="px-3 py-2">
                          {component.version || <span className="text-amber-700">{t('sbom.noVersion')}</span>}
                        </td>
                        <td className="break-words px-3 py-2">{(component.licenses || []).join(', ') || t('details.emptyValue')}</td>
                      </tr>
                    ))}
                    {!componentsLoading && components.length === 0 && !componentsError && (
                      <tr>
                        <td colSpan={3} className="px-3 py-4 text-center text-gray-500">{t('sbom.noComponents')}</td>
                      </tr>
                    )}
                    {componentsLoading && (
                      <tr>
                        <td colSpan={3} role="status" className="px-3 py-4 text-center text-gray-500">{t('sbom.loading')}</td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>

              {total > PAGE_SIZE && (
                <div className="flex items-center justify-between text-xs text-gray-600">
                  <button
                    type="button"
                    onClick={() => setOffset(current => Math.max(0, current - PAGE_SIZE))}
                    disabled={offset === 0 || componentsLoading}
                    className="rounded-lg border border-gray-300 px-3 py-1.5 font-medium hover:bg-gray-50 disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    {t('workspace.previousPage')}
                  </button>
                  <span>{Math.floor(offset / PAGE_SIZE) + 1} / {lastPage + 1}</span>
                  <button
                    type="button"
                    onClick={() => setOffset(current => current + PAGE_SIZE)}
                    disabled={offset >= lastPage * PAGE_SIZE || componentsLoading}
                    className="rounded-lg border border-gray-300 px-3 py-1.5 font-medium hover:bg-gray-50 disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    {t('workspace.nextPage')}
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </section>
  );
};

export default ArtifactSBOMPanel;
