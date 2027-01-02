import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { AlertTriangle, CheckCircle, ChevronRight, Clock, Download, RefreshCw, Shield, ShieldOff, XCircle } from 'lucide-react';
import artifactAPI from '../../../services/api/artifactAPI';
import repositoryArtifactsAPI, { downloadErrorMessage } from '../../../services/api/repositoryArtifactsAPI';
import { api } from '../../../services/api';
import { securityScanService } from '../../security/services/securityScanService';
import { findingsService, waiverFor, waiverErrorKey } from '../../security/services/findingsService';
import { WaiverDialog } from '../../security/components/Waivers/WaiverDialog';
import { useDashboard } from '../../../context/DashboardContext/useDashboard';
import { useToast } from '../../../context/ToastContext';
import { useTranslation } from '../../../hooks/useTranslation';
import { useScanUpdates } from '../../../hooks/useRealtime';
import { useScanPolling } from '../../../hooks/useScanPolling';
import ArtifactDetailsPanel from './ArtifactDetailsPanel';
import ArtifactSBOMPanel, { supportsSBOM } from './ArtifactSBOMPanel';
import ArtifactSignaturePanel, { SignatureStatus, showSignatureBadge } from './ArtifactSignaturePanel';
import { ArtifactBuilds } from '../../builds/components/ArtifactBuilds';
import { getArtifactSignature } from '../../../services/api/signingAPI';
import VulnerabilityReportModal from './VulnerabilityReportModal';
import { useCurrentUser } from '../../../hooks/useCurrentUser';
import { saveDownload } from '../../../utils/saveDownload';
import { ACCESS } from '../../access/screenAccess';
import {
  SEVERITIES,
  ACTIVE_SCAN_STATUSES,
  latestCompletedScan,
  activeScan,
  countBySeverity,
  sortFindings,
  filterFindings,
  findingsFromScan,
} from './artifactVersionUtils';
import { shortLabel, shortName, shortVersion } from '../../../utils/shorten';
import { confirmAction } from '../../../components/common/ConfirmDialog/confirmAction';

const SEVERITY_STYLES = {
  critical: 'bg-red-100 text-red-800 border-red-200',
  high: 'bg-orange-100 text-orange-800 border-orange-200',
  medium: 'bg-yellow-100 text-yellow-800 border-yellow-200',
  low: 'bg-blue-100 text-blue-800 border-blue-200',
  unknown: 'bg-gray-100 text-gray-700 border-gray-200',
};

const formatDateTime = (value) => {
  if (!value) return '';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? '' : date.toLocaleString();
};

// ArtifactVersionPage is the one place for an artifact version: what it is,
// its scan findings, its SBOM and its scan history. Each tab has its own URL
// (?tab=findings), so a finding can be linked from a ticket.
export const ArtifactVersionPage = ({ artifactId }) => {
  const { t } = useTranslation('artifacts');
  // Scanning needs upload rights; accepting a finding's risk changes what the
  // download policy lets through, so it is for security admins.
  const { can } = useCurrentUser();
  const canScan = can(ACCESS.CONTRIBUTE);
  const canWaive = can(ACCESS.MANAGE_SECURITY);
  const { setActiveTab, setSelectedRepo, repositories } = useDashboard();
  const { showDeleted, showSuccess, showError } = useToast();
  const [searchParams, setSearchParams] = useSearchParams();

  const [artifact, setArtifact] = useState(null);
  const [artifactLoading, setArtifactLoading] = useState(true);
  const [artifactError, setArtifactError] = useState(null);
  const [scans, setScans] = useState([]);
  const [scansLoading, setScansLoading] = useState(true);
  const [scansError, setScansError] = useState(null);
  const [latestDetails, setLatestDetails] = useState(null);
  const [sbomCheck, setSbomCheck] = useState(null);
  const [reportScanId, setReportScanId] = useState(null);
  const [severityFilter, setSeverityFilter] = useState('all');
  const [search, setSearch] = useState('');
  const [rescanning, setRescanning] = useState(false);
  const [waivers, setWaivers] = useState([]);
  const [waiverFinding, setWaiverFinding] = useState(null);

  const loadArtifact = useCallback(async () => {
    setArtifactLoading(true);
    setArtifactError(null);
    try {
      setArtifact(await artifactAPI.getArtifact(artifactId));
    } catch (err) {
      // An empty message falls back to a translated one at render time; t
      // is not a dependency because useTranslation returns a new one each render.
      setArtifactError(err.message || true);
    } finally {
      setArtifactLoading(false);
    }
  }, [artifactId]);

  // Only this artifact's scans are fetched: the history endpoint is scoped to
  // the artifact, and the findings come from its latest completed scan.
  const loadScans = useCallback(async ({ quiet = false } = {}) => {
    if (!quiet) setScansLoading(true);
    setScansError(null);
    try {
      const history = await api.get(`/artifacts/${encodeURIComponent(artifactId)}/scan/history?limit=20`);
      const list = history?.scans || [];
      setScans(list);
      setSbomCheck(history?.sbom_check || null);
      const latest = latestCompletedScan(list);
      setLatestDetails(latest ? await securityScanService.getScanDetails(latest.id) : null);
    } catch (err) {
      setScansError(err.message || true);
    } finally {
      setScansLoading(false);
    }
  }, [artifactId]);

  // The signature against the repository's trust policy; the scan verifies
  // it, so it is read again when a scan ends.
  const [signature, setSignature] = useState(null);
  const [signatureError, setSignatureError] = useState(false);
  const loadSignature = useCallback(async () => {
    setSignatureError(false);
    try {
      setSignature(await getArtifactSignature(artifactId));
    } catch {
      setSignatureError(true);
    }
  }, [artifactId]);

  // Active waivers that can cover this artifact: its own, its repository's
  // and organization-wide ones. Without them findings simply show as open.
  const loadWaivers = useCallback(async () => {
    try {
      const data = await findingsService.listWaivers({ artifact_id: artifactId, status: 'active', limit: 200 });
      setWaivers(data?.waivers || []);
    } catch (err) {
      setWaivers([]);
    }
  }, [artifactId]);

  useEffect(() => {
    loadArtifact();
    loadScans();
    loadWaivers();
    loadSignature();
  }, [loadArtifact, loadScans, loadWaivers, loadSignature]);

  useScanUpdates(useCallback((data, event) => {
    if (!data?.artifact_id || String(data.artifact_id) !== String(artifactId)) return;
    if (event === 'scan.completed' || event === 'scan.failed') {
      loadArtifact();
      loadScans();
      loadSignature();
    } else if (event === 'scan.started' || event === 'scan.initiated') {
      loadScans();
    }
  }, [artifactId, loadArtifact, loadScans, loadSignature]));

  const findings = useMemo(
    () => sortFindings(findingsFromScan(latestDetails)).map(finding => ({ ...finding, waiver: waiverFor(finding, waivers) })),
    [latestDetails, waivers]
  );
  const visibleFindings = useMemo(
    () => filterFindings(findings, { severity: severityFilter, search }),
    [findings, severityFilter, search]
  );
  const latestScan = latestCompletedScan(scans);
  const runningScan = activeScan(scans);

  // While a scan waits or runs, only the server knows how it goes on.
  useScanPolling(Boolean(runningScan), async () => {
    const history = await api.get(`/artifacts/${encodeURIComponent(artifactId)}/scan/history?limit=20`);
    const list = history?.scans || [];
    const now = list.find(scan => scan.id === runningScan.id);
    if (now && activeScan([now])) {
      setScans(list);
      return;
    }
    await Promise.all([loadArtifact(), loadScans({ quiet: true }), loadSignature()]);
    if (now?.status === 'failed') showError(t('versionPage.scanFailed', { message: now.error_message || '' }));
  });

  const counts = latestScan ? countBySeverity(findings) : null;
  const policyDecision = latestDetails?.results?.policy_decision || null;
  const scansErrorText = scansError && (typeof scansError === 'string' ? scansError : t('versionPage.scansFailed'));

  const repositoryName = artifact?.repository_name
    || (typeof artifact?.repository === 'object' ? artifact?.repository?.name : artifact?.repository);
  const repository = repositories.find(repo =>
    (artifact?.repository_id && String(repo.id) === String(artifact.repository_id))
    || (repositoryName && repo.name === repositoryName)
  ) || (repositoryName ? { name: repositoryName } : null);

  const tabs = [
    { id: 'overview', label: t('versionPage.tabs.overview') },
    { id: 'findings', label: t('versionPage.tabs.findings'), count: latestScan ? findings.length : null },
    ...(artifact && supportsSBOM(artifact) ? [{ id: 'sbom', label: t('versionPage.tabs.sbom') }] : []),
    { id: 'signature', label: t('versionPage.tabs.signature') },
    { id: 'build', label: t('versionPage.tabs.build') },
    { id: 'history', label: t('versionPage.tabs.history'), count: scans.length || null },
  ];
  const requestedTab = searchParams.get('tab');
  const currentTab = tabs.some(tab => tab.id === requestedTab) ? requestedTab : 'overview';
  const selectTab = (tabId) => {
    const next = new URLSearchParams(searchParams);
    if (tabId === 'overview') next.delete('tab'); else next.set('tab', tabId);
    setSearchParams(next, { replace: true });
  };

  const handleDownload = async () => {
    try {
      const response = await repositoryArtifactsAPI.downloadArtifact(artifact.id);
      await saveDownload(response, `${artifact.name}-${artifact.version}`);
    } catch (err) {
      showError(err?.code === 'policy_violation' ? downloadErrorMessage(err, '') : t('versionPage.downloadFailed', { message: err.message }));
    }
  };

  // OpenVEX: what is known about each vulnerability in this version, for
  // customers and their scanners. Needs a completed scan (409 otherwise).
  const handleVEX = async () => {
    try {
      await api.download(`/artifacts/${encodeURIComponent(artifact.id)}/vex?download=true`, `${artifact.name}-${artifact.version}.openvex.json`);
    } catch (err) {
      showError(err?.status === 409 ? t('versionPage.vexNoScan') : t('versionPage.downloadFailed', { message: err.message }));
    }
  };

  const handleRescan = async () => {
    setRescanning(true);
    try {
      await repositoryArtifactsAPI.scanArtifact(artifact.id);
      showSuccess(t('versionPage.scanStarted'));
      loadScans();
    } catch (err) {
      showError(t('versionPage.scanFailedToStart', { message: err.message }));
    } finally {
      setRescanning(false);
    }
  };

  const handleRevokeWaiver = async (waiver) => {
    if (!(await confirmAction({ action: 'revoke', title: t('security:waivers.revokeConfirm', { id: waiver.vulnerability_id }), message: t('security:waivers.revokeConfirmNote') }))) return;
    try {
      await findingsService.revokeWaiver(waiver.id);
      showDeleted(t('security:waivers.revoked', { id: waiver.vulnerability_id }));
      loadWaivers();
    } catch (err) {
      showError(t(`security:${waiverErrorKey(err)}`));
    }
  };

  const handleCopyChecksum = async (value) => {
    try {
      await navigator.clipboard.writeText(value);
      showSuccess(t('versionPage.checksumCopied'));
    } catch {
      showError(t('versionPage.copyFailed'));
    }
  };

  if (artifactLoading && !artifact) {
    return <div className="p-6 text-gray-600" aria-busy="true">{t('versionPage.loading')}</div>;
  }

  if (artifactError || !artifact) {
    return (
      <div className="p-6">
        <div className="max-w-xl rounded-lg border border-red-200 bg-red-50 p-6">
          <h1 className="text-lg font-semibold text-red-800">{t('versionPage.notFoundTitle')}</h1>
          <p className="mt-2 text-sm text-red-700">
            {typeof artifactError === 'string' ? artifactError : t('versionPage.loadFailed')}
          </p>
          <button
            type="button"
            onClick={() => setActiveTab('artifacts')}
            className="mt-4 rounded-lg border border-red-300 bg-white px-3 py-2 text-sm font-medium text-red-800 hover:bg-red-100"
          >
            {t('versionPage.backToArtifacts')}
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="flex-1 min-w-0 space-y-6 p-3 sm:p-4 lg:p-6">
      <nav aria-label={t('versionPage.breadcrumb')} className="flex flex-wrap items-center gap-1 text-sm text-gray-600">
        <button type="button" className="hover:text-blue-700 hover:underline" onClick={() => setActiveTab('repositories')}>
          {t('versionPage.repositories')}
        </button>
        {repository && (
          <>
            <ChevronRight className="h-4 w-4" aria-hidden="true" />
            <button type="button" className="hover:text-blue-700 hover:underline" onClick={() => setSelectedRepo(repository)}>
              {repository.name}
            </button>
          </>
        )}
        <ChevronRight className="h-4 w-4" aria-hidden="true" />
        <span className="min-w-0 break-words font-medium text-gray-900" aria-current="page" title={`${artifact.name}:${artifact.version}`}>{shortLabel(artifact.name, artifact.version)}</span>
      </nav>

      <header className="rounded-lg border border-gray-200 bg-white p-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0">
            <h1 className="break-words text-2xl font-bold text-gray-900">
              <span title={artifact.name}>{shortName(artifact.name)}</span>
              <span className="font-normal text-gray-500" title={artifact.version}>:{shortVersion(artifact.version)}</span>
            </h1>
            <p className="mt-1 text-sm text-gray-600">
              {[artifact.type, artifact.metadata?.oci_model && t('aiModel'), artifact.size_formatted, formatDateTime(artifact.uploaded_at)].filter(Boolean).join(' · ')}
            </p>
          </div>
          <div className="flex gap-2">
            {canScan && (
              <button
                type="button"
                onClick={handleRescan}
                disabled={rescanning || Boolean(runningScan)}
                className="inline-flex items-center gap-2 rounded-lg border border-gray-300 bg-white px-3 py-2 text-sm font-medium text-gray-700 hover:bg-gray-50 disabled:cursor-not-allowed disabled:opacity-60"
              >
                <RefreshCw className={`h-4 w-4 ${rescanning ? 'animate-spin' : ''}`} aria-hidden="true" />
                {t('versionPage.rescan')}
              </button>
            )}
            <button
              type="button"
              onClick={handleVEX}
              disabled={!latestScan}
              title={t('versionPage.vexHelp')}
              className="inline-flex items-center gap-2 rounded-lg border border-gray-300 bg-white px-3 py-2 text-sm font-medium text-gray-700 hover:bg-gray-50 disabled:cursor-not-allowed disabled:opacity-60"
            >
              <Download className="h-4 w-4" aria-hidden="true" />
              {t('versionPage.vex')}
            </button>
            <button
              type="button"
              onClick={handleDownload}
              className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-3 py-2 text-sm font-medium text-white hover:bg-blue-700"
            >
              <Download className="h-4 w-4" aria-hidden="true" />
              {t('versionPage.download')}
            </button>
          </div>
        </div>

        <div className="mt-4 flex flex-wrap items-center gap-3 border-t border-gray-100 pt-4">
          <ScanStatus scan={latestScan} sbomCheck={sbomCheck} running={runningScan} loading={scansLoading} t={t} />
          {counts && SEVERITIES.map(severity => (
            <button
              key={severity}
              type="button"
              onClick={() => { setSeverityFilter(severity); selectTab('findings'); }}
              className={`rounded-full border px-3 py-1 text-xs font-medium ${SEVERITY_STYLES[severity]}`}
            >
              {counts[severity]} {t(`vulnerabilities.${severity}`)}
            </button>
          ))}
          {policyDecision && <PolicyVerdict decision={policyDecision} t={t} />}
          {showSignatureBadge(signature) && (
            <button type="button" onClick={() => selectTab('signature')} className="rounded hover:underline">
              <SignatureStatus status={signature.status} t={t} className="text-xs" />
            </button>
          )}
        </div>
      </header>

      <div role="tablist" aria-label={t('versionPage.sections')} className="flex flex-wrap gap-1 border-b border-gray-200">
        {tabs.map(tab => (
          <button
            key={tab.id}
            id={`artifact-tab-${tab.id}`}
            type="button"
            role="tab"
            aria-selected={currentTab === tab.id}
            aria-controls={`artifact-panel-${tab.id}`}
            onClick={() => selectTab(tab.id)}
            className={`-mb-px border-b-2 px-4 py-2 text-sm font-medium transition ${
              currentTab === tab.id
                ? 'border-blue-600 text-blue-700'
                : 'border-transparent text-gray-600 hover:text-gray-900'
            }`}
          >
            {tab.label}
            {tab.count !== null && tab.count !== undefined && (
              <span className="ml-2 rounded-full bg-gray-100 px-2 py-0.5 text-xs text-gray-700">{tab.count}</span>
            )}
          </button>
        ))}
      </div>

      <section id={`artifact-panel-${currentTab}`} role="tabpanel" aria-labelledby={`artifact-tab-${currentTab}`}>
        {currentTab === 'overview' && (
          <div className="rounded-lg border border-gray-200 bg-white p-6">
            <ArtifactDetailsPanel
              artifact={artifact}
              onCopyChecksum={handleCopyChecksum}
              repositoryTarget={repository}
              onOpenRepository={setSelectedRepo}
              showSecuritySummary={false}
            />
          </div>
        )}

        {currentTab === 'findings' && (
          <FindingsPanel
            t={t}
            loading={scansLoading}
            error={scansErrorText}
            latestScan={latestScan}
            runningScan={runningScan}
            findings={findings}
            visibleFindings={visibleFindings}
            severityFilter={severityFilter}
            onSeverityFilter={setSeverityFilter}
            search={search}
            onSearch={setSearch}
            onOpenReport={() => latestScan && setReportScanId(latestScan.id)}
            onRescan={canScan ? handleRescan : undefined}
            onWaive={canWaive ? setWaiverFinding : undefined}
            onRevokeWaiver={canWaive ? handleRevokeWaiver : undefined}
          />
        )}

        {currentTab === 'sbom' && <ArtifactSBOMPanel artifact={artifact} />}

        {currentTab === 'signature' && (
          <ArtifactSignaturePanel
            artifact={artifact}
            repositoryName={repository?.name}
            state={signature}
            loadError={signatureError}
            onChanged={() => { loadSignature(); loadScans(); }}
          />
        )}

        {currentTab === 'build' && <ArtifactBuilds artifactId={artifact.id} />}

        {currentTab === 'history' && (
          <ScanHistoryPanel
            t={t}
            scans={scans}
            loading={scansLoading}
            error={scansErrorText}
            onOpenReport={setReportScanId}
          />
        )}
      </section>

      <WaiverDialog
        open={Boolean(waiverFinding)}
        onClose={() => setWaiverFinding(null)}
        onCreated={(waiver) => {
          showSuccess(t('security:waivers.created', { id: waiver.vulnerability_id }));
          loadWaivers();
        }}
        vulnerabilityId={waiverFinding?.id}
        target={{
          artifactId: artifact.id,
          artifactLabel: shortLabel(artifact.name, artifact.version),
          repositoryId: artifact.repository_id || repository?.id,
          repositoryName: repository?.name,
        }}
        defaultScope="artifact"
      />

      <VulnerabilityReportModal
        open={Boolean(reportScanId)}
        onClose={() => setReportScanId(null)}
        scanId={reportScanId}
        artifactName={shortLabel(artifact.name, artifact.version)}
      />
    </div>
  );
};

const POLICY_STYLES = {
  allow: 'bg-green-50 text-green-800 border-green-200',
  warn: 'bg-amber-50 text-amber-800 border-amber-200',
  quarantine: 'bg-red-50 text-red-800 border-red-200',
  block: 'bg-red-50 text-red-800 border-red-200',
};

// PolicyVerdict shows what the security policy decided at the latest scan,
// and why, so a blocked download is explained before anyone tries it.
const PolicyVerdict = ({ decision, t }) => {
  const action = String(decision.action || (decision.allow ? 'allow' : 'block')).toLowerCase();
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-full border px-3 py-1 text-xs font-medium ${POLICY_STYLES[action] || POLICY_STYLES.warn}`}
      title={decision.reason || ''}
    >
      <Shield className="h-3.5 w-3.5" aria-hidden="true" />
      {t(`versionPage.policy.${action}`, { defaultValue: action })}
      {decision.reason && <span className="font-normal">· {decision.reason}</span>}
    </span>
  );
};

const ScanStatus = ({ scan, sbomCheck, running, loading, t }) => {
  if (loading) {
    return <span className="text-sm text-gray-500">{t('versionPage.loadingScans')}</span>;
  }
  if (running) {
    return (
      <span className="inline-flex items-center gap-1 text-sm font-medium text-blue-700">
        <Clock className="h-4 w-4 animate-pulse" aria-hidden="true" />
        {t('versionPage.scanRunning')}
      </span>
    );
  }
  if (!scan) {
    return (
      <span className="inline-flex items-center gap-1 text-sm font-medium text-amber-700">
        <AlertTriangle className="h-4 w-4" aria-hidden="true" />
        {t('versionPage.notScanned')}
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 text-sm text-gray-700">
      <CheckCircle className="h-4 w-4 text-green-600" aria-hidden="true" />
      {t('versionPage.lastScanned', { date: formatDateTime(scan.completed_at || scan.started_at) })}
      {sbomCheck && (
        <span className="text-gray-500" title={t('versionPage.sbomCheckedHint', { date: formatDateTime(sbomCheck.checked_at) })}>
          · {t('versionPage.sbomChecked', { date: formatDateTime(sbomCheck.vulnerability_data_built_at) })}
        </span>
      )}
    </span>
  );
};

const FindingsPanel = ({
  t, loading, error, latestScan, runningScan, findings, visibleFindings,
  severityFilter, onSeverityFilter, search, onSearch, onOpenReport, onRescan,
  onWaive, onRevokeWaiver,
}) => {
  const waivedCount = findings.filter(finding => finding.waiver).length;
  if (loading) {
    return <p className="p-6 text-sm text-gray-600">{t('versionPage.loadingScans')}</p>;
  }
  if (error) {
    return <p className="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-700">{error}</p>;
  }
  if (!latestScan) {
    return (
      <div className="rounded-lg border border-gray-200 bg-white p-8 text-center">
        <h2 className="text-base font-semibold text-gray-900">
          {runningScan ? t('versionPage.scanRunning') : t('versionPage.noScanTitle')}
        </h2>
        <p className="mt-1 text-sm text-gray-600">
          {runningScan ? t('versionPage.scanRunningBody') : t('versionPage.noScanBody')}
        </p>
        {!runningScan && onRescan && (
          <button type="button" onClick={onRescan} className="mt-4 rounded-lg bg-blue-600 px-3 py-2 text-sm font-medium text-white hover:bg-blue-700">
            {t('versionPage.runScan')}
          </button>
        )}
      </div>
    );
  }
  if (findings.length === 0) {
    return (
      <div className="rounded-lg border border-green-200 bg-green-50 p-8 text-center">
        <CheckCircle className="mx-auto h-8 w-8 text-green-600" aria-hidden="true" />
        <h2 className="mt-2 text-base font-semibold text-green-900">{t('versionPage.noFindingsTitle')}</h2>
        <p className="mt-1 text-sm text-green-800">{t('versionPage.noFindingsBody')}</p>
      </div>
    );
  }

  return (
    <div className="rounded-lg border border-gray-200 bg-white">
      <div className="flex flex-wrap items-center gap-3 border-b border-gray-200 p-4">
        <input
          type="search"
          value={search}
          onChange={(e) => onSearch(e.target.value)}
          placeholder={t('versionPage.searchFindings')}
          aria-label={t('versionPage.searchFindings')}
          className="w-full max-w-xs rounded-lg border border-gray-300 px-3 py-2 text-sm"
        />
        <select
          value={severityFilter}
          onChange={(e) => onSeverityFilter(e.target.value)}
          aria-label={t('versionPage.severity')}
          className="rounded-lg border border-gray-300 px-3 py-2 text-sm"
        >
          <option value="all">{t('versionPage.allSeverities')}</option>
          {SEVERITIES.map(severity => (
            <option key={severity} value={severity}>{t(`vulnerabilities.${severity}`)}</option>
          ))}
        </select>
        <span className="text-sm text-gray-600">
          {t('versionPage.showingFindings', { shown: visibleFindings.length, total: findings.length })}
        </span>
        {waivedCount > 0 && (
          <span className="text-sm text-amber-800">{t('versionPage.waivedCount', { count: waivedCount })}</span>
        )}
        <button type="button" onClick={onOpenReport} className="ml-auto text-sm font-medium text-blue-700 hover:underline">
          {t('versionPage.openFullReport')}
        </button>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead className="bg-gray-50 text-left text-xs uppercase tracking-wider text-gray-500">
            <tr>
              <th className="px-4 py-3">{t('versionPage.columns.id')}</th>
              <th className="px-4 py-3">{t('versionPage.columns.severity')}</th>
              <th className="px-4 py-3">{t('versionPage.columns.package')}</th>
              <th className="px-4 py-3">{t('versionPage.columns.installed')}</th>
              <th className="px-4 py-3">{t('versionPage.columns.fixedIn')}</th>
              <th className="px-4 py-3">{t('versionPage.columns.cvss')}</th>
              <th className="px-4 py-3">{t('versionPage.columns.risk')}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-gray-100">
            {visibleFindings.map((finding, index) => (
              <tr key={`${finding.id}-${finding.component}-${index}`} className="align-top">
                <td className="px-4 py-3">
                  <div className="font-medium text-gray-900">{finding.id}</div>
                  {finding.description && (
                    <div className="mt-1 line-clamp-2 max-w-md text-xs text-gray-600">{finding.description}</div>
                  )}
                </td>
                <td className="px-4 py-3">
                  <span className={`rounded-full border px-2 py-0.5 text-xs font-medium ${SEVERITY_STYLES[finding.severity]}`}>
                    {t(`vulnerabilities.${finding.severity}`, { defaultValue: finding.severity })}
                  </span>
                </td>
                <td className="px-4 py-3 text-gray-900">{finding.component || '—'}</td>
                <td className="px-4 py-3 text-gray-700">{finding.version || '—'}</td>
                <td className="px-4 py-3">
                  {finding.fixedVersion
                    ? <span className="font-medium text-green-700">{finding.fixedVersion}</span>
                    : <span className="text-gray-500">{t('versionPage.noFix')}</span>}
                </td>
                <td className="px-4 py-3 text-gray-700">{finding.cvss ?? '—'}</td>
                <td className="px-4 py-3">
                  {finding.waiver ? (
                    <div className="space-y-1">
                      <span
                        className="inline-flex items-center gap-1 rounded-full border border-amber-200 bg-amber-50 px-2 py-0.5 text-xs font-medium text-amber-800"
                        title={finding.waiver.reason}
                      >
                        <ShieldOff className="h-3 w-3" aria-hidden="true" />
                        {t('versionPage.waivedUntil', { date: formatDateTime(finding.waiver.expires_at) })}
                      </span>
                      {onRevokeWaiver && (
                        <button
                          type="button"
                          onClick={() => onRevokeWaiver(finding.waiver)}
                          className="block text-xs font-medium text-red-700 hover:underline"
                        >
                          {t('versionPage.revokeWaiver')}
                        </button>
                      )}
                    </div>
                  ) : onWaive ? (
                    <button
                      type="button"
                      onClick={() => onWaive(finding)}
                      className="text-sm font-medium text-amber-700 hover:underline"
                    >
                      {t('versionPage.waive')}
                    </button>
                  ) : (
                    <span className="text-sm text-gray-400">—</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};

const ScanHistoryPanel = ({ t, scans, loading, error, onOpenReport }) => {
  if (loading) return <p className="p-6 text-sm text-gray-600">{t('versionPage.loadingScans')}</p>;
  if (error) return <p className="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-700">{error}</p>;
  if (scans.length === 0) {
    return <p className="rounded-lg border border-gray-200 bg-white p-6 text-sm text-gray-600">{t('versionPage.noScanBody')}</p>;
  }
  return (
    <div className="overflow-x-auto rounded-lg border border-gray-200 bg-white">
      <table className="w-full text-sm">
        <thead className="bg-gray-50 text-left text-xs uppercase tracking-wider text-gray-500">
          <tr>
            <th className="px-4 py-3">{t('versionPage.columns.started')}</th>
            <th className="px-4 py-3">{t('versionPage.columns.status')}</th>
            <th className="px-4 py-3">{t('versionPage.columns.type')}</th>
            <th className="px-4 py-3">{t('versionPage.columns.duration')}</th>
            <th className="px-4 py-3"><span className="sr-only">{t('versionPage.columns.actions')}</span></th>
          </tr>
        </thead>
        <tbody className="divide-y divide-gray-100">
          {scans.map(scan => (
            <tr key={scan.id}>
              <td className="px-4 py-3 text-gray-900">{formatDateTime(scan.started_at)}</td>
              <td className="px-4 py-3">
                <span className="inline-flex items-center gap-1">
                  {scan.status === 'completed' && <CheckCircle className="h-4 w-4 text-green-600" aria-hidden="true" />}
                  {scan.status === 'failed' && <XCircle className="h-4 w-4 text-red-600" aria-hidden="true" />}
                  {ACTIVE_SCAN_STATUSES.includes(scan.status) && <Clock className="h-4 w-4 text-blue-600" aria-hidden="true" />}
                  {scan.status}
                </span>
                {scan.error_message && <div className="mt-1 text-xs text-red-700">{scan.error_message}</div>}
              </td>
              <td className="px-4 py-3 text-gray-700">
                {scan.scan_type === 'sbom_recheck' ? t('versionPage.sbomRecheck') : scan.scan_type}
              </td>
              <td className="px-4 py-3 text-gray-700">{scan.duration != null ? `${scan.duration}s` : '—'}</td>
              <td className="px-4 py-3 text-right">
                {scan.status === 'completed' && (
                  <button type="button" onClick={() => onOpenReport(scan.id)} className="text-sm font-medium text-blue-700 hover:underline">
                    {t('versionPage.viewReport')}
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
};

export default ArtifactVersionPage;
