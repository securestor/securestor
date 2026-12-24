import React, { useCallback, useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { ChevronDown, ChevronRight, RefreshCw, ShieldOff } from 'lucide-react';
import { useTranslation } from '../../../../hooks/useTranslation';
import { useDashboard } from '../../../../context/DashboardContext/useDashboard';
import { useToast } from '../../../../context/ToastContext';
import { findingsService } from '../../services/findingsService';
import { WaiverDialog } from '../Waivers/WaiverDialog';
import { WaiversTable } from '../Waivers/WaiversTable';
import { shortLabel } from '../../../../utils/shorten';

const PAGE_SIZE = 25;
const SEVERITIES = ['critical', 'high', 'medium', 'low'];

const SEVERITY_STYLES = {
  critical: 'bg-red-100 text-red-800 border-red-200',
  high: 'bg-orange-100 text-orange-800 border-orange-200',
  medium: 'bg-yellow-100 text-yellow-800 border-yellow-200',
  low: 'bg-blue-100 text-blue-800 border-blue-200',
  info: 'bg-gray-100 text-gray-700 border-gray-200',
  unknown: 'bg-gray-100 text-gray-700 border-gray-200',
};

const STATUS_STYLES = {
  open: 'bg-red-50 text-red-700 border-red-200',
  partially_waived: 'bg-amber-50 text-amber-800 border-amber-200',
  waived: 'bg-gray-100 text-gray-700 border-gray-200',
};

const formatDate = (value) => {
  if (!value) return '';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? '' : date.toLocaleDateString();
};

// FindingsPage answers "where are we exposed?": every vulnerability in the
// latest scan of each artifact version, one row per CVE, with the artifacts
// that carry it. From here a security admin accepts a risk (a waiver) for one
// artifact, a repository or everywhere; the Waivers tab lists and revokes them.
export const FindingsPage = () => {
  const { t } = useTranslation('security');
  const [searchParams, setSearchParams] = useSearchParams();
  const view = searchParams.get('view') === 'waivers' ? 'waivers' : 'findings';

  const setView = (next) => {
    const params = new URLSearchParams(searchParams);
    if (next === 'findings') params.delete('view');
    else params.set('view', next);
    setSearchParams(params);
  };

  return (
    <div className="space-y-6 p-6">
      <header>
        <h1 className="text-2xl font-semibold text-gray-900">{t('findings.title')}</h1>
        <p className="mt-1 text-sm text-gray-600">{t('findings.subtitle')}</p>
      </header>

      <div className="flex gap-1 border-b border-gray-200" role="tablist" aria-label={t('findings.title')}>
        {['findings', 'waivers'].map((id) => (
          <button
            key={id}
            type="button"
            role="tab"
            aria-selected={view === id}
            onClick={() => setView(id)}
            className={`-mb-px border-b-2 px-4 py-2 text-sm font-medium ${view === id
              ? 'border-blue-600 text-blue-700'
              : 'border-transparent text-gray-600 hover:text-gray-900'}`}
          >
            {t(`findings.tabs.${id}`)}
          </button>
        ))}
      </div>

      {view === 'findings' ? <FindingsView /> : <WaiversTable />}
    </div>
  );
};

const FindingsView = () => {
  const { t } = useTranslation('security');
  const { openArtifact } = useDashboard();
  const { showSuccess } = useToast();

  const [severity, setSeverity] = useState('all');
  const [status, setStatus] = useState('open');
  const [searchInput, setSearchInput] = useState('');
  const [search, setSearch] = useState('');
  const [offset, setOffset] = useState(0);
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(false);
  const [expanded, setExpanded] = useState({});
  const [waiverTarget, setWaiverTarget] = useState(null);

  // Typing waits for a pause before asking the server.
  useEffect(() => {
    const timer = setTimeout(() => setSearch(searchInput.trim()), 300);
    return () => clearTimeout(timer);
  }, [searchInput]);

  useEffect(() => { setOffset(0); }, [severity, status, search]);

  const load = useCallback(async () => {
    setLoading(true);
    setError(false);
    try {
      setData(await findingsService.getFindings({
        severity: severity === 'all' ? '' : severity,
        status,
        search,
        limit: PAGE_SIZE,
        offset,
      }));
    } catch (err) {
      setError(true);
    } finally {
      setLoading(false);
    }
  }, [severity, status, search, offset]);

  useEffect(() => { load(); }, [load]);

  const summary = data?.summary || {};
  const findings = data?.findings || [];
  const total = data?.total || 0;

  const toggle = (id) => setExpanded((prev) => ({ ...prev, [id]: !prev[id] }));

  const handleWaived = (waiver) => {
    showSuccess(t('waivers.created', { id: waiver.vulnerability_id }));
    load();
  };

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
        {SEVERITIES.map((sev) => (
          <button
            key={sev}
            type="button"
            onClick={() => setSeverity(severity === sev ? 'all' : sev)}
            aria-pressed={severity === sev}
            className={`rounded-lg border p-3 text-left ${severity === sev ? 'ring-2 ring-blue-500' : ''} ${SEVERITY_STYLES[sev]}`}
          >
            <div className="text-xs font-medium uppercase tracking-wide">{t(`severity.${sev}`)}</div>
            <div className="mt-1 text-2xl font-semibold">{summary[sev] ?? '—'}</div>
          </button>
        ))}
        <div className="rounded-lg border border-green-200 bg-green-50 p-3 text-green-800">
          <div className="text-xs font-medium uppercase tracking-wide">{t('findings.summary.fixable')}</div>
          <div className="mt-1 text-2xl font-semibold">{summary.fixable ?? '—'}</div>
        </div>
        <button
          type="button"
          onClick={() => setStatus(status === 'waived' ? 'open' : 'waived')}
          aria-pressed={status === 'waived'}
          className={`rounded-lg border border-gray-200 bg-gray-50 p-3 text-left text-gray-700 ${status === 'waived' ? 'ring-2 ring-blue-500' : ''}`}
        >
          <div className="text-xs font-medium uppercase tracking-wide">{t('findings.summary.waived')}</div>
          <div className="mt-1 text-2xl font-semibold">{summary.waived ?? '—'}</div>
        </button>
      </div>

      <div className="rounded-lg border border-gray-200 bg-white">
        <div className="flex flex-wrap items-center gap-3 border-b border-gray-200 p-4">
          <input
            type="search"
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            placeholder={t('findings.searchPlaceholder')}
            aria-label={t('findings.searchPlaceholder')}
            className="w-full max-w-sm rounded-lg border border-gray-300 px-3 py-2 text-sm"
          />
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            aria-label={t('findings.filters.severity')}
            className="rounded-lg border border-gray-300 px-3 py-2 text-sm"
          >
            <option value="all">{t('findings.filters.allSeverities')}</option>
            {SEVERITIES.map((sev) => <option key={sev} value={sev}>{t(`severity.${sev}`)}</option>)}
          </select>
          <select
            value={status}
            onChange={(e) => setStatus(e.target.value)}
            aria-label={t('findings.filters.status')}
            className="rounded-lg border border-gray-300 px-3 py-2 text-sm"
          >
            {['open', 'waived', 'all'].map((value) => (
              <option key={value} value={value}>{t(`findings.filters.statuses.${value}`)}</option>
            ))}
          </select>
          <button
            type="button"
            onClick={load}
            className="ml-auto inline-flex items-center gap-1 rounded-lg border border-gray-300 px-3 py-2 text-sm text-gray-700 hover:bg-gray-50"
          >
            <RefreshCw className="h-4 w-4" aria-hidden="true" />
            {t('findings.refresh')}
          </button>
        </div>

        {loading && <p className="p-6 text-sm text-gray-600">{t('findings.loading')}</p>}
        {!loading && error && (
          <p role="alert" className="m-4 rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-700">{t('findings.loadFailed')}</p>
        )}
        {!loading && !error && findings.length === 0 && (
          <div className="p-10 text-center">
            <h2 className="text-base font-semibold text-gray-900">{t('findings.emptyTitle')}</h2>
            <p className="mt-1 text-sm text-gray-600">{t('findings.emptyBody')}</p>
          </div>
        )}
        {!loading && !error && findings.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="bg-gray-50 text-left text-xs uppercase tracking-wider text-gray-500">
                <tr>
                  <th className="w-8 px-2 py-3"><span className="sr-only">{t('findings.columns.expand')}</span></th>
                  <th className="px-4 py-3">{t('findings.columns.vulnerability')}</th>
                  <th className="px-4 py-3">{t('findings.columns.severity')}</th>
                  <th className="px-4 py-3">{t('findings.columns.cvss')}</th>
                  <th className="px-4 py-3">{t('findings.columns.affected')}</th>
                  <th className="px-4 py-3">{t('findings.columns.fix')}</th>
                  <th className="px-4 py-3">{t('findings.columns.status')}</th>
                  <th className="px-4 py-3"><span className="sr-only">{t('findings.columns.actions')}</span></th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-100">
                {findings.map((finding) => (
                  <FindingRows
                    key={finding.id}
                    finding={finding}
                    expanded={Boolean(expanded[finding.id])}
                    onToggle={() => toggle(finding.id)}
                    onOpenArtifact={(a) => openArtifact(a.artifact_id, a.repository_name, 'findings')}
                    onWaive={setWaiverTarget}
                    t={t}
                  />
                ))}
              </tbody>
            </table>
          </div>
        )}

        {!loading && !error && total > PAGE_SIZE && (
          <div className="flex items-center justify-between border-t border-gray-200 p-4 text-sm text-gray-600">
            <span>{t('findings.pageInfo', { from: offset + 1, to: Math.min(offset + PAGE_SIZE, total), total })}</span>
            <div className="flex gap-2">
              <button
                type="button"
                disabled={offset === 0}
                onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
                className="rounded-lg border border-gray-300 px-3 py-1.5 disabled:opacity-50"
              >
                {t('findings.previous')}
              </button>
              <button
                type="button"
                disabled={offset + PAGE_SIZE >= total}
                onClick={() => setOffset(offset + PAGE_SIZE)}
                className="rounded-lg border border-gray-300 px-3 py-1.5 disabled:opacity-50"
              >
                {t('findings.next')}
              </button>
            </div>
          </div>
        )}
      </div>

      <WaiverDialog
        open={Boolean(waiverTarget)}
        onClose={() => setWaiverTarget(null)}
        onCreated={handleWaived}
        vulnerabilityId={waiverTarget?.vulnerabilityId}
        target={waiverTarget?.target}
        defaultScope={waiverTarget?.scope}
      />
    </div>
  );
};

const FindingRows = ({ finding, expanded, onToggle, onOpenArtifact, onWaive, t }) => {
  const panelId = `finding-${finding.id}`;
  return (
    <>
      <tr className="align-top">
        <td className="px-2 py-3">
          <button
            type="button"
            onClick={onToggle}
            aria-expanded={expanded}
            aria-controls={panelId}
            aria-label={t('findings.showArtifacts', { id: finding.id })}
            className="rounded p-1 text-gray-500 hover:bg-gray-100"
          >
            {expanded ? <ChevronDown className="h-4 w-4" aria-hidden="true" /> : <ChevronRight className="h-4 w-4" aria-hidden="true" />}
          </button>
        </td>
        <td className="px-4 py-3">
          <div className="font-medium text-gray-900">{finding.id}</div>
          {finding.title && finding.title !== finding.id && (
            <div className="mt-0.5 line-clamp-2 max-w-md text-xs text-gray-600">{finding.title}</div>
          )}
        </td>
        <td className="px-4 py-3">
          <span className={`rounded-full border px-2 py-0.5 text-xs font-medium ${SEVERITY_STYLES[finding.severity] || SEVERITY_STYLES.unknown}`}>
            {t(`severity.${finding.severity}`, { defaultValue: finding.severity })}
          </span>
        </td>
        <td className="px-4 py-3 text-gray-700">{finding.score ? finding.score.toFixed(1) : '—'}</td>
        <td className="px-4 py-3 text-gray-700">
          <div>{t('findings.affectedArtifacts', { open: finding.open_artifacts, total: finding.affected_artifacts })}</div>
          <div className="text-xs text-gray-500">{t('findings.repositories', { count: finding.repositories })}</div>
        </td>
        <td className="px-4 py-3">
          {finding.fix_available
            ? <span className="font-medium text-green-700">{(finding.fixed_versions || []).join(', ')}</span>
            : <span className="text-gray-500">{t('findings.noFix')}</span>}
        </td>
        <td className="px-4 py-3">
          <span className={`rounded-full border px-2 py-0.5 text-xs font-medium ${STATUS_STYLES[finding.status] || STATUS_STYLES.open}`}>
            {t(`findings.status.${finding.status}`)}
          </span>
        </td>
        <td className="px-4 py-3 text-right">
          {finding.open_artifacts > 0 && (
            <button
              type="button"
              onClick={() => onWaive({ vulnerabilityId: finding.id, scope: 'tenant', target: {} })}
              className="inline-flex items-center gap-1 text-sm font-medium text-amber-700 hover:underline"
            >
              <ShieldOff className="h-4 w-4" aria-hidden="true" />
              {t('findings.waiveEverywhere')}
            </button>
          )}
        </td>
      </tr>
      {expanded && (
        <tr id={panelId}>
          <td />
          <td colSpan={7} className="bg-gray-50 px-4 py-3">
            <ul className="divide-y divide-gray-200">
              {finding.artifacts.map((a) => (
                <li key={a.artifact_id} className="flex flex-wrap items-center gap-x-6 gap-y-1 py-2">
                  <button type="button" onClick={() => onOpenArtifact(a)} title={`${a.name}:${a.version}`} className="min-w-0 break-words text-left font-medium text-blue-700 hover:underline">
                    {shortLabel(a.name, a.version)}
                  </button>
                  <span className="text-gray-600">{a.repository_name}</span>
                  <span className="text-xs text-gray-600">
                    {(a.packages || []).map((p) => [
                      p.name,
                      p.installed_version,
                      p.fixed_version && `→ ${p.fixed_version}`,
                    ].filter(Boolean).join(' ')).join('; ')}
                  </span>
                  <span className="ml-auto">
                    {a.waived ? (
                      <span className="rounded-full border border-gray-200 bg-white px-2 py-0.5 text-xs text-gray-700">
                        {t('findings.waivedUntil', { date: formatDate(a.waiver_expires_at) })}
                      </span>
                    ) : (
                      <button
                        type="button"
                        onClick={() => onWaive({
                          vulnerabilityId: finding.id,
                          scope: 'artifact',
                          target: {
                            artifactId: a.artifact_id,
                            artifactLabel: shortLabel(a.name, a.version),
                            repositoryId: a.repository_id,
                            repositoryName: a.repository_name,
                          },
                        })}
                        className="text-sm font-medium text-amber-700 hover:underline"
                      >
                        {t('findings.waive')}
                      </button>
                    )}
                  </span>
                </li>
              ))}
            </ul>
          </td>
        </tr>
      )}
    </>
  );
};

export default FindingsPage;
