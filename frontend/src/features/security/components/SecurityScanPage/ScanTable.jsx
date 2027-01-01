import React from 'react';
import { 
  Eye, 
  Clock,
  CheckCircle,
  XCircle,
  AlertTriangle,
  StopCircle
} from 'lucide-react';
import { useTranslation } from '../../../../hooks/useTranslation';
import { useDashboard } from '../../../../context/DashboardContext/useDashboard';
import { shorten, shortName } from '../../../../utils/shorten';
import { scanTypeLabel } from '../../../../utils/scanType';

// ArtifactName links a scan to its artifact's page, unless the scan is of a
// cache item or the artifact has been deleted.
const ArtifactName = ({ scan, onOpen }) => {
  const { t } = useTranslation('security');
  const full = scan.artifact_name || t('table.unknownArtifact');
  const label = shortName(full);
  if (!scan.artifact_id || scan.is_cache_scan || scan.artifact_deleted) {
    return <span className="block min-w-0 truncate" title={full}>{label}</span>;
  }
  return (
    <button
      type="button"
      onClick={() => onOpen(scan.artifact_id, undefined, 'findings')}
      title={full}
      className="block min-w-0 max-w-full truncate text-left text-blue-700 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
    >
      {label}
    </button>
  );
};

const versionLabel = (scan) => {
  if (scan.artifact_version && scan.artifact_version !== 'N/A') return `v${shorten(scan.artifact_version, 24)}`;
  return scan.is_cache_scan ? `${scan.artifact_type || scan.scan_type} package` : '';
};

const FINDING_STYLES = [
  ['critical', 'bg-red-100 text-red-800'],
  ['high', 'bg-orange-100 text-orange-800'],
  ['medium', 'bg-yellow-100 text-yellow-800'],
  ['low', 'bg-blue-100 text-blue-800'],
];

// ScanFindings says in counts what a scan found. A scan whose checks did not
// all run is never shown as clean.
const ScanFindings = ({ scan }) => {
  const { t } = useTranslation('security');
  const s = scan.result_summary;
  if (!s) return <span className="text-gray-500" title={scan.error_message || undefined}>-</span>;
  const chip = (key, style, text) => (
    <span key={key} className={`px-2 py-0.5 rounded text-xs font-medium ${style}`}>{text}</span>
  );
  const chips = [];
  if (s.malware > 0) chips.push(chip('malware', 'bg-red-600 text-white', t('table.findings.malware')));
  FINDING_STYLES.forEach(([key, style]) => {
    if (s[key] > 0) chips.push(chip(key, style, t(`table.findings.${key}`, { count: s[key] })));
  });
  const other = s.total - s.critical - s.high - s.medium - s.low;
  if (other > 0) chips.push(chip('other', 'bg-gray-100 text-gray-700', t('table.findings.other', { count: other })));
  if (s.license_violations > 0) chips.push(chip('license', 'bg-purple-100 text-purple-800', t('table.findings.license', { count: s.license_violations })));
  if (s.incomplete) chips.push(chip('incomplete', 'bg-amber-50 text-amber-800 border border-amber-200', t('table.findings.incomplete')));
  if (chips.length === 0) chips.push(chip('none', 'bg-green-100 text-green-800', t('table.findings.none')));
  return <div className="flex max-w-[18rem] flex-wrap gap-1">{chips}</div>;
};

export const ScanTable = ({ scans, loading, filtered, onViewDetails, onRefresh }) => {
  const { t } = useTranslation('security');
  const { openArtifact } = useDashboard();
  const getStatusIcon = (status) => {
    switch (status) {
      case 'completed':
        return <CheckCircle className="h-5 w-5 text-green-500" />;
      case 'running':
        return <Clock className="h-5 w-5 text-blue-500 animate-spin" />;
      case 'failed':
        return <XCircle className="h-5 w-5 text-red-500" />;
      case 'cancelled':
        return <StopCircle className="h-5 w-5 text-gray-500" />;
      default:
        return <AlertTriangle className="h-5 w-5 text-yellow-500" />;
    }
  };

  const getStatusBadge = (status) => {
    const baseClasses = "px-2 py-1 rounded-full text-xs font-medium";
    switch (status) {
      case 'completed':
        return `${baseClasses} bg-green-100 text-green-800`;
      case 'running':
        return `${baseClasses} bg-blue-100 text-blue-800`;
      case 'failed':
        return `${baseClasses} bg-red-100 text-red-800`;
      case 'cancelled':
        return `${baseClasses} bg-gray-100 text-gray-800`;
      default:
        return `${baseClasses} bg-yellow-100 text-yellow-800`;
    }
  };

  const getPriorityBadge = (priority) => {
    const baseClasses = "px-2 py-1 rounded-full text-xs font-medium";
    switch (priority) {
      case 'critical':
        return `${baseClasses} bg-red-100 text-red-800`;
      case 'high':
        return `${baseClasses} bg-orange-100 text-orange-800`;
      case 'normal':
        return `${baseClasses} bg-blue-100 text-blue-800`;
      case 'low':
        return `${baseClasses} bg-gray-100 text-gray-800`;
      default:
        return `${baseClasses} bg-gray-100 text-gray-800`;
    }
  };

  const formatDate = (dateString) => {
    return new Date(dateString).toLocaleString();
  };

  const formatDuration = (seconds) => {
    if (!seconds) return '-';
    const mins = Math.floor(seconds / 60);
    const secs = seconds % 60;
    return `${mins}m ${secs}s`;
  };

  if (loading) {
    return (
      <div className="bg-white rounded-lg shadow-sm border">
        <div className="p-8 text-center">
          <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-600 mx-auto"></div>
          <p className="mt-4 text-gray-600">{t('table.loading')}</p>
        </div>
      </div>
    );
  }

  if (scans.length === 0) {
    return (
      <div className="bg-white rounded-lg shadow-sm border">
        <div className="p-8 text-center">
          <Clock className="h-12 w-12 text-gray-400 mx-auto mb-4" />
          <h3 className="text-lg font-medium text-gray-900 mb-2">{t(filtered ? 'table.noMatch' : 'table.noScans')}</h3>
          <p className="text-gray-600 mb-4">
            {t(filtered ? 'table.noMatchDescription' : 'table.noScansDescription')}
          </p>
          <button
            onClick={onRefresh}
            className="bg-blue-600 hover:bg-blue-700 text-white px-4 py-2 rounded-lg transition"
          >
            {t('table.refresh')}
          </button>
        </div>
      </div>
    );
  }

  return (
    <>
    <div className="md:hidden space-y-3">
      {scans.map((scan) => (
        <div key={scan.id} className="bg-white rounded-lg shadow-sm border p-4">
          <div className="flex items-start justify-between gap-2">
            <div className="min-w-0">
              <div className="font-medium text-gray-900 truncate">
                <ArtifactName scan={scan} onOpen={openArtifact} />
              </div>
              <div className="truncate text-sm text-gray-500" title={scan.artifact_version || undefined}>{versionLabel(scan)}</div>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              {getStatusIcon(scan.status)}
              <span className={getStatusBadge(scan.status)}>{scan.status}</span>
            </div>
          </div>
          <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1 text-sm text-gray-600">
            <span className="capitalize">{scanTypeLabel(scan.scan_type)}</span>
            <span className={getPriorityBadge(scan.priority)}>{scan.priority}</span>
            <span>{formatDate(scan.started_at)}</span>
            <span>{formatDuration(scan.duration)}</span>
          </div>
          <div className="mt-2"><ScanFindings scan={scan} /></div>
          <button
            onClick={() => onViewDetails(scan)}
            className="mt-3 text-blue-600 hover:text-blue-900 flex items-center space-x-1 text-sm font-medium"
          >
            <Eye className="h-4 w-4" />
            <span>{t('table.view')}</span>
          </button>
        </div>
      ))}
    </div>
    <div className="hidden md:block bg-white rounded-lg shadow-sm border overflow-hidden">
      <div className="overflow-x-auto">
        <table className="min-w-full divide-y divide-gray-200">
          <thead className="bg-gray-50">
            <tr>
              <th className="px-3 lg:px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                {t('table.artifact')}
              </th>
              <th className="px-3 lg:px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                {t('table.type')}
              </th>
              <th className="px-3 lg:px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                {t('table.status')}
              </th>
              <th className="px-3 lg:px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                {t('table.priority')}
              </th>
              <th className="px-3 lg:px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                {t('table.started')}
              </th>
              <th className="px-3 lg:px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                {t('table.duration')}
              </th>
              <th className="px-3 lg:px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                {t('table.findings.title')}
              </th>
              <th className="px-3 lg:px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                {t('table.actions')}
              </th>
            </tr>
          </thead>
          <tbody className="bg-white divide-y divide-gray-200">
            {scans.map((scan) => (
              <tr key={scan.id} className="hover:bg-gray-50">
                <td className="px-3 lg:px-6 py-4 whitespace-nowrap text-sm text-gray-900">
                  <div className="max-w-[14rem] 2xl:max-w-[20rem]">
                    <div className="font-medium flex items-center gap-2">
                      <ArtifactName scan={scan} onOpen={openArtifact} />
                      {scan.is_cache_scan && (
                        <span className="shrink-0 px-2 py-0.5 text-xs bg-blue-100 text-blue-700 rounded">
                          {t('table.cache')}
                        </span>
                      )}
                      {scan.artifact_deleted && !scan.is_cache_scan && (
                        <span className="shrink-0 px-2 py-0.5 text-xs bg-gray-100 text-gray-600 rounded">
                          {t('table.deleted')}
                        </span>
                      )}
                    </div>
                    <div className="truncate text-gray-500" title={scan.artifact_version || undefined}>
                      {versionLabel(scan)}
                    </div>
                  </div>
                </td>
                <td className="px-3 lg:px-6 py-4 whitespace-nowrap text-sm text-gray-900">
                  <span className="capitalize">{scanTypeLabel(scan.scan_type)}</span>
                </td>
                <td className="px-3 lg:px-6 py-4 whitespace-nowrap">
                  <div className="flex items-center space-x-2">
                    {getStatusIcon(scan.status)}
                    <span className={getStatusBadge(scan.status)}>
                      {scan.status}
                    </span>
                  </div>
                </td>
                <td className="px-3 lg:px-6 py-4 whitespace-nowrap">
                  <span className={getPriorityBadge(scan.priority)}>
                    {scan.priority}
                  </span>
                </td>
                <td className="px-3 lg:px-6 py-4 whitespace-nowrap text-sm text-gray-900">
                  {formatDate(scan.started_at)}
                </td>
                <td className="px-3 lg:px-6 py-4 whitespace-nowrap text-sm text-gray-900">
                  {formatDuration(scan.duration)}
                </td>
                <td className="px-3 lg:px-6 py-4 whitespace-nowrap text-sm text-gray-900">
                  <ScanFindings scan={scan} />
                </td>
                <td className="px-3 lg:px-6 py-4 whitespace-nowrap text-sm font-medium">
                  <button
                    onClick={() => onViewDetails(scan)}
                    className="text-blue-600 hover:text-blue-900 flex items-center space-x-1"
                  >
                    <Eye className="h-4 w-4" />
                    <span>{t('table.view')}</span>
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
    </>
  );
};