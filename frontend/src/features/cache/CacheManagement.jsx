import React, { useState, useEffect, useCallback } from 'react';
import { useTranslation } from '../../hooks/useTranslation';
import { useCurrentUser } from '../../hooks/useCurrentUser';
import { api } from '../../services/api';
import {
  Download,
  Trash2,
  Shield,
  RefreshCw,
  AlertTriangle,
  CheckCircle,
  Clock,
  Cloud,
  Database,
  HardDrive,
  MinusCircle,
  Package
} from 'lucide-react';
import { formatBytes, formatRelativeTime } from '../../utils/formatters';
import logger from '../../utils/logger';
import { confirmAction } from '../../components/common/ConfirmDialog/confirmAction';
import { useToast } from '../../context/ToastContext';

const PAGE_SIZE = 50;
// While a scan runs, the list is refreshed this often so its result shows up.
const SCAN_POLL_MS = 5000;
const IN_PROGRESS = new Set(['queued', 'scanning']);

const TYPE_COLORS = {
  maven: 'bg-orange-100 text-orange-800',
  npm: 'bg-red-100 text-red-800',
  pypi: 'bg-blue-100 text-blue-800',
  nuget: 'bg-indigo-100 text-indigo-800',
  helm: 'bg-purple-100 text-purple-800',
  docker: 'bg-cyan-100 text-cyan-800'
};

const STATUS_STYLES = {
  pending: { color: 'bg-gray-100 text-gray-800', icon: Clock },
  queued: { color: 'bg-gray-100 text-gray-800', icon: Clock },
  scanning: { color: 'bg-blue-100 text-blue-800', icon: RefreshCw },
  completed: { color: 'bg-green-100 text-green-800', icon: CheckCircle },
  quarantined: { color: 'bg-red-100 text-red-800', icon: AlertTriangle },
  failed: { color: 'bg-red-100 text-red-800', icon: AlertTriangle },
  // Indexes, metadata and image layers: no scanner reads them.
  not_applicable: { color: 'bg-gray-50 text-gray-500', icon: MinusCircle }
};

// What an item is; packages are what users count as artifacts.
const KINDS = ['package', 'metadata', 'layer'];

const StatCard = ({ title, value, subtitle, icon: Icon }) => (
  <div className="bg-white rounded-lg shadow p-6">
    <div className="flex items-center justify-between mb-2">
      <h3 className="text-sm font-medium text-gray-600">{title}</h3>
      {Icon && <Icon className="w-5 h-5 text-gray-400" />}
    </div>
    <div className="text-2xl font-bold text-gray-900">{value}</div>
    {subtitle && <div className="mt-2 text-sm text-gray-500">{subtitle}</div>}
  </div>
);

// Cache management over the remote proxy's on-disk cache. The list is this
// tenant's record of what it pulled through the proxy; "in cache" says whether
// the shared store still holds the bytes. Flushing and deleting act on the
// shared store, so only platform admins get those controls.
const CacheManagement = () => {
  const { t } = useTranslation('cache');
  const { showDeleted, showError, showWarning } = useToast();
  const { isSuperAdmin } = useCurrentUser();
  const [cacheItems, setCacheItems] = useState([]);
  const [stats, setStats] = useState(null);
  const [selectedType, setSelectedType] = useState('all');
  const [selectedKind, setSelectedKind] = useState('all');
  const [sortBy, setSortBy] = useState('last_accessed');
  const [sortOrder, setSortOrder] = useState('desc');
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(0);
  const [loading, setLoading] = useState(false);
  const [scanningItems, setScanningItems] = useState(new Set());

  // quiet: refresh in place (polling), without the loading state.
  const fetchCacheItems = useCallback(async ({ quiet = false } = {}) => {
    if (!quiet) setLoading(true);
    try {
      const params = new URLSearchParams({
        page: page.toString(),
        limit: PAGE_SIZE.toString(),
        sort: sortBy,
        order: sortOrder
      });
      if (selectedType !== 'all') {
        params.append('type', selectedType);
      }
      if (selectedKind !== 'all') {
        params.append('kind', selectedKind);
      }
      const data = await api.get(`/cache/items?${params}`);
      setCacheItems(data.items || []);
      setTotalPages(data.total_pages || 0);
    } catch (error) {
      logger.error('Failed to fetch cache items:', error);
      if (!quiet) {
        setCacheItems([]);
        setTotalPages(0);
      }
    } finally {
      if (!quiet) setLoading(false);
    }
  }, [page, selectedType, selectedKind, sortBy, sortOrder]);

  const fetchCacheStats = useCallback(async () => {
    try {
      setStats(await api.get('/cache/stats'));
    } catch (error) {
      logger.error('Failed to fetch cache stats:', error);
      setStats(null);
    }
  }, []);

  const refresh = useCallback(() => {
    fetchCacheItems();
    fetchCacheStats();
  }, [fetchCacheItems, fetchCacheStats]);

  useEffect(() => {
    fetchCacheItems();
  }, [fetchCacheItems]);

  useEffect(() => {
    fetchCacheStats();
    const interval = setInterval(fetchCacheStats, 30000);
    return () => clearInterval(interval);
  }, [fetchCacheStats]);

  // A scan finishes in the background: poll until no listed item is in progress.
  const scanInProgress = cacheItems.some(item => IN_PROGRESS.has(item.scan_status));
  useEffect(() => {
    if (!scanInProgress) return undefined;
    const interval = setInterval(() => {
      fetchCacheItems({ quiet: true });
      fetchCacheStats();
    }, SCAN_POLL_MS);
    return () => clearInterval(interval);
  }, [scanInProgress, fetchCacheItems, fetchCacheStats]);

  const handleScanItem = async (item) => {
    setScanningItems(prev => new Set(prev).add(item.id));
    try {
      await api.post(`/cache/items/${item.id}/scan`);
      await fetchCacheItems({ quiet: true });
      fetchCacheStats();
    } catch (error) {
      logger.error('Failed to trigger scan:', error);
      showError(`${t('messages.scanFailed')} ${item.artifact_path}`);
    } finally {
      setScanningItems(prev => {
        const next = new Set(prev);
        next.delete(item.id);
        return next;
      });
    }
  };

  const handleDeleteItem = async (item) => {
    if (!(await confirmAction({ action: 'delete', title: `${t('messages.confirmDelete')} "${item.artifact_path}"?` }))) {
      return;
    }
    try {
      const response = await api.delete(`/cache/items/${item.id}`);
      if (response && response.record_deleted === false) {
        showWarning(t('messages.quarantineKept'));
      } else {
        showDeleted(t('messages.deleted', { name: item.artifact_path }));
      }
      refresh();
    } catch (error) {
      logger.error('Failed to delete cached item:', error);
      showError(`${t('messages.deleteFailed')} ${item.artifact_path}`);
    }
  };

  const handleDownloadItem = async (item) => {
    try {
      const headers = { 'X-Tenant-Slug': api.getCurrentTenantSlug() };
      const tenantId = api.getCurrentTenantId();
      if (tenantId) {
        headers['X-Tenant-ID'] = tenantId;
      }
      const response = await fetch(`${api.baseURL}/cache/items/${item.id}/download`, {
        headers,
        credentials: 'same-origin'
      });
      if (!response.ok) {
        throw new Error(`Download failed with status ${response.status}`);
      }
      const blob = await response.blob();
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = item.artifact_path.split('/').pop() || 'artifact';
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(url);
      document.body.removeChild(a);
    } catch (error) {
      logger.error('Failed to download:', error);
      showError(`${t('messages.downloadFailed')} ${item.artifact_path}`);
    }
  };

  const handleFlushCache = async () => {
    if (!(await confirmAction({ action: 'flush', title: t('messages.confirmFlush'), message: t('messages.confirmFlushNote') }))) {
      return;
    }
    try {
      await api.post('/cache/flush');
      showDeleted(t('messages.flushed'));
      refresh();
    } catch (error) {
      logger.error('Failed to flush cache:', error);
      showError(t('messages.flushFailed'));
    }
  };

  const ScanStatusBadge = ({ status }) => {
    const key = STATUS_STYLES[status] ? status : 'pending';
    const style = STATUS_STYLES[key];
    const Icon = style.icon;
    return (
      <span
        className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium ${style.color}`}
        title={t(`statusHints.${key}`)}
      >
        <Icon className={`w-3 h-3 mr-1 ${key === 'scanning' ? 'animate-spin' : ''}`} />
        {t(`status.${key}`)}
      </span>
    );
  };

  const scanDisabledReason = (item) => {
    if (item.scan_status === 'not_applicable') return t('actions.scanNotApplicable');
    if (item.artifact_type === 'docker' && item.content_kind === 'package') return t('actions.scanTag');
    if (!item.in_cache) return t('actions.scanNotCached');
    if (IN_PROGRESS.has(item.scan_status) || scanningItems.has(item.id)) return t('actions.scanInProgress');
    return null;
  };

  const store = stats?.proxy_store;
  const shared = store?.shared;
  const statColumns = 4 + (store ? 1 : 0) + (shared ? 1 : 0);

  return (
    <div className="cache-management p-6">
      <div className="mb-6">
        <h1 className="text-3xl font-bold text-gray-900">{t('page.title')}</h1>
        <p className="text-gray-600 mt-2">{t('page.description')}</p>
      </div>

      <div className={`grid grid-cols-1 md:grid-cols-2 ${{ 4: 'lg:grid-cols-4', 5: 'lg:grid-cols-5', 6: 'lg:grid-cols-6' }[statColumns]} gap-4 mb-6`}>
        <StatCard
          title={t('stats.cachedItems')}
          value={stats?.total_items || 0}
          subtitle={t('stats.cachedItemsDetail', {
            packages: stats?.package_items || 0,
            size: formatBytes(stats?.total_size_bytes || 0)
          })}
          icon={Package}
        />
        <StatCard
          title={t('stats.pendingScans')}
          value={stats?.pending_scans || 0}
          subtitle={t('stats.scanBreakdown', {
            scanned: stats?.scanned_items || 0,
            failed: stats?.failed_scans || 0,
            notScannable: stats?.not_scannable || 0
          })}
          icon={Clock}
        />
        <StatCard title={t('stats.quarantinedItems')} value={stats?.quarantined_items || 0} icon={AlertTriangle} />
        <StatCard title={t('stats.avgHitCount')} value={(stats?.avg_hit_count || 0).toFixed(1)} icon={CheckCircle} />
        {store && (
          <StatCard
            title={t('stats.proxyStore')}
            value={formatBytes(store.size_bytes || 0)}
            subtitle={store.max_bytes > 0
              ? t('stats.proxyStoreLimit', { entries: store.entries || 0, limit: formatBytes(store.max_bytes) })
              : t('stats.proxyStoreUnbounded', { entries: store.entries || 0 })}
            icon={HardDrive}
          />
        )}
        {shared && (
          <StatCard
            title={t('stats.sharedStore')}
            value={formatBytes(shared.size_bytes || 0)}
            subtitle={shared.measured_at
              ? t('stats.sharedStoreDetail', { entries: shared.entries || 0, store: shared.store })
              : t('stats.sharedStoreNotMeasured', { store: shared.store })}
            icon={Cloud}
          />
        )}
      </div>

      <div className="bg-white rounded-lg shadow p-4 mb-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex gap-4">
            <select
              value={selectedType}
              onChange={(e) => {
                setSelectedType(e.target.value);
                setPage(1);
              }}
              className="border border-gray-300 rounded-md px-3 py-2 text-sm"
              aria-label={t('table.type')}
            >
              <option value="all">{t('filters.allTypes')}</option>
              <option value="maven">{t('filters.maven')}</option>
              <option value="npm">{t('filters.npm')}</option>
              <option value="pypi">{t('filters.pypi')}</option>
              <option value="nuget">{t('filters.nuget')}</option>
              <option value="helm">{t('filters.helm')}</option>
              <option value="docker">{t('filters.docker')}</option>
              <option value="go">{t('filters.go')}</option>
              <option value="cargo">{t('filters.cargo')}</option>
              <option value="conan">{t('filters.conan')}</option>
              <option value="terraform">{t('filters.terraform')}</option>
              <option value="model">{t('filters.model')}</option>
              <option value="dataset">{t('filters.dataset')}</option>
            </select>
            <select
              value={selectedKind}
              onChange={(e) => {
                setSelectedKind(e.target.value);
                setPage(1);
              }}
              className="border border-gray-300 rounded-md px-3 py-2 text-sm"
              aria-label={t('filters.kind')}
            >
              <option value="all">{t('filters.allKinds')}</option>
              {KINDS.map(kind => (
                <option key={kind} value={kind}>{t(`kind.${kind}`)}</option>
              ))}
            </select>
            <select
              value={`${sortBy}:${sortOrder}`}
              onChange={(e) => {
                const [by, order] = e.target.value.split(':');
                setSortBy(by);
                setSortOrder(order);
                setPage(1);
              }}
              className="border border-gray-300 rounded-md px-3 py-2 text-sm"
              aria-label={t('filters.sort')}
            >
              <option value="last_accessed:desc">{t('filters.sortRecent')}</option>
              <option value="size_bytes:desc">{t('filters.sortLargest')}</option>
              <option value="hit_count:desc">{t('filters.sortMostUsed')}</option>
              <option value="artifact_name:asc">{t('filters.sortName')}</option>
            </select>
          </div>

          <div className="flex gap-2">
            <button
              onClick={refresh}
              className="inline-flex items-center px-4 py-2 border border-gray-300 rounded-md shadow-sm text-sm font-medium text-gray-700 bg-white hover:bg-gray-50 focus:outline-none focus:ring-2 focus:ring-blue-500"
            >
              <RefreshCw className="w-4 h-4 mr-2" />
              {t('buttons.refresh')}
            </button>
            {isSuperAdmin && (
              <button
                onClick={handleFlushCache}
                className="inline-flex items-center px-4 py-2 border border-transparent rounded-md shadow-sm text-sm font-medium text-white bg-red-600 hover:bg-red-700 focus:outline-none focus:ring-2 focus:ring-red-500"
              >
                <Trash2 className="w-4 h-4 mr-2" />
                {t('buttons.flush')}
              </button>
            )}
          </div>
        </div>
      </div>

      <div className="bg-white rounded-lg shadow overflow-hidden">
        {loading ? (
          <div className="text-center py-12">
            <RefreshCw className="w-8 h-8 animate-spin mx-auto text-gray-400" />
            <p className="mt-2 text-gray-600">{t('messages.loading')}</p>
          </div>
        ) : cacheItems.length === 0 ? (
          <div className="text-center py-12">
            <Database className="w-12 h-12 mx-auto text-gray-400" />
            <p className="mt-2 text-gray-600">{t('messages.noItems')}</p>
          </div>
        ) : (
          <>
            <table className="min-w-full divide-y divide-gray-200">
              <thead className="bg-gray-50">
                <tr>
                  {['artifactPath', 'type', 'inCache', 'size', 'hits', 'lastAccessed', 'scanStatus'].map(key => (
                    <th key={key} className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                      {t(`table.${key}`)}
                    </th>
                  ))}
                  <th className="px-6 py-3 text-right text-xs font-medium text-gray-500 uppercase tracking-wider">
                    {t('table.actions')}
                  </th>
                </tr>
              </thead>
              <tbody className="bg-white divide-y divide-gray-200">
                {cacheItems.map(item => (
                  <tr key={item.id} className="hover:bg-gray-50">
                    <td className="px-6 py-4 text-sm max-w-md" title={item.artifact_path}>
                      <div className="font-mono text-gray-900 truncate">{item.artifact_path}</div>
                      {item.content_kind && item.content_kind !== 'package' && (
                        <span className="mt-1 inline-block text-xs text-gray-500" title={t(`kindHints.${item.content_kind}`)}>
                          {t(`kind.${item.content_kind}`)}
                        </span>
                      )}
                    </td>
                    <td className="px-6 py-4 whitespace-nowrap">
                      <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium ${TYPE_COLORS[item.artifact_type] || 'bg-gray-100 text-gray-800'}`}>
                        {item.artifact_type}
                      </span>
                    </td>
                    <td className="px-6 py-4 whitespace-nowrap text-sm">
                      {item.in_cache
                        ? <span className="text-green-700">{t('table.cached')}</span>
                        : <span className="text-gray-500" title={t('messages.notCachedHint')}>{t('table.notCached')}</span>}
                    </td>
                    <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-900">
                      {formatBytes(item.size_bytes)}
                    </td>
                    <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-900">
                      {item.hit_count}
                    </td>
                    <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-500">
                      {formatRelativeTime(item.last_accessed)}
                    </td>
                    <td className="px-6 py-4 whitespace-nowrap">
                      <ScanStatusBadge status={item.scan_status} />
                    </td>
                    <td className="px-6 py-4 whitespace-nowrap text-right text-sm font-medium">
                      <div className="flex justify-end gap-2">
                        <button
                          onClick={() => handleScanItem(item)}
                          disabled={Boolean(scanDisabledReason(item))}
                          className="text-blue-600 hover:text-blue-900 disabled:text-gray-400 disabled:cursor-not-allowed"
                          title={scanDisabledReason(item) || t('actions.scan')}
                          aria-label={t('actions.scan')}
                        >
                          <Shield className="w-4 h-4" />
                        </button>
                        <button
                          onClick={() => handleDownloadItem(item)}
                          disabled={!item.in_cache}
                          className="text-green-600 hover:text-green-900 disabled:text-gray-400 disabled:cursor-not-allowed"
                          title={t('actions.download')}
                          aria-label={t('actions.download')}
                        >
                          <Download className="w-4 h-4" />
                        </button>
                        {isSuperAdmin && (
                          <button
                            onClick={() => handleDeleteItem(item)}
                            className="text-red-600 hover:text-red-900"
                            title={t('actions.remove')}
                            aria-label={t('actions.remove')}
                          >
                            <Trash2 className="w-4 h-4" />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>

            {totalPages > 1 && (
              <div className="bg-white px-4 py-3 flex items-center justify-between border-t border-gray-200 sm:px-6">
                <p className="text-sm text-gray-700">
                  {t('messages.page')} <span className="font-medium">{page}</span> {t('messages.of')} <span className="font-medium">{totalPages}</span>
                </p>
                <nav className="relative z-0 inline-flex rounded-md shadow-sm -space-x-px">
                  <button
                    onClick={() => setPage(p => Math.max(1, p - 1))}
                    disabled={page === 1}
                    className="relative inline-flex items-center px-3 py-2 rounded-l-md border border-gray-300 bg-white text-sm font-medium text-gray-500 hover:bg-gray-50 disabled:opacity-50 disabled:cursor-not-allowed"
                  >
                    {t('buttons.previous')}
                  </button>
                  <button
                    onClick={() => setPage(p => Math.min(totalPages, p + 1))}
                    disabled={page >= totalPages}
                    className="relative inline-flex items-center px-3 py-2 rounded-r-md border border-gray-300 bg-white text-sm font-medium text-gray-500 hover:bg-gray-50 disabled:opacity-50 disabled:cursor-not-allowed"
                  >
                    {t('buttons.next')}
                  </button>
                </nav>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
};

export default CacheManagement;
