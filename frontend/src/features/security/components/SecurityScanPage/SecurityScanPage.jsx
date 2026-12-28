import React, { useState, useEffect, useCallback } from 'react';
import { ScanHeader } from './ScanHeader';
import { ScanFilters } from './ScanFilters';
import { ScanTable } from './ScanTable';
import { ScanModal } from './ScanModal';
import { ScanDetailsModal } from './ScanDetailsModal';
import { useScanData } from '../../hooks/useScanData';
import { securityScanService } from '../../services/securityScanService';
import { activeScan } from '../../../artifacts/components/artifactVersionUtils';
import { useScanPolling } from '../../../../hooks/useScanPolling';
import { useToast } from '../../../../context/ToastContext';
import { useTranslation } from '../../../../hooks/useTranslation';

const DAY_MS = 24 * 60 * 60 * 1000;

const PAGE_SIZE = 25;
const NO_FILTERS = { status: 'all', type: 'all', priority: 'all', dateRange: 'all' };

// sinceOf turns a date filter into the time scans must have started after:
// today (local time), the last 7 days or the last 30 days.
export const sinceOf = (range, now = new Date()) => {
  if (range === 'today') return new Date(now.getFullYear(), now.getMonth(), now.getDate()).toISOString();
  const days = { week: 7, month: 30 }[range];
  return days ? new Date(now.getTime() - days * DAY_MS).toISOString() : undefined;
};

export const SecurityScanPage = () => {
  const { t } = useTranslation('security');
  const [isCreateScanModalOpen, setIsCreateScanModalOpen] = useState(false);
  const [selectedScan, setSelectedScan] = useState(null);
  const [filters, setFilters] = useState(NO_FILTERS);
  const [offset, setOffset] = useState(0);

  const { 
    scans, 
    total,
    loading, 
    error, 
    createScan, 
    refreshScans: loadScans,
    getScanDetails 
  } = useScanData();
  const { showSuccess, showError } = useToast();

  const refreshScans = useCallback((options) => loadScans({
    status: filters.status,
    type: filters.type,
    priority: filters.priority,
    since: sinceOf(filters.dateRange),
    limit: PAGE_SIZE,
    offset,
  }, options), [loadScans, filters, offset]);

  useEffect(() => { refreshScans(); }, [refreshScans]);

  // While a scan waits or runs, its status changes on the server only.
  const openScan = activeScan([selectedScan]);
  useScanPolling(Boolean(openScan || activeScan(scans)), async () => {
    await refreshScans({ quiet: true });
    if (!openScan) return;
    const details = await securityScanService.getScanDetails(openScan.id);
    setSelectedScan((current) => (current?.id === openScan.id ? { ...current, ...details } : current));
  });

  // The last page can empty out while it is open.
  useEffect(() => {
    if (!loading && offset > 0 && total <= offset) setOffset(Math.max(0, Math.ceil(total / PAGE_SIZE) - 1) * PAGE_SIZE);
  }, [loading, offset, total]);

  const changeFilters = (next) => {
    setFilters(next);
    setOffset(0);
  };
  const filtered = Object.values(filters).some((value) => value !== 'all');

  const handleCreateScan = async (scanData) => {
    try {
      await createScan(scanData);
      setIsCreateScanModalOpen(false);
      showSuccess(t('messages.scanInitiated'));
      refreshScans();
    } catch (error) {
      showError(t('messages.scanFailed') + ': ' + error.message);
    }
  };

  const handleViewScanDetails = async (scan) => {
    try {
      const details = await getScanDetails(scan.id);
      // The list row names the artifact; the details carry the full results.
      setSelectedScan({ ...scan, ...details });
      if (details.status !== scan.status) refreshScans({ quiet: true });
    } catch (error) {
      showError(t('messages.detailsFailed') + ': ' + error.message);
    }
  };

  if (error) {
    const isAccessDenied = error.includes('Access denied') || error.includes('403');
    return (
      <div className="flex-1 min-w-0 p-3 sm:p-4 lg:p-6">
        <div className={`border rounded-lg p-6 ${
          isAccessDenied ? 'bg-yellow-50 border-yellow-200' : 'bg-red-50 border-red-200'
        }`}>
          <h3 className={`font-medium text-lg mb-2 ${
            isAccessDenied ? 'text-yellow-800' : 'text-red-800'
          }`}>
            {isAccessDenied ? 'Access Restricted' : t('messages.errorLoading')}
          </h3>
          <p className={`mb-4 ${
            isAccessDenied ? 'text-yellow-700' : 'text-red-600'
          }`}>
            {error}
          </p>
          {isAccessDenied ? (
            <p className="text-yellow-600 text-sm">
              You don't have permission to access security scans for this tenant.
            </p>
          ) : (
            <button 
              onClick={() => refreshScans()}
              className="bg-red-600 text-white px-4 py-2 rounded-md hover:bg-red-700 transition"
            >
              {t('messages.retry')}
            </button>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className="flex-1 min-w-0 p-3 sm:p-4 lg:p-6">
      <ScanHeader 
        onCreateScan={() => setIsCreateScanModalOpen(true)}
        onRefresh={() => refreshScans()}
        scanCount={total}
        filtered={filtered}
      />
      
      <ScanFilters 
        filters={filters}
        onFiltersChange={changeFilters}
        onClear={() => changeFilters(NO_FILTERS)}
      />
      
      <ScanTable 
        scans={scans}
        filtered={filtered}
        loading={loading}
        onViewDetails={handleViewScanDetails}
        onRefresh={() => refreshScans()}
      />

      {!loading && total > PAGE_SIZE && (
        <nav className="mt-4 flex items-center justify-between text-sm text-gray-600" aria-label={t('paging.label')}>
          <span>{t('paging.range', { from: offset + 1, to: offset + scans.length, total })}</span>
          <div className="flex gap-2">
            <button
              type="button"
              disabled={offset === 0}
              onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
              className="rounded-md border border-gray-300 bg-white px-3 py-1 hover:bg-gray-50 disabled:opacity-50"
            >
              {t('paging.previous')}
            </button>
            <button
              type="button"
              disabled={offset + scans.length >= total}
              onClick={() => setOffset(offset + PAGE_SIZE)}
              className="rounded-md border border-gray-300 bg-white px-3 py-1 hover:bg-gray-50 disabled:opacity-50"
            >
              {t('paging.next')}
            </button>
          </div>
        </nav>
      )}

      {isCreateScanModalOpen && (
        <ScanModal
          onClose={() => setIsCreateScanModalOpen(false)}
          onSubmit={handleCreateScan}
        />
      )}

      {selectedScan && (
        <ScanDetailsModal
          scan={selectedScan}
          onClose={() => setSelectedScan(null)}
        />
      )}
    </div>
  );
};