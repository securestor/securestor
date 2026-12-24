import React, { useState, useEffect } from 'react';
import { ScanHeader } from './ScanHeader';
import { ScanFilters } from './ScanFilters';
import { ScanTable } from './ScanTable';
import { ScanModal } from './ScanModal';
import { ScanDetailsModal } from './ScanDetailsModal';
import { useScanData } from '../../hooks/useScanData';
import { useToast } from '../../../../context/ToastContext';
import { useTranslation } from '../../../../hooks/useTranslation';

const DAY_MS = 24 * 60 * 60 * 1000;

// withinDateRange keeps scans started today (local time), in the last 7 days
// or in the last 30 days.
export const withinDateRange = (startedAt, range, now = new Date()) => {
  if (!range || range === 'all') return true;
  const started = new Date(startedAt);
  if (Number.isNaN(started.getTime())) return false;
  if (range === 'today') {
    const startOfDay = new Date(now.getFullYear(), now.getMonth(), now.getDate());
    return started >= startOfDay;
  }
  const days = range === 'week' ? 7 : range === 'month' ? 30 : null;
  return days === null || now - started <= days * DAY_MS;
};

export const SecurityScanPage = () => {
  const { t } = useTranslation('security');
  const [isCreateScanModalOpen, setIsCreateScanModalOpen] = useState(false);
  const [selectedScan, setSelectedScan] = useState(null);
  const [filters, setFilters] = useState({
    status: 'all',
    type: 'all',
    priority: 'all',
    dateRange: 'all'
  });

  const { 
    scans, 
    loading, 
    error, 
    createScan, 
    refreshScans,
    getScanDetails 
  } = useScanData();
  const { showSuccess, showError } = useToast();

  useEffect(() => {
    refreshScans();
  }, []);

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
    } catch (error) {
      showError(t('messages.detailsFailed') + ': ' + error.message);
    }
  };

  const filteredScans = scans.filter(scan => {
    if (filters.status !== 'all' && scan.status !== filters.status) return false;
    if (filters.type !== 'all' && scan.scan_type !== filters.type) return false;
    if (filters.priority !== 'all' && scan.priority !== filters.priority) return false;
    if (!withinDateRange(scan.started_at, filters.dateRange)) return false;
    return true;
  });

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
              onClick={refreshScans}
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
        onRefresh={refreshScans}
        scanCount={scans.length}
      />
      
      <ScanFilters 
        filters={filters}
        onFiltersChange={setFilters}
      />
      
      <ScanTable 
        scans={filteredScans}
        loading={loading}
        onViewDetails={handleViewScanDetails}
        onRefresh={refreshScans}
      />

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