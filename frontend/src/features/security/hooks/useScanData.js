import { useState, useCallback } from 'react';
import { securityScanService } from '../services/securityScanService';
import logger from '../../../utils/logger';

export const useScanData = () => {
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  const refreshScans = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const scanData = await securityScanService.getAllScans();
      setScans(scanData || []);
      // Don't show error for empty scans - it's valid for new tenants
    } catch (err) {
      logger.error('Error loading scans:', err);
      // Only set error for actual problems, not for empty data
      if (err.message && !err.message.includes('404')) {
        setError(err.message);
      } else {
        // For new tenants, just set empty array without error
        setScans([]);
      }
    } finally {
      setLoading(false);
    }
  }, []);

  const createScan = useCallback(async (scanData) => {
    setError(null);
    try {
      const newScan = await securityScanService.createScan(scanData);
      setScans(prev => [newScan, ...prev]);
      return newScan;
    } catch (err) {
      setError(err.message || 'Failed to create scan');
      throw err;
    }
  }, []);

  const getScanDetails = useCallback(async (scanId) => {
    setError(null);
    try {
      const scanDetails = await securityScanService.getScanDetails(scanId);
      return scanDetails;
    } catch (err) {
      setError(err.message || 'Failed to load scan details');
      throw err;
    }
  }, []);

  const cancelScan = useCallback(async (scanId) => {
    setError(null);
    try {
      await securityScanService.cancelScan(scanId);
      setScans(prev => prev.map(scan => 
        scan.id === scanId ? { ...scan, status: 'cancelled' } : scan
      ));
    } catch (err) {
      setError(err.message || 'Failed to cancel scan');
      throw err;
    }
  }, []);

  return {
    scans,
    loading,
    error,
    refreshScans,
    createScan,
    getScanDetails,
    cancelScan
  };
};