import { useState, useCallback, useRef } from 'react';
import { securityScanService } from '../services/securityScanService';
import logger from '../../../utils/logger';

export const useScanData = () => {
  const [scans, setScans] = useState([]);
  const [total, setTotal] = useState(0);
  const latest = useRef(0);
  const visiblyLoading = useRef(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  // quiet: for asking again in the background. The list stays on screen, also
  // when it fails, and it never replaces a load the user is waiting for.
  const refreshScans = useCallback(async (query, { quiet = false } = {}) => {
    if (quiet && visiblyLoading.current) return;
    // Only the answer to the newest question is shown.
    const request = ++latest.current;
    if (!quiet) {
      visiblyLoading.current = true;
      setLoading(true);
      setError(null);
    }
    try {
      const page = await securityScanService.getScans(query);
      if (request !== latest.current) return;
      setScans(page.scans);
      setTotal(page.total);
      // Don't show error for empty scans - it's valid for new tenants
    } catch (err) {
      if (request !== latest.current) return;
      logger.error('Error loading scans:', err);
      if (quiet) return;
      // Only set error for actual problems, not for empty data
      if (err.message && !err.message.includes('404')) {
        setError(err.message);
      } else {
        // For new tenants, just set empty array without error
        setScans([]);
        setTotal(0);
      }
    } finally {
      if (request === latest.current && !quiet) {
        visiblyLoading.current = false;
        setLoading(false);
      }
    }
  }, []);

  const createScan = useCallback(async (scanData) => {
    setError(null);
    try {
      return await securityScanService.createScan(scanData);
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
    total,
    loading,
    error,
    refreshScans,
    createScan,
    getScanDetails,
    cancelScan
  };
};