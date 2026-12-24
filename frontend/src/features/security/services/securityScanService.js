import { api } from '../../../services/api';
import logger from '../../../utils/logger';

// withArtifactInfo names the artifact a scan from GET /scanning belongs to.
// The API puts the name and version of a stored artifact in
// metadata.artifact_name and metadata.version; a cache scan carries them in
// its own metadata with source "cache"; a scan with neither is of an
// artifact that has since been deleted.
export const withArtifactInfo = (scan) => {
  const metadata = scan.metadata || {};
  if (metadata.source === 'cache' && metadata.artifact_name) {
    return {
      ...scan,
      artifact_name: metadata.artifact_name,
      artifact_version: metadata.version || 'N/A',
      artifact_type: metadata.artifact_type,
      artifact_exists: true,
      is_cache_scan: true,
      cache_key: metadata.cache_key,
    };
  }
  if (metadata.artifact_name) {
    return {
      ...scan,
      artifact_name: metadata.artifact_name,
      artifact_version: metadata.version || 'N/A',
      artifact_exists: true,
      is_cache_scan: false,
    };
  }
  return {
    ...scan,
    artifact_name: 'Unknown Artifact',
    artifact_version: 'N/A',
    artifact_exists: false,
    artifact_deleted: true,
    is_cache_scan: false,
  };
};

export const securityScanService = {
  // Get all scans with artifact details
  async getAllScans() {
    try {
      const response = await api.get('/scanning');
      const scans = response.scans || [];
      
      // The list endpoint joins the artifacts table, so the artifact's name
      // is already in each scan; no per-scan request is needed.
      const scansWithArtifacts = scans.map(withArtifactInfo);
      
      return scansWithArtifacts;
    } catch (error) {
      logger.error('Error fetching scans:', error);
      // Handle specific error cases
      if (error.message && error.message.includes('403')) {
        throw new Error('Access denied to this tenant');
      }
      if (error.message && error.message.includes('404')) {
        // No scans yet - return empty array
        return [];
      }
      throw new Error(error.message || 'Unable to load security scans. Please check your connection.');
    }
  },

  // Get scan by ID with details
  async getScanDetails(scanId) {
    try {
      const response = await api.get(`/scanning/${scanId}`);
      return response;
    } catch (error) {
      logger.error('Error fetching scan details:', error);
      throw new Error(error.message || 'Failed to fetch scan details');
    }
  },

  // Create a new scan
  async createScan(scanData) {
    try {
      const response = await api.post('/scanning', scanData);
      return response;
    } catch (error) {
      logger.error('Error creating scan:', error);
      throw new Error(error.message || 'Failed to create scan');
    }
  },

  // Cancel a scan
  async cancelScan(scanId) {
    try {
      const response = await api.post(`/scanning/${scanId}/cancel`);
      return response;
    } catch (error) {
      logger.error('Error cancelling scan:', error);
      throw new Error(error.message || 'Failed to cancel scan');
    }
  },

  // Get scan results
  async getScanResults(scanId) {
    try {
      const response = await api.get(`/scanning/${scanId}/results`);
      return response;
    } catch (error) {
      logger.error('Error fetching scan results:', error);
      throw new Error(error.message || 'Failed to fetch scan results');
    }
  },

  // Get available scanners
  async getAvailableScanners() {
    try {
      const response = await api.get('/scanning/scanners');
      return response.scanners || [];
    } catch (error) {
      logger.error('Error fetching available scanners:', error);
      throw new Error(error.message || 'Failed to fetch available scanners');
    }
  },

  // Get scanner health
  async getScannerHealth() {
    try {
      const response = await api.get('/scanning/scanners/health');
      return response;
    } catch (error) {
      logger.error('Error fetching scanner health:', error);
      throw new Error(error.message || 'Failed to fetch scanner health');
    }
  }
};