import { getAPIBaseURL } from "../../constants/apiConfig";
import logger from '../../utils/logger';

// downloadError turns a refused download into an Error that carries the
// server's reason, its HTTP status and code (policy_violation when the
// download policy blocks the artifact).
export async function downloadError(response) {
  const body = await response.json().catch(() => ({}));
  const err = new Error(body.error || body.message || `HTTP ${response.status}`);
  err.status = response.status;
  err.code = body.code;
  return err;
}

// downloadErrorMessage is what to tell the user about a failed download.
export function downloadErrorMessage(err, fallback) {
  if (err?.code === 'policy_violation') {
    const reason = err.message.replace(/^download blocked by security policy:\s*/i, '');
    return `Download blocked by the security policy: ${reason}`;
  }
  return err?.message ? `${fallback}: ${err.message}` : fallback;
}

class RepositoryArtifactsAPI {
  constructor() {
    // Repository and artifacts endpoints are versioned (/api/v1/repositories/*, /api/v1/artifacts/*, etc.)
    const baseOrigin = process.env.REACT_APP_API_URL || getAPIBaseURL();
    this.baseURL = baseOrigin + "/api/v1";
  }

  /**
   * Get artifacts for a specific repository
   * @param {number} repositoryId - The repository ID
   * @param {object} options - Query parameters for filtering, sorting, and pagination
   * @returns {Promise} Repository artifacts response
   */
  async getRepositoryArtifacts(repositoryId, options = {}) {
    try {
      const queryParams = new URLSearchParams();

      // Pagination
      if (options.page) queryParams.append('page', options.page);
      if (options.limit) queryParams.append('limit', options.limit);

      // Sorting
      if (options.sortBy) queryParams.append('sortBy', options.sortBy);
      if (options.sortOrder) queryParams.append('sortOrder', options.sortOrder);

      // Filtering
      if (options.search) queryParams.append('search', options.search);
      if (options.type) queryParams.append('type', options.type);
      if (options.dateFrom) queryParams.append('dateFrom', options.dateFrom);
      if (options.dateTo) queryParams.append('dateTo', options.dateTo);
      if (options.minSize) queryParams.append('minSize', options.minSize);
      if (options.maxSize) queryParams.append('maxSize', options.maxSize);
      if (options.complianceStatus) queryParams.append('complianceStatus', options.complianceStatus);
      if (options.tags && options.tags.length > 0) {
        queryParams.append('tags', options.tags.join(','));
      }

      const queryString = queryParams.toString();
      const url = `${this.baseURL}/repositories/${repositoryId}/artifacts${queryString ? `?${queryString}` : ''}`;

      const response = await fetch(url, {
        method: 'GET',
        headers: {
          'Content-Type': 'application/json',
        },
      });

      if (!response.ok) {
        const errorData = await response.json().catch(() => ({}));
        throw new Error(errorData.error || `HTTP ${response.status}: ${response.statusText}`);
      }

      return await response.json();
    } catch (error) {
      logger.error('Error fetching repository artifacts:', error);
      throw error;
    }
  }

  /**
   * Download an artifact file
   * @param {number} artifactId - The artifact ID
   * @returns {Promise} Download response
   */
  async downloadArtifact(artifactId) {
    try {
      const response = await fetch(`${this.baseURL}/artifacts/${artifactId}/download`, {
        method: 'GET',
      });

      if (!response.ok) {
        throw await downloadError(response);
      }

      return response;
    } catch (error) {
      logger.error('Error downloading artifact:', error);
      throw error;
    }
  }

  /**
   * Get artifact scan results
   * @param {number} artifactId - The artifact ID
   * @returns {Promise} Scan results
   */
  async getArtifactScanResults(artifactId) {
    try {
      const response = await fetch(`${this.baseURL}/artifacts/${artifactId}/scan/results`, {
        method: 'GET',
        headers: {
          'Content-Type': 'application/json',
        },
      });

      if (!response.ok) {
        const errorData = await response.json().catch(() => ({}));
        throw new Error(errorData.error || `HTTP ${response.status}: ${response.statusText}`);
      }

      return await response.json();
    } catch (error) {
      logger.error('Error fetching scan results:', error);
      throw error;
    }
  }

  /**
   * Trigger a new scan for an artifact
   * @param {number} artifactId - The artifact ID
   * @returns {Promise} Scan response
   */
  async scanArtifact(artifactId) {
    try {
      const response = await fetch(`${this.baseURL}/artifacts/${artifactId}/scan`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
      });

      if (!response.ok) {
        const errorData = await response.json().catch(() => ({}));
        // Keep the status: 409 means a scan of this artifact is already running
        const err = new Error(errorData.error || errorData.message || `HTTP ${response.status}`);
        err.status = response.status;
        err.code = errorData.code;
        throw err;
      }

      return await response.json();
    } catch (error) {
      logger.error('Error triggering scan:', error);
      throw error;
    }
  }

  /**
   * Delete an artifact
   * @param {number} artifactId - The artifact ID
   * @returns {Promise} Delete response
   */
  async deleteArtifact(artifactId) {
    try {
      const response = await fetch(`${this.baseURL}/artifacts/${artifactId}`, {
        method: 'DELETE',
        headers: {
          'Content-Type': 'application/json',
        },
      });

      if (!response.ok) {
        const errorData = await response.json().catch(() => ({}));
        throw new Error(errorData.error || `HTTP ${response.status}: ${response.statusText}`);
      }

      return response.status === 204 ? {} : await response.json();
    } catch (error) {
      logger.error('Error deleting artifact:', error);
      throw error;
    }
  }
}

export default new RepositoryArtifactsAPI();