import { getAPIBaseURL, getTenantAwareHeaders } from '../../constants/apiConfig';

const API_BASE_URL = process.env.SECURESTOR_APP_API_URL || getAPIBaseURL() + '/api/v1';

// Mirrors sbom.MaxDocumentBytes in the API; the server enforces the real limit.
export const MAX_SBOM_BYTES = 20 * 1024 * 1024;

/**
 * SBOM API Service
 * Attach, inspect and export the Software Bill of Materials of embedded artifacts (firmware, OTA, SDK, FPGA).
 */
class SBOMAPI {
  getHeaders({ json = true } = {}) {
    const headers = { ...getTenantAwareHeaders() };
    // Multipart uploads must let the browser set the content type (it adds the boundary).
    if (json) {
      headers['Content-Type'] = 'application/json';
    }
    return headers;
  }

  async request(path, options = {}) {
    const response = await fetch(`${API_BASE_URL}/embedded/artifacts/${path}`, options);
    if (!response.ok) {
      let message = `${response.status} ${response.statusText}`.trim();
      try {
        const body = await response.json();
        if (body && body.error) {
          message = body.error;
        }
      } catch (parseError) {
        // The status line is the best message available.
      }
      const error = new Error(message);
      error.status = response.status;
      throw error;
    }
    return response;
  }

  /**
   * Get the SBOM summary of an artifact.
   * @returns {Promise<object|null>} The summary, or null when no SBOM is attached.
   */
  async getSBOM(artifactId) {
    try {
      const response = await this.request(`${artifactId}/sbom`, { headers: this.getHeaders() });
      return await response.json();
    } catch (error) {
      if (error.status === 404) {
        return null;
      }
      throw error;
    }
  }

  /**
   * Upload a CycloneDX or SPDX JSON SBOM, replacing the current one.
   * @returns {Promise<object>} The new SBOM summary.
   */
  async uploadSBOM(artifactId, file) {
    const body = new FormData();
    body.append('file', file);
    const response = await this.request(`${artifactId}/sbom`, {
      method: 'PUT',
      headers: this.getHeaders({ json: false }),
      body
    });
    return response.json();
  }

  /**
   * List the components of the artifact's SBOM.
   * @param {object} params - q (name filter), limit, offset
   * @returns {Promise<{components: Array, total: number}>}
   */
  async listComponents(artifactId, { q = '', limit = 25, offset = 0 } = {}) {
    const query = new URLSearchParams({ limit: String(limit), offset: String(offset) });
    if (q) {
      query.set('q', q);
    }
    const response = await this.request(`${artifactId}/sbom/components?${query}`, { headers: this.getHeaders() });
    const data = await response.json();
    return { components: data.components || [], total: data.total || 0 };
  }

  /** Download the SBOM exactly as it was provided. */
  async downloadSBOM(artifactId) {
    const response = await this.request(`${artifactId}/sbom/download`, { headers: this.getHeaders({ json: false }) });

    let filename = `sbom-${artifactId}.json`;
    const match = (response.headers.get('Content-Disposition') || '').match(/filename="?([^";]+)"?/);
    if (match) {
      filename = match[1];
    }

    const url = window.URL.createObjectURL(await response.blob());
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.URL.revokeObjectURL(url);
  }
}

const sbomAPI = new SBOMAPI();

export default sbomAPI;
