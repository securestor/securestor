import { getAPIBaseURL, getTenantAwareHeaders, getCurrentTenantSlug } from '../constants/apiConfig';
import logger from '../utils/logger';

/**
 * Enterprise SaaS Multi-Tenant API Client
 * Automatically handles tenant context via subdomain detection
 * and injects appropriate headers for all requests
 */
class APIClient {
  constructor() {
    // API endpoints are versioned (/api/v1/*)
    const baseOrigin = process.env.REACT_APP_API_URL || getAPIBaseURL();
    this.baseURL = baseOrigin + "/api/v1";
    this.tenantId = null; // Legacy support
    this.tenantSlug = null; // Current tenant slug
    this.getTenantIdCallback = null; // Callback to get current tenant ID
  }

  /**
   * Legacy method - kept for backward compatibility
   * @deprecated Use tenant context from subdomain instead
   */
  setTenantId(tenantId) {
    logger.warn('[API] setTenantId is deprecated. Tenant is now detected from subdomain.');
    this.tenantId = tenantId;
  }

  /**
   * Set tenant slug manually (for special cases)
   * Generally not needed as tenant is auto-detected from subdomain
   */
  setTenantSlug(tenantSlug) {
    this.tenantSlug = tenantSlug;
  }

  /**
   * Set callback to get current tenant ID dynamically
   * This allows the API client to get the tenant ID from React context
   */
  setTenantIdCallback(callback) {
    this.getTenantIdCallback = callback;
  }

  /**
   * Get current tenant ID
   * Uses callback if set, otherwise returns manually set ID
   */
  getCurrentTenantId() {
    if (this.getTenantIdCallback) {
      return this.getTenantIdCallback();
    }
    return this.tenantId;
  }

  /**
   * Get current tenant slug
   * Priority: manual override -> subdomain detection
   */
  getCurrentTenantSlug() {
    return this.tenantSlug || getCurrentTenantSlug();
  }

  /**
   * Make HTTP request with automatic tenant context
   */
  async request(endpoint, options = {}) {
    const url = `${this.baseURL}${endpoint}`;
    
    // Start with default headers
    const headers = {
      'Content-Type': 'application/json',
      ...options.headers,
    };

    // Add tenant headers automatically
    const tenantHeaders = getTenantAwareHeaders();
    Object.assign(headers, tenantHeaders);

    // Add X-Tenant-ID if available
    const currentTenantId = this.getCurrentTenantId();
    if (currentTenantId) {
      headers['X-Tenant-ID'] = currentTenantId;
    }
    
    const config = {
      headers,
      ...options,
    };

    if (config.body instanceof FormData) {
      delete config.headers['Content-Type']; // the browser adds it with the boundary
    } else if (config.body && typeof config.body === 'object') {
      config.body = JSON.stringify(config.body);
    }

    try {
      const response = await fetch(url, config);
      
      if (!response.ok) {
        const errorData = await response.json().catch(() => ({}));
        const error = new Error(errorData.message || errorData.error || `HTTP error! status: ${response.status}`);
        error.status = response.status;
        error.data = errorData;
        throw error;
      }

      const contentType = response.headers.get('content-type');
      if (contentType && contentType.includes('application/json')) {
        return await response.json();
      }
      
      return await response.text();
    } catch (error) {
      logger.error('[API] Request failed:', {
        endpoint,
        tenant: this.getCurrentTenantSlug(),
        error: error.message,
      });
      throw error;
    }
  }

  /**
   * Fetch a file with the same session cookie and tenant headers as other
   * requests, and save it in the browser. The server's Content-Disposition
   * name wins over the fallback name.
   */
  async download(endpoint, fallbackName = 'download') {
    const headers = { ...getTenantAwareHeaders() };
    const currentTenantId = this.getCurrentTenantId();
    if (currentTenantId) {
      headers['X-Tenant-ID'] = currentTenantId;
    }
    const response = await fetch(`${this.baseURL}${endpoint}`, { headers });
    if (!response.ok) {
      const errorData = await response.json().catch(() => ({}));
      const error = new Error(errorData.message || errorData.error || `HTTP error! status: ${response.status}`);
      error.status = response.status;
      throw error;
    }
    const disposition = response.headers.get('content-disposition') || '';
    const match = disposition.match(/filename="?([^";]+)"?/i);
    const filename = match ? match[1] : fallbackName;
    const blob = await response.blob();
    const url = window.URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.URL.revokeObjectURL(url);
    return filename;
  }

  async get(endpoint, options = {}) {
    return this.request(endpoint, { ...options, method: 'GET' });
  }

  async post(endpoint, data, options = {}) {
    return this.request(endpoint, {
      ...options,
      method: 'POST',
      body: data,
    });
  }

  async put(endpoint, data, options = {}) {
    return this.request(endpoint, {
      ...options,
      method: 'PUT',
      body: data,
    });
  }

  async patch(endpoint, data, options = {}) {
    return this.request(endpoint, {
      ...options,
      method: 'PATCH',
      body: data,
    });
  }

  async delete(endpoint, options = {}) {
    return this.request(endpoint, { ...options, method: 'DELETE' });
  }
}

export const api = new APIClient();