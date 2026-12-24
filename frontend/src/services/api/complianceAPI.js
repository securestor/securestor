import { getAPIBaseURL } from '../../constants/apiConfig';
import logger from '../../utils/logger';

class ComplianceAPI {
  constructor() {
    // Compliance endpoints are versioned (/api/v1/compliance/*, /api/v1/artifacts/*, etc.)
    const baseOrigin = process.env.REACT_APP_API_URL || getAPIBaseURL();
    this.baseURL = baseOrigin + "/api/v1";
  }

  // Get compliance information for an artifact
  async getCompliance(artifactId) {
    try {
      const response = await fetch(`${this.baseURL}/artifacts/${artifactId}/compliance`, {
        method: 'GET',
        headers: {
          'Content-Type': 'application/json'
        }
      });
      
      if (!response.ok) {
        const errorData = await response.json();
        throw new Error(errorData.error || `HTTP error! status: ${response.status}`);
      }

      return await response.json();
    } catch (error) {
      logger.error('Failed to get compliance:', error);
      throw error;
    }
  }

  // Create compliance audit (with optional scan trigger)
  async createCompliance(artifactId, complianceData, triggerScan = false) {
    try {
      const payload = {
        ...complianceData,
        trigger_scan: triggerScan
      };

      const response = await fetch(`${this.baseURL}/artifacts/${artifactId}/compliance`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(payload),
      });

      if (!response.ok) {
        const errorData = await response.json();
        throw new Error(errorData.error || `HTTP error! status: ${response.status}`);
      }

      return await response.json();
    } catch (error) {
      logger.error('Failed to create compliance:', error);
      throw error;
    }
  }

  // Get vulnerabilities with enhanced support for both legacy and new systems
  async getVulnerabilities(artifactId, filters = {}) {
    try {
      const params = new URLSearchParams();
      
      if (filters.severity) {
        params.append('severity', filters.severity);
      }
      
      if (filters.status) {
        params.append('status', filters.status);
      }

      const queryString = params.toString();
      const url = `${this.baseURL}/artifacts/${artifactId}/vulnerabilities${queryString ? `?${queryString}` : ''}`;
      
      const response = await fetch(url, {
        method: 'GET',
        headers: {
          'Content-Type': 'application/json'
        }
      });
      
      if (!response.ok) {
        const errorData = await response.json();
        throw new Error(errorData.error || `HTTP error! status: ${response.status}`);
      }

      const data = await response.json();
      
      // Normalize response format between legacy and new systems
      if (data.source === 'scan_system' && data.has_details) {
        // New detailed format
        return {
          vulnerabilities: data.vulnerabilities,
          total_count: data.total_count,
          severity_count: data.severity_count,
          source: 'enhanced',
          has_details: true
        };
      } else {
        // Legacy format - convert to compatible structure
        const legacyVuln = data.vulnerabilities || data;
        return {
          vulnerabilities: this.convertLegacyToDetailed(legacyVuln),
          total_count: legacyVuln.total || 0,
          severity_count: {
            critical: legacyVuln.critical || 0,
            high: legacyVuln.high || 0,
            medium: legacyVuln.medium || 0,
            low: legacyVuln.low || 0
          },
          source: 'legacy',
          has_details: false
        };
      }
    } catch (error) {
      logger.error('Failed to get vulnerabilities:', error);
      throw error;
    }
  }

  // Get compliance report
  async getComplianceReport(filters = {}) {
    try {
      const params = new URLSearchParams();
      
      Object.keys(filters).forEach(key => {
        if (filters[key]) {
          params.append(key, filters[key]);
        }
      });

      const queryString = params.toString();
      const url = `${this.baseURL}/compliance/report${queryString ? `?${queryString}` : ''}`;
      
      const response = await fetch(url, {
        method: 'GET',
        headers: {
          'Content-Type': 'application/json'
        }
      });
      
      if (!response.ok) {
        const errorData = await response.json();
        throw new Error(errorData.error || `HTTP error! status: ${response.status}`);
      }

      return await response.json();
    } catch (error) {
      logger.error('Failed to get compliance report:', error);
      throw error;
    }
  }

  // Helper method to convert legacy vulnerability format to detailed format
  convertLegacyToDetailed(legacyVuln) {
    if (!legacyVuln) return [];

    const vulnerabilities = [];
    const severities = ['critical', 'high', 'medium', 'low'];
    
    severities.forEach(severity => {
      const count = legacyVuln[severity] || 0;
      for (let i = 0; i < count; i++) {
        vulnerabilities.push({
          id: `legacy-${severity}-${i}`,
          title: `${severity.charAt(0).toUpperCase() + severity.slice(1)} Vulnerability`,
          description: `Legacy vulnerability scan detected a ${severity} severity issue`,
          severity: severity,
          component: 'Unknown',
          status: 'open',
          cve: null,
          score: this.getSeverityScore(severity),
          references: []
        });
      }
    });

    return vulnerabilities;
  }

  // Helper method to get numeric score for severity
  getSeverityScore(severity) {
    const scores = {
      critical: 9.0,
      high: 7.0,
      medium: 5.0,
      low: 3.0,
      info: 1.0
    };
    return scores[severity] || 0;
  }

  // Helper method to check if enhanced scanning is available
  async isEnhancedScanningAvailable() {
    try {
      const response = await fetch(`${this.baseURL}/scanners/health`, {
        method: 'GET',
        headers: {
          'Content-Type': 'application/json'
        }
      });
      return response.ok;
    } catch (error) {
      return false;
    }
  }

  // Trigger a compliance scan
  async triggerComplianceScan(artifactId) {
    try {
      const scanAPI = await import('./scanAPI');
      return await scanAPI.default.startScan(artifactId, {
        scan_type: 'compliance',
        vulnerability_scan: true,
        malware_scan: true,
        license_scan: true,
        dependency_scan: true,
        priority: 'normal'
      });
    } catch (error) {
      logger.error('Failed to trigger compliance scan:', error);
      throw error;
    }
  }

  // =============================================
  // COMPLIANCE MANAGEMENT API METHODS
  // =============================================

  // Get compliance policies
  async getCompliancePolicies() {
    try {
      const response = await fetch(`${this.baseURL}/compliance/policies`, {
        method: 'GET',
        headers: {
          'Content-Type': 'application/json',
        },
      });

      if (!response.ok) {
        const errorData = await response.json();
        throw new Error(errorData.error || `HTTP error! status: ${response.status}`);
      }

      return await response.json();
    } catch (error) {
      logger.error('Failed to get compliance policies:', error);
      throw error;
    }
  }

  // Create compliance policy
  async createCompliancePolicy(policyData) {
    try {
      const response = await fetch(`${this.baseURL}/compliance/policies`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(policyData),
      });

      if (!response.ok) {
        const errorData = await response.json();
        throw new Error(errorData.error || `HTTP error! status: ${response.status}`);
      }

      return await response.json();
    } catch (error) {
      logger.error('Failed to create compliance policy:', error);
      throw error;
    }
  }

  // Update compliance policy
  async updateCompliancePolicy(policyId, policyData) {
    try {
      const response = await fetch(`${this.baseURL}/compliance/policies/${policyId}`, {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(policyData),
      });

      if (!response.ok) {
        const errorData = await response.json();
        throw new Error(errorData.error || `HTTP error! status: ${response.status}`);
      }

      return await response.json();
    } catch (error) {
      logger.error('Failed to update compliance policy:', error);
      throw error;
    }
  }

  // Delete compliance policy
  async deleteCompliancePolicy(policyId) {
    try {
      const response = await fetch(`${this.baseURL}/compliance/policies/${policyId}`, {
        method: 'DELETE',
        headers: {
          'Content-Type': 'application/json',
        },
      });

      if (!response.ok) {
        const errorData = await response.json();
        throw new Error(errorData.error || `HTTP error! status: ${response.status}`);
      }

      return await response.json();
    } catch (error) {
      logger.error('Failed to delete compliance policy:', error);
      throw error;
    }
  }

  // Get compliance statistics
  async getComplianceStats() {
    try {
      const response = await fetch(`${this.baseURL}/compliance/stats`, {
        method: 'GET',
        headers: {
          'Content-Type': 'application/json',
        },
      });

      if (!response.ok) {
        const errorData = await response.json();
        throw new Error(errorData.error || `HTTP error! status: ${response.status}`);
      }

      return await response.json();
    } catch (error) {
      logger.error('Failed to get compliance statistics:', error);
      throw error;
    }
  }

  // request calls a compliance endpoint and throws an Error with the
  // server's message and the HTTP status.
  async request(path, { method = 'GET', body } = {}) {
    const response = await fetch(`${this.baseURL}${path}`, {
      method,
      headers: { 'Content-Type': 'application/json' },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
    if (response.status === 204) return null;
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const err = new Error(data.message || data.error || `Request failed (HTTP ${response.status})`);
      err.status = response.status;
      err.code = data.code;
      throw err;
    }
    return data;
  }

  query(params = {}) {
    const q = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '') q.set(k, v);
    });
    const s = q.toString();
    return s ? `?${s}` : '';
  }

  // Retention rules: which artifact versions may be deleted. Report-mode
  // rules only list; delete-mode rules delete on their daily run.
  getRetentionRules() { return this.request('/compliance/retention/rules'); }
  createRetentionRule(rule) { return this.request('/compliance/retention/rules', { method: 'POST', body: rule }); }
  updateRetentionRule(id, rule) { return this.request(`/compliance/retention/rules/${id}`, { method: 'PUT', body: rule }); }
  deleteRetentionRule(id) { return this.request(`/compliance/retention/rules/${id}`, { method: 'DELETE' }); }
  previewRetentionRule(rule) { return this.request('/compliance/retention/rules/preview', { method: 'POST', body: rule }); }
  runRetentionRule(id, confirm = false) { return this.request(`/compliance/retention/rules/${id}/run`, { method: 'POST', body: { confirm } }); }
  getRetentionRuns(params = {}) { return this.request(`/compliance/retention/runs${this.query(params)}`); }
  getRetentionRun(id) { return this.request(`/compliance/retention/runs/${id}`); }

  // Erasure requests (GDPR Art. 17). One person asks, another approves.
  getErasureRequests(params = {}) { return this.request(`/compliance/erasure-requests${this.query(params)}`); }
  getErasureRequest(id) { return this.request(`/compliance/erasure-requests/${id}`); }
  createErasureRequest(req) { return this.request('/compliance/erase-request', { method: 'POST', body: req }); }
  approveErasureRequest(id, { comments, scheduledFor } = {}) {
    return this.request(`/compliance/erasure-requests/${id}/approve`, {
      method: 'POST', body: { comments: comments || '', ...(scheduledFor ? { scheduled_for: scheduledFor } : {}) },
    });
  }
  rejectErasureRequest(id, reason) { return this.request(`/compliance/erasure-requests/${id}/reject`, { method: 'POST', body: { reason } }); }
  cancelErasureRequest(id, reason) { return this.request(`/compliance/erasure-requests/${id}/cancel`, { method: 'POST', body: { reason } }); }
  executeErasureRequest(id) { return this.request(`/compliance/erasure-requests/${id}/execute`, { method: 'POST', body: {} }); }
  extendErasureDeadline(id, dueAt, reason) {
    return this.request(`/compliance/erasure-requests/${id}/extend`, { method: 'POST', body: { due_at: dueAt, reason } });
  }
  downloadErasureCertificate(certificateId) {
    return this.download(`/compliance/erasure-certificates/${certificateId}/download`, `erasure-certificate-${certificateId}.json`);
  }

  // The compliance audit trail (from the hash-chained audit log).
  getComplianceAuditLogs(params = {}) { return this.request(`/compliance/audit-logs${this.query(params)}`); }
  getComplianceAuditSummary(days = 30) { return this.request(`/compliance/audit-logs/summary?days=${days}`); }
  verifyComplianceAuditTrail() { return this.request('/compliance/audit-logs/integrity'); }
  exportComplianceAuditLogs(params = {}) {
    const ext = params.format === 'json' ? 'ndjson' : 'csv';
    return this.download(`/compliance/audit-logs/export${this.query(params)}`, `compliance-audit-${new Date().toISOString().slice(0, 10)}.${ext}`);
  }

  // download fetches a file from the API and saves it.
  async download(path, filename) {
    const response = await fetch(`${this.baseURL}${path}`);
    if (!response.ok) {
      const data = await response.json().catch(() => ({}));
      const err = new Error(data.error || `Download failed (HTTP ${response.status})`);
      err.status = response.status;
      throw err;
    }
    const url = window.URL.createObjectURL(await response.blob());
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.URL.revokeObjectURL(url);
  }

  // Users of the organization, for choosing whose data to erase.
  searchUsers(search) { return this.request(`/users${this.query({ search, limit: 20 })}`); }

  // Legal holds. A hold protects its scope as soon as it is placed; it ends
  // only when one person asks for its release and a different one confirms.
  legalHoldRequest(path, options) {
    return this.request(`/compliance/legal-holds${path}`, options);
  }

  // { legal_holds, total }; filters: { status, scope_type }
  getLegalHolds(filters = {}) {
    const params = new URLSearchParams();
    Object.entries(filters).forEach(([k, v]) => v && params.set(k, v));
    const q = params.toString();
    return this.legalHoldRequest(q ? `?${q}` : '');
  }

  getLegalHold(holdId) {
    return this.legalHoldRequest(`/${holdId}`);
  }

  createLegalHold(hold) {
    return this.legalHoldRequest('', { method: 'POST', body: hold });
  }

  // { review_date } or { clear_review_date: true } and/or { reason }
  updateLegalHold(holdId, changes) {
    return this.legalHoldRequest(`/${holdId}`, { method: 'PUT', body: changes });
  }

  requestLegalHoldRelease(holdId, reason) {
    return this.legalHoldRequest(`/${holdId}/release`, { method: 'POST', body: { release_reason: reason } });
  }

  confirmLegalHoldRelease(holdId) {
    return this.legalHoldRequest(`/${holdId}/release/confirm`, { method: 'POST', body: {} });
  }

  cancelLegalHoldRelease(holdId) {
    return this.legalHoldRequest(`/${holdId}/release/cancel`, { method: 'POST', body: {} });
  }

  checkArtifactLegalHold(artifactId) {
    return this.legalHoldRequest(`/check-artifact/${artifactId}`);
  }

  // { running, jobs: [{ job, interval_seconds, active, last_run, last_failed, next_run }] }
  getSchedulerStatus() { return this.request('/compliance/scheduler/status'); }

  // Starts a job now; it does not wait for the job to end.
  triggerSchedulerJob(jobType) {
    return this.request('/compliance/scheduler/trigger', { method: 'POST', body: { job_type: jobType } });
  }
}

const complianceAPI = new ComplianceAPI();
export default complianceAPI;