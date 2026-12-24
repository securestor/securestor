/**
 * Scanners API (/api/v1/security-tools, see internal/handlers/security_tools_handler.go).
 *
 * Read-only: scanners come with the server image and settings from its
 * environment. Scan workflows choose which scanners run.
 */
import artifactAPI from '../../../services/api/artifactAPI';

const enc = encodeURIComponent;

class SecurityToolsService {
  get baseURL() {
    return `${artifactAPI.baseURL}/security-tools`;
  }

  async request(path = '', method = 'GET') {
    let response;
    try {
      response = await fetch(`${this.baseURL}${path}`, { method, headers: artifactAPI.getHeaders(false) });
    } catch {
      throw new Error('No response from the server. Check your connection.');
    }
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const fallback = response.status === 403
        ? 'You do not have permission to do this.'
        : `Request failed (${response.status})`;
      throw new Error(data.error || fallback);
    }
    return data;
  }

  /** The server's scanners and the tenant's scan totals: { tools, summary }. */
  async list() {
    const data = await this.request();
    return { tools: data.tools || [], summary: data.summary || {} };
  }

  /** Starts the scanner's programs: { status, checks: [{ name, passed, message }], checked_at }. */
  async healthCheck(id) {
    return this.request(`/${enc(id)}/health-check`, 'POST');
  }

  /** The scan settings the server uses now: [{ title, items: [{ label, value, key, help }] }]. */
  async settings() {
    return (await this.request('/settings')).groups || [];
  }
}

export const securityToolsService = new SecurityToolsService();
export default securityToolsService;
