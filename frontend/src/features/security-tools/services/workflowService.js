/**
 * Scan workflow API (/api/v1/workflows, see internal/handlers/workflows_handler.go).
 *
 * A workflow decides which installed scanners run for the artifacts in its
 * scope. Built-in workflows (ids starting "system:") are read-only and apply
 * when none of the tenant's workflows matches an artifact.
 */
import artifactAPI from '../../../services/api/artifactAPI';

/** Error from the workflow API. fields holds per-field validation messages. */
export class WorkflowAPIError extends Error {
  constructor(message, status, fields = []) {
    super(message);
    this.name = 'WorkflowAPIError';
    this.status = status;
    this.fields = fields;
  }

  get isConflict() {
    return this.status === 409;
  }
}

const enc = encodeURIComponent;

class WorkflowService {
  get baseURL() {
    return `${artifactAPI.baseURL}/workflows`;
  }

  async request(path, { method = 'GET', body, signal } = {}) {
    let response;
    try {
      response = await fetch(`${this.baseURL}${path}`, {
        method,
        headers: artifactAPI.getHeaders(body !== undefined),
        body: body === undefined ? undefined : JSON.stringify(body),
        signal,
      });
    } catch (err) {
      if (err.name === 'AbortError') throw err;
      throw new WorkflowAPIError('No response from the server. Check your connection.', 0);
    }
    if (response.status === 204) return null;
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const fallback = response.status === 403
        ? 'You do not have permission to change scan workflows.'
        : `Request failed (${response.status})`;
      throw new WorkflowAPIError(data.error || fallback, response.status, data.fields || []);
    }
    return data;
  }

  /** Lists the tenant's workflows and the built-in ones: { workflows, system }. */
  async list(options) {
    const data = await this.request('', options);
    return { workflows: data?.workflows || [], system: data?.system || [] };
  }

  /** Installed scanners a step can use: [{ name, supported_types }]. */
  async scanners(options) {
    return (await this.catalog(options)).scanners;
  }

  /**
   * Installed scanners and the vulnerability data they match against:
   * { scanners, vulnerabilityData: { available, built_at } }.
   */
  async catalog(options) {
    const data = await this.request('/scanners', options);
    return { scanners: data?.scanners || [], vulnerabilityData: data?.vulnerability_data || { available: false } };
  }

  /** Starts a rescan of the workflow's artifacts, as its triggers would. */
  async run(id) {
    return this.request(`/${enc(id)}/run`, { method: 'POST' });
  }

  /** The workflow's trigger runs, newest first. */
  async runs(id) {
    return (await this.request(`/${enc(id)}/runs`)).runs || [];
  }

  async get(id) {
    return (await this.request(`/${enc(id)}`)).workflow;
  }

  async create(definition, changeNote) {
    return (await this.request('', { method: 'POST', body: { ...definition, change_note: changeNote } })).workflow;
  }

  /** Saves over version; a 409 WorkflowAPIError means someone else saved first. */
  async update(id, version, definition, changeNote) {
    const body = { ...definition, version, change_note: changeNote };
    return (await this.request(`/${enc(id)}`, { method: 'PUT', body })).workflow;
  }

  async remove(id) {
    await this.request(`/${enc(id)}`, { method: 'DELETE' });
  }

  async setEnabled(id, enabled) {
    const action = enabled ? 'enable' : 'disable';
    return (await this.request(`/${enc(id)}/${action}`, { method: 'POST' })).workflow;
  }

  async versions(id) {
    return (await this.request(`/${enc(id)}/versions`)).versions || [];
  }

  async statistics(id, period = '30d') {
    return (await this.request(`/${enc(id)}/statistics?period=${enc(period)}`)).statistics;
  }

  /**
   * Plans an unsaved definition against an artifact without scanning it.
   * editing ({ id, version }) names the stored workflow the draft changes.
   */
  async dryRun(definition, artifactId, editing = null, options = {}) {
    const body = { workflow: definition, artifact_id: artifactId };
    if (editing?.id) Object.assign(body, { workflow_id: editing.id, version: editing.version });
    return this.request('/dry-run', { ...options, method: 'POST', body });
  }

  /** Plans a saved or built-in workflow against an artifact. */
  async dryRunSaved(id, artifactId, options = {}) {
    return this.request(`/${enc(id)}/dry-run`, { ...options, method: 'POST', body: { artifact_id: artifactId } });
  }

  /** Which workflow the artifact's next scan would run. */
  async resolve(artifactId) {
    return this.request(`/resolve?artifact_id=${enc(artifactId)}`);
  }
}

export const workflowService = new WorkflowService();
export default workflowService;
