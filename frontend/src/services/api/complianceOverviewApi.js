import { getAPIBaseURL, getTenantAwareHeaders } from '../../constants/apiConfig';

// The Compliance Dashboard's data: GET /api/v1/compliance/overview.
// The server caches each tenant's overview for a minute; refresh asks for a
// recomputation (ignored if the cached one is only a few seconds old).

export class OverviewError extends Error {
  constructor(status, body) {
    super((body && (body.error || body.message)) || `HTTP ${status}`);
    this.status = status;
  }
}

const baseUrl = () => `${process.env.REACT_APP_API_URL || getAPIBaseURL()}/api/v1`;

export async function getComplianceOverview({ refresh = false } = {}) {
  const res = await fetch(`${baseUrl()}/compliance/overview${refresh ? '?refresh=1' : ''}`, {
    headers: { 'Content-Type': 'application/json', ...getTenantAwareHeaders() },
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new OverviewError(res.status, data);
  return data;
}
