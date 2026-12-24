// Pure helpers for the artifact version page: picking scans from an
// artifact's scan history and shaping its findings for display.

export const SEVERITIES = ['critical', 'high', 'medium', 'low'];
export const ACTIVE_SCAN_STATUSES = ['initiated', 'running', 'pending', 'queued'];

const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3, unknown: 4 };

const scanTime = (scan) => new Date(scan.completed_at || scan.started_at || 0).getTime() || 0;

// The newest completed scan; scan history is newest first, but the order is
// not relied on.
export const latestCompletedScan = (scans = []) =>
  scans
    .filter(scan => scan?.status === 'completed')
    .sort((a, b) => scanTime(b) - scanTime(a))[0] || null;

export const activeScan = (scans = []) =>
  scans.find(scan => ACTIVE_SCAN_STATUSES.includes(scan?.status)) || null;

export const normalizeSeverity = (severity) => {
  const value = String(severity || '').toLowerCase();
  if (value === 'moderate') return 'medium';
  if (value === 'negligible' || value === 'info' || value === 'informational') return 'low';
  return SEVERITY_RANK[value] !== undefined ? value : 'unknown';
};

const scoreOf = (item) => {
  const score = item.score ?? item.cvss_score ?? item.cvss;
  const number = Number(score);
  return score === undefined || score === null || score === '' || Number.isNaN(number) ? null : number;
};

// findingsFromScan reads the vulnerability list out of a scan returned by
// GET /scanning/:id, in one shape whatever scanner produced it.
export const findingsFromScan = (scanDetails) => {
  const items = scanDetails?.results?.vulnerability_results?.vulnerabilities;
  if (!Array.isArray(items)) return [];
  return items.map(item => ({
    id: item.cve || item.id || item.title || 'unknown',
    scannerId: item.id || '',
    title: item.title || '',
    description: item.description || item.title || '',
    severity: normalizeSeverity(item.severity),
    component: item.component || item.package || '',
    version: item.version || item.installed_version || '',
    fixedVersion: item.fixed_version || item.fixedVersion || '',
    cvss: scoreOf(item),
    references: Array.isArray(item.references) ? item.references : [],
  }));
};

export const countBySeverity = (findings = []) => {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  findings.forEach(finding => {
    if (counts[finding.severity] !== undefined) counts[finding.severity] += 1;
  });
  return counts;
};

// Most severe first; within a severity, highest CVSS first, then fixable
// findings before unfixable ones, so the first rows are the ones to act on.
export const sortFindings = (findings = []) =>
  [...findings].sort((a, b) =>
    (SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity])
    || ((b.cvss ?? -1) - (a.cvss ?? -1))
    || (Number(Boolean(b.fixedVersion)) - Number(Boolean(a.fixedVersion)))
    || a.id.localeCompare(b.id)
  );

export const filterFindings = (findings = [], { severity = 'all', search = '' } = {}) => {
  const query = search.trim().toLowerCase();
  return findings.filter(finding => {
    if (severity !== 'all' && finding.severity !== severity) return false;
    if (!query) return true;
    return [finding.id, finding.component, finding.title, finding.description]
      .some(value => value && value.toLowerCase().includes(query));
  });
};
