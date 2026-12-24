import {
  latestCompletedScan,
  activeScan,
  normalizeSeverity,
  findingsFromScan,
  countBySeverity,
  sortFindings,
  filterFindings,
} from './artifactVersionUtils';

describe('scan selection', () => {
  const scans = [
    { id: 'old', status: 'completed', started_at: '2026-01-01T00:00:00Z', completed_at: '2026-01-01T00:05:00Z' },
    { id: 'running', status: 'running', started_at: '2026-03-01T00:00:00Z' },
    { id: 'failed', status: 'failed', started_at: '2026-02-15T00:00:00Z' },
    { id: 'new', status: 'completed', started_at: '2026-02-01T00:00:00Z', completed_at: '2026-02-01T00:05:00Z' },
  ];

  it('picks the newest completed scan regardless of order', () => {
    expect(latestCompletedScan(scans).id).toBe('new');
    expect(latestCompletedScan([])).toBeNull();
    expect(latestCompletedScan([{ id: 'x', status: 'failed' }])).toBeNull();
  });

  it('finds a scan that is still in progress', () => {
    expect(activeScan(scans).id).toBe('running');
    expect(activeScan([{ status: 'completed' }])).toBeNull();
  });
});

describe('findings', () => {
  const details = {
    results: {
      vulnerability_results: {
        vulnerabilities: [
          { id: 'GHSA-1', severity: 'LOW', component: 'left-pad', version: '1.0.0' },
          { id: 'X', cve: 'CVE-2026-0002', severity: 'CRITICAL', component: 'openssl', version: '3.0.1', fixed_version: '3.0.9', score: 9.8 },
          { id: 'CVE-2026-0003', severity: 'critical', component: 'zlib', cvss_score: 7.5 },
          { id: 'CVE-2026-0004', severity: 'Moderate', component: 'lodash', fixed_version: '4.17.21' },
          { id: 'CVE-2026-0005', severity: '', component: 'mystery' },
        ],
      },
    },
  };

  it('reads findings from any scanner shape', () => {
    const findings = findingsFromScan(details);
    expect(findings).toHaveLength(5);
    expect(findings[1]).toMatchObject({ id: 'CVE-2026-0002', severity: 'critical', fixedVersion: '3.0.9', cvss: 9.8 });
    expect(findings[2].cvss).toBe(7.5);
    expect(findings[3].severity).toBe('medium');
    expect(findings[4].severity).toBe('unknown');
    expect(findingsFromScan(null)).toEqual([]);
    expect(findingsFromScan({ results: {} })).toEqual([]);
  });

  it('normalizes severities', () => {
    expect(normalizeSeverity('HIGH')).toBe('high');
    expect(normalizeSeverity('negligible')).toBe('low');
    expect(normalizeSeverity(undefined)).toBe('unknown');
  });

  it('counts by severity, leaving unknown out', () => {
    expect(countBySeverity(findingsFromScan(details))).toEqual({ critical: 2, high: 0, medium: 1, low: 1 });
  });

  it('puts the most severe, highest scored findings first', () => {
    const ids = sortFindings(findingsFromScan(details)).map(f => f.id);
    expect(ids).toEqual(['CVE-2026-0002', 'CVE-2026-0003', 'CVE-2026-0004', 'GHSA-1', 'CVE-2026-0005']);
  });

  it('filters by severity and text', () => {
    const findings = findingsFromScan(details);
    expect(filterFindings(findings, { severity: 'critical' })).toHaveLength(2);
    expect(filterFindings(findings, { search: 'OPENSSL' }).map(f => f.id)).toEqual(['CVE-2026-0002']);
    expect(filterFindings(findings, { severity: 'low', search: 'openssl' })).toHaveLength(0);
  });
});
