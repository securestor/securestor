import React from 'react';
import { render, screen, fireEvent, within } from '@testing-library/react';
import '@testing-library/jest-dom';
import { ScanDetailsModal } from './ScanDetailsModal';
import { coverageOf, headline, sortBySeverity, matches, COVERAGE } from './scanResultsModel';

const completed = (extra = {}) => ({ status: 'completed', engines: ['x'], ...extra });

const scanWith = (results, extra = {}) => ({
  id: 'b7c0e3a2-0000-0000-0000-000000000000',
  status: 'completed',
  scan_type: 'full',
  priority: 'normal',
  started_at: '2026-12-20T10:00:00Z',
  duration: 42,
  vulnerability_scan: true,
  malware_scan: true,
  license_scan: true,
  dependency_scan: true,
  artifact_name: 'firmware-bundle',
  artifact_version: '1.2.0',
  results,
  ...extra,
});

const fullResults = {
  overall_score: 0,
  risk_level: 'critical',
  summary: 'MALWARE: 1 detection(s) in 1 file(s)',
  recommendations: ['MALWARE DETECTED: do not use this artifact'],
  vulnerability_results: {
    ...completed({ engines: ['Syft/Grype'] }),
    total_found: 2, critical: 0, high: 1, medium: 1, low: 0, info: 0,
    vulnerabilities: [
      { id: 'CVE-2020-28500', cve: 'CVE-2020-28500', severity: 'MEDIUM', component: 'lodash', version: '4.17.20', title: 'ReDoS' },
      { id: 'CVE-2021-23337', cve: 'CVE-2021-23337', severity: 'HIGH', component: 'lodash', version: '4.17.20', fixed_version: '4.17.21', title: 'Command injection', score: 7.2 },
    ],
  },
  malware_results: {
    ...completed({ engines: ['ClamAV'], engine_version: '1.4.1' }),
    signature_version: '27490', total_scanned: 7, threats_found: 1, infected_files: 1, clean_files: 6,
    threats: [{ id: 'MALWARE-1', name: 'Unix.Trojan.Mirai-1', type: 'trojan', file_path: 'bin/app.bin' }],
  },
  license_results: {
    ...completed(), total_components: 3, total_licenses: 2, non_compliant_licenses: 1, unknown_licenses: 0,
    unlicensed_components: 1, categories: { permissive: 1, network_copyleft: 1, undeclared: 1 },
    denied_licenses: ['SSPL-1.0'],
    policy_violations: [{ id: 'LIC-1', description: 'mongo-thing@2.0.0 is distributed under SSPL-1.0, which the license policy does not allow' }],
    licenses: [
      { id: 'SSPL-1.0', name: 'SSPL-1.0', type: 'network_copyleft', risk_level: 'critical', compliant: false, component_count: 1, components: ['mongo-thing@2.0.0'] },
      { id: 'MIT', name: 'MIT', type: 'permissive', risk_level: 'low', compliant: true, component_count: 1, components: ['lodash@4.17.20'] },
    ],
  },
  dependency_results: {
    ...completed(), total_dependencies: 3, vulnerable_dependencies: 1, unknown_dependencies: 0,
    ecosystems: { npm: 3 }, outdated_checked: false,
    dependencies: [
      { id: 'lodash@4.17.20', name: 'lodash', current_version: '4.17.20', ecosystem: 'npm', vulnerabilities: 2, max_severity: 'high' },
      { id: 'left-pad@1.0.0', name: 'left-pad', current_version: '1.0.0', ecosystem: 'npm', vulnerabilities: 0 },
    ],
    security_advisories: [],
  },
};

describe('scanResultsModel', () => {
  it('treats old malware results without coverage as unverified, not clean', () => {
    const old = scanWith({
      vulnerability_results: { total_found: 0, vulnerabilities: [] },
      malware_results: { total_scanned: 1, threats_found: 0, clean_files: 1 },
    });
    expect(coverageOf(old, 'vulnerability').status).toBe(COVERAGE.COMPLETED);
    expect(coverageOf(old, 'malware').status).toBe(COVERAGE.UNVERIFIED);
    expect(coverageOf(old, 'license').status).toBe(COVERAGE.UNVERIFIED);
    expect(headline(old, 'malware')).toBeNull();
  });

  it('reports a running scan as pending and a failed one as without results', () => {
    expect(coverageOf(scanWith(undefined, { status: 'running' }), 'malware').status).toBe(COVERAGE.PENDING);
    const failed = coverageOf(scanWith(undefined, { status: 'failed', error_message: 'Scanner failed' }), 'malware');
    expect(failed.status).toBe(COVERAGE.NONE);
    expect(failed.message).toBe('Scanner failed');
  });

  it('marks vulnerability results with failed engines as incomplete', () => {
    const c = coverageOf(scanWith({ vulnerability_results: { status: 'completed', failed_engines: ['Syft/Grype'] } }), 'vulnerability');
    expect(c.incomplete).toBe(true);
  });

  it('builds headlines from completed sections', () => {
    const s = scanWith(fullResults);
    expect(headline(s, 'malware')).toEqual({ value: 1, label: 'detections', tone: 'critical' });
    expect(headline(s, 'license').tone).toBe('high');
    expect(headline(s, 'dependency').value).toBe('1/3');
  });

  it('sorts by severity and matches search fields', () => {
    const sorted = sortBySeverity(fullResults.vulnerability_results.vulnerabilities);
    expect(sorted[0].id).toBe('CVE-2021-23337');
    expect(matches({ component: 'Lodash' }, 'lod', ['component'])).toBe(true);
    expect(matches({ component: 'lodash' }, 'react', ['component'])).toBe(false);
  });
});

describe('ScanDetailsModal', () => {
  it('opens on the malware tab when malware was found and shows the detection', () => {
    render(<ScanDetailsModal scan={scanWith(fullResults)} onClose={() => {}} />);
    expect(screen.getByRole('tab', { name: /Malware Scan/ })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByText('Unix.Trojan.Mirai-1')).toBeInTheDocument();
    expect(screen.getByText(/Downloads of this artifact are blocked/)).toBeInTheDocument();
  });

  it('shows license violations and dependency findings on their tabs', () => {
    render(<ScanDetailsModal scan={scanWith(fullResults)} onClose={() => {}} />);
    fireEvent.click(screen.getByRole('tab', { name: /License Scan/ }));
    expect(screen.getByText(/which the license policy does not allow/)).toBeInTheDocument();
    expect(screen.getByText('Denied')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: /Dependency Scan/ }));
    fireEvent.click(screen.getByLabelText('Vulnerable only'));
    const panel = screen.getByRole('tabpanel');
    expect(within(panel).getByText('lodash')).toBeInTheDocument();
    expect(within(panel).queryByText('left-pad')).not.toBeInTheDocument();
  });

  it('shows outdated components with how far behind they are', () => {
    const results = {
      ...fullResults,
      dependency_results: {
        ...fullResults.dependency_results, outdated_checked: true, outdated_dependencies: 1, latest_known: 2,
        outdated_note: 'Latest version found for 2 of 3 components; the others are unpublished, private or OS packages.',
        dependencies: [
          { id: 'lodash@4.17.20', name: 'lodash', current_version: '4.17.20', latest_version: '4.17.21', is_outdated: true, update_type: 'patch', ecosystem: 'npm', vulnerabilities: 2, max_severity: 'high' },
          { id: 'left-pad@1.0.0', name: 'left-pad', current_version: '1.0.0', latest_version: '1.0.0', ecosystem: 'npm', vulnerabilities: 0 },
          { id: 'private@1.0.0', name: 'private', current_version: '1.0.0', ecosystem: 'npm', vulnerabilities: 0 },
        ],
      },
    };
    render(<ScanDetailsModal scan={scanWith(results)} onClose={() => {}} />);
    fireEvent.click(screen.getByRole('tab', { name: /Dependency Scan/ }));
    const panel = screen.getByRole('tabpanel');
    expect(within(panel).getByText('patch behind')).toBeInTheDocument();
    expect(within(panel).getByText(/2 of 3 components/)).toBeInTheDocument();
    fireEvent.click(within(panel).getByLabelText('Outdated only'));
    expect(within(panel).getByText('lodash')).toBeInTheDocument();
    expect(within(panel).queryByText('left-pad')).not.toBeInTheDocument();
    expect(within(panel).queryByText('private')).not.toBeInTheDocument();
  });

  it('hides the outdated filter when no latest versions were checked', () => {
    render(<ScanDetailsModal scan={scanWith(fullResults)} onClose={() => {}} />);
    fireEvent.click(screen.getByRole('tab', { name: /Dependency Scan/ }));
    expect(screen.queryByLabelText('Outdated only')).not.toBeInTheDocument();
    expect(screen.getByText(/checks are not performed/)).toBeInTheDocument();
  });

  it('filters vulnerabilities by severity', () => {
    render(<ScanDetailsModal scan={scanWith(fullResults)} onClose={() => {}} />);
    fireEvent.click(screen.getByRole('tab', { name: /Vulnerability Scan/ }));
    fireEvent.click(screen.getByRole('button', { name: 'medium' }));
    const panel = screen.getByRole('tabpanel');
    expect(within(panel).getByText('CVE-2020-28500')).toBeInTheDocument();
    expect(within(panel).queryByText('CVE-2021-23337')).not.toBeInTheDocument();
  });

  it('explains a malware scan that could not run instead of showing it clean', () => {
    const results = {
      ...fullResults,
      malware_results: { status: 'failed', engines: ['ClamAV'], message: 'clamscan failed: no virus signature database is installed (run freshclam, or set CLAMAV_DATABASE_PATH)' },
    };
    render(<ScanDetailsModal scan={scanWith(results)} onClose={() => {}} />);
    fireEvent.click(screen.getByRole('tab', { name: /Malware Scan/ }));
    expect(screen.getByText(/does not mean the artifact is clean/)).toBeInTheDocument();
    expect(screen.getAllByText(/no virus signature database/).length).toBeGreaterThan(0);
    expect(screen.queryByText(/No malware detected/)).not.toBeInTheDocument();
  });

  it('flags incomplete vulnerability results when engines failed', () => {
    const results = {
      ...fullResults,
      malware_results: { ...fullResults.malware_results, threats_found: 0, threats: [] },
      vulnerability_results: {
        status: 'completed', engines: ['TruffleHog Secret Scanner'], failed_engines: ['Syft/Grype'],
        message: '1 of 2 engines failed, so findings are incomplete. Syft/Grype: the Grype vulnerability database is still downloading',
        total_found: 0, vulnerabilities: [],
      },
    };
    render(<ScanDetailsModal scan={scanWith(results)} onClose={() => {}} />);
    fireEvent.click(screen.getByRole('tab', { name: /Vulnerability Scan/ }));
    expect(screen.getByText(/Some engines failed/)).toBeInTheDocument();
    expect(screen.getByText(/database is still downloading/)).toBeInTheDocument();
    expect(screen.getByText('(incomplete)')).toBeInTheDocument();
  });
});

test('shows no scan ID, and shortens a long name and version', () => {
  const name = 'n'.repeat(255);
  const version = `${'9'.repeat(254)}7`;
  const { container } = render(<ScanDetailsModal scan={{ ...scanWith(fullResults), artifact_name: name, artifact_version: version }} onClose={() => {}} />);
  expect(container).not.toHaveTextContent('b7c0e3a2');
  expect(screen.getByRole('heading', { level: 2 }).textContent.length).toBeLessThan(100);
  expect(screen.getByTitle(version)).toHaveTextContent(/^v9+…9+7$/);
  expect(screen.getByTitle(name)).toBeInTheDocument();
});
