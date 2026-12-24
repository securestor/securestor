import React from 'react';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import '@testing-library/jest-dom';

import ComplianceDashboardView, { metricParams, percent } from './ComplianceDashboardView';
import { getComplianceOverview } from '../../../services/api/complianceOverviewApi';

// Like the real hook, t is a new function on every render. Parameters are
// appended so tests can see what a sentence was given.
jest.mock('../../../hooks/useTranslation', () => ({
  useTranslation: () => ({
    t: (key, opts) => (opts ? `${key}|${JSON.stringify(opts)}` : key),
  }),
}));
const mockSetActiveTab = jest.fn();
jest.mock('../../../context/DashboardContext', () => ({ useDashboard: () => ({ setActiveTab: mockSetActiveTab }) }));
jest.mock('../../../services/api/complianceOverviewApi', () => ({ getComplianceOverview: jest.fn() }));

const overview = {
  tenant_id: 't1',
  generated_at: '2026-06-01T12:00:00Z',
  scope: 'released',
  in_scope_artifacts: 10,
  summary: { overall: 'fail', passing: 2, warning: 1, failing: 1, unknown: 1, not_applicable: 1, applicable: 4 },
  controls: [
    { id: 'vulnerabilities.open', area: 'vulnerabilities', status: 'fail', value: 3, link: 'findings', detail: { critical: 1, high: 2, total: 9, fixable: 4, waived: 1 } },
    { id: 'vulnerabilities.scan_coverage', area: 'vulnerabilities', status: 'pass', value: 10, total: 10, link: 'security-scan', detail: { scope: 'released' } },
    { id: 'supply_chain.sbom_coverage', area: 'supply_chain', status: 'warn', value: 9, total: 10, link: 'artifacts', detail: { scope: 'released' } },
    { id: 'supply_chain.provenance', area: 'supply_chain', status: 'pass', value: 10, total: 10, link: 'artifacts', advisory: true },
    { id: 'lifecycle.security_contact', area: 'lifecycle', status: 'not_applicable', value: 0, link: 'products', detail: { products: 0 } },
    { id: 'data_governance.erasure', area: 'data_governance', status: 'unknown', value: 0, link: 'data-erasure' },
  ],
  history: [
    { day: '2026-05-31', passing: 3, warning: 1, failing: 0, unknown: 0 },
    { day: '2026-06-01', passing: 2, warning: 1, failing: 1, unknown: 1 },
  ],
};

beforeEach(() => {
  jest.clearAllMocks();
  getComplianceOverview.mockResolvedValue(overview);
});

test('shows the overall status and every control under its area', async () => {
  render(<ComplianceDashboardView />);
  expect(await screen.findByText('dashboard.overall.fail')).toBeInTheDocument();
  expect(screen.getByText(/dashboard\.passingOf\|.*"passing":2.*"applicable":4/)).toBeInTheDocument();

  const vulns = screen.getByRole('region', { name: 'dashboard.areas.vulnerabilities' });
  expect(within(vulns).getByText('dashboard.controls.vulnerabilities.open.title')).toBeInTheDocument();
  expect(within(vulns).getByText(/controls\.vulnerabilities\.open\.metric\|.*"critical":1.*"high":2/)).toBeInTheDocument();
  expect(within(vulns).getByText(/scan_coverage\.metric\|.*"pct":100/)).toBeInTheDocument();
  expect(screen.getByText('dashboard.advisory')).toBeInTheDocument();
  expect(screen.getByText(/dashboard\.scopeReleased\|.*"n":10/)).toBeInTheDocument();
  // Areas without controls are not shown
  expect(screen.queryByRole('region', { name: 'dashboard.areas.audit' })).not.toBeInTheDocument();
  expect(getComplianceOverview).toHaveBeenCalledWith({ refresh: false });
});

test('an unreadable control says so instead of showing numbers', async () => {
  render(<ComplianceDashboardView />);
  const row = await screen.findByTestId('control-data_governance.erasure');
  expect(within(row).getByText('dashboard.metricUnknown')).toBeInTheDocument();
  expect(within(row).getByText('dashboard.status.unknown')).toBeInTheDocument();
});

test('issues-only hides passing and not-applicable controls', async () => {
  render(<ComplianceDashboardView />);
  await screen.findByText('dashboard.overall.fail');
  userEvent.click(screen.getByRole('checkbox', { name: 'dashboard.issuesOnly' }));
  expect(screen.queryByTestId('control-vulnerabilities.scan_coverage')).not.toBeInTheDocument();
  expect(screen.queryByTestId('control-lifecycle.security_contact')).not.toBeInTheDocument();
  expect(screen.getByTestId('control-vulnerabilities.open')).toBeInTheDocument();
  expect(screen.getByTestId('control-supply_chain.sbom_coverage')).toBeInTheDocument();
  expect(screen.getByTestId('control-data_governance.erasure')).toBeInTheDocument();
});

test('open goes to the page that lists what the control counts', async () => {
  render(<ComplianceDashboardView />);
  const row = await screen.findByTestId('control-vulnerabilities.open');
  userEvent.click(within(row).getByRole('button', { name: 'dashboard.open' }));
  expect(mockSetActiveTab).toHaveBeenCalledWith('findings');
});

test('refresh asks the server to recompute', async () => {
  render(<ComplianceDashboardView />);
  await screen.findByText('dashboard.overall.fail');
  getComplianceOverview.mockResolvedValueOnce({ ...overview, summary: { ...overview.summary, overall: 'pass' } });
  userEvent.click(screen.getByRole('button', { name: 'dashboard.refresh' }));
  expect(await screen.findByText('dashboard.overall.pass')).toBeInTheDocument();
  expect(getComplianceOverview).toHaveBeenLastCalledWith({ refresh: true });
});

test('a failed refresh keeps the last measurement', async () => {
  render(<ComplianceDashboardView />);
  await screen.findByText('dashboard.overall.fail');
  getComplianceOverview.mockRejectedValueOnce(Object.assign(new Error('down'), { status: 503 }));
  userEvent.click(screen.getByRole('button', { name: 'dashboard.refresh' }));
  expect(await screen.findByText('dashboard.refreshFailed')).toBeInTheDocument();
  expect(screen.getByText('dashboard.overall.fail')).toBeInTheDocument();
});

test('a user without the role sees why', async () => {
  getComplianceOverview.mockRejectedValueOnce(Object.assign(new Error('forbidden'), { status: 403 }));
  render(<ComplianceDashboardView />);
  expect(await screen.findByText('dashboard.forbidden')).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'dashboard.retry' })).not.toBeInTheDocument();
});

test('a load failure offers a retry', async () => {
  getComplianceOverview.mockRejectedValueOnce(Object.assign(new Error('down'), { status: 503 }));
  render(<ComplianceDashboardView />);
  userEvent.click(await screen.findByRole('button', { name: 'dashboard.retry' }));
  expect(await screen.findByText('dashboard.overall.fail')).toBeInTheDocument();
});

test('history can be read as a table', async () => {
  render(<ComplianceDashboardView />);
  await screen.findByText('dashboard.overall.fail');
  expect(screen.getByRole('img', { name: /dashboard\.history\.aria\|.*"n":2/ })).toBeInTheDocument();
  userEvent.click(screen.getByRole('button', { name: 'dashboard.history.showTable' }));
  const rows = screen.getAllByRole('row');
  // header plus one row per day, newest first
  expect(rows).toHaveLength(3);
  expect(within(rows[1]).getByText('2026-06-01')).toBeInTheDocument();
});

test('empty history explains itself', async () => {
  getComplianceOverview.mockResolvedValueOnce({ ...overview, history: [] });
  render(<ComplianceDashboardView />);
  expect(await screen.findByText('dashboard.history.empty')).toBeInTheDocument();
});

test('percent and metric parameters', () => {
  expect(percent(9, 10)).toBe(90);
  expect(percent(799, 1000)).toBe(79); // never rounds up into the next band
  expect(percent(1, 0)).toBe(0);
  const p = metricParams({ value: 4, total: 5, detail: { scope: 'all' } });
  expect(p).toMatchObject({ value: 4, total: 5, pct: 80, scope: 'all' });
});
