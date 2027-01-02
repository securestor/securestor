import React from 'react';
import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import '@testing-library/jest-dom';
import { MemoryRouter, Routes, Route, useLocation } from 'react-router-dom';

import { DashboardProvider } from '../../../context/DashboardContext';
import { ArtifactVersionPage } from './ArtifactVersionPage';
import { useDashboard } from '../../../context/DashboardContext/useDashboard';
import artifactAPI from '../../../services/api/artifactAPI';
import repositoryAPI from '../../../services/api/repositoryAPI';
import { api } from '../../../services/api';
import { SCAN_POLL_MS } from '../../../hooks/useScanPolling';
import { getArtifactSignature } from '../../../services/api/signingAPI';
import { securityScanService } from '../../security/services/securityScanService';
import { findingsService } from '../../security/services/findingsService';

const { showError } = vi.hoisted(() => ({ showError: vi.fn() }));

vi.mock('../../../hooks/useTranslation', () => ({
  useTranslation: () => ({
    t: (key, options) => (options && !options.defaultValue ? `${key} ${JSON.stringify(options)}` : key)
  })
}));
vi.mock('../../../context/ToastContext', () => ({
  useToast: () => ({ showError, showSuccess: vi.fn() })
}));
vi.mock('../../../hooks/useRealtime', () => ({ useScanUpdates: vi.fn() }));
vi.mock('../../../services/api/artifactAPI', () => ({ __esModule: true, default: { getArtifact: vi.fn() } }));
vi.mock('../../../services/api/repositoryAPI', () => ({ __esModule: true, default: { listRepositories: vi.fn() } }));
vi.mock('../../../services/api/repositoryArtifactsAPI', () => ({
  __esModule: true,
  default: { downloadArtifact: vi.fn(), scanArtifact: vi.fn() }
}));
vi.mock('../../../services/api/signingAPI', async () => ({
  ...await vi.importActual('../../../services/api/signingAPI'),
  getArtifactSignature: vi.fn(),
}));
vi.mock('../../../services/api', () => ({ api: { get: vi.fn() } }));
vi.mock('../../security/services/securityScanService', () => ({
  securityScanService: { getScanDetails: vi.fn() }
}));
vi.mock('../../security/services/findingsService', async () => ({
  ...await vi.importActual('../../security/services/findingsService'),
  findingsService: { listWaivers: vi.fn(), createWaiver: vi.fn(), revokeWaiver: vi.fn() },
}));
vi.mock('./VulnerabilityReportModal', () => ({ default: () => null }));
vi.mock('./ArtifactSBOMPanel', () => ({ __esModule: true, default: () => null, supportsSBOM: () => false }));

const artifact = {
  id: 'a1', name: 'payments-api', version: '2.3.1', type: 'docker',
  repository_id: 'r1', repository: 'docker-prod', checksum: 'abc',
};
const scans = [
  { id: 's2', status: 'completed', scan_type: 'full', started_at: '2026-12-01T00:00:00Z', completed_at: '2026-12-01T00:01:00Z' },
  { id: 's1', status: 'failed', scan_type: 'full', started_at: '2026-11-01T00:00:00Z', error_message: 'scanner down' },
];
const details = {
  id: 's2',
  results: {
    policy_decision: { allow: false, action: 'block', reason: '1 critical vulnerability' },
    vulnerability_results: {
      vulnerabilities: [
        { id: 'CVE-2026-1111', severity: 'MEDIUM', component: 'lodash', version: '4.17.0', fixed_version: '4.17.21' },
        { id: 'CVE-2026-2222', severity: 'CRITICAL', component: 'openssl', version: '3.0.1', score: 9.8 },
      ],
    },
  },
};

let location;
const LocationProbe = () => {
  location = useLocation();
  return null;
};

// Renders the page the way MainContent does: from the artifact ID in the URL.
const Page = () => {
  const { selectedArtifactId } = useDashboard();
  return selectedArtifactId ? <ArtifactVersionPage artifactId={selectedArtifactId} /> : <p>other screen</p>;
};

const renderAt = (path) => render(
  <MemoryRouter initialEntries={[path]}>
    <Routes>
      <Route path="/*" element={<DashboardProvider><Page /><LocationProbe /></DashboardProvider>} />
    </Routes>
  </MemoryRouter>
);

beforeEach(() => {
  vi.clearAllMocks();
  artifactAPI.getArtifact.mockResolvedValue(artifact);
  repositoryAPI.listRepositories.mockResolvedValue({ repositories: [{ id: 'r1', name: 'docker-prod' }] });
  api.get.mockResolvedValue({ scans, total: 2 });
  securityScanService.getScanDetails.mockResolvedValue(details);
  findingsService.listWaivers.mockResolvedValue({ waivers: [] });
  getArtifactSignature.mockResolvedValue(null);
});

describe('ArtifactVersionPage', () => {
  it('shows how current the vulnerability data is, and names SBOM checks in the history', async () => {
    api.get.mockResolvedValue({
      scans: [{ ...scans[0], id: 's3', scan_type: 'sbom_recheck' }, ...scans], total: 3,
      sbom_check: { checked_at: '2026-12-03T00:00:00Z', vulnerability_data_built_at: '2026-12-02T00:00:00Z' },
    });
    renderAt('/repositories/docker-prod/artifacts/a1?tab=history');

    expect(await screen.findByText('versionPage.sbomRecheck')).toBeInTheDocument();
    const status = screen.getByText(/versionPage\.sbomChecked /);
    expect(status).toHaveTextContent(new Date('2026-12-02T00:00:00Z').toLocaleString());
    expect(status.title).toContain(new Date('2026-12-03T00:00:00Z').toLocaleString());
  });

  it('opens from a deep link on the findings tab, loading only this artifact’s scans', async () => {
    renderAt('/repositories/docker-prod/artifacts/a1?tab=findings');

    expect(await screen.findByText('CVE-2026-2222')).toBeInTheDocument();
    expect(artifactAPI.getArtifact).toHaveBeenCalledWith('a1');
    expect(api.get).toHaveBeenCalledWith('/artifacts/a1/scan/history?limit=20');
    expect(securityScanService.getScanDetails).toHaveBeenCalledWith('s2');
    // useTranslation returns a new t every render (as the real hook does);
    // the page must still load once, not on every render.
    expect(artifactAPI.getArtifact).toHaveBeenCalledTimes(1);
    expect(api.get).toHaveBeenCalledTimes(1);

    // Most severe first
    const rows = screen.getAllByRole('row').slice(1);
    expect(within(rows[0]).getByText('CVE-2026-2222')).toBeInTheDocument();
    expect(within(rows[1]).getByText('4.17.21')).toBeInTheDocument();

    // The policy verdict and its reason are on the page
    expect(screen.getByText('versionPage.policy.block')).toBeInTheDocument();
    expect(screen.getByText(/1 critical vulnerability/)).toBeInTheDocument();

    // Breadcrumb leads back to the repository
    const crumbs = screen.getByRole('navigation', { name: 'versionPage.breadcrumb' });
    expect(within(crumbs).getByText('payments-api:2.3.1')).toBeInTheDocument();
  });

  it('marks waived findings and waives another one with a justification', async () => {
    const future = new Date(Date.now() + 30 * 86400000).toISOString();
    findingsService.listWaivers.mockResolvedValue({
      waivers: [{ id: 'w1', vulnerability_id: 'cve-2026-1111', scope: 'repository', expires_at: future, reason: 'build-time only' }],
    });
    findingsService.createWaiver.mockResolvedValue({ id: 'w2', vulnerability_id: 'CVE-2026-2222' });
    renderAt('/artifacts/a1?tab=findings');

    await screen.findByText('CVE-2026-2222');
    expect(findingsService.listWaivers).toHaveBeenCalledWith({ artifact_id: 'a1', status: 'active', limit: 200 });
    const rows = screen.getAllByRole('row').slice(1);
    expect(within(rows[1]).getByText(/versionPage.waivedUntil/)).toBeInTheDocument();
    expect(screen.getByText(/versionPage.waivedCount/)).toBeInTheDocument();

    userEvent.click(within(rows[0]).getByRole('button', { name: 'versionPage.waive' }));
    const dialog = await screen.findByRole('dialog');
    const submit = within(dialog).getByRole('button', { name: 'waivers.dialog.submit' });
    expect(submit).toBeDisabled();

    userEvent.type(within(dialog).getByLabelText('waivers.dialog.reason'), 'Fixed upstream next sprint');
    userEvent.click(submit);

    await waitFor(() => expect(findingsService.createWaiver).toHaveBeenCalledTimes(1));
    expect(findingsService.createWaiver.mock.calls[0][0]).toMatchObject({
      vulnerability_id: 'CVE-2026-2222', scope: 'artifact', artifact_id: 'a1', reason: 'Fixed upstream next sprint',
    });
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(findingsService.listWaivers).toHaveBeenCalledTimes(2);
  });

  it('keeps the selected tab in the URL and filters by severity from the header', async () => {
    renderAt('/artifacts/a1');
    await screen.findByText('versionPage.tabs.overview');
    expect(screen.getByRole('tab', { name: /versionPage.tabs.overview/ })).toHaveAttribute('aria-selected', 'true');

    userEvent.click(await screen.findByRole('button', { name: /1 vulnerabilities.critical/ }));

    await waitFor(() => expect(location.search).toBe('?tab=findings'));
    expect(screen.getByText('CVE-2026-2222')).toBeInTheDocument();
    expect(screen.queryByText('CVE-2026-1111')).not.toBeInTheDocument();
  });

  it('lists scan history with the failure reason', async () => {
    renderAt('/artifacts/a1?tab=history');
    expect(await screen.findByText('scanner down')).toBeInTheDocument();
    expect(screen.getAllByText('versionPage.viewReport')).toHaveLength(1);
  });

  it('navigates to the repository from the breadcrumb', async () => {
    renderAt('/artifacts/a1');
    const crumbs = await screen.findByRole('navigation', { name: 'versionPage.breadcrumb' });
    userEvent.click(within(crumbs).getByText('docker-prod'));
    await waitFor(() => expect(location.pathname).toBe('/repositories/docker-prod'));
    expect(screen.getByText('other screen')).toBeInTheDocument();
  });

  it('says when the artifact cannot be found', async () => {
    artifactAPI.getArtifact.mockRejectedValue(new Error('Artifact a1 not found'));
    renderAt('/artifacts/a1');
    expect(await screen.findByText('versionPage.notFoundTitle')).toBeInTheDocument();
    expect(screen.getByText('Artifact a1 not found')).toBeInTheDocument();
  });
});

it('follows a running scan and says why it failed', async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  try {
    const running = { id: 's3', status: 'initiated', scan_type: 'full', started_at: '2026-12-02T00:00:00Z' };
    api.get.mockResolvedValue({ scans: [running, ...scans], total: 3 });
    renderAt('/repositories/docker-prod/artifacts/a1?tab=history');
    expect(await screen.findByText('initiated')).toBeInTheDocument();

    api.get.mockResolvedValue({ scans: [{ ...running, status: 'running' }, ...scans], total: 3 });
    await act(() => vi.advanceTimersByTimeAsync(SCAN_POLL_MS + 100));
    expect(screen.getByText('running')).toBeInTheDocument();
    expect(showError).not.toHaveBeenCalled();

    api.get.mockResolvedValue({ scans: [{ ...running, status: 'failed', error_message: 'no scan worker' }, ...scans], total: 3 });
    await act(() => vi.advanceTimersByTimeAsync(SCAN_POLL_MS + 100));
    expect(screen.queryByText('running')).not.toBeInTheDocument();
    expect(screen.getByText('no scan worker')).toBeInTheDocument();
    expect(showError).toHaveBeenCalledTimes(1);
    expect(showError.mock.calls[0][0]).toContain('no scan worker');

    const asked = api.get.mock.calls.length;
    await act(() => vi.advanceTimersByTimeAsync(SCAN_POLL_MS * 3));
    expect(api.get.mock.calls.length).toBe(asked);
  } finally {
    vi.useRealTimers();
  }
});
