import React from 'react';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import '@testing-library/jest-dom';
import { MemoryRouter } from 'react-router-dom';

import { FindingsPage } from './FindingsPage';
import { findingsService } from '../../services/findingsService';
import { confirmAction } from '../../../../components/common/ConfirmDialog/confirmAction';

vi.mock('../../../../components/common/ConfirmDialog/confirmAction', () => ({ confirmAction: vi.fn(async () => true) }));

const mockOpenArtifact = vi.fn();

vi.mock('../../../../hooks/useTranslation', () => ({
  useTranslation: () => ({
    t: (key, options) => (options && !options.defaultValue ? `${key} ${JSON.stringify(options)}` : key)
  })
}));
vi.mock('../../../../context/ToastContext', () => ({
  useToast: () => ({ showError: vi.fn(), showSuccess: vi.fn(), showDeleted: vi.fn() })
}));
vi.mock('../../../../context/DashboardContext/useDashboard', () => ({
  useDashboard: () => ({ openArtifact: mockOpenArtifact })
}));
vi.mock('../../services/findingsService', async () => ({
  ...await vi.importActual('../../services/findingsService'),
  findingsService: { getFindings: vi.fn(), listWaivers: vi.fn(), createWaiver: vi.fn(), revokeWaiver: vi.fn() },
}));

const page = {
  total: 1,
  summary: { total: 1, critical: 1, high: 0, medium: 0, low: 0, fixable: 1, waived: 2 },
  findings: [{
    id: 'CVE-2026-2222', title: 'OpenSSL overflow', severity: 'critical', score: 9.8,
    fix_available: true, fixed_versions: ['3.0.2'], affected_artifacts: 2, open_artifacts: 1,
    waived_artifacts: 1, repositories: 1, status: 'partially_waived',
    artifacts: [
      { artifact_id: 'a1', name: 'payments-api', version: '2.3.1', repository_id: 'r1', repository_name: 'docker-prod',
        packages: [{ name: 'openssl', installed_version: '3.0.1', fixed_version: '3.0.2' }], waived: false },
      { artifact_id: 'a2', name: 'payments-api', version: '2.3.0', repository_id: 'r1', repository_name: 'docker-prod',
        packages: [{ name: 'openssl', installed_version: '3.0.1' }], waived: true, waiver_expires_at: '2027-01-01T00:00:00Z' },
    ],
  }],
};

const renderPage = (path = '/findings') => render(
  <MemoryRouter initialEntries={[path]}><FindingsPage /></MemoryRouter>
);

beforeEach(() => {
  vi.clearAllMocks();
  findingsService.getFindings.mockResolvedValue(page);
  findingsService.listWaivers.mockResolvedValue({ waivers: [] });
});

describe('FindingsPage', () => {
  it('lists findings grouped by CVE and opens an affected artifact', async () => {
    renderPage();
    expect(await screen.findByText('CVE-2026-2222')).toBeInTheDocument();
    expect(findingsService.getFindings).toHaveBeenCalledTimes(1);
    expect(findingsService.getFindings).toHaveBeenCalledWith(expect.objectContaining({ status: 'open', offset: 0 }));
    expect(screen.getByText('findings.status.partially_waived')).toBeInTheDocument();

    userEvent.click(screen.getByRole('button', { name: /findings.showArtifacts/ }));
    const items = screen.getAllByRole('listitem');
    expect(items).toHaveLength(2);
    expect(within(items[1]).getByText(/findings.waivedUntil/)).toBeInTheDocument();

    userEvent.click(within(items[0]).getByRole('button', { name: 'payments-api:2.3.1' }));
    expect(mockOpenArtifact).toHaveBeenCalledWith('a1', 'docker-prod', 'findings');
  });

  it('filters by severity from the summary tiles', async () => {
    renderPage();
    await screen.findByText('CVE-2026-2222');
    userEvent.click(screen.getByRole('button', { name: /severity.high/ }));
    await waitFor(() => expect(findingsService.getFindings).toHaveBeenLastCalledWith(
      expect.objectContaining({ severity: 'high' })
    ));
  });

  it('waives one artifact from the expanded row', async () => {
    findingsService.createWaiver.mockResolvedValue({ id: 'w1', vulnerability_id: 'CVE-2026-2222' });
    renderPage();
    await screen.findByText('CVE-2026-2222');
    userEvent.click(screen.getByRole('button', { name: /findings.showArtifacts/ }));
    userEvent.click(within(screen.getAllByRole('listitem')[0]).getByRole('button', { name: 'findings.waive' }));

    const dialog = await screen.findByRole('dialog');
    // Artifact, its repository, or the whole organization
    expect(within(dialog).getAllByRole('radio')).toHaveLength(3);
    userEvent.type(within(dialog).getByLabelText('waivers.dialog.reason'), 'Only used in tests, not shipped');
    userEvent.selectOptions(within(dialog).getByLabelText('waivers.dialog.duration'), '30');
    userEvent.click(within(dialog).getByRole('button', { name: 'waivers.dialog.submit' }));

    await waitFor(() => expect(findingsService.createWaiver).toHaveBeenCalledTimes(1));
    expect(findingsService.createWaiver.mock.calls[0][0]).toMatchObject({
      vulnerability_id: 'CVE-2026-2222', scope: 'artifact', artifact_id: 'a1', repository_id: undefined,
    });
    await waitFor(() => expect(findingsService.getFindings).toHaveBeenCalledTimes(2));
  });

  it('explains a refused waiver', async () => {
    const err = new Error('forbidden');
    err.status = 403;
    findingsService.createWaiver.mockRejectedValue(err);
    renderPage();
    await screen.findByText('CVE-2026-2222');
    userEvent.click(screen.getByRole('button', { name: /findings.waiveEverywhere/ }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getAllByRole('radio')).toHaveLength(1);
    userEvent.type(within(dialog).getByLabelText('waivers.dialog.reason'), 'Accepted by the risk board');
    userEvent.click(within(dialog).getByRole('button', { name: 'waivers.dialog.submit' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('waivers.errors.forbidden');
  });

  it('lists and revokes waivers on the Waivers tab', async () => {
    confirmAction.mockResolvedValue(true);
    findingsService.listWaivers.mockResolvedValue({
      waivers: [{
        id: 'w1', vulnerability_id: 'CVE-2026-1111', scope: 'repository', repository_name: 'npm-internal',
        reason: 'Dev dependency only', created_by_name: 'alex', created_at: '2026-11-01T00:00:00Z',
        expires_at: '2027-02-01T00:00:00Z', status: 'active',
      }],
    });
    findingsService.revokeWaiver.mockResolvedValue({});
    renderPage('/findings?view=waivers');

    expect(await screen.findByText('CVE-2026-1111')).toBeInTheDocument();
    expect(findingsService.listWaivers).toHaveBeenCalledWith({ status: 'active', limit: 200 });
    expect(screen.getByText('Dev dependency only')).toBeInTheDocument();
    expect(findingsService.getFindings).not.toHaveBeenCalled();

    userEvent.click(screen.getByRole('button', { name: 'waivers.revoke' }));
    await waitFor(() => expect(findingsService.revokeWaiver).toHaveBeenCalledWith('w1'));
    await waitFor(() => expect(findingsService.listWaivers).toHaveBeenCalledTimes(2));
  });
});
