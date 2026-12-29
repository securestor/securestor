import React from 'react';
import { render, screen, waitFor, within, fireEvent } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter } from 'react-router-dom';

import ArtifactsManagement from './ArtifactsManagement';
import ArtifactAPI from '../../../services/api/artifactAPI';
import { readState, requestParams } from '../hooks/useArtifactList';
import { scanState } from './inventory/badges';

const mockSetActiveTab = vi.fn();
const mockOpenArtifact = vi.fn();

vi.mock('../../../hooks/useTranslation', () => ({
  useTranslation: () => ({ t: (key, options) => (options ? `${key} ${JSON.stringify(options)}` : key) }),
}));
vi.mock('../../../context/ToastContext', () => ({ useToast: () => ({ showError: vi.fn(), showSuccess: vi.fn() }) }));
vi.mock('../../../context/DashboardContext/useDashboard', () => ({
  useDashboard: () => ({
    repositories: [{ id: 'r1', name: 'firmware' }],
    setSelectedRepo: vi.fn(),
    openArtifact: mockOpenArtifact,
    setActiveTab: mockSetActiveTab,
  }),
}));
vi.mock('./ArtifactSBOMPanel', () => ({ __esModule: true, default: () => null, supportsSBOM: () => false }));
vi.mock('./PropertiesDialog', () => ({ __esModule: true, default: () => null }));
vi.mock('../../../services/api/artifactAPI', () => ({
  __esModule: true,
  default: {
    fetchArtifacts: vi.fn(),
    fetchArtifactSummary: vi.fn(),
    exportArtifacts: vi.fn(),
    downloadArtifact: vi.fn(),
    deleteArtifact: vi.fn(),
  },
}));

const artifact = (id, extra = {}) => ({
  id, name: `pkg-${id}`, version: '1.0.0', type: 'generic', repository: 'firmware', repository_id: 'r1',
  size: 2048, uploaded_at: '2026-12-01T10:00:00Z', tags: [], ...extra,
});

const summary = {
  total: 3, total_size: 6144, compliant: 1, needs_review: 1, not_audited: 1, unscanned: 1, scan_failed: 0,
  with_critical: 1, with_high: 0, critical_findings: 4, with_malware: 1, on_legal_hold: 1, types: { generic: 3 },
};

const renderPage = (url = '/artifacts') => render(
  <MemoryRouter initialEntries={[url]}><ArtifactsManagement /></MemoryRouter>,
);

beforeEach(() => {
  vi.clearAllMocks();
  ArtifactAPI.fetchArtifactSummary.mockResolvedValue(summary);
  ArtifactAPI.fetchArtifacts.mockResolvedValue({
    total: 3,
    artifacts: [
      artifact('a', { vulnerabilities: { scan_status: 'completed', critical: 4, high: 0, medium: 0, low: 0, malware: 1 }, legal_hold: 'active' }),
      artifact('b', { compliance: { status: 'compliant', score: 100, audited_at: '2026-12-02T00:00:00Z' } }),
      artifact('c', { vulnerabilities: { scan_status: 'failed', critical: 0, high: 0, medium: 0, low: 0, malware: 0 } }),
    ],
  });
});

test('list state comes from the URL and becomes server filters', () => {
  const state = readState(new URLSearchParams('view=critical&type=npm&page=3&limit=25&sort_by=name&sort_order=asc&bogus=1'));
  expect(requestParams(state)).toEqual({
    type: 'npm', vulnerabilities: 'critical', sort_by: 'name', sort_order: 'asc', limit: 25, offset: 50,
  });
  // An unknown view or page size falls back to the defaults.
  const fallback = readState(new URLSearchParams('view=nope&limit=7'));
  expect(fallback.view).toBe('all');
  expect(fallback.limit).toBe(50);
  // Summary counts ignore the view so the tab badges stay meaningful.
  expect(requestParams(state, { withView: false }).vulnerabilities).toBeUndefined();
});

test('scan state reflects the latest scan, malware first', () => {
  expect(scanState({})).toBe('unscanned');
  expect(scanState({ vulnerabilities: { scan_status: 'failed' } })).toBe('failed');
  expect(scanState({ vulnerabilities: { scan_status: 'completed', malware: 1, critical: 3 } })).toBe('malware');
  expect(scanState({ vulnerabilities: { scan_status: 'completed', malware: 0, malware_scan_failed: true } })).toBe('malwareFailed');
  expect(scanState({ vulnerabilities: { scan_status: 'completed', critical: 0, high: 0, medium: 0, low: 0 } })).toBe('clean');
});

test('renders tenant-wide counts and the real scan, hold and compliance state', async () => {
  renderPage();
  expect(await screen.findByText('pkg-a')).toBeInTheDocument();
  expect(ArtifactAPI.fetchArtifacts).toHaveBeenCalledWith(
    { sort_by: 'uploaded_at', sort_order: 'desc', limit: 50, offset: 0 }, expect.anything(),
  );
  const tabs = screen.getByRole('tablist');
  expect(within(tabs).getByRole('tab', { name: /inventory.view.hold\s*1/ })).toBeInTheDocument();
  expect(within(tabs).getByRole('tab', { name: /inventory.view.malware\s*1/ })).toBeInTheDocument();
  expect(screen.getByText(/inventory.scan.malware/)).toBeInTheDocument();
  expect(screen.getByText('inventory.scan.failed')).toBeInTheDocument();
  expect(screen.getByText('inventory.hold.active')).toBeInTheDocument();
  expect(screen.getByText('inventory.compliance.compliant')).toBeInTheDocument();
});

test('a view tab asks the server for that filter from page one', async () => {
  renderPage('/artifacts?page=2');
  await screen.findByText('pkg-a');
  fireEvent.click(screen.getByRole('tab', { name: /inventory.view.critical/ }));
  await waitFor(() => expect(ArtifactAPI.fetchArtifacts).toHaveBeenLastCalledWith(
    expect.objectContaining({ vulnerabilities: 'critical', offset: 0 }), expect.anything(),
  ));
});

test('sorting a column is done by the server', async () => {
  renderPage();
  await screen.findByText('pkg-a');
  fireEvent.click(screen.getByRole('button', { name: /inventory.columns.security/ }));
  await waitFor(() => expect(ArtifactAPI.fetchArtifacts).toHaveBeenLastCalledWith(
    expect.objectContaining({ sort_by: 'critical', sort_order: 'desc' }), expect.anything(),
  ));
});

test('an artifact under an active hold cannot be deleted, and governance links navigate', async () => {
  renderPage();
  fireEvent.click(await screen.findByRole('button', { name: /pkg-a/, pressed: false }));
  const panel = screen.getByRole('complementary');
  expect(within(panel).getByRole('button', { name: /actions.delete/ })).toBeDisabled();
  fireEvent.click(within(panel).getByRole('button', { name: /inventory.panel.legalHolds/ }));
  expect(mockSetActiveTab).toHaveBeenCalledWith('legal-holds');
  fireEvent.click(within(panel).getByRole('button', { name: /details.viewFullReport/ }));
  expect(mockOpenArtifact).toHaveBeenCalledWith('a', 'firmware', 'findings');
});

test('export sends the current filters to the server', async () => {
  renderPage('/artifacts?type=generic&view=unscanned');
  await screen.findByText('pkg-a');
  fireEvent.click(screen.getByRole('button', { name: /inventory.exportCsv/ }));
  await waitFor(() => expect(ArtifactAPI.exportArtifacts).toHaveBeenCalledWith(
    expect.objectContaining({ type: 'generic', vulnerabilities: 'unscanned' }),
  ));
});
