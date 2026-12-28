import React from 'react';
import { render, screen, waitFor, within, fireEvent } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter, useLocation } from 'react-router-dom';

import { buildsService } from './buildsService';
import BuildsPage from './components/BuildsPage';
import CITrustPolicies from './components/CITrustPolicies';
import { ArtifactBuilds } from './components/ArtifactBuilds';
import { confirmAction } from '../../components/common/ConfirmDialog/confirmAction';

vi.mock('../../context/ToastContext', () => ({ useToast: () => ({ showDeleted: vi.fn(), showError: vi.fn(), showSuccess: vi.fn() }) }));

vi.mock('../../components/common/ConfirmDialog/confirmAction', () => ({ confirmAction: vi.fn(async () => true) }));

const mockOpenArtifact = vi.fn();
vi.mock('../../context/DashboardContext/useDashboard', () => ({ useDashboard: () => ({ openArtifact: mockOpenArtifact }) }));
vi.mock('../../hooks/useTranslation', () => ({
  useTranslation: () => ({ t: (key, options) => (options ? `${key} ${JSON.stringify(options)}` : key) }),
}));
vi.mock('../../context/TenantContext', () => ({ useTenant: () => ({ tenantSlug: 'acme' }) }));
vi.mock('./buildsService', async () => {
  const actual = await vi.importActual('./buildsService');
  return {
    ...actual,
    buildsService: {
      list: vi.fn(), names: vi.fn(), get: vi.fn(), forArtifact: vi.fn(), downloadEvidence: vi.fn(), releases: vi.fn(),
      policies: vi.fn(), createPolicy: vi.fn(), updatePolicy: vi.fn(), deletePolicy: vi.fn(),
    },
  };
});

const verified = {
  id: 'b-1', name: 'firmware-nightly', number: '42', version: '1.2.0', status: 'passed', ci_verified: true,
  commit: 'abc1234def5678', ref: 'refs/heads/main', run_url: 'https://github.com/acme/fw/actions/runs/9',
  trust_policy: 'fw-main', ci_subject: 'repo:acme/fw:ref:refs/heads/main', artifact_count: 1,
  started_at: '2026-12-01T02:00:00Z', finished_at: '2026-12-01T02:03:10Z', tests: { passed: 120, failed: 0, skipped: 3 },
};
const manual = { id: 'b-2', name: 'firmware-nightly', number: '41', status: 'failed', ci_verified: false, artifact_count: 0, started_at: '2026-11-30T02:00:00Z' };

const policy = {
  id: 'p-1', name: 'fw-main', provider: 'github', issuer: 'https://token.actions.githubusercontent.com', audience: 'securestor',
  claim_rules: { repository: 'acme/fw', ref: 'refs/heads/main' }, role: 'developer', service_username: 'ci-fw-main',
  token_ttl_seconds: 900, enabled: true,
};

let location;
const LocationProbe = () => {
  location = useLocation();
  return null;
};
const renderAt = (url, element) => render(<MemoryRouter initialEntries={[url]}>{element}<LocationProbe /></MemoryRouter>);

beforeEach(() => {
  mockOpenArtifact.mockClear();
  buildsService.list.mockResolvedValue({ builds: [verified, manual], total: 2 });
  buildsService.names.mockResolvedValue(['firmware-nightly']);
  buildsService.get.mockResolvedValue({
    ...verified,
    artifacts: [{ id: 'a-1', name: 'fw.bin', version: '1.2.0', type: 'generic', checksum: 'sha256:0123456789abcdef', repository: 'firmware' }],
    hidden_artifacts: 2,
  });
  buildsService.policies.mockResolvedValue([policy]);
  buildsService.createPolicy.mockResolvedValue({ ...policy, id: 'p-2', name: 'fw-release' });
  buildsService.deletePolicy.mockResolvedValue(undefined);
});

describe('BuildsPage', () => {
  it('lists builds with their source and opens one', async () => {
    renderAt('/builds', <BuildsPage />);
    const row = (await screen.findByRole('button', { name: 'firmware-nightly #42' })).closest('tr');
    expect(within(row).getByText('CI verified')).toBeInTheDocument();
    expect(within(row).getByText('passed')).toBeInTheDocument();
    expect(within(screen.getByRole('button', { name: 'firmware-nightly #41' }).closest('tr')).getByText('unverified')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'firmware-nightly #42' }));
    const detail = await screen.findByRole('region', { name: 'Build details' });
    expect(await within(detail).findByText(/fw\.bin/)).toBeInTheDocument();
    expect(within(detail).getByText('2 more in repositories you cannot see.')).toBeInTheDocument();
    expect(within(detail).getByText('120 passed, 0 failed, 3 skipped')).toBeInTheDocument();
    expect(within(detail).getByRole('link', { name: /Open run/ })).toHaveAttribute('href', verified.run_url);
  });

  it('filters by status and source', async () => {
    renderAt('/builds', <BuildsPage />);
    await screen.findByRole('button', { name: 'firmware-nightly #42' });
    fireEvent.change(screen.getByLabelText('Status'), { target: { value: 'passed' } });
    fireEvent.change(screen.getByLabelText('Source'), { target: { value: 'true' } });
    await waitFor(() => expect(buildsService.list).toHaveBeenLastCalledWith(
      expect.objectContaining({ status: 'passed', verified: true, offset: 0 }),
    ));
  });
});

describe('BuildsPage links', () => {
  it('opens the build named in the URL, its artifacts, and closes', async () => {
    renderAt('/builds?build=b-1', <BuildsPage />);
    const detail = await screen.findByRole('region', { name: 'Build details' });
    fireEvent.click(await within(detail).findByRole('button', { name: /fw\.bin/ }));
    expect(mockOpenArtifact).toHaveBeenCalledWith('a-1', 'firmware', 'build');
    fireEvent.click(within(detail).getByRole('button', { name: 'Close build' }));
    expect(screen.queryByRole('region', { name: 'Build details' })).not.toBeInTheDocument();
    expect(location.search).toBe('');
  });
});

describe('ArtifactBuilds', () => {
  const byId = {
    'b-1': { ...verified, lifecycle: 'firmware', stages: ['dev', 'QA'] },
    'b-3': { ...manual, id: 'b-3', number: '43', status: 'passed', started_at: '2026-12-02T02:00:00Z' },
  };
  const artifacts = [
    { id: 'a-1', name: 'fw.bin', version: '1.2.0', checksum: 'sha256:0123456789abcdef', repository: 'firmware' },
    { id: 'a-2', name: 'fw.sbom', version: '1.2.0', checksum: 'sha256:fedcba9876543210', repository: 'firmware' },
  ];
  beforeEach(() => {
    buildsService.get.mockImplementation((id) => Promise.resolve({ ...byId[id], artifacts }));
    buildsService.releases.mockResolvedValue({ products: [], rollouts: [] });
  });

  it('says where the build went', async () => {
    buildsService.forArtifact.mockResolvedValue([byId['b-1']]);
    buildsService.releases.mockResolvedValue({
      products: [{ product: 'Headset', version: '1.2.0', status: 'released' }],
      rollouts: [{ release_id: 'r', artifact: 'fw.bin', hw_target: '', channel: 'beta', status: 'paused', percentage: 10, installed: 4, failed: 2 }],
    });
    renderAt('/artifacts/a-1?tab=build', <ArtifactBuilds artifactId="a-1" />);
    expect(await screen.findByText('Headset 1.2.0')).toBeInTheDocument();
    expect(screen.getByText('fw.bin · channel beta · paused at 10% · 4 installed, 2 failed')).toBeInTheDocument();
  });

  it('downloads the evidence of a build that follows a lifecycle', async () => {
    buildsService.forArtifact.mockResolvedValue([byId['b-1']]);
    buildsService.downloadEvidence.mockRejectedValueOnce(new Error('Not now')).mockResolvedValue('x.zip');
    const page = renderAt('/artifacts/a-1?tab=build', <ArtifactBuilds artifactId="a-1" />);
    const save = await screen.findByRole('button', { name: 'Download evidence' });
    fireEvent.click(save);
    expect(await screen.findByRole('alert')).toHaveTextContent('Not now');
    fireEvent.click(await screen.findByRole('button', { name: 'Download evidence' }));
    await waitFor(() => expect(screen.queryByRole('alert')).not.toBeInTheDocument());
    expect(buildsService.downloadEvidence).toHaveBeenCalledWith('b-1');
    page?.unmount?.();
    // Part of a build is not enough.
    buildsService.get.mockResolvedValue({ ...byId['b-1'], artifacts: [], hidden_artifacts: 1 });
    renderAt('/artifacts/a-1?tab=build', <ArtifactBuilds artifactId="a-1" />);
    expect(await screen.findByText(/in repositories you cannot see/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Download evidence' })).not.toBeInTheDocument();
  });

  it('shows the build, its stages and its other artifacts', async () => {
    buildsService.forArtifact.mockResolvedValue([byId['b-1']]);
    renderAt('/artifacts/a-1?tab=build', <ArtifactBuilds artifactId="a-1" />);
    const detail = await screen.findByRole('region', { name: 'Build details' });
    expect(buildsService.forArtifact).toHaveBeenCalledWith('a-1');
    expect(await within(detail).findByText('firmware · reached dev → QA')).toBeInTheDocument();
    expect(screen.queryByText(/builds\.several/)).not.toBeInTheDocument();
    // This artifact is marked, the others open.
    expect(within(detail).getByText(/this artifact/)).toBeInTheDocument();
    expect(within(detail).queryByRole('button', { name: /fw\.bin/ })).not.toBeInTheDocument();
    fireEvent.click(within(detail).getByRole('button', { name: /fw\.sbom/ }));
    expect(mockOpenArtifact).toHaveBeenCalledWith('a-2', 'firmware', 'build');
    fireEvent.click(within(detail).getByRole('button', { name: 'versionPage.builds.openList' }));
    expect(location.pathname + location.search).toBe('/builds?build=b-1');
  });

  it('marks an artifact whose content was replaced after the build', async () => {
    buildsService.forArtifact.mockResolvedValue([byId['b-1']]);
    buildsService.get.mockResolvedValue({ ...byId['b-1'], artifacts: [artifacts[0], { ...artifacts[1], replaced: true }] });
    renderAt('/artifacts/a-1?tab=build', <ArtifactBuilds artifactId="a-1" />);
    const marks = await screen.findAllByText('replaced since');
    expect(marks).toHaveLength(1);
    expect(marks[0].closest('li')).toHaveTextContent('fw.sbom');
  });

  it('starts with the newest of several builds', async () => {
    buildsService.forArtifact.mockResolvedValue([byId['b-1'], byId['b-3']]); // the server puts verified ones first
    renderAt('/artifacts/a-1?tab=build', <ArtifactBuilds artifactId="a-1" />);
    expect(await screen.findByRole('heading', { name: 'firmware-nightly #43' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'firmware-nightly #42' }));
    expect(await screen.findByRole('heading', { name: 'firmware-nightly #42' })).toBeInTheDocument();
  });

  it('explains an artifact without a build, and shows an error', async () => {
    buildsService.forArtifact.mockResolvedValue([]);
    const { unmount } = renderAt('/artifacts/a-1?tab=build', <ArtifactBuilds artifactId="a-1" />);
    expect(await screen.findByText('versionPage.builds.noneTitle')).toBeInTheDocument();
    unmount();
    buildsService.forArtifact.mockRejectedValue(new Error('server unavailable'));
    renderAt('/artifacts/a-1?tab=build', <ArtifactBuilds artifactId="a-1" />);
    expect(await screen.findByRole('alert')).toHaveTextContent('server unavailable');
  });
});

describe('CITrustPolicies', () => {
  it('shows policies and their CI setup', async () => {
    render(<CITrustPolicies />);
    expect(await screen.findByText('fw-main')).toBeInTheDocument();
    expect(screen.getByText('repository = acme/fw · ref = refs/heads/main')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Setup' }));
    expect(screen.getByText(/id-token: write/)).toHaveTextContent('SECURESTOR_TENANT: acme');
  });

  it('creates a policy from the form', async () => {
    render(<CITrustPolicies />);
    await screen.findByText('fw-main');
    fireEvent.click(screen.getByRole('button', { name: /New policy/ }));
    const form = screen.getByRole('form', { name: 'New CI trust policy' });
    fireEvent.change(within(form).getByLabelText('Name'), { target: { value: 'fw-release' } });
    fireEvent.change(within(form).getByLabelText('Pattern 1'), { target: { value: 'acme/fw' } });
    fireEvent.change(within(form).getByLabelText('Pattern 2'), { target: { value: 'refs/tags/v*' } });
    fireEvent.change(within(form).getByLabelText('Role of the CI account'), { target: { value: 'artifact_admin' } });
    fireEvent.click(within(form).getByRole('button', { name: 'Create policy' }));
    await waitFor(() => expect(buildsService.createPolicy).toHaveBeenCalledWith({
      name: 'fw-release', provider: 'github', issuer: 'https://token.actions.githubusercontent.com', audience: 'securestor',
      claim_rules: { repository: 'acme/fw', ref: 'refs/tags/v*' }, role: 'artifact_admin', token_ttl_seconds: 900, enabled: true,
    }));
    await waitFor(() => expect(screen.queryByRole('form', { name: 'New CI trust policy' })).not.toBeInTheDocument());
  });

  it('shows the server refusal', async () => {
    buildsService.createPolicy.mockRejectedValue(new Error('claim rules must pin repository'));
    render(<CITrustPolicies />);
    await screen.findByText('fw-main');
    fireEvent.click(screen.getByRole('button', { name: /New policy/ }));
    const form = screen.getByRole('form', { name: 'New CI trust policy' });
    fireEvent.change(within(form).getByLabelText('Name'), { target: { value: 'loose' } });
    fireEvent.click(within(form).getByRole('button', { name: 'Create policy' }));
    expect(await within(form).findByRole('alert')).toHaveTextContent('claim rules must pin repository');
  });

  it('deletes a policy after confirmation', async () => {
    confirmAction.mockResolvedValue(true);
    render(<CITrustPolicies />);
    fireEvent.click(await screen.findByRole('button', { name: 'Delete fw-main' }));
    await waitFor(() => expect(buildsService.deletePolicy).toHaveBeenCalledWith('p-1'));
    expect(confirmAction).toHaveBeenCalledWith(expect.objectContaining({ message: expect.stringContaining('ci-fw-main is deactivated') }));
  });
});
