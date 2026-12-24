import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter } from 'react-router-dom';

import { DeployArtifactModal } from './DeployArtifactModal';
import repositoryAPI from '../../services/api/repositoryAPI';
import artifactAPI from '../../services/api/artifactAPI';
import { DashboardContext } from '../../context/DashboardContext/DashboardContext';

jest.mock('../../context/ToastContext', () => ({
  useToast: () => ({ showError: jest.fn(), showSuccess: jest.fn() }),
}));
jest.mock('../../services/api/repositoryAPI', () => ({ __esModule: true, default: { listRepositories: jest.fn() } }));
jest.mock('../../services/api/artifactAPI', () => ({ __esModule: true, default: { deployArtifact: jest.fn() } }));
jest.mock('../../services/realtimeService', () => ({ __esModule: true, default: { subscribe: jest.fn(), unsubscribe: jest.fn() } }));

const libs = { id: 'r-1', name: 'libs', type: 'maven' };
const apps = { id: 'r-2', name: 'apps', type: 'generic' };

const renderModal = (dashboard, props = {}) =>
  render(
    <MemoryRouter>
      <DashboardContext.Provider value={dashboard}>
        <DeployArtifactModal isOpen onClose={jest.fn()} {...props} />
      </DashboardContext.Provider>
    </MemoryRouter>
  );

beforeEach(() => jest.clearAllMocks());

describe('DeployArtifactModal repository list', () => {
  it('uses the repositories the dashboard already holds, without a request', () => {
    const fetchRepositories = jest.fn();
    renderModal({ repositories: [libs, apps], fetchRepositories }, { defaultRepositoryId: 'r-2' });
    const select = screen.getByRole('combobox');
    expect(select).toBeEnabled();
    expect(select).toHaveValue('r-2');
    expect(screen.getByRole('option', { name: 'libs (maven)' })).toBeInTheDocument();
    expect(fetchRepositories).not.toHaveBeenCalled();
    expect(repositoryAPI.listRepositories).not.toHaveBeenCalled();
  });

  it('offers the repository it was opened from while the list loads', () => {
    renderModal({ repositories: [], fetchRepositories: () => new Promise(() => {}) }, { defaultRepository: libs });
    const select = screen.getByRole('combobox');
    expect(select).toBeEnabled();
    expect(select).toHaveValue('r-1');
  });

  it('loads the list through the dashboard when it has none', async () => {
    const fetchRepositories = jest.fn().mockResolvedValue([libs]);
    renderModal({ repositories: [], fetchRepositories });
    expect(screen.getByRole('combobox')).toBeDisabled();
    expect(await screen.findByRole('option', { name: 'libs (maven)' })).toBeInTheDocument();
    expect(fetchRepositories).toHaveBeenCalledTimes(1);
  });

  it('works outside the dashboard', async () => {
    repositoryAPI.listRepositories.mockResolvedValue({ repositories: [apps] });
    renderModal(undefined);
    expect(await screen.findByRole('option', { name: 'apps (generic)' })).toBeInTheDocument();
  });
});

describe('DeployArtifactModal field lengths', () => {
  const type = (label, value) => fireEvent.change(screen.getByLabelText(label), { target: { value } });

  it('explains a value that is too long and does not upload', () => {
    renderModal({ repositories: [apps], fetchRepositories: jest.fn() }, { defaultRepositoryId: 'r-2' });
    const submit = screen.getByRole('button', { name: 'Deploy Artifact' });
    type(/Artifact Name/, 'n'.repeat(256));
    expect(screen.getByRole('alert')).toHaveTextContent('Name has 256 characters. The limit is 255.');
    expect(screen.getByLabelText(/Artifact Name/)).toHaveAttribute('aria-invalid', 'true');
    expect(submit).toBeDisabled();
    fireEvent.submit(submit.closest('form'));
    expect(artifactAPI.deployArtifact).not.toHaveBeenCalled();

    type(/Artifact Name/, 'n'.repeat(255));
    expect(screen.queryByRole('alert')).toBeNull();
    expect(submit).toBeEnabled();
    type(/^Tags/, `stable, ${'t'.repeat(101)}`);
    expect(screen.getByRole('alert')).toHaveTextContent('has 101 characters. The limit is 100.');
    expect(submit).toBeDisabled();
  });

  it('sends the name and version without the spaces around them', async () => {
    artifactAPI.deployArtifact.mockRejectedValue(new Error('stop here'));
    jest.spyOn(console, 'error').mockImplementation(() => {});
    const { container } = renderModal({ repositories: [apps], fetchRepositories: jest.fn() }, { defaultRepositoryId: 'r-2' });
    type(/Artifact Name/, ' app ');
    type(/Version/, ' 1.0 ');
    fireEvent.change(container.ownerDocument.querySelector('input[type="file"]'), { target: { files: [new File(['x'], 'a.txt')] } });
    fireEvent.submit(screen.getByRole('button', { name: 'Deploy Artifact' }).closest('form'));
    await waitFor(() => expect(artifactAPI.deployArtifact).toHaveBeenCalled());
    expect(artifactAPI.deployArtifact.mock.calls[0][0]).toMatchObject({ artifactName: 'app', version: '1.0' });
    console.error.mockRestore();
  });
});
