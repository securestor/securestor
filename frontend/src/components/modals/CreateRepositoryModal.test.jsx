import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import '@testing-library/jest-dom';
import { MemoryRouter, Routes, Route, useLocation } from 'react-router-dom';

import { CreateRepositoryModal } from './CreateRepositoryModal';
import RepositoryAPI from '../../services/api/repositoryAPI';
import { api } from '../../services/api';

vi.mock('../../hooks/useTranslation', () => ({
  useTranslation: () => ({ t: (key) => key }),
}));
vi.mock('../../context/ToastContext', () => ({
  useToast: () => ({ showError: vi.fn() }),
}));
vi.mock('../../services/api/repositoryAPI', () => ({ __esModule: true, default: { createRepository: vi.fn() } }));
vi.mock('../../services/api', () => ({ api: { get: vi.fn() } }));

let location;
const LocationProbe = () => {
  location = useLocation();
  return null;
};

const renderWizard = (props = {}) => render(
  <MemoryRouter initialEntries={['/repositories']}>
    <Routes>
      <Route path="*" element={<><CreateRepositoryModal isOpen onClose={vi.fn()} {...props} /><LocationProbe /></>} />
    </Routes>
  </MemoryRouter>
);

beforeEach(() => {
  vi.clearAllMocks();
  api.get.mockResolvedValue({
    types: [
      { value: 'docker', label: 'Docker', description: 'Container images', category: 'containers' },
      { value: 'firmware', label: 'Firmware', description: 'Device firmware images', category: 'embedded' },
    ],
  });
  RepositoryAPI.createRepository.mockResolvedValue({ repository: { id: 'r1', name: 'docker-prod' } });
});

describe('CreateRepositoryModal', () => {
  it('offers only the formats the server supports', async () => {
    renderWizard();
    expect(await screen.findByRole('radio', { name: /Firmware/ })).toBeInTheDocument();
    expect(api.get).toHaveBeenCalledWith('/repository-types');
    // The built-in list has Cargo, this server does not: it goes when the server has answered
    await waitFor(() => expect(screen.queryByRole('radio', { name: /Cargo/ })).not.toBeInTheDocument());
    expect(screen.getByRole('radio', { name: /Firmware/ })).toBeInTheDocument();
  });

  it('walks format → name and storage → review, then opens the repository on Set me up', async () => {
    const onSubmit = vi.fn();
    renderWizard({ onSubmit });

    userEvent.click(screen.getByText('create.wizard.next'));
    expect(screen.getByRole('alert')).toHaveTextContent('validation.formatRequired');

    userEvent.click(await screen.findByRole('radio', { name: /Docker/ }));
    userEvent.click(screen.getByText('create.wizard.next'));

    userEvent.click(screen.getByText('create.wizard.next'));
    expect(screen.getByRole('alert')).toHaveTextContent('validation.repositoryNameRequired');

    userEvent.type(screen.getByLabelText('create.nameLabel'), 'Docker-Prod');
    expect(screen.getByLabelText('create.nameLabel')).toHaveValue('docker-prod');
    userEvent.click(screen.getByText('create.wizard.next'));

    expect(screen.getByText('create.wizard.securityScan')).toBeInTheDocument();
    userEvent.click(screen.getByLabelText(/create.neverCopyLabel/));
    userEvent.click(screen.getByText('create.createButton'));

    await waitFor(() => expect(location.pathname).toBe('/repositories/docker-prod'));
    expect(location.search).toBe('?view=setup');
    expect(RepositoryAPI.createRepository).toHaveBeenCalledWith(expect.objectContaining({
      type: 'docker', name: 'docker-prod', repositoryType: 'local', neverCopy: true,
    }));
    expect(onSubmit).toHaveBeenCalledWith({ repository: { id: 'r1', name: 'docker-prod' } });
  });

  it('does not offer remote proxying for formats the proxy cannot serve', async () => {
    renderWizard();
    userEvent.click(await screen.findByRole('radio', { name: /Firmware/ }));
    userEvent.click(screen.getByText('create.wizard.next'));
    expect(screen.getByText('types.local')).toBeInTheDocument();
    expect(screen.queryByText('types.cloud')).not.toBeInTheDocument();
    expect(screen.queryByText('types.remote')).not.toBeInTheDocument();
  });

  it('fills in the public registry for a remote repository', async () => {
    renderWizard();
    userEvent.click(await screen.findByRole('radio', { name: /Docker/ }));
    userEvent.click(screen.getByText('create.wizard.next'));
    userEvent.type(screen.getByLabelText('create.nameLabel'), 'hub');
    userEvent.click(screen.getByText('types.remote'));

    const url = screen.getByLabelText('create.remoteUrlLabel');
    expect(url).toHaveValue('https://registry-1.docker.io');
    expect(screen.queryByLabelText('create.passwordLabel')).not.toBeInTheDocument();

    userEvent.clear(url);
    userEvent.type(url, 'https://ghcr.io');
    userEvent.click(screen.getByText('create.wizard.next'));
    expect(screen.getByRole('alert')).toHaveTextContent('validation.remoteUrlUnsupported');
  });

  it('does not offer cloud storage, which the server cannot create', async () => {
    renderWizard();
    userEvent.click(await screen.findByRole('radio', { name: /Docker/ }));
    userEvent.click(screen.getByText('create.wizard.next'));
    expect(screen.getByText('types.remote')).toBeInTheDocument();
    expect(screen.queryByText('types.cloud')).not.toBeInTheDocument();
  });

  it('falls back to the built-in formats if the server list fails', async () => {
    api.get.mockRejectedValue(new Error('offline'));
    renderWizard();
    expect(await screen.findByRole('radio', { name: /PyPI/ })).toBeInTheDocument();
  });

  it('asks for the storage zone when there is a choice', async () => {
    const types = { types: [{ value: 'docker', label: 'Docker', description: '', category: 'containers' }] };
    const zones = [{ id: 'd', name: 'Main', allowed: true, default: true }, { id: 'v', name: 'Vault', allowed: true, confined: true }, { id: 'x', name: 'Other', allowed: false }];
    api.get.mockImplementation(async (path) => (path === '/storage/zones' ? { zones } : types));
    renderWizard();
    userEvent.click(await screen.findByRole('radio', { name: /Docker/ }));
    userEvent.click(screen.getByText('create.wizard.next'));
    userEvent.type(screen.getByLabelText('create.nameLabel'), 'plans');
    expect(screen.getByRole('radio', { name: /Main/ })).toBeChecked();
    expect(screen.queryByRole('radio', { name: /Other/ })).not.toBeInTheDocument();
    userEvent.click(screen.getByRole('radio', { name: /Vault/ }));
    userEvent.click(screen.getByText('create.wizard.next'));
    expect(screen.getByText('Vault')).toBeInTheDocument();
    expect(screen.queryByLabelText(/create.neverCopyLabel/)).not.toBeInTheDocument();
    userEvent.click(screen.getByText('create.createButton'));
    await waitFor(() => expect(RepositoryAPI.createRepository).toHaveBeenCalledWith(expect.objectContaining({ zoneId: 'v' })));
  });
});
