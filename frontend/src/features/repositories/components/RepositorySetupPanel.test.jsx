import React from 'react';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import '@testing-library/jest-dom';

import RepositorySetupPanel from './RepositorySetupPanel';

const mockSetActiveTab = jest.fn();
const mockShowSuccess = jest.fn();

jest.mock('../../../hooks/useTranslation', () => ({
  useTranslation: () => ({ t: (key) => key }),
}));
jest.mock('../../../context/ToastContext', () => ({
  useToast: () => ({ showSuccess: mockShowSuccess, showError: jest.fn() }),
}));
jest.mock('../../../context/DashboardContext/useDashboard', () => ({
  useDashboard: () => ({ setActiveTab: mockSetActiveTab }),
}));
jest.mock('../../../constants/apiConfig', () => ({
  getAPIBaseURL: () => 'https://registry.example.com',
}));

beforeEach(() => {
  jest.clearAllMocks();
  Object.assign(navigator, { clipboard: { writeText: jest.fn().mockResolvedValue() } });
});

describe('RepositorySetupPanel', () => {
  it('shows numbered, copyable commands for a Docker repository', async () => {
    render(<RepositorySetupPanel repository={{ id: 'r1', name: 'containers', type: 'docker' }} onUpload={jest.fn()} />);

    expect(screen.getByText('setup.steps.login')).toBeInTheDocument();
    expect(screen.getByText(/docker push registry.example.com\/containers\/my-app:1.0.0/)).toBeInTheDocument();

    userEvent.click(screen.getAllByText('setup.copy')[0]);
    expect(navigator.clipboard.writeText).toHaveBeenCalledWith("docker login registry.example.com -u ci -p '<API_KEY>'");
  });

  it('links to API keys and to the browser upload', () => {
    const onUpload = jest.fn();
    render(<RepositorySetupPanel repository={{ id: 'r1', name: 'fw', type: 'firmware' }} onUpload={onUpload} />);

    userEvent.click(screen.getByText('setup.createKey'));
    expect(mockSetActiveTab).toHaveBeenCalledWith('api-keys');
    userEvent.click(screen.getByText('setup.uploadInBrowser'));
    expect(onUpload).toHaveBeenCalled();
    expect(screen.getByText('setup.restIntro')).toBeInTheDocument();
  });

  it('gives pull commands for a remote repository and no upload', () => {
    render(<RepositorySetupPanel repository={{ id: 'r2', name: 'npmjs', type: 'npm', remote_url: 'https://registry.npmjs.org' }} onUpload={jest.fn()} />);
    expect(screen.getByText('setup.proxyTitle')).toBeInTheDocument();
    expect(screen.getByText('setup.proxyIntro')).toBeInTheDocument();
    expect(screen.getByText('setup.steps.install')).toBeInTheDocument();
    expect(screen.queryByText('setup.steps.publish')).not.toBeInTheDocument();
    expect(screen.queryByText('setup.uploadInBrowser')).not.toBeInTheDocument();
  });

  it('says plainly when a remote format cannot be pulled through', () => {
    render(<RepositorySetupPanel repository={{ id: 'r3', name: 'charts', type: 'helm', remote_url: 'https://charts.example.com' }} />);
    expect(screen.getByText('setup.proxyUnsupportedTitle')).toBeInTheDocument();
    expect(screen.queryByRole('list')).not.toBeInTheDocument();
  });

  it('explains that a cloud repository has no client commands', () => {
    render(<RepositorySetupPanel repository={{ id: 'r4', name: 'bucket', type: 'npm', cloud_provider: 's3' }} />);
    expect(screen.getByText('setup.remoteTitle')).toBeInTheDocument();
  });
});
