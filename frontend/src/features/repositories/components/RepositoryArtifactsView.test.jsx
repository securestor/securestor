import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import '@testing-library/jest-dom';
import { MemoryRouter } from 'react-router-dom';

import { RepositoryArtifactsView } from './RepositoryArtifactsView';
import repositoryArtifactsAPI from '../../../services/api/repositoryArtifactsAPI';
import { confirmAction } from '../../../components/common/ConfirmDialog/confirmAction';

vi.mock('../../../components/common/ConfirmDialog/confirmAction', () => ({ confirmAction: vi.fn(async () => true) }));

const mock = vi.hoisted(() => ({
  toast: { showSuccess: vi.fn(), showError: vi.fn(), showInfo: vi.fn(), showDeleted: vi.fn() },
  can: vi.fn(() => true),
  t: (key, options) => (options ? `${key} ${Object.values(options).join(' ')}` : key),
}));
vi.mock('../../../hooks/useTranslation', () => ({ useTranslation: () => ({ t: mock.t }) }));
vi.mock('../../../context/ToastContext', () => ({ useToast: () => mock.toast }));
vi.mock('../../../hooks/useCurrentUser', () => ({ useCurrentUser: () => ({ can: mock.can }) }));
vi.mock('../../../hooks/useRealtime', () => ({ useArtifactUpdates: () => ({}), useScanUpdates: () => ({}) }));
vi.mock('../../../context/DashboardContext/useDashboard', () => ({ useDashboard: () => ({ openArtifact: vi.fn() }) }));
vi.mock('../../../components/modals/DeployArtifactModal', () => ({ DeployArtifactModal: () => null }));
vi.mock('../../../services/api/repositoryArtifactsAPI', () => ({
  default: { getRepositoryArtifacts: vi.fn(), deleteArtifact: vi.fn() },
  downloadErrorMessage: vi.fn(),
}));

const nightly = { id: 'a1', name: 'nightly', version: '1.2.5', type: 'generic', size_formatted: '2 MB' };
const DELETE = 'artifactsView.deleteLabel nightly 1.2.5';
const show = async (artifacts = [nightly], pagination = {}) => {
  repositoryArtifactsAPI.getRepositoryArtifacts.mockResolvedValue({ artifacts, stats: {}, pagination });
  render(<MemoryRouter><RepositoryArtifactsView repository={{ id: 'r1', name: 'harmony', type: 'generic' }} onBack={vi.fn()} /></MemoryRouter>);
  await screen.findByText(artifacts[0].name);
};

beforeEach(() => {
  vi.clearAllMocks();
  mock.can.mockReturnValue(true);
  repositoryArtifactsAPI.deleteArtifact.mockResolvedValue({});
  confirmAction.mockResolvedValue(true);
});

test('deletes a version after asking, and loads the list again', async () => {
  await show();
  repositoryArtifactsAPI.getRepositoryArtifacts.mockResolvedValue({ artifacts: [], stats: {}, pagination: {} });
  userEvent.click(screen.getByRole('button', { name: DELETE }));
  expect(confirmAction).toHaveBeenCalledWith(expect.objectContaining({ title: 'artifactsView.deleteConfirm nightly 1.2.5' }));
  await waitFor(() => expect(repositoryArtifactsAPI.deleteArtifact).toHaveBeenCalledWith('a1'));
  await waitFor(() => expect(screen.queryByText('nightly')).not.toBeInTheDocument());
  expect(mock.toast.showDeleted).toHaveBeenCalledWith(expect.stringContaining('artifactsView.messages.deleteSuccess'));
});

test('deletes nothing when the question is answered with no', async () => {
  confirmAction.mockResolvedValue(false);
  await show();
  userEvent.click(screen.getByRole('button', { name: DELETE }));
  expect(repositoryArtifactsAPI.deleteArtifact).not.toHaveBeenCalled();
});

test('says why the server refused, and keeps the version', async () => {
  repositoryArtifactsAPI.deleteArtifact.mockRejectedValue(new Error('Artifact is under an active legal hold'));
  await show();
  userEvent.click(screen.getByRole('button', { name: DELETE }));
  await waitFor(() => expect(mock.toast.showError).toHaveBeenCalledWith('artifactsView.messages.deleteFailed: Artifact is under an active legal hold'));
  expect(screen.getByText('nightly')).toBeInTheDocument();
});

test('offers no delete to a role that only reads', async () => {
  mock.can.mockReturnValue(false);
  await show();
  expect(screen.queryByRole('button', { name: DELETE })).not.toBeInTheDocument();
});

test('marks an AI model in a Docker repository', async () => {
  await show([{ ...nightly, type: 'docker', metadata: { oci_model: 'ollama' } }, { ...nightly, id: 'a2', name: 'web', type: 'docker', metadata: {} }]);
  expect(screen.getAllByText('artifactsView.aiModel')).toHaveLength(1);
});

test('the details panel deletes too', async () => {
  await show();
  userEvent.click(screen.getByText('nightly'));
  userEvent.click(await screen.findByText('artifactsView.delete'));
  await waitFor(() => expect(repositoryArtifactsAPI.deleteArtifact).toHaveBeenCalledWith('a1'));
});

test('warns that a digest can be part of a tagged image', async () => {
  const version = `sha256:${'a'.repeat(64)}`;
  await show([{ ...nightly, version }]);
  userEvent.click(screen.getByRole('button', { name: `artifactsView.deleteLabel nightly ${version}` }));
  expect(confirmAction).toHaveBeenCalledWith(expect.objectContaining({ title: `artifactsView.deletePartConfirm nightly ${version}` }));
});

// answers holds the requests, to be answered in any order.
const pendingAnswers = () => {
  const answers = [];
  repositoryArtifactsAPI.getRepositoryArtifacts.mockImplementation(() => new Promise((resolve) => { answers.push(resolve); }));
  return answers;
};
const page = (...names) => ({ artifacts: names.map((name) => ({ ...nightly, id: name, name })), stats: {}, pagination: {} });

test('keeps the list while it is loaded again', async () => {
  await show();
  const answers = pendingAnswers();
  userEvent.type(screen.getByPlaceholderText('Search artifacts...'), 'w');
  await waitFor(() => expect(answers).toHaveLength(1));
  expect(screen.getByText('nightly')).toBeInTheDocument();
  expect(screen.queryByText('artifactsView.loading')).not.toBeInTheDocument();
  answers[0](page('weekly'));
  expect(await screen.findByText('weekly')).toBeInTheDocument();
  expect(screen.queryByText('nightly')).not.toBeInTheDocument();
});

test('ignores the answer to an earlier search that arrives last', async () => {
  await show();
  const answers = pendingAnswers();
  userEvent.type(screen.getByPlaceholderText('Search artifacts...'), 'we');
  await waitFor(() => expect(answers).toHaveLength(2));
  answers[1](page('latest-answer'));
  await screen.findByText('latest-answer');
  answers[0](page('earlier-answer'));
  await new Promise((resolve) => { setTimeout(resolve, 20); });
  expect(screen.getByText('latest-answer')).toBeInTheDocument();
  expect(screen.queryByText('earlier-answer')).not.toBeInTheDocument();
});
