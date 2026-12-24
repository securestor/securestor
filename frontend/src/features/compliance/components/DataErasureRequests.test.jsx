import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import userEvent from '@testing-library/user-event';
import DataErasureRequests, { deadline, scopeOf, subjectOf } from './DataErasureRequests';
import complianceAPI from '../../../services/api/complianceAPI';
import repositoryAPI from '../../../services/api/repositoryAPI';

jest.mock('../../../context/AuthContext', () => ({ useAuth: () => ({ user: { id: 'u-me', username: 'me' } }) }));
const mockShowSuccess = jest.fn();
const mockShowError = jest.fn();
jest.mock('../../../context/ToastContext', () => ({ useToast: () => ({ showSuccess: mockShowSuccess, showError: mockShowError }) }));
jest.mock('../../../services/api/complianceAPI', () => ({
  __esModule: true,
  default: {
    getErasureRequests: jest.fn(),
    getErasureRequest: jest.fn(),
    createErasureRequest: jest.fn(),
    approveErasureRequest: jest.fn(),
    rejectErasureRequest: jest.fn(),
    cancelErasureRequest: jest.fn(),
    executeErasureRequest: jest.fn(),
    extendErasureDeadline: jest.fn(),
    downloadErasureCertificate: jest.fn(),
    searchUsers: jest.fn(),
  },
}));
jest.mock('../../../services/api/repositoryAPI', () => ({ __esModule: true, default: { listRepositories: jest.fn() } }));
jest.mock('../../../services/api/artifactAPI', () => ({ __esModule: true, default: { listArtifacts: jest.fn() } }));

const DAY = 86400000;
const request = (over = {}) => ({
  request_id: 'e1', request_type: 'gdpr_right_to_erasure', data_subject_email: 'sam@example.test', scope_type: 'user',
  user_name: 'sam', status: 'requires_approval', priority: 'normal', reason: 'Asked to be forgotten', request_source: 'admin',
  created_at: '2026-12-01T10:00:00Z', due_at: new Date(Date.now() + 20 * DAY).toISOString(),
  created_by: { id: 'u-other', name: 'dana' }, artifacts_deleted: 0, data_size_deleted: 0, content_purge_failures: 0,
  audit: [{ action: 'request_created', actor: 'dana', at: '2026-12-01T10:00:00Z' }],
  ...over,
});

beforeEach(() => {
  jest.clearAllMocks();
  repositoryAPI.listRepositories.mockResolvedValue({ repositories: [] });
});

test('helpers describe a request', () => {
  const now = Date.parse('2026-12-10T00:00:00Z');
  expect(deadline(request({ due_at: '2026-12-08T00:00:00Z' }), now)).toEqual(expect.objectContaining({ text: '2 days overdue', overdue: true }));
  expect(deadline(request({ due_at: '2026-12-13T00:00:00Z' }), now).text).toBe('Due in 3 days');
  expect(deadline(request({ status: 'completed' }), now)).toBeNull();
  expect(subjectOf(request())).toBe('sam@example.test');
  expect(subjectOf(request({ data_subject_email: '', user_name: '' }))).toBe('Subject details erased');
  expect(scopeOf(request({ include_uploads: true }))).toBe('Account sam and their uploads');
  expect(scopeOf(request({ scope_type: 'artifact', artifact_ids: ['a'] }))).toBe('1 artifact');
});

test('someone else\'s request can be approved, with an optional schedule', async () => {
  complianceAPI.getErasureRequests.mockResolvedValue({ requests: [request()], total: 1 });
  complianceAPI.getErasureRequest.mockResolvedValue({ request: request() });
  complianceAPI.approveErasureRequest.mockResolvedValue({ request: request({ status: 'approved' }) });
  render(<DataErasureRequests />);
  expect(await screen.findByText('1 request is waiting for your approval.')).toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: 'sam@example.test' }));
  await screen.findByText('Request recorded');
  await userEvent.click(screen.getByRole('button', { name: 'Approve' }));
  await userEvent.type(screen.getByRole('textbox', { name: 'Comment' }), 'Verified identity');
  await userEvent.click(screen.getByRole('button', { name: 'Approve' }));
  await waitFor(() => expect(complianceAPI.approveErasureRequest).toHaveBeenCalledWith('e1', { comments: 'Verified identity', scheduledFor: undefined }));
  expect(mockShowSuccess).toHaveBeenCalledWith('Approved. It can be run now.');
});

test('the author cannot approve their own request', async () => {
  const mine = request({ created_by: { id: 'u-me', name: 'me' } });
  complianceAPI.getErasureRequests.mockResolvedValue({ requests: [mine], total: 1 });
  complianceAPI.getErasureRequest.mockResolvedValue({ request: mine });
  render(<DataErasureRequests />);
  await userEvent.click(await screen.findByRole('button', { name: 'sam@example.test' }));
  expect(await screen.findByText(/a different person must approve it/)).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Cancel request' })).toBeInTheDocument();
});

test('a reason is needed to reject', async () => {
  complianceAPI.getErasureRequests.mockResolvedValue({ requests: [request()], total: 1 });
  complianceAPI.getErasureRequest.mockResolvedValue({ request: request() });
  complianceAPI.rejectErasureRequest.mockResolvedValue({});
  render(<DataErasureRequests />);
  await userEvent.click(await screen.findByRole('button', { name: 'sam@example.test' }));
  await userEvent.click(await screen.findByRole('button', { name: 'Reject' }));
  const confirm = screen.getAllByRole('button', { name: 'Reject' }).pop();
  expect(confirm).toBeDisabled();
  await userEvent.type(screen.getByRole('textbox', { name: 'Reason' }), 'Identity not verified');
  await userEvent.click(confirm);
  await waitFor(() => expect(complianceAPI.rejectErasureRequest).toHaveBeenCalledWith('e1', 'Identity not verified'));
});

test('a completed erasure shows its record and certificate', async () => {
  const done = request({
    status: 'completed', certificate_id: 'c1', artifacts_deleted: 2, data_size_deleted: 2048, manifest_sha256: 'ab'.repeat(32),
    personal_data_erased: ['account', 'sessions'], content_purged_at: '2026-12-02T10:00:00Z', executed_at: '2026-12-02T10:00:00Z',
    data_subject_email: '', user_name: 'erased-1a2b',
  });
  complianceAPI.getErasureRequests.mockResolvedValue({ requests: [done], total: 1 });
  complianceAPI.getErasureRequest.mockResolvedValue({ request: done });
  complianceAPI.downloadErasureCertificate.mockResolvedValue();
  render(<DataErasureRequests />);
  await userEvent.click(await screen.findByRole('button', { name: 'erased-1a2b' }));
  expect(await screen.findByText(/2 artifacts erased \(2.0 KiB\)\. Personal data erased: account, sessions\./)).toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: 'Certificate' }));
  expect(complianceAPI.downloadErasureCertificate).toHaveBeenCalledWith('c1');
});

test('a request for a person sends their account', async () => {
  complianceAPI.getErasureRequests.mockResolvedValue({ requests: [], total: 0 });
  complianceAPI.searchUsers.mockResolvedValue({ users: [{ id: 'u-sam', username: 'sam', email: 'sam@example.test', display_name: 'Sam Lee' }] });
  complianceAPI.createErasureRequest.mockResolvedValue({ request: request({ request_id: 'e9' }) });
  complianceAPI.getErasureRequest.mockResolvedValue({ request: request({ request_id: 'e9' }) });
  render(<DataErasureRequests />);
  await screen.findByText('No open erasure requests.');
  await userEvent.click(screen.getByRole('button', { name: 'New request' }));
  await userEvent.type(screen.getByPlaceholderText('Search people by name or email'), 'sam');
  await userEvent.click(await screen.findByRole('button', { name: /Sam Lee/ }));
  await userEvent.type(screen.getByPlaceholderText(/withdrew consent/), 'Subject asked');
  await userEvent.click(screen.getByRole('button', { name: 'Record request' }));
  await waitFor(() => expect(complianceAPI.createErasureRequest).toHaveBeenCalledWith(expect.objectContaining({
    scope_type: 'user', user_id: 'u-sam', data_subject_name: 'Sam Lee', data_subject_email: 'sam@example.test', reason: 'Subject asked', request_source: 'admin',
  })));
});
