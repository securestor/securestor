import React from 'react';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import '@testing-library/jest-dom';

import ArtifactSigningManagement from './ArtifactSigningManagement';
import ArtifactSignaturePanel, { showSignatureBadge } from '../../features/artifacts/components/ArtifactSignaturePanel';
import * as signing from '../../services/api/signingAPI';

const mockNavigate = jest.fn();
jest.mock('react-router-dom', () => ({ useNavigate: () => mockNavigate }));
const mockOpenArtifact = jest.fn();
jest.mock('../../context/DashboardContext', () => ({ useDashboard: () => ({ openArtifact: mockOpenArtifact }) }));
const mockShowSuccess = jest.fn();
jest.mock('../../context/ToastContext', () => ({ useToast: () => ({ showSuccess: mockShowSuccess, showError: jest.fn() }) }));
jest.mock('../../hooks/useTranslation', () => ({
  useTranslation: () => ({ t: (key, opts) => (opts && opts.message !== undefined ? `${key}|${opts.message}` : key) }),
}));
jest.mock('../../services/api/signingAPI', () => {
  const actual = jest.requireActual('../../services/api/signingAPI');
  return { ...actual, getSigningOverview: jest.fn(), attachSignature: jest.fn(), verifyArtifactSignature: jest.fn() };
});

const overview = {
  verifier_available: true,
  attention_limit: 50,
  totals: { artifacts: 5, verified: 2, pending: 1, invalid: 1, errors: 0, unsigned: 1 },
  repositories: [
    { repository_id: 'r1', name: 'firmware', type: 'firmware', require_signature: true, trust_configured: false, artifacts: 5, verified: 2, pending: 1, invalid: 1, errors: 0, unsigned: 1 },
  ],
  attention: [
    { artifact_id: 'a1', name: 'fw', version: '1.1', repository_id: 'r1', repository_name: 'firmware', status: 'invalid', error: 'signature mismatch', required: true, uploaded_at: '2026-06-01T10:00:00Z' },
    { artifact_id: 'a2', name: 'fw', version: '1.2', repository_id: 'r1', repository_name: 'firmware', status: 'unsigned', required: true, uploaded_at: '2026-06-01T11:00:00Z' },
  ],
};

beforeEach(() => jest.clearAllMocks());

test('the signing page shows totals, what needs attention, and links instead of asking for IDs', async () => {
  signing.getSigningOverview.mockResolvedValue(overview);
  render(<ArtifactSigningManagement />);
  const attention = await screen.findByRole('region', { name: 'Needs attention' });
  expect(within(attention).getByText('signature mismatch')).toBeInTheDocument();
  expect(within(attention).getByText(/requires a signature; downloads are refused/)).toBeInTheDocument();
  expect(screen.queryByPlaceholderText(/0000/)).not.toBeInTheDocument();

  userEvent.click(within(attention).getByRole('button', { name: 'fw 1.1' }));
  expect(mockOpenArtifact).toHaveBeenCalledWith('a1', 'firmware', 'signature');

  const repos = screen.getByRole('region', { name: 'Repositories' });
  expect(within(repos).getByText('Required')).toBeInTheDocument();
  expect(within(repos).getByText('Not set')).toBeInTheDocument();
  userEvent.click(within(repos).getByRole('button', { name: 'Trust policy' }));
  expect(mockNavigate).toHaveBeenCalledWith('/repositories/firmware?view=trust');
});

test('the signing page reports a load failure and a missing verifier', async () => {
  signing.getSigningOverview.mockRejectedValueOnce(new Error('down'));
  render(<ArtifactSigningManagement />);
  expect(await screen.findByRole('alert')).toHaveTextContent('could not be loaded');
  signing.getSigningOverview.mockResolvedValueOnce({ ...overview, verifier_available: false });
  userEvent.click(screen.getByRole('button', { name: 'Retry' }));
  expect(await screen.findByText(/cosign is not available on the server/)).toBeInTheDocument();
});

const state = {
  signs_blob: true, require_signature: true, trust_configured: true, verifier_available: true,
  has_signature: true, signature_kind: 'signature', status: 'invalid', method: 'cosign-key',
  verified_at: '2026-06-01T10:00:00Z', error: 'signature mismatch',
};
const artifact = { id: 'a1', name: 'fw.bin', version: '1.1' };

const file = (name, content) => new File([content], name, { type: 'text/plain' });

test('showSignatureBadge', () => {
  expect(showSignatureBadge(null)).toBe(false);
  expect(showSignatureBadge({ signs_blob: false, require_signature: true, status: 'unsigned' })).toBe(false);
  expect(showSignatureBadge({ signs_blob: true, require_signature: false, status: 'unsigned' })).toBe(false);
  expect(showSignatureBadge({ signs_blob: true, require_signature: true, status: 'unsigned' })).toBe(true);
  expect(showSignatureBadge({ signs_blob: true, require_signature: false, status: 'verified' })).toBe(true);
});

test('the artifact panel attaches a bundle and starts verification', async () => {
  signing.attachSignature.mockResolvedValue({});
  signing.verifyArtifactSignature.mockResolvedValue({ scan_id: 's1' });
  const onChanged = jest.fn();
  render(<ArtifactSignaturePanel artifact={artifact} repositoryName="firmware" state={state} onChanged={onChanged} />);
  expect(screen.getByText('signature mismatch')).toBeInTheDocument();
  expect(screen.getByText('versionPage.signature.required')).toBeInTheDocument();

  userEvent.upload(screen.getByLabelText('versionPage.signature.bundle'), file('fw.bundle', '{"mediaType":"x"}'));
  userEvent.click(screen.getByRole('button', { name: 'versionPage.signature.attach' }));
  await waitFor(() => expect(signing.verifyArtifactSignature).toHaveBeenCalledWith('a1'));
  expect(signing.attachSignature).toHaveBeenCalledWith('a1', { bundle: { mediaType: 'x' } });
  expect(mockShowSuccess).toHaveBeenCalledWith('versionPage.signature.attached');
  expect(onChanged).toHaveBeenCalled();
});

test('the artifact panel explains bad input and a forbidden role', async () => {
  render(<ArtifactSignaturePanel artifact={artifact} repositoryName="firmware" state={state} onChanged={jest.fn()} />);
  userEvent.click(screen.getByRole('button', { name: 'versionPage.signature.attach' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('versionPage.signature.errors.nothingChosen');

  userEvent.upload(screen.getByLabelText('versionPage.signature.bundle'), file('fw.bundle', 'not json'));
  userEvent.click(screen.getByRole('button', { name: 'versionPage.signature.attach' }));
  await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('versionPage.signature.errors.bundleNotJson'));
  expect(signing.attachSignature).not.toHaveBeenCalled();

  const forbidden = Object.assign(new Error('Forbidden'), { status: 403 });
  signing.verifyArtifactSignature.mockRejectedValueOnce(forbidden);
  userEvent.click(screen.getByRole('button', { name: 'versionPage.signature.reverify' }));
  await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('versionPage.signature.errors.forbidden'));
});

test('container images point to registry signing', () => {
  render(<ArtifactSignaturePanel artifact={artifact} state={{ ...state, signs_blob: false }} onChanged={jest.fn()} />);
  expect(screen.getByText('versionPage.signature.registry')).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'versionPage.signature.attach' })).not.toBeInTheDocument();
});

test('readSignatureFiles', async () => {
  await expect(signing.readSignatureFiles({ signatureFile: file('s.sig', ' c2ln\n'), certificateFile: file('c.pem', 'PEM') }))
    .resolves.toEqual({ signature: 'c2ln', certificate: 'PEM' });
  await expect(signing.readSignatureFiles({ certificateFile: file('c.pem', 'PEM') })).rejects.toThrow('certificateNeedsSignature');
  await expect(signing.readSignatureFiles({ bundleFile: file('b', '{}'), signatureFile: file('s', 'x') })).rejects.toThrow('bundleOrSignature');
});
