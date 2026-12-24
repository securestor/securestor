import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import '@testing-library/jest-dom';

import RepositoryTrustPolicyPanel from './RepositoryTrustPolicyPanel';
import { trustPolicyService, toForm, toPayload, policyProblems } from '../utils/trustPolicy';

const mockShowError = jest.fn();
const mockShowSuccess = jest.fn();

jest.mock('../../../hooks/useTranslation', () => ({
  useTranslation: () => ({ t: (key, options) => (options ? `${key} ${JSON.stringify(options)}` : key) }),
}));
jest.mock('../../../context/ToastContext', () => ({
  useToast: () => ({ showError: mockShowError, showSuccess: mockShowSuccess }),
}));
jest.mock('../utils/trustPolicy', () => {
  const actual = jest.requireActual('../utils/trustPolicy');
  return { ...actual, trustPolicyService: { get: jest.fn(), save: jest.fn(), verifier: jest.fn() } };
});

const PEM = '-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----';
const repo = { id: 'r-1', name: 'firmware', type: 'firmware' };
const stored = {
  repository_id: 'r-1', require_signature: false, require_sbom: false, ignore_tlog: false,
  enforce_anti_downgrade: true, auto_halt_failure_pct: 10, auto_halt_min_reports: 5,
};

beforeEach(() => {
  jest.clearAllMocks();
  trustPolicyService.get.mockResolvedValue(stored);
  trustPolicyService.verifier.mockResolvedValue({ supported: true, version: 'v3.1.6', post_quantum: 'ML-DSA-65', min_version: '3.0.4' });
  trustPolicyService.save.mockImplementation((_id, p) => Promise.resolve(p));
});

describe('trust policy helpers', () => {
  it('sends only the chosen provenance signer', () => {
    const form = { ...toForm({ ...stored, provenance_public_key: PEM, provenance_identity: 'x' }), provenance_mode: 'keyless',
      provenance_identity: ' id ', provenance_oidc_issuer: 'https://issuer ' };
    const p = toPayload(form);
    expect(p.provenance_public_key).toBe('');
    expect(p.provenance_identity).toBe('id');
    expect(p.provenance_oidc_issuer).toBe('https://issuer');
    expect(p).not.toHaveProperty('provenance_mode');
  });

  it('clears the post-quantum key when provenance is not checked', () => {
    const p = toPayload({ ...toForm(stored), provenance_mode: 'none', provenance_pq_public_key: 'abc' });
    expect(p.provenance_pq_public_key).toBe('');
  });

  it('mirrors the server checks', () => {
    expect(policyProblems({ ...toForm(stored), require_signature: true }).require_signature).toBe('trustPolicy.errors.signerNeeded');
    expect(policyProblems({ ...toForm(stored), provenance_mode: 'key', provenance_public_key: 'ssh-ed25519 AAA' })
      .provenance_public_key).toBe('trustPolicy.errors.pem');
    expect(policyProblems({ ...toForm(stored), certificate_identity: 'x' }).certificate_identity).toBe('trustPolicy.errors.identityPair');
    expect(policyProblems({ ...toForm(stored), auto_halt_failure_pct: '0' }).auto_halt_failure_pct).toBe('trustPolicy.errors.percent');
    expect(policyProblems(toForm(stored))).toEqual({});
  });
});

describe('RepositoryTrustPolicyPanel', () => {
  it('saves a hybrid provenance signer with a post-quantum key', async () => {
    render(<RepositoryTrustPolicyPanel repository={repo} />);
    expect(await screen.findByText(/trustPolicy.verifier.ok/)).toBeInTheDocument();

    userEvent.click(screen.getByLabelText('trustPolicy.provenance.modes.key'));
    userEvent.paste(screen.getByLabelText('trustPolicy.provenance.publicKey'), PEM);
    userEvent.paste(screen.getByLabelText('trustPolicy.provenance.pqKey'), '-----BEGIN ML-DSA-65 PUBLIC KEY-----\nAAAA\n-----END ML-DSA-65 PUBLIC KEY-----');
    userEvent.click(screen.getByRole('button', { name: 'trustPolicy.save' }));

    await waitFor(() => expect(trustPolicyService.save).toHaveBeenCalled());
    const [id, body] = trustPolicyService.save.mock.calls[0];
    expect(id).toBe('r-1');
    expect(body.provenance_public_key).toBe(PEM);
    expect(body.provenance_pq_public_key).toContain('ML-DSA-65 PUBLIC KEY');
    expect(body.enforce_anti_downgrade).toBe(true);
    expect(mockShowSuccess).toHaveBeenCalledWith('trustPolicy.saved');
  });

  it('shows field errors instead of saving an invalid policy', async () => {
    render(<RepositoryTrustPolicyPanel repository={repo} />);
    userEvent.click(await screen.findByLabelText(/trustPolicy.artifacts.requireSignature/));
    userEvent.click(screen.getByRole('button', { name: 'trustPolicy.save' }));
    expect(await screen.findByText('trustPolicy.errors.signerNeeded')).toBeInTheDocument();
    expect(trustPolicyService.save).not.toHaveBeenCalled();
    expect(mockShowError).toHaveBeenCalledWith('trustPolicy.fixErrors');
  });

  it('warns when the server cannot check signatures', async () => {
    trustPolicyService.verifier.mockResolvedValue({ supported: false, problem: 'cosign is not installed on the server', min_version: '3.0.4' });
    render(<RepositoryTrustPolicyPanel repository={repo} />);
    expect(await screen.findByRole('alert')).toHaveTextContent('cosign is not installed on the server');
  });

  it('explains when the user may not see the policy', async () => {
    trustPolicyService.get.mockRejectedValue(Object.assign(new Error('Forbidden'), { status: 403 }));
    render(<RepositoryTrustPolicyPanel repository={repo} />);
    expect(await screen.findByText('trustPolicy.forbidden')).toBeInTheDocument();
  });

  it('hides "require a signature" for container repositories', async () => {
    render(<RepositoryTrustPolicyPanel repository={{ ...repo, type: 'docker' }} />);
    expect(await screen.findByText('trustPolicy.artifacts.registrySigned')).toBeInTheDocument();
    expect(screen.queryByLabelText(/trustPolicy.artifacts.requireSignature/)).not.toBeInTheDocument();
  });
});
