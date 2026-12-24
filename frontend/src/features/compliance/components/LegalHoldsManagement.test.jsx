import React from 'react';
import { render, screen, waitFor, within } from '@testing-library/react';
import '@testing-library/jest-dom';
import userEvent from '@testing-library/user-event';
import LegalHoldsManagement, { holdState, reviewDateValue, reviewDay, reviewOverdue, scopeSummary } from './LegalHoldsManagement';
import complianceAPI from '../../../services/api/complianceAPI';
import repositoryAPI from '../../../services/api/repositoryAPI';

const ME = { id: 'u-me', username: 'me' };
const OTHER = { id: 'u-other', name: 'dana' };

jest.mock('../../../context/AuthContext', () => ({ useAuth: () => ({ user: { id: 'u-me', username: 'me' } }) }));
const mockShowSuccess = jest.fn();
const mockShowError = jest.fn();
jest.mock('../../../context/ToastContext', () => ({ useToast: () => ({ showSuccess: mockShowSuccess, showError: mockShowError }) }));
jest.mock('../../../services/api/complianceAPI', () => ({
  __esModule: true,
  default: {
    getLegalHolds: jest.fn(),
    getLegalHold: jest.fn(),
    createLegalHold: jest.fn(),
    updateLegalHold: jest.fn(),
    requestLegalHoldRelease: jest.fn(),
    confirmLegalHoldRelease: jest.fn(),
    cancelLegalHoldRelease: jest.fn(),
  },
}));
jest.mock('../../../services/api/repositoryAPI', () => ({ __esModule: true, default: { listRepositories: jest.fn() } }));
jest.mock('../../../services/api/artifactAPI', () => ({ __esModule: true, default: { listArtifacts: jest.fn() } }));

const hold = (over = {}) => ({
  hold_id: 'h1', case_number: 'CV-1', case_name: 'Acme v. Us', reason: 'Litigation', scope_type: 'repository',
  repository_name: 'containers', artifact_count: 4, status: 'active', created_at: '2026-12-01T10:00:00Z',
  start_date: '2026-12-01T10:00:00Z', created_by: { id: 'u-me', name: 'me' }, artifacts: [], audit: [
    { action: 'created', actor: 'me', at: '2026-12-01T10:00:00Z' },
  ],
  ...over,
});

beforeEach(() => {
  jest.clearAllMocks();
  repositoryAPI.listRepositories.mockResolvedValue({ repositories: [{ id: 'r1', name: 'containers' }] });
});

test('helpers describe a hold', () => {
  expect(holdState(hold())).toBe('active');
  expect(holdState(hold({ release_request: { by: OTHER } }))).toBe('releasing');
  expect(scopeSummary(hold())).toBe('Repository containers');
  expect(scopeSummary(hold({ scope_type: 'artifact', artifact_ids: ['a', 'b'] }))).toBe('2 artifacts');
  expect(scopeSummary(hold({ scope_type: 'tenant' }))).toBe('Whole organization');
  expect(reviewOverdue(hold({ review_date: '2000-01-01T00:00:00Z' }))).toBe(true);
  expect(reviewOverdue(hold({ review_date: '2000-01-01T00:00:00Z', status: 'released' }))).toBe(false);
});

test('a review date is the same day in every time zone', () => {
  expect(reviewDateValue('2027-02-10')).toBe('2027-02-10T00:00:00Z');
  expect(reviewDay('2027-02-10T00:00:00Z')).toBe('2027-02-10');
  expect(reviewDay('')).toBe('');
  // Saved before as local midnight: still that day where it was picked
  expect(reviewDay(new Date(2027, 1, 10).toISOString())).toBe('2027-02-10');
});

test('lists holds in force and explains a refused list', async () => {
  complianceAPI.getLegalHolds.mockResolvedValueOnce({ legal_holds: [hold()] });
  render(<LegalHoldsManagement />);
  const table = await screen.findByRole('table', { name: 'Legal holds' });
  expect(within(table).getByText('CV-1')).toBeInTheDocument();
  expect(within(table).getByText('In force')).toBeInTheDocument();
  expect(complianceAPI.getLegalHolds).toHaveBeenCalledWith({ status: 'active' });

  const denied = Object.assign(new Error('forbidden'), { status: 403 });
  complianceAPI.getLegalHolds.mockRejectedValueOnce(denied);
  await userEvent.click(screen.getByRole('tab', { name: 'All' }));
  expect(await screen.findByRole('alert')).toHaveTextContent(/only auditors/i);
});

test('places a repository hold and says what is still needed', async () => {
  complianceAPI.getLegalHolds.mockResolvedValue({ legal_holds: [] });
  complianceAPI.createLegalHold.mockResolvedValue({ legal_hold: hold() });
  complianceAPI.getLegalHold.mockResolvedValue({ legal_hold: hold() });
  render(<LegalHoldsManagement />);
  await userEvent.click(await screen.findByRole('button', { name: /place a hold/i }));
  const dialog = await screen.findByRole('dialog', { name: 'Place a legal hold' });
  const submit = within(dialog).getByRole('button', { name: /place hold/i });
  expect(submit).toBeDisabled();
  expect(within(dialog).getByText(/still needed: a case number/i)).toBeInTheDocument();

  await userEvent.type(within(dialog).getByLabelText('Case number'), 'CV-1');
  await userEvent.type(within(dialog).getByLabelText('Case name'), 'Acme v. Us');
  await userEvent.type(within(dialog).getByLabelText(/what must be preserved/i), 'Litigation');
  await userEvent.selectOptions(await within(dialog).findByLabelText('Repository'), 'r1');
  expect(submit).toBeEnabled();
  await userEvent.click(submit);

  await waitFor(() => expect(complianceAPI.createLegalHold).toHaveBeenCalledWith({
    case_number: 'CV-1', case_name: 'Acme v. Us', legal_authority: '', reason: 'Litigation',
    scope_type: 'repository', repository_id: 'r1',
  }));
  expect(mockShowSuccess).toHaveBeenCalledWith('Legal hold CV-1 is in force');
  expect(await screen.findByRole('dialog', { name: 'CV-1' })).toBeInTheDocument();
});

test('the person who asked for a release cannot confirm it', async () => {
  const mine = hold({ release_request: { by: { id: ME.id, name: 'me' }, at: '2026-12-02T10:00:00Z', reason: 'Settled' } });
  complianceAPI.getLegalHolds.mockResolvedValue({ legal_holds: [mine] });
  complianceAPI.getLegalHold.mockResolvedValue({ legal_hold: mine });
  render(<LegalHoldsManagement />);
  await userEvent.click(await screen.findByRole('button', { name: 'CV-1' }));
  const section = await screen.findByRole('region', { name: 'Release request' });
  expect(within(section).getByText(/cannot confirm your own request/i)).toBeInTheDocument();
  expect(within(section).queryByRole('button', { name: /confirm release/i })).not.toBeInTheDocument();
  expect(screen.queryByRole('status')).not.toBeInTheDocument();
});

test('a second person confirms a release', async () => {
  const theirs = hold({ release_request: { by: OTHER, at: '2026-12-02T10:00:00Z', reason: 'Settled' } });
  const released = hold({ status: 'released', release: { by: { id: ME.id, name: 'me' }, at: '2026-12-03T10:00:00Z', reason: 'Settled' } });
  complianceAPI.getLegalHolds.mockResolvedValue({ legal_holds: [theirs] });
  complianceAPI.getLegalHold.mockResolvedValue({ legal_hold: theirs });
  complianceAPI.confirmLegalHoldRelease.mockResolvedValue({ legal_hold: released });
  render(<LegalHoldsManagement />);
  expect(await screen.findByRole('status')).toHaveTextContent(/waiting for a second person/i);
  await userEvent.click(within(screen.getByRole('status')).getByRole('button', { name: 'Review' }));
  const section = await screen.findByRole('region', { name: 'Release request' });
  expect(within(section).getByText('dana')).toBeInTheDocument();
  await userEvent.click(within(section).getByRole('button', { name: /confirm release/i }));
  await waitFor(() => expect(complianceAPI.confirmLegalHoldRelease).toHaveBeenCalledWith('h1'));
  expect(mockShowSuccess).toHaveBeenCalledWith('Legal hold CV-1 released');
});

test('asking to release needs a reason', async () => {
  complianceAPI.getLegalHolds.mockResolvedValue({ legal_holds: [hold()] });
  complianceAPI.getLegalHold.mockResolvedValue({ legal_hold: hold() });
  complianceAPI.requestLegalHoldRelease.mockResolvedValue({ legal_hold: hold({ release_request: { by: { id: ME.id, name: 'me' }, at: '2026-12-02T10:00:00Z', reason: 'Settled' } }) });
  render(<LegalHoldsManagement />);
  await userEvent.click(await screen.findByRole('button', { name: 'CV-1' }));
  await userEvent.click(await screen.findByRole('button', { name: /ask to release/i }));
  const section = screen.getByRole('region', { name: 'Ask to release' });
  const ask = within(section).getByRole('button', { name: /ask to release/i });
  expect(ask).toBeDisabled();
  await userEvent.type(within(section).getByLabelText(/why can the content be released/i), 'Settled');
  await userEvent.click(ask);
  await waitFor(() => expect(complianceAPI.requestLegalHoldRelease).toHaveBeenCalledWith('h1', 'Settled'));
  expect(await screen.findByText(/cannot confirm your own request/i)).toBeInTheDocument();
});
