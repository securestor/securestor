import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import userEvent from '@testing-library/user-event';
import DataRetentionPolicies, { describeRule, humanBytes, ruleBody, runSummary } from './DataRetentionPolicies';
import complianceAPI from '../../../services/api/complianceAPI';
import repositoryAPI from '../../../services/api/repositoryAPI';

const mockShowSuccess = jest.fn();
const mockShowError = jest.fn();
jest.mock('../../../context/ToastContext', () => ({ useToast: () => ({ showSuccess: mockShowSuccess, showError: mockShowError }) }));
jest.mock('../../../services/api/complianceAPI', () => ({
  __esModule: true,
  default: {
    getRetentionRules: jest.fn(),
    getRetentionRuns: jest.fn(),
    getRetentionRun: jest.fn(),
    createRetentionRule: jest.fn(),
    updateRetentionRule: jest.fn(),
    deleteRetentionRule: jest.fn(),
    previewRetentionRule: jest.fn(),
    runRetentionRule: jest.fn(),
  },
}));
jest.mock('../../../services/api/repositoryAPI', () => ({ __esModule: true, default: { listRepositories: jest.fn() } }));

const rule = (over = {}) => ({
  id: 'r1', name: 'Nightlies', enabled: true, mode: 'delete', max_age_days: 30, keep_latest: 5,
  repository_name: 'builds', artifact_types: [], name_pattern: '', protect_released: true, protect_promoted: true,
  max_deletions_per_run: 500, ...over,
});

beforeEach(() => {
  jest.clearAllMocks();
  repositoryAPI.listRepositories.mockResolvedValue({ repositories: [{ id: 'repo1', name: 'builds' }] });
  complianceAPI.getRetentionRuns.mockResolvedValue({ runs: [] });
  complianceAPI.previewRetentionRule.mockResolvedValue({
    preview: { matched: 3, would_delete: 2, bytes_to_free: 2048, protected: { legal_hold: 1 }, next_run_would_delete: 2, sample: [], truncated: false },
  });
});

test('helpers describe rules and runs', () => {
  expect(humanBytes(0)).toBe('0 B');
  expect(humanBytes(1536)).toBe('1.5 KiB');
  expect(describeRule(rule())).toBe('Versions older than 30 days and beyond the newest 5 of each artifact in builds.');
  expect(describeRule(rule({ keep_latest: undefined, repository_name: '', artifact_types: ['npm'], name_pattern: 'app-*' })))
    .toBe('Versions older than 30 days in every repository (npm) named app-*.');
  expect(runSummary({ status: 'completed', mode: 'delete', deleted: 4, bytes_freed: 1024, protected: 1, deferred: 0, failed: 0 }))
    .toBe('4 deleted (1.0 KiB); 1 protected');
  expect(runSummary({ status: 'completed', mode: 'report', matched: 5, protected: 2 })).toBe('3 would be deleted; 2 protected');
  expect(ruleBody({ name: ' x ', description: '', mode: 'report', enabled: true, repository_id: '', artifact_types: [], name_pattern: '', max_age_days: '7', keep_latest: '', protect_released: true, protect_promoted: false, max_deletions_per_run: '50' }))
    .toEqual(expect.objectContaining({ name: 'x', max_age_days: 7, keep_latest: undefined, repository_id: undefined, max_deletions_per_run: 50 }));
});

test('a delete-mode rule asks for confirmation before running', async () => {
  complianceAPI.getRetentionRules.mockResolvedValue({ rules: [rule()] });
  const confirm = Object.assign(new Error('confirm'), { code: 'confirm_required', status: 428 });
  complianceAPI.runRetentionRule.mockRejectedValueOnce(confirm).mockResolvedValueOnce({
    run: { id: 'run1', status: 'completed', mode: 'delete', deleted: 2, bytes_freed: 10, protected: 0, deferred: 0, failed: 0 },
  });
  complianceAPI.getRetentionRun.mockResolvedValue({ run: { id: 'run1', rule_name: 'Nightlies', status: 'completed', mode: 'delete', matched: 2, deleted: 2, bytes_freed: 10, protected: 0, deferred: 0, failed: 0 }, items: [] });
  render(<DataRetentionPolicies />);
  await userEvent.click(await screen.findByRole('button', { name: 'Run Nightlies now' }));
  expect(await screen.findByRole('dialog', { name: 'Run Nightlies now?' })).toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: 'Delete now' }));
  await waitFor(() => expect(complianceAPI.runRetentionRule).toHaveBeenLastCalledWith('r1', true));
  expect(mockShowSuccess).toHaveBeenCalledWith('Nightlies: 2 deleted (10 B)');
});

test('a new rule previews what it matches and saves in report mode', async () => {
  complianceAPI.getRetentionRules.mockResolvedValue({ rules: [] });
  complianceAPI.createRetentionRule.mockResolvedValue({ rule: rule({ mode: 'report' }) });
  render(<DataRetentionPolicies />);
  await screen.findByText('No retention rules');
  await userEvent.click(screen.getAllByRole('button', { name: 'New rule' })[0]);
  const create = screen.getByRole('button', { name: 'Create rule' });
  expect(create).toBeDisabled();
  await userEvent.type(screen.getByPlaceholderText(/Nightly builds/), 'Old builds');
  expect(await screen.findByText('1 kept: Under legal hold', {}, { timeout: 2000 })).toBeInTheDocument();
  await userEvent.click(create);
  await waitFor(() => expect(complianceAPI.createRetentionRule).toHaveBeenCalledWith(expect.objectContaining({ name: 'Old builds', mode: 'report', max_age_days: 90 })));
  expect(mockShowSuccess).toHaveBeenCalledWith('Rule Old builds created.');
});
