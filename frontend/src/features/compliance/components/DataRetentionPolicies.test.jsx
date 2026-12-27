import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import userEvent from '@testing-library/user-event';
import DataRetentionPolicies from './DataRetentionPolicies';
import { describeRule, explainNothing, humanBytes, ruleBody, runSummary, suggestName } from './retentionRules';
import complianceAPI from '../../../services/api/complianceAPI';
import repositoryAPI from '../../../services/api/repositoryAPI';

const mockShowSuccess = vi.fn();
const mockShowError = vi.fn();
vi.mock('../../../context/ToastContext', () => ({ useToast: () => ({ showSuccess: mockShowSuccess, showError: mockShowError }) }));
vi.mock('../../../services/api/complianceAPI', () => ({
  __esModule: true,
  default: {
    getRetentionRules: vi.fn(),
    getRetentionRuns: vi.fn(),
    getRetentionRun: vi.fn(),
    createRetentionRule: vi.fn(),
    updateRetentionRule: vi.fn(),
    deleteRetentionRule: vi.fn(),
    previewRetentionRule: vi.fn(),
    runRetentionRule: vi.fn(),
  },
}));
vi.mock('../../../services/api/repositoryAPI', () => ({ __esModule: true, default: { listRepositories: vi.fn() } }));

const rule = (over = {}) => ({
  id: 'r1', name: 'Nightlies', enabled: true, mode: 'delete', max_age_days: 30, keep_latest: 5,
  repository_name: 'builds', artifact_types: [], name_pattern: '', protect_released: true, protect_promoted: true,
  max_deletions_per_run: 500, ...over,
});

beforeEach(() => {
  vi.clearAllMocks();
  repositoryAPI.listRepositories.mockResolvedValue({ repositories: [
    { id: 'repo1', name: 'builds', type: 'generic' }, { id: 'repo2', name: 'harmony', type: 'firmware' },
    { id: 'repo3', name: 'everything', type: 'generic', repository_type: 'virtual' },
  ] });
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
  // The rule is named after what it does until it gets a name
  expect(screen.getByLabelText('Rule name')).toHaveValue('All repositories: older than 90 days');
  await userEvent.clear(screen.getByLabelText('Rule name'));
  const create = screen.getByRole('button', { name: 'Create rule' });
  expect(create).toBeDisabled();
  await userEvent.type(screen.getByLabelText('Rule name'), 'Old builds');
  expect(await screen.findByText('1 kept: Under legal hold', {}, { timeout: 2000 })).toBeInTheDocument();
  await userEvent.click(create);
  await waitFor(() => expect(complianceAPI.createRetentionRule).toHaveBeenCalledWith(expect.objectContaining({ name: 'Old builds', mode: 'report', max_age_days: 90, keep_latest: undefined })));
  expect(mockShowSuccess).toHaveBeenCalledWith('Rule Old builds created.');
});

const scope = (over = {}) => ({ in_repository: 1, of_type: 1, named: 1, old_enough: 1, beyond_newest: 1, oldest_at: '2026-12-27T12:00:00Z', types: ['firmware'], names: [{ name: 'nightly', versions: 1 }], ...over });
const nothing = (s, over = {}) => ({ matched: 0, would_delete: 0, protected: {}, next_run_would_delete: 0, bytes_to_free: 0, sample: [], scope: scope(s), ...over });

test('explains the first setting that leaves nothing', () => {
  const now = new Date('2026-12-28T12:00:00Z');
  const why = (s, body, over) => explainNothing(nothing(s, over), { artifact_types: [], name_pattern: '', ...body }, 'harmony', now);
  expect(why({ in_repository: 0 }).text).toMatch('harmony has no artifacts yet');
  expect(why({ of_type: 0 }, { artifact_types: ['generic'] })).toMatchObject({ text: 'harmony has no Generic artifacts, only Firmware.', fix: 'clear_types' });
  expect(why({ named: 0 }, { name_pattern: 'retention-test' })).toMatchObject({ title: 'No artifact is named “retention-test”', fix: 'pick_name' });
  const young = why({ old_enough: 0 }, { max_age_days: 30 });
  expect(young.title).toBe('Nothing is old enough yet');
  expect(young.text).toMatch(/1 version looked at.*30 days old on .*2027/);
  expect(why({ beyond_newest: 0 }, { keep_latest: 1 }).text).toMatch('No artifact has more than 1 version');
  expect(why({}, { keep_latest: 5, max_age_days: 30 }).title).toBe('The old versions are still among the newest');
  expect(why({}, {}, { matched: 2 }).title).toBe('Everything it matches is protected');
  expect(why({}, {}, { matched: 2, would_delete: 1 })).toBeNull();
  expect(explainNothing({ matched: 0, would_delete: 0 }, {}, '')).toBeNull(); // an older server
});

test('names rules after what they do', () => {
  expect(suggestName({ max_age_days: 30, keep_latest: 10, name_pattern: 'nightly' }, 'harmony')).toBe('harmony / nightly: older than 30 days, keep newest 10');
  expect(suggestName({ name_pattern: '' }, 'harmony')).toBe('');
  expect(runSummary({ status: 'completed', mode: 'report', matched: 0, protected: 0 })).toBe('No versions matched');
});

const openNew = async () => {
  complianceAPI.getRetentionRules.mockResolvedValue({ rules: [] });
  complianceAPI.createRetentionRule.mockResolvedValue({ rule: rule() });
  render(<DataRetentionPolicies />);
  await screen.findByText('No retention rules');
  await userEvent.click(screen.getAllByRole('button', { name: 'New rule' })[0]);
  await screen.findByRole('option', { name: 'harmony (Firmware)' });
};
const lastPreview = () => complianceAPI.previewRetentionRule.mock.calls.at(-1)?.[0];

test('offers the types that exist, and none once a repository is chosen', async () => {
  await openNew();
  expect(screen.queryByRole('option', { name: /everything/ })).not.toBeInTheDocument(); // virtual
  await userEvent.click(screen.getByRole('button', { name: 'Firmware' }));
  await waitFor(() => expect(lastPreview()).toMatchObject({ artifact_types: ['firmware'] }), { timeout: 2000 });
  await userEvent.selectOptions(screen.getByLabelText('Repository'), 'repo2');
  expect(screen.queryByRole('button', { name: 'Firmware' })).not.toBeInTheDocument();
  await waitFor(() => expect(lastPreview()).toMatchObject({ repository_id: 'repo2', artifact_types: [] }), { timeout: 2000 });
});

test('a condition counts only while it is switched on', async () => {
  await openNew();
  await userEvent.click(screen.getByLabelText('Older than'));
  expect(screen.getByText('Needs at least one condition in step 2')).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Create rule' })).toBeDisabled();
  await userEvent.click(screen.getByLabelText('Not among the newest'));
  await userEvent.click(screen.getByRole('button', { name: 'Create rule' }));
  await waitFor(() => expect(complianceAPI.createRetentionRule).toHaveBeenCalledWith(expect.objectContaining({ max_age_days: undefined, keep_latest: 10 })));
});

test('an unknown name is explained, and a real one is a click away', async () => {
  complianceAPI.previewRetentionRule.mockResolvedValue({ preview: nothing({ named: 0 }) });
  await openNew();
  await userEvent.type(screen.getByLabelText(/Artifact name/), 'retention-test');
  expect(await screen.findByText('No artifact is named “retention-test”', {}, { timeout: 2000 })).toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: 'nightly (1)' }));
  expect(screen.getByLabelText(/Artifact name/)).toHaveValue('nightly');
});

test('an old rule limited to the wrong type can be put right', async () => {
  complianceAPI.previewRetentionRule.mockResolvedValue({ preview: nothing({ of_type: 0 }) });
  const old = rule({ mode: 'report', repository_id: 'repo2', repository_name: 'harmony', artifact_types: ['generic'], keep_latest: undefined });
  complianceAPI.getRetentionRules.mockResolvedValue({ rules: [old] });
  complianceAPI.updateRetentionRule.mockResolvedValue({ rule: old });
  render(<DataRetentionPolicies />);
  await userEvent.click(await screen.findByRole('button', { name: 'Edit Nightlies' }));
  expect(await screen.findByText('No artifact has this type', {}, { timeout: 2000 })).toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: 'Remove the limit' }));
  await userEvent.click(screen.getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(complianceAPI.updateRetentionRule).toHaveBeenCalledWith('r1', expect.objectContaining({ name: 'Nightlies', artifact_types: [], max_age_days: 30, keep_latest: undefined })));
});

test('an empty run leads to the reason', async () => {
  const report = rule({ mode: 'report' });
  const run = { id: 'run1', rule_id: 'r1', rule_name: 'Nightlies', status: 'completed', mode: 'report', trigger: 'manual', matched: 0, deleted: 0, bytes_freed: 0, protected: 0, deferred: 0, failed: 0 };
  complianceAPI.getRetentionRules.mockResolvedValue({ rules: [report] });
  complianceAPI.getRetentionRuns.mockResolvedValue({ runs: [run] });
  complianceAPI.getRetentionRun.mockResolvedValue({ run, items: [] });
  render(<DataRetentionPolicies />);
  await userEvent.click(await screen.findByRole('button', { name: 'Details' }));
  await userEvent.click(await screen.findByRole('button', { name: 'See why in the rule' }));
  expect(await screen.findByRole('dialog', { name: 'Edit Nightlies' })).toBeInTheDocument();
});
