import React from 'react';
import { render, screen, within, fireEvent, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';

import { lifecyclesService, lifecycleBody, soakLabel, gateRules, ago, checkLabel } from './lifecyclesService';
import LifecyclesPage from './components/LifecyclesPage';
import { setupSnippet } from '../builds/buildsService';
import { currentUserAs, setTestUser } from '../../testUtils/currentUser';

jest.mock('./lifecyclesService', () => {
  const actual = jest.requireActual('./lifecyclesService');
  return {
    ...actual,
    lifecyclesService: {
      list: jest.fn(), get: jest.fn(), create: jest.fn(), update: jest.fn(), remove: jest.fn(), board: jest.fn(),
      check: jest.fn(), promote: jest.fn(), rollback: jest.fn(), awaitingMe: jest.fn(), decide: jest.fn(), cancel: jest.fn(), groups: jest.fn(),
    },
  };
});

const stages = [
  { id: 's1', name: 'nightly', position: 0, upstream: [], upstream_mode: 'all', requirements: [], min_soak_seconds: 0, approvals: 0, separate_duties: true, auto_promote: true, views: [] },
  { id: 's2', name: 'qa', position: 1, upstream: ['nightly'], upstream_mode: 'all', requirements: ['sbom'], min_soak_seconds: 0, approvals: 1, approver_group: { id: 'g1', name: 'QA' }, separate_duties: true, auto_promote: false, views: [{ id: 'r1', name: 'firmware-qa' }] },
];
const lifecycle = { id: 'l1', name: 'firmware', description: 'Device firmware', stages, build_count: 2 };
const b42 = { id: 'b42', name: 'fw', number: '42', version: '1.2.0', status: 'passed', ci_verified: true, stages: ['nightly'] };
const b41 = { id: 'b41', name: 'fw', number: '41', status: 'passed', ci_verified: true, stages: ['nightly', 'qa'] };
const pending = {
  id: 'p9', build: b42, lifecycle: 'firmware', stage: 'qa', kind: 'promote', status: 'pending', waiting_for: ['approvals'],
  checks: [{ name: 'upstream', status: 'pass' }, { name: 'approvals', status: 'pending', detail: '0 of 1' }],
  requested_by: { id: 'u1', name: 'dev' }, created_at: '2026-12-19T10:00:00Z',
};
const board = {
  lifecycle,
  stages: [
    { stage: stages[0], current: { build: b42, since: '2026-12-19T02:00:00Z', kind: 'auto', promotion_id: 'p1' }, previous: { build: b41 }, pending: [], reached: 2 },
    { stage: stages[1], current: { build: b41, since: '2026-12-18T02:00:00Z', kind: 'promote', promotion_id: 'p2' }, pending: [pending], reached: 1 },
  ],
  builds: [b42, b41],
  recent: [{ ...pending, id: 'p2', build: b41, status: 'promoted', decided_at: '2026-12-18T02:00:00Z' }],
};

beforeEach(() => {
  lifecyclesService.list.mockResolvedValue([lifecycle]);
  lifecyclesService.board.mockResolvedValue(board);
  lifecyclesService.awaitingMe.mockResolvedValue([pending]);
  lifecyclesService.groups.mockResolvedValue([{ id: 'g1', display_name: 'QA' }]);
  lifecyclesService.check.mockResolvedValue({ stage: 'qa', status: 'pending', waiting_for: ['approvals'], checks: [{ name: 'approvals', status: 'pending', detail: '0 of 1' }] });
  lifecyclesService.promote.mockResolvedValue({ ...pending, id: 'p10' });
  lifecyclesService.decide.mockResolvedValue({ ...pending, status: 'promoted' });
  lifecyclesService.rollback.mockResolvedValue({ id: 'p11' });
  lifecyclesService.create.mockResolvedValue({ ...lifecycle, id: 'l2', name: 'app' });
});

describe('LifecyclesPage', () => {
  it('shows the release track: gates, stages, current builds and waiting promotions', async () => {
    render(<LifecyclesPage />);
    const qa = await screen.findByRole('region', { name: 'Stage qa' });
    expect(within(qa).getByText('fw #41')).toBeInTheDocument();
    expect(within(qa).getByText('Served by firmware-qa')).toBeInTheDocument();
    const gate = screen.getByRole('group', { name: 'Gate to qa' });
    expect(within(gate).getByText('Has an SBOM')).toBeInTheDocument();
    expect(within(gate).getByText('1 approval · QA')).toBeInTheDocument();
    // "after nightly" is what the track already shows, so the gate leaves it out
    expect(within(gate).queryByText(/After nightly/)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: '1 waiting' })).toBeInTheDocument();
    const nightly = screen.getByRole('region', { name: 'Stage nightly' });
    expect(within(nightly).getByText('auto')).toBeInTheDocument();
  });

  it('shows where each build is in the builds table', async () => {
    render(<LifecyclesPage />);
    const table = await screen.findByRole('table', { name: 'Builds' });
    expect(within(table).getByRole('img', { name: 'fw #42 in nightly: current' })).toBeInTheDocument();
    expect(within(table).getByRole('img', { name: 'fw #42 in qa: waiting at the gate' })).toBeInTheDocument();
    expect(within(table).getByRole('img', { name: 'fw #41 in nightly: reached' })).toBeInTheDocument();
    expect(within(table).getByRole('button', { name: 'Promote fw #42' })).toHaveTextContent('To qa');
  });

  it('offers no promotion to a build that is in every stage', async () => {
    render(<LifecyclesPage />);
    const table = await screen.findByRole('table', { name: 'Builds' });
    expect(within(table).queryByRole('button', { name: 'Promote fw #41' })).not.toBeInTheDocument();
    expect(within(table).getByText('In every stage')).toBeInTheDocument();
  });

  it('does not offer stages the build is already in', async () => {
    render(<LifecyclesPage />);
    fireEvent.click(await screen.findByRole('button', { name: 'Promote fw #42' }));
    const panel = screen.getByRole('dialog', { name: 'Promote fw #42' });
    expect(within(panel).getByRole('radio', { name: /nightly/ })).toBeDisabled();
    expect(within(panel).getByRole('radio', { name: 'qa' })).toBeEnabled();
    await within(panel).findByText('Will wait at the gate');
  });

  it('lets a viewer follow releases but not define, promote or roll back', async () => {
    setTestUser(currentUserAs('viewer'));
    render(<LifecyclesPage />);
    const table = await screen.findByRole('table', { name: 'Builds' });
    expect(within(table).queryByRole('button', { name: /^Promote/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /New lifecycle/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Edit firmware' })).not.toBeInTheDocument();
  });

  it('lets a developer promote but not define lifecycles', async () => {
    setTestUser(currentUserAs('developer'));
    render(<LifecyclesPage />);
    const table = await screen.findByRole('table', { name: 'Builds' });
    expect(within(table).getByRole('button', { name: 'Promote fw #42' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /New lifecycle/ })).not.toBeInTheDocument();
  });

  it('approves a promotion waiting for me from the inbox', async () => {
    render(<LifecyclesPage />);
    fireEvent.click(await screen.findByRole('button', { name: /1 promotion waiting for your approval/ }));
    const mine = screen.getByRole('list', { name: 'Awaiting my approval' });
    fireEvent.change(within(mine).getByLabelText('Comment on fw #42 to qa'), { target: { value: 'HIL green' } });
    fireEvent.click(within(mine).getByRole('button', { name: 'Approve fw #42 to qa' }));
    await waitFor(() => expect(lifecyclesService.decide).toHaveBeenCalledWith('p9', 'approve', 'HIL green'));
  });

  it('promotes a build after showing its gate check', async () => {
    render(<LifecyclesPage />);
    fireEvent.click(await screen.findByRole('button', { name: 'Promote fw #42' }));
    const panel = screen.getByRole('dialog', { name: 'Promote fw #42' });
    expect(within(panel).getByRole('radio', { name: 'qa' })).toHaveAttribute('aria-checked', 'true'); // the next stage
    expect(await within(panel).findByText('Will wait at the gate')).toBeInTheDocument();
    expect(within(panel).getByText('0 of 1')).toBeInTheDocument();
    fireEvent.click(within(panel).getByRole('button', { name: 'Promote' }));
    await waitFor(() => expect(lifecyclesService.promote).toHaveBeenCalledWith('b42', { stage: 'qa', reason: '', override: false }));
    expect(await within(panel).findByRole('status')).toHaveTextContent('Waiting for approvals');
  });

  it('asks for a reason before overriding a blocked gate', async () => {
    lifecyclesService.check.mockResolvedValue({ stage: 'qa', status: 'failed', checks: [{ name: 'artifacts', status: 'fail', detail: 'no SBOM' }] });
    render(<LifecyclesPage />);
    fireEvent.click(await screen.findByRole('button', { name: 'Promote fw #42' }));
    const panel = screen.getByRole('dialog', { name: 'Promote fw #42' });
    expect(await within(panel).findByText('Blocked by the gate')).toBeInTheDocument();
    expect(within(panel).getByRole('button', { name: 'Promote' })).toBeDisabled();
    fireEvent.click(within(panel).getByRole('checkbox', { name: /Override the failed checks/ }));
    const go = within(panel).getByRole('button', { name: 'Override and promote' });
    expect(go).toBeDisabled();
    fireEvent.change(within(panel).getByLabelText('Reason (required)'), { target: { value: 'SBOM follows' } });
    fireEvent.click(go);
    await waitFor(() => expect(lifecyclesService.promote).toHaveBeenCalledWith('b42', { stage: 'qa', reason: 'SBOM follows', override: true }));
  });

  it('shows why a promotion failed', async () => {
    lifecyclesService.promote.mockRejectedValue(new Error('Promotion failed: upstream: not in nightly'));
    render(<LifecyclesPage />);
    fireEvent.click(await screen.findByRole('button', { name: 'Promote fw #42' }));
    const panel = screen.getByRole('dialog', { name: 'Promote fw #42' });
    await within(panel).findByText('Will wait at the gate');
    fireEvent.click(within(panel).getByRole('button', { name: 'Promote' }));
    expect(await within(panel).findByRole('alert')).toHaveTextContent('not in nightly');
  });

  it('opens a stage, cancels a waiting promotion and rolls the stage back with a reason', async () => {
    render(<LifecyclesPage />);
    fireEvent.click(await screen.findByRole('button', { name: 'Open stage qa' }));
    let panel = screen.getByRole('dialog', { name: 'Stage qa' });
    expect(within(panel).getByText('Approvers cannot approve their own builds')).toBeInTheDocument();
    fireEvent.click(within(panel).getByRole('button', { name: 'Cancel promotion of fw #42 to qa' }));
    await waitFor(() => expect(lifecyclesService.cancel).toHaveBeenCalledWith('p9'));
    fireEvent.click(within(panel).getByRole('button', { name: 'Close' }));

    fireEvent.click(screen.getByRole('button', { name: 'Open stage nightly' }));
    panel = screen.getByRole('dialog', { name: 'Stage nightly' });
    fireEvent.click(within(panel).getByRole('button', { name: 'Roll back nightly' }));
    const confirm = within(panel).getByRole('button', { name: 'Roll back nightly' });
    expect(confirm).toBeDisabled();
    fireEvent.change(within(panel).getByLabelText('Reason'), { target: { value: 'boot loop' } });
    fireEvent.click(confirm);
    await waitFor(() => expect(lifecyclesService.rollback).toHaveBeenCalledWith('l1', 'nightly', { reason: 'boot loop' }));
  });

  it('shows the history of promotions', async () => {
    render(<LifecyclesPage />);
    fireEvent.click(await screen.findByRole('tab', { name: /History/ }));
    const history = screen.getByRole('list', { name: 'Recent promotions' });
    expect(within(history).getByText('fw #41 → qa')).toBeInTheDocument();
  });

  it('creates a lifecycle from the dev, qa, release template', async () => {
    render(<LifecyclesPage />);
    fireEvent.click(await screen.findByRole('button', { name: /New lifecycle/ }));
    const form = screen.getByRole('form', { name: 'New lifecycle' });
    fireEvent.change(within(form).getByPlaceholderText('firmware'), { target: { value: 'app' } });
    expect(within(form).getByLabelText('Stage 3 name')).toHaveValue('release');
    fireEvent.click(within(form).getByRole('button', { name: 'Edit gate of stage 2' }));
    fireEvent.change(within(form).getByLabelText('Stage 2 approvals'), { target: { value: '2' } });
    const approvers = within(form).getByLabelText('Stage 2 approvers');
    await within(approvers).findByRole('option', { name: 'QA' });
    fireEvent.change(approvers, { target: { value: 'g1' } });
    fireEvent.click(within(form).getByRole('button', { name: 'Stage 2 requires Signed' }));
    fireEvent.click(screen.getByRole('button', { name: 'Create lifecycle' }));
    await waitFor(() => expect(lifecyclesService.create).toHaveBeenCalled());
    const body = lifecyclesService.create.mock.calls[0][0];
    expect(body.name).toBe('app');
    expect(body.stages[0]).toMatchObject({ name: 'dev', auto_promote: true, approver_group_id: null });
    expect(body.stages[1]).toMatchObject({ name: 'qa', upstream: ['dev'], approvals: 2, approver_group_id: 'g1', requirements: ['signature'] });
    expect(body.stages[2]).toMatchObject({ name: 'release', upstream: ['qa'], requirements: ['sbom', 'signature'] });
  });

  it('adds a stage after the last one', async () => {
    render(<LifecyclesPage />);
    fireEvent.click(await screen.findByRole('button', { name: /New lifecycle/ }));
    const form = screen.getByRole('form', { name: 'New lifecycle' });
    fireEvent.click(screen.getByRole('button', { name: 'Add stage' }));
    fireEvent.change(within(form).getByLabelText('Stage 4 name'), { target: { value: 'prod' } });
    expect(within(form).getByRole('button', { name: 'Stage 4 after release' })).toHaveAttribute('aria-pressed', 'true');
  });
});

describe('lifecycle helpers', () => {
  it('formats soak time and request bodies', () => {
    expect(soakLabel(86400)).toBe('1 d');
    expect(soakLabel(7200)).toBe('2 h');
    expect(soakLabel(0)).toBe('');
    const body = lifecycleBody({ name: ' a ', description: '', stages: [{ name: ' s ', min_soak_seconds: '60', approvals: '1', approver_group_id: '', promoter_group_id: '' }] });
    expect(body).toEqual({ name: 'a', description: '', stages: [{ name: 's', min_soak_seconds: 60, approvals: 1, approver_group_id: null, promoter_group_id: null }] });
  });

  it('describes gates and times in words', () => {
    expect(gateRules(stages[1], 'nightly').map((r) => r.label)).toEqual(['Has an SBOM', '1 approval · QA']);
    expect(gateRules(stages[1], 'other').map((r) => r.label)[0]).toBe('After nightly');
    expect(checkLabel('policy: fw.bin 1.0')).toBe('Policy · fw.bin 1.0');
    const now = Date.parse('2026-12-19T12:00:00Z');
    expect(ago('2026-12-19T11:59:30Z', now)).toBe('just now');
    expect(ago('2026-12-19T09:00:00Z', now)).toBe('3 h ago');
    expect(ago('2026-12-17T12:00:00Z', now)).toBe('2 d ago');
  });

  it('gives each CI system its own setup', () => {
    const p = (provider) => ({ name: 'fw', audience: 'securestor', provider });
    expect(setupSnippet(p('bitbucket'), 'https://ss', 'acme')).toContain('oidc: true');
    expect(setupSnippet(p('azure_devops'), 'https://ss', 'acme')).toContain('SYSTEM_ACCESSTOKEN: $(System.AccessToken)');
    expect(setupSnippet(p('jenkins'), 'https://ss', 'acme')).toContain("variable: 'SECURESTOR_ID_TOKEN'");
    expect(setupSnippet(p('buildkite'), 'https://ss', 'acme')).toContain('$BUILDKITE_BUILD_NUMBER');
    expect(setupSnippet(p('circleci'), 'https://ss', 'acme')).toContain('CIRCLE_OIDC_TOKEN_V2');
    expect(setupSnippet(p('gitlab'), 'https://ss', 'acme')).toContain('id_tokens');
  });
});
