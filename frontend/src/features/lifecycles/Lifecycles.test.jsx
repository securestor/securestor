import React from 'react';
import { render, screen, within, fireEvent, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter, useLocation } from 'react-router-dom';

import { lifecyclesService, lifecycleBody, soakLabel, gateRules, ago, checkLabel } from './lifecyclesService';
import LifecyclesPage from './components/LifecyclesPage';
import { setupSnippet } from '../builds/buildsService';
import { currentUserAs, setTestUser } from '../../testUtils/currentUser';

vi.mock('../../context/ToastContext', () => ({ useToast: () => ({ showDeleted: vi.fn(), showError: vi.fn(), showSuccess: vi.fn() }) }));

vi.mock('./lifecyclesService', async () => {
  const actual = await vi.importActual('./lifecyclesService');
  return {
    ...actual,
    lifecyclesService: {
      list: vi.fn(), get: vi.fn(), create: vi.fn(), update: vi.fn(), remove: vi.fn(), board: vi.fn(), projects: vi.fn(), history: vi.fn(),
      check: vi.fn(), promote: vi.fn(), rollback: vi.fn(), awaitingMe: vi.fn(), decide: vi.fn(), cancel: vi.fn(), groups: vi.fn(),
      teams: vi.fn(), team: vi.fn(), saveTeam: vi.fn(), removeTeam: vi.fn(), setTeamProjects: vi.fn(),
      publications: vi.fn(), retryPublication: vi.fn(), rollout: vi.fn(),
      downloadProof: vi.fn(), downloadProofKeys: vi.fn(),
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
const column = (stage, projects, waiting = []) => ({
  stage, projects, project_count: projects.length, current: projects[0]?.current, previous: projects[0]?.previous,
  pending: waiting, pending_count: waiting.length, reached: projects.length,
});
const board = {
  lifecycle,
  projects: ['fw'],
  stages: [
    column(stages[0], [{ name: 'fw', current: { build: b42, since: '2026-12-19T02:00:00Z', kind: 'auto', promotion_id: 'p1' }, previous: { build: b41 } }]),
    column(stages[1], [{ name: 'fw', current: { build: b41, since: '2026-12-18T02:00:00Z', kind: 'promote', promotion_id: 'p2' } }], [pending]),
  ],
  builds: [b42, b41],
  recent: [{ ...pending, id: 'p2', build: b41, status: 'promoted', decided_at: '2026-12-18T02:00:00Z' }],
};

let url;
const Url = () => { const l = useLocation(); url = l.pathname + l.search; return null; };
const renderPage = (at = '/lifecycles?view=lifecycles') => render(<MemoryRouter initialEntries={[at]}><LifecyclesPage /><Url /></MemoryRouter>);

beforeEach(() => {
  lifecyclesService.list.mockResolvedValue([lifecycle]);
  lifecyclesService.board.mockResolvedValue(board);
  lifecyclesService.awaitingMe.mockResolvedValue({ promotions: [pending], total: 1 });
  lifecyclesService.teams.mockResolvedValue([]);
  lifecyclesService.projects.mockResolvedValue({ projects: [], total: 0 });
  lifecyclesService.groups.mockResolvedValue([{ id: 'g1', display_name: 'QA' }]);
  lifecyclesService.check.mockResolvedValue({ stage: 'qa', status: 'pending', waiting_for: ['approvals'], checks: [{ name: 'approvals', status: 'pending', detail: '0 of 1' }] });
  lifecyclesService.promote.mockResolvedValue({ ...pending, id: 'p10' });
  lifecyclesService.decide.mockResolvedValue({ ...pending, status: 'promoted' });
  lifecyclesService.rollback.mockResolvedValue({ id: 'p11' });
  lifecyclesService.create.mockResolvedValue({ ...lifecycle, id: 'l2', name: 'app' });
});

describe('LifecyclesPage', () => {
  it('shows the release track: gates, stages, current builds and waiting promotions', async () => {
    renderPage();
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
    renderPage();
    const table = await screen.findByRole('table', { name: 'Builds' });
    expect(within(table).getByRole('img', { name: 'fw #42 in nightly: current' })).toBeInTheDocument();
    expect(within(table).getByRole('img', { name: 'fw #42 in qa: waiting at the gate' })).toBeInTheDocument();
    expect(within(table).getByRole('img', { name: 'fw #41 in nightly: reached' })).toBeInTheDocument();
    expect(within(table).getByRole('button', { name: 'Promote fw #42' })).toHaveTextContent('To qa');
  });

  it('offers no promotion to a build that is in every stage', async () => {
    renderPage();
    const table = await screen.findByRole('table', { name: 'Builds' });
    expect(within(table).queryByRole('button', { name: 'Promote fw #41' })).not.toBeInTheDocument();
    expect(within(table).getByText('In every stage')).toBeInTheDocument();
  });

  it('does not offer stages the build is already in', async () => {
    renderPage();
    fireEvent.click(await screen.findByRole('button', { name: 'Promote fw #42' }));
    const panel = screen.getByRole('dialog', { name: 'Promote fw #42' });
    expect(within(panel).getByRole('radio', { name: /nightly/ })).toBeDisabled();
    expect(within(panel).getByRole('radio', { name: 'qa' })).toBeEnabled();
    await within(panel).findByText('Will wait at the gate');
  });

  it('lets a viewer follow releases but not define, promote or roll back', async () => {
    setTestUser(currentUserAs('viewer'));
    renderPage();
    const table = await screen.findByRole('table', { name: 'Builds' });
    expect(within(table).queryByRole('button', { name: /^Promote/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /New lifecycle/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Edit firmware' })).not.toBeInTheDocument();
  });

  it('lets a developer promote but not define lifecycles', async () => {
    setTestUser(currentUserAs('developer'));
    renderPage();
    const table = await screen.findByRole('table', { name: 'Builds' });
    expect(within(table).getByRole('button', { name: 'Promote fw #42' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /New lifecycle/ })).not.toBeInTheDocument();
  });

  it('approves a promotion waiting for me', async () => {
    renderPage('/lifecycles');
    fireEvent.click(await screen.findByRole('button', { name: 'Approvals 1' }));
    expect(url).toBe('/lifecycles?view=approvals');
    const mine = await screen.findByRole('list', { name: 'Awaiting my approval' });
    expect(screen.getByRole('button', { name: 'Approve' })).toBeDisabled();
    fireEvent.click(within(mine).getByRole('button', { name: 'Show checks of fw #42 to qa' }));
    expect(within(mine).getByText('0 of 1')).toBeInTheDocument();
    fireEvent.click(within(mine).getByRole('checkbox', { name: 'Select fw #42 to qa' }));
    fireEvent.change(screen.getByLabelText('Comment'), { target: { value: 'HIL green' } });
    lifecyclesService.awaitingMe.mockResolvedValue({ promotions: [], total: 0 });
    fireEvent.click(screen.getByRole('button', { name: 'Approve' }));
    await waitFor(() => expect(lifecyclesService.decide).toHaveBeenCalledWith('p9', 'approve', 'HIL green'));
    expect(await screen.findByText('Nothing waits for your approval.')).toBeInTheDocument();
    expect(screen.getByRole('status')).toHaveTextContent('1 approved.');
    await waitFor(() => expect(screen.getByRole('button', { name: 'Approvals' })).toBeInTheDocument());
  });

  it('decides on many at once, and keeps those that failed selected with the reason', async () => {
    const many = ['a', 'b', 'c', 'd', 'e', 'f'].map((n) => ({ ...pending, id: n, build: { ...b42, name: n }, team: 'Web' }));
    lifecyclesService.awaitingMe.mockResolvedValue({ promotions: many, total: 120 });
    lifecyclesService.decide.mockImplementation((id) => (id === 'c' ? Promise.reject(new Error('already cancelled')) : Promise.resolve({})));
    renderPage('/lifecycles?view=approvals&q=pay');
    await screen.findByRole('list', { name: 'Awaiting my approval' });
    expect(lifecyclesService.awaitingMe).toHaveBeenCalledWith({ q: 'pay', offset: 0 });
    expect(screen.getByText('1–6 of 120')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select all on this page' }));
    fireEvent.click(screen.getByRole('button', { name: 'Reject 6' }));
    expect(await screen.findByText('5 rejected, 1 not.')).toBeInTheDocument();
    expect(lifecyclesService.decide).toHaveBeenCalledTimes(6);
    expect(screen.getByRole('alert')).toHaveTextContent('already cancelled');
  });

  it('lets the lifecycle leave a stage to the project\'s team', async () => {
    lifecyclesService.update.mockResolvedValue(lifecycle);
    renderPage();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit firmware' }));
    const form = screen.getByRole('form', { name: 'Edit firmware' });
    fireEvent.click(within(form).getByRole('button', { name: 'Edit gate of stage 2' }));
    fireEvent.click(within(form).getByRole('checkbox', { name: "Stage 2: the project's team approves" }));
    fireEvent.click(within(form).getByRole('checkbox', { name: "Stage 2: only the project's team promotes" }));
    expect(within(form).getByLabelText('Stage 2 promoters')).toHaveDisplayValue('Only administrators');
    fireEvent.click(screen.getByRole('button', { name: 'Save lifecycle' }));
    await waitFor(() => expect(lifecyclesService.update).toHaveBeenCalled());
    const [first, second] = lifecyclesService.update.mock.calls[0][1].stages;
    expect(first).toMatchObject({ team_approves: false, team_promotes: false });
    expect(second).toMatchObject({ team_approves: true, team_promotes: true, approver_group_id: 'g1' });
  });

  it('promotes a build after showing its gate check', async () => {
    renderPage();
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
    renderPage();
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
    renderPage();
    fireEvent.click(await screen.findByRole('button', { name: 'Promote fw #42' }));
    const panel = screen.getByRole('dialog', { name: 'Promote fw #42' });
    await within(panel).findByText('Will wait at the gate');
    fireEvent.click(within(panel).getByRole('button', { name: 'Promote' }));
    expect(await within(panel).findByRole('alert')).toHaveTextContent('not in nightly');
  });

  it('opens a stage, cancels a waiting promotion and rolls the stage back with a reason', async () => {
    renderPage();
    fireEvent.click(await screen.findByRole('button', { name: 'Open stage qa' }));
    let panel = screen.getByRole('dialog', { name: 'Stage qa' });
    expect(within(panel).getByText('Approvers cannot approve their own builds')).toBeInTheDocument();
    fireEvent.click(within(panel).getByRole('button', { name: 'Cancel promotion of fw #42 to qa' }));
    await waitFor(() => expect(lifecyclesService.cancel).toHaveBeenCalledWith('p9'));
    fireEvent.click(within(panel).getByRole('button', { name: 'Close' }));

    fireEvent.click(screen.getByRole('button', { name: 'Open stage nightly' }));
    panel = screen.getByRole('dialog', { name: 'Stage nightly' });
    fireEvent.click(within(panel).getByRole('button', { name: 'Roll back fw in nightly' }));
    expect(within(panel).getByText(/fw #41 becomes current again/)).toBeInTheDocument();
    const confirm = within(panel).getByRole('button', { name: 'Roll back to #41' });
    expect(confirm).toBeDisabled();
    fireEvent.change(within(panel).getByLabelText('Reason'), { target: { value: 'boot loop' } });
    fireEvent.click(confirm);
    await waitFor(() => expect(lifecyclesService.rollback).toHaveBeenCalledWith('l1', 'nightly', { build: 'fw', reason: 'boot loop' }));
  });

  describe('with projects that share the lifecycle', () => {
    const build = (name, number, reached) => ({ id: `${name}-${number}`, name, number, status: 'passed', stages: reached });
    const names = ['billing', 'cart', 'mail', 'payments', 'portal', 'search', 'users'];
    const inStage = (name) => ({
      name, current: { build: build(name, '2', ['nightly', 'qa']), since: '2026-12-19T02:00:00Z', kind: 'promote', promotion_id: name }, previous: { build: build(name, '1', ['nightly', 'qa']) },
    });
    const shared = {
      lifecycle, projects: names, recent: [], builds: names.map((n) => build(n, '2', ['nightly', 'qa'])),
      stages: [column(stages[0], names.map(inStage)), { ...column(stages[1], names.map(inStage), [pending]), project_count: 250, pending_count: 230 }],
    };
    const one = { ...shared, builds: [build('portal', '2', ['nightly', 'qa'])], stages: shared.stages.map((c) => column(c.stage, [inStage('portal')])) };
    beforeEach(() => lifecyclesService.board.mockImplementation((id, project) => Promise.resolve(project === 'portal' ? one : shared)));

    it('counts them in each stage and marks every current build', async () => {
      renderPage();
      const qa = await screen.findByRole('region', { name: 'Stage qa' });
      expect(within(qa).getByText('250 projects')).toBeInTheDocument();
      expect(within(within(qa).getByRole('list', { name: 'Latest in qa' })).getAllByRole('listitem')).toHaveLength(3);
      expect(screen.getByRole('button', { name: '230 waiting' })).toBeInTheDocument();
      const table = screen.getByRole('table', { name: 'Builds' });
      names.forEach((n) => expect(within(table).getByRole('img', { name: `${n} #2 in qa: current` })).toBeInTheDocument());
    });

    it('finds one in a stage and rolls back only that one', async () => {
      renderPage();
      fireEvent.click(await screen.findByRole('button', { name: 'Open stage qa' }));
      const panel = screen.getByRole('dialog', { name: 'Stage qa' });
      expect(within(panel).getByText(/The latest 7 of 250 projects/)).toBeInTheDocument();
      fireEvent.change(within(panel).getByRole('searchbox', { name: 'Search projects in qa' }), { target: { value: 'Por' } });
      expect(within(within(panel).getByRole('list', { name: 'Projects in qa' })).getAllByRole('listitem')).toHaveLength(1);
      fireEvent.click(within(panel).getByRole('button', { name: 'Roll back portal in qa' }));
      fireEvent.change(within(panel).getByLabelText('Reason'), { target: { value: 'login fails' } });
      fireEvent.click(within(panel).getByRole('button', { name: 'Roll back to #1' }));
      await waitFor(() => expect(lifecyclesService.rollback).toHaveBeenCalledWith('l1', 'qa', { build: 'portal', reason: 'login fails' }));
    });

    it('shows one project, and ignores a late answer for the choice before', async () => {
      renderPage();
      const choose = await screen.findByRole('combobox', { name: 'Project' });
      let late;
      lifecyclesService.board.mockImplementationOnce(() => new Promise((resolve) => { late = resolve; }));
      fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
      fireEvent.change(choose, { target: { value: 'portal' } });
      await waitFor(() => expect(lifecyclesService.board).toHaveBeenLastCalledWith('l1', 'portal'));
      const qa = await screen.findByRole('region', { name: 'Stage qa' });
      expect(await within(qa).findByText('portal #2')).toBeInTheDocument();
      await waitFor(() => expect(within(qa).queryByText('250 projects')).not.toBeInTheDocument());
      late(shared);
      await Promise.resolve();
      expect(within(qa).queryByText('250 projects')).not.toBeInTheDocument();
    });
  });

  it('shows the history of promotions', async () => {
    renderPage();
    fireEvent.click(await screen.findByRole('tab', { name: /History/ }));
    const history = screen.getByRole('list', { name: 'Recent promotions' });
    expect(within(history).getByText('fw #41 → qa')).toBeInTheDocument();
  });

  it('creates a lifecycle from the dev, qa, release template', async () => {
    renderPage();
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
    renderPage();
    fireEvent.click(await screen.findByRole('button', { name: /New lifecycle/ }));
    const form = screen.getByRole('form', { name: 'New lifecycle' });
    fireEvent.click(screen.getByRole('button', { name: 'Add stage' }));
    fireEvent.change(within(form).getByLabelText('Stage 4 name'), { target: { value: 'prod' } });
    expect(within(form).getByRole('button', { name: 'Stage 4 after release' })).toHaveAttribute('aria-pressed', 'true');
  });
});

describe('Projects overview', () => {
  const project = (name, release, waiting = 0) => ({
    name, lifecycle_id: 'l1', lifecycle: 'firmware', latest: { id: `${name}-9`, name, number: '9', status: 'passed', started_at: '2026-12-19T02:00:00Z' }, waiting, unreleased: !release,
    stages: [
      { id: 's1', name: 'nightly', current: { id: `${name}-9`, name, number: '9' }, since: '2026-12-19T02:00:00Z', waiting: 0 },
      { id: 's2', name: 'qa', waiting, ...(release && { current: { id: `${name}-${release}`, name, number: release }, since: '2026-12-18T02:00:00Z' }) },
    ],
  });
  beforeEach(() => {
    lifecyclesService.list.mockResolvedValue([lifecycle, { ...lifecycle, id: 'l2', name: 'standard' }]);
    lifecyclesService.projects.mockReset().mockResolvedValue({ projects: [project('payments', '8'), project('portal', '', 1)], total: 120 });
  });

  it('opens on every project, with its build in each stage', async () => {
    renderPage('/lifecycles');
    const table = await screen.findByRole('table', { name: 'Projects' });
    expect(within(table).getByRole('button', { name: 'payments in qa: #8' })).toBeInTheDocument();
    expect(within(table).getByRole('button', { name: 'portal in qa: no build, 1 waiting' })).toBeInTheDocument();
    expect(screen.getByRole('status')).toHaveTextContent('120 projects');
    expect(lifecyclesService.board).not.toHaveBeenCalled();
  });

  it('keeps search, filters and page in the URL', async () => {
    renderPage('/lifecycles?page=2');
    await waitFor(() => expect(lifecyclesService.projects).toHaveBeenLastCalledWith({ q: '', lifecycle: '', team: '', status: '', offset: 50 }));
    fireEvent.click(await screen.findByRole('button', { name: 'Next page' }));
    await waitFor(() => expect(url).toBe('/lifecycles?page=3'));
    // a filter chosen before the search starts is kept, and both start at page 1
    fireEvent.change(screen.getByRole('searchbox', { name: 'Search projects' }), { target: { value: 'pay' } });
    fireEvent.click(screen.getByRole('button', { name: 'Newer build not released' }));
    fireEvent.change(screen.getByRole('combobox', { name: 'Lifecycle' }), { target: { value: 'standard' } });
    await waitFor(() => expect(lifecyclesService.projects).toHaveBeenLastCalledWith({ q: 'pay', lifecycle: 'standard', team: '', status: 'unreleased', offset: 0 }));
    expect(url).toBe('/lifecycles?status=unreleased&in=standard&q=pay');
  });

  it('goes back to the last page when projects are gone', async () => {
    renderPage('/lifecycles?page=9');
    await waitFor(() => expect(url).toBe('/lifecycles?page=3'));
  });

  it('says when nothing matches, and clears the filters', async () => {
    lifecyclesService.projects.mockResolvedValue({ projects: [], total: 0 });
    renderPage('/lifecycles?q=zzz');
    expect(await screen.findByText('No project matches.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
    await waitFor(() => expect(url).toBe('/lifecycles'));
    expect(await screen.findByText('No projects yet')).toBeInTheDocument();
  });

  it('opens a stage of a project, and closes it again', async () => {
    renderPage('/lifecycles');
    fireEvent.click(await screen.findByRole('button', { name: 'payments in qa: #8' }));
    expect(url).toBe('/lifecycles?lifecycle=firmware&project=payments&stage=qa');
    const panel = await screen.findByRole('dialog', { name: 'Stage qa' });
    expect(lifecyclesService.board).toHaveBeenLastCalledWith('l1', 'payments');
    fireEvent.click(within(panel).getByRole('button', { name: 'Close' }));
    expect(url).toBe('/lifecycles?lifecycle=firmware&project=payments');
    expect(screen.getByRole('link', { name: 'All builds of payments' })).toHaveAttribute('href', '/builds?name=payments');
  });

  it('says when a linked lifecycle is gone', async () => {
    renderPage('/lifecycles?lifecycle=old');
    expect(await screen.findByText(/There is no lifecycle named “old”/)).toBeInTheDocument();
    expect(lifecyclesService.board).not.toHaveBeenCalled();
  });

  it('finds a lifecycle in a long list', async () => {
    lifecyclesService.list.mockResolvedValue(Array.from({ length: 9 }, (_, i) => ({ ...lifecycle, id: `l${i}`, name: `line-${i}` })));
    renderPage();
    fireEvent.change(await screen.findByRole('searchbox', { name: 'Search lifecycles' }), { target: { value: 'NE-7' } });
    const nav = screen.getByRole('navigation', { name: 'Lifecycles' });
    expect(within(nav).getAllByRole('listitem')).toHaveLength(1);
    fireEvent.click(within(nav).getByRole('button', { name: /line-7/ }));
    expect(url).toBe('/lifecycles?lifecycle=line-7');
  });

  it('loads older history until the first promotion', async () => {
    const at = (n) => new Date(Date.UTC(2026, 11, 1) - n * 60000).toISOString();
    const decided = (from, count) => Array.from({ length: count }, (_, i) => ({ ...pending, id: `h${from + i}`, status: 'promoted', created_at: at(from + i), build: { ...b41, number: String(1000 - from - i) } }));
    lifecyclesService.board.mockResolvedValue({ ...board, recent: decided(0, 25) });
    lifecyclesService.history.mockResolvedValueOnce(decided(25, 50)).mockResolvedValueOnce(decided(75, 3));
    renderPage('/lifecycles?lifecycle=firmware&project=fw');
    fireEvent.click(await screen.findByRole('tab', { name: /History/ }));
    fireEvent.click(screen.getByRole('button', { name: 'Show older promotions' }));
    const list = screen.getByRole('list', { name: 'Recent promotions' });
    await waitFor(() => expect(within(list).getAllByRole('listitem')).toHaveLength(75));
    expect(lifecyclesService.history).toHaveBeenLastCalledWith({ lifecycleId: 'l1', project: 'fw', before: 'h24' });
    fireEvent.click(screen.getByRole('button', { name: 'Show older promotions' }));
    await waitFor(() => expect(within(list).getAllByRole('listitem')).toHaveLength(78));
    expect(lifecyclesService.history).toHaveBeenLastCalledWith({ lifecycleId: 'l1', project: 'fw', before: 'h74' });
    expect(screen.queryByRole('button', { name: 'Show older promotions' })).not.toBeInTheDocument();
  });
});

describe('Product releases and device updates', () => {
  const withStage = (extra) => ({ ...board, stages: board.stages.map((c, i) => (i === 0 ? { ...c, stage: { ...c.stage, ...extra } } : c)) });
  const rollout = (over) => ({ release_id: 'r1', artifact: 'fw.bin', version: '1.4', channel: 'beta', hw_target: 'left', status: 'rolling_out', percentage: 10, offered: 3, downloaded: 1, installed: 12, failed: 2, ...over });
  const open = async () => {
    renderPage();
    const { name } = board.stages[0].stage;
    fireEvent.click(await screen.findByRole('button', { name: `Open stage ${name}` }));
    return screen.getByRole('dialog', { name: `Stage ${name}` });
  };

  it('shows the product release and steers the rollout', async () => {
    lifecyclesService.board.mockResolvedValue(withStage({ product_release: true, ota_channel: 'beta', ota_start_percentage: 10 }));
    lifecyclesService.publications.mockResolvedValue([
      { project: 'fw', kind: 'product', status: 'done', detail: 'x', products: [{ product: 'Headset', version: '1.4', status: 'released', release_id: 'p' }] },
      { project: 'fw', kind: 'rollout', status: 'done', rollouts: [rollout(), rollout({ release_id: 'r2', hw_target: 'right', status: 'draft', percentage: 0, installed: 0, failed: 0 })] },
    ]);
    lifecyclesService.rollout.mockResolvedValue({});
    const panel = await open();
    expect(await within(panel).findByText('Headset 1.4')).toBeInTheDocument();
    expect(within(panel).getByText('2 failed')).toBeInTheDocument();
    expect(within(panel).getByText('Updates devices in channel beta, starting with 10%')).toBeInTheDocument();
    fireEvent.click(within(panel).getByRole('button', { name: 'Pause fw.bin for left' }));
    await waitFor(() => expect(lifecyclesService.rollout).toHaveBeenCalledWith('r1', 'pause', undefined));
    await waitFor(() => expect(lifecyclesService.publications).toHaveBeenCalledTimes(2));
    fireEvent.change(within(panel).getByLabelText('Share of devices for fw.bin for right, in percent'), { target: { value: '25' } });
    fireEvent.click(within(panel).getByRole('button', { name: 'Start' }));
    await waitFor(() => expect(lifecyclesService.rollout).toHaveBeenCalledWith('r2', 'start', 25));
  });

  it('says why something was not made, and tries again', async () => {
    lifecyclesService.board.mockResolvedValue(withStage({ product_release: true, ota_channel: 'beta' }));
    lifecyclesService.publications.mockResolvedValue([
      { project: 'fw', kind: 'rollout', status: 'failed', detail: 'fw.bin: a signature is required' },
      { project: 'fw', kind: 'product', status: 'skipped', detail: 'This project is not part of a product yet' },
    ]);
    lifecyclesService.retryPublication.mockResolvedValue(null);
    const panel = await open();
    expect(await within(panel).findByText(/a signature is required/)).toBeInTheDocument();
    expect(within(panel).getByText(/Add it to one under Compliance/)).toBeInTheDocument();
    fireEvent.click(within(panel).getByRole('button', { name: 'Try again' }));
    await waitFor(() => expect(lifecyclesService.retryPublication).toHaveBeenCalledWith(board.lifecycle.id, board.stages[0].stage.name, 'fw'));
  });

  it('asks for nothing when the stage hands nothing on', async () => {
    lifecyclesService.publications.mockClear();
    await open();
    expect(lifecyclesService.publications).not.toHaveBeenCalled();
  });
});

describe('Builds at risk and proofs', () => {
  const since = '2026-12-20T10:00:00Z';

  it('finds the projects at risk', async () => {
    lifecyclesService.projects.mockResolvedValue({ total: 1, projects: [{ name: 'payments', lifecycle: 'firmware', latest: { number: '7', status: 'passed', started_at: since }, at_risk: true,
      stages: [{ id: 's', name: 'release', waiting: 0, since, at_risk_since: since, current: { id: 'b', name: 'payments', number: '7' } }] }] });
    renderPage('/lifecycles');
    expect(await screen.findByRole('button', { name: 'payments in release: #7, at risk' })).toHaveTextContent('at risk');
    fireEvent.click(screen.getByRole('button', { name: 'At risk' }));
    expect(url).toBe('/lifecycles?status=at_risk');
    await waitFor(() => expect(lifecyclesService.projects).toHaveBeenLastCalledWith(expect.objectContaining({ status: 'at_risk' })));
  });

  it('says why a build is at risk', async () => {
    const stages = board.stages.map((c, i) => (i === 0 && c.projects.length ? { ...c, at_risk: 1,
      projects: c.projects.map((p) => ({ ...p, current: { ...p.current, at_risk_since: since, problems: [{ name: 'policy: fw.bin 1', status: 'fail', detail: 'vulnerabilities: 1 critical' }] } })) } : c));
    lifecyclesService.board.mockResolvedValue({ ...board, stages });
    renderPage();
    const name = stages[0].stage.name;
    fireEvent.click(await screen.findByRole('button', { name: `Open stage ${name}` }));
    const panel = screen.getByRole('dialog', { name: `Stage ${name}` });
    expect(within(panel).getAllByText('vulnerabilities: 1 critical')[0]).toBeInTheDocument();
    expect(within(panel).getAllByText(/release a fixed build, or roll back/)[0]).toBeInTheDocument();
  });

  it('downloads signed proofs and the keys from the history', async () => {
    const entry = { ...pending, id: 'p1', status: 'promoted', has_proof: true, stage: 'dev' };
    lifecyclesService.board.mockResolvedValue({ ...board, recent: [entry, { ...entry, id: 'p2', status: 'failed', has_proof: false }] });
    lifecyclesService.downloadProof.mockRejectedValueOnce(new Error('no access'));
    renderPage();
    fireEvent.click(await screen.findByRole('tab', { name: 'History' }));
    const proofs = await screen.findAllByRole('button', { name: /Download proof of/ });
    expect(proofs).toHaveLength(1);
    fireEvent.click(proofs[0]);
    expect(await screen.findByRole('alert')).toHaveTextContent('no access');
    expect(lifecyclesService.downloadProof).toHaveBeenCalledWith('p1');
    fireEvent.click(screen.getByRole('button', { name: 'Download the public keys' }));
    expect(lifecyclesService.downloadProofKeys).toHaveBeenCalled();
  });
});

describe('Teams', () => {
  const team = { id: 't1', name: 'Payments', description: '', members: { id: 'g1', name: 'QA' }, project_count: 2 };
  beforeEach(() => {
    lifecyclesService.teams.mockResolvedValue([team, { id: 't2', name: 'Web', description: '', project_count: 0 }]);
    lifecyclesService.team.mockResolvedValue({ ...team, projects: ['billing', 'payments'] });
    lifecyclesService.saveTeam.mockReset().mockResolvedValue({ ...team, projects: ['billing', 'payments'] });
    lifecyclesService.setTeamProjects.mockReset().mockResolvedValue(team);
    lifecyclesService.projects.mockReset().mockResolvedValue({ projects: [{ name: 'portal', team: { id: 't2', name: 'Web' }, stages: [], latest: {} }], total: 1 });
  });

  it('shows who decides in each team, and its projects', async () => {
    renderPage('/lifecycles?view=teams');
    const table = await screen.findByRole('table', { name: 'Teams' });
    expect(within(table).getByRole('row', { name: /Payments QA QA/ })).toBeInTheDocument();
    expect(within(table).getByRole('row', { name: /Web No group The stage's own/ })).toBeInTheDocument();
    fireEvent.click(within(table).getByRole('button', { name: 'Projects of Payments' }));
    expect(url).toBe('/lifecycles?team=t1');
    await waitFor(() => expect(lifecyclesService.projects).toHaveBeenLastCalledWith(expect.objectContaining({ team: 't1' })));
  });

  it('moves projects between teams and saves only what changed', async () => {
    renderPage('/lifecycles?view=teams');
    fireEvent.click(await screen.findByRole('button', { name: 'Edit Payments' }));
    const panel = await screen.findByRole('dialog', { name: 'Edit Payments' });
    fireEvent.click(await within(panel).findByRole('button', { name: 'Remove billing' }));
    const add = await within(panel).findByRole('button', { name: 'Add portal' });
    expect(add).toHaveTextContent('moves from Web');
    fireEvent.click(add);
    fireEvent.change(within(panel).getByRole('searchbox', { name: 'Find projects to add' }), { target: { value: 'new-service' } });
    fireEvent.click(await within(panel).findByRole('button', { name: /Add “new-service”/ }));
    fireEvent.click(within(panel).getByRole('button', { name: 'Save team' }));
    await waitFor(() => expect(lifecyclesService.setTeamProjects).toHaveBeenCalledWith('t1', { add: ['new-service', 'portal'], remove: ['billing'] }));
    expect(lifecyclesService.saveTeam).toHaveBeenCalledWith('t1', { name: 'Payments', description: '', member_group_id: 'g1', approver_group_id: null });
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  });

  it('does not create a team twice when adding its projects failed', async () => {
    lifecyclesService.saveTeam.mockResolvedValue({ id: 't3', name: 'New', projects: [] });
    lifecyclesService.setTeamProjects.mockRejectedValueOnce(new Error('connection lost'));
    renderPage('/lifecycles?view=teams');
    fireEvent.click(await screen.findByRole('button', { name: 'New team' }));
    const panel = screen.getByRole('dialog', { name: 'New team' });
    fireEvent.change(within(panel).getByLabelText('Name'), { target: { value: 'New' } });
    fireEvent.click(await within(panel).findByRole('button', { name: 'Add portal' }));
    fireEvent.click(within(panel).getByRole('button', { name: 'Create team' }));
    expect(await within(panel).findByRole('alert')).toHaveTextContent('connection lost');
    fireEvent.click(within(panel).getByRole('button', { name: 'Create team' }));
    await waitFor(() => expect(lifecyclesService.setTeamProjects).toHaveBeenCalledTimes(2));
    expect(lifecyclesService.saveTeam.mock.calls.map((c) => c[0])).toEqual([undefined, 't3']);
  });

  it('lets only those who define lifecycles change teams', async () => {
    setTestUser(currentUserAs('viewer'));
    renderPage('/lifecycles?view=teams');
    await screen.findByRole('table', { name: 'Teams' });
    expect(screen.queryByRole('button', { name: 'New team' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Edit Payments' })).not.toBeInTheDocument();
  });
});

describe('lifecycle helpers', () => {
  it('formats soak time and request bodies', () => {
    expect(soakLabel(86400)).toBe('1 d');
    expect(soakLabel(7200)).toBe('2 h');
    expect(soakLabel(0)).toBe('');
    const body = lifecycleBody({ name: ' a ', description: '', stages: [{ name: ' s ', min_soak_seconds: '60', approvals: '1', approver_group_id: '', promoter_group_id: '' }] });
    expect(body).toEqual({ name: 'a', description: '', stages: [{ name: 's', min_soak_seconds: 60, approvals: 1, ota_channel: '', ota_start_percentage: 0, approver_group_id: null, promoter_group_id: null }] });
  });

  it('describes gates and times in words', () => {
    expect(gateRules(stages[1], 'nightly').map((r) => r.label)).toEqual(['Has an SBOM', '1 approval · QA']);
    expect(gateRules(stages[1], 'other').map((r) => r.label)[0]).toBe('After nightly');
    expect(checkLabel('policy: fw.bin 1.0')).toBe('Policy · fw.bin 1.0');
    expect(checkLabel('organization policy: Licenses')).toBe('Organization policy · Licenses');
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
