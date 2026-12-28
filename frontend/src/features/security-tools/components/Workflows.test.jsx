import React from 'react';
import { render, screen, fireEvent, waitFor, within } from '@testing-library/react';
import '@testing-library/jest-dom';

import { WorkflowsTab } from './WorkflowsTab';
import {
  cleanDefinition, defaultGate, describeGate, describeScope, describeTriggers, duplicateOf, fieldErrorMap, move,
  toDefinition, validateDefinition,
} from './workflowModel';

vi.mock('../services/workflowService', () => {
  class WorkflowAPIError extends Error {
    constructor(message, status, fields = []) {
      super(message);
      this.status = status;
      this.fields = fields;
    }

    get isConflict() { return this.status === 409; }
  }
  return {
    __esModule: true,
    WorkflowAPIError,
    default: {
      scanners: vi.fn(),
      catalog: vi.fn(),
      run: vi.fn(),
      runs: vi.fn(),
      create: vi.fn(),
      update: vi.fn(),
      get: vi.fn(),
      remove: vi.fn(),
      setEnabled: vi.fn(),
      versions: vi.fn(),
      statistics: vi.fn(),
      dryRun: vi.fn(),
      dryRunSaved: vi.fn(),
    },
  };
});
vi.mock('../../../services/api/repositoryAPI', () => ({
  __esModule: true,
  default: { listRepositories: vi.fn() },
}));
vi.mock('../../../services/api/artifactAPI', () => ({
  __esModule: true,
  default: { fetchArtifacts: vi.fn() },
}));
import workflowService, { WorkflowAPIError } from '../services/workflowService';
import repositoryAPI from '../../../services/api/repositoryAPI';
import artifactAPI from '../../../services/api/artifactAPI';

vi.mock('../../../context/ToastContext', () => ({ useToast: () => ({ showDeleted: vi.fn(), showError: vi.fn(), showSuccess: vi.fn() }) }));

const scanners = [
  { name: 'Firmware SBOM Scanner', supported_types: ['firmware'] },
  { name: 'Syft/Grype', supported_types: ['docker', 'firmware'] },
];

const tenantWorkflow = {
  id: '11111111-1111-1111-1111-111111111111',
  version: 3,
  system: false,
  name: 'Firmware release',
  description: 'Release firmware gate',
  enabled: true,
  priority: 10,
  scope: { repository_ids: ['r1'], artifact_types: ['firmware'], tags: [] },
  steps: [{ scanner: 'Firmware SBOM Scanner', required: true, timeout_seconds: 600 }],
  execution: { max_concurrency: 2, failure_policy: 'fail_on_required', timeout_seconds: 1200 },
};

const systemWorkflow = {
  id: 'system:firmware',
  version: 0,
  system: true,
  name: 'System: firmware',
  description: 'Built-in workflow',
  enabled: true,
  priority: 1000,
  scope: { repository_ids: [], artifact_types: ['firmware'], tags: [] },
  steps: [{ scanner: 'Syft/Grype', required: false, timeout_seconds: 300 }],
  execution: { max_concurrency: 10, failure_policy: 'continue', timeout_seconds: 900 },
};

beforeEach(() => {
  vi.clearAllMocks();
  workflowService.scanners.mockResolvedValue(scanners);
  workflowService.catalog.mockResolvedValue({ scanners, vulnerabilityData: { available: true, built_at: '2026-12-19T04:00:00Z' } });
  repositoryAPI.listRepositories.mockResolvedValue({ repositories: [{ id: 'r1', name: 'firmware-releases' }] });
});

describe('workflow model', () => {
  it('round-trips a stored workflow and drops empty conditions when saving', () => {
    const def = toDefinition({ ...tenantWorkflow, steps: [{ scanner: 'Blint', when: { artifact_types: [] } }] });
    const clean = cleanDefinition({ ...def, scope: { ...def.scope, artifact_types: [' Firmware ', 'firmware'] } });
    expect(clean.steps[0].when).toBeUndefined();
    expect(clean.scope.artifact_types).toEqual(['firmware']);
    expect(clean.execution.failure_policy).toBe('fail_on_required');
  });

  it('copies a built-in workflow under a name the server accepts', () => {
    const copy = duplicateOf(systemWorkflow);
    expect(copy.name).toBe('firmware (copy)');
    expect(copy.enabled).toBe(false);
    expect(copy.priority).toBe(100);
    expect(validateDefinition(copy)).toEqual({});
  });

  it('finds the mistakes the server would reject', () => {
    const def = toDefinition(null);
    def.name = 'System thing';
    def.steps = [
      { scanner: 'Syft/Grype', required: false, timeout_seconds: 5 },
      { scanner: 'Syft/Grype', required: false, timeout_seconds: 300, when: { min_size_bytes: 10, max_size_bytes: 5 } },
      { scanner: 'Nessus', required: true, timeout_seconds: 300 },
    ];
    const errors = validateDefinition(def, new Set(['Syft/Grype']));
    expect(Object.keys(errors).sort()).toEqual([
      'name', 'steps[0].timeout_seconds', 'steps[1].scanner', 'steps[1].when', 'steps[2].scanner',
    ]);
  });

  it('describes scopes and maps server field errors', () => {
    expect(describeScope({})).toBe('All artifacts');
    expect(describeScope({ repository_ids: ['r1'], artifact_types: ['firmware'], tags: ['release'] }, { r1: 'fw' }))
      .toBe('fw · type firmware · tagged release');
    expect(fieldErrorMap([{ field: 'name', message: 'a' }, { field: 'name', message: 'b' }])).toEqual({ name: 'a' });
    expect(move([1, 2, 3], 0, 1)).toEqual([2, 1, 3]);
    expect(move([1, 2, 3], 2, 1)).toEqual([1, 2, 3]);
  });
});

describe('WorkflowsTab', () => {
  const renderTab = (props = {}) => {
    const onRefresh = vi.fn().mockResolvedValue();
    render(<WorkflowsTab workflows={[tenantWorkflow]} system={[systemWorkflow]} onRefresh={onRefresh} {...props} />);
    return onRefresh;
  };

  it('lists tenant workflows with their scope and keeps built-in ones read-only', async () => {
    renderTab();
    const mine = screen.getByRole('article', { name: 'Firmware release' });
    await waitFor(() => expect(within(mine).getByText(/firmware-releases · type firmware/)).toBeInTheDocument());
    expect(within(mine).getByRole('button', { name: 'Edit' })).toBeInTheDocument();
    expect(within(mine).getByText('v3 · priority 10')).toBeInTheDocument();

    const builtIn = screen.getByRole('article', { name: 'System: firmware' });
    expect(within(builtIn).getByText('Built-in')).toBeInTheDocument();
    expect(within(builtIn).queryByRole('button', { name: 'Edit' })).not.toBeInTheDocument();
    expect(within(builtIn).queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument();
    expect(within(builtIn).getByRole('button', { name: 'Duplicate' })).toBeInTheDocument();
  });

  it('creates a workflow from a built-in one', async () => {
    workflowService.create.mockResolvedValue({ ...tenantWorkflow, id: 'new' });
    const onRefresh = renderTab();
    fireEvent.click(within(screen.getByRole('article', { name: 'System: firmware' })).getByRole('button', { name: 'Duplicate' }));
    const dialog = await screen.findByRole('dialog', { name: 'New scan workflow' });
    expect(within(dialog).getByLabelText('Name')).toHaveValue('firmware (copy)');
    await waitFor(() => expect(within(dialog).getByLabelText('Scanner for step 1')).toHaveValue('Syft/Grype'));

    fireEvent.change(within(dialog).getByLabelText('Change note'), { target: { value: 'Copy for release gate' } });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Save workflow' }));
    await waitFor(() => expect(workflowService.create).toHaveBeenCalled());
    const [body, note] = workflowService.create.mock.calls[0];
    expect(body.name).toBe('firmware (copy)');
    expect(body.steps).toEqual([{ scanner: 'Syft/Grype', required: false, timeout_seconds: 300 }]);
    expect(note).toBe('Copy for release gate');
    await waitFor(() => expect(onRefresh).toHaveBeenCalled());
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('shows field errors before saving and does not call the server', async () => {
    renderTab();
    fireEvent.click(screen.getByRole('button', { name: /New workflow/ }));
    const dialog = await screen.findByRole('dialog', { name: 'New scan workflow' });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Save workflow' }));
    expect(await within(dialog).findByText('Give the workflow a name.')).toBeInTheDocument();
    expect(within(dialog).getByText('Add at least one scanner step.')).toBeInTheDocument();
    expect(workflowService.create).not.toHaveBeenCalled();
  });

  it('saves edits against the version that was opened and offers a reload on conflict', async () => {
    workflowService.update.mockRejectedValue(new WorkflowAPIError('Someone else changed this workflow.', 409));
    workflowService.get.mockResolvedValue({ ...tenantWorkflow, version: 4, name: 'Firmware release v4' });
    renderTab();
    fireEvent.click(within(screen.getByRole('article', { name: 'Firmware release' })).getByRole('button', { name: 'Edit' }));
    const dialog = await screen.findByRole('dialog', { name: 'Edit Firmware release' });
    await waitFor(() => expect(within(dialog).getByLabelText('Scanner for step 1')).toHaveValue('Firmware SBOM Scanner'));
    fireEvent.click(within(dialog).getByRole('button', { name: 'Save workflow' }));

    await waitFor(() => expect(workflowService.update).toHaveBeenCalled());
    expect(workflowService.update.mock.calls[0][0]).toBe(tenantWorkflow.id);
    expect(workflowService.update.mock.calls[0][1]).toBe(3);
    fireEvent.click(await within(dialog).findByRole('button', { name: 'Load the latest version' }));
    expect(await screen.findByRole('dialog', { name: 'Edit Firmware release v4' })).toBeInTheDocument();
  });

  it('dry runs a saved workflow on a chosen artifact', async () => {
    artifactAPI.fetchArtifacts.mockResolvedValue({
      artifacts: [{ id: 'a1', name: 'router-fw', version: '1.4', type: 'firmware', repository: 'firmware-releases' }],
    });
    workflowService.dryRunSaved.mockResolvedValue({
      artifact: { name: 'router-fw', version: '1.4', type: 'firmware' },
      in_scope: true,
      would_run: true,
      enabled: true,
      blocking: [],
      chosen: { id: tenantWorkflow.id, name: 'Firmware release', system: false },
      plan: [
        { scanner: 'Firmware SBOM Scanner', required: true, timeout_seconds: 600, outcome: 'run' },
        { scanner: 'Blint', required: false, timeout_seconds: 300, outcome: 'skipped', reason: 'artifact is larger than 1 GB' },
      ],
    });
    renderTab();
    fireEvent.click(within(screen.getByRole('article', { name: 'Firmware release' })).getByRole('button', { name: 'Dry run' }));
    const dialog = await screen.findByRole('dialog', { name: 'Firmware release: dry run' });
    fireEvent.change(within(dialog).getByLabelText('Artifact to dry run'), { target: { value: 'router' } });
    fireEvent.click(await within(dialog).findByRole('option', { name: /router-fw/ }, { timeout: 2000 }));
    fireEvent.click(within(dialog).getByRole('button', { name: 'Dry run' }));

    await waitFor(() => expect(workflowService.dryRunSaved).toHaveBeenCalledWith(tenantWorkflow.id, 'a1'));
    const result = await within(dialog).findByTestId('dry-run-result');
    expect(within(result).getByText(/next scan runs this workflow/)).toBeInTheDocument();
    expect(within(result).getByText('artifact is larger than 1 GB')).toBeInTheDocument();
  });

  it('explains when there are no tenant workflows yet', () => {
    renderTab({ workflows: [] });
    expect(screen.getByText(/every scan uses the built-in workflow for its type/)).toBeInTheDocument();
  });
});

describe('triggers and gates', () => {
  it('cleans gates for the API and leaves out off gates and empty limits', () => {
    const def = toDefinition(tenantWorkflow);
    def.triggers = { ...def.triggers, schedule: '  0  2 * * * ', on_new_vulnerability_data: true };
    def.gates = {
      download: { ...defaultGate('block'), max_critical: '0', max_high: '', max_scan_age_hours: '48' },
      promotion: { ...defaultGate('off') },
    };
    const clean = cleanDefinition(def);
    expect(clean.triggers).toEqual({ schedule: '0 2 * * *', on_new_vulnerability_data: true, latest_versions_only: true, max_artifacts_per_run: 200 });
    expect(clean.gates.promotion).toBeNull();
    expect(clean.gates.download).toEqual({
      mode: 'block', max_critical: 0, max_scan_age_hours: 48,
      block_on_scan_failure: true, block_unscanned: false, require_current_version: false,
    });
    expect(describeTriggers(clean.triggers)).toBe('Daily at 02:00 UTC · on new vulnerability data');
    expect(describeGate(clean.gates.download)).toBe('Blocks: ≤ 0 critical, scan must succeed, scan ≤ 48h old');
    expect(describeGate(null)).toBe('');
  });

  it('reads stored gates without inventing limits', () => {
    const def = toDefinition({ ...tenantWorkflow, gates: { download: { mode: 'warn', max_high: 3 } } });
    expect(def.gates.download.max_critical).toBeNull();
    expect(def.gates.download.max_high).toBe(3);
    expect(def.gates.promotion).toBeNull();
    expect(duplicateOf({ ...tenantWorkflow, triggers: { schedule: '0 2 * * *', on_new_vulnerability_data: true } }).triggers)
      .toMatchObject({ schedule: '', on_new_vulnerability_data: false });
  });

  it('catches malformed schedules and limits before saving', () => {
    const def = toDefinition(tenantWorkflow);
    def.triggers.schedule = '0 2 * *';
    def.triggers.max_artifacts_per_run = 0;
    def.gates.download = { ...defaultGate(), max_high: '-1', max_scan_age_hours: 9000 };
    expect(Object.keys(validateDefinition(def)).sort()).toEqual([
      'gates.download.max_high', 'gates.download.max_scan_age_hours', 'triggers.max_artifacts_per_run', 'triggers.schedule',
    ]);
    def.triggers.schedule = '@daily';
    expect(validateDefinition(def)['triggers.schedule']).toBeUndefined();
  });
});

describe('WorkflowsTab automation', () => {
  const automated = {
    ...tenantWorkflow,
    triggers: { schedule: '0 */6 * * *', on_new_vulnerability_data: true, latest_versions_only: true, max_artifacts_per_run: 50 },
    gates: { download: { mode: 'block', max_critical: 0 }, promotion: { mode: 'warn', require_current_version: true } },
  };
  const renderTab = () => {
    const onRefresh = vi.fn().mockResolvedValue();
    render(<WorkflowsTab workflows={[automated]} system={[systemWorkflow]} onRefresh={onRefresh} />);
  };

  it('summarises triggers and gates on the card', () => {
    renderTab();
    const card = screen.getByRole('article', { name: 'Firmware release' });
    expect(within(card).getByText(/Rescans Every 6 hours · on new vulnerability data/)).toBeInTheDocument();
    expect(within(card).getByText(/Download: Blocks: ≤ 0 critical/)).toBeInTheDocument();
    expect(within(card).getByText(/Promotion: Warns: scanned by current version/)).toBeInTheDocument();
  });

  it('runs a workflow now and lists its trigger runs', async () => {
    workflowService.run.mockResolvedValue({ status: 'started', max_artifacts: 50 });
    workflowService.runs.mockResolvedValue([
      { id: 'r1', trigger: 'vulnerability_data', workflow_version: 3, started_at: '2026-12-19T04:00:00Z', queued: 12, skipped: 3,
        status: 'partial', detail: 'the scan queue is full; the rest wait for the next run' },
    ]);
    renderTab();
    const card = screen.getByRole('article', { name: 'Firmware release' });
    fireEvent.click(within(card).getByRole('button', { name: 'Run now' }));
    expect(await screen.findByRole('status')).toHaveTextContent('Rescanning up to 50 artifacts covered by "Firmware release"');
    expect(workflowService.run).toHaveBeenCalledWith(tenantWorkflow.id);

    fireEvent.click(within(card).getByRole('button', { name: 'Trigger runs' }));
    const dialog = await screen.findByRole('dialog', { name: 'Firmware release: trigger runs' });
    expect(await within(dialog).findByText('New vulnerability data')).toBeInTheDocument();
    expect(within(dialog).getByText('partial')).toBeInTheDocument();
    expect(within(dialog).getByText(/scan queue is full/)).toBeInTheDocument();
  });

  it('cannot run a disabled workflow', () => {
    const onRefresh = vi.fn().mockResolvedValue();
    render(<WorkflowsTab workflows={[{ ...automated, enabled: false }]} system={[]} onRefresh={onRefresh} />);
    expect(within(screen.getByRole('article', { name: 'Firmware release' })).getByRole('button', { name: 'Run now' })).toBeDisabled();
  });

  it('saves a schedule and a download gate from the editor', async () => {
    workflowService.update.mockResolvedValue(automated);
    renderTab();
    fireEvent.click(within(screen.getByRole('article', { name: 'Firmware release' })).getByRole('button', { name: 'Edit' }));
    const dialog = await screen.findByRole('dialog', { name: 'Edit Firmware release' });
    expect(await within(dialog).findByText(/Current data built/)).toBeInTheDocument();
    fireEvent.change(within(dialog).getByLabelText('Scheduled rescan'), { target: { value: '0 2 * * *' } });
    fireEvent.change(within(dialog).getByLabelText('Promotion gate mode'), { target: { value: 'off' } });
    fireEvent.change(within(dialog).getByLabelText('High allowed', { selector: '#wf-gate-download-high' }), { target: { value: '5' } });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Save workflow' }));
    await waitFor(() => expect(workflowService.update).toHaveBeenCalled());
    const body = workflowService.update.mock.calls[0][2];
    expect(body.triggers.schedule).toBe('0 2 * * *');
    expect(body.gates.download).toMatchObject({ mode: 'block', max_critical: 0, max_high: 5 });
    expect(body.gates.promotion).toBeNull();
  });

  it('shows what the gates decide in a dry run', async () => {
    artifactAPI.fetchArtifacts.mockResolvedValue({
      artifacts: [{ id: 'a1', name: 'router-fw', version: '1.4', type: 'firmware', repository: 'firmware-releases' }],
    });
    workflowService.dryRunSaved.mockResolvedValue({
      artifact: { name: 'router-fw', version: '1.4', type: 'firmware' },
      in_scope: true, would_run: true, enabled: true, blocking: [], plan: [],
      chosen: { id: tenantWorkflow.id, name: 'Firmware release', system: false },
      gates: [
        { kind: 'download', mode: 'block', passed: false, blocked: true, reasons: ['2 critical vulnerabilities (allowed: 0)'] },
        { kind: 'promotion', mode: 'warn', passed: true, blocked: false },
      ],
    });
    renderTab();
    fireEvent.click(within(screen.getByRole('article', { name: 'Firmware release' })).getByRole('button', { name: 'Dry run' }));
    const dialog = await screen.findByRole('dialog', { name: 'Firmware release: dry run' });
    fireEvent.change(within(dialog).getByLabelText('Artifact to dry run'), { target: { value: 'router' } });
    fireEvent.click(await within(dialog).findByRole('option', { name: /router-fw/ }, { timeout: 2000 }));
    fireEvent.click(within(dialog).getByRole('button', { name: 'Dry run' }));
    const gates = await within(dialog).findByRole('list', { name: 'Gate results' });
    expect(within(gates).getByText(/download gate blocked/i)).toBeInTheDocument();
    expect(within(gates).getByText(/2 critical vulnerabilities/)).toBeInTheDocument();
    expect(within(gates).getByText(/promotion gate passes/i)).toBeInTheDocument();
  });
});
