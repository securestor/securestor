// Pure helpers for editing scan workflows. Limits mirror
// internal/scanworkflow/workflow.go; the server checks them again.

export const LIMITS = {
  maxSteps: 20,
  maxConcurrency: 8,
  minTimeout: 30,
  maxTimeout: 7200,
  maxPriority: 1000,
};

export const FAILURE_POLICIES = [
  { value: 'continue', label: 'Report failures, keep the scan', hint: 'A scanner that fails is recorded on the scan; the others still count.' },
  { value: 'fail_on_required', label: 'Fail the scan if a required step fails', hint: 'Required steps must be installed and succeed, or the whole scan fails.' },
];

export const OUTCOME_LABELS = {
  run: 'Runs',
  skipped: 'Skipped',
  unavailable: 'Not installed',
};

const MB = 1024 * 1024;

export const emptyStep = (scanner = '') => ({ scanner, required: false, timeout_seconds: 300, when: null });

export const emptyTriggers = () => ({
  schedule: '',
  on_new_vulnerability_data: false,
  latest_versions_only: true,
  max_artifacts_per_run: 200,
});

/** A gate with the settings most teams start from. */
export const defaultGate = (mode = 'block') => ({
  mode,
  max_critical: 0,
  max_high: null,
  block_on_scan_failure: true,
  block_unscanned: false,
  max_scan_age_hours: 0,
  require_current_version: false,
});

export const emptyDefinition = () => ({
  name: '',
  description: '',
  enabled: true,
  priority: 100,
  scope: { repository_ids: [], artifact_types: [], tags: [] },
  steps: [],
  execution: { max_concurrency: 4, failure_policy: 'continue', timeout_seconds: 900 },
  triggers: emptyTriggers(),
  gates: { download: null, promotion: null },
});

const list = (v) => (Array.isArray(v) ? [...v] : []);

/** The editable definition of a stored or built-in workflow. */
export const toDefinition = (workflow) => {
  const base = emptyDefinition();
  if (!workflow) return base;
  return {
    name: workflow.name || '',
    description: workflow.description || '',
    enabled: workflow.enabled !== false,
    priority: Number.isFinite(workflow.priority) ? workflow.priority : base.priority,
    scope: {
      repository_ids: list(workflow.scope?.repository_ids),
      artifact_types: list(workflow.scope?.artifact_types),
      tags: list(workflow.scope?.tags),
    },
    steps: list(workflow.steps).map((s) => ({
      scanner: s.scanner,
      required: !!s.required,
      timeout_seconds: s.timeout_seconds || 300,
      when: s.when ? { ...s.when, artifact_types: list(s.when.artifact_types) } : null,
    })),
    execution: { ...base.execution, ...(workflow.execution || {}) },
    triggers: { ...base.triggers, ...(workflow.triggers || {}) },
    gates: {
      download: workflow.gates?.download ? { ...defaultGate(), max_critical: null, ...workflow.gates.download } : null,
      promotion: workflow.gates?.promotion ? { ...defaultGate(), max_critical: null, ...workflow.gates.promotion } : null,
    },
  };
};

/** A tenant-owned copy of a workflow, as a starting point. */
export const duplicateOf = (workflow) => {
  const def = toDefinition(workflow);
  const name = (workflow?.name || 'Workflow').replace(/^system:\s*/i, '');
  def.name = `${name} (copy)`.slice(0, 100);
  def.priority = workflow?.system ? 100 : def.priority;
  def.enabled = false;
  def.triggers = { ...def.triggers, schedule: '', on_new_vulnerability_data: false };
  // Built-in workflows run every scanner at once; tenant workflows are capped.
  def.execution.max_concurrency = Math.min(Number(def.execution.max_concurrency) || 4, LIMITS.maxConcurrency);
  if (workflow?.system) def.description = `Copied from the built-in ${name} workflow.`;
  return def;
};

/** Removes empty conditions and blank list entries before saving. */
export const cleanDefinition = (def) => {
  const tidy = (values, lower = false) => [
    ...new Set(list(values).map((v) => (lower ? String(v).trim().toLowerCase() : String(v).trim())).filter(Boolean)),
  ];
  return {
    ...def,
    name: def.name.trim(),
    description: def.description.trim(),
    priority: Number(def.priority),
    scope: {
      repository_ids: tidy(def.scope.repository_ids),
      artifact_types: tidy(def.scope.artifact_types, true),
      tags: tidy(def.scope.tags),
    },
    steps: def.steps.map((s) => {
      const when = s.when || {};
      const cond = {
        artifact_types: tidy(when.artifact_types, true),
        min_size_bytes: Number(when.min_size_bytes) || 0,
        max_size_bytes: Number(when.max_size_bytes) || 0,
        filename_pattern: (when.filename_pattern || '').trim(),
      };
      const empty = !cond.artifact_types.length && !cond.min_size_bytes && !cond.max_size_bytes && !cond.filename_pattern;
      return { scanner: s.scanner, required: !!s.required, timeout_seconds: Number(s.timeout_seconds), ...(empty ? {} : { when: cond }) };
    }),
    execution: {
      max_concurrency: Number(def.execution.max_concurrency),
      failure_policy: def.execution.failure_policy,
      timeout_seconds: Number(def.execution.timeout_seconds),
    },
    triggers: cleanTriggers(def.triggers),
    gates: { download: cleanGate(def.gates?.download), promotion: cleanGate(def.gates?.promotion) },
  };
};

const optionalCount = (v) => (v === null || v === undefined || v === '' ? null : Number(v));

const cleanTriggers = (t = emptyTriggers()) => ({
  schedule: (t.schedule || '').trim().split(/\s+/).filter(Boolean).join(' '),
  on_new_vulnerability_data: !!t.on_new_vulnerability_data,
  latest_versions_only: !!t.latest_versions_only,
  max_artifacts_per_run: Number(t.max_artifacts_per_run) || 200,
});

/** A gate as the API takes it; off gates are left out. */
const cleanGate = (g) => {
  if (!g || !g.mode || g.mode === 'off') return null;
  const out = {
    mode: g.mode,
    block_on_scan_failure: !!g.block_on_scan_failure,
    block_unscanned: !!g.block_unscanned,
    require_current_version: !!g.require_current_version,
  };
  const critical = optionalCount(g.max_critical);
  const high = optionalCount(g.max_high);
  if (critical !== null) out.max_critical = critical;
  if (high !== null) out.max_high = high;
  if (Number(g.max_scan_age_hours) > 0) out.max_scan_age_hours = Number(g.max_scan_age_hours);
  return out;
};

export const SCHEDULE_PRESETS = [
  { value: '', label: 'No schedule' },
  { value: '0 2 * * *', label: 'Daily at 02:00 UTC' },
  { value: '0 */6 * * *', label: 'Every 6 hours' },
  { value: '0 3 * * 0', label: 'Weekly, Sunday 03:00 UTC' },
  { value: '0 4 1 * *', label: 'Monthly, 1st at 04:00 UTC' },
];

export const GATE_MODES = [
  { value: 'off', label: 'Off' },
  { value: 'warn', label: 'Warn: allow and report' },
  { value: 'block', label: 'Block' },
];

/** One line describing a workflow's triggers, or '' when none is set. */
export const describeTriggers = (t) => {
  if (!t) return '';
  const parts = [];
  if (t.schedule) parts.push(SCHEDULE_PRESETS.find((p) => p.value === t.schedule)?.label || `cron ${t.schedule}`);
  if (t.on_new_vulnerability_data) parts.push('on new vulnerability data');
  return parts.join(' · ');
};

/** One line describing a gate, or '' when it is off. */
export const describeGate = (g) => {
  if (!g || !g.mode || g.mode === 'off') return '';
  const parts = [];
  if (g.max_critical !== null && g.max_critical !== undefined) parts.push(`≤ ${g.max_critical} critical`);
  if (g.max_high !== null && g.max_high !== undefined) parts.push(`≤ ${g.max_high} high`);
  if (g.block_on_scan_failure) parts.push('scan must succeed');
  if (g.block_unscanned) parts.push('must be scanned');
  if (g.max_scan_age_hours) parts.push(`scan ≤ ${g.max_scan_age_hours}h old`);
  if (g.require_current_version) parts.push('scanned by current version');
  return `${g.mode === 'block' ? 'Blocks' : 'Warns'}${parts.length ? `: ${parts.join(', ')}` : ''}`;
};

const inRange = (v, lo, hi) => Number.isInteger(Number(v)) && Number(v) >= lo && Number(v) <= hi;

/**
 * Checks a definition before it is sent, so most mistakes show at once.
 * Returns { field: message } with the server's field names.
 */
export const validateDefinition = (def, installed = null) => {
  const errors = {};
  if (!def.name.trim()) errors.name = 'Give the workflow a name.';
  else if (/^system/i.test(def.name.trim())) errors.name = 'Names starting with "system" are reserved for built-in workflows.';
  if (!inRange(def.priority, 0, LIMITS.maxPriority)) errors.priority = `Priority is a whole number from 0 to ${LIMITS.maxPriority}.`;
  if (!def.steps.length) errors.steps = 'Add at least one scanner step.';
  if (def.steps.length > LIMITS.maxSteps) errors.steps = `A workflow has at most ${LIMITS.maxSteps} steps.`;
  const seen = new Set();
  def.steps.forEach((s, i) => {
    if (!s.scanner) errors[`steps[${i}].scanner`] = 'Choose a scanner.';
    else if (seen.has(s.scanner)) errors[`steps[${i}].scanner`] = 'This scanner is already a step.';
    else if (installed && !installed.has(s.scanner)) errors[`steps[${i}].scanner`] = 'This scanner is not installed on the server.';
    seen.add(s.scanner);
    if (!inRange(s.timeout_seconds, LIMITS.minTimeout, LIMITS.maxTimeout)) {
      errors[`steps[${i}].timeout_seconds`] = `Timeout is ${LIMITS.minTimeout}–${LIMITS.maxTimeout} seconds.`;
    }
    const w = s.when;
    if (w && Number(w.min_size_bytes) && Number(w.max_size_bytes) && Number(w.min_size_bytes) > Number(w.max_size_bytes)) {
      errors[`steps[${i}].when`] = 'The minimum size is larger than the maximum.';
    }
  });
  if (!inRange(def.execution.max_concurrency, 1, LIMITS.maxConcurrency)) {
    errors['execution.max_concurrency'] = `Run 1–${LIMITS.maxConcurrency} scanners at once.`;
  }
  if (!inRange(def.execution.timeout_seconds, LIMITS.minTimeout, LIMITS.maxTimeout)) {
    errors['execution.timeout_seconds'] = `Timeout is ${LIMITS.minTimeout}–${LIMITS.maxTimeout} seconds.`;
  }
  const t = def.triggers || {};
  const schedule = (t.schedule || '').trim();
  if (schedule && !schedule.startsWith('@') && schedule.split(/\s+/).length !== 5) {
    errors['triggers.schedule'] = 'Use five fields: minute hour day month weekday (UTC).';
  }
  if (!inRange(t.max_artifacts_per_run ?? 200, 1, 5000)) {
    errors['triggers.max_artifacts_per_run'] = 'Rescan 1–5000 artifacts per run.';
  }
  ['download', 'promotion'].forEach((kind) => {
    const g = def.gates?.[kind];
    if (!g || g.mode === 'off') return;
    ['max_critical', 'max_high'].forEach((f) => {
      const v = optionalCount(g[f]);
      if (v !== null && !inRange(v, 0, 1000000)) errors[`gates.${kind}.${f}`] = 'Use a whole number, or leave empty for no limit.';
    });
    if (!inRange(g.max_scan_age_hours || 0, 0, 8760)) errors[`gates.${kind}.max_scan_age_hours`] = 'Use 0–8760 hours (0: any age).';
  });
  return errors;
};

/** Server field errors ([{field, message}]) as { field: message }. */
export const fieldErrorMap = (fields = []) =>
  fields.reduce((acc, f) => ({ ...acc, [f.field]: acc[f.field] || f.message }), {});

export const bytesToMB = (bytes) => (bytes ? Math.round((bytes / MB) * 100) / 100 : '');
export const mbToBytes = (mb) => (mb === '' || mb === null || mb === undefined ? 0 : Math.round(Number(mb) * MB));

/** One line describing which artifacts a scope covers. */
export const describeScope = (scope = {}, repositoryNames = {}) => {
  const parts = [];
  const repos = list(scope.repository_ids);
  if (repos.length) parts.push(`${repos.map((id) => repositoryNames[id] || 'unknown repository').join(', ')}`);
  if (list(scope.artifact_types).length) parts.push(`type ${scope.artifact_types.join(' or ')}`);
  if (list(scope.tags).length) parts.push(`tagged ${scope.tags.join(' or ')}`);
  return parts.length ? parts.join(' · ') : 'All artifacts';
};

/** One line describing when a step runs. */
export const describeCondition = (when) => {
  if (!when) return '';
  const parts = [];
  if (list(when.artifact_types).length) parts.push(`type ${when.artifact_types.join('/')}`);
  if (when.min_size_bytes) parts.push(`≥ ${bytesToMB(when.min_size_bytes)} MB`);
  if (when.max_size_bytes) parts.push(`≤ ${bytesToMB(when.max_size_bytes)} MB`);
  if (when.filename_pattern) parts.push(`file ${when.filename_pattern}`);
  return parts.length ? `only when ${parts.join(', ')}` : '';
};

/** Moves item i of arr by delta, returning a new array. */
export const move = (arr, i, delta) => {
  const j = i + delta;
  if (j < 0 || j >= arr.length) return arr;
  const out = [...arr];
  [out[i], out[j]] = [out[j], out[i]];
  return out;
};
