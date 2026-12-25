import { api } from '../../services/api';

// Lifecycles (the stages a build is promoted through) and promotions.
//   GET            /projects, /lifecycles, /lifecycles/:l, /lifecycles/:l/board   any user
//   POST/PUT/DELETE /lifecycles…                                          artifact admins
//   POST           /builds/:id/promote, /promotions/:id/cancel           uploaders (and the stage's promoter group)
//   POST           /promotions/:id/approvals                             the stage's approvers
//   GET            /promotions/:id/proof, /promotions/keys, /builds/:id/evidence   who may see all of the build's artifacts
//   GET            /lifecycles/:l/stages/:s/publications                  any user
//   POST           /lifecycles/:l/stages/:s/publications/retry          uploaders
//   POST           /embedded/ota/releases/:id/rollout                    administrators
//   GET            /teams, /teams/:id                                    any user
//   POST/PUT/DELETE /teams…                                               artifact admins
//   POST           /lifecycles/:l/stages/:s/rollback                     release managers, promoter group

const enc = encodeURIComponent;
export const PROJECTS_PAGE = 50;
export const HISTORY_PAGE = 50;
export const APPROVALS_PAGE = 50;
export const BOARD_HISTORY = 25; // decided promotions on the board

export const lifecyclesService = {
  list: () => api.get('/lifecycles').then((d) => d.lifecycles || []),
  get: (id) => api.get(`/lifecycles/${enc(id)}`).then((d) => d.lifecycle),
  create: (input) => api.post('/lifecycles', input).then((d) => d.lifecycle),
  update: (id, input) => api.put(`/lifecycles/${enc(id)}`, input).then((d) => d.lifecycle),
  remove: (id) => api.delete(`/lifecycles/${enc(id)}`),
  // project: a build name, to see one of the projects that share the lifecycle
  board: (id, project) => api.get(`/lifecycles/${enc(id)}/board${project ? `?build=${enc(project)}` : ''}`).then((d) => d.board),

  // Where each project (build name) is: { projects, total }
  projects: ({ q, lifecycle, team, status, limit = PROJECTS_PAGE, offset = 0 } = {}) => {
    const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
    if (q) params.set('q', q);
    if (lifecycle) params.set('lifecycle', lifecycle);
    if (team) params.set('team', team);
    if (status) params.set('status', status);
    return api.get(`/projects?${params}`).then((d) => ({ projects: d.projects || [], total: d.total || 0 }));
  },
  // Decided promotions older than the one with the ID before.
  history: ({ lifecycleId, project, before }) => {
    const params = new URLSearchParams({ status: 'decided', lifecycle_id: lifecycleId, before, limit: String(HISTORY_PAGE) });
    if (project) params.set('build', project);
    return api.get(`/promotions?${params}`).then((d) => d.promotions || []);
  },

  check: (buildId, stage) => api.get(`/builds/${enc(buildId)}/promotion-check?stage=${enc(stage)}`),
  // The server answers 409 when the promotion failed; the promotion is in the body.
  promote: (buildId, input) => api.post(`/builds/${enc(buildId)}/promote`, input).then((d) => d.promotion),
  rollback: (lifecycle, stage, input) => api.post(`/lifecycles/${enc(lifecycle)}/stages/${enc(stage)}/rollback`, input).then((d) => d.promotion),
  // What waits for my approval, the longest waiting first: { promotions, total }
  awaitingMe: ({ q, limit = APPROVALS_PAGE, offset = 0 } = {}) => {
    const params = new URLSearchParams({ awaiting: 'me', limit: String(limit), offset: String(offset) });
    if (q) params.set('q', q);
    return api.get(`/promotions?${params}`).then((d) => ({ promotions: d.promotions || [], total: d.total || 0 }));
  },
  decide: (id, decision, comment) => api.post(`/promotions/${enc(id)}/approvals`, { decision, comment }).then((d) => d.promotion),
  cancel: (id) => api.post(`/promotions/${enc(id)}/cancel`, {}).then((d) => d.promotion),
  // Signed proof that a build entered a stage, and the keys that verify proofs
  downloadProof: (id) => api.download(`/promotions/${enc(id)}/proof`, 'promotion-proof.json'),
  downloadProofKeys: () => api.download('/promotions/keys?format=pem', 'securestor-promotion-keys.pem'),

  // What became of the builds in a stage: product releases and device updates
  publications: (lifecycle, stage) => api.get(`/lifecycles/${enc(lifecycle)}/stages/${enc(stage)}/publications`).then((d) => d.publications || []),
  retryPublication: (lifecycle, stage, project) => api.post(`/lifecycles/${enc(lifecycle)}/stages/${enc(stage)}/publications/retry`, { project }),
  rollout: (releaseId, action, percentage) => api.post(`/embedded/ota/releases/${enc(releaseId)}/rollout`, percentage ? { action, percentage } : { action }),

  teams: () => api.get('/teams').then((d) => d.teams || []),
  team: (id) => api.get(`/teams/${enc(id)}`).then((d) => d.team),
  saveTeam: (id, input) => (id ? api.put(`/teams/${enc(id)}`, input) : api.post('/teams', input)).then((d) => d.team),
  removeTeam: (id) => api.delete(`/teams/${enc(id)}`),
  setTeamProjects: (id, change) => api.put(`/teams/${enc(id)}/projects`, change).then((d) => d.team),

  groups: () => api.get('/groups').then((d) => d.groups || []),
};

export const REQUIREMENTS = [
  { id: 'signature', label: 'Signed' },
  { id: 'sbom', label: 'Has an SBOM' },
  { id: 'provenance', label: 'Has provenance' },
  { id: 'ci', label: 'Built by a CI-verified pipeline' },
];

export const ROLLOUT_LABELS = {
  draft: 'not started',
  rolling_out: 'rolling out to',
  paused: 'paused at',
  completed: 'on offer to all devices',
  superseded: 'replaced by a newer version',
  rolled_back: 'stopped',
};

// What an administrator can do with a rollout. Stopping it for good is a rollback of
// the stage.
export const rolloutActions = (status) => ({
  draft: ['start'],
  rolling_out: ['set_percentage', 'pause', 'complete'],
  paused: ['resume'],
}[status] || []);

export const CHECK_STYLES = {
  pass: 'text-emerald-700 dark:text-emerald-300',
  warn: 'text-amber-700 dark:text-amber-300',
  pending: 'text-blue-700 dark:text-blue-300',
  fail: 'text-red-700 dark:text-red-300',
  overridden: 'text-purple-700 dark:text-purple-300',
  recorded: 'text-gray-500 dark:text-gray-400',
};

export const PROMOTION_STYLES = {
  promoted: 'bg-green-100 text-green-800 dark:bg-green-900/40 dark:text-green-200',
  pending: 'bg-blue-100 text-blue-800 dark:bg-blue-900/40 dark:text-blue-200',
  failed: 'bg-red-100 text-red-800 dark:bg-red-900/40 dark:text-red-200',
  rejected: 'bg-red-100 text-red-800 dark:bg-red-900/40 dark:text-red-200',
  cancelled: 'bg-gray-100 text-gray-700 dark:bg-gray-700 dark:text-gray-200',
};

// A new stage after the last one.
export const newStage = (stages) => ({
  name: '',
  upstream: stages.length ? [stages[stages.length - 1].name].filter(Boolean) : [],
  upstream_mode: 'all',
  requirements: [],
  min_soak_seconds: 0,
  approvals: 0,
  approver_group_id: '',
  promoter_group_id: '',
  separate_duties: true,
  auto_promote: false,
  team_approves: false,
  team_promotes: false,
  product_release: false,
  ota_channel: '',
  ota_start_percentage: 0,
});

export const stageInputOf = (s) => ({
  name: s.name,
  upstream: s.upstream || [],
  upstream_mode: s.upstream_mode || 'all',
  requirements: s.requirements || [],
  min_soak_seconds: s.min_soak_seconds || 0,
  approvals: s.approvals || 0,
  approver_group_id: s.approver_group?.id || '',
  promoter_group_id: s.promoter_group?.id || '',
  separate_duties: s.separate_duties !== false,
  auto_promote: !!s.auto_promote,
  team_approves: !!s.team_approves,
  team_promotes: !!s.team_promotes,
  product_release: !!s.product_release,
  ota_channel: s.ota_channel || '',
  ota_start_percentage: s.ota_start_percentage || 0,
});

// The body the server expects: empty group IDs are null, numbers are numbers.
export const lifecycleBody = (form) => ({
  name: form.name.trim(),
  description: form.description.trim(),
  stages: form.stages.map((s) => ({
    ...s,
    name: s.name.trim(),
    min_soak_seconds: Number(s.min_soak_seconds) || 0,
    approvals: Number(s.approvals) || 0,
    ota_channel: (s.ota_channel || '').trim(),
    ota_start_percentage: Number(s.ota_start_percentage) || 0,
    approver_group_id: s.approver_group_id || null,
    promoter_group_id: s.promoter_group_id || null,
  })),
});

export function soakLabel(seconds) {
  if (!seconds) return '';
  if (seconds % 86400 === 0) return `${seconds / 86400} d`;
  if (seconds % 3600 === 0) return `${seconds / 3600} h`;
  return `${Math.round(seconds / 60)} min`;
}

// ---- presentation helpers -----------------------------------------------------

// How many promotions wait at a stage; the board lists the newest ones.
export const waitingCount = (column) => column.pending_count ?? column.pending.length;

export const buildLabel = (b) => `${b.name} #${b.number}`;

// The next stage a build has not reached, in lifecycle order.
export const nextStageFor = (lifecycle, build) => lifecycle.stages.find((s) => !build.stages.includes(s.name)) || null;

const CHECK_LABELS = {
  lifecycle: 'Lifecycle',
  build: 'CI build',
  upstream: 'Earlier stages',
  soak: 'Soak time',
  approvals: 'Approvals',
  artifacts: 'Artifacts',
  expired: 'Expired',
  superseded: 'Superseded',
  rollback: 'Rollback',
};

export const checkLabel = (name) => {
  if (name.startsWith('policy: ')) return `Policy · ${name.slice(8)}`;
  if (name.startsWith('organization policy: ')) return `Organization policy · ${name.slice(21)}`;
  if (name.startsWith('rollout: ')) return `Devices with it in ${name.slice(9)}`;
  return CHECK_LABELS[name] || name;
};

const requirementLabel = (id) => REQUIREMENTS.find((r) => r.id === id)?.label || id;

// Who decides; "or" names who does for projects without a team.
const approversOf = (stage) => {
  const group = stage.approver_group?.name || 'administrators';
  return stage.team_approves ? `the project's team, or ${group}` : group;
};
const promotersOf = (stage) => {
  if (stage.team_promotes) return `the project's team, or ${stage.promoter_group?.name || 'administrators'}`;
  return stage.promoter_group?.name || 'anyone who may upload';
};

// The rules of a stage's entry gate, one line each. The upstream rule is left
// out when it is only "the stage before", which the track already shows.
export function gateRules(stage, previousName, { full = false } = {}) {
  const rules = [];
  const up = stage.upstream || [];
  if (up.length && (full || !(up.length === 1 && up[0] === previousName))) {
    rules.push({ kind: 'after', label: `After ${up.join(stage.upstream_mode === 'any' ? ' or ' : ' and ')}` });
  }
  if (stage.requirements?.length) rules.push({ kind: 'require', label: stage.requirements.map(requirementLabel).join(', ') });
  if (stage.approvals) {
    rules.push({
      kind: 'approval',
      label: `${stage.approvals} approval${stage.approvals > 1 ? 's' : ''} · ${approversOf(stage)}`,
    });
  }
  if (stage.min_soak_seconds) rules.push({ kind: 'soak', label: `Soak ${soakLabel(stage.min_soak_seconds)}` });
  if (stage.auto_promote) rules.push({ kind: 'auto', label: 'Promotes automatically' });
  if (full) {
    rules.push({ kind: 'promoter', label: `Promoted by ${promotersOf(stage)}` });
    if (stage.approvals) {
      rules.push({ kind: 'duties', label: stage.separate_duties ? 'Approvers cannot approve their own builds' : 'Approvers may approve their own builds' });
    }
  }
  return rules;
}

// What happens to a build that enters.
export function handsOn(stage) {
  const out = [];
  if (stage.product_release) out.push("Makes a release of the project's product");
  if (stage.ota_channel) {
    out.push(`Updates devices in channel ${stage.ota_channel}, ${stage.ota_start_percentage ? `starting with ${stage.ota_start_percentage}%` : 'when an administrator starts it'}`);
  }
  return out;
}

// One line, for titles and tooltips.
export const gateSummary = (stage) => gateRules(stage, null, { full: false }).map((r) => r.label).join(' · ') || 'No checks';

// What a gate check or promotion means for the person about to promote.
export const VERDICTS = {
  promoted: { title: 'Ready to promote', tone: 'emerald', text: 'Every check passes. The build moves to the stage straight away.' },
  pending: { title: 'Will wait at the gate', tone: 'blue', text: 'The promotion is recorded and completes when the waiting checks pass.' },
  failed: { title: 'Blocked by the gate', tone: 'red', text: 'Fix the failed checks first. Administrators can override them with a reason.' },
};

export function ago(t, now = Date.now()) {
  if (!t) return '';
  const s = Math.max(0, Math.round((now - new Date(t).getTime()) / 1000));
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

// A starting point for a new lifecycle: the common three-stage path.
export const lifecycleTemplate = () => ({
  name: '',
  description: '',
  stages: [
    { ...newStage([]), name: 'dev', auto_promote: true },
    { ...newStage([]), name: 'qa', upstream: ['dev'], approvals: 1 },
    { ...newStage([]), name: 'release', upstream: ['qa'], approvals: 1, requirements: ['sbom', 'signature'] },
  ],
});
