import { api } from '../../services/api';

// CI builds and CI trust policies.
//   GET  /builds, /builds/names, /builds/:id   any user
//   GET  /artifacts/:id/builds                 any user
//   GET  /builds/:id/releases                  any user
//   GET  /builds/:id/evidence                  who may see all of its artifacts
//   /ci/trust-policies*                        tenant admins

const enc = encodeURIComponent;

export const buildsService = {
  list: ({ name, status, verified, limit = 50, offset = 0 } = {}) => {
    const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
    if (name) params.set('name', name);
    if (status) params.set('status', status);
    if (verified === true || verified === false) params.set('verified', String(verified));
    return api.get(`/builds?${params}`).then((d) => ({ builds: d.builds || [], total: d.total || 0 }));
  },
  // Where it went: { products, rollouts }
  releases: (id) => api.get(`/builds/${enc(id)}/releases`),
  downloadEvidence: (id) => api.download(`/builds/${enc(id)}/evidence`, 'build-evidence.zip'),
  names: () => api.get('/builds/names').then((d) => d.names || []),
  get: (id) => api.get(`/builds/${enc(id)}`).then((d) => d.build),
  forArtifact: (id) => api.get(`/artifacts/${enc(id)}/builds`).then((d) => d.builds || []),

  policies: () => api.get('/ci/trust-policies').then((d) => d.policies || []),
  createPolicy: (input) => api.post('/ci/trust-policies', input).then((d) => d.policy),
  updatePolicy: (id, input) => api.put(`/ci/trust-policies/${enc(id)}`, input).then((d) => d.policy),
  deletePolicy: (id) => api.delete(`/ci/trust-policies/${enc(id)}`),
};

// Per CI system: its issuer (a template where it names the organization),
// the claims a policy should pin, and how a job gets its token. The first
// rule is the identity claim the server requires.
export const PROVIDERS = {
  github: {
    label: 'GitHub Actions',
    issuer: 'https://token.actions.githubusercontent.com',
    rules: [
      { claim: 'repository', placeholder: 'my-org/firmware' },
      { claim: 'ref', placeholder: 'refs/heads/main' },
    ],
  },
  gitlab: {
    label: 'GitLab CI',
    issuer: 'https://gitlab.com',
    rules: [
      { claim: 'project_path', placeholder: 'my-group/firmware' },
      { claim: 'ref', placeholder: 'main' },
    ],
  },
  bitbucket: {
    label: 'Bitbucket Pipelines',
    issuer: 'https://api.bitbucket.org/2.0/workspaces/WORKSPACE/pipelines-config/identity/oidc',
    issuerHint: 'Repository settings → OpenID Connect shows the identity provider URL of your workspace.',
    rules: [
      { claim: 'repositoryUuid', placeholder: '{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}' },
      { claim: 'branchName', placeholder: 'main' },
    ],
  },
  azure_devops: {
    label: 'Azure DevOps',
    issuer: 'https://vstoken.dev.azure.com/ORGANIZATION_ID',
    issuerHint: 'The issuer of the workload identity federation service connection (Entra ID issuers work too).',
    rules: [{ claim: 'sub', placeholder: 'sc://my-org/my-project/securestor' }],
    note: 'Azure DevOps tokens name the service connection only: the commit and branch come from the pipeline, not the token.',
  },
  jenkins: {
    label: 'Jenkins',
    issuer: 'https://jenkins.example.com/oidc',
    issuerHint: 'The issuer of the Jenkins OpenID Connect Provider plugin credential.',
    rules: [{ claim: 'sub', placeholder: 'https://jenkins.example.com/job/firmware/' }],
  },
  circleci: {
    label: 'CircleCI',
    issuer: 'https://oidc.circleci.com/org/ORGANIZATION_ID',
    issuerHint: 'Organization settings → Overview shows the organization ID.',
    rules: [
      { claim: 'oidc.circleci.com/project-id', placeholder: 'project UUID' },
      { claim: 'oidc.circleci.com/vcs-ref', placeholder: 'refs/heads/main' },
    ],
  },
  buildkite: {
    label: 'Buildkite',
    issuer: 'https://agent.buildkite.com',
    rules: [
      { claim: 'organization_slug', placeholder: 'my-org' },
      { claim: 'pipeline_slug', placeholder: 'firmware' },
      { claim: 'build_branch', placeholder: 'main' },
    ],
  },
  generic: {
    label: 'Other OIDC issuer',
    issuer: '',
    rules: [{ claim: 'sub', placeholder: 'exact subject, or a pattern with *' }],
  },
};

// How a job of each CI system signs in and starts a build.
export function setupSnippet(policy, origin, tenant) {
  const env = (indent, sep = ': ') => `${indent}SECURESTOR_URL${sep}${origin}\n${indent}SECURESTOR_TENANT${sep}${tenant}`;
  const start = (number) => `securestor-cli ci login --audience ${policy.audience} && securestor-cli build start ${policy.name} "${number}"`;
  switch (policy.provider) {
    case 'gitlab':
      return `job:\n  id_tokens:\n    SECURESTOR_ID_TOKEN:\n      aud: ${policy.audience}\n  script:\n    - ${start('$CI_PIPELINE_IID')}\n  variables:\n${env('    ')}`;
    case 'bitbucket':
      return `pipelines:\n  default:\n    - step:\n        oidc: true   # BITBUCKET_STEP_OIDC_TOKEN\n        script:\n          - export SECURESTOR_URL=${origin} SECURESTOR_TENANT=${tenant}\n          - ${start('$BITBUCKET_BUILD_NUMBER')}`
        + (policy.audience !== 'securestor' ? '' : '\n# Bitbucket sets the audience to your workspace: set the policy audience to it, or add\n#   oidc:\n#     audiences: [securestor]');
    case 'azure_devops':
      return `steps:\n  - script: ${start('$(Build.BuildNumber)')}\n    env:\n      SYSTEM_ACCESSTOKEN: $(System.AccessToken)\n      SECURESTOR_SERVICE_CONNECTION_ID: <service connection ID>\n${env('      ')}`;
    case 'jenkins':
      return `withCredentials([string(credentialsId: 'securestor-id-token', variable: 'SECURESTOR_ID_TOKEN')]) {\n  withEnv(['SECURESTOR_URL=${origin}', 'SECURESTOR_TENANT=${tenant}']) {\n    sh '${start('$BUILD_NUMBER')}'\n  }\n}\n// securestor-id-token: an "OpenID Connect id token" credential with audience ${policy.audience}`;
    case 'circleci':
      return `jobs:\n  build:\n    environment:\n${env('      ')}\n    steps:\n      - run: ${start('$CIRCLE_PIPELINE_NUMBER')}\n# The job needs a context for CIRCLE_OIDC_TOKEN_V2; the CLI asks the circleci tool for audience ${policy.audience}`;
    case 'buildkite':
      return `steps:\n  - command: ${start('$BUILDKITE_BUILD_NUMBER')}\n    env:\n${env('      ')}`;
    case 'github':
      return `permissions:\n  id-token: write   # lets the job request its identity token\nsteps:\n  - run: ${start('$GITHUB_RUN_NUMBER')}\n    env:\n${env('      ')}`;
    default:
      return `# Put the job's identity token (audience ${policy.audience}) in SECURESTOR_ID_TOKEN\nexport SECURESTOR_URL=${origin} SECURESTOR_TENANT=${tenant}\n${start('$BUILD_NUMBER')}`;
  }
}

export const CI_ROLES = [
  { id: 'developer', label: 'Developer (upload, report builds)' },
  { id: 'artifact_admin', label: 'Artifact admin' },
  { id: 'security_admin', label: 'Security admin' },
  { id: 'viewer', label: 'Viewer (read only)' },
];

export const STATUS_STYLES = {
  running: 'bg-blue-100 text-blue-800 dark:bg-blue-900/40 dark:text-blue-200',
  passed: 'bg-green-100 text-green-800 dark:bg-green-900/40 dark:text-green-200',
  failed: 'bg-red-100 text-red-800 dark:bg-red-900/40 dark:text-red-200',
  cancelled: 'bg-gray-100 text-gray-700 dark:bg-gray-700 dark:text-gray-200',
};
