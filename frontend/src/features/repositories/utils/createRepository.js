// Rules for the create-repository wizard. Formats come from the server
// (GET /api/v1/repository-types, the same registry that validates the
// create request); FALLBACK_FORMATS is used only if that call fails.

export const FALLBACK_FORMATS = [
  { value: 'docker', label: 'Docker', description: 'Container images', category: 'containers' },
  { value: 'helm', label: 'Helm', description: 'Kubernetes charts', category: 'containers' },
  { value: 'npm', label: 'npm', description: 'Node.js packages', category: 'packages' },
  { value: 'maven', label: 'Maven', description: 'Java packages', category: 'packages' },
  { value: 'pypi', label: 'PyPI', description: 'Python packages', category: 'packages' },
  { value: 'nuget', label: 'NuGet', description: '.NET packages', category: 'packages' },
  { value: 'go', label: 'Go', description: 'Go modules', category: 'packages' },
  { value: 'cargo', label: 'Cargo', description: 'Rust crates', category: 'packages' },
  { value: 'apt', label: 'APT', description: 'Debian and Ubuntu packages', category: 'packages' },
  { value: 'rpm', label: 'RPM', description: 'Red Hat and Fedora packages', category: 'packages' },
  { value: 'conan', label: 'Conan', description: 'C and C++ packages', category: 'packages' },
  { value: 'terraform', label: 'Terraform', description: 'Terraform and OpenTofu modules and providers', category: 'packages' },
  { value: 'model', label: 'AI Model', description: 'Machine learning models', category: 'ai' },
  { value: 'dataset', label: 'Dataset', description: 'Training and evaluation datasets', category: 'ai' },
  { value: 'firmware', label: 'Firmware', description: 'Device firmware images', category: 'embedded' },
  { value: 'sdk', label: 'SDK', description: 'Development kits and toolchains', category: 'embedded' },
  { value: 'fpga', label: 'FPGA', description: 'FPGA bitstreams', category: 'embedded' },
  { value: 'ota', label: 'OTA Updates', description: 'Over-the-air update packages', category: 'embedded' },
  { value: 'generic', label: 'Generic', description: 'Any file type', category: 'specialized' },
];

export const CATEGORY_ORDER = ['containers', 'packages', 'ai', 'embedded', 'specialized'];

// Formats a remote repository can read, and the public registry each reads
// from. The server proxies exactly these upstreams (internal/remoteupstream);
// other URLs, such as a private mirror, are refused.
export const REMOTE_UPSTREAMS = {
  docker: { url: 'https://registry-1.docker.io', hosts: ['registry-1.docker.io', 'docker.io', 'index.docker.io', 'hub.docker.com'] },
  maven: { url: 'https://repo1.maven.org/maven2', hosts: ['repo1.maven.org', 'repo.maven.apache.org'] },
  npm: { url: 'https://registry.npmjs.org', hosts: ['registry.npmjs.org'] },
  pypi: { url: 'https://pypi.org', hosts: ['pypi.org', 'files.pythonhosted.org'] },
  nuget: { url: 'https://api.nuget.org/v3/index.json', hosts: ['api.nuget.org', 'www.nuget.org', 'nuget.org'] },
  go: { url: 'https://proxy.golang.org', hosts: ['proxy.golang.org'] },
  cargo: { url: 'https://index.crates.io', hosts: ['index.crates.io', 'crates.io'] },
  conan: { url: 'https://center2.conan.io', hosts: ['center2.conan.io'] },
  terraform: { url: 'https://registry.terraform.io', hosts: ['registry.terraform.io', 'registry.opentofu.org'] },
  model: { url: 'https://huggingface.co', hosts: ['huggingface.co'] },
  dataset: { url: 'https://huggingface.co', hosts: ['huggingface.co'] },
};
export const REMOTE_FORMATS = Object.keys(REMOTE_UPSTREAMS);

export const suggestedRemoteURL = (format) => REMOTE_UPSTREAMS[format]?.url || '';

// remoteURLProblem returns a "validation" translation key, or null.
export const remoteURLProblem = (format, value) => {
  let url;
  try {
    url = new URL(value);
  } catch {
    return 'remoteUrlInvalid';
  }
  if (url.protocol !== 'https:') return 'remoteUrlHttps';
  const upstream = REMOTE_UPSTREAMS[format];
  if (!upstream || !upstream.hosts.includes(url.hostname.toLowerCase())) return 'remoteUrlUnsupported';
  return null;
};

// Cloud backends planned for "cloud" repositories (see storageKindsFor), and
// the fields each needs.
export const CLOUD_PROVIDERS = {
  s3: { required: ['accessKeyId', 'secretAccessKey', 'bucketName', 'region'] },
  's3-compatible': { required: ['accessKeyId', 'secretAccessKey', 'bucketName', 'endpoint'] },
  'aws-ecr': { required: ['accessKeyId', 'secretAccessKey', 'region'] },
  github: { required: ['githubToken', 'githubOrg'] },
};

export const STEPS = ['format', 'storage', 'review'];

const NAME_PATTERN = /^[a-z0-9][a-z0-9-]*[a-z0-9]$/;

// "cloud" is not offered: the server has no endpoint that creates one yet.
export const storageKindsFor = (format) =>
  REMOTE_FORMATS.includes(format) ? ['local', 'remote'] : ['local'];

export const groupFormats = (formats, query = '') => {
  const q = query.trim().toLowerCase();
  const matches = formats.filter(format =>
    !q || [format.value, format.label, format.description].some(v => v && v.toLowerCase().includes(q))
  );
  const groups = CATEGORY_ORDER
    .map(category => ({ category, formats: matches.filter(f => f.category === category) }))
    .filter(group => group.formats.length > 0);
  const other = matches.filter(f => !CATEGORY_ORDER.includes(f.category));
  return other.length ? [...groups, { category: 'other', formats: other }] : groups;
};

const isHttpURL = (value) => {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' || url.protocol === 'http:';
  } catch {
    return false;
  }
};

// validateStep returns { field: errorKey } for the given step; an empty
// object means the step is complete. Error keys are translation keys under
// "validation".
export const validateStep = (step, form) => {
  const errors = {};
  if (step === 'format') {
    if (!form.type) errors.type = 'formatRequired';
    return errors;
  }
  if (step === 'storage') {
    if (!form.name) errors.name = 'repositoryNameRequired';
    else if (form.name.length < 3) errors.name = 'repositoryNameTooShort';
    else if (form.name.length > 255 || !NAME_PATTERN.test(form.name)) errors.name = 'repositoryNameInvalid';

    if (!storageKindsFor(form.type).includes(form.repositoryType)) {
      errors.repositoryType = 'storageNotSupported';
    }
    if (form.repositoryType === 'remote') {
      if (!form.remoteUrl) errors.remoteUrl = 'remoteUrlRequired';
      else {
        const problem = remoteURLProblem(form.type, form.remoteUrl);
        if (problem) errors.remoteUrl = problem;
      }
    }
    if (form.repositoryType === 'cloud') {
      const provider = CLOUD_PROVIDERS[form.cloudProvider];
      if (!provider) {
        errors.cloudProvider = 'cloudProviderRequired';
      } else {
        provider.required.forEach(field => {
          if (!form[field]) errors[field] = 'fieldRequired';
        });
      }
      if (form.endpoint && !isHttpURL(form.endpoint)) errors.endpoint = 'remoteUrlInvalid';
    }
    return errors;
  }
  return errors;
};

export const firstInvalidStep = (form) =>
  STEPS.find(step => Object.keys(validateStep(step, form)).length > 0) || null;
