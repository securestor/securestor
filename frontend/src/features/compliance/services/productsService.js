import { api } from '../../../services/api';

// CRA products, releases and the documents built from them:
//   /products, /products/:id/releases/:releaseId         (security admins change them)
//   /products/:id/projects                               the projects it is made from
//   /products/:id/user-information                       what its users have to be told (Annex II)
//   /products/:id/releases/:releaseId/user-information   the same for a release, as a page or data for the users
//   /products/:id/vulnerabilities                        status of each vulnerability per release
//   /products/:id/releases/:releaseId/vex                OpenVEX
//   /products/:id/advisories/:vuln/csaf                  CSAF 2.0 advisory
//   /products/:id/releases/:releaseId/technical-file     Annex VII technical file (zip)

const enc = encodeURIComponent;

export const productsService = {
  list: () => api.get('/products'),
  get: (id) => api.get(`/products/${enc(id)}`),
  create: (product) => api.post('/products', product),
  update: (id, product) => api.put(`/products/${enc(id)}`, product),
  remove: (id) => api.delete(`/products/${enc(id)}`),
  setProjects: (id, change) => api.put(`/products/${enc(id)}/projects`, change),
  userInformation: (id) => api.get(`/products/${enc(id)}/user-information`),
  setUserInformation: (id, info) => api.put(`/products/${enc(id)}/user-information`, info),
  projectNames: (q) => api.get(`/projects?limit=20&q=${enc(q)}`).then((d) => (d.projects || []).map((p) => p.name)),

  getRelease: (productId, releaseId) => api.get(`/products/${enc(productId)}/releases/${enc(releaseId)}`),
  createRelease: (productId, release) => api.post(`/products/${enc(productId)}/releases`, release),
  updateRelease: (productId, releaseId, release) =>
    api.put(`/products/${enc(productId)}/releases/${enc(releaseId)}`, release),
  setProtection: (productId, releaseId, change) =>
    api.put(`/products/${enc(productId)}/releases/${enc(releaseId)}/protection`, change),
  removeRelease: (productId, releaseId) => api.delete(`/products/${enc(productId)}/releases/${enc(releaseId)}`),

  vulnerabilities: (productId) => api.get(`/products/${enc(productId)}/vulnerabilities`),
  checklist: (productId, releaseId) =>
    api.get(`/products/${enc(productId)}/releases/${enc(releaseId)}/technical-file?format=checklist`),

  userPage: (productId, releaseId, lang) =>
    api.get(`/products/${enc(productId)}/releases/${enc(releaseId)}/user-information?format=html&lang=${enc(lang)}`),
  downloadUserPage: (productId, releaseId, format, lang) =>
    api.download(`/products/${enc(productId)}/releases/${enc(releaseId)}/user-information?download=true&format=${enc(format)}&lang=${enc(lang)}`, `user-information.${format}`),
  downloadReleaseVEX: (productId, releaseId) =>
    api.download(`/products/${enc(productId)}/releases/${enc(releaseId)}/vex?download=true`, 'release.openvex.json'),
  downloadCSAF: (productId, vulnId, status = 'interim') =>
    api.download(`/products/${enc(productId)}/advisories/${enc(vulnId)}/csaf?download=true&status=${enc(status)}`, `${vulnId}.csaf.json`),
  downloadTechnicalFile: (productId, releaseId) =>
    api.download(`/products/${enc(productId)}/releases/${enc(releaseId)}/technical-file`, 'technical-file.zip'),
  downloadArtifactVEX: (artifactId) =>
    api.download(`/artifacts/${enc(artifactId)}/vex?download=true`, 'artifact.openvex.json'),

  searchArtifacts: (search) =>
    api.get(`/artifacts?limit=25${search ? `&search=${enc(search)}` : ''}`),
};

export const CATEGORIES = ['default', 'important_class_i', 'important_class_ii', 'critical'];
export const MIN_SUPPORT_MONTHS = 60;

// productErrorKey maps an API failure to a translation key.
export const productErrorKey = (err) => {
  if (err?.data?.code === 'release_protected') return 'products.errors.protected';
  switch (err?.status) {
    case 403:
      return 'products.errors.forbidden';
    case 409:
      return 'products.errors.duplicate';
    case 400:
      return 'products.errors.invalid';
    case 404:
      return 'products.errors.notFound';
    default:
      return 'products.errors.generic';
  }
};

// The countries of the European Union (ISO 3166-1).
export const MEMBER_STATES = [
  'AT', 'BE', 'BG', 'CY', 'CZ', 'DE', 'DK', 'EE', 'ES', 'FI', 'FR', 'GR', 'HR', 'HU', 'IE', 'IT', 'LT', 'LU', 'LV', 'MT', 'NL', 'PL',
  'PT', 'RO', 'SE', 'SI', 'SK',
];

// productPayload turns the form into the API's shape.
export const productPayload = (form) => ({
  name: (form.name || '').trim(),
  description: (form.description || '').trim(),
  intended_purpose: (form.intended_purpose || '').trim(),
  category: form.category || 'default',
  manufacturer: (form.manufacturer || '').trim(),
  manufacturer_address: (form.manufacturer_address || '').trim(),
  security_contact: (form.security_contact || '').trim(),
  support_period_months: Number(form.support_period_months) || MIN_SUPPORT_MONTHS,
  support_justification: (form.support_justification || '').trim(),
  member_states: form.member_states || [],
});

// supportNeedsJustification: the CRA expects at least five years of support
// unless the product is expected to be in use for less time.
export const supportNeedsJustification = (months) => Number(months) > 0 && Number(months) < MIN_SUPPORT_MONTHS;

// toDateInput turns an API date into the value of an <input type="date">.
export const toDateInput = (value) => (value ? String(value).slice(0, 10) : '');

export const DECISION_STYLES = {
  pass: 'bg-green-50 text-green-800 border-green-200',
  warn: 'bg-amber-50 text-amber-800 border-amber-200',
  pending: 'bg-blue-50 text-blue-800 border-blue-200',
  fail: 'bg-red-50 text-red-800 border-red-200',
};

export const VULN_STATUS_STYLES = {
  not_affected: 'bg-green-50 text-green-800 border-green-200',
  fixed: 'bg-green-50 text-green-800 border-green-200',
  affected: 'bg-amber-50 text-amber-800 border-amber-200',
  under_investigation: 'bg-red-50 text-red-700 border-red-200',
};
