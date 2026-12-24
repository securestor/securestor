import { api } from '../../../services/api';

// A repository's trust policy: which signatures its artifacts and their build
// provenance must carry. GET/PUT /embedded/repositories/:id/policy (PUT
// replaces the whole policy; security admins only). GET /attestation-verifier
// says whether the server can check provenance signatures at all.

const enc = encodeURIComponent;

export const trustPolicyService = {
  get: (repositoryId) => api.get(`/embedded/repositories/${enc(repositoryId)}/policy`),
  save: (repositoryId, policy) => api.put(`/embedded/repositories/${enc(repositoryId)}/policy`, policy),
  verifier: () => api.get('/attestation-verifier'),
};

// Container images carry their signatures in the registry, so "require a
// signature" does not apply to Docker repositories (artifacttypes.SignsBlob).
export const signsBlob = (type) => String(type || '').toLowerCase() !== 'docker';

const trim = (v) => (typeof v === 'string' ? v.trim() : '');

// provenanceMode reads which provenance signer the policy names.
export const provenanceMode = (p) => {
  if (trim(p.provenance_public_key)) return 'key';
  if (trim(p.provenance_identity) || trim(p.provenance_oidc_issuer)) return 'keyless';
  return 'none';
};

// toForm turns a stored policy into form state.
export const toForm = (policy) => ({
  ...policy,
  cosign_public_key: policy.cosign_public_key || '',
  certificate_identity: policy.certificate_identity || '',
  certificate_oidc_issuer: policy.certificate_oidc_issuer || '',
  provenance_public_key: policy.provenance_public_key || '',
  provenance_identity: policy.provenance_identity || '',
  provenance_oidc_issuer: policy.provenance_oidc_issuer || '',
  provenance_pq_public_key: policy.provenance_pq_public_key || '',
  provenance_mode: provenanceMode(policy),
  auto_halt_failure_pct: policy.auto_halt_failure_pct ?? 10,
  auto_halt_min_reports: policy.auto_halt_min_reports ?? 5,
});

// toPayload turns form state into the policy to PUT. Only the chosen
// provenance signer is sent, so switching mode clears the other one.
export const toPayload = (form) => {
  const mode = form.provenance_mode;
  const { provenance_mode: _mode, ...rest } = form;
  return {
    ...rest,
    cosign_public_key: trim(form.cosign_public_key),
    certificate_identity: trim(form.certificate_identity),
    certificate_oidc_issuer: trim(form.certificate_oidc_issuer),
    provenance_public_key: mode === 'key' ? trim(form.provenance_public_key) : '',
    provenance_identity: mode === 'keyless' ? trim(form.provenance_identity) : '',
    provenance_oidc_issuer: mode === 'keyless' ? trim(form.provenance_oidc_issuer) : '',
    provenance_pq_public_key: mode === 'none' ? '' : trim(form.provenance_pq_public_key),
    auto_halt_failure_pct: Number(form.auto_halt_failure_pct),
    auto_halt_min_reports: Number(form.auto_halt_min_reports),
  };
};

const isPEM = (v, type) => v.includes(`-----BEGIN ${type}-----`);

// policyProblems mirrors the server's checks so mistakes show before saving.
// It returns translation keys by field.
export const policyProblems = (form) => {
  const p = toPayload(form);
  const out = {};
  if (p.cosign_public_key && !isPEM(p.cosign_public_key, 'PUBLIC KEY')) out.cosign_public_key = 'trustPolicy.errors.pem';
  if (!!p.certificate_identity !== !!p.certificate_oidc_issuer) out.certificate_identity = 'trustPolicy.errors.identityPair';
  if (p.require_signature && !p.cosign_public_key && !(p.certificate_identity && p.certificate_oidc_issuer)) {
    out.require_signature = 'trustPolicy.errors.signerNeeded';
  }
  if (form.provenance_mode === 'key') {
    if (!p.provenance_public_key) out.provenance_public_key = 'trustPolicy.errors.required';
    else if (!isPEM(p.provenance_public_key, 'PUBLIC KEY')) out.provenance_public_key = 'trustPolicy.errors.pem';
  }
  if (form.provenance_mode === 'keyless' && (!p.provenance_identity || !p.provenance_oidc_issuer)) {
    out.provenance_identity = 'trustPolicy.errors.identityPair';
  }
  // The server checks the key itself (raw ML-DSA-65, or PKIX with the ML-DSA-65 OID).
  const pq = p.provenance_pq_public_key;
  if (pq && !pq.startsWith('-----BEGIN') && !/^[A-Za-z0-9+/=_\s-]+$/.test(pq)) {
    out.provenance_pq_public_key = 'trustPolicy.errors.pqFormat';
  }
  const pct = p.auto_halt_failure_pct;
  if (!Number.isInteger(pct) || pct < 1 || pct > 100) out.auto_halt_failure_pct = 'trustPolicy.errors.percent';
  if (!Number.isInteger(p.auto_halt_min_reports) || p.auto_halt_min_reports < 1) out.auto_halt_min_reports = 'trustPolicy.errors.atLeastOne';
  return out;
};
