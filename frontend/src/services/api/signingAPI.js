import { getAPIBaseURL, getTenantAwareHeaders } from '../../constants/apiConfig';

// Artifact signatures: verified by each artifact's scan with cosign against
// its repository's trust policy (Repository > Trust policy).

export class SigningError extends Error {
  constructor(status, body) {
    super((body && (body.error || body.message)) || `HTTP ${status}`);
    this.status = status;
  }
}

const base = () => `${process.env.REACT_APP_API_URL || getAPIBaseURL()}/api/v1`;

async function call(path, { method = 'GET', body } = {}) {
  const res = await fetch(`${base()}${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', ...getTenantAwareHeaders() },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new SigningError(res.status, data);
  return data;
}

// { generated_at, verifier_available, totals, repositories[], attention[], attention_limit }
export const getSigningOverview = (limit = 50) => call(`/signing/overview?limit=${limit}`);

// { signs_blob, require_signature, trust_configured, verifier_available,
//   has_signature, signature_kind, status, method, signed_by, verified_at, error }
export const getArtifactSignature = (artifactId) => call(`/embedded/artifacts/${encodeURIComponent(artifactId)}/signature`);

// material: { bundle } (parsed JSON of a cosign bundle) or { signature, certificate }
export const attachSignature = (artifactId, material) =>
  call(`/embedded/artifacts/${encodeURIComponent(artifactId)}/signature`, { method: 'PUT', body: material });

// Starts a scan, which verifies the signature on the decrypted file.
export const verifyArtifactSignature = (artifactId) =>
  call(`/embedded/artifacts/${encodeURIComponent(artifactId)}/verify`, { method: 'POST', body: {} });

// FileReader rather than Blob.text(), which older browsers and jsdom lack.
const readText = (file) => new Promise((resolve, reject) => {
  const reader = new FileReader();
  reader.onload = () => resolve(String(reader.result || ''));
  reader.onerror = () => reject(reader.error);
  reader.readAsText(file);
});

// readSignatureFiles turns the files a user picked into what attachSignature
// sends: a bundle file, or a signature file with an optional certificate.
export async function readSignatureFiles({ bundleFile, signatureFile, certificateFile }) {
  const text = async (f) => (f ? (await readText(f)).trim() : '');
  if (bundleFile) {
    if (signatureFile || certificateFile) throw new Error('bundleOrSignature');
    let bundle;
    try {
      bundle = JSON.parse(await text(bundleFile));
    } catch {
      throw new Error('bundleNotJson');
    }
    return { bundle };
  }
  if (!signatureFile) throw new Error(certificateFile ? 'certificateNeedsSignature' : 'nothingChosen');
  const material = { signature: await text(signatureFile) };
  const cert = await text(certificateFile);
  if (cert) material.certificate = cert;
  return material;
}
