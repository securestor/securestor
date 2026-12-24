import React, { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { AlertTriangle, CheckCircle, Clock, FileSignature, RefreshCw, ShieldOff, XCircle } from 'lucide-react';
import { useDashboard } from '../../context/DashboardContext';
import { repositoryPath } from '../../routing/dashboardRoutes';
import { getSigningOverview } from '../../services/api/signingAPI';
import { shortLabel } from '../../utils/shorten';

// Artifact signing across the tenant. Signatures are not managed here by
// artifact ID: they arrive with the upload (or are attached on the artifact's
// page), each artifact's scan verifies them with cosign against its
// repository's trust policy, and this page shows where that stands and what
// needs attention. Container images are signed in the registry and not
// counted. English only, like the page it replaces.

const STATUS = {
  verified: { label: 'Verified', Icon: CheckCircle, className: 'text-green-700' },
  pending: { label: 'Waiting for verification', Icon: Clock, className: 'text-blue-700' },
  invalid: { label: 'Does not verify', Icon: XCircle, className: 'text-red-700' },
  error: { label: 'Could not be checked', Icon: AlertTriangle, className: 'text-amber-700' },
  unsigned: { label: 'Unsigned', Icon: ShieldOff, className: 'text-gray-600' },
};

export function StatusLabel({ status }) {
  const s = STATUS[status] || STATUS.unsigned;
  return (
    <span className={`inline-flex items-center gap-1 font-medium ${s.className}`}>
      <s.Icon className="h-4 w-4" aria-hidden="true" /> {s.label}
    </span>
  );
}

const TILES = [
  ['verified', 'Verified'],
  ['pending', 'Pending'],
  ['invalid', 'Do not verify'],
  ['errors', 'Could not be checked'],
  ['unsigned', 'Unsigned'],
];

const CI_SNIPPET = `# Sign the file in CI (keyless with the CI's OIDC identity, or --key)
cosign sign-blob --yes --bundle app.bundle app.bin

# Upload it with its signature: the upload's scan verifies it
securestor upload app.bin --repository firmware --name app --version 1.4.0 --bundle app.bundle

# Or attach a signature to an artifact that is already uploaded
securestor sign --repository firmware --name app --version 1.4.0 --bundle app.bundle

# Gate the release on it
securestor check --repository firmware --name app --version 1.4.0 --require signature --wait 15m`;

const when = (iso) => (iso ? new Date(iso).toLocaleString() : '');

const ArtifactSigningManagement = () => {
  const { openArtifact } = useDashboard();
  const navigate = useNavigate();
  const [overview, setOverview] = useState(null);
  const [status, setStatus] = useState('loading'); // loading | ready | error

  const load = useCallback(async () => {
    setStatus('loading');
    try {
      setOverview(await getSigningOverview(50));
      setStatus('ready');
    } catch {
      setStatus('error');
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  const totals = overview?.totals;
  const openTrust = (repo) => navigate(`${repositoryPath(repo.name)}?view=trust`);

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2 text-2xl font-bold text-gray-900">
            <FileSignature className="h-6 w-6" aria-hidden="true" /> Artifact Signing
          </h1>
          <p className="mt-1 max-w-3xl text-sm text-gray-600">
            Each artifact's scan verifies its signature with cosign against its repository's trust policy: a public key,
            or a keyless signer identity and OIDC issuer. Repositories that require a signature refuse downloads of
            artifacts whose signature has not verified. Attach a signature when uploading, or from the artifact's page.
          </p>
        </div>
        <button
          type="button"
          onClick={load}
          disabled={status === 'loading'}
          className="flex items-center gap-1 rounded-lg border border-gray-300 px-3 py-1.5 text-sm font-medium text-gray-800 hover:bg-gray-50 disabled:opacity-50"
        >
          <RefreshCw className={`h-4 w-4 ${status === 'loading' ? 'animate-spin' : ''}`} aria-hidden="true" /> Refresh
        </button>
      </header>

      {status === 'error' && (
        <div role="alert" className="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-800">
          The signing overview could not be loaded.{' '}
          <button type="button" onClick={load} className="font-medium underline">Retry</button>
        </div>
      )}

      {overview && !overview.verifier_available && (
        <div className="rounded-lg border border-amber-200 bg-amber-50 p-4 text-sm text-amber-900">
          cosign is not available on the server, so no signature can be verified. Install it on the API servers (the
          container image includes it).
        </div>
      )}

      {totals && (
        <section aria-label="Signature status of file artifacts">
          <p className="mb-2 text-sm text-gray-600">{totals.artifacts} file artifacts in {overview.repositories.length} repositories</p>
          <dl className="grid grid-cols-2 gap-3 sm:grid-cols-5">
            {TILES.map(([key, label]) => (
              <div key={key} className="rounded-lg border border-gray-200 bg-white p-4">
                <dt className="text-sm text-gray-600">{label}</dt>
                <dd className="mt-1 text-2xl font-semibold text-gray-900">{totals[key]}</dd>
              </div>
            ))}
          </dl>
        </section>
      )}

      {overview && (
        <section className="rounded-lg border border-gray-200 bg-white" aria-labelledby="signing-attention">
          <h2 id="signing-attention" className="border-b border-gray-200 px-5 py-3 text-base font-semibold text-gray-900">
            Needs attention
          </h2>
          {overview.attention.length === 0 ? (
            <p className="px-5 py-6 text-sm text-gray-600">
              Nothing needs attention: no signature failed, and every repository that requires a signature has one on each artifact.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="bg-gray-50 text-left text-gray-600">
                  <tr>
                    <th scope="col" className="px-5 py-2 font-medium">Artifact</th>
                    <th scope="col" className="px-3 py-2 font-medium">Repository</th>
                    <th scope="col" className="px-3 py-2 font-medium">Status</th>
                    <th scope="col" className="px-3 py-2 font-medium">Detail</th>
                    <th scope="col" className="px-3 py-2 font-medium">When</th>
                  </tr>
                </thead>
                <tbody>
                  {overview.attention.map(a => (
                    <tr key={a.artifact_id} className="border-t border-gray-100 align-top">
                      <td className="px-5 py-2">
                        <button type="button" onClick={() => openArtifact(a.artifact_id, a.repository_name, 'signature')} title={`${a.name} ${a.version}`} className="break-all text-left font-medium text-blue-700 hover:underline">
                          {shortLabel(a.name, a.version, ' ')}
                        </button>
                      </td>
                      <td className="px-3 py-2">{a.repository_name}</td>
                      <td className="px-3 py-2"><StatusLabel status={a.status} /></td>
                      <td className="max-w-md px-3 py-2 text-gray-700">
                        {a.error || (a.status === 'unsigned' && a.required ? 'The repository requires a signature; downloads are refused.' : '')}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2 text-gray-600">{when(a.verified_at || a.uploaded_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {overview.attention.length >= overview.attention_limit && (
                <p className="px-5 py-2 text-xs text-gray-500">Showing the newest {overview.attention_limit}.</p>
              )}
            </div>
          )}
        </section>
      )}

      {overview && (
        <section className="rounded-lg border border-gray-200 bg-white" aria-labelledby="signing-repositories">
          <h2 id="signing-repositories" className="border-b border-gray-200 px-5 py-3 text-base font-semibold text-gray-900">
            Repositories
          </h2>
          {overview.repositories.length === 0 ? (
            <p className="px-5 py-6 text-sm text-gray-600">No repository holds file artifacts yet.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="bg-gray-50 text-left text-gray-600">
                  <tr>
                    <th scope="col" className="px-5 py-2 font-medium">Repository</th>
                    <th scope="col" className="px-3 py-2 font-medium">Policy</th>
                    <th scope="col" className="px-3 py-2 font-medium">Trusted signer</th>
                    <th scope="col" className="px-3 py-2 text-right font-medium">Verified</th>
                    <th scope="col" className="px-3 py-2 text-right font-medium">Pending</th>
                    <th scope="col" className="px-3 py-2 text-right font-medium">Failed</th>
                    <th scope="col" className="px-3 py-2 text-right font-medium">Unsigned</th>
                    <th scope="col" className="px-3 py-2"><span className="sr-only">Actions</span></th>
                  </tr>
                </thead>
                <tbody>
                  {overview.repositories.map(r => (
                    <tr key={r.repository_id} className="border-t border-gray-100">
                      <td className="px-5 py-2 font-medium text-gray-900">{r.name} <span className="text-xs font-normal text-gray-500">{r.type}</span></td>
                      <td className="px-3 py-2">{r.require_signature ? 'Required' : 'Optional'}</td>
                      <td className="px-3 py-2">
                        {r.trust_configured ? 'Configured' : (
                          <span className={r.require_signature ? 'inline-flex items-center gap-1 font-medium text-amber-800' : 'text-gray-600'}>
                            {r.require_signature && <AlertTriangle className="h-4 w-4" aria-hidden="true" />} Not set
                          </span>
                        )}
                      </td>
                      <td className="px-3 py-2 text-right tabular-nums">{r.verified}/{r.artifacts}</td>
                      <td className="px-3 py-2 text-right tabular-nums">{r.pending}</td>
                      <td className="px-3 py-2 text-right tabular-nums">{r.invalid + r.errors}</td>
                      <td className="px-3 py-2 text-right tabular-nums">{r.unsigned}</td>
                      <td className="px-3 py-2 text-right">
                        <button type="button" onClick={() => openTrust(r)} className="whitespace-nowrap font-medium text-blue-700 hover:underline">
                          Trust policy
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      <section className="rounded-lg border border-gray-200 bg-white p-5" aria-labelledby="signing-ci">
        <h2 id="signing-ci" className="text-base font-semibold text-gray-900">Sign in your pipeline</h2>
        <p className="mt-1 text-sm text-gray-600">
          No artifact ID is needed: sign the file, upload it with its signature, and gate the release on the result.
        </p>
        <pre className="mt-3 overflow-x-auto rounded bg-gray-900 p-3 text-xs text-gray-100"><code>{CI_SNIPPET}</code></pre>
      </section>
    </div>
  );
};

export { ArtifactSigningManagement };
export default ArtifactSigningManagement;
