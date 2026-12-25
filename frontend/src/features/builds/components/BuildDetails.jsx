import React, { useEffect, useState } from 'react';
import { Download, ExternalLink, ShieldCheck } from 'lucide-react';
import { buildsService, STATUS_STYLES } from '../buildsService';
import { useDashboard } from '../../../context/DashboardContext/useDashboard';
import { shortName, shortVersion } from '../../../utils/shorten';
import { ROLLOUT_LABELS } from '../../lifecycles/lifecyclesService';
import { safeUrl } from '../../../utils/safeUrl';

export const when = (t) => (t ? new Date(t).toLocaleString() : '—');

const duration = (b) => {
  if (!b.finished_at) return '';
  const s = Math.max(0, Math.round((new Date(b.finished_at) - new Date(b.started_at)) / 1000));
  return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${s % 60}s`;
};

export function StatusBadge({ status }) {
  return (
    <span className={`inline-flex rounded-full px-2 py-0.5 text-xs font-medium ${STATUS_STYLES[status] || STATUS_STYLES.cancelled}`}>
      {status}
    </span>
  );
}

export function VerifiedBadge({ build }) {
  if (!build.ci_verified) {
    return (
      <span title="Reported with a user's session or API key: commit and branch are as the reporter stated them."
        className="inline-flex rounded-full bg-amber-50 px-2 py-0.5 text-xs text-amber-800 dark:bg-amber-900/30 dark:text-amber-200">
        unverified
      </span>
    );
  }
  return (
    <span title={`Signed in with the CI system's identity token (${build.ci_subject || build.ci_issuer})`}
      className="inline-flex items-center gap-1 rounded-full bg-emerald-50 px-2 py-0.5 text-xs text-emerald-800 dark:bg-emerald-900/30 dark:text-emerald-200">
      <ShieldCheck className="h-3 w-3" aria-hidden="true" /> CI verified
    </span>
  );
}

// Attested marks a field the CI identity token vouched for; on a CI-verified
// build an unmarked field is as the pipeline reported it (e.g. Azure DevOps).
function Attested({ build, field }) {
  if (!build.ci_verified) return null;
  const yes = (build.ci_attested || []).includes(field);
  return (
    <span className={`ml-1 font-sans text-xs ${yes ? 'text-emerald-700 dark:text-emerald-300' : 'text-gray-500'}`}
      title={yes ? 'From the CI identity token' : 'Reported by the pipeline; the CI identity token does not carry it'}>
      {yes ? '(from token)' : '(reported)'}
    </span>
  );
}

// BuildDetails is one build: the CI run, its tests, the stages it reached and
// the artifacts it produced. currentArtifactId marks the artifact whose page
// it is shown on. children go beside the title.
export function BuildDetails({ id, currentArtifactId, children }) {
  const { openArtifact } = useDashboard();
  const [build, setBuild] = useState(null);
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);
  const [releases, setReleases] = useState(null);
  const saveEvidence = async () => {
    setSaving(true);
    setError('');
    try {
      await buildsService.downloadEvidence(id);
    } catch (e) {
      setError(e.message);
    } finally {
      setSaving(false);
    }
  };
  useEffect(() => {
    let live = true;
    setBuild(null);
    setError('');
    setReleases(null);
    buildsService.get(id).then((b) => {
      if (!live) return;
      setBuild(b);
      if (b.stages?.length) buildsService.releases(id).then((r) => live && setReleases(r)).catch((e) => live && setError(e.message));
    }).catch((e) => live && setError(e.message));
    return () => { live = false; };
  }, [id]);

  return (
    <section aria-label="Build details" className="rounded-lg border border-gray-200 bg-white p-4 dark:border-gray-700 dark:bg-gray-800">
      <div className="flex items-start justify-between gap-3">
        <h3 className="min-w-0 break-words font-semibold text-gray-900 dark:text-white">
          {build ? `${build.name} #${build.number}` : 'Build'}
        </h3>
        {children}
      </div>
      {error && <p role="alert" className="mt-2 text-sm text-red-600">{error}</p>}
      {!build && !error && <p className="mt-2 text-sm text-gray-500">Loading…</p>}
      {build && (
        <>
          <dl className="mt-3 grid grid-cols-1 gap-x-6 gap-y-2 text-sm sm:grid-cols-2">
            <div><dt className="text-gray-500">Status</dt><dd className="flex gap-2"><StatusBadge status={build.status} /><VerifiedBadge build={build} /></dd></div>
            {build.version && <div><dt className="text-gray-500">Version</dt><dd>{build.version}</dd></div>}
            {build.commit && <div><dt className="text-gray-500">Commit</dt><dd className="font-mono">{build.commit} <Attested build={build} field="commit" /></dd></div>}
            {build.ref && <div><dt className="text-gray-500">Ref</dt><dd className="font-mono">{build.ref} <Attested build={build} field="ref" /></dd></div>}
            {build.lifecycle && (
              <div><dt className="text-gray-500">Lifecycle</dt>
                <dd>{build.lifecycle}{build.stages?.length ? ` · reached ${build.stages.join(' → ')}` : ' · no stage yet'}</dd></div>
            )}
            {releases?.products?.length > 0 && (
              <div><dt className="text-gray-500">Released as</dt>
                <dd>{releases.products.map((r) => `${r.product} ${r.version}${r.status === 'withdrawn' ? ' (withdrawn)' : ''}`).join(', ')}</dd></div>
            )}
            {releases?.rollouts?.length > 0 && (
              <div className="sm:col-span-2"><dt className="text-gray-500">Device updates</dt>
                {releases.rollouts.map((r) => (
                  <dd key={r.release_id} className="break-words">
                    {r.artifact}{r.hw_target && ` for ${r.hw_target}`} · channel {r.channel} · {ROLLOUT_LABELS[r.status] || r.status}{['rolling_out', 'paused'].includes(r.status) && ` ${r.percentage}%`} · {r.installed} installed, {r.failed} failed
                  </dd>
                ))}</div>
            )}
            {build.trust_policy && <div><dt className="text-gray-500">CI trust policy</dt><dd>{build.trust_policy}</dd></div>}
            {build.ci_subject && <div><dt className="text-gray-500">CI identity</dt><dd className="break-all font-mono text-xs">{build.ci_subject}</dd></div>}
            <div><dt className="text-gray-500">Started</dt><dd>{when(build.started_at)} {build.created_by ? `by ${build.created_by}` : ''}</dd></div>
            <div><dt className="text-gray-500">Finished</dt><dd>{when(build.finished_at)} {duration(build)}</dd></div>
            {build.tests && (
              <div><dt className="text-gray-500">Tests</dt>
                <dd>{build.tests.passed || 0} passed, {build.tests.failed || 0} failed, {build.tests.skipped || 0} skipped</dd></div>
            )}
            {build.run_url && (
              <div><dt className="text-gray-500">CI run</dt>
                <dd><a href={safeUrl(build.run_url)} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-blue-600 hover:underline">
                  Open run <ExternalLink className="h-3 w-3" aria-hidden="true" /></a></dd></div>
            )}
          </dl>
          <h4 className="mt-4 text-sm font-semibold text-gray-900 dark:text-white">Artifacts ({build.artifacts.length})</h4>
          {build.artifacts.length === 0 && !build.hidden_artifacts && (
            <p className="mt-1 text-sm text-gray-500">No artifacts were linked to this build.</p>
          )}
          {build.artifacts.length > 0 && (
            <ul className="mt-2 divide-y divide-gray-100 text-sm dark:divide-gray-700">
              {build.artifacts.map((a) => (
                <li key={a.id} className="flex justify-between gap-3 py-1.5">
                  <span className="min-w-0 break-words" title={`${a.name} ${a.version}`}>
                    {a.repository} /{' '}
                    {a.id === currentArtifactId ? (
                      <span className="font-medium">{shortName(a.name)} <span className="font-normal text-gray-500">{shortVersion(a.version)} (this artifact)</span></span>
                    ) : (
                      <button type="button" onClick={() => openArtifact(a.id, a.repository, 'build')} className="text-left font-medium text-blue-600 hover:underline">
                        {shortName(a.name)} <span className="font-normal text-gray-500">{shortVersion(a.version)}</span>
                      </button>
                    )}
                  </span>
                  <span className="shrink-0 text-right">
                    <span className="font-mono text-xs text-gray-500">{a.checksum.slice(0, 19)}</span>
                    {a.replaced && (
                      <span className="block text-xs text-red-700 dark:text-red-300"
                        title="Other content was uploaded under this version after the build. The build cannot be promoted: upload the content as a new version.">
                        replaced since
                      </span>
                    )}
                  </span>
                </li>
              ))}
            </ul>
          )}
          {build.lifecycle && !build.hidden_artifacts && (
            <div className="mt-4 flex flex-wrap items-center gap-3">
              <button type="button" onClick={saveEvidence} disabled={saving}
                className="inline-flex items-center gap-1.5 rounded-md border border-gray-300 bg-white px-3 py-1.5 text-sm font-medium text-gray-700 hover:bg-gray-50 disabled:opacity-50 dark:border-gray-600 dark:bg-gray-800 dark:text-gray-200 dark:hover:bg-gray-700">
                <Download className="h-3.5 w-3.5" aria-hidden="true" /> {saving ? 'Preparing…' : 'Download evidence'}
              </button>
              <span className="text-xs text-gray-500">Promotions, approvals, signed proofs and attestations, as a ZIP</span>
            </div>
          )}
          {build.hidden_artifacts > 0 && (
            <p className="mt-2 text-sm text-gray-500">
              {build.hidden_artifacts} more in repositories you cannot see.
            </p>
          )}
        </>
      )}
    </section>
  );
}
