import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { buildsService } from '../buildsService';
import { BuildDetails, StatusBadge, VerifiedBadge, when } from './BuildDetails';
import { useTranslation } from '../../../hooks/useTranslation';

const newestFirst = (a, b) => new Date(b.started_at) - new Date(a.started_at);

// ArtifactBuilds is the Build tab of an artifact: the CI run that produced it.
// The same file can come out of several runs; the newest is shown first.
export function ArtifactBuilds({ artifactId }) {
  const { t } = useTranslation('artifacts');
  const navigate = useNavigate();
  const [builds, setBuilds] = useState(null);
  const [error, setError] = useState('');
  const [shown, setShown] = useState(null);

  useEffect(() => {
    let live = true;
    buildsService.forArtifact(artifactId).then((list) => {
      if (!live) return;
      const sorted = [...list].sort(newestFirst);
      setBuilds(sorted);
      setShown(sorted[0]?.id || null);
    }).catch((e) => live && setError(e.message));
    return () => { live = false; };
  }, [artifactId]);

  if (error) return <p role="alert" className="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-700">{error}</p>;
  if (!builds) return <p className="p-6 text-sm text-gray-600" aria-busy="true">{t('versionPage.builds.loading')}</p>;
  if (builds.length === 0) {
    return (
      <div className="rounded-lg border border-gray-200 bg-white p-8 text-center">
        <h2 className="text-base font-semibold text-gray-900">{t('versionPage.builds.noneTitle')}</h2>
        <p className="mx-auto mt-1 max-w-xl text-sm text-gray-600">{t('versionPage.builds.noneBody')}</p>
        <code className="mt-3 inline-block rounded bg-gray-100 px-2 py-1 text-xs text-gray-800">securestor-cli build start</code>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {builds.length > 1 && (
        <div className="rounded-lg border border-gray-200 bg-white p-4">
          <h2 className="text-sm font-semibold text-gray-900">{t('versionPage.builds.several', { count: builds.length })}</h2>
          <ul className="mt-2 divide-y divide-gray-100 text-sm">
            {builds.map((b) => (
              <li key={b.id} className="flex flex-wrap items-center gap-2 py-1.5">
                <button type="button" onClick={() => setShown(b.id)} aria-pressed={b.id === shown}
                  className={`min-w-0 break-words text-left hover:underline ${b.id === shown ? 'font-semibold text-gray-900' : 'text-blue-600'}`}>
                  {b.name} #{b.number}
                </button>
                <StatusBadge status={b.status} />
                <VerifiedBadge build={b} />
                <span className="ml-auto text-gray-500">{when(b.started_at)}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
      <BuildDetails id={shown} currentArtifactId={artifactId}>
        <button type="button" onClick={() => navigate(`/builds?build=${encodeURIComponent(shown)}`)}
          className="shrink-0 text-sm font-medium text-blue-600 hover:underline">
          {t('versionPage.builds.openList')}
        </button>
      </BuildDetails>
    </div>
  );
}

export default ArtifactBuilds;
