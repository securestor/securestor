import React from 'react';
import { AlertTriangle, Package, ShieldCheck } from 'lucide-react';
import { useTranslation } from '../../../hooks/useTranslation';
import { safeUrl } from '../../../utils/safeUrl';

// Metadata the native NuGet feed stores with each package
// (internal/registry/nuget.go). The panel shows it in place of the raw
// key/value list, which would print the manifest as JSON.
export const NUGET_METADATA_KEYS = [
  'nuget_id', 'nuget_version', 'nuget_listed', 'nuget_prerelease', 'nuget_semver2',
  'nuget_signed', 'nuget_manifest', 'nuget_executables', 'nuget_assemblies', 'nuget_package_hash',
];

export const isNuGetArtifact = (artifact) =>
  String(artifact?.type || '').toLowerCase() === 'nuget' && Boolean(artifact?.metadata?.nuget_id);

// groupDependencies groups the manifest's dependencies by target framework,
// keeping frameworks without dependencies (they matter to restore).
export const groupDependencies = (manifest) => {
  const groups = new Map();
  (manifest?.frameworks || []).forEach((fw) => groups.set(fw, []));
  (manifest?.dependencies || []).forEach((d) => {
    const fw = d.target_framework || '';
    if (!groups.has(fw)) groups.set(fw, []);
    groups.get(fw).push(d);
  });
  return [...groups.entries()].map(([framework, dependencies]) => ({ framework, dependencies }));
};

const KIND_STYLE = {
  init_script: 'bg-red-50 text-red-800 border-red-200',
  install_script: 'bg-amber-50 text-amber-800 border-amber-200',
  msbuild_import: 'bg-slate-50 text-slate-700 border-slate-200',
};

const Row = ({ label, children }) => (
  <div className="flex justify-between gap-4">
    <dt className="text-gray-600">{label}</dt>
    <dd className="max-w-[60%] break-words text-right font-medium text-gray-900">{children}</dd>
  </div>
);

const NuGetPackagePanel = ({ artifact }) => {
  const { t } = useTranslation('artifacts');
  const md = artifact?.metadata || {};
  const manifest = md.nuget_manifest || {};
  const executables = Array.isArray(md.nuget_executables) ? md.nuget_executables : [];
  const groups = groupDependencies(manifest);
  const listed = md.nuget_listed !== false;
  const license = manifest.license_expression || manifest.license_file || manifest.license_url;
  const install = `dotnet add package ${md.nuget_id} --version ${md.nuget_version || artifact.version}`;

  return (
    <section aria-labelledby="nuget-package" className="space-y-4">
      <h4 id="nuget-package" className="flex items-center text-sm font-medium text-gray-900">
        <Package className="mr-2 h-4 w-4" />
        {t('nuget.title')}
      </h4>

      <dl className="space-y-2 text-sm">
        <Row label={t('nuget.packageId')}>{md.nuget_id}</Row>
        <Row label={t('nuget.version')}>
          {md.nuget_version || artifact.version}
          {md.nuget_prerelease && (
            <span className="ml-2 rounded bg-amber-100 px-1.5 py-0.5 text-xs text-amber-800">{t('nuget.prerelease')}</span>
          )}
        </Row>
        <Row label={t('nuget.listing')}>
          <span className={listed ? 'text-green-700' : 'text-gray-500'}>
            {listed ? t('nuget.listed') : t('nuget.unlisted')}
          </span>
        </Row>
        <Row label={t('nuget.signature')}>
          {md.nuget_signed ? (
            <span className="inline-flex items-center text-green-700">
              <ShieldCheck className="mr-1 h-4 w-4" />
              {t('nuget.signed')}
            </span>
          ) : (
            t('nuget.unsigned')
          )}
        </Row>
        {license && <Row label={t('nuget.license')}>{license}</Row>}
        {manifest.authors && <Row label={t('nuget.authors')}>{manifest.authors}</Row>}
        {manifest.project_url && (
          <Row label={t('nuget.projectUrl')}>
            <a href={safeUrl(manifest.project_url)} target="_blank" rel="noopener noreferrer" className="text-blue-700 hover:underline">
              {manifest.project_url}
            </a>
          </Row>
        )}
        {manifest.repository_url && (
          <Row label={t('nuget.source')}>
            {manifest.repository_url}
            {manifest.repository_commit && <span className="block text-xs text-gray-500">{manifest.repository_commit}</span>}
          </Row>
        )}
        {md.purl && <Row label="PURL"><code className="text-xs">{md.purl}</code></Row>}
        {md.nuget_package_hash && (
          <Row label={t('nuget.packageHash')}><code className="break-all text-xs">{md.nuget_package_hash}</code></Row>
        )}
      </dl>

      <div>
        <h5 className="mb-1 text-xs font-medium uppercase tracking-wide text-gray-500">{t('nuget.install')}</h5>
        <code className="block break-all rounded bg-gray-900 p-2 text-xs text-gray-100">{install}</code>
      </div>

      <div>
        <h5 className="mb-2 flex items-center text-xs font-medium uppercase tracking-wide text-gray-500">
          {executables.length > 0 && <AlertTriangle className="mr-1 h-3.5 w-3.5 text-amber-600" aria-hidden="true" />}
          {t('nuget.executables')}
        </h5>
        {executables.length === 0 ? (
          <p className="text-sm text-gray-500">{t('nuget.noExecutables')}</p>
        ) : (
          <ul className="space-y-1" aria-label={t('nuget.executables')}>
            {executables.map((ex) => (
              <li key={ex.path} className={`rounded border px-2 py-1 text-xs ${KIND_STYLE[ex.kind] || KIND_STYLE.msbuild_import}`}>
                <code className="break-all">{ex.path}</code>
                <span className="ml-2">{t(`nuget.kinds.${ex.kind}`)}</span>
              </li>
            ))}
          </ul>
        )}
      </div>

      <div>
        <h5 className="mb-2 text-xs font-medium uppercase tracking-wide text-gray-500">{t('nuget.dependencies')}</h5>
        {groups.length === 0 ? (
          <p className="text-sm text-gray-500">{t('nuget.noDependencies')}</p>
        ) : (
          <div className="space-y-2">
            {groups.map(({ framework, dependencies }) => (
              <div key={framework || 'any'}>
                <div className="text-xs font-medium text-gray-700">{framework || t('nuget.anyFramework')}</div>
                {dependencies.length === 0 ? (
                  <div className="text-xs text-gray-500">{t('nuget.noDependencies')}</div>
                ) : (
                  <ul className="text-xs text-gray-700">
                    {dependencies.map((d) => (
                      <li key={`${framework}-${d.id}`} className="flex justify-between gap-2">
                        <span>{d.id}</span>
                        <code className="text-gray-500">{d.range || '*'}</code>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </section>
  );
};

export default NuGetPackagePanel;
