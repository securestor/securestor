import React from 'react';
import { ExternalLink, FileSearch, Gavel, ScrollText, ShieldCheck, Trash2, UserX, X } from 'lucide-react';
import ArtifactDetailsPanel from '../ArtifactDetailsPanel';
import ArtifactSBOMPanel, { supportsSBOM } from '../ArtifactSBOMPanel';
import { ComplianceBadge, HoldBadge, ScanBadge, scanState } from './badges';
import { useCurrentUser } from '../../../../hooks/useCurrentUser';
import { ACCESS } from '../../../access/screenAccess';
import { shortName, shortVersion } from '../../../../utils/shorten';

const Section = ({ title, icon: Icon, children }) => (
  <section className="border-t border-slate-100 pt-4">
    <h4 className="mb-3 flex items-center gap-2 text-sm font-semibold text-slate-900">
      {Icon && <Icon className="h-4 w-4 text-slate-500" aria-hidden="true" />}
      {title}
    </h4>
    {children}
  </section>
);

const GovernanceLink = ({ icon: Icon, label, onClick }) => (
  <button
    type="button"
    onClick={onClick}
    className="flex w-full items-center justify-between rounded-lg border border-slate-200 px-3 py-2 text-left text-sm text-slate-700 hover:bg-slate-50"
  >
    <span className="inline-flex items-center gap-2"><Icon className="h-4 w-4 text-slate-500" aria-hidden="true" />{label}</span>
    <ExternalLink className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
  </button>
);

export const ArtifactSidePanel = ({
  t, artifact, repository, onClose, onOpenPage, onOpenRepository, onDownload, onProperties,
  onCopyChecksum, onDelete, onNavigate,
}) => {
  // Delete needs upload rights; the governance screens need audit access.
  const { can, canOpenScreen } = useCurrentUser();
  const canDelete = can(ACCESS.CONTRIBUTE);
  const governanceLinks = [
    { screen: 'legal-holds', icon: Gavel, label: t('inventory.panel.legalHolds') },
    { screen: 'data-erasure', icon: UserX, label: t('inventory.panel.dataErasure') },
    { screen: 'compliance-audit', icon: ScrollText, label: t('inventory.panel.auditLog') },
  ].filter((link) => canOpenScreen(link.screen));

  const v = artifact.vulnerabilities;
  const compliance = artifact.compliance;
  const state = scanState(artifact);

  return (
    <aside className="rounded-xl border border-slate-200 bg-white shadow-sm xl:sticky xl:top-4" aria-label={t('details.title')}>
      <div className="flex items-start justify-between gap-3 border-b border-slate-200 px-5 py-4">
        <div className="min-w-0">
          <h3 className="break-words font-semibold text-slate-900">
            <span title={artifact.name}>{shortName(artifact.name)}</span><span className="text-slate-500" title={artifact.version}>:{shortVersion(artifact.version)}</span>
          </h3>
          <div className="mt-1.5 flex flex-wrap gap-1.5">
            <ScanBadge artifact={artifact} t={t} />
            <ComplianceBadge artifact={artifact} t={t} />
            <HoldBadge artifact={artifact} t={t} />
          </div>
        </div>
        <button type="button" onClick={onClose} className="rounded p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700" aria-label={t('common:buttons.close')}>
          <X className="h-4 w-4" />
        </button>
      </div>

      <div className="max-h-[calc(100vh-10rem)] space-y-4 overflow-y-auto p-5">
        <ArtifactDetailsPanel
          artifact={artifact}
          onCopyChecksum={onCopyChecksum}
          repositoryTarget={repository}
          onOpenRepository={onOpenRepository}
          showSecuritySummary={false}
        >
          <button
            type="button"
            onClick={onOpenPage}
            className="mb-2 w-full rounded-lg bg-slate-900 px-3 py-2 text-sm font-medium text-white hover:bg-slate-700"
          >
            {t('details.openPage')}
          </button>
          <div className="grid grid-cols-2 gap-2">
            <button type="button" onClick={onDownload} className="rounded-lg bg-blue-600 px-3 py-2 text-sm font-medium text-white hover:bg-blue-700">
              {t('actions.download')}
            </button>
            <button type="button" onClick={onProperties} className="rounded-lg border border-blue-200 bg-blue-50 px-3 py-2 text-sm font-medium text-blue-700 hover:bg-blue-100">
              {t('actions.viewProperties')}
            </button>
          </div>
        </ArtifactDetailsPanel>

        <Section title={t('details.securityScan')} icon={ShieldCheck}>
          {state === 'unscanned' ? (
            <p className="text-sm text-slate-600">{t('inventory.panel.unscanned')}</p>
          ) : state === 'failed' ? (
            <p className="rounded-lg bg-red-50 px-3 py-2 text-sm text-red-800">{t('inventory.panel.scanFailed')}</p>
          ) : (
            <>
              {v.malware > 0 && (
                <p className="mb-3 rounded-lg bg-red-600 px-3 py-2 text-sm font-medium text-white">
                  {t('inventory.panel.malware', { count: v.malware })}
                </p>
              )}
              {state === 'malwareFailed' && (
                <p className="mb-3 rounded-lg bg-red-50 px-3 py-2 text-sm text-red-800">{t('inventory.panel.malwareScanFailed')}</p>
              )}
              <div className="grid grid-cols-4 gap-2 text-center">
                {[['critical', v.critical, 'text-red-700'], ['high', v.high, 'text-orange-700'], ['medium', v.medium, 'text-yellow-700'], ['low', v.low, 'text-slate-700']].map(([sev, n, cls]) => (
                  <div key={sev} className="rounded-lg bg-slate-50 py-2">
                    <div className={`text-lg font-semibold ${n > 0 ? cls : 'text-slate-400'}`}>{n}</div>
                    <div className="text-[11px] text-slate-500">{t(`vulnerabilities.${sev}`)}</div>
                  </div>
                ))}
              </div>
            </>
          )}
          {v?.scanned_at && (
            <p className="mt-2 text-xs text-slate-500">{t('inventory.scan.scannedAt', { date: new Date(v.scanned_at).toLocaleString() })}</p>
          )}
          <button
            type="button"
            onClick={() => onOpenPage('findings')}
            className="mt-3 inline-flex items-center gap-1.5 text-sm font-medium text-blue-700 hover:underline"
          >
            <FileSearch className="h-4 w-4" aria-hidden="true" /> {t('details.viewFullReport')}
          </button>
        </Section>

        {supportsSBOM(artifact) && <ArtifactSBOMPanel artifact={artifact} />}

        <Section title={t('inventory.panel.compliance')} icon={ScrollText}>
          {compliance ? (
            <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1.5 text-sm">
              <dt className="text-slate-500">{t('compliance.status')}</dt><dd><ComplianceBadge artifact={artifact} t={t} /></dd>
              <dt className="text-slate-500">{t('compliance.score')}</dt><dd className="font-medium text-slate-900">{compliance.score}%</dd>
              <dt className="text-slate-500">{t('inventory.panel.audited')}</dt>
              <dd className="text-slate-700">{new Date(compliance.audited_at).toLocaleString()}{compliance.auditor ? ` · ${compliance.auditor}` : ''}</dd>
            </dl>
          ) : (
            <p className="text-sm text-slate-600">{t('inventory.panel.notAudited')}</p>
          )}
          {artifact.legal_hold && (
            <p className="mt-3 rounded-lg bg-purple-50 px-3 py-2 text-sm text-purple-900">{t(`inventory.hold.${artifact.legal_hold}Help`)}</p>
          )}
          {governanceLinks.length > 0 && (
            <div className="mt-3 space-y-2">
              {governanceLinks.map((link) => (
                <GovernanceLink key={link.screen} icon={link.icon} label={link.label} onClick={() => onNavigate(link.screen)} />
              ))}
            </div>
          )}
        </Section>

        {canDelete && (
        <div className="border-t border-slate-100 pt-4">
          <button
            type="button"
            onClick={onDelete}
            disabled={artifact.legal_hold === 'active'}
            title={artifact.legal_hold === 'active' ? t('inventory.panel.deleteBlocked') : undefined}
            className="inline-flex w-full items-center justify-center gap-2 rounded-lg border border-red-200 px-3 py-2 text-sm font-medium text-red-700 hover:bg-red-50 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Trash2 className="h-4 w-4" aria-hidden="true" /> {t('actions.delete')}
          </button>
          {artifact.legal_hold === 'active' && <p className="mt-1.5 text-center text-xs text-slate-500">{t('inventory.panel.deleteBlocked')}</p>}
        </div>
        )}
      </div>
    </aside>
  );
};
