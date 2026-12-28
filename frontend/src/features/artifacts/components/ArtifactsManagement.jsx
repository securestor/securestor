import React, { useEffect, useState } from 'react';
import {
  AlertTriangle, CheckCircle2, ChevronLeft, ChevronRight, Download, HardDrive, Package, RefreshCw, Search, ShieldAlert,
} from 'lucide-react';
import ArtifactAPI from '../../../services/api/artifactAPI';
import { downloadErrorMessage } from '../../../services/api/repositoryArtifactsAPI';
import PropertiesDialog from './PropertiesDialog';
import { ArtifactTable } from './inventory/ArtifactTable';
import { ArtifactSidePanel } from './inventory/ArtifactSidePanel';
import { formatBytes } from './inventory/badges';
import { useArtifactList, VIEWS, PAGE_SIZES } from '../hooks/useArtifactList';
import { useToast } from '../../../context/ToastContext';
import { useTranslation } from '../../../hooks/useTranslation';
import { useDashboard } from '../../../context/DashboardContext/useDashboard';
import { confirmAction } from '../../../components/common/ConfirmDialog/confirmAction';

const selectCls = 'rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-700 outline-none focus:border-blue-500 focus:ring-2 focus:ring-blue-100';

const copyText = async (text) => {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const area = document.createElement('textarea');
  area.value = text;
  document.body.appendChild(area);
  area.select();
  document.execCommand('copy');
  area.remove();
};

// ArtifactsManagement is the tenant's artifact inventory: a server-filtered,
// server-sorted, paged table with tenant-wide counts and a details panel.
const ArtifactsManagement = () => {
  const { t } = useTranslation('artifacts');
  const { repositories, setSelectedRepo, openArtifact, setActiveTab } = useDashboard();
  const { showDeleted, showError, showSuccess } = useToast();
  const list = useArtifactList();
  const { state, update, summary } = list;

  const [selected, setSelected] = useState(null);
  const [propertiesArtifact, setPropertiesArtifact] = useState(null);
  const [exporting, setExporting] = useState(false);

  // Keep the panel on fresh data, and close it when its artifact leaves the page.
  useEffect(() => {
    if (!selected) return;
    const fresh = list.artifacts.find((a) => a.id === selected.id);
    if (!list.loading) setSelected(fresh || null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [list.artifacts]);

  const repositoryOf = (artifact) =>
    repositories.find((r) => String(r.id) === String(artifact.repository_id)) ||
    repositories.find((r) => r.name === artifact.repository) || null;

  const openRepository = (artifact) => {
    const repo = repositoryOf(artifact);
    if (repo) setSelectedRepo(repo);
  };

  const handleDownload = async (artifact) => {
    try {
      await ArtifactAPI.downloadArtifact(artifact.id, `${artifact.name}-${artifact.version}`);
    } catch (err) {
      showError(downloadErrorMessage(err, t('messages.downloadFailed')));
    }
  };

  const handleDelete = async (artifact) => {
    if (!(await confirmAction({ action: 'delete', title: t('inventory.deleteConfirm', { name: `${artifact.name}:${artifact.version}` }), message: t('inventory.deleteConfirmNote') }))) return;
    try {
      await ArtifactAPI.deleteArtifact(artifact.id);
      setSelected(null);
      list.reload();
      showDeleted(t('messages.deletedSuccess', { name: `${artifact.name}:${artifact.version}` }));
    } catch (err) {
      showError(`${t('messages.deleteFailed')}: ${err.message}`);
    }
  };

  const handleCopyChecksum = async (checksum) => {
    try {
      await copyText(checksum);
      showSuccess(t('messages.checksumCopied'));
    } catch {
      showError(t('messages.checksumCopyFailed'));
    }
  };

  const handleExport = async () => {
    setExporting(true);
    try {
      await ArtifactAPI.exportArtifacts(list.exportParams);
    } catch (err) {
      showError(`${t('inventory.exportFailed')}: ${err.message}`);
    } finally {
      setExporting(false);
    }
  };

  const cards = [
    { key: 'total', label: t('workspace.totalTitle'), value: summary?.total, detail: summary ? formatBytes(summary.total_size) : '', icon: HardDrive, color: 'text-blue-700 bg-blue-50' },
    { key: 'compliant', label: t('workspace.compliantTitle'), value: summary?.compliant, detail: summary ? t('inventory.cards.notAudited', { count: summary.not_audited }) : '', icon: CheckCircle2, color: 'text-emerald-700 bg-emerald-50', view: null },
    { key: 'attention', label: t('workspace.attentionTitle'), value: summary ? summary.with_critical + summary.with_high : undefined, detail: summary ? t('inventory.cards.attentionDetail', { failed: summary.scan_failed, unscanned: summary.unscanned }) : '', icon: AlertTriangle, color: 'text-amber-700 bg-amber-50', view: 'attention' },
    { key: 'critical', label: t('workspace.criticalTitle'), value: summary?.critical_findings, detail: summary ? t('inventory.cards.criticalDetail', { count: summary.with_critical, malware: summary.with_malware }) : '', icon: ShieldAlert, color: 'text-rose-700 bg-rose-50', view: 'critical' },
  ];
  const typeOptions = Object.entries(summary?.types || {}).sort((a, b) => a[0].localeCompare(b[0]));
  if (state.type && !summary?.types?.[state.type]) typeOptions.push([state.type, 0]);

  if (list.initialLoading) {
    return (
      <div className="flex min-h-[50vh] items-center justify-center">
        <div className="flex items-center gap-3 rounded-xl border border-slate-200 bg-white px-5 py-4 text-sm text-slate-600 shadow-sm">
          <RefreshCw className="h-4 w-4 animate-spin text-blue-700" /> {t('common:status.loading')}
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-full w-full bg-slate-50 p-4 md:p-6">
      <div className="mx-auto max-w-[1600px]">
        <header className="mb-5 flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <div className="flex items-center gap-2 text-sm font-medium text-blue-700">
              <Package className="h-4 w-4" aria-hidden="true" /> {t('workspace.governance')}
            </div>
            <h1 className="mt-1 text-2xl font-bold tracking-tight text-slate-950 md:text-3xl">{t('title')}</h1>
            <p className="mt-1 text-sm text-slate-600">{t('workspace.description')}</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button type="button" onClick={list.reload} disabled={list.loading}
              className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 shadow-sm hover:bg-slate-50 disabled:opacity-60">
              <RefreshCw className={`h-4 w-4 ${list.loading ? 'animate-spin' : ''}`} aria-hidden="true" /> {t('common:buttons.refresh')}
            </button>
            <button type="button" onClick={handleExport} disabled={exporting || list.total === 0}
              title={t('inventory.exportHelp')}
              className="inline-flex items-center gap-2 rounded-lg bg-blue-700 px-4 py-2 text-sm font-medium text-white shadow-sm hover:bg-blue-800 disabled:opacity-50">
              <Download className="h-4 w-4" aria-hidden="true" /> {exporting ? t('inventory.exporting') : t('inventory.exportCsv', { count: list.total })}
            </button>
          </div>
        </header>

        <div className="mb-5 grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
          {cards.map((card) => {
            const Body = card.view ? 'button' : 'div';
            return (
              <Body key={card.key} type={card.view ? 'button' : undefined}
                onClick={card.view ? () => update({ view: card.view }) : undefined}
                className={`rounded-xl border border-slate-200 bg-white p-4 text-left shadow-sm ${card.view ? 'transition hover:border-blue-300 hover:shadow' : ''}`}>
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <p className="text-sm font-medium text-slate-600">{card.label}</p>
                    <p className="mt-2 text-2xl font-semibold tracking-tight text-slate-950">{card.value ?? '—'}</p>
                    <p className="mt-1 text-xs text-slate-500">{card.detail}</p>
                  </div>
                  <span className={`rounded-lg p-2 ${card.color}`}><card.icon className="h-5 w-5" aria-hidden="true" /></span>
                </div>
              </Body>
            );
          })}
        </div>

        {list.error && (
          <div role="alert" className="mb-4 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900">
            <span>{list.artifacts.length ? t('workspace.refreshFailed') : list.error}</span>
            <button type="button" onClick={list.reload} className="font-semibold underline underline-offset-2">{t('workspace.retry')}</button>
          </div>
        )}

        <div className="mb-3 rounded-xl border border-slate-200 bg-white p-3 shadow-sm">
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative min-w-[16rem] flex-1">
              <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" aria-hidden="true" />
              <input type="search" value={list.searchText} onChange={(e) => list.setSearchText(e.target.value)}
                placeholder={t('inventory.searchPlaceholder')} aria-label={t('inventory.searchPlaceholder')} maxLength={200}
                className="w-full rounded-lg border border-slate-300 py-2 pl-10 pr-3 text-sm outline-none focus:border-blue-500 focus:ring-2 focus:ring-blue-100" />
            </div>
            <select value={state.type || 'all'} onChange={(e) => update({ type: e.target.value })} aria-label={t('filterOptions.type')} className={selectCls}>
              <option value="all">{t('workspace.allTypes')}</option>
              {typeOptions.map(([type, n]) => <option key={type} value={type}>{type} ({n})</option>)}
            </select>
            <select value={state.compliance || 'all'} onChange={(e) => update({ compliance: e.target.value })} aria-label={t('filterOptions.complianceStatus')} className={selectCls}>
              <option value="all">{t('workspace.allStatuses')}</option>
              {['compliant', 'review', 'non-compliant', 'pending'].map((s) => <option key={s} value={s}>{t(`inventory.compliance.${s}`)}</option>)}
            </select>
            <select value={state.sort_by} onChange={(e) => update({ sort_by: e.target.value, sort_order: '' })} aria-label={t('inventory.sortBy')} className={selectCls}>
              {['uploaded_at', 'name', 'critical', 'size', 'downloads', 'repository', 'type'].map((c) => (
                <option key={c} value={c}>{t(`inventory.sort.${c}`)}</option>
              ))}
            </select>
            {list.hasFilters && (
              <button type="button" onClick={list.clearFilters} className="px-2 text-sm font-medium text-blue-700 hover:text-blue-900">
                {t('filters.clearFilters')}
              </button>
            )}
          </div>
        </div>

        <nav className="mb-4 overflow-x-auto rounded-xl border border-slate-200 bg-white shadow-sm" aria-label={t('inventory.views')}>
          <div className="flex min-w-max" role="tablist">
            {VIEWS.map((view) => {
              const active = state.view === view.id;
              const count = !summary ? null : view.count ? view.count(summary) : summary.total;
              return (
                <button key={view.id} type="button" role="tab" aria-selected={active} onClick={() => update({ view: view.id })}
                  className={`flex items-center gap-2 whitespace-nowrap border-b-2 px-4 py-3 text-sm transition ${active ? 'border-blue-700 font-semibold text-blue-800' : 'border-transparent text-slate-600 hover:bg-slate-50 hover:text-slate-900'}`}>
                  {t(`inventory.view.${view.id}`)}
                  {count !== null && (
                    <span className={`rounded-full px-2 py-0.5 text-xs ${active ? 'bg-blue-100 text-blue-800' : count > 0 && view.id !== 'all' ? 'bg-amber-100 text-amber-800' : 'bg-slate-100 text-slate-600'}`}>{count}</span>
                  )}
                </button>
              );
            })}
          </div>
        </nav>

        <div className={`grid grid-cols-1 items-start gap-4 ${selected ? 'xl:grid-cols-[minmax(0,1fr)_400px]' : ''}`}>
          <div className="min-w-0">
            <ArtifactTable
              t={t}
              artifacts={list.artifacts}
              state={state}
              loading={list.loading}
              selectedId={selected?.id}
              onSelect={setSelected}
              onSort={(sort_by, sort_order) => update({ sort_by, sort_order })}
              onDownload={handleDownload}
              onOpenRepository={openRepository}
              emptyState={(
                <>
                  <h2 className="mt-3 text-base font-semibold text-slate-900">{list.hasFilters ? t('workspace.noMatches') : t('list.noArtifacts')}</h2>
                  {list.hasFilters && (
                    <>
                      <p className="mt-1 text-sm text-slate-500">{t('workspace.adjustFilters')}</p>
                      <button type="button" onClick={list.clearFilters} className="mt-4 text-sm font-semibold text-blue-700 hover:text-blue-900">{t('filters.clearFilters')}</button>
                    </>
                  )}
                </>
              )}
            />

            {list.total > 0 && (
              <div className="mt-3 flex flex-wrap items-center justify-between gap-3 text-sm text-slate-600">
                <span>
                  {t('inventory.range', {
                    from: (state.page - 1) * state.limit + 1,
                    to: Math.min(state.page * state.limit, list.total),
                    total: list.total,
                  })}
                </span>
                <div className="flex items-center gap-2">
                  <label className="flex items-center gap-1.5">
                    <span>{t('inventory.perPage')}</span>
                    <select value={state.limit} onChange={(e) => update({ limit: Number(e.target.value) })} className={`${selectCls} py-1`}>
                      {PAGE_SIZES.map((n) => <option key={n} value={n}>{n}</option>)}
                    </select>
                  </label>
                  <button type="button" onClick={() => update({ page: state.page - 1 })} disabled={list.loading || state.page <= 1}
                    className="rounded-lg border border-slate-300 bg-white p-1.5 hover:bg-slate-50 disabled:opacity-40" aria-label={t('workspace.previousPage')}>
                    <ChevronLeft className="h-4 w-4" />
                  </button>
                  <span className="tabular-nums">{state.page} / {list.pageCount}</span>
                  <button type="button" onClick={() => update({ page: state.page + 1 })} disabled={list.loading || state.page >= list.pageCount}
                    className="rounded-lg border border-slate-300 bg-white p-1.5 hover:bg-slate-50 disabled:opacity-40" aria-label={t('workspace.nextPage')}>
                    <ChevronRight className="h-4 w-4" />
                  </button>
                </div>
              </div>
            )}
          </div>

          {selected && (
            <ArtifactSidePanel
              t={t}
              artifact={selected}
              repository={repositoryOf(selected)}
              onClose={() => setSelected(null)}
              onOpenPage={(tab) => openArtifact(selected.id, repositoryOf(selected)?.name || selected.repository, typeof tab === 'string' ? tab : undefined)}
              onOpenRepository={() => openRepository(selected)}
              onDownload={() => handleDownload(selected)}
              onProperties={() => setPropertiesArtifact(selected)}
              onCopyChecksum={handleCopyChecksum}
              onDelete={() => handleDelete(selected)}
              onNavigate={setActiveTab}
            />
          )}
        </div>
      </div>

      <PropertiesDialog
        isOpen={Boolean(propertiesArtifact)}
        onClose={() => setPropertiesArtifact(null)}
        artifact={propertiesArtifact}
        onPropertiesUpdated={list.reload}
      />
    </div>
  );
};

export default ArtifactsManagement;
