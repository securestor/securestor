import React from 'react';
import { ArrowDown, ArrowUp, ArrowUpDown, Download, Package } from 'lucide-react';
import { ComplianceBadge, HoldBadge, ScanBadge, SeverityCounts, formatBytes } from './badges';

const SortHeader = ({ column, label, state, onSort, className = '' }) => {
  const active = state.sort_by === column;
  const Icon = !active ? ArrowUpDown : state.sort_order === 'asc' ? ArrowUp : ArrowDown;
  return (
    <th scope="col" className={`px-3 py-2.5 ${className}`} aria-sort={active ? (state.sort_order === 'asc' ? 'ascending' : 'descending') : 'none'}>
      <button
        type="button"
        onClick={() => onSort(column, active && state.sort_order === 'desc' ? 'asc' : 'desc')}
        className="inline-flex items-center gap-1 font-semibold uppercase tracking-wide hover:text-slate-900"
      >
        {label}
        <Icon className={`h-3.5 w-3.5 ${active ? 'text-blue-700' : 'text-slate-300'}`} aria-hidden="true" />
      </button>
    </th>
  );
};

const formatDate = (value) => {
  const d = value ? new Date(value) : null;
  return d && !Number.isNaN(d.getTime()) ? d.toLocaleDateString() : '—';
};

export const ArtifactTable = ({
  t, artifacts, state, onSort, selectedId, onSelect, onDownload, onOpenRepository, loading, emptyState,
}) => {
  if (artifacts.length === 0 && !loading) {
    return (
      <div className="rounded-xl border border-dashed border-slate-300 bg-white px-6 py-14 text-center">
        <Package className="mx-auto h-8 w-8 text-slate-400" aria-hidden="true" />
        {emptyState}
      </div>
    );
  }
  return (
    <div className={`overflow-x-auto rounded-xl border border-slate-200 bg-white shadow-sm transition-opacity ${loading ? 'opacity-60' : ''}`} aria-busy={loading}>
      <table className="min-w-full text-sm">
        <thead className="border-b border-slate-200 bg-slate-50 text-left text-xs text-slate-500">
          <tr>
            <SortHeader column="name" label={t('inventory.columns.artifact')} state={state} onSort={onSort} />
            <SortHeader column="repository" label={t('inventory.columns.repository')} state={state} onSort={onSort} className="hidden md:table-cell" />
            <SortHeader column="critical" label={t('inventory.columns.security')} state={state} onSort={onSort} />
            <th scope="col" className="hidden px-3 py-2.5 font-semibold uppercase tracking-wide lg:table-cell">{t('inventory.columns.compliance')}</th>
            <SortHeader column="size" label={t('inventory.columns.size')} state={state} onSort={onSort} className="hidden text-right xl:table-cell" />
            <SortHeader column="uploaded_at" label={t('inventory.columns.uploaded')} state={state} onSort={onSort} className="hidden sm:table-cell" />
            <th scope="col" className="px-3 py-2.5"><span className="sr-only">{t('inventory.columns.actions')}</span></th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-100">
          {artifacts.map((a) => {
            const selected = selectedId === a.id;
            return (
              <tr
                key={a.id}
                onClick={() => onSelect(a)}
                className={`cursor-pointer align-top transition ${selected ? 'bg-blue-50/70' : 'hover:bg-slate-50'}`}
              >
                <td className="max-w-[22rem] px-3 py-2.5">
                  <button
                    type="button"
                    aria-pressed={selected}
                    onClick={(e) => { e.stopPropagation(); onSelect(a); }}
                    className="flex max-w-full text-left font-medium text-slate-900 outline-none hover:text-blue-700 focus-visible:ring-2 focus-visible:ring-blue-500"
                    title={`${a.name}:${a.version}`}
                  >
                    <span className="min-w-0 truncate">{a.name}</span>
                    <span className="max-w-[45%] shrink-0 truncate text-slate-500">:{a.version}</span>
                  </button>
                  <div className="mt-1 flex flex-wrap items-center gap-1.5">
                    <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[11px] font-medium uppercase text-slate-600">{a.type}</span>
                    {a.metadata?.oci_model && (
                      <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[11px] font-medium text-slate-600">{t('aiModel')}</span>
                    )}
                    <HoldBadge artifact={a} t={t} />
                    {a.tags?.slice(0, 3).map((tag) => (
                      <span key={tag} title={tag} className="max-w-[9rem] truncate rounded bg-blue-50 px-1.5 py-0.5 text-[11px] text-blue-700">{tag}</span>
                    ))}
                    {a.tags?.length > 3 && <span className="text-[11px] text-slate-500" title={a.tags.slice(3).join(', ')}>+{a.tags.length - 3}</span>}
                  </div>
                </td>
                <td className="hidden px-3 py-2.5 md:table-cell">
                  <button
                    type="button"
                    onClick={(e) => { e.stopPropagation(); onOpenRepository(a); }}
                    className="text-left text-blue-700 hover:underline"
                  >
                    {a.repository}
                  </button>
                </td>
                <td className="px-3 py-2.5">
                  <ScanBadge artifact={a} t={t} />
                  <div className="mt-1"><SeverityCounts artifact={a} /></div>
                </td>
                <td className="hidden px-3 py-2.5 lg:table-cell"><ComplianceBadge artifact={a} t={t} /></td>
                <td className="hidden whitespace-nowrap px-3 py-2.5 text-right text-slate-600 xl:table-cell">{formatBytes(a.size)}</td>
                <td className="hidden whitespace-nowrap px-3 py-2.5 text-slate-600 sm:table-cell">
                  {formatDate(a.uploaded_at)}
                  {a.uploaded_by && <div className="max-w-[10rem] truncate text-xs text-slate-400" title={a.uploaded_by}>{a.uploaded_by}</div>}
                </td>
                <td className="px-3 py-2.5 text-right">
                  <button
                    type="button"
                    onClick={(e) => { e.stopPropagation(); onDownload(a); }}
                    className="rounded-md p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-900"
                    title={t('actions.download')}
                    aria-label={`${t('actions.download')} ${a.name}:${a.version}`}
                  >
                    <Download className="h-4 w-4" />
                  </button>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
};
