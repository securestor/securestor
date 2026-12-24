import React, { useCallback, useEffect, useState } from 'react';
import {
  Archive, CheckCircle2, ChevronLeft, ChevronRight, Download, Eraser, FileText, Gavel, RefreshCw, Scale, Search, ShieldAlert, ShieldCheck, XCircle,
} from 'lucide-react';
import complianceAPI from '../../../services/api/complianceAPI';
import { Drawer, button, input, sectionTitle, when } from '../../lifecycles/components/ui';

// The compliance audit trail: every legal hold, erasure, retention, policy
// and export action, read from the organization's audit log. That log is
// append-only and hash-chained, so the trail can be checked for tampering.

export const AREAS = {
  legal_hold: { label: 'Legal holds', icon: Gavel, tone: 'text-amber-600' },
  erasure: { label: 'Erasure', icon: Eraser, tone: 'text-red-600' },
  retention: { label: 'Retention', icon: Archive, tone: 'text-blue-600' },
  policy: { label: 'Policies', icon: Scale, tone: 'text-purple-600' },
  export: { label: 'Exports', icon: Download, tone: 'text-gray-600' },
  cra: { label: 'CRA reports', icon: FileText, tone: 'text-emerald-600' },
};

const PAGE = 50;

// actionLabel turns "erasure.execution_completed" into "Execution completed".
export function actionLabel(action) {
  const tail = (action || '').split('.').pop().replace(/_/g, ' ');
  return tail.charAt(0).toUpperCase() + tail.slice(1);
}

const emptyFilters = { area: '', outcome: '', actor_id: '', from: '', to: '', q: '' };

const ComplianceAuditLogs = () => {
  const [filters, setFilters] = useState(emptyFilters);
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(0);
  const [events, setEvents] = useState([]);
  const [total, setTotal] = useState(0);
  const [summary, setSummary] = useState(null);
  const [integrity, setIntegrity] = useState(null);
  const [checking, setChecking] = useState(false);
  const [state, setState] = useState({ loading: true, error: '' });
  const [open, setOpen] = useState(null);

  const setFilter = (k) => (e) => { setPage(0); setFilters((f) => ({ ...f, [k]: e.target.value })); };

  // Search follows typing, a moment after it stops.
  useEffect(() => {
    const t = setTimeout(() => { setPage(0); setFilters((f) => (f.q === search.trim() ? f : { ...f, q: search.trim() })); }, 300);
    return () => clearTimeout(t);
  }, [search]);

  const load = useCallback(async () => {
    setState((s) => ({ ...s, loading: true }));
    try {
      const data = await complianceAPI.getComplianceAuditLogs({ ...filters, limit: PAGE, offset: page * PAGE });
      setEvents(data.events || []);
      setTotal(data.total || 0);
      setState({ loading: false, error: '' });
    } catch (err) {
      setEvents([]);
      setTotal(0);
      setState({
        loading: false,
        error: err.status === 403 ? 'Only auditors, security administrators and administrators can see the compliance audit trail.' : err.message,
      });
    }
  }, [filters, page]);
  useEffect(() => { load(); }, [load]);

  useEffect(() => {
    complianceAPI.getComplianceAuditSummary(30).then((d) => setSummary(d.summary)).catch(() => setSummary(null));
  }, []);

  const verify = async () => {
    setChecking(true);
    try {
      const d = await complianceAPI.verifyComplianceAuditTrail();
      setIntegrity(d.integrity);
    } catch (err) {
      setIntegrity({ error: err.message });
    } finally {
      setChecking(false);
    }
  };

  const [exportError, setExportError] = useState('');
  const exportAs = async (format) => {
    setExportError('');
    try {
      await complianceAPI.exportComplianceAuditLogs({ ...filters, format });
    } catch (err) {
      setExportError(err.message);
    }
  };

  const pages = Math.max(1, Math.ceil(total / PAGE));
  const filtered = Object.values(filters).some(Boolean);

  return (
    <div className="mx-auto max-w-6xl space-y-5 p-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2 text-2xl font-semibold text-gray-900 dark:text-white">
            <ShieldCheck className="h-6 w-6 text-emerald-600" aria-hidden="true" /> Compliance audit trail
          </h1>
          <p className="mt-1 max-w-2xl text-sm text-gray-600 dark:text-gray-400">
            Every legal hold, erasure, retention, policy and export action: who did it, when, and to what. The trail is part
            of the organization&apos;s tamper-evident audit log and cannot be edited.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button type="button" className={button} onClick={verify} disabled={checking}>
            <ShieldCheck className="h-4 w-4" aria-hidden="true" /> {checking ? 'Checking…' : 'Verify integrity'}
          </button>
          <button type="button" className={button} onClick={() => exportAs('csv')}><Download className="h-4 w-4" aria-hidden="true" /> CSV</button>
          <button type="button" className={button} onClick={() => exportAs('json')}><Download className="h-4 w-4" aria-hidden="true" /> JSON</button>
          <button type="button" className={button} onClick={load} aria-label="Refresh">
            <RefreshCw className={`h-4 w-4 ${state.loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          </button>
        </div>
      </header>

      {integrity && <IntegrityBanner report={integrity} />}
      {exportError && <p role="alert" className="rounded-md bg-red-50 px-3 py-2 text-sm text-red-800">{exportError}</p>}

      {summary && (
        <section aria-label="Last 30 days" className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-8">
          <Stat label="Events, 30 days" value={summary.total} />
          <Stat label="Failed" value={summary.failures} tone={summary.failures ? 'text-red-700 dark:text-red-300' : ''} />
          {Object.entries(AREAS).map(([id, a]) => (
            <button key={id} type="button" onClick={() => { setPage(0); setFilters((f) => ({ ...f, area: f.area === id ? '' : id })); }}
              aria-pressed={filters.area === id}
              className={`rounded-lg border px-3 py-2 text-left ${filters.area === id ? 'border-blue-500 bg-blue-50 dark:bg-blue-900/20' : 'border-gray-200 bg-white dark:border-gray-700 dark:bg-gray-800'}`}>
              <span className="flex items-center gap-1 text-xs text-gray-500"><a.icon className={`h-3.5 w-3.5 ${a.tone}`} aria-hidden="true" /> {a.label}</span>
              <span className="text-lg font-semibold text-gray-900 dark:text-white">{summary.by_area?.[id] || 0}</span>
            </button>
          ))}
        </section>
      )}

      <div className="flex flex-wrap items-end gap-2">
        <label className="relative min-w-[14rem] flex-1">
          <span className="sr-only">Search</span>
          <Search className="pointer-events-none absolute left-2.5 top-2 h-4 w-4 text-gray-400" aria-hidden="true" />
          <input className={`${input} pl-8`} value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search summaries, actions, people, IDs" />
        </label>
        <select aria-label="Area" className={`${input} w-auto`} value={filters.area} onChange={setFilter('area')}>
          <option value="">All areas</option>
          {Object.entries(AREAS).map(([id, a]) => <option key={id} value={id}>{a.label}</option>)}
        </select>
        <select aria-label="Outcome" className={`${input} w-auto`} value={filters.outcome} onChange={setFilter('outcome')}>
          <option value="">Any outcome</option><option value="success">Succeeded</option><option value="failure">Failed</option>
        </select>
        <select aria-label="Person" className={`${input} w-auto`} value={filters.actor_id} onChange={setFilter('actor_id')}>
          <option value="">Anyone</option>
          {(summary?.actors || []).map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
        </select>
        <label className="text-xs text-gray-500">From<input type="date" className={`${input} mt-0.5 w-auto`} value={filters.from} onChange={setFilter('from')} /></label>
        <label className="text-xs text-gray-500">To<input type="date" className={`${input} mt-0.5 w-auto`} value={filters.to} onChange={setFilter('to')} /></label>
        {filtered && <button type="button" className={button} onClick={() => { setSearch(''); setPage(0); setFilters(emptyFilters); }}>Clear</button>}
      </div>

      {state.error && <p role="alert" className="rounded-md bg-red-50 px-3 py-2 text-sm text-red-800 dark:bg-red-900/30 dark:text-red-200">{state.error}</p>}

      {!state.loading && !state.error && events.length === 0 && (
        <p className="py-10 text-center text-sm text-gray-500">{filtered ? 'No events match these filters.' : 'No compliance activity yet.'}</p>
      )}

      {events.length > 0 && (
        <div className="relative overflow-x-auto rounded-lg border border-gray-200 dark:border-gray-700">
          <table className="min-w-full divide-y divide-gray-200 text-sm dark:divide-gray-700">
            <thead className="bg-gray-50 text-left text-xs text-gray-500 dark:bg-gray-800 dark:text-gray-400">
              <tr><th className="px-3 py-2">When</th><th className="px-3 py-2">Area</th><th className="px-3 py-2">What happened</th><th className="px-3 py-2">Who</th><th className="px-3 py-2"><span className="sr-only">Outcome</span></th></tr>
            </thead>
            <tbody className="divide-y divide-gray-100 bg-white dark:divide-gray-700 dark:bg-gray-900">
              {events.map((e) => {
                const a = AREAS[e.area];
                const Icon = a?.icon || FileText;
                return (
                  <tr key={e.id} className="cursor-pointer hover:bg-gray-50 dark:hover:bg-gray-800" onClick={() => setOpen(e)}>
                    <td className="whitespace-nowrap px-3 py-2 text-gray-500">{when(e.at)}</td>
                    <td className="whitespace-nowrap px-3 py-2"><span className="inline-flex items-center gap-1 text-gray-700 dark:text-gray-300"><Icon className={`h-3.5 w-3.5 ${a?.tone || ''}`} aria-hidden="true" /> {a?.label || e.area}</span></td>
                    <td className="px-3 py-2">
                      <button type="button" className="text-left text-gray-900 hover:underline dark:text-white" onClick={(ev) => { ev.stopPropagation(); setOpen(e); }}>
                        {e.summary || actionLabel(e.action)}
                      </button>
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 text-gray-600 dark:text-gray-300">{e.actor || 'system'}</td>
                    <td className="px-3 py-2">
                      {e.success
                        ? <CheckCircle2 className="h-4 w-4 text-emerald-600" aria-label="Succeeded" />
                        : <XCircle className="h-4 w-4 text-red-600" aria-label="Failed" />}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {total > PAGE && (
        <nav className="flex items-center justify-between text-sm text-gray-600 dark:text-gray-300" aria-label="Pages">
          <span>{page * PAGE + 1}–{Math.min(total, (page + 1) * PAGE)} of {total}</span>
          <div className="flex gap-2">
            <button type="button" className={button} disabled={page === 0} onClick={() => setPage((p) => p - 1)}><ChevronLeft className="h-4 w-4" aria-hidden="true" /> Newer</button>
            <button type="button" className={button} disabled={page + 1 >= pages} onClick={() => setPage((p) => p + 1)}>Older <ChevronRight className="h-4 w-4" aria-hidden="true" /></button>
          </div>
        </nav>
      )}

      {open && <EventDrawer event={open} onClose={() => setOpen(null)} />}
    </div>
  );
};

function Stat({ label, value, tone = '' }) {
  return (
    <div className="rounded-lg border border-gray-200 bg-white px-3 py-2 dark:border-gray-700 dark:bg-gray-800">
      <span className="block text-xs text-gray-500">{label}</span>
      <span className={`text-lg font-semibold text-gray-900 dark:text-white ${tone}`}>{value}</span>
    </div>
  );
}

export function IntegrityBanner({ report }) {
  if (report.error) {
    return <p role="alert" className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">{report.error}</p>;
  }
  if (report.intact) {
    return (
      <div role="status" className="flex items-start gap-3 rounded-lg border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-800 dark:bg-emerald-900/20 dark:text-emerald-100">
        <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0" aria-hidden="true" />
        <div>
          <p className="font-semibold">The audit log is intact.</p>
          <p className="text-xs">
            {report.entries_checked} entries and {report.checkpoints_checked} signed checkpoint{report.checkpoints_checked === 1 ? '' : 's'} verified
            {report.last_checkpoint_at ? `; last checkpoint ${when(report.last_checkpoint_at)}` : ''}
            {report.entries_after_last_checkpoint ? `; ${report.entries_after_last_checkpoint} newer entries not yet checkpointed` : ''}. Checked {when(report.verified_at)}.
          </p>
        </div>
      </div>
    );
  }
  return (
    <div role="alert" className="flex items-start gap-3 rounded-lg border border-red-300 bg-red-50 px-4 py-3 text-sm text-red-900 dark:border-red-800 dark:bg-red-900/20 dark:text-red-100">
      <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0" aria-hidden="true" />
      <div>
        <p className="font-semibold">The audit log failed verification{report.broken_at_seq ? ` at entry ${report.broken_at_seq}` : ''}.</p>
        <ul className="mt-1 list-disc pl-4 text-xs">{(report.problems || []).map((p) => <li key={p}>{p}</li>)}</ul>
        <p className="mt-1 text-xs">Entries may have been changed or removed outside SecureStor. Keep an export and investigate.</p>
      </div>
    </div>
  );
}

export function EventDrawer({ event, onClose }) {
  let details = null;
  if (event.details) {
    try { details = JSON.stringify(typeof event.details === 'string' ? JSON.parse(event.details) : event.details, null, 2); } catch { details = String(event.details); }
  }
  return (
    <Drawer wide title={event.summary || actionLabel(event.action)} subtitle={when(event.at)} onClose={onClose}>
      <dl className="grid grid-cols-1 gap-x-6 gap-y-3 text-sm sm:grid-cols-2">
        {[
          ['Area', AREAS[event.area]?.label || event.area],
          ['Action', event.action],
          ['Who', event.actor || 'system'],
          ['Outcome', event.success ? 'Succeeded' : 'Failed'],
          ['Applies to', [event.resource_type, event.resource_id].filter(Boolean).join(' ')],
          ['From', event.ip_address],
          event.seq && ['Audit log entry', `#${event.seq}`],
          ['Event ID', event.id],
        ].filter((r) => r && r[1]).map(([k, v]) => (
          <div key={k}><dt className="text-xs text-gray-500">{k}</dt><dd className="break-all text-gray-900 dark:text-gray-100">{v}</dd></div>
        ))}
      </dl>
      {event.error && <p role="alert" className="rounded-md bg-red-50 px-3 py-2 text-sm text-red-800">{event.error}</p>}
      {details && details !== '{}' && details !== 'null' && (
        <section className="space-y-1">
          <h3 className={sectionTitle}>Details</h3>
          <pre className="max-h-96 overflow-auto rounded-md bg-gray-50 p-3 text-xs text-gray-800 dark:bg-gray-900 dark:text-gray-200">{details}</pre>
        </section>
      )}
    </Drawer>
  );
}

export default ComplianceAuditLogs;
