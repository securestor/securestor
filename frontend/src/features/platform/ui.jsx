import React, { useCallback, useEffect, useRef, useState } from 'react';
import { AlertTriangle, CheckCircle2, ChevronLeft, ChevronRight, CircleDashed, RefreshCw, XCircle } from 'lucide-react';
import { button } from '../lifecycles/components/ui';
import { formatBytes } from '../../utils/formatters';

export { Drawer, button, danger, input, primary, sectionTitle, when } from '../lifecycles/components/ui';

export const MIN_REASON = 10;
export const size = (bytes) => (bytes > 0 ? formatBytes(bytes, 1) : '0 B');
export const count = (n) => Number(n || 0).toLocaleString();
export const day = (t) => (t ? new Date(t).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) : '');

// useLoad runs an API call and keeps its result, error and a reload. When
// calls overlap, only the latest one's answer is kept.
export function useLoad(load, deps = []) {
  const [state, setState] = useState({ data: null, error: null, loading: true });
  const latest = useRef(0);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const reload = useCallback(async () => {
    const run = ++latest.current;
    setState((s) => ({ ...s, loading: true }));
    try {
      const data = await load();
      if (run === latest.current) setState({ data, error: null, loading: false });
    } catch (e) {
      if (run === latest.current) setState((s) => ({ ...s, error: e.message || 'Request failed', loading: false }));
    }
  }, deps);
  useEffect(() => {
    reload();
    return () => { latest.current += 1; };
  }, [reload]);
  return { ...state, reload };
}

export const Page = ({ title, subtitle, actions, children }) => (
  <div className="mx-auto max-w-7xl space-y-6 p-4 sm:p-6">
    <header className="flex flex-wrap items-start justify-between gap-3">
      <div>
        <h1 className="text-2xl font-bold text-gray-900 dark:text-white">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-gray-600 dark:text-gray-400">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </header>
    {children}
  </div>
);

export const Panel = ({ title, description, actions, children, flush = false }) => (
  <section aria-label={title} className="rounded-lg border border-gray-200 bg-white dark:border-gray-700 dark:bg-gray-800">
    {title && (
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-gray-200 px-4 py-3 dark:border-gray-700">
        <div>
          <h2 className="text-sm font-semibold text-gray-900 dark:text-white">{title}</h2>
          {description && <p className="text-xs text-gray-500 dark:text-gray-400">{description}</p>}
        </div>
        {actions}
      </div>
    )}
    <div className={flush ? '' : 'p-4'}>{children}</div>
  </section>
);

export const RefreshButton = ({ onClick, loading }) => (
  <button type="button" className={button} onClick={onClick} disabled={loading}>
    <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" /> Refresh
  </button>
);

// Loaded shows an error, a first-load message, or its children. An error
// after data was loaded keeps the data and says that it is old.
export const Loaded = ({ state, children }) => (
  <>
    {state.error && (
      <div role="alert" className="flex items-center justify-between gap-3 rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-800 dark:bg-red-900/30 dark:text-red-200">
        <span>{state.data ? 'Could not refresh: ' : 'Could not load: '}{state.error}</span>
        <button type="button" className="font-semibold underline" onClick={state.reload}>Try again</button>
      </div>
    )}
    {!state.data && !state.error && <p aria-busy="true" className="text-sm text-gray-500 dark:text-gray-400">Loading...</p>}
    {state.data && children(state.data)}
  </>
);

const TONES = {
  green: 'bg-green-100 text-green-800 dark:bg-green-900/40 dark:text-green-200',
  amber: 'bg-amber-100 text-amber-800 dark:bg-amber-900/40 dark:text-amber-200',
  red: 'bg-red-100 text-red-800 dark:bg-red-900/40 dark:text-red-200',
  blue: 'bg-blue-100 text-blue-800 dark:bg-blue-900/40 dark:text-blue-200',
  gray: 'bg-gray-100 text-gray-700 dark:bg-gray-700 dark:text-gray-200',
};
export const Badge = ({ tone = 'gray', children }) => (
  <span className={`inline-flex items-center whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-medium ${TONES[tone]}`}>{children}</span>
);

const HEALTH = {
  healthy: { tone: 'green', label: 'Healthy', icon: CheckCircle2, color: 'text-green-600 dark:text-green-400' },
  degraded: { tone: 'amber', label: 'Degraded', icon: AlertTriangle, color: 'text-amber-600 dark:text-amber-400' },
  unhealthy: { tone: 'red', label: 'Not working', icon: XCircle, color: 'text-red-600 dark:text-red-400' },
  not_configured: { tone: 'gray', label: 'Not configured', icon: CircleDashed, color: 'text-gray-400' },
};
export const health = (status) => HEALTH[status] || { tone: 'gray', label: 'Unknown', icon: CircleDashed, color: 'text-gray-400' };
export const HealthBadge = ({ status }) => <Badge tone={health(status).tone}>{health(status).label}</Badge>;

export const Stat = ({ label, value, detail, onClick }) => {
  const body = (
    <>
      <div className="text-xs font-medium text-gray-500 dark:text-gray-400">{label}</div>
      <div className="mt-1 text-2xl font-semibold text-gray-900 dark:text-white">{value}</div>
      {detail && <div className="mt-1 text-xs text-gray-500 dark:text-gray-400">{detail}</div>}
    </>
  );
  const box = 'rounded-lg border border-gray-200 bg-white p-4 text-left dark:border-gray-700 dark:bg-gray-800';
  return onClick
    ? <button type="button" onClick={onClick} className={`${box} hover:border-blue-400`}>{body}</button>
    : <div className={box}>{body}</div>;
};

// Licensed resources, as the API names them.
export const RESOURCES = {
  tenants: 'Tenants', users: 'Users', repositories: 'Repositories', artifacts: 'Artifacts', storage_gb: 'Storage', nodes: 'Servers',
};
export const limitText = (resource, limit) => {
  if (limit === null || limit === undefined) return 'Unlimited';
  return resource === 'storage_gb' ? `${count(limit)} GB` : count(limit);
};
const STATES = {
  near: { bar: 'bg-amber-500', badge: 'amber', label: 'Close to the limit' },
  reached: { bar: 'bg-red-600', badge: 'red', label: 'Limit used up' },
  exceeded: { bar: 'bg-red-600', badge: 'red', label: 'Over the limit' },
};

// UsageRow is one resource against its limit.
export const UsageRow = ({ item, storageBytes }) => {
  const state = STATES[item.state];
  const label = RESOURCES[item.resource] || item.resource;
  const value = item.resource === 'storage_gb' && storageBytes !== undefined ? size(storageBytes) : count(item.current);
  const percent = item.percent === null || item.percent === undefined ? null : Math.min(100, item.percent);
  return (
    <div>
      <div className="flex flex-wrap items-baseline justify-between gap-2 text-sm">
        <span className="font-medium text-gray-900 dark:text-white">{label}</span>
        <span className="text-gray-600 dark:text-gray-300">
          {value} {item.limit === null || item.limit === undefined ? <span className="text-gray-400">· unlimited</span> : `of ${limitText(item.resource, item.limit)}`}
        </span>
      </div>
      {percent !== null && (
        <div role="meter" aria-label={label} aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(percent)}
          className="mt-1.5 h-2 overflow-hidden rounded-full bg-gray-200 dark:bg-gray-700">
          <div className={`h-full rounded-full ${state ? state.bar : 'bg-blue-600'}`} style={{ width: `${percent}%` }} />
        </div>
      )}
      {state && (
        <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-gray-600 dark:text-gray-300">
          <Badge tone={state.badge}>{state.label}</Badge>
          {item.state !== 'near' && (item.enforced ? 'New ones are refused.' : 'Nothing is blocked; settled at renewal.')}
        </div>
      )}
    </div>
  );
};

export const th = 'px-4 py-2 text-left text-xs font-medium text-gray-500 dark:text-gray-400';
export const td = 'px-4 py-2.5 align-top text-sm text-gray-700 dark:text-gray-300';
export const Table = ({ columns, children, empty, label }) => (
  <div className="overflow-x-auto">
    <table className="min-w-full divide-y divide-gray-200 dark:divide-gray-700" aria-label={label}>
      <thead><tr>{columns.map((c) => <th key={c} scope="col" className={th}>{c}</th>)}</tr></thead>
      <tbody className="divide-y divide-gray-100 dark:divide-gray-700/60">
        {React.Children.count(children) > 0 ? children : <tr><td colSpan={columns.length} className={`${td} text-gray-500`}>{empty}</td></tr>}
      </tbody>
    </table>
  </div>
);

export const Pager = ({ offset, limit, total, onChange }) => (total > limit ? (
  <nav aria-label="Pages" className="flex items-center justify-between border-t border-gray-200 px-4 py-2 text-sm text-gray-600 dark:border-gray-700 dark:text-gray-300">
    <span>{count(offset + 1)}–{count(Math.min(offset + limit, total))} of {count(total)}</span>
    <span className="flex gap-2">
      <button type="button" className={button} disabled={offset === 0} onClick={() => onChange(Math.max(0, offset - limit))}><ChevronLeft className="h-4 w-4" aria-hidden="true" /> Previous</button>
      <button type="button" className={button} disabled={offset + limit >= total} onClick={() => onChange(offset + limit)}>Next <ChevronRight className="h-4 w-4" aria-hidden="true" /></button>
    </span>
  </nav>
) : null);

export const Field = ({ label, hint, error, children }) => (
  <label className="block text-sm">
    <span className="mb-1 block font-medium text-gray-700 dark:text-gray-300">{label}</span>
    {children}
    {error ? <span role="alert" className="mt-1 block text-xs text-red-600 dark:text-red-400">{error}</span>
      : hint && <span className="mt-1 block text-xs text-gray-500 dark:text-gray-400">{hint}</span>}
  </label>
);

export const Facts = ({ rows }) => (
  <dl className="grid gap-x-8 gap-y-3 sm:grid-cols-2 lg:grid-cols-3">
    {rows.filter(([, v]) => v !== undefined && v !== null && v !== '').map(([k, v]) => (
      <div key={k}><dt className="text-xs text-gray-500 dark:text-gray-400">{k}</dt><dd className="break-words text-sm text-gray-900 dark:text-white">{v}</dd></div>
    ))}
  </dl>
);
