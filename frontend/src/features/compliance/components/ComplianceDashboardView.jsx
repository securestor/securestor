import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  HelpCircle,
  MinusCircle,
  ShieldAlert,
  FileWarning,
  Boxes,
  PackageCheck,
  Database,
  ScrollText,
  ArrowRight,
} from 'lucide-react';
import { useTranslation } from '../../../hooks/useTranslation';
import { useDashboard } from '../../../context/DashboardContext';
import { getComplianceOverview } from '../../../services/api/complianceOverviewApi';

// The Compliance Dashboard. Every number comes from /compliance/overview,
// which measures controls against the platform's own data; this page only
// decides presentation. Status colours are the reserved status palette and
// always appear with an icon and a label.

export const STATUS = {
  fail: { color: '#dc3c3d', Icon: XCircle, text: 'text-red-700', bg: 'bg-red-50', ring: 'ring-red-200' },
  warn: { color: '#fbb315', Icon: AlertTriangle, text: 'text-amber-800', bg: 'bg-amber-50', ring: 'ring-amber-200' },
  pass: { color: '#0aac23', Icon: CheckCircle2, text: 'text-green-700', bg: 'bg-green-50', ring: 'ring-green-200' },
  unknown: { color: '#9ca3af', Icon: HelpCircle, text: 'text-gray-700', bg: 'bg-gray-50', ring: 'ring-gray-200' },
  not_applicable: { color: '#d1d5db', Icon: MinusCircle, text: 'text-gray-500', bg: 'bg-gray-50', ring: 'ring-gray-200' },
};

const AREAS = [
  { id: 'vulnerabilities', Icon: ShieldAlert },
  { id: 'reporting', Icon: FileWarning },
  { id: 'supply_chain', Icon: PackageCheck },
  { id: 'lifecycle', Icon: Boxes },
  { id: 'data_governance', Icon: Database },
  { id: 'audit', Icon: ScrollText },
];

const ISSUE = new Set(['fail', 'warn', 'unknown']);

export const percent = (value, total) => (total > 0 ? Math.floor((value * 100) / total) : 0);

// metricParams flattens a control into the values its metric sentence uses.
export function metricParams(c) {
  const d = c.detail || {};
  const p = { value: c.value, total: c.total ?? 0, pct: percent(c.value, c.total ?? 0), ...d };
  if (d.last_checkpoint_at) p.last_checkpoint_at = new Date(d.last_checkpoint_at).toLocaleString();
  return p;
}

const StatusBadge = ({ status, t }) => {
  const s = STATUS[status] || STATUS.unknown;
  return (
    <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-medium ring-1 ${s.bg} ${s.text} ${s.ring}`}>
      <s.Icon className="w-3.5 h-3.5" style={{ color: s.color }} aria-hidden="true" />
      {t(`dashboard.status.${status}`)}
    </span>
  );
};

const CoverageBar = ({ value, total, status }) => {
  const pct = percent(value, total);
  return (
    <div className="w-full h-1.5 bg-gray-100 rounded-full overflow-hidden" aria-hidden="true">
      <div className="h-full rounded-full" style={{ width: `${pct}%`, background: (STATUS[status] || STATUS.unknown).color }} />
    </div>
  );
};

const ControlRow = ({ control, t, onOpen }) => {
  const metric = control.status === 'unknown'
    ? t('dashboard.metricUnknown')
    : t(`dashboard.controls.${control.id}.metric`, metricParams(control));
  return (
    <li className="py-3 flex items-start gap-4" data-testid={`control-${control.id}`}>
      <div className="w-28 shrink-0 pt-0.5">
        <StatusBadge status={control.status} t={t} />
      </div>
      <div className="flex-1 min-w-0">
        <p className="text-sm font-medium text-gray-900">
          {t(`dashboard.controls.${control.id}.title`)}
          {control.advisory && <span className="ml-2 text-xs font-normal text-gray-500">{t('dashboard.advisory')}</span>}
        </p>
        <p className="text-xs text-gray-500 mt-0.5">{control.detail ? t(`dashboard.controls.${control.id}.description`, control.detail) : t(`dashboard.controls.${control.id}.description`)}</p>
        <p className="text-sm text-gray-700 mt-1">{metric}</p>
        {control.total !== undefined && control.total !== null && control.total > 0 && control.status !== 'unknown' && (
          <div className="mt-2 max-w-xs">
            <CoverageBar value={control.value} total={control.total} status={control.status} />
          </div>
        )}
      </div>
      <button
        type="button"
        onClick={() => onOpen(control.link)}
        className="shrink-0 inline-flex items-center gap-1 text-sm text-blue-600 hover:text-blue-800"
      >
        {t('dashboard.open')}
        <ArrowRight className="w-4 h-4" aria-hidden="true" />
      </button>
    </li>
  );
};

// HistoryChart: one stacked bar per recorded day, failing at the base.
const SERIES = ['failing', 'warning', 'passing', 'unknown'];
const SERIES_STATUS = { failing: 'fail', warning: 'warn', passing: 'pass', unknown: 'unknown' };

export const HistoryChart = ({ history, t }) => {
  const [hover, setHover] = useState(null);
  const [asTable, setAsTable] = useState(false);
  if (!history || history.length === 0) {
    return <p className="text-sm text-gray-500 py-6 text-center">{t('dashboard.history.empty')}</p>;
  }
  const W = 720;
  const H = 160;
  const max = Math.max(1, ...history.map((d) => d.passing + d.warning + d.failing + d.unknown));
  const slot = W / Math.max(history.length, 30);
  const bw = Math.max(2, slot - 2);
  const y = (v) => (v / max) * (H - 4);
  const legend = SERIES.filter((k) => history.some((d) => d[k] > 0));

  return (
    <div>
      <div className="flex items-center justify-between mb-2">
        <ul className="flex flex-wrap gap-4 text-xs text-gray-700">
          {legend.map((k) => {
            const s = STATUS[SERIES_STATUS[k]];
            return (
              <li key={k} className="inline-flex items-center gap-1">
                <s.Icon className="w-3.5 h-3.5" style={{ color: s.color }} aria-hidden="true" />
                {t(`dashboard.history.${k}`)}
              </li>
            );
          })}
        </ul>
        <button type="button" className="text-xs text-blue-600 hover:text-blue-800" onClick={() => setAsTable((v) => !v)}>
          {asTable ? t('dashboard.history.showChart') : t('dashboard.history.showTable')}
        </button>
      </div>
      {asTable ? (
        <div className="max-h-64 overflow-auto">
          <table className="min-w-full text-sm">
            <thead>
              <tr className="text-left text-xs text-gray-500">
                <th className="py-1 pr-4">{t('dashboard.history.day')}</th>
                {SERIES.map((k) => (
                  <th key={k} className="py-1 pr-4 text-right">{t(`dashboard.history.${k}`)}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {[...history].reverse().map((d) => (
                <tr key={d.day} className="border-t border-gray-100">
                  <td className="py-1 pr-4 tabular-nums">{d.day}</td>
                  {SERIES.map((k) => (
                    <td key={k} className="py-1 pr-4 text-right tabular-nums">{d[k]}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="relative">
          <svg viewBox={`0 0 ${W} ${H + 18}`} className="w-full h-44" role="img" aria-label={t('dashboard.history.aria', { n: history.length })}>
            <line x1="0" x2={W} y1={H} y2={H} stroke="#c2c2c2" strokeWidth="1" />
            {history.map((d, i) => {
              const x = W - (history.length - i) * slot + (slot - bw) / 2;
              let base = H;
              return (
                <g
                  key={d.day}
                  onMouseEnter={() => setHover({ d, x: x + bw / 2 })}
                  onMouseLeave={() => setHover(null)}
                >
                  <rect x={x - 1} y={0} width={bw + 2} height={H} fill="transparent" />
                  {SERIES.map((k) => {
                    if (!d[k]) return null;
                    const h = Math.max(1, y(d[k]) - 2); // 2px surface gap between segments
                    base -= y(d[k]);
                    return <rect key={k} x={x} y={base + 2} width={bw} height={h} rx={bw > 6 ? 2 : 0} fill={STATUS[SERIES_STATUS[k]].color} />;
                  })}
                </g>
              );
            })}
            <text x="0" y={H + 14} fontSize="11" fill="#6b7280">{history[0].day}</text>
            <text x={W} y={H + 14} fontSize="11" fill="#6b7280" textAnchor="end">{history[history.length - 1].day}</text>
          </svg>
          {hover && (
            <div
              className="absolute top-0 pointer-events-none bg-white border border-gray-200 shadow-md rounded-md px-3 py-2 text-xs text-gray-800"
              style={{ left: `${(hover.x / W) * 100}%`, transform: 'translateX(-50%)' }}
              role="status"
            >
              <p className="font-medium mb-1">{hover.d.day}</p>
              {SERIES.filter((k) => hover.d[k] > 0).map((k) => (
                <p key={k} className="tabular-nums">{t(`dashboard.history.${k}`)}: {hover.d[k]}</p>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
};

const ComplianceDashboardView = () => {
  const { t } = useTranslation('compliance');
  const { setActiveTab } = useDashboard();
  const [data, setData] = useState(null);
  const [error, setError] = useState(null); // { forbidden } | { message }
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [issuesOnly, setIssuesOnly] = useState(false);

  const load = useCallback(async (refresh) => {
    if (refresh) setRefreshing(true);
    try {
      setData(await getComplianceOverview({ refresh }));
      setError(null);
    } catch (e) {
      setError(e.status === 403 ? { forbidden: true } : { message: e.message });
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    load(false);
  }, [load]);

  const byArea = useMemo(() => {
    const m = {};
    (data?.controls || []).forEach((c) => {
      if (issuesOnly && !ISSUE.has(c.status)) return;
      (m[c.area] = m[c.area] || []).push(c);
    });
    return m;
  }, [data, issuesOnly]);

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64" role="status">
        <RefreshCw className="w-6 h-6 text-gray-400 animate-spin" aria-hidden="true" />
        <span className="ml-3 text-gray-600">{t('dashboard.loading')}</span>
      </div>
    );
  }

  if (error && !data) {
    return (
      <div className="p-6">
        <div className="bg-white border border-gray-200 rounded-lg p-6 text-center">
          <AlertTriangle className="w-8 h-8 text-amber-500 mx-auto" aria-hidden="true" />
          <p className="mt-3 text-gray-800">{error.forbidden ? t('dashboard.forbidden') : t('dashboard.loadFailed')}</p>
          {!error.forbidden && (
            <button type="button" onClick={() => load(false)} className="mt-4 px-4 py-2 text-sm bg-blue-600 text-white rounded-lg hover:bg-blue-700">
              {t('dashboard.retry')}
            </button>
          )}
        </div>
      </div>
    );
  }

  const sum = data.summary;
  const overall = STATUS[sum.overall] || STATUS.unknown;

  return (
    <div className="p-6 space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-3xl font-bold text-gray-900">{t('dashboard.title')}</h1>
          <p className="text-gray-500 mt-1">{t('dashboard.subtitle')}</p>
        </div>
        <div className="flex items-center gap-3">
          <span className="text-xs text-gray-500">{t('dashboard.updated', { time: new Date(data.generated_at).toLocaleTimeString() })}</span>
          <button
            type="button"
            onClick={() => load(true)}
            disabled={refreshing}
            className="inline-flex items-center gap-2 px-4 py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-700 disabled:opacity-60"
          >
            <RefreshCw className={`w-4 h-4 ${refreshing ? 'animate-spin' : ''}`} aria-hidden="true" />
            {t('dashboard.refresh')}
          </button>
        </div>
      </div>

      {error && <p className="text-sm text-amber-700">{t('dashboard.refreshFailed')}</p>}

      {/* Overall posture */}
      <section className={`rounded-lg ring-1 ${overall.ring} ${overall.bg} p-5 flex flex-wrap items-center gap-6`} aria-label={t('dashboard.overallLabel')}>
        <div className="flex items-center gap-3">
          <overall.Icon className="w-10 h-10" style={{ color: overall.color }} aria-hidden="true" />
          <div>
            <p className={`text-lg font-semibold ${overall.text}`}>{t(`dashboard.overall.${sum.overall}`)}</p>
            <p className="text-sm text-gray-700">{t('dashboard.passingOf', { passing: sum.passing, applicable: sum.applicable })}</p>
          </div>
        </div>
        <ul className="flex flex-wrap gap-2 ml-auto">
          {[
            ['fail', sum.failing],
            ['warn', sum.warning],
            ['pass', sum.passing],
            ['unknown', sum.unknown],
            ['not_applicable', sum.not_applicable],
          ]
            .filter(([, n]) => n > 0)
            .map(([st, n]) => (
              <li key={st} className="inline-flex items-center gap-1.5 bg-white rounded-md ring-1 ring-gray-200 px-2.5 py-1 text-sm">
                {React.createElement(STATUS[st].Icon, { className: 'w-4 h-4', style: { color: STATUS[st].color }, 'aria-hidden': true })}
                <span className="font-semibold tabular-nums">{n}</span>
                <span className="text-gray-600">{t(`dashboard.status.${st}`)}</span>
              </li>
            ))}
        </ul>
      </section>

      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-sm text-gray-600">
          {data.scope === 'released'
            ? t('dashboard.scopeReleased', { n: data.in_scope_artifacts })
            : t('dashboard.scopeAll', { n: data.in_scope_artifacts })}
        </p>
        <label className="inline-flex items-center gap-2 text-sm text-gray-700">
          <input type="checkbox" checked={issuesOnly} onChange={(e) => setIssuesOnly(e.target.checked)} className="rounded border-gray-300" />
          {t('dashboard.issuesOnly')}
        </label>
      </div>

      {/* Controls by area */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        {AREAS.filter((a) => byArea[a.id]).map((a) => (
          <section key={a.id} className="bg-white rounded-lg border border-gray-200 p-5" aria-labelledby={`area-${a.id}`}>
            <h2 id={`area-${a.id}`} className="flex items-center gap-2 text-base font-semibold text-gray-900">
              <a.Icon className="w-5 h-5 text-gray-500" aria-hidden="true" />
              {t(`dashboard.areas.${a.id}`)}
            </h2>
            <ul className="divide-y divide-gray-100 mt-2">
              {byArea[a.id].map((c) => (
                <ControlRow key={c.id} control={c} t={t} onOpen={setActiveTab} />
              ))}
            </ul>
          </section>
        ))}
      </div>
      {issuesOnly && Object.keys(byArea).length === 0 && (
        <p className="text-sm text-gray-500 text-center py-6">{t('dashboard.noIssues')}</p>
      )}

      {/* History */}
      <section className="bg-white rounded-lg border border-gray-200 p-5" aria-labelledby="posture-history">
        <h2 id="posture-history" className="text-base font-semibold text-gray-900">{t('dashboard.history.title')}</h2>
        <p className="text-xs text-gray-500 mb-3">{t('dashboard.history.description')}</p>
        {data.history_unavailable ? (
          <p className="text-sm text-gray-500">{t('dashboard.history.unavailable')}</p>
        ) : (
          <HistoryChart history={data.history} t={t} />
        )}
      </section>
    </div>
  );
};

export default ComplianceDashboardView;
