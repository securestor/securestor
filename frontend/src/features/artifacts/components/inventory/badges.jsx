import React from 'react';
import { AlertTriangle, CheckCircle2, CircleDashed, Lock, ShieldAlert, XCircle } from 'lucide-react';

// scanState reads an artifact's latest scan as one state for display.
export const scanState = (artifact) => {
  const v = artifact?.vulnerabilities;
  if (!v) return 'unscanned';
  if (v.scan_status === 'failed') return 'failed';
  if (v.malware > 0) return 'malware';
  if (v.malware_scan_failed) return 'malwareFailed';
  if (v.critical > 0) return 'critical';
  if (v.high > 0) return 'high';
  if (v.medium > 0 || v.low > 0) return 'low';
  return 'clean';
};

const SCAN_STYLE = {
  unscanned: { cls: 'bg-slate-100 text-slate-600', icon: CircleDashed },
  failed: { cls: 'bg-red-50 text-red-700 ring-1 ring-red-200', icon: XCircle },
  malwareFailed: { cls: 'bg-red-50 text-red-700 ring-1 ring-red-200', icon: XCircle },
  malware: { cls: 'bg-red-600 text-white', icon: ShieldAlert },
  critical: { cls: 'bg-red-100 text-red-800', icon: AlertTriangle },
  high: { cls: 'bg-orange-100 text-orange-800', icon: AlertTriangle },
  low: { cls: 'bg-yellow-50 text-yellow-800', icon: AlertTriangle },
  clean: { cls: 'bg-emerald-50 text-emerald-700', icon: CheckCircle2 },
};

export const ScanBadge = ({ artifact, t }) => {
  const state = scanState(artifact);
  const style = SCAN_STYLE[state];
  const Icon = style.icon;
  const v = artifact.vulnerabilities || {};
  const label = {
    unscanned: t('inventory.scan.unscanned'),
    failed: t('inventory.scan.failed'),
    malwareFailed: t('inventory.scan.malwareFailed'),
    malware: t('inventory.scan.malware', { count: v.malware }),
    critical: t('inventory.scan.critical', { count: v.critical }),
    high: t('inventory.scan.high', { count: v.high }),
    low: t('inventory.scan.low', { count: (v.medium || 0) + (v.low || 0) }),
    clean: t('inventory.scan.clean'),
  }[state];
  const title = v.scanned_at ? t('inventory.scan.scannedAt', { date: new Date(v.scanned_at).toLocaleString() }) : undefined;
  return (
    <span title={title} className={`inline-flex items-center gap-1 whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-medium ${style.cls}`}>
      <Icon className="h-3.5 w-3.5" aria-hidden="true" />
      {label}
    </span>
  );
};

// SeverityCounts shows critical / high / medium / low of the latest scan.
export const SeverityCounts = ({ artifact }) => {
  const v = artifact.vulnerabilities;
  if (!v || v.scan_status !== 'completed') return <span className="text-xs text-slate-400">—</span>;
  const cells = [
    ['C', v.critical, 'text-red-700'],
    ['H', v.high, 'text-orange-700'],
    ['M', v.medium, 'text-yellow-700'],
    ['L', v.low, 'text-slate-600'],
  ];
  return (
    <span className="inline-flex gap-2 font-mono text-xs" aria-label={`critical ${v.critical}, high ${v.high}, medium ${v.medium}, low ${v.low}`}>
      {cells.map(([k, n, cls]) => (
        <span key={k} className={n > 0 ? `font-semibold ${cls}` : 'text-slate-300'}>{k}{n}</span>
      ))}
    </span>
  );
};

const COMPLIANCE_STYLE = {
  compliant: 'bg-emerald-50 text-emerald-700',
  review: 'bg-amber-50 text-amber-800',
  'non-compliant': 'bg-red-50 text-red-700',
  pending: 'bg-slate-100 text-slate-600',
};

export const ComplianceBadge = ({ artifact, t }) => {
  const status = artifact.compliance?.status || 'pending';
  return (
    <span className={`inline-flex whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-medium ${COMPLIANCE_STYLE[status] || COMPLIANCE_STYLE.pending}`}>
      {t(`inventory.compliance.${status}`, { defaultValue: status })}
    </span>
  );
};

export const HoldBadge = ({ artifact, t }) => {
  if (!artifact.legal_hold) return null;
  return (
    <span
      title={t(`inventory.hold.${artifact.legal_hold}Help`)}
      className="inline-flex items-center gap-1 whitespace-nowrap rounded-full bg-purple-50 px-2 py-0.5 text-xs font-medium text-purple-800 ring-1 ring-purple-200"
    >
      <Lock className="h-3 w-3" aria-hidden="true" />
      {t(`inventory.hold.${artifact.legal_hold}`)}
    </span>
  );
};

export const formatBytes = (bytes) => {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(units.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
  return `${(n / 1024 ** i).toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
};
