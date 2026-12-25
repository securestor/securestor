import React, { useEffect, useRef } from 'react';
import { AlertTriangle, CheckCircle2, ClipboardList, Clock, ShieldAlert, XCircle, X } from 'lucide-react';
import { CHECK_STYLES, PROMOTION_STYLES, VERDICTS, checkLabel } from '../lifecyclesService';

// Shared pieces of the lifecycle screens.

export const input = 'w-full rounded-md border border-gray-300 bg-white px-3 py-1.5 text-sm text-gray-900 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500 dark:border-gray-600 dark:bg-gray-700 dark:text-white';
export const button = 'inline-flex items-center gap-1.5 rounded-md border border-gray-300 bg-white px-3 py-1.5 text-sm font-medium text-gray-700 hover:bg-gray-50 disabled:opacity-50 dark:border-gray-600 dark:bg-gray-800 dark:text-gray-200 dark:hover:bg-gray-700';
export const primary = 'inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3 py-1.5 text-sm font-medium text-white shadow-sm hover:bg-blue-700 disabled:opacity-50';
export const danger = 'inline-flex items-center gap-1.5 rounded-md bg-red-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-red-700 disabled:opacity-50';
export const sectionTitle = 'text-xs font-semibold uppercase tracking-wide text-gray-500 dark:text-gray-400';

export const when = (t) => (t ? new Date(t).toLocaleString() : '');

// Drawer is a panel that slides over the right side of the page.
export function Drawer({ title, subtitle, onClose, children, footer, wide = false }) {
  const panel = useRef(null);
  // The latest onClose, so a parent re-render (a new function) neither
  // re-runs the effect nor takes focus away from the field being typed in.
  const close = useRef(onClose);
  close.current = onClose;
  useEffect(() => {
    panel.current?.focus();
    const onKey = (e) => { if (e.key === 'Escape') close.current(); };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, []);
  return (
    <div className="fixed inset-0 z-50 !mt-0 flex justify-end">
      <div role="presentation" className="absolute inset-0 bg-gray-900/30 dark:bg-black/50" onClick={onClose} />
      <aside ref={panel} tabIndex={-1} role="dialog" aria-modal="true" aria-label={title}
        className={`relative flex h-full w-full ${wide ? 'max-w-3xl' : 'max-w-md'} flex-col bg-white text-gray-900 dark:text-gray-100 shadow-2xl outline-none dark:bg-gray-800`}>
        <header className="flex items-start justify-between gap-4 border-b border-gray-200 px-5 py-4 dark:border-gray-700">
          <div className="min-w-0">
            <h2 className="truncate text-lg font-semibold text-gray-900 dark:text-white">{title}</h2>
            {subtitle && <p className="mt-0.5 text-sm text-gray-500 dark:text-gray-400">{subtitle}</p>}
          </div>
          <button type="button" onClick={onClose} aria-label="Close" className="rounded p-1 text-gray-400 hover:bg-gray-100 hover:text-gray-700 dark:hover:bg-gray-700">
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </header>
        <div className="flex-1 space-y-6 overflow-y-auto px-5 py-5">{children}</div>
        {footer && <footer className="border-t border-gray-200 px-5 py-3 dark:border-gray-700">{footer}</footer>}
      </aside>
    </div>
  );
}

// AtRisk marks a build that no longer passes the policy of its stage.
export function AtRisk({ label = 'at risk', since }) {
  return (
    <span title={since ? `Since ${when(since)}` : undefined}
      className="inline-flex shrink-0 items-center gap-0.5 rounded-full bg-red-100 px-1.5 text-xs font-medium text-red-800 dark:bg-red-900/40 dark:text-red-200">
      <ShieldAlert className="h-3 w-3" aria-hidden="true" />{label}
    </span>
  );
}

export function PromotionBadge({ status }) {
  return (
    <span className={`inline-flex rounded-full px-2 py-0.5 text-xs font-medium ${PROMOTION_STYLES[status] || PROMOTION_STYLES.cancelled}`}>
      {status}
    </span>
  );
}

const CHECK_ICONS = { pass: CheckCircle2, fail: XCircle, pending: Clock, warn: AlertTriangle, overridden: ShieldAlert, recorded: ClipboardList };

// GateChecklist lists a gate's checks, each with what it found.
export function GateChecklist({ checks, label = 'Checks' }) {
  if (!checks?.length) return null;
  return (
    <ul className="space-y-2" aria-label={label}>
      {checks.map((c, i) => {
        const Icon = CHECK_ICONS[c.status] || Clock;
        return (
          <li key={i} className="flex gap-2 text-sm">
            <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${CHECK_STYLES[c.status] || 'text-gray-400'}`} aria-hidden="true" />
            <div className="min-w-0">
              <span className="font-medium text-gray-900 dark:text-gray-100">{checkLabel(c.name)}</span>
              <span className="sr-only"> {c.status}</span>
              {c.detail && <p className="break-words text-xs text-gray-500 dark:text-gray-400">{c.detail}</p>}
            </div>
          </li>
        );
      })}
    </ul>
  );
}

const TONES = {
  emerald: 'border-emerald-200 bg-emerald-50 text-emerald-900 dark:border-emerald-800 dark:bg-emerald-900/30 dark:text-emerald-100',
  blue: 'border-blue-200 bg-blue-50 text-blue-900 dark:border-blue-800 dark:bg-blue-900/30 dark:text-blue-100',
  red: 'border-red-200 bg-red-50 text-red-900 dark:border-red-800 dark:bg-red-900/30 dark:text-red-100',
};

// Verdict says in a sentence what the gate's outcome means.
export function Verdict({ status, waitingFor }) {
  const v = VERDICTS[status];
  if (!v) return null;
  return (
    <div className={`rounded-lg border px-3 py-2 ${TONES[v.tone]}`}>
      <p className="text-sm font-semibold">{v.title}</p>
      <p className="text-xs opacity-90">
        {v.text}
        {status === 'pending' && waitingFor?.length > 0 && ` Waiting for: ${waitingFor.join(', ')}.`}
      </p>
    </div>
  );
}
