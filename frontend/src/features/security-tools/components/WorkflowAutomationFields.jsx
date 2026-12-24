import React from 'react';
import { GATE_MODES, SCHEDULE_PRESETS, defaultGate } from './workflowModel';

const inputClass = 'w-full rounded-md border border-gray-300 px-3 py-2 text-sm focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500';

const FieldError = ({ message }) => (message ? <p className="mt-1 text-xs text-red-600">{message}</p> : null);

const Check = ({ id, label, hint, checked, onChange }) => (
  <label htmlFor={id} className="flex items-start gap-2 text-sm text-gray-700">
    <input id={id} type="checkbox" className="mt-0.5" checked={!!checked} onChange={(e) => onChange(e.target.checked)} />
    <span>
      {label}
      {hint && <span className="block text-xs text-gray-500">{hint}</span>}
    </span>
  </label>
);

const formatBuilt = (iso) => {
  if (!iso) return '';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? '' : d.toLocaleString();
};

/** When the workflow rescans its artifacts without an upload. */
export const TriggerFields = ({ triggers, errors, vulnerabilityData, onChange }) => {
  const set = (patch) => onChange({ ...triggers, ...patch });
  const preset = SCHEDULE_PRESETS.some((p) => p.value === triggers.schedule) ? triggers.schedule : 'custom';
  const active = triggers.schedule || triggers.on_new_vulnerability_data;
  return (
    <div className="space-y-3">
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <div>
          <label htmlFor="wf-schedule-preset" className="block text-xs font-medium text-gray-700">Scheduled rescan</label>
          <select id="wf-schedule-preset" className={inputClass} value={preset}
            onChange={(e) => set({ schedule: e.target.value === 'custom' ? (triggers.schedule || '0 2 * * 1-5') : e.target.value })}>
            {SCHEDULE_PRESETS.map((p) => <option key={p.value || 'none'} value={p.value}>{p.label}</option>)}
            <option value="custom">Custom cron expression…</option>
          </select>
        </div>
        {preset === 'custom' && (
          <div>
            <label htmlFor="wf-schedule" className="block text-xs font-medium text-gray-700">Cron (UTC: minute hour day month weekday)</label>
            <input id="wf-schedule" className={`${inputClass} font-mono`} value={triggers.schedule}
              onChange={(e) => set({ schedule: e.target.value })} placeholder="0 2 * * 1-5" />
            <FieldError message={errors['triggers.schedule']} />
          </div>
        )}
      </div>
      {preset !== 'custom' && <FieldError message={errors['triggers.schedule']} />}
      <Check id="wf-on-vuln-data" label="Rescan when the vulnerability database is updated"
        hint={vulnerabilityData?.available
          ? `Finds CVEs published after the artifacts were scanned. Current data built ${formatBuilt(vulnerabilityData.built_at)}.`
          : 'Finds CVEs published after the artifacts were scanned. The vulnerability database is not available on this server yet.'}
        checked={triggers.on_new_vulnerability_data} onChange={(v) => set({ on_new_vulnerability_data: v })} />
      {active && (
        <div className="grid grid-cols-1 gap-3 rounded-md bg-gray-50 p-3 md:grid-cols-2">
          <Check id="wf-latest-only" label="Only the newest version of each artifact" checked={triggers.latest_versions_only}
            onChange={(v) => set({ latest_versions_only: v })} />
          <div>
            <label htmlFor="wf-max-per-run" className="block text-xs font-medium text-gray-700">Artifacts per run</label>
            <input id="wf-max-per-run" type="number" min="1" max="5000" className={inputClass} value={triggers.max_artifacts_per_run}
              onChange={(e) => set({ max_artifacts_per_run: e.target.value })} />
            <FieldError message={errors['triggers.max_artifacts_per_run']} />
          </div>
          <p className="text-xs text-gray-500 md:col-span-2">
            Each run rescans the artifacts this workflow covers, those scanned longest ago first, at low priority. Artifacts
            already being scanned are skipped; the rest wait for the next run.
          </p>
        </div>
      )}
    </div>
  );
};

const GATE_TEXT = {
  download: {
    title: 'Download gate',
    hint: 'Checked on every download of an artifact this workflow covers, after the server-wide download policy.',
  },
  promotion: {
    title: 'Promotion gate',
    hint: 'Added to the policy check CI/CD pipelines call before they promote or deploy (GET /api/v1/policy/check).',
  },
};

const GateFields = ({ kind, gate, errors, onChange }) => {
  const id = (f) => `wf-gate-${kind}-${f}`;
  const err = (f) => errors[`gates.${kind}.${f}`];
  const mode = gate?.mode || 'off';
  const set = (patch) => onChange({ ...gate, ...patch });
  const count = (v) => (v === null || v === undefined ? '' : v);
  return (
    <fieldset className="rounded-lg border border-gray-200 p-3">
      <legend className="px-1 text-sm font-medium text-gray-900">{GATE_TEXT[kind].title}</legend>
      <p className="mb-2 text-xs text-gray-500">{GATE_TEXT[kind].hint}</p>
      <label htmlFor={id('mode')} className="sr-only">{GATE_TEXT[kind].title} mode</label>
      <select id={id('mode')} className={inputClass} value={mode}
        onChange={(e) => onChange(e.target.value === 'off' ? null : { ...(gate || defaultGate()), mode: e.target.value })}>
        {GATE_MODES.map((m) => <option key={m.value} value={m.value}>{m.label}</option>)}
      </select>
      {mode !== 'off' && (
        <div className="mt-3 space-y-3">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
            <div>
              <label htmlFor={id('critical')} className="block text-xs font-medium text-gray-700">Critical allowed</label>
              <input id={id('critical')} type="number" min="0" className={inputClass} placeholder="No limit" value={count(gate.max_critical)}
                onChange={(e) => set({ max_critical: e.target.value === '' ? null : e.target.value })} />
              <FieldError message={err('max_critical')} />
            </div>
            <div>
              <label htmlFor={id('high')} className="block text-xs font-medium text-gray-700">High allowed</label>
              <input id={id('high')} type="number" min="0" className={inputClass} placeholder="No limit" value={count(gate.max_high)}
                onChange={(e) => set({ max_high: e.target.value === '' ? null : e.target.value })} />
              <FieldError message={err('max_high')} />
            </div>
            <div>
              <label htmlFor={id('age')} className="block text-xs font-medium text-gray-700">Max scan age (hours)</label>
              <input id={id('age')} type="number" min="0" max="8760" className={inputClass} placeholder="Any age"
                value={gate.max_scan_age_hours || ''} onChange={(e) => set({ max_scan_age_hours: e.target.value === '' ? 0 : e.target.value })} />
              <FieldError message={err('max_scan_age_hours')} />
            </div>
          </div>
          <Check id={id('failed')} label="Fail when the latest scan failed" checked={gate.block_on_scan_failure}
            onChange={(v) => set({ block_on_scan_failure: v })} />
          <Check id={id('unscanned')} label="Fail before the first scan finishes" checked={gate.block_unscanned}
            onChange={(v) => set({ block_unscanned: v })} />
          <Check id={id('current')} label="Require a scan by this workflow's current version"
            hint="After you change the steps, artifacts pass only once they are rescanned with them."
            checked={gate.require_current_version} onChange={(v) => set({ require_current_version: v })} />
          <p className="text-xs text-gray-500">Malware and quarantined artifacts always fail. Findings accepted by a risk waiver do not count.</p>
        </div>
      )}
    </fieldset>
  );
};

/** Download and promotion gates. */
export const GateSection = ({ gates, errors, onChange }) => (
  <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">
    {['download', 'promotion'].map((kind) => (
      <GateFields key={kind} kind={kind} gate={gates?.[kind]} errors={errors}
        onChange={(g) => onChange({ ...gates, [kind]: g })} />
    ))}
  </div>
);
