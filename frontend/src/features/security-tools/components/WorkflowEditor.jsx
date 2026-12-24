import React, { useEffect, useMemo, useState } from 'react';
import { AlertTriangle, ArrowDown, ArrowUp, Filter, Plus, Save, Trash2, X } from 'lucide-react';
import workflowService from '../services/workflowService';
import {
  FAILURE_POLICIES,
  LIMITS,
  bytesToMB,
  cleanDefinition,
  emptyStep,
  fieldErrorMap,
  mbToBytes,
  move,
  toDefinition,
  validateDefinition,
} from './workflowModel';
import { WorkflowDryRun } from './WorkflowDryRun';
import { GateSection, TriggerFields } from './WorkflowAutomationFields';

const inputClass = 'w-full rounded-md border border-gray-300 px-3 py-2 text-sm focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500';

const FieldError = ({ message }) => (message ? <p className="mt-1 text-xs text-red-600">{message}</p> : null);

const Section = ({ title, hint, children }) => (
  <section className="border-t border-gray-200 pt-5">
    <h3 className="text-sm font-semibold text-gray-900">{title}</h3>
    {hint && <p className="mt-0.5 text-xs text-gray-500">{hint}</p>}
    <div className="mt-3 space-y-3">{children}</div>
  </section>
);

/** Comma-separated text field bound to a list of strings. */
const ListInput = ({ id, label, value, onChange, placeholder, suggestions }) => {
  const [text, setText] = useState(value.join(', '));
  useEffect(() => setText(value.join(', ')), [value]);
  const commit = () => onChange(text.split(',').map((v) => v.trim()).filter(Boolean));
  return (
    <div>
      <label htmlFor={id} className="block text-xs font-medium text-gray-700">{label}</label>
      <input id={id} className={inputClass} value={text} placeholder={placeholder} list={suggestions ? `${id}-options` : undefined}
        onChange={(e) => setText(e.target.value)} onBlur={commit} />
      {suggestions && (
        <datalist id={`${id}-options`}>
          {suggestions.map((s) => <option key={s} value={s} />)}
        </datalist>
      )}
    </div>
  );
};

const StepRow = ({ step, index, count, scanners, usedScanners, errors, onChange, onRemove, onMove, typeOptions }) => {
  const [showWhen, setShowWhen] = useState(!!step.when);
  const when = step.when || {};
  const setWhen = (patch) => onChange({ ...step, when: { ...when, ...patch } });
  const err = (f) => errors[`steps[${index}]${f}`];
  const known = scanners.some((s) => s.name === step.scanner);
  return (
    <li className="rounded-lg border border-gray-200 bg-white p-3" data-testid={`step-${index}`}>
      <div className="flex flex-wrap items-start gap-3">
        <span className="mt-2 w-6 text-center text-xs font-semibold text-gray-400">{index + 1}</span>
        <div className="min-w-[14rem] flex-1">
          <label htmlFor={`step-${index}-scanner`} className="sr-only">Scanner for step {index + 1}</label>
          <select id={`step-${index}-scanner`} className={inputClass} value={step.scanner}
            onChange={(e) => onChange({ ...step, scanner: e.target.value })}>
            <option value="">Choose a scanner…</option>
            {!known && step.scanner && <option value={step.scanner}>{step.scanner} (not installed)</option>}
            {scanners.map((s) => (
              <option key={s.name} value={s.name} disabled={s.name !== step.scanner && usedScanners.has(s.name)}>{s.name}</option>
            ))}
          </select>
          <FieldError message={err('.scanner')} />
        </div>
        <div className="w-28">
          <label htmlFor={`step-${index}-timeout`} className="sr-only">Timeout in seconds for step {index + 1}</label>
          <div className="flex items-center gap-1">
            <input id={`step-${index}-timeout`} type="number" min={LIMITS.minTimeout} max={LIMITS.maxTimeout} className={inputClass}
              value={step.timeout_seconds} onChange={(e) => onChange({ ...step, timeout_seconds: e.target.value })} />
            <span className="text-xs text-gray-500">s</span>
          </div>
          <FieldError message={err('.timeout_seconds')} />
        </div>
        <label className="mt-2 flex items-center gap-1.5 text-sm text-gray-700">
          <input type="checkbox" checked={step.required} onChange={(e) => onChange({ ...step, required: e.target.checked })} />
          Required
        </label>
        <div className="ml-auto flex items-center gap-1">
          <button type="button" className={`rounded p-1.5 ${showWhen ? 'bg-blue-50 text-blue-600' : 'text-gray-500 hover:bg-gray-100'}`}
            onClick={() => { if (showWhen) onChange({ ...step, when: null }); setShowWhen(!showWhen); }}
            aria-label={showWhen ? `Remove condition from step ${index + 1}` : `Add condition to step ${index + 1}`} title="Run condition">
            <Filter className="h-4 w-4" />
          </button>
          <button type="button" className="rounded p-1.5 text-gray-500 hover:bg-gray-100 disabled:opacity-30" disabled={index === 0}
            onClick={() => onMove(-1)} aria-label={`Move step ${index + 1} up`}><ArrowUp className="h-4 w-4" /></button>
          <button type="button" className="rounded p-1.5 text-gray-500 hover:bg-gray-100 disabled:opacity-30" disabled={index === count - 1}
            onClick={() => onMove(1)} aria-label={`Move step ${index + 1} down`}><ArrowDown className="h-4 w-4" /></button>
          <button type="button" className="rounded p-1.5 text-red-500 hover:bg-red-50" onClick={onRemove}
            aria-label={`Remove step ${index + 1}`}><Trash2 className="h-4 w-4" /></button>
        </div>
      </div>
      {showWhen && (
        <div className="mt-3 grid grid-cols-1 gap-3 rounded-md bg-gray-50 p-3 md:grid-cols-4">
          <p className="text-xs text-gray-600 md:col-span-4">Run this step only for artifacts that meet every condition below. Others skip it.</p>
          <ListInput id={`step-${index}-types`} label="Artifact types" value={when.artifact_types || []} placeholder="firmware, ota"
            suggestions={typeOptions} onChange={(v) => setWhen({ artifact_types: v })} />
          <div>
            <label htmlFor={`step-${index}-min`} className="block text-xs font-medium text-gray-700">Min size (MB)</label>
            <input id={`step-${index}-min`} type="number" min="0" step="any" className={inputClass} value={bytesToMB(when.min_size_bytes)}
              onChange={(e) => setWhen({ min_size_bytes: mbToBytes(e.target.value) })} />
          </div>
          <div>
            <label htmlFor={`step-${index}-max`} className="block text-xs font-medium text-gray-700">Max size (MB)</label>
            <input id={`step-${index}-max`} type="number" min="0" step="any" className={inputClass} value={bytesToMB(when.max_size_bytes)}
              onChange={(e) => setWhen({ max_size_bytes: mbToBytes(e.target.value) })} />
          </div>
          <div>
            <label htmlFor={`step-${index}-pattern`} className="block text-xs font-medium text-gray-700">File name pattern</label>
            <input id={`step-${index}-pattern`} className={inputClass} value={when.filename_pattern || ''} placeholder="*.bin"
              onChange={(e) => setWhen({ filename_pattern: e.target.value })} />
          </div>
          <div className="md:col-span-4"><FieldError message={err('.when') || err('.when.filename_pattern')} /></div>
        </div>
      )}
    </li>
  );
};

/**
 * Creates or edits a tenant scan workflow. workflow is the stored workflow
 * being edited, or null; initial is the definition to start a new one from.
 * restore ({ version, definition }) starts an edit of workflow from an
 * older version.
 */
export const WorkflowEditor = ({ workflow, initial, restore, scanners, repositories, vulnerabilityData, onClose, onSaved }) => {
  const [def, setDef] = useState(() => {
    if (restore) return toDefinition(restore.definition);
    return workflow ? toDefinition(workflow) : initial || toDefinition(null);
  });
  const [changeNote, setChangeNote] = useState(restore ? `Restored version ${restore.version}` : '');
  const [errors, setErrors] = useState({});
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState(null);
  const [conflict, setConflict] = useState(false);

  const installed = useMemo(() => new Set(scanners.map((s) => s.name)), [scanners]);
  const typeOptions = useMemo(
    () => [...new Set(scanners.flatMap((s) => s.supported_types || []))].sort(),
    [scanners],
  );
  const usedScanners = useMemo(() => new Set(def.steps.map((s) => s.scanner).filter(Boolean)), [def.steps]);

  const set = (patch) => setDef((d) => ({ ...d, ...patch }));
  const setScope = (patch) => setDef((d) => ({ ...d, scope: { ...d.scope, ...patch } }));
  const setExecution = (patch) => setDef((d) => ({ ...d, execution: { ...d.execution, ...patch } }));
  const setStep = (i, step) => setDef((d) => ({ ...d, steps: d.steps.map((s, j) => (j === i ? step : s)) }));

  const addStep = () => {
    const next = scanners.find((s) => !usedScanners.has(s.name));
    setDef((d) => ({ ...d, steps: [...d.steps, emptyStep(next ? next.name : '')] }));
  };

  const toggleRepo = (id) => setScope({
    repository_ids: def.scope.repository_ids.includes(id)
      ? def.scope.repository_ids.filter((r) => r !== id)
      : [...def.scope.repository_ids, id],
  });

  const save = async () => {
    const found = validateDefinition(def, scanners.length ? installed : null);
    setErrors(found);
    setSaveError(null);
    if (Object.keys(found).length) return;
    setSaving(true);
    try {
      const body = cleanDefinition(def);
      const saved = workflow
        ? await workflowService.update(workflow.id, workflow.version, body, changeNote.trim())
        : await workflowService.create(body, changeNote.trim());
      onSaved(saved);
    } catch (err) {
      if (err.isConflict && workflow) setConflict(true);
      setErrors(fieldErrorMap(err.fields));
      setSaveError(err.message);
    } finally {
      setSaving(false);
    }
  };

  const reload = async () => {
    try {
      const latest = await workflowService.get(workflow.id);
      onSaved(latest, { keepOpen: true });
    } catch (err) {
      setSaveError(err.message);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-black/40 p-4" role="dialog" aria-modal="true"
      aria-labelledby="workflow-editor-title">
      <div className="my-8 w-full max-w-5xl rounded-xl bg-white shadow-xl">
        <header className="flex items-start justify-between border-b border-gray-200 px-6 py-4">
          <div>
            <h2 id="workflow-editor-title" className="text-lg font-semibold text-gray-900">
              {workflow ? `Edit ${workflow.name}` : 'New scan workflow'}
            </h2>
            <p className="text-xs text-gray-500">
              {workflow ? `Version ${workflow.version}. Saving creates version ${workflow.version + 1}.` : 'Saved as version 1.'}
            </p>
          </div>
          <button type="button" onClick={onClose} className="rounded p-1 text-gray-500 hover:bg-gray-100" aria-label="Close editor">
            <X className="h-5 w-5" />
          </button>
        </header>

        <div className="grid grid-cols-1 gap-6 px-6 py-5 lg:grid-cols-[minmax(0,1fr)_22rem]">
          <div className="space-y-5">
            <div className="grid grid-cols-1 gap-3 md:grid-cols-[minmax(0,1fr)_8rem]">
              <div>
                <label htmlFor="wf-name" className="block text-xs font-medium text-gray-700">Name</label>
                <input id="wf-name" className={inputClass} value={def.name} maxLength={100} onChange={(e) => set({ name: e.target.value })} />
                <FieldError message={errors.name} />
              </div>
              <div>
                <label htmlFor="wf-priority" className="block text-xs font-medium text-gray-700">Priority</label>
                <input id="wf-priority" type="number" min="0" max={LIMITS.maxPriority} className={inputClass} value={def.priority}
                  onChange={(e) => set({ priority: e.target.value })} />
                <FieldError message={errors.priority} />
              </div>
            </div>
            <div>
              <label htmlFor="wf-description" className="block text-xs font-medium text-gray-700">Description</label>
              <textarea id="wf-description" rows={2} maxLength={2000} className={inputClass} value={def.description}
                onChange={(e) => set({ description: e.target.value })} />
            </div>
            <label className="flex items-center gap-2 text-sm text-gray-700">
              <input type="checkbox" checked={def.enabled} onChange={(e) => set({ enabled: e.target.checked })} />
              Enabled: new scans of matching artifacts run this workflow
            </label>
            <p className="text-xs text-gray-500">
              When several enabled workflows match an artifact, the lowest priority number wins, then the most specific scope.
              Artifacts no workflow matches use the built-in workflow for their type.
            </p>

            <Section title="Scope" hint="Which artifacts this workflow scans. Leave a list empty to match any value.">
              <div>
                <span className="block text-xs font-medium text-gray-700">Repositories</span>
                {repositories.length === 0 ? (
                  <p className="text-xs text-gray-500">No repositories yet: the workflow matches all of them.</p>
                ) : (
                  <div className="mt-1 flex max-h-32 flex-wrap gap-2 overflow-y-auto">
                    {repositories.map((r) => {
                      const on = def.scope.repository_ids.includes(String(r.id));
                      return (
                        <button key={r.id} type="button" onClick={() => toggleRepo(String(r.id))} aria-pressed={on}
                          className={`rounded-full border px-3 py-1 text-xs ${on ? 'border-blue-500 bg-blue-50 text-blue-700' : 'border-gray-300 text-gray-600 hover:bg-gray-50'}`}>
                          {r.name}
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                <ListInput id="wf-types" label="Artifact types" value={def.scope.artifact_types} placeholder="firmware, docker"
                  suggestions={typeOptions} onChange={(v) => setScope({ artifact_types: v })} />
                <ListInput id="wf-tags" label="Tags" value={def.scope.tags} placeholder="release, production"
                  onChange={(v) => setScope({ tags: v })} />
              </div>
            </Section>

            <Section title="Steps" hint="Scanners run in parallel, up to the concurrency limit. A step with a condition runs only for artifacts that meet it.">
              {scanners.length === 0 && (
                <p className="flex items-center gap-2 rounded-md bg-amber-50 p-2 text-xs text-amber-800">
                  <AlertTriangle className="h-4 w-4" /> No scanners are installed on this server, so steps cannot be checked.
                </p>
              )}
              <ol className="space-y-2">
                {def.steps.map((step, i) => (
                  <StepRow key={i} step={step} index={i} count={def.steps.length} scanners={scanners} usedScanners={usedScanners}
                    errors={errors} typeOptions={typeOptions} onChange={(s) => setStep(i, s)}
                    onRemove={() => set({ steps: def.steps.filter((_, j) => j !== i) })}
                    onMove={(delta) => set({ steps: move(def.steps, i, delta) })} />
                ))}
              </ol>
              <FieldError message={errors.steps} />
              <button type="button" onClick={addStep} disabled={def.steps.length >= LIMITS.maxSteps}
                className="flex items-center gap-1.5 rounded-md border border-dashed border-gray-300 px-3 py-2 text-sm text-gray-700 hover:bg-gray-50 disabled:opacity-50">
                <Plus className="h-4 w-4" /> Add step
              </button>
            </Section>

            <Section title="Execution">
              <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
                <div>
                  <label htmlFor="wf-concurrency" className="block text-xs font-medium text-gray-700">Scanners at once</label>
                  <input id="wf-concurrency" type="number" min="1" max={LIMITS.maxConcurrency} className={inputClass}
                    value={def.execution.max_concurrency} onChange={(e) => setExecution({ max_concurrency: e.target.value })} />
                  <FieldError message={errors['execution.max_concurrency']} />
                </div>
                <div>
                  <label htmlFor="wf-timeout" className="block text-xs font-medium text-gray-700">Whole scan timeout (s)</label>
                  <input id="wf-timeout" type="number" min={LIMITS.minTimeout} max={LIMITS.maxTimeout} className={inputClass}
                    value={def.execution.timeout_seconds} onChange={(e) => setExecution({ timeout_seconds: e.target.value })} />
                  <FieldError message={errors['execution.timeout_seconds']} />
                </div>
                <div>
                  <label htmlFor="wf-policy" className="block text-xs font-medium text-gray-700">When a step fails</label>
                  <select id="wf-policy" className={inputClass} value={def.execution.failure_policy}
                    onChange={(e) => setExecution({ failure_policy: e.target.value })}>
                    {FAILURE_POLICIES.map((p) => <option key={p.value} value={p.value}>{p.label}</option>)}
                  </select>
                </div>
              </div>
              <p className="text-xs text-gray-500">{FAILURE_POLICIES.find((p) => p.value === def.execution.failure_policy)?.hint}</p>
            </Section>

            <Section title="Triggers" hint="Uploads and manual rescans always scan. Triggers also rescan artifacts this workflow covers.">
              <TriggerFields triggers={def.triggers} errors={errors} vulnerabilityData={vulnerabilityData}
                onChange={(triggers) => set({ triggers })} />
            </Section>

            <Section title="Gates" hint="Stop artifacts this workflow covers from being downloaded or promoted while they fail its rules.">
              <GateSection gates={def.gates} errors={errors} onChange={(gates) => set({ gates })} />
            </Section>

            <Section title="Change note" hint="Kept in the workflow's version history.">
              <label htmlFor="wf-note" className="sr-only">Change note</label>
              <input id="wf-note" className={inputClass} maxLength={500} value={changeNote} placeholder="Why this change?"
                onChange={(e) => setChangeNote(e.target.value)} />
            </Section>
          </div>

          <WorkflowDryRun definition={def} editing={workflow ? { id: workflow.id, version: workflow.version } : null} />
        </div>

        {saveError && (
          <div className="mx-6 mb-3 flex items-start gap-2 rounded-md border border-red-200 bg-red-50 p-3 text-sm text-red-800" role="alert">
            <AlertTriangle className="mt-0.5 h-4 w-4 flex-shrink-0" />
            <div className="flex-1">
              {saveError}
              {conflict && (
                <button type="button" onClick={reload} className="ml-2 font-medium underline">Load the latest version</button>
              )}
            </div>
          </div>
        )}

        <footer className="flex justify-end gap-2 border-t border-gray-200 px-6 py-4">
          <button type="button" onClick={onClose} className="rounded-md px-4 py-2 text-sm text-gray-700 hover:bg-gray-100">Cancel</button>
          <button type="button" onClick={save} disabled={saving}
            className="flex items-center gap-2 rounded-md bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50">
            <Save className="h-4 w-4" /> {saving ? 'Saving…' : 'Save workflow'}
          </button>
        </footer>
      </div>
    </div>
  );
};

export default WorkflowEditor;
