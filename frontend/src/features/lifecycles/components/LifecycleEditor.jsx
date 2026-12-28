import React, { useEffect, useState } from 'react';
import { ChevronDown, ChevronRight, Plus, Trash2 } from 'lucide-react';
import {
  lifecyclesService, REQUIREMENTS, newStage, stageInputOf, lifecycleBody, lifecycleTemplate, gateSummary,
} from '../lifecyclesService';
import { Drawer, button, input, primary, sectionTitle } from './ui';
import { useCurrentUser } from '../../../hooks/useCurrentUser';
import { ACCESS } from '../../access/screenAccess';
import { confirmAction } from '../../../components/common/ConfirmDialog/confirmAction';
import { useToast } from '../../../context/ToastContext';

// The lifecycle editor: the stages in order, each a row that opens to show
// its gate. Everything but the name has a sensible default.

const groupName = (groups, id) => groups.find((g) => g.id === id)?.display_name || groups.find((g) => g.id === id)?.name;

// The summary line wants server-shaped stages (approver_group.name).
const asStage = (s, groups) => ({
  ...s,
  approvals: Number(s.approvals) || 0,
  min_soak_seconds: Number(s.min_soak_seconds) || 0,
  approver_group: s.approver_group_id ? { name: groupName(groups, s.approver_group_id) || 'a group' } : null,
});

function Chip({ on, onClick, children, label }) {
  return (
    <button type="button" aria-pressed={on} aria-label={label} onClick={onClick}
      className={`rounded-full px-2.5 py-1 text-xs ring-1 ${on
        ? 'bg-blue-600 text-white ring-blue-600'
        : 'bg-white text-gray-700 ring-gray-300 hover:bg-gray-50 dark:bg-gray-800 dark:text-gray-200 dark:ring-gray-600'}`}>
      {children}
    </button>
  );
}

function TeamChoice({ checked, onChange, label, text, note }) {
  return (
    <div className="mt-2">
      <label className="flex items-center gap-2">
        <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} aria-label={label} />
        {text}
      </label>
      {checked && <p className="ml-6 text-xs text-gray-500 dark:text-gray-400">{note}</p>}
    </div>
  );
}

function StageRow({ stage, index, stages, groups, open, onToggle, onChange, onRemove }) {
  const set = (key, value) => onChange({ ...stage, [key]: value });
  const isAdmin = useCurrentUser().can(ACCESS.TENANT_ADMIN);
  const toggle = (key, value) => set(key, stage[key].includes(value) ? stage[key].filter((v) => v !== value) : [...stage[key], value]);
  const others = stages.filter((s, j) => j !== index && s.name.trim());
  const n = index + 1;
  return (
    <li className="rounded-lg border border-gray-200 dark:border-gray-700">
      <div className="flex items-center gap-3 p-3">
        <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-gray-100 text-xs font-semibold text-gray-600 dark:bg-gray-700 dark:text-gray-200">{n}</span>
        <input className={`${input} max-w-[12rem]`} value={stage.name} onChange={(e) => set('name', e.target.value)}
          aria-label={`Stage ${n} name`} placeholder="qa" required />
        <span className="hidden min-w-0 flex-1 truncate text-xs text-gray-500 sm:block">{gateSummary(asStage(stage, groups))}</span>
        <button type="button" onClick={onToggle} aria-expanded={open} aria-label={`${open ? 'Hide' : 'Edit'} gate of stage ${n}`}
          className="ml-auto inline-flex items-center gap-1 text-sm text-blue-600 hover:underline dark:text-blue-400">
          {open ? <ChevronDown className="h-4 w-4" aria-hidden="true" /> : <ChevronRight className="h-4 w-4" aria-hidden="true" />} Gate
        </button>
        <button type="button" className="text-gray-400 hover:text-red-600" onClick={onRemove} aria-label={`Remove stage ${n}`}>
          <Trash2 className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>
      {open && (
        <div className="grid gap-4 border-t border-gray-200 p-4 text-sm dark:border-gray-700 sm:grid-cols-2">
          <div>
            <p className={sectionTitle}>Comes after</p>
            <div className="mt-2 flex flex-wrap gap-2">
              {others.length === 0 && <span className="text-xs text-gray-500">Entry stage: builds start here</span>}
              {others.map((o) => (
                <Chip key={o.name} on={stage.upstream.includes(o.name)} onClick={() => toggle('upstream', o.name)}
                  label={`Stage ${n} after ${o.name}`}>{o.name}</Chip>
              ))}
            </div>
            {stage.upstream.length > 1 && (
              <select className={`${input} mt-2`} value={stage.upstream_mode} onChange={(e) => set('upstream_mode', e.target.value)} aria-label={`Stage ${n} upstream mode`}>
                <option value="all">after all of them</option>
                <option value="any">after any of them</option>
              </select>
            )}
          </div>
          <div>
            <p className={sectionTitle}>Every artifact must be</p>
            <div className="mt-2 flex flex-wrap gap-2">
              {REQUIREMENTS.map((r) => (
                <Chip key={r.id} on={stage.requirements.includes(r.id)} onClick={() => toggle('requirements', r.id)}
                  label={`Stage ${n} requires ${r.label}`}>{r.label}</Chip>
              ))}
            </div>
          </div>
          <div>
            <label className="block">
              <span className={sectionTitle}>Approvals</span>
              <div className="mt-1 flex gap-2">
                <input className={`${input} w-20`} type="number" min={0} max={5} value={stage.approvals}
                  onChange={(e) => set('approvals', e.target.value)} aria-label={`Stage ${n} approvals`} />
                <select className={input} value={stage.approver_group_id} onChange={(e) => set('approver_group_id', e.target.value)} aria-label={`Stage ${n} approvers`}>
                  <option value="">from administrators</option>
                  {groups.map((g) => <option key={g.id} value={g.id}>{g.display_name || g.name}</option>)}
                </select>
              </div>
            </label>
            <TeamChoice checked={stage.team_approves} onChange={(v) => set('team_approves', v)} label={`Stage ${n}: the project's team approves`}
              text="The project's team approves" note="The choice above counts for projects without a team." />
          </div>
          <label className="block">
            <span className={sectionTitle}>Soak time in the stage before (hours)</span>
            <input className={`${input} mt-1 w-28`} type="number" min={0} max={2160} value={stage.min_soak_seconds / 3600}
              onChange={(e) => set('min_soak_seconds', Math.round(Number(e.target.value) * 3600))} aria-label={`Stage ${n} soak hours`} />
          </label>
          <div>
            <label className="block">
              <span className={sectionTitle}>Who may promote</span>
              <select className={`${input} mt-1`} value={stage.promoter_group_id} onChange={(e) => set('promoter_group_id', e.target.value)} aria-label={`Stage ${n} promoters`}>
                <option value="">{stage.team_promotes ? 'Only administrators' : 'Anyone who may upload'}</option>
                {groups.map((g) => <option key={g.id} value={g.id}>{g.display_name || g.name}</option>)}
              </select>
            </label>
            <TeamChoice checked={stage.team_promotes} onChange={(v) => set('team_promotes', v)} label={`Stage ${n}: only the project's team promotes`}
              text="Only the project's team promotes" note="The choice above counts for projects without a team." />
          </div>
          <div className="space-y-2 pt-1">
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={stage.auto_promote} onChange={(e) => set('auto_promote', e.target.checked)} />
              Promote automatically when the gate passes
            </label>
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={stage.separate_duties} onChange={(e) => set('separate_duties', e.target.checked)} />
              Approvers may not approve their own builds
            </label>
          </div>
          <fieldset className="border-t border-gray-200 pt-4 dark:border-gray-700 sm:col-span-2">
            <legend className="sr-only">When a build has entered stage {n}</legend>
            <p className={sectionTitle}>When a build has entered</p>
            <label className="mt-2 flex items-center gap-2">
              <input type="checkbox" checked={stage.product_release} onChange={(e) => set('product_release', e.target.checked)}
                aria-label={`Stage ${n} makes a product release`} />
              Make a release of the project&apos;s product
            </label>
            <p className="ml-6 text-xs text-gray-500 dark:text-gray-400">Projects are added to a product under Compliance → Products.</p>
            <div className="mt-3 flex flex-wrap items-end gap-3">
              <label className="block w-44">Device update channel
                <input className={`${input} mt-1`} value={stage.ota_channel} onChange={(e) => set('ota_channel', e.target.value)} maxLength={50}
                  placeholder="none" disabled={!isAdmin} aria-label={`Stage ${n} device update channel`} />
              </label>
              {stage.ota_channel.trim() && (
                <label className="block w-44">Start with % of devices
                  <input className={`${input} mt-1`} type="number" min={0} max={100} value={stage.ota_start_percentage}
                    onChange={(e) => set('ota_start_percentage', e.target.value)} disabled={!isAdmin} aria-label={`Stage ${n} start percentage`} />
                </label>
              )}
            </div>
            <p className="mt-1 text-xs text-gray-500 dark:text-gray-400">
              {isAdmin ? 'For firmware and OTA files. With 0%, an administrator starts each rollout.' : 'Only administrators connect a stage to devices.'}
            </p>
          </fieldset>
        </div>
      )}
    </li>
  );
}

export default function LifecycleEditor({ lifecycle, onSaved, onClose, onDeleted }) {
  const { showDeleted } = useToast();
  const [form, setForm] = useState(() => (lifecycle
    ? { name: lifecycle.name, description: lifecycle.description || '', stages: lifecycle.stages.map(stageInputOf) }
    : lifecycleTemplate()));
  const [openRow, setOpenRow] = useState(null);
  const [groups, setGroups] = useState([]);
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);
  useEffect(() => { lifecyclesService.groups().then(setGroups).catch(() => {}); }, []);

  const setStage = (i) => (s) => setForm((f) => {
    const old = f.stages[i].name;
    const stages = f.stages.map((x, j) => (j === i ? s : x));
    // A renamed stage stays the upstream of the stages after it.
    return { ...f, stages: old && old !== s.name ? stages.map((x) => ({ ...x, upstream: x.upstream.map((u) => (u === old ? s.name : u)) })) : stages };
  });
  const removeStage = (i) => setForm((f) => {
    const gone = f.stages[i].name;
    return { ...f, stages: f.stages.filter((_, j) => j !== i).map((x) => ({ ...x, upstream: x.upstream.filter((u) => u !== gone) })) };
  });
  const addStage = () => {
    setOpenRow(form.stages.length);
    setForm((f) => ({ ...f, stages: [...f.stages, newStage(f.stages)] }));
  };

  const submit = async (e) => {
    e.preventDefault();
    setError('');
    setSaving(true);
    try {
      const body = lifecycleBody(form);
      onSaved(lifecycle ? await lifecyclesService.update(lifecycle.id, body) : await lifecyclesService.create(body));
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  };
  const remove = async () => {
    if (!(await confirmAction({ action: 'delete', title: `Delete the lifecycle "${lifecycle.name}"?`, message: 'This is only possible while no build was promoted through it.' }))) return;
    try {
      await lifecyclesService.remove(lifecycle.id);
      showDeleted(`Lifecycle "${lifecycle.name}" deleted`);
      onDeleted();
    } catch (err) {
      setError(err.message);
    }
  };

  const title = lifecycle ? `Edit ${lifecycle.name}` : 'New lifecycle';
  const footer = (
    <div className="flex gap-2">
      <button type="submit" form="lifecycle-form" className={primary} disabled={saving}>{lifecycle ? 'Save lifecycle' : 'Create lifecycle'}</button>
      <button type="button" className={button} onClick={onClose}>Cancel</button>
      {lifecycle && <button type="button" className={`${button} ml-auto text-red-600`} onClick={remove}>Delete</button>}
    </div>
  );
  return (
    <Drawer wide title={title} subtitle="The stages a build goes through, and the gate in front of each" onClose={onClose} footer={footer}>
      <form id="lifecycle-form" onSubmit={submit} aria-label={title} className="space-y-6">
        <div className="grid gap-4 sm:grid-cols-2">
          <label className="block text-sm font-medium text-gray-700 dark:text-gray-200">Name
            <input className={`${input} mt-1`} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="firmware" required />
          </label>
          <label className="block text-sm font-medium text-gray-700 dark:text-gray-200">Description
            <input className={`${input} mt-1`} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} placeholder="Device firmware" />
          </label>
        </div>
        <section aria-label="Stages">
          <div className="flex items-center justify-between">
            <h3 className={sectionTitle}>Stages, in order</h3>
            <button type="button" className={button} onClick={addStage}><Plus className="h-3.5 w-3.5" aria-hidden="true" /> Add stage</button>
          </div>
          <ol className="mt-3 space-y-2">
            {form.stages.map((s, i) => (
              <StageRow key={i} index={i} stage={s} stages={form.stages} groups={groups} open={openRow === i}
                onToggle={() => setOpenRow(openRow === i ? null : i)} onChange={setStage(i)} onRemove={() => removeStage(i)} />
            ))}
          </ol>
        </section>
        {error && <p role="alert" className="rounded-md bg-red-50 p-2 text-sm text-red-700 dark:bg-red-900/30 dark:text-red-200">{error}</p>}
      </form>
    </Drawer>
  );
}
