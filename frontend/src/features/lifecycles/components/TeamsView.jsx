import React, { useCallback, useEffect, useState } from 'react';
import { Plus, Search, Users, X } from 'lucide-react';
import { lifecyclesService } from '../lifecyclesService';
import { Drawer, button, input, primary, sectionTitle } from './ui';
import { confirmAction } from '../../../components/common/ConfirmDialog/confirmAction';
import { useToast } from '../../../context/ToastContext';

// Teams: who owns which projects. A stage can leave its approvals, and who may
// promote, to the project's team.

const groupLabel = (g) => g.display_name || g.name;

// ProjectPicker finds projects by name; one that has no build yet can be typed.
function ProjectPicker({ team, mine, onAdd }) {
  const [text, setText] = useState('');
  const [found, setFound] = useState([]);
  const q = text.trim();
  useEffect(() => {
    let current = true;
    const t = setTimeout(() => {
      lifecyclesService.projects({ q, limit: 20 }).then((d) => { if (current) setFound(d.projects); }).catch(() => { if (current) setFound([]); });
    }, 250);
    return () => { current = false; clearTimeout(t); };
  }, [q]);
  const options = found.filter((p) => !mine.includes(p.name));
  const known = !q || mine.includes(q) || found.some((p) => p.name === q);
  return (
    <div>
      <div className="relative">
        <Search className="absolute left-2.5 top-2.5 h-3.5 w-3.5 text-gray-400" aria-hidden="true" />
        <input type="search" className={`${input} pl-8`} value={text} maxLength={200} onChange={(e) => setText(e.target.value)}
          placeholder="Find projects to add" aria-label="Find projects to add" />
      </div>
      <ul aria-label="Projects to add" className="mt-2 max-h-48 space-y-1 overflow-y-auto">
        {options.map((p) => (
          <li key={p.name}>
            <button type="button" onClick={() => onAdd(p.name)} aria-label={`Add ${p.name}`}
              className="flex w-full items-center justify-between gap-2 rounded-md px-2 py-1 text-left text-sm hover:bg-gray-100 dark:hover:bg-gray-700">
              <span className="truncate text-gray-900 dark:text-white">{p.name}</span>
              <span className="shrink-0 text-xs text-gray-500">{p.team && p.team.id !== team?.id ? `moves from ${p.team.name}` : 'add'}</span>
            </button>
          </li>
        ))}
        {!known && (
          <li>
            <button type="button" onClick={() => { onAdd(q); setText(''); }} className="w-full rounded-md px-2 py-1 text-left text-sm text-blue-700 hover:bg-gray-100 dark:text-blue-300 dark:hover:bg-gray-700">
              Add “{q}”, which has no build yet
            </button>
          </li>
        )}
      </ul>
    </div>
  );
}

function TeamEditor({ id, onClose, onSaved }) {
  const [team, setTeam] = useState(null); // as it is stored
  const [form, setForm] = useState({ name: '', description: '', member_group_id: '', approver_group_id: '' });
  const [projects, setProjects] = useState([]);
  const [groups, setGroups] = useState([]);
  const { showDeleted } = useToast();
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);
  const [ready, setReady] = useState(!id);
  const show = (t) => {
    setTeam(t);
    setForm({ name: t.name, description: t.description || '', member_group_id: t.members?.id || '', approver_group_id: t.approvers?.id || '' });
    setProjects(t.projects || []);
  };
  useEffect(() => { lifecyclesService.groups().then(setGroups).catch((e) => setError(e.message)); }, []);
  useEffect(() => {
    if (id) lifecyclesService.team(id).then((t) => { show(t); setReady(true); }).catch((e) => setError(e.message));
  }, [id]);

  const set = (key) => (e) => setForm((f) => ({ ...f, [key]: e.target.value }));
  const submit = async (e) => {
    e.preventDefault();
    setSaving(true);
    setError('');
    try {
      const saved = await lifecyclesService.saveTeam(team?.id, {
        name: form.name.trim(), description: form.description.trim(),
        member_group_id: form.member_group_id || null, approver_group_id: form.approver_group_id || null,
      });
      setTeam(saved); // a second try, after the projects failed, does not create it again
      const had = saved.projects || [];
      const add = projects.filter((p) => !had.includes(p));
      const remove = had.filter((p) => !projects.includes(p));
      // The server takes 500 names at a time.
      const names = [...add.map((n) => ['add', n]), ...remove.map((n) => ['remove', n])];
      for (let i = 0; i < names.length; i += 500) {
        const change = { add: [], remove: [] };
        names.slice(i, i + 500).forEach(([k, n]) => change[k].push(n));
        // eslint-disable-next-line no-await-in-loop -- in order
        await lifecyclesService.setTeamProjects(saved.id, change);
      }
      onSaved();
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  };
  const remove = async () => {
    if (!(await confirmAction({ action: 'delete', title: `Delete the team "${team.name}"?`, message: 'Its projects stay, without a team.' }))) return;
    try {
      await lifecyclesService.removeTeam(team.id);
      showDeleted(`Team "${team.name}" deleted`);
      onSaved();
    } catch (err) {
      setError(err.message);
    }
  };

  const title = id ? `Edit ${team?.name || 'team'}` : 'New team';
  const label = 'block text-sm font-medium text-gray-700 dark:text-gray-200';
  const footer = (
    <div className="flex gap-2">
      <button type="submit" form="team-form" className={primary} disabled={saving || !ready}>{id ? 'Save team' : 'Create team'}</button>
      <button type="button" className={button} onClick={onClose}>Cancel</button>
      {id && team && <button type="button" className={`${button} ml-auto text-red-600`} onClick={remove}>Delete</button>}
    </div>
  );
  return (
    <Drawer title={title} subtitle="Who promotes and approves these projects" onClose={onClose} footer={footer}>
      <form id="team-form" onSubmit={submit} aria-label={title} className="space-y-4">
        <label className={label}>Name
          <input className={`${input} mt-1`} value={form.name} onChange={set('name')} maxLength={100} placeholder="Payments" required />
        </label>
        <label className={label}>Description
          <input className={`${input} mt-1`} value={form.description} onChange={set('description')} maxLength={1000} />
        </label>
        <label className={label}>Members, who promote
          <select className={`${input} mt-1`} value={form.member_group_id} onChange={set('member_group_id')}>
            <option value="">No group</option>
            {groups.map((g) => <option key={g.id} value={g.id}>{groupLabel(g)}</option>)}
          </select>
        </label>
        <label className={label}>Approvers
          <select className={`${input} mt-1`} value={form.approver_group_id} onChange={set('approver_group_id')}>
            <option value="">The members</option>
            {groups.map((g) => <option key={g.id} value={g.id}>{groupLabel(g)}</option>)}
          </select>
        </label>
        <p className="text-xs text-gray-500 dark:text-gray-400">
          This applies to the stages where the lifecycle leaves the decision to the project&apos;s team. Pipelines that promote need their service account in the members&apos; group.
        </p>
      </form>
      <section aria-label="Projects of the team" className="space-y-3">
        <h3 className={sectionTitle}>Projects ({projects.length})</h3>
        {projects.length > 0 && (
          <ul aria-label="Projects in the team" className="flex max-h-60 flex-wrap gap-2 overflow-y-auto">
            {projects.map((p) => (
              <li key={p} className="inline-flex max-w-full items-center gap-1 rounded-full bg-gray-100 py-0.5 pl-3 pr-1 text-sm text-gray-800 dark:bg-gray-700 dark:text-gray-100">
                <span className="truncate" title={p}>{p}</span>
                <button type="button" aria-label={`Remove ${p}`} className="rounded-full p-0.5 text-gray-500 hover:text-red-600" onClick={() => setProjects((l) => l.filter((x) => x !== p))}>
                  <X className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </li>
            ))}
          </ul>
        )}
        {ready && <ProjectPicker team={team} mine={projects} onAdd={(n) => setProjects((l) => (l.includes(n) ? l : [...l, n].sort()))} />}
      </section>
      {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
    </Drawer>
  );
}

export default function TeamsView({ canDefine, onOpenProjects, onChange }) {
  const [teams, setTeams] = useState(null);
  const [error, setError] = useState('');
  const [editing, setEditing] = useState(null); // 'new' or a team's ID
  const load = useCallback(() => lifecyclesService.teams().then((t) => { setTeams(t); setError(''); }).catch((e) => setError(e.message)), []);
  useEffect(() => { load(); }, [load]);

  return (
    <section aria-label="Teams" className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="max-w-2xl text-sm text-gray-600 dark:text-gray-300">
          A team owns projects. In a lifecycle that teams share, a stage can leave its approvals, and who may promote, to the project&apos;s team.
        </p>
        {canDefine && <button type="button" className={button} onClick={() => setEditing('new')}><Plus className="h-3.5 w-3.5" aria-hidden="true" /> New team</button>}
      </div>
      {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
      {teams?.length === 0 && (
        <div className="rounded-xl border border-dashed border-gray-300 p-8 text-center text-sm text-gray-600 dark:border-gray-600 dark:text-gray-300">
          <Users className="mx-auto h-7 w-7 text-gray-400" aria-hidden="true" />
          <p className="mt-2 font-medium text-gray-900 dark:text-white">No teams yet</p>
        </div>
      )}
      {teams?.length > 0 && (
        <div className="overflow-x-auto rounded-xl border border-gray-200 bg-white dark:border-gray-700 dark:bg-gray-800">
          <table className="w-full text-left text-sm" aria-label="Teams">
            <thead className="bg-gray-50 text-xs text-gray-500 dark:bg-gray-900/40 dark:text-gray-400">
              <tr>{['Team', 'Members', 'Approvers', 'Projects'].map((h) => <th key={h} scope="col" className="px-4 py-2 font-medium">{h}</th>)}<th scope="col"><span className="sr-only">Actions</span></th></tr>
            </thead>
            <tbody className="divide-y divide-gray-100 dark:divide-gray-700">
              {teams.map((t) => (
                <tr key={t.id}>
                  <th scope="row" className="max-w-[18rem] break-words px-4 py-3 font-medium text-gray-900 dark:text-white">{t.name}
                    {t.description && <span className="block text-xs font-normal text-gray-500 dark:text-gray-400">{t.description}</span>}
                  </th>
                  <td className="px-4 py-3">{t.members?.name || <span className="text-amber-700 dark:text-amber-300">No group</span>}</td>
                  <td className="px-4 py-3">{t.approvers?.name || t.members?.name || <span className="text-gray-500">The stage&apos;s own</span>}</td>
                  <td className="px-4 py-3">
                    <button type="button" className="text-blue-700 hover:underline dark:text-blue-300" onClick={() => onOpenProjects(t)} aria-label={`Projects of ${t.name}`}>{t.project_count}</button>
                  </td>
                  <td className="px-4 py-3 text-right">
                    {canDefine && <button type="button" className={button} onClick={() => setEditing(t.id)} aria-label={`Edit ${t.name}`}>Edit</button>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {editing && (
        <TeamEditor key={editing} id={editing === 'new' ? null : editing} onClose={() => { setEditing(null); load(); }}
          onSaved={() => { setEditing(null); load(); onChange(); }} />
      )}
    </section>
  );
}
