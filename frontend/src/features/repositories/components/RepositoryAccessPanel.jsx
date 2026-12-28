import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Globe2, Lock, Trash2, User, Users } from 'lucide-react';
import { useToast } from '../../../context/ToastContext';
import { useAuth } from '../../../context/AuthContext';
import { accessService } from '../../access/accessService';
import { LEVELS, addRow, grantsToRows, keepsOwnManage, rowsToGrants, userLabel } from '../../access/accessModel';
import UserPicker from '../../access/components/UserPicker';
import { confirmAction } from '../../../components/common/ConfirmDialog/confirmAction';

const selectClass =
  'rounded-lg border border-gray-300 px-2 py-1.5 text-sm focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500';

// RepositoryAccessPanel shows and edits who may use a repository. With no
// grants the repository follows the organisation's roles; with grants it is
// restricted to tenant admins and the listed people and groups, each capped
// at the level granted and never above their role.
const RepositoryAccessPanel = ({ repository }) => {
  const { showSuccess, showError } = useToast();
  const { user } = useAuth();
  const [state, setState] = useState({ loading: true, denied: false, rows: [], saved: [] });
  const [groups, setGroups] = useState([]);
  const [subjectType, setSubjectType] = useState('user');
  const [groupId, setGroupId] = useState('');
  const [level, setLevel] = useState('read');
  const [saving, setSaving] = useState(false);

  const load = useCallback(() => {
    accessService
      .repoPermissions(repository.id)
      .then((d) => {
        const rows = grantsToRows(d.grants || []);
        setState({ loading: false, denied: false, rows, saved: rows });
      })
      .catch((err) => {
        if (err.status === 403 || err.status === 404) {
          setState({ loading: false, denied: true, rows: [], saved: [] });
        } else {
          setState((s) => ({ ...s, loading: false }));
          showError(err.message || 'Could not load repository access');
        }
      });
  }, [repository.id, showError]);

  useEffect(load, [load]);
  useEffect(() => {
    accessService.groups().then(setGroups).catch(() => setGroups([]));
  }, []);

  const { rows, saved } = state;
  const dirty = useMemo(() => JSON.stringify(rowsToGrants(rows)) !== JSON.stringify(rowsToGrants(saved)), [rows, saved]);
  const setRows = (next) => setState((s) => ({ ...s, rows: next }));

  const save = async (next = rows) => {
    setSaving(true);
    try {
      const d = await accessService.setRepoPermissions(repository.id, rowsToGrants(next));
      const fresh = grantsToRows(d.grants || []);
      setState({ loading: false, denied: false, rows: fresh, saved: fresh });
      showSuccess(fresh.length ? 'Repository access saved' : 'Restrictions removed: the repository follows organisation roles');
    } catch (err) {
      showError(err.message || 'Could not save repository access');
    } finally {
      setSaving(false);
    }
  };

  if (state.loading) return <p className="p-4 text-sm text-gray-500">Loading access…</p>;
  if (state.denied) {
    return (
      <section className="rounded-lg border border-gray-200 bg-white p-6">
        <h2 className="text-base font-semibold text-gray-900">Access</h2>
        <p className="mt-2 text-sm text-gray-600">
          You need manage access to this repository to see or change who can use it. Ask a tenant administrator or
          an artifact administrator.
        </p>
      </section>
    );
  }

  const restricted = saved.length > 0;
  const loseOwnManage = rows.length > 0 && user?.id && !keepsOwnManage(rows, user.id);

  return (
    <section className="space-y-5 rounded-lg border border-gray-200 bg-white p-6">
      <div>
        <h2 className="text-base font-semibold text-gray-900">Who can use this repository</h2>
        <div className={`mt-3 flex items-start gap-3 rounded-lg border p-4 text-sm ${restricted ? 'border-amber-300 bg-amber-50 text-amber-900' : 'border-gray-200 bg-gray-50 text-gray-700'}`}>
          {restricted ? <Lock className="mt-0.5 h-5 w-5 flex-shrink-0" aria-hidden="true" /> : <Globe2 className="mt-0.5 h-5 w-5 flex-shrink-0" aria-hidden="true" />}
          <p>
            {restricted
              ? 'Restricted. Only tenant administrators and the people and groups below can see this repository, in the web UI and in package managers alike. Others get "not found". A grant never lifts anyone above their organisation role: a viewer with write access can still only read.'
              : 'Open to the organisation. Everyone can use it as their role allows. Add a person or group below to restrict it to them.'}
          </p>
        </div>
      </div>

      <div className="grid gap-3 rounded-lg border border-gray-200 p-4 md:grid-cols-[auto_1fr_auto_auto] md:items-end">
        <fieldset>
          <legend className="block text-sm font-medium text-gray-700">Grant to</legend>
          <div className="mt-1 inline-flex rounded-lg border border-gray-300 p-0.5">
            {[{ id: 'user', label: 'Person', Icon: User }, { id: 'group', label: 'Group', Icon: Users }].map(({ id, label, Icon }) => (
              <label key={id} className={`inline-flex cursor-pointer items-center gap-1 rounded-md px-3 py-1 text-sm ${subjectType === id ? 'bg-blue-600 text-white' : 'text-gray-700'}`}>
                <input type="radio" name="subject-type" value={id} checked={subjectType === id} onChange={() => setSubjectType(id)} className="sr-only" />
                <Icon className="h-4 w-4" aria-hidden="true" /> {label}
              </label>
            ))}
          </div>
        </fieldset>
        {subjectType === 'user' ? (
          <UserPicker
            id="grant-user"
            label="Person"
            exclude={rows.filter((r) => r.subjectType === 'user').map((r) => r.subjectId)}
            onPick={(u) => setRows(addRow(rows, 'user', u.id, userLabel(u), level))}
          />
        ) : (
          <div>
            <label htmlFor="grant-group" className="block text-sm font-medium text-gray-700">Group</label>
            <select id="grant-group" value={groupId} onChange={(e) => setGroupId(e.target.value)} className={`${selectClass} mt-1 w-full`}>
              <option value="">Choose a group…</option>
              {groups.map((g) => (
                <option key={g.id} value={g.id}>{g.display_name} ({g.member_count})</option>
              ))}
            </select>
            {groups.length === 0 && <p className="mt-1 text-xs text-gray-500">No groups yet. Administrators create them under User Management → Groups.</p>}
          </div>
        )}
        <div>
          <label htmlFor="grant-level" className="block text-sm font-medium text-gray-700">Level</label>
          <select id="grant-level" value={level} onChange={(e) => setLevel(e.target.value)} className={`${selectClass} mt-1`}>
            {LEVELS.map((l) => <option key={l.id} value={l.id}>{l.label}</option>)}
          </select>
        </div>
        {subjectType === 'group' && (
          <button type="button" disabled={!groupId}
            onClick={() => {
              const g = groups.find((x) => x.id === groupId);
              if (g) setRows(addRow(rows, 'group', g.id, g.display_name, level));
              setGroupId('');
            }}
            className="rounded-lg border border-blue-600 px-4 py-2 text-sm font-medium text-blue-700 hover:bg-blue-50 disabled:opacity-50">
            Add
          </button>
        )}
      </div>
      <ul className="text-xs text-gray-500">
        {LEVELS.map((l) => <li key={l.id}><span className="font-medium text-gray-700">{l.label}:</span> {l.hint}</li>)}
      </ul>

      {rows.length > 0 && (
        <div className="overflow-x-auto rounded-lg border border-gray-200">
          <table className="min-w-full text-sm">
            <thead className="bg-gray-50 text-left text-xs uppercase text-gray-600">
              <tr><th className="px-4 py-2">Person or group</th><th className="px-4 py-2">Level</th><th className="px-4 py-2"><span className="sr-only">Remove</span></th></tr>
            </thead>
            <tbody className="divide-y divide-gray-200">
              {rows.map((r) => (
                <tr key={r.key}>
                  <td className="px-4 py-2">
                    <span className="inline-flex items-center gap-2">
                      {r.subjectType === 'group' ? <Users className="h-4 w-4 text-gray-500" aria-label="Group" /> : <User className="h-4 w-4 text-gray-500" aria-label="Person" />}
                      {r.name}
                    </span>
                  </td>
                  <td className="px-4 py-2">
                    <label className="sr-only" htmlFor={`level-${r.key}`}>Level for {r.name}</label>
                    <select id={`level-${r.key}`} value={r.level} className={selectClass}
                      onChange={(e) => setRows(rows.map((x) => (x.key === r.key ? { ...x, level: e.target.value } : x)))}>
                      {LEVELS.map((l) => <option key={l.id} value={l.id}>{l.label}</option>)}
                    </select>
                  </td>
                  <td className="px-4 py-2 text-right">
                    <button type="button" onClick={() => setRows(rows.filter((x) => x.key !== r.key))}
                      className="rounded p-1.5 text-red-600 hover:bg-red-50" aria-label={`Remove ${r.name}`}>
                      <Trash2 className="h-4 w-4" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {loseOwnManage && (
        <p role="note" className="text-sm text-amber-800">
          Unless you are a tenant administrator, keep a Manage grant for yourself, or you cannot change this list again.
        </p>
      )}

      <div className="flex flex-wrap items-center justify-end gap-2">
        {restricted && (
          <button type="button" disabled={saving}
            onClick={async () => {
              if (await confirmAction({ action: 'remove', title: 'Remove all restrictions?', message: 'Everyone in the organisation will be able to use this repository as their role allows.' })) save([]);
            }}
            className="rounded-lg px-4 py-2 text-sm font-medium text-gray-700 hover:bg-gray-100 disabled:opacity-50">
            Remove restrictions
          </button>
        )}
        {dirty && (
          <button type="button" onClick={() => setRows(saved)} className="rounded-lg px-4 py-2 text-sm text-gray-600 hover:bg-gray-100">
            Discard changes
          </button>
        )}
        <button type="button" disabled={!dirty || saving} onClick={() => save()}
          className="rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50">
          {saving ? 'Saving…' : 'Save access'}
        </button>
      </div>
    </section>
  );
};

export default RepositoryAccessPanel;
