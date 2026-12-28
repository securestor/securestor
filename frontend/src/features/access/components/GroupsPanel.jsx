import React, { useCallback, useEffect, useState } from 'react';
import { Lock, Pencil, Plus, Settings2, Trash2, Users, X } from 'lucide-react';
import { accessService } from '../accessService';
import { userLabel } from '../accessModel';
import UserPicker from './UserPicker';
import { confirmAction } from '../../../components/common/ConfirmDialog/confirmAction';
import { useToast } from '../../../context/ToastContext';

const inputClass =
  'mt-1 block w-full rounded-lg border border-gray-300 px-3 py-2 text-sm focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500 dark:border-gray-600 dark:bg-gray-700 dark:text-white';

// MembersEditor edits a local group's members; SCIM groups are shown read-only.
const MembersEditor = ({ group, localAllowed, onClose, onSaved, onMessage }) => {
  const [members, setMembers] = useState(null);
  const [saving, setSaving] = useState(false);
  const readOnly = group.source !== 'local' || !localAllowed;

  useEffect(() => {
    accessService
      .groupMembers(group.id)
      .then((list) => setMembers(list.map((m) => ({ id: m.user_id, label: userLabel({ ...m, id: m.user_id }) }))))
      .catch((err) => onMessage?.({ type: 'error', text: err.message || 'Could not load members' }));
  }, [group.id, onMessage]);

  const save = async () => {
    setSaving(true);
    try {
      await accessService.setGroupMembers(group.id, members.map((m) => m.id));
      onMessage?.({ type: 'success', text: `Members of ${group.display_name} saved. Access through the group changes immediately.` });
      onSaved();
    } catch (err) {
      onMessage?.({ type: 'error', text: err.message || 'Could not save members' });
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="rounded-lg border border-blue-200 bg-blue-50/40 p-4 dark:border-blue-800 dark:bg-gray-800">
      <div className="flex items-center justify-between">
        <h3 className="font-semibold text-gray-900 dark:text-white">Members of {group.display_name}</h3>
        <button type="button" onClick={onClose} aria-label="Close members" className="text-gray-500 hover:text-gray-800">
          <X className="h-5 w-5" />
        </button>
      </div>
      {readOnly && (
        <p className="mt-2 flex items-center gap-2 text-sm text-gray-600">
          <Lock className="h-4 w-4" aria-hidden="true" />
          {group.source === 'scim' && 'Provisioned by your identity provider (SCIM). Change its members there.'}
          {group.source === 'sso' && 'Members are synced from the groups claim each time they sign in. Change them in your identity provider.'}
          {group.source === 'local' && 'Local groups are turned off in this organisation (see Group settings).'}
        </p>
      )}
      {!members ? (
        <p className="mt-3 text-sm text-gray-500">Loading…</p>
      ) : (
        <>
          {!readOnly && (
            <div className="mt-3">
              <UserPicker
                id={`members-${group.id}`}
                exclude={members.map((m) => m.id)}
                onPick={(u) => setMembers([...members, { id: u.id, label: userLabel(u) }])}
              />
            </div>
          )}
          <ul className="mt-3 divide-y divide-gray-200 rounded-lg border border-gray-200 bg-white dark:divide-gray-700 dark:border-gray-700 dark:bg-gray-900">
            {members.length === 0 && <li className="px-3 py-2 text-sm text-gray-500">No members yet.</li>}
            {members.map((m) => (
              <li key={m.id} className="flex items-center justify-between px-3 py-2 text-sm">
                <span>{m.label}</span>
                {!readOnly && (
                  <button type="button" onClick={() => setMembers(members.filter((x) => x.id !== m.id))}
                    aria-label={`Remove ${m.label}`} className="text-red-600 hover:text-red-800">
                    <X className="h-4 w-4" />
                  </button>
                )}
              </li>
            ))}
          </ul>
          {!readOnly && (
            <div className="mt-3 flex justify-end">
              <button type="button" onClick={save} disabled={saving}
                className="rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50">
                {saving ? 'Saving…' : 'Save members'}
              </button>
            </div>
          )}
        </>
      )}
    </div>
  );
};

const SOURCE_BADGE = {
  scim: { label: 'SCIM', className: 'bg-purple-100 text-purple-800', title: 'Provisioned by your identity provider over SCIM' },
  sso: { label: 'SSO', className: 'bg-indigo-100 text-indigo-800', title: 'Synced from the groups claim at sign-in' },
};

const LOCAL_MODES = [
  { id: 'auto', label: 'Automatic', hint: 'Local groups until SCIM is connected; then only your identity provider manages groups.' },
  { id: 'deny', label: 'Identity provider only', hint: 'Groups come only from SCIM or SSO sign-in.' },
  { id: 'allow', label: 'Both', hint: 'Identity-provider groups and local groups side by side.' },
];

// GroupSettingsCard says where groups come from and lets admins choose.
// Give it a key that changes with the saved settings, so it starts afresh.
export const GroupSettingsCard = ({ settings, onSave }) => {
  const [mode, setMode] = useState(settings.local_groups);
  const [sync, setSync] = useState(settings.sso_group_sync);
  const dirty = mode !== settings.local_groups || sync !== settings.sso_group_sync;

  return (
    <section aria-labelledby="group-settings-title" className="rounded-lg border border-gray-200 p-4 dark:border-gray-700">
      <h3 id="group-settings-title" className="flex items-center gap-2 font-semibold text-gray-900 dark:text-white">
        <Settings2 className="h-4 w-4" aria-hidden="true" /> Group settings
      </h3>
      <p className="mt-1 text-sm text-gray-600 dark:text-gray-400">
        {settings.scim_connected
          ? 'SCIM is connected: your identity provider manages groups. A SCIM group with the same name as a local group takes it over and keeps its repository access.'
          : 'SCIM is not connected.'}
      </p>
      <fieldset className="mt-3">
        <legend className="text-sm font-medium text-gray-700 dark:text-gray-300">Local groups</legend>
        <div className="mt-1 space-y-1">
          {LOCAL_MODES.map((m) => (
            <label key={m.id} className="flex items-start gap-2 text-sm">
              <input type="radio" name="local-groups" value={m.id} checked={mode === m.id} onChange={() => setMode(m.id)} className="mt-1" />
              <span><span className="font-medium text-gray-900 dark:text-white">{m.label}</span> <span className="text-gray-600 dark:text-gray-400">{m.hint}</span></span>
            </label>
          ))}
        </div>
      </fieldset>
      <label className="mt-3 flex items-start gap-2 text-sm">
        <input type="checkbox" checked={sync} onChange={(e) => setSync(e.target.checked)} className="mt-1" />
        <span>
          <span className="font-medium text-gray-900 dark:text-white">Sync groups at SSO sign-in</span>{' '}
          <span className="text-gray-600 dark:text-gray-400">
            For SSO without SCIM: each sign-in updates the person's groups from the token's groups claim. Someone removed
            from a group in your identity provider loses access at their next sign-in.
            {settings.scim_connected && sync && ' Paused while SCIM is connected.'}
          </span>
        </span>
      </label>
      <div className="mt-3 flex justify-end">
        <button type="button" disabled={!dirty} onClick={() => onSave(mode, sync)}
          className="rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50">
          Save settings
        </button>
      </div>
    </section>
  );
};

// GroupsPanel manages the tenant's groups. Grant a group access to a
// repository under the repository's Access tab.
const GroupsPanel = ({ onMessage }) => {
  const [groups, setGroups] = useState(null);
  const [name, setName] = useState('');
  const [editing, setEditing] = useState(null); // { id, name }
  const [open, setOpen] = useState(null); // group whose members are shown
  const [settings, setSettings] = useState(null);

  const load = useCallback(() => {
    accessService.groups().then(setGroups).catch((err) => onMessage?.({ type: 'error', text: err.message || 'Could not load groups' }));
    accessService.groupSettings().then(setSettings).catch(() => setSettings(null));
  }, [onMessage]);
  const localAllowed = settings ? settings.local_groups_allowed : true;
  useEffect(load, [load]);

  const { showDeleted } = useToast();
  const run = async (fn, ok) => {
    try {
      await fn();
      if (ok) onMessage?.({ type: 'success', text: ok });
      load();
      return true;
    } catch (err) {
      onMessage?.({ type: 'error', text: err.message || 'The request failed' });
      return false;
    }
  };

  const create = async (e) => {
    e.preventDefault();
    const n = name.trim();
    if (!n) return;
    if (await run(() => accessService.createGroup(n), `Group ${n} created. Add members, then grant it access to repositories.`)) setName('');
  };

  return (
    <div className="space-y-4">
      <p className="text-sm text-gray-600 dark:text-gray-400">
        Groups let you grant repository access to several people at once. Groups from your identity provider (SCIM)
        appear here and are kept in sync by it; create local groups for everything else.
      </p>
      {settings && (
        <GroupSettingsCard
          key={`${settings.local_groups}-${settings.sso_group_sync}-${settings.scim_connected}`}
          settings={settings}
          onSave={(mode, sync) =>
            run(async () => setSettings(await accessService.setGroupSettings(mode, sync)), 'Group settings saved.')
          }
        />
      )}
      {!localAllowed && (
        <p className="flex items-center gap-2 rounded-lg border border-gray-200 bg-gray-50 p-3 text-sm text-gray-700">
          <Lock className="h-4 w-4" aria-hidden="true" />
          Groups in this organisation come from your identity provider. Local groups cannot be created or changed.
        </p>
      )}
      {localAllowed && (
      <form onSubmit={create} className="flex items-end gap-2">
        <div className="flex-1">
          <label htmlFor="new-group" className="block text-sm font-medium text-gray-700 dark:text-gray-300">New group</label>
          <input id="new-group" value={name} maxLength={255} onChange={(e) => setName(e.target.value)}
            placeholder="e.g. firmware-release" className={inputClass} />
        </div>
        <button type="submit" disabled={!name.trim()}
          className="inline-flex items-center gap-1 rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50">
          <Plus className="h-4 w-4" aria-hidden="true" /> Create
        </button>
      </form>
      )}

      {!groups ? (
        <p className="text-sm text-gray-500">Loading groups…</p>
      ) : groups.length === 0 ? (
        <p className="rounded-lg border border-dashed border-gray-300 p-6 text-center text-sm text-gray-500">No groups yet.</p>
      ) : (
        <ul className="divide-y divide-gray-200 rounded-lg border border-gray-200 dark:divide-gray-700 dark:border-gray-700">
          {groups.map((g) => (
            <li key={g.id} className="flex flex-wrap items-center gap-3 px-4 py-3">
              {editing?.id === g.id ? (
                <form className="flex flex-1 items-center gap-2" onSubmit={async (e) => {
                  e.preventDefault();
                  if (await run(() => accessService.renameGroup(g.id, editing.name), 'Group renamed.')) setEditing(null);
                }}>
                  <label htmlFor={`rename-${g.id}`} className="sr-only">Group name</label>
                  <input id={`rename-${g.id}`} autoFocus value={editing.name} maxLength={255}
                    onChange={(e) => setEditing({ ...editing, name: e.target.value })} className={`${inputClass} mt-0`} />
                  <button type="submit" className="rounded px-3 py-1.5 text-sm text-blue-700 hover:bg-blue-50">Save</button>
                  <button type="button" onClick={() => setEditing(null)} className="rounded px-3 py-1.5 text-sm text-gray-600 hover:bg-gray-100">Cancel</button>
                </form>
              ) : (
                <div className="flex-1">
                  <span className="font-medium text-gray-900 dark:text-white">{g.display_name}</span>
                  <span className="ml-2 text-xs text-gray-500">{g.member_count} member{g.member_count === 1 ? '' : 's'}</span>
                  {SOURCE_BADGE[g.source] && (
                    <span title={SOURCE_BADGE[g.source].title}
                      className={`ml-2 rounded px-1.5 py-0.5 text-xs font-medium ${SOURCE_BADGE[g.source].className}`}>
                      {SOURCE_BADGE[g.source].label}
                    </span>
                  )}
                </div>
              )}
              {editing?.id !== g.id && (
                <div className="flex items-center gap-1">
                  <button type="button" onClick={() => setOpen(open?.id === g.id ? null : g)}
                    className="inline-flex items-center gap-1 rounded px-2 py-1 text-sm text-gray-700 hover:bg-gray-100"
                    aria-label={`Members of ${g.display_name}`}>
                    <Users className="h-4 w-4" aria-hidden="true" /> Members
                  </button>
                  {(g.source === 'sso' || (g.source === 'local' && localAllowed)) && (
                    <button type="button" onClick={() => setEditing({ id: g.id, name: g.display_name })}
                      className="rounded p-1.5 text-gray-600 hover:bg-gray-100" aria-label={`Rename ${g.display_name}`}
                      title={g.source === 'sso' ? 'Give the group a readable name (Entra ID sends group IDs)' : undefined}>
                      <Pencil className="h-4 w-4" />
                    </button>
                  )}
                  {g.source !== 'scim' && (
                    <>
                      <button type="button"
                        onClick={async () => {
                          if (await confirmAction({ action: 'delete', title: `Delete the group "${g.display_name}"?`, message: 'Repository access granted to the group is removed too.' })) {
                            if (await run(() => accessService.deleteGroup(g.id))) showDeleted(`Group "${g.display_name}" deleted`);
                            if (open?.id === g.id) setOpen(null);
                          }
                        }}
                        className="rounded p-1.5 text-red-600 hover:bg-red-50" aria-label={`Delete ${g.display_name}`}>
                        <Trash2 className="h-4 w-4" />
                      </button>
                    </>
                  )}
                </div>
              )}
              {open?.id === g.id && (
                <div className="basis-full">
                  <MembersEditor group={g} localAllowed={localAllowed} onClose={() => setOpen(null)} onSaved={load} onMessage={onMessage} />
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
};

export default GroupsPanel;
