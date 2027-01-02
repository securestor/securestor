import React, { useState } from 'react';
import { useToast } from '../../context/ToastContext';
import { platformApi } from './platformApi';
import { Badge, Drawer, Field, Loaded, Panel, Table, button, count, input, primary, size, td, useLoad, when } from './ui';

// Copies between storage zones: where a zone copies to, how far that is,
// switching to a copy, checking a zone, and replacing storage nodes.

const note = 'text-sm text-gray-600 dark:text-gray-400';
const warning = 'rounded-md border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900 dark:border-amber-700 dark:bg-amber-900/30 dark:text-amber-200';
const files = (n) => `${count(n)} ${n === 1 ? 'file' : 'files'}`;
const Problem = ({ children }) => (children ? <p role="alert" className="text-sm text-red-700 dark:text-red-300">{children}</p> : null);

// A zone whose files were read from copies within this time still has a problem.
const IN_USE = 2 * 60 * 1000;
export const copiesInUse = (z) => Boolean(z.read_from_copies_at) && Date.now() - new Date(z.read_from_copies_at).getTime() < IN_USE;

// CopyState shows the targets of a zone and the latest check of its files.
export const CopyState = ({ zone }) => (
  <div className="space-y-2">
    {copiesInUse(zone) && <p className={warning}>This zone fails, and downloads are served from copies. Uploads to it do not work until it is back, or until you make another zone the main one.</p>}
    {zone.read_from_copies_at && !copiesInUse(zone) && <p className={note}>Files were last read from a copy on {when(zone.read_from_copies_at)}. When the zone works again, check its files.</p>}
    {zone.copies?.length > 0 && (
      <ul aria-label={`Copies of ${zone.name}`} className="space-y-2">
        {zone.copies.map((c) => (
          <li key={c.zone_id} className="text-sm text-gray-700 dark:text-gray-300">
            <span className="font-medium">Copies in {c.name}:</span>{' '}
            {c.counting && c.files === 0 ? 'files are being counted' : `${count(c.copied)} of ${files(c.files)} copied (${size(c.bytes)})`}
            {c.files > 0 && c.waiting > 0 && (
              <progress className="ml-2 h-2 w-32 align-middle" value={c.copied} max={c.files} aria-label={`Progress of copies in ${c.name}`} />
            )}
            {c.oldest_waiting && <span className="block text-xs">The oldest has been waiting since {when(c.oldest_waiting)}.</span>}
            {c.last_error && <span className="block text-xs text-amber-700 dark:text-amber-300">{c.last_error} SecureStor tries again on its own.</span>}
          </li>
        ))}
      </ul>
    )}
    {zone.check && (
      <p className={note}>
        {{ open: 'Files are being checked', done: `Files were checked on ${when(zone.check.finished_at)}`, stopped: 'The check was stopped' }[zone.check.state]}:{' '}
        {count(zone.check.files_checked)} read, {count(zone.check.files_repaired)} repaired
        {zone.check.files_lost > 0 && <strong className="text-red-700 dark:text-red-300">, {count(zone.check.files_lost)} damaged or missing without a good copy. Restore them from a backup; they are named below</strong>}
        {zone.check.files_unknown > 0 && <strong className="text-red-700 dark:text-red-300">, {files(zone.check.files_unknown)} that nothing mentions</strong>}.
        {zone.check.state === 'done' && zone.check.listed === false && ' This check did not look for unknown files.'}
        {zone.check.state === 'open' && zone.check.last_error && <span className="block text-amber-700 dark:text-amber-300">Waiting: {zone.check.last_error}</span>}
      </p>
    )}
    {zone.check?.findings?.length > 0 && (
      <details className={note}>
        <summary className="cursor-pointer">What the check found in {zone.name}</summary>
        <ul className="mt-1 max-h-60 space-y-1 overflow-auto text-xs">
          {zone.check.findings.map((f) => (
            <li key={`${f.problem}/${f.tenant_id}/${f.repository_id}/${f.key}`} className="break-all">
              {f.problem === 'lost' ? `Damaged or missing: ${f.storage_id}, stored as ` : 'Unknown: '}<code>{f.key}</code>{f.repository_id && ` (repository ${f.repository_id})`}
            </li>
          ))}
        </ul>
        {zone.check.files_lost + zone.check.files_unknown > zone.check.findings.length && <p className="text-xs">These are the first {zone.check.findings.length}.</p>}
        {zone.check.files_unknown > 0 && <p className="mt-1">Nothing was removed. Unknown files can be what an older version of SecureStor or a restored backup left behind, or somebody put them there. Find out before you delete one.</p>}
      </details>
    )}
  </div>
);

// TargetsDrawer chooses where a zone copies to.
export const TargetsDrawer = ({ zone, info, onClose, onSaved }) => {
  const now = (zone.copies || []).map((c) => c.zone_id);
  const [chosen, setChosen] = useState(now);
  const [state, setState] = useState({});
  const removed = (zone.copies || []).filter((c) => !chosen.includes(c.zone_id));
  const others = info.zones.filter((z) => z.id !== zone.id);
  const save = async (e) => {
    e.preventDefault();
    setState({ busy: true });
    try {
      await platformApi.setZoneTargets(zone.id, chosen);
      onSaved('Copies changed');
    } catch (err) {
      setState({ error: err.message });
    }
  };
  return (
    <Drawer title={`Copies of ${zone.name}`} subtitle="Every file of this zone is also kept in the zones that you choose." onClose={onClose}>
      <form onSubmit={save} className="flex-1 space-y-5 overflow-y-auto p-5">
        <fieldset disabled={state.busy} className="space-y-3">
          <legend className="mb-2 text-sm font-medium text-gray-700 dark:text-gray-300">Copy to</legend>
          {others.length === 0 && <p className={note}>There is no other zone yet. Add one first, such as a second drive or a bucket at another provider.</p>}
          {others.map((z) => {
            const leaves = zone.confined && !z.confined;
            const plan = !info.copies_allowed && !now.includes(z.id);
            return (
              <label key={z.id} className="flex items-start gap-2 text-sm text-gray-700 dark:text-gray-300">
                <input type="checkbox" className="mt-1" checked={chosen.includes(z.id)} disabled={(leaves || plan) && !chosen.includes(z.id)}
                  onChange={(e) => setChosen(e.target.checked ? [...chosen, z.id] : chosen.filter((id) => id !== z.id))} />
                <span>{z.name}
                  <span className="block text-xs text-gray-500 dark:text-gray-400">
                    {leaves ? `Not possible: files may not leave ${zone.name}, but they may leave ${z.name}.`
                      : z.all_tenants ? '' : 'Only files of the organizations that may use this zone are copied.'}
                  </span>
                </span>
              </label>
            );
          })}
        </fieldset>
        {!info.copies_allowed && <p className={warning}>New copies to another zone are part of the Enterprise plan. Copies that are set up go on, and you can always turn them off.</p>}
        {removed.length > 0 && <p className={warning}>The copies in {removed.map((c) => c.name).join(', ')} will be deleted. The files in {zone.name} stay.</p>}
        <div className={note}>
          <p className="font-medium text-gray-900 dark:text-white">Copies are not a backup.</p>
          <ul className="mt-1 list-disc space-y-1 pl-5">
            <li>A file that is deleted or overwritten is deleted or overwritten in its copies, too.</li>
            <li>Without the database and the master key, copies in an object store cannot be read.</li>
            <li>An organization can turn copies off, and a repository can be set to &quot;Never copy&quot;.</li>
            <li>If this zone fails, files are read from a copy. Uploads wait until it is back.</li>
          </ul>
        </div>
        <Problem>{state.error}</Problem>
        <div className="flex gap-2">
          <button type="submit" className={primary} disabled={state.busy}>{state.busy ? 'Please wait...' : 'Save'}</button>
          <button type="button" className={button} onClick={onClose}>Cancel</button>
        </div>
      </form>
    </Drawer>
  );
};

// MakeMainDrawer moves the repositories of a zone to one that has their copies.
export const MakeMainDrawer = ({ zone, info, onClose, onSaved }) => {
  const [to, setTo] = useState(zone.copies[0].zone_id);
  const plan = useLoad(() => platformApi.zoneSwitch(to, zone.id), [to]);
  const target = info.zones.find((z) => z.id === to);
  const possible = info.copies_allowed && !(target?.confined && !zone.confined);
  const [back, setBack] = useState(true);
  const [reason, setReason] = useState('');
  const [state, setState] = useState({});
  const save = async (e) => {
    e.preventDefault();
    setState({ busy: true });
    try {
      const done = await platformApi.makeZoneMain(to, { from: zone.id, copy_back: back && possible, reason });
      if (done.skipped?.length) setState({ skipped: done.skipped, moved: done.repositories });
      else onSaved(`${done.repositories === 1 ? '1 repository uses' : `${count(done.repositories)} repositories use`} ${done.to} now`);
    } catch (err) {
      setState({ error: err.message });
    }
  };
  if (state.skipped) {
    return (
      <Drawer title="Some repositories stay" onClose={() => onSaved('Zone changed')}>
        <div className="space-y-3 p-5">
          <p className={note}>{count(state.moved)} repositories have the other zone now. These stay where they are:</p>
          <ul className="list-disc space-y-1 pl-5 text-sm text-gray-700 dark:text-gray-300">{state.skipped.map((s) => <li key={s}>{s}</li>)}</ul>
        </div>
      </Drawer>
    );
  }
  return (
    <Drawer wide title={`Use copies instead of ${zone.name}`} subtitle="The repositories of this zone get another zone, in which their copies are." onClose={onClose}>
      <form onSubmit={save} className="flex-1 space-y-5 overflow-y-auto p-5">
        {zone.copies.length > 1 && (
          <Field label="New main zone">
            <select className={input} value={to} onChange={(e) => setTo(e.target.value)}>
              {zone.copies.map((c) => <option key={c.zone_id} value={c.zone_id}>{c.name}</option>)}
            </select>
          </Field>
        )}
        <Loaded state={plan}>
          {(p) => (
            <div className="space-y-4">
              <p className="text-sm text-gray-700 dark:text-gray-300">
                {count(p.repositories)} {p.repositories === 1 ? 'repository' : 'repositories'} with {files(p.files)} will use {p.to}. Uploads go there at once. Organizations whose new repositories are put in {p.from} get {p.to} for them.
              </p>
              {p.not_allowed > 0 && <p className={warning}>{count(p.not_allowed)} repositories stay, because their organizations may not use {p.to}.</p>}
              {p.counting && <p className={warning}>Some older files of this zone are not listed yet, so they are not in these numbers.</p>}
              {p.files_without_copy === 0 ? <p className={note}>Every listed file has a copy there.</p> : (
                <>
                  <p className={warning}>{files(p.files_without_copy)} {p.files_without_copy === 1 ? 'has' : 'have'} no copy in {p.to}. They are moved when {p.from} can be reached, and cannot be downloaded before.</p>
                  <Table label="Files without a copy" columns={['Repository', 'File', 'Size', 'Uploaded']}>
                    {p.examples.map((f) => (
                      <tr key={`${f.repository}/${f.file}`}><td className={td}>{f.repository}</td><td className={`${td} break-all`}>{f.file}</td><td className={td}>{size(f.size)}</td><td className={td}>{when(f.stored_at)}</td></tr>
                    ))}
                  </Table>
                  {p.files_without_copy > p.examples.length && <p className="text-xs text-gray-500">The latest {p.examples.length} are shown.</p>}
                </>
              )}
            </div>
          )}
        </Loaded>
        {possible && (
          <label className="flex items-start gap-2 text-sm text-gray-700 dark:text-gray-300">
            <input type="checkbox" className="mt-1" checked={back} onChange={(e) => setBack(e.target.checked)} />
            <span>Keep copies in {zone.name}<span className="block text-xs text-gray-500 dark:text-gray-400">Its files stay there as copies. Without this they are deleted after the change.</span></span>
          </label>
        )}
        {zone.confined && (
          <Field label="Reason" hint="Files may not leave this zone. The reason is recorded in the audit log.">
            <input className={input} value={reason} required maxLength={1000} onChange={(e) => setReason(e.target.value)} />
          </Field>
        )}
        <Problem>{state.error}</Problem>
        <div className="flex gap-2">
          <button type="submit" className={primary} disabled={state.busy || !plan.data}>{state.busy ? 'Please wait...' : 'Change the main zone'}</button>
          <button type="button" className={button} onClick={onClose}>Cancel</button>
        </div>
      </form>
    </Drawer>
  );
};

// Nodes lists the storage nodes from before zones and replaces them by zones.
export const Nodes = ({ nodes, zones, allowed, onChanged }) => {
  const { showSuccess, showError } = useToast();
  const [busy, setBusy] = useState(null);
  const convert = async (n) => {
    setBusy(n.id);
    try {
      const answer = await platformApi.convertNode(n.id);
      if (answer.id) showSuccess('The node is being replaced by a zone');
      else showError(answer.result?.steps?.find((s) => !s.ok)?.message || 'The connection of the node does not work.');
    } catch (e) {
      showError(e.message);
    } finally {
      setBusy(null);
      onChanged();
    }
  };
  return (
    <Panel flush title="Storage nodes" description="Nodes get copies of the files in Default, but files are never read from them. As a zone, a node also serves downloads when Default fails, and shows which files it has.">
      {!allowed && <p className={`${warning} m-4`}>Replacing a node by a zone is part of the Enterprise plan.</p>}
      <Table label="Storage nodes" columns={['Node', 'Organization', 'Place', 'Zone']}>
        {nodes.map((n) => (
          <tr key={n.id}>
            <td className={td}>{n.name}{!n.active && <div className="text-xs text-gray-500">Switched off</div>}</td>
            <td className={td}>{n.tenant}</td>
            <td className={`${td} break-all`}>{n.location}</td>
            <td className={td}>
              {n.zone_id ? (
                <>
                  <Badge tone={n.converting_since ? 'blue' : 'green'}>{n.converting_since ? 'Being replaced' : 'Replaced'}</Badge>
                  <div className="mt-1 max-w-sm text-xs">
                    {zones.find((z) => z.id === n.zone_id)?.name}
                    {n.converting_since && (n.files_left > 0 ? `: ${files(n.files_left)} left to copy` : ': the old copies are being removed')}
                  </div>
                </>
              ) : n.problem ? <span className="block max-w-sm text-xs">{n.problem}</span>
                : allowed && <button type="button" className={button} disabled={busy !== null} onClick={() => convert(n)} aria-label={`Replace ${n.name} of ${n.tenant} by a zone`}>{busy === n.id ? 'Please wait...' : 'Replace by a zone'}</button>}
            </td>
          </tr>
        ))}
      </Table>
    </Panel>
  );
};
