import React, { useEffect, useState } from 'react';
import { useToast } from '../../context/ToastContext';
import { confirmAction } from '../../components/common/ConfirmDialog/confirmAction';
import { TestResult } from './StorageTest';
import { platformApi } from './platformApi';
import { CopyState, MakeMainDrawer, Nodes, TargetsDrawer, copiesInUse } from './ZoneCopies';
import { NO_KEYS, PROVIDERS, WAITING, connectionFor, preset, providerLabel, withRegion } from './zoneSettings';
import { Badge, Drawer, Facts, Field, Loaded, Panel, Table, button, count, input, primary, size, td, useLoad, when } from './ui';

const warning = 'rounded-md border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900 dark:border-amber-700 dark:bg-amber-900/30 dark:text-amber-200';
const note = 'text-sm text-gray-600 dark:text-gray-400';
const Problem = ({ children }) => (children ? <p role="alert" className="text-sm text-red-700 dark:text-red-300">{children}</p> : null);
const Check = ({ checked, onChange, label, hint, ...props }) => (
  <label className="flex items-start gap-2 text-sm text-gray-700 dark:text-gray-300">
    <input type="checkbox" className="mt-1" checked={checked} onChange={(e) => onChange(e.target.checked)} {...props} />
    <span>{label}{hint && <span className="block text-xs text-gray-500 dark:text-gray-400">{hint}</span>}</span>
  </label>
);

export const placeOf = (z) => (z.kind === 'object_store'
  ? [providerLabel(z.settings), z.settings.region].filter(Boolean).join(', ')
  : z.kind === 'disk' ? "The servers' disks"
    : z.kind === 'folder' ? `The folder ${z.settings.folder}${z.settings.location ? `, ${z.settings.location}` : ''}` : 'The main storage of this installation');

const SAME_FILE = { allow: 'Allow it', warn: 'Allow it and tell the administrators', block: 'Refuse it' };

// Connection asks for the storage of a zone. saved: the zone being changed;
// its bucket stays, because the files are in it.
const Connection = ({ form, change, saved }) => {
  const text = (name, props = {}) => (
    <input className={input} value={form[name]} onChange={(e) => change({ [name]: e.target.value })} autoComplete="off" {...props} />
  );
  const p = PROVIDERS[form.provider];
  const azure = form.backend === 'azure';
  const signIns = [
    ...(saved?.keys ? [['saved', 'The saved keys', 'They stay as they are.']] : []),
    ['server', "The server's own identity", 'IAM role, Workload Identity or managed identity. No keys to store or renew.'],
    ['keys', azure ? 'A connection string' : form.backend === 'gcs' ? 'A service account key' : 'An access key', 'Saved encrypted.'],
  ];
  return (
    <div className="space-y-4">
      {!saved && (
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label={azure ? 'Container' : 'Bucket'} hint="It must exist already and hold nothing of SecureStor.">{text('bucket', { required: true })}</Field>
          <Field label="Prefix (optional)" hint="A folder for SecureStor, if others use the bucket, too.">{text('prefix')}</Field>
        </div>
      )}
      {form.backend === 's3' && (
        <>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Region" hint={p?.regionHint}>
              <input className={input} value={form.region} required={form.provider === 'aws'} autoComplete="off" onChange={(e) => change(withRegion(form, e.target.value.trim()))} />
            </Field>
            {form.provider !== 'aws' && <Field label="Endpoint" hint="Such as https://minio.example.com:9000.">{text('endpoint', { required: true })}</Field>}
          </div>
          {/^http:\/\//i.test(form.endpoint.trim()) && (
            <p className={warning}>This address has no transport encryption. File contents are encrypted before they are sent, but anybody on the network can see the requests. Use https:// outside of tests.</p>
          )}
          <details className="text-sm text-gray-700 dark:text-gray-300">
            <summary className="cursor-pointer font-medium">More settings</summary>
            <div className="mt-3 space-y-4">
              {form.endpoint && (
                <Field label="Certificate of your own authority (PEM)" hint="Only if the storage has a certificate that public authorities did not sign.">
                  <textarea className={`${input} font-mono`} rows={4} spellCheck={false} value={form.ca_cert} onChange={(e) => change({ ca_cert: e.target.value })} />
                </Field>
              )}
              <Check checked={form.path_style} onChange={(v) => change({ path_style: v })} label="Bucket name in the path" hint="Needed by most storages that you run yourself." />
              <div className="grid gap-4 sm:grid-cols-2">
                {!saved && (
                  <Field label="Encryption by the store" hint="In addition to SecureStor's own encryption.">
                    <select className={input} value={form.sse} onChange={(e) => change({ sse: e.target.value })}>
                      <option value="">Default of the bucket</option><option value="AES256">AES256</option><option value="aws:kms">AWS KMS</option>
                    </select>
                  </Field>
                )}
                {!saved && form.sse === 'aws:kms' && <Field label="KMS key (optional)">{text('kms_key_id')}</Field>}
                <Field label="Size of upload parts in MB" hint="0: chosen by SecureStor. Use 64 if the provider allows 1,000 parts only.">{text('part_size_mb', { type: 'number', min: 0, max: 1024 })}</Field>
              </div>
            </div>
          </details>
        </>
      )}
      <fieldset className="space-y-3">
        <legend className="mb-2 text-sm font-medium text-gray-700 dark:text-gray-300">Sign in with</legend>
        {signIns.map(([v, label, hint]) => (
          <label key={v} className="flex items-start gap-2 text-sm text-gray-700 dark:text-gray-300">
            <input type="radio" name="zone-identity" className="mt-1" checked={form.identity === v} onChange={() => change({ identity: v, ...NO_KEYS })} />
            <span>{label}<span className="block text-xs text-gray-500 dark:text-gray-400">{hint}</span></span>
          </label>
        ))}
        {azure && form.identity === 'server' && !saved && <Field label="Account URL" hint="https://<account>.blob.core.windows.net">{text('account_url', { required: true })}</Field>}
        {form.identity === 'keys' && azure && <Field label="Connection string">{text('connection_string', { type: 'password', required: true, autoComplete: 'new-password' })}</Field>}
        {form.identity === 'keys' && form.backend === 's3' && (
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Access key ID">{text('access_key_id', { required: true })}</Field>
            <Field label="Secret access key">{text('secret_access_key', { type: 'password', required: true, autoComplete: 'new-password' })}</Field>
          </div>
        )}
        {form.identity === 'keys' && form.backend === 'gcs' && (
          <Field label="Key file" hint="Paste the content of the JSON file.">
            <textarea className={`${input} font-mono`} rows={4} required spellCheck={false} value={form.gcs_credentials} onChange={(e) => change({ gcs_credentials: e.target.value })} />
          </Field>
        )}
      </fieldset>
    </div>
  );
};

const Tenants = ({ all, ids, change }) => {
  const tenants = useLoad(() => platformApi.tenants({ limit: 100, sort: 'name' }));
  const toggle = (id, on) => change({ tenant_ids: on ? [...ids, id] : ids.filter((t) => t !== id) });
  const known = tenants.data?.tenants || [];
  const unlisted = tenants.data ? ids.filter((id) => !known.some((t) => t.id === id)).length : 0;
  return (
    <fieldset className="space-y-2">
      <legend className="mb-1 text-sm font-medium text-gray-700 dark:text-gray-300">Who may use it</legend>
      <Check checked={all} onChange={(v) => change({ all_tenants: v })} label="All organizations" />
      {!all && (
        <Loaded state={tenants}>
          {(d) => (
            <div className="max-h-48 space-y-1 overflow-y-auto rounded-md border border-gray-200 p-3 dark:border-gray-700">
              {d.tenants.map((t) => <Check key={t.id} checked={ids.includes(t.id)} onChange={(on) => toggle(t.id, on)} label={t.name} />)}
              {d.total > d.tenants.length && <p className="text-xs text-gray-500">The first {d.tenants.length} of {count(d.total)} are shown.</p>}
              {unlisted > 0 && <p className="text-xs text-gray-500">{count(unlisted)} more are chosen and stay chosen.</p>}
            </div>
          )}
        </Loaded>
      )}
    </fieldset>
  );
};

// StillLeaves names what the rule "Files may not leave this zone" does not cover.
const StillLeaves = ({ online }) => (
  <details className="text-sm text-gray-700 dark:text-gray-300">
    <summary className="cursor-pointer font-medium">What this rule does not cover</summary>
    <ul className="mt-2 list-disc space-y-1 pl-5">
      <li>People and programs that may read a repository can download its files.</li>
      <li>Names, versions, checksums and scan results are in the database, and so in its backups and replicas.</li>
      {online && <li>Scanners look up names and versions of packages on the internet, unless you turn that off above.</li>}
      <li>While a file is scanned or unpacked, a temporary copy is on the disk of that server or scan worker.</li>
      <li>Files fetched through a remote repository are also in the proxy cache on the servers&apos; disks.</li>
      <li>The same file is found as a whole only: not single layers of an image, or a file that was packed again.</li>
    </ul>
  </details>
);

const ZoneDrawer = ({ zone, info, onClose, onSaved }) => {
  const [form, setForm] = useState(() => (zone
    ? { ...preset('other'), ...zone.settings, ...NO_KEYS, provider: zone.settings.provider, name: zone.name, description: zone.description, confined: zone.confined,
        online_lookups: zone.online_lookups !== false, same_file: zone.same_file || 'warn', in_backup: zone.in_backup !== false, location: zone.settings.location || '',
        all_tenants: zone.all_tenants, tenant_ids: zone.tenant_ids || [], identity: zone.keys ? 'saved' : 'server' }
    : { ...preset(info.no_object_stores ? 'other' : 'aws'), place: !info.no_object_stores ? 'aws' : info.disk_available ? 'disk' : `folder:${freeFolders(info)[0]?.name}`,
        online_lookups: true, same_file: 'warn', in_backup: true, location: '', bucket: '', prefix: '', name: '', description: '', confined: false,
        all_tenants: true, tenant_ids: [], identity: 'server' }));
  const [state, setState] = useState({});
  const [connecting, setConnecting] = useState(!zone); // the connection is part of what is saved
  const [reason, setReason] = useState('');
  const change = (values) => { setForm((f) => ({ ...f, ...values })); setState({}); };
  const kind = zone?.kind || (form.place === 'disk' ? 'disk' : form.place.startsWith('folder:') ? 'folder' : 'object_store');
  const store = kind === 'object_store';
  const folder = kind === 'folder' && !zone && info.folders.find((f) => `folder:${f.name}` === form.place);
  const opening = zone?.confined && !form.confined;

  const run = async (action) => {
    setState({ busy: true });
    try {
      const answer = await action();
      setState({ result: answer?.result });
      return answer;
    } catch (e) {
      setState({ error: e.message });
      return null;
    }
  };
  const connection = () => ({ connection: connectionFor(form), keep_keys: form.identity === 'saved' });
  const save = async (e) => {
    e.preventDefault();
    const body = {
      name: form.name, description: form.description, confined: form.confined, all_tenants: form.all_tenants, tenant_ids: form.all_tenants ? [] : form.tenant_ids,
      online_lookups: form.online_lookups, same_file: form.same_file, ...(kind === 'folder' && { in_backup: form.in_backup, location: form.location }),
      ...(!zone && { kind }), ...(folder && { folder: folder.name }), ...(store && connecting && connection()),
      ...(!zone && store && { provider: form.provider }), ...(opening && { reason }),
    };
    const answer = await run(() => (zone ? platformApi.updateZone(zone.id, body) : platformApi.createZone(body)));
    if (answer && (answer.id || answer.saved)) onSaved();
  };

  return (
    <Drawer wide title={zone ? `Change ${zone.name}` : 'Add a storage zone'} subtitle="A place for files that repositories can be put in." onClose={onClose}>
      <form onSubmit={save} className="flex-1 space-y-6 overflow-y-auto p-5">
        <fieldset disabled={state.busy} className="space-y-6">
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Name" hint="Shown to everybody who creates repositories.">
              <input className={input} value={form.name} required maxLength={100} onChange={(e) => change({ name: e.target.value })} />
            </Field>
            <Field label="Description (optional)">
              <input className={input} value={form.description} maxLength={1000} onChange={(e) => change({ description: e.target.value })} />
            </Field>
          </div>
          {!zone && (
            <Field label="Where">
              <select className={input} value={form.place}
                onChange={(e) => change(/^(disk$|folder:)/.test(e.target.value) ? { place: e.target.value } : { ...preset(e.target.value), place: e.target.value, identity: 'server' })}>
                {info.disk_available && <option value="disk">The servers&apos; disks</option>}
                {freeFolders(info).map((f) => <option key={f.name} value={`folder:${f.name}`}>The folder {f.name}</option>)}
                {!info.no_object_stores && Object.entries(PROVIDERS).map(([v, o]) => <option key={v} value={v}>{o.label}</option>)}
              </select>
            </Field>
          )}
          {kind === 'folder' && (
            <>
              {!zone && <p className={note}>Files are kept on this drive, in a folder of their own. Every server must have it mounted. SecureStor repairs damaged files, but they do not survive the loss of the drive, and they are not encrypted by the zone.</p>}
              {folder?.same_disk && <p className={warning}>This folder is on the same disk as SecureStor&apos;s main storage. If a network drive should be there, it is not mounted now: mount it first.</p>}
              <Field label="Where the drive is (optional)" hint="Such as a building or data center. SecureStor cannot check it, and shows it as your statement.">
                <input className={input} value={form.location} maxLength={200} onChange={(e) => change({ location: e.target.value })} />
              </Field>
              <Check checked={form.in_backup} onChange={(v) => change({ in_backup: v })} label="Include its files in SecureStor's backups"
                hint="Turn this off only if the drive has a backup of its own. A backup fails if the drive is not mounted." />
            </>
          )}
          {!zone && kind === 'disk' && <p className={note}>Files are kept on the servers&apos; own disks, in a folder of their own next to the main storage. All servers must see the same disks.</p>}
          {store && connecting && <Connection form={form} change={change} saved={zone} />}
          {store && !connecting && <button type="button" className={button} onClick={() => setConnecting(true)}>Change the connection</button>}
          {store && !zone && (
            <div className={warning}>
              <p className="font-medium">Files are encrypted before they are sent.</p>
              <p className="mt-1">{info.master_key === 'aws'
                ? 'The keys are in the database, protected by AWS KMS. To read the files again you need a backup of the database and the KMS key.'
                : 'The keys are in the database, protected by the master key of the servers. Keep a backup of both: without them nobody can read the files in the bucket.'}
              {' '}SecureStor&apos;s own backups do not contain the files of this zone, so turn on versioning or replication at the provider.</p>
            </div>
          )}
          <Check checked={form.confined} onChange={(v) => change({ confined: v })} label="Files may not leave this zone"
            hint="They are not copied to storage nodes or to zones without this rule, or sent to scan workers outside the zone. Moving a repository out or exporting its files needs a platform administrator and a reason." />
          {form.confined && (
            <Field label="If the same file is uploaded to another zone" hint="The person who uploads it is not told where else it is.">
              <select className={input} value={form.same_file} onChange={(e) => change({ same_file: e.target.value })}>
                {Object.entries(SAME_FILE).map(([v, label]) => <option key={v} value={v}>{label}</option>)}
              </select>
            </Field>
          )}
          <Check checked={form.online_lookups} onChange={(v) => change({ online_lookups: v })} label="Scanners may look up package names on the internet"
            hint="Without these lookups, scans use only the vulnerability data on the servers and can find less." />
          {form.confined && <StillLeaves online={form.online_lookups} />}
          {opening && (
            <Field label="Reason" hint="Recorded in the audit log.">
              <input className={input} value={reason} required maxLength={1000} onChange={(e) => setReason(e.target.value)} />
            </Field>
          )}
          {zone?.kind === 'default' && !zone.confined && form.confined && <p className={warning}>Copies of these files that are already on the storage nodes will be deleted.</p>}
          <Tenants all={form.all_tenants} ids={form.tenant_ids} change={change} />
          <div className="flex flex-wrap gap-2">
            <button type="submit" className={primary}>{state.busy ? 'Please wait...' : store && connecting ? 'Test and save' : 'Save'}</button>
            {store && connecting && form.identity !== 'saved' && (
              <button type="button" className={button} onClick={(e) => e.currentTarget.form.reportValidity() && run(() => platformApi.checkZone(connection()))}>Test only</button>
            )}
            <button type="button" className={button} onClick={onClose}>Cancel</button>
          </div>
        </fieldset>
        <Problem>{state.error}</Problem>
        {state.result && <TestResult result={state.result} strict />}
      </form>
    </Drawer>
  );
};

// BackupPlace asks where the backups are, as files of confined zones are in them.
const BackupPlace = ({ place, needed, onSaved }) => {
  const [text, setText] = useState(null); // null: not being changed
  const [problem, setProblem] = useState('');
  const save = async (e) => {
    e.preventDefault();
    try {
      await platformApi.stateBackupPlace(text);
      setText(null);
      onSaved();
    } catch (err) {
      setProblem(err.message);
    }
  };
  return (
    <Panel title="Where the backups are" description="Backups are encrypted, but they contain the files of zones that files may not leave. SecureStor cannot check where the backup folder is, so it shows what you state here.">
      {text === null ? (
        <div className="space-y-3">
          {place ? <p className={note}>Stated by {place.by || 'an administrator'} on {when(place.at)}: {place.text}</p>
            : needed && <p className={warning}>State where the backup folder (BACKUP_DIR) is, such as the building or data center.</p>}
          <button type="button" className={button} onClick={() => setText(place?.text || '')}>{place ? 'Change' : 'State the place'}</button>
        </div>
      ) : (
        <form onSubmit={save} className="space-y-3">
          <Field label="Place of the backup folder"><input className={input} value={text} required maxLength={500} onChange={(e) => setText(e.target.value)} /></Field>
          <Problem>{problem}</Problem>
          <div className="flex gap-2">
            <button type="submit" className={primary}>Save</button>
            <button type="button" className={button} onClick={() => setText(null)}>Cancel</button>
          </div>
        </form>
      )}
    </Panel>
  );
};

const freeFolders = (info) => (info.folders || []).filter((f) => f.state === 'free');
const files = (n) => `${count(n)} ${n === 1 ? 'file' : 'files'}`;

const Moves = ({ moves }) => (
  <Panel title="Repositories that were moved" flush>
    <Table label="Repositories that were moved" columns={['Repository', 'From', 'To', 'Progress', 'Started']} empty="No repository has been moved yet.">
      {moves.map((m) => (
        <tr key={m.id}>
          <td className={td}>{m.repository_name}</td>
          <td className={td}>{m.from_name}</td>
          <td className={td}>{m.to_name}</td>
          <td className={td}>
            <Badge tone={{ open: 'blue', done: 'green' }[m.state]}>{{ open: 'Moving', done: 'Finished', replaced: 'Moved again' }[m.state] || m.state}</Badge>
            <div className="mt-1 text-xs">{files(m.files_moved)} moved ({size(m.bytes_moved)}){m.state === 'open' && m.files_left > 0 ? `, ${files(m.files_left)} left` : ''}</div>
            {m.state === 'open' && m.waiting_for && <div className="mt-1 max-w-sm text-xs text-amber-700 dark:text-amber-300">{WAITING[m.waiting_for] || WAITING.error}</div>}
          </td>
          <td className={td}>{when(m.created_at)}{m.created_by && <div className="text-xs text-gray-500">{m.created_by}</div>}{m.reason && <div className="max-w-xs text-xs text-gray-500">Reason: {m.reason}</div>}</td>
        </tr>
      ))}
    </Table>
  </Panel>
);

const StorageZones = () => {
  const { showSuccess, showError } = useToast();
  const state = useLoad(platformApi.zones);
  const { data, reload } = state;
  const [editing, setEditing] = useState(null); // a zone, or 'new'
  const [copies, setCopies] = useState(null); // { zone, view: 'targets' or 'main' }
  const moving = data?.moves?.some((m) => m.state === 'open') || data?.nodes?.some((n) => n.converting_since)
    || data?.zones?.some((z) => z.check?.state === 'open' || copiesInUse(z) || z.copies?.some((c) => c.waiting > 0 || c.counting));
  useEffect(() => {
    if (!moving) return undefined;
    const t = setInterval(reload, 5000);
    return () => clearInterval(t);
  }, [moving, reload]);

  const check = async (z, on) => {
    const message = 'Every file in the zone is read, which can take long and may cost money at a cloud provider. Damaged or missing files are restored from a copy. Then the zone is searched for files that nothing mentions.';
    if (on && !(await confirmAction({ action: 'checkFiles', title: `Check the files in ${z.name}?`, message }))) return;
    try {
      await (on ? platformApi.checkZoneFiles(z.id) : platformApi.stopZoneCheck(z.id));
      showSuccess(on ? 'The files are being checked' : 'The check was stopped');
    } catch (e) {
      showError(e.message);
    }
    reload();
  };
  const changed = (message) => { setCopies(null); showSuccess(message); reload(); };

  const remove = async (z) => {
    const message = z.kind === 'object_store' ? 'SecureStor forgets the connection. The bucket itself stays.' : 'Nothing is stored in it any more.';
    if (!(await confirmAction({ action: 'delete', title: `Delete the zone ${z.name}?`, message }))) return;
    try {
      await platformApi.deleteZone(z.id);
      showSuccess('Zone deleted');
    } catch (e) {
      showError(e.message);
    }
    reload();
  };

  return (
    <Loaded state={state}>
      {(d) => {
        const canAdd = !d.no_object_stores || d.disk_available || freeFolders(d).length > 0;
        const missing = (d.folders || []).filter((f) => f.state === 'missing').map((f) => f.name);
        const inBackup = d.backups && d.zones.some((z) => z.confined && (z.kind === 'disk' || (z.kind === 'folder' && z.in_backup) || (z.kind === 'default' && !z.remote)));
        return (
          <>
            <Panel title="Storage zones" description="Each repository keeps its files in one zone, so files on your own disks and files in a cloud can exist side by side."
              actions={canAdd && <button type="button" className={primary} onClick={() => setEditing('new')}>Add a zone</button>}>
              <div className="space-y-4">
                {d.no_object_stores && <p className={warning}>{d.no_object_stores}</p>}
                {d.servers_not_ready?.length > 0 && <p className={warning}>These servers run an older version. Update them before you add zones or move repositories: {d.servers_not_ready.join(', ')}.</p>}
                {missing.length > 0 && <p className={warning}>Approved folders that are not there on this server: {missing.join(', ')}. Is the drive mounted?</p>}
                <ul className="space-y-4">
                  {d.zones.map((z) => (
                    <li key={z.id} aria-label={z.name} className="space-y-3 rounded-md border border-gray-200 p-4 dark:border-gray-700">
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div>
                          <p className="font-medium text-gray-900 dark:text-white">{z.name}</p>
                          <p className={note}>{placeOf(z)}{z.description && `. ${z.description}`}</p>
                        </div>
                        <div className="flex flex-wrap gap-1.5">
                          {z.confined && <Badge tone="blue">Files may not leave</Badge>}
                          {z.online_lookups === false && <Badge tone="blue">No online lookups</Badge>}
                          <Badge tone={z.state === 'ok' ? 'green' : 'red'}>{z.state === 'ok' ? 'Works' : 'Not available'}</Badge>
                        </div>
                      </div>
                      <Problem>{z.state !== 'ok' && z.message}</Problem>
                      {z.not_seen_by?.length > 0 && <p className={warning}>These servers do not see the folder of this zone and cannot use its files: {z.not_seen_by.join(', ')}.</p>}
                      <Facts rows={[['Bucket', z.settings.bucket && `${z.settings.bucket}${z.settings.prefix ? `/${z.settings.prefix}` : ''}`], ['Endpoint', z.settings.endpoint],
                        ['Same file in another zone', z.confined ? SAME_FILE[z.same_file] : undefined], ['Backup', z.kind !== 'folder' ? undefined : z.in_backup ? "In SecureStor's backups" : 'Left out of the backups'],
                        ['Repositories', count(z.repositories)], ['Stored', z.counting ? 'Files are being counted' : `${files(z.files)}, ${size(z.bytes)}`],
                        ['Copies of other zones', z.copy_files > 0 ? `${files(z.copy_files)}, ${size(z.copy_bytes)}` : undefined],
                        ['Used by', z.all_tenants ? 'All organizations' : `${count(z.tenant_ids?.length)} chosen organizations`]]} />
                      <CopyState zone={z} />
                      <div className="flex flex-wrap gap-2">
                        <button type="button" className={button} onClick={() => setEditing(z)} aria-label={`Change ${z.name}`}>Change</button>
                        {(d.zones.length > 1 || z.copies?.length > 0) && <button type="button" className={button} onClick={() => setCopies({ zone: z, view: 'targets' })} aria-label={`Copies of ${z.name}`}>Copies</button>}
                        {z.copies?.length > 0 && z.repositories > 0 && <button type="button" className={button} onClick={() => setCopies({ zone: z, view: 'main' })} aria-label={`Change the main zone of ${z.name}`}>Change the main zone</button>}
                        {(z.files > 0 || z.copy_files > 0) && (z.check?.state === 'open'
                          ? <button type="button" className={button} onClick={() => check(z, false)} aria-label={`Stop the check of ${z.name}`}>Stop the check</button>
                          : z.state === 'ok' && <button type="button" className={button} onClick={() => check(z, true)} aria-label={`Check the files in ${z.name}`}>Check the files</button>)}
                        {z.kind !== 'default' && <button type="button" className={button} onClick={() => remove(z)} aria-label={`Delete ${z.name}`}>Delete</button>}
                      </div>
                    </li>
                  ))}
                </ul>
              </div>
            </Panel>
            {(inBackup || d.backup_place) && <BackupPlace place={d.backup_place} needed={inBackup} onSaved={reload} />}
            {d.nodes?.length > 0 && <Nodes nodes={d.nodes} zones={d.zones} allowed={d.copies_allowed} onChanged={reload} />}
            {d.moves.length > 0 && <Moves moves={d.moves} />}
            {copies?.view === 'targets' && <TargetsDrawer zone={copies.zone} info={d} onClose={() => setCopies(null)} onSaved={changed} />}
            {copies?.view === 'main' && <MakeMainDrawer zone={copies.zone} info={d} onClose={() => setCopies(null)} onSaved={changed} />}
            {editing && (
              <ZoneDrawer zone={editing === 'new' ? null : editing} info={d} onClose={() => setEditing(null)}
                onSaved={() => { setEditing(null); showSuccess('Zone saved'); reload(); }} />
            )}
          </>
        );
      }}
    </Loaded>
  );
};
export default StorageZones;
