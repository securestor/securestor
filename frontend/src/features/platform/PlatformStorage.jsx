import React, { useEffect, useState } from 'react';
import { CheckCircle2, MinusCircle, XCircle } from 'lucide-react';
import { useToast } from '../../context/ToastContext';
import { platformApi } from './platformApi';
import { Badge, Facts, Field, HealthBadge, Loaded, Page, Panel, RefreshButton, button, count, danger, input, primary, size, useLoad } from './ui';

const BACKENDS = { s3: 'Amazon S3 or compatible', gcs: 'Google Cloud Storage', azure: 'Azure Blob Storage' };
const STEPS = { write: 'Write an object', read: 'Read it back', list: 'List it', delete: 'Delete it' };
const warning = 'rounded-md border border-amber-300 bg-amber-50 p-3 text-amber-900 dark:border-amber-700 dark:bg-amber-900/30 dark:text-amber-200';
const EMPTY = {
  backend: 's3', bucket: '', prefix: '', region: '', endpoint: '', path_style: false, sse: '', kms_key_id: '', identity: 'server',
  access_key_id: '', secret_access_key: '', gcs_credentials: '', account_url: '', connection_string: '',
};

// settingsFor keeps the fields that belong to the chosen backend and sign-in,
// so that a value left in a hidden field is not sent.
export const settingsFor = (f) => {
  const common = { backend: f.backend, bucket: f.bucket, prefix: f.prefix };
  const own = f.identity === 'server';
  if (f.backend === 's3') {
    return {
      ...common, region: f.region, endpoint: f.endpoint, path_style: f.path_style, sse: f.sse,
      ...(f.sse === 'aws:kms' && { kms_key_id: f.kms_key_id }),
      ...(!own && { access_key_id: f.access_key_id, secret_access_key: f.secret_access_key }),
    };
  }
  if (f.backend === 'gcs') return { ...common, ...(!own && { gcs_credentials: f.gcs_credentials }) };
  return { ...common, ...(own ? { account_url: f.account_url } : { connection_string: f.connection_string }) };
};

export const envText = (env) => env.map((e) => `${e.name}=${e.secret ? '<enter the secret here>' : e.value}`).join('\n');

export const TestResult = ({ result }) => {
  const done = Object.fromEntries(result.steps.map((s) => [s.name, s]));
  return (
    <div role="status" className="space-y-3 text-sm">
      <p className={`font-medium ${result.ok ? 'text-green-700 dark:text-green-300' : 'text-red-700 dark:text-red-300'}`}>
        {result.ok ? 'The connection works.' : 'The connection does not work yet.'} <span className="break-all font-normal text-gray-500 dark:text-gray-400">{result.store}</span>
      </p>
      <ul className="space-y-2">
        {Object.entries(STEPS).map(([name, label]) => {
          const step = done[name];
          const Icon = !step ? MinusCircle : step.ok ? CheckCircle2 : XCircle;
          return (
            <li key={name} className="flex gap-2">
              <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${!step ? 'text-gray-400' : step.ok ? 'text-green-600' : 'text-red-600'}`} aria-hidden="true" />
              <div className="min-w-0 break-words text-gray-700 dark:text-gray-300">
                {label}: {!step ? 'not tried' : step.ok ? 'works' : 'failed'}
                {step?.message && <p className="text-gray-600 dark:text-gray-400">{step.message}{step.detail && ` (${step.detail})`}</p>}
              </div>
            </li>
          );
        })}
      </ul>
    </div>
  );
};

const Current = ({ data }) => {
  const [test, setTest] = useState({});
  const connected = data.store === 'object_store';
  const { storage: st } = data;
  const s = connected ? data.connection?.settings : data.settings;
  const run = async () => {
    setTest({ busy: true });
    try {
      setTest({ result: (await platformApi.testStorage({ current: true })).result });
    } catch (e) {
      setTest({ error: e.message });
    }
  };
  if (!st) return null;
  const disk = st.kind === 'disk';
  return (
    <Panel title="In use now" description={data.message} actions={<HealthBadge status={data.status} />}>
      <div className="space-y-4">
        {s ? (
          <Facts rows={[['Stored in', BACKENDS[s.backend] || s.backend], [s.backend === 'azure' ? 'Container' : 'Bucket', s.bucket], ['Prefix', s.prefix],
            ['Region', s.region], ['Endpoint', s.endpoint], ['Account', s.account_url], ['Encryption', s.sse], ['Encryption key', s.kms_key_id],
            ['Sign-in', s.connection_string ? 'Connection string (for development only)' : '']]} />
        ) : disk && (
          <Facts rows={[['Stored in', "This server's disks"], ['Layout', `${st.data_shards} data + ${st.parity_shards} parity shards`],
            ...(st.volumes || []).map((v) => [v.path, v.error || `${size(v.free_bytes)} free of ${size(v.total_bytes)}`])]} />
        )}
        <p className="text-sm text-gray-600 dark:text-gray-400">
          {connected ? 'Connected on this page.'
            : s ? 'Set with the BLOB_ settings of the server. They are read when it starts and cannot be changed here.'
              : data.store === 'settings' ? 'BLOB_BACKEND=local keeps artifacts on this disk and overrides this page.'
                : 'To move the artifacts to an object store, connect one below.'}
        </p>
        {s && <button type="button" className={button} onClick={run} disabled={test.busy}>{test.busy ? 'Testing...' : 'Test this storage'}</button>}
        {test.error && <p role="alert" className="text-sm text-red-700 dark:text-red-300">{test.error}</p>}
        {test.result && <TestResult result={test.result} />}
      </div>
    </Panel>
  );
};

// StoreForm asks for an object store and tests it. fixed: the settings of the
// connected one, of which only the sign-in can change.
const StoreForm = ({ fixed, canSaveKeys = true, saves, submit, submitLabel, children }) => {
  const [form, setForm] = useState({ ...EMPTY, ...fixed });
  const [test, setTest] = useState({});
  // A result belongs to the settings that were tested
  const change = (values) => { setForm((f) => ({ ...f, ...values })); setTest({}); };
  const text = (name, props = {}) => (
    <input className={input} value={form[name]} onChange={(e) => change({ [name]: e.target.value })} disabled={test.busy} autoComplete="off" {...props} />
  );
  const azure = form.backend === 'azure';
  const own = form.identity === 'server';

  const run = async (action) => {
    setTest({ busy: true });
    try {
      setTest({ ...(await action(settingsFor(form))) });
    } catch (err) {
      setTest({ error: err.message });
    }
  };

  return (
    <>
      <form onSubmit={(e) => { e.preventDefault(); run(submit); }} className="space-y-4">
        {!fixed && (
        <div className="grid gap-4 md:grid-cols-2">
          <Field label="Type">
            <select className={input} value={form.backend} disabled={test.busy}
              onChange={(e) => change({ backend: e.target.value, access_key_id: '', secret_access_key: '', gcs_credentials: '', connection_string: '' })}>
              {Object.entries(BACKENDS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </select>
          </Field>
          <Field label={azure ? 'Container' : 'Bucket'} hint="It must exist already.">{text('bucket', { required: true })}</Field>
          <Field label="Prefix (optional)" hint="A folder for SecureStor, if others use it, too.">{text('prefix')}</Field>
          {form.backend === 's3' && (
            <>
              <Field label="Region" hint="For example eu-west-1. For MinIO, us-east-1 usually works.">{text('region')}</Field>
              <Field label="Endpoint (optional)" hint="For MinIO, Ceph or R2, such as https://minio.example.com:9000. Leave empty for Amazon.">{text('endpoint')}</Field>
              <Field label="Encryption by the store">
                <select className={input} value={form.sse} onChange={(e) => change({ sse: e.target.value })} disabled={test.busy}>
                  <option value="">Default of the bucket</option><option value="AES256">AES256</option><option value="aws:kms">AWS KMS</option>
                </select>
              </Field>
              {form.sse === 'aws:kms' && <Field label="KMS key (optional)" hint="Key ID or ARN. Empty for Amazon's own key.">{text('kms_key_id')}</Field>}
              <label className="flex items-center gap-2 text-sm text-gray-700 dark:text-gray-300">
                <input type="checkbox" checked={form.path_style} onChange={(e) => change({ path_style: e.target.checked })} disabled={test.busy} />
                Bucket name in the path (needed for MinIO)
              </label>
            </>
          )}
        </div>
        )}
        <fieldset className="space-y-3" disabled={test.busy}>
          <legend className="mb-2 text-sm font-medium text-gray-700 dark:text-gray-300">Sign in with</legend>
          {[['server', "The server's own identity (recommended)", 'IAM role, Workload Identity or managed identity. No keys to store or renew.'],
            ['keys', azure ? 'A connection string' : form.backend === 'gcs' ? 'A service account key' : 'An access key', saves || fixed ? (canSaveKeys ? 'Saved encrypted.' : 'Can be tested, but not saved: this server runs with the test key service.') : 'Used for this test only and not saved.']].map(([v, label, hint]) => (
            <label key={v} className="flex items-start gap-2 text-sm text-gray-700 dark:text-gray-300">
              <input type="radio" name="identity" className="mt-1" checked={form.identity === v}
                onChange={() => change({ identity: v, access_key_id: '', secret_access_key: '', gcs_credentials: '', connection_string: '' })} />
              <span>{label}<span className="block text-xs text-gray-500 dark:text-gray-400">{hint}</span></span>
            </label>
          ))}
          <div className="grid gap-4 md:grid-cols-2">
            {azure && own && !fixed && <Field label="Account URL" hint="https://<account>.blob.core.windows.net">{text('account_url', { required: true })}</Field>}
            {azure && !own && <Field label="Connection string">{text('connection_string', { type: 'password', required: true, autoComplete: 'new-password' })}</Field>}
            {form.backend === 's3' && !own && (
              <>
                <Field label="Access key ID">{text('access_key_id', { required: true })}</Field>
                <Field label="Secret access key">{text('secret_access_key', { type: 'password', required: true, autoComplete: 'new-password' })}</Field>
              </>
            )}
            {form.backend === 'gcs' && !own && (
              <Field label="Key file" hint="Paste the content of the JSON file.">
                <textarea className={`${input} font-mono`} rows={4} required spellCheck={false} value={form.gcs_credentials} onChange={(e) => change({ gcs_credentials: e.target.value })} />
              </Field>
            )}
          </div>
        </fieldset>
        <div className="flex flex-wrap gap-2">
          <button type="submit" className={primary} disabled={test.busy}>{test.busy ? 'Testing...' : submitLabel}</button>
          {saves && <button type="button" className={button} disabled={test.busy} onClick={(e) => e.currentTarget.form.reportValidity() && run(platformApi.testStorage)}>Test only</button>}
        </div>
      </form>
      {test.error && <p role="alert" className="mt-4 text-sm text-red-700 dark:text-red-300">{test.error}</p>}
      {test.result && <div className="mt-4 border-t border-gray-200 pt-4 dark:border-gray-700"><TestResult result={test.result} /></div>}
      {children?.(test)}
    </>
  );
};

const EnvSettings = ({ env }) => {
  const { showSuccess, showError } = useToast();
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(envText(env));
      showSuccess('Settings copied');
    } catch {
      showError('Could not copy. Select the text and copy it yourself.');
    }
  };
  return (
    <div className="mt-4 space-y-3 text-sm text-gray-700 dark:text-gray-300">
      <p>To set this up on the servers instead of here, add these settings to every API server and restart them:</p>
      <pre aria-label="Server settings" className="overflow-x-auto rounded-md bg-gray-100 p-3 text-xs dark:bg-gray-900">{envText(env)}</pre>
      <button type="button" className={button} onClick={copy}>Copy settings</button>
      <p className={warning}>
        Then artifacts that are already stored do not move by themselves and cannot be downloaded after the change. Copy them with
        the <code>blobcopy</code> tool first; see &quot;Blob storage&quot; in the production hardening guide.
      </p>
    </div>
  );
};

const Tester = () => (
  <Panel title="Test an object store" description="Writes, reads, lists and deletes one small object. Nothing is saved, and the storage in use does not change.">
    <StoreForm submit={platformApi.testStorage} submitLabel="Test connection">
      {(test) => test.result?.ok && test.env && <EnvSettings env={test.env} />}
    </StoreForm>
  </Panel>
);

const Connect = ({ canSaveKeys, reload }) => (
  <Panel title="Connect an object store" description="Tests the store and saves the connection. Artifacts stay where they are until you copy them and switch.">
    <StoreForm saves canSaveKeys={canSaveKeys} submitLabel="Test and connect" submit={async (settings) => {
      const answer = await platformApi.connectStorage(settings);
      if (answer.result?.ok) reload();
      return answer;
    }}>
      {(test) => test.result?.ok && test.env && <EnvSettings env={test.env} />}
    </StoreForm>
  </Panel>
);

const STATES = {
  connected: ['gray', 'Connected, not copied'], copying: ['blue', 'Copying'], ready: ['green', 'Copied, ready to switch'],
  switching: ['blue', 'Switching'], switched: ['amber', 'Restart needed'],
};
const files = (n) => `${count(n)} ${n === 1 ? 'file' : 'files'}`;

const Progress = ({ c }) => {
  const percent = c.files_total ? Math.min(100, Math.floor((c.files_done / c.files_total) * 100)) : 0;
  return (
    <div className="space-y-1 text-sm text-gray-700 dark:text-gray-300">
      <div role="progressbar" aria-label="Files checked" aria-valuemin={0} aria-valuemax={100} aria-valuenow={percent} className="h-2 overflow-hidden rounded-full bg-gray-200 dark:bg-gray-700">
        <div className="h-full bg-blue-600" style={{ width: `${percent}%` }} />
      </div>
      <p>{count(c.files_done)} of {files(c.files_total)} checked, {files(c.files_copied)} copied ({size(c.bytes_copied)})</p>
    </div>
  );
};

const Connection = ({ c, canSaveKeys, inUse, reload }) => {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [asking, setAsking] = useState(false);
  const [accepted, setAccepted] = useState(false);
  const [keys, setKeys] = useState(false);
  const [tone, label] = inUse ? ['green', 'In use'] : STATES[c.state] || ['gray', c.state];
  const act = async (action) => {
    setBusy(true);
    setError('');
    try {
      await action();
      setAsking(false);
    } catch (e) {
      setError(e.message);
    }
    setBusy(false);
    reload();
  };
  const holding = c.servers.filter((s) => s.store === 'disk' && !s.paused).map((s) => s.hostname);
  const waiting = c.servers.filter((s) => s.store === 'disk');
  const step = (name, title, action, style = button) => (
    <button key={name} type="button" className={style} disabled={busy} onClick={() => act(action)}>{title}</button>
  );
  return (
    <Panel title="Connected object store" description={`${BACKENDS[c.settings.backend]}: ${c.settings.bucket}${c.settings.prefix ? `/${c.settings.prefix}` : ''}`} actions={<Badge tone={tone}>{label}</Badge>}>
      <div className="space-y-4 text-sm text-gray-700 dark:text-gray-300">
        {!inUse && <Facts rows={[['Region', c.settings.region], ['Endpoint', c.settings.endpoint], ['Account', c.settings.account_url], ['Sign-in', c.keys ? 'Saved keys, encrypted' : "The server's own identity"]]} />}
        {c.error && <p role="alert" className="text-red-700 dark:text-red-300">{c.error}</p>}
        {error && <p role="alert" className="text-red-700 dark:text-red-300">{error}</p>}

        {c.state === 'connected' && <p>Next, copy the artifacts to the new store. Uploads and downloads go on meanwhile, and you can cancel at any time.</p>}
        {(c.state === 'copying' || c.state === 'switching') && <Progress c={c} />}
        {c.state === 'switching' && (
          <p className={warning}>{c.paused
            ? `Uploads and deletions are paused on all servers for the last copy. Downloads work.${holding.length ? ` Waiting for running uploads on ${holding.join(', ')}.` : ''}`
            : 'Copying what is new. Uploads still work and will be paused for the last copy.'}</p>
        )}
        {c.state === 'ready' && !asking && <p>All artifacts were copied and their checksums match. What was added since is copied when you switch.</p>}
        {c.state !== 'switched' && c.unreadable > 0 && (
          <div className={warning}>
            <p>{files(c.unreadable)} on the current storage {c.unreadable === 1 ? 'is' : 'are'} damaged and cannot be copied. They cannot be downloaded today, either. Restore them from a backup if you can, then copy again.</p>
            <ul className="mt-2 list-disc break-all pl-5 text-xs">{(c.unreadable_examples || []).map((k) => <li key={k}>{k}</li>)}</ul>
          </div>
        )}
        {c.state === 'switched' && !inUse && (
          <div className={warning}>
            <p className="font-medium">Restart every API server now.</p>
            <p>All artifacts are in the new store, and the servers use it from their next start. Until then they refuse uploads and deletions.</p>
          </div>
        )}
        {inUse && waiting.length > 0 && (
          <p className={warning}>Restart these servers, too. They still use the old storage and refuse uploads: {waiting.map((s) => s.hostname).join(', ')}.</p>
        )}
        {inUse && (
          <p>The artifacts on the old disk were kept. See &quot;After the move&quot; in the production hardening guide before you delete them. Turn on versioning
            in the bucket: SecureStor&apos;s backups now hold the database only.</p>
        )}

        {asking && (
          <div className={`${warning} space-y-3`}>
            <p className="font-medium">Switch to this store?</p>
            <ul className="list-disc space-y-1 pl-5">
              <li>Uploads and deletions stop until the last files are copied <strong>and every API server has been restarted</strong>.</li>
              <li>You restart the servers yourself, as soon as this page asks for it.</li>
              <li>After the switch you cannot go back on this page.</li>
            </ul>
            {c.unreadable > 0 && (
              <label className="flex items-start gap-2">
                <input type="checkbox" className="mt-1" checked={accepted} onChange={(e) => setAccepted(e.target.checked)} />
                Switch without the {files(c.unreadable)} that {c.unreadable === 1 ? 'is' : 'are'} damaged
              </label>
            )}
            <div className="flex flex-wrap gap-2">
              <button type="button" className={primary} disabled={busy || (c.unreadable > 0 && !accepted)} onClick={() => act(() => platformApi.switchStorage(accepted ? c.unreadable : 0))}>Pause uploads and switch</button>
              <button type="button" className={button} disabled={busy} onClick={() => setAsking(false)}>Not now</button>
            </div>
          </div>
        )}

        <div className="flex flex-wrap gap-2">
          {c.state === 'connected' && step('copy', 'Copy artifacts', platformApi.copyStorage, primary)}
          {c.state === 'ready' && !asking && <button type="button" className={primary} disabled={busy} onClick={() => { setAccepted(false); setAsking(true); }}>Switch to this store</button>}
          {c.state === 'ready' && !asking && step('again', 'Copy again', platformApi.copyStorage)}
          {(c.state === 'copying' || c.state === 'switching') && step('cancel', 'Cancel', platformApi.cancelStorage)}
          {['connected', 'ready', 'switched'].includes(c.state) && !asking && <button type="button" className={button} onClick={() => setKeys((v) => !v)} aria-expanded={keys}>Change sign-in</button>}
          {(c.state === 'connected' || c.state === 'ready') && !asking && step('disconnect', 'Disconnect', platformApi.disconnectStorage, danger)}
        </div>
        {(c.state === 'connected' || c.state === 'ready') && !asking && <p className="text-xs text-gray-500 dark:text-gray-400">Disconnecting changes nothing for your artifacts. Copies that are in the bucket stay there.</p>}
        {keys && (
          <div className="border-t border-gray-200 pt-4 dark:border-gray-700">
            <StoreForm fixed={{ ...c.settings, identity: c.keys ? 'keys' : 'server' }} canSaveKeys={canSaveKeys} submitLabel="Test and save" submit={async (settings) => {
              const answer = await platformApi.storageCredentials(settings);
              if (answer.result?.ok) reload();
              return answer;
            }}>
              {(test) => test.result?.ok && inUse && <p className={`${warning} mt-4`}>Saved. Restart every API server to use the new sign-in.</p>}
            </StoreForm>
          </div>
        )}
      </div>
    </Panel>
  );
};

const PlatformStorage = () => {
  const state = useLoad(platformApi.storage);
  const { data, reload } = state;
  const running = ['copying', 'switching', 'switched'].includes(data?.connection?.state) && data.store === 'disk';
  useEffect(() => {
    if (!running) return undefined;
    const t = setInterval(reload, 3000);
    return () => clearInterval(t);
  }, [running, reload]);
  return (
    <Page title="Storage" subtitle="Where artifacts are stored." actions={<RefreshButton onClick={reload} loading={state.loading} />}>
      <Loaded state={state}>
        {(d) => {
          const overridden = d.store === 'settings' || !d.store;
          return (
            <>
              <Current data={d} />
              {d.connection && !overridden && <Connection c={d.connection} canSaveKeys={d.can_save_keys} inUse={d.store === 'object_store'} reload={reload} />}
              {overridden ? <Tester /> : !d.connection && <Connect canSaveKeys={d.can_save_keys} reload={reload} />}
            </>
          );
        }}
      </Loaded>
    </Page>
  );
};
export default PlatformStorage;
