import React, { useCallback, useEffect, useState } from 'react';
import { Archive, Lock, ShieldCheck } from 'lucide-react';
import { useToast } from '../../context/ToastContext';
import { api } from '../../services/api';
import { formatBytes } from '../../utils/formatters';
import { button, primary, when } from '../../features/lifecycles/components/ui';

// What wraps the files' keys, per ENCRYPTION_MODE of the server.
const MODES = {
  local: {
    name: 'Local master key',
    text: "The master key is a file on the server (LOCAL_KMS_KEY_FILE). Keep a copy somewhere safe: without it neither the files nor the backups can be read. It cannot be replaced yet.",
  },
  aws: {
    name: 'AWS KMS',
    text: 'The master key never leaves AWS KMS. Turn on automatic rotation for it in AWS; files stored earlier stay readable.',
  },
  mock: {
    name: 'Development only',
    text: 'This server uses a test key that is public, so the encryption protects nothing. Set ENCRYPTION_MODE to local or aws before storing anything real.',
  },
};

const OFF = {
  test_key: 'Backups are off because this server uses the public test key, which would not protect them. They start when ENCRYPTION_MODE is local or aws.',
  invalid: 'Backups are off because the BACKUP_* settings of this server are not valid. The server log says why.',
  disabled: 'Backups are off on this server (BACKUP_ENABLED=false).',
};

const POLL_MS = 5000;

const card = 'rounded-lg border border-gray-200 bg-white p-6 dark:border-gray-700 dark:bg-gray-800';
const heading = 'text-lg font-semibold text-gray-900 dark:text-white';
const muted = 'text-sm text-gray-600 dark:text-gray-300';
const bad = 'text-sm text-red-700 dark:text-red-400';
const good = 'text-sm text-green-700 dark:text-green-400';

const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const contains = (parts = []) => (parts.length === 1
  ? (parts[0] === 'database' ? 'the database only' : 'the stored files only')
  : 'the database and the stored files');

const Fact = ({ label, children }) => (
  <div>
    <dt className={muted}>{label}</dt>
    <dd className="text-lg font-medium text-gray-900 dark:text-white">{children}</dd>
  </div>
);

const CheckResult = ({ check, contents }) => {
  if (!check) return null;
  if (check.status !== 'succeeded') return <p className={`break-words ${bad}`}>Check failed {when(check.finished_at || check.started_at)}: {check.error}</p>;
  const found = [
    contents.includes('database') && plural(check.db_objects, 'database object'),
    contents.includes('blobs') && plural(check.blob_files, 'file'),
  ].filter(Boolean).join(', ');
  return <p className={good}>Complete and readable, checked {when(check.finished_at)}: {found}</p>;
};

export const EncryptionPolicyManagement = () => {
  const { showSuccess, showError } = useToast();
  const [status, setStatus] = useState(null);
  const [backups, setBackups] = useState([]);
  const [error, setError] = useState('');
  const [starting, setStarting] = useState(false);

  const load = useCallback(async () => {
    try {
      const [s, b] = await Promise.all([api.get('/encryption/status'), api.get('/encryption/backups')]);
      setStatus(s);
      setBackups(b.backups);
      setError('');
    } catch (e) {
      setError(e.message);
    }
  }, []);
  useEffect(() => { load(); }, [load]);

  const running = status?.backups.running;
  const busy = starting || Boolean(running);
  useEffect(() => {
    if (!running) return undefined;
    const timer = setInterval(load, POLL_MS);
    return () => clearInterval(timer);
  }, [running, load]);

  const start = async (path, message) => {
    setStarting(true);
    try {
      await api.post(path, {});
      showSuccess(message);
    } catch (e) {
      showError(`It could not be started: ${e.message}`);
    }
    await load();
    setStarting(false);
  };

  const mode = MODES[status?.mode] || { name: status?.mode, text: '' };
  const state = status?.backups;
  const failed = state?.last?.status === 'failed' ? state.last : null;

  return (
    <div className="space-y-6">
      <div>
        <h2 className="flex items-center gap-2 text-2xl font-bold text-gray-900 dark:text-white">
          <Lock className="h-7 w-7 text-blue-600 dark:text-blue-400" aria-hidden="true" />
          Encryption and Backups
        </h2>
        <p className={`mt-1 ${muted}`}>How the files of this installation are encrypted, and its encrypted backups</p>
      </div>

      {error && (
        <p role="alert" className="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-700 dark:border-red-800 dark:bg-red-900/20 dark:text-red-300">
          Could not load the encryption status: {error}{' '}
          <button type="button" onClick={load} className="underline">Retry</button>
        </p>
      )}

      {status && (
        <section className={card}>
          <h3 className={`mb-4 ${heading}`}>Stored files</h3>
          <dl className="grid grid-cols-1 gap-4 md:grid-cols-3">
            <Fact label="Master key">{mode.name}</Fact>
            <Fact label="Algorithm">{status.algorithm}</Fact>
            <Fact label="Encrypted versions">{status.encrypted_files} of {status.files}</Fact>
          </dl>
          <p className={`mt-4 ${status.mode === 'mock' ? bad : muted}`}>{mode.text}</p>
          {status.encrypt_new_files ? (
            <p className={`mt-2 ${muted}`}>Every new file gets its own random key, which the master key encrypts.</p>
          ) : (
            <p className={`mt-2 ${bad}`}>New files are stored without encryption. Set ENCRYPTION_ENABLED=true on the server.</p>
          )}
          {status.unknown_files > 0 && (
            <p className={`mt-2 ${muted}`}>
              Not known yet for {plural(status.unknown_files, 'version')} pushed by package clients. The server looks at them after it starts.
            </p>
          )}
          <p className={`mt-2 ${muted}`}>
            Copies cached from remote repositories are not encrypted by SecureStor and are not counted here.
          </p>
        </section>
      )}

      {status && (
        <section className={card}>
          <div className="mb-4 flex items-start justify-between gap-4">
            <div>
              <h3 className={heading}>Encrypted backups</h3>
              {state.configured && (
                <p className={muted}>
                  A backup holds {contains(state.contents)}. One is made every {plural(state.interval_hours, 'hour')} and{' '}
                  {state.retention_days ? `kept for ${plural(state.retention_days, 'day')}; the newest ${state.keep_min} are always kept` : 'kept until you delete it'}.
                </p>
              )}
            </div>
            {state.configured && (
              <button type="button" onClick={() => start('/encryption/backups/create', 'Backup started')} disabled={busy} className={`shrink-0 ${primary}`}>
                <Archive className="h-4 w-4" aria-hidden="true" />
                Create backup
              </button>
            )}
          </div>

          <div role="status">
            {running && (
              <p className="mb-3 text-sm text-blue-700 dark:text-blue-300">
                {running.kind === 'check' ? 'Checking a backup' : 'Making a backup'} since {when(running.started_at)}. You can leave this page.
              </p>
            )}
          </div>
          {failed && (
            <p role="alert" className="mb-3 break-words rounded-md border border-red-200 bg-red-50 p-3 text-sm text-red-700 dark:border-red-800 dark:bg-red-900/20 dark:text-red-300">
              The last backup failed {when(failed.finished_at || failed.started_at)}: {failed.error}
            </p>
          )}

          {!state.configured ? (
            <p className="text-sm text-amber-700 dark:text-amber-400">{OFF[state.off_reason] || OFF.disabled}</p>
          ) : backups.length === 0 ? (
            <p className={muted}>No backups yet</p>
          ) : (
            <ul className="divide-y divide-gray-200 dark:divide-gray-700">
              {backups.map((b) => (
                <li key={b.backup_id} className="flex items-center justify-between gap-4 py-3">
                  <div className="min-w-0">
                    <div className="font-medium text-gray-900 dark:text-white">{when(b.timestamp)} · {formatBytes(b.encrypted_size)}</div>
                    <div className={muted}>
                      Holds {contains(b.contents)}{b.contents.includes('blobs') && ` (${plural(b.files, 'file')})`}
                      {b.expires_at && `, kept at least until ${new Date(b.expires_at).toLocaleDateString()}`}
                    </div>
                    <div className="break-all font-mono text-xs text-gray-500 dark:text-gray-400">{b.backup_id}</div>
                    <CheckResult check={b.check} contents={b.contents} />
                  </div>
                  <button type="button" onClick={() => start(`/encryption/backups/${b.backup_id}/verify`, 'Check started')} disabled={busy}
                    aria-label={`Check the backup of ${when(b.timestamp)}`} className={`shrink-0 ${button}`}>
                    <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                    {running?.kind === 'check' && running.backup_id === b.backup_id ? 'Checking…' : 'Check'}
                  </button>
                </li>
              ))}
            </ul>
          )}

          {state.configured && (
            <p className={`mt-4 ${muted}`}>
              To restore a backup, stop the application and run{' '}
              <code className="break-all rounded bg-gray-100 px-1 dark:bg-gray-900">/app/main backup restore --id &lt;backup-id&gt; --yes</code> in the API container.
              Copy the backups and the master key to another place, apart from each other: a backup next to the data is lost with it.
            </p>
          )}
        </section>
      )}
    </div>
  );
};

export default EncryptionPolicyManagement;
