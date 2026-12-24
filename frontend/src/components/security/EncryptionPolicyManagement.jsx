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
    text: 'This server uses a test key that protects nothing. Set ENCRYPTION_MODE to local or aws.',
  },
};

const Fact = ({ label, children }) => (
  <div>
    <dt className="text-sm text-gray-600">{label}</dt>
    <dd className="text-lg font-medium text-gray-900">{children}</dd>
  </div>
);

export const EncryptionPolicyManagement = () => {
  const { showSuccess, showError } = useToast();
  const [status, setStatus] = useState(null);
  const [backups, setBackups] = useState([]);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(''); // 'create' or the backup being checked
  const [checks, setChecks] = useState({});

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

  const create = async () => {
    setBusy('create');
    try {
      await api.post('/encryption/backups/create', {});
      showSuccess('Backup created');
      await load();
    } catch (e) {
      showError(`The backup was not created: ${e.message}`);
    } finally {
      setBusy('');
    }
  };

  const verify = async (id) => {
    setBusy(id);
    try {
      const r = await api.post(`/encryption/backups/${id}/verify`, {});
      setChecks((prev) => ({ ...prev, [id]: r }));
    } catch (e) {
      showError(`The backup could not be checked: ${e.message}`);
    } finally {
      setBusy('');
    }
  };

  const mode = MODES[status?.mode] || { name: status?.mode, text: '' };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="flex items-center gap-2 text-2xl font-bold text-gray-900">
          <Lock className="h-7 w-7 text-blue-600" aria-hidden="true" />
          Encryption and Backups
        </h2>
        <p className="mt-1 text-sm text-gray-600">How the files of this installation are encrypted, and its encrypted backups</p>
      </div>

      {error && (
        <p role="alert" className="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-700">
          Could not load the encryption status: {error}{' '}
          <button type="button" onClick={load} className="underline">Retry</button>
        </p>
      )}

      {status && (
        <section className="rounded-lg border border-gray-200 bg-white p-6">
          <h3 className="mb-4 text-lg font-semibold text-gray-900">Stored files</h3>
          <dl className="grid grid-cols-1 gap-4 md:grid-cols-3">
            <Fact label="Master key">{mode.name}</Fact>
            <Fact label="Algorithm">{status.algorithm}</Fact>
            <Fact label="Encrypted versions">{status.encrypted_files} of {status.files}</Fact>
          </dl>
          <p className={`mt-4 text-sm ${status.mode === 'mock' ? 'text-red-700' : 'text-gray-600'}`}>{mode.text}</p>
          <p className="mt-2 text-sm text-gray-600">Every file has its own random key, which the master key encrypts.</p>
        </section>
      )}

      {status && (
        <section className="rounded-lg border border-gray-200 bg-white p-6">
          <div className="mb-4 flex items-start justify-between gap-4">
            <div>
              <h3 className="text-lg font-semibold text-gray-900">Encrypted backups</h3>
              <p className="text-sm text-gray-600">
                The database and the stored files. To restore one, stop the application and run{' '}
                <code>main backup restore --id &lt;backup-id&gt;</code> on the server.
              </p>
            </div>
            {status.backups_configured && (
              <button type="button" onClick={create} disabled={Boolean(busy)} className={primary}>
                <Archive className="h-4 w-4" aria-hidden="true" />
                {busy === 'create' ? 'Creating…' : 'Create backup'}
              </button>
            )}
          </div>
          {!status.backups_configured ? (
            <p className="text-sm text-amber-700">Backups are not set up on this server (see BACKUP_ENABLED and BACKUP_DIR in its settings).</p>
          ) : backups.length === 0 ? (
            <p className="text-sm text-gray-600">No backups yet</p>
          ) : (
            <ul className="divide-y divide-gray-200">
              {backups.map((b) => {
                const check = checks[b.backup_id];
                return (
                  <li key={b.backup_id} className="flex items-center justify-between gap-4 py-3">
                    <div className="min-w-0">
                      <div className="font-medium text-gray-900">{when(b.timestamp)} · {formatBytes(b.encrypted_size)}</div>
                      <div className="break-all font-mono text-xs text-gray-500">{b.backup_id}</div>
                      {check && (
                        <div role="status" className={`text-sm ${check.overall_pass ? 'text-green-700' : 'text-red-700'}`}>
                          {check.overall_pass
                            ? `Complete and readable: ${check.report.db_objects} database objects, ${check.report.blob_files} files`
                            : `Damaged: ${check.error}`}
                        </div>
                      )}
                    </div>
                    <button type="button" onClick={() => verify(b.backup_id)} disabled={Boolean(busy)} className={button}>
                      <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                      {busy === b.backup_id ? 'Checking…' : 'Check'}
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </section>
      )}
    </div>
  );
};

export default EncryptionPolicyManagement;
