import React, { useCallback, useEffect, useState } from 'react';
import { QRCodeSVG } from 'qrcode.react';
import { ShieldCheck, ShieldAlert, KeyRound, Building2 } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { getTenantApiUrl } from '../utils/tenant';
import RecoveryCodesList from './mfa/RecoveryCodesList';

const card = 'rounded-lg border border-gray-200 bg-white p-6 dark:border-gray-700 dark:bg-gray-800';
const primary = 'rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50';
const secondary = 'rounded-lg border border-gray-300 bg-white px-4 py-2 text-sm font-medium text-gray-700 hover:bg-gray-50 disabled:opacity-50 dark:border-gray-600 dark:bg-gray-700 dark:text-gray-100';
const danger = 'rounded-lg border border-red-300 bg-white px-4 py-2 text-sm font-medium text-red-700 hover:bg-red-50 disabled:opacity-50 dark:bg-gray-700 dark:text-red-300';
const codeInput = 'w-40 rounded-lg border border-gray-300 px-3 py-2 text-center font-mono tracking-widest dark:border-gray-600 dark:bg-gray-900 dark:text-white';

export const POLICY_LABELS = {
  off: 'Optional for everyone',
  admins: 'Required for administrators',
  all: 'Required for everyone',
};
const POLICY_ORDER = ['off', 'admins', 'all'];

// Asks for a current code before a sensitive change (new codes, turning off).
const CodePrompt = ({ label, action, busy, onSubmit, onCancel, actionClass = primary }) => {
  const [code, setCode] = useState('');
  return (
    <form
      className="mt-4 flex flex-wrap items-end gap-3"
      onSubmit={(e) => { e.preventDefault(); onSubmit(code.trim()); }}
    >
      <label className="text-sm text-gray-700 dark:text-gray-300">
        {label}
        <input
          aria-label={label}
          autoFocus
          autoComplete="one-time-code"
          className={`mt-1 block ${codeInput}`}
          value={code}
          onChange={(e) => setCode(e.target.value)}
        />
      </label>
      <button type="submit" className={actionClass} disabled={busy || !code.trim()}>{action}</button>
      <button type="button" className={secondary} onClick={onCancel}>Cancel</button>
    </form>
  );
};

const MFASettingsDashboard = () => {
  const { getAuthHeaders } = useAuth();
  const [status, setStatus] = useState(null);
  const [policy, setPolicy] = useState(null); // null: not a tenant admin
  const [setup, setSetup] = useState(null);
  const [setupCode, setSetupCode] = useState('');
  const [codes, setCodes] = useState(null);
  const [prompt, setPrompt] = useState(null); // 'regenerate' | 'disable'
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const call = useCallback(async (method, path, body) => {
    const res = await fetch(`${getTenantApiUrl()}${path}`, {
      method,
      headers: getAuthHeaders(),
      body: body ? JSON.stringify(body) : undefined,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.message || data.error || `Request failed (${res.status})`);
      err.status = res.status;
      throw err;
    }
    return data;
  }, [getAuthHeaders]);

  const load = useCallback(async () => {
    try {
      setStatus(await call('GET', '/api/auth/mfa'));
    } catch (e) {
      setError(e.message);
    }
    try {
      setPolicy(await call('GET', '/api/v1/tenant/security/mfa-policy'));
    } catch {
      setPolicy(null); // only tenant administrators can see the policy
    }
  }, [call]);

  useEffect(() => { load(); }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const run = async (fn) => {
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await fn();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const startSetup = () => run(async () => {
    setCodes(null);
    setSetup(await call('POST', '/api/auth/mfa/setup/start'));
  });

  const confirmSetup = (e) => {
    e.preventDefault();
    run(async () => {
      const data = await call('POST', '/api/auth/mfa/setup/confirm', { code: setupCode.trim() });
      setSetup(null);
      setSetupCode('');
      setCodes(data.recovery_codes || []);
      await load();
    });
  };

  const regenerate = (code) => run(async () => {
    const data = await call('POST', '/api/auth/mfa/recovery-codes', { code });
    setPrompt(null);
    setCodes(data.recovery_codes || []);
    await load();
  });

  const disable = (code) => run(async () => {
    await call('DELETE', '/api/auth/mfa', { code });
    setPrompt(null);
    setCodes(null);
    setNotice('Two-step verification is off.');
    await load();
  });

  const changePolicy = (value) => run(async () => {
    setPolicy(await call('PUT', '/api/v1/tenant/security/mfa-policy', { policy: value }));
    setNotice(`Policy saved: ${POLICY_LABELS[value]}.`);
    await load();
  });

  const minimum = policy ? POLICY_ORDER.indexOf(policy.minimum) : 0;

  return (
    <div className="mx-auto max-w-3xl space-y-6 p-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-900 dark:text-white">Two-step verification</h1>
        <p className="mt-1 text-sm text-gray-600 dark:text-gray-400">
          Sign in with your password and a code from an authenticator app. Single sign-on users get
          this from their identity provider instead. Registry clients use API keys.
        </p>
      </div>

      {error && <div role="alert" className="rounded-md bg-red-50 p-3 text-sm text-red-700">{error}</div>}
      {notice && <div role="status" className="rounded-md bg-green-50 p-3 text-sm text-green-800">{notice}</div>}

      <section className={card}>
        {!status ? (
          <p className="text-sm text-gray-500">Loading…</p>
        ) : (
          <>
            <div className="flex items-start gap-3">
              {status.enabled
                ? <ShieldCheck className="h-6 w-6 text-green-600" />
                : <ShieldAlert className="h-6 w-6 text-amber-500" />}
              <div className="flex-1">
                <h2 className="font-semibold text-gray-900 dark:text-white">
                  {status.enabled ? 'On' : 'Off'}
                  {status.required && (
                    <span className="ml-2 rounded bg-blue-100 px-2 py-0.5 text-xs font-medium text-blue-800">Required by your organization</span>
                  )}
                </h2>
                <p className="text-sm text-gray-600 dark:text-gray-400">
                  {status.enabled
                    ? `Authenticator app. ${status.recovery_codes_left} recovery code${status.recovery_codes_left === 1 ? '' : 's'} left.`
                    : 'Your account is protected by your password only.'}
                </p>
                {status.enabled && status.recovery_codes_left <= 3 && (
                  <p className="mt-1 text-sm text-amber-700">You are running low on recovery codes. Create new ones.</p>
                )}
              </div>
            </div>

            {!status.enabled && !setup && (
              <button type="button" className={`mt-4 ${primary}`} onClick={startSetup} disabled={busy}>
                Set up authenticator app
              </button>
            )}

            {setup && (
              <form className="mt-6 grid gap-6 sm:grid-cols-[auto,1fr]" onSubmit={confirmSetup}>
                <div className="rounded-lg bg-white p-3 shadow-sm" data-testid="mfa-qr">
                  <QRCodeSVG value={setup.otpauth_uri} size={168} />
                </div>
                <div className="space-y-3 text-sm text-gray-700 dark:text-gray-300">
                  <p>1. Scan the code with your authenticator app.</p>
                  <p>
                    Can't scan? Enter this key:{' '}
                    <code className="break-all rounded bg-gray-100 px-1 text-xs text-gray-800">{setup.secret}</code>
                  </p>
                  <label className="block">
                    2. Enter the 6-digit code it shows
                    <input
                      aria-label="Verification code"
                      autoComplete="one-time-code"
                      inputMode="numeric"
                      className={`mt-1 block ${codeInput}`}
                      value={setupCode}
                      onChange={(e) => setSetupCode(e.target.value)}
                    />
                  </label>
                  <div className="flex gap-2">
                    <button type="submit" className={primary} disabled={busy || !setupCode.trim()}>Turn on</button>
                    <button type="button" className={secondary} onClick={() => setSetup(null)}>Cancel</button>
                  </div>
                </div>
              </form>
            )}

            {status.enabled && !prompt && (
              <div className="mt-4 flex flex-wrap gap-2">
                <button type="button" className={secondary} onClick={() => setPrompt('regenerate')}>
                  <KeyRound className="mr-1 inline h-4 w-4" />Create new recovery codes
                </button>
                {!status.required && (
                  <button type="button" className={danger} onClick={() => setPrompt('disable')}>Turn off</button>
                )}
              </div>
            )}
            {prompt === 'regenerate' && (
              <CodePrompt
                label="Current code"
                action="Create new codes"
                busy={busy}
                onSubmit={regenerate}
                onCancel={() => setPrompt(null)}
              />
            )}
            {prompt === 'disable' && (
              <CodePrompt
                label="Current code"
                action="Turn off"
                actionClass={danger}
                busy={busy}
                onSubmit={disable}
                onCancel={() => setPrompt(null)}
              />
            )}

            {codes && (
              <div className="mt-6 border-t border-gray-200 pt-4 dark:border-gray-700">
                <RecoveryCodesList codes={codes} />
              </div>
            )}
          </>
        )}
      </section>

      {policy && (
        <section className={card}>
          <div className="flex items-start gap-3">
            <Building2 className="h-6 w-6 text-gray-500" />
            <div className="flex-1">
              <h2 className="font-semibold text-gray-900 dark:text-white">Organization policy</h2>
              <p className="text-sm text-gray-600 dark:text-gray-400">
                Who must use two-step verification to sign in with a password. People without it set
                it up at their next sign-in.
              </p>
              <fieldset className="mt-4 space-y-2" disabled={busy}>
                <legend className="sr-only">Organization policy</legend>
                {POLICY_ORDER.map((value, i) => (
                  <label key={value} className={`flex items-center gap-2 text-sm ${i < minimum ? 'text-gray-400' : 'text-gray-800 dark:text-gray-200'}`}>
                    <input
                      type="radio"
                      name="mfa-policy"
                      value={value}
                      checked={policy.effective === value}
                      disabled={i < minimum}
                      onChange={() => changePolicy(value)}
                    />
                    {POLICY_LABELS[value]}
                    {i < minimum && <span className="text-xs">(below the platform minimum)</span>}
                  </label>
                ))}
              </fieldset>
            </div>
          </div>
        </section>
      )}
    </div>
  );
};

export default MFASettingsDashboard;
