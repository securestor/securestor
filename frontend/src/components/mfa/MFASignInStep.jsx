import React, { useEffect, useState } from 'react';
import { QRCodeSVG } from 'qrcode.react';
import { useAuth } from '../../context/AuthContext';
import RecoveryCodesList from './RecoveryCodesList';

const inputClass =
  'mt-1 block w-full appearance-none rounded-lg border border-gray-300 px-3 py-2 text-center font-mono tracking-widest placeholder-gray-400 shadow-sm focus:border-blue-500 focus:outline-none focus:ring-blue-500 sm:text-sm';
const primaryClass =
  'flex w-full justify-center rounded-lg bg-blue-600 py-2 px-4 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50 disabled:cursor-not-allowed';

// The step after a correct password: enter a code (mode "verify"), or set up
// an authenticator first when the organization requires it (mode "enroll").
// onRestart sends the user back to the password form.
const MFASignInStep = ({ mode, mfaToken, onRestart }) => {
  const { verifyMfa, startMfaEnrollment, confirmMfaEnrollment, completeSignIn } = useAuth();
  const [code, setCode] = useState('');
  const [useRecovery, setUseRecovery] = useState(false);
  const [setup, setSetup] = useState(null);
  const [saved, setSaved] = useState(null); // {session, recoveryCodes} after setup
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (mode !== 'enroll') return;
    let cancelled = false;
    startMfaEnrollment(mfaToken).then((res) => {
      if (cancelled) return;
      if (res.success) setSetup(res);
      else if (res.restart) onRestart(res.error);
      else setError(res.error);
    });
    return () => { cancelled = true; };
  }, [mode, mfaToken]); // eslint-disable-line react-hooks/exhaustive-deps

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    const res = mode === 'enroll'
      ? await confirmMfaEnrollment(mfaToken, code.trim())
      : await verifyMfa(mfaToken, code.trim());
    setBusy(false);
    if (res.restart) {
      onRestart(res.error);
      return;
    }
    if (!res.success) {
      setError(res.error);
      setCode('');
      return;
    }
    if (mode === 'enroll') setSaved(res);
  };

  if (saved) {
    return (
      <div className="space-y-4">
        <h3 className="text-lg font-semibold text-gray-900">Two-step verification is on</h3>
        <RecoveryCodesList codes={saved.recoveryCodes} />
        <button type="button" className={primaryClass} onClick={() => completeSignIn(saved.session)}>
          I saved my codes, continue
        </button>
      </div>
    );
  }

  return (
    <form className="space-y-4" onSubmit={submit} autoComplete="off">
      {mode === 'enroll' ? (
        <>
          <h3 className="text-lg font-semibold text-gray-900">Set up two-step verification</h3>
          <p className="text-sm text-gray-600">
            Your organization requires a code from an authenticator app at sign-in. Scan this with
            Microsoft Authenticator, Google Authenticator, 1Password or a similar app.
          </p>
          {setup ? (
            <div className="flex flex-col items-center gap-2">
              <div className="rounded-lg bg-white p-3 shadow-sm" data-testid="mfa-qr">
                <QRCodeSVG value={setup.otpauth_uri} size={176} />
              </div>
              <p className="text-xs text-gray-500">Can't scan? Enter this key:</p>
              <code className="break-all rounded bg-gray-100 px-2 py-1 text-xs text-gray-800">{setup.secret}</code>
            </div>
          ) : !error && <p className="text-sm text-gray-500">Preparing…</p>}
        </>
      ) : (
        <>
          <h3 className="text-lg font-semibold text-gray-900">Two-step verification</h3>
          <p className="text-sm text-gray-600">
            {useRecovery
              ? 'Enter one of your recovery codes. Each code works once.'
              : 'Enter the 6-digit code from your authenticator app.'}
          </p>
        </>
      )}

      {error && <div role="alert" className="rounded-md bg-red-50 p-3 text-sm text-red-700">{error}</div>}

      <div>
        <label htmlFor="mfa-code" className="block text-sm font-medium text-gray-700">
          {useRecovery ? 'Recovery code' : 'Verification code'}
        </label>
        <input
          id="mfa-code"
          name="code"
          autoFocus
          required
          inputMode={useRecovery ? 'text' : 'numeric'}
          autoComplete="one-time-code"
          maxLength={useRecovery ? 11 : 7}
          placeholder={useRecovery ? 'xxxxx-xxxxx' : '123456'}
          value={code}
          onChange={(e) => setCode(e.target.value)}
          className={inputClass}
        />
      </div>

      <button type="submit" disabled={busy || !code.trim() || (mode === 'enroll' && !setup)} className={primaryClass}>
        {busy ? 'Checking…' : mode === 'enroll' ? 'Turn on and sign in' : 'Verify'}
      </button>

      <div className="flex justify-between text-sm">
        {mode === 'verify' ? (
          <button type="button" className="text-blue-600 hover:text-blue-700" onClick={() => { setUseRecovery(!useRecovery); setCode(''); setError(''); }}>
            {useRecovery ? 'Use authenticator code' : 'Use a recovery code'}
          </button>
        ) : <span />}
        <button type="button" className="text-gray-600 hover:text-gray-800" onClick={() => onRestart('')}>
          Back to sign in
        </button>
      </div>
    </form>
  );
};

export default MFASignInStep;
