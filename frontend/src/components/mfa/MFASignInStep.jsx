import React, { useEffect, useState } from 'react';
import { QRCodeSVG } from 'qrcode.react';
import { useAuth } from '../../context/AuthContext';
import RecoveryCodesList from './RecoveryCodesList';
import { errorClass, inputClass, labelClass, linkClass, primaryButtonClass, titleClass } from '../auth/styles';

const codeClass = `${inputClass} text-center font-mono tracking-widest`;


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
        <h1 className={titleClass}>Two-step verification is on</h1>
        <RecoveryCodesList codes={saved.recoveryCodes} />
        <button type="button" className={primaryButtonClass} onClick={() => completeSignIn(saved.session)}>
          I saved my codes, continue
        </button>
      </div>
    );
  }

  return (
    <form className="space-y-5" onSubmit={submit} autoComplete="off">
      {mode === 'enroll' ? (
        <>
          <h1 className={titleClass}>Set up two-step verification</h1>
          <p className="text-gray-600">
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
          <h1 className={titleClass}>Two-step verification</h1>
          <p className="text-gray-600">
            {useRecovery
              ? 'Enter one of your recovery codes. Each code works once.'
              : 'Enter the 6-digit code from your authenticator app.'}
          </p>
        </>
      )}

      {error && <div role="alert" className={errorClass}>{error}</div>}

      <div>
        <label htmlFor="mfa-code" className={labelClass}>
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
          className={codeClass}
        />
      </div>

      <button type="submit" disabled={busy || !code.trim() || (mode === 'enroll' && !setup)} className={primaryButtonClass}>
        {busy ? 'Checking…' : mode === 'enroll' ? 'Turn on and sign in' : 'Verify'}
      </button>

      <div className="flex justify-between text-sm">
        {mode === 'verify' ? (
          <button type="button" className={linkClass} onClick={() => { setUseRecovery(!useRecovery); setCode(''); setError(''); }}>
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
