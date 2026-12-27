import React, { useEffect, useState } from 'react';
import { useSearchParams, useNavigate } from 'react-router-dom';
import { API_BASE_URL } from '../constants';
import AuthLayout from './auth/AuthLayout';
import { errorClass, inputClass, labelClass, linkClass, primaryButtonClass } from './auth/styles';

// Self-service password reset.
//   /forgot-password          ask for a reset link
//   /reset-password?token=... choose a new password
// Tokens are sent to the API in request bodies, never in API URLs.

const post = async (path, body) => {
  const res = await fetch(`${API_BASE_URL}/api/auth${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  return { ok: res.ok, data };
};

const Shell = ({ title, children }) => (
  <AuthLayout title={title}>
    <div className="space-y-5">
      {children}
      <p><a href="/" className={linkClass}>Back to sign in</a></p>
    </div>
  </AuthLayout>
);

export const ForgotPassword = () => {
  const [identifier, setIdentifier] = useState('');
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    const { ok, data } = await post('/password/forgot', { identifier });
    setBusy(false);
    if (ok) setMessage(data.message);
    else setError(data.error || 'Could not request a reset link');
  };

  return (
    <Shell title="Reset your password">
      {message ? (
        <p className="text-gray-700" role="status">{message}</p>
      ) : (
        <form onSubmit={submit} className="space-y-5">
          <label className={labelClass}>
            Username or email
            <input className={inputClass} value={identifier} onChange={(e) => setIdentifier(e.target.value)}
              autoComplete="username" required />
          </label>
          {error && <p className={errorClass} role="alert">{error}</p>}
          <button type="submit" className={primaryButtonClass} disabled={busy || !identifier.trim()}>
            {busy ? 'Sending…' : 'Send reset link'}
          </button>
        </form>
      )}
    </Shell>
  );
};

export const ResetPassword = () => {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const token = searchParams.get('token') || '';
  const [valid, setValid] = useState(null);
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState('');
  const [done, setDone] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!token) { setValid(false); return; }
    // Keep the token out of browser history and referrers once read
    window.history.replaceState(null, '', window.location.pathname);
    post('/password/reset/check', { token }).then(({ ok }) => setValid(ok));
  }, [token]);

  const submit = async (e) => {
    e.preventDefault();
    if (password !== confirm) { setError('The passwords do not match'); return; }
    setBusy(true);
    setError('');
    const { ok, data } = await post('/password/reset', { token, new_password: password });
    setBusy(false);
    if (ok) {
      setDone(data.message);
      setTimeout(() => navigate('/'), 3000);
    } else {
      setError(data.error || 'Could not reset the password');
    }
  };

  if (valid === null) return <Shell title="Reset your password"><p className="text-gray-600">Checking the link…</p></Shell>;
  if (!valid) {
    return (
      <Shell title="Link expired">
        <p className="text-gray-700">This reset link is invalid, was already used or has expired.</p>
        <a href="/forgot-password" className={primaryButtonClass}>Request a new link</a>
      </Shell>
    );
  }
  return (
    <Shell title="Choose a new password">
      {done ? (
        <p className="text-gray-700" role="status">{done}</p>
      ) : (
        <form onSubmit={submit} className="space-y-5">
          <label className={labelClass}>
            New password
            <input type="password" className={inputClass} value={password} autoComplete="new-password"
              onChange={(e) => setPassword(e.target.value)} required />
          </label>
          <label className={labelClass}>
            Confirm new password
            <input type="password" className={inputClass} value={confirm} autoComplete="new-password"
              onChange={(e) => setConfirm(e.target.value)} required />
          </label>
          {error && <p className={errorClass} role="alert">{error}</p>}
          <button type="submit" className={primaryButtonClass} disabled={busy || !password}>
            {busy ? 'Saving…' : 'Set new password'}
          </button>
        </form>
      )}
    </Shell>
  );
};
