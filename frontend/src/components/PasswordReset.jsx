import React, { useEffect, useState } from 'react';
import { useSearchParams, useNavigate } from 'react-router-dom';
import { API_BASE_URL } from '../constants';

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
  <div className="min-h-screen flex items-center justify-center bg-gray-50 py-12 px-4">
    <div className="max-w-md w-full space-y-6 bg-white p-8 rounded-lg shadow">
      <h2 className="text-center text-2xl font-bold text-gray-900">{title}</h2>
      {children}
      <p className="text-center text-sm">
        <a href="/" className="text-blue-600 hover:text-blue-700">Back to sign in</a>
      </p>
    </div>
  </div>
);

const inputClass =
  'mt-1 block w-full rounded-lg border border-gray-300 px-3 py-2 text-sm focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500';
const buttonClass =
  'flex w-full justify-center rounded-lg bg-blue-600 py-2 px-4 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50';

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
        <p className="text-sm text-gray-700" role="status">{message}</p>
      ) : (
        <form onSubmit={submit} className="space-y-4">
          <label className="block text-sm font-medium text-gray-700">
            Username or email
            <input className={inputClass} value={identifier} onChange={(e) => setIdentifier(e.target.value)}
              autoComplete="username" required />
          </label>
          {error && <p className="text-sm text-red-600" role="alert">{error}</p>}
          <button type="submit" className={buttonClass} disabled={busy || !identifier.trim()}>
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

  if (valid === null) return <Shell title="Reset your password"><p className="text-sm text-gray-600">Checking the link…</p></Shell>;
  if (!valid) {
    return (
      <Shell title="Link expired">
        <p className="text-sm text-gray-700">This reset link is invalid, was already used or has expired.</p>
        <a href="/forgot-password" className={buttonClass}>Request a new link</a>
      </Shell>
    );
  }
  return (
    <Shell title="Choose a new password">
      {done ? (
        <p className="text-sm text-gray-700" role="status">{done}</p>
      ) : (
        <form onSubmit={submit} className="space-y-4">
          <label className="block text-sm font-medium text-gray-700">
            New password
            <input type="password" className={inputClass} value={password} autoComplete="new-password"
              onChange={(e) => setPassword(e.target.value)} required />
          </label>
          <label className="block text-sm font-medium text-gray-700">
            Confirm new password
            <input type="password" className={inputClass} value={confirm} autoComplete="new-password"
              onChange={(e) => setConfirm(e.target.value)} required />
          </label>
          {error && <p className="text-sm text-red-600" role="alert">{error}</p>}
          <button type="submit" className={buttonClass} disabled={busy || !password}>
            {busy ? 'Saving…' : 'Set new password'}
          </button>
        </form>
      )}
    </Shell>
  );
};
