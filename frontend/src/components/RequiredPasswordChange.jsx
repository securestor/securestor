import React, { useState } from 'react';
import { useAuth } from '../context/AuthContext';

const FIELD = 'w-full px-3 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500';

// Shown instead of the application while the password is still the one the
// user was given: the server refuses everything else until it is changed.
const RequiredPasswordChange = () => {
  const { user, changePassword, logout } = useAuth();
  const [form, setForm] = useState({ current: '', next: '', again: '' });
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const set = (field) => (e) => setForm((prev) => ({ ...prev, [field]: e.target.value }));

  const submit = async (e) => {
    e.preventDefault();
    if (form.next !== form.again) {
      setError('The new passwords do not match');
      return;
    }
    setBusy(true);
    setError('');
    const result = await changePassword(form.current, form.next);
    if (!result.success) { // on success this screen is replaced
      setError(result.error);
      setBusy(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-gray-50 p-4">
      <form onSubmit={submit} className="bg-white rounded-lg shadow p-8 w-full max-w-md space-y-4">
        <h1 className="text-xl font-semibold text-gray-900">Choose your own password</h1>
        <p className="text-sm text-gray-600">
          The account {user?.username} still uses the password it was created with. Change it to continue.
        </p>
        {error && <p role="alert" className="text-sm text-red-700 bg-red-50 rounded p-3">{error}</p>}
        <label className="block text-sm font-medium text-gray-700">
          Current password
          <input type="password" autoComplete="current-password" required value={form.current} onChange={set('current')} className={FIELD} />
        </label>
        <label className="block text-sm font-medium text-gray-700">
          New password
          <input type="password" autoComplete="new-password" required value={form.next} onChange={set('next')} className={FIELD} />
        </label>
        <label className="block text-sm font-medium text-gray-700">
          New password again
          <input type="password" autoComplete="new-password" required value={form.again} onChange={set('again')} className={FIELD} />
        </label>
        <button type="submit" disabled={busy} className="w-full py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-700 disabled:opacity-50">
          Change password
        </button>
        <button type="button" onClick={logout} className="w-full text-sm text-gray-600 hover:text-gray-900">
          Sign out
        </button>
      </form>
    </div>
  );
};

export default RequiredPasswordChange;
