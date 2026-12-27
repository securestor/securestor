import React, { useState } from 'react';
import { useAuth } from '../context/AuthContext';
import AuthLayout from './auth/AuthLayout';
import { errorClass, inputClass, labelClass, primaryButtonClass } from './auth/styles';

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
    <AuthLayout
      title="Choose your own password"
      subtitle={`The account ${user?.username} still uses the password it was created with. Change it to continue.`}
    >
      <form onSubmit={submit} className="space-y-5">
        {error && <p role="alert" className={errorClass}>{error}</p>}
        <label className={labelClass}>
          Current password
          <input type="password" autoComplete="current-password" required value={form.current} onChange={set('current')} className={inputClass} />
        </label>
        <label className={labelClass}>
          New password
          <input type="password" autoComplete="new-password" required value={form.next} onChange={set('next')} className={inputClass} />
        </label>
        <label className={labelClass}>
          New password again
          <input type="password" autoComplete="new-password" required value={form.again} onChange={set('again')} className={inputClass} />
        </label>
        <button type="submit" disabled={busy} className={primaryButtonClass}>
          Change password
        </button>
        <button type="button" onClick={logout} className="w-full text-sm text-gray-600 hover:text-gray-900">
          Sign out
        </button>
      </form>
    </AuthLayout>
  );
};

export default RequiredPasswordChange;
