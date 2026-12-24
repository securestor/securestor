import React, { useEffect, useRef, useState } from 'react';
import { Settings, X } from 'lucide-react';
import { useTranslation } from '../../hooks/useTranslation';
import { useToast } from '../../context/ToastContext';
import { getPreferences, savePreferences } from '../../services/api/notificationsAPI';
import { CategoryIcon } from './notificationUi';

const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];

/**
 * The user's notification settings, per category: show in the app, also
 * e-mail, and the lowest severity worth telling them about. Loaded from and
 * saved to the server; nothing is reported as saved unless it was.
 */
export const NotificationPreferences = ({ isOpen, onClose }) => {
  const { t } = useTranslation('notifications');
  const { showSuccess } = useToast();
  const [prefs, setPrefs] = useState(null);
  const [categories, setCategories] = useState([]);
  const [status, setStatus] = useState('loading'); // loading | ready | error | saving
  const [saveError, setSaveError] = useState('');
  const dialogRef = useRef(null);

  const load = async () => {
    setStatus('loading');
    try {
      const res = await getPreferences();
      setPrefs(res.preferences || {});
      setCategories(res.categories || Object.keys(res.preferences || {}));
      setStatus('ready');
    } catch {
      setStatus('error');
    }
  };

  useEffect(() => {
    if (!isOpen) return undefined;
    setSaveError('');
    load();
    dialogRef.current?.focus();
    const onKey = (e) => { if (e.key === 'Escape') onClose(); };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isOpen]);

  if (!isOpen) return null;

  const update = (category, change) => setPrefs(prev => ({ ...prev, [category]: { ...prev[category], ...change } }));

  const save = async (e) => {
    e.preventDefault();
    setStatus('saving');
    setSaveError('');
    try {
      const res = await savePreferences(prefs);
      setPrefs(res.preferences || prefs);
      setStatus('ready');
      showSuccess(t('preferences.saved'));
      onClose();
    } catch {
      setStatus('ready');
      setSaveError(t('preferences.saveFailed'));
    }
  };

  return (
    <div className="fixed inset-0 z-[60] flex items-center justify-center p-4">
      <button type="button" aria-label={t('preferences.cancel')} className="absolute inset-0 bg-black/40" onClick={onClose} />
      <form
        ref={dialogRef}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-labelledby="notification-preferences-title"
        onSubmit={save}
        className="relative flex max-h-[90vh] w-full max-w-3xl flex-col rounded-lg bg-white shadow-xl outline-none"
      >
        <header className="flex items-center justify-between border-b border-gray-200 px-5 py-4">
          <h2 id="notification-preferences-title" className="flex items-center gap-2 text-lg font-semibold text-gray-900">
            <Settings className="h-5 w-5" aria-hidden="true" /> {t('preferences.title')}
          </h2>
          <button type="button" onClick={onClose} aria-label={t('preferences.cancel')} className="rounded-lg p-1.5 text-gray-600 hover:bg-gray-100">
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </header>

        <div className="overflow-y-auto px-5 py-4">
          <p className="mb-4 text-sm text-gray-600">{t('preferences.intro')}</p>
          {status === 'loading' && <p className="text-sm text-gray-600">…</p>}
          {status === 'error' && (
            <div className="text-sm text-gray-700">
              <p>{t('preferences.loadFailed')}</p>
              <button type="button" onClick={load} className="mt-2 font-medium text-blue-700 hover:underline">{t('preferences.retry')}</button>
            </div>
          )}
          {prefs && status !== 'loading' && status !== 'error' && (
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-gray-200 text-left text-gray-600">
                  <th scope="col" className="py-2 pr-3 font-medium">{t('preferences.category')}</th>
                  <th scope="col" className="px-3 py-2 font-medium">{t('preferences.inApp')}</th>
                  <th scope="col" className="px-3 py-2 font-medium">{t('preferences.email')}</th>
                  <th scope="col" className="py-2 pl-3 font-medium">{t('preferences.minSeverity')}</th>
                </tr>
              </thead>
              <tbody>
                {categories.map(c => {
                  const p = prefs[c] || { in_app: true, email: false, min_severity: 'info' };
                  const account = c === 'account';
                  const label = t(`categories.${c}`, { defaultValue: c });
                  return (
                    <tr key={c} className="border-b border-gray-100 align-top">
                      <th scope="row" className="py-3 pr-3 text-left font-normal">
                        <span className="flex items-center gap-2 font-medium text-gray-900">
                          <CategoryIcon category={c} className="h-4 w-4 text-gray-600" /> {label}
                        </span>
                        <span className="mt-0.5 block text-xs text-gray-600">{t(`categoryHints.${c}`, { defaultValue: '' })}</span>
                      </th>
                      <td className="px-3 py-3">
                        {account ? (
                          <span className="text-xs text-gray-600">{t('preferences.accountAlways')}</span>
                        ) : (
                          <input
                            type="checkbox"
                            aria-label={`${label}: ${t('preferences.inApp')}`}
                            checked={Boolean(p.in_app)}
                            onChange={e => update(c, { in_app: e.target.checked, ...(e.target.checked ? {} : { email: false }) })}
                          />
                        )}
                      </td>
                      <td className="px-3 py-3">
                        <input
                          type="checkbox"
                          aria-label={`${label}: ${t('preferences.email')}`}
                          checked={Boolean(p.email)}
                          disabled={!account && !p.in_app}
                          title={!account && !p.in_app ? t('preferences.emailNeedsApp') : undefined}
                          onChange={e => update(c, { email: e.target.checked })}
                        />
                      </td>
                      <td className="py-3 pl-3">
                        <select
                          aria-label={`${label}: ${t('preferences.minSeverity')}`}
                          value={p.min_severity || 'info'}
                          onChange={e => update(c, { min_severity: e.target.value })}
                          className="rounded-md border border-gray-300 px-2 py-1 text-sm"
                        >
                          {SEVERITIES.map(s => <option key={s} value={s}>{t(`severities.${s}`)}</option>)}
                        </select>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
          {saveError && <p role="alert" className="mt-3 rounded bg-red-50 px-3 py-2 text-sm text-red-800">{saveError}</p>}
        </div>

        <footer className="flex justify-end gap-2 border-t border-gray-200 px-5 py-3">
          <button type="button" onClick={onClose} className="rounded-lg border border-gray-300 px-4 py-2 text-sm font-medium text-gray-800 hover:bg-gray-50">
            {t('preferences.cancel')}
          </button>
          <button
            type="submit"
            disabled={!prefs || status === 'saving' || status === 'error'}
            className="rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50"
          >
            {status === 'saving' ? t('preferences.saving') : t('preferences.save')}
          </button>
        </footer>
      </form>
    </div>
  );
};

export default NotificationPreferences;
