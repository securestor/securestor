import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Bell, CheckCheck, Settings, Trash2, X, Check, ExternalLink } from 'lucide-react';
import { useTranslation } from '../../hooks/useTranslation';
import {
  listNotifications, markRead, markAllRead, deleteNotification,
} from '../../services/api/notificationsAPI';
import { NotificationPreferences } from './NotificationPreferences';
import { CategoryIcon, SeverityBadge, relativeTime, useOpenLink } from './notificationUi';

export const CATEGORIES = ['vulnerabilities', 'exploited', 'signatures', 'downloads', 'promotions', 'releases', 'support', 'storage', 'audit', 'account'];
const PAGE = 25;

/**
 * The user's notifications: filter by category or unread, page with
 * "Load more" (cursor paging, newest first), mark read, delete, and follow a
 * notification to the artifact or page it is about. onChanged is called after
 * anything that changes the unread count.
 */
export const NotificationsCenter = ({ isOpen, onClose, onChanged = () => {} }) => {
  const { t } = useTranslation('notifications');
  const openLink = useOpenLink();
  const [items, setItems] = useState([]);
  const [cursor, setCursor] = useState(null);
  const [category, setCategory] = useState('');
  const [unreadOnly, setUnreadOnly] = useState(false);
  const [status, setStatus] = useState('idle'); // idle | loading | error
  const [actionError, setActionError] = useState('');
  const [showPreferences, setShowPreferences] = useState(false);
  const request = useRef(0);
  const panelRef = useRef(null);

  const load = useCallback(async (more = false) => {
    const id = ++request.current;
    setStatus('loading');
    setActionError('');
    try {
      const page = await listNotifications({
        limit: PAGE, cursor: more ? cursor : undefined, category: category || undefined, unread: unreadOnly,
      });
      if (id !== request.current) return; // a newer filter won
      setItems(prev => (more ? [...prev, ...(page.items || [])] : page.items || []));
      setCursor(page.next_cursor || null);
      setStatus('idle');
    } catch {
      if (id === request.current) setStatus('error');
    }
  }, [cursor, category, unreadOnly]);

  // Reload from the top whenever the panel opens or a filter changes.
  useEffect(() => {
    if (isOpen) load(false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isOpen, category, unreadOnly]);

  useEffect(() => {
    if (!isOpen) return undefined;
    panelRef.current?.focus();
    const onKey = (e) => { if (e.key === 'Escape' && !showPreferences) onClose(); };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [isOpen, onClose, showPreferences]);

  const act = async (fn) => {
    setActionError('');
    try {
      await fn();
      onChanged();
    } catch {
      setActionError(t('center.actionFailed'));
    }
  };

  const markOneRead = (n) => act(async () => {
    if (n.read_at) return;
    await markRead([n.id]);
    const now = new Date().toISOString();
    setItems(prev => (unreadOnly ? prev.filter(x => x.id !== n.id) : prev.map(x => (x.id === n.id ? { ...x, read_at: now } : x))));
  });

  const markEverythingRead = () => act(async () => {
    await markAllRead();
    const now = new Date().toISOString();
    setItems(prev => (unreadOnly ? [] : prev.map(x => ({ ...x, read_at: x.read_at || now }))));
  });

  const remove = (n) => act(async () => {
    await deleteNotification(n.id);
    setItems(prev => prev.filter(x => x.id !== n.id));
  });

  const open = async (n) => {
    if (!n.read_at) await markOneRead(n);
    if (openLink(n)) onClose();
  };

  if (!isOpen) return null;
  const hasUnread = items.some(n => !n.read_at);

  return (
    <div className="fixed inset-0 z-50 flex justify-end">
      <button type="button" aria-label={t('center.close')} className="absolute inset-0 bg-black/30" onClick={onClose} />
      <section
        ref={panelRef}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-labelledby="notifications-center-title"
        className="relative flex h-full w-full max-w-xl flex-col bg-white shadow-xl outline-none"
      >
        <header className="flex items-center justify-between border-b border-gray-200 px-5 py-4">
          <h2 id="notifications-center-title" className="flex items-center gap-2 text-lg font-semibold text-gray-900">
            <Bell className="h-5 w-5" aria-hidden="true" /> {t('center.title')}
          </h2>
          <div className="flex items-center gap-1">
            <button type="button" onClick={() => setShowPreferences(true)} className="flex items-center gap-1 rounded-lg px-2 py-1.5 text-sm text-gray-700 hover:bg-gray-100">
              <Settings className="h-4 w-4" aria-hidden="true" /> {t('center.settings')}
            </button>
            <button type="button" onClick={onClose} aria-label={t('center.close')} className="rounded-lg p-1.5 text-gray-600 hover:bg-gray-100">
              <X className="h-5 w-5" aria-hidden="true" />
            </button>
          </div>
        </header>

        <div className="flex flex-wrap items-center gap-3 border-b border-gray-200 px-5 py-3">
          <label className="flex items-center gap-2 text-sm text-gray-700">
            <span>{t('center.category')}</span>
            <select value={category} onChange={e => setCategory(e.target.value)} className="rounded-md border border-gray-300 px-2 py-1 text-sm">
              <option value="">{t('center.allCategories')}</option>
              {CATEGORIES.map(c => <option key={c} value={c}>{t(`categories.${c}`)}</option>)}
            </select>
          </label>
          <label className="flex items-center gap-2 text-sm text-gray-700">
            <input type="checkbox" checked={unreadOnly} onChange={e => setUnreadOnly(e.target.checked)} />
            {t('center.unreadOnly')}
          </label>
          <button
            type="button"
            onClick={markEverythingRead}
            disabled={!hasUnread}
            className="ml-auto flex items-center gap-1 rounded-lg px-2 py-1.5 text-sm font-medium text-blue-700 hover:bg-blue-50 disabled:cursor-not-allowed disabled:text-gray-400 disabled:hover:bg-transparent"
          >
            <CheckCheck className="h-4 w-4" aria-hidden="true" /> {t('center.markAllRead')}
          </button>
        </div>

        {actionError && <p role="alert" className="mx-5 mt-3 rounded bg-red-50 px-3 py-2 text-sm text-red-800">{actionError}</p>}

        <div className="flex-1 overflow-y-auto" aria-busy={status === 'loading'}>
          {status === 'error' && items.length === 0 ? (
            <div className="p-8 text-center text-sm text-gray-700">
              <p>{t('center.loadFailed')}</p>
              <button type="button" onClick={() => load(false)} className="mt-2 font-medium text-blue-700 hover:underline">{t('center.retry')}</button>
            </div>
          ) : items.length === 0 && status !== 'loading' ? (
            <div className="flex flex-col items-center p-10 text-gray-500">
              <Bell className="mb-2 h-10 w-10 opacity-50" aria-hidden="true" />
              <p className="text-sm">{unreadOnly ? t('center.emptyUnread') : t('center.empty')}</p>
            </div>
          ) : (
            <ul>
              {items.map(n => (
                <li key={n.id} className={`border-b border-gray-100 px-5 py-3 ${n.read_at ? '' : 'bg-blue-50/60'}`}>
                  <div className="flex items-start gap-3">
                    <span className="mt-0.5 text-gray-600"><CategoryIcon category={n.category} /></span>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        {!n.read_at && <span className="sr-only">{t('center.unread')}</span>}
                        {!n.read_at && <span className="h-2 w-2 rounded-full bg-blue-600" aria-hidden="true" />}
                        <SeverityBadge severity={n.severity} t={t} />
                        <span className="text-xs text-gray-500">{t(`categories.${n.category}`, { defaultValue: n.category })}</span>
                        <time className="text-xs text-gray-500" dateTime={n.created_at} title={new Date(n.created_at).toLocaleString()}>
                          {relativeTime(n.created_at, t)}
                        </time>
                      </div>
                      <p className="mt-1 text-sm font-semibold text-gray-900">{n.title}</p>
                      {n.message && <p className="mt-0.5 whitespace-pre-line text-sm text-gray-700">{n.message}</p>}
                      <div className="mt-2 flex flex-wrap gap-3 text-sm">
                        {n.link && (
                          <button type="button" onClick={() => open(n)} className="flex items-center gap-1 font-medium text-blue-700 hover:underline">
                            <ExternalLink className="h-4 w-4" aria-hidden="true" /> {t('center.open')}
                          </button>
                        )}
                        {!n.read_at && (
                          <button type="button" onClick={() => markOneRead(n)} className="flex items-center gap-1 text-gray-700 hover:underline">
                            <Check className="h-4 w-4" aria-hidden="true" /> {t('center.markRead')}
                          </button>
                        )}
                        <button type="button" onClick={() => remove(n)} className="flex items-center gap-1 text-gray-700 hover:text-red-700 hover:underline">
                          <Trash2 className="h-4 w-4" aria-hidden="true" /> {t('center.delete')}
                        </button>
                      </div>
                    </div>
                  </div>
                </li>
              ))}
            </ul>
          )}
          {cursor && (
            <div className="p-4 text-center">
              <button type="button" onClick={() => load(true)} disabled={status === 'loading'} className="rounded-lg border border-gray-300 px-4 py-2 text-sm font-medium text-gray-800 hover:bg-gray-50 disabled:opacity-50">
                {t('center.loadMore')}
              </button>
            </div>
          )}
        </div>

        <footer className="border-t border-gray-200 px-5 py-2 text-xs text-gray-500">{t('center.retention')}</footer>
      </section>

      <NotificationPreferences isOpen={showPreferences} onClose={() => setShowPreferences(false)} />
    </div>
  );
};

export default NotificationsCenter;
