import { useCallback, useEffect, useRef, useState } from 'react';
import { getUnreadCount } from '../services/api/notificationsAPI';
import { useNotificationUpdates } from './useRealtime';

// How often the count is fetched when no realtime message arrives (the
// socket may be down or blocked by a proxy). Only while the page is visible.
export const POLL_MS = 60_000;

/**
 * The unread badge: fetched on mount, when the realtime channel says inboxes
 * changed, when the window regains focus, and every minute while visible.
 */
export function useNotificationInbox({ enabled = true } = {}) {
  const [unread, setUnread] = useState({ count: 0, capped: false });
  const inFlight = useRef(false);

  const refresh = useCallback(async () => {
    if (!enabled || inFlight.current) return;
    inFlight.current = true;
    try {
      const res = await getUnreadCount();
      setUnread({ count: res?.count || 0, capped: Boolean(res?.capped) });
    } catch {
      // Keep the last count; the next poll or message tries again.
    } finally {
      inFlight.current = false;
    }
  }, [enabled]);

  useNotificationUpdates(refresh, { enabled });

  useEffect(() => {
    if (!enabled) return undefined;
    refresh();
    const tick = setInterval(() => {
      if (typeof document === 'undefined' || document.visibilityState !== 'hidden') refresh();
    }, POLL_MS);
    const onFocus = () => refresh();
    window.addEventListener('focus', onFocus);
    return () => {
      clearInterval(tick);
      window.removeEventListener('focus', onFocus);
    };
  }, [enabled, refresh]);

  return { ...unread, refresh, setUnread };
}

export default useNotificationInbox;
