import { useEffect, useRef } from 'react';

// How often a page asks again while a scan on it is waiting or running.
export const SCAN_POLL_MS = 5000;

/**
 * useScanPolling calls refresh every few seconds while active is true and the
 * page is visible, and at once when it becomes visible again. The next call
 * waits for the last one, so a slow server does not get more and more of them.
 */
export function useScanPolling(active, refresh) {
  const latest = useRef(refresh);
  useEffect(() => { latest.current = refresh; }, [refresh]);

  useEffect(() => {
    if (!active) return undefined;
    let timer = null;
    let busy = false;
    let stopped = false;
    const run = async () => {
      if (busy || stopped) return;
      clearTimeout(timer);
      busy = true;
      try {
        if (document.visibilityState !== 'hidden') await latest.current();
      } catch {
        // The page keeps what it shows; the next call tries again.
      } finally {
        busy = false;
        if (!stopped) timer = setTimeout(run, SCAN_POLL_MS);
      }
    };
    timer = setTimeout(run, SCAN_POLL_MS);
    const onVisible = () => { if (document.visibilityState !== 'hidden') run(); };
    document.addEventListener('visibilitychange', onVisible);
    return () => {
      stopped = true;
      clearTimeout(timer);
      document.removeEventListener('visibilitychange', onVisible);
    };
  }, [active]);
}

export default useScanPolling;
