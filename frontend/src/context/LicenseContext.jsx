import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';

// One place that knows what the installation's license allows. Every screen,
// menu entry and option reads from here instead of fetching on its own.
//
// Source: GET /api/v1/license/entitlements, computed by the server from the
// same rules the API enforces. Refreshed every five minutes, when the window
// regains focus, and whenever LICENSE_CHANGED_EVENT is dispatched (for example
// after a new license is activated).

export const LICENSE_CHANGED_EVENT = 'securestor:license-changed';
const REFRESH_MS = 5 * 60 * 1000;

const LicenseContext = createContext(null);

export const LicenseProvider = ({ children }) => {
  const [entitlements, setEntitlements] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const inFlight = useRef(false);

  const refresh = useCallback(async () => {
    if (inFlight.current) return;
    inFlight.current = true;
    try {
      const response = await fetch('/api/v1/license/entitlements', { cache: 'no-store' });
      if (!response.ok) throw new Error(`entitlements request failed (${response.status})`);
      setEntitlements(await response.json());
      setError(null);
    } catch (err) {
      setError(err);
    } finally {
      inFlight.current = false;
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refresh();
    const timer = setInterval(refresh, REFRESH_MS);
    const onFocus = () => refresh();
    window.addEventListener('focus', onFocus);
    window.addEventListener(LICENSE_CHANGED_EVENT, onFocus);
    return () => {
      clearInterval(timer);
      window.removeEventListener('focus', onFocus);
      window.removeEventListener(LICENSE_CHANGED_EVENT, onFocus);
    };
  }, [refresh]);

  const value = useMemo(() => ({ entitlements, loading, error, refresh }), [entitlements, loading, error, refresh]);
  return <LicenseContext.Provider value={value}>{children}</LicenseContext.Provider>;
};

export const useLicense = () => {
  const context = useContext(LicenseContext);
  if (!context) throw new Error('useLicense must be used within LicenseProvider');
  return context;
};

/**
 * Whether one paid feature can be used.
 * available is true while loading or if the license could not be read: the
 * API still enforces the license, so the UI does not lock out paying users
 * because of a transient error.
 */
export const useEntitlement = (featureCode) => {
  const { entitlements, loading } = useLicense();
  const entitlement = entitlements?.features?.[featureCode];
  return {
    loading,
    available: entitlement ? entitlement.available : true,
    licensed: entitlement ? entitlement.licensed : true,
    requiredPlan: entitlement?.required_plan || null,
  };
};

export const notifyLicenseChanged = () => window.dispatchEvent(new Event(LICENSE_CHANGED_EVENT));
