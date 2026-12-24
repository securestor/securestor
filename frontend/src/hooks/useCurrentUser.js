import React, { createContext, useContext, useEffect, useMemo, useState } from 'react';
import { canOpenScreen, meets } from '../features/access/screenAccess';

// The signed-in user, their roles and what those roles allow. Loaded once by
// CurrentUserProvider (mounted after sign-in) and shared by the menu, the
// screen router and the screens' action buttons.

const CurrentUserContext = createContext(null);

const loadCurrentUser = () =>
  fetch('/api/auth/me')
    .then((r) => (r.ok ? r.json() : null))
    .catch(() => null);

const useLoadedUser = (enabled) => {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(enabled);

  useEffect(() => {
    if (!enabled) return undefined;
    let active = true;
    loadCurrentUser()
      .then((data) => active && setUser(data))
      .finally(() => active && setLoading(false));
    return () => {
      active = false;
    };
  }, [enabled]);

  return useMemo(() => {
    const isSuperAdmin = !!user?.is_super_admin;
    const capabilities = user?.capabilities || null;
    return {
      user,
      loading,
      isSuperAdmin,
      roles: user?.roles || [],
      capabilities,
      // can('contribute'), can('tenant_admin'), ... (see features/access/screenAccess)
      can: (requirement) => meets(requirement, capabilities, isSuperAdmin),
      canOpenScreen: (screenId) => canOpenScreen(screenId, capabilities, isSuperAdmin),
    };
  }, [user, loading]);
};

export const CurrentUserProvider = ({ children }) => {
  const value = useLoadedUser(true);
  return React.createElement(CurrentUserContext.Provider, { value }, children);
};

// useCurrentUser reads the provider's user; outside one (isolated screens) it
// loads the user itself.
export const useCurrentUser = () => {
  const shared = useContext(CurrentUserContext);
  const own = useLoadedUser(shared === null);
  return shared || own;
};
