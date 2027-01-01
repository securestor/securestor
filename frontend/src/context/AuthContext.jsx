import React, { createContext, useContext, useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { getTenantApiUrl, getCurrentTenant, getTenantHeaders } from '../utils/tenant';
import logger from '../utils/logger';
import { takeSsoToken } from '../utils/ssoReturn';

const AuthContext = createContext();

export const useAuth = () => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};

/**
 * Enterprise SaaS Multi-Tenant Auth Provider
 * Handles authentication with tenant context awareness
 * Uses dynamic API URLs based on current subdomain
 */
// Storage keys earlier versions kept the session token under. They are
// removed at start so a token left behind cannot be read by page scripts.
const LEGACY_TOKEN_KEYS = ['auth_token', 'auth_user', 'token', 'jwt_token'];

/**
 * The session JWT lives in an HttpOnly cookie set by the API, never in
 * JavaScript-readable storage; requests carry it automatically (see
 * utils/httpSession). This provider only knows who is signed in.
 */
export const AuthProvider = ({ children }) => {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);
  const navigate = useNavigate();

  /**
   * Get tenant-aware API URL
   * Dynamically constructs API endpoint based on current subdomain
   */
  const getApiUrl = (endpoint) => {
    const baseUrl = getTenantApiUrl();
    return `${baseUrl}${endpoint}`;
  };

  /**
   * JSON and tenant headers; the session itself rides in the cookie
   */
  const getRequestHeaders = () => ({
    'Content-Type': 'application/json',
    ...getTenantHeaders(),
  });

  // Restore the session from the cookie, if there is one
  useEffect(() => {
    const initializeAuth = async () => {
      for (const key of LEGACY_TOKEN_KEYS) {
        localStorage.removeItem(key);
        sessionStorage.removeItem(key);
      }

      // Single sign-on that finished on another host hands the token over in
      // the address. Move it into this host's HttpOnly cookie at once.
      const ssoToken = takeSsoToken();
      if (ssoToken) {
        try {
          await fetch(getApiUrl('/api/auth/session'), {
            method: 'POST',
            headers: { ...getRequestHeaders(), Authorization: `Bearer ${ssoToken}` },
          });
        } catch (error) {
          logger.error('[Auth] Could not keep the single sign-on session:', error);
        }
      }

      try {
        const response = await fetch(getApiUrl('/api/auth/me'), { headers: getRequestHeaders() });
        setUser(response.ok ? await response.json() : null);
      } catch (error) {
        logger.error('[Auth] Verification failed:', error);
        setUser(null);
      }

      setLoading(false);
    };

    initializeAuth();
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  // POST to a sign-in endpoint; throws the server's sentence on failure.
  // A 401 that says "restart" means the sign-in token is gone: start again.
  const postAuth = async (endpoint, body) => {
    const response = await fetch(getApiUrl(endpoint), {
      method: 'POST',
      headers: getRequestHeaders(),
      body: JSON.stringify(body),
    });
    const text = await response.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = { message: text };
    }
    if (!response.ok) {
      const err = new Error(data.message || data.error || text || 'Sign-in failed');
      err.restart = !!data.restart;
      throw err;
    }
    return data;
  };

  // The server already set the session cookie; record who signed in
  const completeSignIn = (data) => {
    setUser(data.user);
    return { success: true, user: data.user };
  };

  // Results: {success} signed in; {mfaRequired, mfaToken} code needed;
  // {mfaEnrollmentRequired, mfaToken} policy requires setting it up first.
  const login = async (username, password) => {
    try {
      const currentTenant = getCurrentTenant();
      const data = await postAuth('/api/auth/login', {
        username,
        password,
        tenant: currentTenant === 'default' ? 'admin' : currentTenant,
      });
      if (data.mfa_required) {
        return { success: false, mfaRequired: true, mfaToken: data.mfa_token };
      }
      if (data.mfa_enrollment_required) {
        return { success: false, mfaEnrollmentRequired: true, mfaToken: data.mfa_token };
      }
      return completeSignIn(data);
    } catch (error) {
      logger.error('[Auth] Login error:', error);
      return { success: false, error: error.message };
    }
  };

  // Second step: a code from the authenticator app or a recovery code
  const verifyMfa = async (mfaToken, code) => {
    try {
      const data = await postAuth('/api/auth/mfa/verify', { mfa_token: mfaToken, code });
      return completeSignIn(data);
    } catch (error) {
      return { success: false, error: error.message, restart: error.restart };
    }
  };

  // Setup during sign-in: returns {secret, otpauth_uri}
  const startMfaEnrollment = async (mfaToken) => {
    try {
      const data = await postAuth('/api/auth/mfa/enroll/start', { mfa_token: mfaToken });
      return { success: true, ...data };
    } catch (error) {
      return { success: false, error: error.message, restart: error.restart };
    }
  };

  // Confirms setup. The session is returned but not kept yet, so the
  // recovery codes can be shown first; call completeSignIn(session) after.
  const confirmMfaEnrollment = async (mfaToken, code) => {
    try {
      const data = await postAuth('/api/auth/mfa/enroll/confirm', { mfa_token: mfaToken, code });
      return { success: true, session: data, recoveryCodes: data.recovery_codes || [] };
    } catch (error) {
      return { success: false, error: error.message, restart: error.restart };
    }
  };

  const logout = () => {
    // The server revokes the session (a copied token stops working) and clears
    // the cookies. Fire and forget: the local sign-out must not wait for it.
    fetch(getApiUrl('/api/auth/logout'), {
      method: 'POST',
      headers: getRequestHeaders(),
      keepalive: true,
    }).catch(() => {});
    setUser(null);
    // The next person to sign in may not have access to the page that is open.
    navigate('/', { replace: true });
  };

  const changePassword = async (currentPassword, newPassword) => {
    try {
      const response = await fetch(getApiUrl('/api/auth/change-password'), {
        method: 'POST',
        headers: getRequestHeaders(),
        body: JSON.stringify({
          current_password: currentPassword,
          new_password: newPassword,
        }),
      });

      if (!response.ok) {
        const data = await response.json().catch(() => ({}));
        throw new Error(data.error || data.message || 'Password change failed');
      }

      // Other sessions were signed out; the server renewed this one's cookie
      setUser((prev) => (prev ? { ...prev, must_change_password: false } : prev));
      return { success: true };
    } catch (error) {
      logger.error('[Auth] Password change error:', error);
      return { success: false, error: error.message };
    }
  };

  const isAuthenticated = () => !!user;

  // Kept for callers that spread it into fetch headers
  const getAuthHeaders = () => getRequestHeaders();

  const value = {
    user,
    loading,
    login,
    verifyMfa,
    startMfaEnrollment,
    confirmMfaEnrollment,
    completeSignIn,
    logout,
    changePassword,
    isAuthenticated,
    getAuthHeaders,
    // Expose tenant-aware utilities
    currentTenant: getCurrentTenant(),
    getApiUrl,
  };

  return (
    <AuthContext.Provider value={value}>
      {children}
    </AuthContext.Provider>
  );
};