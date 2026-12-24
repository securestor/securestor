/**
 * Browser session transport.
 *
 * The API keeps the session JWT in an HttpOnly cookie (securestor_session),
 * so page scripts never see it and an XSS payload cannot copy it out. Calls to
 * the API therefore carry no Authorization header: the browser sends the
 * cookie. State-changing requests also send the double-submit CSRF token: the
 * API sets it in a readable cookie (securestor_csrf) and requires the same
 * value in the X-CSRF-Token header, which another site cannot read or set.
 *
 * installSessionTransport() adds both to every fetch and XMLHttpRequest that
 * goes to the API (axios uses XMLHttpRequest in the browser), so individual
 * components need no auth code.
 */

import { getAPIBaseURL } from '../constants/apiConfig';

export const CSRF_COOKIE = 'securestor_csrf';
export const CSRF_HEADER = 'X-CSRF-Token';

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

/** The CSRF token from its cookie, or '' when signed out. */
export const csrfToken = () => {
  if (typeof document === 'undefined') return '';
  const prefix = `${CSRF_COOKIE}=`;
  for (const part of document.cookie.split(';')) {
    const c = part.trim();
    if (c.startsWith(prefix)) return decodeURIComponent(c.slice(prefix.length));
  }
  return '';
};

/** True for this page's own origin and the configured API origin. */
export const isApiRequest = (url) => {
  if (typeof window === 'undefined') return false;
  try {
    const target = new URL(url, window.location.href);
    if (target.origin === window.location.origin) return true;
    return target.origin === new URL(getAPIBaseURL(), window.location.href).origin;
  } catch {
    return false;
  }
};

const needsCsrf = (method) => !SAFE_METHODS.has(String(method || 'GET').toUpperCase());

let installed = false;

export const installSessionTransport = () => {
  if (installed || typeof window === 'undefined') return;
  installed = true;

  if (typeof window.fetch === 'function') {
    const nativeFetch = window.fetch.bind(window);
    window.fetch = (input, init = {}) => {
      const url = typeof input === 'string' || input instanceof URL ? String(input) : input.url;
      if (!isApiRequest(url)) return nativeFetch(input, init);
      const method = init.method || (typeof input === 'object' && input.method) || 'GET';
      const headers = new Headers(init.headers || (typeof input === 'object' && input.headers) || undefined);
      const token = csrfToken();
      if (token && needsCsrf(method) && !headers.has(CSRF_HEADER)) headers.set(CSRF_HEADER, token);
      return nativeFetch(input, { ...init, headers, credentials: 'include' });
    };
  }

  if (typeof window.XMLHttpRequest === 'function') {
    const proto = window.XMLHttpRequest.prototype;
    const nativeOpen = proto.open;
    const nativeSend = proto.send;
    proto.open = function open(method, url, ...rest) {
      this.__securestor = { method, api: isApiRequest(url) };
      return nativeOpen.call(this, method, url, ...rest);
    };
    proto.send = function send(body) {
      const meta = this.__securestor;
      if (meta && meta.api) {
        this.withCredentials = true;
        const token = csrfToken();
        if (token && needsCsrf(meta.method)) this.setRequestHeader(CSRF_HEADER, token);
      }
      return nativeSend.call(this, body);
    };
  }
};
