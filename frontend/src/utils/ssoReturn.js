// Single sign-on that ends on another host hands its session over in the
// address. Anyone can make such an address, so a session is only accepted
// when this browser started that sign-in: it left a random value here and
// gets it back.
const KEY = 'securestor_sso_nonce';
const PARAM = 'sso_nonce';

const randomValue = () =>
  Array.from(window.crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('');

// The address to come back to after signing in.
export const ssoReturnUrl = () => {
  let nonce = localStorage.getItem(KEY);
  if (!nonce) {
    nonce = randomValue();
    localStorage.setItem(KEY, nonce);
  }
  return `${window.location.origin}/?${PARAM}=${nonce}`;
};

// Reads the token from the address, if there is one, and always clears both
// from it. Returns null for a sign-in this browser did not start.
export const takeSsoToken = () => {
  const query = new URLSearchParams(window.location.search);
  const token = new URLSearchParams(window.location.hash.replace(/^#/, '')).get('sso_token');
  const nonce = query.get(PARAM);
  if (!token && nonce === null) return null;

  const expected = localStorage.getItem(KEY);
  localStorage.removeItem(KEY);
  query.delete(PARAM);
  const rest = query.toString();
  window.history.replaceState(null, '', window.location.pathname + (rest ? `?${rest}` : '') + (token ? '' : window.location.hash));
  return token && expected && nonce === expected ? token : null;
};
