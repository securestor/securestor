import { ssoReturnUrl, takeSsoToken } from './ssoReturn';

beforeAll(() => {
  if (!window.crypto) Object.defineProperty(window, 'crypto', { value: {} });
  if (!window.crypto.getRandomValues) window.crypto.getRandomValues = (a) => a.map(() => Math.floor(Math.random() * 256));
});
beforeEach(() => {
  localStorage.clear();
  window.history.replaceState(null, '', '/');
});
const visit = (url) => window.history.replaceState(null, '', url);

test('a sign-in started here is accepted once', () => {
  const back = ssoReturnUrl();
  const path = back.slice(window.location.origin.length);
  visit(`${path}#sso_token=abc`);
  expect(takeSsoToken()).toBe('abc');
  expect(window.location.href).toBe(`${window.location.origin}/`);
  visit(`${path}#sso_token=abc`);
  expect(takeSsoToken()).toBeNull();
});

test("someone else's link does not sign this browser in", () => {
  visit('/#sso_token=evil');
  expect(takeSsoToken()).toBeNull();
  expect(window.location.hash).toBe('');
  ssoReturnUrl();
  visit('/?sso_nonce=guess#sso_token=evil');
  expect(takeSsoToken()).toBeNull();
});

test('other addresses stay as they are', () => {
  visit('/invite/accept?token=x#part');
  expect(takeSsoToken()).toBeNull();
  expect(window.location.search + window.location.hash).toBe('?token=x#part');
});
