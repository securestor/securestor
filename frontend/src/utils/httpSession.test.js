import { csrfToken, isApiRequest, installSessionTransport, CSRF_HEADER } from './httpSession';

describe('httpSession', () => {
  let nativeFetch;

  beforeAll(() => {
    nativeFetch = jest.fn(() => Promise.resolve({ ok: true }));
    window.fetch = nativeFetch;
    installSessionTransport();
  });

  beforeEach(() => {
    nativeFetch.mockClear();
    document.cookie = 'securestor_csrf=abc123; path=/';
  });

  afterEach(() => {
    document.cookie = 'securestor_csrf=; path=/; max-age=0';
  });

  it('reads the CSRF token from its cookie', () => {
    expect(csrfToken()).toBe('abc123');
    document.cookie = 'securestor_csrf=; path=/; max-age=0';
    expect(csrfToken()).toBe('');
  });

  it('treats this origin as the API and other sites as not', () => {
    expect(isApiRequest('/api/v1/repositories')).toBe(true);
    expect(isApiRequest(`${window.location.origin}/api/auth/me`)).toBe(true);
    expect(isApiRequest('https://evil.example.net/collect')).toBe(false);
  });

  it('sends credentials and the CSRF header on state-changing API calls', async () => {
    await window.fetch('/api/v1/repositories', { method: 'POST', body: '{}' });
    const [, init] = nativeFetch.mock.calls[0];
    expect(init.credentials).toBe('include');
    expect(init.headers.get(CSRF_HEADER)).toBe('abc123');
  });

  it('sends no CSRF header on reads', async () => {
    await window.fetch('/api/v1/repositories');
    const [, init] = nativeFetch.mock.calls[0];
    expect(init.credentials).toBe('include');
    expect(init.headers.has(CSRF_HEADER)).toBe(false);
  });

  it('leaves requests to other sites alone', async () => {
    await window.fetch('https://evil.example.net/collect', { method: 'POST' });
    const [, init] = nativeFetch.mock.calls[0];
    expect(init.credentials).toBeUndefined();
    expect(init.headers).toBeUndefined();
  });
});
