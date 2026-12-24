// CONFIG is read when the module loads, so each case loads it afresh.
const load = (runtime) => {
  window.__SECURESTOR_CONFIG__ = runtime;
  let mod;
  jest.isolateModules(() => {
    mod = require('./tenant');
  });
  return mod;
};

afterEach(() => {
  delete window.__SECURESTOR_CONFIG__;
});

describe('extractTenantFromSubdomain', () => {
  test('without a base domain, keeps the localhost and three-label behaviour', () => {
    const { extractTenantFromSubdomain } = load(undefined);
    expect(extractTenantFromSubdomain('localhost')).toBeNull();
    expect(extractTenantFromSubdomain('alpha.localhost')).toBe('alpha');
    expect(extractTenantFromSubdomain('alpha.securestor.io')).toBe('alpha');
    expect(extractTenantFromSubdomain('192.168.1.50')).toBeNull();
    expect(extractTenantFromSubdomain('127.0.0.1')).toBeNull();
  });

  test('with a base domain, only a label directly under it is a tenant', () => {
    const { extractTenantFromSubdomain } = load({ baseDomain: 'artifacts.acme.com' });
    expect(extractTenantFromSubdomain('artifacts.acme.com')).toBeNull();
    expect(extractTenantFromSubdomain('ARTIFACTS.acme.com:443')).toBeNull();
    expect(extractTenantFromSubdomain('alpha.artifacts.acme.com')).toBe('alpha');
    expect(extractTenantFromSubdomain('a.b.artifacts.acme.com')).toBeNull();
    expect(extractTenantFromSubdomain('other.example.com')).toBeNull();
    expect(extractTenantFromSubdomain('evilartifacts.acme.com')).toBeNull();
  });
});

describe('getCurrentTenant', () => {
  test('a single-tenant host uses the configured default tenant', () => {
    const { getCurrentTenant } = load({ baseDomain: 'artifacts.acme.com', defaultTenant: 'acme' });
    // jsdom serves the test page from localhost, which is not under the base domain
    expect(getCurrentTenant()).toBe('acme');
  });
});
