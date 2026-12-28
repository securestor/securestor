import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';

import SSOConfiguration, { BUILT_IN_ROLES, currentRole } from './SSOConfiguration';

vi.mock('../../context/ToastContext', () => ({ useToast: () => ({ showDeleted: vi.fn(), showError: vi.fn(), showSuccess: vi.fn() }) }));

// SAML is a paid feature; these tests cover the form, with SAML licensed.
vi.mock('../../context/LicenseContext', () => ({
  useEntitlement: () => ({ loading: false, available: true, licensed: true, requiredPlan: null }),
}));

const originalFetch = global.fetch;

const response = (status, body) => ({
  ok: status >= 200 && status < 300,
  status,
  json: async () => body,
});

const ROLES = { roles: [{ name: 'developer', display_name: 'Developer' }, { name: 'firmware', display_name: 'Firmware team' }, { name: 'viewer', display_name: 'Viewer' }] };

// Answers role requests itself and hands the rest to the test's fetch mock.
const withRoles = (mock) => {
  global.fetch = vi.fn((url, ...rest) => (String(url).startsWith('/api/v1/roles')
    ? Promise.resolve(response(200, ROLES)) : mock(url, ...rest)));
  return mock;
};

describe('SSOConfiguration', () => {
  let api;

  beforeEach(() => {
    localStorage.setItem('user', JSON.stringify({ tenant_id: 'tenant-1' }));
    localStorage.setItem('token', 'session-token');
    api = withRoles(vi.fn()
      .mockResolvedValueOnce(response(200, []))
      .mockResolvedValueOnce(response(201, {
        provider_id: 'provider-1',
        provider_name: 'Example Identity',
        provider_type: 'oidc',
        enabled: true,
        status: 'draft',
      }))
      .mockResolvedValueOnce(response(200, [{
        provider_id: 'provider-1',
        provider_name: 'Example Identity',
        provider_type: 'oidc',
        enabled: true,
        status: 'draft',
      }])));
  });

  afterEach(() => {
    localStorage.clear();
    global.fetch = originalFetch;
  });

  it('saves the enabled state using the API field and displays the persisted provider', async () => {
    render(<SSOConfiguration />);
    expect(await screen.findByText('No SSO Providers Configured')).toBeInTheDocument();

    fireEvent.click(screen.getAllByRole('button', { name: 'Add SSO Provider' })[0]);
    fireEvent.change(await screen.findByPlaceholderText('e.g., Azure AD Production'), {
      target: { value: 'Example Identity' },
    });
    fireEvent.change(screen.getByPlaceholderText('https://login.microsoftonline.com/{tenant-id}/v2.0'), {
      target: { value: 'https://identity.example.test' },
    });
    fireEvent.change(screen.getByText('Client ID *').parentElement.querySelector('input'), {
      target: { value: 'client-id' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await screen.findByText('Example Identity');
    await waitFor(() => expect(api).toHaveBeenCalledTimes(3));

    const [, options] = api.mock.calls[1];
    const payload = JSON.parse(options.body);
    expect(options.method).toBe('POST');
    expect(payload.enabled).toBe(true);
    expect(payload).not.toHaveProperty('is_enabled');
    expect(payload.default_role).toBe('viewer');
    expect(screen.getByText('Enabled')).toBeInTheDocument();
  });

  it('loads the saved configuration when editing a provider', async () => {
    api = withRoles(vi.fn()
      .mockResolvedValueOnce(response(200, [{
        provider_id: 'provider-1',
        provider_name: 'Example Identity',
        provider_type: 'oidc',
        enabled: true,
      }]))
      .mockResolvedValueOnce(response(200, {
        provider_id: 'provider-1',
        provider_name: 'Example Identity',
        provider_type: 'oidc',
        enabled: true,
        oidc_issuer_url: 'https://identity.example.test',
        oidc_client_id: 'saved-client-id',
        default_role: 'USER',
        role_mapping: { fw: 'firmware', dev: 'DEVELOPER' },
      })));

    render(<SSOConfiguration />);
    await screen.findByText('Example Identity');
    fireEvent.click(screen.getByRole('button', { name: /edit/i }));

    expect(await screen.findByDisplayValue('https://identity.example.test')).toBeInTheDocument();
    expect(screen.getByDisplayValue('saved-client-id')).toBeInTheDocument();
    expect(api.mock.calls[1][0]).toBe('/api/v1/tenants/tenant-1/sso/providers/provider-1');
    // Settings saved with the old names show the role they mean
    expect(screen.getAllByRole('combobox').map((s) => s.value)).toEqual(expect.arrayContaining(['viewer', 'firmware', 'developer']));
    expect(screen.getAllByRole('option', { name: 'Firmware team' }).length).toBeGreaterThan(0);
  });

  it('reads the role names of older versions', () => {
    for (const [stored, shown] of [['USER', 'viewer'], [undefined, 'viewer'], ['TENANT_ADMIN', 'admin'], ['AUDITOR', 'auditor'], ['gone', 'gone']]) {
      expect(currentRole(stored, BUILT_IN_ROLES)).toBe(shown);
    }
    expect(currentRole('USER', [{ value: 'USER' }, { value: 'viewer' }])).toBe('USER');
  });
});
