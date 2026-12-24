import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';

import MFASettingsDashboard from './MFASettingsDashboard';

jest.mock('../context/AuthContext', () => ({
  useAuth: () => ({ getAuthHeaders: () => ({ Authorization: 'Bearer t' }) }),
}));

const originalFetch = global.fetch;
const reply = (status, body) => ({ ok: status >= 200 && status < 300, status, json: async () => body });

// Routes by method and path; each value is a list of replies used in order.
const serve = (routes) => {
  global.fetch = jest.fn(async (url, opts = {}) => {
    const key = `${opts.method || 'GET'} ${new URL(url, 'http://x').pathname}`;
    const queue = routes[key];
    if (!queue || queue.length === 0) throw new Error(`unexpected ${key}`);
    return queue.length > 1 ? queue.shift() : queue[0];
  });
};

describe('MFASettingsDashboard', () => {
  afterEach(() => { global.fetch = originalFetch; });

  it('sets up an authenticator and shows the recovery codes', async () => {
    serve({
      'GET /api/auth/mfa': [
        reply(200, { enabled: false, required: false, policy: 'off', recovery_codes_left: 0 }),
        reply(200, { enabled: true, required: false, policy: 'off', recovery_codes_left: 10 }),
      ],
      'GET /api/v1/tenant/security/mfa-policy': [reply(403, { error: 'forbidden' })],
      'POST /api/auth/mfa/setup/start': [reply(200, { secret: 'JBSWY3DPEHPK3PXP', otpauth_uri: 'otpauth://totp/x?secret=JBSWY3DPEHPK3PXP' })],
      'POST /api/auth/mfa/setup/confirm': [reply(200, { enabled: true, recovery_codes: ['aaaaa-bbbbb'] })],
    });
    render(<MFASettingsDashboard />);

    fireEvent.click(await screen.findByRole('button', { name: 'Set up authenticator app' }));
    expect(await screen.findByText('JBSWY3DPEHPK3PXP')).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Verification code'), { target: { value: '123456' } });
    fireEvent.click(screen.getByRole('button', { name: 'Turn on' }));

    expect(await screen.findByTestId('recovery-codes')).toHaveTextContent('aaaaa-bbbbb');
    expect(await screen.findByText(/10 recovery codes left/)).toBeInTheDocument();
    // Not a tenant admin: no policy section
    expect(screen.queryByText('Organization policy')).not.toBeInTheDocument();
    const confirm = global.fetch.mock.calls.find(([u, o]) => u.endsWith('/setup/confirm'));
    expect(JSON.parse(confirm[1].body)).toEqual({ code: '123456' });
  });

  it('hides "Turn off" when the organization requires it', async () => {
    serve({
      'GET /api/auth/mfa': [reply(200, { enabled: true, required: true, policy: 'all', recovery_codes_left: 2 })],
      'GET /api/v1/tenant/security/mfa-policy': [reply(403, {})],
    });
    render(<MFASettingsDashboard />);
    expect(await screen.findByText('Required by your organization')).toBeInTheDocument();
    expect(screen.getByText(/running low on recovery codes/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Turn off' })).not.toBeInTheDocument();
  });

  it('lets a tenant admin raise the policy but not go below the platform minimum', async () => {
    serve({
      'GET /api/auth/mfa': [reply(200, { enabled: true, required: true, policy: 'admins', recovery_codes_left: 10 })],
      'GET /api/v1/tenant/security/mfa-policy': [
        reply(200, { policy: '', effective: 'admins', minimum: 'admins' }),
        reply(200, { policy: 'all', effective: 'all', minimum: 'admins' }),
      ],
      'PUT /api/v1/tenant/security/mfa-policy': [reply(200, { policy: 'all', effective: 'all', minimum: 'admins' })],
    });
    render(<MFASettingsDashboard />);

    const off = await screen.findByLabelText(/Optional for everyone/);
    expect(off).toBeDisabled();
    expect(screen.getByLabelText('Required for administrators')).toBeChecked();

    fireEvent.click(screen.getByLabelText('Required for everyone'));
    await waitFor(() => expect(screen.getByLabelText('Required for everyone')).toBeChecked());
    const put = global.fetch.mock.calls.find(([, o]) => o && o.method === 'PUT');
    expect(JSON.parse(put[1].body)).toEqual({ policy: 'all' });
  });
});
