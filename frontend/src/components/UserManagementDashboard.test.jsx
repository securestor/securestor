import React from 'react';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import '@testing-library/jest-dom';
import UserManagementDashboard from './UserManagementDashboard';

vi.mock('../context/AuthContext', () => ({
  useAuth: () => ({ getAuthHeaders: () => ({ Authorization: 'Bearer t' }), user: { id: 'me', tenant_id: 't1' } }),
}));
vi.mock('../features/access/accessService', () => ({
  accessService: { invites: vi.fn(), groups: vi.fn() },
}));
import { accessService } from '../features/access/accessService';

vi.mock('../context/ToastContext', () => ({ useToast: () => ({ showDeleted: vi.fn(), showError: vi.fn(), showSuccess: vi.fn() }) }));

const json = (body, status = 200) => Promise.resolve({ ok: status < 400, status, json: () => Promise.resolve(body), text: () => Promise.resolve(JSON.stringify(body)) });

let inviteResponse;
beforeEach(() => {
  accessService.invites.mockResolvedValue([]);
  accessService.groups.mockResolvedValue([]);
  inviteResponse = { message: 'Invitation sent to new@example.com', email_sent: true };
  global.fetch = vi.fn((url, opts = {}) => {
    if (url.includes('/api/v1/roles')) {
      return json({ roles: [
        { id: 'r-admin', name: 'admin', display_name: 'Administrator', description: 'Full system access', is_system_role: true },
        { id: 'r-dev', name: 'developer', display_name: 'Developer', description: 'Can manage artifacts', is_system_role: true },
      ] });
    }
    if (url.includes('/api/v1/users/invite') && opts.method === 'POST') return json(inviteResponse, 201);
    return json({ users: [], total_count: 0 });
  });
});

const openInvite = async () => {
  fireEvent.click(screen.getByRole('button', { name: /Invite User/ }));
  await screen.findByText('Can manage artifacts');
};

describe('UserManagementDashboard invitations', () => {
  it('asks for built-in roles and shows them in the invite form', async () => {
    render(<UserManagementDashboard />);
    await waitFor(() => expect(global.fetch).toHaveBeenCalledWith(expect.stringContaining('include_system=true'), expect.anything()));
    await openInvite();
    expect(screen.getByText('Full system access')).toBeInTheDocument();
    expect(screen.getByText('Can manage artifacts')).toBeInTheDocument();
  });

  it('warns instead of claiming success when the email was not sent', async () => {
    inviteResponse = {
      message: 'Invitation saved, but the email was not sent',
      email_sent: false,
      email_problem: 'Email is not configured. Set up an SMTP server under Settings > Email, then resend the invitation.',
    };
    render(<UserManagementDashboard />);
    await openInvite();
    fireEvent.change(screen.getByLabelText(/Email/), { target: { value: 'new@example.com' } });
    fireEvent.click(screen.getByText('Can manage artifacts'));
    fireEvent.click(screen.getByRole('button', { name: /Send Invit/i }));

    expect(await screen.findByRole('alert')).toHaveTextContent(/email was not sent.*Email is not configured/);
    expect(screen.queryByText(/sent successfully/)).not.toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'Invitations' })).toHaveAttribute('aria-selected', 'true');
  });
});
