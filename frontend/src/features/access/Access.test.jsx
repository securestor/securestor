import React from 'react';
import { render, screen, waitFor, within, fireEvent } from '@testing-library/react';
import '@testing-library/jest-dom';

import { accessService } from './accessService';
import { addRow, canResend, grantsToRows, inviteState, keepsOwnManage, rowsToGrants, userLabel } from './accessModel';
import PendingInvites from './components/PendingInvites';
import GroupsPanel from './components/GroupsPanel';
import RepositoryAccessPanel from '../repositories/components/RepositoryAccessPanel';

const mockShowError = jest.fn();
const mockShowSuccess = jest.fn();
jest.mock('../../context/ToastContext', () => ({
  useToast: () => ({ showError: mockShowError, showSuccess: mockShowSuccess }),
}));
jest.mock('../../context/AuthContext', () => ({ useAuth: () => ({ user: { id: 'me' } }) }));
jest.mock('./accessService', () => ({
  accessService: {
    groups: jest.fn(), createGroup: jest.fn(), renameGroup: jest.fn(), deleteGroup: jest.fn(),
    groupMembers: jest.fn(), setGroupMembers: jest.fn(), searchUsers: jest.fn(),
    repoPermissions: jest.fn(), setRepoPermissions: jest.fn(),
    invites: jest.fn(), resendInvite: jest.fn(), cancelInvite: jest.fn(),
    groupSettings: jest.fn(), setGroupSettings: jest.fn(),
  },
}));

const future = new Date(Date.now() + 86400000).toISOString();
const past = new Date(Date.now() - 86400000).toISOString();

beforeEach(() => {
  jest.clearAllMocks();
  accessService.groups.mockResolvedValue([
    { id: 'g-local', display_name: 'firmware-release', member_count: 2, source: 'local' },
    { id: 'g-scim', display_name: 'Engineering', member_count: 40, source: 'scim' },
  ]);
  accessService.groupSettings.mockResolvedValue({
    local_groups: 'auto', sso_group_sync: false, scim_connected: false, local_groups_allowed: true, sso_group_sync_active: false,
  });
  accessService.searchUsers.mockResolvedValue([{ id: 'u-ann', email: 'ann@example.com', first_name: 'Ann', last_name: 'Lee' }]);
});

describe('access model', () => {
  it('labels users and builds grant payloads', () => {
    expect(userLabel({ first_name: 'Ann', last_name: 'Lee', email: 'ann@x' })).toBe('Ann Lee (ann@x)');
    const rows = grantsToRows([{ subject_type: 'user', subject_id: 'me', subject_name: 'Me', level: 'manage' }]);
    const more = addRow(rows, 'group', 'g1', 'Eng', 'read');
    expect(addRow(more, 'group', 'g1', 'Eng', 'write')).toHaveLength(2); // raises, does not duplicate
    expect(rowsToGrants(more)).toEqual([
      { subject_type: 'user', subject_id: 'me', level: 'manage' },
      { subject_type: 'group', subject_id: 'g1', level: 'read' },
    ]);
    expect(keepsOwnManage(more, 'me')).toBe(true);
    expect(keepsOwnManage([more[1]], 'me')).toBe(false);
    expect(keepsOwnManage([], 'me')).toBe(true);
  });

  it('summarises invitations', () => {
    expect(inviteState({ email_status: 'failed', expires_at: future }).label).toBe('Email not sent');
    expect(inviteState({ email_status: 'sent', expires_at: future }).label).toBe('Email sent');
    expect(inviteState({ email_status: 'sent', expires_at: past }).label).toBe('Expired');
    expect(inviteState({ accepted_at: past }).label).toBe('Accepted');
    expect(canResend({ invite_status: 'cancelled', expires_at: future })).toBe(false);
    expect(canResend({ email_status: 'failed', expires_at: future })).toBe(true);
  });
});

describe('PendingInvites', () => {
  it('shows a failed email with its reason and resends it', async () => {
    accessService.invites.mockResolvedValue([
      { id: 'i1', email: 'bob@example.com', email_status: 'failed', expires_at: future,
        email_error_message: 'Email is not configured. Set up an SMTP server under Settings > Email, then resend the invitation.' },
      { id: 'i2', email: 'old@example.com', email_status: 'sent', expires_at: past, is_expired: true },
    ]);
    accessService.resendInvite.mockResolvedValue({});
    const onMessage = jest.fn();
    render(<PendingInvites onMessage={onMessage} />);

    expect(await screen.findByText(/Email is not configured/)).toBeInTheDocument();
    expect(screen.getByText(/1 invitation was saved but not emailed/)).toBeInTheDocument();
    expect(screen.queryByLabelText('Resend invitation to old@example.com')).not.toBeInTheDocument();

    fireEvent.click(screen.getByLabelText('Resend invitation to bob@example.com'));
    await waitFor(() => expect(accessService.resendInvite).toHaveBeenCalledWith('i1'));
    await waitFor(() => expect(onMessage).toHaveBeenCalledWith(expect.objectContaining({ type: 'success' })));
  });

  it('reports a resend the server refuses', async () => {
    accessService.invites.mockResolvedValue([{ id: 'i1', email: 'bob@example.com', email_status: 'failed', expires_at: future }]);
    accessService.resendInvite.mockRejectedValue(new Error('Email is not configured.'));
    const onMessage = jest.fn();
    render(<PendingInvites onMessage={onMessage} />);
    fireEvent.click(await screen.findByLabelText('Resend invitation to bob@example.com'));
    await waitFor(() => expect(onMessage).toHaveBeenCalledWith({ type: 'error', text: 'Email is not configured.' }));
  });
});

describe('GroupsPanel', () => {
  it('creates a group and keeps SCIM groups read-only', async () => {
    accessService.createGroup.mockResolvedValue({});
    render(<GroupsPanel onMessage={jest.fn()} />);
    expect(await screen.findByText('firmware-release')).toBeInTheDocument();
    expect(screen.getByLabelText('Rename firmware-release')).toBeInTheDocument();
    expect(screen.queryByLabelText('Rename Engineering')).not.toBeInTheDocument();
    expect(screen.getByText('SCIM')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('New group'), { target: { value: ' qa ' } });
    fireEvent.click(screen.getByRole('button', { name: /Create/ }));
    await waitFor(() => expect(accessService.createGroup).toHaveBeenCalledWith('qa'));
  });

  it('edits members of a local group', async () => {
    accessService.groupMembers.mockResolvedValue([{ user_id: 'u-bo', username: 'bo', email: 'bo@example.com' }]);
    accessService.setGroupMembers.mockResolvedValue({ member_count: 1 });
    render(<GroupsPanel onMessage={jest.fn()} />);
    fireEvent.click(await screen.findByLabelText('Members of firmware-release'));
    expect(await screen.findByText('bo@example.com')).toBeInTheDocument();
    fireEvent.click(screen.getByLabelText('Remove bo@example.com'));
    fireEvent.click(screen.getByRole('button', { name: 'Save members' }));
    await waitFor(() => expect(accessService.setGroupMembers).toHaveBeenCalledWith('g-local', []));
  });
});

describe('GroupsPanel with identity-provider groups', () => {
  it('hides local group changes when the identity provider manages groups and saves settings', async () => {
    const idpOnly = {
      local_groups: 'auto', sso_group_sync: true, scim_connected: true, local_groups_allowed: false, sso_group_sync_active: false,
    };
    accessService.groupSettings.mockResolvedValue(idpOnly);
    const mixed = { ...idpOnly, local_groups: 'allow', local_groups_allowed: true };
    accessService.setGroupSettings.mockImplementation(async () => {
      accessService.groupSettings.mockResolvedValue(mixed); // the server now returns the saved settings
      return mixed;
    });
    accessService.groups.mockResolvedValue([
      { id: 'g-local', display_name: 'firmware-release', member_count: 2, source: 'local' },
      { id: 'g-sso', display_name: '6a1c-guid', member_count: 3, source: 'sso' },
    ]);
    render(<GroupsPanel onMessage={jest.fn()} />);
    expect(await screen.findByText(/come from your identity provider/)).toBeInTheDocument();
    expect(screen.queryByLabelText('New group')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Rename firmware-release')).not.toBeInTheDocument();
    // Synced groups can be given a readable name, and show where they come from
    expect(screen.getByLabelText('Rename 6a1c-guid')).toBeInTheDocument();
    expect(screen.getByText('SSO')).toBeInTheDocument();
    expect(screen.getByText(/Paused while SCIM is connected/)).toBeInTheDocument();

    fireEvent.click(screen.getByLabelText(/^Both/));
    fireEvent.click(screen.getByRole('button', { name: 'Save settings' }));
    await waitFor(() => expect(accessService.setGroupSettings).toHaveBeenCalledWith('allow', true));
    expect(await screen.findByLabelText('New group')).toBeInTheDocument();
  });
});

describe('RepositoryAccessPanel', () => {
  const repo = { id: 'r1', name: 'firmware' };

  it('restricts an open repository to a group and saves the grants', async () => {
    accessService.repoPermissions.mockResolvedValue({ restricted: false, grants: [] });
    accessService.setRepoPermissions.mockResolvedValue({
      restricted: true,
      grants: [{ subject_type: 'group', subject_id: 'g-local', subject_name: 'firmware-release', level: 'write' }],
    });
    render(<RepositoryAccessPanel repository={repo} />);
    expect(await screen.findByText(/Open to the organisation/)).toBeInTheDocument();

    fireEvent.click(screen.getByLabelText(/Group/, { selector: 'input' }));
    await waitFor(() => expect(screen.getByRole('option', { name: /firmware-release/ })).toBeInTheDocument());
    fireEvent.change(screen.getByLabelText('Group', { selector: 'select' }), { target: { value: 'g-local' } });
    fireEvent.change(screen.getByLabelText('Level'), { target: { value: 'write' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add' }));
    // Not a tenant admin? The panel warns before you lock yourself out.
    expect(screen.getByRole('note')).toHaveTextContent(/keep a Manage grant for yourself/);

    fireEvent.click(screen.getByRole('button', { name: 'Save access' }));
    await waitFor(() => expect(accessService.setRepoPermissions).toHaveBeenCalledWith('r1', [
      { subject_type: 'group', subject_id: 'g-local', level: 'write' },
    ]));
    expect(await screen.findByText(/^Restricted\./)).toBeInTheDocument();
    expect(mockShowSuccess).toHaveBeenCalledWith('Repository access saved');
  });

  it('explains when the caller may not manage access', async () => {
    const err = new Error('Repository not found');
    err.status = 404;
    accessService.repoPermissions.mockRejectedValue(err);
    render(<RepositoryAccessPanel repository={repo} />);
    expect(await screen.findByText(/You need manage access/)).toBeInTheDocument();
    expect(mockShowError).not.toHaveBeenCalled();
  });

  it('lists current grants and removes one', async () => {
    accessService.repoPermissions.mockResolvedValue({
      restricted: true,
      grants: [
        { subject_type: 'user', subject_id: 'me', subject_name: 'Me', level: 'manage' },
        { subject_type: 'group', subject_id: 'g-scim', subject_name: 'Engineering', level: 'read' },
      ],
    });
    accessService.setRepoPermissions.mockResolvedValue({ grants: [{ subject_type: 'user', subject_id: 'me', subject_name: 'Me', level: 'manage' }] });
    render(<RepositoryAccessPanel repository={repo} />);
    const table = await screen.findByRole('table');
    expect(within(table).getByText('Engineering')).toBeInTheDocument();
    fireEvent.click(screen.getByLabelText('Remove Engineering'));
    fireEvent.click(screen.getByRole('button', { name: 'Save access' }));
    await waitFor(() => expect(accessService.setRepoPermissions).toHaveBeenCalledWith('r1', [
      { subject_type: 'user', subject_id: 'me', level: 'manage' },
    ]));
  });
});
