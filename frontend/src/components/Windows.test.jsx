import React from 'react';
import { beforeEach, expect, it, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import '@testing-library/jest-dom';
import { ChangePasswordDialog } from './ChangePasswordDialog';
import RoleManagement from './RoleManagement';
import roleManagementAPI from '../services/roleManagementAPI';

vi.mock('../context/ToastContext', () => ({ useToast: () => ({ showDeleted: vi.fn(), showError: vi.fn(), showSuccess: vi.fn() }) }));

beforeEach(() => vi.restoreAllMocks());

it('forgets typed passwords when the window closes', async () => {
  const { rerender } = render(<ChangePasswordDialog isOpen onClose={() => {}} />);
  const field = screen.getByPlaceholderText('Enter current password');
  expect(screen.getByRole('dialog', { name: 'Change Password' })).toContainElement(field);
  expect(field).toHaveFocus();
  await userEvent.type(field, 'typed-before');
  rerender(<ChangePasswordDialog isOpen={false} onClose={() => {}} />);
  rerender(<ChangePasswordDialog isOpen onClose={() => {}} />);
  expect(screen.getByPlaceholderText('Enter current password')).toHaveValue('');
});

it('changes a permission once per click, on the card and on its checkbox', async () => {
  const role = { id: 'r1', name: 'qa', display_name: 'QA', permissions: [], user_count: 0 };
  const permission = { id: 'p1', name: 'Read artifacts', description: 'See them', resource: 'artifacts', action: 'read' };
  vi.spyOn(roleManagementAPI, 'getRoles').mockResolvedValue({ roles: [role] });
  vi.spyOn(roleManagementAPI, 'getPermissions').mockResolvedValue({ permissions: [permission] });
  vi.spyOn(roleManagementAPI, 'getUsers').mockResolvedValue({ users: [] });
  render(<RoleManagement />);
  await userEvent.click(await screen.findByTitle('Manage Permissions'));
  const win = await screen.findByRole('dialog', { name: 'Manage permissions of "QA"' });
  const box = within(win).getByRole('checkbox');
  const before = box.checked;
  await userEvent.click(within(win).getByText('Read artifacts'));
  await waitFor(() => expect(box.checked).toBe(!before));
  await userEvent.click(box);
  await waitFor(() => expect(box.checked).toBe(before));
});
