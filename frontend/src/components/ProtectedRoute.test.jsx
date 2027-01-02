import '@testing-library/jest-dom';
import { fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { AuthProvider, useAuth } from '../context/AuthContext';
import ProtectedRoute from './ProtectedRoute';

const answer = (status, body) => ({ ok: status < 400, status, json: async () => body, text: async () => JSON.stringify(body) });

test('an issued password must be changed before the application opens', async () => {
  let mustChange = true;
  global.fetch = vi.fn(async (url, options = {}) => {
    if (url.endsWith('/api/auth/me')) return answer(200, { username: 'admin', must_change_password: mustChange });
    if (url.endsWith('/api/auth/change-password')) {
      if (JSON.parse(options.body).current_password !== 'given') return answer(400, { error: 'Current password is incorrect' });
      mustChange = false;
      return answer(200, {});
    }
    return answer(404, {});
  });
  render(<MemoryRouter><AuthProvider><ProtectedRoute><p>the application</p></ProtectedRoute></AuthProvider></MemoryRouter>);

  const fill = (label, value) => fireEvent.change(screen.getByLabelText(label), { target: { value } });
  await screen.findByText('Choose your own password');
  expect(screen.queryByText('the application')).not.toBeInTheDocument();

  fill('Current password', 'wrong');
  fill('New password', 'My-own-password-1');
  fill('New password again', 'other');
  fireEvent.click(screen.getByRole('button', { name: 'Change password' }));
  expect(screen.getByRole('alert')).toHaveTextContent('do not match');

  fill('New password again', 'My-own-password-1');
  fireEvent.click(screen.getByRole('button', { name: 'Change password' }));
  expect(await screen.findByText('Current password is incorrect')).toBeInTheDocument();

  fill('Current password', 'given');
  fireEvent.click(screen.getByRole('button', { name: 'Change password' }));
  expect(await screen.findByText('the application')).toBeInTheDocument();
});

test('signing out leaves the page, as the next user may not have access to it', async () => {
  global.fetch = vi.fn(async (url) => (url.endsWith('/api/auth/me') ? answer(200, { username: 'ops' }) : answer(404, {})));
  const Address = () => <output>{useLocation().pathname}</output>;
  const SignOut = () => <button type="button" onClick={useAuth().logout}>Sign out</button>;
  render(<MemoryRouter initialEntries={['/platform/storage']}><AuthProvider><Address /><ProtectedRoute><SignOut /></ProtectedRoute></AuthProvider></MemoryRouter>);

  const button = await screen.findByRole('button', { name: 'Sign out' });
  expect(screen.getByRole('status')).toHaveTextContent('/platform/storage');
  fireEvent.click(button);
  expect(screen.getByRole('status').textContent).toBe('/');
  expect(screen.queryByRole('button', { name: 'Sign out' })).not.toBeInTheDocument();
});
