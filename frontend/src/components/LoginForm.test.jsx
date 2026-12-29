import React from 'react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import '../i18n';
import LoginForm from './LoginForm';

const login = vi.fn();
vi.mock('../context/AuthContext', () => ({ useAuth: () => ({ login }) }));

const providers = (list) => vi.stubGlobal('fetch', vi.fn(() =>
  Promise.resolve({ ok: true, json: () => Promise.resolve({ providers: list }) })));

beforeEach(() => { login.mockReset(); providers([]); });
afterEach(() => vi.unstubAllGlobals());

const signIn = () => {
  fireEvent.change(screen.getByLabelText('Username or email'), { target: { value: 'admin' } });
  fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'secret' } });
  fireEvent.click(screen.getByRole('button', { name: 'Sign In' }));
};

it('signs in and shows why it failed', async () => {
  login.mockResolvedValue({ success: false, error: 'Wrong password' });
  render(<LoginForm />);
  signIn();
  expect(await screen.findByRole('alert')).toHaveTextContent('Wrong password');
  expect(login).toHaveBeenCalledWith('admin', 'secret');
});

it('shows and hides the password', () => {
  render(<LoginForm />);
  const field = screen.getByLabelText('Password');
  expect(field).toHaveAttribute('type', 'password');
  fireEvent.click(screen.getByRole('button', { name: 'Show password' }));
  expect(field).toHaveAttribute('type', 'text');
  fireEvent.click(screen.getByRole('button', { name: 'Hide password' }));
  expect(field).toHaveAttribute('type', 'password');
});

it('offers the single sign-on providers', async () => {
  providers([{ provider_id: 'okta', provider_name: 'Okta' }]);
  render(<LoginForm />);
  expect(await screen.findByRole('link', { name: 'Sign in with Okta' }))
    .toHaveAttribute('href', expect.stringContaining('/api/v1/auth/sso/login/okta?'));
});

it('says when passwords are off', async () => {
  vi.stubGlobal('fetch', vi.fn(() => Promise.resolve({
    ok: true, json: () => Promise.resolve({ providers: [{ provider_id: 'okta', provider_name: 'Okta' }], sso_required: true }),
  })));
  render(<LoginForm />);
  expect(await screen.findByText(/signs in with single sign-on/)).toBeInTheDocument();
  expect(screen.getByLabelText('Password')).toBeInTheDocument(); // platform administrators
});
