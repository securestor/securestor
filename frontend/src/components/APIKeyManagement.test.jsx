import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import userEvent from '@testing-library/user-event';
import APIKeyManagement from './APIKeyManagement';

vi.mock('../context/ToastContext', () => ({ useToast: () => ({ showDeleted: vi.fn(), showError: vi.fn(), showSuccess: vi.fn() }) }));

vi.mock('../context/AuthContext', () => ({
  useAuth: () => ({ getAuthHeaders: () => ({ Authorization: 'Bearer t' }) }),
}));

const json = (status, body) => Promise.resolve({ ok: status < 300, status, json: () => Promise.resolve(body) });

const REFUSAL = 'Your role can only create read-only keys. Remove the scope "artifacts:write" and choose read scopes only.';

beforeEach(() => {
  global.fetch = vi.fn((url, opts = {}) => {
    if (url.endsWith('/api/v1/scopes')) {
      return json(200, {
        scopes: [
          { name: 'artifacts:read', description: 'Read artifacts', allowed: true },
          { name: 'artifacts:write', description: 'Write artifacts', allowed: false, not_allowed_reason: REFUSAL },
          { name: 'legacy:scope', description: 'From an older server without allowed' },
        ],
      });
    }
    if (url.endsWith('/api/v1/keys') && opts.method === 'POST') {
      return json(403, { error: REFUSAL, scope: 'artifacts:write' });
    }
    return json(200, { api_keys: [] });
  });
});

afterEach(() => {
  delete global.fetch;
});

async function openDialog() {
  render(<APIKeyManagement />);
  await userEvent.click(await screen.findByRole('button', { name: /create api key/i }));
  return screen.findByRole('heading', { name: 'Create New API Key' });
}

test('scopes the role may not use are greyed out with the reason', async () => {
  await openDialog();
  expect(await screen.findByRole('checkbox', { name: /artifacts:write/ })).toBeDisabled();
  expect(screen.getByRole('checkbox', { name: /artifacts:read/ })).toBeEnabled();
  // A scope list without "allowed" (older server) stays selectable
  expect(screen.getByRole('checkbox', { name: /legacy:scope/ })).toBeEnabled();
  expect(screen.getByText('Not available for your role')).toBeInTheDocument();
});

test('a refused key keeps the dialog open and shows the server reason inside it', async () => {
  await openDialog();
  await userEvent.type(screen.getByPlaceholderText('My API Key'), 'ci');
  await userEvent.click(await screen.findByRole('checkbox', { name: /legacy:scope/ }));
  const buttons = screen.getAllByRole('button', { name: 'Create API Key' });
  await userEvent.click(buttons[buttons.length - 1]);

  expect(await screen.findByRole('alert')).toHaveTextContent(REFUSAL);
  expect(screen.getByRole('heading', { name: 'Create New API Key' })).toBeInTheDocument();

  // Changing the scopes clears the message; closing and reopening starts clean
  await userEvent.click(screen.getByRole('checkbox', { name: /legacy:scope/ }));
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: /close$/i }));
  await waitFor(() => expect(screen.queryByRole('heading', { name: 'Create New API Key' })).not.toBeInTheDocument());
});
