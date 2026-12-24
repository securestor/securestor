import React from 'react';
import { render, screen, waitFor, within } from '@testing-library/react';
import '@testing-library/jest-dom';
import userEvent from '@testing-library/user-event';
import axios from 'axios';
import PropertiesDialog from './PropertiesDialog';

jest.mock('axios', () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), delete: jest.fn() } }));
const mockShowSuccess = jest.fn();
const mockToast = { showSuccess: mockShowSuccess, showError: jest.fn() };
jest.mock('../../../context/ToastContext', () => ({ useToast: () => mockToast }));
let mockCanEdit = true;
jest.mock('../../../hooks/useCurrentUser', () => ({ useCurrentUser: () => ({ can: () => mockCanEdit }) }));

const artifact = { id: 'a1', name: 'app.jar', version: '1' };
const plain = { id: 'p1', key: 'team', value: 'core', value_type: 'string', tags: ['x'], updated_at: '2026-12-01T00:00:00Z' };
const secret = { id: 'p2', key: 'token', value: '***MASKED***', masked: true, is_sensitive: true, value_type: 'string', updated_at: '2026-12-01T00:00:00Z' };
const refused = (status, error) => Object.assign(new Error(`Request failed with status code ${status}`), { response: { status, data: { error } } });
const open = async () => {
  render(<PropertiesDialog isOpen artifact={artifact} onClose={() => {}} />);
  await screen.findByText('team');
};

beforeEach(() => {
  jest.clearAllMocks();
  mockCanEdit = true;
  axios.get.mockResolvedValue({ data: { properties: [plain, secret] } });
});

test('edits a property and sends only what may change', async () => {
  axios.put.mockResolvedValue({ data: { ...plain, value: '42' } });
  await open();
  await userEvent.click(screen.getByRole('button', { name: 'Edit team' }));
  const form = screen.getByRole('form', { name: 'Edit team' });
  const value = within(form).getByLabelText('Value *');
  expect(value).toHaveValue('core');
  await userEvent.clear(value);
  await userEvent.type(value, '42');
  await userEvent.selectOptions(within(form).getByLabelText('Type'), 'number');
  await userEvent.clear(within(form).getByLabelText('Tags (comma-separated)'));
  await userEvent.click(within(form).getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(mockShowSuccess).toHaveBeenCalledWith('Property saved'));
  expect(axios.put.mock.calls[0][0]).toMatch(/\/properties\/p1$/);
  expect(axios.put.mock.calls[0][1]).toEqual({ value: '42', value_type: 'number', is_sensitive: false, tags: [], description: '' });
  expect(screen.queryByRole('form')).not.toBeInTheDocument();
});

test('a secret keeps its value unless a new one is typed', async () => {
  axios.put.mockResolvedValue({ data: secret });
  await open();
  await userEvent.click(screen.getByRole('button', { name: 'Edit token' }));
  const form = screen.getByRole('form', { name: 'Edit token' });
  expect(within(form).getByLabelText('New value')).toHaveValue('');
  await userEvent.type(within(form).getByLabelText('Description'), 'CI');
  await userEvent.click(within(form).getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(axios.put).toHaveBeenCalled());
  expect(axios.put.mock.calls[0][1]).not.toHaveProperty('value');
});

test('says why a property was refused and keeps what was typed', async () => {
  axios.post.mockRejectedValue(refused(409, 'The artifact already has a property with this key.'));
  await open();
  await userEvent.click(screen.getByRole('button', { name: 'Add Property' }));
  const form = screen.getByRole('form', { name: 'New property' });
  await userEvent.click(within(form).getByRole('button', { name: 'Create' }));
  expect(within(form).getByRole('alert')).toHaveTextContent('Give the property a key');
  await userEvent.type(within(form).getByLabelText('Key *'), 'team');
  await userEvent.type(within(form).getByLabelText('Value *'), 'core');
  await userEvent.click(within(form).getByRole('button', { name: 'Create' }));
  expect(await within(form).findByText('The artifact already has a property with this key.')).toBeInTheDocument();
  expect(within(form).getByLabelText('Key *')).toHaveValue('team');
});

test('people who cannot change content get no edit buttons', async () => {
  mockCanEdit = false;
  await open();
  expect(screen.queryByRole('button', { name: 'Add Property' })).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Edit team' })).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Delete team' })).not.toBeInTheDocument();
});
