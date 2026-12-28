import React from 'react';
import { act, render, screen, waitFor, within } from '@testing-library/react';
import '@testing-library/jest-dom';
import userEvent from '@testing-library/user-event';
import axios from 'axios';
import i18n from '../../../i18n/config';
import en from '../../../i18n/locales/en/artifacts.json';
import da from '../../../i18n/locales/da/artifacts.json';
import ta from '../../../i18n/locales/ta/artifacts.json';
import { confirmAction } from '../../../components/common/ConfirmDialog/confirmAction';
import PropertiesDialog from './PropertiesDialog';

vi.mock('axios', () => ({ __esModule: true, default: { get: vi.fn(), post: vi.fn(), put: vi.fn(), delete: vi.fn() } }));
const mockShowSuccess = vi.fn();
vi.mock('../../../components/common/ConfirmDialog/confirmAction', () => ({ confirmAction: vi.fn() }));
const mockToast = { showSuccess: mockShowSuccess, showError: vi.fn(), showDeleted: vi.fn() };
vi.mock('../../../context/ToastContext', () => ({ useToast: () => mockToast }));
let mockCanEdit = true;
vi.mock('../../../hooks/useCurrentUser', () => ({ useCurrentUser: () => ({ can: () => mockCanEdit }) }));

const artifact = { id: 'a1', name: 'app.jar', version: '1' };
const plain = { id: 'p1', key: 'team', value: 'core', value_type: 'string', version: 3, tags: ['x'], updated_at: '2026-12-01T00:00:00Z' };
const secret = { id: 'p2', key: 'token', value: '***MASKED***', masked: true, is_sensitive: true, value_type: 'string', updated_at: '2026-12-01T00:00:00Z' };
const refused = (status, error) => Object.assign(new Error(`Request failed with status code ${status}`), { response: { status, data: { error } } });
const open = async () => {
  render(<PropertiesDialog isOpen artifact={artifact} onClose={() => {}} />);
  await screen.findByText('team');
};

beforeAll(() => i18n.changeLanguage('en'));
beforeEach(() => {
  vi.clearAllMocks();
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
  expect(axios.put.mock.calls[0][1]).toEqual({ value: '42', value_type: 'number', is_sensitive: false, tags: [], description: '', version: 3 });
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

const propertiesOf = (n, from = 0) => Array.from({ length: n }, (_, i) => ({ ...plain, id: `n${from + i}`, key: `k${from + i}` }));

test('never shows the properties of another artifact', async () => {
  const { rerender } = render(<PropertiesDialog isOpen artifact={artifact} onClose={() => {}} />);
  await screen.findByText('team');
  axios.get.mockRejectedValue(refused(500, 'boom'));
  rerender(<PropertiesDialog isOpen artifact={{ id: 'a2', name: 'b.jar', version: '1' }} onClose={() => {}} />);
  expect(screen.queryByText('team')).not.toBeInTheDocument();
  expect(await screen.findByRole('alert')).toHaveTextContent('boom');
  expect(screen.queryByText('team')).not.toBeInTheDocument();
  expect(screen.queryByText('No properties found')).not.toBeInTheDocument();
  axios.get.mockResolvedValue({ data: { properties: [], total: 0 } });
  await userEvent.click(screen.getByRole('button', { name: 'Try again' }));
  expect(await screen.findByText('No properties found')).toBeInTheDocument();
});

test('a late answer for the last artifact is ignored', async () => {
  let answer;
  axios.get.mockReturnValueOnce(new Promise((resolve) => { answer = resolve; }));
  const { rerender } = render(<PropertiesDialog isOpen artifact={artifact} onClose={() => {}} />);
  axios.get.mockResolvedValue({ data: { properties: propertiesOf(1), total: 1 } });
  rerender(<PropertiesDialog isOpen artifact={{ id: 'a2', name: 'b.jar', version: '1' }} onClose={() => {}} />);
  await screen.findByText('k0');
  await act(async () => answer({ data: { properties: [plain], total: 1 } }));
  expect(screen.queryByText('team')).not.toBeInTheDocument();
});

test('says how many there are and loads the rest', async () => {
  axios.get.mockResolvedValueOnce({ data: { properties: propertiesOf(100), total: 105 } })
    .mockResolvedValueOnce({ data: { properties: propertiesOf(6, 99), total: 105 } }); // one moved to this page
  render(<PropertiesDialog isOpen artifact={artifact} onClose={() => {}} />);
  expect(await screen.findByText('Showing 100 of 105')).toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: 'Show more' }));
  expect(await screen.findByText('k104')).toBeInTheDocument();
  expect(axios.get.mock.calls[1][1].params).toEqual({ limit: 100, offset: 100 });
  expect(screen.getAllByText('k99')).toHaveLength(1);
  expect(screen.queryByRole('button', { name: 'Show more' })).not.toBeInTheDocument();
});

test('shows a secret on request and hides it again', async () => {
  await open();
  expect(screen.queryByText('***MASKED***')).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Show the value of team' })).not.toBeInTheDocument();
  axios.get.mockResolvedValueOnce({ data: { ...secret, value: 's3cret', masked: false } });
  await userEvent.click(screen.getByRole('button', { name: 'Show the value of token' }));
  expect(await screen.findByText('s3cret')).toBeInTheDocument();
  expect(axios.get).toHaveBeenLastCalledWith(expect.stringMatching(/\/properties\/p2$/), expect.objectContaining({ params: { mask_sensitive: false } }));
  await userEvent.click(screen.getByRole('button', { name: 'Hide the value of token' }));
  expect(screen.queryByText('s3cret')).not.toBeInTheDocument();
});

test('says so when the repository does not allow seeing a secret', async () => {
  await open();
  axios.get.mockResolvedValueOnce({ data: secret });
  await userEvent.click(screen.getByRole('button', { name: 'Show the value of token' }));
  await waitFor(() => expect(mockToast.showError).toHaveBeenCalledWith(expect.stringContaining('write access')));
  expect(screen.queryByText('***MASKED***')).not.toBeInTheDocument();
});

test('a change by someone else is not overwritten, also on a second try', async () => {
  await open();
  await userEvent.click(screen.getByRole('button', { name: 'Edit team' }));
  const form = screen.getByRole('form', { name: 'Edit team' });
  await userEvent.type(within(form).getByLabelText('Description'), 'mine');
  axios.put.mockRejectedValue(refused(409, 'Someone else just changed this property.'));
  axios.get.mockResolvedValue({ data: { properties: [{ ...plain, value: 'theirs', version: 4 }], total: 1 } });
  await userEvent.click(within(form).getByRole('button', { name: 'Save' }));
  expect(await within(form).findByRole('alert')).toHaveTextContent('Cancel to see their version');
  await waitFor(() => expect(axios.get).toHaveBeenCalledTimes(2));
  await userEvent.click(within(form).getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(axios.put).toHaveBeenCalledTimes(2));
  expect(axios.put.mock.calls[1][1].version).toBe(3);
  await within(form).findByRole('alert');
  await userEvent.click(within(form).getByRole('button', { name: 'Cancel' }));
  expect(await screen.findByText('theirs')).toBeInTheDocument();
});

test('asks before typed text is lost', async () => {
  const onClose = vi.fn();
  render(<PropertiesDialog isOpen artifact={artifact} onClose={onClose} />);
  await screen.findByText('team');
  await userEvent.click(screen.getByRole('button', { name: 'Add Property' }));
  await userEvent.type(screen.getByLabelText('Key *'), 'x');
  confirmAction.mockResolvedValue(false);
  await userEvent.keyboard('{Escape}');
  await waitFor(() => expect(confirmAction).toHaveBeenCalledTimes(1));
  await userEvent.click(screen.getByRole('button', { name: 'Edit team' }));
  await waitFor(() => expect(confirmAction).toHaveBeenCalledTimes(2));
  expect(onClose).not.toHaveBeenCalled();
  expect(screen.getByLabelText('Key *')).toHaveValue('x');
  confirmAction.mockResolvedValue(true);
  await userEvent.keyboard('{Escape}');
  await waitFor(() => expect(onClose).toHaveBeenCalledTimes(1));
});

test('closes without a question when nothing was typed', async () => {
  const onClose = vi.fn();
  render(<PropertiesDialog isOpen artifact={artifact} onClose={onClose} />);
  await screen.findByText('team');
  await userEvent.click(screen.getByRole('button', { name: 'Edit team' }));
  await userEvent.keyboard('{Escape}');
  await waitFor(() => expect(onClose).toHaveBeenCalled());
  expect(confirmAction).not.toHaveBeenCalled();
});

test('every language has all texts of the dialog', () => {
  const keys = (o, at = '') => Object.entries(o).flatMap(([k, v]) => (typeof v === 'object' ? keys(v, `${at}${k}.`) : [`${at}${k} ${(v.match(/{{\w+}}/g) || []).sort()}`]));
  expect(keys(da.properties)).toEqual(keys(en.properties));
  expect(keys(ta.properties)).toEqual(keys(en.properties));
});
