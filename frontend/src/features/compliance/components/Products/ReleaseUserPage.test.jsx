import React from 'react';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import '@testing-library/jest-dom';

import { ReleaseUserPage } from './ReleaseUserPage';
import { productsService } from '../../services/productsService';

const mockShowError = vi.fn();
vi.mock('../../../../hooks/useTranslation', () => ({
  useTranslation: () => ({ t: (key, options) => (options ? `${key} ${JSON.stringify(options)}` : key) }),
}));
vi.mock('../../../../context/ToastContext', () => ({ useToast: () => ({ showError: mockShowError }) }));

const release = { id: 'r-1', version: '2.0', support_until: '2031-06-30T00:00:00Z' };
const points = [{ point: 5, status: 'missing' }, { point: 6, status: 'optional' }, { point: 7, status: 'complete' }];
const button = (name) => screen.getByRole('button', { name: `products.userPage.${name}` });

beforeEach(() => {
  vi.clearAllMocks();
  vi.spyOn(productsService, 'userInformation').mockResolvedValue({ points });
  vi.spyOn(productsService, 'userPage').mockResolvedValue('<!DOCTYPE html>');
  vi.spyOn(productsService, 'downloadUserPage').mockResolvedValue('x.html');
  window.URL.createObjectURL = vi.fn(() => 'blob:page');
});

it('says what is not on the page yet', async () => {
  const { rerender } = render(<ReleaseUserPage productId="p-1" release={release} />);
  expect(await screen.findByText('products.userPage.missing {"points":"5"}')).toBeInTheDocument();
  rerender(<ReleaseUserPage productId="p-1" release={{ ...release, support_until: null }} />);
  expect(await screen.findByText('products.userPage.missing {"points":"5, 7"}')).toBeInTheDocument();
});

it('opens the page in the chosen language, and downloads it', async () => {
  const win = { opener: window, location: { replace: vi.fn() }, close: vi.fn() };
  vi.spyOn(window, 'open').mockReturnValue(win);
  render(<ReleaseUserPage productId="p-1" release={release} />);
  fireEvent.change(screen.getByLabelText('products.userPage.language'), { target: { value: 'da' } });
  fireEvent.click(button('open'));
  await waitFor(() => expect(win.location.replace).toHaveBeenCalledWith('blob:page'));
  expect(win.opener).toBeNull();
  expect(productsService.userPage).toHaveBeenCalledWith('p-1', 'r-1', 'da');
  await waitFor(() => expect(button('html')).toBeEnabled());
  fireEvent.click(button('html'));
  expect(productsService.downloadUserPage).toHaveBeenCalledWith('p-1', 'r-1', 'html', 'da');
  await waitFor(() => expect(button('json')).toBeEnabled());
  fireEvent.click(button('json'));
  expect(productsService.downloadUserPage).toHaveBeenLastCalledWith('p-1', 'r-1', 'json', 'da');
  await waitFor(() => expect(button('json')).toBeEnabled());
});

it('says when the page cannot be opened', async () => {
  const win = { location: { replace: vi.fn() }, close: vi.fn() };
  const open = vi.spyOn(window, 'open').mockReturnValue(win);
  productsService.userPage.mockRejectedValue({ status: 500 });
  render(<ReleaseUserPage productId="p-1" release={release} />);
  fireEvent.click(button('open'));
  await waitFor(() => expect(mockShowError).toHaveBeenCalledWith('products.userPage.failed'));
  expect(win.close).toHaveBeenCalled();
  open.mockReturnValue(null);
  await waitFor(() => expect(button('open')).toBeEnabled());
  fireEvent.click(button('open'));
  expect(mockShowError).toHaveBeenLastCalledWith('products.userPage.blocked');
});
