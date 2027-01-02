import React from 'react';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import '@testing-library/jest-dom';

import { ProductUserInformation } from './ProductUserInformation';
import { productsService } from '../../services/productsService';

let mockManage = true;
const mockShowSuccess = vi.fn();
vi.mock('../../../../hooks/useTranslation', () => ({
  useTranslation: () => ({ t: (key, options) => (options ? `${key} ${JSON.stringify(options)}` : key) }),
}));
vi.mock('../../../../hooks/useCurrentUser', () => ({ useCurrentUser: () => ({ can: () => mockManage }) }));
vi.mock('../../../../context/ToastContext', () => ({ useToast: () => ({ showSuccess: mockShowSuccess }) }));

const point = (n, status, missing = []) => ({ point: n, status, missing });
const points = [
  point(1, 'missing', ['manufacturer_address']), point(2, 'complete'), point(3, 'complete'), point(4, 'complete'), point(5, 'missing', ['risks']),
  point(6, 'optional'), point(7, 'complete'), point(8, 'complete'), point(9, 'optional'),
];
const risks = () => screen.getByLabelText('products.userInfo.fields.risks');
const save = () => screen.queryByRole('button', { name: 'products.dialog.save' });
const group = (id) => screen.getByText(`products.userInfo.groups.${id}`).closest('details');

beforeEach(() => {
  vi.clearAllMocks();
  mockManage = true;
  vi.spyOn(productsService, 'userInformation').mockResolvedValue({ user_information: { product_type: 'GW-1' }, points });
  vi.spyOn(productsService, 'setUserInformation');
});

it('shows what is missing, and opens those groups', async () => {
  render(<ProductUserInformation productId="p-1" onUnsaved={() => {}} />);
  expect(await screen.findByRole('status')).toHaveTextContent('"count":2,"points":"1, 5"');
  expect(screen.getByText('products.userInfo.underEdit {"fields":"products.fields.manufacturerAddress"}')).toBeInTheDocument();
  expect(group('purpose').open).toBe(true);
  expect(group('support').open).toBe(false);
  expect(group('sbom')).toHaveTextContent('products.userInfo.ifApplies');
  expect(screen.getByLabelText('products.userInfo.fields.product_type')).toHaveValue('GW-1');
});

it('saves every field, and says when there is unsaved text', async () => {
  const onUnsaved = vi.fn();
  render(<ProductUserInformation productId="p-1" onUnsaved={onUnsaved} />);
  await screen.findByRole('status');
  expect(save()).toBeDisabled();
  fireEvent.change(risks(), { target: { value: 'Not outside' } });
  expect(onUnsaved).toHaveBeenLastCalledWith(true);

  productsService.setUserInformation.mockRejectedValueOnce({ status: 400, message: 'website must be an https address' });
  fireEvent.click(save());
  expect(await screen.findByRole('alert')).toHaveTextContent('website must be an https address');
  expect(risks()).toHaveValue('Not outside');

  productsService.setUserInformation.mockResolvedValueOnce({
    user_information: { product_type: 'GW-1', risks: 'Not outside' }, points: points.map((p) => (p.point === 5 ? point(5, 'complete') : p)),
  });
  fireEvent.click(save());
  await waitFor(() => expect(mockShowSuccess).toHaveBeenCalled());
  const [id, body] = productsService.setUserInformation.mock.calls[1];
  expect(id).toBe('p-1');
  expect(Object.keys(body)).toHaveLength(18);
  expect(body).toMatchObject({ product_type: 'GW-1', risks: 'Not outside', website: '' });
  expect(screen.getByRole('status')).toHaveTextContent('"points":"1"');
  expect(onUnsaved).toHaveBeenLastCalledWith(false);
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
});

it('checks again after the product changed, and keeps what is being typed', async () => {
  const { rerender } = render(<ProductUserInformation productId="p-1" updatedAt="1" onUnsaved={() => {}} />);
  await screen.findByRole('status');
  fireEvent.change(risks(), { target: { value: 'Half a sent' } });
  productsService.userInformation.mockResolvedValue({ user_information: {}, points: points.map((p) => (p.point === 1 ? point(1, 'complete') : p)) });
  rerender(<ProductUserInformation productId="p-1" updatedAt="2" onUnsaved={() => {}} />);
  await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('"points":"5"'));
  expect(risks()).toHaveValue('Half a sent');
});

it('can only be read without the right to change it', async () => {
  mockManage = false;
  render(<ProductUserInformation productId="p-1" onUnsaved={() => {}} />);
  await screen.findByRole('status');
  expect(risks()).toHaveAttribute('readonly');
  expect(save()).not.toBeInTheDocument();
});
