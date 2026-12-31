import React, { useEffect } from 'react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import '@testing-library/jest-dom';

import { ProductsPage } from './ProductsPage';
import { productsService } from '../../services/productsService';
import { confirmAction } from '../../../../components/common/ConfirmDialog/confirmAction';

// The core side of the paid tab: the address, and the question before text is lost
vi.mock('../../../../extension', () => ({
  paidPanel: (place) => (place === 'public-advisories' ? () => <div>public address</div> : place === 'product-advisories' ? function Panel({ productId, vulnerabilityId, onOpen, onUnsaved }) {
    useEffect(() => { onUnsaved(vulnerabilityId === 'CVE-1'); }, [vulnerabilityId, onUnsaved]);
    return <div data-testid="panel">{productId} {vulnerabilityId || 'list'}<button type="button" onClick={() => onOpen(null)}>close</button></div>;
  } : place === 'product-risk-assessment' ? ({ productId, onUnsaved }) => <button type="button" data-testid="risks" onClick={() => onUnsaved(true)}>{productId}</button> : null),
}));
vi.mock('../../../../components/common/ConfirmDialog/confirmAction', () => ({ confirmAction: vi.fn() }));
vi.mock('../../../../hooks/useTranslation', () => ({ useTranslation: () => ({ t: (key) => key }) }));
vi.mock('../../../../context/ToastContext', () => ({ useToast: () => ({ showError: vi.fn(), showSuccess: vi.fn(), showDeleted: vi.fn() }) }));
vi.mock('../../../../context/DashboardContext/useDashboard', () => ({ useDashboard: () => ({}) }));
vi.mock('../../services/productsService', async () => ({
  ...(await vi.importActual('../../services/productsService')),
  productsService: { list: vi.fn(), get: vi.fn(), vulnerabilities: vi.fn(), searchArtifacts: vi.fn(), projectNames: vi.fn() },
}));

const Address = () => <div data-testid="address">{useLocation().search}</div>;

beforeEach(() => {
  vi.clearAllMocks();
  productsService.get.mockResolvedValue({ product: { id: 'p-1', name: 'Gateway', category: 'default', support_period_months: 60 }, releases: [] });
  productsService.vulnerabilities.mockResolvedValue({ vulnerabilities: [{ vulnerability_id: 'CVE-1', releases: [] }] });
  productsService.searchArtifacts.mockResolvedValue({ artifacts: [] });
});

test('opens an advisory from the vulnerabilities, and asks before unsaved text is lost', async () => {
  render(<MemoryRouter initialEntries={['/products?product=p-1']}><ProductsPage /><Address /></MemoryRouter>);
  userEvent.click(await screen.findByRole('tab', { name: 'products.tabs.vulnerabilities' }));
  userEvent.click(await screen.findByRole('button', { name: 'products.vulns.advisoryFor' }));
  expect(await screen.findByTestId('panel')).toHaveTextContent('p-1 CVE-1');
  expect(screen.getByTestId('address')).toHaveTextContent('?product=p-1&advisory=CVE-1');
  expect(screen.getByRole('tab', { name: 'products.tabs.advisories' })).toHaveAttribute('aria-selected', 'true');

  confirmAction.mockResolvedValueOnce(false);
  userEvent.click(screen.getByRole('tab', { name: 'products.tabs.releases' }));
  await waitFor(() => expect(confirmAction).toHaveBeenCalledWith(expect.objectContaining({ action: 'discard' })));
  expect(screen.getByTestId('panel')).toHaveTextContent('CVE-1');

  confirmAction.mockResolvedValueOnce(true);
  userEvent.click(screen.getByRole('button', { name: 'close' }));
  await waitFor(() => expect(screen.getByTestId('panel')).toHaveTextContent('list'));
  expect(screen.getByTestId('address')).toHaveTextContent('?product=p-1');

  userEvent.click(screen.getByRole('tab', { name: 'products.tabs.releases' })); // nothing to lose
  expect(await screen.findByText('products.release.empty')).toBeInTheDocument();
  expect(confirmAction).toHaveBeenCalledTimes(2);
});

test('an address opens its advisory', async () => {
  render(<MemoryRouter initialEntries={['/products?product=p-1&advisory=CVE-2']}><ProductsPage /></MemoryRouter>);
  expect(await screen.findByTestId('panel')).toHaveTextContent('p-1 CVE-2');
});

test('the list of products has the public address below it', async () => {
  productsService.list.mockResolvedValue({ products: [] });
  render(<MemoryRouter initialEntries={['/products']}><ProductsPage /></MemoryRouter>);
  expect(await screen.findByText('public address')).toBeInTheDocument();
});

test('the risk assessment has its own address, and asks before unsaved text is lost', async () => {
  render(<MemoryRouter initialEntries={['/products?product=p-1']}><ProductsPage /><Address /></MemoryRouter>);
  userEvent.click(await screen.findByRole('tab', { name: 'products.tabs.risks' }));
  expect(await screen.findByTestId('risks')).toHaveTextContent('p-1');
  expect(screen.getByTestId('address')).toHaveTextContent('?product=p-1&risks=1');

  userEvent.click(screen.getByTestId('risks')); // now there is unsaved text
  userEvent.click(screen.getByRole('tab', { name: 'products.tabs.risks' }));
  expect(confirmAction).not.toHaveBeenCalled(); // it is open already
  confirmAction.mockResolvedValueOnce(false);
  userEvent.click(screen.getByRole('tab', { name: 'products.tabs.advisories' }));
  await waitFor(() => expect(confirmAction).toHaveBeenCalledWith(expect.objectContaining({ message: 'products.unsavedRisks' })));
  expect(screen.getByTestId('risks')).toBeInTheDocument();

  confirmAction.mockResolvedValueOnce(true);
  userEvent.click(screen.getByRole('tab', { name: 'products.tabs.advisories' }));
  expect(await screen.findByTestId('panel')).toHaveTextContent('list');
  expect(screen.getByTestId('address')).toHaveTextContent('?product=p-1');
});
