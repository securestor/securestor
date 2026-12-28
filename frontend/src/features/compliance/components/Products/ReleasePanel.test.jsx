import React from 'react';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import '@testing-library/jest-dom';
import { MemoryRouter } from 'react-router-dom';

import { ProductsPage } from './ProductsPage';
import { productsService } from '../../services/productsService';

vi.mock('../../../../hooks/useTranslation', () => ({
  useTranslation: () => ({ t: (key, options) => (options?.item ? `${key} ${options.item}` : key) }),
}));
vi.mock('../../../../context/ToastContext', () => ({ useToast: () => ({ showError: vi.fn(), showSuccess: vi.fn() }) }));
vi.mock('../../../../context/DashboardContext/useDashboard', () => ({ useDashboard: () => ({ openArtifact: vi.fn() }) }));
vi.mock('../../../access/IfAllowed', () => ({ IfAllowed: ({ children }) => children }));
vi.mock('../../services/productsService', async () => {
  const actual = await vi.importActual('../../services/productsService');
  return { ...actual, productsService: { get: vi.fn(), getRelease: vi.fn(), checklist: vi.fn() } };
});
vi.mock('../../../../extension', () => ({
  paidPanel: (place) => (place === 'release-technical-files' ? ({ adding }) => <p>panel: {adding || 'nothing'}</p> : null),
}));

it('tells the panel which document the checklist asks for', async () => {
  productsService.get.mockResolvedValue({ product: { id: 'p-1', name: 'Gateway' }, releases: [] });
  productsService.getRelease.mockResolvedValue({ release: { id: 'r-1', version: '2.0', status: 'released' }, artifacts: [] });
  productsService.checklist.mockResolvedValue({
    items: [
      { ref: 'Annex VII (3)', title: 'Risk assessment', status: 'manufacturer', document: 'risk_assessment' },
      { ref: 'Annex VII (2)(a)', title: 'Architecture', status: 'included', document: 'architecture' },
      { ref: 'Annex VII (8)', title: 'SBOM', status: 'missing' },
    ],
  });
  render(<MemoryRouter initialEntries={['/products?product=p-1&release=r-1']}><ProductsPage /></MemoryRouter>);
  expect(await screen.findByText('panel: nothing')).toBeInTheDocument();
  const add = await screen.findAllByRole('button', { name: /products.checklist.addFor/ });
  expect(add).toHaveLength(1);
  userEvent.click(add[0]);
  expect(await screen.findByText('panel: risk_assessment')).toBeInTheDocument();
});
