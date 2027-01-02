import React from 'react';
import { MemoryRouter } from 'react-router-dom';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import '@testing-library/jest-dom';

import { ProductsPage } from './ProductsPage';
import { productsService, productPayload, supportNeedsJustification } from '../../services/productsService';
import { confirmAction } from '../../../../components/common/ConfirmDialog/confirmAction';

vi.mock('../../../../components/common/ConfirmDialog/confirmAction', () => ({ confirmAction: vi.fn(async () => true) }));

const mockShowError = vi.fn();
const mockShowSuccess = vi.fn();
const mockOpenArtifact = vi.fn();

vi.mock('../../../../hooks/useTranslation', () => ({
  useTranslation: () => ({
    t: (key, options) => (options ? `${key} ${JSON.stringify(options)}` : key),
  }),
}));
vi.mock('../../../../context/ToastContext', () => ({
  useToast: () => ({ showError: mockShowError, showSuccess: mockShowSuccess, showDeleted: mockShowSuccess }),
}));
vi.mock('../../../../context/DashboardContext/useDashboard', () => ({
  useDashboard: () => ({ openArtifact: mockOpenArtifact }),
}));
vi.mock('../../services/productsService', async () => {
  const actual = await vi.importActual('../../services/productsService');
  return {
    ...actual,
    productsService: {
      list: vi.fn(),
      get: vi.fn(),
      create: vi.fn(),
      update: vi.fn(),
      remove: vi.fn(),
      getRelease: vi.fn(),
      createRelease: vi.fn(),
      updateRelease: vi.fn(),
      removeRelease: vi.fn(),
      setProtection: vi.fn(),
      vulnerabilities: vi.fn(),
      checklist: vi.fn(),
      downloadReleaseVEX: vi.fn(),
      downloadCSAF: vi.fn(),
      downloadTechnicalFile: vi.fn(),
      searchArtifacts: vi.fn(),
      setProjects: vi.fn(),
      projectNames: vi.fn(),
      userInformation: vi.fn(async () => ({ points: [] })),
    },
  };
});

const product = {
  id: 'p-1', name: 'Gateway', category: 'important_class_i', support_period_months: 60,
  manufacturer: 'ACME', security_contact: '', release_count: 2, supported_release_count: 1, latest_version: '2.0',
};

const renderAt = (path) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <ProductsPage />
    </MemoryRouter>
  );

beforeEach(() => {
  vi.clearAllMocks();
  productsService.searchArtifacts.mockResolvedValue({ artifacts: [] });
});

describe('productsService helpers', () => {
  it('asks for a reason when support is shorter than five years', () => {
    expect(supportNeedsJustification(24)).toBe(true);
    expect(supportNeedsJustification(60)).toBe(false);
    expect(productPayload({ name: ' X ', support_period_months: '' })).toMatchObject({
      name: 'X', category: 'default', support_period_months: 60,
    });
  });
});

describe('ProductsPage', () => {
  it('lists products and creates one', async () => {
    productsService.list.mockResolvedValue({ products: [product] });
    productsService.create.mockResolvedValue({ ...product, id: 'p-2', name: 'Badge' });
    productsService.get.mockResolvedValue({ product: { ...product, id: 'p-2', name: 'Badge' }, releases: [] });
    renderAt('/products');

    expect(await screen.findByRole('button', { name: 'Gateway' })).toBeInTheDocument();
    expect(screen.getByText('products.category.important_class_i')).toBeInTheDocument();

    userEvent.click(screen.getByRole('button', { name: /products.create/ }));
    userEvent.type(screen.getByLabelText('products.fields.name'), 'Badge');
    // A short support period needs a justification before saving
    const months = screen.getByLabelText('products.fields.supportPeriod');
    userEvent.clear(months);
    userEvent.type(months, '12');
    expect(screen.getByRole('button', { name: 'products.dialog.save' })).toBeDisabled();
    userEvent.type(screen.getByLabelText('products.fields.supportJustification'), 'Single-season event badge');
    userEvent.click(screen.getByLabelText('products.memberStates.all'));
    userEvent.click(screen.getByLabelText('Germany'));
    userEvent.click(screen.getByRole('button', { name: 'products.dialog.save' }));

    await waitFor(() => expect(productsService.create).toHaveBeenCalled());
    expect(productsService.create.mock.calls[0][0].member_states).toHaveLength(26);
    expect(productsService.create.mock.calls[0][0].member_states).not.toContain('DE');
    expect(productsService.create.mock.calls[0][0]).toMatchObject({
      name: 'Badge', support_period_months: 12, support_justification: 'Single-season event badge',
    });
  });

  it('shows a product with its releases and flags a missing security contact', async () => {
    productsService.get.mockResolvedValue({
      product,
      releases: [
        { id: 'r-1', version: '2.0', status: 'released', released_at: '2026-09-01T00:00:00Z', support_until: '2031-09-01T00:00:00Z', support_status: 'supported', artifact_count: 2 },
        { id: 'r-0', version: '0.9', status: 'released', support_status: 'end_of_support', artifact_count: 1 },
      ],
    });
    renderAt('/products?product=p-1');

    expect(await screen.findByRole('heading', { name: 'Gateway' })).toBeInTheDocument();
    expect(screen.getByText('products.missingContact')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '2.0' })).toBeInTheDocument();
    expect(screen.getByText('products.endOfSupport')).toBeInTheDocument();
  });

  it('lists vulnerabilities per release and downloads a CSAF advisory', async () => {
    productsService.get.mockResolvedValue({ product, releases: [] });
    productsService.vulnerabilities.mockResolvedValue({
      vulnerabilities: [{
        vulnerability_id: 'CVE-2026-0001', severity: 'high', title: 'Overflow',
        releases: [
          { release_id: 'r-0', version: '1.0', status: 'under_investigation' },
          { release_id: 'r-1', version: '2.0', status: 'fixed' },
        ],
      }],
    });
    productsService.downloadCSAF.mockResolvedValue('x.json');
    renderAt('/products?product=p-1');

    userEvent.click(await screen.findByRole('tab', { name: 'products.tabs.vulnerabilities' }));
    expect(await screen.findByText('CVE-2026-0001')).toBeInTheDocument();
    expect(screen.getByText(/1.0: products.vulnStatus.under_investigation/)).toBeInTheDocument();
    userEvent.click(screen.getByRole('button', { name: /products.vulns.csaf/ }));
    await waitFor(() => expect(productsService.downloadCSAF).toHaveBeenCalledWith('p-1', 'CVE-2026-0001'));
    await waitFor(() => expect(screen.getByRole('button', { name: /products.vulns.csaf/ })).toBeEnabled());
  });

  it('lets an administrator lift the protection of a release with a reason, and restore it', async () => {
    const release = { id: 'r-1', version: '2.0', status: 'released', keep_until: '2036-12-28T00:00:00Z', protected: true };
    productsService.get.mockResolvedValue({ product, releases: [] });
    productsService.checklist.mockResolvedValue({ items: [] });
    productsService.getRelease.mockResolvedValueOnce({ release, artifacts: [] });
    productsService.getRelease.mockResolvedValue({
      release: { ...release, protected: false, protection_lifted_at: '2026-12-28T10:00:00Z', protection_lifted_by: 'anna', protection_lift_reason: 'Wrong file released' },
      artifacts: [],
    });
    productsService.setProtection.mockResolvedValue({});
    renderAt('/products?product=p-1&release=r-1');

    expect(await screen.findByText(/products.protection.active/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'products.delete' })).toBeDisabled();
    userEvent.click(screen.getByRole('button', { name: 'products.protection.lift' }));
    const confirm = screen.getByRole('button', { name: 'products.protection.confirm' });
    userEvent.type(screen.getByLabelText('products.protection.reason'), 'short');
    expect(confirm).toBeDisabled();
    userEvent.clear(screen.getByLabelText('products.protection.reason'));
    userEvent.type(screen.getByLabelText('products.protection.reason'), 'Wrong file released');
    userEvent.click(confirm);
    await waitFor(() => expect(productsService.setProtection).toHaveBeenCalledWith('p-1', 'r-1', { lifted: true, reason: 'Wrong file released' }));

    expect(await screen.findByText(/products.protection.lifted.*anna.*Wrong file released/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'products.delete' })).toBeEnabled();
    userEvent.click(screen.getByRole('button', { name: 'products.protection.restore' }));
    await waitFor(() => expect(productsService.setProtection).toHaveBeenCalledWith('p-1', 'r-1', { lifted: false }));
  });

  it('explains why a product with a protected release is not deleted', async () => {
    productsService.get.mockResolvedValue({ product, releases: [] });
    productsService.remove.mockRejectedValue(Object.assign(new Error('x'), { status: 409, data: { code: 'release_protected' } }));
    confirmAction.mockResolvedValue(true);
    renderAt('/products?product=p-1');
    userEvent.click(await screen.findByRole('button', { name: 'products.delete' }));
    await waitFor(() => expect(mockShowError).toHaveBeenCalledWith('products.errors.protected'));
  });

  it('shows a release with policy status, checklist and downloads', async () => {
    productsService.get.mockResolvedValue({ product, releases: [] });
    productsService.getRelease.mockResolvedValue({
      release: { id: 'r-1', version: '2.0', status: 'released' },
      decision: 'fail',
      artifacts: [{ id: 'a-1', name: 'fw', version: '2.0', repository_name: 'firmware', decision: 'fail', counts: { critical: 1 } }],
    });
    productsService.checklist.mockResolvedValue({
      items: [{ ref: 'Annex VII (8)', title: 'Software bill of materials', status: 'missing' }],
    });
    productsService.downloadTechnicalFile.mockRejectedValue(Object.assign(new Error('x'), { status: 403 }));
    renderAt('/products?product=p-1&release=r-1');

    expect(await screen.findByRole('heading', { name: 'Gateway 2.0' })).toBeInTheDocument();
    expect(screen.getAllByText('products.decision.fail')).toHaveLength(2);
    expect(await screen.findByText('Software bill of materials')).toBeInTheDocument();
    expect(screen.getByText('products.checklist.status.missing')).toBeInTheDocument();

    userEvent.click(screen.getByRole('button', { name: 'fw 2.0' }));
    expect(mockOpenArtifact).toHaveBeenCalledWith('a-1', 'firmware');

    userEvent.click(screen.getByRole('button', { name: /products.release.technicalFile/ }));
    await waitFor(() => expect(mockShowError).toHaveBeenCalledWith('products.errors.downloadForbidden'));
    await waitFor(() => expect(screen.getByRole('button', { name: /products.release.technicalFile/ })).toBeEnabled());
  });

  it('adds and removes the projects a product is made from', async () => {
    productsService.get.mockResolvedValue({ product, releases: [], projects: ['firmware'] });
    productsService.projectNames.mockResolvedValue(['portal']);
    productsService.setProjects.mockResolvedValueOnce({ projects: ['firmware', 'portal'] }).mockRejectedValueOnce({ status: 403 });
    renderAt('/products?product=p-1');
    userEvent.type(await screen.findByLabelText('products.projects.name'), 'portal');
    userEvent.click(screen.getByRole('button', { name: 'products.projects.add' }));
    await waitFor(() => expect(productsService.setProjects).toHaveBeenCalledWith('p-1', { add: ['portal'] }));
    expect(await screen.findByTitle('portal')).toBeInTheDocument();
    userEvent.click(screen.getAllByRole('button', { name: /products.projects.remove/ })[0]);
    expect(await screen.findByRole('alert')).toHaveTextContent('products.errors.forbidden');
    expect(productsService.setProjects).toHaveBeenLastCalledWith('p-1', { remove: ['firmware'] });
  });
});
