import React from 'react';
import { MemoryRouter } from 'react-router-dom';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import '@testing-library/jest-dom';

import CopyControl from './CopyControl';
import RepositoryCopiesPanel from '../../repositories/components/RepositoryCopiesPanel';
import { copiesService } from '../copiesService';
import { confirmAction } from '../../../components/common/ConfirmDialog/confirmAction';

const mockShowError = vi.fn();
const mockShowSuccess = vi.fn();
vi.mock('../../../hooks/useTranslation', () => ({
  useTranslation: () => ({ t: (key, options) => (options ? `${key} ${JSON.stringify(options)}` : key) }),
}));
vi.mock('../../../context/ToastContext', () => ({ useToast: () => ({ showError: mockShowError, showSuccess: mockShowSuccess }) }));
vi.mock('../../../components/common/ConfirmDialog/confirmAction', () => ({ confirmAction: vi.fn() }));
vi.mock('../copiesService', () => ({
  copiesService: Object.fromEntries(['get', 'setEnabled', 'getRepository', 'setPolicy', 'recalls', 'recall', 'cancel', 'downloadReceipt'].map((k) => [k, vi.fn()])),
}));

const target = { node_id: 'n1', name: 'nas', location: '/mnt/nas', done: true, files_removed: 4, older_versions_removed: 0, older_versions: 'none' };

beforeEach(() => {
  vi.clearAllMocks();
  confirmAction.mockResolvedValue(true);
  copiesService.get.mockResolvedValue({ enabled: true, never: [{ id: 'r1', name: 'secret' }] });
  copiesService.setEnabled.mockImplementation((enabled) => Promise.resolve({ enabled, never: [] }));
  copiesService.recalls.mockResolvedValue({ recalls: [] });
  copiesService.recall.mockResolvedValue({});
});

const renderControl = () => render(<MemoryRouter><CopyControl /></MemoryRouter>);

describe('CopyControl', () => {
  it('asks before copying is turned off, then allows a recall', async () => {
    renderControl();
    const box = await screen.findByRole('checkbox');
    expect(screen.getByRole('link', { name: 'secret' })).toHaveAttribute('href', '/repositories/secret?view=copies');
    expect(screen.getByRole('button', { name: 'copies.recallButton' })).toBeDisabled();

    confirmAction.mockResolvedValueOnce(false);
    await userEvent.click(box);
    expect(copiesService.setEnabled).not.toHaveBeenCalled();

    await userEvent.click(box);
    await waitFor(() => expect(copiesService.setEnabled).toHaveBeenCalledWith(false));
    await waitFor(() => expect(screen.getByRole('button', { name: 'copies.recallButton' })).toBeEnabled());
    await userEvent.click(screen.getByRole('button', { name: 'copies.recallButton' }));
    await waitFor(() => expect(copiesService.recall).toHaveBeenCalledWith(undefined));
  });

  it('shows why the switch was refused', async () => {
    copiesService.get.mockResolvedValue({ enabled: false, never: [] });
    copiesService.setEnabled.mockRejectedValue(new Error('copies are being recalled'));
    renderControl();
    await userEvent.click(await screen.findByRole('checkbox'));
    await waitFor(() => expect(mockShowError).toHaveBeenCalledWith('copies are being recalled'));
    expect(screen.getByRole('checkbox')).not.toBeChecked();
  });

  it('shows what a recall waits for, and its receipt afterwards', async () => {
    copiesService.get.mockResolvedValue({ enabled: false, never: [] });
    copiesService.recalls.mockResolvedValue({ recalls: [
      { id: 'a', state: 'open', waiting_for: 'nas', created_at: '2026-01-02T00:00:00Z', targets: [{ ...target, done: false, error: 'not mounted' }] },
      { id: 'b', state: 'done', has_receipt: true, created_at: '2026-01-01T00:00:00Z', targets: [{ ...target, older_versions: 'not_checked' }] },
    ] });
    renderControl();
    expect(await screen.findByText('not mounted')).toBeInTheDocument();
    expect(screen.getByText('copies.waiting {"what":"nas"}')).toBeInTheDocument();
    expect(screen.getByText('copies.versionsUnknown')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'copies.recallButton' })).toBeDisabled();
    await userEvent.click(screen.getByRole('button', { name: 'copies.receipt' }));
    expect(copiesService.downloadReceipt).toHaveBeenCalledWith('b');
    await waitFor(() => expect(screen.getByRole('button', { name: 'copies.cancel' })).toBeEnabled());
    await userEvent.click(screen.getByRole('button', { name: 'copies.cancel' }));
    await waitFor(() => expect(copiesService.cancel).toHaveBeenCalledWith('a'));
  });
});

describe('RepositoryCopiesPanel', () => {
  it('sets a repository to never be copied and recalls only its copies', async () => {
    copiesService.getRepository.mockResolvedValue({ policy: 'inherit', tenant_enabled: true, copied: true });
    copiesService.setPolicy.mockResolvedValue({ policy: 'never', tenant_enabled: true, copied: false });
    render(<RepositoryCopiesPanel repository={{ id: 'r1', name: 'secret' }} />);
    expect(await screen.findByText('copies.inheritOn')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('radio', { name: /copies.neverPolicy/ }));
    expect(copiesService.setPolicy).toHaveBeenCalledWith('r1', 'never');
    await waitFor(() => expect(screen.getByRole('button', { name: 'copies.recallButton' })).toBeEnabled());
    await userEvent.click(screen.getByRole('button', { name: 'copies.recallButton' }));
    await waitFor(() => expect(copiesService.recall).toHaveBeenCalledWith('r1'));
  });

  it('leaves recalls to administrators', async () => {
    copiesService.getRepository.mockResolvedValue({ policy: 'never', tenant_enabled: true, copied: false });
    copiesService.recalls.mockRejectedValue(Object.assign(new Error('no'), { status: 403 }));
    render(<RepositoryCopiesPanel repository={{ id: 'r1', name: 'secret' }} />);
    expect(await screen.findByText('copies.adminRecall')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'copies.recallButton' })).not.toBeInTheDocument();
  });
});
