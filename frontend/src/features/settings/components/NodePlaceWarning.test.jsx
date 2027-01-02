import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import '@testing-library/jest-dom';

import NodePlaceWarning from './NodePlaceWarning';
import { copiesService } from '../copiesService';
import { confirmAction } from '../../../components/common/ConfirmDialog/confirmAction';

const mockShowError = vi.fn();
vi.mock('../../../hooks/useTranslation', () => ({
  useTranslation: () => ({ t: (key, options) => (options ? `${key} ${options.names}` : key) }),
}));
vi.mock('../../../context/ToastContext', () => ({ useToast: () => ({ showError: mockShowError, showSuccess: vi.fn() }) }));
vi.mock('../../../components/common/ConfirmDialog/confirmAction', () => ({ confirmAction: vi.fn() }));
vi.mock('../copiesService', () => ({ copiesService: { setEnabled: vi.fn(), recall: vi.fn() } }));

const node = (name, extra) => ({ name, isActive: true, sameDisk: false, temporary: false, ...extra });

beforeEach(() => {
  vi.clearAllMocks();
  confirmAction.mockResolvedValue(true);
  copiesService.setEnabled.mockResolvedValue({});
  copiesService.recall.mockResolvedValue({});
});

describe('NodePlaceWarning', () => {
  it('says nothing about nodes elsewhere or switched off', () => {
    const { container } = render(<NodePlaceWarning nodes={[node('nas'), node('node1', { sameDisk: true, isActive: false })]} />);
    expect(container).toBeEmptyDOMElement();
  });

  it('names the nodes, and keeps the copies when another node is useful', () => {
    render(<NodePlaceWarning nodes={[node('nas'), node('node1', { sameDisk: true }), node('node2', { temporary: true })]} />);
    expect(screen.getByText('place.sameDisk node1')).toBeInTheDocument();
    expect(screen.getByText('place.temporary node2')).toBeInTheDocument();
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
  });

  it('asks, then stops copying before it removes the copies', async () => {
    const onChanged = vi.fn();
    render(<NodePlaceWarning nodes={[node('node1', { sameDisk: true })]} onChanged={onChanged} />);
    confirmAction.mockResolvedValueOnce(false);
    await userEvent.click(screen.getByRole('button'));
    expect(copiesService.setEnabled).not.toHaveBeenCalled();

    await userEvent.click(screen.getByRole('button'));
    await waitFor(() => expect(onChanged).toHaveBeenCalled());
    expect(copiesService.setEnabled).toHaveBeenCalledWith(false);
    expect(copiesService.setEnabled.mock.invocationCallOrder[0]).toBeLessThan(copiesService.recall.mock.invocationCallOrder[0]);
  });

  it('removes nothing when copying cannot be turned off', async () => {
    copiesService.setEnabled.mockRejectedValue(new Error('forbidden'));
    render(<NodePlaceWarning nodes={[node('node1', { sameDisk: true })]} />);
    await userEvent.click(screen.getByRole('button'));
    await waitFor(() => expect(mockShowError).toHaveBeenCalledWith('forbidden'));
    expect(copiesService.recall).not.toHaveBeenCalled();
  });
});
