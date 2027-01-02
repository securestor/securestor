import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import '@testing-library/jest-dom';

import ReplicationSettings from './ReplicationSettings';
import { api } from '../../../services/api';

let mockEntitlements;
vi.mock('react-i18next', () => ({ useTranslation: () => ({ t: (key) => key }) }));
vi.mock('../../../context/LicenseContext', () => ({ useLicense: () => ({ entitlements: mockEntitlements }) }));
vi.mock('../../../context/ToastContext', () => ({ useToast: () => ({ showDeleted: vi.fn() }) }));
vi.mock('./CopyControl', () => ({ default: () => <div>copy control</div> }));
vi.mock('./DefaultZone', () => ({ default: () => null }));
vi.mock('./NodePlaceWarning', () => ({
  default: ({ nodes }) => <div>{nodes.map((n) => `${n.name} ${n.sameDisk} ${n.temporary}`).join()}</div>,
}));
vi.mock('../../../services/api', () => ({ api: { get: vi.fn(), put: vi.fn(), post: vi.fn(), delete: vi.fn() } }));

const plan = (available) => ({ features: { geo_replication: { available, licensed: available, required_plan: 'Enterprise' } } });

beforeEach(() => {
  api.get.mockImplementation((path) => Promise.resolve(path.endsWith('/nodes') ? [] : { default_quorum_size: 2 }));
});

describe('ReplicationSettings', () => {
  it('says why the settings cannot be changed without the plan', async () => {
    mockEntitlements = plan(false);
    render(<ReplicationSettings />);
    expect(await screen.findByText('messages.planNeeded')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'buttons.saveConfiguration' })).toBeDisabled();
    expect(screen.getByRole('combobox')).toBeDisabled();
    expect(screen.getByText('copy control')).toBeInTheDocument();
  });

  it('tells the warning where the nodes are', async () => {
    mockEntitlements = plan(true);
    api.get.mockImplementation((path) => Promise.resolve(path.endsWith('/nodes')
      ? [{ id: 'n1', node_name: 'node1', node_path: '/app/storage/node1', node_type: 'local', is_active: true, is_healthy: true, same_disk: true, temporary: false }]
      : { default_quorum_size: 2 }));
    render(<ReplicationSettings />);
    expect(await screen.findByText('node1 true false')).toBeInTheDocument();
  });

  it('shows the reason when saving is refused, and leaves the copy switch alone', async () => {
    mockEntitlements = plan(true);
    api.put.mockRejectedValue(new Error('refused by the server'));
    render(<ReplicationSettings />);
    await userEvent.click(await screen.findByRole('button', { name: 'buttons.saveConfiguration' }));
    expect(await screen.findByText('refused by the server')).toBeInTheDocument();
    expect(api.put.mock.calls[0][1]).not.toHaveProperty('enable_replication_default');
  });

  it('confirms a refresh, and not one that failed', async () => {
    mockEntitlements = plan(true);
    render(<ReplicationSettings />);
    await userEvent.click(await screen.findByRole('button', { name: 'buttons.refresh' }));
    expect(await screen.findByText('messages.refreshed')).toBeInTheDocument();
    expect(api.get).toHaveBeenCalledTimes(4);

    api.get.mockRejectedValue(new Error('down'));
    await userEvent.click(screen.getByRole('button', { name: 'buttons.refresh' }));
    await waitFor(() => expect(screen.queryByText('Failed to load storage nodes: down') || screen.queryByText('messages.loadError')).toBeInTheDocument());
  });
});
