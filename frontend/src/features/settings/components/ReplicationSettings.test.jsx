import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import '@testing-library/jest-dom';

import ReplicationSettings from './ReplicationSettings';
import { api } from '../../../services/api';

let mockEntitlements;
let mockUser;
vi.mock('react-i18next', () => ({ useTranslation: () => ({ t: (key) => key, i18n: { language: 'en' } }) }));
vi.mock('../../../context/LicenseContext', () => ({ useLicense: () => ({ entitlements: mockEntitlements }) }));
vi.mock('../../../hooks/useCurrentUser', () => ({ useCurrentUser: () => mockUser }));
vi.mock('../../../context/ToastContext', () => ({ useToast: () => ({ showDeleted: vi.fn() }) }));
vi.mock('./CopyControl', () => ({ default: () => <div>copy control</div> }));
vi.mock('./DefaultZone', () => ({ default: () => null }));
vi.mock('./NodePlaceWarning', () => ({
  default: ({ nodes }) => <div>{nodes.map((n) => `${n.name} ${n.sameDisk} ${n.temporary}`).join()}</div>,
}));
vi.mock('../../../services/api', () => ({ api: { get: vi.fn(), put: vi.fn(), post: vi.fn(), delete: vi.fn() } }));

const plan = (available) => ({ features: { geo_replication: { available, licensed: available, required_plan: 'Enterprise' } } });

beforeEach(() => {
  vi.clearAllMocks();
  mockUser = { isSuperAdmin: true, loading: false };
  api.get.mockImplementation((path) => Promise.resolve(path.endsWith('/nodes') ? [] : {}));
});

describe('ReplicationSettings', () => {
  it('says why the nodes cannot be changed without the plan', async () => {
    mockEntitlements = plan(false);
    render(<ReplicationSettings />);
    expect(await screen.findByText('messages.planNeeded')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'buttons.addNode' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'buttons.addNode' })).toHaveAccessibleDescription('messages.planNeeded');
    expect(screen.getByText('copy control')).toBeInTheDocument();
  });

  it('tells the warning where the nodes are', async () => {
    mockEntitlements = plan(true);
    api.get.mockImplementation((path) => Promise.resolve(path.endsWith('/nodes')
      ? [{ id: 'n1', node_name: 'node1', node_path: '/app/storage/node1', node_type: 'local', is_active: true, is_healthy: true, same_disk: true, temporary: false }]
      : {}));
    render(<ReplicationSettings />);
    expect(await screen.findByText('node1 true false')).toBeInTheDocument();
  });

  it('offers no setting without an effect', async () => {
    mockEntitlements = plan(true);
    render(<ReplicationSettings />);
    await userEvent.click((await screen.findAllByRole('button', { name: 'buttons.addNode' }))[0]);
    expect(screen.queryByRole('spinbutton')).not.toBeInTheDocument();
    expect(screen.getAllByRole('combobox')).toHaveLength(1); // the type of the node
    expect(api.get).not.toHaveBeenCalledWith('/settings/replication/config');
  });

  it.each([
    [true, false],
    [false, true],
  ])('keeps a node with active %s and healthy %s as it is when it is edited', async (active, healthy) => {
    mockEntitlements = plan(true);
    const node = { id: 'n1', node_name: 'node1', node_path: '/mnt/a', node_type: 'local', priority: 7, is_active: active, is_healthy: healthy, storage_total_gb: 10 };
    api.get.mockImplementation((path) => Promise.resolve(path.endsWith('/nodes') ? [node] : {}));
    api.put.mockResolvedValue({});
    render(<ReplicationSettings />);
    await userEvent.click(await screen.findByTitle('nodes.tooltips.edit'));
    await userEvent.click(screen.getByRole('button', { name: 'buttons.updateNode' }));
    await waitFor(() => expect(api.put).toHaveBeenCalledWith('/settings/replication/nodes/n1',
      expect.objectContaining({ is_active: active, priority: 7, node_path: '/mnt/a' })));
  });

  it('shows the reason when a change is refused', async () => {
    mockEntitlements = plan(true);
    const node = { id: 'n1', node_name: 'node1', node_path: '/mnt/a', node_type: 'local', is_active: true };
    api.get.mockImplementation((path) => Promise.resolve(path.endsWith('/nodes') ? [node] : {}));
    api.put.mockRejectedValue(new Error('refused by the server'));
    render(<ReplicationSettings />);
    await userEvent.click(await screen.findByTitle('nodes.tooltips.edit'));
    await userEvent.click(screen.getByRole('button', { name: 'buttons.updateNode' }));
    expect(await screen.findByText('refused by the server')).toBeInTheDocument();
  });

  it('confirms a refresh, and not one that failed', async () => {
    mockEntitlements = plan(true);
    render(<ReplicationSettings />);
    await userEvent.click(await screen.findByRole('button', { name: 'buttons.refresh' }));
    expect(await screen.findByText('messages.refreshed')).toBeInTheDocument();
    expect(api.get).toHaveBeenCalledTimes(2);

    api.get.mockRejectedValue(new Error('down'));
    await userEvent.click(screen.getByRole('button', { name: 'buttons.refresh' }));
    await waitFor(() => expect(screen.getByText('Failed to load storage nodes: down')).toBeInTheDocument());
  });

  it('lets only platform administrators change the storage nodes', async () => {
    mockEntitlements = plan(true);
    const node = { id: 'n1', node_name: 'node1', node_path: '/app/storage/node1', node_type: 'local', priority: 1, is_active: true };
    api.get.mockImplementation((path) => Promise.resolve(path.endsWith('/nodes') ? [node] : {}));
    const changes = () => [screen.getByRole('button', { name: 'buttons.addNode' }), screen.getByTitle('nodes.tooltips.edit'), screen.getByTitle('nodes.tooltips.delete')];

    const { unmount } = render(<ReplicationSettings />);
    await screen.findByText('node1');
    changes().forEach((button) => expect(button).toBeEnabled());
    expect(screen.queryByText('nodes.platformOnly')).not.toBeInTheDocument();
    unmount();

    mockUser = { isSuperAdmin: false, loading: false };
    render(<ReplicationSettings />);
    await screen.findByText('node1');
    changes().forEach((button) => expect(button).toBeDisabled());
    expect(screen.getByText('nodes.platformOnly')).toBeInTheDocument();
    // What the organisation's administrator may still do
    expect(screen.getByTitle('nodes.tooltips.checkHealth')).toBeEnabled();
  });
});
