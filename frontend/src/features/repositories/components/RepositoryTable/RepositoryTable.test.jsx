import React from 'react';
import { render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';

import { RepositoryTable } from './RepositoryTable';

const mock = vi.hoisted(() => ({ dashboard: {} }));
vi.mock('../../../../context/DashboardContext', () => ({ useDashboard: () => mock.dashboard }));
vi.mock('../../../../context/ToastContext', () => ({ useToast: () => ({}) }));
vi.mock('../../../../hooks/useTranslation', () => ({ useTranslation: () => ({ t: (key) => key }) }));
vi.mock('../../../../hooks/useCurrentUser', () => ({ useCurrentUser: () => ({ can: () => true }) }));
vi.mock('../../../../components/modals', () => ({ CreateRepositoryModal: () => null }));
vi.mock('./RepositoryRow', () => ({ RepositoryRow: ({ repo }) => <tr><td>{repo.name}</td></tr> }));

const show = (dashboard) => {
  mock.dashboard = { searchTerm: '', repositories: [], repositoriesLoading: false, fetchRepositories: vi.fn(), ...dashboard };
  render(<RepositoryTable />);
};

test('says that it is loading while there is nothing to show', () => {
  show({ repositoriesLoading: true });
  expect(screen.getByText('loading')).toBeInTheDocument();
});

test('keeps the list while it is loaded again', () => {
  show({ repositoriesLoading: true, repositories: [{ id: 'r1', name: 'harmony', type: 'generic' }] });
  expect(screen.getByText('harmony')).toBeInTheDocument();
  expect(screen.queryByText('loading')).not.toBeInTheDocument();
});
