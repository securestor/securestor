import React from 'react';
import { render, screen, fireEvent } from '@testing-library/react';
import '@testing-library/jest-dom';

import ArtifactViews from './ArtifactViews';
import { menuItemOf, NAV_ITEMS } from '../../../constants/navigation';

const mockSetActiveTab = vi.fn();
vi.mock('../../../hooks/useTranslation', () => ({ useTranslation: () => ({ t: (key) => key }) }));
vi.mock('../../../context/DashboardContext/useDashboard', () => ({
  useDashboard: () => ({ activeTab: 'builds', setActiveTab: mockSetActiveTab }),
}));

it('switches between artifacts and builds', () => {
  render(<ArtifactViews />);
  expect(screen.getByRole('button', { name: 'views.builds' })).toHaveAttribute('aria-current', 'page');
  const artifacts = screen.getByRole('button', { name: 'views.artifacts' });
  expect(artifacts).not.toHaveAttribute('aria-current');
  fireEvent.click(artifacts);
  expect(mockSetActiveTab).toHaveBeenCalledWith('artifacts');
});

it('keeps Artifacts marked in the menu while builds are open', () => {
  expect(NAV_ITEMS.some((item) => item.id === 'builds')).toBe(false);
  expect(menuItemOf('builds')).toBe('artifacts');
  expect(menuItemOf('lifecycles')).toBe('lifecycles');
});
