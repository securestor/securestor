import React from 'react';
import { render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MainContent } from './MainContent';
import { useDashboard } from '../../context/DashboardContext';
import { useLicense } from '../../context/LicenseContext';
import { paidScreen } from '../../extension';
import { currentUserAs, setTestUser } from '../../testUtils/currentUser';

jest.mock('../../hooks/useTranslation', () => ({ useTranslation: () => ({ t: (key) => key }) }));
jest.mock('../../context/DashboardContext', () => ({ useDashboard: jest.fn() }));
jest.mock('../../context/TenantContext', () => ({ useTenant: () => ({ tenantId: 't1', loading: false }) }));
jest.mock('../../context/LicenseContext', () => ({ useLicense: jest.fn() }));
jest.mock('../../extension', () => ({ paidScreen: jest.fn(), signInForm: () => null }));

const open = (activeTab, bundles) => {
  setTestUser(currentUserAs('admin'));
  useDashboard.mockReturnValue({ activeTab, setActiveTab: jest.fn(), selectedRepo: null });
  useLicense.mockReturnValue({ entitlements: { features: { air_gapped_mode: { required_plan: 'Enterprise', ...bundles } } }, loading: false });
  render(<MainContent />);
};
const Bundles = () => <p>bundles screen</p>;

describe('paid screens', () => {
  const installed = (id) => (id === 'air-gapped-mode' ? { Component: Bundles, className: 'p-6' } : null);

  it('opens an added screen, also under its older ID', async () => {
    paidScreen.mockImplementation(installed);
    open('enterprise-air-gapped', { available: true, licensed: true });
    expect(await screen.findByText('bundles screen')).toBeInTheDocument();
    expect(screen.getByRole('main')).toHaveClass('p-6');
  });

  it('shows the upgrade notice without the plan', () => {
    paidScreen.mockImplementation(installed);
    open('air-gapped-mode', { available: false, licensed: false });
    expect(screen.getByRole('status')).toHaveTextContent('included in the Enterprise plan');
    expect(screen.queryByText('bundles screen')).not.toBeInTheDocument();
  });

  it('says so when the plan includes a screen this frontend does not contain', () => {
    paidScreen.mockReturnValue(null);
    open('air-gapped-mode', { available: true, licensed: true });
    expect(screen.getByRole('status')).toHaveTextContent('does not contain it. Switch to the Enterprise image');
  });
});
