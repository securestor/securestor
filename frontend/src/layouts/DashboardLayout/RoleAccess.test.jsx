import React from 'react';
import { render, screen, fireEvent } from '@testing-library/react';
import '@testing-library/jest-dom';
import { Sidebar } from './Sidebar';
import { MainContent } from './MainContent';
import { useDashboard } from '../../context/DashboardContext';
import { currentUserAs, setTestUser } from '../../testUtils/currentUser';

vi.mock('../../hooks/useTranslation', () => ({ useTranslation: () => ({ t: (key) => key }) }));
vi.mock('../../context/DashboardContext', () => ({ useDashboard: vi.fn() }));
vi.mock('../../context/TenantContext', () => ({ useTenant: () => ({ tenantId: 't1', loading: false }) }));
vi.mock('../../context/LicenseContext', () => ({ useLicense: () => ({ entitlements: null, loading: false }) }));
vi.mock('../../features/licensing/screenEntitlements', () => ({
  evaluateScreen: () => ({ visible: true, state: 'available' }),
  resolveScreen: (id) => id,
  showPreviewFeatures: () => true,
}));
vi.mock('../../components/AuditLogs', () => ({ default: () => <p>audit logs screen</p> }));
vi.mock('../../components/UserManagementDashboard', () => ({ default: () => <p>users screen</p> }));

const dashboard = (activeTab) => ({
  activeTab, setActiveTab: vi.fn(), isSidebarOpen: true, setIsSidebarOpen: vi.fn(),
});

// Groups start collapsed; open every one to see its screens
const expandAll = () => {
  screen.queryAllByRole('button', { expanded: false }).forEach((b) => fireEvent.click(b));
};

describe('menus follow the role', () => {
  it('shows a viewer no administration, compliance or user management', () => {
    setTestUser(currentUserAs('viewer'));
    useDashboard.mockReturnValue(dashboard('overview'));
    render(<Sidebar />);
    expandAll();
    expect(screen.getByText('navigation.repositories')).toBeInTheDocument();
    expect(screen.getByText('auth:apiKeys.title')).toBeInTheDocument();
    expect(screen.queryByText('navigation.administration')).not.toBeInTheDocument();
    expect(screen.queryByText('navigation.governance')).not.toBeInTheDocument();
    expect(screen.queryByText('navigation.users')).not.toBeInTheDocument();
    expect(screen.queryByText('navigation.roles')).not.toBeInTheDocument();
  });

  it('shows a tenant admin user management and settings', () => {
    setTestUser(currentUserAs('admin'));
    useDashboard.mockReturnValue(dashboard('overview'));
    render(<Sidebar />);
    expandAll();
    expect(screen.getByText('navigation.users')).toBeInTheDocument();
    expect(screen.getByText('settings:title')).toBeInTheDocument();
    expect(screen.queryByText('navigation.licenseManagement')).not.toBeInTheDocument();
  });
});

describe('screens opened by URL follow the role', () => {
  it('tells a viewer who opens /users that their role does not include it', async () => {
    setTestUser(currentUserAs('viewer'));
    useDashboard.mockReturnValue({ ...dashboard('users'), selectedRepo: null });
    render(<MainContent />);
    expect(screen.getByRole('alert')).toHaveTextContent('access.deniedTitle');
    expect(screen.queryByText('users screen')).not.toBeInTheDocument();
  });

  it('opens the audit logs for an auditor', async () => {
    setTestUser(currentUserAs('auditor'));
    useDashboard.mockReturnValue({ ...dashboard('audit-logs'), selectedRepo: null });
    render(<MainContent />);
    expect(await screen.findByText('audit logs screen')).toBeInTheDocument();
  });
});
