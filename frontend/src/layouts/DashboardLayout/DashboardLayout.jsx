import React from 'react';
import { useDashboard } from '../../context/DashboardContext';
import { Header } from './Header';
import { Sidebar } from './Sidebar';
import { MainContent } from './MainContent';
import { LicenseStatusBanner } from '../../components/license/LicenseStatusBanner';
import { useCurrentUser } from '../../hooks/useCurrentUser';

export const DashboardLayout = () => {
  const { setActiveTab } = useDashboard();
  const { isSuperAdmin } = useCurrentUser();

  return (
    <div className="min-h-screen bg-gray-50">
      <Header />
      <LicenseStatusBanner isSuperAdmin={isSuperAdmin} onOpenLicense={() => setActiveTab('license-management')} />
      <div className="flex relative">
        <Sidebar />
        <MainContent />
      </div>
    </div>
  );
};