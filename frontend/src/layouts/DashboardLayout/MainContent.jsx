import React, { Suspense, lazy } from 'react';
import { useDashboard } from '../../context/DashboardContext';
import { useTenant } from '../../context/TenantContext';
import { useTranslation } from '../../hooks/useTranslation';
import { DashboardOverview } from '../../features/dashboard/components/DashboardOverview';
import { SearchBar } from '../../features/repositories/components/SearchBar';
import { RepositoryTable } from '../../features/repositories/components/RepositoryTable';
import { useLicense } from '../../context/LicenseContext';
import { evaluateScreen, resolveScreen, showPreviewFeatures } from '../../features/licensing/screenEntitlements';
import { paidScreen } from '../../extension';
import { UpgradeNotice, ViewOnlyBanner } from '../../components/license/UpgradeNotice';
import { useCurrentUser } from '../../hooks/useCurrentUser';
import { ACCESS, screenRequirement } from '../../features/access/screenAccess';

// Every screen but the landing ones is its own chunk, loaded when first
// opened: the Monaco editor and the chart libraries stay out of the first load.
const ArtifactViews = lazy(() => import('../../features/artifacts/components/ArtifactViews'));
const BuildsPage = lazy(() => import('../../features/builds/components/BuildsPage'));
const CITrustPolicies = lazy(() => import('../../features/builds/components/CITrustPolicies'));
const LifecyclesPage = lazy(() => import('../../features/lifecycles/components/LifecyclesPage'));
const RepositoryArtifactsView = lazy(() => import('../../features/repositories/components/RepositoryArtifactsView').then((m) => ({ default: m.RepositoryArtifactsView })));
const ArtifactsManagement = lazy(() => import('../../features/artifacts').then((m) => ({ default: m.ArtifactsManagement })));
const ArtifactVersionPage = lazy(() => import('../../features/artifacts/components/ArtifactVersionPage').then((m) => ({ default: m.ArtifactVersionPage })));
const SecurityScanPage = lazy(() => import('../../features/security/components/SecurityScanPage').then((m) => ({ default: m.SecurityScanPage })));
const FindingsPage = lazy(() => import('../../features/security/components/FindingsPage').then((m) => ({ default: m.FindingsPage })));
const ComplianceDashboardView = lazy(() => import('../../features/compliance/components/ComplianceDashboardView'));
const DataRetentionPolicies = lazy(() => import('../../features/compliance/components/DataRetentionPolicies'));
const LegalHoldsManagement = lazy(() => import('../../features/compliance/components/LegalHoldsManagement'));
const DataErasureRequests = lazy(() => import('../../features/compliance/components/DataErasureRequests'));
const ProductsPage = lazy(() => import('../../features/compliance/components/Products').then((m) => ({ default: m.ProductsPage })));
const ComplianceAuditLogs = lazy(() => import('../../features/compliance/components/ComplianceAuditLogs'));
const SchedulerManagement = lazy(() => import('../../features/compliance/components/SchedulerManagement'));
const UserManagementDashboard = lazy(() => import('../../components/UserManagementDashboard'));
const RoleManagement = lazy(() => import('../../components/RoleManagement'));
const APIKeyManagement = lazy(() => import('../../components/APIKeyManagement'));
const UserProfile = lazy(() => import('../../components/UserProfile'));
const TenantSettings = lazy(() => import('../../features/tenant-settings/TenantSettings'));
const MFASettingsDashboard = lazy(() => import('../../components/MFASettingsDashboard'));
const SSOConfiguration = lazy(() => import('../../components/admin/SSOConfiguration'));
const AuditLogs = lazy(() => import('../../components/AuditLogs'));
const ReplicationSettings = lazy(() => import('../../features/settings/components/ReplicationSettings'));
const CacheManagement = lazy(() => import('../../features/cache/CacheManagement'));
const SecurityToolsManagement = lazy(() => import('../../features/security-tools/SecurityToolsManagement').then((m) => ({ default: m.SecurityToolsManagement })));
const EncryptionPolicyManagement = lazy(() => import('../../components/security/EncryptionPolicyManagement').then((m) => ({ default: m.EncryptionPolicyManagement })));
const ArtifactSigningManagement = lazy(() => import('../../components/security/ArtifactSigningManagement').then((m) => ({ default: m.ArtifactSigningManagement })));
const SovereignDeploymentConfiguration = lazy(() => import('../../components/governance/SovereignDeploymentConfiguration'));
const PLATFORM_SCREENS = {
  'super-admin-overview': lazy(() => import('../../features/platform/PlatformOverview')),
  'super-admin-tenants': lazy(() => import('../../features/platform/PlatformTenants')),
  'super-admin-security': lazy(() => import('../../features/platform/PlatformSecurity')),
  'super-admin-infrastructure': lazy(() => import('../../features/platform/PlatformInfrastructure')),
  'super-admin-storage': lazy(() => import('../../features/platform/PlatformStorage')),
  'super-admin-audit': lazy(() => import('../../features/platform/PlatformAudit')),
  'license-management': lazy(() => import('../../features/platform/LicensePage')),
  'usage-dashboard': lazy(() => import('../../features/platform/UsagePage')),
};
// Usage replaced the billing page, which never had content; old links open it.
PLATFORM_SCREENS['super-admin-billing'] = PLATFORM_SCREENS['usage-dashboard'];

// MainContent applies the license to the active screen, using the same
// entitlements the API enforces: locked screens show what the plan adds,
// view-only screens get a banner, preview screens are hidden.
// NoAccess answers a screen the user's roles do not cover, e.g. a link or
// bookmark from someone with more access.
const NoAccess = () => {
  const { t } = useTranslation('common');
  return (
    <main className="flex-1 p-6 w-full min-w-0">
      <div className="max-w-xl rounded-lg border border-amber-200 bg-amber-50 p-6" role="alert">
        <h2 className="text-lg font-semibold text-amber-900">{t('access.deniedTitle')}</h2>
        <p className="mt-2 text-sm text-amber-800">{t('access.deniedBody')}</p>
      </div>
    </main>
  );
};

export const MainContent = () => {
  const { activeTab, setActiveTab } = useDashboard();
  const { entitlements, loading } = useLicense();
  const { isSuperAdmin, loading: userLoading, canOpenScreen } = useCurrentUser();
  const screen = evaluateScreen(activeTab, entitlements, {
    showPreview: showPreviewFeatures(),
    loading,
    installed: Boolean(paidScreen(resolveScreen(activeTab))),
  });
  const openLicense = () => setActiveTab('license-management');

  // Role check first: a screen the roles do not cover is not shown at all,
  // whatever the license says.
  if (screenRequirement(activeTab) !== ACCESS.READ) {
    if (userLoading) {
      return <main className="flex-1 p-6 w-full min-w-0 text-gray-600" aria-busy="true">Loading...</main>;
    }
    if (!canOpenScreen(activeTab)) {
      return <NoAccess />;
    }
  }

  if (!screen.visible) {
    return (
      <main className="flex-1 p-6 w-full min-w-0">
        <p className="text-sm text-gray-600 dark:text-gray-300">This screen is not available in this release.</p>
      </main>
    );
  }
  if (screen.state === 'loading') {
    return <main className="flex-1 p-6 w-full min-w-0 text-gray-600" aria-busy="true">Loading...</main>;
  }
  if (screen.state === 'locked') {
    return (
      <main className="flex-1 p-6 w-full min-w-0">
        <UpgradeNotice
          featureName={screen.featureName}
          requiredPlan={screen.requiredPlan}
          notInstalled={screen.notInstalled}
          isSuperAdmin={isSuperAdmin}
          onOpenLicense={openLicense}
        />
      </main>
    );
  }
  if (screen.state === 'view-only') {
    return (
      <div className="flex-1 w-full min-w-0 flex flex-col">
        <div className="px-3 sm:px-4 lg:px-6 pt-4">
          <ViewOnlyBanner featureName={screen.featureName} requiredPlan={screen.requiredPlan} readOnlyLicense={screen.readOnlyLicense} unverifiedLicense={screen.unverifiedLicense} />
        </div>
        <LazyScreen />
      </div>
    );
  }
  return <LazyScreen />;
};

const ScreenLoading = () => (
  <main className="flex-1 p-6 w-full min-w-0 text-gray-600 dark:text-gray-300" aria-busy="true">Loading...</main>
);

const LazyScreen = () => (
  <Suspense fallback={<ScreenLoading />}>
    <ScreenContent />
  </Suspense>
);

const ScreenContent = () => {
  const { t } = useTranslation('repositories');
  const {
    activeTab,
    setActiveTab,
    selectedRepo,
    setSelectedRepo,
    selectedRepoName,
    selectedArtifactId,
    repositoriesLoaded,
    repositoriesError,
  } = useDashboard();
  const { tenantId, loading: tenantLoading } = useTenant();

  // Show overview dashboard when overview tab is active
  if (activeTab === 'overview') {
    return (
      <main className="flex-1 p-3 sm:p-4 lg:p-6 w-full min-w-0">
        <DashboardOverview />
      </main>
    );
  }

  // An artifact version opened from a repository (/repositories/:repo/artifacts/:id)
  // or from the artifacts list (/artifacts/:id)
  if (selectedArtifactId) {
    return (
      <main className="flex-1 w-full min-w-0">
        <ArtifactVersionPage key={selectedArtifactId} artifactId={selectedArtifactId} />
      </main>
    );
  }

  // One repository's artifacts (/repositories/:repo)
  if (activeTab === 'repositories' && selectedRepoName) {
    if (!selectedRepo) {
      const notFound = repositoriesLoaded && !repositoriesError;
      return (
        <main className="flex-1 p-3 sm:p-4 lg:p-6 w-full min-w-0">
          {notFound || repositoriesError ? (
            <div className="max-w-xl rounded-lg border border-red-200 bg-red-50 p-6">
              <h1 className="text-lg font-semibold text-red-800">
                {notFound ? t('notFound.title', { defaultValue: 'Repository not found' }) : repositoriesError}
              </h1>
              {notFound && (
                <p className="mt-2 text-sm text-red-700">
                  {t('notFound.body', {
                    name: selectedRepoName,
                    defaultValue: 'No repository named "{{name}}" exists in this tenant, or you can\'t access it.',
                  })}
                </p>
              )}
              <button
                type="button"
                onClick={() => setSelectedRepo(null)}
                className="mt-4 rounded-lg border border-red-300 bg-white px-3 py-2 text-sm font-medium text-red-800 hover:bg-red-100"
              >
                {t('notFound.back', { defaultValue: 'Back to repositories' })}
              </button>
            </div>
          ) : (
            <p className="text-gray-600" aria-busy="true">{t('common:status.loading', { defaultValue: 'Loading…' })}</p>
          )}
        </main>
      );
    }
    return (
      <main className="flex-1 p-3 sm:p-4 lg:p-6 w-full min-w-0">
        <RepositoryArtifactsView
          key={selectedRepo.id}
          repository={selectedRepo}
          onBack={() => setSelectedRepo(null)}
        />
      </main>
    );
  }

  // Show artifacts screen when artifacts tab is active
  if (activeTab === 'artifacts') {
    return (
      <main className="flex-1 w-full min-w-0">
        <ArtifactViews />
        <ArtifactsManagement />
      </main>
    );
  }

  // Findings across all artifacts, grouped by CVE, and risk waivers
  if (activeTab === 'findings') {
    return (
      <main className="flex-1 w-full min-w-0">
        <FindingsPage />
      </main>
    );
  }

  // CRA products, releases, VEX/CSAF and the technical file
  if (activeTab === 'products') {
    return (
      <main className="flex-1 w-full min-w-0">
        <ProductsPage />
      </main>
    );
  }

  // Show security scan page when security-scan tab is active
  if (activeTab === 'security-scan') {
    return (
      <main className="flex-1 w-full min-w-0">
        <SecurityScanPage />
      </main>
    );
  }

  // Show security tools management when security-tools tab is active
  if (activeTab === 'security-tools') {
    return (
      <main className="flex-1 w-full min-w-0">
        <SecurityToolsManagement />
      </main>
    );
  }

  // Show cache management when cache tab is active
  if (activeTab === 'cache') {
    return (
      <main className="flex-1 w-full min-w-0">
        <CacheManagement />
      </main>
    );
  }

  // Show Compliance Dashboard ('compliance' is its older tab ID)
  if (activeTab === 'compliance-dashboard' || activeTab === 'compliance') {
    return (
      <main className="flex-1 w-full min-w-0">
        <ComplianceDashboardView />
      </main>
    );
  }

  // Show Data Retention Policies when data-retention tab is active
  if (activeTab === 'data-retention') {
    return (
      <main className="flex-1 w-full min-w-0">
        <DataRetentionPolicies />
      </main>
    );
  }

  // Show Legal Holds when legal-holds tab is active
  if (activeTab === 'legal-holds') {
    return (
      <main className="flex-1 w-full min-w-0">
        <LegalHoldsManagement />
      </main>
    );
  }

  // Show Data Erasure Requests when data-erasure tab is active
  if (activeTab === 'data-erasure') {
    return (
      <main className="flex-1 w-full min-w-0">
        <DataErasureRequests />
      </main>
    );
  }

  // Show Compliance Audit Logs when compliance-audit tab is active
  if (activeTab === 'compliance-audit') {
    return (
      <main className="flex-1 w-full min-w-0">
        <ComplianceAuditLogs />
      </main>
    );
  }

  // Show Automation Scheduler when automation-scheduler tab is active
  if (activeTab === 'automation-scheduler') {
    return (
      <main className="flex-1 w-full min-w-0 p-6">
        <SchedulerManagement />
      </main>
    );
  }

  // Show user management when users tab is active
  if (activeTab === 'users') {
    return (
      <main className="flex-1 w-full min-w-0">
        <UserManagementDashboard />
      </main>
    );
  }

  // Show role management when roles tab is active
  if (activeTab === 'roles') {
    return (
      <main className="flex-1 w-full min-w-0">
        <RoleManagement />
      </main>
    );
  }

  if (activeTab === 'builds') {
    return (
      <main className="flex-1 w-full min-w-0">
        <ArtifactViews />
        <Suspense fallback={<div className="p-6 text-sm text-gray-500">Loading…</div>}>
          <BuildsPage />
        </Suspense>
      </main>
    );
  }

  if (activeTab === 'lifecycles') {
    return (
      <main className="flex-1 w-full min-w-0">
        <Suspense fallback={<div className="p-6 text-sm text-gray-500">Loading…</div>}>
          <LifecyclesPage />
        </Suspense>
      </main>
    );
  }

  if (activeTab === 'ci-trust') {
    return (
      <main className="flex-1 w-full min-w-0">
        <Suspense fallback={<div className="p-6 text-sm text-gray-500">Loading…</div>}>
          <CITrustPolicies />
        </Suspense>
      </main>
    );
  }

  // Show API key management when api-keys tab is active
  if (activeTab === 'api-keys') {
    return (
      <main className="flex-1 w-full min-w-0">
        <APIKeyManagement />
      </main>
    );
  }

  // Show profile when profile tab is active
  if (activeTab === 'profile') {
    return (
      <main className="flex-1 w-full min-w-0">
        <UserProfile />
      </main>
    );
  }

  // Show tenant settings when tenant-settings tab is active (Enterprise Configuration)
  if (activeTab === 'tenant-settings') {
    return (
      <main className="flex-1 w-full min-w-0">
        {tenantLoading ? (
          <div className="flex items-center justify-center h-full p-6">
            <div className="text-center">
              <div className="inline-block animate-spin rounded-full h-8 w-8 border-b-2 border-blue-500"></div>
              <p className="mt-4 text-gray-600">Loading tenant settings...</p>
            </div>
          </div>
        ) : tenantId ? (
          <TenantSettings />
        ) : (
          <div className="flex items-center justify-center h-full p-6">
            <div className="text-center">
              <p className="text-red-600">Unable to load tenant settings. No tenant ID found.</p>
            </div>
          </div>
        )}
      </main>
    );
  }

  // Show MFA settings when mfa-settings tab is active
  if (activeTab === 'mfa-settings') {
    return (
      <main className="flex-1 w-full min-w-0">
        <MFASettingsDashboard />
      </main>
    );
  }

  // Show SSO Configuration when sso-config tab is active
  if (activeTab === 'sso-config') {
    return (
      <main className="flex-1 w-full min-w-0">
        <SSOConfiguration />
      </main>
    );
  }

  // Show Replication settings when replication tab is active
  if (activeTab === 'replication') {
    return (
      <main className="flex-1 w-full min-w-0">
        <ReplicationSettings />
      </main>
    );
  }

  // Show audit logs when audit-logs tab is active
  if (activeTab === 'audit-logs') {
    return (
      <main className="flex-1 w-full min-w-0">
        <AuditLogs />
      </main>
    );
  }

  // ===== SECURITY FEATURES =====
  if (activeTab === 'artifact-signing' || activeTab === 'enterprise-signing') {
    return (
      <main className="flex-1 w-full min-w-0 p-6">
        <ArtifactSigningManagement />
      </main>
    );
  }

  if (activeTab === 'encryption-policies' || activeTab === 'enterprise-encryption') {
    return (
      <main className="flex-1 w-full min-w-0 p-6">
        <EncryptionPolicyManagement />
      </main>
    );
  }

  // ===== INFRASTRUCTURE FEATURES =====
  if (activeTab === 'sovereign-deployment' || activeTab === 'enterprise-sovereign') {
    return (
      <main className="flex-1 w-full min-w-0 p-6">
        <SovereignDeploymentConfiguration />
      </main>
    );
  }

  // Screens the Enterprise image adds (src/ee), by their current ID or an older one
  const paid = paidScreen(resolveScreen(activeTab));
  if (paid) {
    return (
      <main className={['flex-1 w-full min-w-0', paid.className].filter(Boolean).join(' ')}>
        <paid.Component />
      </main>
    );
  }

  // enterprise-erasure is an older link to the erasure requests page
  if (activeTab === 'enterprise-erasure') {
    return (
      <main className="flex-1 w-full min-w-0 p-6">
        <DataErasureRequests />
      </main>
    );
  }

  // Platform administration. MainContent has checked that the user is a
  // platform administrator (screenAccess.js).
  if (PLATFORM_SCREENS[activeTab]) {
    const PlatformScreen = PLATFORM_SCREENS[activeTab];
    return (
      <main className="flex-1 w-full min-w-0 dark:bg-gray-900">
        <PlatformScreen open={setActiveTab} />
      </main>
    );
  }

  // Default dashboard view (repositories tab)
  return (
    <main className="flex-1 p-3 sm:p-4 lg:p-6 w-full min-w-0">
      <div className="mb-4 sm:mb-6">
        <h1 className="text-2xl sm:text-3xl font-bold text-gray-900">{t('title')}</h1>
        <p className="text-sm sm:text-base text-gray-600 mt-1">{t('subtitle')}</p>
      </div>
      <SearchBar />
      <RepositoryTable />
    </main>
  );
};
