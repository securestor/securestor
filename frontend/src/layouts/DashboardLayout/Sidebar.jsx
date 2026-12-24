import React, { useEffect, useMemo, useState } from 'react';
import { useDashboard } from '../../context/DashboardContext';
import { NAV_ITEMS, menuItemOf } from '../../constants';
import { useTranslation } from '../../hooks/useTranslation';
import { X, ChevronDown, ChevronRight, Lock } from 'lucide-react';
import { useLicense } from '../../context/LicenseContext';
import { evaluateScreen, showPreviewFeatures } from '../../features/licensing/screenEntitlements';
import { PlanBadge } from '../../components/license/PlanBadge';
import { useCurrentUser } from '../../hooks/useCurrentUser';
import { visibleNavItems } from '../../features/access/screenAccess';

// Translation map for navigation labels
const NAV_TRANSLATIONS = {
  'overview': 'navigation.dashboard',
  'repositories': 'navigation.repositories',
  'artifacts': 'navigation.artifacts',
  'security': 'navigation.securityGroup',
  'findings': 'navigation.findings',
  'security-scan': 'navigation.scanResults',
  'security-tools': 'navigation.scanners',
  'governance': 'navigation.governance',
  'compliance-dashboard': 'navigation.complianceDashboard',
  'data-retention': 'navigation.dataRetention',
  'legal-holds': 'navigation.legalHolds',
  'data-erasure': 'navigation.dataErasure',
  'cra-reporting': 'navigation.craReporting',
  'products': 'navigation.products',
  'compliance-audit': 'navigation.complianceAudit',
  'policy-editor': 'navigation.securityPolicies',
  'automation-scheduler': 'navigation.automationScheduler',
  'audit-logs': 'navigation.logs',
  'access': 'navigation.access',
  'settings': 'navigation.administration',
  'tenant-settings': 'settings:title',
  'sso-config': 'settings:security.ssoConfiguration',
  'users': 'navigation.users',
  'roles': 'navigation.roles',
  'api-keys': 'auth:apiKeys.title',
  'license-management': 'navigation.licenseManagement',
  'usage-dashboard': 'navigation.usageDashboard',
  'replication': 'settings:advanced.replication',
  'cache': 'repositories:cache.title',
};

export const Sidebar = () => {
  const { t } = useTranslation('common');
  const { activeTab, setActiveTab, isSidebarOpen, setIsSidebarOpen } = useDashboard();
  const [expandedMenus, setExpandedMenus] = useState({});
  const { capabilities, isSuperAdmin } = useCurrentUser();
  const { entitlements, loading: licenseLoading } = useLicense();
  const showPreview = showPreviewFeatures();

  // Only the screens the user's roles can use (until the roles are loaded,
  // only the screens everyone can use).
  const navItems = useMemo(
    () => visibleNavItems(NAV_ITEMS, capabilities, isSuperAdmin),
    [capabilities, isSuperAdmin]
  );

  // Auto-expand parent menu if a child is active
  useEffect(() => {
    navItems.forEach(item => {
      if (item.isParent && item.children) {
        const hasActiveChild = item.children.some(child => child.id === activeTab);
        if (hasActiveChild && !expandedMenus[item.id]) {
          setExpandedMenus(prev => ({ ...prev, [item.id]: true }));
        }
      }
    });
  }, [activeTab, navItems]);

  const handleTabChange = (tabId) => {
    // Navigating to the screen's path also closes any open repository
    setActiveTab(tabId);
    // Close sidebar on mobile after selection
    if (window.innerWidth < 1024) {
      setIsSidebarOpen(false);
    }
  };

  const toggleMenu = (menuId) => {
    setExpandedMenus(prev => ({
      ...prev,
      [menuId]: !prev[menuId]
    }));
  };

  const getTranslatedLabel = (itemId, defaultLabel) => {
    const translationKey = NAV_TRANSLATIONS[itemId];
    if (translationKey) {
      return t(translationKey);
    }
    return defaultLabel;
  };

  // Close sidebar on escape key
  useEffect(() => {
    const handleEscape = (e) => {
      if (e.key === 'Escape' && isSidebarOpen) {
        setIsSidebarOpen(false);
      }
    };
    document.addEventListener('keydown', handleEscape);
    return () => document.removeEventListener('keydown', handleEscape);
  }, [isSidebarOpen, setIsSidebarOpen]);

  return (
    <>
      {/* Mobile overlay */}
      {isSidebarOpen && (
        <div 
          className="fixed inset-0 bg-black bg-opacity-50 z-20 lg:hidden"
          onClick={() => setIsSidebarOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside className={`
        fixed lg:sticky top-0 left-0 h-screen z-30
        w-64 bg-white dark:bg-gray-800 border-r border-gray-200 dark:border-gray-700 p-4
        transform transition-transform duration-300 ease-in-out
        lg:transform-none
        ${
          isSidebarOpen 
            ? 'translate-x-0' 
            : '-translate-x-full lg:translate-x-0'
        }
      `}>
        {/* Mobile close button */}
        <div className="lg:hidden flex justify-end mb-4">
          <button
            onClick={() => setIsSidebarOpen(false)}
            className="p-2 hover:bg-gray-100 dark:hover:bg-gray-700 rounded-lg transition"
          >
            <X className="w-5 h-5 text-gray-600 dark:text-gray-400" />
          </button>
        </div>

        <nav className="space-y-1 overflow-y-auto h-[calc(100vh-2rem)] lg:h-auto">
          {navItems.map(item => {
            return (
            <div key={item.id}>
              {/* Parent menu or regular menu item */}
              {item.isParent ? (
                <div>
                  <button
                    onClick={() => toggleMenu(item.id)}
                    aria-expanded={Boolean(expandedMenus[item.id])}
                    className={`w-full flex items-center justify-between px-4 py-2.5 rounded-lg transition ${
                      expandedMenus[item.id]
                        ? 'bg-gray-100 dark:bg-gray-700 text-gray-900 dark:text-white'
                        : 'text-gray-700 dark:text-gray-300 hover:bg-gray-50 dark:hover:bg-gray-700'
                    } ${item.breakGlass ? 'border-2 border-red-500 bg-red-50 dark:bg-red-900/20' : ''}`}
                  >
                    <div className="flex items-center space-x-3 min-w-0">
                      <item.icon className={`w-5 h-5 flex-shrink-0 ${item.breakGlass ? 'text-red-600' : ''}`} />
                      <span title={getTranslatedLabel(item.id, item.label)} className={`font-medium truncate ${item.breakGlass ? 'text-red-600' : ''}`}>
                        {getTranslatedLabel(item.id, item.label)}
                      </span>
                    </div>
                    {expandedMenus[item.id] ? (
                      <ChevronDown className="w-4 h-4 flex-shrink-0" />
                    ) : (
                      <ChevronRight className="w-4 h-4 flex-shrink-0" />
                    )}
                  </button>
                  
                  {/* Children */}
                  {expandedMenus[item.id] && item.children && (
                    <div className="ml-4 mt-1 space-y-1 border-l-2 border-gray-200 dark:border-gray-600 pl-2">
                      {item.children.map(child => {
                        const screen = evaluateScreen(child.id, entitlements, { showPreview, loading: licenseLoading });
                        if (!screen.visible) {
                          return null;
                        }
                        // Locked screens stay in the menu, marked with their plan:
                        // opening one explains what the plan adds.
                        const locked = screen.state === 'locked';

                        return (
                          <button
                            key={child.id}
                            onClick={() => handleTabChange(child.id)}
                            title={locked ? `${screen.featureName} - ${screen.requiredPlan} plan` : ''}
                            data-feature-code={screen.feature || ''}
                            data-license-state={screen.state}
                            className={`w-full flex items-center space-x-3 px-4 py-2 rounded-lg transition text-sm ${
                              activeTab === child.id
                                ? 'bg-blue-50 dark:bg-blue-900/30 text-blue-700 dark:text-blue-400'
                                : 'text-gray-600 dark:text-gray-400 hover:bg-gray-50 dark:hover:bg-gray-700'
                            } ${locked ? 'opacity-70' : ''}`}
                          >
                            <child.icon className="w-4 h-4 flex-shrink-0" />
                            <span className="font-medium truncate min-w-0" title={getTranslatedLabel(child.id, child.label)}>{getTranslatedLabel(child.id, child.label)}</span>
                            {locked && (
                              <span className="ml-auto flex items-center gap-1 flex-shrink-0">
                                <Lock className="w-3.5 h-3.5" aria-label="Not in your plan" />
                                <PlanBadge plan={screen.requiredPlan} />
                              </span>
                            )}
                          </button>
                        );
                      })}
                    </div>
                  )}
                </div>
              ) : (
                <button
                  onClick={() => handleTabChange(item.id)}
                  aria-current={menuItemOf(activeTab) === item.id ? 'page' : undefined}
                  className={`w-full flex items-center space-x-3 px-4 py-2.5 rounded-lg transition ${
                    menuItemOf(activeTab) === item.id
                      ? 'bg-blue-50 dark:bg-blue-900/30 text-blue-700 dark:text-blue-400'
                      : 'text-gray-700 dark:text-gray-300 hover:bg-gray-50 dark:hover:bg-gray-700'
                  }`}
                >
                  <item.icon className="w-5 h-5 flex-shrink-0" />
                  <span className="font-medium truncate">{getTranslatedLabel(item.id, item.label)}</span>
                </button>
              )}
            </div>
            );
          })}
        </nav>
      </aside>
    </>
  );
};
