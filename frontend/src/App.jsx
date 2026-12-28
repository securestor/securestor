import React, { useEffect, Suspense, lazy } from 'react';
import { BrowserRouter as Router, Routes, Route } from 'react-router-dom';
import { AuthProvider } from './context/AuthContext';
import { TenantProvider } from './context/TenantContext';
import { DashboardProvider } from './context/DashboardContext';
import { ToastProvider } from './context/ToastContext';
import { ConfirmDialogHost } from './components/common/ConfirmDialog';
import { LicenseProvider } from './context/LicenseContext';
import { DashboardLayout } from './layouts/DashboardLayout';
import ProtectedRoute from './components/ProtectedRoute';
import { CurrentUserProvider } from './hooks/useCurrentUser';
import TenantGuard from './components/TenantGuard';
import ErrorBoundary from './components/ErrorBoundary';
import './i18n'; // Initialize i18n

// Public pages load on their own; signed-in users never download them
const InviteAcceptance = lazy(() => import('./components/InviteAcceptance'));
const ForgotPassword = lazy(() => import('./components/PasswordReset').then((m) => ({ default: m.ForgotPassword })));
const ResetPassword = lazy(() => import('./components/PasswordReset').then((m) => ({ default: m.ResetPassword })));

// Loading component for Suspense
const LoadingFallback = () => (
  <div className="flex items-center justify-center min-h-screen bg-gray-50 dark:bg-gray-900">
    <div className="text-center">
      <div className="inline-block animate-spin rounded-full h-12 w-12 border-b-2 border-blue-600"></div>
      <p className="mt-4 text-gray-600 dark:text-gray-400">Loading...</p>
    </div>
  </div>
);

export default function App() {
  // Close dropdowns when clicking outside
  useEffect(() => {
    const handleClickOutside = (event) => {
      if (!event.target.closest('.dropdown-container')) {
        // Close any open dropdowns
      }
    };

    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  return (
    <ErrorBoundary>
      <Suspense fallback={<LoadingFallback />}>
        <Router>
          <TenantGuard>
            <AuthProvider>
              <TenantProvider>
                <ToastProvider>
                  <Routes>
                    {/* Public route for invitation acceptance */}
                    <Route path="/invite/accept" element={<InviteAcceptance />} />
                    <Route path="/forgot-password" element={<ForgotPassword />} />
                    <Route path="/reset-password" element={<ResetPassword />} />
                    
                    {/* Protected routes */}
                    <Route 
                      path="/*" 
                      element={
                        <DashboardProvider>
                          <ProtectedRoute>
                            <CurrentUserProvider>
                              <LicenseProvider>
                                <DashboardLayout />
                              </LicenseProvider>
                            </CurrentUserProvider>
                          </ProtectedRoute>
                        </DashboardProvider>
                      } 
                    />
                  </Routes>
                  <ConfirmDialogHost />
           
                </ToastProvider>
              </TenantProvider>
            </AuthProvider>
          </TenantGuard>
        </Router>
      </Suspense>
    </ErrorBoundary>
  );
}

