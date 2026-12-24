import React from 'react';
import { useAuth } from '../context/AuthContext';
import LoginForm from './LoginForm';
import RequiredPasswordChange from './RequiredPasswordChange';

const ProtectedRoute = ({ children }) => {
  const { isAuthenticated, loading, user } = useAuth();

  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-gray-50">
        <div className="text-center">
          <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-600 mx-auto"></div>
          <p className="mt-4 text-gray-600">Loading...</p>
        </div>
      </div>
    );
  }

  if (!isAuthenticated()) {
    return <LoginForm />;
  }

  if (user?.must_change_password) {
    return <RequiredPasswordChange />;
  }

  return children;
};

export default ProtectedRoute;