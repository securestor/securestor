import React, { useEffect, useState } from 'react';
import { useAuth } from '../context/AuthContext';
import { useTranslation } from '../hooks/useTranslation';
import { getTenantApiUrl, getCurrentTenant, getTenantHeaders } from '../utils/tenant';
import MFASignInStep from './mfa/MFASignInStep';
import { ssoReturnUrl } from '../utils/ssoReturn';

// Same tenant mapping the password login uses
const loginTenant = () => {
  const current = getCurrentTenant();
  return current === 'default' ? 'admin' : current;
};

const LoginForm = () => {
  const { login } = useAuth();
  const { t } = useTranslation('auth');
  const [formData, setFormData] = useState({
    username: '',
    password: '',
  });
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState('');
  const [ssoProviders, setSsoProviders] = useState([]);
  // {mode: 'verify'|'enroll', token} once the password was accepted
  const [mfaStep, setMfaStep] = useState(null);

  // Enabled single sign-on providers for this tenant (public endpoint)
  useEffect(() => {
    let cancelled = false;
    fetch(`${getTenantApiUrl()}/api/v1/auth/sso/providers?tenant=${encodeURIComponent(loginTenant())}`, {
      headers: getTenantHeaders(),
    })
      .then((res) => (res.ok ? res.json() : { providers: [] }))
      .then((data) => { if (!cancelled) setSsoProviders(data.providers || []); })
      .catch(() => {});
    return () => { cancelled = true; };
  }, []);

  const ssoLoginUrl = (providerId) => {
    const params = new URLSearchParams({ tenant: loginTenant(), redirect_uri: ssoReturnUrl() });
    return `${getTenantApiUrl()}/api/v1/auth/sso/login/${encodeURIComponent(providerId)}?${params}`;
  };

  const handleChange = (e) => {
    const { name, value } = e.target;
    setFormData(prev => ({
      ...prev,
      [name]: value
    }));
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setIsLoading(true);
    setError('');

    const result = await login(formData.username, formData.password);
    
    if (result.mfaRequired || result.mfaEnrollmentRequired) {
      setMfaStep({ mode: result.mfaRequired ? 'verify' : 'enroll', token: result.mfaToken });
      setFormData((prev) => ({ ...prev, password: '' }));
    } else if (!result.success) {
      setError(result.error);
    }
    
    setIsLoading(false);
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-gray-50 py-12 px-4 sm:px-6 lg:px-8">
      <div className="max-w-md w-full space-y-8">
        <div>
          <div className="mx-auto h-12 w-12 flex items-center justify-center">
            <div className="h-8 w-8 bg-blue-600 rounded-lg flex items-center justify-center">
              <span className="text-white font-bold text-sm">SS</span>
            </div>
          </div>
          <h2 className="mt-6 text-center text-3xl font-bold tracking-tight text-gray-900">
            {t('login.title')}
          </h2>
          <p className="mt-2 text-center text-sm text-gray-600">
            {t('login.subtitle')}
          </p>
        </div>

        {mfaStep ? (
          <div className="mt-8">
            <MFASignInStep
              mode={mfaStep.mode}
              mfaToken={mfaStep.token}
              onRestart={(message) => { setMfaStep(null); setError(message || ''); }}
            />
          </div>
        ) : (
        <form className="mt-8 space-y-6" onSubmit={handleSubmit} autoComplete="off">
          {error && (
            <div className="rounded-md bg-red-50 p-4">
              <div className="flex">
                <div className="flex-shrink-0">
                  <svg className="h-5 w-5 text-red-400" viewBox="0 0 20 20" fill="currentColor">
                    <path fillRule="evenodd" d="M10 18a8 8 0 100-16 8 8 0 000 16zM8.28 7.22a.75.75 0 00-1.06 1.06L8.94 10l-1.72 1.72a.75.75 0 101.06 1.06L10 11.06l1.72 1.72a.75.75 0 101.06-1.06L11.06 10l1.72-1.72a.75.75 0 00-1.06-1.06L10 8.94 8.28 7.22z" clipRule="evenodd" />
                  </svg>
                </div>
                <div className="ml-3">
                  <h3 className="text-sm font-medium text-red-800">
                    {t('errors.loginFailed')}
                  </h3>
                  <div className="mt-2 text-sm text-red-700">
                    {typeof error === 'string' ? error : (error?.message || String(error))}
                  </div>
                </div>
              </div>
            </div>
          )}

          <div className="space-y-4">
            <div>
              <label htmlFor="username" className="block text-sm font-medium text-gray-700">
                {t('login.emailLabel')}
              </label>
              <input
                id="username"
                name="username"
                type="text"
                autoComplete="off"
                required
                value={formData.username}
                onChange={handleChange}
                className="mt-1 block w-full appearance-none rounded-lg border border-gray-300 px-3 py-2 placeholder-gray-400 shadow-sm focus:border-blue-500 focus:outline-none focus:ring-blue-500 sm:text-sm"
                placeholder={t('login.emailPlaceholder')}
              />
            </div>

            <div>
              <label htmlFor="password" className="block text-sm font-medium text-gray-700">
                {t('login.passwordLabel')}
              </label>
              <input
                id="password"
                name="password"
                type="password"
                autoComplete="off"
                required
                value={formData.password}
                onChange={handleChange}
                data-form-type="other"
                className="mt-1 block w-full appearance-none rounded-lg border border-gray-300 px-3 py-2 placeholder-gray-400 shadow-sm focus:border-blue-500 focus:outline-none focus:ring-blue-500 sm:text-sm"
                placeholder={t('login.passwordPlaceholder')}
              />
            </div>
          </div>

          <div>
            <button
              type="submit"
              disabled={isLoading}
              className="group relative flex w-full justify-center rounded-lg border border-transparent bg-blue-600 py-2 px-4 text-sm font-medium text-white hover:bg-blue-700 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:ring-offset-2 disabled:opacity-50 disabled:cursor-not-allowed"
            >
              {isLoading ? (
                <svg className="animate-spin -ml-1 mr-3 h-5 w-5 text-white" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24">
                  <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"></circle>
                  <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
                </svg>
              ) : (
                <svg className="-ml-1 mr-3 h-5 w-5" fill="currentColor" viewBox="0 0 20 20" xmlns="http://www.w3.org/2000/svg">
                  <path fillRule="evenodd" d="M3 3a1 1 0 000 2v8a2 2 0 002 2h2.586l-1.293 1.293a1 1 0 101.414 1.414L10 15.414l2.293 2.293a1 1 0 001.414-1.414L12.414 15H15a2 2 0 002-2V5a1 1 0 100-2H3zm11.707 4.707a1 1 0 00-1.414-1.414L10 9.586 8.707 8.293a1 1 0 00-1.414 1.414l2 2a1 1 0 001.414 0l4-4z" clipRule="evenodd" />
                </svg>
              )}
              {isLoading ? t('common:status.loading') : t('login.signInButton')}
            </button>
            <p className="mt-3 text-center text-sm">
              <a href="/forgot-password" className="text-blue-600 hover:text-blue-700">Forgot your password?</a>
            </p>
          </div>

          {ssoProviders.length > 0 && (
            <div className="space-y-3">
              <div className="flex items-center gap-3 text-xs text-gray-500">
                <span className="h-px flex-1 bg-gray-200" />
                or
                <span className="h-px flex-1 bg-gray-200" />
              </div>
              {ssoProviders.map((p) => (
                <a
                  key={p.provider_id}
                  href={ssoLoginUrl(p.provider_id)}
                  className="flex w-full justify-center rounded-lg border border-gray-300 bg-white py-2 px-4 text-sm font-medium text-gray-700 hover:bg-gray-50 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:ring-offset-2"
                >
                  Sign in with {p.provider_name}
                </a>
              ))}
            </div>
          )}
        </form>
        )}
      </div>
    </div>
  );
};

export default LoginForm;