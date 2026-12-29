import React, { useEffect, useState } from 'react';
import { Eye, EyeOff, Loader2 } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useTranslation } from '../hooks/useTranslation';
import { getTenantApiUrl, getCurrentTenant, getTenantHeaders } from '../utils/tenant';
import MFASignInStep from './mfa/MFASignInStep';
import AuthLayout from './auth/AuthLayout';
import {
  errorClass, inputClass, labelClass, linkClass, primaryButtonClass, secondaryButtonClass,
} from './auth/styles';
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
  const [showPassword, setShowPassword] = useState(false);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState('');
  const [ssoProviders, setSsoProviders] = useState([]);
  const [ssoRequired, setSsoRequired] = useState(false);
  // {mode: 'verify'|'enroll', token} once the password was accepted
  const [mfaStep, setMfaStep] = useState(null);

  // Enabled single sign-on providers for this tenant (public endpoint)
  useEffect(() => {
    let cancelled = false;
    fetch(`${getTenantApiUrl()}/api/v1/auth/sso/providers?tenant=${encodeURIComponent(loginTenant())}`, {
      headers: getTenantHeaders(),
    })
      .then((res) => (res.ok ? res.json() : { providers: [] }))
      .then((data) => { 
        if (cancelled) return;
        setSsoProviders(data.providers || []);
        setSsoRequired(Boolean(data.sso_required));
      })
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

  if (mfaStep) {
    return (
      <AuthLayout>
        <MFASignInStep
          mode={mfaStep.mode}
          mfaToken={mfaStep.token}
          onRestart={(message) => { setMfaStep(null); setError(message || ''); }}
        />
      </AuthLayout>
    );
  }

  return (
    <AuthLayout title={t('login.title')} subtitle={t('login.subtitle')}>
      <form className="space-y-5" onSubmit={handleSubmit} autoComplete="off">
        {error && (
          <div role="alert" className={errorClass}>
            <p className="font-semibold">{t('errors.loginFailed')}</p>
            <p className="mt-1">{typeof error === 'string' ? error : (error?.message || String(error))}</p>
          </div>
        )}

        {ssoRequired && (
          <p className="rounded-lg border border-blue-200 bg-blue-50 p-3 text-sm text-blue-900">
            {t('login.ssoRequired')}
          </p>
        )}

        <div>
          <label htmlFor="username" className={labelClass}>{t('login.identifierLabel')}</label>
          <input
            id="username"
            name="username"
            type="text"
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            required
            value={formData.username}
            onChange={handleChange}
            className={inputClass}
          />
        </div>

        <div>
          <div className="flex items-baseline justify-between gap-4">
            <label htmlFor="password" className={labelClass}>{t('login.passwordLabel')}</label>
            <a href="/forgot-password" className={`${linkClass} text-right`}>{t('login.forgotPassword')}</a>
          </div>
          <div className="relative">
            <input
              id="password"
              name="password"
              type={showPassword ? 'text' : 'password'}
              autoComplete="off"
              required
              value={formData.password}
              onChange={handleChange}
              data-form-type="other"
              className={`${inputClass} pr-12`}
            />
            <button
              type="button"
              onClick={() => setShowPassword((shown) => !shown)}
              aria-label={showPassword ? t('login.hidePassword') : t('login.showPassword')}
              className="absolute inset-y-0 right-0 flex w-12 items-center justify-center rounded-r-lg text-gray-500 hover:text-gray-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-blue-600"
            >
              {showPassword
                ? <EyeOff className="h-5 w-5" aria-hidden="true" />
                : <Eye className="h-5 w-5" aria-hidden="true" />}
            </button>
          </div>
        </div>

        <button type="submit" disabled={isLoading} className={primaryButtonClass}>
          {isLoading && <Loader2 className="h-5 w-5 animate-spin" aria-hidden="true" />}
          {isLoading ? t('login.signingIn') : t('login.signInButton')}
        </button>

        {ssoProviders.length > 0 && (
          <div className="space-y-3">
            <div className="flex items-center gap-3 text-sm text-gray-500">
              <span className="h-px flex-1 bg-gray-200" />
              {t('login.or')}
              <span className="h-px flex-1 bg-gray-200" />
            </div>
            {ssoProviders.map((p) => (
              <a key={p.provider_id} href={ssoLoginUrl(p.provider_id)} className={secondaryButtonClass}>
                {t('login.ssoButton', { provider: p.provider_name })}
              </a>
            ))}
          </div>
        )}
      </form>
    </AuthLayout>
  );
};

export default LoginForm;
