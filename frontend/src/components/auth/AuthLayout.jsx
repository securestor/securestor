import React from 'react';
import LogoMark from '../common/LogoMark';
import LanguageSwitcher from '../LanguageSwitcher';
import BoxPattern from './BoxPattern';
import { titleClass } from './styles';
import { useTranslation } from '../../hooks/useTranslation';

/** The frame of the pages people see before they are signed in. Without a title, the content brings its own. */
const AuthLayout = ({ title, subtitle, children }) => {
  const { t } = useTranslation('auth');

  return (
    <div className="flex min-h-screen bg-white">
      <aside className="sticky top-0 hidden h-screen w-5/12 max-w-2xl flex-col overflow-hidden bg-[#0b1530] text-white lg:flex">
        <div className="flex items-center gap-3 px-12 pb-10 pt-10">
          <LogoMark onDark className="h-11 w-11" />
          <span className="text-2xl font-bold tracking-tight">SecureStor</span>
        </div>
        <BoxPattern className="min-h-0 w-full flex-1 [mask-image:linear-gradient(transparent,black_18%,black_82%,transparent)]" />
        <p className="max-w-lg px-12 pb-14 pt-10 text-3xl font-semibold leading-snug">
          {t('brand.tagline')}
        </p>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <div className="flex items-center justify-between px-5 pt-5 sm:px-8 sm:pt-8 lg:justify-end">
          <div className="flex items-center gap-2 lg:hidden">
            <LogoMark className="h-9 w-9" />
            <span className="text-xl font-bold tracking-tight text-gray-900">SecureStor</span>
          </div>
          <LanguageSwitcher />
        </div>
        <main className="flex flex-1 items-start justify-center px-5 pb-16 pt-14 sm:items-center sm:px-8 sm:pt-10">
          <div className="w-full max-w-sm">
            {title && <h1 className={titleClass}>{title}</h1>}
            {subtitle && <p className="mt-2 text-gray-600">{subtitle}</p>}
            <div className={title ? 'mt-8' : ''}>{children}</div>
          </div>
        </main>
      </div>
    </div>
  );
};

export default AuthLayout;
