import React, { useState } from 'react';
import { AlertTriangle, Clock } from 'lucide-react';
import { useLicense } from '../../context/LicenseContext';

const WARN_DAYS = 14;

// Installation-wide license state, shown on every screen when it matters:
// a license that cannot be verified, read-only after expiry, the grace period,
// or an expiry date coming up.
export const LicenseStatusBanner = ({ isSuperAdmin, onOpenLicense }) => {
  const { entitlements } = useLicense();
  const [dismissed, setDismissed] = useState(false);
  if (!entitlements || entitlements.community) return null;

  const days = entitlements.days_until_expiry;
  let tone;
  let message;
  if (entitlements.unverified) {
    tone = 'red';
    message = 'Your SecureStor license cannot be verified. The installation is read-only: uploads, pushes and changes are disabled until a valid license is activated or this one is removed.';
  } else if (entitlements.status === 'read_only') {
    tone = 'red';
    message = 'Your SecureStor license has expired. The installation is read-only: uploads, pushes and changes are disabled until the license is renewed.';
  } else if (entitlements.status === 'grace') {
    tone = 'amber';
    message = 'Your SecureStor license has expired and is in its grace period. Renew it to avoid the installation becoming read-only.';
  } else if (typeof days === 'number' && days <= WARN_DAYS && !dismissed) {
    tone = 'blue';
    message = days <= 0 ? 'Your SecureStor license expires today.' : `Your SecureStor license expires in ${days} day${days === 1 ? '' : 's'}.`;
  } else {
    return null;
  }

  const styles = {
    red: 'bg-red-50 text-red-900 border-red-200 dark:bg-red-900/30 dark:text-red-200 dark:border-red-800',
    amber: 'bg-amber-50 text-amber-900 border-amber-200 dark:bg-amber-900/20 dark:text-amber-200 dark:border-amber-700',
    blue: 'bg-blue-50 text-blue-900 border-blue-200 dark:bg-blue-900/20 dark:text-blue-200 dark:border-blue-800',
  }[tone];
  const Icon = tone === 'blue' ? Clock : AlertTriangle;

  return (
    <div className={`flex items-center gap-3 border-b px-4 py-2 text-sm ${styles}`} role={tone === 'red' ? 'alert' : 'status'}>
      <Icon className="w-4 h-4 flex-shrink-0" aria-hidden="true" />
      <span className="flex-1">
        {message}
        {!isSuperAdmin && ' Contact your platform administrator.'}
      </span>
      {isSuperAdmin && (
        <button type="button" onClick={onOpenLicense} className="font-semibold underline">
          {entitlements.unverified ? 'Review license' : 'Renew license'}
        </button>
      )}
      {tone === 'blue' && (
        <button type="button" onClick={() => setDismissed(true)} className="text-xs opacity-70 hover:opacity-100" aria-label="Dismiss">
          Dismiss
        </button>
      )}
    </div>
  );
};
