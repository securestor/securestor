import React from 'react';
import { Lock } from 'lucide-react';
import { PlanBadge } from './PlanBadge';

// Shown instead of a screen whose feature the current plan does not include.
export const UpgradeNotice = ({ featureName, requiredPlan, notInstalled, isSuperAdmin, onOpenLicense }) => (
  <div className="max-w-2xl bg-white dark:bg-gray-800 border border-gray-200 dark:border-gray-700 rounded-lg p-6" role="status">
    <div className="flex items-center gap-3">
      <Lock className="w-5 h-5 text-gray-500" aria-hidden="true" />
      <h2 className="text-lg font-semibold text-gray-900 dark:text-white">{featureName}</h2>
      <PlanBadge plan={requiredPlan} />
    </div>
    <p className="mt-3 text-sm text-gray-600 dark:text-gray-300">
      {notInstalled && `Your plan includes ${featureName}, but this SecureStor image does not contain it. Switch to the Enterprise image to use it; your data and license stay as they are.`}
      {!notInstalled && (requiredPlan
        ? `${featureName} is included in the ${requiredPlan} plan. Your installation's current plan does not include it.`
        : `${featureName} is not included in your installation's current plan.`)}
    </p>
    {!notInstalled && (isSuperAdmin ? (
      <button
        type="button"
        onClick={onOpenLicense}
        className="mt-4 px-4 py-2 bg-blue-600 text-white text-sm rounded-lg hover:bg-blue-700"
      >
        Manage license
      </button>
    ) : (
      <p className="mt-4 text-sm text-gray-500 dark:text-gray-400">
        Ask your SecureStor platform administrator about upgrading.
      </p>
    ))}
  </div>
);

// Shown above a screen that stays readable but cannot be changed.
export const ViewOnlyBanner = ({ featureName, requiredPlan, readOnlyLicense, unverifiedLicense }) => (
  <div
    className="mb-4 flex items-start gap-3 rounded-lg border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900 dark:border-amber-700 dark:bg-amber-900/20 dark:text-amber-200"
    role="status"
  >
    <Lock className="w-4 h-4 mt-0.5 flex-shrink-0" aria-hidden="true" />
    <span>
      {unverifiedLicense && `Your SecureStor license cannot be verified, so ${featureName} is read-only until a valid license is activated.`}
      {!unverifiedLicense && readOnlyLicense && `Your SecureStor license has expired, so ${featureName} is read-only until it is renewed.`}
      {!readOnlyLicense && `You can view ${featureName}, but changes need the ${requiredPlan || 'a higher'} plan.`}
    </span>
    {!readOnlyLicense && <PlanBadge plan={requiredPlan} className="ml-auto" />}
  </div>
);
