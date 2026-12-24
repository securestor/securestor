import React from 'react';

const STYLES = {
  Team: 'bg-indigo-50 text-indigo-700 border-indigo-200 dark:bg-indigo-900/30 dark:text-indigo-300 dark:border-indigo-700',
  Enterprise: 'bg-amber-50 text-amber-800 border-amber-200 dark:bg-amber-900/30 dark:text-amber-300 dark:border-amber-700',
};

// Small label naming the plan a feature needs, e.g. "Team" or "Enterprise".
export const PlanBadge = ({ plan, className = '' }) => {
  if (!plan) return null;
  return (
    <span
      className={`inline-flex items-center px-1.5 py-0.5 rounded border text-[10px] font-semibold uppercase tracking-wide ${
        STYLES[plan] || 'bg-gray-50 text-gray-700 border-gray-200'
      } ${className}`}
      title={`Included in the ${plan} plan`}
    >
      {plan}
    </span>
  );
};
