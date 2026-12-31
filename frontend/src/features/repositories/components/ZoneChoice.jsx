import React from 'react';
import { useTranslation } from '../../../hooks/useTranslation';
import { zoneFacts } from './ZoneBadge';

// ZoneChoice is a list of storage zones of which one can be chosen.
export const ZoneChoice = ({ zones, value, onChange, legend, name = 'zone', disabled = false }) => {
  const { t } = useTranslation('repositories');
  return (
    <fieldset disabled={disabled}>
      <legend className="mb-2 text-sm font-medium text-gray-700 dark:text-gray-300">{legend}</legend>
      <div className="space-y-2">
        {zones.map((z) => (
          <label key={z.id} className={`flex cursor-pointer items-start gap-3 rounded-lg border p-3 text-sm ${
            value === z.id ? 'border-blue-600 bg-blue-50 dark:bg-blue-900/30' : 'border-gray-200 hover:bg-gray-50 dark:border-gray-700 dark:hover:bg-gray-700'}`}>
            <input type="radio" name={name} value={z.id} checked={value === z.id} onChange={() => onChange(z.id)} className="mt-0.5 h-4 w-4 text-blue-600" />
            <span>
              <span className="font-medium text-gray-900 dark:text-white">{z.name}</span>
              {z.description && <span className="block text-gray-700 dark:text-gray-300">{z.description}</span>}
              <span className="block text-xs text-gray-600 dark:text-gray-400">{zoneFacts(t, z)}</span>
            </span>
          </label>
        ))}
      </div>
    </fieldset>
  );
};

export default ZoneChoice;
