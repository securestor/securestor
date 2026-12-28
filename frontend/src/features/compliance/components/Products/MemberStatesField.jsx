import React from 'react';
import { useTranslation } from '../../../../hooks/useTranslation';
import { MEMBER_STATES } from '../../services/productsService';

const countryNames = (language) => {
  try {
    const names = new Intl.DisplayNames([language || 'en'], { type: 'region' });
    return (code) => names.of(code) || code;
  } catch {
    return (code) => code;
  }
};

// MemberStatesField picks EU countries. value is a list of two-letter codes.
export const MemberStatesField = ({ value = [], onChange, disabled = false }) => {
  const { t, currentLanguage } = useTranslation('compliance');
  const name = countryNames(currentLanguage);
  const countries = MEMBER_STATES.map((code) => ({ code, name: name(code) })).sort((a, b) => a.name.localeCompare(b.name));
  const all = value.length === MEMBER_STATES.length;
  const toggle = (code) => onChange(value.includes(code) ? value.filter((c) => c !== code) : [...value, code].sort());

  return (
    <div className="mt-1 rounded-lg border border-gray-300 p-3">
      <label className="flex items-center gap-2 border-b border-gray-200 pb-2 text-sm font-medium text-gray-900">
        <input type="checkbox" checked={all} disabled={disabled} onChange={() => onChange(all ? [] : [...MEMBER_STATES])} />
        {t('products.memberStates.all')}
      </label>
      <div className="mt-2 grid grid-cols-2 gap-x-3 gap-y-1 sm:grid-cols-3">
        {countries.map((c) => (
          <label key={c.code} className="flex items-center gap-2 text-sm text-gray-700">
            <input type="checkbox" checked={value.includes(c.code)} disabled={disabled} onChange={() => toggle(c.code)} />
            {c.name}
          </label>
        ))}
      </div>
    </div>
  );
};
