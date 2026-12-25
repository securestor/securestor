import React, { useState } from 'react';
import { Plus, X } from 'lucide-react';
import { useTranslation } from '../../../../hooks/useTranslation';
import { useCurrentUser } from '../../../../hooks/useCurrentUser';
import { productsService, productErrorKey } from '../../services/productsService';
import { ACCESS } from '../../../access/screenAccess';

// The projects (build names) whose released builds become releases of the product.
export function ProductProjects({ productId, projects, onChange }) {
  const { t } = useTranslation('compliance');
  const { can } = useCurrentUser();
  const manage = can(ACCESS.MANAGE_SECURITY);
  const [name, setName] = useState('');
  const [suggestions, setSuggestions] = useState([]);
  const [error, setError] = useState('');

  const change = async (body) => {
    setError('');
    try {
      const { projects: next } = await productsService.setProjects(productId, body);
      setName('');
      onChange(next);
    } catch (err) {
      setError(t(productErrorKey(err)));
    }
  };
  const suggest = async (value) => {
    setName(value);
    if (value.trim().length < 2) return;
    try {
      setSuggestions(await productsService.projectNames(value.trim()));
    } catch {
      setSuggestions([]); // the name can still be typed
    }
  };

  return (
    <section aria-labelledby="product-projects" className="space-y-3 rounded-xl border border-gray-200 bg-white p-5 text-sm">
      <div>
        <h2 id="product-projects" className="font-semibold text-gray-900">{t('products.projects.title')}</h2>
        <p className="text-gray-600">{t('products.projects.help')}</p>
      </div>
      {projects.length === 0 && <p className="text-gray-500">{t('products.projects.empty')}</p>}
      {projects.length > 0 && (
        <ul className="flex flex-wrap gap-2">
          {projects.map((p) => (
            <li key={p} className="inline-flex max-w-full items-center gap-1 rounded-full bg-gray-100 px-3 py-1 text-gray-800">
              <span className="truncate" title={p}>{p}</span>
              {manage && (
                <button type="button" onClick={() => change({ remove: [p] })} aria-label={t('products.projects.remove', { project: p })}
                  className="text-gray-500 hover:text-red-600"><X className="h-3.5 w-3.5" aria-hidden="true" /></button>
              )}
            </li>
          ))}
        </ul>
      )}
      {manage && (
        <form className="flex max-w-md gap-2" onSubmit={(e) => { e.preventDefault(); if (name.trim()) change({ add: [name.trim()] }); }}>
          <input list="product-project-names" value={name} onChange={(e) => suggest(e.target.value)} maxLength={200}
            aria-label={t('products.projects.name')} placeholder={t('products.projects.name')}
            className="min-w-0 flex-1 rounded-lg border border-gray-300 px-3 py-2" />
          <datalist id="product-project-names">{suggestions.map((s) => <option key={s} value={s} />)}</datalist>
          <button type="submit" disabled={!name.trim()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-gray-300 bg-white px-3 py-2 font-medium text-gray-700 hover:bg-gray-50 disabled:opacity-50">
            <Plus className="h-4 w-4" aria-hidden="true" />{t('products.projects.add')}
          </button>
        </form>
      )}
      {error && <p role="alert" className="text-red-700">{error}</p>}
    </section>
  );
}
