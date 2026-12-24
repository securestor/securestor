import React, { useEffect, useState } from 'react';
import { Plus, Search, X } from 'lucide-react';
import { useTranslation } from '../../../../hooks/useTranslation';
import { productsService, productErrorKey, toDateInput } from '../../services/productsService';
import { shortLabel } from '../../../../utils/shorten';

const inputClass = 'mt-1 block w-full rounded-lg border border-gray-300 px-3 py-2 text-sm';
const STATUSES = ['released', 'planned', 'withdrawn'];

const artifactLabel = (a) => shortLabel(a.name, a.version, ' ');

// ReleaseDialog adds or edits a product release and picks the artifacts it is
// built from. Support ends by default after the product's support period.
export const ReleaseDialog = ({ open, product, release, artifacts: initialArtifacts, onClose, onSaved }) => {
  const { t } = useTranslation('compliance');
  const [form, setForm] = useState({ version: '', status: 'released', released_at: '', support_until: '', notes: '' });
  const [selected, setSelected] = useState([]);
  const [search, setSearch] = useState('');
  const [results, setResults] = useState([]);
  const [searching, setSearching] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    if (!open) return;
    setForm({
      version: release?.version || '',
      status: release?.status || 'released',
      released_at: toDateInput(release?.released_at),
      support_until: toDateInput(release?.support_until),
      notes: release?.notes || '',
    });
    setSelected(initialArtifacts || []);
    setSearch('');
    setResults([]);
    setError(null);
  }, [open, release, initialArtifacts]);

  useEffect(() => {
    if (!open) return undefined;
    let cancelled = false;
    const timer = setTimeout(async () => {
      setSearching(true);
      try {
        const data = await productsService.searchArtifacts(search.trim());
        if (!cancelled) setResults(data?.artifacts || []);
      } catch {
        if (!cancelled) setResults([]);
      } finally {
        if (!cancelled) setSearching(false);
      }
    }, 300);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [open, search]);

  if (!open) return null;

  const set = (field) => (e) => setForm((f) => ({ ...f, [field]: e.target.value }));
  const selectedIds = new Set(selected.map((a) => a.id));
  const add = (a) => setSelected((list) => (list.some((x) => x.id === a.id) ? list : [...list, a]));
  const remove = (id) => setSelected((list) => list.filter((a) => a.id !== id));

  const handleSubmit = async (event) => {
    event.preventDefault();
    if (!form.version.trim() || saving) return;
    setSaving(true);
    setError(null);
    const body = {
      version: form.version.trim(),
      status: form.status,
      released_at: form.released_at || undefined,
      support_until: form.support_until || undefined,
      notes: form.notes.trim(),
      artifact_ids: selected.map((a) => a.id),
    };
    try {
      const saved = release
        ? await productsService.updateRelease(product.id, release.id, body)
        : await productsService.createRelease(product.id, body);
      onSaved?.(saved);
      onClose();
    } catch (err) {
      setError(err);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4" role="presentation">
      <form
        role="dialog"
        aria-modal="true"
        aria-labelledby="release-dialog-title"
        onSubmit={handleSubmit}
        className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-xl bg-white shadow-xl"
      >
        <div className="flex items-start justify-between border-b border-gray-200 p-5">
          <div>
            <h2 id="release-dialog-title" className="text-lg font-semibold text-gray-900">
              {release ? t('products.release.editTitle', { version: release.version }) : t('products.release.createTitle', { product: product.name })}
            </h2>
            <p className="mt-1 text-sm text-gray-600">{t('products.release.body', { count: product.support_period_months })}</p>
          </div>
          <button type="button" onClick={onClose} className="rounded p-1 text-gray-500 hover:bg-gray-100" aria-label={t('products.dialog.cancel')}>
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>

        <div className="grid grid-cols-1 gap-4 p-5 sm:grid-cols-2">
          <div>
            <label htmlFor="release-version" className="text-sm font-medium text-gray-900">{t('products.release.version')}</label>
            <input id="release-version" value={form.version} onChange={set('version')} maxLength={100} required className={inputClass} />
          </div>
          <div>
            <label htmlFor="release-status" className="text-sm font-medium text-gray-900">{t('products.release.status')}</label>
            <select id="release-status" value={form.status} onChange={set('status')} className={inputClass}>
              {STATUSES.map((s) => (
                <option key={s} value={s}>{t(`products.releaseStatus.${s}`)}</option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="release-date" className="text-sm font-medium text-gray-900">{t('products.release.releasedAt')}</label>
            <input id="release-date" type="date" value={form.released_at} onChange={set('released_at')} className={inputClass} />
          </div>
          <div>
            <label htmlFor="release-support" className="text-sm font-medium text-gray-900">{t('products.release.supportUntil')}</label>
            <input id="release-support" type="date" value={form.support_until} onChange={set('support_until')} className={inputClass} />
            <p className="mt-1 text-xs text-gray-500">{t('products.release.supportHelp')}</p>
          </div>
          <div className="sm:col-span-2">
            <label htmlFor="release-notes" className="text-sm font-medium text-gray-900">{t('products.release.notes')}</label>
            <textarea id="release-notes" rows={2} value={form.notes} onChange={set('notes')} className={inputClass} />
          </div>

          <fieldset className="sm:col-span-2">
            <legend className="text-sm font-medium text-gray-900">{t('products.release.artifacts')}</legend>
            <p className="text-xs text-gray-500">{t('products.release.artifactsHelp')}</p>
            {selected.length > 0 && (
              <ul className="mt-2 flex flex-wrap gap-2" aria-label={t('products.release.selected')}>
                {selected.map((a) => (
                  <li key={a.id} className="flex items-center gap-1 rounded-full border border-blue-200 bg-blue-50 px-3 py-1 text-xs text-blue-800">
                    {artifactLabel(a)}
                    <button type="button" onClick={() => remove(a.id)} aria-label={t('products.release.removeArtifact', { artifact: artifactLabel(a) })}>
                      <X className="h-3 w-3" aria-hidden="true" />
                    </button>
                  </li>
                ))}
              </ul>
            )}
            <div className="relative mt-2">
              <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-gray-400" aria-hidden="true" />
              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={t('products.release.searchArtifacts')}
                aria-label={t('products.release.searchArtifacts')}
                className="block w-full rounded-lg border border-gray-300 py-2 pl-9 pr-3 text-sm"
              />
            </div>
            <ul className="mt-2 max-h-48 divide-y divide-gray-100 overflow-y-auto rounded-lg border border-gray-200" aria-busy={searching}>
              {results.length === 0 && (
                <li className="p-3 text-sm text-gray-500">{searching ? t('products.loading') : t('products.release.noArtifacts')}</li>
              )}
              {results.map((a) => (
                <li key={a.id} className="flex items-center justify-between gap-2 px-3 py-2 text-sm">
                  <span className="min-w-0 truncate">
                    <span className="font-medium text-gray-900">{artifactLabel(a)}</span>
                    {a.repository && <span className="ml-2 text-xs text-gray-500">{a.repository}</span>}
                  </span>
                  <button
                    type="button"
                    onClick={() => add(a)}
                    disabled={selectedIds.has(a.id)}
                    className="inline-flex items-center gap-1 rounded border border-gray-300 px-2 py-1 text-xs text-gray-700 hover:bg-gray-50 disabled:opacity-40"
                    aria-label={t('products.release.addArtifact', { artifact: artifactLabel(a) })}
                  >
                    <Plus className="h-3 w-3" aria-hidden="true" />
                    {selectedIds.has(a.id) ? t('products.release.added') : t('products.release.add')}
                  </button>
                </li>
              ))}
            </ul>
          </fieldset>

          {error && (
            <p role="alert" className="rounded-lg border border-red-200 bg-red-50 p-3 text-sm text-red-700 sm:col-span-2">
              {t(productErrorKey(error))}
              {(error.status === 400 || error.status === 409) && error.message ? ` ${error.message}` : ''}
            </p>
          )}
        </div>

        <div className="flex justify-end gap-2 border-t border-gray-200 p-4">
          <button type="button" onClick={onClose} className="rounded-lg border border-gray-300 px-4 py-2 text-sm font-medium text-gray-700 hover:bg-gray-50">
            {t('products.dialog.cancel')}
          </button>
          <button
            type="submit"
            disabled={!form.version.trim() || saving}
            className="rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {saving ? t('products.dialog.saving') : t('products.dialog.save')}
          </button>
        </div>
      </form>
    </div>
  );
};

export default ReleaseDialog;
