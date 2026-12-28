import React, { useEffect, useState } from 'react';
import { X } from 'lucide-react';
import { useTranslation } from '../../../../hooks/useTranslation';
import {
  productsService,
  productPayload,
  productErrorKey,
  supportNeedsJustification,
  CATEGORIES,
  MIN_SUPPORT_MONTHS,
} from '../../services/productsService';
import { MemberStatesField } from './MemberStatesField';

const EMPTY = {
  name: '',
  description: '',
  intended_purpose: '',
  category: 'default',
  manufacturer: '',
  manufacturer_address: '',
  security_contact: '',
  support_period_months: MIN_SUPPORT_MONTHS,
  support_justification: '',
  member_states: [],
};

const inputClass = 'mt-1 block w-full rounded-lg border border-gray-300 px-3 py-2 text-sm';

// ProductDialog creates or edits a product: what is placed on the market,
// its CRA category and its declared support period.
export const ProductDialog = ({ open, product, onClose, onSaved }) => {
  const { t } = useTranslation('compliance');
  const [form, setForm] = useState(EMPTY);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    if (open) {
      setForm(product ? { ...EMPTY, ...product } : EMPTY);
      setError(null);
    }
  }, [open, product]);

  if (!open) return null;

  const set = (field) => (e) => setForm((f) => ({ ...f, [field]: e.target.value }));
  const needsJustification = supportNeedsJustification(form.support_period_months);
  const invalid = !form.name.trim() || (needsJustification && !form.support_justification.trim());

  const handleSubmit = async (event) => {
    event.preventDefault();
    if (invalid || saving) return;
    setSaving(true);
    setError(null);
    try {
      const body = productPayload(form);
      const saved = product ? await productsService.update(product.id, body) : await productsService.create(body);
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
        aria-labelledby="product-dialog-title"
        onSubmit={handleSubmit}
        className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-xl bg-white shadow-xl"
      >
        <div className="flex items-start justify-between border-b border-gray-200 p-5">
          <div>
            <h2 id="product-dialog-title" className="text-lg font-semibold text-gray-900">
              {product ? t('products.dialog.editTitle') : t('products.dialog.createTitle')}
            </h2>
            <p className="mt-1 text-sm text-gray-600">{t('products.dialog.body')}</p>
          </div>
          <button type="button" onClick={onClose} className="rounded p-1 text-gray-500 hover:bg-gray-100" aria-label={t('products.dialog.cancel')}>
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>

        <div className="grid grid-cols-1 gap-4 p-5 sm:grid-cols-2">
          <div className="sm:col-span-2">
            <label htmlFor="product-name" className="text-sm font-medium text-gray-900">{t('products.fields.name')}</label>
            <input id="product-name" value={form.name} onChange={set('name')} maxLength={200} required className={inputClass} />
          </div>
          <div className="sm:col-span-2">
            <label htmlFor="product-purpose" className="text-sm font-medium text-gray-900">{t('products.fields.intendedPurpose')}</label>
            <textarea id="product-purpose" rows={2} value={form.intended_purpose} onChange={set('intended_purpose')} className={inputClass} />
          </div>
          <div className="sm:col-span-2">
            <label htmlFor="product-description" className="text-sm font-medium text-gray-900">{t('products.fields.description')}</label>
            <textarea id="product-description" rows={2} value={form.description} onChange={set('description')} className={inputClass} />
          </div>
          <div className="sm:col-span-2">
            <label htmlFor="product-category" className="text-sm font-medium text-gray-900">{t('products.fields.category')}</label>
            <select id="product-category" value={form.category} onChange={set('category')} className={inputClass}>
              {CATEGORIES.map((c) => (
                <option key={c} value={c}>{t(`products.category.${c}`)}</option>
              ))}
            </select>
            <p className="mt-1 text-xs text-gray-500">{t(`products.route.${form.category}`)}</p>
          </div>
          <div>
            <label htmlFor="product-manufacturer" className="text-sm font-medium text-gray-900">{t('products.fields.manufacturer')}</label>
            <input id="product-manufacturer" value={form.manufacturer} onChange={set('manufacturer')} className={inputClass} />
          </div>
          <div>
            <label htmlFor="product-contact" className="text-sm font-medium text-gray-900">{t('products.fields.securityContact')}</label>
            <input
              id="product-contact"
              value={form.security_contact}
              onChange={set('security_contact')}
              placeholder="psirt@example.com"
              className={inputClass}
            />
          </div>
          <div className="sm:col-span-2">
            <label htmlFor="product-address" className="text-sm font-medium text-gray-900">{t('products.fields.manufacturerAddress')}</label>
            <textarea id="product-address" rows={2} value={form.manufacturer_address} onChange={set('manufacturer_address')} className={inputClass} />
          </div>
          <div>
            <label htmlFor="product-support" className="text-sm font-medium text-gray-900">{t('products.fields.supportPeriod')}</label>
            <input
              id="product-support"
              type="number"
              min={1}
              max={600}
              value={form.support_period_months}
              onChange={set('support_period_months')}
              className={inputClass}
            />
            <p className="mt-1 text-xs text-gray-500">{t('products.dialog.supportHelp')}</p>
          </div>
          {needsJustification && (
            <div className="sm:col-span-2">
              <label htmlFor="product-support-why" className="text-sm font-medium text-gray-900">{t('products.fields.supportJustification')}</label>
              <textarea
                id="product-support-why"
                rows={2}
                value={form.support_justification}
                onChange={set('support_justification')}
                className={inputClass}
              />
              <p className="mt-1 text-xs text-amber-700">{t('products.dialog.supportShort')}</p>
            </div>
          )}

          <fieldset className="sm:col-span-2">
            <legend className="text-sm font-medium text-gray-900">{t('products.fields.memberStates')}</legend>
            <p className="mt-1 text-xs text-gray-500">{t('products.memberStates.help')}</p>
            <MemberStatesField value={form.member_states || []} onChange={(codes) => setForm((f) => ({ ...f, member_states: codes }))} />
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
            disabled={invalid || saving}
            className="rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {saving ? t('products.dialog.saving') : t('products.dialog.save')}
          </button>
        </div>
      </form>
    </div>
  );
};

export default ProductDialog;
