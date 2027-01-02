import React, { useEffect, useState } from 'react';
import { useTranslation } from '../../../../hooks/useTranslation';
import { useCurrentUser } from '../../../../hooks/useCurrentUser';
import { useToast } from '../../../../context/ToastContext';
import { productsService, productErrorKey } from '../../services/productsService';
import { ACCESS } from '../../../access/screenAccess';

// The nine points of Annex II in five groups. Fields are lines unless they are texts.
const GROUPS = [
  { id: 'identity', points: [1, 2, 3], fields: ['digital_contact', 'website', 'disclosure_policy_url', 'product_type'] },
  { id: 'purpose', points: [4, 5], fields: ['main_functions', 'security_environment', 'security_properties', 'risks'] },
  { id: 'support', points: [6, 7], fields: ['declaration_url', 'support_kind'] },
  {
    id: 'instructions', points: [8],
    fields: ['instructions_url', 'secure_use', 'data_effects', 'installing_updates', 'decommissioning', 'auto_updates_off', 'integration'],
  },
  { id: 'sbom', points: [9], fields: ['sbom_location'] },
];
const FIELDS = GROUPS.flatMap((g) => g.fields);
const LINES = ['digital_contact', 'website', 'disclosure_policy_url', 'product_type', 'declaration_url', 'instructions_url', 'sbom_location'];
const OPTIONAL = ['website', 'declaration_url', 'auto_updates_off', 'integration', 'sbom_location'];
// Fields of the product itself, which its own dialog changes
const PRODUCT_FIELDS = {
  manufacturer: 'manufacturer', manufacturer_address: 'manufacturerAddress', security_contact: 'securityContact', intended_purpose: 'intendedPurpose',
};

const pick = (info) => Object.fromEntries(FIELDS.map((f) => [f, info?.[f] || '']));
const same = (a, b) => FIELDS.every((f) => a[f] === b[f]);

// ProductUserInformation is what the users of a product have to be told (CRA
// Annex II), and what of it is still missing. updatedAt is when the product
// last changed: some points are filled in by the product's own fields.
export const ProductUserInformation = ({ productId, updatedAt, onUnsaved }) => {
  const { t } = useTranslation('compliance');
  const { can } = useCurrentUser();
  const { showSuccess } = useToast();
  const manage = can(ACCESS.MANAGE_SECURITY);
  const [saved, setSaved] = useState(null);
  const [form, setForm] = useState(null);
  const [points, setPoints] = useState([]);
  const [open, setOpen] = useState(null); // groups, decided when the page opens
  const [saving, setSaving] = useState(false);
  const [loadFailed, setLoadFailed] = useState(false);
  const [error, setError] = useState(null);
  const changed = Boolean(form) && !same(form, saved);

  useEffect(() => {
    let cancelled = false;
    setLoadFailed(false);
    productsService.userInformation(productId)
      .then((data) => {
        if (cancelled) return;
        const list = data.points || [];
        setPoints(list);
        setSaved((old) => old || pick(data.user_information));
        setForm((old) => old || pick(data.user_information)); // keeps what is being typed
        setOpen((old) => old || GROUPS.filter((g) => list.some((p) => g.points.includes(p.point) && p.status === 'missing')).map((g) => g.id));
      })
      .catch(() => { if (!cancelled) setLoadFailed(true); });
    return () => { cancelled = true; };
  }, [productId, updatedAt]);

  useEffect(() => {
    onUnsaved(changed);
    return () => onUnsaved(false);
  }, [changed, onUnsaved]);

  if (loadFailed && !form) return <p role="alert" className="rounded-lg border border-red-200 bg-red-50 p-3 text-sm text-red-700">{t('products.loadFailed')}</p>;
  if (!form) return <p className="text-gray-500" aria-busy="true">{t('products.loading')}</p>;

  const missing = points.filter((p) => p.status === 'missing');
  const label = (field) => t(PRODUCT_FIELDS[field] ? `products.fields.${PRODUCT_FIELDS[field]}` : `products.userInfo.fields.${field}`);

  const save = async (event) => {
    event.preventDefault();
    if (saving || !changed) return;
    setSaving(true);
    setError(null);
    try {
      const data = await productsService.setUserInformation(productId, form);
      setSaved(pick(data.user_information));
      setForm(pick(data.user_information));
      setPoints(data.points || []);
      showSuccess(t('products.userInfo.saved'));
    } catch (err) {
      setError(err);
    } finally {
      setSaving(false);
    }
  };

  const state = (group) => {
    const own = points.filter((p) => group.points.includes(p.point));
    const gaps = own.filter((p) => p.status === 'missing').length;
    if (gaps > 0) return { text: t('products.userInfo.missingCount', { count: gaps }), className: 'text-amber-700' };
    if (own.every((p) => p.status === 'optional')) return { text: t('products.userInfo.ifApplies'), className: 'text-gray-500' };
    return { text: t('products.userInfo.complete'), className: 'text-green-700' };
  };

  return (
    <form onSubmit={save} noValidate className="space-y-4">
      <div className="text-sm">
        <p className="max-w-3xl text-gray-600">{t('products.userInfo.help')}</p>
        <p role="status" className={`mt-2 font-medium ${missing.length ? 'text-amber-700' : 'text-green-700'}`}>
          {missing.length ? t('products.userInfo.open', { count: missing.length, points: missing.map((p) => p.point).join(', ') }) : t('products.userInfo.allComplete')}
        </p>
      </div>

      {GROUPS.map((group) => {
        const { text, className } = state(group);
        const gaps = points.filter((p) => group.points.includes(p.point)).flatMap((p) => p.missing || []);
        const elsewhere = gaps.filter((f) => PRODUCT_FIELDS[f]);
        return (
          <details
            key={group.id}
            open={open.includes(group.id)}
            onToggle={(e) => {
              const isOpen = e.currentTarget.open;
              setOpen((list) => (isOpen === list.includes(group.id) ? list : isOpen ? [...list, group.id] : list.filter((id) => id !== group.id)));
            }}
            className="rounded-xl border border-gray-200 bg-white text-sm"
          >
            <summary className="cursor-pointer px-5 py-3">
              <span className="font-semibold text-gray-900">{t(`products.userInfo.groups.${group.id}`)}</span>
              <span className={`ml-3 ${className}`}>{text}</span>
            </summary>
            <div className="space-y-4 border-t border-gray-200 p-5">
              {gaps.length > 0 && <p className="text-amber-700">{t('products.userInfo.stillMissing', { fields: gaps.map(label).join(', ') })}</p>}
              {elsewhere.length > 0 && <p className="text-gray-600">{t('products.userInfo.underEdit', { fields: elsewhere.map(label).join(', ') })}</p>}
              <p className="text-gray-600">{t(`products.userInfo.groupHelp.${group.id}`)}</p>
              {group.fields.map((field) => {
                const Input = LINES.includes(field) ? 'input' : 'textarea';
                return (
                  <div key={field}>
                    <label htmlFor={`user-info-${field}`} className="font-medium text-gray-900">{label(field)}</label>
                    {OPTIONAL.includes(field) && <span className="ml-2 text-xs text-gray-500">{t('products.userInfo.optional')}</span>}
                    <Input
                      id={`user-info-${field}`}
                      value={form[field]}
                      onChange={(e) => { const { value } = e.target; setForm((f) => ({ ...f, [field]: value })); }}
                      readOnly={!manage}
                      maxLength={Input === 'input' ? 500 : 5000}
                      rows={Input === 'input' ? undefined : 3}
                      placeholder={field.endsWith('_url') || field === 'website' ? 'https://' : undefined}
                      className="mt-1 block w-full max-w-3xl rounded-lg border border-gray-300 px-3 py-2 text-sm read-only:bg-gray-50"
                    />
                  </div>
                );
              })}
            </div>
          </details>
        );
      })}

      {error && (
        <p role="alert" className="rounded-lg border border-red-200 bg-red-50 p-3 text-sm text-red-700">
          {t(productErrorKey(error))}
          {error.status === 400 && error.message ? ` ${error.message}` : ''}
        </p>
      )}
      {manage && (
        <button
          type="submit"
          disabled={!changed || saving}
          className="rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 disabled:cursor-not-allowed disabled:opacity-50"
        >
          {saving ? t('products.dialog.saving') : t('products.dialog.save')}
        </button>
      )}
    </form>
  );
};

export default ProductUserInformation;
