import React, { useCallback, useEffect, useId, useRef, useState } from 'react';
import { AlertCircle, Eye, EyeOff, Lock, Pencil, Plus, Save, Tag, Trash2 } from 'lucide-react';
import PropertiesAPI from '../../../services/api/propertiesAPI';
import { useToast } from '../../../context/ToastContext';
import { useCurrentUser } from '../../../hooks/useCurrentUser';
import { useTranslation } from '../../../hooks/useTranslation';
import { ACCESS } from '../../access/screenAccess';
import { shortLabel } from '../../../utils/shorten';
import { confirmAction } from '../../../components/common/ConfirmDialog/confirmAction';
import { Modal, modalButtonDark, modalPrimary } from '../../../components/modals/Modal';

const field = 'w-full rounded-lg border border-gray-300 bg-white px-3 py-2 text-gray-900 focus:ring-2 focus:ring-blue-500 dark:border-gray-600 dark:bg-gray-700 dark:text-white dark:placeholder-gray-400';
const label = 'mb-1 block text-sm font-medium text-gray-700 dark:text-gray-300';
const hint = 'mt-1 text-xs text-gray-500 dark:text-gray-400';
const iconButton = 'rounded p-1 text-gray-500 hover:bg-gray-100 dark:text-gray-400 dark:hover:bg-gray-700';
const TYPES = ['string', 'number', 'boolean', 'json', 'array'];
const KEY_FORMAT = /^[a-zA-Z0-9._-]+$/;
const PAGE = 100;
const MAX_PAGE = 1000; // the most the server returns at once

// PropertyForm adds a property, or edits the one given. A property keeps its
// key. A secret's value is never shown here: leaving the field empty keeps it.
// onDirty hears whether something was typed that would be lost.
export function PropertyForm({ property, busy, onSubmit, onCancel, onDirty }) {
  const { t } = useTranslation('artifacts');
  const id = useId();
  const editing = Boolean(property);
  const secret = editing && property.is_sensitive;
  const [error, setError] = useState('');
  // As it was when the form opened. The list may load again meanwhile; saving
  // on top of what someone else changed must still be refused.
  const [initial] = useState(() => ({
    version: property?.version,
    value: property?.value,
    form: {
      key: property?.key || '',
      value: secret ? '' : property?.value || '',
      value_type: property?.value_type || 'string',
      is_sensitive: property?.is_sensitive || false,
      is_multi_value: property?.is_multi_value || false,
      tags: (property?.tags || []).join(', '),
      description: property?.description || '',
    },
  }));
  const [form, setForm] = useState(initial.form);
  const set = (name) => (e) => setForm((f) => ({ ...f, [name]: e.target.type === 'checkbox' ? e.target.checked : e.target.value }));

  const dirty = Object.keys(form).some((k) => form[k] !== initial.form[k]);
  useEffect(() => {
    onDirty?.(dirty);
    return () => onDirty?.(false);
  }, [dirty, onDirty]);

  const submit = async (e) => {
    e.preventDefault();
    if (!KEY_FORMAT.test(form.key)) {
      setError(t(form.key ? 'properties.form.keyInvalid' : 'properties.form.keyMissing'));
      return;
    }
    if (!form.value && !secret) {
      setError(t('properties.form.valueMissing'));
      return;
    }
    const tags = form.tags.split(',').map((tag) => tag.trim()).filter(Boolean);
    let data = { ...form, tags };
    if (editing) {
      data = { value_type: form.value_type, is_sensitive: form.is_sensitive, tags, description: form.description, version: initial.version };
      if (form.value && (secret || form.value !== initial.value)) data.value = form.value;
    }
    setError('');
    try {
      await onSubmit(data);
    } catch (err) {
      setError(editing && err.status === 409 ? t('properties.form.conflict') : err.message);
    }
  };

  const title = editing ? t('properties.form.editTitle', { key: property.key }) : t('properties.form.newTitle');
  return (
    <form onSubmit={submit} aria-label={title} className="mb-4 space-y-4 rounded-lg bg-gray-50 p-4 text-gray-900 dark:bg-gray-900 dark:text-white">
      <h4 className="break-all text-lg font-medium">{title}</h4>
      {!editing && (
        <div>
          <label htmlFor={`${id}-key`} className={label}>{t('properties.form.key')} *</label>
          <input id={`${id}-key`} type="text" maxLength={255} value={form.key} onChange={set('key')} placeholder="custom.version" className={field} />
          <p className={hint}>{t('properties.form.keyHint')}</p>
        </div>
      )}
      <div>
        <label htmlFor={`${id}-value`} className={label}>{secret ? t('properties.form.newValue') : `${t('properties.form.value')} *`}</label>
        <textarea id={`${id}-value`} value={form.value} onChange={set('value')} rows={3} className={field}
          placeholder={secret ? t('properties.form.keepValue') : '1.0.0'} />
        {form.value_type !== 'string' && <p className={hint}>{t(`properties.hints.${form.value_type}`)}</p>}
      </div>
      <div>
        <label htmlFor={`${id}-type`} className={label}>{t('properties.form.type')}</label>
        <select id={`${id}-type`} value={form.value_type} onChange={set('value_type')} className={field}>
          {TYPES.map((type) => <option key={type} value={type}>{t(`properties.types.${type}`)}</option>)}
        </select>
      </div>
      <div className="flex flex-wrap gap-4">
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={form.is_sensitive} onChange={set('is_sensitive')} className="rounded" />
          <Lock className="h-4 w-4" aria-hidden="true" />
          <span className="text-sm">{t('properties.form.sensitive')}</span>
        </label>
        {!editing && (
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={form.is_multi_value} onChange={set('is_multi_value')} className="rounded" />
            <span className="text-sm">{t('properties.form.multiValue')}</span>
          </label>
        )}
      </div>
      <div>
        <label htmlFor={`${id}-tags`} className={label}>{t('properties.form.tags')}</label>
        <input id={`${id}-tags`} type="text" value={form.tags} onChange={set('tags')} placeholder="release, production, v1" className={field} />
      </div>
      <div>
        <label htmlFor={`${id}-description`} className={label}>{t('properties.form.description')}</label>
        <textarea id={`${id}-description`} maxLength={1024} value={form.description} onChange={set('description')} rows={2} className={field} />
      </div>
      {error && <p role="alert" className="rounded-lg bg-red-50 px-3 py-2 text-sm text-red-800 dark:bg-red-900/30 dark:text-red-200">{error}</p>}
      <div className="flex gap-2">
        <button type="submit" disabled={busy} className={`${modalPrimary} gap-2`}>
          <Save className="h-4 w-4" aria-hidden="true" />
          {editing ? t('common:buttons.save') : t('common:buttons.create')}
        </button>
        <button type="button" onClick={onCancel} disabled={busy} className={modalButtonDark}>{t('common:buttons.cancel')}</button>
      </div>
    </form>
  );
}

const PropertyRow = ({ t, property, canEdit, busy, revealed, onReveal, onEdit, onDelete }) => {
  const shown = revealed !== undefined;
  return (
    <div className="flex items-start justify-between rounded-lg border border-gray-200 bg-white p-4 hover:shadow-sm dark:border-gray-700 dark:bg-gray-800">
      <div className="min-w-0 flex-1">
        <div className="flex items-center gap-2">
          <span className="break-all font-medium text-gray-900 dark:text-white">{property.key}</span>
          {property.is_sensitive && <Lock className="h-4 w-4 shrink-0 text-orange-600 dark:text-orange-400" role="img" aria-label={t('properties.secret')} />}
          {property.is_system && (
            <span className="rounded bg-blue-100 px-2 py-1 text-xs text-blue-700 dark:bg-blue-900 dark:text-blue-200">{t('properties.system')}</span>
          )}
        </div>
        <div className="mt-1 text-sm text-gray-600 dark:text-gray-300">
          {property.is_sensitive && !shown ? (
            <span role="img" aria-label={t('properties.hidden')}>••••••••</span>
          ) : (
            <span className="block max-h-40 overflow-y-auto whitespace-pre-wrap break-all">{shown ? revealed : property.value}</span>
          )}
        </div>
        {property.tags?.length > 0 && (
          <div className="mt-2 flex flex-wrap gap-1">
            {property.tags.map((tag, idx) => (
              <span key={idx} className="inline-flex items-center gap-1 break-all rounded bg-gray-100 px-2 py-1 text-xs text-gray-700 dark:bg-gray-700 dark:text-gray-300">
                <Tag className="h-3 w-3 shrink-0" aria-hidden="true" />
                {tag}
              </span>
            ))}
          </div>
        )}
        {property.description && <p className="mt-1 break-words text-xs text-gray-600 dark:text-gray-300">{property.description}</p>}
        <p className={hint}>
          {t('properties.meta', {
            type: t(`properties.types.${property.value_type}`),
            date: new Date(property.updated_at).toLocaleString(),
          })}
        </p>
      </div>
      {canEdit && (
        <div className="ml-4 flex shrink-0 gap-1">
          {property.is_sensitive && (
            <button type="button" onClick={onReveal} disabled={busy} className={iconButton}
              aria-label={t(shown ? 'properties.hideValue' : 'properties.showValue', { key: property.key })}>
              {shown ? <EyeOff className="h-5 w-5" aria-hidden="true" /> : <Eye className="h-5 w-5" aria-hidden="true" />}
            </button>
          )}
          {!property.is_system && (
            <>
              <button type="button" onClick={onEdit} disabled={busy} className={iconButton} aria-label={t('properties.edit', { key: property.key })}>
                <Pencil className="h-5 w-5" aria-hidden="true" />
              </button>
              <button type="button" onClick={onDelete} disabled={busy} className={`${iconButton} text-red-600 dark:text-red-400`} aria-label={t('properties.delete', { key: property.key })}>
                <Trash2 className="h-5 w-5" aria-hidden="true" />
              </button>
            </>
          )}
        </div>
      )}
    </div>
  );
};

const PropertiesWindow = ({ artifact, onClose, onPropertiesUpdated }) => {
  const { t } = useTranslation('artifacts');
  const [properties, setProperties] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [saving, setSaving] = useState(false);
  const [editing, setEditing] = useState(null); // 'new', the ID of a property, or null
  const [revealed, setRevealed] = useState({}); // secret values on screen, by property
  const dirty = useRef(false);
  const request = useRef(0);
  const { can } = useCurrentUser();
  const canEdit = can(ACCESS.CONTRIBUTE);
  const { showDeleted, showError, showSuccess } = useToast();

  // Loads the first limit properties, or those after offset. Only the answer
  // to the latest request counts.
  const load = useCallback(async (limit = PAGE, offset = 0) => {
    request.current += 1;
    const mine = request.current;
    setLoading(true);
    setLoadError('');
    try {
      const page = await PropertiesAPI.getArtifactProperties(artifact.id, { limit, offset });
      if (mine !== request.current) return;
      setTotal(page.total);
      setProperties((before) => {
        if (!offset) return page.properties;
        const known = new Set(before.map((p) => p.id));
        return [...before, ...page.properties.filter((p) => !known.has(p.id))];
      });
    } catch (error) {
      if (mine === request.current) setLoadError(error.message);
    } finally {
      if (mine === request.current) setLoading(false);
    }
  }, [artifact.id]);

  useEffect(() => {
    load();
    return () => { request.current += 1; }; // closed: ignore the answer
  }, [load]);

  const reload = () => {
    setRevealed({});
    return load(Math.min(Math.max(PAGE, properties.length), MAX_PAGE));
  };

  const onDirty = useCallback((value) => { dirty.current = value; }, []);
  // Asks before typed text is lost, then goes on
  const leaveForm = async (then) => {
    if (dirty.current && !(await confirmAction({ action: 'discard', title: t('properties.discard') }))) return;
    then();
  };

  // Runs a change; the form shows why when it is refused.
  const save = async (change, message) => {
    setSaving(true);
    try {
      await change();
    } catch (error) {
      if (error.status === 409) reload(); // someone else changed it: show theirs behind the form
      throw error;
    } finally {
      setSaving(false);
    }
    setEditing(null);
    showSuccess(message);
    onPropertiesUpdated?.();
    await reload();
  };

  const remove = async (property) => {
    if (!(await confirmAction({ action: 'delete', title: t('properties.deleteConfirm', { key: property.key }) }))) return;
    setSaving(true);
    try {
      await PropertiesAPI.deleteProperty(property.id);
    } catch (error) {
      showError(t('properties.deleteFailed', { reason: error.message }));
      return;
    } finally {
      setSaving(false);
    }
    showDeleted(t('properties.deleted', { key: property.key }));
    onPropertiesUpdated?.();
    await reload();
  };

  const toggleSecret = async (property) => {
    if (revealed[property.id] !== undefined) {
      setRevealed(({ [property.id]: _hidden, ...rest }) => rest);
      return;
    }
    try {
      const full = await PropertiesAPI.revealProperty(property.id);
      if (full.masked) {
        showError(t('properties.revealDenied'));
        return;
      }
      setRevealed((r) => ({ ...r, [property.id]: full.value }));
    } catch (error) {
      showError(t('properties.revealFailed', { reason: error.message }));
    }
  };

  return (
    <Modal
      title={t('properties.title')}
      subtitle={shortLabel(artifact.name, artifact.version, ' - ')}
      onClose={() => leaveForm(onClose)}
      size="lg" keepOpen busy={saving} dark
      footer={<button type="button" onClick={() => leaveForm(onClose)} disabled={saving} className={modalButtonDark}>{t('common:buttons.close')}</button>}
    >
      {canEdit && editing !== 'new' && (
        <button type="button" onClick={() => leaveForm(() => setEditing('new'))} className={`${modalPrimary} mb-4 gap-2`}>
          <Plus className="h-4 w-4" aria-hidden="true" />
          {t('properties.add')}
        </button>
      )}
      {editing === 'new' && (
        <PropertyForm busy={saving} onDirty={onDirty} onCancel={() => setEditing(null)}
          onSubmit={(data) => save(() => PropertiesAPI.createProperty(artifact.id, data), t('properties.created'))} />
      )}

      {loadError && (
        <div role="alert" className="mb-4 flex flex-wrap items-center justify-between gap-3 rounded-lg bg-red-50 px-4 py-3 text-sm text-red-800 dark:bg-red-900/30 dark:text-red-200">
          <span className="break-words">{t('properties.loadFailed', { reason: loadError })}</span>
          <button type="button" onClick={reload} className={modalButtonDark}>{t('properties.retry')}</button>
        </div>
      )}
      {loading && !properties.length && (
        <div role="status" className="py-8 text-center">
          <div className="mx-auto h-8 w-8 animate-spin rounded-full border-b-2 border-blue-600 dark:border-blue-400" />
          <p className="mt-2 text-gray-600 dark:text-gray-300">{t('properties.loading')}</p>
        </div>
      )}
      {!loading && !loadError && !properties.length && editing !== 'new' && (
        <div className="py-8 text-center">
          <AlertCircle className="mx-auto mb-2 h-12 w-12 text-gray-400" aria-hidden="true" />
          <p className="text-gray-600 dark:text-gray-300">{t('properties.empty')}</p>
          {canEdit && <p className="mt-1 text-sm text-gray-500 dark:text-gray-400">{t('properties.emptyHint')}</p>}
        </div>
      )}
      <div className="space-y-2">
        {properties.map((property) => (property.id === editing ? (
          <PropertyForm key={property.id} property={property} busy={saving} onDirty={onDirty} onCancel={() => setEditing(null)}
            onSubmit={(data) => save(() => PropertiesAPI.updateProperty(property.id, data), t('properties.saved'))} />
        ) : (
          <PropertyRow key={property.id} t={t} property={property} canEdit={canEdit} busy={saving} revealed={revealed[property.id]}
            onReveal={() => toggleSecret(property)}
            onEdit={() => leaveForm(() => setEditing(property.id))}
            onDelete={() => remove(property)} />
        )))}
      </div>
      {properties.length > 0 && properties.length < total && (
        <div className="mt-4 flex flex-wrap items-center justify-between gap-3 text-sm text-gray-600 dark:text-gray-300">
          <span>{t('properties.shown', { shown: properties.length, total })}</span>
          <button type="button" onClick={() => load(PAGE, properties.length)} disabled={loading} className={modalButtonDark}>{t('properties.showMore')}</button>
        </div>
      )}
    </Modal>
  );
};

// A window of its own for each artifact, so that nothing of the last one shows
const PropertiesDialog = ({ isOpen, artifact, ...props }) => (
  isOpen && artifact ? <PropertiesWindow key={artifact.id} artifact={artifact} {...props} /> : null
);

export default PropertiesDialog;
