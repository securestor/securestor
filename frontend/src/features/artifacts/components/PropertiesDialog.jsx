import React, { useState, useEffect, useId } from 'react';
import { X, Plus, Save, Pencil, Tag, Lock, AlertCircle } from 'lucide-react';
import PropertiesAPI from '../../../services/api/propertiesAPI';
import { useToast } from '../../../context/ToastContext';
import { useCurrentUser } from '../../../hooks/useCurrentUser';
import { ACCESS } from '../../access/screenAccess';
import { shortLabel } from '../../../utils/shorten';
import { confirmAction } from '../../../components/common/ConfirmDialog/confirmAction';

const field = 'w-full px-3 py-2 border border-gray-300 rounded focus:ring-2 focus:ring-blue-500';
const VALUE_HINTS = {
  number: 'A number, for example 42 or 1.5',
  boolean: 'true or false',
  json: 'Valid JSON, for example {"team": "core"}',
  array: 'A JSON array, for example ["a", "b"]',
};
const KEY_FORMAT = /^[a-zA-Z0-9._-]+$/;

// PropertyForm adds a property, or edits the one given. A property keeps its
// key. A secret's value is never shown here: leaving the field empty keeps it.
export function PropertyForm({ property, busy, onSubmit, onCancel }) {
  const id = useId();
  const editing = Boolean(property);
  const secret = editing && property.is_sensitive;
  const [error, setError] = useState('');
  const [form, setForm] = useState({
    key: property?.key || '',
    value: secret ? '' : property?.value || '',
    value_type: property?.value_type || 'string',
    is_sensitive: property?.is_sensitive || false,
    is_multi_value: property?.is_multi_value || false,
    tags: (property?.tags || []).join(', '),
    description: property?.description || '',
  });
  const set = (name) => (e) => setForm((f) => ({ ...f, [name]: e.target.type === 'checkbox' ? e.target.checked : e.target.value }));

  const submit = async (e) => {
    e.preventDefault();
    if (!KEY_FORMAT.test(form.key)) {
      setError(form.key ? 'Key can only contain letters, numbers, dots, underscores, and hyphens' : 'Give the property a key');
      return;
    }
    if (!form.value && !secret) {
      setError('Give the property a value');
      return;
    }
    const tags = form.tags.split(',').map((t) => t.trim()).filter(Boolean);
    let data = { ...form, tags };
    if (editing) {
      data = { value_type: form.value_type, is_sensitive: form.is_sensitive, tags, description: form.description };
      if (form.value && (secret || form.value !== property.value)) data.value = form.value;
    }
    setError('');
    try {
      await onSubmit(data);
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <form onSubmit={submit} aria-label={editing ? `Edit ${property.key}` : 'New property'} className="bg-gray-50 rounded-lg p-4 mb-4 space-y-4">
      <h3 className="text-lg font-medium break-all">{editing ? `Edit ${property.key}` : 'Create New Property'}</h3>
      {!editing && (
        <div>
          <label htmlFor={`${id}-key`} className="block text-sm font-medium text-gray-700 mb-1">Key *</label>
          <input id={`${id}-key`} type="text" maxLength={255} value={form.key} onChange={set('key')} placeholder="custom.version" className={field} />
          <p className="text-xs text-gray-500 mt-1">Format: letters, numbers, dots, hyphens, underscores</p>
        </div>
      )}
      <div>
        <label htmlFor={`${id}-value`} className="block text-sm font-medium text-gray-700 mb-1">{secret ? 'New value' : 'Value *'}</label>
        <textarea id={`${id}-value`} value={form.value} onChange={set('value')} rows={3} className={field}
          placeholder={secret ? 'Leave empty to keep the current value' : '1.0.0'} />
        {VALUE_HINTS[form.value_type] && <p className="text-xs text-gray-500 mt-1">{VALUE_HINTS[form.value_type]}</p>}
      </div>
      <div>
        <label htmlFor={`${id}-type`} className="block text-sm font-medium text-gray-700 mb-1">Type</label>
        <select id={`${id}-type`} value={form.value_type} onChange={set('value_type')} className={field}>
          <option value="string">String</option>
          <option value="number">Number</option>
          <option value="boolean">Boolean</option>
          <option value="json">JSON</option>
          <option value="array">Array</option>
        </select>
      </div>
      <div className="flex flex-wrap gap-4">
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={form.is_sensitive} onChange={set('is_sensitive')} className="rounded" />
          <Lock className="w-4 h-4" aria-hidden="true" />
          <span className="text-sm">Sensitive (encrypted)</span>
        </label>
        {!editing && (
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={form.is_multi_value} onChange={set('is_multi_value')} className="rounded" />
            <span className="text-sm">Multi-value</span>
          </label>
        )}
      </div>
      <div>
        <label htmlFor={`${id}-tags`} className="block text-sm font-medium text-gray-700 mb-1">Tags (comma-separated)</label>
        <input id={`${id}-tags`} type="text" value={form.tags} onChange={set('tags')} placeholder="release, production, v1" className={field} />
      </div>
      <div>
        <label htmlFor={`${id}-description`} className="block text-sm font-medium text-gray-700 mb-1">Description</label>
        <textarea id={`${id}-description`} maxLength={1024} value={form.description} onChange={set('description')} placeholder="Optional description" rows={2} className={field} />
      </div>
      {error && <p role="alert" className="rounded bg-red-50 px-3 py-2 text-sm text-red-800">{error}</p>}
      <div className="flex gap-2">
        <button type="submit" disabled={busy} className="flex items-center gap-2 px-4 py-2 bg-green-600 text-white rounded hover:bg-green-700 disabled:opacity-50">
          <Save className="w-4 h-4" aria-hidden="true" />
          {editing ? 'Save' : 'Create'}
        </button>
        <button type="button" onClick={onCancel} className="px-4 py-2 bg-gray-200 text-gray-700 rounded hover:bg-gray-300">Cancel</button>
      </div>
    </form>
  );
}

const PropertiesDialog = ({ 
  isOpen, 
  onClose, 
  artifact, 
  onPropertiesUpdated 
}) => {
  const [properties, setProperties] = useState([]);
  const [loading, setLoading] = useState(false);
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [editingId, setEditingId] = useState(null);
  const { can } = useCurrentUser();
  const canEdit = can(ACCESS.CONTRIBUTE);
  const { showDeleted, showError, showSuccess } = useToast();

  useEffect(() => {
    if (isOpen && artifact) {
      setShowCreateForm(false);
      setEditingId(null);
      loadProperties();
    }
  }, [isOpen, artifact]);

  const loadProperties = async () => {
    try {
      setLoading(true);
      const data = await PropertiesAPI.getArtifactProperties(artifact.id);
      setProperties(data);
    } catch (error) {
      showError('Failed to load properties: ' + error.message);
    } finally {
      setLoading(false);
    }
  };

  // Runs a change; the form shows why when it is refused.
  const save = async (change, message, done) => {
    setLoading(true);
    try {
      await change();
      showSuccess(message);
      done();
      await loadProperties();
      onPropertiesUpdated?.();
    } finally {
      setLoading(false);
    }
  };

  const handleCreateProperty = (data) =>
    save(() => PropertiesAPI.createProperty(artifact.id, data), 'Property created successfully', () => setShowCreateForm(false));

  const handleUpdateProperty = (data) =>
    save(() => PropertiesAPI.updateProperty(editingId, data), 'Property saved', () => setEditingId(null));

  const handleDeleteProperty = async (property) => {
    if (!(await confirmAction({ action: 'delete', title: `Delete the property "${property.key}"?` }))) {
      return;
    }

    try {
      setLoading(true);
      await PropertiesAPI.deleteProperty(property.id);
      showDeleted(`Property "${property.key}" deleted`);
      await loadProperties();
      
      if (onPropertiesUpdated) {
        onPropertiesUpdated();
      }
    } catch (error) {
      showError('Failed to delete property: ' + error.message);
    } finally {
      setLoading(false);
    }
  };

  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50">
      <div className="bg-white rounded-lg shadow-xl w-full max-w-4xl max-h-[90vh] overflow-hidden">
        {/* Header */}
        <div className="flex items-center justify-between p-6 border-b">
          <div className="min-w-0">
            <h2 className="text-xl font-semibold">Artifact Properties</h2>
            <p className="break-words text-sm text-gray-600 mt-1" title={`${artifact?.name} - ${artifact?.version}`}>
              {shortLabel(artifact?.name, artifact?.version, ' - ')}
            </p>
          </div>
          <button
            onClick={onClose}
            aria-label="Close"
            className="text-gray-400 hover:text-gray-600"
          >
            <X className="w-6 h-6" />
          </button>
        </div>

        {/* Content */}
        <div className="p-6 overflow-y-auto max-h-[calc(90vh-180px)]">
          {/* Create Property Button */}
          {canEdit && !showCreateForm && (
            <button
              onClick={() => { setEditingId(null); setShowCreateForm(true); }}
              className="flex items-center gap-2 px-4 py-2 bg-blue-600 text-white rounded hover:bg-blue-700 mb-4"
            >
              <Plus className="w-4 h-4" />
              Add Property
            </button>
          )}

          {showCreateForm && (
            <PropertyForm busy={loading} onSubmit={handleCreateProperty} onCancel={() => setShowCreateForm(false)} />
          )}

          {/* Properties List */}
          {loading && !properties.length ? (
            <div className="text-center py-8">
              <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-blue-600 mx-auto"></div>
              <p className="text-gray-600 mt-2">Loading properties...</p>
            </div>
          ) : properties.length === 0 ? (
            <div className="text-center py-8">
              <AlertCircle className="w-12 h-12 text-gray-400 mx-auto mb-2" />
              <p className="text-gray-600">No properties found</p>
              {canEdit && <p className="text-sm text-gray-500 mt-1">Create one to get started</p>}
            </div>
          ) : (
            <div className="space-y-2">
              {properties.map((property) => (property.id === editingId ? (
                <PropertyForm key={property.id} property={property} busy={loading} onSubmit={handleUpdateProperty} onCancel={() => setEditingId(null)} />
              ) : (
                <div
                  key={property.id}
                  className="flex items-start justify-between p-4 bg-white border rounded hover:shadow-sm"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="font-medium text-gray-900 break-all">{property.key}</span>
                      {property.is_sensitive && (
                        <Lock className="w-4 h-4 text-orange-500" />
                      )}
                      {property.is_system && (
                        <span className="px-2 py-1 text-xs bg-blue-100 text-blue-700 rounded">
                          System
                        </span>
                      )}
                    </div>
                    <div className="mt-1 text-sm text-gray-600">
                      {property.is_sensitive && !property.value ? (
                        <span className="text-orange-600">••••••••</span>
                      ) : (
                        <span className="block max-h-40 overflow-y-auto whitespace-pre-wrap break-all">{property.value}</span>
                      )}
                    </div>
                    {property.tags && property.tags.length > 0 && (
                      <div className="mt-2 flex flex-wrap gap-1">
                        {property.tags.map((tag, idx) => (
                          <span
                            key={idx}
                            className="inline-flex items-center gap-1 px-2 py-1 text-xs bg-gray-100 text-gray-700 rounded"
                          >
                            <Tag className="w-3 h-3" />
                            {tag}
                          </span>
                        ))}
                      </div>
                    )}
                    {property.description && (
                      <p className="mt-1 text-xs text-gray-500">{property.description}</p>
                    )}
                    <p className="mt-1 text-xs text-gray-400">
                      Type: {property.value_type} | Updated: {new Date(property.updated_at).toLocaleString()}
                    </p>
                  </div>
                  
                  {canEdit && !property.is_system && (
                    <div className="ml-4 flex shrink-0 gap-2">
                      <button
                        onClick={() => { setShowCreateForm(false); setEditingId(property.id); }}
                        className="text-gray-500 hover:text-blue-700"
                        title="Edit property"
                        aria-label={`Edit ${property.key}`}
                      >
                        <Pencil className="w-5 h-5" />
                      </button>
                      <button
                        onClick={() => handleDeleteProperty(property)}
                        className="text-red-600 hover:text-red-800"
                        title="Delete property"
                        aria-label={`Delete ${property.key}`}
                      >
                        <X className="w-5 h-5" />
                      </button>
                    </div>
                  )}
                </div>
              )))}
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="flex justify-end gap-2 p-6 border-t bg-gray-50">
          <button
            onClick={onClose}
            className="px-4 py-2 bg-gray-200 text-gray-700 rounded hover:bg-gray-300"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
};

export default PropertiesDialog;
