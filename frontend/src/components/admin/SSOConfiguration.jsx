import React, { Suspense, useState, useEffect } from 'react';
import {
  Plus,
  Edit,
  Trash2,
  TestTube,
  Shield,
  CheckCircle,
  XCircle,
  AlertCircle,
  Eye,
  EyeOff,
  X,
} from 'lucide-react';
import { useEntitlement } from '../../context/LicenseContext';
import { showPreviewFeatures } from '../../features/licensing/screenEntitlements';
import { PlanBadge } from '../license/PlanBadge';
import { signInForm } from '../../extension';
import { confirmAction } from '../../components/common/ConfirmDialog/confirmAction';
import { useToast } from '../../context/ToastContext';

export const BUILT_IN_ROLES = [
  { value: 'admin', label: 'Administrator' },
  { value: 'artifact_admin', label: 'Artifact Administrator' },
  { value: 'auditor', label: 'Auditor' },
  { value: 'developer', label: 'Developer' },
  { value: 'security_admin', label: 'Security Administrator' },
  { value: 'viewer', label: 'Viewer' },
];

// Until December 2026 this form offered names the server does not have
// (USER, TENANT_ADMIN, DEVELOPER, ...). Shows such a setting as the role it means.
export const currentRole = (stored, roles) => {
  if (roles.some((r) => r.value === stored)) return stored;
  const name = (stored || '').toLowerCase();
  const meant = { '': 'viewer', user: 'viewer', tenant_admin: 'admin' }[name] || name;
  return roles.find((r) => r.value.toLowerCase() === meant)?.value || stored;
};

const SSOConfiguration = () => {
  // SAML is a Team-plan feature (OIDC is in every plan); the API enforces it too
  const samlPlan = useEntitlement('saml_sso');
  const SAMLForm = signInForm('saml');
  const saml = { ...samlPlan, available: samlPlan.available && Boolean(SAMLForm) };
  const [providers, setProviders] = useState([]);
  const [selectedProvider, setSelectedProvider] = useState(null);
  const [openDialog, setOpenDialog] = useState(false);
  const [dialogMode, setDialogMode] = useState('create');
  const [testResult, setTestResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [showSecrets, setShowSecrets] = useState({});
  const [error, setError] = useState(null);
  const [success, setSuccess] = useState(null);
  const { showDeleted } = useToast();

  const [formData, setFormData] = useState({
    provider_name: '',
    provider_type: 'oidc',
    protocol: 'oidc',
    is_enabled: true,
    is_default: false,
    auto_provision_users: true,
    auto_update_user_attributes: true,
    enforce_sso: false,
    default_role: 'viewer',
    allowed_domains: [],
    role_mapping: {},
    user_attribute_mapping: {},
    require_mfa: false,
    session_timeout_minutes: 480,
    oidc_issuer_url: '',
    oidc_client_id: '',
    oidc_client_secret: '',
    oidc_scopes: ['openid', 'profile', 'email'],
    saml_entity_id: '',
    saml_sso_service_url: '',
    saml_x509_certificate: '',
    saml_name_id_format: '',
    ldap_server_url: '',
    ldap_bind_dn: '',
    ldap_bind_password: '',
    ldap_base_dn: '',
    ldap_user_filter: '',
  });

  const [roleMappings, setRoleMappings] = useState([]);
  const [attributeMappings, setAttributeMappings] = useState([]);
  const [domainList, setDomainList] = useState([]);
  const [newDomain, setNewDomain] = useState('');

  const [availableRoles, setAvailableRoles] = useState(BUILT_IN_ROLES);

  const mappableAttributes = [
    { key: 'email', label: 'Email' },
    { key: 'given_name', label: 'First Name' },
    { key: 'family_name', label: 'Last Name' },
    { key: 'name', label: 'Full Name' },
    { key: 'preferred_username', label: 'Username' },
    { key: 'phone_number', label: 'Phone' },
    { key: 'department', label: 'Department' },
    { key: 'title', label: 'Job Title' },
  ];

  const providerTemplates = {
    'Azure AD': {
      provider_type: 'oidc',
      protocol: 'oidc',
      oidc_issuer_url: 'https://login.microsoftonline.com/{tenant-id}/v2.0',
      oidc_scopes: ['openid', 'profile', 'email'],
    },
    'Okta': {
      provider_type: 'oidc',
      protocol: 'oidc',
      oidc_issuer_url: 'https://{your-okta-domain}.okta.com',
      oidc_scopes: ['openid', 'profile', 'email', 'groups'],
    },
    'Google Workspace': {
      provider_type: 'oidc',
      protocol: 'oidc',
      oidc_issuer_url: 'https://accounts.google.com',
      oidc_scopes: ['openid', 'profile', 'email'],
    },
    'Keycloak': {
      provider_type: 'oidc',
      protocol: 'oidc',
      oidc_issuer_url: 'https://keycloak.example.com/realms/master',
      oidc_scopes: ['openid', 'profile', 'email', 'groups'],
    },
  };

  useEffect(() => {
    fetchProviders();
  }, []);

  const getTenantIdFromContext = () => {
    const user = JSON.parse(localStorage.getItem('user') || '{}');
    return user.tenant_id || localStorage.getItem('tenant_id');
  };

  const fetchProviders = async () => {
    setLoading(true);
    try {
      const tenantId = getTenantIdFromContext();
      const response = await fetch(`/api/v1/tenants/${tenantId}/sso/providers`, {
        headers: {
          'Content-Type': 'application/json',
        },
      });
      
      if (!response.ok) throw new Error('Failed to fetch SSO providers');
      
      const data = await response.json();
      setProviders(data || []);
      setError(null);
    } catch (err) {
      setError(err.message || 'Failed to load SSO providers');
    } finally {
      setLoading(false);
    }
  };

  // The organization's own roles; the built-in ones if they can't be loaded.
  const loadRoles = async () => {
    try {
      const response = await fetch('/api/v1/roles?include_system=true&limit=100&sort_by=name');
      const roles = response.ok ? ((await response.json()).roles || []) : [];
      if (roles.length === 0) return BUILT_IN_ROLES;
      const options = roles.map((r) => ({ value: r.name, label: r.display_name || r.name }));
      setAvailableRoles(options);
      return options;
    } catch {
      return BUILT_IN_ROLES;
    }
  };

  const handleOpenDialog = async (mode, listedProvider = null) => {
    let provider = listedProvider;
    const roles = await loadRoles();
    if (listedProvider) {
      // The list omits configuration details, so load the full provider
      try {
        const tenantId = getTenantIdFromContext();
        const response = await fetch(`/api/v1/tenants/${tenantId}/sso/providers/${listedProvider.provider_id}`);
        if (!response.ok) throw new Error('Failed to load SSO provider');
        provider = { ...listedProvider, ...(await response.json()) };
      } catch (err) {
        setError(err.message || 'Failed to load SSO provider');
        return;
      }
    }
    setDialogMode(mode);
    if (provider) {
      setSelectedProvider(provider);
      setFormData({
        ...provider,
        protocol: provider.protocol || provider.provider_type || 'oidc',
        is_enabled: provider.enabled ?? provider.is_enabled ?? false,
        allowed_domains: provider.allowed_domains || [],
        default_role: currentRole(provider.default_role, roles),
        role_mapping: provider.role_mapping || {},
        user_attribute_mapping: provider.user_attribute_mapping || {},
        oidc_scopes: provider.oidc_scopes || ['openid', 'profile', 'email'],
      });
      
      const roleMappingArray = Object.entries(provider.role_mapping || {}).map(([idpGroup, role]) => ({
        id: Math.random().toString(36).substr(2, 9),
        idp_group: idpGroup,
        role: currentRole(role, roles),
      }));
      setRoleMappings(roleMappingArray);
      
      const attrMappingArray = Object.entries(provider.user_attribute_mapping || {}).map(([userAttr, idpAttr]) => ({
        id: Math.random().toString(36).substr(2, 9),
        user_attribute: userAttr,
        idp_attribute: idpAttr,
      }));
      setAttributeMappings(attrMappingArray);
      
      setDomainList(provider.allowed_domains || []);
    } else {
      resetFormData();
    }
    setOpenDialog(true);
  };

  const handleCloseDialog = () => {
    setOpenDialog(false);
    setSelectedProvider(null);
    resetFormData();
    setTestResult(null);
  };

  const resetFormData = () => {
    setFormData({
      provider_name: '',
      provider_type: 'oidc',
      protocol: 'oidc',
      is_enabled: true,
      is_default: false,
      auto_provision_users: true,
      auto_update_user_attributes: true,
      enforce_sso: false,
      default_role: 'viewer',
      allowed_domains: [],
      role_mapping: {},
      user_attribute_mapping: {},
      require_mfa: false,
      session_timeout_minutes: 480,
      oidc_issuer_url: '',
      oidc_client_id: '',
      oidc_client_secret: '',
      oidc_scopes: ['openid', 'profile', 'email'],
      saml_entity_id: '',
      saml_sso_service_url: '',
      saml_x509_certificate: '',
      saml_name_id_format: '',
      ldap_server_url: '',
      ldap_bind_dn: '',
      ldap_bind_password: '',
      ldap_base_dn: '',
      ldap_user_filter: '',
    });
    setRoleMappings([]);
    setAttributeMappings([]);
    setDomainList([]);
  };

  const handleApplyTemplate = (templateName) => {
    const template = providerTemplates[templateName];
    if (template) {
      setFormData(prev => ({
        ...prev,
        ...template,
      }));
      setSuccess(`Applied ${templateName} template`);
    }
  };

  const handleSaveProvider = async () => {
    try {
      setLoading(true);
      const tenantId = getTenantIdFromContext();
      const url = dialogMode === 'create'
        ? `/api/v1/tenants/${tenantId}/sso/providers`
        : `/api/v1/tenants/${tenantId}/sso/providers/${selectedProvider.provider_id}`;
      
      const method = dialogMode === 'create' ? 'POST' : 'PUT';
      
      const roleMappingObject = {};
      roleMappings.forEach(mapping => {
        if (mapping.idp_group && mapping.role) {
          roleMappingObject[mapping.idp_group] = mapping.role;
        }
      });
      
      const attrMappingObject = {};
      attributeMappings.forEach(mapping => {
        if (mapping.user_attribute && mapping.idp_attribute) {
          attrMappingObject[mapping.user_attribute] = mapping.idp_attribute;
        }
      });
      
      const { is_enabled, ...providerConfig } = formData;
      const payload = {
        ...providerConfig,
        enabled: is_enabled,
        role_mapping: roleMappingObject,
        user_attribute_mapping: attrMappingObject,
        allowed_domains: domainList,
      };
      
      const response = await fetch(url, {
        method,
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(payload),
      });

      if (!response.ok) {
        const error = await response.json();
        throw new Error(error.error || 'Failed to save provider');
      }

      setSuccess(`SSO provider ${dialogMode === 'create' ? 'created' : 'updated'} successfully`);
      handleCloseDialog();
      await fetchProviders();
    } catch (err) {
      setError(err.message || 'Failed to save provider');
    } finally {
      setLoading(false);
    }
  };

  const handleDeleteProvider = async (provider) => {
    if (!(await confirmAction({ action: 'delete', title: `Delete the sign-in provider "${provider.provider_name}"?`, message: 'Users can no longer sign in with it.' }))) return;

    try {
      setLoading(true);
      const tenantId = getTenantIdFromContext();
      const response = await fetch(`/api/v1/tenants/${tenantId}/sso/providers/${provider.provider_id}`, {
        method: 'DELETE',
      });

      if (!response.ok) throw new Error('Failed to delete provider');

      showDeleted(`Sign-in provider "${provider.provider_name}" deleted`);
      fetchProviders();
    } catch (err) {
      setError(err.message || 'Failed to delete provider');
    } finally {
      setLoading(false);
    }
  };

  const handleTestConnection = async (providerId) => {
    try {
      setLoading(true);
      setTestResult(null);
      const tenantId = getTenantIdFromContext();
      const response = await fetch(`/api/v1/tenants/${tenantId}/sso/providers/${providerId}/test`, {
        method: 'POST',
      });

      const result = await response.json();
      setTestResult(result);

      if (response.ok && (result.success ?? result.status === 'success')) {
        setSuccess('Connection test successful');
      } else {
        setError('Connection test failed: ' + (result.error || result.message || `HTTP ${response.status}`));
      }
    } catch (err) {
      setError(err.message || 'Failed to test connection');
    } finally {
      setLoading(false);
    }
  };

  const handleFormChange = (field, value) => {
    setFormData(prev => ({
      ...prev,
      [field]: value,
    }));
  };

  const toggleShowSecret = (field) => {
    setShowSecrets(prev => ({
      ...prev,
      [field]: !prev[field],
    }));
  };

  const addRoleMapping = () => {
    setRoleMappings(prev => [...prev, {
      id: Math.random().toString(36).substr(2, 9),
      idp_group: '',
      role: 'viewer',
    }]);
  };

  const updateRoleMapping = (id, field, value) => {
    setRoleMappings(prev => prev.map(mapping =>
      mapping.id === id ? { ...mapping, [field]: value } : mapping
    ));
  };

  const removeRoleMapping = (id) => {
    setRoleMappings(prev => prev.filter(mapping => mapping.id !== id));
  };

  const addAttributeMapping = () => {
    setAttributeMappings(prev => [...prev, {
      id: Math.random().toString(36).substr(2, 9),
      user_attribute: '',
      idp_attribute: '',
    }]);
  };

  const updateAttributeMapping = (id, field, value) => {
    setAttributeMappings(prev => prev.map(mapping =>
      mapping.id === id ? { ...mapping, [field]: value } : mapping
    ));
  };

  const removeAttributeMapping = (id) => {
    setAttributeMappings(prev => prev.filter(mapping => mapping.id !== id));
  };

  const addDomain = () => {
    const domain = newDomain.trim();
    if (!domain) return;
    setDomainList(prev => (prev.includes(domain) ? prev : [...prev, domain]));
    setNewDomain('');
  };

  const removeDomain = (index) => {
    setDomainList(prev => prev.filter((_, i) => i !== index));
  };

  const renderProviderCard = (provider) => {
    const isEnabled = provider.enabled ?? provider.is_enabled ?? false;
    const statusIcon = isEnabled ? (
      <CheckCircle className="w-5 h-5 text-green-500" />
    ) : (
      <XCircle className="w-5 h-5 text-gray-400" />
    );

    return (
      <div key={provider.provider_id} className="bg-white dark:bg-gray-800 border border-gray-200 dark:border-gray-700 rounded-lg p-6 mb-4">
        <div className="flex items-start justify-between mb-4">
          <div className="flex items-center space-x-3">
            {statusIcon}
            <div>
              <div className="flex items-center space-x-2">
                <h3 className="text-lg font-semibold text-gray-900 dark:text-white">{provider.provider_name}</h3>
                <span className="px-2 py-1 text-xs font-medium rounded bg-blue-100 dark:bg-blue-900 text-blue-800 dark:text-blue-200">
                  {(provider.protocol || provider.provider_type)?.toUpperCase()}
                </span>
                {provider.is_default && (
                  <span className="px-2 py-1 text-xs font-medium rounded bg-green-100 dark:bg-green-900 text-green-800 dark:text-green-200">
                    Default
                  </span>
                )}
                {provider.enforce_sso && (
                  <span className="px-2 py-1 text-xs font-medium rounded bg-yellow-100 dark:bg-yellow-900 text-yellow-800 dark:text-yellow-200">
                    Enforced
                  </span>
                )}
              </div>
              <p className="text-sm text-gray-600 dark:text-gray-400 mt-1">Provider Type: {provider.provider_type}</p>
            </div>
          </div>
          <div className="flex items-center space-x-2">
            <button
              onClick={() => handleTestConnection(provider.provider_id)}
              className="p-2 text-gray-600 dark:text-gray-400 hover:bg-gray-100 dark:hover:bg-gray-700 rounded transition"
              title="Test Connection"
            >
              <TestTube className="w-5 h-5" />
            </button>
            <button
              onClick={() => handleOpenDialog('edit', provider)}
              className="p-2 text-gray-600 dark:text-gray-400 hover:bg-gray-100 dark:hover:bg-gray-700 rounded transition"
              title="Edit"
            >
              <Edit className="w-5 h-5" />
            </button>
            <button
              onClick={() => handleDeleteProvider(provider)}
              className="p-2 text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-900/20 rounded transition"
              title="Delete"
            >
              <Trash2 className="w-5 h-5" />
            </button>
          </div>
        </div>

        <div className="grid grid-cols-2 gap-4 text-sm">
          <div>
            <span className="text-gray-600 dark:text-gray-400">Status:</span>
            <span className="ml-2 text-gray-900 dark:text-white">{isEnabled ? 'Enabled' : 'Disabled'}</span>
          </div>
          <div>
            <span className="text-gray-600 dark:text-gray-400">Auto Provision:</span>
            <span className="ml-2 text-gray-900 dark:text-white">{provider.auto_provision_users ? 'Yes' : 'No'}</span>
          </div>
          <div>
            <span className="text-gray-600 dark:text-gray-400">Default Role:</span>
            <span className="ml-2 text-gray-900 dark:text-white">{provider.default_role}</span>
          </div>
          <div>
            <span className="text-gray-600 dark:text-gray-400">Allowed Domains:</span>
            <span className="ml-2 text-gray-900 dark:text-white">{provider.allowed_domains?.length || 0}</span>
          </div>
          <div>
            <span className="text-gray-600 dark:text-gray-400">Role Mappings:</span>
            <span className="ml-2 text-gray-900 dark:text-white">{Object.keys(provider.role_mapping || {}).length}</span>
          </div>
          <div>
            <span className="text-gray-600 dark:text-gray-400">MFA Required:</span>
            <span className="ml-2 text-gray-900 dark:text-white">{provider.require_mfa ? 'Yes' : 'No'}</span>
          </div>
        </div>

        {Object.keys(provider.role_mapping || {}).length > 0 && (
          <div className="mt-4">
            <p className="text-sm font-medium text-gray-700 dark:text-gray-300 mb-2">Role Mappings:</p>
            <div className="flex flex-wrap gap-2">
              {Object.entries(provider.role_mapping || {}).slice(0, 3).map(([group, role]) => (
                <span key={group} className="px-2 py-1 text-xs bg-gray-100 dark:bg-gray-700 text-gray-700 dark:text-gray-300 rounded border border-gray-300 dark:border-gray-600">
                  {group} → {role}
                </span>
              ))}
              {Object.keys(provider.role_mapping || {}).length > 3 && (
                <span className="px-2 py-1 text-xs bg-gray-100 dark:bg-gray-700 text-gray-700 dark:text-gray-300 rounded border border-gray-300 dark:border-gray-600">
                  +{Object.keys(provider.role_mapping).length - 3} more
                </span>
              )}
            </div>
          </div>
        )}
      </div>
    );
  };

  if (loading && providers.length === 0) {
    return (
      <div className="p-6">
        <div className="flex items-center justify-center min-h-96">
          <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-600"></div>
        </div>
      </div>
    );
  }

  return (
    <div className="p-6">
      {/* Header */}
      <div className="flex justify-between items-start mb-6">
        <div>
          <h1 className="text-3xl font-bold text-gray-900 dark:text-white">SSO Configuration</h1>
          <p className="text-gray-600 dark:text-gray-400 mt-1">Configure Single Sign-On providers for your tenant</p>
        </div>
        <button
          onClick={() => handleOpenDialog('create')}
          className="inline-flex items-center px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white font-medium rounded-lg transition-colors duration-200"
        >
          <Plus className="w-5 h-5 mr-2" />
          Add SSO Provider
        </button>
      </div>

      {/* Alerts */}
      {error && (
        <div className="bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 rounded-lg p-4 flex items-center justify-between mb-4">
          <div className="flex items-center">
            <AlertCircle className="w-5 h-5 text-red-500 mr-3" />
            <span className="text-red-800 dark:text-red-200">{error}</span>
          </div>
          <button onClick={() => setError(null)} className="text-red-500 hover:text-red-700">
            <X className="w-5 h-5" />
          </button>
        </div>
      )}

      {success && (
        <div className="bg-green-50 dark:bg-green-900/20 border border-green-200 dark:border-green-800 rounded-lg p-4 flex items-center justify-between mb-4">
          <div className="flex items-center">
            <CheckCircle className="w-5 h-5 text-green-500 mr-3" />
            <span className="text-green-800 dark:text-green-200">{success}</span>
          </div>
          <button onClick={() => setSuccess(null)} className="text-green-500 hover:text-green-700">
            <X className="w-5 h-5" />
          </button>
        </div>
      )}

      {/* Empty State or Provider List */}
      {providers.length === 0 ? (
        <div className="bg-white dark:bg-gray-800 border border-gray-200 dark:border-gray-700 rounded-lg p-12 text-center">
          <Shield className="w-16 h-16 text-gray-400 mx-auto mb-4" />
          <h3 className="text-xl font-semibold text-gray-900 dark:text-white mb-2">No SSO Providers Configured</h3>
          <p className="text-gray-600 dark:text-gray-400 mb-4">Get started by adding your first SSO provider</p>
          <button
            onClick={() => handleOpenDialog('create')}
            className="inline-flex items-center px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white font-medium rounded-lg transition-colors duration-200"
          >
            <Plus className="w-5 h-5 mr-2" />
            Add SSO Provider
          </button>
        </div>
      ) : (
        <div>
          {providers.map(renderProviderCard)}
        </div>
      )}

      {/* Configuration Dialog */}
      {openDialog && (
        <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50 p-4 overflow-y-auto">
          <div className="bg-white dark:bg-gray-800 rounded-lg shadow-xl w-full max-w-4xl max-h-[90vh] overflow-y-auto">
            {/* Dialog Header */}
            <div className="sticky top-0 bg-white dark:bg-gray-800 border-b border-gray-200 dark:border-gray-700 px-6 py-4 flex items-center justify-between z-10">
              <h2 className="text-xl font-semibold text-gray-900 dark:text-white">
                {dialogMode === 'create' ? 'Add SSO Provider' : 'Edit SSO Provider'}
              </h2>
              <button onClick={handleCloseDialog} className="text-gray-500 hover:text-gray-700 dark:hover:text-gray-300">
                <X className="w-6 h-6" />
              </button>
            </div>

            {/* Dialog Content */}
            <div className="px-6 py-4 space-y-6">
              {/* Templates */}
              <div>
                <label className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-2">Quick Templates</label>
                <div className="flex flex-wrap gap-2">
                  {Object.keys(providerTemplates).map((templateName) => (
                    <button
                      key={templateName}
                      onClick={() => handleApplyTemplate(templateName)}
                      className="px-3 py-1.5 text-sm border border-gray-300 dark:border-gray-600 rounded hover:bg-gray-50 dark:hover:bg-gray-700 text-gray-700 dark:text-gray-300"
                    >
                      {templateName}
                    </button>
                  ))}
                </div>
              </div>

              <div className="border-t border-gray-200 dark:border-gray-700 pt-6">
                <h3 className="text-lg font-semibold text-gray-900 dark:text-white mb-4">Basic Configuration</h3>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="md:col-span-2">
                    <label className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">
                      Provider Name *
                    </label>
                    <input
                      type="text"
                      value={formData.provider_name}
                      onChange={(e) => handleFormChange('provider_name', e.target.value)}
                      className="w-full px-3 py-2 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-white focus:ring-2 focus:ring-blue-500"
                      placeholder="e.g., Azure AD Production"
                    />
                  </div>

                  <div>
                    <label className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">
                      Protocol *
                    </label>
                    <select
                      value={formData.protocol}
                      onChange={(e) => {
                        handleFormChange('protocol', e.target.value);
                        handleFormChange('provider_type', e.target.value);
                      }}
                      className="w-full px-3 py-2 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-white focus:ring-2 focus:ring-blue-500"
                    >
                      <option value="oidc">OIDC (OpenID Connect)</option>
                      <option value="saml" disabled={!saml.available && formData.protocol !== 'saml'}>
                        {saml.available ? 'SAML 2.0' : `SAML 2.0 (${saml.requiredPlan || 'Team'} plan)`}
                      </option>
                      {/* LDAP sign-in is not implemented on the server yet */}
                      {(showPreviewFeatures() || formData.protocol === 'ldap') && <option value="ldap">LDAP (preview)</option>}
                    </select>
                    {!saml.available && (
                      <p className="mt-1 flex items-center gap-2 text-xs text-gray-500 dark:text-gray-400">
                        SAML single sign-on is included in the <PlanBadge plan={saml.requiredPlan || 'Team'} /> plan. OIDC works in every plan.
                      </p>
                    )}
                  </div>

                  <div>
                    <label className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">
                      Default Role *
                    </label>
                    <select
                      value={formData.default_role}
                      onChange={(e) => handleFormChange('default_role', e.target.value)}
                      className="w-full px-3 py-2 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-white focus:ring-2 focus:ring-blue-500"
                    >
                      {availableRoles.map(role => (
                        <option key={role.value} value={role.value}>{role.label}</option>
                      ))}
                    </select>
                  </div>

                  <div className="flex items-center space-x-6">
                    <label className="flex items-center space-x-2">
                      <input
                        type="checkbox"
                        checked={formData.is_enabled}
                        onChange={(e) => handleFormChange('is_enabled', e.target.checked)}
                        className="rounded border-gray-300 text-blue-600 focus:ring-blue-500"
                      />
                      <span className="text-sm text-gray-700 dark:text-gray-300">Enable Provider</span>
                    </label>
                  </div>
                </div>
              </div>

              {/* JIT Provisioning & Security */}
              <div className="border-t border-gray-200 dark:border-gray-700 pt-6">
                <h3 className="text-lg font-semibold text-gray-900 dark:text-white mb-4">JIT Provisioning & Security</h3>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <label className="flex items-start space-x-2">
                    <input
                      type="checkbox"
                      checked={formData.auto_provision_users}
                      onChange={(e) => handleFormChange('auto_provision_users', e.target.checked)}
                      className="mt-0.5 rounded border-gray-300 text-blue-600 focus:ring-blue-500"
                    />
                    <div>
                      <span className="text-sm font-medium text-gray-700 dark:text-gray-300">Auto Provision Users</span>
                      <p className="text-xs text-gray-500 dark:text-gray-400">Create user accounts on first login</p>
                    </div>
                  </label>

                  <label className="flex items-start space-x-2">
                    <input
                      type="checkbox"
                      checked={formData.auto_update_user_attributes}
                      onChange={(e) => handleFormChange('auto_update_user_attributes', e.target.checked)}
                      className="mt-0.5 rounded border-gray-300 text-blue-600 focus:ring-blue-500"
                    />
                    <div>
                      <span className="text-sm font-medium text-gray-700 dark:text-gray-300">Auto Update Attributes</span>
                      <p className="text-xs text-gray-500 dark:text-gray-400">Sync user profile on each login</p>
                    </div>
                  </label>

                  <label className="flex items-start space-x-2">
                    <input
                      type="checkbox"
                      checked={formData.is_default}
                      onChange={(e) => handleFormChange('is_default', e.target.checked)}
                      className="mt-0.5 rounded border-gray-300 text-blue-600 focus:ring-blue-500"
                    />
                    <div>
                      <span className="text-sm font-medium text-gray-700 dark:text-gray-300">Set as Default</span>
                      <p className="text-xs text-gray-500 dark:text-gray-400">Use when no provider specified</p>
                    </div>
                  </label>

                  <label className="flex items-start space-x-2">
                    <input
                      type="checkbox"
                      checked={formData.enforce_sso}
                      onChange={(e) => handleFormChange('enforce_sso', e.target.checked)}
                      className="mt-0.5 rounded border-gray-300 text-blue-600 focus:ring-blue-500"
                    />
                    <div>
                      <span className="text-sm font-medium text-gray-700 dark:text-gray-300">Enforce SSO</span>
                      <p className="text-xs text-gray-500 dark:text-gray-400">Disable local password login</p>
                    </div>
                  </label>

                  <label className="flex items-start space-x-2">
                    <input
                      type="checkbox"
                      checked={formData.require_mfa}
                      onChange={(e) => handleFormChange('require_mfa', e.target.checked)}
                      className="mt-0.5 rounded border-gray-300 text-blue-600 focus:ring-blue-500"
                    />
                    <div>
                      <span className="text-sm font-medium text-gray-700 dark:text-gray-300">Require MFA</span>
                      <p className="text-xs text-gray-500 dark:text-gray-400">Reject tokens without MFA claim</p>
                    </div>
                  </label>

                  <div>
                    <label className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">
                      Session Timeout (minutes)
                    </label>
                    <input
                      type="number"
                      value={formData.session_timeout_minutes}
                      onChange={(e) => handleFormChange('session_timeout_minutes', parseInt(e.target.value))}
                      className="w-full px-3 py-2 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-white focus:ring-2 focus:ring-blue-500"
                      placeholder="480"
                    />
                  </div>
                </div>
              </div>

              {/* OIDC Configuration */}
              {formData.protocol === 'oidc' && (
                <div className="border-t border-gray-200 dark:border-gray-700 pt-6">
                  <h3 className="text-lg font-semibold text-gray-900 dark:text-white mb-4">OIDC Configuration</h3>
                  <div className="grid grid-cols-1 gap-4">
                    <div>
                      <label className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">
                        Issuer URL *
                      </label>
                      <input
                        type="text"
                        value={formData.oidc_issuer_url}
                        onChange={(e) => handleFormChange('oidc_issuer_url', e.target.value)}
                        className="w-full px-3 py-2 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-white focus:ring-2 focus:ring-blue-500"
                        placeholder="https://login.microsoftonline.com/{tenant-id}/v2.0"
                      />
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      <div>
                        <label className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">
                          Client ID *
                        </label>
                        <input
                          type="text"
                          value={formData.oidc_client_id}
                          onChange={(e) => handleFormChange('oidc_client_id', e.target.value)}
                          className="w-full px-3 py-2 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-white focus:ring-2 focus:ring-blue-500"
                        />
                      </div>

                      <div>
                        <label className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">
                          Client Secret *
                        </label>
                        <div className="relative">
                          <input
                            type={showSecrets.oidc_client_secret ? 'text' : 'password'}
                            value={formData.oidc_client_secret}
                            onChange={(e) => handleFormChange('oidc_client_secret', e.target.value)}
                            className="w-full px-3 py-2 pr-10 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-white focus:ring-2 focus:ring-blue-500"
                          />
                          <button
                            type="button"
                            onClick={() => toggleShowSecret('oidc_client_secret')}
                            className="absolute right-2 top-1/2 -translate-y-1/2 text-gray-500 hover:text-gray-700"
                          >
                            {showSecrets.oidc_client_secret ? <EyeOff className="w-5 h-5" /> : <Eye className="w-5 h-5" />}
                          </button>
                        </div>
                      </div>
                    </div>

                    <div>
                      <label className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">
                        Scopes (comma-separated)
                      </label>
                      <input
                        type="text"
                        value={formData.oidc_scopes?.join(', ')}
                        onChange={(e) => handleFormChange('oidc_scopes', e.target.value.split(',').map(s => s.trim()))}
                        className="w-full px-3 py-2 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-white focus:ring-2 focus:ring-blue-500"
                        placeholder="openid, profile, email, groups"
                      />
                    </div>
                  </div>
                </div>
              )}

              {/* SAML Configuration */}
              {formData.protocol === 'saml' && (
                <div className="border-t border-gray-200 dark:border-gray-700 pt-6">
                  <h3 className="text-lg font-semibold text-gray-900 dark:text-white mb-4">SAML 2.0 Configuration</h3>
                  {SAMLForm && !saml.available && (
                    <div className="mb-4 p-3 rounded-lg bg-amber-50 dark:bg-amber-900/20 text-sm text-amber-900 dark:text-amber-200" role="status">
                      This SAML provider can't be saved or used for sign-in: SAML is included in the {saml.requiredPlan || 'Team'} plan.
                    </div>
                  )}
                  {SAMLForm ? (
                    <Suspense fallback={<p className="text-sm text-gray-500" aria-busy="true">Loading...</p>}>
                      <SAMLForm formData={formData} onChange={handleFormChange} />
                    </Suspense>
                  ) : (
                    <p className="text-sm text-gray-600 dark:text-gray-300">
                      This SecureStor image does not contain the SAML settings. Switch to the Enterprise image to change
                      this provider; its settings stay saved.
                    </p>
                  )}
                </div>
              )}

              {/* Role Mapping */}
              <div className="border-t border-gray-200 dark:border-gray-700 pt-6">
                <div className="flex items-center justify-between mb-4">
                  <div>
                    <h3 className="text-lg font-semibold text-gray-900 dark:text-white">Role Mapping</h3>
                    <p className="text-sm text-gray-600 dark:text-gray-400">Map IdP groups to SecureStor roles</p>
                  </div>
                  <button
                    onClick={addRoleMapping}
                    className="inline-flex items-center px-3 py-1.5 text-sm bg-blue-600 hover:bg-blue-700 text-white rounded-lg"
                  >
                    <Plus className="w-4 h-4 mr-1" />
                    Add Mapping
                  </button>
                </div>
                
                {roleMappings.length === 0 ? (
                  <div className="bg-yellow-50 dark:bg-yellow-900/20 border border-yellow-200 dark:border-yellow-800 rounded-lg p-3 text-sm text-yellow-800 dark:text-yellow-200">
                    No role mappings configured. All users will receive the default role.
                  </div>
                ) : (
                  <div className="space-y-2">
                    {roleMappings.map((mapping) => (
                      <div key={mapping.id} className="grid grid-cols-1 md:grid-cols-2 gap-2 items-center bg-gray-50 dark:bg-gray-700/50 p-3 rounded-lg">
                        <input
                          type="text"
                          value={mapping.idp_group}
                          onChange={(e) => updateRoleMapping(mapping.id, 'idp_group', e.target.value)}
                          placeholder="IdP Group (e.g., securestor-admins)"
                          className="px-3 py-2 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-white focus:ring-2 focus:ring-blue-500"
                        />
                        <div className="flex items-center space-x-2">
                          <select
                            value={mapping.role}
                            onChange={(e) => updateRoleMapping(mapping.id, 'role', e.target.value)}
                            className="flex-1 px-3 py-2 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-white focus:ring-2 focus:ring-blue-500"
                          >
                            {availableRoles.map(role => (
                              <option key={role.value} value={role.value}>{role.label}</option>
                            ))}
                          </select>
                          <button
                            onClick={() => removeRoleMapping(mapping.id)}
                            className="p-2 text-red-600 hover:bg-red-50 dark:hover:bg-red-900/20 rounded"
                          >
                            <Trash2 className="w-4 h-4" />
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Allowed Domains */}
              <div className="border-t border-gray-200 dark:border-gray-700 pt-6">
                <div className="flex items-center justify-between mb-4">
                  <div>
                    <h3 className="text-lg font-semibold text-gray-900 dark:text-white">Allowed Domains</h3>
                    <p className="text-sm text-gray-600 dark:text-gray-400">Restrict access by email domain</p>
                  </div>
                  <div className="flex items-center gap-2">
                    <input
                      value={newDomain}
                      onChange={(e) => setNewDomain(e.target.value)}
                      onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); addDomain(); } }}
                      aria-label="Allowed domain" placeholder="example.com"
                      className="w-44 rounded-lg border border-gray-300 px-3 py-1.5 text-sm text-gray-900 dark:border-gray-600 dark:bg-gray-700 dark:text-white"
                    />
                    <button
                      type="button"
                      onClick={addDomain}
                      disabled={!newDomain.trim()}
                      className="inline-flex shrink-0 items-center px-3 py-1.5 text-sm bg-blue-600 hover:bg-blue-700 text-white rounded-lg disabled:opacity-50"
                    >
                      <Plus className="w-4 h-4 mr-1" />
                      Add Domain
                    </button>
                  </div>
                </div>
                
                <div className="flex flex-wrap gap-2">
                  {domainList.length === 0 ? (
                    <span className="text-sm text-gray-500 dark:text-gray-400">No domain restrictions (all domains allowed)</span>
                  ) : (
                    domainList.map((domain, index) => (
                      <span key={index} className="inline-flex items-center px-3 py-1 bg-gray-100 dark:bg-gray-700 text-gray-700 dark:text-gray-300 rounded">
                        {domain}
                        <button onClick={() => removeDomain(index)} className="ml-2 text-gray-500 hover:text-red-600">
                          <X className="w-4 h-4" />
                        </button>
                      </span>
                    ))
                  )}
                </div>
              </div>
            </div>

            {/* Dialog Actions */}
            <div className="sticky bottom-0 bg-gray-50 dark:bg-gray-700 border-t border-gray-200 dark:border-gray-600 px-6 py-4 flex justify-end space-x-3">
              <button
                onClick={handleCloseDialog}
                className="px-4 py-2 border border-gray-300 dark:border-gray-600 text-gray-700 dark:text-gray-300 rounded-lg hover:bg-gray-100 dark:hover:bg-gray-600 transition"
              >
                Cancel
              </button>
              <button
                onClick={handleSaveProvider}
                disabled={loading}
                className="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-lg transition disabled:opacity-50 disabled:cursor-not-allowed inline-flex items-center"
              >
                {loading ? (
                  <>
                    <div className="animate-spin rounded-full h-4 w-4 border-b-2 border-white mr-2"></div>
                    Saving...
                  </>
                ) : (
                  'Save'
                )}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default SSOConfiguration;
