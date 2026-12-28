import React, { useState, useEffect } from 'react';
import { Globe, MapPin, Shield, Server, CheckCircle, XCircle, AlertTriangle, Settings } from 'lucide-react';
import { useToast } from '../../context/ToastContext';
import logger from '../../utils/logger';
import { confirmAction } from '../../components/common/ConfirmDialog/confirmAction';

export const SovereignDeploymentConfiguration = () => {
  const { showDeleted, showSuccess, showError } = useToast();
  const [loading, setLoading] = useState(false);
  const [activeTab, setActiveTab] = useState('residency');

  // Data Residency Rules
  const [residencyRules, setResidencyRules] = useState([]);
  const [newRule, setNewRule] = useState({
    tenantId: '',
    region: '',
    allowedRegions: [],
    dataClassification: 'sensitive',
    enforceResidency: true,
  });

  // Geographic Placement
  const [deploymentRegions, setDeploymentRegions] = useState([]);
  const [selectedRegion, setSelectedRegion] = useState(null);

  // Compliance Settings
  const [complianceSettings, setComplianceSettings] = useState({
    enableDataSovereignty: false,
    blockCrossRegionTransfer: false,
    requireLocalEncryption: false,
    auditDataMovement: true,
    complianceFrameworks: [],
  });

  const regions = [
    { code: 'us-east-1', name: 'US East (N. Virginia)', country: 'United States', sovereignty: 'US' },
    { code: 'us-west-2', name: 'US West (Oregon)', country: 'United States', sovereignty: 'US' },
    { code: 'eu-west-1', name: 'EU (Ireland)', country: 'Ireland', sovereignty: 'EU' },
    { code: 'eu-central-1', name: 'EU (Frankfurt)', country: 'Germany', sovereignty: 'EU' },
    { code: 'ap-southeast-1', name: 'Asia Pacific (Singapore)', country: 'Singapore', sovereignty: 'APAC' },
    { code: 'ap-northeast-1', name: 'Asia Pacific (Tokyo)', country: 'Japan', sovereignty: 'APAC' },
    { code: 'ca-central-1', name: 'Canada (Central)', country: 'Canada', sovereignty: 'CA' },
    { code: 'ap-south-1', name: 'Asia Pacific (Mumbai)', country: 'India', sovereignty: 'IN' },
    { code: 'sa-east-1', name: 'South America (São Paulo)', country: 'Brazil', sovereignty: 'BR' },
    { code: 'me-south-1', name: 'Middle East (Bahrain)', country: 'Bahrain', sovereignty: 'ME' },
    { code: 'af-south-1', name: 'Africa (Cape Town)', country: 'South Africa', sovereignty: 'ZA' },
    { code: 'cn-north-1', name: 'China (Beijing)', country: 'China', sovereignty: 'CN' },
  ];

  const complianceFrameworks = [
    { code: 'gdpr', name: 'GDPR (EU)', regions: ['eu-west-1', 'eu-central-1'] },
    { code: 'ccpa', name: 'CCPA (California)', regions: ['us-west-2'] },
    { code: 'hipaa', name: 'HIPAA (US Healthcare)', regions: ['us-east-1', 'us-west-2'] },
    { code: 'fips', name: 'FIPS 140-2 (US Government)', regions: ['us-east-1'] },
    { code: 'iso27001', name: 'ISO 27001', regions: '*' },
    { code: 'soc2', name: 'SOC 2 Type II', regions: '*' },
    { code: 'pci', name: 'PCI DSS', regions: '*' },
    { code: 'itar', name: 'ITAR (US Export Control)', regions: ['us-east-1', 'us-west-2'] },
  ];

  useEffect(() => {
    loadResidencyRules();
    loadDeploymentRegions();
    loadComplianceSettings();
  }, []);

  const loadResidencyRules = async () => {
    try {
      const response = await fetch('/api/v1/sovereign/residency/rules', {
        headers: {
        },
      });
      if (response.ok) {
        const data = await response.json();
        setResidencyRules(data.rules || []);
      }
    } catch (error) {
      logger.error('Failed to load residency rules:', error);
    }
  };

  const loadDeploymentRegions = async () => {
    try {
      const response = await fetch('/api/v1/sovereign/regions', {
        headers: {
        },
      });
      if (response.ok) {
        const data = await response.json();
        setDeploymentRegions(data.regions || []);
      }
    } catch (error) {
      logger.error('Failed to load deployment regions:', error);
    }
  };

  const loadComplianceSettings = async () => {
    try {
      const response = await fetch('/api/v1/sovereign/compliance/settings', {
        headers: {
        },
      });
      if (response.ok) {
        const data = await response.json();
        setComplianceSettings(data.settings || complianceSettings);
      }
    } catch (error) {
      logger.error('Failed to load compliance settings:', error);
    }
  };

  const handleCreateRule = async () => {
    if (!newRule.tenantId || !newRule.region) {
      showError('Tenant ID and region are required');
      return;
    }

    try {
      const response = await fetch('/api/v1/sovereign/residency/rules', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          tenant_id: newRule.tenantId,
          primary_region: newRule.region,
          allowed_regions: newRule.allowedRegions,
          data_classification: newRule.dataClassification,
          enforce_residency: newRule.enforceResidency,
        }),
      });

      if (response.ok) {
        showSuccess('Data residency rule created');
        setNewRule({
          tenantId: '',
          region: '',
          allowedRegions: [],
          dataClassification: 'sensitive',
          enforceResidency: true,
        });
        loadResidencyRules();
      } else {
        const error = await response.json();
        showError(`Rule creation failed: ${error.error || 'Unknown error'}`);
      }
    } catch (error) {
      showError(`Rule creation failed: ${error.message}`);
    }
  };

  const handleDeleteRule = async (rule) => {
    if (!(await confirmAction({ action: 'delete', title: `Delete the data residency rule for ${rule.primaryRegion}?` }))) return;

    try {
      const response = await fetch(`/api/v1/sovereign/residency/rules/${rule.ruleId}`, {
        method: 'DELETE',
        headers: {
        },
      });

      if (response.ok) {
        showDeleted(`Data residency rule for ${rule.primaryRegion} deleted`);
        loadResidencyRules();
      } else {
        showError('Failed to delete rule');
      }
    } catch (error) {
      showError(`Deletion failed: ${error.message}`);
    }
  };

  const handleUpdateComplianceSettings = async () => {
    setLoading(true);
    try {
      const response = await fetch('/api/v1/sovereign/compliance/settings', {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          enable_data_sovereignty: complianceSettings.enableDataSovereignty,
          block_cross_region_transfer: complianceSettings.blockCrossRegionTransfer,
          require_local_encryption: complianceSettings.requireLocalEncryption,
          audit_data_movement: complianceSettings.auditDataMovement,
          compliance_frameworks: complianceSettings.complianceFrameworks,
        }),
      });

      if (response.ok) {
        showSuccess('Compliance settings updated');
      } else {
        const error = await response.json();
        showError(`Update failed: ${error.error || 'Unknown error'}`);
      }
    } catch (error) {
      showError(`Update failed: ${error.message}`);
    } finally {
      setLoading(false);
    }
  };

  const handleToggleAllowedRegion = (regionCode) => {
    setNewRule({
      ...newRule,
      allowedRegions: newRule.allowedRegions.includes(regionCode)
        ? newRule.allowedRegions.filter((r) => r !== regionCode)
        : [...newRule.allowedRegions, regionCode],
    });
  };

  const renderResidencyTab = () => (
    <div className="space-y-6">
      {/* Create Rule Form */}
      <div className="bg-white rounded-lg border border-gray-200 p-6">
        <h3 className="text-lg font-semibold text-gray-900 mb-4 flex items-center gap-2">
          <MapPin className="w-5 h-5 text-blue-600" />
          Create Data Residency Rule
        </h3>
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-sm font-medium text-gray-700 mb-2">
                Tenant ID *
              </label>
              <input
                type="text"
                value={newRule.tenantId}
                onChange={(e) => setNewRule({ ...newRule, tenantId: e.target.value })}
                placeholder="tenant-uuid or 'global' for all tenants"
                className="w-full px-4 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-transparent"
              />
            </div>

            <div>
              <label className="block text-sm font-medium text-gray-700 mb-2">
                Primary Region *
              </label>
              <select
                value={newRule.region}
                onChange={(e) => setNewRule({ ...newRule, region: e.target.value })}
                className="w-full px-4 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-transparent"
              >
                <option value="">Select region...</option>
                {regions.map((region) => (
                  <option key={region.code} value={region.code}>
                    {region.name} ({region.country})
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div>
            <label className="block text-sm font-medium text-gray-700 mb-2">
              Data Classification
            </label>
            <select
              value={newRule.dataClassification}
              onChange={(e) => setNewRule({ ...newRule, dataClassification: e.target.value })}
              className="w-full px-4 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-transparent"
            >
              <option value="public">Public (no restrictions)</option>
              <option value="internal">Internal (limited distribution)</option>
              <option value="confidential">Confidential (strict access control)</option>
              <option value="sensitive">Sensitive (sovereignty required)</option>
            </select>
          </div>

          <div>
            <label className="block text-sm font-medium text-gray-700 mb-2">
              Allowed Regions (data can be replicated to these regions)
            </label>
            <div className="grid grid-cols-2 md:grid-cols-3 gap-2 max-h-48 overflow-y-auto border border-gray-200 rounded-lg p-3">
              {regions.map((region) => (
                <label key={region.code} className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={newRule.allowedRegions.includes(region.code)}
                    onChange={() => handleToggleAllowedRegion(region.code)}
                    className="rounded"
                  />
                  <span className="text-sm text-gray-700">{region.name}</span>
                </label>
              ))}
            </div>
          </div>

          <label className="flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={newRule.enforceResidency}
              onChange={(e) => setNewRule({ ...newRule, enforceResidency: e.target.checked })}
              className="rounded"
            />
            <span className="text-sm text-gray-700">
              Enforce strict residency (block operations that violate this rule)
            </span>
          </label>

          <button
            onClick={handleCreateRule}
            className="flex items-center gap-2 px-6 py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-700"
          >
            <MapPin className="w-4 h-4" />
            Create Residency Rule
          </button>
        </div>
      </div>

      {/* Rules List */}
      <div className="bg-white rounded-lg border border-gray-200 p-6">
        <h3 className="text-lg font-semibold text-gray-900 mb-4">Active Residency Rules</h3>
        {residencyRules.length === 0 ? (
          <div className="text-center py-8 text-gray-500">
            <Globe className="w-12 h-12 mx-auto mb-2 opacity-50" />
            <p>No residency rules configured</p>
          </div>
        ) : (
          <div className="space-y-3">
            {residencyRules.map((rule) => (
              <div key={rule.ruleId} className="border border-gray-200 rounded-lg p-4">
                <div className="flex items-start justify-between mb-3">
                  <div className="flex-1">
                    <div className="flex items-center gap-3">
                      <MapPin className="w-5 h-5 text-blue-600" />
                      <div>
                        <div className="font-medium text-gray-900">
                          Tenant: {rule.tenantId === 'global' ? 'All Tenants' : rule.tenantId}
                        </div>
                        <div className="text-sm text-gray-600">
                          Primary Region: {regions.find((r) => r.code === rule.primaryRegion)?.name || rule.primaryRegion}
                        </div>
                        <div className="text-sm text-gray-600">
                          Classification: <span className="font-medium capitalize">{rule.dataClassification}</span>
                        </div>
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    {rule.enforceResidency ? (
                      <span className="flex items-center gap-1 px-3 py-1 rounded-full text-xs font-medium bg-green-100 text-green-700">
                        <Shield className="w-3 h-3" />
                        Enforced
                      </span>
                    ) : (
                      <span className="px-3 py-1 rounded-full text-xs font-medium bg-yellow-100 text-yellow-700">
                        Advisory
                      </span>
                    )}
                    <button
                      onClick={() => handleDeleteRule(rule)}
                      className="p-1 text-red-600 hover:text-red-700"
                    >
                      <XCircle className="w-5 h-5" />
                    </button>
                  </div>
                </div>

                {rule.allowedRegions && rule.allowedRegions.length > 0 && (
                  <div className="bg-gray-50 rounded p-3">
                    <div className="text-sm font-medium text-gray-700 mb-2">Allowed Regions:</div>
                    <div className="flex flex-wrap gap-2">
                      {rule.allowedRegions.map((regionCode) => (
                        <span key={regionCode} className="px-2 py-1 bg-blue-100 text-blue-700 text-xs rounded">
                          {regions.find((r) => r.code === regionCode)?.name || regionCode}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );

  const renderRegionsTab = () => (
    <div className="space-y-6">
      <div className="bg-white rounded-lg border border-gray-200 p-6">
        <h3 className="text-lg font-semibold text-gray-900 mb-4">Available Deployment Regions</h3>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {regions.map((region) => {
            const deployed = deploymentRegions.find((d) => d.regionCode === region.code);
            return (
              <div
                key={region.code}
                className={`border rounded-lg p-4 cursor-pointer transition-colors ${
                  deployed
                    ? 'border-green-300 bg-green-50'
                    : 'border-gray-200 hover:border-blue-300 hover:bg-blue-50'
                }`}
                onClick={() => setSelectedRegion(region)}
              >
                <div className="flex items-start justify-between mb-2">
                  <div className="flex items-center gap-2">
                    <Server className={`w-5 h-5 ${deployed ? 'text-green-600' : 'text-gray-400'}`} />
                    <div className="font-medium text-gray-900">{region.name}</div>
                  </div>
                  {deployed && <CheckCircle className="w-5 h-5 text-green-600" />}
                </div>
                <div className="text-sm text-gray-600 mb-2">
                  <div>Country: {region.country}</div>
                  <div>Sovereignty: {region.sovereignty}</div>
                </div>
                {deployed && (
                  <div className="text-xs text-green-600 font-medium">
                    Active • {deployed.nodeCount || 0} nodes
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Region Details */}
      {selectedRegion && (
        <div className="bg-blue-50 border border-blue-200 rounded-lg p-4">
          <h4 className="font-medium text-gray-900 mb-2">{selectedRegion.name}</h4>
          <div className="text-sm text-gray-600 space-y-1">
            <div>Region Code: <span className="font-mono">{selectedRegion.code}</span></div>
            <div>Country: {selectedRegion.country}</div>
            <div>Data Sovereignty: {selectedRegion.sovereignty}</div>
            <div className="mt-2 text-xs text-gray-500">
              To deploy to this region, configure infrastructure and register nodes via the API
            </div>
          </div>
        </div>
      )}
    </div>
  );

  const renderComplianceTab = () => (
    <div className="space-y-6">
      <div className="bg-white rounded-lg border border-gray-200 p-6">
        <h3 className="text-lg font-semibold text-gray-900 mb-4 flex items-center gap-2">
          <Shield className="w-5 h-5 text-green-600" />
          Compliance Settings
        </h3>
        <div className="space-y-4">
          <label className="flex items-center justify-between p-4 border border-gray-200 rounded-lg cursor-pointer hover:bg-gray-50">
            <div className="flex-1">
              <div className="font-medium text-gray-900">Enable Data Sovereignty</div>
              <div className="text-sm text-gray-600">
                Enforce geographic restrictions on data storage and processing
              </div>
            </div>
            <input
              type="checkbox"
              checked={complianceSettings.enableDataSovereignty}
              onChange={(e) => setComplianceSettings({ ...complianceSettings, enableDataSovereignty: e.target.checked })}
              className="rounded w-5 h-5"
            />
          </label>

          <label className="flex items-center justify-between p-4 border border-gray-200 rounded-lg cursor-pointer hover:bg-gray-50">
            <div className="flex-1">
              <div className="font-medium text-gray-900">Block Cross-Region Transfers</div>
              <div className="text-sm text-gray-600">
                Prevent data from being transferred outside allowed regions
              </div>
            </div>
            <input
              type="checkbox"
              checked={complianceSettings.blockCrossRegionTransfer}
              onChange={(e) => setComplianceSettings({ ...complianceSettings, blockCrossRegionTransfer: e.target.checked })}
              className="rounded w-5 h-5"
            />
          </label>

          <label className="flex items-center justify-between p-4 border border-gray-200 rounded-lg cursor-pointer hover:bg-gray-50">
            <div className="flex-1">
              <div className="font-medium text-gray-900">Require Local Encryption Keys</div>
              <div className="text-sm text-gray-600">
                Encryption keys must be stored in the same region as data
              </div>
            </div>
            <input
              type="checkbox"
              checked={complianceSettings.requireLocalEncryption}
              onChange={(e) => setComplianceSettings({ ...complianceSettings, requireLocalEncryption: e.target.checked })}
              className="rounded w-5 h-5"
            />
          </label>

          <label className="flex items-center justify-between p-4 border border-gray-200 rounded-lg cursor-pointer hover:bg-gray-50">
            <div className="flex-1">
              <div className="font-medium text-gray-900">Audit Data Movement</div>
              <div className="text-sm text-gray-600">
                Log all data transfers between regions for compliance audits
              </div>
            </div>
            <input
              type="checkbox"
              checked={complianceSettings.auditDataMovement}
              onChange={(e) => setComplianceSettings({ ...complianceSettings, auditDataMovement: e.target.checked })}
              className="rounded w-5 h-5"
            />
          </label>

          <div className="border-t border-gray-200 pt-4">
            <label className="block text-sm font-medium text-gray-700 mb-3">
              Compliance Frameworks
            </label>
            <div className="space-y-2">
              {complianceFrameworks.map((framework) => (
                <label key={framework.code} className="flex items-center gap-3 p-3 border border-gray-200 rounded-lg cursor-pointer hover:bg-gray-50">
                  <input
                    type="checkbox"
                    checked={complianceSettings.complianceFrameworks.includes(framework.code)}
                    onChange={(e) => {
                      setComplianceSettings({
                        ...complianceSettings,
                        complianceFrameworks: e.target.checked
                          ? [...complianceSettings.complianceFrameworks, framework.code]
                          : complianceSettings.complianceFrameworks.filter((f) => f !== framework.code),
                      });
                    }}
                    className="rounded"
                  />
                  <div className="flex-1">
                    <div className="font-medium text-gray-900">{framework.name}</div>
                    {framework.regions !== '*' && (
                      <div className="text-xs text-gray-500">
                        Restricted to: {framework.regions.map((r) => regions.find((reg) => reg.code === r)?.name || r).join(', ')}
                      </div>
                    )}
                  </div>
                </label>
              ))}
            </div>
          </div>

          <button
            onClick={handleUpdateComplianceSettings}
            disabled={loading}
            className="flex items-center gap-2 px-6 py-2 bg-green-600 text-white rounded-lg hover:bg-green-700 disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <Settings className="w-4 h-4" />
            {loading ? 'Saving...' : 'Save Compliance Settings'}
          </button>
        </div>
      </div>

      {/* Compliance Warning */}
      <div className="bg-yellow-50 border border-yellow-200 rounded-lg p-4">
        <div className="flex items-start gap-3">
          <AlertTriangle className="w-5 h-5 text-yellow-600 mt-0.5" />
          <div>
            <h4 className="font-medium text-gray-900">Compliance Requirements</h4>
            <p className="text-sm text-gray-600 mt-1">
              Certain compliance frameworks (GDPR, HIPAA, ITAR, etc.) have strict data residency requirements.
              Consult with legal counsel to ensure your configuration meets regulatory obligations.
            </p>
          </div>
        </div>
      </div>
    </div>
  );

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h2 className="text-2xl font-bold text-gray-900 flex items-center gap-2">
          <Globe className="w-7 h-7 text-blue-600" />
          Sovereign Deployment Configuration
        </h2>
        <p className="mt-1 text-sm text-gray-600">
          Configure data residency rules and geographic placement for compliance with data sovereignty laws
        </p>
      </div>

      {/* Overview Cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="bg-blue-50 border border-blue-200 rounded-lg p-4">
          <div className="flex items-start gap-3">
            <MapPin className="w-5 h-5 text-blue-600 mt-0.5" />
            <div>
              <div className="text-2xl font-bold text-gray-900">{residencyRules.length}</div>
              <div className="text-sm text-gray-600">Residency Rules</div>
            </div>
          </div>
        </div>
        <div className="bg-green-50 border border-green-200 rounded-lg p-4">
          <div className="flex items-start gap-3">
            <Server className="w-5 h-5 text-green-600 mt-0.5" />
            <div>
              <div className="text-2xl font-bold text-gray-900">{deploymentRegions.length}</div>
              <div className="text-sm text-gray-600">Active Regions</div>
            </div>
          </div>
        </div>
        <div className="bg-purple-50 border border-purple-200 rounded-lg p-4">
          <div className="flex items-start gap-3">
            <Shield className="w-5 h-5 text-purple-600 mt-0.5" />
            <div>
              <div className="text-2xl font-bold text-gray-900">{complianceSettings.complianceFrameworks.length}</div>
              <div className="text-sm text-gray-600">Frameworks</div>
            </div>
          </div>
        </div>
      </div>

      {/* Tabs */}
      <div className="border-b border-gray-200">
        <div className="flex gap-4">
          <button
            onClick={() => setActiveTab('residency')}
            className={`px-4 py-2 border-b-2 font-medium transition-colors ${
              activeTab === 'residency'
                ? 'border-blue-600 text-blue-600'
                : 'border-transparent text-gray-600 hover:text-gray-900'
            }`}
          >
            <div className="flex items-center gap-2">
              <MapPin className="w-4 h-4" />
              Data Residency
            </div>
          </button>
          <button
            onClick={() => setActiveTab('regions')}
            className={`px-4 py-2 border-b-2 font-medium transition-colors ${
              activeTab === 'regions'
                ? 'border-blue-600 text-blue-600'
                : 'border-transparent text-gray-600 hover:text-gray-900'
            }`}
          >
            <div className="flex items-center gap-2">
              <Globe className="w-4 h-4" />
              Deployment Regions
            </div>
          </button>
          <button
            onClick={() => setActiveTab('compliance')}
            className={`px-4 py-2 border-b-2 font-medium transition-colors ${
              activeTab === 'compliance'
                ? 'border-blue-600 text-blue-600'
                : 'border-transparent text-gray-600 hover:text-gray-900'
            }`}
          >
            <div className="flex items-center gap-2">
              <Shield className="w-4 h-4" />
              Compliance
            </div>
          </button>
        </div>
      </div>

      {/* Tab Content */}
      {activeTab === 'residency' && renderResidencyTab()}
      {activeTab === 'regions' && renderRegionsTab()}
      {activeTab === 'compliance' && renderComplianceTab()}
    </div>
  );
};

export default SovereignDeploymentConfiguration;
