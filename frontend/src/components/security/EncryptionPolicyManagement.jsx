import React, { useState, useEffect } from 'react';
import { Shield, Key, RefreshCw, Lock, Download, Upload, CheckCircle, XCircle, AlertTriangle, Database, Clock, Archive } from 'lucide-react';
import { useToast } from '../../context/ToastContext';
import logger from '../../utils/logger';

export const EncryptionPolicyManagement = () => {
  const { showSuccess, showError } = useToast();
  const [loading, setLoading] = useState(false);
  const [activeTab, setActiveTab] = useState('tmk');
  
  // TMK Status
  const [tmkStatus, setTmkStatus] = useState(null);
  const [rotatingTMK, setRotatingTMK] = useState(false);
  const [exportingTMK, setExportingTMK] = useState(false);

  // Rewrap Status
  const [rewrapJobs, setRewrapJobs] = useState([]);
  const [activeRewrap, setActiveRewrap] = useState(null);

  // Backup Status
  const [backups, setBackups] = useState([]);
  const [creatingBackup, setCreatingBackup] = useState(false);

  useEffect(() => {
    loadTMKStatus();
    loadRewrapJobs();
    loadBackups();
  }, []);

  const loadTMKStatus = async () => {
    try {
      // Get tenant ID from localStorage or context
      const tenantId = localStorage.getItem('tenant_id') || '00000000-0000-0000-0000-000000000001';
      const response = await fetch(`/api/v1/encryption/tmk/status?tenant_id=${tenantId}`, {
        headers: {
        },
      });
      if (response.ok) {
        const data = await response.json();
        setTmkStatus(data);
      }
    } catch (error) {
      logger.error('Failed to load TMK status:', error);
    }
  };

  const loadRewrapJobs = async () => {
    try {
      const tenantId = localStorage.getItem('tenant_id') || '00000000-0000-0000-0000-000000000001';
      const response = await fetch(`/api/v1/encryption/rewrap?tenant_id=${tenantId}`, {
        headers: {
        },
      });
      if (response.ok) {
        const data = await response.json();
        setRewrapJobs(data.jobs || []);
        const active = data.jobs?.find(j => j.status === 'in_progress');
        setActiveRewrap(active);
      } else {
        logger.error('Failed to load rewrap jobs:', response.status);
      }
    } catch (error) {
      logger.error('Failed to load rewrap jobs:', error);
    }
  };

  const loadBackups = async () => {
    try {
      const tenantId = localStorage.getItem('tenant_id') || '00000000-0000-0000-0000-000000000001';
      const response = await fetch(`/api/v1/encryption/backups?tenant_id=${tenantId}`, {
        headers: {
        },
      });
      if (response.ok) {
        const data = await response.json();
        setBackups(data.backups || []);
      } else {
        logger.error('Failed to load backups:', response.status);
      }
    } catch (error) {
      logger.error('Failed to load backups:', error);
    }
  };

  const handleRotateTMK = async () => {
    if (!window.confirm('Rotating the Tenant Master Key will trigger re-encryption of all Data Encryption Keys. This may take several minutes. Continue?')) {
      return;
    }

    setRotatingTMK(true);
    try {
      const tenantId = localStorage.getItem('tenant_id') || '00000000-0000-0000-0000-000000000001';
      const response = await fetch('/api/v1/encryption/tmk/rotate', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ tenant_id: tenantId }),
      });

      if (response.ok) {
        const data = await response.json();
        showSuccess('TMK rotation initiated successfully');
        loadTMKStatus();
        loadRewrapJobs();
      } else {
        const error = await response.json();
        showError(`TMK rotation failed: ${error.error || 'Unknown error'}`);
      }
    } catch (error) {
      showError(`TMK rotation failed: ${error.message}`);
    } finally {
      setRotatingTMK(false);
    }
  };

  const handleExportTMK = async () => {
    if (!window.confirm('Exporting the TMK creates an encrypted backup. Ensure you store this securely. Continue?')) {
      return;
    }

    setExportingTMK(true);
    try {
      const tenantId = localStorage.getItem('tenant_id') || '00000000-0000-0000-0000-000000000001';
      const response = await fetch('/api/v1/encryption/tmk/export', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ tenant_id: tenantId }),
      });

      if (response.ok) {
        const blob = await response.blob();
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `tmk-export-${new Date().toISOString()}.enc`;
        document.body.appendChild(a);
        a.click();
        window.URL.revokeObjectURL(url);
        document.body.removeChild(a);
        showSuccess('TMK exported successfully');
      } else {
        const error = await response.json();
        showError(`TMK export failed: ${error.error || 'Unknown error'}`);
      }
    } catch (error) {
      showError(`TMK export failed: ${error.message}`);
    } finally {
      setExportingTMK(false);
    }
  };

  const handleCancelRewrap = async (jobId) => {
    if (!window.confirm('Cancel the active rewrap job? This will leave some artifacts encrypted with the old key.')) {
      return;
    }

    try {
      const response = await fetch(`/api/v1/encryption/rewrap/${jobId}/cancel`, {
        method: 'POST',
        headers: {
        },
      });

      if (response.ok) {
        showSuccess('Rewrap job cancelled');
        loadRewrapJobs();
      } else {
        const error = await response.json();
        showError(`Failed to cancel job: ${error.error || 'Unknown error'}`);
      }
    } catch (error) {
      showError(`Failed to cancel job: ${error.message}`);
    }
  };

  const handleCreateBackup = async () => {
    setCreatingBackup(true);
    try {
      const tenantId = localStorage.getItem('tenant_id') || '00000000-0000-0000-0000-000000000001';
      const response = await fetch('/api/v1/encryption/backups/create', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          tenant_id: tenantId,
          encrypt: true,
          verify: true,
        }),
      });

      if (response.ok) {
        showSuccess('Encrypted backup created successfully');
        loadBackups();
      } else {
        const error = await response.json();
        showError(`Backup creation failed: ${error.error || 'Unknown error'}`);
      }
    } catch (error) {
      showError(`Backup creation failed: ${error.message}`);
    } finally {
      setCreatingBackup(false);
    }
  };

  const renderTMKTab = () => (
    <div className="space-y-6">
      {/* TMK Status Card */}
      {tmkStatus && (
        <div className="bg-gradient-to-r from-blue-50 to-indigo-50 border border-blue-200 rounded-lg p-6">
          <h3 className="text-lg font-semibold text-gray-900 mb-4 flex items-center gap-2">
            <Key className="w-5 h-5 text-blue-600" />
            Tenant Master Key (TMK) Status
          </h3>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div>
              <div className="text-sm text-gray-600">Current Version</div>
              <div className="text-2xl font-bold text-gray-900">{tmkStatus.version || 1}</div>
            </div>
            <div>
              <div className="text-sm text-gray-600">Encryption Algorithm</div>
              <div className="text-lg font-medium text-gray-900">AES-256-GCM</div>
            </div>
            <div>
              <div className="text-sm text-gray-600">Last Rotation</div>
              <div className="text-lg font-medium text-gray-900">
                {tmkStatus.lastRotation 
                  ? new Date(tmkStatus.lastRotation).toLocaleDateString()
                  : 'Never'}
              </div>
            </div>
          </div>
          {tmkStatus.kmsProvider && (
            <div className="mt-4 p-3 bg-white rounded border border-blue-200">
              <div className="flex items-center gap-2">
                <Shield className="w-4 h-4 text-blue-600" />
                <span className="text-sm font-medium text-gray-900">
                  Protected by: {tmkStatus.kmsProvider.toUpperCase()} KMS
                </span>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Actions */}
      <div className="bg-white rounded-lg border border-gray-200 p-6">
        <h3 className="text-lg font-semibold text-gray-900 mb-4">Key Management Operations</h3>
        <div className="space-y-4">
          <div className="flex items-start justify-between p-4 border border-gray-200 rounded-lg">
            <div className="flex-1">
              <h4 className="font-medium text-gray-900 flex items-center gap-2">
                <RefreshCw className="w-5 h-5 text-blue-600" />
                Rotate Tenant Master Key
              </h4>
              <p className="text-sm text-gray-600 mt-1">
                Generate a new TMK version and automatically re-wrap all Data Encryption Keys.
                This operation ensures forward secrecy and compliance with key rotation policies.
              </p>
              <div className="mt-2 flex items-center gap-2 text-sm">
                <AlertTriangle className="w-4 h-4 text-amber-500" />
                <span className="text-amber-700">This will trigger automatic DEK rewrap (may take several minutes)</span>
              </div>
            </div>
            <button
              onClick={handleRotateTMK}
              disabled={rotatingTMK || activeRewrap}
              className="ml-4 flex items-center gap-2 px-6 py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-700 disabled:opacity-50 disabled:cursor-not-allowed"
            >
              <RefreshCw className={`w-4 h-4 ${rotatingTMK ? 'animate-spin' : ''}`} />
              {rotatingTMK ? 'Rotating...' : 'Rotate TMK'}
            </button>
          </div>

          <div className="flex items-start justify-between p-4 border border-gray-200 rounded-lg">
            <div className="flex-1">
              <h4 className="font-medium text-gray-900 flex items-center gap-2">
                <Download className="w-5 h-5 text-green-600" />
                Export TMK for Backup
              </h4>
              <p className="text-sm text-gray-600 mt-1">
                Export an encrypted copy of the current TMK for disaster recovery.
                The export is encrypted with a separate backup key.
              </p>
              <div className="mt-2 flex items-center gap-2 text-sm">
                <Shield className="w-4 h-4 text-green-500" />
                <span className="text-green-700">Encrypted with AES-256, stored securely</span>
              </div>
            </div>
            <button
              onClick={handleExportTMK}
              disabled={exportingTMK}
              className="ml-4 flex items-center gap-2 px-6 py-2 bg-green-600 text-white rounded-lg hover:bg-green-700 disabled:opacity-50 disabled:cursor-not-allowed"
            >
              <Download className={`w-4 h-4 ${exportingTMK ? 'animate-bounce' : ''}`} />
              {exportingTMK ? 'Exporting...' : 'Export TMK'}
            </button>
          </div>
        </div>
      </div>

      {/* Security Information */}
      <div className="bg-blue-50 border border-blue-200 rounded-lg p-4">
        <div className="flex items-start gap-3">
          <Shield className="w-5 h-5 text-blue-600 mt-0.5" />
          <div>
            <h4 className="font-medium text-gray-900">Encryption Architecture</h4>
            <p className="text-sm text-gray-600 mt-1">
              SecureStor uses envelope encryption with a two-tier key hierarchy:
            </p>
            <ul className="text-sm text-gray-600 mt-2 space-y-1 list-disc list-inside">
              <li><strong>TMK (Tenant Master Key)</strong>: Encrypts all DEKs, rotated periodically, protected by external KMS</li>
              <li><strong>DEK (Data Encryption Key)</strong>: Unique per artifact, encrypts actual data, automatically rewrapped on TMK rotation</li>
            </ul>
          </div>
        </div>
      </div>
    </div>
  );

  const renderRewrapTab = () => (
    <div className="space-y-6">
      {/* Active Rewrap Job */}
      {activeRewrap && (
        <div className="bg-gradient-to-r from-amber-50 to-orange-50 border border-amber-200 rounded-lg p-6">
          <div className="flex items-start justify-between">
            <div className="flex-1">
              <h3 className="text-lg font-semibold text-gray-900 mb-2 flex items-center gap-2">
                <RefreshCw className="w-5 h-5 text-amber-600 animate-spin" />
                Active Rewrap Job
              </h3>
              <div className="space-y-2">
                <div className="flex items-center gap-2">
                  <span className="text-sm text-gray-600">Job ID:</span>
                  <span className="text-sm font-mono text-gray-900">{activeRewrap.jobId}</span>
                </div>
                <div className="flex items-center gap-2">
                  <span className="text-sm text-gray-600">Progress:</span>
                  <span className="text-sm font-medium text-gray-900">
                    {activeRewrap.processedArtifacts} / {activeRewrap.totalArtifacts} artifacts
                  </span>
                </div>
                <div className="w-full bg-gray-200 rounded-full h-2">
                  <div
                    className="bg-amber-600 h-2 rounded-full transition-all duration-300"
                    style={{ width: `${(activeRewrap.processedArtifacts / activeRewrap.totalArtifacts) * 100}%` }}
                  />
                </div>
                <div className="flex items-center gap-2">
                  <Clock className="w-4 h-4 text-gray-500" />
                  <span className="text-sm text-gray-600">
                    Started: {new Date(activeRewrap.startedAt).toLocaleString()}
                  </span>
                </div>
              </div>
            </div>
            <button
              onClick={() => handleCancelRewrap(activeRewrap.jobId)}
              className="ml-4 px-6 py-2 border border-red-300 text-red-700 rounded-lg hover:bg-red-50"
            >
              Cancel Job
            </button>
          </div>
        </div>
      )}

      {/* Rewrap History */}
      <div className="bg-white rounded-lg border border-gray-200 p-6">
        <h3 className="text-lg font-semibold text-gray-900 mb-4">DEK Rewrap History</h3>
        {rewrapJobs.length === 0 ? (
          <div className="text-center py-8 text-gray-500">
            <Database className="w-12 h-12 mx-auto mb-2 opacity-50" />
            <p>No rewrap jobs found</p>
          </div>
        ) : (
          <div className="space-y-3">
            {rewrapJobs.map((job) => (
              <div key={job.jobId} className="flex items-center justify-between p-4 border border-gray-200 rounded-lg">
                <div className="flex-1">
                  <div className="flex items-center gap-3">
                    <span className="text-sm font-mono text-gray-600">{job.jobId}</span>
                    {job.status === 'completed' && (
                      <span className="flex items-center gap-1 text-sm text-green-600">
                        <CheckCircle className="w-4 h-4" />
                        Completed
                      </span>
                    )}
                    {job.status === 'failed' && (
                      <span className="flex items-center gap-1 text-sm text-red-600">
                        <XCircle className="w-4 h-4" />
                        Failed
                      </span>
                    )}
                    {job.status === 'cancelled' && (
                      <span className="flex items-center gap-1 text-sm text-gray-600">
                        <XCircle className="w-4 h-4" />
                        Cancelled
                      </span>
                    )}
                  </div>
                  <div className="mt-1 text-sm text-gray-600">
                    {job.processedArtifacts} / {job.totalArtifacts} artifacts
                    {job.completedAt && ` • Completed ${new Date(job.completedAt).toLocaleString()}`}
                  </div>
                </div>
                {job.status === 'completed' && (
                  <div className="text-sm text-green-600 font-medium">
                    100% Success
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Information */}
      <div className="bg-purple-50 border border-purple-200 rounded-lg p-4">
        <div className="flex items-start gap-3">
          <RefreshCw className="w-5 h-5 text-purple-600 mt-0.5" />
          <div>
            <h4 className="font-medium text-gray-900">What is DEK Rewrap?</h4>
            <p className="text-sm text-gray-600 mt-1">
              When you rotate the TMK, all Data Encryption Keys (DEKs) must be re-encrypted with the new TMK.
              This process happens automatically in the background and ensures all artifacts remain accessible
              with the new key hierarchy.
            </p>
            <ul className="text-sm text-gray-600 mt-2 space-y-1 list-disc list-inside">
              <li>Artifacts remain accessible during rewrap</li>
              <li>Process can be paused and resumed</li>
              <li>Progress is tracked per artifact</li>
              <li>Failed artifacts are automatically retried</li>
            </ul>
          </div>
        </div>
      </div>
    </div>
  );

  const renderBackupsTab = () => (
    <div className="space-y-6">
      {/* Create Backup */}
      <div className="bg-white rounded-lg border border-gray-200 p-6">
        <div className="flex items-start justify-between">
          <div className="flex-1">
            <h3 className="text-lg font-semibold text-gray-900 mb-2 flex items-center gap-2">
              <Archive className="w-5 h-5 text-blue-600" />
              Create Encrypted Backup
            </h3>
            <p className="text-sm text-gray-600">
              Create a point-in-time encrypted backup of all encryption keys and metadata.
              Backups are encrypted with a separate backup key and verified for integrity.
            </p>
          </div>
          <button
            onClick={handleCreateBackup}
            disabled={creatingBackup}
            className="ml-4 flex items-center gap-2 px-6 py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-700 disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <Archive className={`w-4 h-4 ${creatingBackup ? 'animate-pulse' : ''}`} />
            {creatingBackup ? 'Creating...' : 'Create Backup'}
          </button>
        </div>
      </div>

      {/* Backup List */}
      <div className="bg-white rounded-lg border border-gray-200 p-6">
        <h3 className="text-lg font-semibold text-gray-900 mb-4">Backup History</h3>
        {backups.length === 0 ? (
          <div className="text-center py-8 text-gray-500">
            <Archive className="w-12 h-12 mx-auto mb-2 opacity-50" />
            <p>No backups found</p>
          </div>
        ) : (
          <div className="space-y-3">
            {backups.map((backup) => (
              <div key={backup.backupId} className="flex items-center justify-between p-4 border border-gray-200 rounded-lg">
                <div className="flex-1">
                  <div className="flex items-center gap-3">
                    <Archive className="w-5 h-5 text-gray-400" />
                    <div>
                      <div className="font-medium text-gray-900">
                        {new Date(backup.createdAt).toLocaleString()}
                      </div>
                      <div className="text-sm text-gray-600">
                        {backup.size} • {backup.artifactCount} artifacts • TMK v{backup.tmkVersion}
                      </div>
                    </div>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  {backup.verified && (
                    <span className="flex items-center gap-1 text-sm text-green-600">
                      <CheckCircle className="w-4 h-4" />
                      Verified
                    </span>
                  )}
                  <button className="px-4 py-2 text-sm border border-gray-300 text-gray-700 rounded-lg hover:bg-gray-50">
                    <Download className="w-4 h-4" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Backup Information */}
      <div className="bg-green-50 border border-green-200 rounded-lg p-4">
        <div className="flex items-start gap-3">
          <Shield className="w-5 h-5 text-green-600 mt-0.5" />
          <div>
            <h4 className="font-medium text-gray-900">Backup Security</h4>
            <ul className="text-sm text-gray-600 mt-2 space-y-1 list-disc list-inside">
              <li>Backups are encrypted with AES-256-GCM using a separate backup key</li>
              <li>Integrity verified with SHA-256 checksums</li>
              <li>Automatic verification after creation</li>
              <li>Point-in-time recovery capability</li>
              <li>Includes all TMK versions and DEK metadata</li>
            </ul>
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
          <Lock className="w-7 h-7 text-blue-600" />
          Encryption Policy Management
        </h2>
        <p className="mt-1 text-sm text-gray-600">
          Manage tenant master keys, data encryption key rotation, and encrypted backups
        </p>
      </div>

      {/* Tabs */}
      <div className="border-b border-gray-200">
        <div className="flex gap-4">
          <button
            onClick={() => setActiveTab('tmk')}
            className={`px-4 py-2 border-b-2 font-medium transition-colors ${
              activeTab === 'tmk'
                ? 'border-blue-600 text-blue-600'
                : 'border-transparent text-gray-600 hover:text-gray-900'
            }`}
          >
            <div className="flex items-center gap-2">
              <Key className="w-4 h-4" />
              Master Key Management
            </div>
          </button>
          <button
            onClick={() => setActiveTab('rewrap')}
            className={`px-4 py-2 border-b-2 font-medium transition-colors ${
              activeTab === 'rewrap'
                ? 'border-blue-600 text-blue-600'
                : 'border-transparent text-gray-600 hover:text-gray-900'
            }`}
          >
            <div className="flex items-center gap-2">
              <RefreshCw className="w-4 h-4" />
              DEK Rewrap Jobs
            </div>
          </button>
          <button
            onClick={() => setActiveTab('backups')}
            className={`px-4 py-2 border-b-2 font-medium transition-colors ${
              activeTab === 'backups'
                ? 'border-blue-600 text-blue-600'
                : 'border-transparent text-gray-600 hover:text-gray-900'
            }`}
          >
            <div className="flex items-center gap-2">
              <Archive className="w-4 h-4" />
              Encrypted Backups
            </div>
          </button>
        </div>
      </div>

      {/* Tab Content */}
      {activeTab === 'tmk' && renderTMKTab()}
      {activeTab === 'rewrap' && renderRewrapTab()}
      {activeTab === 'backups' && renderBackupsTab()}
    </div>
  );
};

export default EncryptionPolicyManagement;
