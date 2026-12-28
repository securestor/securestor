import React, { useState, useEffect } from 'react';
import { Mail, Send, Check, AlertCircle, Loader, Trash2, TestTube } from 'lucide-react';
import { smtpApi } from '../services/smtpApi';
import logger from '../utils/logger';
import { confirmAction } from '../components/common/ConfirmDialog/confirmAction';
import { useToast } from '../context/ToastContext';

const SMTPConfiguration = ({ tenantId }) => {
  const [providers, setProviders] = useState([]);
  const [config, setConfig] = useState({
    smtp_host: '',
    smtp_port: 587,
    smtp_username: '',
    smtp_password: '',
    smtp_encryption: 'tls',
    from_email: '',
    from_name: '',
    provider_type: 'custom',
    is_enabled: true
  });
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [error, setError] = useState(null);
  const [success, setSuccess] = useState(null);
  const { showDeleted } = useToast();
  const [testEmail, setTestEmail] = useState('');
  const [showTestDialog, setShowTestDialog] = useState(false);
  const [statistics, setStatistics] = useState(null);

  useEffect(() => {
    loadProviders();
    loadConfiguration();
    loadStatistics();
  }, [tenantId]);

  const loadProviders = async () => {
    try {
      const data = await smtpApi.getProviderPresets();
      setProviders(data.providers || []);
    } catch (err) {
      logger.error('Failed to load providers:', err);
    }
  };

  const loadConfiguration = async () => {
    try {
      setLoading(true);
      const data = await smtpApi.getConfiguration();
      if (data.config_id) {
        setConfig({
          ...data,
          smtp_password: '' // Don't show existing password
        });
      }
    } catch (err) {
      logger.error('Failed to load SMTP configuration:', err);
      setError('The email settings could not be loaded. Try again before changing them.');
    } finally {
      setLoading(false);
    }
  };

  const loadStatistics = async () => {
    try {
      const data = await smtpApi.getStatistics();
      setStatistics(data);
    } catch (err) {
      logger.error('Failed to load statistics:', err);
    }
  };

  const handleProviderSelect = (e) => {
    const providerType = e.target.value;
    const provider = providers.find(p => p.provider_type === providerType);
    
    if (provider && providerType !== 'custom') {
      setConfig({
        ...config,
        smtp_host: provider.smtp_host,
        smtp_port: provider.smtp_port,
        smtp_encryption: provider.smtp_encryption,
        provider_type: providerType
      });
    } else {
      setConfig({
        ...config,
        provider_type: 'custom'
      });
    }
  };

  const handleSave = async () => {
    setError(null);
    setSuccess(null);

    // Validation
    if (!config.smtp_host || !config.smtp_port || !config.from_email) {
      setError('Please fill in all required fields (Host, Port, From Email)');
      return;
    }

    try {
      setSaving(true);
      await smtpApi.createConfiguration(config);
      setSuccess('SMTP configuration saved successfully!');
      await loadConfiguration();
      await loadStatistics();
      setTimeout(() => setSuccess(null), 3000);
    } catch (err) {
      setError('Failed to save configuration: ' + err.message);
    } finally {
      setSaving(false);
    }
  };

  const handleTestConnection = async () => {
    setError(null);
    setSuccess(null);

    try {
      setTesting(true);
      const result = await smtpApi.testConnection(config);
      
      if (result.result.success) {
        setSuccess(`Connection successful! (${result.result.response_time_ms}ms)`);
      } else {
        setError(`Connection failed: ${result.result.error_message}`);
      }
    } catch (err) {
      setError('Test failed: ' + err.message);
    } finally {
      setTesting(false);
    }
  };

  const handleSendTest = async () => {
    if (!testEmail) {
      setError('Please enter a test email address');
      return;
    }

    setError(null);
    setSuccess(null);

    try {
      setTesting(true);
      const result = await smtpApi.sendTestEmail(config, testEmail);
      
      if (result.result.success) {
        setSuccess(`Test email sent to ${testEmail}!`);
        setShowTestDialog(false);
        setTestEmail('');
        await loadStatistics();
      } else {
        setError(`Failed to send: ${result.result.error_message}`);
      }
    } catch (err) {
      setError('Failed to send test email: ' + err.message);
    } finally {
      setTesting(false);
    }
  };

  const handleDelete = async () => {
    if (!(await confirmAction({ action: 'delete', title: 'Delete this SMTP configuration?', message: 'Emails are then sent with the global SMTP server.' }))) {
      return;
    }

    try {
      setSaving(true);
      await smtpApi.deleteConfiguration();
      showDeleted('SMTP configuration deleted. The global SMTP server is used now.');
      setConfig({
        smtp_host: '',
        smtp_port: 587,
        smtp_username: '',
        smtp_password: '',
        smtp_encryption: 'tls',
        from_email: '',
        from_name: '',
        provider_type: 'custom',
        is_enabled: true
      });
      await loadStatistics();
    } catch (err) {
      setError('Failed to delete configuration: ' + err.message);
    } finally {
      setSaving(false);
    }
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center py-8">
        <Loader className="w-6 h-6 animate-spin text-blue-500" />
        <span className="ml-2 text-gray-600">Loading SMTP configuration...</span>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Status Messages */}
      {error && (
        <div className="bg-red-50 border border-red-200 rounded-lg p-4 flex items-start">
          <AlertCircle className="w-5 h-5 text-red-500 mt-0.5 mr-3 flex-shrink-0" />
          <div className="flex-1">
            <p className="text-sm text-red-800">{error}</p>
          </div>
        </div>
      )}

      {success && (
        <div className="bg-green-50 border border-green-200 rounded-lg p-4 flex items-start">
          <Check className="w-5 h-5 text-green-500 mt-0.5 mr-3 flex-shrink-0" />
          <div className="flex-1">
            <p className="text-sm text-green-800">{success}</p>
          </div>
        </div>
      )}

      {/* Statistics */}
      {statistics && statistics.is_configured && (
        <div className="bg-blue-50 border border-blue-200 rounded-lg p-4">
          <h4 className="font-medium text-blue-900 mb-2">Usage Statistics</h4>
          <div className="grid grid-cols-4 gap-4 text-sm">
            <div>
              <p className="text-blue-600 font-medium">{statistics.total_emails_sent || 0}</p>
              <p className="text-blue-700">Emails Sent</p>
            </div>
            <div>
              <p className="text-blue-600 font-medium">{statistics.total_tests || 0}</p>
              <p className="text-blue-700">Tests Run</p>
            </div>
            <div>
              <p className="text-blue-600 font-medium">{statistics.successful_tests || 0}</p>
              <p className="text-blue-700">Successful</p>
            </div>
            <div>
              <p className={`font-medium ${statistics.is_verified ? 'text-green-600' : 'text-yellow-600'}`}>
                {statistics.is_verified ? '✓ Verified' : 'Not Verified'}
              </p>
              <p className="text-blue-700">Status</p>
            </div>
          </div>
        </div>
      )}

      {/* Provider Selection */}
      <div>
        <label className="block text-sm font-medium text-gray-700 mb-2">
          Email Provider
        </label>
        <select
          value={config.provider_type || 'custom'}
          onChange={handleProviderSelect}
          className="w-full px-3 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-transparent"
        >
          <option value="custom">Custom SMTP Server</option>
          {providers.map(p => (
            <option key={p.provider_type} value={p.provider_type}>
              {p.name} ({p.smtp_host})
            </option>
          ))}
        </select>
      </div>

      {/* SMTP Server Settings */}
      <div className="grid grid-cols-2 gap-4">
        <div>
          <label className="block text-sm font-medium text-gray-700 mb-2">
            SMTP Host *
          </label>
          <input
            type="text"
            value={config.smtp_host}
            onChange={(e) => setConfig({...config, smtp_host: e.target.value})}
            placeholder="smtp.gmail.com"
            className="w-full px-3 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-transparent"
          />
        </div>

        <div>
          <label className="block text-sm font-medium text-gray-700 mb-2">
            SMTP Port *
          </label>
          <input
            type="number"
            value={config.smtp_port}
            onChange={(e) => setConfig({...config, smtp_port: parseInt(e.target.value)})}
            className="w-full px-3 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-transparent"
          />
        </div>

        <div>
          <label className="block text-sm font-medium text-gray-700 mb-2">
            Username
          </label>
          <input
            type="text"
            value={config.smtp_username}
            onChange={(e) => setConfig({...config, smtp_username: e.target.value})}
            placeholder="notifications@yourcompany.com"
            className="w-full px-3 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-transparent"
          />
        </div>

        <div>
          <label className="block text-sm font-medium text-gray-700 mb-2">
            Password
          </label>
          <input
            type="password"
            value={config.smtp_password}
            onChange={(e) => setConfig({...config, smtp_password: e.target.value})}
            placeholder="••••••••"
            className="w-full px-3 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-transparent"
          />
        </div>

        <div>
          <label className="block text-sm font-medium text-gray-700 mb-2">
            Encryption
          </label>
          <select
            value={config.smtp_encryption}
            onChange={(e) => setConfig({...config, smtp_encryption: e.target.value})}
            className="w-full px-3 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-transparent"
          >
            <option value="tls">TLS (Recommended)</option>
            <option value="ssl">SSL</option>
            <option value="none">None (Not Secure)</option>
          </select>
        </div>
      </div>

      {/* Email Branding */}
      <div className="border-t pt-6">
        <h4 className="font-medium text-gray-900 mb-4">Email Branding</h4>
        <div className="grid grid-cols-2 gap-4">
          <div>
            <label className="block text-sm font-medium text-gray-700 mb-2">
              From Email *
            </label>
            <input
              type="email"
              value={config.from_email}
              onChange={(e) => setConfig({...config, from_email: e.target.value})}
              placeholder="noreply@yourcompany.com"
              className="w-full px-3 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-transparent"
            />
          </div>

          <div>
            <label className="block text-sm font-medium text-gray-700 mb-2">
              From Name
            </label>
            <input
              type="text"
              value={config.from_name}
              onChange={(e) => setConfig({...config, from_name: e.target.value})}
              placeholder="Your Company Name"
              className="w-full px-3 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-transparent"
            />
          </div>
        </div>
      </div>

      {/* Actions */}
      <div className="flex items-center gap-3 pt-4 border-t">
        <button
          onClick={handleTestConnection}
          disabled={testing || saving}
          className="flex items-center gap-2 px-4 py-2 border border-gray-300 rounded-lg hover:bg-gray-50 disabled:opacity-50 disabled:cursor-not-allowed"
        >
          {testing ? (
            <Loader className="w-4 h-4 animate-spin" />
          ) : (
            <TestTube className="w-4 h-4" />
          )}
          Test Connection
        </button>

        <button
          onClick={() => setShowTestDialog(true)}
          disabled={testing || saving}
          className="flex items-center gap-2 px-4 py-2 border border-gray-300 rounded-lg hover:bg-gray-50 disabled:opacity-50 disabled:cursor-not-allowed"
        >
          <Send className="w-4 h-4" />
          Send Test Email
        </button>

        <button
          onClick={handleSave}
          disabled={testing || saving}
          className="flex items-center gap-2 px-4 py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-700 disabled:opacity-50 disabled:cursor-not-allowed ml-auto"
        >
          {saving ? (
            <Loader className="w-4 h-4 animate-spin" />
          ) : (
            <Check className="w-4 h-4" />
          )}
          Save Configuration
        </button>

        {config.config_id && (
          <button
            onClick={handleDelete}
            disabled={testing || saving}
            className="flex items-center gap-2 px-4 py-2 border border-red-300 text-red-600 rounded-lg hover:bg-red-50 disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <Trash2 className="w-4 h-4" />
            Delete
          </button>
        )}
      </div>

      {/* Test Email Dialog */}
      {showTestDialog && (
        <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50">
          <div className="bg-white rounded-lg p-6 max-w-md w-full">
            <h3 className="text-lg font-semibold mb-4">Send Test Email</h3>
            <div className="mb-4">
              <label className="block text-sm font-medium text-gray-700 mb-2">
                Test Email Address
              </label>
              <input
                type="email"
                value={testEmail}
                onChange={(e) => setTestEmail(e.target.value)}
                placeholder="admin@yourcompany.com"
                className="w-full px-3 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-transparent"
              />
            </div>
            <div className="flex gap-3">
              <button
                onClick={() => {
                  setShowTestDialog(false);
                  setTestEmail('');
                }}
                className="flex-1 px-4 py-2 border border-gray-300 rounded-lg hover:bg-gray-50"
              >
                Cancel
              </button>
              <button
                onClick={handleSendTest}
                disabled={testing || !testEmail}
                className="flex-1 px-4 py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-700 disabled:opacity-50 disabled:cursor-not-allowed"
              >
                {testing ? 'Sending...' : 'Send Test'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default SMTPConfiguration;
