import { api } from './api';

/**
 * SMTP Configuration API Service
 * Handles per-tenant SMTP configuration management
 */
export const smtpApi = {
  /**
   * Get list of common email provider presets
   */
  getProviderPresets: async () => {
    return await api.get('/smtp/providers');
  },

  /**
   * Get current tenant's SMTP configuration
   */
  getConfiguration: async () => {
    return await api.get('/smtp/configuration');
  },

  /**
   * Create or update SMTP configuration
   */
  createConfiguration: async (config) => {
    return await api.post('/smtp/configuration', config);
  },

  /**
   * Update existing SMTP configuration
   */
  updateConfiguration: async (config) => {
    return await api.put('/smtp/configuration', config);
  },

  /**
   * Delete SMTP configuration (fallback to global)
   */
  deleteConfiguration: async () => {
    return await api.delete('/smtp/configuration');
  },

  /**
   * Test SMTP connection without sending email
   */
  testConnection: async (config) => {
    return await api.post('/smtp/test-connection', config);
  },

  /**
   * Send test email
   */
  sendTestEmail: async (config, testEmail) => {
    return await api.post('/smtp/test-email', {
      ...config,
      test_email: testEmail
    });
  },

  /**
   * Get SMTP usage statistics
   */
  getStatistics: async () => {
    return await api.get('/smtp/statistics');
  }
};

export default smtpApi;
