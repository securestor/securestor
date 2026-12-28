import axios from 'axios';
import { getAPIBaseURL, getTenantAwareHeaders } from '../../constants/apiConfig';

const API_BASE_URL = process.env.SECURESTOR_APP_API_URL || getAPIBaseURL() + "/api/v1";

// The server says why it refused a request; axios only says "status code 400".
const reasonOf = (error) => {
  const reason = error.response?.data?.error;
  if (typeof reason !== 'string' || !reason) return error;
  return Object.assign(new Error(reason), { status: error.response.status });
};

/**
 * Properties API Service
 * Handles all artifact property operations
 */
class PropertiesAPI {
  /**
   * Get common headers with tenant context and auth
   * @returns {Object} Headers object
   */
  getHeaders() {
    const headers = {
      'Content-Type': 'application/json',
      ...getTenantAwareHeaders()
    };
    
    return headers;
  }

  /**
   * Get an artifact's properties, 100 unless limit says otherwise (at most 1000)
   * @param {string} artifactId - The artifact ID
   * @param {object} params - Query parameters (limit, offset, mask_sensitive)
   * @returns {Promise<{properties: Array, total: number}>} - This page, and how many there are in all
   */
  async getArtifactProperties(artifactId, params = {}) {
    try {
      const response = await axios.get(
        `${API_BASE_URL}/artifacts/${artifactId}/properties`,
        { 
          params,
          headers: this.getHeaders()
        }
      );
      const properties = response.data.properties || [];
      return { properties, total: response.data.total ?? properties.length };
    } catch (error) {
      throw reasonOf(error);
    }
  }

  /**
   * Get one property with its secret value. The server records who asked, and
   * answers masked: true to people who may not change the property.
   * @param {string} propertyId - The property ID
   * @returns {Promise<object>} - The property
   */
  async revealProperty(propertyId) {
    try {
      const response = await axios.get(
        `${API_BASE_URL}/properties/${propertyId}`,
        {
          params: { mask_sensitive: false },
          headers: this.getHeaders()
        }
      );
      return response.data;
    } catch (error) {
      throw reasonOf(error);
    }
  }

  /**
   * Get statistics for artifact properties
   * @param {string} tenantId - The tenant ID
   * @returns {Promise<object>} - Property statistics
   */
  async getStatistics(tenantId) {
    try {
      const response = await axios.get(
        `${API_BASE_URL}/properties/statistics`,
        { 
          params: { tenant_id: tenantId },
          headers: this.getHeaders()
        }
      );
      return response.data;
    } catch (error) {
      throw reasonOf(error);
    }
  }

  /**
   * Create a new property for an artifact
   * @param {string} artifactId - The artifact ID
   * @param {object} propertyData - Property data
   * @returns {Promise<object>} - Created property
   */
  async createProperty(artifactId, propertyData) {
    try {
      const response = await axios.post(
        `${API_BASE_URL}/artifacts/${artifactId}/properties`,
        {
          key: propertyData.key,
          value: propertyData.value,
          value_type: propertyData.value_type || 'string',
          is_sensitive: propertyData.is_sensitive || false,
          is_multi_value: propertyData.is_multi_value || false,
          tags: propertyData.tags || [],
          description: propertyData.description || ''
        },
        {
          headers: this.getHeaders()
        }
      );
      return response.data.property;
    } catch (error) {
      throw reasonOf(error);
    }
  }

  /**
   * Update an existing property
   * @param {string} propertyId - The property ID
   * @param {object} updates - Property updates
   * @returns {Promise<object>} - Updated property
   */
  async updateProperty(propertyId, updates) {
    try {
      const response = await axios.put(
        `${API_BASE_URL}/properties/${propertyId}`,
        updates,
        {
          headers: this.getHeaders()
        }
      );
      return response.data;
    } catch (error) {
      throw reasonOf(error);
    }
  }

  /**
   * Delete a property
   * @param {string} propertyId - The property ID
   * @returns {Promise<void>}
   */
  async deleteProperty(propertyId) {
    try {
      await axios.delete(
        `${API_BASE_URL}/properties/${propertyId}`,
        {
          headers: this.getHeaders()
        }
      );
    } catch (error) {
      throw reasonOf(error);
    }
  }

  /**
   * Search properties
   * @param {object} searchParams - Search parameters
   * @returns {Promise<Array>} - Search results
   */
  async searchProperties(searchParams) {
    try {
      const response = await axios.post(
        `${API_BASE_URL}/properties/search`,
        searchParams,
        {
          headers: this.getHeaders()
        }
      );
      return response.data.properties || [];
    } catch (error) {
      throw reasonOf(error);
    }
  }
}

export default new PropertiesAPI();
