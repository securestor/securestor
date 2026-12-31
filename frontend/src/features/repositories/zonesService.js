import { useCallback, useEffect, useState } from 'react';
import { api } from '../../services/api';

// Storage zones: where the files of a repository are kept.

const enc = encodeURIComponent;

export const zonesService = {
  list: () => api.get('/storage/zones'),
  setDefault: (zoneId) => api.put('/storage/default-zone', { zone_id: zoneId }),
  ofRepository: (id) => api.get(`/repositories/${enc(id)}/zone`),
  move: (id, zoneId, reason) => api.post(`/repositories/${enc(id)}/zone`, { zone_id: zoneId, ...(reason && { reason }) }),
};

// useZones loads the zones of the organisation. failed is true when that did
// not work, so that nobody takes it for "there are none".
export const useZones = (enabled = true) => {
  const [state, setState] = useState({ zones: [], loaded: false, failed: false });
  const load = useCallback(async () => {
    try {
      const { zones } = await zonesService.list();
      setState({ zones: zones || [], loaded: true, failed: false });
    } catch {
      setState({ zones: [], loaded: true, failed: true });
    }
  }, []);
  useEffect(() => { if (enabled) load(); }, [enabled, load]);
  return { ...state, reload: load, setZones: (zones) => setState({ zones, loaded: true, failed: false }) };
};
