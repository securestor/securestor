import { api } from '../../services/api';

// Copies of stored files on the storage nodes: whether they are made, and
// taking them back ("recall") with a signed receipt.

const enc = encodeURIComponent;

export const copiesService = {
  get: () => api.get('/copies'),
  setEnabled: (enabled) => api.put('/copies', { enabled }),
  getRepository: (id) => api.get(`/repositories/${enc(id)}/copies`),
  setPolicy: (id, policy) => api.put(`/repositories/${enc(id)}/copies`, { policy }),
  recalls: (repositoryId) => api.get(repositoryId ? `/copies/recalls?repository_id=${enc(repositoryId)}` : '/copies/recalls'),
  // Without a repository: the copies of the whole organisation
  recall: (repositoryId) => api.post('/copies/recalls', repositoryId ? { repository_id: repositoryId } : { all: true }),
  cancel: (id) => api.post(`/copies/recalls/${enc(id)}/cancel`),
  downloadReceipt: (id) => api.download(`/copies/recalls/${enc(id)}/receipt`, `copy-recall-${id}.json`),
};
