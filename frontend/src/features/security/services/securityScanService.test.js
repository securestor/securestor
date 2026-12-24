import { withArtifactInfo } from './securityScanService';

jest.mock('../../../services/api', () => ({ api: { get: jest.fn() } }));

describe('withArtifactInfo', () => {
  it('names a stored artifact from the joined metadata', () => {
    expect(withArtifactInfo({ id: 's1', artifact_id: 'a1', metadata: { artifact_name: 'payments-api', version: '2.3.1' } }))
      .toMatchObject({ artifact_name: 'payments-api', artifact_version: '2.3.1', artifact_exists: true, is_cache_scan: false });
  });

  it('names a cache scan from its own metadata', () => {
    expect(withArtifactInfo({ id: 's2', metadata: { source: 'cache', artifact_name: 'lodash', artifact_type: 'npm', cache_key: 'k' } }))
      .toMatchObject({ artifact_name: 'lodash', artifact_version: 'N/A', artifact_type: 'npm', is_cache_scan: true, cache_key: 'k' });
  });

  it('marks a scan whose artifact is gone as deleted', () => {
    expect(withArtifactInfo({ id: 's3', artifact_id: 'a9', metadata: {} }))
      .toMatchObject({ artifact_exists: false, artifact_deleted: true });
    expect(withArtifactInfo({ id: 's4' }).artifact_deleted).toBe(true);
  });
});
