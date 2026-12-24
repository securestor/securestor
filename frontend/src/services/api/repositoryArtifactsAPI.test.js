import repositoryArtifactsAPI, { downloadError, downloadErrorMessage } from './repositoryArtifactsAPI';

const response = (status, body) => ({ status, json: () => (body === undefined ? Promise.reject(new Error('no body')) : Promise.resolve(body)) });

test('a download blocked by the policy says why', async () => {
  const err = await downloadError(response(403, {
    code: 'policy_violation', error: 'download blocked by security policy: 2 critical vulnerabilities (policy allows 0)',
  }));
  expect(err.status).toBe(403);
  expect(downloadErrorMessage(err, 'Failed to download artifact'))
    .toBe('Download blocked by the security policy: 2 critical vulnerabilities (policy allows 0)');
});

test('other refusals keep the server reason after the fallback text', async () => {
  const err = await downloadError(response(404, { error: 'Artifact data not found' }));
  expect(downloadErrorMessage(err, 'Failed to download artifact')).toBe('Failed to download artifact: Artifact data not found');
  const bare = await downloadError(response(502));
  expect(downloadErrorMessage(bare, 'Failed to download artifact')).toBe('Failed to download artifact: HTTP 502');
});

test('a scan refused because one is running keeps the status and the reason', async () => {
  const reason = 'A security scan of this artifact is already running (started 2026-12-22 11:00 UTC); its results will appear when it finishes.';
  global.fetch = jest.fn(() => Promise.resolve({
    ok: false, status: 409, statusText: '',
    json: () => Promise.resolve({ error: reason, code: 'scan_in_progress', message: 'Scan already in progress' }),
  }));
  jest.spyOn(console, 'error').mockImplementation(() => {});
  const err = await repositoryArtifactsAPI.scanArtifact('a-1').catch(e => e);
  expect(err.status).toBe(409);
  expect(err.code).toBe('scan_in_progress');
  expect(err.message).toBe(reason);
});
