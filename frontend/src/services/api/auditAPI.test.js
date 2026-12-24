import { auditAPI } from './auditAPI';

test('a failed request is an error, not an empty audit log', async () => {
  global.fetch = jest.fn().mockResolvedValue({ ok: false, status: 503, statusText: 'Unavailable' });
  await expect(auditAPI.getAuditLogs()).rejects.toThrow('Unavailable');
  await expect(auditAPI.getAuditStats()).rejects.toThrow('Unavailable');
});
