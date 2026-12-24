import { waiverFor, waiverErrorKey, waiverExpiry } from './findingsService';

const now = new Date('2026-12-01T00:00:00Z');
const later = '2027-01-01T00:00:00Z';

describe('waiverFor', () => {
  const waivers = [
    { id: 'tenant', vulnerability_id: 'CVE-2026-1', scope: 'tenant', expires_at: later },
    { id: 'artifact', vulnerability_id: 'cve-2026-1', scope: 'artifact', expires_at: later },
    { id: 'expired', vulnerability_id: 'CVE-2026-2', scope: 'artifact', expires_at: '2026-11-01T00:00:00Z' },
    { id: 'revoked', vulnerability_id: 'CVE-2026-3', scope: 'artifact', expires_at: later, revoked_at: '2026-11-30T00:00:00Z' },
    { id: 'ghsa', vulnerability_id: 'GHSA-abcd', scope: 'repository', expires_at: later },
  ];

  it('prefers the narrowest active waiver, ignoring case', () => {
    expect(waiverFor({ id: 'CVE-2026-1' }, waivers, now).id).toBe('artifact');
  });

  it('ignores expired and revoked waivers', () => {
    expect(waiverFor({ id: 'CVE-2026-2' }, waivers, now)).toBeNull();
    expect(waiverFor({ id: 'CVE-2026-3' }, waivers, now)).toBeNull();
  });

  it('matches the scanner ID when the finding has a CVE', () => {
    expect(waiverFor({ id: 'CVE-2026-9', scannerId: 'GHSA-ABCD' }, waivers, now).id).toBe('ghsa');
    expect(waiverFor({ id: '' }, waivers, now)).toBeNull();
  });
});

describe('waiverErrorKey and waiverExpiry', () => {
  it('maps API statuses to messages', () => {
    expect(waiverErrorKey({ status: 403 })).toBe('waivers.errors.forbidden');
    expect(waiverErrorKey({ status: 409 })).toBe('waivers.errors.duplicate');
    expect(waiverErrorKey(new Error('network'))).toBe('waivers.errors.generic');
  });

  it('adds whole days', () => {
    expect(waiverExpiry(30, now)).toBe('2026-12-31T00:00:00.000Z');
  });
});
