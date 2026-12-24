import { withinDateRange } from './SecurityScanPage';

jest.mock('../../hooks/useScanData', () => ({ useScanData: jest.fn() }));

describe('withinDateRange', () => {
  const now = new Date(2026, 11, 17, 15, 0, 0);

  it('keeps everything for all time', () => {
    expect(withinDateRange('2020-01-01T00:00:00Z', 'all', now)).toBe(true);
  });

  it('keeps scans started since local midnight for today', () => {
    expect(withinDateRange(new Date(2026, 11, 17, 0, 5).toISOString(), 'today', now)).toBe(true);
    expect(withinDateRange(new Date(2026, 11, 16, 23, 55).toISOString(), 'today', now)).toBe(false);
  });

  it('keeps the last 7 and 30 days', () => {
    expect(withinDateRange(new Date(2026, 11, 11).toISOString(), 'week', now)).toBe(true);
    expect(withinDateRange(new Date(2026, 11, 9).toISOString(), 'week', now)).toBe(false);
    expect(withinDateRange(new Date(2026, 10, 20).toISOString(), 'month', now)).toBe(true);
    expect(withinDateRange(new Date(2026, 10, 1).toISOString(), 'month', now)).toBe(false);
  });

  it('drops scans without a valid start time once a range is chosen', () => {
    expect(withinDateRange(undefined, 'week', now)).toBe(false);
  });
});
