import { shorten, shortLabel, shortVersion } from './shorten';

test('leaves short text alone', () => {
  expect(shorten('lodash')).toBe('lodash');
  expect(shorten('x'.repeat(60))).toBe('x'.repeat(60));
  expect(shorten(undefined)).toBe('');
  expect(shorten(7)).toBe('7');
});

test('keeps the start and the end of long text', () => {
  const version = `1.0.0-${'9'.repeat(240)}-build.7`;
  const short = shortVersion(version);
  expect(short).toHaveLength(32);
  expect(short).toMatch(/^1\.0\.0-9+…9*-build\.7$/);
});

test('does not cut a character in half', () => {
  expect(shorten('😀'.repeat(20), 10)).toBe(`${'😀'.repeat(6)}…${'😀'.repeat(3)}`);
});

test('labels leave out a missing version', () => {
  expect(shortLabel('lodash', '4.17.4')).toBe('lodash:4.17.4');
  expect(shortLabel('lodash')).toBe('lodash');
  expect(shortLabel('n'.repeat(255), '9'.repeat(255)).length).toBe(93);
});
