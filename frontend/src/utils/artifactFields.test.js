import { artifactFieldErrors, splitTags } from './artifactFields';

test('accepts the longest values the server accepts', () => {
  expect(artifactFieldErrors({
    name: 'n'.repeat(255), version: 'v'.repeat(255), license: 'l'.repeat(100), tags: `${'a'.repeat(100)}, ${'b'.repeat(100)}`,
  })).toEqual({});
  expect(artifactFieldErrors({ name: '😀'.repeat(255) })).toEqual({}); // characters, not UTF-16 units
  expect(artifactFieldErrors({ name: ` ${'n'.repeat(255)} ` })).toEqual({}); // spaces around it are not sent
  expect(artifactFieldErrors({})).toEqual({});
});

test('names each field that is too long', () => {
  const errors = artifactFieldErrors({ name: 'n'.repeat(256), version: 'v'.repeat(300), license: 'l'.repeat(101), tags: `ok, ${'t'.repeat(101)}` });
  expect(errors.name).toBe('Name has 256 characters. The limit is 255.');
  expect(errors.version).toContain('300');
  expect(errors.license).toContain('100');
  expect(errors.tags).toBe(`Tag "${'t'.repeat(20)}…" has 101 characters. The limit is 100.`);
});

test('splits tags without blanks and duplicates', () => {
  expect(splitTags(' a, b,,a , ')).toEqual(['a', 'b']);
  expect(splitTags(undefined)).toEqual([]);
});
