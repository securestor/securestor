import { safeUrl } from './safeUrl';

test('only web addresses become links', () => {
  expect(safeUrl('https://nvd.nist.gov/vuln/detail/CVE-1')).toBe('https://nvd.nist.gov/vuln/detail/CVE-1');
  expect(safeUrl('http://example.test/')).toBe('http://example.test/');
  for (const bad of ['javascript:alert(1)', ' JavaScript:alert(1)', 'java\nscript:alert(1)', 'data:text/html,x', '/relative', '', undefined, null]) {
    expect(safeUrl(bad)).toBeUndefined();
  }
});
