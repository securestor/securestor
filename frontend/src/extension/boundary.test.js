import { existsSync, readdirSync, readFileSync } from 'fs';
import { dirname, join, relative, resolve, sep } from 'path';
import { SCREEN_ACCESS } from '../features/access/screenAccess';
import { SCREEN_ALIASES, SCREEN_ENTITLEMENTS } from '../features/licensing/screenEntitlements';
import paid from 'paid-screens';
import { paidScreen, signInForm } from './index';

const src = resolve(__dirname, '..');
const hasPaid = existsSync(join(src, 'ee', 'index.js'));

const sources = (dir) => readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
  const path = join(dir, e.name);
  if (e.isDirectory()) return sources(path);
  return /\.jsx?$/.test(e.name) ? [path] : [];
});

// Relative imports of a file, as paths below src/
const imports = (file) => [
  ...readFileSync(file, 'utf8').matchAll(/(?:from|import|import\(|require\(|vi\.mock\()\s*['"](\.[^'"]*)['"]/g),
].map((m) => relative(src, resolve(dirname(file), m[1])).split(sep).join('/'));

const inPaid = (path) => path === 'ee' || path.startsWith('ee/');
const feature = (path) => path.split('/')[1];

const connects = ['extension/index.js', 'extension/boundary.test.js'];
const forbidden = (file, imported) => {
  if (!inPaid(imported) || connects.includes(file)) return false;
  if (!inPaid(file)) return true; // the core has to build without src/ee
  return file !== 'ee/index.js' && feature(file) !== feature(imported);
};

test('which imports are forbidden', () => {
  expect(forbidden('App.jsx', 'ee/bundles/TransferBundles')).toBe(true);
  expect(forbidden('App.jsx', 'ee')).toBe(true);
  expect(forbidden('App.jsx', 'eetools/x')).toBe(false);
  expect(forbidden('extension/index.js', 'ee')).toBe(false);
  expect(forbidden('ee/index.js', 'ee/bundles/TransferBundles')).toBe(false);
  expect(forbidden('ee/saml/x.jsx', 'ee/bundles/TransferBundles')).toBe(true);
  expect(forbidden('ee/saml/x.jsx', 'ee/saml/y')).toBe(false);
  expect(forbidden('ee/saml/x.jsx', 'utils/formatters')).toBe(false);
});

test('the core does not import paid screens, and paid features not each other', () => {
  const files = sources(src);
  expect(files.length).toBeGreaterThan(100);
  const bad = files.flatMap((file) => {
    const from = relative(src, file).split(sep).join('/');
    return imports(file).filter((to) => forbidden(from, to)).map((to) => `${from} imports ${to}`);
  });
  expect(bad).toEqual([]);
});

const paidIds = Object.keys(SCREEN_ENTITLEMENTS).filter((id) => SCREEN_ENTITLEMENTS[id].enterpriseImage);

test('every paid screen, under each of its IDs, has an access rule in the core', () => {
  const ids = [...paidIds, ...Object.keys(SCREEN_ALIASES).filter((id) => paidIds.includes(SCREEN_ALIASES[id]))];
  expect(ids.filter((id) => !SCREEN_ACCESS[id])).toEqual([]);
});

(hasPaid ? test : test.skip)('with src/ee, exactly the declared screens are there', () => {
  const { screens } = paid;
  expect(Object.keys(screens).sort()).toEqual([...paidIds].sort());
  expect(paidScreen('policy-editor').Component).toBeTruthy();
  expect(signInForm('saml')).toBeTruthy();
});

(hasPaid ? test.skip : test)('without src/ee, no paid screen is there', () => {
  expect(paidIds.filter((id) => paidScreen(id))).toEqual([]);
  expect(signInForm('saml')).toBeNull();
});

test('names that every object has are not screens', () => {
  expect(paidScreen('constructor')).toBeNull();
  expect(signInForm('toString')).toBeNull();
});
