// Fills an EMPTY evaluation installation with the demo data for the pictures
// in the README: small packages that depend on real, public open source
// packages, some of them old versions with known vulnerabilities. Nothing is
// made up about the results: the installation scans the files itself.
//
// Never run it against an installation that is in use.
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

const files = {
  'web-shop': [
    // An npm package with old dependencies
    { name: 'shop-frontend', version: '2.4.0', type: 'npm', dir: 'package', content: {
      'package.json': JSON.stringify({ name: 'shop-frontend', version: '2.4.0', license: 'MIT', dependencies: { minimist: '1.2.5', lodash: '4.17.20', express: '4.17.1' } }, null, 2),
      'package-lock.json': JSON.stringify({ name: 'shop-frontend', version: '2.4.0', lockfileVersion: 3, requires: true, packages: {
        '': { name: 'shop-frontend', version: '2.4.0', dependencies: { minimist: '1.2.5', lodash: '4.17.20', express: '4.17.1' } },
        'node_modules/minimist': { version: '1.2.5', license: 'MIT' }, 'node_modules/lodash': { version: '4.17.20', license: 'MIT' }, 'node_modules/express': { version: '4.17.1', license: 'MIT' } } }, null, 2),
      'index.js': "module.exports = () => 'shop';\n" } },
    // The same package with its dependencies updated
    { name: 'shop-frontend', version: '2.5.0', type: 'npm', dir: 'package', content: {
      'package.json': JSON.stringify({ name: 'shop-frontend', version: '2.5.0', license: 'MIT', dependencies: { minimist: '1.2.8' } }, null, 2),
      'package-lock.json': JSON.stringify({ name: 'shop-frontend', version: '2.5.0', lockfileVersion: 3, requires: true, packages: {
        '': { name: 'shop-frontend', version: '2.5.0', dependencies: { minimist: '1.2.8' } }, 'node_modules/minimist': { version: '1.2.8', license: 'MIT' } } }, null, 2),
      'index.js': "module.exports = () => 'shop';\n" } },
  ],
  'payment-service': [
    { name: 'payment-api', version: '1.8.2', type: 'generic', dir: 'payment-api', content: {
      'requirements.txt': 'django==2.2.0\nrequests==2.19.0\npyyaml==5.1\n', 'app.py': "print('payments')\n" } },
    { name: 'payment-worker', version: '1.8.2', type: 'generic', dir: 'payment-worker', content: {
      'README.md': '# Payment worker\n', 'worker.py': "print('worker')\n" } },
  ],
  'sensor-firmware': [
    { name: 'sensor-config', version: '3.1.0', type: 'generic', dir: 'sensor-config', content: { 'defaults.json': '{"interval": 30, "unit": "celsius"}\n' } },
  ],
};

export async function fill(url, password, { wait = 900 } = {}) {
  let token = '';
  const call = async (method, path, body) => {
    const form = body instanceof FormData;
    const r = await fetch(url + path, { method, body: form || body === undefined ? body : JSON.stringify(body),
      headers: { ...(token && { Authorization: `Bearer ${token}` }), ...(!form && { 'Content-Type': 'application/json' }) } });
    const text = await r.text();
    if (!r.ok) throw new Error(`${method} ${path}: ${r.status} ${text.slice(0, 300)}`);
    try { return JSON.parse(text); } catch { return text; }
  };
  token = (await call('POST', '/api/auth/login', { username: 'admin', password, tenant: 'admin' })).token;
  const existing = await call('GET', '/api/v1/repositories');
  if ((existing?.repositories ?? existing ?? []).some((r) => files[r.name])) throw new Error('the demo data is there already');

  const work = mkdtempSync(join(tmpdir(), 'securestor-demo-'));
  const ids = {};
  try {
    for (const [repo, artifacts] of Object.entries(files)) {
      const made = await call('POST', '/api/v1/repositories', { name: repo, type: artifacts[0].type, repository_type: 'local', description: 'Demo data' });
      const repositoryId = made.repository?.id ?? made.repository?.repository_id ?? made.id;
      for (const a of artifacts) {
        const base = `${a.name}-${a.version}`;
        for (const [name, content] of Object.entries(a.content)) {
          const file = join(work, base, a.dir, name);
          mkdirSync(dirname(file), { recursive: true });
          writeFileSync(file, content);
        }
        execFileSync('tar', ['-czf', join(work, `${base}.tgz`), '-C', join(work, base), a.dir]);
        const form = new FormData();
        form.set('repository_id', repositoryId);
        form.set('name', a.name);
        form.set('version', a.version);
        form.set('file', new File([readFileSync(join(work, `${base}.tgz`))], `${base}.tgz`));
        const up = await call('POST', '/api/v1/artifacts/upload', form);
        ids[base] = up.artifact?.id ?? up.id;
      }
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }

  const status = {};
  const until = Date.now() + wait * 1000;
  for (const [name, id] of Object.entries(ids)) {
    // The upload started the scan
    for (;;) {
      const [scan] = (await call('GET', `/api/v1/scanning/artifacts/${id}/history`)).scans ?? [];
      status[name] = scan?.status ?? 'not started';
      if (scan?.status === 'failed') console.log(`scan of ${name}:`, scan.error_message);
      if (['completed', 'failed', 'cancelled'].includes(scan?.status) || Date.now() > until) break;
      await new Promise((ok) => setTimeout(ok, 3000));
    }
  }

  await call('POST', '/api/v1/lifecycles', { name: 'web-release', description: 'From a build to production', stages: [
    { name: 'dev' },
    { name: 'test', upstream: ['dev'], requirements: ['sbom'] },
    { name: 'production', upstream: ['test'], requirements: ['sbom'], approvals: 1 },
  ] });
  const build = async (number, version, artifact, stages) => {
    const { build: b } = await call('POST', '/api/v1/builds', { name: 'web-shop', number, version, lifecycle: 'web-release' });
    await call('POST', `/api/v1/builds/${b.id}/artifacts`, { artifact_ids: [ids[artifact]] });
    await call('PATCH', `/api/v1/builds/${b.id}`, { status: 'passed' });
    for (const stage of stages) {
      // A refusal is part of the demo: old dependencies stop a build
      await call('POST', `/api/v1/builds/${b.id}/promote`, { stage }).catch((e) => console.log(`build ${number}, ${stage}:`, e.message.slice(0, 250)));
    }
  };
  await build('118', '2.4.0', 'shop-frontend-2.4.0', ['dev']);
  await build('121', '2.5.0', 'shop-frontend-2.5.0', ['dev', 'test']);
  return { ids, status };
}
