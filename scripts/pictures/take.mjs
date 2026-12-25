// Takes the pictures for the README: fills an EMPTY evaluation installation
// with demo data (demo.mjs), signs in with Chrome and photographs its screens.
//
//   SECURESTOR_PASSWORD=... CHROME=google-chrome node scripts/pictures/take.mjs http://localhost:3000 docs/images
//
// Needs Node.js 22 and Chrome, and installs nothing. DEMO=skip keeps the data
// that is there; WAIT is how long the scans may take, in seconds.
import { spawn, execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { animate } from './apng.mjs';
import { fill } from './demo.mjs';

const [url, out] = process.argv.slice(2);
const { SECURESTOR_PASSWORD: password, CHROME = 'google-chrome', PROFILE = `/tmp/securestor-pictures-${process.pid}`, PORT = '9333' } = process.env;
if (!url || !out || !password) throw new Error('see the top of this file for how to run it');
const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));

if (process.env.DEMO !== 'skip') {
  const { status } = await fill(url, password, { wait: Number(process.env.WAIT ?? 900) });
  console.log('scans:', status);
  if (process.env.ALLOW_FAILED_SCANS !== 'true' && Object.values(status).some((s) => s !== 'completed')) throw new Error('not every scan completed');
}

if (await fetch(`http://127.0.0.1:${PORT}/json/version`).then(() => true, () => false)) throw new Error(`port ${PORT} is in use: close that browser or set PORT`);
const chrome = spawn(CHROME, ['--headless=new', `--remote-debugging-port=${PORT}`, `--user-data-dir=${PROFILE}`, '--no-first-run',
  '--disable-extensions', '--hide-scrollbars', '--lang=en-US', 'about:blank'], { stdio: 'ignore' });
let page;
let closeBrowser = async () => {};
try {
  for (let i = 0; !page; i++) {
    await sleep(500);
    const tabs = await fetch(`http://127.0.0.1:${PORT}/json`).then((r) => r.json(), () => []);
    page = tabs.find((t) => t.type === 'page');
    if (i > 60) throw new Error('Chrome did not start');
  }
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((ok, no) => { ws.onopen = ok; ws.onerror = no; });
  let next = 0;
  const waiting = new Map();
  ws.onmessage = ({ data }) => {
    const m = JSON.parse(data);
    const answer = waiting.get(m.id); // events have no id, and nobody waits for them
    if (typeof answer !== 'function') return;
    waiting.delete(m.id);
    answer(m);
  };
  const send = (method, params = {}) => new Promise((ok, no) => {
    waiting.set(++next, (m) => (m.error ? no(new Error(`${method}: ${m.error.message}`)) : ok(m.result)));
    ws.send(JSON.stringify({ id: next, method, params }));
  });
  // Runs a function in the page. Its values travel beside the code, never in it.
  const run = async (fn, ...values) => {
    const { result: page } = await send('Runtime.evaluate', { expression: 'globalThis' });
    const r = await send('Runtime.callFunctionOn', { objectId: page.objectId, functionDeclaration: fn.toString(),
      arguments: values.map((value) => ({ value })), awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
    return r.result.value;
  };
  const until = async (what, fn, ...values) => {
    for (let i = 0; i < 60; i++) {
      if (await run(fn, ...values).catch(() => false)) return;
      await sleep(500);
    }
    throw new Error(`waited 30 seconds for: ${what}`);
  };
  const open = async (path) => {
    await send('Page.navigate', { url: url + path });
    await sleep(3500);
  };
  const type = async (selector, text) => {
    await run((s) => document.querySelector(s).focus(), selector);
    await send('Input.insertText', { text });
  };
  const click = async (text) => {
    await until(`something to click: ${text}`, (start) => {
      const e = [...document.querySelectorAll('main button, main a, main [role=tab]')].find((x) => x.offsetParent && x.textContent.trim().startsWith(start));
      e?.click();
      return Boolean(e);
    }, text);
    await sleep(2000);
  };
  const save = (name, picture) => {
    mkdirSync(out, { recursive: true });
    writeFileSync(`${out}/${name}.png`, picture);
    console.log('picture:', name, `${Math.round(picture.length / 1024)} KB`);
  };
  const capture = async () => Buffer.from((await send('Page.captureScreenshot', { format: 'png' })).data, 'base64');
  const shot = async (name) => save(name, await capture());
  // A frame of the demo: the screen with a line below it that says what it shows
  const frames = [];
  const frame = async (text) => {
    await run((caption) => {
      const e = document.createElement('div');
      e.id = 'caption';
      e.textContent = caption;
      e.style = 'position:fixed;left:0;right:0;bottom:0;z-index:99999;background:#0f172a;color:#fff;font:600 26px system-ui,sans-serif;padding:22px 32px;text-align:center';
      document.body.append(e);
    }, text);
    frames.push(await capture());
    await run(() => document.getElementById('caption').remove());
  };

  closeBrowser = () => Promise.race([send('Browser.close'), sleep(3000)]);
  await send('Page.enable');
  await send('Browser.setDownloadBehavior', { behavior: 'deny' });
  await send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
  await open('/');
  await until('the sign-in page', () => Boolean(document.querySelector('input[type=password]')));
  await type('input[type=text]', 'admin');
  await type('input[type=password]', password);
  await run(() => document.querySelector('button[type=submit]').click());
  await until('the sign-in to work', () => Boolean(document.querySelector('main')) && !document.querySelector('input[type=password]'));
  const artifacts = await run(() => fetch('/api/v1/artifacts?limit=100').then((r) => r.json()));
  const artifact = (name, version) => (artifacts.artifacts ?? artifacts.data ?? artifacts).find((a) => a.name === name && a.version === version).id;

  await open('/artifacts');
  await frame('Every package you upload is scanned');
  await open(`/repositories/web-shop/artifacts/${artifact('shop-frontend', '2.4.0')}`);
  await click('Findings');
  await shot('findings');
  await frame('See what was found, and which version fixes it');
  await click('Download');
  await frame('A package with a critical finding is not handed out');
  await open('/lifecycles');
  await click('web-shop');
  await shot('lifecycle');
  await frame('Builds move to production only through your checks');
  await open('/');
  await click('Dismiss');
  await shot('dashboard');
  save('demo', animate(frames));
  for (const p of (process.env.EXTRA ?? '').split(',').filter(Boolean)) { await open(`/${p}`); await shot(p); }
} finally {
  await closeBrowser().catch(() => {});
  chrome.kill();
}
process.exit(); // the browser's connection would keep the program open
