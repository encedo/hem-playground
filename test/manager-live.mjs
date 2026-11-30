// The Manager against live playground modules, in headless Chromium: what a person does, step by step,
// with a screenshot and the time of each step. Run by hand; the mock smoke in encedo-manager stays the CI check.
//
//   MGR_P=<prefix> MGR_P_PASS=… MGR_B=<prefix> MGR_B_PASS=… node test/manager-live.mjs <out-dir>
//
//   MGR_P       a personalised module with keys. Left as it was found: the keys the run makes are deleted,
//               the password is changed and changed back.
//   MGR_B       a module in its box. Personalised through the Manager with MGR_B_PASS, signed in to, then
//               wiped from Settings: it ends in its box again, so the run can be repeated.
//   DOMAIN      playground.ence.do (default; `localhost` for the local playground, with INSECURE=1)
//   MANAGER_URL https://manager.<DOMAIN>/ (default), or another Manager build to try against the same modules
//   ONLY        P or B, to run one half
//   PHONE=1     on module P also a phone: ExtAuth_Simulator.php from hem-api-tester (TESTER_DIR, default
//               ../hem-api-tester, read only) in the hem-tester:php container, answering through the real
//               api.encedo.com: paired from the Manager's QR text, a sign-in with the phone, an operation
//               allowed and one declined on it, then unpaired
//
// Before the browser starts, the SDK puts each module where its half begins: P personalised with MGR_P_PASS
// if it is in its box, B wiped with MGR_B_PASS if it is personalised (as the Manager's own wipe does).
//
// Passwords only in the environment; nothing of them is printed or saved. The 24 words of module B are
// shown on screen by the Manager (and so in its screenshot): B is wiped at the end, so they open nothing.
// Chromium over the DevTools protocol, no dependencies (Node 22+ WebSocket), as test/shots.mjs.
import { spawn, execFileSync } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { HEM } from '../sdk/hem-sdk.js';

const out = path.resolve(process.argv[2] ?? 'manager-live');
const DOMAIN = process.env.DOMAIN ?? 'playground.ence.do';
const MANAGER = process.env.MANAGER_URL ?? `https://manager.${DOMAIN}/`;
const ONLY = process.env.ONLY?.toUpperCase();
const P = process.env.MGR_P, P_PASS = process.env.MGR_P_PASS;
const B = process.env.MGR_B, B_PASS = process.env.MGR_B_PASS;
const chromium = process.env.CHROMIUM ?? '/usr/bin/chromium-browser';
const PORT = 9400 + Math.floor(Math.random() * 500);
const RUN = Date.now().toString(36);            // tags the keys this run makes
const TAG = `mgr-live-${RUN}`;

if (ONLY !== 'B' && !(P && P_PASS)) { console.error('MGR_P and MGR_P_PASS are needed (or ONLY=B)'); process.exit(2); }
if (ONLY !== 'P' && !(B && B_PASS)) { console.error('MGR_B and MGR_B_PASS are needed (or ONLY=P)'); process.exit(2); }
await fs.mkdir(out, { recursive: true });

// -- the modules, put where each half begins (the SDK, not the page) ---------------------------------

if (process.env.INSECURE) process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
async function prepare(prefix, pass, want) {
  const hem = new HEM(`https://${prefix}.${DOMAIN}`);
  const st = await hem.getStatus();
  const inBox = 'inited' in st;
  if (want === 'box' && !inBox) {
    if (!('time' in st)) await hem.hemCheckin();
    // just after a personalisation the module is still settling (a login in its first seconds is refused): try for 15 s
    let token, err;
    for (let i = 0; i < 15 && !token; i++) { try { token = await hem.authorizePassword(pass, 'system:config'); } catch (e) { err = e; await sleep(1000); } }
    if (!token) throw err;
    await hem.setConfig(token, { wipeout: true });
    for (let i = 0; i < 40 && !('inited' in (await hem.getStatus().catch(() => ({})))); i++) await sleep(500);
    console.log(`${prefix}: was personalised, wiped through the SDK`);
  }
  if (want === 'personalised' && inBox) {
    if (!('time' in st)) await hem.hemCheckin();
    await hem.initialize(crypto.randomUUID(), pass, {
      user: 'Manager live P', email: 'manager-live@playground.local', hostname: `${prefix}.${DOMAIN}`, origin: '*',
      trusted_ts: false, trusted_backend: false, allow_keysearch: true, ip: '192.168.7.1/24', storage_mode: 0, storage_disk0size: 8388608, dnsd: false, policy: [] });
    for (let i = 0; i < 20; i++) { const s = await hem.getStatus(); if (!s.format || s.format === 'done') break; await sleep(500); }
    console.log(`${prefix}: was in its box, personalised through the SDK`);
  }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
if (ONLY !== 'B') await prepare(P, P_PASS, 'personalised');
if (ONLY !== 'P') await prepare(B, B_PASS, 'box');

// -- browser -------------------------------------------------------------------------------

const profile = await fs.mkdtemp(path.join(os.tmpdir(), 'mgr-live-'));
const chrome = spawn(chromium, ['--headless=new', '--disable-gpu', '--no-sandbox', `--user-data-dir=${profile}`, `--remote-debugging-port=${PORT}`,
  '--window-size=1440,900', '--hide-scrollbars', ...(process.env.INSECURE ? ['--ignore-certificate-errors'] : []), 'about:blank'], { stdio: 'ignore' });
chrome.on('error', () => {});
let target;
for (let i = 0; i < 50 && !target; i++) { await sleep(200); try { target = (await (await fetch(`http://127.0.0.1:${PORT}/json/list`)).json()).find((t) => t.type === 'page'); } catch {} }
if (!target) { console.error('chromium did not open the devtools port'); process.exit(2); }
const ws = new WebSocket(target.webSocketDebuggerUrl);
await new Promise((r, j) => { ws.onopen = r; ws.onerror = j; });
let id = 0; const pending = new Map(); const logs = []; const eventReqs = new Set(); const events = [];
ws.onmessage = (ev) => {
  const m = JSON.parse(ev.data);
  if (m.id && pending.has(m.id)) { const { res, rej } = pending.get(m.id); pending.delete(m.id); m.error ? rej(new Error(m.error.message)) : res(m.result); }
  if (m.method === 'Runtime.consoleAPICalled' && ['error', 'warning'].includes(m.params.type)) logs.push(`${m.params.type}: ${m.params.args.map((a) => a.value ?? a.description).join(' ')}`);
  // the broker's event id of a phone request (POST /notify/event/new), for the simulated phone
  if (m.method === 'Network.responseReceived' && /\/notify\/event\/new$/.test(m.params.response.url)) eventReqs.add(m.params.requestId);
  if (m.method === 'Network.loadingFinished' && eventReqs.has(m.params.requestId)) {
    eventReqs.delete(m.params.requestId);
    send('Network.getResponseBody', { requestId: m.params.requestId }).then((b) => { try { const e = JSON.parse(b.body).eventid; if (e) events.push(e); } catch {} }).catch(() => {});
  }
  if (m.method === 'Runtime.exceptionThrown') logs.push('EXCEPTION ' + (m.params.exceptionDetails.exception?.description ?? m.params.exceptionDetails.text));
};
const send = (method, params = {}) => new Promise((res, rej) => { const i = ++id; pending.set(i, { res, rej }); ws.send(JSON.stringify({ id: i, method, params })); });
const js = async (expression) => { const r = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }); if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text); return r.result.value; };
const waitFor = async (expression, ms = 15000) => { const t0 = Date.now(); while (Date.now() - t0 < ms) { try { if (await js(expression)) return true; } catch {} await sleep(150); } return false; };
await send('Runtime.enable'); await send('Page.enable'); await send('Network.enable');
await send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: profile });   // the proof PDF lands in the throwaway profile

// -- steps ---------------------------------------------------------------------------------

const results = [];
let shotNo = 0, part = '';
class StepFailed extends Error {}
const page = () => js(`JSON.stringify({ h1: document.querySelector('.veil h1')?.textContent ?? document.querySelector('h1')?.textContent ?? null, errors: [...document.querySelectorAll('.error, [role=alert]')].map(e => e.textContent.trim()).filter(Boolean) })`).then(JSON.parse).catch(() => ({}));
async function shot(name) {
  const r = await send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false });
  const file = `${String(++shotNo).padStart(2, '0')}-${part}-${name}.png`;
  await fs.writeFile(path.join(out, file), Buffer.from(r.data, 'base64'));
  return file;
}
/** One step: run it, time it, screenshot it. A failed step is recorded; `fatal` ends the half. */
async function step(name, fn, { fatal = false, screenshot = true } = {}) {
  const t0 = Date.now(); let ok = true, note = '';
  try { note = (await fn()) ?? ''; } catch (e) { ok = false; note = e.message; }
  const ms = Date.now() - t0;
  const p = await page();
  const file = screenshot || !ok ? await shot(name.replace(/[^a-z0-9]+/gi, '-').toLowerCase()) : '';
  results.push({ part, step: name, ok, ms, note, h1: p.h1, errors: p.errors, shot: file });
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${part} ${name} (${(ms / 1000).toFixed(1)} s)${note ? ` - ${note}` : ''}${!ok && p.h1 ? ` [page: ${p.h1}${p.errors?.length ? `; ${p.errors.join(' | ')}` : ''}]` : ''}`);
  if (!ok && fatal) throw new StepFailed(name);
  return ok;
}
const must = async (expr, what, ms) => { if (!(await waitFor(expr, ms))) throw new Error(what); };
const q = JSON.stringify;
const click = (text, scope = 'document') => js(`(() => { const b = [...${scope}.querySelectorAll('button')].find(b => b.textContent.trim() === ${q(text)}); if (!b) return false; b.click(); return true; })()`);
const mustClick = async (text, scope) => { if (!(await waitFor(`!![...${scope ?? 'document'}.querySelectorAll('button')].find(b => b.textContent.trim() === ${q(text)} && !b.disabled)`, 15000))) throw new Error(`no button "${text}"`); await click(text, scope); };
const h1 = (re) => `/${re}/.test(document.querySelector('h1')?.textContent ?? '')`;
const OVERVIEW = h1('^The module is');

async function open(prefix) {
  const url = `${MANAGER}${MANAGER.includes('?') ? '&' : '?'}hem=${encodeURIComponent(`https://${prefix}.${DOMAIN}`)}`;
  await send('Page.navigate', { url });
}
async function signIn(pass, { remember = true } = {}) {
  await must(`!!document.querySelector('#password')`, 'no sign-in form');
  await js(`(() => { document.querySelector('#remember').checked = ${remember}; document.querySelector('#password').value = ${q(pass)}; document.querySelector('form').requestSubmit(); return true; })()`);
  await must(`!!document.querySelector('.sidebar') || document.body.textContent.includes('The password is not correct.')`, 'sign-in did not answer', 30000);
  if (!(await js(`!!document.querySelector('.sidebar')`))) throw new Error('the password was refused');
}
const signOut = async () => { await js(`[...document.querySelectorAll('a')].find(a => a.textContent === 'Sign out')?.click(); true`); await must(`!!document.querySelector('#password')`, 'sign out did not return to the form'); };
const go = async (hash) => js(`location.hash = ${q(hash)}; true`);
/** Settled: a heading, no question open, no request waiting on a phone, nothing busy. */
const settled = `!!document.querySelector('h1') && !document.querySelector('.veil') && !document.querySelector('.card.asking') && !/…$|^Reading /.test(document.querySelector('h1').textContent)`;

/** A public key nobody has: the module refuses (409) a key it already holds, so an import needs a fresh one. */
function freshPub(type) {
  if (type === 'SECP256R1') { const e = crypto.createECDH('prime256v1'); e.generateKeys(); return e.getPublicKey(null, 'compressed').toString('base64'); }
  const [alg, len] = { ED25519: ['ed25519', 32], CURVE25519: ['x25519', 32], MLKEM768: ['ml-kem-768', 1184] }[type];
  const der = crypto.generateKeyPairSync(alg).publicKey.export({ format: 'der', type: 'spki' });
  return der.subarray(der.length - len).toString('base64');
}

// -- module P: personalised, left as it was found ---------------------------------------------

async function runP() {
  part = 'P';
  await step('open the Manager on the module', async () => { await open(P); await must(`!!document.querySelector('#password')`, 'the sign-in form did not appear', 30000); return (await js(`document.querySelector('.masthead, header')?.textContent.replace(/\\s+/g, ' ').trim().slice(0, 120) ?? ''`)); }, { fatal: true });
  await step('a wrong password is refused', async () => {
    await js(`document.querySelector('#password').value = 'not-the-password-${RUN}'; document.querySelector('form').requestSubmit(); true`);
    await must(`document.body.textContent.includes('The password is not correct.')`, 'a wrong password was not refused', 30000);
  });
  await step('sign in with the password', () => signIn(P_PASS), { fatal: true });
  await step('overview', () => must(OVERVIEW, 'the overview did not render', 20000));

  // every screen the menu offers
  const routes = await js(`[...document.querySelectorAll('.sidebar a[href^="#/"]')].map(a => [a.getAttribute('href'), a.textContent.trim()])`);
  for (const [href, name] of routes) {
    await step(`screen: ${name}`, async () => { await go(href); await sleep(300); await must(settled, 'the screen did not settle', 30000); return await js(`document.querySelector('h1').textContent`); });
  }
  await go('#/');

  await keychain();
  await step('operation log: check every file', async () => {
    await go('#/log'); await must(`${settled} && /log file/.test(document.querySelector('h1').textContent)`, 'the log index did not render', 30000);
    await must(`!![...document.querySelectorAll('button')].find(b => b.textContent.startsWith('Check every file'))`, 'no button "Check every file"');
    await js(`[...document.querySelectorAll('button')].find(b => b.textContent.startsWith('Check every file')).click(); true`);
    await must(`!/reading|checking/i.test(document.querySelector('h1').textContent) && /verified|match|checked/i.test(document.body.textContent) && ![...document.querySelectorAll('button')].some(b => /Checking/.test(b.textContent))`, 'the check did not finish', 120000);
    const head = await js(`document.querySelector('h1').textContent`);
    if (/does not match/.test(head) || await js(`document.body.textContent.includes('Fails at entry')`)) throw new Error(head);
    return head;
  });
  await step('operation log: the newest closed file, entry by entry', async () => {
    const rows = await js(`[...document.querySelectorAll('tbody tr:not(.detail)')].length`);
    if (rows < 2) return 'only the open file: nothing closed to read yet';
    await js(`[...document.querySelectorAll('tbody tr:not(.detail)')][1].querySelector('td.actions button').click(); true`);
    await must(`document.body.textContent.includes('entries verified')`, 'the file did not verify', 60000);
    return await js(`(document.body.textContent.match(/\\d+ entries verified[^.]*/) ?? [''])[0]`);
  });

  if (process.env.PHONE) await phone();
  await passwordRoundTrip();
  await step('sign out', signOut);
}

async function keychain() {
  const count = () => js(`+(document.querySelector('h1')?.textContent.match(/^(\\d+|No|One) key/)?.[1].replace('No', '0').replace('One', '1') ?? NaN)`);
  let before = NaN;
  await step('keychain', async () => { await go('#/keychain'); await must(`${settled} && /key/.test(document.querySelector('h1').textContent)`, 'the keychain did not render', 30000); before = await count(); return `${before} keys`; });

  const types = await js(`(() => { [...document.querySelectorAll('button')].find(b => b.textContent === 'Create key pair')?.click(); return [...(document.querySelector('form.card select')?.options ?? [])].map(o => o.value); })()`);
  await click('Cancel'); await click('Close');
  const made = [];
  for (const t of types) {
    const label = `${TAG}-${t}`.slice(0, 31);
    const ok = await step(`create ${t}`, async () => {
      await go('#/keychain'); await must(settled, 'the keychain did not settle', 30000);
      if (!(await js(`!!document.querySelector('form.card input[placeholder="wg-peer-04"]')`))) await mustClick('Create key pair');
      await must(`!!document.querySelector('form.card input[placeholder="wg-peer-04"]')`, 'the create form did not open');
      const n = await count();
      await js(`(() => {
        const f = document.querySelector('form.card'); const type = f.querySelectorAll('select')[0];
        type.value = ${q(t)}; type.dispatchEvent(new Event('change', { bubbles: true }));
        f.querySelector('input[placeholder="wg-peer-04"]').value = ${q(label)};
        f.requestSubmit(); return true; })()`);
      await must(`/Created/.test(document.body.textContent) && +(document.querySelector('h1')?.textContent.match(/^\\d+/)?.[0]) === ${n + 1}`, 'the key did not arrive in the list', 60000);
    }, { screenshot: false });
    if (ok) made.push({ type: t, label });
  }
  await step('keychain with the new keys', async () => { await js(`document.querySelector('form.card') && [...document.querySelectorAll('button')].find(b => /^(Cancel|Close)$/.test(b.textContent))?.click(); true`); return `${await count()} keys, ${made.length} of ${types.length} types made`; });

  // a share code goes round: made from one key, read back by the import form, imported as a public key
  for (const t of ['ED25519', 'CURVE25519', 'SECP256R1', 'MLKEM768'].filter((x) => made.some((m) => m.type === x))) {
    const src = made.find((m) => m.type === t);
    const ok = await step(`share code read, public key imported: ${t}`, async () => {
      await openKey(src.label);
      await mustClick('Make a share code');
      await must(`!!document.querySelector('.share-out .blob')`, 'no share code', 30000);
      const code = await js(`document.querySelector('.share-out .blob').textContent`);
      await mustClick('Import public key');
      await must(`!!document.querySelector('form.card textarea')`, 'the import form did not open');
      await js(`(() => { const f = document.querySelector('form.card'); [...f.querySelectorAll('textarea')].find(t => t.placeholder.startsWith('Paste a share code')).value = ${q(code)}; [...f.querySelectorAll('button')].find(b => b.textContent === 'Read the share code').click(); return true; })()`);
      await must(`document.querySelector('form.card textarea')?.value.length > 20 && document.querySelector('form.card select')?.value === ${q(t)}`, 'the share code did not fill the form (key and type)');
      // the module already holds that key (409), so the form, filled from the code, takes a fresh public key of the same type
      const n = await count();
      const label = `${TAG}-imp-${t}`.slice(0, 31);
      await js(`(() => { const f = document.querySelector('form.card'); f.querySelector('input').value = ${q(label)}; f.querySelector('textarea').value = ${q(freshPub(t))}; f.requestSubmit(); return true; })()`);
      await must(`+(document.querySelector('h1')?.textContent.match(/^\\d+/)?.[0]) === ${n + 1}`, 'the imported key is not in the list', 30000);
      made.push({ type: `${t} (public)`, label });
    }, { screenshot: t === 'ED25519' });
  }

  // everything this run made goes again
  let left = 0;
  for (const m of made) {
    const ok = await step(`delete ${m.label}`, async () => {
      await openKey(m.label);
      const n = await count();
      await mustClick('Delete this key'); await mustClick('Delete for good');
      await must(`+(document.querySelector('h1')?.textContent.match(/^\\d+/)?.[0] ?? (/^No key/.test(document.querySelector('h1')?.textContent) ? 0 : -1)) === ${n - 1}`, 'the key was not deleted', 30000);
    }, { screenshot: false });
    if (!ok) left++;
  }
  await step('keychain as it was', async () => {
    await js(`(() => { const s = document.querySelector('input[type=search]'); if (s) { s.value = ''; s.dispatchEvent(new Event('input', { bubbles: true })); } return true; })()`);
    const after = await count();
    if (after !== before || left) throw new Error(`${before} keys before, ${after} after${left ? `; ${left} of this run's keys could not be deleted (label ${TAG}-…)` : ''}`);
    return `${after} keys`;
  });
}

async function openKey(label) {
  await go('#/keychain'); await must(settled, 'the keychain did not settle', 30000);
  await js(`(() => { const s = document.querySelector('input[type=search]'); s.value = ${q(label)}; s.dispatchEvent(new Event('input', { bubbles: true })); return true; })()`);
  await must(`[...document.querySelectorAll('tbody tr:not(.detail)')].length === 1`, `no single row for ${label}`);
  if (!(await js(`!!document.querySelector('tr.detail')`))) await js(`document.querySelector('tbody tr td.actions button').click(); true`);
  await must(`!!document.querySelector('tr.detail') && [...document.querySelectorAll('button')].some(b => b.textContent === 'Delete this key')`, 'the key did not open');
}

// -- the phone: ExtAuth_Simulator.php as the Authenticator app ------------------------------------

async function phone() {
  const exchange = await fs.mkdtemp(path.join(os.tmpdir(), 'mgr-live-phone-'));
  const tester = path.resolve(process.env.TESTER_DIR ?? '../hem-api-tester');
  const name = `mgr-live-phone-${RUN}`;
  // the tester is copied inside the container (it stays untouched); out/ is the exchange directory on this side
  execFileSync('docker', ['run', '-d', '--rm', '--name', name, '--network', 'host', '--user', `${process.getuid()}:${process.getgid()}`, '-e', `HEM_DOMAIN=${P}.${DOMAIN}`,
    '-v', `${tester}:/tester:ro`, '-v', `${path.resolve('test/tester-config.php')}:/cfg/append.php:ro`, '-v', `${exchange}:/out`,
    'hem-tester:php', 'sh', '-c', 'mkdir -p /tmp/t && cp -r /tester/. /tmp/t/ && cat /cfg/append.php >> /tmp/t/config.php && cd /tmp/t && rm -rf out && ln -s /out out && exec php ExtAuth_Simulator.php serve'], { stdio: 'ignore' });
  const file = path.join(exchange, 'extauth_exchange.json');
  // one message at a time: the simulator deletes the file when it has read it
  const tell = async (msg) => { for (let i = 0; i < 100 && await fs.access(file).then(() => true, () => false); i++) await sleep(100); await fs.writeFile(file, JSON.stringify(msg)); };
  const simLog = () => { try { return execFileSync('docker', ['logs', name], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim().split('\n').slice(-3).join(' | '); } catch { return ''; } };
  // the phone answers every request the page sends it, as a person holding it would: allow, or what a step asks for
  let expect = 'allow', answered = 0, live = true;
  const pump = (async () => { while (live) { if (events.length) { await tell({ type: 'event', eventid: events.shift(), expect }); answered++; } else await sleep(200); } })();
  await sleep(1500);
  try {
    let phones = 0;
    await step('phone: pair from the QR text', async () => {
      await go('#/phones'); await must(`${settled} && /phone/i.test(document.querySelector('h1').textContent)`, 'the phones did not render', 30000);
      phones = await js(`document.querySelectorAll('tbody tr:not(.detail)').length`);
      await js(`navigator.clipboard.writeText = async (t) => { window.__qr = t; }; true`);   // "Copy link" hands over the exact QR text
      await mustClick('Pair a phone');
      await must(`!!document.querySelector('figure.qr svg')`, 'no pairing QR', 30000);
      await mustClick('Copy link');
      await must(`!!window.__qr`, 'the QR text was not copied');
      const qr = JSON.parse(await js(`window.__qr`));
      await tell({ type: 'pair', qr });
      await must(`document.body.textContent.includes('Paired. The phone is a key in the keychain now')`, `the phone did not pair (simulator: ${simLog()})`, 60000);
      await must(`document.querySelectorAll('tbody tr:not(.detail)').length === ${phones + 1}`, 'the new phone is not listed');
      return `QR ${Object.keys(qr).join(', ')}`;
    });
    await step('phone: sign in with it', async () => {
      await signOut(); events.length = 0;
      await mustClick('Ask my phone');
      // signing in again lands on the page that was open
      await must(`!!document.querySelector('.sidebar') && document.body.textContent.includes('signed in with the phone')`, `the phone sign-in did not get in (simulator: ${simLog()})`, 60000);
      if (!(await js(`document.body.textContent.includes('signed in with the phone')`))) throw new Error('the masthead does not say how');
    });
    await step('phone: an operation it allows (the operation log)', async () => {
      const n = answered;
      await go('#/log');
      await must(`${settled} && /log file/.test(document.querySelector('h1').textContent)`, `the log did not open (simulator: ${simLog()})`, 60000);
      return answered > n ? 'asked the phone' : 'no request: the token was already held';
    });
    await step('phone: an operation it declines (a new key)', async () => {
      await go('#/keychain'); await must(`${settled} && /key/.test(document.querySelector('h1').textContent)`, 'the keychain did not render', 60000);
      const n = await js(`+(document.querySelector('h1').textContent.match(/^\\d+/)?.[0] ?? 0)`);
      expect = 'deny';
      await mustClick('Create key pair');
      await must(`!!document.querySelector('form.card input[placeholder="wg-peer-04"]')`, 'the create form did not open');
      await js(`(() => { const f = document.querySelector('form.card'); f.querySelector('input[placeholder="wg-peer-04"]').value = ${q(`${TAG}-declined`)}; f.requestSubmit(); return true; })()`);
      await must(`!document.querySelector('.card.asking') && !document.querySelector('.veil') && /declined/i.test(document.body.textContent)`, `the refusal was not reported (simulator: ${simLog()})`, 60000);
      expect = 'allow';
      if (await js(`+(document.querySelector('h1').textContent.match(/^\\d+/)?.[0] ?? 0)`) !== n) throw new Error('a key was made all the same');
      return await js(`[...document.querySelectorAll('.error, [role=alert]')].map(e => e.textContent.trim()).join(' | ')`);
    });
    await step('phone: unpair (signed in with the password)', async () => {
      await signOut(); await signIn(P_PASS);
      await go('#/phones'); await must(`${settled} && document.querySelectorAll('tbody tr:not(.detail)').length === ${phones + 1}`, 'the phones did not render', 30000);
      await js(`[...document.querySelectorAll('tbody tr:not(.detail)')].find(r => r.textContent.includes('ExtAuth_Simulator')).querySelector('td.actions button').click(); true`);
      await must(`!!document.querySelector('tr.detail')`, 'unpair did not ask first');
      await js(`[...document.querySelectorAll('tr.detail button')].find(b => b.textContent.startsWith('Unpair')).click(); true`);
      await must(`document.querySelectorAll('tbody tr:not(.detail)').length === ${phones} || document.querySelector('.veil h1')?.textContent === 'Do it anyway?'`, 'the phone did not unpair', 30000);
      if (await js(`document.querySelector('.veil h1')?.textContent === 'Do it anyway?'`)) {
        const why = await js(`document.querySelector('.veil').textContent.replace(/\\s+/g, ' ').slice(0, 160)`);
        await click('Do it anyway', `document.querySelector('.veil')`);
        await must(`document.querySelectorAll('tbody tr:not(.detail)').length === ${phones}`, 'the phone did not go', 30000);
        return `the broker refused, removed anyway: ${why}`;
      }
    });
  } finally {
    live = false; await pump;
    try { execFileSync('docker', ['rm', '-f', name], { stdio: 'ignore' }); } catch {}
    await fs.rm(exchange, { recursive: true, force: true }).catch(() => {});
  }
}

async function changePassword(from, to) {
  await go('#/settings'); await must(`${settled} && [...document.querySelectorAll('form.card')].some(f => f.textContent.includes('Change the password'))`, 'the settings did not render', 30000);
  await js(`(() => {
    const f = [...document.querySelectorAll('form.card')].find(f => f.textContent.includes('Change the password'));
    const set = (i, v) => { i.value = v; i.dispatchEvent(new Event('input', { bubbles: true })); };
    const inputs = [...f.querySelectorAll('input')];
    if (inputs.length === 3) set(inputs.shift(), ${q(from)});
    set(inputs[0], ${q(to)}); set(inputs[1], ${q(to)});
    f.requestSubmit(); return true; })()`);
  await must(`!!document.querySelector('#password')`, 'changing the password did not end the session', 60000);
}
async function passwordRoundTrip() {
  const temp = `${P_PASS}-${RUN}`;
  const changed = await step('change the password', () => changePassword(P_PASS, temp));
  if (!changed) return;
  await step('the old password no longer opens it', async () => {
    await js(`document.querySelector('#password').value = ${q(P_PASS)}; document.querySelector('form').requestSubmit(); true`);
    await must(`document.body.textContent.includes('The password is not correct.')`, 'the old password still worked', 30000);
  });
  const back = await step('sign in with the new one', () => signIn(temp));
  const restored = back && await step('change it back', () => changePassword(temp, P_PASS));
  await step('sign in with the original password', () => signIn(P_PASS), { fatal: true });
  if (!restored) console.error(`!! module ${P} may still have the temporary password: MGR_P_PASS followed by -${RUN}`);
}

// -- module B: from the box, personalised, wiped back into it -----------------------------------

async function runB() {
  part = 'B';
  await step('open the Manager on the module in its box', async () => {
    await open(B);
    // the sign-in form can show for a moment before the Manager has the module's status: only the welcome counts
    if (!(await waitFor(h1('^This module is new\\.$'), 20000))) {
      if (!(await js(`!!document.querySelector('#password')`))) throw new Error('neither the welcome nor a sign-in');
      throw new Error(`${B} is personalised, and the SDK did not wipe it`);
    }
  }, { fatal: true });
  await step('start', async () => { await mustClick('Start'); await must(h1('^Make it yours\\.$'), 'the form did not open'); });
  await step('an empty form is refused', async () => {
    await js(`document.querySelector('form.card').requestSubmit(); true`);
    await must(`!!document.querySelector('form.card .error, form.card [role=alert]')`, 'an empty form was not refused');
  }, { screenshot: false });
  await step('the form, playground path', async () => {
    const pg = await js(`[...document.querySelectorAll('h2, .section-head, legend, .card-body *')].some(e => e.childElementCount === 0 && e.textContent.trim() === 'Set by the playground, not here. A virtual module has no USB network and no drives, and nothing is registered under ence.do for it.')`);
    await js(`(() => {
      const f = document.querySelector('form.card');
      const set = (i, v) => { i.value = v; i.dispatchEvent(new Event('input', { bubbles: true })); };
      const inputs = [...f.querySelectorAll('input')];
      set(inputs.find(i => i.autocomplete === 'nickname'), 'Manager live test');
      set(inputs.find(i => i.type === 'email'), 'manager-live@playground.local');
      const pws = inputs.filter(i => i.type === 'password'); set(pws[0], ${q(B_PASS)}); set(pws[1], ${q(B_PASS)});
      return true; })()`);
    if (!pg) throw new Error('the form does not take the playground path (no "Set by the playground")');
  });
  await step('personalise', async () => {
    await js(`document.querySelector('form.card').requestSubmit(); true`);
    await must(`${h1('^The module is yours\\.$')} || ${h1('^That did not go through\\.$')}`, 'the personalisation did not finish', 120000);
    if (await js(h1('^That did not go through'))) throw new Error('the personalisation failed');
    const words = await js(`document.querySelector('.blob')?.textContent.trim().split(/\\s+/).length`);
    if (words !== 24) throw new Error(`${words} words shown, not 24`);
    if (!(await js(`[...document.querySelectorAll('button')].find(b => b.textContent.startsWith('Continue'))?.disabled`))) throw new Error('continuing is not held until the proof is printed or downloaded');
  }, { fatal: true });
  await step('download the proof', async () => {
    await mustClick('Download the PDF');
    await must(`![...document.querySelectorAll('button')].find(b => b.textContent.startsWith('Continue'))?.disabled`, 'the download did not release the gate');
  }, { screenshot: false });
  await step('continue to sign-in', async () => { await mustClick('Continue to sign-in'); await must(`!!document.querySelector('#password')`, 'the sign-in did not come back', 30000); });
  await step('sign in with the new password', async () => { await signIn(B_PASS); await must(OVERVIEW, 'the overview did not render', 20000); }, { fatal: true });
  await step('settings: the owner is the one who personalised it', async () => {
    await go('#/settings'); await must(`${settled} && /^Manager live test/.test(document.querySelector('h1').textContent)`, 'the owner is not the one who personalised it', 30000);
  });
  await step('keychain of a new module', async () => { await go('#/keychain'); await must(`${settled} && /key/.test(document.querySelector('h1').textContent)`, 'the keychain did not render', 30000); return await js(`document.querySelector('h1').textContent`); });
  await step('wipe from Settings', async () => {
    await go('#/settings'); await must(settled, 'the settings did not render', 30000);
    await mustClick('Wipe the module');
    await must(`!!document.querySelector('input[placeholder="WIPE"]') || [...document.querySelectorAll('label')].some(l => l.textContent.includes('Type WIPE'))`, 'the wipe did not ask to be confirmed');
    await js(`(() => { const i = document.querySelector('input[placeholder="WIPE"]') ?? document.getElementById([...document.querySelectorAll('label')].find(l => l.textContent.includes('Type WIPE')).htmlFor); i.value = 'WIPE'; i.dispatchEvent(new Event('input', { bubbles: true })); return true; })()`);
    await mustClick('Wipe it');
    await must(h1('^This module is new\\.$'), 'the wiped module did not come back as new', 60000);
  });
}

// -- run ---------------------------------------------------------------------------------------

const t0 = Date.now();
console.log(`Manager ${MANAGER} · modules ${[ONLY !== 'B' && P, ONLY !== 'P' && B].filter(Boolean).join(', ')} · ${out}`);
try {
  if (ONLY !== 'B') try { await runP(); } catch (e) { if (!(e instanceof StepFailed)) throw e; }
  if (ONLY !== 'P') try { await runB(); } catch (e) { if (!(e instanceof StepFailed)) throw e; }
} finally {
  const version = await js(`[...document.querySelectorAll('*')].map(e => e.childElementCount === 0 ? e.textContent : '').find(t => /^Manager \\d/.test(t.trim()))?.trim() ?? ''`).catch(() => '');
  const failed = results.filter((r) => !r.ok);
  const report = { manager: MANAGER, version, domain: DOMAIN, started: new Date(t0).toISOString(), seconds: Math.round((Date.now() - t0) / 1000), steps: results.length, failed: failed.length, results, console: logs };
  await fs.writeFile(path.join(out, 'report.json'), JSON.stringify(report, null, 2));
  console.log(`\n${results.length - failed.length} of ${results.length} steps ok in ${report.seconds} s${logs.length ? `; ${logs.length} console errors/warnings (report.json)` : ''}. Screenshots and report.json in ${out}`);
  try { await Promise.race([send('Browser.close'), sleep(1500)]); } catch {}
  try { chrome.kill(); } catch {}
  await fs.rm(profile, { recursive: true, force: true }).catch(() => {});
  process.exit(failed.length ? 1 : 0);
}
