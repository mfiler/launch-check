// Starts server.mjs with HOSTED=1 on a random port and checks the hosted protections from outside:
// private-address scans refused, accounts, isolation between accounts, CSRF, rate limits, caps, timeouts.
// Chrome tests are skipped, with a note, if Google Chrome is not installed.
// Run: node test/hosted.mjs   (exit code 1 if anything fails)
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { lookup } from 'node:dns/promises';
import { existsSync, mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';
import { scanQueue, withTimeout } from '../limits.mjs';

const tmp = mkdtempSync(join(tmpdir(), 'hosted-test-'));
const listen = (handler) => new Promise((ok) => { const s = createServer(handler); s.listen(0, '127.0.0.1', () => ok(s)); });

// A private service the scanner must never reach. Every request it gets is a failure.
const secretHits = [];
const secret = await listen((req, res) => { secretHits.push(req.url); res.end('internal secret'); });
const S = secret.address().port;
// A stand-in for a public site, let through by UNSAFE_ALLOW_ADDRESSES. It points at the private service.
const site = await listen((req, res) => {
  if (req.url === '/to-private') { res.writeHead(302, { location: `http://127.0.0.1:${S}/redirected` }); res.end(); return; }
  if (req.url === '/slow') return; // never answers
  res.writeHead(200, { 'content-type': 'text/html' });
  res.end(`<!doctype html><title>Public page</title><h1>Hello</h1>
<img src="http://127.0.0.1:${S}/img"><img src="http://[::1]:${S}/img6"><img src="http://169.254.169.254/latest/meta-data/">
<script src="http://localhost:${S}/script.js"></script><iframe src="http://127.0.0.1:${S}/frame"></iframe>
<script>fetch('http://127.0.0.1:${S}/fetch').catch(() => {}); new WebSocket('ws://127.0.0.1:${S}/ws');</script>
<a href="http://127.0.0.1:${S}/privacy">Privacy policy</a>`);
});
const R = site.address().port;
const SITE = `http://127.0.0.1:${R}`;

const dirs = { DATA_DIR: join(tmp, 'data'), REPORTS_DIR: join(tmp, 'reports'), UPLOADS_DIR: join(tmp, 'uploads') };
// A report older than the retention period, which the server must delete when it starts.
const oldReport = join(dirs.REPORTS_DIR, '00000000-0000-0000-0000-000000000000', 'old.json');
mkdirSync(join(oldReport, '..'), { recursive: true });
writeFileSync(oldReport, '{}');
utimesSync(oldReport, new Date(Date.now() - 3 * 864e5), new Date(Date.now() - 3 * 864e5));

const env = {
  ...process.env, ...dirs, HOSTED: '1', PORT: '0', UNSAFE_ALLOW_ADDRESSES: `127.0.0.1:${R}`,
  MAX_UPLOAD_FILES: '5', SCAN_TIMEOUT_SECONDS: '6', REPORT_RETENTION_DAYS: '1',
};
const server = spawn(process.execPath, [fileURLToPath(new URL('../server.mjs', import.meta.url))], { env, stdio: ['ignore', 'pipe', 'pipe'] });
let log = '';
server.stderr.on('data', (d) => { log += d; });
const PORT = await new Promise((ok, fail) => {
  server.stdout.on('data', (d) => { log += d; const m = /listening on (\S+):(\d+)/.exec(log); if (m) ok({ host: m[1], port: Number(m[2]) }); });
  server.on('exit', () => fail(new Error(`server exited:\n${log}`)));
});
const BASE = `http://127.0.0.1:${PORT.port}`;

// One request as a browser on BASE would send it. Returns status, parsed body and headers.
async function call(method, path, { body, account, csrf = account?.csrf, origin = BASE } = {}) {
  const headers = { 'content-type': 'application/json' };
  if (origin) headers.origin = origin;
  if (account?.cookie) headers.cookie = account.cookie;
  if (csrf) headers['x-csrf-token'] = csrf;
  const res = await fetch(BASE + path, { method, headers, body: body && JSON.stringify(body) });
  const text = await res.text();
  let json = null; try { json = JSON.parse(text); } catch { /* html */ }
  return { status: res.status, json, text, headers: res.headers };
}
async function signIn(action, email, password = 'correct horse battery') {
  const r = await call('POST', `/api/${action}`, { body: { email, password } });
  assert.equal(r.status, 200, `${action} ${email}: ${r.text}`);
  return { email, csrf: r.json.csrf, cookie: r.headers.get('set-cookie').split(';')[0], setCookie: r.headers.get('set-cookie') };
}
const upload = (files) => ({ files: files.map(([path, text]) => ({ path, content: Buffer.from(text).toString('base64') })), regions: ['US'] });

let hasChrome = true;
try { await (await chromium.launch({ channel: 'chrome', headless: true })).close(); } catch { hasChrome = false; }

let A, B;
const tests = {
  async 'listens on all interfaces, with strict security headers'() {
    assert.equal(PORT.host, '0.0.0.0');
    const r = await call('GET', '/');
    const csp = r.headers.get('content-security-policy');
    assert.doesNotMatch(csp, /unsafe-inline|unsafe-eval/);
    assert.match(csp, /script-src 'sha256-[^']+'/);
    assert.match(csp, /frame-ancestors 'none'/);
    assert.match(r.headers.get('strict-transport-security'), /max-age=\d+/);
    assert.equal(r.headers.get('x-frame-options'), 'DENY');
    assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(r.headers.get('referrer-policy'), 'no-referrer');
    assert.equal((await call('GET', '/api/nothing')).headers.get('x-frame-options'), 'DENY');
  },
  async 'reports past the retention period are deleted'() {
    assert.equal(existsSync(oldReport), false);
  },
  async 'sign up, sign out, sign in'() {
    assert.equal((await call('GET', '/api/workspace')).status, 401);
    assert.equal((await call('POST', '/api/signup', { body: { email: 'a@example.com', password: 'short' } })).status, 400);
    A = await signIn('signup', 'A@Example.com');
    assert.match(A.setCookie, /HttpOnly/);
    assert.match(A.setCookie, /Secure/);
    assert.match(A.setCookie, /SameSite=Lax/);
    assert.equal((await call('POST', '/api/signup', { body: { email: 'a@example.com', password: 'another password' } })).status, 409);
    const me = await call('GET', '/api/session', { account: A });
    assert.equal(me.json.email, 'a@example.com');
    assert.equal((await call('GET', '/api/workspace', { account: A })).status, 200);
    assert.equal((await call('POST', '/api/signout', { account: A })).status, 200);
    assert.equal((await call('GET', '/api/workspace', { account: A })).status, 401, 'old cookie still works after sign-out');
    assert.equal((await call('POST', '/api/signin', { body: { email: 'a@example.com', password: 'wrong password!' } })).status, 401);
    A = await signIn('signin', 'a@example.com');
    B = await signIn('signup', 'b@example.com');
  },
  async 'changes without the CSRF token, or from another site, are refused'() {
    assert.equal((await call('POST', '/api/clients', { account: A, csrf: null, body: { name: 'x' } })).status, 403);
    assert.equal((await call('POST', '/api/clients', { account: A, csrf: B.csrf, body: { name: 'x' } })).status, 403);
    assert.equal((await call('POST', '/api/clients', { account: A, origin: 'https://evil.example', body: { name: 'x' } })).status, 403);
    assert.equal((await call('POST', '/api/clients', { account: A, origin: null, body: { name: 'x' } })).status, 403);
    assert.equal((await call('POST', '/api/signin', { origin: 'https://evil.example', body: { email: 'a@example.com', password: 'correct horse battery' } })).status, 403);
    assert.equal((await call('GET', '/api/workspace', { account: A })).json.clients.length, 0);
  },
  async 'one account cannot see or change another account\'s data'() {
    const client = (await call('POST', '/api/clients', { account: A, body: { name: 'Acme' } })).json;
    const target = (await call('POST', `/api/clients/${client.id}/targets`, { account: A, body: { value: 'www.example.com' } })).json;
    const quick = await call('POST', '/api/scan-upload', { account: A, body: upload([['package.json', '{"name":"a"}'], ['app/index.js', 'export default 1;']]) });
    assert.equal(quick.status, 200, quick.text);
    assert.equal((await call('GET', quick.json.reportUrl, { account: A })).status, 200);
    assert.match((await call('GET', quick.json.reportUrl, { account: A })).headers.get('content-security-policy'), /style-src 'sha256-/);

    assert.deepEqual((await call('GET', '/api/workspace', { account: B })).json.clients, []);
    assert.equal((await call('GET', quick.json.reportUrl, { account: B })).status, 404);
    assert.equal((await call('GET', quick.json.jsonUrl, { account: B })).status, 404);
    assert.equal((await call('GET', quick.json.reportUrl)).status, 401);
    assert.equal((await call('PATCH', `/api/clients/${client.id}`, { account: B, body: { name: 'Taken' } })).status, 400);
    assert.equal((await call('DELETE', `/api/clients/${client.id}`, { account: B })).status, 400);
    assert.equal((await call('POST', `/api/clients/${client.id}/scan`, { account: B, body: {} })).status, 400);
    assert.equal((await call('GET', `/clients/${client.id}/overview`, { account: B })).status, 400);
    assert.equal((await call('GET', `/clients/${client.id}/targets/${target.key}/history`, { account: B })).status, 400);
    assert.equal((await call('GET', `/clients/${client.id}/targets/${target.key}/scans/2026-12-18T10-00-00-000Z.json`, { account: B })).status, 400);
    assert.equal((await call('GET', '/api/workspace', { account: A })).json.clients[0].name, 'Acme');
  },
  async 'folder scans are off; uploads are capped and cannot carry a .git folder'() {
    assert.equal((await call('POST', '/api/scan-folder', { account: A, body: { path: '/etc' } })).status, 403);
    const c = (await call('GET', '/api/workspace', { account: A })).json.clients[0];
    const folder = await call('POST', `/api/clients/${c.id}/targets`, { account: A, body: { value: tmp } });
    assert.equal(folder.status, 400);
    assert.match(folder.json.error, /upload/i);
    const six = upload(Array.from({ length: 6 }, (_, i) => [`f${i}.js`, 'x']));
    assert.equal((await call('POST', '/api/scan-upload', { account: A, body: six })).status, 413);
    assert.equal((await call('POST', '/api/scan-upload', { account: A, body: upload([['.git/config', '[core]\n\tfsmonitor = touch /tmp/pwned']]) })).status, 400);
  },
  async 'scans of private, loopback, link-local and metadata addresses are refused before they start'() {
    const targets = [
      `http://127.0.0.1:${S}/`, 'http://10.0.0.5/', 'http://192.168.1.1/', 'http://172.16.0.1/', 'http://169.254.169.254/latest/meta-data/',
      `http://[::1]:${S}/`, 'http://[fd00::1]/', 'http://[fe80::1]/', `http://[::ffff:127.0.0.1]:${S}/`, `http://2130706433:${S}/`, `http://localhost:${S}/`, 'http://0.0.0.0/',
    ];
    if (await lookup('localtest.me').then((a) => a.address === '127.0.0.1', () => false)) targets.push(`http://localtest.me:${S}/`);
    else console.log('     (DNS for localtest.me unavailable; that case skipped)');
    for (const url of targets) {
      const r = await call('POST', '/api/scan-website', { account: A, body: { url, regions: ['US'] } });
      assert.equal(r.status, 400, `${url} was not refused: ${r.text}`);
      assert.match(r.json.error, /private or internal/, url);
    }
    for (const url of ['file:///etc/passwd', 'ftp://example.com/', 'javascript:alert(1)']) {
      assert.equal((await call('POST', '/api/scan-website', { account: A, body: { url, regions: ['US'] } })).status, 400, url);
    }
    assert.deepEqual(secretHits, []);
  },
  async 'public addresses pass the guard'() {
    const { resolvePublic } = await import('../net-guard.mjs');
    for (const ip of ['8.8.8.8', '1.1.1.1', '104.20.23.154', '172.66.147.243', '2606:4700:10::6814:179a', '2001:4860:4860::8888', '::ffff:8.8.8.8']) {
      assert.equal(await resolvePublic(ip, 443).catch((e) => e.message), ip);
    }
    for (const ip of ['::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:a9fe:a9fe', '64:ff9b::7f00:1', '2002:7f00:1::1', 'fd12::1']) {
      await assert.rejects(resolvePublic(ip, 443), /private or internal/, ip);
    }
  },
  async 'a site that redirects to 127.0.0.1 is refused at the redirect (Chrome)'() {
    if (!hasChrome) return console.log('     SKIPPED: Google Chrome is not installed');
    const r = await call('POST', '/api/scan-website', { account: A, body: { url: `${SITE}/to-private`, regions: ['US'] } });
    assert.equal(r.status, 422, r.text);
    assert.match(r.json.error, /private or internal/);
    assert.deepEqual(secretHits, []);
  },
  async 'every request Chrome makes goes through the guard: subresources, frames, fetch, WebSocket (Chrome)'() {
    if (!hasChrome) return console.log('     SKIPPED: Google Chrome is not installed');
    process.env.UNSAFE_ALLOW_ADDRESSES = `127.0.0.1:${R}`;
    const { startProxy, chromeProxyOptions, guardedFetch } = await import(`../net-guard.mjs?test`);
    const proxy = await startProxy();
    const opts = chromeProxyOptions(proxy);
    const browser = await chromium.launch({ channel: 'chrome', headless: true, proxy: opts.proxy, args: opts.args });
    try {
      const page = await browser.newPage();
      await page.goto(SITE, { waitUntil: 'domcontentloaded' });
      assert.equal(await page.title(), 'Public page');
      await page.waitForTimeout(2500);
      assert.deepEqual(secretHits, [], 'the page reached the private service');
      const policy = await page.goto(`http://127.0.0.1:${S}/privacy`).catch(() => null);
      assert.equal(policy?.headers()['x-launch-check-refused'], '1');
    } finally { await browser.close(); await proxy.close(); }
    assert.deepEqual(secretHits, []);
    // Node-side requests (exposed-file probes, an app's privacy policy) follow the same rules.
    assert.equal((await guardedFetch(SITE)).status, 200);
    await assert.rejects(guardedFetch(`${SITE}/to-private`), /private or internal/);
    await assert.rejects(guardedFetch('http://169.254.169.254/latest/meta-data/'), /private or internal/);
    assert.equal((await guardedFetch(`${SITE}/to-private`, { redirect: 'manual' })).status, 302);
    assert.deepEqual(secretHits, []);
  },
  async 'a scan that runs too long is stopped (Chrome)'() {
    if (!hasChrome) return console.log('     SKIPPED: Google Chrome is not installed');
    const started = Date.now();
    const r = await call('POST', '/api/scan-website', { account: B, body: { url: `${SITE}/slow`, regions: ['US'] } });
    assert.equal(r.status, 422, r.text);
    assert.match(r.json.error, /longer than 6 seconds/);
    assert.ok(Date.now() - started < 20_000);
  },
  async 'repeated sign-in attempts are rate limited'() {
    for (let i = 0; i < 10; i++) await call('POST', '/api/signin', { body: { email: 'b@example.com', password: `wrong guess ${i}` } });
    const r = await call('POST', '/api/signin', { body: { email: 'b@example.com', password: 'correct horse battery' } });
    assert.equal(r.status, 429);
    assert.ok(Number(r.headers.get('retry-after')) > 0);
    assert.match(r.json.error, /Too many sign-in attempts/);
  },
  async 'the scan queue caps concurrency and each account\'s waiting scans'() {
    const q = scanQueue({ concurrency: 1, perOwner: 2 });
    let running = 0, most = 0;
    const job = () => new Promise((ok) => { most = Math.max(most, ++running); setTimeout(() => { running--; ok(); }, 20); });
    const runs = [q.run('a', job), q.run('a', job)];
    assert.throws(() => q.run('a', job), (e) => e.status === 429);
    runs.push(q.run('b', job));
    await Promise.all(runs);
    assert.equal(most, 1);
    assert.equal(q.room('a'), 2);
    await assert.rejects(withTimeout(50, (signal) => new Promise((_, fail) => signal.addEventListener('abort', () => fail(new Error('aborted'))))), /longer than/);
  },
};

let failed = 0;
for (const [name, fn] of Object.entries(tests)) {
  try { await fn(); console.log(`ok   ${name}`); } catch (e) { failed++; console.log(`FAIL ${name}\n     ${e.message}`); }
}
server.kill();
secret.close(); site.closeAllConnections(); site.close();
rmSync(tmp, { recursive: true, force: true });
if (failed && log.trim()) console.log(`\nServer log:\n${log}`);
console.log(failed ? `\n${failed} test(s) failed` : '\nAll hosted-mode tests passed');
process.exitCode = failed ? 1 : 0;
