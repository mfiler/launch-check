#!/usr/bin/env node
// Verification harness for Privacy Scanner. Starts isolated instances, drives the page in Chrome,
// runs the CLI, and writes evidence that survives cleanup. Usage is in ../SKILL.md.
import { spawn, spawnSync, execFileSync } from 'node:child_process';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { existsSync, mkdirSync, openSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const SELF = fileURLToPath(import.meta.url);
const REPO = resolve(dirname(SELF), '../../../..');
const RUNS = join(tmpdir(), 'privacy-scanner-verify');
const EVIDENCE = join(REPO, '.verify-evidence');

const [cmd, ...rest] = process.argv.slice(2);
const flag = (name) => { const i = rest.indexOf(`--${name}`); return i >= 0 ? rest[i + 1] : undefined; };
const runId = () => flag('run') ?? fail('Pass --run <id>. `launch` prints it.');
const runDir = (id) => join(RUNS, id);
const evidenceDir = (id) => { const d = join(EVIDENCE, id); mkdirSync(d, { recursive: true }); return d; };
const loadState = (id) => {
  const f = join(runDir(id), 'state.json');
  if (!existsSync(f)) fail(`No run "${id}". It was never launched here, or it was already stopped.`);
  return JSON.parse(readFileSync(f, 'utf8'));
};
const out = (obj) => console.log(JSON.stringify(obj, null, 2));
function fail(msg) { console.error(`verify: ${msg}`); process.exit(1); }
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch { return false; } };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const freePort = () => new Promise((ok) => {
  const s = createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => ok(port)); });
});

const listenerPid = (port) => {
  const r = spawnSync('lsof', ['-nP', `-iTCP:${port}`, '-sTCP:LISTEN', '-t']);
  return Number(String(r.stdout).trim().split('\n')[0]) || null;
};

async function waitHttp(url, check, ms) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    try { const r = await fetch(url); const body = await r.text(); if (r.ok && check(body)) return true; } catch {}
    await sleep(250);
  }
  return false;
}

// A small local website with planted problems, so website journeys do not depend on a real site.
const FIXTURE_PAGES = {
  '/': `<!doctype html><html><head><title>Fixture Shop</title></head><body>
<h1>Fixture Shop</h1><p>A made-up shop for verification runs.</p>
<img src="/pixel.png"><a href="/about">About us</a>
<footer><a href="/about">Contact</a></footer></body></html>`,
  '/about': `<!doctype html><html lang="en"><head><title>About Fixture Shop</title></head><body>
<main><h1>About</h1><p>Nothing to see.</p><a href="/">Home</a></main></body></html>`,
};
function serveFixture(port) {
  createServer((req, res) => {
    const page = FIXTURE_PAGES[new URL(req.url, 'http://x').pathname];
    if (page) { res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }); return res.end(page); }
    if (req.url === '/pixel.png') { res.writeHead(200, { 'content-type': 'image/png' }); return res.end(Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==', 'base64')); }
    res.writeHead(404); res.end('Not found');
  }).listen(port, '127.0.0.1', () => console.log(`fixture ready on ${port}`));
}

async function launch() {
  const id = flag('run') ?? `run-${new Date().toISOString().replace(/[:.]/g, '-')}`;
  const dir = runDir(id);
  if (existsSync(join(dir, 'state.json'))) fail(`Run "${id}" already exists. Stop it first or pick another --run.`);
  mkdirSync(join(dir, 'data'), { recursive: true });
  if (!existsSync(join(REPO, 'node_modules', 'playwright-core'))) fail(`Dependencies missing. Run: cd "${REPO}" && npm ci`);

  const [port, fixturePort] = [await freePort(), await freePort()];
  const log = openSync(join(dir, 'server.log'), 'a');
  const server = spawn(process.execPath, ['server.mjs'], {
    cwd: REPO, detached: true, stdio: ['ignore', log, log],
    env: { ...process.env, PORT: String(port), DATA_DIR: join(dir, 'data'), REPORTS_DIR: join(dir, 'web-reports'), UPLOADS_DIR: join(dir, 'uploads') },
  });
  const fixtureLog = openSync(join(dir, 'fixture.log'), 'a');
  const fixture = spawn(process.execPath, [SELF, 'fixture-serve', String(fixturePort)], { detached: true, stdio: ['ignore', fixtureLog, fixtureLog] });
  server.unref(); fixture.unref();

  const state = {
    id, repo: REPO, dataDir: join(dir, 'data'), evidence: evidenceDir(id),
    url: `http://127.0.0.1:${port}`, port, serverPid: server.pid,
    fixtureUrl: `http://127.0.0.1:${fixturePort}`, fixturePort, fixturePid: fixture.pid,
    commit: spawnSync('git', ['-C', REPO, 'rev-parse', '--short', 'HEAD']).stdout.toString().trim() || null,
    startedAt: new Date().toISOString(),
  };
  writeFileSync(join(dir, 'state.json'), JSON.stringify(state, null, 2));

  // Ready means usable: the page renders and the workspace API answers with the fresh, empty data dir.
  const pageOk = await waitHttp(`${state.url}/`, (b) => b.includes('Privacy and store-review scanner'), 15000);
  const apiOk = pageOk && await waitHttp(`${state.url}/api/workspace`, (b) => Array.isArray(JSON.parse(b).clients), 5000);
  const fixtureOk = await waitHttp(`${state.fixtureUrl}/`, (b) => b.includes('Fixture Shop'), 5000);
  if (!apiOk || !fixtureOk) {
    console.error(readFileSync(join(dir, 'server.log'), 'utf8').slice(-2000));
    fail(`Instance did not become ready (page+api ${apiOk}, fixture ${fixtureOk}). Run: node "${SELF}" stop --run ${id}`);
  }
  out({ ready: true, ...state });
}

async function doctor() {
  const s = loadState(runId());
  const checks = {};
  checks.serverAlive = alive(s.serverPid);
  checks.portOwnedByUs = listenerPid(s.port) === s.serverPid;
  checks.pageRenders = await waitHttp(`${s.url}/`, (b) => b.includes('Privacy and store-review scanner'), 2000);
  checks.workspaceApi = await waitHttp(`${s.url}/api/workspace`, (b) => Array.isArray(JSON.parse(b).clients), 2000);
  checks.fixtureAlive = alive(s.fixturePid) && listenerPid(s.fixturePort) === s.fixturePid;
  const head = spawnSync('git', ['-C', REPO, 'rev-parse', '--short', 'HEAD']).stdout.toString().trim() || null;
  const dirty = spawnSync('git', ['-C', REPO, 'status', '--porcelain', '--', ':!.claude', ':!.verify-evidence']).stdout.toString().trim();
  checks.sameCommitAsLaunch = head === s.commit;
  checks.chromeInstalled = existsSync('/Applications/Google Chrome.app') || spawnSync('which', ['google-chrome']).status === 0;
  const ok = Object.values(checks).every(Boolean);
  out({ ok, run: s.id, url: s.url, fixtureUrl: s.fixtureUrl, dataDir: s.dataDir, evidence: s.evidence, commit: head, uncommittedChanges: dirty ? dirty.split('\n') : [], checks });
  process.exitCode = ok ? 0 : 1;
}

async function browser() {
  const s = loadState(runId());
  const raw = flag('steps') ?? fail('Pass --steps <file.json | JSON array>.');
  const steps = JSON.parse(raw.trim().startsWith('[') ? raw : readFileSync(raw, 'utf8'));
  const name = flag('name') ?? 'browser';
  const ev = evidenceDir(s.id);
  const require = createRequire(join(REPO, 'package.json'));
  const { chromium } = require('playwright-core');
  const b = await chromium.launch({ channel: 'chrome', headless: flag('headed') === undefined });
  const page = await b.newPage({ viewport: { width: 1100, height: 900 } });
  const transcript = [];
  page.on('dialog', async (d) => { transcript.push({ dialog: d.message(), accepted: true }); await d.accept(); });
  const evPath = (p) => (isAbsolute(p) ? p : join(ev, p));
  const sub = (v) => (typeof v === 'string' ? v.replaceAll('{url}', s.url).replaceAll('{fixture}', s.fixtureUrl).replaceAll('{repo}', REPO) : v);
  const target = (st) => {
    let root = page;
    if (st.within) root = root.getByRole(st.within.role, { name: st.within.name, exact: true });
    if (st.label) return root.getByLabel(sub(st.label), { exact: st.exact ?? true });
    if (st.role) return root.getByRole(st.role, { name: sub(st.name), exact: st.exact ?? true });
    if (st.text) return root.getByText(sub(st.text), { exact: st.exact ?? false });
    throw new Error('Step needs label, role or text');
  };
  let failed = null;
  for (const [i, raw] of steps.entries()) {
    const st = Object.fromEntries(Object.entries(raw).map(([k, v]) => [k, sub(v)]));
    const t0 = Date.now();
    try {
      const timeout = st.timeout ?? 10000;
      switch (st.do) {
        case 'goto': await page.goto(new URL(st.path ?? '/', s.url).href); break;
        case 'click': await target(st).first().click({ timeout }); break;
        case 'fill': await target(st).fill(st.value, { timeout }); break;
        case 'check': await target(st).setChecked(st.value !== false, { timeout }); break;
        case 'press': await page.keyboard.press(st.key); break;
        case 'upload': await target(st).setInputFiles(st.path, { timeout }); break;
        case 'waitFor': await target(st).first().waitFor({ state: 'visible', timeout }); break;
        case 'expectAbsent': await target(st).first().waitFor({ state: 'detached', timeout }); break;
        case 'follow': { const href = await target(st).first().getAttribute('href', { timeout }); await page.goto(new URL(href, page.url()).href); break; }
        case 'aria': writeFileSync(evPath(st.path), await page.locator('body').ariaSnapshot()); break;
        case 'screenshot': await page.screenshot({ path: evPath(st.path), fullPage: st.fullPage ?? true }); break;
        case 'saveHtml': writeFileSync(evPath(st.path), await page.content()); break;
        default: throw new Error(`Unknown step "${st.do}"`);
      }
      transcript.push({ step: i + 1, ...raw, ok: true, ms: Date.now() - t0, url: page.url() });
    } catch (e) {
      failed = { step: i + 1, ...raw, ok: false, error: e.message.split('\n')[0], url: page.url() };
      transcript.push(failed);
      await page.screenshot({ path: join(ev, `${name}-failure.png`), fullPage: true }).catch(() => {});
      break;
    }
  }
  await b.close();
  const file = join(ev, `${name}.transcript.json`);
  writeFileSync(file, JSON.stringify({ run: s.id, commit: s.commit, url: s.url, transcript }, null, 2));
  out({ ok: !failed, failed, transcript: file });
  process.exitCode = failed ? 1 : 0;
}

function cli() {
  const s = loadState(runId());
  const dash = rest.indexOf('--');
  if (dash < 0) fail('Put the scan.mjs arguments after --, for example: cli --run ID -- --project test/bad-app');
  const args = rest.slice(dash + 1).map((a) => a.replaceAll('{fixture}', s.fixtureUrl).replaceAll('{evidence}', s.evidence));
  const name = flag('name') ?? 'cli';
  const r = spawnSync(process.execPath, ['scan.mjs', ...args], { cwd: REPO, env: { ...process.env, DATA_DIR: s.dataDir }, encoding: 'utf8', timeout: 300000 });
  const ev = evidenceDir(s.id);
  writeFileSync(join(ev, `${name}.stdout.txt`), r.stdout ?? '');
  writeFileSync(join(ev, `${name}.stderr.txt`), r.stderr ?? '');
  writeFileSync(join(ev, `${name}.json`), JSON.stringify({ command: ['node', 'scan.mjs', ...args], exitCode: r.status, signal: r.signal }, null, 2));
  out({ exitCode: r.status, stdout: join(ev, `${name}.stdout.txt`), stderr: join(ev, `${name}.stderr.txt`) });
}

async function api() {
  const s = loadState(runId());
  const path = rest.find((a) => a.startsWith('/')) ?? fail('Pass a path such as /api/workspace');
  const name = flag('name') ?? 'api';
  const r = await fetch(new URL(path, s.url));
  const body = await r.text();
  const file = join(evidenceDir(s.id), `${name}.json`);
  writeFileSync(file, JSON.stringify({ path, status: r.status, body: (() => { try { return JSON.parse(body); } catch { return body; } })() }, null, 2));
  out({ status: r.status, saved: file });
}

async function stop() {
  const id = runId();
  const s = loadState(id);
  const killed = [];
  for (const pid of [s.serverPid, s.fixturePid]) {
    if (!alive(pid)) continue;
    try { process.kill(-pid, 'SIGTERM'); } catch { process.kill(pid, 'SIGTERM'); }
    killed.push(pid);
  }
  await sleep(500);
  for (const pid of killed) if (alive(pid)) process.kill(pid, 'SIGKILL');
  rmSync(runDir(id), { recursive: true, force: true });
  out({ stopped: id, killed, removed: runDir(id), evidenceKept: join(EVIDENCE, id), evidenceExists: existsSync(join(EVIDENCE, id)) });
}

function list() {
  if (!existsSync(RUNS)) return out([]);
  const ids = execFileSync('ls', [RUNS]).toString().trim().split('\n').filter(Boolean);
  out(ids.map((id) => { try { const s = loadState(id); return { id, url: s.url, serverAlive: alive(s.serverPid), startedAt: s.startedAt }; } catch { return { id, broken: true }; } }));
}

const commands = { launch, doctor, browser, cli, api, stop, list, 'fixture-serve': () => serveFixture(Number(rest[0])) };
if (!commands[cmd]) fail(`Commands: ${Object.keys(commands).filter((c) => c !== 'fixture-serve').join(', ')}`);
await commands[cmd]();
