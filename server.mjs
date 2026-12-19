// Web app: node server.mjs, then open http://127.0.0.1:4173
// By default it listens on this computer only and has one workspace, with no sign-in.
// HOSTED=1 turns on the public mode (see HOSTING.md): accounts, a block on scanning private network
// addresses, rate limits, a scan queue with limits, strict security headers, and deletion of old reports.
// Hosted data: <data>/accounts.json, and one workspace per account under <data>/accounts/<account id>/.
import { createServer } from 'node:http';
import { createHash, randomUUID } from 'node:crypto';
import { mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { basename, join, normalize, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { APP_STEPS, DISCLAIMER, JURISDICTIONS, parseRegions, scanCombined, scanProject, scanWebsite, WEBSITE_STEPS } from './engine.mjs';
import { renderFixList, renderHistory, renderIndex, renderSiteReport } from './report.mjs';
import { isBad } from './changes.mjs';
import { HOME } from './home.mjs';
import { expandFolder, isFolder, openWorkspace, stampOf, targetLabel } from './workspace.mjs';
import { checkTarget, HOSTED } from './net-guard.mjs';
import { openAccounts, sameToken, SESSION_DAYS } from './accounts.mjs';
import { deleteOlderThan, rateLimiter, scanQueue, withTimeout } from './limits.mjs';

const PORT = Number(process.env.PORT ?? 4173);
const HERE = fileURLToPath(new URL('.', import.meta.url));
const REPORTS = process.env.REPORTS_DIR ?? join(HOME, 'web-reports');
const UPLOADS = process.env.UPLOADS_DIR ?? join(HOME, 'uploads');
const DATA = process.env.DATA_DIR ?? join(HOME, 'data');
mkdirSync(REPORTS, { recursive: true });

const setting = (name, fallback) => (Number(process.env[name]) > 0 ? Number(process.env[name]) : fallback);
// Locally, one scan at a time: each scan starts a browser, and parallel scans on a laptop slow each other down.
const LIMITS = HOSTED ? {
  concurrency: setting('SCAN_CONCURRENCY', 2),
  queuedPerAccount: setting('MAX_QUEUED_SCANS', 10),
  uploadBytes: setting('MAX_UPLOAD_MB', 20) * 1e6,
  uploadFiles: setting('MAX_UPLOAD_FILES', 2000),
  scanTimeoutMs: setting('SCAN_TIMEOUT_SECONDS', 300) * 1000,
  retentionMs: setting('REPORT_RETENTION_DAYS', 30) * 864e5,
  scansPerHour: setting('SCANS_PER_HOUR', 30),
} : { concurrency: 1, queuedPerAccount: Infinity, uploadBytes: Infinity, uploadFiles: Infinity, scanTimeoutMs: Infinity };
const UPLOAD_BODY_LIMIT = HOSTED ? Math.ceil(LIMITS.uploadBytes * 1.4) + 100_000 : 60_000_000;
const queue = scanQueue({ concurrency: LIMITS.concurrency, perOwner: LIMITS.queuedPerAccount });

const localWorkspace = HOSTED ? null : openWorkspace(DATA);
const accounts = HOSTED ? openAccounts(DATA) : null;
const hit = rateLimiter();
const HOUR = 3_600_000;

function readBody(req, limit, shownMB = limit / 1e6) {
  return new Promise((ok, fail) => {
    const chunks = []; let size = 0;
    req.on('data', (c) => { size += c.length; if (size > limit) { fail(Object.assign(new Error(`Upload is larger than ${shownMB} MB. Leave out node_modules, builds and images.`), { status: 413 })); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { ok(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); } catch { fail(Object.assign(new Error('Request body is not valid JSON.'), { status: 400 })); } });
    req.on('error', fail);
  });
}

// Hosted pages allow only the inline style and script blocks of ui.html and the report template, by hash.
function inlineHashes(...htmls) {
  const hashes = { script: new Set(), style: new Set() };
  for (const text of htmls) for (const [, tag, body] of text.matchAll(/<(script|style)>([\s\S]*?)<\/\1>/g)) hashes[tag].add(`'sha256-${createHash('sha256').update(body).digest('base64')}'`);
  return hashes;
}
const HOSTED_HEADERS = HOSTED && (() => {
  const h = inlineHashes(readFileSync(join(HERE, 'ui.html'), 'utf8'), renderHistory('x', [], {}, DISCLAIMER));
  return {
    'content-security-policy': `default-src 'none'; script-src ${[...h.script].join(' ')}; style-src ${[...h.style].join(' ')}; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`,
    'strict-transport-security': 'max-age=31536000; includeSubDomains',
    'x-frame-options': 'DENY',
    'referrer-policy': 'no-referrer',
    'permissions-policy': 'camera=(), microphone=(), geolocation=(), payment=()',
    'cross-origin-opener-policy': 'same-origin',
    'cross-origin-resource-policy': 'same-origin',
    'cache-control': 'no-store',
  };
})();
const LOCAL_HEADERS = { 'content-security-policy': "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'self'" };

const send = (res, status, body, type = 'application/json', extra = {}) => {
  res.writeHead(status, { 'content-type': type, 'x-content-type-options': 'nosniff', ...(HOSTED_HEADERS || LOCAL_HEADERS), ...extra });
  res.end(typeof body === 'string' ? body : JSON.stringify(body));
};
const html = (res, text) => send(res, 200, text, 'text/html; charset=utf-8');

// Who is asking: the one local workspace, or the signed-in account's own workspace and report folder.
// ctx = { owner, workspace, reportsDir, session? }
const COOKIE = 'lc_session';
const cookieOf = (req) => /(?:^|;\s*)lc_session=([A-Za-z0-9_-]+)/.exec(req.headers.cookie ?? '')?.[1];
function contextOf(req) {
  if (!HOSTED) return { owner: 'local', workspace: localWorkspace, reportsDir: REPORTS };
  const session = accounts.session(cookieOf(req));
  return session && {
    owner: session.userId, session,
    workspace: openWorkspace(join(DATA, 'accounts', session.userId), { folders: false }),
    reportsDir: join(REPORTS, session.userId),
  };
}
const clientIp = (req) => (process.env.TRUST_PROXY === '1' && req.headers['x-forwarded-for']?.split(',').at(-1).trim()) || req.socket.remoteAddress;

// Requests from a page on another site are refused. Browsers send Origin with every POST, PUT, PATCH and DELETE.
function sameOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return false;
  if (process.env.PUBLIC_URL) return origin === new URL(process.env.PUBLIC_URL).origin;
  try { return new URL(origin).host === req.headers.host; } catch { return false; }
}

// Hosted scans count against the account and the network address, one per site or app scanned.
function countScans(req, ctx, n) {
  if (!HOSTED) return;
  for (let i = 0; i < n; i++) {
    hit(`scan-ip:${clientIp(req)}`, LIMITS.scansPerHour * 2, HOUR, 'Too many scans from this network.');
    hit(`scan-account:${ctx.owner}`, LIMITS.scansPerHour, HOUR, `You can run ${LIMITS.scansPerHour} scans an hour.`);
  }
}

function saveReport(ctx, report) {
  const id = randomUUID();
  mkdirSync(ctx.reportsDir, { recursive: true });
  writeFileSync(join(ctx.reportsDir, `${id}.json`), JSON.stringify({ disclaimer: DISCLAIMER, ...report }, null, 2));
  writeFileSync(join(ctx.reportsDir, `${id}.md`), renderFixList(report, DISCLAIMER));
  writeFileSync(join(ctx.reportsDir, `${id}.html`), renderSiteReport(report, ctx.workspace.read().branding, DISCLAIMER, { fixList: `${id}.md` }));
  return { id, name: report.name, kind: report.kind, counts: report.counts, reportUrl: `/reports/${id}.html`, jsonUrl: `/reports/${id}.json`, fixesUrl: `/reports/${id}.md` };
}

// Write uploaded files under a fresh folder, refusing any path that would land outside it.
// A .git folder is refused too: the scan runs git in the folder, and git obeys settings found there.
function writeUpload(files) {
  const dir = join(UPLOADS, randomUUID());
  for (const f of files) {
    const rel = normalize(String(f.path)).replace(/^([/\\])+/, '');
    const target = resolve(dir, rel);
    const parts = rel.split(/[/\\]/);
    if (!target.startsWith(dir + sep) || parts.includes('..') || parts.includes('.git')) throw Object.assign(new Error(`Refused file path: ${f.path}`), { status: 400 });
    mkdirSync(resolve(target, '..'), { recursive: true });
    writeFileSync(target, Buffer.from(String(f.content), 'base64'));
  }
  return dir;
}

const targetBase = (clientId, key) => `/clients/${clientId}/targets/${key}`;
const scanHref = (clientId, key, stamp) => `${targetBase(clientId, key)}/scans/${stamp}.html`;

// Scan jobs: one per "Scan all" or single-target scan. The page polls a job to show progress.
// item.state: waiting -> scanning -> done | error
const jobs = new Map();
const KEEP_FINISHED_JOBS = HOSTED ? 500 : 20;

// Live progress of a running scan: its step list, the step running now, and when the scan started.
const startProgress = (p, steps) => Object.assign(p, { state: 'scanning', steps, step: -1, startedAt: new Date().toISOString() });
const onStep = (p) => (i) => { p.step = i; };

// Runs one scan in the queue, under the scan time limit. scan(onStep, signal) returns the report.
const queued = (ctx, p, kind, scan) => queue.run(ctx.owner, () => {
  startProgress(p, kind === 'website' ? WEBSITE_STEPS : kind === 'combined' ? [...APP_STEPS, ...WEBSITE_STEPS] : APP_STEPS);
  return withTimeout(LIMITS.scanTimeoutMs, (signal) => scan(onStep(p), signal));
});

// Quick scans are one request that answers when the scan ends. The page names each scan with an id
// and polls /api/progress/<id> meanwhile.
const quickProgress = new Map(); // id -> { owner, p }
async function quickScan(ctx, progressId, label, kind, scan) {
  const p = { label, state: 'waiting' };
  const tracked = /^[0-9a-f-]{36}$/.test(progressId ?? '') && !quickProgress.has(progressId);
  if (tracked) quickProgress.set(progressId, { owner: ctx.owner, p });
  try {
    return await queued(ctx, p, kind, scan);
  } catch (e) {
    if (HOSTED) e.status ??= 422; // the scan itself failed: its message is for the person
    throw e;
  } finally {
    if (tracked) quickProgress.delete(progressId);
  }
}
const lastErrors = new Map(); // `${clientId}/${key}` -> message, cleared by the next successful scan

function startJob(ctx, clientId, targets) {
  const running = [...jobs.values()].find((j) => j.clientId === clientId && !j.finished);
  if (running) return running;
  if (queue.room(ctx.owner) < 1) throw Object.assign(new Error(`You already have ${LIMITS.queuedPerAccount} scans waiting or running. Wait for one to finish.`), { status: 429 });
  const job = { id: randomUUID(), owner: ctx.owner, clientId, finished: false, items: targets.map((t) => ({ key: t.key, label: targetLabel(t), state: 'waiting' })) };
  jobs.set(job.id, job);
  for (const old of [...jobs.values()].filter((j) => j.finished).slice(0, -KEEP_FINISHED_JOBS)) jobs.delete(old.id);
  (async () => {
    for (const [i, t] of targets.entries()) {
      const item = job.items[i];
      await (async () => {
        if (HOSTED && t.kind === 'website') await checkTarget(t.value);
        await queued(ctx, item, t.kind, async (step, signal) => {
          const client = ctx.workspace.read().clients.find((c) => c.id === clientId);
          if (!client?.targets.some((x) => x.key === t.key)) throw new Error('Removed before its turn.');
          const report = t.kind === 'website' ? await scanWebsite(t.value, client.regions, step, { signal }) : await scanProject(t.value, client.regions, step);
          const saved = ctx.workspace.recordScan(clientId, t.key, report);
          lastErrors.delete(`${clientId}/${t.key}`);
          Object.assign(item, { state: 'done', counts: saved.counts, blocked: saved.blocked, worse: saved.changes.filter(isBad).length });
        });
      })().catch((e) => {
        const message = e.message.split('\n')[0].replace(/^page\.goto: /, '');
        Object.assign(item, { state: 'error', error: message });
        if (message !== 'Removed before its turn.') lastErrors.set(`${clientId}/${t.key}`, message);
      });
    }
    job.finished = true;
  })();
  return job;
}
const publicJob = ({ owner, ...job }) => job;

// What the page shows for one target: its latest scan, if any, and links.
function targetView(ctx, clientId, t) {
  const latest = ctx.workspace.latest(clientId, t.key);
  const stamps = ctx.workspace.scans(clientId, t.key).length;
  return {
    ...t, label: targetLabel(t), scanCount: stamps, error: lastErrors.get(`${clientId}/${t.key}`) ?? null,
    historyUrl: `${targetBase(clientId, t.key)}/history`,
    latest: latest && {
      scannedAt: latest.scannedAt, counts: latest.counts, blocked: latest.blocked,
      worse: (latest.changes ?? []).filter(isBad).length, comparedWith: latest.previousScanAt,
      reportUrl: scanHref(clientId, t.key, stampOf(latest.scannedAt)),
    },
  };
}

function workspaceView(ctx) {
  const ws = ctx.workspace.read();
  return {
    branding: ws.branding,
    clients: ws.clients.map((c) => {
      const job = [...jobs.values()].findLast((j) => j.clientId === c.id && j.owner === ctx.owner);
      return { ...c, targets: c.targets.map((t) => targetView(ctx, c.id, t)), job: job ? publicJob(job) : null };
    }),
  };
}

function clientOverview(ctx, clientId) {
  const client = ctx.workspace.client(clientId);
  const rows = client.targets.flatMap((t) => {
    const report = ctx.workspace.latest(clientId, t.key);
    return report ? [{ url: targetLabel(t), report, file: scanHref(clientId, t.key, stampOf(report.scannedAt)) }] : [];
  });
  if (!rows.length) throw Object.assign(new Error('Nothing scanned yet for this client. Press "Scan all" first.'), { status: 404 });
  return renderIndex(rows, ctx.workspace.read().branding, DISCLAIMER, { title: client.name });
}

const sessionCookie = (token, maxAge) => `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
const signedIn = (res, s) => send(res, 200, { email: s.user.email, csrf: s.csrf }, 'application/json', { 'set-cookie': sessionCookie(s.token, SESSION_DAYS * 86400) });

const UUID = '([0-9a-f-]{36})';
const KEY = '((?:site|app)-[a-z0-9-]+)';
const STAMP = '(\\d{4}-\\d{2}-\\d{2}T[\\d-]+Z)';
const OPEN = true; // answers without sign-in in hosted mode

// [method, path pattern, handler(req, res, ctx, ...captures), open]
const routes = [
  ['GET', '/', (req, res) => html(res, readFileSync(join(HERE, 'ui.html'), 'utf8')), OPEN],
  ['GET', '/api/regions', (req, res) => send(res, 200, JURISDICTIONS), OPEN],
  ['GET', '/api/session', (req, res, ctx) => send(res, 200, HOSTED ? { hosted: true, email: ctx?.session.email ?? null, csrf: ctx?.session.csrf ?? null } : { hosted: false }), OPEN],
  ...(HOSTED ? [
    ['POST', '/api/signup', async (req, res) => {
      hit(`signup-ip:${clientIp(req)}`, 5, HOUR, 'Too many new accounts from this network.');
      const { email, password } = await readBody(req, 10_000);
      signedIn(res, await accounts.signUp(email, password));
    }, OPEN],
    ['POST', '/api/signin', async (req, res) => {
      const { email, password } = await readBody(req, 10_000);
      hit(`signin-ip:${clientIp(req)}`, 20, HOUR / 4, 'Too many sign-in attempts from this network.');
      hit(`signin-account:${String(email ?? '').trim().toLowerCase()}`, 10, HOUR / 4, 'Too many sign-in attempts for this account.');
      signedIn(res, await accounts.signIn(email, password));
    }, OPEN],
    ['POST', '/api/signout', (req, res) => {
      accounts.signOut(cookieOf(req));
      send(res, 200, {}, 'application/json', { 'set-cookie': sessionCookie('', 0) });
    }],
  ] : []),

  // Quick one-off scans, not saved to a client.
  ['POST', '/api/scan-website', async (req, res, ctx) => {
    const { url, regions, progressId } = await readBody(req, 100_000);
    let parsed;
    try { parsed = new URL(url); } catch { return send(res, 400, { error: 'Enter a full web address, starting with https://' }); }
    if (!/^https?:$/.test(parsed.protocol)) return send(res, 400, { error: 'Only http and https addresses can be scanned.' });
    const chosen = parseRegions(regions?.join(','));
    if (HOSTED) { await checkTarget(parsed.href); countScans(req, ctx, 1); }
    const report = await quickScan(ctx, progressId, parsed.hostname, 'website', (step, signal) => scanWebsite(parsed.href, chosen, step, { signal }));
    send(res, 200, saveReport(ctx, report));
  }],
  ['POST', '/api/scan-folder', async (req, res, ctx) => {
    if (HOSTED) return send(res, 403, { error: 'Folder scans are off on the hosted version. Upload the project folder instead.' });
    const { path: typed, site, regions, progressId } = await readBody(req, 100_000);
    const path = typed && expandFolder(typed);
    if (!path || !isFolder(path)) return send(res, 400, { error: 'That folder does not exist on this computer. Paste the full path, like /Users/you/code/my-app' });
    let live = null;
    if (site) {
      try { live = new URL(site); } catch { return send(res, 400, { error: 'Enter the live site as a full web address, starting with https://, or leave it empty.' }); }
      if (!/^https?:$/.test(live.protocol)) return send(res, 400, { error: 'Only http and https addresses can be scanned.' });
    }
    const chosen = parseRegions(regions?.join(','));
    const report = live
      ? await quickScan(ctx, progressId, basename(path), 'combined', (step) => scanCombined(path, live.href, chosen, step))
      : await quickScan(ctx, progressId, basename(path), 'app', (step) => scanProject(path, chosen, step));
    send(res, 200, saveReport(ctx, report));
  }],
  ['POST', '/api/scan-upload', async (req, res, ctx) => {
    const { files, regions, progressId } = await readBody(req, UPLOAD_BODY_LIMIT, HOSTED ? LIMITS.uploadBytes / 1e6 : undefined);
    if (!Array.isArray(files) || !files.length) return send(res, 400, { error: 'No files received.' });
    if (files.length > LIMITS.uploadFiles) return send(res, 413, { error: `Upload at most ${LIMITS.uploadFiles} files. Leave out node_modules, builds and images.` });
    if (HOSTED && files.reduce((n, f) => n + String(f.content ?? '').length * 0.75, 0) > LIMITS.uploadBytes) return send(res, 413, { error: `Upload at most ${LIMITS.uploadBytes / 1e6} MB. Leave out node_modules, builds and images.` });
    countScans(req, ctx, 1);
    const dir = writeUpload(files);
    try {
      const chosen = parseRegions(regions?.join(','));
      const report = await quickScan(ctx, progressId, 'the uploaded folder', 'app', (step) => scanProject(dir, chosen, step));
      send(res, 200, saveReport(ctx, report));
    } finally {
      rmSync(dir, { recursive: true, force: true }); // uploaded code is not kept after the scan
    }
  }],

  ['GET', `/api/progress/${UUID}`, (req, res, ctx, id) => quickProgress.get(id)?.owner === ctx.owner ? send(res, 200, quickProgress.get(id).p) : send(res, 404, { error: 'No scan with that id is running.' })],
  ['GET', '/api/workspace', (req, res, ctx) => send(res, 200, workspaceView(ctx))],
  ['POST', '/api/clients', async (req, res, ctx) => send(res, 200, ctx.workspace.addClient((await readBody(req, 10_000)).name))],
  ['PATCH', `/api/clients/${UUID}`, async (req, res, ctx, id) => {
    const { name, regions } = await readBody(req, 10_000);
    send(res, 200, ctx.workspace.updateClient(id, { name, regions }));
  }],
  ['DELETE', `/api/clients/${UUID}`, (req, res, ctx, id) => { ctx.workspace.deleteClient(id); send(res, 200, {}); }],
  ['POST', `/api/clients/${UUID}/targets`, async (req, res, ctx, id) => send(res, 200, ctx.workspace.addTarget(id, (await readBody(req, 10_000)).value))],
  ['DELETE', `/api/clients/${UUID}/targets/${KEY}`, (req, res, ctx, id, key) => { ctx.workspace.removeTarget(id, key); send(res, 200, {}); }],
  ['POST', `/api/clients/${UUID}/scan`, async (req, res, ctx, id) => {
    const { key } = await readBody(req, 10_000);
    const targets = ctx.workspace.client(id).targets.filter((t) => !key || t.key === key);
    if (!targets.length) return send(res, 400, { error: key ? 'That website or app is no longer on the list.' : 'Add a website or app first.' });
    countScans(req, ctx, targets.length);
    send(res, 200, publicJob(startJob(ctx, id, targets)));
  }],
  ['GET', `/api/jobs/${UUID}`, (req, res, ctx, id) => jobs.get(id)?.owner === ctx.owner ? send(res, 200, publicJob(jobs.get(id))) : send(res, 404, { error: 'Unknown scan job.' })],
  ['PUT', '/api/branding', async (req, res, ctx) => {
    const { agency, logoDataUri } = await readBody(req, 600_000);
    send(res, 200, ctx.workspace.setBranding({ agency, logoDataUri }));
  }],

  // Reports, rendered with the current branding each time they are opened.
  ['GET', `/clients/${UUID}/overview`, (req, res, ctx, id) => html(res, clientOverview(ctx, id))],
  ['GET', `/clients/${UUID}/targets/${KEY}/history`, (req, res, ctx, id, key) => {
    const t = ctx.workspace.client(id).targets.find((x) => x.key === key);
    const scans = ctx.workspace.scans(id, key).map(({ stamp, report }) => ({ report, href: scanHref(id, key, stamp) }));
    html(res, renderHistory(t ? targetLabel(t) : key, scans, ctx.workspace.read().branding, DISCLAIMER));
  }],
  ['GET', `/clients/${UUID}/targets/${KEY}/scans/${STAMP}\\.(html|json|md)`, (req, res, ctx, id, key, stamp, ext) => {
    if (HOSTED) ctx.workspace.client(id); // only the account's own clients
    const report = ctx.workspace.scan(id, key, stamp);
    if (ext === 'json') send(res, 200, { disclaimer: DISCLAIMER, ...report });
    else if (ext === 'md') send(res, 200, renderFixList(report, DISCLAIMER), 'text/markdown; charset=utf-8');
    else html(res, renderSiteReport(report, ctx.workspace.read().branding, DISCLAIMER, { fixList: `${stamp}.md` }));
  }],
  ['GET', '/reports/([0-9a-f-]{36})\\.(html|json|md)', (req, res, ctx, id, ext) => {
    const file = join(ctx.reportsDir, `${id}.${ext}`);
    const type = { html: 'text/html; charset=utf-8', json: 'application/json', md: 'text/markdown; charset=utf-8' }[ext];
    existsSync(file) ? send(res, 200, readFileSync(file, 'utf8'), type) : send(res, 404, { error: 'Report not found.' });
  }],
].map(([method, pattern, handler, open = false]) => ({ method, re: new RegExp(`^${pattern}$`), handler, open }));

const READS = new Set(['GET', 'HEAD']);

// Node drops requests after 5 minutes by default; a scan waiting in the queue can take longer.
createServer({ requestTimeout: 30 * 60_000 }, async (req, res) => {
  try {
    const path = new URL(req.url, 'http://x').pathname;
    for (const r of routes) {
      const m = r.method === req.method && r.re.exec(path);
      if (!m) continue;
      const ctx = contextOf(req);
      if (HOSTED) {
        if (!READS.has(req.method) && !sameOrigin(req)) return send(res, 403, { error: 'This request came from another website and was refused.' });
        if (!r.open && !ctx) return send(res, 401, { error: 'Sign in first.' });
        if (!r.open && !READS.has(req.method) && !sameToken(req.headers['x-csrf-token'], ctx.session.csrf)) return send(res, 403, { error: 'This page is out of date. Reload it and try again.' });
      }
      return await r.handler(req, res, ctx, ...m.slice(1));
    }
    send(res, 404, { error: 'Not found.' });
  } catch (e) {
    if (HOSTED && !e.status) console.error(e);
    const message = HOSTED && !e.status ? 'Something went wrong on the server.' : e.message.split('\n')[0];
    send(res, e.status ?? 500, { error: message }, 'application/json', e.retryAfter ? { 'retry-after': String(e.retryAfter) } : {});
  }
}).listen(PORT, HOSTED ? '0.0.0.0' : '127.0.0.1', function () {
  const port = this.address().port;
  console.log(HOSTED ? `Hosted mode: listening on 0.0.0.0:${port}` : `Open http://127.0.0.1:${port}`);
});

// Hosted mode deletes reports, scan history and leftover uploads older than REPORT_RETENTION_DAYS.
if (HOSTED) {
  const sweep = () => {
    const accountsDir = join(DATA, 'accounts');
    const histories = existsSync(accountsDir) ? readdirSync(accountsDir).map((id) => join(accountsDir, id, 'history')) : [];
    deleteOlderThan([REPORTS, UPLOADS, ...histories], LIMITS.retentionMs);
  };
  sweep();
  setInterval(sweep, HOUR).unref();
}
