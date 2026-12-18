// Local web app: node server.mjs, then open http://127.0.0.1:4173
// Listens on this computer only. A public deployment needs logins, rate limits and a block on
// scanning private network addresses first (see the roadmap in README.md).
import { createServer } from 'node:http';
import { mkdirSync, readFileSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { basename, join, normalize, resolve, sep } from 'node:path';
import { randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { APP_STEPS, DISCLAIMER, JURISDICTIONS, parseRegions, scanCombined, scanProject, scanWebsite, WEBSITE_STEPS } from './engine.mjs';
import { renderHistory, renderIndex, renderSiteReport } from './report.mjs';
import { isBad } from './changes.mjs';
import { expandFolder, isFolder, openWorkspace, stampOf, targetLabel } from './workspace.mjs';

const PORT = Number(process.env.PORT ?? 4173);
const HERE = fileURLToPath(new URL('.', import.meta.url));
const REPORTS = process.env.REPORTS_DIR ?? join(HERE, 'web-reports');
const UPLOADS = process.env.UPLOADS_DIR ?? join(HERE, 'uploads');
mkdirSync(REPORTS, { recursive: true });
const workspace = openWorkspace(process.env.DATA_DIR ?? join(HERE, 'data'));
const branding = () => workspace.read().branding;

// One scan at a time: each scan starts a browser, and parallel scans on a laptop slow each other down.
let queue = Promise.resolve();
const enqueue = (job) => (queue = queue.then(job, job));

function readBody(req, limit) {
  return new Promise((ok, fail) => {
    const chunks = []; let size = 0;
    req.on('data', (c) => { size += c.length; if (size > limit) { fail(new Error(`Upload is larger than ${limit / 1e6} MB. Leave out node_modules, builds and images.`)); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { ok(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); } catch { fail(new Error('Request body is not valid JSON.')); } });
    req.on('error', fail);
  });
}

const send = (res, status, body, type = 'application/json') => {
  res.writeHead(status, { 'content-type': type, 'x-content-type-options': 'nosniff', 'content-security-policy': "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'self'" });
  res.end(typeof body === 'string' ? body : JSON.stringify(body));
};
const html = (res, text) => send(res, 200, text, 'text/html; charset=utf-8');

function saveReport(report) {
  const id = randomUUID();
  writeFileSync(join(REPORTS, `${id}.json`), JSON.stringify({ disclaimer: DISCLAIMER, ...report }, null, 2));
  writeFileSync(join(REPORTS, `${id}.html`), renderSiteReport(report, branding(), DISCLAIMER));
  return { id, name: report.name, kind: report.kind, counts: report.counts, reportUrl: `/reports/${id}.html`, jsonUrl: `/reports/${id}.json` };
}

// Write uploaded files under a fresh folder, refusing any path that would land outside it.
function writeUpload(files) {
  const dir = join(UPLOADS, randomUUID());
  for (const f of files) {
    const rel = normalize(String(f.path)).replace(/^([/\\])+/, '');
    const target = resolve(dir, rel);
    if (!target.startsWith(dir + sep) || rel.split(/[/\\]/).includes('..')) throw Object.assign(new Error(`Refused file path: ${f.path}`), { status: 400 });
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

// Live progress of a running scan: its step list, the step running now, and when the scan started.
const startProgress = (p, steps) => Object.assign(p, { state: 'scanning', steps, step: -1, startedAt: new Date().toISOString() });
const onStep = (p) => (i) => { p.step = i; };

// Quick scans are one request that answers when the scan ends. The page names each scan with an id
// and polls /api/progress/<id> meanwhile.
const quickProgress = new Map();
async function quickScan(progressId, label, kind, scan) {
  const p = { label, state: 'waiting' };
  const tracked = /^[0-9a-f-]{36}$/.test(progressId ?? '');
  if (tracked) quickProgress.set(progressId, p);
  try {
    return await enqueue(() => { startProgress(p, kind === 'website' ? WEBSITE_STEPS : kind === 'combined' ? [...APP_STEPS, ...WEBSITE_STEPS] : APP_STEPS); return scan(onStep(p)); });
  } finally {
    if (tracked) quickProgress.delete(progressId);
  }
}
const lastErrors = new Map(); // `${clientId}/${key}` -> message, cleared by the next successful scan

function startJob(clientId, targets) {
  const running = [...jobs.values()].find((j) => j.clientId === clientId && !j.finished);
  if (running) return running;
  const job = { id: randomUUID(), clientId, finished: false, items: targets.map((t) => ({ key: t.key, label: targetLabel(t), state: 'waiting' })) };
  jobs.set(job.id, job);
  for (const old of [...jobs.values()].filter((j) => j.finished).slice(0, -20)) jobs.delete(old.id);
  (async () => {
    for (const [i, t] of targets.entries()) {
      const item = job.items[i];
      await enqueue(async () => {
        const client = workspace.read().clients.find((c) => c.id === clientId);
        if (!client?.targets.some((x) => x.key === t.key)) { item.state = 'error'; item.error = 'Removed before its turn.'; return; }
        startProgress(item, t.kind === 'website' ? WEBSITE_STEPS : APP_STEPS);
        const report = t.kind === 'website' ? await scanWebsite(t.value, client.regions, onStep(item)) : await scanProject(t.value, client.regions, onStep(item));
        const saved = workspace.recordScan(clientId, t.key, report);
        lastErrors.delete(`${clientId}/${t.key}`);
        Object.assign(item, { state: 'done', counts: saved.counts, blocked: saved.blocked, worse: saved.changes.filter(isBad).length });
      }).catch((e) => {
        const message = e.message.split('\n')[0].replace(/^page\.goto: /, '');
        Object.assign(item, { state: 'error', error: message });
        lastErrors.set(`${clientId}/${t.key}`, message);
      });
    }
    job.finished = true;
  })();
  return job;
}

// What the page shows for one target: its latest scan, if any, and links.
function targetView(clientId, t) {
  const latest = workspace.latest(clientId, t.key);
  const stamps = workspace.scans(clientId, t.key).length;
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

function workspaceView() {
  const ws = workspace.read();
  return {
    branding: ws.branding,
    clients: ws.clients.map((c) => ({ ...c, targets: c.targets.map((t) => targetView(c.id, t)), job: [...jobs.values()].findLast((j) => j.clientId === c.id) ?? null })),
  };
}

function clientOverview(clientId) {
  const client = workspace.client(clientId);
  const rows = client.targets.flatMap((t) => {
    const report = workspace.latest(clientId, t.key);
    return report ? [{ url: targetLabel(t), report, file: scanHref(clientId, t.key, stampOf(report.scannedAt)) }] : [];
  });
  if (!rows.length) throw Object.assign(new Error('Nothing scanned yet for this client. Press "Scan all" first.'), { status: 404 });
  return renderIndex(rows, branding(), DISCLAIMER, { title: client.name });
}

const UUID = '([0-9a-f-]{36})';
const KEY = '((?:site|app)-[a-z0-9-]+)';
const STAMP = '(\\d{4}-\\d{2}-\\d{2}T[\\d-]+Z)';

// [method, path pattern, handler(req, res, ...captures)]
const routes = [
  ['GET', '/', (req, res) => html(res, readFileSync(join(HERE, 'ui.html'), 'utf8'))],
  ['GET', '/api/regions', (req, res) => send(res, 200, JURISDICTIONS)],

  // Quick one-off scans, not saved to a client.
  ['POST', '/api/scan-website', async (req, res) => {
    const { url, regions, progressId } = await readBody(req, 100_000);
    let parsed;
    try { parsed = new URL(url); } catch { return send(res, 400, { error: 'Enter a full web address, starting with https://' }); }
    if (!/^https?:$/.test(parsed.protocol)) return send(res, 400, { error: 'Only http and https addresses can be scanned.' });
    const chosen = parseRegions(regions?.join(','));
    const report = await quickScan(progressId, parsed.hostname, 'website', (step) => scanWebsite(parsed.href, chosen, step));
    send(res, 200, saveReport(report));
  }],
  ['POST', '/api/scan-folder', async (req, res) => {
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
      ? await quickScan(progressId, basename(path), 'combined', (step) => scanCombined(path, live.href, chosen, step))
      : await quickScan(progressId, basename(path), 'app', (step) => scanProject(path, chosen, step));
    send(res, 200, saveReport(report));
  }],
  ['POST', '/api/scan-upload', async (req, res) => {
    const { files, regions, progressId } = await readBody(req, 60_000_000);
    if (!Array.isArray(files) || !files.length) return send(res, 400, { error: 'No files received.' });
    const dir = writeUpload(files);
    try {
      const chosen = parseRegions(regions?.join(','));
      const report = await quickScan(progressId, 'the uploaded folder', 'app', (step) => scanProject(dir, chosen, step));
      send(res, 200, saveReport(report));
    } finally {
      rmSync(dir, { recursive: true, force: true }); // uploaded code is not kept after the scan
    }
  }],

  ['GET', `/api/progress/${UUID}`, (req, res, id) => quickProgress.has(id) ? send(res, 200, quickProgress.get(id)) : send(res, 404, { error: 'No scan with that id is running.' })],
  ['GET', '/api/workspace', (req, res) => send(res, 200, workspaceView())],
  ['POST', '/api/clients', async (req, res) => send(res, 200, workspace.addClient((await readBody(req, 10_000)).name))],
  ['PATCH', `/api/clients/${UUID}`, async (req, res, id) => {
    const { name, regions } = await readBody(req, 10_000);
    send(res, 200, workspace.updateClient(id, { name, regions }));
  }],
  ['DELETE', `/api/clients/${UUID}`, (req, res, id) => { workspace.deleteClient(id); send(res, 200, {}); }],
  ['POST', `/api/clients/${UUID}/targets`, async (req, res, id) => send(res, 200, workspace.addTarget(id, (await readBody(req, 10_000)).value))],
  ['DELETE', `/api/clients/${UUID}/targets/${KEY}`, (req, res, id, key) => { workspace.removeTarget(id, key); send(res, 200, {}); }],
  ['POST', `/api/clients/${UUID}/scan`, async (req, res, id) => {
    const { key } = await readBody(req, 10_000);
    const targets = workspace.client(id).targets.filter((t) => !key || t.key === key);
    if (!targets.length) return send(res, 400, { error: key ? 'That website or app is no longer on the list.' : 'Add a website or app first.' });
    send(res, 200, startJob(id, targets));
  }],
  ['GET', `/api/jobs/${UUID}`, (req, res, id) => jobs.has(id) ? send(res, 200, jobs.get(id)) : send(res, 404, { error: 'Unknown scan job.' })],
  ['PUT', '/api/branding', async (req, res) => {
    const { agency, logoDataUri } = await readBody(req, 600_000);
    send(res, 200, workspace.setBranding({ agency, logoDataUri }));
  }],

  // Reports, rendered with the current branding each time they are opened.
  ['GET', `/clients/${UUID}/overview`, (req, res, id) => html(res, clientOverview(id))],
  ['GET', `/clients/${UUID}/targets/${KEY}/history`, (req, res, id, key) => {
    const t = workspace.client(id).targets.find((x) => x.key === key);
    const scans = workspace.scans(id, key).map(({ stamp, report }) => ({ report, href: scanHref(id, key, stamp) }));
    html(res, renderHistory(t ? targetLabel(t) : key, scans, branding(), DISCLAIMER));
  }],
  ['GET', `/clients/${UUID}/targets/${KEY}/scans/${STAMP}\\.(html|json)`, (req, res, id, key, stamp, ext) => {
    const report = workspace.scan(id, key, stamp);
    ext === 'json' ? send(res, 200, { disclaimer: DISCLAIMER, ...report }) : html(res, renderSiteReport(report, branding(), DISCLAIMER));
  }],
  ['GET', '/reports/([0-9a-f-]{36})\\.(html|json)', (req, res, id, ext) => {
    const file = join(REPORTS, `${id}.${ext}`);
    existsSync(file) ? send(res, 200, readFileSync(file, 'utf8'), ext === 'html' ? 'text/html; charset=utf-8' : 'application/json') : send(res, 404, { error: 'Report not found.' });
  }],
].map(([method, pattern, handler]) => ({ method, re: new RegExp(`^${pattern}$`), handler }));

createServer(async (req, res) => {
  try {
    const path = new URL(req.url, 'http://x').pathname;
    for (const r of routes) {
      const m = r.method === req.method && r.re.exec(path);
      if (m) return await r.handler(req, res, ...m.slice(1));
    }
    send(res, 404, { error: 'Not found.' });
  } catch (e) {
    send(res, e.status ?? 500, { error: e.message.split('\n')[0] });
  }
}).listen(PORT, '127.0.0.1', () => console.log(`Open http://127.0.0.1:${PORT}`));
