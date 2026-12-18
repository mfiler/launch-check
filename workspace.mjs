// The saved workspace: the clients an agency looks after, what to scan for each, report branding,
// and every past scan. All of it lives in one data folder on this computer.
//
// <data>/workspace.json
//   { branding: { agency: string, logoDataUri: string | null },
//     clients: [{ id: uuid, name: string, regions: ['US', 'US-CA', ...],
//                 targets: [{ key, kind: 'website' | 'app', value: url or absolute folder path }] }] }
// <data>/history/<client id>/<target key>/<stamp>.json
//   One full scan report per file, plus previousScanAt and changes (see changes.mjs).
//   stamp is the scan's ISO time with ':' and '.' replaced by '-', so names sort by time on any OS.
//
// A target's key comes from its address or folder, so removing and re-adding it finds its history again.
// Reads and writes are synchronous, so one request's read-change-write never interleaves with another's.
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { homedir } from 'node:os';
import { createHash, randomUUID } from 'node:crypto';
import { diffReports, latestScan, listScans } from './changes.mjs';
import { DEFAULT_REGIONS, parseRegions } from './engine.mjs';

const LOGO_TYPES = ['image/png', 'image/jpeg', 'image/svg+xml', 'image/webp'];
export const LOGO_MAX_BYTES = 300_000;
const ID = /^[0-9a-f-]{36}$/;
const KEY = /^(site|app)-[a-z0-9-]{1,90}$/;
const STAMP = /^\d{4}-\d{2}-\d{2}T[\d-]+Z$/;

// Mistakes in what the person typed. The server answers these with 400 and shows the sentence.
const userError = (message) => Object.assign(new Error(message), { status: 400 });

export const stampOf = (iso) => iso.replace(/[:.]/g, '-');
const slug = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 60) || 'x';

export function writeAtomic(file, text) {
  mkdirSync(resolve(file, '..'), { recursive: true });
  const tmp = `${file}.${randomUUID().slice(0, 8)}.tmp`;
  writeFileSync(tmp, text);
  renameSync(tmp, file);
}

// What the person typed: a web address (with or without https://) or a folder on this computer.
// The hosted server passes folders: false, since a folder there would be one on the server.
export function parseTarget(input, { folders = true } = {}) {
  const text = String(input ?? '').trim();
  if (!text) throw userError('Type a website address or an app folder path.');
  const looksLikeDomain = /^[a-z0-9-]+(\.[a-z0-9-]+)+(:\d+)?(\/\S*)?$/i.test(text);
  if (/^[a-z][a-z0-9+.-]*:/i.test(text) || looksLikeDomain) {
    let url;
    try { url = new URL(looksLikeDomain ? `https://${text}` : text); } catch { throw userError('That web address is not valid. Try one like https://www.example.com'); }
    if (!/^https?:$/.test(url.protocol)) throw userError('Only http and https addresses can be scanned.');
    return { key: `site-${slug(url.host + url.pathname)}`, kind: 'website', value: url.href };
  }
  if (!folders) throw userError('Type a website address, like www.example.com. To check an app, upload its project folder under Quick scan.');
  const dir = expandFolder(text);
  if (!isFolder(dir)) throw userError('That folder does not exist on this computer. Paste the full path, like /Users/you/code/my-app');
  return { key: `app-${slug(basename(dir))}-${createHash('sha1').update(dir).digest('hex').slice(0, 8)}`, kind: 'app', value: dir };
}

// Folder paths typed by people: "~/code/app" means the home folder, as in a terminal.
export const expandFolder = (text) => resolve(String(text).trim().replace(/^~(?=$|\/)/, homedir()));
export const isFolder = (dir) => existsSync(dir) && statSync(dir).isDirectory();

export const targetLabel = (t) => (t.kind === 'website' ? new URL(t.value).host + new URL(t.value).pathname.replace(/\/$/, '') : basename(t.value));

function cleanName(name) {
  const text = String(name ?? '').trim().replace(/\s+/g, ' ');
  if (!text) throw userError('Type a name.');
  if (text.length > 100) throw userError('Keep the name under 100 characters.');
  return text;
}

// A logo arrives as a data URI from the browser. Only small images of the four report-safe types pass.
export function parseLogo(dataUri) {
  const m = /^data:([a-z+/]+);base64,([A-Za-z0-9+/]+=*)$/.exec(String(dataUri ?? ''));
  if (!m || !LOGO_TYPES.includes(m[1])) throw userError('The logo must be a PNG, JPG, SVG or WebP image.');
  if (Buffer.from(m[2], 'base64').length > LOGO_MAX_BYTES) throw userError(`The logo must be smaller than ${LOGO_MAX_BYTES / 1000} KB.`);
  return dataUri;
}

// One workspace per data folder. The hosted server gives each account its own folder, so one account
// can never name another's clients, history or branding.
export function openWorkspace(dataDir, { folders = true } = {}) {
  const file = join(dataDir, 'workspace.json');
  const historyRoot = join(dataDir, 'history');

  const read = () => existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : { branding: { agency: '', logoDataUri: null }, clients: [] };
  const update = (change) => { const ws = read(); const result = change(ws); writeAtomic(file, JSON.stringify(ws, null, 2)); return result; };
  const clientIn = (ws, id) => ws.clients.find((c) => c.id === id) ?? (() => { throw userError('That client no longer exists.'); })();
  const historyDir = (clientId, key) => {
    if (!ID.test(clientId) || !KEY.test(key)) throw userError('Unknown client or target.');
    return join(historyRoot, clientId, key);
  };

  return {
    read,
    client: (id) => clientIn(read(), id),
    addClient: (name) => update((ws) => {
      const client = { id: randomUUID(), name: cleanName(name), regions: DEFAULT_REGIONS, targets: [] };
      ws.clients.push(client);
      return client;
    }),
    updateClient: (id, { name, regions }) => update((ws) => {
      const client = clientIn(ws, id);
      if (name !== undefined) client.name = cleanName(name);
      if (regions !== undefined) {
        if (!Array.isArray(regions) || !regions.length) throw userError('Choose at least one region.');
        try { client.regions = parseRegions(regions.join(',')); } catch (e) { throw userError(e.message); }
      }
      return client;
    }),
    // Deleting a client deletes its scan history too. The page asks the person first.
    deleteClient: (id) => {
      update((ws) => { clientIn(ws, id); ws.clients = ws.clients.filter((c) => c.id !== id); });
      rmSync(join(historyRoot, id), { recursive: true, force: true });
    },
    addTarget: (clientId, input) => update((ws) => {
      const client = clientIn(ws, clientId);
      const target = parseTarget(input, { folders });
      if (client.targets.some((t) => t.key === target.key)) throw userError(`${targetLabel(target)} is already on ${client.name}'s list.`);
      client.targets.push(target);
      return target;
    }),
    // Removing a target keeps its history, so adding it back shows the earlier scans again.
    removeTarget: (clientId, key) => update((ws) => {
      const client = clientIn(ws, clientId);
      client.targets = client.targets.filter((t) => t.key !== key);
    }),
    setBranding: ({ agency, logoDataUri }) => update((ws) => {
      if (agency !== undefined) ws.branding.agency = String(agency).trim().slice(0, 100);
      if (logoDataUri !== undefined) ws.branding.logoDataUri = logoDataUri === null ? null : parseLogo(logoDataUri);
      return ws.branding;
    }),

    // Saves a new scan and compares it with the target's previous one. Returns the saved report.
    recordScan(clientId, key, report) {
      const dir = historyDir(clientId, key);
      const previous = latestScan(dir);
      const saved = { ...report, previousScanAt: previous?.scannedAt ?? null, changes: diffReports(previous, report) };
      writeAtomic(join(dir, `${stampOf(report.scannedAt)}.json`), JSON.stringify(saved, null, 2));
      return saved;
    },
    scans: (clientId, key) => listScans(historyDir(clientId, key)),
    latest: (clientId, key) => latestScan(historyDir(clientId, key)),
    scan(clientId, key, stamp) {
      const path = join(historyDir(clientId, key), `${stamp}.json`);
      if (!STAMP.test(stamp) || !existsSync(path)) throw userError('That scan is not in the history.');
      return JSON.parse(readFileSync(path, 'utf8'));
    },
  };
}
