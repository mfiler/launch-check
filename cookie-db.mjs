// The Open Cookie Database (Apache-2.0, github.com/jkwakman/Open-Cookie-Database): names, owners and
// purposes of known cookies. Only cookie names are used: its domain column is too inconsistent to
// identify tracker hosts (hotjar.com mapped to another vendor in testing). Downloaded once, cached in .cache/ and refreshed every
// 30 days. If it cannot be downloaded, lookups return null and the checks fall back to their built-in lists.
import { existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const URL_CSV = 'https://raw.githubusercontent.com/jkwakman/Open-Cookie-Database/master/open-cookie-database.csv';
const CACHE = join(fileURLToPath(new URL('.', import.meta.url)), '.cache', 'open-cookie-database.csv');
const MAX_AGE_MS = 30 * 24 * 3600 * 1000;
export const NON_ESSENTIAL = new Set(['Analytics', 'Marketing', 'Personalization']);

function parseCsv(text) {
  const rows = []; let row = []; let field = ''; let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"' && text[i + 1] === '"') { field += '"'; i++; }
      else if (c === '"') quoted = false;
      else field += c;
    } else if (c === '"') quoted = true;
    else if (c === ',') { row.push(field); field = ''; }
    else if (c === '\n' || c === '\r') { if (c === '\r' && text[i + 1] === '\n') i++; row.push(field); rows.push(row); row = []; field = ''; }
    else field += c;
  }
  if (field || row.length) { row.push(field); rows.push(row); }
  return rows;
}

let loaded = null;
export async function loadCookieDb() {
  if (loaded) return loaded;
  let text = existsSync(CACHE) ? readFileSync(CACHE, 'utf8') : null;
  if (!text || Date.now() - statSync(CACHE).mtimeMs > MAX_AGE_MS) {
    try {
      const res = await fetch(URL_CSV, { signal: AbortSignal.timeout(20000) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const fresh = await res.text();
      mkdirSync(join(CACHE, '..'), { recursive: true });
      writeFileSync(CACHE + '.tmp', fresh); renameSync(CACHE + '.tmp', CACHE);
      text = fresh;
    } catch (e) {
      if (!text) { loaded = { available: false, error: e.message, cookie: () => null }; return loaded; }
    }
  }
  const [header, ...rows] = parseCsv(text);
  const col = (name) => header.findIndex((h) => h.trim().toLowerCase().startsWith(name));
  const [iPlat, iCat, iName, iWild] = [col('platform'), col('category'), col('cookie'), col('wildcard')];
  const exact = new Map(); const prefixes = [];
  for (const r of rows) {
    const entry = { platform: r[iPlat]?.trim(), category: r[iCat]?.trim() };
    const name = r[iName]?.trim();
    if (!name || !entry.category) continue;
    // Wildcard rows match by prefix. Very short prefixes ("_s") swallow unrelated cookies (Sourcepoint's
    // _sp_su matched Marfeel's "_s" in testing), so prefixes under 4 characters are ignored.
    if (r[iWild]?.trim() === '1') { if (name.length >= 4) prefixes.push([name, entry]); } else exact.set(name, entry);
  }
  prefixes.sort((a, b) => b[0].length - a[0].length);
  loaded = {
    available: true, entries: exact.size + prefixes.length,
    cookie: (name) => exact.get(name) ?? prefixes.find(([p]) => name.startsWith(p))?.[1] ?? null,
  };
  return loaded;
}
