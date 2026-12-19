// Downloads the OSV vulnerability database for each package ecosystem and stores a compact copy in
// .cache/osv/<ecosystem>.json, which the code-known-vulns check reads. Scans never fetch it themselves.
// Run:  node scripts/update-osv.mjs                 npm, Pub and PyPI
//       node scripts/update-osv.mjs npm RubyGems    chosen ecosystems (names as OSV spells them)
//       node scripts/update-osv.mjs --zip npm=all.zip   use an all.zip you downloaded yourself
import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { inflateRawSync } from 'node:zlib';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { CACHE_DIR } from '../home.mjs';

const OUT = pathToFileURL(join(CACHE_DIR, 'osv') + '/');
const args = process.argv.slice(2);
const zips = Object.fromEntries(args.filter((a, i) => args[i - 1] === '--zip').map((a) => a.split('=')));
const ecosystems = args.filter((a, i) => a !== '--zip' && args[i - 1] !== '--zip');
const wanted = ecosystems.length ? ecosystems : Object.keys(zips).length ? Object.keys(zips) : ['npm', 'Pub', 'PyPI'];

// Each file in a zip archive, as [name, Buffer]. Handles deflate and stored entries, and zip64 archives.
function* unzip(buf) {
  let eocd = buf.length - 22;
  while (eocd >= 0 && buf.readUInt32LE(eocd) !== 0x06054b50) eocd--;
  if (eocd < 0) throw new Error('not a zip file');
  let count = buf.readUInt16LE(eocd + 10);
  let offset = buf.readUInt32LE(eocd + 16);
  if (count === 0xffff || offset === 0xffffffff) {
    const z64 = Number(buf.readBigUInt64LE(eocd - 20 + 8));
    count = Number(buf.readBigUInt64LE(z64 + 32));
    offset = Number(buf.readBigUInt64LE(z64 + 48));
  }
  for (let i = 0; i < count; i++) {
    if (buf.readUInt32LE(offset) !== 0x02014b50) throw new Error('bad central directory');
    const method = buf.readUInt16LE(offset + 10);
    let size = buf.readUInt32LE(offset + 20);
    const nameLen = buf.readUInt16LE(offset + 28);
    const extraLen = buf.readUInt16LE(offset + 30);
    const commentLen = buf.readUInt16LE(offset + 32);
    let local = buf.readUInt32LE(offset + 42);
    const name = buf.toString('utf8', offset + 46, offset + 46 + nameLen);
    // zip64 extra field: the 64-bit values appear only for the fields set to 0xffffffff, in this order.
    for (let e = offset + 46 + nameLen; e < offset + 46 + nameLen + extraLen;) {
      const id = buf.readUInt16LE(e);
      const len = buf.readUInt16LE(e + 2);
      if (id === 1) {
        let p = e + 4;
        if (buf.readUInt32LE(offset + 24) === 0xffffffff) p += 8;
        if (size === 0xffffffff) { size = Number(buf.readBigUInt64LE(p)); p += 8; }
        if (local === 0xffffffff) local = Number(buf.readBigUInt64LE(p));
      }
      e += 4 + len;
    }
    offset += 46 + nameLen + extraLen + commentLen;
    if (name.endsWith('/')) continue;
    const start = local + 30 + buf.readUInt16LE(local + 26) + buf.readUInt16LE(local + 28);
    const data = buf.subarray(start, start + size);
    yield [name, method === 8 ? inflateRawSync(data) : data];
  }
}

// One OSV record cut down to what the check needs, per affected package of this ecosystem.
function compact(rec, ecosystem) {
  if (rec.withdrawn) return [];
  const severity = rec.id.startsWith('MAL-') ? 'MALICIOUS' : String(rec.database_specific?.severity ?? rec.affected?.[0]?.ecosystem_specific?.severity ?? '').toUpperCase() || null;
  return (rec.affected ?? []).filter((a) => a.package?.ecosystem === ecosystem).map((a) => {
    const ranges = (a.ranges ?? []).filter((r) => r.type === 'SEMVER' || r.type === 'ECOSYSTEM').map((r) => r.events);
    const fixed = (a.ranges ?? []).flatMap((r) => r.events).map((e) => e.fixed).filter(Boolean);
    return [a.package.name, {
      id: rec.id,
      aliases: (rec.aliases ?? []).filter((x) => /^(CVE|GHSA)-/.test(x)).slice(0, 3),
      summary: String(rec.summary ?? rec.details ?? '').split('\n')[0].slice(0, 160),
      severity,
      ranges,
      // Enumerated versions are exact for ecosystems whose version order the range matcher only approximates.
      versions: ecosystem === 'npm' && ranges.length ? [] : a.versions ?? [],
      fixed,
    }];
  });
}

async function update(ecosystem) {
  const url = `https://osv-vulnerabilities.storage.googleapis.com/${encodeURIComponent(ecosystem)}/all.zip`;
  let buf;
  if (zips[ecosystem]) buf = readFileSync(zips[ecosystem]);
  else {
    process.stdout.write(`${ecosystem}: downloading ${url} ... `);
    const res = await fetch(url);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    buf = Buffer.from(await res.arrayBuffer());
    process.stdout.write(`${(buf.length / 1e6).toFixed(1)} MB\n`);
  }
  const packages = {};
  let records = 0;
  for (const [name, data] of unzip(buf)) {
    if (!name.endsWith('.json')) continue;
    let rec;
    try { rec = JSON.parse(data.toString('utf8')); } catch { continue; }
    records++;
    for (const [pkg, adv] of compact(rec, ecosystem)) (packages[pkg] ??= []).push(adv);
  }
  mkdirSync(OUT, { recursive: true });
  const file = new URL(`${ecosystem}.json`, OUT);
  const tmp = new URL(`${ecosystem}.json.tmp`, OUT);
  writeFileSync(tmp, JSON.stringify({ ecosystem, fetchedAt: new Date().toISOString(), source: zips[ecosystem] ? 'local zip' : url, records, packages }));
  renameSync(tmp, file);
  console.log(`${ecosystem}: ${records} advisories for ${Object.keys(packages).length} packages saved to ${file.pathname}`);
}

for (const eco of wanted) {
  try { await update(eco); } catch (e) { console.error(`${eco}: ${e.message}`); process.exitCode = 1; }
}
