// Writes every law and store rule the checks cite to catalog/rules-for-review.csv, one row per check and rule,
// so a lawyer can review the citations in a spreadsheet without reading code. Run: npm run rules
import { writeFileSync } from 'node:fs';
import { appChecks, websiteChecks } from '../engine.mjs';

const cell = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
const seen = new Map();
for (const [kind, checks] of [['website', websiteChecks], ['app', appChecks]]) {
  for (const c of checks) {
    const row = seen.get(c.id) ?? { c, kinds: [] };
    row.kinds.push(kind);
    seen.set(c.id, row);
  }
}
const header = ['region', 'law', 'citation', 'check id', 'scans', 'area', 'check title', 'what the check asks for', 'reviewer', 'review date', 'reviewer notes'];
const rows = [];
for (const { c, kinds } of seen.values()) {
  for (const r of c.rules) rows.push([r.region, r.law, r.cite, c.id, kinds.join(' and '), c.area, c.title, c.fix, '', '', '']);
}
rows.sort((a, b) => a[0].localeCompare(b[0]) || a[1].localeCompare(b[1]) || a[3].localeCompare(b[3]));
const out = new URL('../catalog/rules-for-review.csv', import.meta.url);
writeFileSync(out, [header, ...rows].map((r) => r.map(cell).join(',')).join('\n') + '\n');
console.log(`${rows.length} rule citations from ${seen.size} checks written to catalog/rules-for-review.csv`);
