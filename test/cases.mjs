// Runs the cases in test/cases/<module>.mjs against the checks in checks/<module>.mjs.
// Each case file exports `cases`: [{ id, name, evidence, regions?, want }], where evidence is an object
// or an async function returning one. Every check needs a case where it passes and one where it does not.
// Run: node test/cases.mjs            all modules
//      node test/cases.mjs code-security   one module
import { readdirSync } from 'node:fs';

const only = process.argv[2];
const dir = new URL('../checks/', import.meta.url);
const modules = readdirSync(dir).filter((f) => f.endsWith('.mjs')).map((f) => f.replace(/\.mjs$/, '')).filter((m) => !only || m === only);
const REGIONS = ['US', 'US-CA', 'UK', 'EU', 'CA', 'CA-QC', 'AU', 'BR', 'App Store', 'Google Play'];
const STATUSES = new Set(['pass', 'warn', 'fail', 'manual']);

let failed = 0;
let total = 0;
for (const m of modules) {
  const { checks } = await import(new URL(`${m}.mjs`, dir));
  let cases = [];
  try { ({ cases } = await import(new URL(`./cases/${m}.mjs`, import.meta.url))); } catch (e) { if (checks.length) { console.log(`FAIL ${m}: no test/cases/${m}.mjs (${e.message})`); failed++; } continue; }
  const byId = new Map(checks.map((c) => [c.id, c]));
  const seen = new Map();
  for (const c of cases) {
    total++;
    const check = byId.get(c.id);
    if (!check) { failed++; console.log(`FAIL ${m}: case "${c.name}" names unknown check ${c.id}`); continue; }
    const evidence = typeof c.evidence === 'function' ? await c.evidence() : c.evidence;
    let out;
    try { out = check.run(evidence, c.regions ?? REGIONS); } catch (e) { out = { status: 'error', detail: e.message }; }
    const ok = out.status === c.want && STATUSES.has(out.status) && typeof out.detail === 'string' && out.detail.length > 0
      && (out.status === 'pass' || typeof (out.fix ?? check.fix) === 'string');
    (seen.get(c.id) ?? seen.set(c.id, new Set()).get(c.id)).add(out.status === c.want ? c.want : 'x');
    if (!ok) failed++;
    console.log(`${ok ? 'ok  ' : 'FAIL'} ${m} ${c.id}: ${c.name}: got ${out.status}${ok ? '' : ` (expected ${c.want}): ${out.detail}`}`);
  }
  for (const check of checks) {
    const s = seen.get(check.id) ?? new Set();
    for (const key of ['id', 'area', 'title', 'fix', 'rules', 'run']) if (!check[key]) { failed++; console.log(`FAIL ${m} ${check.id}: missing ${key}`); }
    if (!check.rules?.every((r) => REGIONS.includes(r.region) && r.law && r.cite)) { failed++; console.log(`FAIL ${m} ${check.id}: every rule needs a known region, a law and a cite`); }
    if (!s.has('pass')) { failed++; console.log(`FAIL ${m} ${check.id}: no case where it passes`); }
    if (![...s].some((x) => x !== 'pass' && x !== 'x')) { failed++; console.log(`FAIL ${m} ${check.id}: no case where it does not pass`); }
  }
  const ids = checks.map((c) => c.id);
  for (const id of ids.filter((x, i) => ids.indexOf(x) !== i)) { failed++; console.log(`FAIL ${m}: duplicate check id ${id}`); }
}
console.log(failed ? `\n${failed} problem(s) in ${total} case(s)` : `\nAll ${total} case(s) passed. Every check has a passing and a failing case.`);
process.exitCode = failed ? 1 : 0;
