// Check ids must be unique across every module, since reports and history key results by id.
// Run: node test/ids.mjs
import { appChecks, websiteChecks } from '../engine.mjs';

let failed = 0;
for (const [kind, list] of [['website', websiteChecks], ['app', appChecks]]) {
  const ids = list.map((c) => c.id);
  for (const id of new Set(ids.filter((x, i) => ids.indexOf(x) !== i))) { failed++; console.log(`FAIL ${kind} check id used twice: ${id}`); }
  console.log(`${kind}: ${list.length} checks`);
}
process.exitCode = failed ? 1 : 0;
