// Every report refuses words such as "compliant" or "legally". A check whose text uses one would
// stop that report from printing, so catch it here instead of on a user's scan.
// Run: node test/wording.mjs
import { readdirSync, readFileSync } from 'node:fs';
import { BANNED_WORDS } from '../report.mjs';

const files = ['checks.mjs', 'app-checks.mjs', 'platforms.mjs', 'collect.mjs', 'collect-project.mjs', 'collect-extra.mjs', 'collect-binary.mjs', ...readdirSync(new URL('../checks/', import.meta.url)).map((f) => `checks/${f}`)];
const global = new RegExp(BANNED_WORDS.source, 'gi');
let failed = 0;
for (const file of files) {
  readFileSync(new URL(`../${file}`, import.meta.url), 'utf8').split('\n').forEach((line, i) => {
    if (line.trim().startsWith('//')) return;
    for (const m of line.matchAll(global)) { failed++; console.log(`FAIL ${file}:${i + 1} uses "${m[0]}"`); }
  });
}
console.log(failed ? `\n${failed} banned word(s) in check text` : 'No banned words in check text');
process.exitCode = failed ? 1 : 0;
