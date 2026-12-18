// Scans the deliberately broken app in test/bad-app and checks each problem is caught.
// Run: node test/run.mjs   (exit code 1 if any expectation fails)
import { fileURLToPath } from 'node:url';
import { cpSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { scanProject } from '../engine.mjs';

// The fake secret is written at test time, in a temporary copy, so the repository never holds
// a string in a live key format that secret scanners (such as GitHub push protection) would flag.
const dir = mkdtempSync(join(tmpdir(), 'bad-app-'));
cpSync(fileURLToPath(new URL('./bad-app', import.meta.url)), dir, { recursive: true });
const fakeKey = ['sk', 'live', 'FAKE'.repeat(6) + '00'].join('_');
writeFileSync(join(dir, 'app', 'config.ts'), `// Not a real key.\nexport const STRIPE = '${fakeKey}';\n`);

const expected = {
  'ios-permission-texts': 'warn',      // camera has no text, location text is generic
  'account-deletion': 'fail',          // sign-up without deletion
  'ugc-moderation': 'fail',            // chat without report or block
  'sign-in-with-apple': 'fail',        // Google login without Apple
  'tracking-permission': 'fail',       // Meta SDK without the tracking prompt
  'privacy-policy-in-app': 'fail',     // no privacy policy link
  'secrets-in-repo': 'fail',           // fake Stripe live key, written to app/config.ts at test time
  'backend-access-rules': 'fail',      // messages table without row level security
  'android-permissions': 'warn',       // background location and broad photo access
  'android-target-sdk': 'fail',        // android/app/build.gradle targets API 33
};
const report = await scanProject(dir, ['US', 'US-CA', 'UK', 'EU']);
rmSync(dir, { recursive: true, force: true });
let failed = 0;
for (const [id, want] of Object.entries(expected)) {
  const got = report.results.find((r) => r.id === id);
  const ok = got?.status === want;
  if (!ok) failed++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${id}: expected ${want}, got ${got?.status}${ok ? '' : ` (${got?.detail})`}`);
}
console.log(failed ? `\n${failed} expectation(s) failed` : '\nAll expectations met');
process.exitCode = failed ? 1 : 0;
