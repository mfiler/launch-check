// Scans built app files end to end through scanProject: the existing app checks must read the evidence
// a built app provides, and every check that needs source code must say so instead of passing.
// Run: node test/binary.mjs
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { scanProject } from '../engine.mjs';
import { axml, dex, elf, xmlPlist, zip } from './binary-fixtures.mjs';

const dir = mkdtempSync(join(tmpdir(), 'bin-scan-'));
const REGIONS = ['US', 'US-CA', 'UK', 'EU'];
let failed = 0;
const expect = (label, ok, detail = '') => { if (!ok) failed++; console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}${ok ? '' : `: ${detail}`}`); };

try {
  const apkFile = join(dir, 'shop.apk');
  writeFileSync(apkFile, zip({
    'AndroidManifest.xml': axml({ name: 'manifest', attrs: { package: 'com.shop.app' }, children: [
      { name: 'uses-sdk', attrs: { minSdkVersion: 24, targetSdkVersion: 34 } },
      { name: 'uses-permission', attrs: { name: 'android.permission.ACCESS_BACKGROUND_LOCATION' } },
      { name: 'application', attrs: { debuggable: true }, children: [] },
    ] }),
    'classes.dex': dex(['com/shop/app/MainActivity', 'com/appsflyer/AppsFlyerLib']),
    'lib/arm64-v8a/libold.so': elf([0x1000]),
  }));
  const apk = await scanProject(apkFile, REGIONS);
  // Checks that need source code are listed once in notRun, with the reason, not among the results.
  const by = (r, id) => r.results.find((x) => x.id === id) ?? ((n) => n && { status: 'manual', ...n })((r.notRun ?? []).find((x) => x.id === id));
  expect('APK: name comes from the manifest package', apk.name === 'com.shop.app', apk.name);
  for (const [id, want] of Object.entries({ 'android-target-sdk': 'fail', 'android-permissions': 'warn', 'bin-android-debuggable': 'fail', 'bin-android-16kb-pages': 'fail', 'bin-tracking-sdk-permission': 'warn' })) {
    expect(`APK: ${id} is ${want}`, by(apk, id)?.status === want, `${by(apk, id)?.status}: ${by(apk, id)?.detail}`);
  }
  // code-install-scripts catches its own read errors, so this proves a swallowed source read still counts.
  for (const id of ['account-deletion', 'code-install-scripts']) expect(`APK: source-only ${id} is manual`, by(apk, id)?.status === 'manual', `${by(apk, id)?.status}: ${by(apk, id)?.detail}`);
  const source = by(apk, 'account-deletion');
  expect('APK: a source-only check is manual and says it read a built app', source?.status === 'manual' && /read a built app, not source code/.test(source.detail), `${source?.status}: ${source?.detail}`);
  const ios = by(apk, 'privacy-manifest');
  expect('APK: an iPhone-only check names the platform it could not read', ios?.status === 'manual' && /reads the iPhone app/.test(ios.detail), `${ios?.status}: ${ios?.detail}`);
  expect('APK: no check stopped with an error', !apk.results.some((r) => /stopped with an error/.test(r.detail)), apk.results.filter((r) => /stopped with an error/.test(r.detail)).map((r) => `${r.id}: ${r.detail}`).join('; '));
  expect('APK: no source-only check passes on missing source', apk.results.filter((r) => r.status === 'pass').every((r) => !/in the code|in this project|in the source/i.test(r.detail)), apk.results.filter((r) => r.status === 'pass' && /in the code|in this project|in the source/i.test(r.detail)).map((r) => `${r.id}: ${r.detail}`).join('; '));

  const ipaFile = join(dir, 'Shop.ipa');
  writeFileSync(ipaFile, zip({
    'Payload/Shop.app/Info.plist': xmlPlist({ CFBundleIdentifier: 'com.shop.app', CFBundleExecutable: 'Shop', CFBundleDisplayName: 'Shop', NSCameraUsageDescription: 'Take a photo of the item you are selling.', ITSAppUsesNonExemptEncryption: false }),
    'Payload/Shop.app/Shop': Buffer.from('\xcf\xfa\xed\xfe', 'latin1'),
  }));
  const ipa = await scanProject(ipaFile, REGIONS);
  for (const [id, want] of Object.entries({ 'privacy-manifest': 'warn', 'encryption-export': 'pass', 'bin-ios-development-profile': 'manual' })) {
    expect(`IPA: ${id} is ${want}`, by(ipa, id)?.status === want, `${by(ipa, id)?.status}: ${by(ipa, id)?.detail}`);
  }
  expect('IPA: no check stopped with an error', !ipa.results.some((r) => /stopped with an error/.test(r.detail)), ipa.results.filter((r) => /stopped with an error/.test(r.detail)).map((r) => `${r.id}: ${r.detail}`).join('; '));

  const src = await scanProject(join(import.meta.dirname, 'bad-app'), REGIONS);
  expect('Source folder: bin- checks are skipped', !src.results.some((r) => r.id.startsWith('bin-')));
} finally {
  rmSync(dir, { recursive: true, force: true });
}
console.log(failed ? `\n${failed} expectation(s) failed` : '\nAll built-app expectations met');
process.exitCode = failed ? 1 : 0;
