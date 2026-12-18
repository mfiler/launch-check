// Checks the saved workspace and per-target history without a browser.
// Run: node test/workspace.mjs   (exit code 1 if anything fails)
import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { openWorkspace } from '../workspace.mjs';
import { isBad } from '../changes.mjs';
import { renderHistory, renderIndex, renderSiteReport } from '../report.mjs';

const dir = mkdtempSync(join(tmpdir(), 'workspace-test-'));
const app = fileURLToPath(new URL('./bad-app', import.meta.url));
const tests = {
  'clients and targets persist across reopen'() {
    const ws = openWorkspace(dir);
    const c = ws.addClient('  Acme   Compliance Co ');
    assert.equal(c.name, 'Acme Compliance Co');
    assert.deepEqual(c.regions, ['US', 'US-CA']);
    ws.addTarget(c.id, 'www.example.com');
    ws.addTarget(c.id, app);
    ws.updateClient(c.id, { name: 'Acme', regions: ['UK', 'EU'] });
    const again = openWorkspace(dir).client(c.id);
    assert.equal(again.name, 'Acme');
    assert.deepEqual(again.regions, ['UK', 'EU']);
    assert.deepEqual(again.targets.map((t) => [t.kind, t.value]), [['website', 'https://www.example.com/'], ['app', app]]);
    assert.equal(readdirSync(dir).filter((f) => f.endsWith('.tmp')).length, 0);
  },
  'bad input is refused with a plain sentence'() {
    const ws = openWorkspace(dir);
    const c = ws.addClient('Refusals');
    assert.throws(() => ws.addTarget(c.id, 'javascript:alert(1)'), /Only http and https/);
    assert.throws(() => ws.addTarget(c.id, 'file:///etc/passwd'), /Only http and https/);
    assert.throws(() => ws.addTarget(c.id, '/no/such/folder'), /does not exist/);
    ws.addTarget(c.id, 'https://example.org');
    assert.throws(() => ws.addTarget(c.id, 'example.org'), /already on/);
    assert.throws(() => ws.updateClient(c.id, { regions: [] }), /at least one region/);
    assert.throws(() => ws.updateClient(c.id, { regions: ['MARS'] }), /Unknown region/);
    assert.throws(() => ws.addClient('   '), /Type a name/);
    assert.throws(() => ws.setBranding({ logoDataUri: 'data:text/html;base64,PGI+' }), /PNG, JPG, SVG or WebP/);
    assert.throws(() => ws.setBranding({ logoDataUri: `data:image/png;base64,${Buffer.alloc(400_000).toString('base64')}` }), /smaller than/);
    assert.throws(() => ws.scans(c.id, '../../etc'), /Unknown client or target/);
  },
  'history diffs each scan against the previous one, for apps too'() {
    const ws = openWorkspace(dir);
    const c = ws.addClient('History');
    const t = ws.addTarget(c.id, app);
    const result = (status, evidence) => ({ id: 'secrets-in-repo', title: 'Secrets', status, evidence, rules: [], detail: '', fix: '' });
    const report = (at, status, evidence) => ({ kind: 'app', name: 'bad-app', framework: 'Expo', blocked: false, scannedAt: at, regions: ['US'], counts: { fail: 0, warn: 0, manual: 0, pass: 1 }, results: [result(status, evidence)] });
    const first = ws.recordScan(c.id, t.key, report('2026-12-18T10:00:00.000Z', 'pass', []));
    assert.equal(first.previousScanAt, null);
    assert.deepEqual(first.changes, []);
    const second = ws.recordScan(c.id, t.key, report('2026-12-18T11:00:00.000Z', 'fail', ['app/config.ts: Stripe live key']));
    assert.equal(second.previousScanAt, '2026-12-18T10:00:00.000Z');
    assert.deepEqual(second.changes.filter(isBad).map((x) => x.kind), ['worse', 'appeared']);
    assert.equal(ws.latest(c.id, t.key).scannedAt, '2026-12-18T11:00:00.000Z');
    assert.deepEqual(ws.scans(c.id, t.key).map((s) => s.stamp), ['2026-12-18T10-00-00-000Z', '2026-12-18T11-00-00-000Z']);
    // Removing and re-adding a target finds its history again.
    ws.removeTarget(c.id, t.key);
    assert.equal(ws.addTarget(c.id, app).key, t.key);
    assert.equal(ws.scans(c.id, t.key).length, 2);
    // Reports render with apps, history, and a client name that would trip the banned-word check.
    const branding = { agency: 'Best Compliance Agency' };
    assert.match(renderSiteReport(second, branding, 'x'), /Since the last scan/);
    assert.match(renderHistory('bad-app', ws.scans(c.id, t.key).map(({ report: r }) => ({ report: r, href: '#' })), branding, 'x'), /2 change\(s\) need attention/);
    assert.match(renderIndex([{ url: 'bad-app', report: second, file: '#' }], branding, 'x', { title: 'Compliance Corp' }), /Site or app/);
    ws.deleteClient(c.id);
    assert.equal(ws.scans(c.id, t.key).length, 0);
  },
};

let failed = 0;
for (const [name, fn] of Object.entries(tests)) {
  try { fn(); console.log(`ok   ${name}`); } catch (e) { failed++; console.log(`FAIL ${name}\n     ${e.message}`); }
}
rmSync(dir, { recursive: true, force: true });
console.log(failed ? `\n${failed} test(s) failed` : '\nAll workspace tests passed');
process.exitCode = failed ? 1 : 0;
