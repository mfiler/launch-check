// Talks to "launch-check mcp" the way an AI agent's MCP client does, and checks the answers.
import { spawn } from 'node:child_process';
import { cpSync, existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
// Saved scans go to a throwaway folder; the shared caches stay where they are.
const home = mkdtempSync(join(tmpdir(), 'launch-check-mcp-'));
if (existsSync(join(root, '.cache'))) cpSync(join(root, '.cache'), join(home, '.cache'), { recursive: true });
const server = spawn(process.execPath, ['cli.mjs', 'mcp'], { cwd: root, stdio: ['pipe', 'pipe', 'inherit'], env: { ...process.env, LAUNCH_CHECK_HOME: home } });
const waiting = new Map();
let buffer = '';
server.stdout.on('data', (d) => {
  buffer += d;
  for (let i; (i = buffer.indexOf('\n')) >= 0;) {
    const msg = JSON.parse(buffer.slice(0, i));
    buffer = buffer.slice(i + 1);
    waiting.get(msg.id)?.(msg);
  }
});
let next = 1;
const call = (method, params) => new Promise((done) => {
  const id = next++;
  waiting.set(id, done);
  server.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
});

let failed = 0;
const expect = (ok, what) => { console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}`); if (!ok) failed++; };

const init = await call('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } });
expect(init.result?.serverInfo?.name === 'launch-check' && init.result.capabilities.tools, 'initialize names the server and offers tools');
server.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);

const list = await call('tools/list', {});
const tools = list.result?.tools ?? [];
expect(tools.map((t) => t.name).join() === 'scan_project,scan_website,list_rules,get_report,compare_scans', 'tools/list offers the five tools');
expect(tools.every((t) => t.annotations && typeof t.annotations.readOnlyHint === 'boolean' && t.title), 'every tool has a title and annotations');
const text0 = (r) => r.result?.content?.[0]?.text ?? '';

const scan = await call('tools/call', { name: 'scan_project', arguments: { path: `${root}test/bad-app`, regions: 'US,US-CA' } });
const text = scan.result?.content?.[0]?.text ?? '';
expect(!scan.result?.isError && /^# Launch Check fix list: /.test(text), 'scan_project returns a fix list');
expect(/## Fix \(\d+\)/.test(text) && /Instructions for the AI agent/.test(text), 'the fix list has problems to fix and agent instructions');
const firstId = text.match(/Scan id: `([^`]+)`/)?.[1];
expect(!!firstId, 'the fix list ends with the scan id');

const summary = await call('tools/call', { name: 'list_rules', arguments: {} });
expect(/## By area/.test(text0(summary)) && /## By region/.test(text0(summary)), 'list_rules with no filters summarises areas and regions');
const quebec = await call('tools/call', { name: 'list_rules', arguments: { region: 'CA-QC', search: 'Law 25' } });
expect(/matching check/.test(text0(quebec)) && /Law 25/.test(text0(quebec)), 'list_rules filters by region and text');
const badRegion = await call('tools/call', { name: 'list_rules', arguments: { region: 'XX' } });
expect(badRegion.result?.isError, 'list_rules rejects an unknown region as a tool error');

const lonely = await call('tools/call', { name: 'compare_scans', arguments: {} });
expect(lonely.result?.isError && /only saved scan/.test(text0(lonely)), 'compare_scans with one scan explains it needs a second');
const again = await call('tools/call', { name: 'scan_project', arguments: { path: `${root}test/bad-app`, regions: 'US,US-CA' } });
const secondId = text0(again).match(/Scan id: `([^`]+)`/)?.[1];
const diff = await call('tools/call', { name: 'compare_scans', arguments: {} });
expect(!diff.result?.isError && text0(diff).includes(firstId) && text0(diff).includes(secondId), 'compare_scans compares the newest scan with the one before it');

const saved = await call('tools/call', { name: 'get_report', arguments: {} });
expect(text0(saved).includes(firstId) && text0(saved).includes(secondId), 'get_report with no id lists saved scans');
const again2 = await call('tools/call', { name: 'get_report', arguments: { scan_id: firstId } });
expect(/^# Launch Check fix list: /.test(text0(again2)), 'get_report returns a saved fix list');
const html = await call('tools/call', { name: 'get_report', arguments: { scan_id: firstId, format: 'html' } });
const htmlPath = text0(html).match(/ is at (\S+\.html)/)?.[1];
expect(htmlPath && existsSync(htmlPath), 'get_report html writes the report file');
const missing = await call('tools/call', { name: 'get_report', arguments: { scan_id: 'nope' } });
expect(missing.result?.isError && /No saved scan/.test(text0(missing)), 'an unknown scan id is a tool error');

const bad = await call('tools/call', { name: 'scan_project', arguments: { path: `${root}test/bad-app`, regions: 'XX' } });
expect(bad.result?.isError && /Unknown region/.test(bad.result.content[0].text), 'a bad region comes back as a tool error, not a crash');

const unknown = await call('nope', {});
expect(unknown.error?.code === -32601, 'an unknown method gets "method not found"');

server.kill();
rmSync(home, { recursive: true, force: true });
if (failed) { console.error(`${failed} MCP check(s) failed`); process.exit(1); }
console.log('All MCP checks passed');
