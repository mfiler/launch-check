// Talks to "launch-check mcp" the way an AI agent's MCP client does, and checks the answers.
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const server = spawn(process.execPath, ['cli.mjs', 'mcp'], { cwd: root, stdio: ['pipe', 'pipe', 'inherit'] });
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
expect(list.result?.tools?.map((t) => t.name).join() === 'scan_project,scan_website', 'tools/list offers scan_project and scan_website');

const scan = await call('tools/call', { name: 'scan_project', arguments: { path: `${root}test/bad-app`, regions: 'US,US-CA' } });
const text = scan.result?.content?.[0]?.text ?? '';
expect(!scan.result?.isError && /^# Launch Check fix list: /.test(text), 'scan_project returns a fix list');
expect(/## Fix \(\d+\)/.test(text) && /Instructions for the AI agent/.test(text), 'the fix list has problems to fix and agent instructions');

const bad = await call('tools/call', { name: 'scan_project', arguments: { path: `${root}test/bad-app`, regions: 'XX' } });
expect(bad.result?.isError && /Unknown region/.test(bad.result.content[0].text), 'a bad region comes back as a tool error, not a crash');

const unknown = await call('nope', {});
expect(unknown.error?.code === -32601, 'an unknown method gets "method not found"');

server.kill();
if (failed) { console.error(`${failed} MCP check(s) failed`); process.exit(1); }
console.log('All MCP checks passed');
