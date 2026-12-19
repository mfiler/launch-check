// A Model Context Protocol server over stdio, so AI coding agents can run Launch Check and act on the fix list.
// Start it with "launch-check mcp" (or "node mcp.mjs"). Messages are JSON-RPC 2.0, one per line.
import { createInterface } from 'node:readline';
import { resolve } from 'node:path';
import { DISCLAIMER, JURISDICTIONS, parseRegions, scanCombined, scanProject, scanWebsite } from './engine.mjs';
import { renderFixList } from './report.mjs';

// stdout carries only protocol messages; anything else a scan prints goes to stderr.
const send = (msg) => process.stdout.write(`${JSON.stringify(msg)}\n`);
console.log = (...a) => console.error(...a);

const REGIONS = {
  type: 'string',
  description: `Where the users live, comma-separated: ${Object.keys(JURISDICTIONS).join(', ')}, or "all". Default US,US-CA.`,
};
const TOOLS = [
  {
    name: 'scan_project',
    description: 'Scan an app or web project folder (or a built .ipa, .apk or .aab file) for privacy, security, money-leak, accessibility, consumer-law and App Store / Google Play problems. Optionally also scan its live website. Returns a fix list: each problem with the files and lines involved, the fix and the rule it relates to. Reads files only; never runs the project. Takes from a few seconds to a few minutes. Not legal advice.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Absolute path to the project folder or built app file.' },
        url: { type: 'string', description: 'Live website of this project, to scan as well (optional).' },
        regions: REGIONS,
      },
      required: ['path'],
    },
  },
  {
    name: 'scan_website',
    description: 'Scan a live website in Google Chrome for tracking before consent, cookie banners that do not honour "reject", security exposures, accessibility failures and consumer-law problems. Returns a fix list. Makes only ordinary page visits and single GET requests. Takes about a minute. Not legal advice.',
    inputSchema: {
      type: 'object',
      properties: { url: { type: 'string', description: 'The website address, e.g. https://example.com' }, regions: REGIONS },
      required: ['url'],
    },
  },
];

async function callTool(name, args = {}) {
  const regions = parseRegions(args.regions);
  const report = name === 'scan_project'
    ? (args.url ? await scanCombined(resolve(args.path), args.url, regions) : await scanProject(resolve(args.path), regions))
    : name === 'scan_website' ? await scanWebsite(args.url, regions) : null;
  if (!report) throw Object.assign(new Error(`Unknown tool: ${name}`), { code: -32602 });
  return renderFixList(report, DISCLAIMER);
}

async function handle(msg) {
  const { id, method, params } = msg;
  const reply = (result) => id !== undefined && send({ jsonrpc: '2.0', id, result });
  const fail = (code, message) => id !== undefined && send({ jsonrpc: '2.0', id, error: { code, message } });
  switch (method) {
    case 'initialize':
      return reply({
        protocolVersion: params?.protocolVersion ?? '2025-06-18',
        capabilities: { tools: {} },
        serverInfo: { name: 'launch-check', version: '0.1.0' },
        instructions: 'Use scan_project on the user\'s project before launch, then work through the returned fix list: Fix items first, then Review. Ask the owner the "Owner questions" instead of guessing. The results are not legal advice.',
      });
    case 'ping': return reply({});
    case 'tools/list': return reply({ tools: TOOLS });
    case 'tools/call':
      try {
        return reply({ content: [{ type: 'text', text: await callTool(params?.name, params?.arguments) }] });
      } catch (e) {
        if (e.code) return fail(e.code, e.message);
        return reply({ content: [{ type: 'text', text: `The scan stopped: ${e.message.split('\n')[0]}` }], isError: true });
      }
    default:
      if (method?.startsWith('notifications/')) return undefined;
      return fail(-32601, `Method not found: ${method}`);
  }
}

createInterface({ input: process.stdin }).on('line', (line) => {
  if (!line.trim()) return;
  let msg;
  try { msg = JSON.parse(line); } catch { return send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }); }
  handle(msg);
});
