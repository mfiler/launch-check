// A Model Context Protocol server over stdio, so AI coding agents can run Launch Check and act on the fix list.
// Start it with "launch-check mcp" (or "node mcp.mjs"). Messages are JSON-RPC 2.0, one per line.
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { join, resolve } from 'node:path';
import { appChecks, DISCLAIMER, JURISDICTIONS, parseRegions, scanCombined, scanProject, scanWebsite, STORES, websiteChecks } from './engine.mjs';
import { describe, diffReports, isBad, runFolderName } from './changes.mjs';
import { HOME } from './home.mjs';
import { renderFixList, renderSiteReport, ruleList } from './report.mjs';

const VERSION = JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8')).version;
const SCANS = join(HOME, 'mcp-scans');

// stdout carries only protocol messages; anything else a scan prints goes to stderr.
const send = (msg) => process.stdout.write(`${JSON.stringify(msg)}\n`);
console.log = (...a) => console.error(...a);

const REGIONS = {
  type: 'string',
  description: `Where the users live, comma-separated: ${Object.keys(JURISDICTIONS).join(', ')}, or "all". Default US,US-CA. `
    + 'Regions decide which checks run and which laws each finding cites; a check with no rule for the chosen regions is skipped. '
    + 'US: ADA, FTC Act, COPPA, state opt-out laws. US-CA: CCPA/CPRA, CalOPPA, California wiretap and auto-renewal laws. '
    + 'UK: UK GDPR, PECR, Equality Act, DMCC Act. EU: GDPR, ePrivacy consent, Consumer Rights Directive, Accessibility Act, AI Act. '
    + 'CA: CASL, Ontario AODA. CA-QC: Law 25, Charter of the French language. AU: Privacy Act, Consumer Law, Spam Act. BR: LGPD, Consumer Defense Code. '
    + 'Call list_rules to see every check for a region. App scans always add App Store and Google Play rules.',
};
const SAVED = 'The result is saved in Launch Check\'s own folder (~/.launch-check/mcp-scans) under a scan id, for get_report and compare_scans. Nothing else is written.';
const FAILS = 'A missing path or a bad region comes back as a tool error. A site that blocks the scanner gives a report whose items say "Not checked" instead of passing.';

const TOOLS = [
  {
    name: 'scan_project',
    title: 'Scan a project or built app',
    description: 'Scan an app or web project folder (or a built .ipa, .apk or .aab file) for privacy, security, money-leak, accessibility, consumer-law and App Store / Google Play problems. '
      + 'Use this when you have the code. Add url to also scan the project\'s live site in the same report; use scan_website instead when you only have an address. '
      + `Returns a fix list: each problem with the files and lines involved, the fix and the rule, then the scan id. Reads files only and never runs the project; with url it also visits the site like scan_website. ${SAVED} `
      + `Takes from a few seconds to a few minutes. No account or API key. ${FAILS} Not legal advice.`,
    annotations: { title: 'Scan a project or built app', readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Absolute path to the project folder, or to a built .ipa, .apk or .aab file.' },
        url: { type: 'string', description: 'Optional. The project\'s live website, to scan in the same report. Each finding then says whether it came from the code or the site.' },
        regions: REGIONS,
      },
      required: ['path'],
    },
  },
  {
    name: 'scan_website',
    title: 'Scan a live website',
    description: 'Scan a live website in Google Chrome for tracking before consent, cookie banners that do not honour "reject", security exposures, accessibility failures and consumer-law problems. '
      + 'Use this when you only have the address, or the code is not on this machine; use scan_project when you have the code. '
      + `Returns a fix list and the scan id. Makes only ordinary page visits and single GET requests: it never submits forms or signs in. ${SAVED} `
      + `Takes about a minute. No account or API key. ${FAILS} Not legal advice.`,
    annotations: { title: 'Scan a live website', readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: { url: { type: 'string', description: 'The website address, e.g. https://example.com. https:// is added if the scheme is missing.' }, regions: REGIONS },
      required: ['url'],
    },
  },
  {
    name: 'list_rules',
    title: 'List checks and the rules they cite',
    description: 'List Launch Check\'s checks and the law or store rule each one cites, without scanning anything. '
      + 'Use it to see what a scan will cover for a region before scanning, or to look up a check id from a fix list. '
      + 'With no filters it returns a summary: how many checks there are per area and per region. Add any filter to list the matching checks, up to 150. Read-only and instant.',
    annotations: { title: 'List checks and the rules they cite', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: {
        region: { type: 'string', description: `Only checks with a rule for this region: ${[...Object.keys(JURISDICTIONS), ...Object.keys(STORES)].join(', ')}.` },
        area: { type: 'string', description: 'Only checks in this area, e.g. "Security", "Cookies and consent", "Accessibility". Case is ignored; part of a name matches.' },
        scan: { type: 'string', enum: ['website', 'app'], description: 'Only checks that run in website scans, or only in app (project) scans.' },
        search: { type: 'string', description: 'Only checks whose id, title, fix or law contains this text, case ignored. Use a check id from a fix list to look it up.' },
      },
    },
  },
  {
    name: 'get_report',
    title: 'Get a saved scan',
    description: 'Get a scan that scan_project or scan_website saved, without scanning again. '
      + 'With no scan_id it lists saved scans, newest first, with their ids, targets, dates and counts. '
      + 'format "fix_list" (default) returns the Markdown fix list; "summary" returns the counts and the titles of the problems; "html" writes the full HTML report, for a person to read or print, to ~/.launch-check/mcp-scans/<scan_id>.html and returns that path. '
      + 'Changes nothing apart from writing that HTML file. An unknown scan_id comes back as a tool error.',
    annotations: { title: 'Get a saved scan', readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: {
        scan_id: { type: 'string', description: 'The scan id printed at the end of a scan. Leave out to list saved scans.' },
        format: { type: 'string', enum: ['fix_list', 'summary', 'html'], description: 'What to return. Default fix_list.' },
      },
    },
  },
  {
    name: 'compare_scans',
    title: 'Compare two scans',
    description: 'Say what changed between two saved scans of the same site or project: checks that got worse or better, and things the scan newly saw or stopped seeing. '
      + 'Use it after fixing items and scanning again, to confirm the fixes and catch anything new. '
      + 'With only after (or nothing), it compares that scan (default: the newest) with the previous scan of the same target. Read-only. '
      + 'Comparing scans of different targets, or a target with only one scan, comes back as a tool error.',
    annotations: { title: 'Compare two scans', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: {
        before: { type: 'string', description: 'Scan id of the earlier scan. Default: the scan of the same target just before "after".' },
        after: { type: 'string', description: 'Scan id of the later scan. Default: the newest saved scan.' },
      },
    },
  },
];

const toolError = (message) => Object.assign(new Error(message), { toolError: true });

// Saved scans: <SCANS>/<scan id>.json holding { target, report }. Ids are UTC times, so name order is time order.
function saveScan(target, report) {
  mkdirSync(SCANS, { recursive: true });
  let id = runFolderName();
  while (existsSync(join(SCANS, `${id}.json`))) id += 'b';
  writeFileSync(join(SCANS, `${id}.json`), JSON.stringify({ target, report }));
  return id;
}
const savedIds = () => (existsSync(SCANS) ? readdirSync(SCANS).filter((f) => /^\d{4}-.*\.json$/.test(f)).map((f) => f.slice(0, -5)).sort() : []);
function loadScan(id) {
  if (!/^[\w-]+$/.test(id ?? '') || !existsSync(join(SCANS, `${id}.json`))) throw toolError(`No saved scan with id "${id}". Call get_report with no scan_id to list saved scans.`);
  return { id, ...JSON.parse(readFileSync(join(SCANS, `${id}.json`), 'utf8')) };
}
const countLine = (c) => `${c.fail} to fix, ${c.warn} to review, ${c.manual} for the owner, ${c.pass} with no issue found`;
const nextSteps = (id) => `\n---\n\nScan id: \`${id}\`. After fixing, scan again and call compare_scans to confirm what changed. get_report with this id returns this scan again, or an HTML report for a person.\n`;
const withScheme = (url) => (/^https?:\/\//i.test(url) ? url : `https://${url}`);

async function scan(name, args) {
  let regions;
  try { regions = parseRegions(args.regions); } catch (e) { throw toolError(e.message); }
  if (name === 'scan_project') {
    if (!args.path) throw toolError('path is required: the absolute path to the project folder or built app file.');
    const path = resolve(args.path);
    if (!existsSync(path)) throw toolError(`Nothing found at ${path}. Give the absolute path to the project folder or built app file.`);
    const report = args.url ? await scanCombined(path, withScheme(args.url), regions) : await scanProject(path, regions);
    return { target: args.url ? `${path} + ${report.url}` : path, report };
  }
  if (!args.url) throw toolError('url is required, e.g. https://example.com');
  const report = await scanWebsite(withScheme(args.url), regions);
  return { target: report.url, report };
}

function listRules({ region, area, scan: kind, search } = {}) {
  const byId = new Map();
  for (const [k, checks] of [['website', websiteChecks], ['app', appChecks]]) {
    for (const c of checks) {
      const row = byId.get(c.id) ?? { c, kinds: [] };
      row.kinds.push(k);
      byId.set(c.id, row);
    }
  }
  const all = [...byId.values()];
  const regions = [...Object.keys(JURISDICTIONS), ...Object.keys(STORES)];
  if (region && !regions.includes(region)) throw toolError(`Unknown region "${region}". Choose from: ${regions.join(', ')}.`);
  if (!region && !area && !kind && !search) {
    const tally = (key) => Object.entries(all.reduce((m, r) => { for (const v of key(r)) m[v] = (m[v] ?? 0) + 1; return m; }, {}))
      .sort((a, b) => b[1] - a[1]).map(([k, n]) => `- ${k}: ${n}`).join('\n');
    const inScans = (k) => all.filter((r) => r.kinds.includes(k)).length;
    return `# Launch Check checks\n\n${all.length} checks: ${inScans('website')} run in website scans, ${inScans('app')} in app scans.\n\n## By area\n\n${tally((r) => [r.c.area])}\n\n## By region (a check can cite rules in several)\n\n${tally((r) => [...new Set(r.c.rules.map((x) => (x.region === 'ALL' ? 'Everywhere' : x.region)))])}\n\nCall list_rules with region, area, scan or search to list the checks themselves.\n`;
  }
  const needle = search?.toLowerCase();
  const hits = all.filter(({ c, kinds }) => (!region || c.rules.some((x) => x.region === region || x.region === 'ALL'))
    && (!area || c.area.toLowerCase().includes(area.toLowerCase()))
    && (!kind || kinds.includes(kind))
    && (!needle || [c.id, c.title, c.fix, ...c.rules.map((x) => `${x.law} ${x.cite}`)].join(' ').toLowerCase().includes(needle)));
  if (!hits.length) return 'No checks match those filters. Call list_rules with no filters to see the areas and regions.';
  const shown = hits.slice(0, 150).map(({ c, kinds }) => {
    const rules = region ? c.rules.filter((x) => x.region === region || x.region === 'ALL') : c.rules;
    return `- \`${c.id}\` ${c.title} (${c.area}; ${kinds.join(' and ')} scans). Rule: ${ruleList(rules)}. Fix: ${c.fix}`;
  });
  return `# ${hits.length} matching check${hits.length === 1 ? '' : 's'}${hits.length > 150 ? ', first 150 shown; add a filter to narrow' : ''}\n\n${shown.join('\n')}\n`;
}

function getReport({ scan_id: id, format = 'fix_list' } = {}) {
  if (!['fix_list', 'summary', 'html'].includes(format)) throw toolError(`Unknown format "${format}". Use fix_list, summary or html.`);
  if (!id) {
    const ids = savedIds().reverse().slice(0, 50);
    if (!ids.length) return 'No saved scans yet. Run scan_project or scan_website first.';
    return `# Saved scans, newest first\n\n${ids.map((i) => { const s = loadScan(i); return `- \`${i}\` ${s.target}, ${s.report.scannedAt.slice(0, 10)}: ${countLine(s.report.counts)}`; }).join('\n')}\n`;
  }
  const { report, target } = loadScan(id);
  if (format === 'html') {
    const file = join(SCANS, `${id}.html`);
    writeFileSync(file, renderSiteReport(report, {}, DISCLAIMER, { fixList: renderFixList(report, DISCLAIMER) }));
    return `The HTML report for ${target} is at ${file}. Open it in a browser to read or print it.`;
  }
  if (format === 'summary') {
    const titles = (s) => report.results.filter((r) => r.status === s).map((r) => `- ${r.title} (\`${r.id}\`)`).join('\n') || '- none';
    return `# Scan \`${id}\`: ${target}\n\nScanned ${report.scannedAt.slice(0, 10)}. ${countLine(report.counts)}.\n\n## Fix\n\n${titles('fail')}\n\n## Review\n\n${titles('warn')}\n`;
  }
  return renderFixList(report, DISCLAIMER) + nextSteps(id);
}

function compareScans({ before, after } = {}) {
  const ids = savedIds();
  if (!ids.length) throw toolError('No saved scans yet. Run scan_project or scan_website first.');
  const later = loadScan(after ?? ids.at(-1));
  let earlier;
  if (before) earlier = loadScan(before);
  else {
    const prev = ids.filter((i) => i < later.id).reverse().find((i) => loadScan(i).target === later.target);
    if (!prev) throw toolError(`Scan ${later.id} (${later.target}) is the only saved scan of that target. Scan it again after making changes, then compare.`);
    earlier = loadScan(prev);
  }
  if (earlier.target !== later.target) throw toolError(`These scans are of different targets (${earlier.target} and ${later.target}). Compare two scans of the same site or project.`);
  const changes = diffReports(earlier.report, later.report);
  const head = `# Changes in ${later.target}\n\nFrom scan \`${earlier.id}\` (${countLine(earlier.report.counts)})\nto scan \`${later.id}\` (${countLine(later.report.counts)}).\n`;
  if (!changes.length) return `${head}\nNo check changed status and nothing new was seen.\n`;
  const bad = changes.filter(isBad);
  const good = changes.filter((c) => !isBad(c));
  const list = (cs) => cs.map((c) => `- ${describe(c)}`).join('\n');
  return `${head}\n${bad.length ? `## Needs attention (${bad.length})\n\n${list(bad)}\n\n` : ''}${good.length ? `## Improved or informational (${good.length})\n\n${list(good)}\n` : ''}`;
}

async function callTool(name, args = {}) {
  switch (name) {
    case 'scan_project':
    case 'scan_website': {
      const { target, report } = await scan(name, args);
      return renderFixList(report, DISCLAIMER) + nextSteps(saveScan(target, report));
    }
    case 'list_rules': return listRules(args);
    case 'get_report': return getReport(args);
    case 'compare_scans': return compareScans(args);
    default: throw Object.assign(new Error(`Unknown tool: ${name}`), { code: -32602 });
  }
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
        serverInfo: { name: 'launch-check', version: VERSION },
        instructions: 'Use scan_project on the user\'s project before launch (scan_website if you only have an address), then work through the returned fix list: Fix items first, then Review. Ask the owner the "Owner questions" instead of guessing. After fixing, scan again and call compare_scans. The results are not legal advice.',
      });
    case 'ping': return reply({});
    case 'tools/list': return reply({ tools: TOOLS });
    case 'tools/call':
      try {
        return reply({ content: [{ type: 'text', text: await callTool(params?.name, params?.arguments) }] });
      } catch (e) {
        if (e.code) return fail(e.code, e.message);
        const text = e.toolError ? e.message : `The scan stopped: ${e.message.split('\n')[0]}`;
        return reply({ content: [{ type: 'text', text }], isError: true });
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
