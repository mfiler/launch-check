// One site:   node scan.mjs <url> [--json report.json] [--regions US,US-CA,UK,EU,CA,CA-QC,AU,BR | all]
// An app:     node scan.mjs --project path/to/app-source [--html report.html]
// Code + site: node scan.mjs --project path/to/web-project --url https://example.com
//             node scan.mjs --project path/to/app.ipa (or .apk, .aab) reads the built app the stores review
// Many sites: node scan.mjs --sites sites.txt [--out reports] [--regions ...]
// Weekly re-scans: node scan.mjs --sites sites.txt --history history
//   writes history/<date_time>/ and lists what changed since the newest earlier folder.
// From another region: --proxy http://user:pass@host:port, or --from UK|EU|CA to use the proxy in
//   LAUNCH_CHECK_PROXY_UK, _EU or _CA. Only the browser visits go through the proxy.
// Client report options: --html report.html (one site; also writes report-fixes.md for an AI agent, or name it with --fixes), --agency "Agency name", --logo logo.png
//   sites.txt has one URL per line. Blank lines and lines starting with # are skipped.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { DISCLAIMER, parseRegions, proxyFor, regionName, scanCombined, scanProject, scanWebsite } from './engine.mjs';
import { describe, diffReports, isBad, loadPrevious, previousRunDir, runFolderName } from './changes.mjs';
import { loadBranding, renderFixList, renderIndex, renderSiteReport, ruleList } from './report.mjs';

const ICON = { fail: 'FAIL  ', warn: 'WARN  ', manual: 'CHECK ', pass: 'PASS  ', error: 'ERROR ' };

const args = process.argv.slice(2);
const flag = (name) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : null; };
const regions = parseRegions(flag('--regions'));
const wanted = regions.join(',');
const branding = loadBranding({ agency: flag('--agency'), logo: flag('--logo') });
const from = flag('--from');
let proxy = flag('--proxy');
try { if (from && !proxy) proxy = proxyFor(from); } catch (e) { console.error(e.message); process.exit(2); }
const scanOne = (url) => scanWebsite(url, regions, undefined, { proxy, from: from?.toUpperCase() });
const originNote = (report) => report.origin && report.origin !== 'direct'
  ? ` Scanned through the proxy ${report.origin}${report.from ? ` (${report.from})` : ''}, so results show what visitors there see. File, certificate and email-record checks ran from this computer.`
  : " Scanned from this computer's network. Many sites change cookies and banners by visitor location, so results are valid only for visitors where this computer is.";

const toJson = (report) => JSON.stringify({ disclaimer: DISCLAIMER, ...report }, null, 2);

function printReport(report) {
  console.log(`\nScan: ${report.url ?? report.name}  (${report.scannedAt.slice(0, 10)})`);
  console.log(DISCLAIMER);
  console.log(`Regions: ${regions.map(regionName).join(', ')}.${report.kind === 'website' ? originNote(report) : ''}\n`);
  const { fail, warn, manual, pass } = report.counts;
  console.log(`Summary: ${fail} to fix, ${warn} to review, ${manual} to check by hand, ${pass} with no issue found\n`);
  for (const s of report.stores ?? []) console.log(`${s.store}: ${s.total} known rejection reasons checked. ${s.noIssue} with no issue, ${s.problems} to fix or review, ${s.needPerson} need a person. This is a count, not a chance of approval.`);
  if (report.stores?.length) console.log('');
  for (const region of [...new Set(report.results.flatMap((r) => r.rules.map((x) => x.region)))]) {
    console.log(`== ${regionName(region)} ==`);
    for (const r of report.results.filter((x) => x.rules.some((y) => y.region === region))) {
      const laws = r.rules.filter((y) => y.region === region).map((y) => `${y.law} ${y.cite}`).join('; ');
      console.log(`  ${ICON[r.status]} ${r.source ? `(${r.source === 'code' ? 'code' : 'live site'}) ` : ''}${r.title}  [${laws}]`);
    }
    console.log('');
  }
  console.log('== Details ==');
  for (const r of report.results) {
    console.log(`  ${ICON[r.status]} ${r.title}\n         ${r.detail}`);
    if (r.status !== 'pass') console.log(`         Rule: ${ruleList(r.rules)}\n         ${r.status === 'manual' ? 'What to do' : 'How to fix'}: ${r.fix}`);
    for (const e of (r.evidence ?? []).slice(0, 8)) console.log(`         - ${e}`);
    if ((r.evidence?.length ?? 0) > 8) console.log(`         - ... ${r.evidence.length - 8} more in the JSON report`);
  }
}

const sitesFile = flag('--sites');
if (sitesFile) {
  // Batch mode: one JSON report per site, plus one summary table across all sites.
  const historyDir = flag('--history');
  const runName = runFolderName();
  const outDir = historyDir ? join(historyDir, runName) : flag('--out') ?? 'reports';
  const prevDir = historyDir ? previousRunDir(historyDir, runName) : null;
  mkdirSync(outDir, { recursive: true });
  if (historyDir) console.log(prevDir ? `Comparing with the previous run in ${prevDir}` : 'No earlier run in the history folder, so this run is the baseline.');
  const urls = readFileSync(sitesFile, 'utf8').split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
  const rows = [];
  for (const [i, url] of urls.entries()) {
    process.stdout.write(`[${i + 1}/${urls.length}] ${url} ... `);
    try {
      const report = await scanOne(url);
      const host = new URL(report.url).hostname;
      const previous = loadPrevious(prevDir, host);
      report.previousScanAt = previous?.scannedAt ?? null;
      report.changes = diffReports(previous, report);
      writeFileSync(join(outDir, `${host}.json`), toJson(report));
      writeFileSync(join(outDir, `${host}-fixes.md`), renderFixList(report, DISCLAIMER));
      writeFileSync(join(outDir, `${host}.html`), renderSiteReport(report, branding, DISCLAIMER, { fixList: `${host}-fixes.md` }));
      rows.push({ url, report, file: `${host}.html` });
      const news = prevDir ? (previous ? `, ${report.changes.length} change(s) since last run` : ', first scan of this site') : '';
      console.log((report.blocked ? 'blocked' : `${report.counts.fail} fail, ${report.counts.warn} warn`) + news);
    } catch (e) {
      // One broken site must not stop the other clients' scans.
      rows.push({ url, error: e.message.split('\n')[0] });
      console.log(`error: ${e.message.split('\n')[0]}`);
    }
  }

  const scopedChecks = rows.find((r) => r.report && !r.report.blocked)?.report.results ?? [];
  const statusOf = (row, id) => row.error ? 'error' : row.report.blocked ? 'blocked' : row.report.results.find((r) => r.id === id)?.status ?? '';
  const csv = [
    ['site', 'fail', 'warn', 'needs a person', 'pass', ...scopedChecks.map((c) => c.id)].join(','),
    ...rows.map((row) => [row.url, ...(row.error ? ['', '', '', ''] : ['fail', 'warn', 'manual', 'pass'].map((s) => row.report.counts[s])), ...scopedChecks.map((c) => statusOf(row, c.id))].join(',')),
  ].join('\n');
  writeFileSync(join(outDir, 'summary.csv'), csv + '\n');
  writeFileSync(join(outDir, 'index.html'), renderIndex(rows, branding, DISCLAIMER));

  console.log(`\n${DISCLAIMER}\nRegions: ${wanted}.\n`);
  const width = Math.max(...rows.map((r) => r.url.length));
  console.log(`${'site'.padEnd(width)}  ${scopedChecks.map((_, i) => `c${i + 1}`.padEnd(8)).join('')}`);
  for (const row of rows) console.log(`${row.url.padEnd(width)}  ${scopedChecks.map((c) => statusOf(row, c.id).padEnd(8)).join('')}`);
  console.log('');
  scopedChecks.forEach((c, i) => console.log(`  c${i + 1} = ${c.title}`));
  if (prevDir) {
    console.log(`\n== Changes since ${prevDir} ==`);
    const changed = rows.filter((r) => r.report?.changes.length);
    if (!changed.length) console.log('  Nothing changed.');
    for (const row of changed) {
      console.log(`  ${row.url}`);
      for (const c of row.report.changes) console.log(`    ${isBad(c) ? '!' : ' '} ${describe(c)}`);
    }
  }
  console.log(`\nWritten to ${outDir}/: index.html (open this first), one HTML and one JSON report per site, and summary.csv.`);
  process.exitCode = rows.some((r) => r.error || r.report.counts.fail || r.report.changes?.some(isBad)) ? 1 : 0;
} else {
  const project = flag('--project');
  const url = flag('--url') ?? (args[0]?.startsWith('--') ? null : args[0]);
  if (!url && !project) { console.error('Usage: node scan.mjs <url> [--json report.json] [--regions US,US-CA,UK,EU,CA,CA-QC,AU,BR | all]\n       node scan.mjs --project <app source folder | app.ipa | app.apk | app.aab> [--url https://the-live-site]\n       node scan.mjs --sites sites.txt [--out reports | --history history]'); process.exit(2); }
  const report = project && url ? await scanCombined(project, url, regions) : project ? await scanProject(project, regions) : await scanOne(url);
  printReport(report);
  const jsonPath = flag('--json');
  if (jsonPath) { writeFileSync(jsonPath, toJson(report)); console.log(`\nJSON report written to ${jsonPath}`); }
  const htmlPath = flag('--html');
  // The fix list goes next to the HTML report unless --fixes names another file.
  const fixesPath = flag('--fixes') ?? (htmlPath ? htmlPath.replace(/(\.html?)?$/i, '-fixes.md') : null);
  if (fixesPath) { writeFileSync(fixesPath, renderFixList(report, DISCLAIMER)); console.log(`Fix list for an AI agent written to ${fixesPath}`); }
  if (htmlPath) { writeFileSync(htmlPath, renderSiteReport(report, branding, DISCLAIMER, { fixList: fixesPath && relative(dirname(resolve(htmlPath)), resolve(fixesPath)) })); console.log(`Client report written to ${htmlPath}`); }
  process.exitCode = report.blocked ? 2 : report.counts.fail ? 1 : 0; // 2 = site blocked the scan, 1 = something failed
}
