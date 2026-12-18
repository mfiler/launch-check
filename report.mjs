// Client-facing HTML reports: one page per site or app, an index page across many, and a scan history.
// Each page is a single self-contained file that prints cleanly to PDF.
import { readFileSync } from 'node:fs';
import { extname } from 'node:path';
import { describe, isBad } from './changes.mjs';
import { regionName } from './engine.mjs';

const regionList = (regions) => (Array.isArray(regions) ? regions : String(regions).split(',')).map(regionName).join(', ');

const LABEL = { fail: 'Fix', warn: 'Review', manual: 'Check by hand', pass: 'No issue found' };
const ORDER = ['fail', 'warn', 'manual', 'pass'];

// A report handed to a client must state findings, never a verdict on the law.
// The disclaimer is the one place these words may appear, and it is added after this check.
export const BANNED_WORDS = /\b(compliant|compliance|non-compliant|legally|guarantee[sd]?|lawsuit-proof|certif(y|ied))\b/i;

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

export function loadBranding({ agency, logo }) {
  if (!logo) return { agency };
  const mime = { '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.svg': 'image/svg+xml', '.webp': 'image/webp' }[extname(logo).toLowerCase()];
  if (!mime) throw new Error(`Logo must be .png, .jpg, .svg or .webp: ${logo}`);
  return { agency, logoDataUri: `data:${mime};base64,${readFileSync(logo).toString('base64')}` };
}

// Names the agency typed (its own name, a client's name) are not findings, so the banned-word check skips them.
const owned = (text) => `<span class="owned">${esc(text)}</span>`;

const linkify = (text) => esc(text).replace(/(https?:\/\/[^\s<]+)/g, '<a href="$1">$1</a>');

function header(branding, heading, sub) {
  return `<header>
  <div class="brand">${branding.logoDataUri ? `<img src="${esc(branding.logoDataUri)}" alt="${esc(branding.agency || 'Agency logo')}">` : ''}${branding.agency ? `<span>Prepared by ${owned(branding.agency)}</span>` : ''}</div>
  <h1>${heading}</h1>
  <p class="sub">${sub}</p>
</header>`;
}

function page(title, body, disclaimer) {
  for (const text of [title, body]) {
    const hit = text.replace(/<span class="owned">[^<]*<\/span>/g, ' ').replace(/<[^>]+>/g, ' ').match(BANNED_WORDS);
    if (hit) throw new Error(`Report text uses "${hit[0]}". Client reports state findings, not verdicts. Reword the check.`);
  }
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title>
<style>${CSS}</style>
</head>
<body>
<main>
${body}
<aside class="notice" aria-label="Not legal advice"><h2>Not legal advice</h2><p>${esc(disclaimer)}</p></aside>
</main>
<script>addEventListener('beforeprint', () => document.querySelectorAll('details').forEach((d) => d.open = true));</script>
</body>
</html>
`;
}

export function renderSiteReport(report, branding, disclaimer) {
  const host = report.name;
  const isApp = report.kind === 'app';
  const date = report.scannedAt.slice(0, 10);
  const sorted = [...report.results].sort((a, b) => ORDER.indexOf(a.status) - ORDER.indexOf(b.status));
  const tiles = ORDER.map((s) => `<div class="tile ${s}"><span class="n">${report.counts[s]}</span><span>${LABEL[s]}</span></div>`).join('');

  const findings = sorted.map((r) => `<article class="finding ${r.status}">
  <div class="head"><span class="chip ${r.status}">${LABEL[r.status]}</span><h3>${esc(r.title)}</h3></div>
  <p>${esc(r.detail)}</p>
  ${r.status === 'pass' ? '' : `<p class="fix"><strong>What to do.</strong> ${esc(r.fix)}</p>`}
  <p class="laws">Relates to: ${r.rules.map((x) => `${esc(x.law)}, ${esc(x.cite)}`).join('; ')}</p>
  ${r.evidence?.length ? `<details><summary>What the scan saw (${r.evidence.length})</summary><ul>${r.evidence.map((e) => `<li>${linkify(e)}</li>`).join('')}</ul></details>` : ''}
</article>`).join('\n');

  const what = isApp ? `${esc(host)} app (${esc(report.framework)} project)` : `<a href="${esc(report.url)}">${esc(host)}</a>${report.platform ? ` · built on ${esc(report.platform)}` : ''}`;
  const body = `${header(branding, isApp ? 'App privacy and store-review findings' : 'Website privacy and accessibility findings', `${what} · scanned ${date} · ${esc(regionList(report.regions))}${isApp ? ', App Store, Google Play' : ''}`)}
${report.blocked ? `<p class="blocked">The site blocked the automated scan (HTTP ${esc(report.httpStatus)}), so nothing below was checked. Rerun the scan from a different network, or check these items by hand.</p>` : ''}
<section aria-label="Summary" class="tiles">${tiles}</section>
${changesSection(report)}
<p class="where">${isApp ? 'The scan read the app’s source code and settings. It did not run the app, so anything decided at run time, such as what a server sends, needs a person to confirm.' : 'The scan opened the site four times from one location: as a visitor who clicks nothing, with the Global Privacy Control signal on, as a visitor who clicks “reject all”, and on the privacy policy page. It checked accessibility on the home page and up to three more pages. Many sites show different banners and trackers depending on where the visitor is, so results apply to visitors where the scan ran.'}</p>
<section aria-label="Findings">
<h2>Findings</h2>
${findings}
</section>`;
  return page(`Findings for ${esc(host)}, ${date}`, body, disclaimer);
}

function changesSection(report) {
  if (!report.previousScanAt) return '';
  const since = report.previousScanAt.slice(0, 10);
  if (!report.changes.length) return `<p class="where">No changes since the last scan on ${since}.</p>`;
  const sorted = [...report.changes].sort((a, b) => isBad(b) - isBad(a));
  return `<section aria-label="Changes" class="changes"><h2>Since the last scan on ${since}</h2><ul>${sorted.map((c) => `<li class="${isBad(c) ? 'bad' : 'good'}"><span class="chip ${isBad(c) ? 'fail' : 'pass'}">${isBad(c) ? 'Attention' : 'Update'}</span> ${esc(describe(c))}</li>`).join('')}</ul></section>`;
}

// rows: [{ url, report, file } | { url, error }]. url is the row's label, file the link to its report.
// title, when given, is a name the agency chose (a client's name) and heads the page.
export function renderIndex(rows, branding, disclaimer, { title } = {}) {
  const date = new Date().toISOString().slice(0, 10);
  const hasApps = rows.some((r) => r.report?.kind === 'app');
  const noun = hasApps ? 'site(s) and app(s)' : 'site(s)';
  const trs = rows.map((row) => {
    if (row.error) return `<tr><th scope="row">${esc(row.url)}</th><td colspan="4">Could not reach the site (${esc(row.error.replace(/^page\.goto: /, '').split(' at ')[0])})</td></tr>`;
    const { report, file } = row;
    if (report.blocked) return `<tr><th scope="row"><a href="${esc(file)}">${esc(row.url)}</a></th><td colspan="4">Blocked the scan</td></tr>`;
    return `<tr><th scope="row"><a href="${esc(file)}">${esc(row.url)}</a></th>${ORDER.map((s) => `<td class="${report.counts[s] && s !== 'pass' ? s : ''}">${report.counts[s]}</td>`).join('')}</tr>`;
  }).join('\n');
  const heading = title ? `Findings for ${owned(title)}` : hasApps ? 'Findings across sites and apps' : 'Website findings across sites';
  const body = `${header(branding, heading, `${rows.length} ${noun} · ${title ? 'latest scans as of' : 'scanned'} ${date} · ${esc(regionList(rows.find((r) => r.report)?.report.regions ?? ''))}`)}
${indexChanges(rows)}
<section aria-label="${hasApps ? 'Sites and apps' : 'Sites'}">
<table>
<thead><tr><th scope="col">${hasApps ? 'Site or app' : 'Site'}</th>${ORDER.map((s) => `<th scope="col">${LABEL[s]}</th>`).join('')}</tr></thead>
<tbody>
${trs}
</tbody>
</table>
</section>`;
  return page(`${title ? 'Client' : hasApps ? 'Site and app' : 'Website'} findings, ${date}`, body, disclaimer);
}

// Every scan of one site or app, newest first, with what changed each time.
// scans: [{ report, href }] oldest first, as listScans returns them.
export function renderHistory(label, scans, branding, disclaimer) {
  const items = [...scans].reverse().map(({ report, href }) => {
    const bad = (report.changes ?? []).filter(isBad);
    const counts = report.blocked ? 'Blocked the scan' : `${report.counts.fail} to fix, ${report.counts.warn} to review, ${report.counts.manual} to check by hand, ${report.counts.pass} with no issue`;
    const news = !report.previousScanAt ? '<p class="where">First scan. Later scans are compared with this one.</p>'
      : !report.changes.length ? '<p class="where">Nothing changed since the scan before.</p>'
      : `<ul>${[...report.changes].sort((a, b) => isBad(b) - isBad(a)).map((c) => `<li class="${isBad(c) ? 'bad' : 'good'}"><span class="chip ${isBad(c) ? 'fail' : 'pass'}">${isBad(c) ? 'Attention' : 'Update'}</span> ${esc(describe(c))}</li>`).join('')}</ul>`;
    return `<article class="changes">
  <h2><a href="${esc(href)}">Scan of ${esc(report.scannedAt.slice(0, 16).replace('T', ' at '))} UTC</a>${bad.length ? ` <span class="chip fail">${bad.length} change(s) need attention</span>` : ''}</h2>
  <p>${counts}</p>
  ${news}
</article>`;
  }).join('\n');
  const body = `${header(branding, `Scan history for ${owned(label)}`, `${scans.length} scan(s), newest first`)}
${items || '<p class="where">No scans yet.</p>'}`;
  return page('Scan history', body, disclaimer);
}

// Agencies open the index first, so it lists every change that needs attention across all sites.
function indexChanges(rows) {
  const compared = rows.filter((r) => r.report?.previousScanAt);
  if (!compared.length) return '';
  const bad = compared.flatMap((r) => r.report.changes.filter(isBad).map((c) => ({ row: r, c })));
  if (!bad.length) return `<p class="where">No site got worse since the last scan.</p>`;
  return `<section aria-label="Needs attention" class="changes"><h2>Needs attention since the last scan</h2><ul>${bad.map(({ row, c }) => `<li class="bad"><a href="${esc(row.file)}">${esc(row.report.name)}</a>. ${esc(describe(c))}</li>`).join('')}</ul></section>`;
}

const CSS = `
:root { --ink: #1d2433; --muted: #5b6475; --line: #e3e6ec; --bg: #f7f8fa;
  --fail: #b42318; --fail-bg: #fef3f2; --warn: #93370d; --warn-bg: #fffaeb;
  --manual: #344054; --manual-bg: #eef1f5; --pass: #067647; --pass-bg: #ecfdf3; }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--ink); font: 16px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
main { max-width: 820px; margin: 0 auto; padding: 40px 24px 64px; }
header { border-bottom: 1px solid var(--line); padding-bottom: 20px; margin-bottom: 24px; }
.brand { display: flex; align-items: center; gap: 12px; color: var(--muted); font-size: 14px; min-height: 8px; }
.brand img { max-height: 40px; max-width: 180px; }
h1 { font-size: 28px; line-height: 1.2; margin: 16px 0 6px; }
h2 { font-size: 20px; margin: 32px 0 12px; }
h3 { font-size: 17px; margin: 0; }
.sub, .where, .laws { color: var(--muted); }
.sub { margin: 0; }
a { color: #1849a9; }
.tiles { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; }
.tile { background: #fff; border: 1px solid var(--line); border-top: 4px solid; border-radius: 8px; padding: 12px 14px; display: flex; flex-direction: column; font-size: 14px; }
.tile .n { font-size: 30px; font-weight: 700; line-height: 1.1; }
.tile.fail { border-top-color: var(--fail); } .tile.warn { border-top-color: #dc6803; }
.tile.manual { border-top-color: #667085; } .tile.pass { border-top-color: var(--pass); }
.where { font-size: 14px; margin: 16px 0 0; }
.finding { background: #fff; border: 1px solid var(--line); border-left: 4px solid; border-radius: 8px; padding: 16px 20px; margin-bottom: 12px; break-inside: avoid; }
.finding.fail { border-left-color: var(--fail); } .finding.warn { border-left-color: #dc6803; }
.finding.manual { border-left-color: #667085; } .finding.pass { border-left-color: var(--pass); }
.finding p { margin: 8px 0 0; }
.head { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.chip { font-size: 13px; font-weight: 600; padding: 2px 10px; border-radius: 999px; white-space: nowrap; }
.chip.fail { color: var(--fail); background: var(--fail-bg); } .chip.warn { color: var(--warn); background: var(--warn-bg); }
.chip.manual { color: var(--manual); background: var(--manual-bg); } .chip.pass { color: var(--pass); background: var(--pass-bg); }
.fix { background: var(--bg); border-radius: 6px; padding: 10px 12px; }
.laws { font-size: 13px; }
details { margin-top: 10px; font-size: 14px; }
summary { cursor: pointer; color: var(--muted); }
details ul { margin: 8px 0 0; padding-left: 20px; overflow-wrap: anywhere; }
.blocked { background: var(--warn-bg); color: var(--warn); border-radius: 8px; padding: 12px 16px; font-weight: 600; }
table { width: 100%; border-collapse: collapse; background: #fff; border: 1px solid var(--line); border-radius: 8px; font-size: 15px; }
th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--line); }
td { text-align: center; }
thead th { color: var(--muted); font-weight: 600; font-size: 13px; text-align: center; }
thead th:first-child { text-align: left; }
td.fail { color: var(--fail); font-weight: 700; } td.warn { color: var(--warn); font-weight: 700; } td.manual { color: var(--manual); font-weight: 700; }
.notice { margin-top: 40px; border-top: 1px solid var(--line); padding-top: 16px; color: var(--muted); font-size: 14px; }
.notice h2 { font-size: 15px; margin: 0 0 4px; color: var(--ink); }
.changes { background: #fff; border: 1px solid var(--line); border-radius: 8px; padding: 4px 20px 12px; margin: 20px 0; }
.changes h2 { font-size: 17px; margin: 14px 0 8px; }
.changes ul { list-style: none; margin: 0; padding: 0; }
.changes li { padding: 8px 0; border-top: 1px solid var(--line); overflow-wrap: anywhere; }
.changes li:first-child { border-top: 0; }
@media (max-width: 600px) { .tiles { grid-template-columns: repeat(2, 1fr); } }
@media print { body { background: #fff; } main { padding: 0; } .finding, .tile, table { border-color: #ccc; } summary { display: none; } }
`;
