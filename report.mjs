// Client-facing HTML reports: one page per site or app, an index page across many, and a scan history.
// Each page is a single self-contained file that prints cleanly to PDF.
import { readFileSync } from 'node:fs';
import { extname } from 'node:path';
import { describe, isBad } from './changes.mjs';
import { regionName } from './engine.mjs';

// Short place names for reports. The web page's longer labels explain the US option; a report does not need to.
const SHORT = { US: 'United States', 'US-CA': 'California', UK: 'United Kingdom', EU: 'European Union', CA: 'Canada', 'CA-QC': 'Quebec', AU: 'Australia', BR: 'Brazil' };
const shortName = (code) => SHORT[code] ?? regionName(code);
const regionList = (regions) => (Array.isArray(regions) ? regions : String(regions).split(',')).map(shortName).join(', ');

const LABEL = { fail: 'Fix', warn: 'Review', manual: 'Check by hand', pass: 'No issue found' };
const ORDER = ['fail', 'warn', 'manual', 'pass'];
const FOUND = { fail: 'What is wrong.', warn: 'What is wrong.', manual: 'What the scan could not settle.' };
export const ruleList = (rules) => rules.map((x) => `${x.law}, ${x.cite}${x.region === 'ALL' || x.region in { 'App Store': 1, 'Google Play': 1 } ? '' : ` (${shortName(x.region)})`}`).join('; ');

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
  ${sub ? `<p class="sub">${sub}</p>` : ''}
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
<script>addEventListener('beforeprint', () => document.querySelectorAll('details:not(.pass-list)').forEach((d) => d.open = true));</script>
</body>
</html>
`;
}

// Findings read like an audit: by severity, then by the places whose rules they concern.
const SECTION = {
  fail: ['Fix', 'Clear problems with a rule listed below each one.'],
  warn: ['Review', 'Likely problems, or guidance not followed. Each needs a decision.'],
  manual: ['Check by hand', 'Items the scan could not settle. A person needs to look.'],
  pass: ['No issue found', 'The automated check found nothing. That is not proof the rule is met.'],
};
const PLACE_ORDER = ['US', 'US-CA', 'UK', 'EU', 'CA', 'CA-QC', 'AU', 'BR', 'App Store', 'Google Play', 'ALL'];
const placesOf = (r) => [...new Set(r.rules.map((x) => x.region))].sort((a, b) => PLACE_ORDER.indexOf(a) - PLACE_ORDER.indexOf(b));
const andList = (xs) => (xs.length < 2 ? xs.join('') : `${xs.slice(0, -1).join(', ')} and ${xs.at(-1)}`);
const placeName = (codes) => (codes.includes('ALL') ? 'All regions' : andList(codes.map((c) => (c === 'App Store' || c === 'Google Play' ? c : shortName(c)))));
const SOURCE = { code: 'Code', site: 'Live site' };
const SHOWN = 3;

// Law names only, without section numbers; the fix list carries the full citations.
function lawNames(rules) {
  const names = [...new Set(rules.map((x) => x.law.replace(/\s*\(.*$/, '')))];
  return names.length > SHOWN ? `${names.slice(0, SHOWN).join('; ')} and ${names.length - SHOWN} more` : names.join('; ');
}

function findingView(r, n) {
  const ev = r.evidence ?? [];
  const where = ev.length ? `<ul class="ev">${ev.slice(0, SHOWN).map((e) => `<li>${linkify(e)}</li>`).join('')}${ev.length > SHOWN ? `<li class="more">and ${ev.length - SHOWN} more in the fix list</li>` : ''}</ul>` : '';
  return `<article class="finding" id="finding-${n}" aria-labelledby="finding-${n}-title">
  <h4 id="finding-${n}-title"><span class="num">${n}.</span> ${esc(r.title)}</h4>
  <p class="laws">${r.source ? `${SOURCE[r.source]} · ` : ''}${esc(placeName(placesOf(r)))} · ${esc(lawNames(r.rules))}</p>
  <p><strong>Problem:</strong> ${esc(r.detail)}</p>
  <p><strong>Fix:</strong> ${esc(r.fix)}</p>
  ${where}
</article>`;
}

const manualView = (r) => `<li><strong>${esc(r.title)}.</strong> ${esc(r.fix)}</li>`;
const passView = (r) => `<li>${r.source ? `${SOURCE[r.source]}: ` : ''}${esc(r.title)}</li>`;

// Passed checks as counts per area; the titles sit behind a click and are left out of print.
function passSummary(results) {
  const areas = new Map();
  for (const r of results) areas.set(r.area, (areas.get(r.area) ?? 0) + 1);
  const counts = [...areas].sort((a, b) => b[1] - a[1]).map(([area, n]) => `${esc(area)} ${n}`).join(' · ');
  return `<p class="laws">${counts}</p>
<details class="pass-list"><summary>Show all ${results.length}</summary><ul class="passes">${results.map(passView).join('')}</ul></details>`;
}

export function renderSiteReport(report, branding, disclaimer, { fixList } = {}) {
  const host = report.name;
  const isApp = report.kind === 'app';
  const isCombined = report.kind === 'combined';
  const hasStores = isApp || (isCombined && report.stores?.length);
  const date = report.scannedAt.slice(0, 10);
  let n = 0;
  const sections = ORDER.filter((s) => report.counts[s]).map((s) => {
    const results = report.results.filter((r) => r.status === s);
    const groups = s === 'pass' ? passSummary(results)
      : s === 'manual' ? `<ul class="manual-list">${results.map(manualView).join('')}</ul>`
      : results.map((r) => findingView(r, ++n)).join('\n');
    return `<section class="severity ${s}" id="${s}" aria-labelledby="${s}-title">
<h2 id="${s}-title">${SECTION[s][0]} <span class="count">(${results.length})</span></h2>
<p class="where">${SECTION[s][1]}</p>
${groups}
</section>`;
  }).join('\n');

  const summary = `<table class="summary">
<caption>Summary of findings</caption>
<thead><tr><th scope="col">Result</th><th scope="col">Findings</th><th scope="col">Meaning</th></tr></thead>
<tbody>${ORDER.map((s) => `<tr><th scope="row">${report.counts[s] ? `<a href="#${s}">${SECTION[s][0]}</a>` : SECTION[s][0]}</th><td class="${report.counts[s] && s !== 'pass' ? s : ''}">${report.counts[s]}</td><td>${SECTION[s][1]}</td></tr>`).join('')}</tbody>
</table>`;

  const project = `${esc(host)} (${esc(report.framework === 'Unknown' ? 'web' : report.framework)} project)`;
  const site = `<a href="${esc(report.url)}">${esc(isCombined ? new URL(report.url).hostname : host)}</a>`;
  const facts = `<dl class="facts">
  ${isApp ? `<dt>App</dt><dd>${project}</dd>` : isCombined ? `<dt>Code</dt><dd>${project}</dd><dt>Website</dt><dd>${site}</dd>` : `<dt>Website</dt><dd>${site}</dd>`}
  <dt>Scanned</dt><dd>${date}</dd>
  <dt>Rules for</dt><dd>${esc(regionList(report.regions))}${hasStores ? ', App Store, Google Play' : ''}</dd>
  ${!isApp && report.origin ? `<dt>Scanned from</dt><dd>${report.origin === 'direct' ? 'This computer’s network' : `Proxy ${esc(report.origin)}${report.from ? ` (${esc(report.from)})` : ''}`}</dd>` : ''}
  ${!isApp && report.platform ? `<dt>Runs on</dt><dd>${esc(report.platform)}</dd>` : ''}
</dl>`;
  const CODE_HOW = 'The scan read the source code and settings. It did not run the code, so anything decided at run time, such as what a server sends, needs a person to confirm.';
  const SITE_HOW = 'The scan opened the site four times from one location: as a visitor who clicks nothing, with the Global Privacy Control signal on, as a visitor who clicks “reject all”, and on the privacy policy page. It checked accessibility on the home page and up to three more pages. Many sites show different banners and trackers depending on where the visitor is, so results apply to visitors where the scan ran.';
  const heading = isApp ? 'App launch check: privacy, security, store rules and law'
    : isCombined ? 'Launch check of the code and the live site: privacy, security, accessibility and law'
    : 'Website launch check: privacy, security, accessibility and law';
  const blockedNote = report.blocked ? `<p class="blocked">The site blocked the automated scan (HTTP ${esc(report.httpStatus)}), so nothing below was checked. Rerun the scan from a different network, or check these items by hand.</p>`
    : report.siteBlocked ? `<p class="blocked">The live site blocked the automated scan (HTTP ${esc(report.httpStatus)}), so only the code was checked. Website findings below are marked "check by hand".</p>` : '';
  const body = `${header(branding, heading, '')}
${facts}
${blockedNote}
${summary}
${fixList && (report.counts.fail || report.counts.warn || report.counts.manual) ? `<p class="agent">Using an AI coding agent? Give it the <a href="${esc(fixList)}">fix list</a>. It has every problem below with all the files and lines involved, and instructions for working through them.</p>` : ''}
${hasStores && report.stores?.length ? storesSection(report.stores) : ''}
${changesSection(report)}
<h2>How this scan worked</h2>
<p class="where">${isApp && report.builtApp ? `The scan read the built app file, the same file the stores review. It did not run the app. ${report.notRun?.length ? `${report.notRun.length} checks need the source code and were not run on the built file; scan the source folder to cover them.` : ''}` : isApp ? CODE_HOW : isCombined ? `${CODE_HOW} ${SITE_HOW} Each finding says whether it came from the code or the live site.` : SITE_HOW}</p>
${sections}`;
  return page(`Findings for ${esc(host)}, ${date}`, body, disclaimer);
}

// A Markdown fix list meant to be handed to an AI coding agent: problems with every location and the full rule citations.
export function renderFixList(report, disclaimer) {
  const date = report.scannedAt.slice(0, 10);
  const of = (s) => report.results.filter((r) => r.status === s);
  const what = report.kind === 'app' ? `the ${report.builtApp ? 'built app file' : 'source code'} of ${report.name}`
    : report.kind === 'combined' ? `the code of ${report.name} and its live site ${report.url}` : `the website ${report.url}`;
  const line = (t) => String(t ?? '').replace(/\s+/g, ' ').trim();
  let n = 0;
  const item = (r) => [
    `### ${++n}. ${line(r.title)}`,
    '',
    `- Check id: \`${r.id}\``,
    ...(r.source ? [`- Found in: ${r.source === 'code' ? 'the code' : 'the live site'}`] : []),
    `- Problem: ${line(r.detail)}`,
    `- Fix: ${line(r.fix)}`,
    `- Rule: ${line(ruleList(r.rules))}`,
    ...(r.evidence?.length ? ['- Where:', ...r.evidence.map((e) => `  - ${line(e)}`)] : []),
    '',
  ].join('\n');
  const ask = (r) => `- **${line(r.title)}** (\`${r.id}\`). ${line(r.detail)} To do: ${line(r.fix)}`;
  const section = (title, list, view) => (list.length ? `## ${title} (${list.length})\n\n${list.map(view).join('\n')}\n` : '');
  const fails = of('fail'), warns = of('warn'), manual = of('manual');
  const md = `# Launch Check fix list: ${line(report.name)}

Scan of ${what} on ${date}. Rules for: ${regionList(report.regions)}${report.stores?.length ? ', App Store, Google Play' : ''}.
${fails.length} to fix, ${warns.length} to review, ${manual.length} for the owner to answer, ${report.counts.pass} with no issue found.

## Instructions for the AI agent

You are fixing problems an automated launch check found in this project.

1. Work through "Fix" first, then "Review". Each item lists the files and lines the scan saw under "Where".
2. Open each place, confirm the problem is real, and make the smallest change that removes it. Keep the project's existing style.
3. If an item is a false alarm, change nothing for it and say why in your summary.
4. Never weaken security to clear an item: do not turn off checks, delete tests, widen permissions or remove data.
5. Do not invent facts only the owner knows, such as a company address, a named privacy officer, prices or what data is collected. Leave a clear TODO and add it to your questions for the owner.
6. Do not act on "Owner questions". They need a person's decision. Repeat them to the owner.
7. When you finish, list what you changed per item number and what is left, then ask the owner to run Launch Check again.

${section('Fix', fails, item)}
${section('Review', warns, item)}
${section('Owner questions', manual, ask)}
${report.notRun?.length ? `## Not checked on the built app (${report.notRun.length})\n\nThese need the source code. Scan the source folder to cover them: ${report.notRun.map((x) => line(x.title)).join('; ')}.\n` : ''}
---

${line(disclaimer)}
`;
  const hit = md.replace(disclaimer, ' ').match(BANNED_WORDS);
  if (hit) throw new Error(`Fix list text uses "${hit[0]}". Reword the check.`);
  return md.replace(/\n{3,}/g, '\n\n');
}

// Counts of known rejection reasons per store. A count, never a chance of approval.
function storesSection(stores) {
  return `<table class="stores">
<caption>App store readiness</caption>
<thead><tr><th scope="col">Store</th><th scope="col">Known rejection reasons checked</th><th scope="col">No issue found</th><th scope="col">To fix or review</th><th scope="col">Need a person</th></tr></thead>
<tbody>${stores.map((s) => `<tr><th scope="row">${esc(s.store)}</th><td>${s.total}</td><td>${s.noIssue}</td><td class="${s.problems ? 'warn' : ''}">${s.problems}</td><td class="${s.needPerson ? 'manual' : ''}">${s.needPerson}</td></tr>`).join('')}</tbody>
</table>
<p class="where">Store review is done by people, so these counts are not a chance of approval. They show how many of the rejection reasons the scan knows about it found nothing on, and which ones need fixing or a person's check before you submit.</p>`;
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
<section aria-label="${hasApps ? 'Sites and apps' : 'Sites'}" class="scroll" tabindex="0">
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
:root { --ink: #1d2433; --muted: #5b6475; --line: #d5d9e0; --soft: #f4f5f7; --link: #1849a9;
  --fail: #b42318; --warn: #93370d; --manual: #344054; --pass: #067647; }
* { box-sizing: border-box; }
body { margin: 0; background: #fff; color: var(--ink); font: 16px/1.55 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
main { max-width: 760px; margin: 0 auto; padding: 40px 24px 64px; }
a { color: var(--link); }
a:focus-visible, summary:focus-visible { outline: 3px solid var(--link); outline-offset: 2px; border-radius: 2px; }
summary { cursor: pointer; }
header { border-bottom: 2px solid var(--ink); padding-bottom: 16px; margin-bottom: 20px; }
.brand { display: flex; align-items: center; gap: 12px; color: var(--muted); font-size: 14px; }
.brand img { max-height: 40px; max-width: 180px; }
h1 { font-size: 28px; line-height: 1.2; margin: 12px 0 0; }
h2 { font-size: 21px; line-height: 1.3; margin: 40px 0 8px; }
h3 { font-size: 17px; margin: 24px 0 4px; color: var(--muted); font-weight: 600; }
h4 { font-size: 17px; line-height: 1.35; margin: 0 0 2px; }
.sub, .where, .laws { color: var(--muted); }
.sub { margin: 4px 0 0; }
.where { margin: 0 0 8px; }
.facts { display: grid; grid-template-columns: max-content 1fr; gap: 4px 16px; margin: 0 0 24px; }
.facts dt { color: var(--muted); }
.facts dd { margin: 0; overflow-wrap: anywhere; }
.severity { border-top: 2px solid var(--ink); margin-top: 28px; }
.severity > h2 { margin-top: 16px; }
.severity.fail > h2 { color: var(--fail); } .severity.warn > h2 { color: var(--warn); }
.count { font-weight: 400; }
.finding { border-top: 1px solid var(--line); padding: 12px 0; break-inside: avoid; }
.finding p { margin: 4px 0; }
.finding .laws { margin: 0 0 6px; }
.num { color: var(--muted); font-variant-numeric: tabular-nums; }
.ev { margin: 6px 0 0; padding-left: 20px; font-size: 14px; color: var(--muted); overflow-wrap: anywhere; }
.ev .more { list-style: none; margin-left: -20px; font-style: italic; }
.manual-list { margin: 0; padding-left: 20px; }
.manual-list li { margin: 0 0 8px; break-inside: avoid; }
.todo { display: block; color: var(--muted); }
.passes { margin: 0; padding-left: 20px; columns: 2; column-gap: 32px; font-size: 14px; color: var(--muted); }
.passes li { margin: 0 0 2px; break-inside: avoid; }
.laws { font-size: 14px; }
.agent { border: 1px solid var(--line); background: var(--soft); padding: 10px 14px; margin: 16px 0 0; }
details { margin-top: 10px; font-size: 14px; }
summary { color: var(--muted); }
details ul { margin: 8px 0 0; padding-left: 20px; overflow-wrap: anywhere; }
.blocked { border: 2px solid var(--warn); color: var(--warn); padding: 12px 16px; font-weight: 600; }
table { width: 100%; border-collapse: collapse; font-size: 15px; }
caption { text-align: left; font-weight: 600; font-size: 17px; margin-bottom: 6px; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--line); vertical-align: top; }
thead th { color: var(--muted); font-weight: 600; font-size: 14px; border-bottom: 2px solid var(--line); }
.summary td:nth-child(2), .stores td { font-variant-numeric: tabular-nums; font-weight: 600; }
.stores { margin-top: 24px; }
td.fail { color: var(--fail); font-weight: 700; } td.warn { color: var(--warn); font-weight: 700; } td.manual { color: var(--manual); font-weight: 700; }
.scroll { overflow-x: auto; }
.notice { margin-top: 48px; border-top: 2px solid var(--ink); padding-top: 12px; color: var(--muted); font-size: 14px; }
.notice h2 { font-size: 15px; margin: 0 0 4px; color: var(--ink); }
.changes { border: 1px solid var(--line); padding: 4px 16px 12px; margin: 24px 0; }
.changes h2 { font-size: 17px; margin: 12px 0 8px; }
.changes ul { list-style: none; margin: 0; padding: 0; }
.changes li { padding: 8px 0; border-top: 1px solid var(--line); overflow-wrap: anywhere; }
.changes li:first-child { border-top: 0; }
.chip { font-size: 13px; font-weight: 600; white-space: nowrap; }
.chip.fail { color: var(--fail); } .chip.pass { color: var(--pass); }
@media (max-width: 600px) {
  .passes { columns: 1; }
  main { padding: 24px 16px 48px; }
  h1 { font-size: 23px; } h2 { font-size: 19px; }
  .summary td:nth-child(3), .summary th:nth-child(3) { display: none; }
}
@media print { main { max-width: none; padding: 0; } a { color: inherit; } .pass-list { display: none; } }
`;
