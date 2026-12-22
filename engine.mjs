// The shared core. Both the command line (scan.mjs) and the web app (server.mjs) call these.
// A scan = collect evidence once, then run every check in scope over it.
import { statSync } from 'node:fs';
import { collect } from './collect.mjs';
import { checks as baseWebsiteChecks } from './checks.mjs';
import { collectProject } from './collect-project.mjs';
import { BINARY_EXT, collectBinary, runOnBuiltApp } from './collect-binary.mjs';
import { appChecks as baseAppChecks } from './app-checks.mjs';
import { checks as siteSecurity } from './checks/site-security.mjs';
import { checks as siteLegalUs } from './checks/site-legal-us.mjs';
import { checks as siteLegalEu } from './checks/site-legal-eu.mjs';
import { checks as intl } from './checks/intl.mjs';
import { checks as siteDepth } from './checks/site-depth.mjs';
import { checks as codeSecurity } from './checks/code-security.mjs';
import { checks as codeMalicious } from './checks/code-malicious.mjs';
import { checks as codeStores } from './checks/code-stores.mjs';
import { checks as codeLegal } from './checks/code-legal.mjs';
import { checks as binaryChecks } from './checks/binary.mjs';

// Website checks read what collect.mjs records; app checks read a project folder.
export const websiteChecks = [...baseWebsiteChecks, ...siteSecurity, ...siteLegalUs, ...siteLegalEu, ...intl, ...siteDepth];
export const appChecks = [...baseAppChecks, ...codeSecurity, ...codeMalicious, ...codeStores, ...codeLegal, ...binaryChecks];

export const DISCLAIMER = 'An automated scan produced this report. It is not legal advice. A report with no issues found does not mean a site or app is compliant or safe from lawsuits, because the scan checks only what software can see. Have a qualified lawyer review anything that matters.';

// Places with their own laws. Each check rule names one of these codes.
export const JURISDICTIONS = {
  US: 'United States (federal and multi-state laws)',
  'US-CA': 'California',
  UK: 'United Kingdom',
  EU: 'European Union',
  CA: 'Canada (federal laws, plus Ontario accessibility)',
  'CA-QC': 'Quebec',
  AU: 'Australia',
  BR: 'Brazil',
};
// App stores are not places, but their rules apply to every app scan wherever it is sold.
export const STORES = { 'App Store': 'Apple App Store rules', 'Google Play': 'Google Play rules' };
export const DEFAULT_REGIONS = ['US', 'US-CA'];

export function parseRegions(text) {
  if (!text) return DEFAULT_REGIONS;
  if (text === 'all') return Object.keys(JURISDICTIONS);
  const codes = text.split(',').map((s) => s.trim()).filter(Boolean);
  const unknown = codes.filter((c) => !JURISDICTIONS[c]);
  if (unknown.length) throw new Error(`Unknown region(s): ${unknown.join(', ')}. Choose from: ${Object.keys(JURISDICTIONS).join(', ')}, or all.`);
  return codes;
}

export const regionName = (code) => JURISDICTIONS[code] ?? STORES[code] ?? (code === 'ALL' ? 'Everywhere' : code);

function runChecks(checks, evidence, regions, blockedDetail) {
  const inScope = (r) => r === 'ALL' || regions.includes(r) || r in STORES;
  return checks
    .map((c) => ({ ...c, rules: c.rules.filter((r) => inScope(r.region)) }))
    .filter((c) => c.rules.length)
    .map((c) => {
      let outcome;
      if (blockedDetail) outcome = { status: 'manual', detail: blockedDetail, fix: 'Rescan from a different network, or check this item by hand.' };
      else try { outcome = evidence.binary ? runOnBuiltApp(c, evidence, regions) : c.run(evidence, regions); } catch (e) { outcome = { status: 'manual', detail: `This check stopped with an error: ${e.message}`, fix: 'Check this item by hand, and report the error to the scanner\'s maintainers.' }; }
      return { id: c.id, area: c.area, title: c.title, fix: c.fix, rules: c.rules, ...outcome };
    });
}

const countOf = (results) => Object.fromEntries(['fail', 'warn', 'manual', 'pass'].map((s) => [s, results.filter((r) => r.status === s).length]));

const BOT_CHECK = /just a moment\.\.\.|attention required|verif(y|ying) you are (a )?human|are you a robot|checking your browser|security check to access|access denied|cf-chl-|challenge-platform|_Incapsula_Resource|px-captcha|perimeterx|ddos protection by/i;

// --from <region> reads the proxy for that region from these environment variables.
export const PROXY_ENV = { UK: 'LAUNCH_CHECK_PROXY_UK', EU: 'LAUNCH_CHECK_PROXY_EU', CA: 'LAUNCH_CHECK_PROXY_CA' };
export function proxyFor(from, env = process.env) {
  const key = PROXY_ENV[String(from).toUpperCase()];
  if (!key) throw new Error(`Unknown --from region "${from}". Choose from: ${Object.keys(PROXY_ENV).join(', ')}.`);
  if (!env[key]) throw new Error(`--from ${from} needs a proxy address in the ${key} environment variable, like http://user:pass@proxy.example:8080.`);
  return env[key];
}

// The stages a scan reports while it runs, in order. collect() reports the first seven, the engine the last.
export const WEBSITE_STEPS = [
  'Open the site as a new visitor, record cookies and requests, and move through it with the Tab key',
  'Test accessibility on the home page with two engines',
  'Read the privacy policy',
  'Test accessibility on up to 3 more pages',
  'Visit again with the Global Privacy Control signal on',
  'Visit again and click "reject all"',
  'Read the legal, sign-in and checkout pages, open the cookie settings, look for exposed files, and check the certificate and email records',
  `Run the ${websiteChecks.length} website checks`,
];
export const APP_STEPS = ['Read the project files and load the privacy policy', `Run the ${appChecks.length} app checks`];

// options.proxy sends the browser visits through a proxy; options.from names the region it stands for;
// options.signal stops the scan (the hosted server's timeout).
export async function scanWebsite(url, regions = DEFAULT_REGIONS, onStep = () => {}, options = {}) {
  const evidence = await collect(url, onStep, options);
  onStep(WEBSITE_STEPS.length - 1);
  // A blocked page has nothing to find, so every check would pass. Report it as blocked instead.
  // Bot checks often answer HTTP 200 with a link or two, so their markers count as blocked too.
  const challenge = evidence.links.length < 10 && BOT_CHECK.test(`${evidence.title ?? ''} ${evidence.html ?? ''}`);
  const blocked = evidence.status >= 400 || evidence.links.length === 0 || challenge;
  const results = runChecks(websiteChecks, evidence, regions, blocked && (challenge
    ? 'Not checked. The site showed a bot check ("are you human") page instead of its content.'
    : `Not checked. The site answered with HTTP ${evidence.status} and ${evidence.links.length} links, which usually means it blocked the scanner.`));
  return { kind: 'website', url: evidence.finalUrl, name: new URL(evidence.finalUrl).hostname, platform: evidence.platform, blocked, httpStatus: evidence.status, origin: evidence.origin, ...(options.from ? { from: options.from } : {}), scannedAt: new Date().toISOString(), regions, counts: countOf(results), results };
}

// For each store, how many of its known rejection reasons the scan settled. Never a chance of approval:
// no public data links these checks to approval rates.
export function storeReadiness(results) {
  return Object.keys(STORES).map((store) => {
    const rs = results.filter((r) => r.rules.some((x) => x.region === store));
    const count = (...statuses) => rs.filter((r) => statuses.includes(r.status)).length;
    return { store, total: rs.length, noIssue: count('pass'), problems: count('fail', 'warn'), needPerson: count('manual') };
  }).filter((s) => s.total);
}

const isMobile = (framework) => !!framework && framework !== 'Unknown';

// dir is a source folder or a built app file (.ipa, .apk or .aab).
export async function scanProject(dir, regions = DEFAULT_REGIONS, onStep = () => {}) {
  onStep(0);
  const evidence = BINARY_EXT.test(dir) && statSync(dir, { throwIfNoEntry: false })?.isFile() ? collectBinary(dir) : await collectProject(dir);
  onStep(1);
  // bin- checks read only what a built app contains, so a source scan skips them.
  const all = runChecks(evidence.binary ? appChecks : appChecks.filter((c) => !c.id.startsWith('bin-')), evidence, regions, null);
  // On a built app, checks that need source code are counted once instead of listed one by one.
  const results = all.filter((r) => !r.notRun);
  const notRun = all.filter((r) => r.notRun).map(({ id, title, detail }) => ({ id, title, detail }));
  return { kind: 'app', url: null, name: evidence.appName, framework: evidence.framework, builtApp: !!evidence.binary, notRun, blocked: false, scannedAt: new Date().toISOString(), regions, counts: countOf(results), stores: isMobile(evidence.framework) ? storeReadiness(results) : [], results };
}

// A web project's code and its live site in one report. Each finding says where it was found.
export async function scanCombined(dir, url, regions = DEFAULT_REGIONS, onStep = () => {}) {
  const code = await scanProject(dir, regions, (i) => onStep(i));
  const site = await scanWebsite(url, regions, (i) => onStep(APP_STEPS.length + i));
  const results = [...code.results.map((r) => ({ ...r, source: 'code' })), ...site.results.map((r) => ({ ...r, source: 'site' }))];
  return {
    kind: 'combined', url: site.url, name: code.name || site.name, framework: code.framework, platform: site.platform,
    blocked: false, siteBlocked: site.blocked, httpStatus: site.httpStatus, scannedAt: new Date().toISOString(), regions,
    counts: countOf(results), stores: code.stores, results,
  };
}
