// The shared core. Both the command line (scan.mjs) and the web app (server.mjs) call these.
// A scan = collect evidence once, then run every check in scope over it.
import { collect } from './collect.mjs';
import { checks as websiteChecks } from './checks.mjs';
import { collectProject } from './collect-project.mjs';
import { appChecks } from './app-checks.mjs';

export const DISCLAIMER = 'This report is automated and is NOT legal advice. Passing every check does not make a site or app compliant or protect it from lawsuits. Have a qualified lawyer review anything that matters.';

// Places with their own laws. Each check rule names one of these codes.
export const JURISDICTIONS = {
  US: 'United States (federal and multi-state laws)',
  'US-CA': 'California',
  UK: 'United Kingdom',
  EU: 'European Union',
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
      if (blockedDetail) outcome = { status: 'manual', detail: blockedDetail };
      else try { outcome = c.run(evidence); } catch (e) { outcome = { status: 'manual', detail: `Check crashed: ${e.message}` }; }
      return { id: c.id, area: c.area, title: c.title, fix: c.fix, rules: c.rules, ...outcome };
    });
}

const countOf = (results) => Object.fromEntries(['fail', 'warn', 'manual', 'pass'].map((s) => [s, results.filter((r) => r.status === s).length]));

export async function scanWebsite(url, regions = DEFAULT_REGIONS) {
  const evidence = await collect(url);
  // A blocked or error page has no links, no trackers and no accessibility problems, so every
  // check would pass. Say the site blocked the scan instead of reporting false passes.
  const blocked = evidence.status >= 400 || evidence.links.length === 0;
  const results = runChecks(websiteChecks, evidence, regions,
    blocked && `Not checked. The site returned HTTP ${evidence.status} with ${evidence.links.length} links, which usually means it blocked the scanner.`);
  return { kind: 'website', url: evidence.finalUrl, name: new URL(evidence.finalUrl).hostname, platform: evidence.platform, blocked, httpStatus: evidence.status, scannedAt: new Date().toISOString(), regions, counts: countOf(results), results };
}

export async function scanProject(dir, regions = DEFAULT_REGIONS) {
  const evidence = await collectProject(dir);
  const results = runChecks(appChecks, evidence, regions, null);
  return { kind: 'app', url: null, name: evidence.appName, framework: evidence.framework, blocked: false, scannedAt: new Date().toISOString(), regions, counts: countOf(results), results };
}
