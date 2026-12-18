// Builders for check cases. site() returns the evidence collect.mjs records for a clean, ordinary
// website; override only what a case is about. project() writes files to a temporary folder and runs
// the real project collector on it, so app cases test the same path a user's scan takes.
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { collectProject } from '../../collect-project.mjs';
import { PROBE_PATHS } from '../../collect-extra.mjs';


export function site(over = {}) {
  const host = over.siteHost ?? 'shop.example';
  return {
    url: `https://${host}/`, finalUrl: `https://${host}/`, siteHost: host, status: 200, title: 'Shop',
    headers: { 'content-type': 'text/html', 'strict-transport-security': 'max-age=31536000' },
    html: '<html lang="en"><body><main><h1>Shop</h1></main></body></html>',
    platform: null, platformAdvice: null,
    requests: [], gpcLoaded: true, gpcRequests: [], cookies: [],
    links: [
      { text: 'Privacy policy', href: `https://${host}/privacy` },
      { text: 'Terms of service', href: `https://${host}/terms` },
      { text: 'Contact', href: `https://${host}/contact` },
    ],
    banner: { found: false, text: '', buttons: [] },
    privacyPolicy: { url: `https://${host}/privacy`, offsite: false, status: 200, title: 'Privacy policy', text: 'Privacy policy. Last updated 1 December 2026.' },
    rejectTest: { cmp: null, popupFound: false },
    cookieDb: { available: true, entries: 2300 },
    axe: { pagesScanned: [`https://${host}/`], violations: [] },
    pageText: 'Shop. Welcome.',
    forms: [],
    pages: [],
    scripts: [],
    json: [],
    probes: PROBE_PATHS.map((path) => ({ path, status: 404, type: 'text/html', length: 0, sample: '' })),
    dns: {
      domain: host, checked: true, spf: ['v=spf1 include:_spf.google.com -all'], dmarc: ['v=DMARC1; p=reject'], mx: true,
      dkim: { tried: ['google', 'default', 'selector1', 'selector2', 'k1', 's1', 'mail'], found: [{ selector: 'google', record: `v=DKIM1; k=rsa; p=${'A'.repeat(392)}` }] },
      caa: { checked: true, name: host, records: ['issue letsencrypt.org'] },
    },
    keyboard: keyboard(),
    equalAccess: { available: true, pagesScanned: [`https://${host}/`], duplicates: 0, violations: [] },
    consentLayer: null,
    flowPages: [],
    transport: {
      checked: true, domain: host,
      redirect: { start: `http://${host}/`, hops: [{ url: `http://${host}/`, status: 301, location: `https://${host}/` }], final: `https://${host}/`, endsHttps: true, servesHttp: false, unreachable: false },
      tls: { ok: true, authorized: true, error: null, validFrom: new Date(Date.now() - 30 * 86400000).toISOString(), validTo: new Date(Date.now() + 60 * 86400000).toISOString(), issuer: "Let's Encrypt, R11", subject: host, protocol: 'TLSv1.3' },
    },
    origin: 'direct',
    ...over,
  };
}

// A keyboard walk: a skip link, three menu links and two content links, each with a visible focus style.
export function keyboard(over = {}) {
  const step = (tag, text, more = {}) => ({ tag, text, role: '', href: '', inViewport: true, inDialog: false, inNav: false, indicator: true, ...more });
  return {
    tested: true, presses: 7, outcome: 'wrapped',
    steps: [
      step('a', 'Skip to main content', { href: '#main' }),
      step('a', 'Shop', { inNav: true }), step('a', 'About', { inNav: true }), step('a', 'Cart', { inNav: true }),
      step('a', 'Read more'), step('button', 'Subscribe'),
    ].map((s, id) => ({ id, ...s })),
    trap: null, skipLink: { text: 'Skip to main content', href: '#main', targetExists: true }, mainLandmark: true,
    nav: { present: true, reached: true, passed: true }, unreached: [], unreachedCount: 0,
    ...over,
  };
}

// A page the collector visited, for site({ pages: [page('terms', '...')] }).
export const page = (kind, text, url = `https://shop.example/${kind}`) => ({ kind, url, linkText: kind, status: 200, title: kind, text });
// A probe answer, for site({ probes: probes({ '/.env': { status: 200, sample: 'API_KEY=***' } }) }).
export const probes = (answers) => PROBE_PATHS.map((path) => ({ path, status: 404, type: 'text/html', length: 0, sample: '', ...answers[path] }))
  .concat(Object.entries(answers).filter(([p]) => !PROBE_PATHS.includes(p)).map(([path, a]) => ({ path, status: 404, type: '', length: 0, sample: '', ...a })));

export async function project(files) {
  const root = mkdtempSync(join(tmpdir(), 'case-'));
  try {
    for (const [path, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, path)), { recursive: true });
      writeFileSync(join(root, path), typeof text === 'string' ? text : JSON.stringify(text, null, 2));
    }
    const ev = await collectProject(root);
    // The collector reads files lazily, so read everything now before the folder goes.
    for (const f of ev.files) { ev.read(f); ev.code?.(f); }
    return ev;
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}
