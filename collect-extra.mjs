// Evidence beyond cookies and requests: script and JSON bodies, forms, legal pages, a few public
// files, and the domain's email records. Every request here is one an ordinary visitor could make.
import { resolveMx, resolveTxt } from 'node:dns/promises';
import { siteOf, sameSite } from './domains.mjs';
import { netFetch } from './net-guard.mjs';

const SCRIPT_MAX = 2_000_000;
const SCRIPTS_TOTAL = 8_000_000;

// Starts recording script and JSON responses. Call before page.goto; read the arrays after load.
export function recordBodies(page, siteHost) {
  const scripts = [];
  const json = [];
  let total = 0;
  page.on('response', async (res) => {
    const type = res.request().resourceType();
    const url = res.url();
    let host = '';
    try { host = new URL(url).hostname; } catch { return; }
    const firstParty = sameSite(host, siteHost());
    try {
      if (type === 'script' && total < SCRIPTS_TOTAL) {
        const text = (await res.text()).slice(0, SCRIPT_MAX);
        total += text.length;
        scripts.push({ url, host, firstParty, text });
      } else if ((type === 'fetch' || type === 'xhr') && firstParty && /json/i.test(res.headers()['content-type'] ?? '')) {
        const body = await res.json().catch(() => null);
        const first = Array.isArray(body) ? body[0] : body;
        const keys = first && typeof first === 'object' ? Object.keys(first).slice(0, 60) : [];
        const nested = first && typeof first === 'object' ? Object.values(first).flatMap((v) => (Array.isArray(v) && v[0] && typeof v[0] === 'object' ? Object.keys(v[0]) : [])).slice(0, 60) : [];
        json.push({ url, status: res.status(), keys: [...keys, ...nested], rows: Array.isArray(body) ? body.length : null, allowOrigin: res.headers()['access-control-allow-origin'] ?? null });
      }
    } catch { /* bodies of redirects and aborted requests are unavailable */ }
  });
  return { scripts, json };
}

// Every form on the page, with its fields and the text around it (consent wording, button labels).
export const readForms = (page) => page.$$eval('form', (forms) => forms.slice(0, 20).map((f) => {
  const label = (el) => (el.id && document.querySelector(`label[for="${CSS.escape(el.id)}"]`)?.innerText) || el.closest('label')?.innerText || el.getAttribute('aria-label') || el.placeholder || '';
  return {
    action: f.getAttribute('action') ?? '', method: (f.getAttribute('method') ?? 'get').toLowerCase(),
    inputs: [...f.querySelectorAll('input, select, textarea')].slice(0, 40).map((el) => ({
      tag: el.tagName.toLowerCase(), type: (el.getAttribute('type') ?? '').toLowerCase(), name: el.name ?? '', autocomplete: el.getAttribute('autocomplete') ?? '',
      required: el.required, checked: !!el.checked, label: label(el).trim().slice(0, 200),
    })),
    buttons: [...f.querySelectorAll('button, input[type=submit]')].map((b) => (b.innerText || b.value || b.getAttribute('aria-label') || '').trim().slice(0, 80)),
    text: f.innerText.slice(0, 2000),
  };
}));

// Legal and contact pages the checks read, found by link text or address.
const KINDS = {
  terms: /terms|conditions|\btos\b|nutzungsbedingungen|\bagb\b|conditions g[ée]n[ée]rales|termos|condi[çc][õo]es/i,
  cookies: /cookie (policy|notice|statement)|cookies?$|cookie-?richtlinie/i,
  refund: /refund|returns?\b|return policy|exchanges?|widerruf|cancellation|devolu[çc]|trocas|arrependimento|remboursement/i,
  contact: /^contact|contact us|get in touch|kontakt|fale conosco|^contato|nous joindre|contactez/i,
  imprint: /impressum|imprint|legal notice|mentions l[ée]gales|aviso legal|note legali/i,
  accessibility: /accessibility|barrierefrei/i,
  pricing: /^pricing$|plans|subscribe|abonnement/i,
};
export async function visitPages(context, links, finalUrl, skip) {
  const host = new URL(finalUrl).hostname;
  const pages = [];
  for (const [kind, re] of Object.entries(KINDS)) {
    const link = links.find((l) => l.href && /^https?:/.test(l.href) && sameSite(new URL(l.href).hostname, host) && (re.test(l.text) || re.test(new URL(l.href).pathname.replace(/[-_/]/g, ' '))) && !skip.includes(l.href));
    if (!link) continue;
    const p = await context.newPage();
    try {
      const res = await p.goto(link.href, { waitUntil: 'load', timeout: 30000 });
      pages.push({ kind, url: p.url(), linkText: link.text, status: res?.status() ?? 0, title: await p.title().catch(() => ''), text: (await p.innerText('body').catch(() => '')).slice(0, 100000) });
    } catch { pages.push({ kind, url: link.href, linkText: link.text, status: 0, title: '', text: '' }); }
    await p.close();
  }
  return pages;
}

// Files that should never be public. One GET each, no guessing beyond this list.
// The first path should not exist: hosts that answer 200 with the home page for every address
// ("soft 404") show up there, so checks can tell a real exposed file from that.
export const PROBE_PATHS = ['/this-page-should-not-exist-ps404', '/.env', '/.env.local', '/.env.production', '/.git/HEAD', '/.git/config', '/.DS_Store', '/.well-known/security.txt', '/robots.txt', '/swagger.json', '/openapi.json', '/api-docs', '/graphql', '/phpinfo.php', '/server-status', '/backup.zip', '/db.sql'];
// Values of KEY=value lines are hidden, so a report never repeats a leaked secret.
const mask = (s) => s.replace(/^(\s*(?:export\s+)?[A-Za-z0-9_.-]+\s*=\s*["']?).+$/gm, '$1***');
export async function probe(origin, scripts) {
  const maps = scripts.filter((s) => s.firstParty).slice(0, 3).map((s) => new URL(s.url).pathname + '.map');
  const out = [];
  for (const path of [...PROBE_PATHS, ...maps]) {
    try {
      const res = await netFetch(origin + path, { redirect: 'manual', signal: AbortSignal.timeout(8000), headers: { 'user-agent': 'Mozilla/5.0 LaunchCheck' } });
      const body = res.status === 200 ? (await res.text()).slice(0, 600) : '';
      out.push({ path, status: res.status, type: res.headers.get('content-type') ?? '', length: Number(res.headers.get('content-length')) || body.length, sample: mask(body), sourceMap: path.endsWith('.map') });
    } catch (e) { out.push({ path, status: 0, type: '', length: 0, sample: '', error: e.name }); }
  }
  return out;
}

// SPF, DMARC and MX records for the site's registrable domain.
export async function readDns(host) {
  if (/^[\d.:]+$/.test(host) || host === 'localhost') return { domain: host, checked: false };
  const domain = siteOf(host);
  const txt = (name) => Promise.race([resolveTxt(name), new Promise((_, no) => setTimeout(() => no(new Error('timeout')), 5000))]).then((r) => r.map((x) => x.join(''))).catch(() => []);
  const [root, dmarc, mx] = await Promise.all([txt(domain), txt(`_dmarc.${domain}`), resolveMx(domain).then((r) => r.length > 0).catch(() => false)]);
  return { domain, checked: true, spf: root.filter((t) => /^v=spf1/i.test(t)), dmarc: dmarc.filter((t) => /^v=DMARC1/i.test(t)), mx };
}
