// Evidence beyond cookies and requests: script and JSON bodies, forms, legal pages, a few public
// files, and the domain's email records. Every request here is one an ordinary visitor could make.
import { resolveCaa, resolveMx, resolveTxt } from 'node:dns/promises';
import { connect as tlsConnect } from 'node:tls';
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

// SPF, DMARC, MX, DKIM (common selectors only) and CAA records for the site's registrable domain.
export const DKIM_SELECTORS = ['google', 'default', 'selector1', 'selector2', 'k1', 's1', 'mail'];
const timed = (p, ms = 5000) => Promise.race([p, new Promise((_, no) => setTimeout(() => no(new Error('timeout')), ms))]);
export async function readDns(host) {
  if (isLocal(host)) return { domain: host, checked: false };
  const domain = siteOf(host);
  const txt = (name) => timed(resolveTxt(name)).then((r) => r.map((x) => x.join(''))).catch(() => []);
  const dkimLookups = Promise.all(DKIM_SELECTORS.map(async (selector) => ({ selector, records: (await txt(`${selector}._domainkey.${domain}`)).filter((t) => /(^|;)\s*(v=DKIM1|k=|p=)/i.test(t)) })));
  // CAA is inherited from parent names (RFC 8659), so the first name from the host upward that has records applies.
  const caaNames = host.split('.').map((_, i, parts) => parts.slice(i).join('.')).filter((n) => n.includes('.'));
  const caaLookups = Promise.all(caaNames.map((n) => timed(resolveCaa(n)).then((r) => ({ name: n, records: r, ok: true })).catch((e) => ({ name: n, records: [], ok: e.code === 'ENODATA' || e.code === 'ENOTFOUND' }))));
  const [root, dmarc, mx, dkim, caa] = await Promise.all([txt(domain), txt(`_dmarc.${domain}`), resolveMx(domain).then((r) => r.length > 0).catch(() => false), dkimLookups, caaLookups]);
  const caaAt = caa.find((c) => c.records.length);
  return {
    domain, checked: true, spf: root.filter((t) => /^v=spf1/i.test(t)), dmarc: dmarc.filter((t) => /^v=DMARC1/i.test(t)), mx,
    dkim: { tried: DKIM_SELECTORS, found: dkim.filter((d) => d.records.length).map((d) => ({ selector: d.selector, record: d.records[0].slice(0, 600) })) },
    caa: { checked: caa.every((c) => c.ok), name: caaAt?.name ?? null, records: (caaAt?.records ?? []).map((r) => Object.entries(r).filter(([k]) => k !== 'critical' && k !== 'type').map(([k, v]) => `${k} ${v}`).join(' ')) },
  };
}

const isLocal = (host) => /^[\d.:]+$/.test(host) || host === 'localhost' || /\.(localhost|test|local)$/.test(host);

// Whether http://<bare domain>/ ends on HTTPS, following at most five redirects, and the
// certificate the site's own host presents. One request and one TLS handshake each.
export async function readTransport(host) {
  if (isLocal(host)) return { checked: false };
  const domain = siteOf(host);
  const [redirect, tls] = await Promise.all([followHttp(`http://${domain}/`), readCertificate(host)]);
  return { checked: true, domain, redirect, tls };
}

async function followHttp(start) {
  const hops = [];
  let url = start;
  for (let i = 0; i < 6; i++) {
    try {
      const res = await fetch(url, { redirect: 'manual', signal: AbortSignal.timeout(8000), headers: { 'user-agent': 'Mozilla/5.0 LaunchCheck' } });
      res.body?.cancel().catch(() => {});
      const location = res.headers.get('location');
      hops.push({ url, status: res.status, location });
      if (res.status >= 300 && res.status < 400 && location) { url = new URL(location, url).href; if (url.startsWith('https:')) break; continue; }
      break;
    } catch (e) { hops.push({ url, status: 0, error: e.cause?.code ?? e.name }); break; }
  }
  const last = hops.at(-1);
  return { start, hops, final: url, endsHttps: url.startsWith('https:'), servesHttp: !url.startsWith('https:') && last?.status >= 200 && last?.status < 300, unreachable: last?.status === 0 && hops.length === 1 };
}

function readCertificate(host) {
  return new Promise((resolve) => {
    const done = (v) => { socket.destroy(); resolve(v); };
    const socket = tlsConnect({ host, port: 443, servername: host, rejectUnauthorized: false, timeout: 8000 }, () => {
      const c = socket.getPeerCertificate();
      if (!c?.valid_to) return done({ ok: false, error: 'no certificate' });
      done({
        ok: true, authorized: socket.authorized, error: socket.authorizationError ? String(socket.authorizationError) : null,
        validFrom: new Date(c.valid_from).toISOString(), validTo: new Date(c.valid_to).toISOString(),
        issuer: [c.issuer?.O, c.issuer?.CN].filter(Boolean).join(', '), subject: c.subject?.CN ?? '', protocol: socket.getProtocol(),
      });
    });
    socket.on('timeout', () => done({ ok: false, error: 'timeout' }));
    socket.on('error', (e) => done({ ok: false, error: e.code ?? e.message }));
  });
}

// Pages where people sign in, sign up, pay or manage an account. Same site, GET only; forms are read, never submitted.
const FLOW_KINDS = {
  'sign-in': { text: /^(sign|log)\s?-?in\b|^account sign.?in|^anmelden$|^connexion$|^iniciar sesi/i, path: /\/(log-?in|sign-?in|signin|users\/sign_in|account\/login)\/?$/i },
  'sign-up': { text: /^(sign\s?-?up|register|create (an |your )?account|join( now| free| us)?|registrieren|s'inscrire)$/i, path: /\/(sign-?up|register|join|account\/register|users\/sign_up)\/?$/i },
  cart: { text: /^(cart|bag|basket|shopping (cart|bag|basket)|view (cart|bag)|checkout|warenkorb|panier|carrito)\b/i, path: /\/(cart|basket|bag|checkout)\/?$/i },
  account: { text: /^(my )?account$|^your account$|^profile$|^mein konto$|^mon compte$/i, path: /\/(account|my-account|profile)\/?$/i },
};
// Shopify themes often open sign-in and cart in drawers from buttons, but every store serves these addresses.
const PLATFORM_PATHS = { Shopify: { 'sign-in': '/account/login', cart: '/cart' } };
export async function visitFlowPages(context, links, finalUrl, platform) {
  const host = new URL(finalUrl).hostname;
  const seen = new Set([finalUrl.split('#')[0]]);
  const out = [];
  for (const [kind, re] of Object.entries(FLOW_KINDS)) {
    const fallback = PLATFORM_PATHS[platform]?.[kind];
    const link = links.find((l) => {
      if (!l.href || !/^https?:/.test(l.href)) return false;
      const u = new URL(l.href);
      return sameSite(u.hostname, host) && !seen.has(l.href.split('#')[0]) && (re.text.test(l.text) || re.path.test(u.pathname));
    }) ?? (fallback && { href: new URL(fallback, finalUrl).href, text: `(${platform} ${kind} page, not linked)` });
    if (!link || seen.has(link.href)) continue;
    seen.add(link.href.split('#')[0]);
    const p = await context.newPage();
    const requests = [];
    p.on('request', (r) => { try { requests.push({ url: r.url(), host: new URL(r.url()).hostname, type: r.resourceType(), page: kind }); } catch { /* not a web address */ } });
    let entry = { kind, url: link.href, linkText: link.text, status: 0, forms: [], requests };
    try {
      const res = await p.goto(link.href, { waitUntil: 'load', timeout: 30000 });
      await p.waitForTimeout(2500); // pixels on these pages often fire after load
      const forms = await readForms(p).catch(() => []);
      entry = { ...entry, url: p.url(), status: res?.status() ?? 0, forms: forms.map((f) => ({ ...f, page: p.url() })) };
    } catch { /* a page that fails to load is recorded with status 0 */ }
    await p.close();
    out.push(entry);
  }
  return out;
}

// ---------- keyboard-only walk ----------

// Presses Tab up to `presses` times from the top of the page and records where focus lands.
// Each focused element's styles are compared focused and unfocused to see if anything visibly changes.
export async function keyboardWalk(page, presses = 60) {
  const first = await walkOnce(page, presses);
  // A pop-up (newsletter, SMS sign-up) that grabs focus on load: a keyboard user would press Escape, so do the same once.
  if (first.outcome !== 'dialog' && !(first.outcome === 'frame' && first.steps.length <= 2)) return first;
  await page.keyboard.press('Escape');
  await page.waitForTimeout(800);
  const second = await walkOnce(page, presses);
  return { ...second, escapePressed: true, heldBy: second.outcome === first.outcome ? first.steps.slice(0, 3) : undefined };
}

async function walkOnce(page, presses) {
  await page.evaluate(kbReset);
  const steps = [];
  let repeat = 0;
  let outcome = 'limit';
  for (let i = 0; i < presses; i++) {
    await page.keyboard.press('Tab');
    await page.waitForTimeout(60);
    let s = await page.evaluate(kbStep).catch(() => ({ id: -1, tag: 'unknown' }));
    // Carousels and drawers often slide a focused item into view with script; give them a moment before calling it hidden.
    if (s.id >= 0 && !s.inViewport) { await page.waitForTimeout(400); s = await page.evaluate(kbStep).catch(() => s); }
    const prev = steps.at(-1);
    steps.push(s);
    if (s.id < 0) { repeat = 0; continue; }
    if (prev && prev.id === s.id) {
      repeat++;
      // Inside an iframe, Tab moves through the frame's own controls while the iframe stays the active element.
      if (repeat >= (s.tag === 'iframe' ? 25 : 3)) { outcome = s.tag === 'iframe' ? 'frame' : 'trap'; break; }
      continue;
    }
    repeat = 0;
    const first = steps.findIndex((x) => x.id === s.id);
    if (first < steps.length - 1) {
      // Focus came back to an element it already visited. Passing through the end of the page (body) is a normal wrap.
      const between = steps.slice(first + 1, -1);
      outcome = between.some((x) => x.id < 0) ? 'wrapped' : between.every((x) => x.inDialog) && s.inDialog ? 'dialog' : 'cycle';
      steps.pop();
      break;
    }
  }
  const summary = await page.evaluate(kbFinish, outcome === 'wrapped');
  const focused = steps.filter((s) => s.id >= 0);
  const unique = [...new Map(focused.map((s) => [s.id, s])).values()].map((s) => ({ ...s, indicator: summary.indicator[s.id] }));
  const trapAt = outcome === 'trap' || outcome === 'cycle' ? focused.at(-1) : null;
  return { tested: true, presses: steps.length, outcome, steps: unique, trap: trapAt ? { tag: trapAt.tag, text: trapAt.text, cycle: outcome === 'cycle' } : null, ...summary.page };
}

function kbReset() {
  // Smooth scrolling would leave a just-focused element still off screen when it is measured.
  if (!document.getElementById('lc-kb-style')) document.head.insertAdjacentHTML('beforeend', '<style id="lc-kb-style">*,html{scroll-behavior:auto!important}</style>');
  window.scrollTo(0, 0);
  document.activeElement?.blur?.();
  const one = (e) => {
    if (!e) return '';
    for (const a of e.getAnimations?.() ?? []) { try { a.finish(); } catch { /* infinite animations cannot finish */ } }
    const s = getComputedStyle(e);
    const after = getComputedStyle(e, '::after');
    const before = getComputedStyle(e, '::before');
    // Chrome changes outline-offset on focus even when the outline is off, which shows nothing.
    const outline = s.outlineStyle === 'none' || s.outlineWidth === '0px' ? 'none' : [s.outlineStyle, s.outlineWidth, s.outlineColor, s.outlineOffset].join(' ');
    return [outline, s.boxShadow, s.borderTopColor, s.borderBottomColor, s.borderBottomWidth, s.backgroundColor, s.color, s.textDecorationLine, s.filter, s.opacity, s.transform, s.left, s.top, s.clip, s.clipPath, s.width, s.height,
      after.content, after.backgroundColor, after.borderBottomColor, after.boxShadow, after.opacity, after.transform, before.content, before.backgroundColor, before.boxShadow, before.opacity].join('|');
  };
  // The indicator may sit on the element, its wrapper or its first child.
  window.__lcKb = { els: [], on: [], snap: (e) => [one(e), one(e.parentElement), one(e.firstElementChild)].join('#') };
}

// Runs in the page after each Tab.
function kbStep() {
  let el = document.activeElement;
  while (el?.shadowRoot?.activeElement) el = el.shadowRoot.activeElement;
  if (!el || el === document.body || el === document.documentElement) return { id: -1, tag: 'body' };
  const kb = window.__lcKb;
  let id = kb.els.indexOf(el);
  if (id < 0) { id = kb.els.push(el) - 1; kb.on[id] = kb.snap(el); }
  const r = el.getBoundingClientRect();
  const text = (el.innerText || el.getAttribute('aria-label') || el.value || el.getAttribute('title') || el.querySelector?.('img[alt]')?.alt || '').trim().replace(/\s+/g, ' ').slice(0, 60);
  return {
    id, tag: el.tagName.toLowerCase(), text, role: el.getAttribute('role') ?? '', href: el.getAttribute('href') ?? '',
    inViewport: r.width > 0 && r.height > 0 && r.bottom > 0 && r.right > 0 && r.top < innerHeight && r.left < innerWidth,
    inDialog: !!el.closest('dialog[open],[role=dialog],[role=alertdialog],[aria-modal=true]'),
    inNav: !!el.closest('nav,[role=navigation],header,[role=banner]'),
  };
}

// Runs once at the end: unfocused styles, skip link, navigation and controls that focus never reached.
function kbFinish(wrapped) {
  const kb = window.__lcKb;
  document.activeElement?.blur?.();
  const indicator = kb.els.map((el, i) => kb.on[i] !== kb.snap(el));
  const visible = (e) => { const r = e.getBoundingClientRect(); return r.width > 1 && r.height > 1 && (e.checkVisibility?.({ visibilityProperty: true, opacityProperty: true }) ?? true); };
  const label = (e) => (e.innerText || e.getAttribute('aria-label') || e.value || e.getAttribute('title') || '').trim().replace(/\s+/g, ' ').slice(0, 60);

  // The skip link comes before the header; cookie banners often take the first stops, so look up to the first header stop.
  const inHeader = (e) => !!e.closest('nav,[role=navigation],header,[role=banner]');
  const firstHeader = kb.els.findIndex(inHeader);
  const skip = kb.els.slice(0, Math.min(8, firstHeader < 0 ? 3 : firstHeader + 1)).find((e) => ((e.tagName === 'A' && /#./.test(e.getAttribute('href') ?? '')) || e.tagName === 'BUTTON') && /skip|jump to|main content|zum inhalt|aller au contenu|saltar/i.test(label(e)));
  const skipTarget = skip ? decodeURIComponent((skip.getAttribute('href') ?? '').split('#')[1] ?? '') : '';
  const navs = [...document.querySelectorAll('nav,[role=navigation]')].filter((n) => n.querySelectorAll('a[href]').length >= 2 && !n.closest('footer,[role=contentinfo]'));
  const regions = navs.length ? navs : [...document.querySelectorAll('header,[role=banner]')].filter((h) => h.querySelectorAll('a[href],button').length >= 3);
  const shown = regions.filter((n) => [...n.querySelectorAll('a[href],button')].some(visible));
  const reached = shown.some((n) => kb.els.some((e) => n.contains(e)));
  const last = kb.els.at(-1);
  const after = (a, b) => !!(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING) && !a.contains(b);
  const passed = !!last && shown.some((n) => after(n, last));

  // Composite widgets (menus, tab lists, radio groups) expose one stop and move with arrow keys.
  const ROVING = '[role=menu],[role=menubar],[role=tablist],[role=radiogroup],[role=listbox],[role=grid],[role=toolbar],[role=tree]';
  const unreached = [...document.querySelectorAll('a[href],button,input:not([type=hidden]),select,textarea,summary,[role=button],[role=link],[role=checkbox],[role=switch]')]
    .filter((e) => !e.disabled && e.getAttribute('aria-disabled') !== 'true' && e.getAttribute('tabindex') !== '-1' && !e.closest('[inert],[aria-hidden=true]') && !e.closest(ROVING) && visible(e))
    .filter((e) => !(e.type === 'radio' && kb.els.some((x) => x.type === 'radio' && x.name === e.name && x.form === e.form)))
    .filter((e) => !kb.els.some((x) => x === e || x.contains(e) || e.contains(x)))
    .filter((e) => wrapped || (last && after(e, last)))
    .map((e) => ({ tag: e.tagName.toLowerCase(), role: e.getAttribute('role') ?? '', text: label(e) }));
  return {
    indicator,
    page: {
      // A skip button moves focus in script, so its target cannot be read.
      skipLink: skip ? { text: label(skip), href: skip.getAttribute('href'), targetExists: skip.tagName === 'BUTTON' ? null : !!(skipTarget && (document.getElementById(skipTarget) || document.getElementsByName(skipTarget).length)) } : null,
      mainLandmark: !!document.querySelector('main,[role=main]'),
      nav: { present: shown.length > 0, reached, passed },
      unreached: unreached.slice(0, 40), unreachedCount: unreached.length,
    },
  };
}

// ---------- consent banner, second layer ----------

const SETTINGS = /manage|settings|preferences|customi[sz]e|options|choices|let me choose|more info|purposes|configur|einstellungen|param[eè]tres|personnaliser|ajustes|personaliz|impostazioni|view cookies|cookie details/i;
const NOT_SETTINGS = /accept|agree|allow|got it|^ok\b|^yes\b|reject|decline|refuse|deny|necessary only|essential only|akzeptieren|accepter|aceptar|ablehnen|refuser|rechazar|save|confirm|close|dismiss/i;

// Clicks the banner's "manage" or "settings" control, never accept or reject, and reads the toggles it shows.
export async function openConsentSettings(page) {
  for (const frame of page.frames()) {
    const handle = await frame.evaluateHandle(findSettingsControl, [SETTINGS.source, NOT_SETTINGS.source]).catch(() => null);
    const el = handle?.asElement();
    if (!el) continue;
    const control = await el.evaluate((e) => (e.innerText || e.value || e.getAttribute('aria-label') || '').trim().slice(0, 80)).catch(() => '');
    try { await el.click({ timeout: 5000 }); } catch { return { opened: false, control, error: 'the control could not be clicked' }; }
    await page.waitForLoadState('load', { timeout: 15000 }).catch(() => {});
    await page.waitForTimeout(2000);
    for (const f of page.frames()) {
      const layer = await f.evaluate(readConsentLayer).catch(() => null);
      if (layer?.toggles.length) return { opened: true, control, url: page.url(), ...layer };
    }
    return { opened: true, control, url: page.url(), text: '', toggles: [] };
  }
  return { opened: false, control: null };
}

function findSettingsControl([settingsSrc, notSrc]) {
  const settings = new RegExp(settingsSrc, 'i');
  const not = new RegExp(notSrc, 'i');
  const visible = (e) => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0 && getComputedStyle(e).visibility !== 'hidden'; };
  const cmpFrame = window !== window.top && /consent|cmp|privacy-mgmt|sourcepoint|onetrust|cookiebot|didomi|quantcast|trustarc|usercentrics/i.test(location.href);
  const inBanner = (e) => {
    if (cmpFrame) return true;
    for (let a = e.parentElement, i = 0; a && i < 8; a = a.parentElement, i++) {
      const t = a.innerText || '';
      if (t.length > 3000) return false;
      if (/cookie|consent|tracking technolog/i.test(t)) return true;
    }
    return false;
  };
  return [...document.querySelectorAll('button,a,[role=button],input[type=button]')].find((e) => {
    const t = (e.innerText || e.value || e.getAttribute('aria-label') || '').trim();
    return t && t.length < 60 && settings.test(t) && !not.test(t) && visible(e) && inBanner(e);
  }) ?? null;
}

function readConsentLayer() {
  const LI = /legitimate interest|berechtigte[sn]? interesse|int[ée]r[êe]t l[ée]gitime|inter[ée]s leg[íi]timo|legittimo interesse/i;
  const clean = (s) => (s || '').trim().replace(/\s+/g, ' ');
  const shown = (e) => { for (let a = e, i = 0; a && i < 4; a = a.parentElement, i++) { const r = a.getBoundingClientRect(); if (r.width > 0 && r.height > 0 && getComputedStyle(a).visibility !== 'hidden') return true; } return false; };
  const toggleEls = (root) => [...root.querySelectorAll('input[type=checkbox],input[type=radio],[role=switch],[role=checkbox]')].filter(shown);
  const cmpFrame = window !== window.top;
  const containers = [...document.querySelectorAll('div,section,dialog,form,aside,[role=dialog]')].filter((e) => {
    const t = e.innerText || '';
    if (!/cookie|consent|purpose|tracking/i.test(t) || t.length > 30000) return false;
    const s = getComputedStyle(e);
    return cmpFrame || s.position === 'fixed' || s.position === 'sticky' || e.matches('dialog,[role=dialog],[aria-modal=true],form') || /consent|cookie|cmp|onetrust|didomi|usercentrics|cookiebot|truste|osano|termly|ketch|iubenda|klaro|cky|privacy/i.test(`${e.id} ${e.className}`);
  }).filter((e) => toggleEls(e).length);
  containers.sort((a, b) => toggleEls(b).length - toggleEls(a).length || a.innerText.length - b.innerText.length);
  const root = containers[0];
  if (!root) return { text: '', toggles: [] };
  const labelOf = (el) => {
    const byFor = el.id && document.querySelector(`label[for="${CSS.escape(el.id)}"]`);
    const byIds = (el.getAttribute('aria-labelledby') ?? '').split(/\s+/).map((id) => id && document.getElementById(id)?.innerText).filter(Boolean).join(' ');
    const own = clean(byFor?.innerText || el.closest('label')?.innerText || el.getAttribute('aria-label') || byIds);
    let row = el.parentElement;
    for (let i = 0; row && i < 4 && clean(row.innerText).length < 3; i++) row = row.parentElement;
    return { own, row: clean(row?.innerText).slice(0, 300), legend: clean(el.closest('fieldset')?.querySelector('legend')?.innerText) };
  };
  const radios = new Map();
  const toggles = [];
  for (const el of toggleEls(root)) {
    const { own, row, legend } = labelOf(el);
    const checked = el.matches('input') ? el.checked : el.getAttribute('aria-checked') === 'true';
    const disabled = el.disabled || el.getAttribute('aria-disabled') === 'true';
    if (el.matches('input[type=radio]')) {
      // A yes/no radio pair is one toggle; it is on when the checked answer is the "yes" one.
      const key = el.name || legend;
      const g = radios.get(key) ?? { label: (legend || row).slice(0, 120), checked: false, disabled, legitimateInterest: LI.test(`${legend} ${row}`) };
      if (checked) g.checked = /^(yes|on|allow|use|accept|enable|ja|oui|s[íi])\b/i.test(own);
      radios.set(key, g);
      continue;
    }
    toggles.push({ label: (own || row).slice(0, 120), checked, disabled, legitimateInterest: LI.test(`${own} ${row}`) });
  }
  toggles.push(...radios.values());
  return { text: clean(root.innerText).slice(0, 2000), toggles: toggles.slice(0, 80) };
}

// ---------- IBM Equal Access, deduplicated against axe ----------

// IBM rule -> axe rules that test the same thing. A finding is a duplicate when axe flagged the same element under one of these.
export const ACE_TO_AXE = {
  html_lang_exists: ['html-has-lang'], html_lang_valid: ['html-lang-valid'], element_lang_valid: ['valid-lang'], page_title_exists: ['document-title'],
  img_alt_valid: ['image-alt', 'role-img-alt', 'input-image-alt', 'area-alt'], a_text_purpose: ['link-name'],
  input_label_exists: ['label', 'button-name', 'select-name', 'input-button-name', 'aria-input-field-name', 'aria-toggle-field-name'],
  text_contrast_sufficient: ['color-contrast'], skip_main_exists: ['bypass'], frame_title_exists: ['frame-title'],
  list_structure_proper: ['list', 'listitem'], list_children_valid: ['list', 'listitem'], table_headers_related: ['td-headers-attr', 'th-has-data-cells'],
  aria_attribute_valid: ['aria-valid-attr', 'aria-valid-attr-value'], aria_attribute_value_valid: ['aria-valid-attr-value'], aria_role_valid: ['aria-roles', 'aria-allowed-role'],
  aria_child_valid: ['aria-required-children'], aria_parent_required: ['aria-required-parent'], aria_attribute_required: ['aria-required-attr'],
  input_autocomplete_valid: ['autocomplete-valid'], object_text_exists: ['object-alt'], svg_graphics_labelled: ['svg-img-alt'],
  meta_viewport_zoomable: ['meta-viewport'], meta_refresh_delay: ['meta-refresh'], blink_elem_deprecated: ['blink'], marquee_elem_avoid: ['marquee'],
  aria_hidden_nontabbable: ['aria-hidden-focus'], target_spacing_sufficient: ['target-size'], aria_accessiblename_exists: ['aria-command-name', 'aria-meter-name', 'aria-progressbar-name', 'aria-tooltip-name', 'aria-dialog-name'],
  element_id_unique: ['duplicate-id-aria'], label_name_visible: ['label-content-name-mismatch'], video_alt_exists: ['video-caption'], aria_attribute_allowed: ['aria-allowed-attr'],
  text_quoted_correctly: [], img_alt_redundant: [],
};

// Runs the engine on the page and returns failures axe did not already report on the same element.
export async function runEqualAccess(page, aceSource, axeViolations) {
  await page.addScriptTag({ content: aceSource });
  return page.evaluate(async ({ map, axe }) => {
    const report = await new window.ace.Checker().check(document, ['WCAG_2_2']);
    // The engine's paths look like /html[1]/body[1]/svg[2]; document.evaluate misses SVG elements, so walk them by hand.
    const byXpath = (x) => {
      let node = document;
      for (const step of x.split('/').filter(Boolean)) {
        const m = /^([^[]+)\[(\d+)\]$/.exec(step);
        if (!m || !node) return null;
        node = [...node.children].filter((c) => c.localName.toLowerCase() === m[1].toLowerCase())[Number(m[2]) - 1] ?? null;
      }
      return node === document ? null : node;
    };
    const axeEls = axe.flatMap((v) => v.targets.map((t) => { try { return { id: v.id, el: typeof t === 'string' ? document.querySelector(t) : null }; } catch { return { id: v.id, el: null }; } }));
    const axeRules = new Set(axe.map((v) => v.id));
    let duplicates = 0;
    const out = [];
    for (const r of report.results) {
      if (r.value[0] !== 'VIOLATION' || r.value[1] !== 'FAIL') continue;
      // axe already tests contrast, and this engine also flags text caught mid-animation (fading in).
      // It also flags every unlabelled SVG icon, though browsers ignore an SVG without role="img" (which axe tests).
      if (r.ruleId === 'text_contrast_sufficient' || r.ruleId === 'svg_graphics_labelled') continue;
      const same = map[r.ruleId] ?? [];
      const el = byXpath(r.path?.dom ?? '');
      if (!el) continue; // inside a frame or shadow root the scan cannot point to
      const pageLevel = el === document.documentElement || el === document.body;
      if (same.length && (pageLevel ? same.some((id) => axeRules.has(id)) : axeEls.some((a) => same.includes(a.id) && a.el && (a.el === el || a.el.contains(el) || el.contains(a.el))))) { duplicates++; continue; }
      // ARIA in HTML allows role=combobox on text and search inputs; this engine version flags it anyway.
      if (r.ruleId === 'aria_role_valid' && el?.matches?.('input[role=combobox]:is([type=text],[type=search],[type=email],[type=tel],[type=url],:not([type]))')) continue;
      const text = el ? (el.outerHTML || '').replace(/\s+/g, ' ').split('>')[0].slice(0, 200) + '>' : '';
      out.push({ ruleId: r.ruleId, message: r.message, element: text });
    }
    return { duplicates, failures: out };
  }, { map: ACE_TO_AXE, axe: axeViolations });
}
