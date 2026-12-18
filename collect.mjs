// Loads a website once in a fresh browser, never clicks anything, and records
// everything the checks need. Checks never touch the browser themselves.
import { chromium } from 'playwright-core';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { detectPlatform } from './platforms.mjs';
import { loadCookieDb } from './cookie-db.mjs';
import { hostOf, sameSite, WIDGET_VENDORS } from './domains.mjs';
import { keyboardWalk, openConsentSettings, probe, readDns, readForms, readTransport, recordBodies, runEqualAccess, visitFlowPages, visitPages } from './collect-extra.mjs';
import { chromeProxyOptions, HOSTED, REFUSED, startProxy } from './net-guard.mjs';

const require = createRequire(import.meta.url);
const axeSource = readFileSync(require.resolve('axe-core/axe.min.js'), 'utf8');
// The package's exports map hides these files, so locate them next to its main entry (dist/).
const autoconsentDist = dirname(require.resolve('@duckduckgo/autoconsent'));
const autoconsentScript = join(autoconsentDist, 'autoconsent.playwright.js');
const autoconsentRules = JSON.parse(readFileSync(join(autoconsentDist, '..', 'rules', 'rules.json'), 'utf8'));
// IBM Equal Access is optional: without it the scan still runs and its check says it was skipped.
const aceSource = (() => { try { return readFileSync(require.resolve('accessibility-checker-engine/ace.js'), 'utf8'); } catch { return null; } })();
const AXE_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
const EXTRA_PAGES = 3; // pages beyond the home page that get an accessibility scan
// Extra Chrome flags as a JSON array. The check audit uses it to keep test pages' tracker requests
// from leaving the machine (--host-resolver-rules); normal scans leave it unset.
const chromeArgs = () => (process.env.SCANNER_CHROME_ARGS ? JSON.parse(process.env.SCANNER_CHROME_ARGS) : []);

// options.proxy: an http(s) or socks5 proxy URL, so the browser visits look like they come from the proxy's region.
// options.signal stops the scan by closing the browser (the hosted server's scan timeout).
export async function collect(url, onStep = () => {}, options = {}) {
  const { signal } = options;
  onStep(0);
  const cookieDb = await loadCookieDb();
  // Hosted mode always routes through the private-address guard; region proxies are for local scans.
  const guard = HOSTED ? await startProxy() : null;
  const viaGuard = guard ? chromeProxyOptions(guard) : { args: [] };
  const browser = await chromium.launch({ channel: 'chrome', headless: true, proxy: viaGuard.proxy ?? proxySettings(options.proxy), args: [...chromeArgs(), ...viaGuard.args] });
  const stop = () => browser.close().catch(() => {});
  signal?.addEventListener('abort', stop);
  try {
    const context = await browser.newContext({ locale: 'en-US', bypassCSP: true }); // bypassCSP lets us inject axe-core
    const page = await context.newPage();
    const requests = [];
    page.on('request', (r) => requests.push({ url: r.url(), host: safeHost(r.url()), type: r.resourceType() }));
    let siteHost = safeHost(url);
    const bodies = recordBodies(page, () => siteHost);

    const response = await page.goto(url, { waitUntil: 'load', timeout: 45000 }).catch((e) => { throw guard?.refused.length ? new Error(REFUSED) : e; });
    if (response?.headers()['x-launch-check-refused']) throw new Error(REFUSED);
    await page.waitForTimeout(4000); // let tag managers and consent scripts fire

    const finalUrl = page.url();
    siteHost = safeHost(finalUrl);
    const title = await page.title().catch(() => '');
    const headers = response ? await response.allHeaders() : {};
    const html = (await page.content()).slice(0, 500000);
    const platform = detectPlatform(headers, html);

    const banner = { found: false, text: '', buttons: [] };
    for (const frame of page.frames()) {
      const b = await frame.evaluate(findConsentBanner).catch(() => null);
      if (b?.found) { Object.assign(banner, b); break; }
    }

    // Lazy footers hold the legal links, and some sites fire pixels on first scroll.
    // Scrolling is not consent, so the "before consent" snapshot comes after it.
    await scrollThrough(page);
    const cookies = await context.cookies();
    const requestsBeforeConsent = requests.slice();
    // Every clickable element, not only <a href>: some sites open legal pages in pop-ups from buttons
    // or href-less links ("Privacy policy" on Allbirds, "Your Privacy Choices" as a button).
    const links = await page.$$eval('a, button, [role=button], [role=link]', (els) =>
      els.map((el) => ({ text: (el.innerText || el.getAttribute('aria-label') || '').trim().slice(0, 120), href: el.href || null }))
        .filter((l) => l.text || l.href),
    );
    const pageText = (await page.innerText('body').catch(() => '')).slice(0, 200000);
    const forms = await readForms(page).catch(() => []);
    const keyboard = await keyboardWalk(page).catch((e) => ({ tested: false, error: e.message.split('\n')[0] }));

    onStep(1);
    const aceRuns = [];
    const axePages = [{ url: finalUrl, violations: await testPage(page, aceRuns) }];

    const POLICY = /privacy (policy|notice|statement)|^privacy$|datenschutz|confidentialit|privacidad|privacybeleid/i;
    // The site's own policy: a same-site link first, then a pop-up control, then a policy hosted elsewhere.
    // Widget vendors' policies (Google's under reCAPTCHA, for one) are never the site's own.
    const candidates = links.filter((l) => (POLICY.test(l.text) || /privacy/i.test(l.href ?? '')) && !WIDGET_VENDORS.test(hostOf(l.href)));
    const policyLink = candidates.find((l) => l.href && sameSite(hostOf(l.href), hostOf(finalUrl)))
      ?? candidates.find((l) => !l.href && POLICY.test(l.text))
      ?? candidates.find((l) => l.href && /^https?:/.test(l.href));
    onStep(2);
    let privacyPolicy = null;
    if (policyLink && !policyLink.href) privacyPolicy = { url: null, status: 200, text: '', popup: true, label: policyLink.text };
    else if (policyLink) {
      const p = await context.newPage();
      const res = await p.goto(policyLink.href, { waitUntil: 'load', timeout: 30000 }).catch(() => null);
      privacyPolicy = {
        url: policyLink.href, offsite: !sameSite(hostOf(policyLink.href), hostOf(finalUrl)), status: res?.status() ?? 0,
        title: res ? await p.title().catch(() => '') : '', text: res ? await p.innerText('body').catch(() => '') : '',
      };
      await p.close();
    }

    // Accessibility on a few more pages of the same site: lawsuits cite whatever page the plaintiff used.
    const host = safeHost(finalUrl);
    const internal = [...new Set(links.map((l) => l.href).filter((h) => h && safeHost(h) === host && /^https?:/.test(h) && !/\.(pdf|jpe?g|png|zip|docx?)$/i.test(h)).map((h) => h.split('#')[0]))]
      .filter((h) => h !== finalUrl && h !== privacyPolicy?.url).slice(0, EXTRA_PAGES);
    onStep(3);
    for (const href of internal) {
      const p = await context.newPage();
      try {
        const res = await p.goto(href, { waitUntil: 'load', timeout: 30000 });
        if (res && res.status() < 400) axePages.push({ url: p.url(), violations: await testPage(p, aceRuns) });
      } catch { /* a page that fails to load is skipped, not reported as a violation */ }
      await p.close();
    }

    onStep(4);
    const gpc = await requestsWithGpc(browser, finalUrl);
    onStep(5);
    const rejectTest = await rejectAndReload(browser, finalUrl);
    onStep(6);
    const pages = await visitPages(context, links, finalUrl, [privacyPolicy?.url]);
    const flowPages = await visitFlowPages(context, links, finalUrl, platform?.name);
    const consentLayer = banner.found ? await consentSettings(context, finalUrl) : null;
    const [probes, dns, transport] = await Promise.all([probe(new URL(finalUrl).origin, bodies.scripts), readDns(siteHost), readTransport(siteHost)]);
    const label = (c) => ({ ...c, ocd: cookieDb.cookie(c.name) });

    return {
      url, finalUrl, siteHost: safeHost(finalUrl), status: response?.status() ?? 0, title,
      headers, html, platform: platform?.name ?? null, platformAdvice: platform?.advice ?? null,
      requests: [...requestsBeforeConsent, ...flowPages.flatMap((f) => f.requests)], gpcLoaded: gpc.loaded, gpcRequests: gpc.requests, cookies: cookies.map(label), links, banner, privacyPolicy,
      rejectTest: rejectTest.cookiesAfter ? { ...rejectTest, cookiesAfter: rejectTest.cookiesAfter.map(label) } : rejectTest,
      cookieDb: { available: cookieDb.available, entries: cookieDb.entries ?? 0 },
      axe: mergeAxe(axePages),
      pageText, forms: [...forms, ...flowPages.flatMap((f) => f.forms)], pages, scripts: bodies.scripts, json: bodies.json, probes, dns,
      keyboard, equalAccess: mergeAce(aceRuns), consentLayer, transport,
      flowPages: flowPages.map(({ requests, forms: f, ...rest }) => ({ ...rest, requests: requests.length, forms: f.length })),
      origin: proxyLabel(options.proxy),
    };
  } finally {
    signal?.removeEventListener('abort', stop);
    await browser.close();
    await guard?.close();
  }
}

// A fresh tab in the same unconsented session, so opening the settings cannot change the home page's evidence.
// Opening the banner's settings is not consent; the before-consent cookies and requests were recorded earlier.
async function consentSettings(context, url) {
  const p = await context.newPage();
  try {
    await p.goto(url, { waitUntil: 'load', timeout: 45000 });
    await p.waitForTimeout(3000);
    return await openConsentSettings(p);
  } catch (e) {
    return { opened: false, control: null, error: e.message.split('\n')[0] };
  } finally {
    await p.close().catch(() => {});
  }
}

// A second, clean visit that sends the Global Privacy Control opt-out signal,
// both as the Sec-GPC header and as navigator.globalPrivacyControl.
async function requestsWithGpc(browser, url) {
  const context = await browser.newContext({ locale: 'en-US', extraHTTPHeaders: { 'Sec-GPC': '1' } });
  await context.addInitScript(() => Object.defineProperty(Navigator.prototype, 'globalPrivacyControl', { get: () => true }));
  const page = await context.newPage();
  const requests = [];
  page.on('request', (r) => requests.push({ url: r.url(), host: safeHost(r.url()), type: r.resourceType() }));
  const loaded = await page.goto(url, { waitUntil: 'load', timeout: 45000 }).then((r) => !!r && r.status() < 400).catch(() => false);
  if (loaded) { await page.waitForTimeout(4000); await scrollThrough(page); }
  await context.close();
  return { loaded, requests };
}

async function scrollThrough(page) {
  for (let i = 0; i < 15; i++) { await page.mouse.wheel(0, 3000); await page.waitForTimeout(200); }
  await page.waitForTimeout(1000);
}

async function runAxe(page) {
  await page.addScriptTag({ content: axeSource });
  const r = await page.evaluate((tags) => window.axe.run(document, { runOnly: { type: 'tag', values: tags } }), AXE_TAGS);
  return r.violations.map((v) => ({
    id: v.id, impact: v.impact, help: v.help, helpUrl: v.helpUrl, nodes: v.nodes.length,
    targets: v.nodes.slice(0, 100).map((n) => (n.target.length === 1 && typeof n.target[0] === 'string' ? n.target[0] : null)).filter(Boolean),
  }));
}

// axe first, then IBM Equal Access on the same page state, keeping only what axe missed.
async function testPage(page, aceRuns) {
  const violations = await runAxe(page);
  if (aceSource) {
    const ace = await runEqualAccess(page, aceSource, violations).catch((e) => ({ error: e.message.split('\n')[0] }));
    aceRuns.push({ url: page.url(), ...ace });
  }
  return violations.map(({ targets, ...v }) => v);
}

function mergeAce(runs) {
  if (!aceSource) return { available: false, reason: 'The accessibility-checker-engine package is not installed.' };
  const ok = runs.filter((r) => !r.error);
  if (!ok.length) return { available: false, reason: runs[0]?.error ?? 'The engine did not run.' };
  const byRule = new Map();
  for (const run of ok) {
    for (const f of run.failures) {
      const m = byRule.get(f.ruleId) ?? { ruleId: f.ruleId, message: f.message, count: 0, pages: [], samples: [] };
      m.count++;
      if (!m.pages.includes(run.url)) m.pages.push(run.url);
      if (m.samples.length < 3 && f.element) m.samples.push(f.element);
      byRule.set(f.ruleId, m);
    }
  }
  return { available: true, pagesScanned: ok.map((r) => r.url), duplicates: ok.reduce((n, r) => n + r.duplicates, 0), violations: [...byRule.values()] };
}

// Playwright wants the proxy's credentials apart from its address.
function proxySettings(proxy) {
  if (!proxy) return undefined;
  const u = new URL(proxy);
  return { server: `${u.protocol}//${u.host}`, ...(u.username ? { username: decodeURIComponent(u.username), password: decodeURIComponent(u.password) } : {}) };
}
// Names the proxy by host only, so a report never repeats its password.
export const proxyLabel = (proxy) => (proxy ? new URL(proxy).host : 'direct');

// One entry per rule across all scanned pages, with the pages it failed on.
function mergeAxe(pages) {
  const byRule = new Map();
  for (const { url, violations } of pages) {
    for (const v of violations) {
      const m = byRule.get(v.id) ?? { ...v, nodes: 0, pages: [] };
      m.nodes += v.nodes; m.pages.push(url);
      byRule.set(v.id, m);
    }
  }
  return { pagesScanned: pages.map((p) => p.url), violations: [...byRule.values()] };
}

// A clean visit that clicks "reject all" with DuckDuckGo's autoconsent (MPL-2.0), then records the reload.
// Cosmetic rules (hiding a banner without answering it) stay off, since hiding is not rejecting.
async function rejectAndReload(browser, url) {
  const context = await browser.newContext({ locale: 'en-US' });
  const state = { cmp: null, popupFound: false, optOut: null, error: null };
  let finish; const done = new Promise((r) => (finish = r));
  await context.exposeBinding('autoconsentSendMessage', async ({ frame }, msg) => {
    const reply = (m) => frame.evaluate((x) => window.autoconsentReceiveMessage(x), m).catch(() => {});
    switch (msg.type) {
      case 'init': return reply({ type: 'initResp', rules: autoconsentRules, config: {
        enabled: true, autoAction: 'optOut', disabledCmps: [], enablePrehide: false, enableCosmeticRules: false,
        enableGeneratedRules: true, detectRetries: 20, isMainWorld: false, prehideTimeout: 2000,
        enableHeuristicDetection: true, enablePopupMutationObserver: true, visualTest: false, performanceLoggingEnabled: false,
        heuristicPopupSearchTimeout: 2000, enableHeuristicHitTest: false, heuristicMode: 'reject',
        logs: { lifecycle: false, rulesteps: false, detectionsteps: false, evals: false, errors: false, messages: false, waits: false },
      } });
      case 'eval': {
        let result = false;
        try { result = await frame.evaluate(msg.code); } catch { /* the rule's check failed on this page */ }
        return reply({ type: 'evalResp', id: msg.id, result });
      }
      case 'cmpDetected': state.cmp ??= msg.cmp; return;
      case 'popupFound': state.popupFound = true; state.cmp = msg.cmp; return;
      case 'optOutResult': state.optOut = !!msg.result; state.cmp = msg.cmp; if (!msg.result) finish(); return;
      case 'autoconsentDone': finish(); return;
      case 'autoconsentError': state.error = String(msg.details?.msg ?? 'error'); return;
    }
  });
  await context.addInitScript({ path: autoconsentScript });
  const page = await context.newPage();
  try {
    await page.goto(url, { waitUntil: 'load', timeout: 45000 });
    await Promise.race([done, page.waitForTimeout(15000)]);
    if (!state.optOut) { await context.close(); return state; }
    await page.waitForTimeout(2000); // let the consent tool save the choice
    const requestsAfter = [];
    page.on('request', (r) => requestsAfter.push({ url: r.url(), host: safeHost(r.url()), type: r.resourceType() }));
    await page.reload({ waitUntil: 'load', timeout: 45000 });
    await page.waitForTimeout(4000);
    await scrollThrough(page);
    const cookiesAfter = await context.cookies();
    return { ...state, requestsAfter, cookiesAfter };
  } catch (e) {
    return { ...state, error: e.message.split('\n')[0] };
  } finally {
    await context.close().catch(() => {});
  }
}

function safeHost(u) {
  try { return new URL(u).hostname; } catch { return ''; }
}

// Runs inside each frame. A banner is the smallest visible block that talks about cookies and
// has a visible accept control, or the whole document of a consent-platform iframe.
function findConsentBanner() {
  const visible = (el) => { const r = el.getBoundingClientRect(); const s = getComputedStyle(el); return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none'; };
  // Every banner has an accept control. Requiring one rules out headlines and "Subscribe" boxes.
  const hasAccept = (el) => [...el.querySelectorAll('button,[role=button],input[type=button],input[type=submit],a')]
    .some((b) => visible(b) && /^(accept|agree|allow|consent|ok|got it|i agree|yes)|accept|akzeptieren|accepter|aceptar|zustimm/i.test((b.innerText || b.value || '').trim().slice(0, 40)));
  const cmpFrame = window !== window.top && /consent|cmp|privacy-mgmt|sourcepoint|onetrust|cookiebot|didomi|quantcast|trustarc|usercentrics/i.test(location.href);
  let el = null;
  if (cmpFrame && document.body && hasAccept(document.body)) el = document.body;
  else {
    const candidates = [...document.querySelectorAll('div,section,aside,dialog,form,[role=dialog],[role=alertdialog]')]
      .filter((e) => /cookie|consent|tracking technolog/i.test(e.innerText || '') && (e.innerText || '').length < 3000)
      .filter((e) => visible(e) && hasAccept(e));
    candidates.sort((a, b) => a.innerText.length - b.innerText.length);
    el = candidates[0];
  }
  if (!el) return { found: false };
  const buttons = [...el.querySelectorAll('button,a,input[type=button],input[type=submit]')]
    .filter(visible).map((b) => (b.innerText || b.value || b.getAttribute('aria-label') || '').trim()).filter(Boolean);
  return { found: true, text: el.innerText.trim().slice(0, 300), buttons };
}
