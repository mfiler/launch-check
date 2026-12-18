// Loads a website once in a fresh browser, never clicks anything, and records
// everything the checks need. Checks never touch the browser themselves.
import { chromium } from 'playwright-core';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { detectPlatform } from './platforms.mjs';
import { loadCookieDb } from './cookie-db.mjs';

const require = createRequire(import.meta.url);
const axeSource = readFileSync(require.resolve('axe-core/axe.min.js'), 'utf8');
// The package's exports map hides these files, so locate them next to its main entry (dist/).
const autoconsentDist = dirname(require.resolve('@duckduckgo/autoconsent'));
const autoconsentScript = join(autoconsentDist, 'autoconsent.playwright.js');
const autoconsentRules = JSON.parse(readFileSync(join(autoconsentDist, '..', 'rules', 'rules.json'), 'utf8'));
const AXE_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
const EXTRA_PAGES = 3; // pages beyond the home page that get an accessibility scan

export async function collect(url) {
  const cookieDb = await loadCookieDb();
  const browser = await chromium.launch({ channel: 'chrome', headless: true });
  try {
    const context = await browser.newContext({ locale: 'en-US', bypassCSP: true }); // bypassCSP lets us inject axe-core
    const page = await context.newPage();
    const requests = [];
    page.on('request', (r) => requests.push({ url: r.url(), host: safeHost(r.url()), type: r.resourceType() }));

    const response = await page.goto(url, { waitUntil: 'load', timeout: 45000 });
    await page.waitForTimeout(4000); // let tag managers and consent scripts fire

    // Snapshot before any interaction, scrolling included.
    const finalUrl = page.url();
    const cookies = await context.cookies();
    const requestsBeforeScroll = requests.slice();
    const headers = response ? await response.allHeaders() : {};
    const html = (await page.content()).slice(0, 500000);
    const platform = detectPlatform(headers, html);

    const banner = { found: false, text: '', buttons: [] };
    for (const frame of page.frames()) {
      const b = await frame.evaluate(findConsentBanner).catch(() => null);
      if (b?.found) { Object.assign(banner, b); break; }
    }

    // Scroll to the bottom so lazily loaded footers (where legal links live) render.
    for (let i = 0; i < 15; i++) { await page.mouse.wheel(0, 3000); await page.waitForTimeout(200); }
    await page.waitForTimeout(1000);
    // Every clickable element, not only <a href>: some sites open legal pages in pop-ups from buttons
    // or href-less links ("Privacy policy" on Allbirds, "Your Privacy Choices" as a button).
    const links = await page.$$eval('a, button, [role=button], [role=link]', (els) =>
      els.map((el) => ({ text: (el.innerText || el.getAttribute('aria-label') || '').trim().slice(0, 120), href: el.href || null }))
        .filter((l) => l.text || l.href),
    );

    const axePages = [{ url: finalUrl, violations: await runAxe(page) }];

    const POLICY = /privacy (policy|notice|statement)|^privacy$|datenschutz|confidentialit|privacidad|privacybeleid/i;
    const policyLink = links.find((l) => l.href && (POLICY.test(l.text) || /privacy/i.test(l.href))) ?? links.find((l) => POLICY.test(l.text));
    let privacyPolicy = null;
    if (policyLink && !policyLink.href) privacyPolicy = { url: null, status: 200, text: '', popup: true, label: policyLink.text };
    else if (policyLink) {
      const p = await context.newPage();
      const res = await p.goto(policyLink.href, { waitUntil: 'domcontentloaded', timeout: 30000 }).catch(() => null);
      privacyPolicy = { url: policyLink.href, status: res?.status() ?? 0, text: res ? await p.innerText('body').catch(() => '') : '' };
      await p.close();
    }

    // Accessibility on a few more pages of the same site: lawsuits cite whatever page the plaintiff used.
    const host = safeHost(finalUrl);
    const internal = [...new Set(links.map((l) => l.href).filter((h) => h && safeHost(h) === host && /^https?:/.test(h) && !/\.(pdf|jpe?g|png|zip|docx?)$/i.test(h)).map((h) => h.split('#')[0]))]
      .filter((h) => h !== finalUrl && h !== privacyPolicy?.url).slice(0, EXTRA_PAGES);
    for (const href of internal) {
      const p = await context.newPage();
      try {
        const res = await p.goto(href, { waitUntil: 'load', timeout: 30000 });
        if (res && res.status() < 400) axePages.push({ url: p.url(), violations: await runAxe(p) });
      } catch { /* a page that fails to load is skipped, not reported as a violation */ }
      await p.close();
    }

    const gpcRequests = await requestsWithGpc(browser, finalUrl);
    const rejectTest = await rejectAndReload(browser, finalUrl);
    const label = (c) => ({ ...c, ocd: cookieDb.cookie(c.name) });

    return {
      url, finalUrl, siteHost: safeHost(finalUrl), status: response?.status() ?? 0,
      headers, html, platform: platform?.name ?? null, platformAdvice: platform?.advice ?? null,
      requests: requestsBeforeScroll, gpcRequests, cookies: cookies.map(label), links, banner, privacyPolicy,
      rejectTest: rejectTest.cookiesAfter ? { ...rejectTest, cookiesAfter: rejectTest.cookiesAfter.map(label) } : rejectTest,
      cookieDb: { available: cookieDb.available, entries: cookieDb.entries ?? 0 },
      axe: mergeAxe(axePages),
    };
  } finally {
    await browser.close();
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
  await page.goto(url, { waitUntil: 'load', timeout: 45000 }).catch(() => {});
  await page.waitForTimeout(4000);
  await context.close();
  return requests;
}

async function runAxe(page) {
  await page.addScriptTag({ content: axeSource });
  const r = await page.evaluate((tags) => window.axe.run(document, { runOnly: { type: 'tag', values: tags } }), AXE_TAGS);
  return r.violations.map((v) => ({ id: v.id, impact: v.impact, help: v.help, helpUrl: v.helpUrl, nodes: v.nodes.length }));
}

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

// A third, clean visit that acts like a visitor who clicks "reject all": DuckDuckGo's autoconsent
// (MPL-2.0) recognizes about 2,000 consent banners and clicks their reject path. The page is then
// reloaded, and every request and cookie on the reload is recorded, so the checks can see whether
// tracking really stops. Cosmetic rules (hiding a banner without answering it) are off on purpose.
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
    await page.waitForTimeout(5000);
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
