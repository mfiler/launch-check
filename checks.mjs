// The check registry. Each check is a pure function over the evidence that collect.mjs gathered.
// To add a check, add one entry. `rules` says which law in which region the check speaks to,
// and the report groups results by those regions.
//
// status: 'fail' (clear problem), 'warn' (likely problem or guidance not met),
//         'manual' (a person must judge), 'pass'.

import { hostOf, sameSite } from './domains.mjs';

// Backup host lists for the Open Cookie Database. A host missing here is not seen as a tracker,
// which is why every "no tracker" result says "known".
export const REPLAY_HOSTS = /(hotjar\.(com|io)|fullstory\.com|clarity\.ms|logrocket\.(io|com)|lr-ingest\.(io|com)|lr-in(-prod)?\.com|mouseflow\.com|smartlook\.(com|cloud)|quantummetric\.com|contentsquare\.net|inspectlet\.com|luckyorange\.(com|net)|posthog\.com|heapanalytics\.com|sessioncam\.com|decibelinsight\.net|glassboxdigital\.io)/i;
export const AD_HOSTS = /(doubleclick\.net|googleadservices\.com|googlesyndication\.com|google\.com\/(pagead|ccm|ads)|facebook\.net|facebook\.com\/tr|analytics\.tiktok\.com|px\.ads\.linkedin\.com|snap\.licdn\.com|bat\.bing\.com|ct\.pinterest\.com|alb\.reddit\.com|pixel-config\.reddit\.com|analytics\.twitter\.com|t\.co\/i\/adsct|ads-twitter\.com|tr\.snapchat\.com|amazon-adsystem\.com|q\.quora\.com|sp\.analytics\.yahoo\.com|criteo\.(com|net)|taboola\.com|outbrain\.com|adnxs\.com|adroll\.com|rubiconproject\.com|pubmatic\.com|openx\.net|casalemedia\.com|quantserve\.com|scorecardresearch\.com)/i;
export const ANALYTICS_HOSTS = /(google-analytics\.com|googletagmanager\.com|segment\.(io|com)|mixpanel\.com|amplitude\.com|heap\.io|kissmetrics\.(com|io)|chartbeat\.(com|net)|newrelic\.com\/.*\/events)/i;
export const TRACKER_HOSTS = new RegExp([REPLAY_HOSTS, AD_HOSTS, ANALYTICS_HOSTS].map((r) => r.source).join('|'), 'i');
export const TRACKER_COOKIES = /^(_ga|_gid|_gat|_gcl_|_fbp|_fbc|_hj|_clck|_clsk|_uet|_ttp|ajs_|mp_|_pin_|IDE$|NID$|__gads|_scid|_rdt_uuid|_tt_|personalization_id|_lr_|ph_)/;

// Match on host and path only. Query strings often name other domains and cause false hits.
export const hostPath = (r) => { try { const u = new URL(r.url); return u.hostname + u.pathname; } catch { return ''; } };

// A cookie is non-essential if the Open Cookie Database files it under analytics, marketing or
// personalization, if its name matches a known tracker, or if a third party set it.
// A third-party cookie the database files as functional or security (Cloudflare bot checks, Stripe
// fraud checks), or one named as essential (Shopify's _shop_app_essential), is not tracking.
const NON_ESSENTIAL = new Set(['Analytics', 'Marketing', 'Personalization']);
const ESSENTIAL = new Set(['Functional', 'Security', 'Necessary']);
export const isTrackingCookie = (c, siteHost) => NON_ESSENTIAL.has(c.ocd?.category) || TRACKER_COOKIES.test(c.name)
  || (!sameSite(c.domain, siteHost) && !ESSENTIAL.has(c.ocd?.category) && !/essential/i.test(c.name));
export const describeCookie = (c) => `cookie: ${c.name} (${c.ocd ? `${c.ocd.platform}, ${c.ocd.category}` : c.domain})`;

// Downloading a tracker's code is not the same as sending it data. Only requests that are not plain
// code or style files count as contact (Le Monde's banner fetched amplitude-4.2.1-min.gz.js, sending nothing).
export const sendsData = (r) => { try { return !/\.(m?js|css|woff2?|ttf|otf|map)$/i.test(new URL(r.url).pathname); } catch { return true; } };
export const trackerHosts = (reqs, re = TRACKER_HOSTS) => [...new Set(reqs.filter((r) => re.test(hostPath(r)) && sendsData(r)).map((r) => r.host))];

// Links that belong to the site itself: same-site addresses, or controls with no address (pop-ups).
// A link to another company's page (Google's terms under reCAPTCHA) is not the site's own.
export const ownLinks = (ev) => ev.links.filter((l) => !l.href || !/^https?:/.test(l.href) || sameSite(hostOf(l.href), ev.siteHost));
export const list = (items, max = 6) => items.slice(0, max).join(', ') + (items.length > max ? `, and ${items.length - max} more` : '');
export const trackerNames = (hosts, cookies) => [...hosts, ...cookies.map((c) => `the ${c.name} cookie`)];
export const trackingBeforeConsent = (ev) => ({ hosts: trackerHosts(ev.requests), cookies: ev.cookies.filter((c) => isTrackingCookie(c, ev.siteHost)) });

// Keyword search over the privacy policy page, one check per legal regime.
export function policyTopicsCheck(id, title, rules, topics) {
  return {
    id, area: 'Legal pages', title, rules,
    fix: 'Add a section to the privacy policy for each missing topic, or confirm the policy covers it in other words.',
    run: (ev) => {
      const text = ev.privacyPolicy?.text ?? '';
      if (!text) return { status: 'manual', detail: 'The scan had no privacy policy text to read.', fix: 'Fix the privacy policy link first (see that finding), then rescan.' };
      const missing = Object.entries(topics).filter(([, re]) => !re.test(text)).map(([t]) => t);
      if (!missing.length) return { status: 'pass', detail: 'The policy mentions every topic this check looks for. The search is by keyword, so a lawyer still needs to read it.' };
      return {
        status: 'warn',
        detail: `The policy never mentions: ${missing.join('; ')}. The search is by keyword, so the policy may cover a topic in other words.`,
        fix: `Add a section on each of these: ${missing.join('; ')}. If the policy already covers one in other words, leave it as it is.`,
      };
    },
  };
}

const MANUAL_REJECT = 'In a private browser window, click "reject", reload the page, and check the developer tools Network tab for analytics or ad requests.';

export const NOT_FOUND = /\b(404|page not found|not be found|was not found|could not be found|page (doesn.t|does not) exist|no longer available)\b/i;

export const EU_COOKIE ={ region: 'EU', law: 'ePrivacy Directive', cite: 'Art. 5(3)' };
export const UK_COOKIE = { region: 'UK', law: 'PECR', cite: 'Reg. 6' };

export const checks = [
  {
    id: 'https',
    area: 'Security',
    title: 'Pages load over HTTPS',
    fix: 'Install a TLS certificate (most hosts offer one free) and redirect every HTTP address to HTTPS.',
    rules: [
      { region: 'EU', law: 'GDPR', cite: 'Art. 32' },
      { region: 'UK', law: 'UK GDPR', cite: 'Art. 32' },
    ],
    run: (ev) => ev.finalUrl.startsWith('https://')
      ? { status: 'pass', detail: 'The home page ends on an HTTPS address.' }
      : { status: 'fail', detail: `The home page ends on ${ev.finalUrl}, a plain HTTP address. Anything a visitor types there, such as a name or email address, travels unencrypted.` },
  },
  {
    id: 'trackers-before-consent',
    area: 'Cookies and consent',
    title: 'No tracking before the visitor agrees',
    fix: 'Set the consent tool or tag manager to load trackers, and set their cookies, only after the visitor clicks accept.',
    rules: [
      EU_COOKIE, { ...UK_COOKIE, cite: 'Reg. 6, as amended by the Data (Use and Access) Act 2025' },
      { region: 'CA-QC', law: 'Quebec private sector privacy act (Law 25): identifying, locating or profiling technology off by default', cite: 's. 8.1' },
      { region: 'BR', law: 'LGPD; ANPD cookie guide (2022)', cite: 'Art. 7, I and Art. 8' },
    ],
    run: (ev, regions = []) => {
      const { hosts, cookies } = trackingBeforeConsent(ev);
      if (!hosts.length && !cookies.length) return { status: 'pass', detail: 'While the page loaded and scrolled, before any click, it contacted no known tracker and set no tracking cookie.' };
      // Since 5 February 2026 UK law lets a site set its own statistics cookies without consent if
      // visitors are told and can opt out. Advertising, replay and third-party cookies still need consent.
      const statsOnly = !trackerHosts(ev.requests, AD_HOSTS).length && !trackerHosts(ev.requests, REPLAY_HOSTS).length
        && cookies.every((c) => sameSite(c.domain, ev.siteHost) && (c.ocd?.category === 'Analytics' || /^(_ga|_gid|_gat)/.test(c.name)));
      if (statsOnly && regions.includes('UK') && !regions.includes('EU') && !regions.includes('ALL')) return {
        status: 'warn',
        detail: `Before any click the page set only statistics cookies (${list(cookies.map((c) => c.name))}). UK law has allowed this without consent since February 2026, but only if visitors are told and can opt out, and only if the analytics provider does not use the data for its own purposes.`,
        fix: 'Tell visitors about these statistics cookies and give them a way to switch them off, or ask for consent first. Check that the analytics provider acts only as your processor.',
        evidence: cookies.map(describeCookie),
      };
      return {
        // A cookie on the device is what Art. 5(3) forbids. A request alone may only load a script.
        status: cookies.length ? 'fail' : 'warn',
        detail: `Before the visitor clicked anything, the page contacted ${hosts.length} tracker host(s) and set ${cookies.length} tracking or third-party cookie(s). Scrolling does not count as consent.`,
        fix: `Set the consent tool or tag manager to load these only after the visitor clicks accept: ${list(trackerNames(hosts, cookies))}.`,
        evidence: [...hosts.map((h) => `request: ${h}`), ...cookies.map(describeCookie)],
      };
    },
  },
  {
    id: 'reject-works',
    area: 'Cookies and consent',
    title: 'Clicking "reject" stops tracking',
    fix: 'Set the consent tool so "reject" blocks every analytics and advertising tag, including tags added through the tag manager, and sets none of their cookies. Then rescan.',
    rules: [
      { region: 'EU', law: 'ePrivacy Directive', cite: 'Art. 5(3), with GDPR Art. 7(3)' },
      { region: 'UK', law: 'PECR', cite: 'Reg. 6' },
      { region: 'US-CA', law: 'CCPA/CPRA (opt-out must be honoured; no dark patterns)', cite: 'Civ. Code 1798.120, 1798.140(l); CCPA Regs 7004' },
      { region: 'BR', law: 'LGPD (consent can be withdrawn); ANPD cookie guide (2022)', cite: 'Art. 8 §5' },
    ],
    run: (ev) => {
      const t = ev.rejectTest;
      if (!t?.cmp && !t?.popupFound) {
        if (ev.banner.found) return { status: 'manual', detail: 'The scan found a banner, but its automatic reject tool does not know this banner, so it could not click "reject".', fix: MANUAL_REJECT };
        const { hosts, cookies } = trackingBeforeConsent(ev);
        return hosts.length || cookies.length
          ? {
            status: 'fail',
            detail: `No consent banner was found, so visitors have no way to refuse tracking. The page contacted ${hosts.length} tracker host(s) and set ${cookies.length} tracking cookie(s) anyway.`,
            fix: `Add a consent banner with a "Reject all" button, and load these only after the visitor accepts: ${list(trackerNames(hosts, cookies))}.`,
            evidence: [...hosts.map((h) => `request: ${h}`), ...cookies.map(describeCookie)],
          }
          : { status: 'pass', detail: 'No consent banner and no known tracking, so there is nothing to reject.' };
      }
      if (!t.optOut) return { status: 'manual', detail: `The scan recognized the ${t.cmp} banner but could not finish clicking "reject"${t.error ? ` (${t.error})` : ''}.`, fix: MANUAL_REJECT };
      const hosts = trackerHosts(t.requestsAfter ?? []);
      const cookies = (t.cookiesAfter ?? []).filter((c) => isTrackingCookie(c, ev.siteHost));
      if (!hosts.length && !cookies.length) return { status: 'pass', detail: `After rejecting through the ${t.cmp} banner and reloading, the page contacted no known tracker and set no tracking cookie.` };
      return {
        status: cookies.length ? 'fail' : 'warn',
        detail: `After rejecting through the ${t.cmp} banner and reloading, the page still contacted ${hosts.length} tracker host(s) and kept ${cookies.length} tracking cookie(s). Some of these cookies may be left over from before the click.`,
        fix: `Set the ${t.cmp} banner so "reject" blocks these, including tags added through the tag manager: ${list(trackerNames(hosts, cookies))}. Then rescan.`,
        evidence: [...hosts.map((h) => `request after reject: ${h}`), ...cookies.map(describeCookie)],
      };
    },
  },
  {
    id: 'consent-banner',
    area: 'Cookies and consent',
    title: 'Consent banner offers "reject" as easily as "accept"',
    fix: 'Add a "Reject all" button to the first screen of the banner, the same size and style as "Accept all".',
    rules: [
      { ...EU_COOKIE, cite: 'Art. 5(3), with GDPR Art. 4(11) and 7; EDPB Cookie Banner Taskforce report (2023)' },
      { ...UK_COOKIE, cite: 'Reg. 6; ICO cookie guidance' },
    ],
    run: (ev) => {
      const trackers = trackerHosts(ev.requests).length > 0;
      if (!ev.banner.found) {
        return trackers
          ? { status: 'fail', detail: 'The page loads trackers, but no cookie banner was found, so visitors are never asked.', fix: 'Add a cookie banner with "Accept all" and "Reject all" buttons on its first screen, and hold trackers until the visitor accepts.' }
          : { status: 'manual', detail: 'No cookie banner was found. That is fine only if no page sets analytics, advertising or other non-essential cookies.', fix: 'Check the pages the scan did not open, such as sign-up and checkout, for non-essential cookies. If any page sets them, add a banner with a "Reject all" button.' };
      }
      // Pass only on a recognized reject control. A banner whose buttons match neither list is not a pass.
      const reject = ev.banner.buttons.some((b) => /reject|decline|refuse|deny|disagree|no,? thanks|necessary (cookies )?only|only (the )?necessary|essential (cookies )?only|only essential|strictly necessary only|without accepting|continue without|ablehnen|refuser|rechazar|rifiuta|weigeren/i.test(b));
      const evidence = [`banner text: "${ev.banner.text.slice(0, 160)}"`, `buttons: ${ev.banner.buttons.join(' | ')}`];
      if (!reject) return { status: 'warn', detail: 'The banner has no reject button on its first screen. Refusing takes more clicks than accepting.', evidence };
      return { status: 'pass', detail: 'The banner shows a reject option on its first screen.', evidence };
    },
  },
  {
    id: 'privacy-policy-present',
    area: 'Legal pages',
    title: 'Privacy policy is linked and loads',
    fix: 'Add a "Privacy policy" link to the footer of every page, pointing to a page with the full policy.',
    rules: [
      { region: 'EU', law: 'GDPR', cite: 'Art. 12-13' },
      { region: 'UK', law: 'UK GDPR', cite: 'Art. 12-13' },
      { region: 'US-CA', law: 'CalOPPA', cite: 'Cal. Bus. & Prof. Code 22575' },
      { region: 'US-CA', law: 'CCPA/CPRA', cite: 'Civ. Code 1798.130(a)(5)' },
      { region: 'AU', law: 'Privacy Act 1988', cite: 'APP 1.3' },
    ],
    run: (ev) => {
      if (!ev.privacyPolicy) return { status: 'fail', detail: 'The home page has no link to a privacy policy.' };
      if (ev.privacyPolicy.popup) return { status: 'manual', detail: `"${ev.privacyPolicy.label}" opens the policy in a pop-up with no address of its own, so the scan could not read it.`, fix: 'Publish the policy on its own page, so app stores, emails and forms can link to it, and link that page from the footer.' };
      const p = ev.privacyPolicy;
      const relink = `Repair the link to ${p.url}, or point it at the current policy page.`;
      if (p.status >= 400 || p.status === 0) return { status: 'fail', detail: `The privacy policy link returns HTTP ${p.status}.`, fix: relink, evidence: [p.url] };
      // Many sites answer every address with HTTP 200, so read what the page says.
      if (NOT_FOUND.test(`${p.title ?? ''} ${(p.text ?? '').slice(0, 400)}`)) return { status: 'fail', detail: 'The privacy policy link opens a "page not found" page.', fix: relink, evidence: [p.url] };
      if ((p.text ?? '').length < 200) return { status: 'manual', detail: 'The privacy policy page loaded, but the scan read almost no text on it. The text may load in a way the scan cannot see.', fix: `Open ${p.url} and confirm it shows the full policy.`, evidence: [p.url] };
      if (!/privacy|personal (data|information)|datos personales|privacidad|données personnelles|vie privée|confidentialité|dados pessoais|privacidade|datenschutz|personenbezogen|persoonsgegevens|privacybeleid/i.test(p.text)) return { status: 'fail', detail: 'The privacy policy link opens a page that never mentions privacy or personal data.', fix: relink, evidence: [p.url] };
      if (p.offsite) return { status: 'manual', detail: `The privacy policy is hosted on another website (${hostOf(p.url)}).`, fix: `Confirm the policy at ${p.url} names this business and describes its own data use, not a vendor's.`, evidence: [p.url] };
      return { status: 'pass', detail: 'The privacy policy link opens a page about personal data.', evidence: [p.url] };
    },
  },
  policyTopicsCheck('privacy-policy-gdpr', 'Privacy policy covers GDPR notice topics', [
    { region: 'EU', law: 'GDPR', cite: 'Art. 13(1)-(2)' },
    { region: 'UK', law: 'UK GDPR', cite: 'Art. 13(1)-(2)' },
  ], {
    'who controls the data / contact': /contact|controller|data protection officer|dpo/i,
    'legal basis': /legal basis|lawful basis|legitimate interest/i,
    'how long data is kept': /retain|retention|how long/i,
    'right to access': /subject access|right (of|to) (request )?access|access (to )?(your|the) (personal )?(data|information)/i,
    'right to delete': /eras|delet/i,
    'right to complain to a regulator': /supervisory authority|lodge a complaint|regulator|\bico\b/i,
  }),
  policyTopicsCheck('privacy-policy-ccpa', 'Privacy policy covers California notice topics', [
    { region: 'US-CA', law: 'CCPA/CPRA', cite: 'Civ. Code 1798.110, 1798.130; CCPA Regs 7011' },
  ], {
    'California rights': /california|ccpa|cpra/i,
    'categories of personal information': /categor(y|ies) of personal (information|data)/i,
    'right to opt out of sale or sharing': /do not sell|sell or share|opt.out/i,
  }),
  {
    id: 'ccpa-opt-out-link',
    area: 'Legal pages',
    title: 'Footer has a "Do Not Sell or Share" opt-out link',
    fix: 'Add a "Do Not Sell or Share My Personal Information" or "Your Privacy Choices" link to the footer, and make it turn off ad pixels for that visitor.',
    rules: [{ region: 'US-CA', law: 'CCPA/CPRA', cite: 'Civ. Code 1798.135' }],
    run: (ev) => {
      // Only the opt-out California names counts, not a newsletter or email opt-out.
      const link = ev.links.find((l) => /do not (sell|share)|sell or share|your (privacy|california privacy) choices|opt.out of (the )?(sale|sharing|targeted)|limit the use of my sensitive/i.test(l.text));
      if (link) return { status: 'pass', detail: `The page links "${link.text}".` };
      const ads = trackerHosts(ev.requests, AD_HOSTS);
      return ads.length
        ? { status: 'warn', detail: `The site loads ad pixels (${list(ads, 3)}), which California counts as sharing personal information, but no opt-out link was found. The link is required only if the business meets a CCPA threshold (Civ. Code 1798.140(d)). Some sites show it only to visitors from states that require it, so this scan's location matters.` }
        : { status: 'manual', detail: 'No opt-out link was found and no known ad pixel loads. The link is required only if the business meets a CCPA threshold (Civ. Code 1798.140(d)) and sells or shares personal information.', fix: 'Confirm whether the business sells or shares personal information, including through pixels on pages the scan did not open. If it does, add the link.' };
    },
  },
  {
    id: 'gpc-honored',
    area: 'Cookies and consent',
    title: 'Ad pixels stop when the browser sends Global Privacy Control',
    fix: 'Set the consent tool or tag manager to treat the Global Privacy Control signal as an opt-out of sale and sharing, and block or restrict ad pixels when it is present.',
    rules: [
      { region: 'US-CA', law: 'CCPA/CPRA', cite: 'CCPA Regs 7025' },
      { region: 'US', law: 'State privacy laws with universal opt-out (e.g. CO, CT, TX, OR, MT, NJ)', cite: 'varies by state' },
    ],
    run: (ev) => {
      const adHosts = (reqs) => trackerHosts(reqs, AD_HOSTS);
      // Only the home page is visited twice, so compare like with like.
      const before = adHosts(ev.requests.filter((r) => !r.page));
      if (ev.gpcLoaded === false) return { status: 'manual', detail: 'The second visit, with the Global Privacy Control signal on, failed to load, so this was not tested.', fix: 'Rescan, or open the site in a browser that sends the signal (Brave, DuckDuckGo, or Firefox with it turned on) and watch for ad requests.' };
      const after = adHosts(ev.gpcRequests);
      if (!before.length) return { status: 'pass', detail: 'No known ad pixel loads, so there is nothing for the signal to turn off.' };
      if (!after.length) return { status: 'pass', detail: `${before.length} ad host(s) load on a normal visit, and none load with the Global Privacy Control signal on.` };
      return {
        status: 'warn',
        detail: `${after.length} of ${before.length} ad host(s) still load with the Global Privacy Control signal on. Some pixels accept the signal and limit what they collect instead of not loading, so confirm by hand.`,
        fix: `Set the consent tool or tag manager to treat the signal as an opt-out of sale and sharing, and block or restrict these: ${list(after)}.`,
        evidence: after.map((h) => `still loads with GPC: ${h}`),
      };
    },
  },
  {
    id: 'pixel-lawsuit-risk',
    area: 'Cookies and consent',
    title: "Session-replay and ad pixels wait for the visitor's choice",
    fix: 'Load session-replay tools and ad pixels only after the visitor sees a notice and agrees. Ask a lawyer about exposure under the California Invasion of Privacy Act.',
    // SB 690 (signed 30 September 2026) leaves only the Attorney General able to sue under 638.51 for
    // website and app conduct. Private wiretap suits under 631 and 632 continue.
    rules: [{ region: 'US-CA', law: 'California Invasion of Privacy Act (private wiretap suits; pen-register claims now only by the Attorney General)', cite: 'Cal. Penal Code 631, 632, 638.51; SB 690 (2026)' }],
    run: (ev) => {
      const hosts = [...new Set([...trackerHosts(ev.requests, REPLAY_HOSTS), ...trackerHosts(ev.requests, AD_HOSTS)])];
      if (!hosts.length) return { status: 'pass', detail: 'No known session-replay tool or ad pixel loads before the visitor clicks anything.' };
      const replay = hosts.filter((h) => REPLAY_HOSTS.test(h));
      return {
        status: 'warn',
        detail: `${hosts.length} pixel host(s) load before the visitor clicks anything${replay.length ? `, including ${replay.length} session-replay tool(s) that record what visitors type and click` : ''}. ${ev.banner.found ? 'A banner is shown, but the pixels load before the visitor answers it.' : 'No notice or banner was found.'} California wiretap class actions (Penal Code 631) target this pattern, and the Attorney General can bring pen-register claims (638.51).`,
        fix: `Load these only after the visitor sees a notice and agrees: ${list(hosts)}. Ask a lawyer about exposure under the California Invasion of Privacy Act.`,
        evidence: hosts,
      };
    },
  },
  {
    id: 'terms-present',
    area: 'Legal pages',
    title: 'Terms of service are linked',
    fix: 'Publish terms of service on the site and link them from the footer.',
    rules: [{ region: 'ALL', law: 'Contract law (best practice)', cite: 'not a statute' }],
    run: (ev) => ownLinks(ev).some((l) => /terms|conditions|\btos\b|agb|cgu|condiciones/i.test(l.text + ' ' + (l.href ?? '')))
      ? { status: 'pass', detail: 'The page links to terms of service on this site.' }
      : { status: 'warn', detail: 'The home page has no link to terms of service on this site. No statute requires terms everywhere, but terms are where a site sets its liability limits and dispute rules.' },
  },
  {
    id: 'accessibility-automated',
    area: 'Accessibility',
    title: 'Pages pass automated WCAG 2.2 AA tests',
    fix: 'Fix each problem under "What the scan saw"; each one links to instructions. Then test the site with only a keyboard and with a screen reader, since automated tests cover only part of WCAG.',
    rules: [
      { region: 'US', law: 'ADA Title III (courts apply WCAG)', cite: '42 U.S.C. 12182' },
      { region: 'US-CA', law: 'Unruh Civil Rights Act (at least $4,000 per violation)', cite: 'Cal. Civ. Code 51, 52' },
      { region: 'EU', law: 'European Accessibility Act', cite: 'Directive (EU) 2019/882, EN 301 549' },
      { region: 'UK', law: 'Equality Act 2010', cite: 's. 20, 29' },
      { region: 'CA', law: 'Ontario AODA (organisations with 50 or more employees: WCAG 2.0 AA)', cite: 'O. Reg. 191/11, s. 14' },
      { region: 'AU', law: 'Disability Discrimination Act 1992 (AHRC points to WCAG 2.2 AA)', cite: 's. 24' },
      { region: 'BR', law: 'Brazilian Inclusion Law (Law 13.146/2015)', cite: 'Art. 63' },
    ],
    run: (ev) => {
      const v = ev.axe.violations;
      const pages = ev.axe.pagesScanned?.length ?? 1;
      if (!v.length) return { status: 'pass', detail: `The axe-core tests found no failures on ${pages} page(s). Automated tests cover only part of WCAG, so a person still needs to test with a keyboard and a screen reader.`, evidence: ev.axe.pagesScanned };
      const serious = v.filter((x) => x.impact === 'critical' || x.impact === 'serious');
      return {
        status: serious.length ? 'fail' : 'warn',
        detail: `${v.length} WCAG test(s) failed on ${v.reduce((n, x) => n + x.nodes, 0)} element(s) across ${pages} page(s). ${serious.length} of them are rated critical or serious.`,
        fix: `${serious.length ? `Start with the critical and serious ones: ${list(serious.map((x) => x.help), 4)}. ` : ''}Each problem under "What the scan saw" links to instructions. Then test with only a keyboard and with a screen reader, since automated tests cover only part of WCAG.`,
        evidence: v.map((x) => `[${x.impact}] ${x.help} (${x.nodes} element(s)) ${x.helpUrl}`),
      };
    },
  },
  {
    id: 'hosting-platform',
    area: 'Platform',
    title: 'Privacy settings on the platform that runs this site',
    fix: 'Check the platform\'s privacy and security settings, then rescan.',
    rules: [{ region: 'ALL', law: 'Applies to the cookie, privacy and security checks in this report', cite: 'see each check' }],
    run: (ev) => ev.platform
      ? { status: 'manual', detail: `The site appears to run on ${ev.platform}.`, fix: ev.platformAdvice }
      : { status: 'manual', detail: 'The scan could not tell which platform runs this site.', fix: 'If the site is custom-built, ask its developer which consent tool it uses and where its security headers are set.' },
  },
  {
    id: 'security-headers',
    area: 'Security',
    title: 'Basic security headers are set',
    fix: 'Set the missing headers in the hosting or platform settings. Most hosts take them in a config file.',
    rules: [
      { region: 'US-CA', law: 'CCPA/CPRA data-breach right to sue (reasonable security)', cite: 'Civ. Code 1798.150' },
      { region: 'US', law: 'FTC Act (unreasonable data security)', cite: '15 U.S.C. 45' },
      { region: 'EU', law: 'GDPR', cite: 'Art. 32' },
      { region: 'UK', law: 'UK GDPR', cite: 'Art. 32' },
    ],
    run: (ev) => {
      const h = ev.headers ?? {};
      // Each header must be set to a value that protects, not merely present: max-age=0 switches HSTS off.
      const csp = h['content-security-policy'] ?? '';
      const directive = (name) => csp.split(';').map((d) => d.trim().split(/\s+/)).find(([n]) => n?.toLowerCase() === name)?.slice(1);
      const scripts = directive('script-src') ?? directive('default-src');
      const ancestors = directive('frame-ancestors');
      const wanted = [
        ['Strict-Transport-Security (forces HTTPS)', Number(/max-age\s*=\s*"?(\d+)/i.exec(h['strict-transport-security'] ?? '')?.[1] ?? 0) > 0, 'Strict-Transport-Security: max-age=31536000'],
        ['Content-Security-Policy (limits which scripts can run)', !!scripts && !scripts.includes('*'), 'Content-Security-Policy with a script-src that lists the hosts your scripts come from, without *'],
        ['X-Content-Type-Options', /nosniff/i.test(h['x-content-type-options'] ?? ''), 'X-Content-Type-Options: nosniff'],
        ['Clickjacking protection (frame-ancestors or X-Frame-Options)', ancestors ? !ancestors.includes('*') : /^(deny|sameorigin)$/i.test((h['x-frame-options'] ?? '').trim()), "Content-Security-Policy: frame-ancestors 'self' (or X-Frame-Options: SAMEORIGIN)"],
      ];
      const missing = wanted.filter(([, ok]) => !ok);
      if (!missing.length) return { status: 'pass', detail: 'All four basic security headers are set to values that protect.' };
      return {
        status: missing.length >= 3 ? 'warn' : 'manual',
        detail: `${missing.length} of 4 basic security headers ${missing.length === 1 ? 'is' : 'are'} missing or set to a value that gives no protection. These headers block protocol downgrades, injected scripts and clickjacking, part of the reasonable security GDPR Art. 32 and the FTC Act expect.`,
        fix: `Set these in the hosting or platform settings: ${missing.map(([, , example]) => example).join('; ')}.`,
        evidence: missing.map(([name]) => `missing: ${name}`),
      };
    },
  },
  {
    id: 'video-pixel',
    area: 'Cookies and consent',
    title: 'Video pages do not send views to the Meta pixel',
    fix: 'Remove the Meta pixel from pages with video, or get the visitor\'s separate written consent before it receives video page views. Ask a lawyer about the Video Privacy Protection Act.',
    // Salazar v. Paramount Global (U.S., 9 December 2026): any subscriber, even to a free newsletter, can sue.
    rules: [{ region: 'US', law: 'Video Privacy Protection Act (class actions over pixels on video pages)', cite: '18 U.S.C. 2710; Salazar v. Paramount Global (2026)' }],
    run: (ev) => {
      const video = /<video[\s>]|youtube(-nocookie)?\.com\/(embed|watch)|youtu\.be\/|player\.vimeo\.com|fast\.wistia|wistia\.(com|net)\/embed|jwplayer|jwpcdn|brightcove|vidyard|loom\.com\/embed|dailymotion\.com\/embed|muxcdn|stream\.mux\.com/i.test(ev.html ?? '');
      const meta = ev.requests.some((r) => /connect\.facebook\.net|facebook\.com\/tr/i.test(r.url));
      if (video && meta) return { status: 'warn', detail: 'The home page has a video player and loads the Meta pixel. Class actions under the Video Privacy Protection Act claim this setup tells Meta which videos a visitor watched. Since December 2026 the Supreme Court lets anyone who subscribes to the site, even to a free newsletter, bring that claim.' };
      return { status: 'pass', detail: video ? 'The page has a video player, but the Meta pixel does not load.' : 'The home page has no video player.' };
    },
  },
  {
    id: 'accessibility-statement',
    area: 'Accessibility',
    title: 'Accessibility statement is linked',
    fix: 'Publish an accessibility statement that names the standard you aim for (WCAG 2.2 AA), lists known problems, and says how visitors can report a barrier. Link it from the footer.',
    rules: [
      { region: 'EU', law: 'European Accessibility Act', cite: 'Directive (EU) 2019/882, Annex V' },
      { region: 'US', law: 'ADA Title III (good practice that helps in disputes)', cite: 'not required by statute' },
    ],
    // A link to a page on the site, not an overlay widget's "Accessibility Menu" button.
    run: (ev) => ownLinks(ev).some((l) => l.href && /accessib/i.test(l.text + ' ' + l.href))
      ? { status: 'pass', detail: 'The page links to an accessibility page on this site.' }
      : { status: 'warn', detail: 'The home page has no link to an accessibility statement on this site. The European Accessibility Act requires one for the services it covers.' },
  },
];
