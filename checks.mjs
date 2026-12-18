// The check registry. Each check is a pure function over the evidence that collect.mjs gathered.
// To add a check, add one entry. `rules` says which law in which region the check speaks to,
// and the report groups results by those regions.
//
// status: 'fail' (clear problem), 'warn' (likely problem or guidance not met),
//         'manual' (a person must judge), 'pass'.

// Small built-in lists. They back up the Open Cookie Database, which names most cookies by itself.
const TRACKER_HOSTS = /(google-analytics\.com|googletagmanager\.com|doubleclick\.net|googlesyndication\.com|googleadservices\.com|facebook\.net|connect\.facebook|facebook\.com\/tr|hotjar\.com|clarity\.ms|bat\.bing\.com|analytics\.tiktok\.com|px\.ads\.linkedin\.com|snap\.licdn\.com|segment\.(io|com)|mixpanel\.com|amplitude\.com|criteo\.(com|net)|taboola\.com|outbrain\.com|adnxs\.com|quantserve\.com|scorecardresearch\.com)/i;
const TRACKER_COOKIES = /^(_ga|_gid|_gat|_gcl_|_fbp|_fbc|_hj|_clck|_clsk|_uet|_ttp|ajs_|mp_|_pin_|IDE$|NID$|__gads|_scid)/;
const REPLAY_HOSTS = /(hotjar\.com|fullstory\.com|clarity\.ms|logrocket\.(io|com)|mouseflow\.com|smartlook\.com|quantummetric\.com|contentsquare\.net|inspectlet\.com|luckyorange\.(com|net))/i;
const AD_HOSTS =/(doubleclick\.net|googleadservices\.com|facebook\.net|facebook\.com\/tr|analytics\.tiktok\.com|px\.ads\.linkedin\.com|criteo|taboola|outbrain|adnxs)/i;

// Match on host and path only. Query strings often name other domains and cause false hits.
const hostPath = (r) => { try { const u = new URL(r.url); return u.hostname + u.pathname; } catch { return ''; } };

// A cookie is non-essential if the Open Cookie Database files it under analytics, marketing or
// personalization, if its name matches a known tracker, or if a third party set it.
const NON_ESSENTIAL = new Set(['Analytics', 'Marketing', 'Personalization']);
const isTrackingCookie = (c, siteHost) => NON_ESSENTIAL.has(c.ocd?.category) || TRACKER_COOKIES.test(c.name) || !c.domain.replace(/^\./, '').endsWith(site(siteHost));
const describeCookie = (c) => `cookie: ${c.name} (${c.ocd ? `${c.ocd.platform}, ${c.ocd.category}` : c.domain})`;

// Downloading a tracker's code is not the same as sending it data. Only requests that are not plain
// code or style files count as contact (Le Monde's banner fetched amplitude-4.2.1-min.gz.js, sending nothing).
const sendsData = (r) => { try { return !/\.(m?js|css|woff2?|ttf|otf|map)$/i.test(new URL(r.url).pathname); } catch { return true; } };
const trackerHosts = (reqs, re = TRACKER_HOSTS) => [...new Set(reqs.filter((r) => re.test(hostPath(r)) && sendsData(r)).map((r) => r.host))];

const site = (host) => host.split('.').slice(-2).join('.'); // naive: wrong for co.uk etc.

// Keyword search over the privacy policy page, one check per legal regime.
function policyTopicsCheck(id, title, rules, topics) {
  return {
    id, area: 'Legal pages', title, rules,
    fix: 'Have a lawyer add the missing topics to the privacy policy, or confirm the policy already covers them in other words.',
    run: (ev) => {
      const text = ev.privacyPolicy?.text ?? '';
      if (!text) return { status: 'manual', detail: 'No privacy policy text to read.' };
      const missing = Object.entries(topics).filter(([, re]) => !re.test(text)).map(([t]) => t);
      if (!missing.length) return { status: 'pass', detail: 'Policy mentions every topic this check looks for. A lawyer still needs to read it.' };
      return { status: 'warn', detail: `Policy text does not mention: ${missing.join('; ')}. Keyword search only, so read the policy to confirm.` };
    },
  };
}

const EU_COOKIE ={ region: 'EU', law: 'ePrivacy Directive', cite: 'Art. 5(3)' };
const UK_COOKIE = { region: 'UK', law: 'PECR', cite: 'Reg. 6' };

export const checks = [
  {
    id: 'https',
    area: 'Security',
    title: 'Site is served over HTTPS',
    fix: "Redirect every page to HTTPS. Most web hosts provide a free certificate.",
    rules: [
      { region: 'EU', law: 'GDPR', cite: 'Art. 32' },
      { region: 'UK', law: 'UK GDPR', cite: 'Art. 32' },
    ],
    run: (ev) => ev.finalUrl.startsWith('https://')
      ? { status: 'pass', detail: 'Final URL uses HTTPS.' }
      : { status: 'fail', detail: `Final URL is ${ev.finalUrl}. Personal data sent over plain HTTP is not protected in transit.` },
  },
  {
    id: 'trackers-before-consent',
    area: 'Cookies and consent',
    title: 'No tracking before the visitor agrees',
    fix: "Set the consent tool or tag manager to hold these scripts and cookies until the visitor clicks accept.",
    rules: [EU_COOKIE, UK_COOKIE],
    run: (ev) => {
      const hosts = trackerHosts(ev.requests);
      const cookies = ev.cookies.filter((c) => isTrackingCookie(c, ev.siteHost));
      if (!hosts.length && !cookies.length) return { status: 'pass', detail: 'No known tracker requests or tracking cookies on first load without consent.' };
      return {
        // A cookie on the device is what Art. 5(3) forbids. A request alone may only load a script.
        status: cookies.length ? 'fail' : 'warn',
        detail: `Before any click, the page contacted ${hosts.length} tracker host(s) and set ${cookies.length} tracking or third-party cookie(s).`,
        evidence: [...hosts.map((h) => `request: ${h}`), ...cookies.map(describeCookie)],
      };
    },
  },
  {
    id: 'reject-works',
    area: 'Cookies and consent',
    title: 'Clicking "reject" really stops tracking',
    fix: 'Configure the consent tool so that "reject" blocks every analytics and advertising tag, including ones added through the tag manager, and does not set their cookies. Then rescan.',
    rules: [
      { region: 'EU', law: 'ePrivacy Directive', cite: 'Art. 5(3), with GDPR Art. 7(3)' },
      { region: 'UK', law: 'PECR', cite: 'Reg. 6' },
      { region: 'US-CA', law: 'CCPA/CPRA (opt-out must be honoured; no dark patterns)', cite: 'Civ. Code 1798.120, 1798.140(l); CCPA Regs 7004' },
    ],
    run: (ev) => {
      const t = ev.rejectTest;
      if (!t?.cmp && !t?.popupFound) return { status: ev.banner.found ? 'manual' : 'pass', detail: ev.banner.found ? 'A banner was found, but the automatic reject tool does not recognize it, so a person must click "reject" and watch whether tracking stops.' : 'No consent banner to test.' };
      if (!t.optOut) return { status: 'manual', detail: `The ${t.cmp} banner was recognized but the automatic reject did not complete${t.error ? ` (${t.error})` : ''}. A person must test it.` };
      const hosts = trackerHosts(t.requestsAfter ?? []);
      const cookies = (t.cookiesAfter ?? []).filter((c) => isTrackingCookie(c, ev.siteHost));
      if (!hosts.length && !cookies.length) return { status: 'pass', detail: `Rejected through the ${t.cmp} banner, then reloaded: no known trackers or tracking cookies.` };
      return {
        status: cookies.length ? 'fail' : 'warn',
        detail: `After rejecting through the ${t.cmp} banner and reloading, the page still contacted ${hosts.length} tracker host(s) and kept ${cookies.length} tracking cookie(s). Cookies set before the click may linger, so check whether new ones are set.`,
        evidence: [...hosts.map((h) => `request after reject: ${h}`), ...cookies.map(describeCookie)],
      };
    },
  },
  {
    id: 'consent-banner',
    area: 'Cookies and consent',
    title: 'Consent banner offers "reject" as easily as "accept"',
    fix: "Put a \"Reject all\" button on the first screen of the banner, as easy to see and click as \"Accept all\".",
    rules: [
      { ...EU_COOKIE, cite: 'Art. 5(3), with GDPR Art. 4(11) and 7; EDPB Cookie Banner Taskforce report (2023)' },
      { ...UK_COOKIE, cite: 'Reg. 6; ICO cookie guidance' },
    ],
    run: (ev) => {
      const trackers = trackerHosts(ev.requests).length > 0;
      if (!ev.banner.found) {
        return trackers
          ? { status: 'fail', detail: 'The page loads trackers but no cookie banner was found.' }
          : { status: 'manual', detail: 'No cookie banner found. That is fine only if the site sets no non-essential cookies anywhere.' };
      }
      const accept = ev.banner.buttons.some((b) => /accept|agree|allow|ok\b|got it|akzeptieren|accepter|aceptar/i.test(b));
      const reject = ev.banner.buttons.some((b) => /reject|decline|refuse|deny|necessary only|only necessary|essential only|ablehnen|refuser|rechazar/i.test(b));
      const evidence = [`banner text: "${ev.banner.text.slice(0, 160)}"`, `buttons: ${ev.banner.buttons.join(' | ')}`];
      if (accept && !reject) return { status: 'warn', detail: 'Banner has an accept button but no reject button on the first layer.', evidence };
      return { status: 'pass', detail: 'Banner found with a reject option on the first layer.', evidence };
    },
  },
  {
    id: 'privacy-policy-present',
    area: 'Legal pages',
    title: 'Privacy policy is linked and loads',
    fix: "Link a working privacy policy page from the footer of every page.",
    rules: [
      { region: 'EU', law: 'GDPR', cite: 'Art. 12-13' },
      { region: 'UK', law: 'UK GDPR', cite: 'Art. 12-13' },
      { region: 'US-CA', law: 'CalOPPA', cite: 'Cal. Bus. & Prof. Code 22575' },
      { region: 'US-CA', law: 'CCPA/CPRA', cite: 'Civ. Code 1798.130(a)(5)' },
    ],
    run: (ev) => {
      if (!ev.privacyPolicy) return { status: 'fail', detail: 'No link to a privacy policy found on the home page.' };
      if (ev.privacyPolicy.popup) return { status: 'manual', detail: `"${ev.privacyPolicy.label}" opens in a pop-up instead of its own page, so the scan could not read it. A policy with its own address is easier to link from app stores, emails and forms.` };
      if (ev.privacyPolicy.status >= 400 || ev.privacyPolicy.status === 0) return { status: 'fail', detail: `Privacy policy link is broken (HTTP ${ev.privacyPolicy.status}).`, evidence: [ev.privacyPolicy.url] };
      return { status: 'pass', detail: 'Privacy policy is linked and loads.', evidence: [ev.privacyPolicy.url] };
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
    title: '"Do Not Sell or Share My Personal Information" link',
    fix: "If the business meets the CCPA thresholds, add a \"Do Not Sell or Share My Personal Information\" or \"Your Privacy Choices\" link to the footer, and make it switch off ad pixels for that visitor.",
    rules: [{ region: 'US-CA', law: 'CCPA/CPRA', cite: 'Civ. Code 1798.135' }],
    run: (ev) => {
      const link = ev.links.find((l) => /do not sell|sell or share|your privacy choices|opt.out/i.test(l.text));
      if (link) return { status: 'pass', detail: `Found "${link.text}".` };
      const ads = trackerHosts(ev.requests, AD_HOSTS).length > 0;
      return ads
        ? { status: 'warn', detail: 'The site loads advertising pixels, which California treats as "sharing", but no opt-out link was found. Required only if the business meets CCPA thresholds. Many sites show this link only to visitors in states that require it, so scan from California to be sure.' }
        : { status: 'manual', detail: 'No opt-out link found. Needed only if the business meets CCPA thresholds and sells or shares data.' };
    },
  },
  {
    id: 'gpc-honored',
    area: 'Cookies and consent',
    title: 'Ad pixels stop when the browser sends Global Privacy Control',
    fix: "Set the consent tool or tag manager to treat the Global Privacy Control signal as an opt-out, and switch off or restrict ad pixels when it is present.",
    rules: [
      { region: 'US-CA', law: 'CCPA/CPRA', cite: 'CCPA Regs 7025' },
      { region: 'US', law: 'State privacy laws with universal opt-out (e.g. CO, CT, TX, OR, MT, NJ)', cite: 'varies by state' },
    ],
    run: (ev) => {
      const adHosts = (reqs) => trackerHosts(reqs, AD_HOSTS);
      const before = adHosts(ev.requests);
      const after = adHosts(ev.gpcRequests);
      if (!before.length) return { status: 'pass', detail: 'No known ad pixels load, so there is nothing for GPC to switch off.' };
      if (!after.length) return { status: 'pass', detail: `${before.length} ad host(s) load normally and none load with GPC on.` };
      return {
        status: 'warn',
        detail: `${after.length} of ${before.length} ad host(s) still load with GPC on. A site can honour GPC by telling the pixel to restrict data, so a person must confirm.`,
        evidence: after.map((h) => `still loads with GPC: ${h}`),
      };
    },
  },
  {
    id: 'pixel-lawsuit-risk',
    area: 'Cookies and consent',
    title: 'Session-replay or ad pixels run before any notice',
    fix: "Load session-replay tools and ad pixels only after a visible notice or the visitor's agreement. Ask a lawyer about California wiretap-law exposure.",
    rules: [{ region: 'US-CA', law: 'California Invasion of Privacy Act (wiretap and pen-register suits)', cite: 'Cal. Penal Code 631, 638.51' }],
    run: (ev) => {
      const hosts = [...new Set([...trackerHosts(ev.requests, REPLAY_HOSTS), ...trackerHosts(ev.requests, AD_HOSTS)])];
      if (!hosts.length) return { status: 'pass', detail: 'No known session-replay or ad pixels on first load.' };
      const replay = hosts.filter((h) => REPLAY_HOSTS.test(h));
      return {
        status: 'warn',
        detail: `${hosts.length} pixel host(s) load before the visitor clicks anything${replay.length ? `, including ${replay.length} session-replay tool(s) that record what visitors type and click` : ''}. ${ev.banner.found ? 'A banner is shown, but the pixels load before any choice.' : 'No notice or banner was found.'} Plaintiffs file many California suits over this pattern.`,
        evidence: hosts,
      };
    },
  },
  {
    id: 'terms-present',
    area: 'Legal pages',
    title: 'Terms of service are linked',
    fix: "Publish a terms of service page and link it from the footer.",
    rules: [{ region: 'ALL', law: 'Contract law (best practice)', cite: 'not a statute' }],
    run: (ev) => ev.links.some((l) => /terms|conditions|\btos\b|agb|cgu|condiciones/i.test(l.text + ' ' + (l.href ?? '')))
      ? { status: 'pass', detail: 'Terms link found.' }
      : { status: 'warn', detail: 'No terms of service link found. Not required by law everywhere, but it is how limits of liability get enforced.' },
  },
  {
    id: 'accessibility-automated',
    area: 'Accessibility',
    title: 'Accessibility problems an automated scan can find (WCAG 2.2 AA)',
    fix: "Fix each issue listed. Each link explains the fix. Then have a person test the site with only a keyboard and with a screen reader, because automated tools miss many problems.",
    rules: [
      { region: 'US', law: 'ADA Title III (courts apply WCAG)', cite: '42 U.S.C. 12182' },
      { region: 'EU', law: 'European Accessibility Act', cite: 'Directive (EU) 2019/882, EN 301 549' },
      { region: 'UK', law: 'Equality Act 2010', cite: 's. 20, 29' },
    ],
    run: (ev) => {
      const v = ev.axe.violations;
      if (!v.length) return { status: 'pass', detail: `axe-core found no violations on ${ev.axe.pagesScanned?.length ?? 1} page(s). Automated tools catch only part of WCAG, so a manual audit is still needed.`, evidence: ev.axe.pagesScanned };
      const serious = v.filter((x) => x.impact === 'critical' || x.impact === 'serious');
      return {
        status: serious.length ? 'fail' : 'warn',
        detail: `${v.length} rule(s) failed, ${serious.length} critical or serious, on ${v.reduce((n, x) => n + x.nodes, 0)} element(s) across ${ev.axe.pagesScanned?.length ?? 1} page(s) scanned.`,
        evidence: v.map((x) => `[${x.impact}] ${x.help} (${x.nodes} element(s)) ${x.helpUrl}`),
      };
    },
  },
  {
    id: 'hosting-platform',
    area: 'Platform',
    title: 'Settings for the platform this site runs on',
    fix: 'Follow the platform advice above, then rescan.',
    rules: [{ region: 'ALL', law: 'Applies to the cookie, privacy and security checks in this report', cite: 'see each check' }],
    run: (ev) => ev.platform
      ? { status: 'manual', detail: `This site appears to run on ${ev.platform}. ${ev.platformAdvice}` }
      : { status: 'manual', detail: 'The scan could not tell what platform this site runs on. If it is custom-built, it needs its own consent tool and security headers.' },
  },
  {
    id: 'security-headers',
    area: 'Security',
    title: 'Basic security headers are set',
    fix: 'Set these headers in the hosting or platform settings: Strict-Transport-Security, Content-Security-Policy, X-Content-Type-Options: nosniff, and frame-ancestors (or X-Frame-Options). Most hosts let you add them in a config file.',
    rules: [
      { region: 'US-CA', law: 'CCPA/CPRA data-breach right to sue (reasonable security)', cite: 'Civ. Code 1798.150' },
      { region: 'US', law: 'FTC Act (unreasonable data security)', cite: '15 U.S.C. 45' },
      { region: 'EU', law: 'GDPR', cite: 'Art. 32' },
      { region: 'UK', law: 'UK GDPR', cite: 'Art. 32' },
    ],
    run: (ev) => {
      const h = ev.headers ?? {};
      const wanted = {
        'Strict-Transport-Security (forces HTTPS)': !!h['strict-transport-security'],
        'Content-Security-Policy (limits which scripts can run)': !!h['content-security-policy'],
        'X-Content-Type-Options': /nosniff/i.test(h['x-content-type-options'] ?? ''),
        'Clickjacking protection (frame-ancestors or X-Frame-Options)': /frame-ancestors/i.test(h['content-security-policy'] ?? '') || !!h['x-frame-options'],
      };
      const missing = Object.entries(wanted).filter(([, ok]) => !ok).map(([k]) => k);
      if (!missing.length) return { status: 'pass', detail: 'All four basic security headers are set.' };
      return { status: missing.length >= 3 ? 'warn' : 'manual', detail: `Missing ${missing.length} of 4 basic security headers. Headers alone do not make a site secure, but regulators and plaintiffs read their absence as a sign of weak security.`, evidence: missing.map((m) => `missing: ${m}`) };
    },
  },
  {
    id: 'video-pixel',
    area: 'Cookies and consent',
    title: 'Video on the page together with the Meta pixel',
    fix: 'If the page plays video, do not send page views to Meta (or other ad pixels) without the visitor\'s separate written consent, or remove the pixel from pages with video. Ask a lawyer about the Video Privacy Protection Act.',
    rules: [{ region: 'US', law: 'Video Privacy Protection Act (class actions over pixels on video pages)', cite: '18 U.S.C. 2710' }],
    run: (ev) => {
      const video = /<video[\s>]|youtube\.com\/embed|player\.vimeo\.com|fast\.wistia|jwplayer|brightcove/i.test(ev.html ?? '');
      const meta = ev.requests.some((r) => /connect\.facebook\.net|facebook\.com\/tr/i.test(r.url));
      if (video && meta) return { status: 'warn', detail: 'The page has a video player and loads the Meta pixel. Plaintiffs have filed many class actions claiming this shares viewing history with Meta.' };
      return { status: 'pass', detail: video ? 'Video found, but no Meta pixel.' : 'No video player on the home page.' };
    },
  },
  {
    id: 'accessibility-statement',
    area: 'Accessibility',
    title: 'Accessibility statement is linked',
    fix: 'Publish an accessibility statement: the standard you aim for (WCAG 2.2 AA), known problems, and how visitors can report a barrier. Link it from the footer.',
    rules: [
      { region: 'EU', law: 'European Accessibility Act', cite: 'Directive (EU) 2019/882, Annex V' },
      { region: 'US', law: 'ADA Title III (good practice that helps in disputes)', cite: 'not required by statute' },
    ],
    run: (ev) => ev.links.some((l) => /accessib/i.test(l.text + ' ' + (l.href ?? '')))
      ? { status: 'pass', detail: 'An accessibility link was found.' }
      : { status: 'warn', detail: 'No accessibility statement link found.' },
  },
];
