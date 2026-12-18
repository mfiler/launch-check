// Deeper website checks: a keyboard-only walk of the home page, a second accessibility engine,
// the cookie banner's settings layer, and the site's HTTPS redirect, certificate and DNS records.
// Every check reads only what collect.mjs and collect-extra.mjs recorded.
import { list } from '../checks.mjs';

const a11y = (criterion) => [
  { region: 'US', law: 'ADA Title III (courts apply WCAG)', cite: `42 U.S.C. 12182; WCAG ${criterion}` },
  { region: 'US-CA', law: 'Unruh Civil Rights Act (at least $4,000 per violation)', cite: `Cal. Civ. Code 51, 52; WCAG ${criterion}` },
  { region: 'EU', law: 'European Accessibility Act', cite: `Directive (EU) 2019/882, EN 301 549; WCAG ${criterion}` },
  { region: 'UK', law: 'Equality Act 2010', cite: `s. 20, 29; WCAG ${criterion}` },
];
const SEC = [
  { region: 'US', law: 'FTC Act (unreasonable data security)', cite: '15 U.S.C. 45' },
  { region: 'US-CA', law: 'CCPA/CPRA data-breach right to sue (reasonable security)', cite: 'Civ. Code 1798.150' },
  { region: 'EU', law: 'GDPR', cite: 'Art. 32' },
  { region: 'UK', law: 'UK GDPR', cite: 'Art. 32' },
];
// Planet49 (CJEU C-673/17, 1 October 2019): a pre-ticked box is not valid cookie consent.
const PRETICK = [
  { region: 'EU', law: 'ePrivacy Directive with GDPR consent standard', cite: 'Art. 5(3); GDPR Art. 4(11); CJEU C-673/17 Planet49' },
  { region: 'UK', law: 'PECR with UK GDPR consent standard', cite: 'Reg. 6; UK GDPR Art. 4(11)' },
];
const LEGIT = [
  { region: 'EU', law: 'ePrivacy Directive and GDPR (legal basis for ad profiling)', cite: 'ePrivacy Art. 5(3); GDPR Art. 6(1)(f), 21(2)' },
  { region: 'UK', law: 'PECR and UK GDPR (legal basis for ad profiling)', cite: 'PECR Reg. 6; UK GDPR Art. 6(1)(f), 21(2)' },
];
const EMAIL = [...SEC.filter((r) => r.region !== 'US-CA'), { region: 'US', law: 'Google and Yahoo bulk sender requirements (inbox providers, not a statute)', cite: 'February 2024; RFC 6376' }];
// No law requires CAA; it is listed as a reasonable-security measure, and certificate authorities must honour it.
const CAA_RULE = SEC.filter((r) => r.region !== 'US-CA').map((r) => ({ ...r, cite: `${r.cite}; best practice: RFC 8659, CA/Browser Forum Baseline Requirements 3.2.2.8` }));

const kb = (ev) => ev.keyboard;
const notTested = (ev) => !kb(ev)?.tested && {
  status: 'manual',
  detail: `The keyboard walk did not run${kb(ev)?.error ? ` (${kb(ev).error})` : ''}.`,
  fix: 'Open the home page, click the address bar, and press Tab repeatedly. Check that every link and button gets a visible outline, in order, and that focus never gets stuck.',
};
const name = (s) => `${s.tag}${s.role ? ` role=${s.role}` : ''}${s.text ? ` "${s.text}"` : ''}`;
const DIALOG_HELD = 'Focus stayed inside a dialog or pop-up that was open on page load (usually the cookie banner or a sign-up offer), even after pressing Escape, so the rest of the page was not walked.';
// Focus held by a modal or a pop-up frame: the rest of the page cannot be judged.
const held = (k) => k.outcome === 'dialog' || (k.outcome === 'frame' && k.steps.length <= 2);

const ESSENTIAL = /strictly necessary|necessary|essential|required|security|always active|technically|notwendig|n[ée]cessaire|necesari/i;
const US_OPT_OUT = /do not sell|sell or share|share my personal|opt.out of (the )?(sale|sharing|targeted)|your (privacy|california privacy) choices|california/i;
const PROFILING = /personali[sz]ed (ads|advertising|content)|ad(vertising)? profile|create profiles?|use profiles?|profil(e|ing) for|personali[sz]ation|retarget/i;

// Certificate authority -> names its CAA record uses. Only these issuers are compared, to avoid guesses.
const CA_NAMES = [
  [/let'?s encrypt/i, ['letsencrypt.org']], [/google trust/i, ['pki.goog']], [/digicert/i, ['digicert.com', 'www.digicert.com']],
  [/sectigo|comodo/i, ['sectigo.com', 'comodoca.com', 'comodo.com', 'usertrust.com']], [/zerossl/i, ['sectigo.com', 'zerossl.com']],
  [/amazon/i, ['amazon.com', 'amazontrust.com', 'awstrust.com', 'amazonaws.com']], [/globalsign/i, ['globalsign.com']],
  [/godaddy|starfield/i, ['godaddy.com', 'starfieldtech.com']], [/ssl\.com/i, ['ssl.com']], [/entrust/i, ['entrust.net']], [/buypass/i, ['buypass.com', 'buypass.no']],
];

const DAY = 86400000;

export const checks = [
  {
    id: 'deep-keyboard-focus-visible',
    area: 'Accessibility',
    title: 'Keyboard users can see where they are',
    fix: 'Remove "outline: none" (or "outline: 0") from :focus styles, or replace it with a clear :focus-visible style, such as a 2px outline in a color that contrasts with the background.',
    rules: a11y('2.4.7 Focus Visible, 2.4.11 Focus Not Obscured'),
    run: (ev) => {
      const skipped = notTested(ev); if (skipped) return skipped;
      const steps = kb(ev).steps.filter((s) => s.tag !== 'iframe');
      if (!steps.length) return { status: 'manual', detail: 'Pressing Tab on the home page never moved focus to a link or button, so the scan could not test focus styles.', fix: 'Press Tab on the home page yourself and check that links and buttons get a visible outline.' };
      const hidden = steps.filter((s) => !s.inViewport);
      const plain = steps.filter((s) => s.inViewport && s.indicator === false);
      if (!hidden.length && !plain.length) return { status: 'pass', detail: `Tab moved through ${steps.length} element(s) on the home page, and each one looked different when focused.` };
      const share = plain.length / steps.length;
      return {
        status: plain.length >= 5 && share >= 0.5 ? 'fail' : 'warn',
        detail: [
          plain.length && `${plain.length} of ${steps.length} element(s) reached with Tab showed no visible change when focused (no outline, shadow, border, color or underline change), so a keyboard user cannot tell where they are.`,
          hidden.length && `${hidden.length} element(s) took focus while off screen or hidden, so focus seems to disappear.`,
        ].filter(Boolean).join(' ') + ' The scan compares each element\'s styles with and without focus; a focus style drawn some other way can be missed, so confirm by pressing Tab yourself.',
        fix: `${plain.length ? 'Add a visible :focus-visible style to these elements. ' : ''}${hidden.length ? 'Hide off-screen menus and panels with display:none, visibility:hidden or the inert attribute until they open, so Tab skips them. ' : ''}`.trim(),
        evidence: [...plain.map((s) => `no visible focus: ${name(s)}`), ...hidden.map((s) => `focused while off screen: ${name(s)}`)],
      };
    },
  },
  {
    id: 'deep-keyboard-no-trap',
    area: 'Accessibility',
    title: 'Keyboard focus never gets stuck',
    fix: 'Make sure Tab and Shift+Tab can always move focus out of every widget. If a widget uses Tab itself (a code editor, for example), tell users which key leaves it.',
    rules: a11y('2.1.2 No Keyboard Trap'),
    run: (ev) => {
      const skipped = notTested(ev); if (skipped) return skipped;
      const k = kb(ev);
      if (k.outcome === 'trap' || k.outcome === 'cycle') return {
        status: 'fail',
        detail: k.trap?.cycle
          ? `Pressing Tab cycled through the same few elements, ending at ${name(k.trap)}, without ever reaching the rest of the page. This is not inside a dialog, so keyboard users are stuck.`
          : `Focus stopped moving at ${name(k.trap ?? {})}: three more presses of Tab left it in the same place. Keyboard users cannot get past it.`,
        evidence: k.steps.slice(-6).map((s) => `focus: ${name(s)}`),
      };
      if (k.outcome === 'frame') return { status: 'manual', detail: 'Focus went into an embedded frame (such as a video player, map or chat widget) and stayed there for 25 presses of Tab. It may be a trap inside the frame, or a frame with many controls.', fix: 'Press Tab through the embedded frame yourself and check you can leave it with Tab and Shift+Tab.', evidence: k.steps.slice(-3).map((s) => `focus: ${name(s)}`) };
      if (k.outcome === 'dialog') return { status: 'pass', detail: `${DIALOG_HELD} Keeping focus inside an open dialog is how a modal should work.` };
      return { status: 'pass', detail: `Focus moved freely through ${k.steps.length} element(s) over ${k.presses} presses of Tab${k.outcome === 'wrapped' ? ' and came back to the start' : ''}.` };
    },
  },
  {
    id: 'deep-keyboard-skip-link',
    area: 'Accessibility',
    title: 'A "skip to main content" link comes first',
    fix: 'Add a link as the first thing in the page, such as <a href="#main">Skip to main content</a>, that becomes visible when focused, and give the main content id="main".',
    rules: a11y('2.4.1 Bypass Blocks'),
    run: (ev) => {
      const skipped = notTested(ev); if (skipped) return skipped;
      const k = kb(ev);
      if (k.skipLink && k.skipLink.targetExists !== false) return { status: 'pass', detail: `The first stops include "${k.skipLink.text}"${k.skipLink.href ? `, which points to ${k.skipLink.href}` : ''}.` };
      if (k.skipLink) return { status: 'warn', detail: `"${k.skipLink.text}" is among the first stops, but it points to ${k.skipLink.href} and nothing on the page has that id, so it goes nowhere.`, fix: `Give the main content the id that ${k.skipLink.href} names.` };
      if (held(k)) return { status: 'manual', detail: DIALOG_HELD, fix: 'Close the banner, press Tab from the top of the page, and check that the first stop is a "skip to main content" link.' };
      const start = k.steps.findIndex((s) => s.inNav);
      const end = start < 0 ? -1 : k.steps.findIndex((s, i) => i > start && !s.inNav);
      const headerStops = start < 0 ? 0 : (end < 0 ? k.steps.length : end) - start;
      if (headerStops <= 3) return { status: 'pass', detail: `No skip link, but only ${headerStops} header stop(s) come before the content, so there is little to skip.` };
      return {
        status: 'warn',
        detail: `No "skip to main content" link was found among the first stops, and keyboard users press Tab ${headerStops} time(s) to get past the header on every page. ${k.mainLandmark ? 'A <main> landmark exists, which helps screen reader users, but sighted keyboard users still need the link.' : 'The page has no <main> landmark either.'} Missing skip links are a common item in accessibility demand letters.`,
      };
    },
  },
  {
    id: 'deep-keyboard-nav-reachable',
    area: 'Accessibility',
    title: 'The main menu works with a keyboard',
    fix: 'Build menu items as real <a href> links or <button> elements, and do not set tabindex="-1" on them. If submenus open on hover, make them open on focus or Enter too.',
    rules: a11y('2.1.1 Keyboard'),
    run: (ev) => {
      const skipped = notTested(ev); if (skipped) return skipped;
      const k = kb(ev);
      const { nav } = k;
      if (held(k)) return { status: 'manual', detail: DIALOG_HELD, fix: 'Close the pop-up, press Tab from the top of the home page, and check that each menu item gets focus.' };
      if (!nav?.present) return { status: 'pass', detail: 'The home page has no visible navigation menu in its header to test.' };
      if (nav.reached) return { status: 'pass', detail: 'Pressing Tab reached the main navigation menu.' };
      if (nav.passed) return { status: 'fail', detail: 'Focus moved past the main navigation menu without stopping on any of its links or buttons, so keyboard users cannot use the menu to reach the rest of the site.' };
      return { status: 'manual', detail: 'The keyboard walk ended before it reached the main navigation.', fix: 'Press Tab from the top of the home page and check that each menu item gets focus.' };
    },
  },
  {
    id: 'deep-keyboard-unreached',
    area: 'Accessibility',
    title: 'Every link and button can be reached with Tab',
    fix: 'Use real <a href>, <button> and form elements for anything clickable. If a custom element must act as a button, give it tabindex="0", role="button", and Enter and Space key handlers.',
    rules: a11y('2.1.1 Keyboard'),
    run: (ev) => {
      const skipped = notTested(ev); if (skipped) return skipped;
      const k = kb(ev);
      if (held(k)) return { status: 'manual', detail: DIALOG_HELD, fix: 'Close the banner and press Tab through the page, checking that every link and button gets focus.' };
      if (!k.unreachedCount) return { status: 'pass', detail: `Every visible link, button and form field ${k.outcome === 'wrapped' ? 'on the home page' : 'up to the last focused element'} took focus.` };
      return {
        status: 'warn',
        detail: `${k.unreachedCount} visible control(s) ${k.outcome === 'wrapped' ? 'on the home page' : 'before the last focused element'} were skipped by Tab, so keyboard users cannot use them. Controls that hide behind a menu can show up here too; check each one.`,
        evidence: k.unreached.map((u) => `skipped by Tab: ${name(u)}`),
      };
    },
  },
  {
    id: 'deep-equal-access',
    area: 'Accessibility',
    title: 'A second accessibility engine finds nothing new',
    fix: 'Fix each problem under "What the scan saw". Search the rule name in the IBM Equal Access rule list (https://able.ibm.com/rules/) for instructions.',
    rules: a11y('2.2 AA (IBM Equal Access rules)'),
    run: (ev) => {
      const e = ev.equalAccess;
      if (!e?.available) return { status: 'manual', detail: `The IBM Equal Access engine did not run${e?.reason ? `: ${e.reason}` : ''}.`, fix: 'Run "npm install" in the scanner folder, or test the pages with the free IBM Equal Access browser extension.' };
      const pages = e.pagesScanned.length;
      if (!e.violations.length) return { status: 'pass', detail: `IBM Equal Access found no failures beyond what axe-core reported on ${pages} page(s)${e.duplicates ? ` (${e.duplicates} of its findings repeat axe-core results and are counted there)` : ''}.` };
      const total = e.violations.reduce((n, v) => n + v.count, 0);
      return {
        status: 'warn',
        detail: `IBM Equal Access found ${total} failure(s) under ${e.violations.length} rule(s) on ${pages} page(s) that axe-core did not report on the same element. Each engine catches problems the other misses.`,
        evidence: e.violations.map((v) => `${v.ruleId} (${v.count}): ${v.message}${v.samples[0] ? ` e.g. ${v.samples[0]}` : ''}`),
      };
    },
  },
  {
    id: 'deep-consent-preticked',
    area: 'Cookies and consent',
    title: 'Cookie settings start switched off',
    fix: 'Set every non-essential category (analytics, marketing, personalization) in the consent tool to off by default, so the visitor has to switch it on.',
    rules: PRETICK,
    run: (ev) => {
      const c = ev.consentLayer;
      if (!c) return { status: 'pass', detail: 'No cookie banner was found, so there are no settings to check.' };
      if (!c.opened) return c.control
        ? { status: 'manual', detail: `The banner has a "${c.control}" control, but the scan could not open it${c.error ? ` (${c.error})` : ''}.`, fix: 'Open the banner\'s settings yourself and check that analytics and marketing start switched off.' }
        : { status: 'pass', detail: 'The banner has no settings or "manage" control to open, so there are no switches to check.' };
      if (!c.toggles.length) return { status: 'manual', detail: `The scan clicked "${c.control}" but found no switches it could read.`, fix: 'Open the banner\'s settings yourself and check that analytics and marketing start switched off.' };
      const on = c.toggles.filter((t) => t.checked && !t.disabled && !t.legitimateInterest && !ESSENTIAL.test(t.label));
      if (!on.length) return { status: 'pass', detail: `After clicking "${c.control}", all ${c.toggles.length} switch(es) for non-essential cookies start off.` };
      const usOptOut = US_OPT_OUT.test(c.text);
      return {
        status: usOptOut ? 'warn' : 'fail',
        detail: `After clicking "${c.control}", ${on.length} non-essential switch(es) are already on before the visitor chooses. EU and UK law treat a pre-ticked box as no consent.${usOptOut ? ' The settings mention US opt-out rights, so this may be the version shown to US visitors, where opt-out defaults are allowed. Rescan with --from UK or --from EU to see the European version.' : ''}`,
        evidence: on.map((t) => `on by default: ${t.label}`),
      };
    },
  },
  {
    id: 'deep-consent-legit-interest',
    area: 'Cookies and consent',
    title: 'Ad profiling does not rely on "legitimate interest"',
    fix: 'In the consent tool, switch off "legitimate interest" for advertising and content profiling and ask for consent instead. If the tool uses the IAB framework, update to TCF v2.2 or later, which no longer allows legitimate interest for these purposes.',
    rules: LEGIT,
    run: (ev) => {
      const c = ev.consentLayer;
      const li = (c?.toggles ?? []).filter((t) => t.legitimateInterest && t.checked);
      if (!li.length) return { status: 'pass', detail: c?.opened ? 'The banner\'s settings have no "legitimate interest" switch turned on.' : 'No "legitimate interest" switches were found.' };
      const profiling = li.filter((t) => PROFILING.test(t.label));
      if (!profiling.length) return { status: 'pass', detail: `${li.length} "legitimate interest" switch(es) are on, none for ad or content profiling.`, evidence: li.map((t) => `legitimate interest on: ${t.label}`) };
      return {
        status: 'warn',
        detail: `${profiling.length} switch(es) for ad or content profiling are on by default under "legitimate interest", so visitors are profiled unless they find the switch and object. European regulators expect consent for ad profiling and for the cookies it uses.`,
        evidence: profiling.map((t) => `legitimate interest on: ${t.label}`),
      };
    },
  },
  {
    id: 'deep-https-redirect',
    area: 'Security',
    title: 'The bare domain sends visitors to HTTPS',
    fix: 'Redirect http:// on the bare domain (and www) to the https:// site with a 301, in the host\'s domain or redirect settings.',
    rules: SEC,
    run: (ev) => {
      const t = ev.transport;
      if (!t?.checked) return { status: 'pass', detail: 'The site runs on a local or test address, so this check does not apply.' };
      const r = t.redirect;
      const chain = r.hops.map((h) => `${h.url} -> ${h.status || h.error}${h.location ? ` ${h.location}` : ''}`);
      if (r.endsHttps) return { status: 'pass', detail: `${r.start} redirects to ${r.final}.`, evidence: chain };
      if (r.unreachable) return { status: 'pass', detail: `${r.start} does not answer (${r.hops[0].error}), so nothing is served without encryption there.`, evidence: chain };
      if (r.servesHttp) return { status: 'fail', detail: `${r.start} serves a page over plain HTTP instead of redirecting to HTTPS. Anyone on the same network can read or change that page, including links and forms.`, evidence: chain };
      return { status: 'warn', detail: `${r.start} does not end on an HTTPS page: the last answer was ${r.hops.at(-1).status || r.hops.at(-1).error}. Visitors who type the bare domain get an error or stay on plain HTTP.`, evidence: chain };
    },
  },
  {
    id: 'deep-tls-certificate',
    area: 'Security',
    title: 'The HTTPS certificate is valid and not about to expire',
    fix: 'Turn on automatic certificate renewal at your host or CDN, or renew the certificate now.',
    rules: SEC,
    run: (ev) => {
      const t = ev.transport;
      if (!t?.checked) return { status: 'pass', detail: 'The site runs on a local or test address, so this check does not apply.' };
      const c = t.tls;
      if (!c?.ok) return { status: 'manual', detail: `The scan could not read the certificate on port 443 (${c?.error ?? 'no answer'}).`, fix: 'Open the site in a browser and click the padlock to check the certificate.' };
      const left = Math.floor((Date.parse(c.validTo) - Date.now()) / DAY);
      const life = (Date.parse(c.validTo) - Date.parse(c.validFrom)) / DAY;
      const evidence = [`issuer: ${c.issuer}`, `valid until: ${c.validTo.slice(0, 10)}`, `subject: ${c.subject}`, `protocol: ${c.protocol}`];
      if (!c.authorized) return { status: 'fail', detail: `Browsers do not trust the certificate (${c.error}). Visitors see a full-page security warning.`, evidence };
      if (left < 0) return { status: 'fail', detail: `The certificate expired ${-left} day(s) ago.`, evidence };
      // Short-lived certificates (Let's Encrypt and others) are renewed with days to spare, so judge by share of lifetime too.
      if (left < Math.min(7, life / 4)) return { status: 'warn', detail: `The certificate from ${c.issuer} expires in ${left} day(s) (${c.validTo.slice(0, 10)}). If renewal is not automatic, the site will show a security warning then.`, evidence };
      return { status: 'pass', detail: `The certificate from ${c.issuer} is trusted and valid until ${c.validTo.slice(0, 10)} (${left} days).`, evidence };
    },
  },
  {
    id: 'deep-dkim',
    area: 'Security',
    title: 'Email from this domain is signed (DKIM)',
    fix: 'Turn on DKIM signing in your email provider (Google Workspace, Microsoft 365, or your email marketing tool) and publish the TXT record it gives you.',
    rules: EMAIL,
    run: (ev) => {
      const d = ev.dns;
      if (!d?.checked || !d.dkim) return { status: 'pass', detail: 'The site runs on an address with no domain name records to read, so this check does not apply.' };
      const keys = d.dkim.found;
      if (!keys.length) {
        if (!d.mx && (d.spf ?? []).some((r) => /^v=spf1\s+-all$/i.test(r.trim()))) return { status: 'pass', detail: `${d.domain} has no mail servers and its SPF record says it sends no mail.` };
        if (!d.mx && !(d.spf ?? []).length) return { status: 'pass', detail: `${d.domain} has no mail servers and no SPF record, so it does not appear to send mail. The email-spoofing check covers whether it should say so in SPF and DMARC.` };
        return { status: 'manual', detail: `None of the ${d.dkim.tried.length} common DKIM selector names (${d.dkim.tried.join(', ')}) has a key at ${d.domain}. Providers can use other names, so the domain may still sign its mail.`, fix: `Ask your email provider which DKIM selector it uses and check that "<selector>._domainkey.${d.domain}" has a TXT record. Without DKIM, Gmail and Yahoo junk or reject bulk mail, and DMARC cannot pass for mail sent through third parties.` };
      }
      const weak = keys.filter((k) => { const p = /(?:^|;)\s*p=([^;]*)/i.exec(k.record)?.[1]?.replace(/\s/g, '') ?? ''; return p && !/k=ed25519/i.test(k.record) && Buffer.from(p, 'base64').length < 140; });
      const revoked = keys.filter((k) => /(?:^|;)\s*p=\s*(;|$)/i.test(k.record));
      if (weak.length) return { status: 'warn', detail: `The DKIM key at ${list(weak.map((k) => `${k.selector}._domainkey`))} is shorter than 1024 bits, which can be cracked, so others could sign mail as ${d.domain}.`, fix: 'Generate a new 2048-bit DKIM key in your email provider and replace the old record.', evidence: weak.map((k) => `${k.selector}: ${k.record.slice(0, 80)}`) };
      if (revoked.length === keys.length) return { status: 'manual', detail: `The DKIM record(s) at ${list(keys.map((k) => k.selector))} are empty (revoked), and no other common selector has a key.`, fix: 'Check that your email provider signs mail with a selector that has a published key.' };
      return { status: 'pass', detail: `${d.domain} publishes DKIM key(s) at ${list(keys.filter((k) => !revoked.includes(k)).map((k) => `${k.selector}._domainkey`))}.` };
    },
  },
  {
    id: 'deep-caa',
    area: 'Security',
    title: 'DNS names which companies may issue certificates (CAA)',
    fix: 'Add a CAA record naming only the certificate authority your host uses, such as: 0 issue "letsencrypt.org". Most DNS providers have a CAA record type.',
    rules: CAA_RULE,
    run: (ev) => {
      const d = ev.dns;
      if (!d?.checked || !d.caa) return { status: 'pass', detail: 'The site runs on an address with no domain name records to read, so this check does not apply.' };
      if (!d.caa.checked && !d.caa.records.length) return { status: 'manual', detail: 'The CAA lookup failed or timed out.', fix: `Look up CAA records for ${ev.siteHost} with your DNS provider or an online DNS tool.` };
      const issue = d.caa.records.filter((r) => /^issue(wild)? /i.test(r));
      if (!d.caa.records.length) return { status: 'warn', detail: `${ev.siteHost} has no CAA record, so any certificate authority may issue a certificate for it. A CAA record is optional, but it limits who can issue a certificate that impersonates the site.` };
      const issuer = ev.transport?.tls?.issuer ?? '';
      const known = CA_NAMES.find(([re]) => re.test(issuer));
      const allowed = issue.map((r) => r.replace(/^issue(wild)?\s+/i, '').split(';')[0].trim().toLowerCase());
      if (known && issue.length && !known[1].some((n) => allowed.includes(n))) return {
        status: 'warn',
        detail: `The CAA record at ${d.caa.name} allows ${list(allowed)}, but the current certificate comes from ${issuer}. The next renewal may fail and the site go down with a certificate error.`,
        fix: `Add a CAA record allowing ${known[1][0]}, or switch the certificate to an authority the record allows.`,
        evidence: d.caa.records,
      };
      return { status: 'pass', detail: `The CAA record at ${d.caa.name} limits issuance to ${issue.length ? list(allowed) : 'the authorities it names'}.`, evidence: d.caa.records };
    },
  },
];
