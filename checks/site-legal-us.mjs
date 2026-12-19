// US consumer-protection and privacy checks over a live website, plus the signals that US, UK and EU
// law share (AI chat disclosure, embeds and fonts before consent, marketing claims, fake urgency,
// affiliate disclosure, unlicensed media, pre-ticked boxes). Same shape as checks.mjs.
// Every check reads only the evidence object. Text quoted from a site passes through clean() first,
// because reports refuse certain verdict words even inside quotes.
import { list, hostPath, trackerHosts, isTrackingCookie, policyTopicsCheck, AD_HOSTS, TRACKER_HOSTS, EU_COOKIE, UK_COOKIE } from '../checks.mjs';
import { hostOf, sameSite } from '../domains.mjs';

// ---------- helpers ----------

const BANNED = /\b(?:non-)?compl[i]an(?:t|ce)\b|\blegal[l]y\b|\bguarante[e][sd]?\b|\bcertif(?:y|ie[d])\b|\blawsuit-proof\b/gi;
const clean = (s) => String(s ?? '').replace(BANNED, (w) => `${w[0]}*${w.slice(2)}`);
const once = (re) => new RegExp(re.source, re.flags.replace('g', ''));

// The fee rules that apply in the regions scanned; with no regions given, California's.
const feeLaws = (regions) => {
  const all = !regions.length;
  return [
    (all || regions.includes('US-CA')) && 'California has banned prices that leave out mandatory fees (other than tax and shipping) since July 2024.',
    regions.includes('US') && 'The FTC fee rule (for tickets and short-term lodging) and state laws such as Minnesota\'s and Colorado\'s also require the total price.',
    regions.includes('AU') && 'Australian Consumer Law requires a single total price, including mandatory fees, wherever a price is shown.',
  ].filter(Boolean).join(' ');
};
// A short quote around the first match, whitespace collapsed, with report-banned words masked.
const quote = (text, re, pad = 60) => {
  const m = once(re).exec(text ?? '');
  if (!m) return '';
  return `"${clean(text.slice(Math.max(0, m.index - pad), m.index + m[0].length + pad).replace(/\s+/g, ' ').trim())}"`;
};
const distinct = (text, re) => [...new Set([...(text ?? '').matchAll(new RegExp(re.source, re.flags.includes('g') ? re.flags : `${re.flags}g`))].map((m) => m[0].toLowerCase()))];

const visible = (ev) => `${ev.title ?? ''}\n${ev.pageText ?? ''}`;
const pagesOf = (ev, kind) => (ev.pages ?? []).filter((p) => p.kind === kind && p.status > 0 && p.status < 400 && p.text);
const pageText = (ev, kind) => pagesOf(ev, kind).map((p) => p.text).join('\n');
const policy = (ev) => ev.privacyPolicy?.text ?? '';
const linkText = (ev) => (ev.links ?? []).map((l) => l.text).join('\n');
const forms = (ev) => ev.forms ?? [];
const inputs = (f) => f.inputs ?? [];
const fieldText = (i) => `${i.name ?? ''} ${i.autocomplete ?? ''} ${i.label ?? ''}`;
const formWords = (f) => [f.text ?? '', ...(f.buttons ?? []), ...inputs(f).map((i) => i.label ?? '')].join(' ');
const isEmail = (i) => i.type === 'email' || /e-?mail/i.test(fieldText(i));
const isTel = (i) => i.type === 'tel' || /\b(tel|phone|mobile|cell)/i.test(fieldText(i));
const isCheckbox = (i) => i.type === 'checkbox';
const euuk = (regions = []) => regions.some((r) => r === 'EU' || r === 'UK' || r === 'ALL');

// Every address the page touched or names: requests, script files, and src/href attributes in the HTML.
const urlsOf = (ev) => [
  ...(ev.requests ?? []).map((r) => r.url),
  ...(ev.scripts ?? []).map((s) => s.url),
  ...[...(ev.html ?? '').matchAll(/\b(?:src|data-src|href)=["']([^"']+)["']/gi)].map((m) => m[1].replace(/&amp;/g, '&')),
];
const hostAndPath = (url) => { try { const u = new URL(url, 'https://x.invalid'); return u.hostname + u.pathname; } catch { return ''; } };
// Hosts whose address (host and path, no query) matches the vendor pattern.
const vendorHosts = (ev, re) => [...new Set(urlsOf(ev).filter((u) => re.test(hostAndPath(u))).map((u) => hostOf(u) || u.slice(0, 60)))];
const adHosts = (ev) => trackerHosts(ev.requests ?? [], AD_HOSTS);

const SHOP_LINK = /add to (cart|bag|basket)|buy (it )?now|^checkout$|^cart$|view cart|shop now|shop all/i;
const PAY_HOSTS = /js\.stripe\.com|checkout\.stripe\.com|buy\.stripe\.com|cdn\.paddle\.com|paddle\.com\/paddle|lemonsqueezy\.com|gumroad\.com|paypal\.com\/sdk|paypalobjects\.com|web\.squarecdn\.com|cdn\.shopify\.com|bigcommerce\.com|ecwid\.com|snipcart\.com|woocommerce/i;
// Why the scan thinks the site sells something, or null.
function sells(ev) {
  if (/shopify/i.test(ev.platform ?? '')) return 'it runs on Shopify';
  const pay = vendorHosts(ev, PAY_HOSTS);
  if (pay.length) return `it loads checkout code from ${list(pay, 2)}`;
  const link = (ev.links ?? []).find((l) => SHOP_LINK.test(l.text));
  if (link) return `it has a "${clean(link.text)}" button`;
  return null;
}

const SUBSCRIPTION = /[$€£]\s?\d[\d.,]*\s*(?:\/|per|a)\s*(?:mo(?:nth)?|yr|year|week|user)\b|billed (?:monthly|annually|yearly)|\b(?:monthly|annual|yearly) (?:plan|subscription|membership)|\bsubscribe (?:now|today)\b|\bstart (?:your )?(?:free )?trial\b|\bfree trial\b/i;
// Text where prices are shown: the pricing page if the site links one, and the home page.
const priceText = (ev) => `${pageText(ev, 'pricing')}\n${visible(ev)}`;

const HEALTH = /\b(therap(?:y|ist)|mental health|tele(?:health|medicine)|prescriptions?|pharmac(?:y|ist)|clinics?|patients?|diagnos(?:is|tic|ed)|symptoms?|fertility|ivf|pregnan(?:cy|t)|ovulation|period tracker|reproductive|abortion|contracepti(?:on|ve)|birth control|menopause|weight loss|semaglutide|tirzepatide|glp-1|ozempic|wegovy|testosterone|hormone therapy|sti testing|std testing|hiv|diabetes|addiction|substance use|rehab|dermatolog(?:y|ist)|dentist|dental|chiropract(?:or|ic)|physical therapy|counsel(?:l)?ing|psychiatr(?:y|ist)|psycholog(?:y|ist)|anxiety|depression|adhd|physicians?|healthcare|blood tests?|lab tests?|genetic test(?:s|ing)?)\b/gi;
// Health-related if the title names a health term and the page another, or the page names at least three.
function healthTerms(ev) {
  const terms = distinct(`${ev.title ?? ''}\n${(ev.pageText ?? '').slice(0, 40000)}`, HEALTH);
  const inTitle = distinct(ev.title ?? '', HEALTH).length > 0;
  return (inTitle && terms.length >= 2) || terms.length >= 3 ? terms : [];
}

const AI_CHAT = /chatbase\.co|botpress\.(?:cloud|com)|voiceflow\.com|ada\.(?:support|cx)|chatling\.ai|sitegpt\.ai|customgpt\.ai|dante-ai\.com|docsbot\.ai|kapa\.ai|inkeep\.com|mendable\.ai|botsonic|writesonic\.com|yellow\.ai|kore\.ai|decagon\.ai|chatfuel\.com|landbot\.io|elevenlabs\.io\/convai|vapi\.ai|retellai\.com|api\.openai\.com|chatkit|api\.anthropic\.com/i;
const LIVE_CHAT = /widget\.intercom\.io|js\.intercomcdn\.com|js\.driftt\.com|client\.crisp\.chat|code\.tidio\.co|static\.zdassets\.com|cdn\.livechatinc\.com|js\.usemessages\.com|wchat\.freshchat\.com|embed\.tawk\.to|static\.olark\.com|config\.gorgias\.chat|beacon-v2\.helpscout\.net|chat-assets\.frontapp\.com|app\.chatwoot\.com|cdn\.reamaze\.com|cdn\.kustomerapp\.com|cdn\.gladly\.com|embeddedservice|salesforceliveagent/i;
const AI_DISCLOSED = /\b(?:ai|a\.i\.)[- ](?:assistant|agent|chat(?:bot)?|powered|support|helper|concierge|model)|\bchat ?bot\b|\bbot\b|virtual (?:assistant|agent)|automated (?:assistant|agent|responses?)|artificial intelligence|powered by (?:ai|gpt|openai|claude|chatgpt|gemini)|(?:talking|chatting) (?:to|with) (?:an? )?(?:ai|bot)/i;

const MARKETING_BOX = /newsletter|marketing|promotion|special offers|offers|deals|updates|subscribe|email me|send me|e-?mails?|\bsms\b|text messages|partners|third part|share my|terms|agree|consent|privacy policy/i;
const NOT_CONSENT_BOX = /remember me|keep me (signed|logged) in|stay signed in|save (my )?(card|payment|info|details)|same as (billing|shipping)|billing address|show password/i;

// ---------- checks ----------

export const checks = [
  {
    id: 'us-pixel-form-data',
    area: 'Privacy and tracking',
    title: 'Ad and analytics pixels do not receive what visitors type',
    fix: 'Turn off automatic advanced matching in Meta Events Manager (and the TikTok and Google Ads equivalents), and stop passing email, phone or search text to pixels.',
    rules: [
      { region: 'US-CA', law: 'California Invasion of Privacy Act (wiretap suits over form and search text sent to pixels)', cite: 'Cal. Penal Code 631, 637.2' },
      { region: 'US', law: 'FTC Act (hashed personal data is still personal data)', cite: '15 U.S.C. 45' },
      { region: 'US', law: 'State wiretap laws (Pennsylvania WESCA, Massachusetts, Florida)', cite: '18 Pa.C.S. 5703, 5725; Mass. G.L. c. 272 s. 99; Fla. Stat. 934.10' },
    ],
    run: (ev) => {
      const trackers = (ev.requests ?? []).filter((r) => TRACKER_HOSTS.test(hostPath(r)));
      const plain = new Set();
      const hashed = new Set();
      for (const r of trackers) {
        let q = '';
        try { q = new URL(r.url).search; } catch { continue; }
        // Pixels send the page address as a parameter, so an email in that address is encoded twice.
        let decoded = q;
        for (let n = 0; n < 2; n++) { try { decoded = decodeURIComponent(decoded); } catch { break; } }
        if (/[\w.+-]+@[\w-]+\.[a-z]{2,}/i.test(decoded)) plain.add(r.host);
        if (/[?&](?:ud|udff)\[(?:em|ph|fn|ln|db|zp|ct)\]=|[?&](?:em|ph|sha256_email_address|email_sha256|hashed_email)=[a-f0-9]{64}\b|em=tv\.1~em\./i.test(decoded)) hashed.add(r.host);
      }
      const autoKeys = [];
      for (const s of ev.scripts ?? []) {
        if (!/connect\.facebook\.net\/signals\/config\//.test(s.url ?? '')) continue;
        const m = /["']automaticMatching["']\s*,\s*\{\s*["']selectedMatchKeys["']\s*:\s*\[([^\]]*)\]/.exec(s.text ?? '');
        if (m) autoKeys.push(...[...m[1].matchAll(/["'](\w+)["']/g)].map((k) => k[1]));
      }
      const html = ev.html ?? '';
      const manual = [
        /fbq\(\s*['"]init['"]\s*,\s*['"]?\d+['"]?\s*,\s*\{[^}]{0,300}\b(?:em|ph|fn|ln|external_id)\s*:/.test(html) && 'the Meta pixel is started with visitor details (fbq init with em or ph)',
        /ttq\.identify\s*\(/.test(html) && 'the TikTok pixel is given visitor details (ttq.identify)',
        /gtag\(\s*['"]set['"]\s*,\s*['"]user_data['"]/.test(html) && 'Google tags are given visitor details (gtag set user_data)',
      ].filter(Boolean);
      if (plain.size) return {
        status: 'fail',
        detail: `Requests to ${list([...plain])} carry an email address in plain text in the address itself. Sending what a visitor typed to an ad or analytics company is the core claim in California wiretap suits (Penal Code 631, up to $5,000 per violation).`,
        fix: `Find the tag that sends the address (often a page URL with ?email= or a form field passed as an event parameter) and stop it. Then rescan. Hosts: ${list([...plain])}.`,
        evidence: [...plain].map((h) => `plain email sent to: ${h}`),
      };
      const keys = [...new Set(autoKeys.filter((k) => /^(em|ph|fn|ln|db|ge|zp|ct|st|country|external_id)$/.test(k)))];
      if (hashed.size || keys.length || manual.length) {
        const parts = [
          hashed.size && `requests to ${list([...hashed])} carry hashed email or phone fields`,
          keys.length && `the Meta pixel has automatic advanced matching on, which reads these fields from forms visitors fill in: ${keys.join(', ')}`,
          ...manual,
        ].filter(Boolean);
        return {
          status: 'warn',
          detail: `${parts.join('; ')}. Hashing does not make data anonymous in the FTC's view, and wiretap suits name this setup.`,
          fix: 'In Meta Events Manager, open the pixel settings and turn off "Automatic advanced matching". Remove email and phone from tag manager variables sent to pixels, and turn off TikTok and Google Ads enhanced matching unless visitors agreed to it. Then rescan.',
          evidence: [...[...hashed].map((h) => `hashed user data to: ${h}`), ...(keys.length ? [`automaticMatching keys: ${keys.join(', ')}`] : []), ...manual],
        };
      }
      const ads = adHosts(ev);
      const typed = forms(ev).filter((f) => inputs(f).some((i) => isEmail(i) || isTel(i) || i.type === 'search' || /^(q|s|query|search)$/i.test(i.name ?? '')));
      if (ads.length && typed.length) return {
        status: 'manual',
        detail: `Ad pixels load (${list(ads, 3)}) on a page with ${typed.length} form(s) where visitors type an email, phone number or search. The scan does not submit forms, so it could not see whether what visitors type reaches the pixels.`,
        fix: 'In a private window, open the browser developer tools Network tab, type a made-up email and a search term into the forms, submit, and search the requests to facebook.com/tr, analytics.tiktok.com and google.com for that text or for "em=" or "ud[em]". If any appear, turn off advanced matching and stop passing form fields to pixels.',
        evidence: ads,
      };
      return { status: 'pass', detail: ads.length ? 'No pixel request carried an email, phone or hashed contact field, and the home page has no form that collects them.' : 'No known ad pixel loads, and no tracker request carried an email, phone or hashed contact field.' };
    },
  },
  {
    id: 'us-clickwrap',
    area: 'Sign-up and checkout',
    title: 'Sign-up and checkout forms ask visitors to agree to the terms',
    fix: 'Put "By creating an account, you agree to our Terms of Service and Privacy Policy" with both links directly above or below the button, or add an unticked checkbox the visitor must tick.',
    rules: [{ region: 'US', law: 'Online contract formation (terms shown only in a footer are often unenforceable, including arbitration and class waivers)', cite: 'Berman v. Freedom Fin. Network, 30 F.4th 849 (9th Cir. 2022); Nguyen v. Barnes & Noble, 763 F.3d 1171 (9th Cir. 2014)' }],
    run: (ev) => {
      const SIGNUP = /sign ?up|create (?:an |your )?account|register|join (?:now|free|us)|get started|start (?:your )?(?:free )?trial/i;
      const CHECKOUT = /place (?:my )?order|complete (?:purchase|order|payment)|pay now|buy now|start (?:my )?subscription|subscribe now|confirm (?:and|&) pay/i;
      const AGREE = /(?:agree|accept|consent|acknowledge)[^.]{0,100}(?:terms|conditions|user agreement|eula|terms of (?:use|service))|(?:terms|conditions)[^.]{0,100}(?:agree|accept)/i;
      const kind = (f) => {
        const ins = inputs(f);
        const card = ins.some((i) => /cc-number|cc-exp|card.?number|cardnumber/i.test(fieldText(i)));
        if (card || (f.buttons ?? []).some((b) => CHECKOUT.test(b))) return 'checkout';
        const pw = ins.some((i) => i.type === 'password');
        const newPw = ins.some((i) => /new-password/i.test(i.autocomplete ?? ''));
        if (newPw || (pw && SIGNUP.test(formWords(f)) && !(f.buttons ?? []).every((b) => /log ?in|sign ?in/i.test(b)))) return 'sign-up';
        return null;
      };
      const found = forms(ev).map((f) => ({ f, k: kind(f) })).filter((x) => x.k);
      if (!found.length) return { status: 'pass', detail: 'The home page has no sign-up or checkout form, so this does not apply to it. Sign-up and checkout pages the scan did not open still need the wording.' };
      const bare = found.filter(({ f }) => !AGREE.test(formWords(f)) && !inputs(f).some((i) => isCheckbox(i) && /terms|conditions/i.test(i.label ?? '')));
      if (!bare.length) return { status: 'pass', detail: `Each of the ${found.length} sign-up or checkout form(s) on the home page says the visitor agrees to the terms.` };
      return {
        status: 'warn',
        detail: `${bare.length} ${list([...new Set(bare.map((x) => x.k))])} form(s) have no "you agree to the Terms" wording or terms checkbox near the button (buttons: ${list(bare.flatMap((x) => (x.f.buttons ?? []).map((b) => `"${clean(b)}"`)), 3)}). Courts often refuse to enforce terms a visitor was never asked to accept, which drops arbitration clauses and class-action waivers.`,
        fix: 'Next to each button, add "By clicking [button text], you agree to our Terms of Service and Privacy Policy", with both as visible links in a readable size, or add an unticked "I agree to the Terms" checkbox.',
        evidence: bare.map((x) => `${x.k} form, action ${x.f.action || '(none)'}`),
      };
    },
  },
  {
    id: 'us-policy-contradicts-tracking',
    area: 'Privacy and tracking',
    title: 'The privacy policy does not promise what the site does not do',
    fix: 'Rewrite the sentence so it matches what the site does, or remove the trackers it denies.',
    rules: [
      { region: 'US', law: 'FTC Act (deceptive privacy statements)', cite: '15 U.S.C. 45' },
      { region: 'US-CA', law: 'CCPA/CPRA (ad pixels count as selling or sharing)', cite: 'Civ. Code 1798.100, 1798.140(ad), 1798.140(ah)' },
      { region: 'US-CA', law: 'Unfair Competition Law', cite: 'Bus. & Prof. Code 17200' },
    ],
    run: (ev) => {
      const text = policy(ev);
      if (!text) return { status: 'pass', detail: 'The scan had no privacy policy text to compare, so this does not apply. The privacy-policy-present check covers a missing policy.' };
      const ads = adHosts(ev);
      const trackers = trackerHosts(ev.requests ?? []);
      const thirdCookies = (ev.cookies ?? []).filter((c) => isTrackingCookie(c, ev.siteHost) && !sameSite(c.domain, ev.siteHost));
      const NEG = String.raw`we\s+(?:do not|don['’]t|never|will not|won['’]t|will never|do not and will not)`;
      const NO_SHARE = new RegExp(String.raw`\b${NEG}\s+(?:sell(?:,|\s+or)?\s+)?(?:share|disclose)\s+(?:your|any)\s+(?:personal\s+)?(?:data|information)\s+with\s+(?:any\s+)?third[- ]part`, 'i');
      const NO_SELL = new RegExp(String.raw`\b${NEG}\s+(?:sell|rent)(?:,?\s+(?:or\s+)?(?:share|rent|trade|sell))*\s+(?:your|any)\s+(?:personal\s+)?(?:data|information|info)\b`, 'i');
      const NO_COOKIES = new RegExp(String.raw`\b${NEG}\s+use\s+(?:any\s+)?(?:third[- ]party|tracking|advertising)\s+cookies|\bno\s+(?:third[- ]party|tracking)\s+cookies\b`, 'i');
      const NO_TRACK = new RegExp(String.raw`\b${NEG}\s+(?:track\s+(?:you|our visitors|users)|use\s+(?:any\s+)?track(?:ing|ers)\b)`, 'i');
      const discloses = /targeted advertising|cross-context|interest-based|behavio(?:u)?ral advertising|share[^.]{0,60}advertis/i.test(text);
      const found = [];
      if (ads.length && NO_SHARE.test(text)) found.push(`It says it does not share data with third parties, ${quote(text, NO_SHARE)}, yet ad pixels load (${list(ads, 3)}).`);
      else if (ads.length && NO_SELL.test(text) && !discloses) found.push(`It says it does not sell personal information, ${quote(text, NO_SELL)}, and never mentions targeted or cross-context advertising, yet ad pixels load (${list(ads, 3)}). California counts sending data to ad pixels as selling or sharing.`);
      if ((ads.length || thirdCookies.length) && NO_COOKIES.test(text)) found.push(`It says ${quote(text, NO_COOKIES)}, yet the page ${thirdCookies.length ? `set third-party tracking cookies (${list(thirdCookies.map((c) => c.name), 3)})` : `loaded ad pixels (${list(ads, 3)})`}.`);
      if (trackers.length && NO_TRACK.test(text)) found.push(`It says ${quote(text, NO_TRACK)}, yet the page contacted trackers (${list(trackers, 3)}).`);
      if (!found.length) return { status: 'pass', detail: ads.length || trackers.length ? 'The policy has none of the denials this check looks for ("we do not sell or share", "no third-party cookies", "we do not track") that the observed trackers would contradict.' : 'No known tracker loads, so nothing the policy says is contradicted by the trackers this scan sees.' };
      return {
        status: 'warn',
        detail: `The privacy policy at ${ev.privacyPolicy.url ?? 'the policy pop-up'} ${found.join(' ')} A promise the site breaks is the basis of FTC and state deceptive-practice cases.`,
        fix: 'Either remove the trackers the policy denies, or rewrite the policy to say which data goes to which advertising partners and how visitors can opt out ("Do Not Sell or Share" link and Global Privacy Control).',
        evidence: [...ads.map((h) => `ad pixel: ${h}`), ...thirdCookies.map((c) => `cookie: ${c.name}`)],
      };
    },
  },
  {
    ...policyTopicsCheck('us-privacy-policy-us-topics', 'Privacy policy covers the extra US notice topics', [
      { region: 'US-CA', law: 'CalOPPA (Do Not Track disclosure)', cite: 'Bus. & Prof. Code 22575(b)(5)' },
      { region: 'US-CA', law: 'CCPA/CPRA', cite: 'Civ. Code 1798.100(a)(3), 1798.130(a)(1); CCPA Regs 7011' },
      { region: 'US', law: 'State privacy laws (e.g. Virginia, Colorado, Texas)', cite: 'Va. Code 59.1-578(C); Colo. Rev. Stat. 6-1-1308(1); Tex. Bus. & Com. Code 541.102' },
    ], {
      'how the site responds to Do Not Track signals': /do.not.track/i,
      'Global Privacy Control or other opt-out preference signals': /global privacy control|\bGPC\b|opt-out preference signal|universal opt.out/i,
      'how long each kind of data is kept': /retain|retention|how long/i,
      'how to send a privacy request (an email address, phone number or web form)': /[\w.+-]+@[\w-]+\.[a-z]{2,}|toll.free|\b8(?:00|33|44|55|66|77|88)[-. )]+\d{3}|web ?form|request form|submit (?:a|your) request|privacy (?:portal|request)/i,
    }),
    area: 'Legal pages',
  },
  {
    id: 'us-privacy-policy-date',
    area: 'Legal pages',
    title: 'Privacy policy shows a last-updated date within the past 12 months',
    fix: 'Review the privacy policy against what the site collects today, update it, and show "Last updated: [date]" at the top.',
    rules: [
      { region: 'US-CA', law: 'CCPA/CPRA (update at least once every 12 months)', cite: 'Civ. Code 1798.130(a)(5)' },
      { region: 'US-CA', law: 'CalOPPA (effective date)', cite: 'Bus. & Prof. Code 22575(b)(4)' },
    ],
    run: (ev) => {
      const text = policy(ev);
      if (text.length < 200) return { status: 'pass', detail: 'The scan had no privacy policy text to date, so this does not apply. The privacy-policy-present check covers a missing or unreadable policy.' };
      const LABEL = /(last (?:updated|modified|revised|reviewed)|effective(?: date| as of| from| on)?|updated(?: on| as of)?|revised(?: on)?|date of last revision|version date)\s*[:\-–]?\s*(?=([^\n]{0,50}))/gi;
      const dates = [...text.matchAll(LABEL)].map((m) => parseDate(m[2])).filter((d) => d != null);
      const now = Date.now();
      if (!dates.length) return { status: 'warn', detail: `The privacy policy at ${ev.privacyPolicy.url ?? 'the policy pop-up'} shows no "last updated" or "effective" date the scan could read. California requires an effective date and a review at least once a year.`, fix: 'Add "Last updated: [month day, year]" at the top of the policy, and review the policy at least once a year.' };
      const latest = Math.max(...dates.filter((d) => d <= now + 31 * 864e5).concat(0));
      const days = Math.floor((now - latest) / 864e5);
      const shown = new Date(latest).toISOString().slice(0, 10);
      if (latest && days <= 365) return { status: 'pass', detail: `The policy was last updated ${shown}, ${days} day(s) ago.` };
      return {
        status: 'warn',
        detail: `The newest date the policy shows is ${latest ? shown : 'not a usable date'}, more than 12 months ago. California requires the policy to be reviewed and updated at least once every 12 months, and an old date suggests it no longer matches the trackers and vendors the site uses now.`,
        fix: 'Compare the policy with what this scan found (trackers, forms, vendors), update the sections that changed, and set a new "Last updated" date.',
        evidence: [`policy: ${ev.privacyPolicy.url ?? '(pop-up)'}`, `latest date: ${latest ? shown : 'none'}`],
      };
    },
  },
  {
    id: 'us-opt-out-flow',
    area: 'Privacy and tracking',
    title: 'Opting out of sale or sharing needs no login, ID or email',
    fix: 'Point the "Do Not Sell or Share" link at a simple page or toggle that works without login or ID, and honor Global Privacy Control.',
    rules: [{ region: 'US-CA', law: 'CCPA/CPRA (opt-out methods; no verification; no dark patterns)', cite: 'CCPA Regs 7004, 7026(a), 7026(c)-(d)' }],
    run: (ev) => {
      const link = (ev.links ?? []).find((l) => /do not (sell|share)|sell or share|your (privacy|california privacy) choices|opt.out of (the )?(sale|sharing|targeted)/i.test(l.text));
      const text = policy(ev);
      const ID = /(?:opt[- ]out|do not sell|sell or share)[^.]{0,200}(?:government[- ]issued|photo id|driver['’]?s licen[cs]e|copy of (?:your )?(?:id|identification|passport)|notari[sz]ed)|(?:government[- ]issued|photo id|driver['’]?s licen[cs]e|notari[sz]ed)[^.]{0,200}(?:opt[- ]out|do not sell|sell or share)/i;
      const LOGIN = /(?:to opt[- ]out|opt[- ]out requests?)[^.]{0,120}(?:log in|login|sign in|create an account|your account settings)/i;
      const problems = [];
      if (link?.href?.startsWith('mailto:')) problems.push(`The "${clean(link.text)}" link opens an email to ${link.href.slice(7).split('?')[0]} instead of a form or toggle. California requires an interactive form or a toggle behind that link.`);
      else if (link?.href && /\/(login|log-in|signin|sign-in|account|auth)(\/|$|\?)/i.test(hostAndPath(link.href).replace(/^[^/]+/, ''))) problems.push(`The "${clean(link.text)}" link goes to ${hostAndPath(link.href)}, which looks like a login or account page. A visitor must be able to opt out without an account.`);
      if (ID.test(text)) problems.push(`The privacy policy asks for ID to opt out: ${quote(text, ID)}. California forbids verification for opt-out requests.`);
      if (LOGIN.test(text)) problems.push(`The privacy policy asks visitors to log in to opt out: ${quote(text, LOGIN)}.`);
      if (problems.length) return { status: 'warn', detail: `${problems.join(' ')} California fined Honda and Todd Snyder for opt-out flows like this.`, fix: 'Make the "Do Not Sell or Share" link open a page with a one-click toggle, or a form that asks for nothing beyond what is needed to apply the choice. Remove ID and login requirements from the opt-out path (they may stay for access and deletion requests).' };
      return { status: 'pass', detail: link ? `The "${clean(link.text)}" link does not point to an email address or login page, and the policy asks for no ID or login to opt out. Click it once by hand to confirm it works in one or two steps.` : 'No opt-out link was found, so there is no flow to check. The ccpa-opt-out-link check covers a missing link.' };
    },
  },
  {
    id: 'us-health-ad-pixels',
    area: 'Health data',
    title: 'Health-related pages do not send visits to ad pixels',
    fix: 'Remove ad pixels from health-related pages, or load them only after the visitor gives separate, explicit consent.',
    rules: [
      { region: 'US', law: 'Washington My Health My Data Act (consent to collect and share; anyone can sue)', cite: 'RCW 19.373.030, 19.373.090' },
      { region: 'US', law: 'Nevada and Connecticut consumer health data laws', cite: 'Nev. Rev. Stat. 603A.400-603A.550; Conn. Gen. Stat. 42-515, 42-526a' },
      { region: 'US', law: 'FTC Health Breach Notification Rule', cite: '16 CFR Part 318' },
      { region: 'US', law: 'Federal Wiretap Act (crime-tort exception) and HIPAA tracking guidance', cite: '18 U.S.C. 2511(2)(d), 2520; 45 CFR 164.502' },
      { region: 'US', law: 'Maryland Online Data Privacy Act (no sale of sensitive data)', cite: 'Md. Code Com. Law 14-4607' },
    ],
    run: (ev) => {
      const terms = healthTerms(ev);
      if (!terms.length) return { status: 'pass', detail: 'The home page does not read as health-related, so this does not apply.' };
      const ads = adHosts(ev);
      if (!ads.length) return { status: 'pass', detail: `The page reads as health-related (${list(terms, 4)}), and no known ad pixel loads.` };
      return {
        status: 'warn',
        detail: `The page reads as health-related (${list(terms, 4)}) and loads ad pixels (${list(ads, 4)}) before the visitor clicks anything. Washington's My Health My Data Act counts even a visit to a health page as consumer health data, requires consent before sharing it, and lets anyone sue. The FTC has fined health sites (GoodRx, BetterHelp) for this setup.`,
        fix: `Remove ${list(ads, 4)} from health pages, or load them only after a separate consent that names the health data and the companies receiving it. If you are a HIPAA covered entity, do not send patient-facing pages to ad pixels at all.`,
        evidence: ads,
      };
    },
  },
  {
    id: 'us-health-data-policy',
    area: 'Health data',
    title: 'Health-related sites link a Consumer Health Data Privacy Policy',
    fix: 'Publish a Consumer Health Data Privacy Policy separate from the main policy and link it from the home page.',
    rules: [
      { region: 'US', law: 'Washington My Health My Data Act (separate policy linked from the home page)', cite: 'RCW 19.373.020' },
      { region: 'US', law: 'Nevada consumer health data law', cite: 'Nev. Rev. Stat. 603A.400-603A.550' },
    ],
    run: (ev) => {
      const terms = healthTerms(ev);
      if (!terms.length) return { status: 'pass', detail: 'The home page does not read as health-related, so this does not apply.' };
      const link = (ev.links ?? []).find((l) => /consumer health (data )?(privacy )?(policy|notice)|health (data|information) (privacy )?(policy|notice)|washington (health|privacy)/i.test(l.text));
      if (link) return { status: 'pass', detail: `The page links "${clean(link.text)}".` };
      return {
        status: 'warn',
        detail: `The page reads as health-related (${list(terms, 4)}) but has no link to a Consumer Health Data Privacy Policy. Washington and Nevada require a separate health data policy linked from the home page when a business collects consumer health data from their residents, which can include a visit to a health page.`,
        fix: 'Publish a "Consumer Health Data Privacy Policy" that lists the health data collected, why, who receives it and how to withdraw consent, and link it from the home page footer next to the privacy policy.',
      };
    },
  },
  {
    id: 'us-ai-chat-disclosure',
    area: 'AI',
    title: 'Chatbots tell visitors they are talking to AI',
    fix: 'Show "You are chatting with an AI assistant" in the chat window before the first message, and say the chat is recorded and which company runs it.',
    rules: [
      { region: 'US-CA', law: 'California BOT Act', cite: 'Bus. & Prof. Code 17940-17943' },
      { region: 'US-CA', law: 'California Invasion of Privacy Act (chat-widget wiretap suits)', cite: 'Cal. Penal Code 631, 632.7' },
      { region: 'EU', law: 'AI Act (transparency for AI systems that talk to people)', cite: 'Regulation (EU) 2024/1689, Art. 50(1)' },
    ],
    run: (ev) => {
      const ai = vendorHosts(ev, AI_CHAT);
      const live = vendorHosts(ev, LIVE_CHAT);
      if (!ai.length && !live.length) return { status: 'pass', detail: 'No known chat widget or AI chat service loads on the home page.' };
      const said = AI_DISCLOSED.test(`${ev.pageText ?? ''}\n${linkText(ev)}`);
      if (said) return { status: 'pass', detail: `A chat service loads (${list([...ai, ...live], 3)}) and the page says it is AI or a bot. Confirm the notice shows inside the chat window before the first message.` };
      const recorded = 'Also tell visitors the chat is recorded and shared with the chat provider: California wiretap suits target chat widgets that do not.';
      if (ai.length) return {
        status: 'warn',
        detail: `An AI chat service loads (${list(ai, 3)}), and the page text the scan could read never says visitors are talking to AI or a bot. Widgets often render in a frame the scan cannot read, so check the chat window itself. ${recorded}`,
        fix: `In the ${list(ai, 2)} settings, set the greeting to start with "Hi, I'm an AI assistant" or add a permanent "AI" label in the chat header, plus a line such as "This chat is recorded and processed by [provider]."`,
        evidence: ai,
      };
      return {
        status: 'manual',
        detail: `A chat widget loads (${list(live, 3)}). The scan cannot tell whether a person or an AI answers. ${recorded}`,
        fix: 'Open the chat. If an AI or automated bot answers any message, show "You are chatting with an AI assistant" before the first message. Either way, add a line saying the chat is recorded and which company processes it.',
        evidence: live,
      };
    },
  },
  {
    id: 'us-hidden-fees',
    area: 'Pricing and subscriptions',
    title: 'Prices shown include every mandatory fee',
    fix: 'Show the total price, including every mandatory fee, wherever a price is first shown. Only taxes and shipping may be added later.',
    rules: [
      { region: 'US-CA', law: 'California Honest Pricing Law (SB 478)', cite: 'Civ. Code 1770(a)(29)' },
      { region: 'US', law: 'FTC Rule on Unfair or Deceptive Fees (live-event tickets and short-term lodging)', cite: '16 CFR Part 464' },
      { region: 'US', law: 'State junk-fee laws (e.g. Minnesota, Colorado)', cite: 'Minn. Stat. 325D.44, subd. 1a; Colo. HB25-1090' },
      { region: 'AU', law: 'Australian Consumer Law (single total price)', cite: 's. 48' },
    ],
    run: (ev, regions = []) => {
      const text = priceText(ev);
      const FEE = /\b(?:service|processing|convenience|booking|handling|resort|cleaning|platform|admin(?:istrative)?|facility|transaction|venue|checkout)\s+fees?\b/gi;
      const hits = [];
      for (const m of text.matchAll(FEE)) {
        const before = text.slice(Math.max(0, m.index - 25), m.index);
        if (/\b(no|zero|without|free of|waived?|never|0)\b[^.]*$/i.test(before)) continue;
        const sentence = text.slice(Math.max(0, m.index - 120), m.index + m[0].length + 120);
        if (/\+|plus\b|added|additional|applies|apply|not included|excluded|at checkout|will be charged|extra\b/i.test(sentence)) hits.push(m);
      }
      if (!hits.length) return { status: 'pass', detail: 'The home and pricing pages mention no mandatory fee added on top of the price.' };
      const first = hits[0];
      return {
        status: 'warn',
        detail: `The page mentions a fee added to the listed price: "${clean(text.slice(Math.max(0, first.index - 60), first.index + first[0].length + 60).replace(/\s+/g, ' ').trim())}". ${feeLaws(regions)} The scan reads only page text, so confirm whether the fee is mandatory.`,
        fix: `If the ${first[0].toLowerCase()} is mandatory, fold it into every price shown, starting with the first one a visitor sees. If it is optional, label it as optional where it appears.`,
      };
    },
  },
  {
    id: 'us-auto-renewal-terms',
    area: 'Pricing and subscriptions',
    title: 'Subscription prices say they renew automatically and how to cancel',
    fix: 'Next to each subscription price and the buy button, state that it renews automatically, how often, at what price, and how to cancel.',
    rules: [
      { region: 'US', law: 'Restore Online Shoppers\' Confidence Act', cite: '15 U.S.C. 8403' },
      { region: 'US-CA', law: 'California Automatic Renewal Law', cite: 'Bus. & Prof. Code 17602(a)(1), 17602(b)' },
      { region: 'US', law: 'New York automatic renewal law', cite: 'N.Y. Gen. Bus. Law 527-a' },
    ],
    run: (ev) => {
      const text = priceText(ev);
      if (!SUBSCRIPTION.test(text)) return { status: 'pass', detail: 'The home and pricing pages show no subscription price or trial, so this does not apply.' };
      const RENEW = /auto(?:matic(?:ally)?)?[- ]?renew|renews? (?:automatically|each|every|monthly|annually|yearly|until|at)|recurring|until (?:you )?cancel|cancel (?:any ?time|at any time)|will be (?:charged|billed) (?:every|each|monthly|annually)/i;
      if (RENEW.test(text)) return { status: 'pass', detail: `The pricing text says the plan renews or can be cancelled: ${quote(text, RENEW, 40)}. Confirm the same wording sits next to the buy button at checkout.` };
      return {
        status: 'warn',
        detail: `The site shows subscription pricing (${quote(text, SUBSCRIPTION, 30)}) but the home and pricing pages never say it renews automatically or how to cancel. Federal and state automatic-renewal laws require that before the visitor pays, and the FTC and California prosecutors enforce them.`,
        fix: 'Next to each plan and the checkout button, add a line such as "Renews automatically every month at $X until you cancel. Cancel anytime in Account settings." Ask for an explicit agreement (a checkbox or the button text) before charging.',
      };
    },
  },
  {
    id: 'us-cancel-online',
    area: 'Pricing and subscriptions',
    title: 'Subscriptions bought online can be cancelled online',
    fix: 'Add a cancel button in the account or billing page (or a link to the Stripe or Paddle customer portal) and say so in the terms.',
    rules: [
      { region: 'US-CA', law: 'California Automatic Renewal Law (online cancellation)', cite: 'Bus. & Prof. Code 17602(d)' },
      { region: 'US', law: 'New York and Minnesota automatic renewal laws', cite: 'N.Y. Gen. Bus. Law 527-a; Minn. Stat. 325G.56-325G.62' },
      { region: 'US', law: 'Restore Online Shoppers\' Confidence Act (simple cancellation)', cite: '15 U.S.C. 8403(3)' },
    ],
    run: (ev) => {
      const text = [priceText(ev), pageText(ev, 'terms'), pageText(ev, 'refund')].join('\n');
      if (!SUBSCRIPTION.test(priceText(ev))) return { status: 'pass', detail: 'The site shows no subscription, so this does not apply.' };
      const OFFLINE = /to cancel[^.]{0,100}(?:call|phone|telephone|e-?mail|contact (?:us|our|customer|support)|write to|send (?:us )?(?:a|an) (?:letter|email))|cancel(?:lation)?s?[^.]{0,60}(?:must|can only|may only|only) be (?:made|requested|submitted|done)[^.]{0,40}(?:phone|e-?mail|writing|contacting|calling)/i;
      const ONLINE = /cancel[^.]{0,80}(?:online|in (?:your|the) account|account settings|from (?:your|the) (?:account|dashboard|settings|billing)|billing (?:portal|page|settings)|manage subscription|one click)/i;
      if (OFFLINE.test(text) && !ONLINE.test(text)) return {
        status: 'warn',
        detail: `The site sells subscriptions and tells customers to cancel by contacting the business: ${quote(text, OFFLINE)}. California, New York and Minnesota require that a subscription bought online can be cancelled online, without a call or email.`,
        fix: 'Add a cancel button to the account or billing page, or link the Stripe or Paddle customer portal, and change the terms to say "Cancel anytime in Account settings."',
      };
      return { status: 'pass', detail: ONLINE.test(text) ? `The site says subscriptions can be cancelled online: ${quote(text, ONLINE, 30)}.` : 'The pages the scan read do not tell customers to call or email to cancel. Confirm the account page has a cancel button.' };
    },
  },
  {
    id: 'us-refund-policy',
    area: 'Legal pages',
    title: 'Sites that sell post a refund and return policy',
    fix: 'Publish a refund and return policy page and link it from the footer and the checkout.',
    rules: [
      { region: 'US-CA', law: 'California refund policy disclosure', cite: 'Civ. Code 1723' },
      { region: 'US', law: 'New York and Florida refund policy laws', cite: 'N.Y. Gen. Bus. Law 218-a; Fla. Stat. 501.142' },
    ],
    run: (ev) => {
      const why = sells(ev);
      if (!why) return { status: 'pass', detail: 'The scan found no sign the site sells anything, so this does not apply.' };
      const page = pagesOf(ev, 'refund')[0];
      const link = (ev.links ?? []).find((l) => /refund|returns?\b|return policy|exchanges?/i.test(l.text));
      if (page || link || /refund policy|return policy|returns? (?:are )?accepted|money[- ]back/i.test(ev.pageText ?? '')) return { status: 'pass', detail: `The site sells (${why}) and ${page ? `links its refund page at ${page.url}` : link ? `links "${clean(link.text)}"` : 'states its refund terms on the home page'}.` };
      return {
        status: 'warn',
        detail: `The site appears to sell (${why}) but links no refund or return policy. California, New York and Florida require sellers to post their refund policy unless they give full refunds within a set period, and card disputes go worse without one.`,
        fix: 'Publish a "Refunds and returns" page saying whether refunds are given, within how many days, and how to ask for one. Link it from the footer and next to the checkout button.',
      };
    },
  },
  {
    id: 'us-sms-consent',
    area: 'Sign-up and checkout',
    title: 'SMS sign-up forms carry the consent wording carriers and the TCPA expect',
    fix: 'Next to the phone field, add: "By submitting, you agree to receive recurring automated marketing texts from [Brand] at this number. Consent is not a condition of purchase. Msg & data rates may apply. Msg frequency varies. Reply STOP to cancel, HELP for help."',
    rules: [
      { region: 'US', law: 'Telephone Consumer Protection Act (prior express written consent for marketing texts)', cite: '47 U.S.C. 227(b); 47 CFR 64.1200(a)(2), 64.1200(f)(9)' },
      { region: 'US', law: 'Florida Telephone Solicitation Act', cite: 'Fla. Stat. 501.059' },
      { region: 'US', law: 'CTIA Messaging Principles (carrier rules for text programs)', cite: 'CTIA Messaging Principles and Best Practices (2023)' },
    ],
    run: (ev) => {
      const sms = forms(ev).filter((f) => inputs(f).some(isTel) && /\b(sms|texts?|text messages?|text alerts|mobile alerts|mms)\b/i.test(formWords(f).replace(/\btextarea\b/gi, '')));
      if (!sms.length) return { status: 'pass', detail: 'The home page has no form that signs visitors up for text messages, so this does not apply.' };
      const NEED = {
        'consent to automated or marketing texts': /(?:agree|consent)[^.]{0,160}(?:texts?|sms|messages)/i,
        '"not a condition of purchase"': /not (?:a )?condition (?:of|to) (?:any )?purchase/i,
        '"Msg & data rates may apply"': /(?:msg|message) (?:&|and) data rates|data rates may apply/i,
        'how to stop (Reply STOP)': /\bstop\b/i,
      };
      const gaps = sms.map((f) => ({ f, missing: Object.entries(NEED).filter(([, re]) => !re.test(formWords(f))).map(([k]) => k) })).filter((x) => x.missing.length >= 2);
      if (!gaps.length) return { status: 'pass', detail: `The ${sms.length} SMS sign-up form(s) include consent, rates and STOP wording.` };
      return {
        status: 'warn',
        detail: `${gaps.length} form(s) collect a phone number for text messages without: ${list(gaps[0].missing)}. TCPA class actions over marketing texts carry $500 to $1,500 per message, and carriers block programs without this wording.`,
        fix: 'Add next to the phone field: "By submitting, you agree to receive recurring automated marketing texts from [Brand] at this number. Consent is not a condition of purchase. Msg & data rates may apply. Msg frequency varies. Reply STOP to cancel, HELP for help. See our Terms and Privacy Policy."',
        evidence: gaps.map((x) => `form ${x.f.action || '(no action)'}: missing ${x.missing.join('; ')}`),
      };
    },
  },
  {
    id: 'us-prechecked-consent',
    area: 'Sign-up and checkout',
    title: 'No consent, marketing or paid-extra box is ticked in advance',
    fix: 'Leave every consent, marketing and paid-extra checkbox unticked until the visitor ticks it.',
    rules: [
      { region: 'US', law: 'FTC Act (pre-checked boxes as a dark pattern)', cite: '15 U.S.C. 45; FTC staff report "Bringing Dark Patterns to Light" (2022)' },
      { region: 'US', law: 'TCPA (marketing texts and calls only: consent must be the consumer\'s own act)', cite: '47 CFR 64.1200(f)(9)' },
      { region: 'US-CA', law: 'CCPA/CPRA (consent through dark patterns is not consent)', cite: 'Civ. Code 1798.140(h); CCPA Regs 7004' },
      { region: 'EU', law: 'GDPR and ePrivacy Directive (pre-ticked boxes are not consent)', cite: 'GDPR Art. 4(11), 7; ePrivacy Art. 13; CJEU C-673/17 Planet49' },
      { region: 'EU', law: 'Consumer Rights Directive (pre-selected paid extras)', cite: 'Directive 2011/83/EU, Art. 22' },
      { region: 'UK', law: 'PECR and UK GDPR', cite: 'PECR reg. 22; UK GDPR Art. 4(11)' },
      { region: 'UK', law: 'Consumer Contracts Regulations (pre-selected paid extras)', cite: 'SI 2013/3134, reg. 40' },
    ],
    run: (ev, regions = []) => {
      const ticked = forms(ev).flatMap((f) => inputs(f).filter((i) => isCheckbox(i) && i.checked && !NOT_CONSENT_BOX.test(fieldText(i))));
      const paid = ticked.filter((i) => /[$€£]\s?\d|\+\s?[$€£]|add .{0,40} for/i.test(i.label ?? ''));
      const consent = ticked.filter((i) => !paid.includes(i) && MARKETING_BOX.test(fieldText(i)));
      const implied = euuk(regions) && /by (?:continuing|using|browsing) (?:to (?:use|browse) )?(?:this|our) (?:site|website)|by continuing to (?:use|browse)/i.test(ev.banner?.text ?? '');
      if (!paid.length && !consent.length && !implied) return { status: 'pass', detail: forms(ev).length ? 'No consent, marketing or paid-extra checkbox on the home page is ticked in advance.' : 'The home page has no form, so no checkbox to check.' };
      const parts = [
        consent.length && `${consent.length} consent or marketing box(es) are ticked before the visitor touches them (${list(consent.map((i) => `"${clean(i.label || i.name)}"`), 3)})`,
        paid.length && `${paid.length} paid extra(s) are pre-selected (${list(paid.map((i) => `"${clean(i.label || i.name)}"`), 3)})`,
        implied && `the cookie banner treats continued browsing as consent (${quote(ev.banner.text, /by (?:continuing|using|browsing)/i, 50)})`,
      ].filter(Boolean);
      const texts = consent.some((i) => /\b(?:text|sms|phone|call)/i.test(fieldText(i)));
      return {
        status: consent.length || paid.length ? 'fail' : 'warn',
        detail: `${parts.join('; ')}. A box the visitor did not tick, or silence, is not consent under EU and UK law or California's CCPA, and the FTC treats pre-checked boxes as a dark pattern${texts ? '. For marketing texts and calls, the TCPA also requires the consumer\'s own act of agreeing' : ''}.`,
        fix: `${consent.length || paid.length ? 'Remove the checked attribute from these checkboxes so they start empty. ' : ''}${implied ? 'Replace "by continuing you accept" with Accept and Reject buttons, and load nothing optional until the visitor clicks Accept.' : ''}`.trim(),
        evidence: [...consent, ...paid].map((i) => `checked: ${i.name || '(no name)'} "${clean(i.label)}"`),
      };
    },
  },
  {
    id: 'us-affiliate-disclosure',
    area: 'Marketing claims',
    title: 'Affiliate links come with a clear disclosure',
    fix: 'Add a plain disclosure near the first affiliate link, such as "We earn a commission if you buy through links on this page."',
    rules: [
      { region: 'US', law: 'FTC Endorsement Guides', cite: '16 CFR 255.5' },
      { region: 'EU', law: 'Unfair Commercial Practices Directive (hidden paid promotion)', cite: 'Directive 2005/29/EC, Annex I point 11; Art. 7(2)' },
      { region: 'UK', law: 'CAP Code and DMCC Act (recognisable marketing)', cite: 'CAP Code 2.1; DMCC Act 2024, Sch. 20 para 11' },
    ],
    run: (ev) => {
      const AFF = /amzn\.to\/|amazon\.[a-z.]+\/.*[?&]tag=[\w-]+|shareasale\.com\/r\.cfm|awin1\.com\/cread|\.sjv\.io\/|\.pxf\.io\/|\.7eer\.net\/|click\.linksynergy\.com|anrdoezrs\.net|tkqlhce\.com|jdoqocy\.com|dpbolvw\.net|kqzyfj\.com|go\.skimresources\.com|redirect\.viglink\.com|go\.redirectingat\.com|rstyle\.me|shopstyle\.it|liketk\.it|prf\.hn\/click|avantlink\.com\/click|pntra\.com|pjtra\.com|pjatr\.com|hop\.clickbank\.net|howl\.me|geni\.us\//i;
      const aff = (ev.links ?? []).filter((l) => l.href && AFF.test(l.href));
      if (!aff.length) return { status: 'pass', detail: 'The home page has no link through a known affiliate network.' };
      const DISCLOSED = /affiliate|commission|we (?:may )?earn|paid (?:link|partnership)|sponsored|#ad\b|advertis(?:ing|er) disclosure|as an amazon associate|partner links|(?:may )?receive (?:a )?(?:small )?(?:fee|compensation)/i;
      if (DISCLOSED.test(ev.pageText ?? '')) return { status: 'pass', detail: `The page has ${aff.length} affiliate link(s) and a disclosure: ${quote(ev.pageText, DISCLOSED, 40)}. Confirm it sits near the links, not only in the footer.` };
      const hosts = [...new Set(aff.map((l) => hostOf(l.href)))];
      return {
        status: 'warn',
        detail: `The page has ${aff.length} affiliate link(s) (${list(hosts, 3)}) and no disclosure that the site earns from them. The FTC, EU and UK all treat undisclosed paid links as misleading advertising.`,
        fix: 'Add "We earn a commission if you buy through links on this page" above the first affiliate link (not only in the footer), and label sponsored posts as ads.',
        evidence: aff.slice(0, 6).map((l) => `affiliate link: ${hostOf(l.href)} ("${clean(l.text).slice(0, 60)}")`),
      };
    },
  },
  {
    id: 'us-fake-urgency',
    area: 'Marketing claims',
    title: 'Countdowns, stock counts and viewer counts are real',
    fix: 'Remove timers that restart and counters made up in code. Show a deadline or stock level only when it is true.',
    rules: [
      { region: 'US', law: 'FTC Act (fake urgency and scarcity)', cite: '15 U.S.C. 45; FTC, Bringing Dark Patterns to Light (2022)' },
      { region: 'EU', law: 'Unfair Commercial Practices Directive (false limited-time claims)', cite: 'Directive 2005/29/EC, Annex I point 7' },
      { region: 'UK', law: 'Digital Markets, Competition and Consumers Act 2024', cite: 'Sch. 20 para 7' },
    ],
    run: (ev) => {
      const RANDOM = /Math\.random\(\)[^;\n]{0,120}(?:viewer|visitor|watching|people|inStock|stockLeft|stock_?count|sold|onlyLeft)|(?:viewer|visitor|watching|people|inStock|stockLeft|stock_?count|sold|onlyLeft)\w*\s*[=:]\s*[^;\n]{0,80}Math\.random\(\)/i;
      const code = [ev.html ?? '', ...(ev.scripts ?? []).filter((s) => s.firstParty).map((s) => s.text ?? '')];
      const fake = code.find((t) => RANDOM.test(t));
      const VENDORS = /hurrify|usefomo\.com|fomo\.com\/|provesrc\.com|provesource\.com|nudgify\.com|trustpulse\.com|useproof\.com|salespop|beeketing\.com|hextom\.com|deadlinefunnel\.com|evergreen-?timer|countdown-?timer/i;
      const apps = vendorHosts(ev, VENDORS);
      const URGENT = /only \d+ left(?: in stock)?|\d+ (?:people|others|shoppers|customers|visitors) (?:are )?(?:viewing|looking at|watching)|offer ends in|sale ends (?:in|tonight|today|soon)|ends in \d+\s*(?:h\b|hours|min)|\d+ (?:sold|bought|purchased) in (?:the )?(?:last|past) \d+ (?:hours?|minutes?)|selling fast|almost gone/i;
      const text = ev.pageText ?? '';
      if (fake) return {
        status: 'warn',
        detail: `The page's own code sets a viewer, stock or sales number from Math.random(): ${quote(fake, RANDOM, 30)}. A made-up count presented as real is a deceptive practice the FTC, the EU and the UK all name.`,
        fix: 'Remove the random counter, or replace it with the real figure from your store or analytics.',
      };
      if (apps.length || URGENT.test(text)) return {
        status: 'manual',
        detail: `The page uses urgency ${apps.length ? `tools (${list(apps, 3)})` : 'wording'}${URGENT.test(text) ? `: ${quote(text, URGENT, 40)}` : ''}. The scan visits once, so it cannot tell whether a timer restarts or a stock count is real.`,
        fix: 'Reload the page in a private window after the timer runs, and on another day: if the deadline moves or resets, or the stock or viewer count is not the real figure, remove it.',
        evidence: apps,
      };
      return { status: 'pass', detail: 'The home page shows no countdown, low-stock or viewer-count wording, no known urgency app, and no counter made up in code.' };
    },
  },
  {
    id: 'us-risky-claims',
    area: 'Marketing claims',
    title: 'Marketing claims are ones the business can prove',
    fix: 'Remove claims you cannot back with written evidence, and keep that evidence on file for the ones you keep.',
    rules: [
      { region: 'US', law: 'FTC Act (claims need proof before they are made)', cite: '15 U.S.C. 45, 52; FTC Policy Statement Regarding Advertising Substantiation' },
      { region: 'US', law: 'FTC Made in USA Labeling Rule', cite: '16 CFR Part 323' },
      { region: 'US', law: 'FTC Business Opportunity Rule (income claims)', cite: '16 CFR Part 437' },
      { region: 'US', law: 'Food, Drug, and Cosmetic Act (disease claims for supplements)', cite: '21 U.S.C. 343(r)(6)' },
      { region: 'EU', law: 'Unfair Commercial Practices Directive', cite: 'Directive 2005/29/EC, Art. 6' },
      { region: 'UK', law: 'DMCC Act 2024 and CAP Code', cite: 'DMCC Act 2024 s. 226; CAP Code 3.7' },
    ],
    run: (ev) => {
      const text = `${visible(ev)}\n${pageText(ev, 'pricing')}`;
      const STRONG = {
        'a HIPAA claim (HHS runs no HIPAA approval program)': /\bhipaa[- ](?:compl[i]an(?:t|ce)|certif(?:ied|ication)|approved)\b/i,
        'an FDA approval claim': /\bfda[- ](?:approved|certif(?:ied|ication))\b/i,
        'a disease treatment claim': /\b(?:cures?|treats?|prevents?|heals?|reverses?)\s+(?:cancer|diabetes|covid(?:-19)?|alzheimer['’]?s|arthritis|anxiety|depression|hypertension|high blood pressure|obesity|adhd|autism|insomnia|dementia|heart disease)\b/i,
        'an income claim': /\b(?:make|earn)\s+\$\d[\d,]*\+?\s*(?:\/|per|a|every)\s*(?:day|week|month)\b|\bguarante[e]d (?:income|returns|profits?)\b/i,
        'an absolute security claim': /\b100% (?:secure|hack-?proof|unhackable)\b|\bunhackable\b|\bhack-?proof\b/i,
        'an AI accuracy or professional-replacement claim': /\b100% accurate\b|\bai (?:lawyer|attorney|doctor|therapist)\b|\breplaces? (?:your )?(?:lawyer|attorney|doctor|therapist|accountant)\b/i,
      };
      const SOFT = {
        '"#1" or "world\'s best"': /(?:^|\s)#1\b|\bnumber one\b|\bworld['’]?s (?:best|leading|first|most)\b|\bindustry[- ]leading\b/i,
        '"clinically proven" or "doctor recommended"': /\bclinically (?:proven|tested|shown)\b|\bscientifically proven\b|\b(?:doctor|dermatologist)[- ]recommended\b/i,
        'a results promise': /\bguarante[e]d? (?:results|to (?:work|lose|grow|rank|increase))\b/i,
        'a Made in USA claim': /\bmade in (?:the )?(?:usa|u\.s\.a\.?|america)\b|\bamerican[- ]made\b/i,
        'a security-standard claim (GDPR, SOC 2, PCI, ISO 27001)': /\b(?:gdpr|ccpa|soc ?2|pci(?:[- ]dss)?|iso ?27001)[- ](?:compl[i]an(?:t|ce)|certif(?:ied)?|ready)\b/i,
        '"bank-level" or "military-grade" security': /\bbank[- ](?:level|grade) (?:security|encryption)\b|\bmilitary[- ]grade (?:security|encryption)\b/i,
        'a shipping-speed promise': /\bships? (?:with)?in 24 hours\b|\bsame[- ]day shipping\b/i,
      };
      const strong = Object.entries(STRONG).filter(([, re]) => re.test(text));
      const soft = Object.entries(SOFT).filter(([, re]) => re.test(text));
      if (!strong.length && !soft.length) return { status: 'pass', detail: 'The home and pricing pages contain none of the high-risk claim phrases this check looks for.' };
      const ev2 = [...strong, ...soft].map(([k, re]) => `${k}: ${quote(text, re, 40)}`);
      if (strong.length) return {
        status: 'warn',
        detail: `The page makes ${strong.length} claim(s) regulators act on most: ${list(strong.map(([k]) => k))}${soft.length ? `, plus ${soft.length} claim(s) that need proof on file` : ''}. Under the FTC Act a business must hold proof before making a claim, and EU and UK law treat unproven claims as misleading.`,
        fix: `Remove or reword: ${list(strong.map(([k]) => k))}. For example, say "built to support HIPAA requirements; we sign BAAs" instead of a blanket HIPAA claim, and never say a product treats or cures a disease unless it is an approved drug.`,
        evidence: ev2,
      };
      return {
        status: 'manual',
        detail: `The page makes ${soft.length} claim(s) that need written proof: ${list(soft.map(([k]) => k))}.`,
        fix: 'For each claim, do you have written evidence on file today (a ranking source, a clinical study, an audit report, sourcing records for Made in USA)? If not, remove or soften it.',
        evidence: ev2,
      };
    },
  },
  {
    id: 'us-green-claims',
    area: 'Marketing claims',
    title: 'Environmental claims are specific and backed',
    fix: 'Replace general green claims with specific, measured ones, and remove carbon-neutral claims based on offsets.',
    rules: [
      { region: 'US', law: 'FTC Green Guides', cite: '16 CFR Part 260' },
      { region: 'US-CA', law: 'California Voluntary Carbon Market Disclosures Act (AB 1305)', cite: 'Health & Safety Code 44475-44475.3' },
      { region: 'EU', law: 'Empowering Consumers for the Green Transition Directive (applies from 27 September 2026)', cite: 'Directive (EU) 2024/825; UCPD Annex I points 2a, 4a, 4b, 4c' },
      { region: 'UK', law: 'DMCC Act 2024 and CMA Green Claims Code', cite: 'DMCC Act 2024 s. 226; CMA Green Claims Code (2021)' },
    ],
    run: (ev, regions = []) => {
      const text = `${visible(ev)}\n${pageText(ev, 'pricing')}`;
      const OFFSET = /\b(?:carbon|climate)[- ](?:neutral|negative|positive|free)\b|\bnet[- ]zero\b/i;
      const GENERIC = /\b(?:eco[- ]friendly|environmentally friendly|climate[- ]friendly|planet[- ]friendly|earth[- ]friendly|biodegradable|compostable|100% (?:sustainable|recyclable)|plastic[- ]free|zero[- ]waste|eco[- ]conscious|green(?:er)? (?:product|choice|alternative))\b/i;
      const offset = OFFSET.test(text);
      const generic = GENERIC.test(text);
      if (!offset && !generic) return { status: 'pass', detail: 'The home and pricing pages make none of the environmental claims this check looks for.' };
      const parts = [offset && `a carbon or climate claim, ${quote(text, OFFSET, 40)}`, generic && `a general green claim, ${quote(text, GENERIC, 40)}`].filter(Boolean);
      const strict = offset || euuk(regions);
      return {
        status: strict ? 'warn' : 'manual',
        detail: `The page makes ${parts.join(' and ')}. ${offset ? 'Since 27 September 2026 the EU bans product claims of climate neutrality based on offsets, and California requires website disclosures for carbon-neutral claims. ' : ''}${generic && euuk(regions) ? 'The EU now bans general claims such as "eco-friendly" unless the business can show recognised excellent environmental performance. ' : ''}The FTC Green Guides require proof for every environmental claim.`,
        fix: strict ? 'Replace the claim with a specific, measured one ("packaging is 80% recycled cardboard"), link the evidence, and drop neutrality claims that rely on offsets. If you keep a carbon-neutral claim for California, publish the AB 1305 disclosures on the site.' : 'Do you have written evidence for each environmental claim, specific enough to name the material, share or measurement? If not, replace it with a specific claim you can prove.',
      };
    },
  },
  {
    id: 'us-accessibility-claims',
    area: 'Accessibility',
    title: 'No unsupported accessibility claims or overlay widgets',
    fix: 'Remove claims of full accessibility or ADA conformance unless a manual WCAG audit backs them, and fix the code instead of relying on an overlay widget.',
    rules: [
      { region: 'US', law: 'FTC Act (accessiBe order over overlay claims, 2025)', cite: '15 U.S.C. 45; In re accessiBe Ltd. (FTC 2025)' },
      { region: 'US', law: 'ADA Title III (overlays do not cure barriers)', cite: '42 U.S.C. 12182' },
      { region: 'EU', law: 'Unfair Commercial Practices Directive (misleading claims)', cite: 'Directive 2005/29/EC, Art. 6' },
      { region: 'UK', law: 'DMCC Act 2024 (misleading actions)', cite: 's. 226' },
    ],
    run: (ev) => {
      const OVERLAY = /acsbapp\.com|accessibe\.com|cdn\.userway\.org|userway\.org\/widget|audioeye\.com|equalweb\.com|nagich\.co|accessiblyapp\.com|maxaccess\.io|accessiway\.com|eye-able-cdn\.com|ally-widget|userwaycdn/i;
      const CLAIM = /\b(?:ada|section 508|wcag(?:\s*2(?:\.\d)?)?(?:\s*aa)?)[- ]compl[i]an(?:t|ce)\b|\b(?:100%|fully) accessible\b|\bada[- ](?:approved|certif(?:ied))\b/i;
      const overlays = vendorHosts(ev, OVERLAY);
      const text = visible(ev);
      const claim = CLAIM.test(text);
      const v = ev.axe?.violations ?? [];
      const serious = v.filter((x) => x.impact === 'critical' || x.impact === 'serious');
      if (!overlays.length && !claim) return { status: 'pass', detail: 'The page makes no accessibility conformance claim and loads no known accessibility overlay.' };
      const parts = [claim && `claims accessibility conformance (${quote(text, CLAIM, 30)})`, overlays.length && `loads an accessibility overlay (${list(overlays, 2)})`].filter(Boolean);
      const axe = v.length ? `while automated tests found ${v.length} WCAG failure(s), ${serious.length} critical or serious` : 'and automated tests found no failures, though they cover only part of WCAG';
      if (claim && serious.length) return {
        status: 'fail',
        detail: `The page ${parts.join(' and ')} ${axe}. The FTC fined accessiBe $1 million in 2025 for claims like this, and plaintiffs cite such claims in ADA suits.`,
        fix: 'Remove the conformance claim now. Fix the failures listed under the accessibility-automated check, then publish an accessibility statement that names the standard and lists known problems instead.',
        evidence: [...overlays, ...serious.map((x) => `[${x.impact}] ${x.help}`)],
      };
      if (overlays.length || (claim && v.length)) return {
        status: 'warn',
        detail: `The page ${parts.join(' and ')} ${axe}. Overlays do not fix the underlying code, and hundreds of ADA suits each year name sites that use one.`,
        fix: `${overlays.length ? `Fix the site's code (labels, contrast, keyboard access) rather than relying on ${list(overlays, 2)}. ` : ''}${claim ? 'Replace the conformance claim with an accessibility statement that names the standard you aim for and lists known problems.' : ''}`.trim(),
        evidence: overlays,
      };
      return {
        status: 'manual',
        detail: `The page ${parts.join(' and ')} ${axe}.`,
        fix: 'Do you have a recent manual WCAG 2.2 AA audit (keyboard and screen reader testing) that backs this claim? If not, replace it with an accessibility statement.',
      };
    },
  },
  {
    id: 'us-review-widgets',
    area: 'Marketing claims',
    title: 'Customer reviews shown are real and unfiltered',
    fix: 'Show every genuine review, including low ratings, and never write, buy or reward reviews.',
    rules: [
      { region: 'US', law: 'FTC Consumer Review Rule (fake reviews and review suppression)', cite: '16 CFR 465.2, 465.7' },
      { region: 'US', law: 'FTC Endorsement Guides', cite: '16 CFR Part 255' },
    ],
    run: (ev) => {
      const REVIEWS = /yotpo\.com|judge\.me|trustpilot\.com|stamped\.io|okendo\.io|reviews\.io|reviews\.co\.uk|loox\.(?:io|app)|fera\.ai|junip\.co|bazaarvoice\.com|powerreviews\.com|trustspot\.io|feefo\.com|birdeye\.com|shopperapproved\.com|senja\.io|testimonial\.to|endorsal\.io/i;
      const vendors = vendorHosts(ev, REVIEWS);
      const testimonials = /\btestimonials?\b|what (?:our )?(?:customers|clients|users) (?:are )?say(?:ing)?/i.test(ev.pageText ?? '');
      if (!vendors.length && !testimonials) return { status: 'pass', detail: 'The home page shows no review widget or testimonial section.' };
      return {
        status: 'manual',
        detail: `The page shows customer reviews or testimonials${vendors.length ? ` through ${list(vendors, 3)}` : ''}. The FTC Consumer Review Rule (civil penalties of over $50,000 per violation) bans fake, bought or AI-written reviews and hiding negative ones.`,
        fix: 'Answer each: Is every review or testimonial from a real customer, unedited? Does the widget publish 1 to 3 star reviews, or does a filter hide them? Did anyone get a discount or gift for a review without that being disclosed next to it? Fix any "no".',
        evidence: vendors,
      };
    },
  },
  {
    id: 'us-business-contact',
    area: 'Legal pages',
    title: 'Sites that sell show a business address and phone or email',
    fix: 'Add the business name, a postal address and a phone number or email to the contact page or footer.',
    rules: [
      { region: 'US-CA', law: 'California Electronic Commerce Act (seller name, address, phone)', cite: 'Civ. Code 1789.3' },
      { region: 'US', law: 'INFORM Consumers Act (online marketplaces with third-party sellers)', cite: '15 U.S.C. 45f' },
    ],
    run: (ev) => {
      const why = sells(ev);
      if (!why) return { status: 'pass', detail: 'The scan found no sign the site sells anything, so this does not apply.' };
      const text = [ev.pageText ?? '', pageText(ev, 'contact'), pageText(ev, 'imprint'), pageText(ev, 'terms'), policy(ev)].join('\n');
      const email = /[\w.+-]+@[\w-]+\.[a-z]{2,}/i.test(text) || (ev.links ?? []).some((l) => l.href?.startsWith('mailto:'));
      const phone = /(?:\+?1[-. ]?)?\(?\b\d{3}\)?[-. ]\d{3}[-. ]\d{4}\b|\+\d{1,3}[\s-]?\d[\d\s-]{6,}\d/.test(text) || (ev.links ?? []).some((l) => l.href?.startsWith('tel:'));
      const address = /\b\d{1,6}\s+[\w .'-]{2,40}\s(?:street|st|avenue|ave|road|rd|boulevard|blvd|lane|ln|drive|dr|way|court|ct|place|pl|suite|ste|highway|hwy|parkway|pkwy)\b|\b[A-Z]{2}\s+\d{5}(?:-\d{4})?\b|\bP\.?\s?O\.? Box\b|\b[A-Z]{1,2}\d[A-Z\d]?\s*\d[A-Z]{2}\b/.test(text);
      const missing = [!address && 'a postal address', !email && !phone && 'a phone number or email'].filter(Boolean);
      if (!missing.length) return { status: 'pass', detail: `The site sells (${why}) and shows a postal address and a way to reach the business.` };
      return {
        status: 'warn',
        detail: `The site appears to sell (${why}), but the home, contact, terms and privacy pages the scan read show no ${missing.join(' and no ').replace(/no a /g, 'no ')}. California requires online sellers to give their name, address and phone number, and a missing address is a common reason payment providers and customers lose trust.`,
        fix: `Add ${missing.join(' and ')} to the footer or contact page, together with the business's registered name.`,
      };
    },
  },
  {
    id: 'us-coppa-signals',
    area: 'Children',
    title: 'Sites aimed at children handle COPPA',
    fix: 'If the site is directed at children under 13, remove ad pixels and collect no personal data without verifiable parental consent, and add a children\'s privacy section.',
    rules: [{ region: 'US', law: 'Children\'s Online Privacy Protection Act (COPPA Rule, amended 2025)', cite: '15 U.S.C. 6502; 16 CFR 312.2, 312.4, 312.5' }],
    run: (ev) => {
      const CHILD = /\b(?:for kids|kids['’]? (?:games|activities|learning|videos|coding|zone)|games for (?:kids|children)|children['’]?s (?:games|learning|activities|stories)|preschool(?:ers)?|kindergarten|grades? (?:k|pre-?k|[1-5])\b|ages? [3-9]\s*(?:-|to|and up|\+)|ages? 1[0-2]\b|elementary (?:school )?students|toddlers?)/gi;
      const signs = distinct(visible(ev).slice(0, 40000), CHILD);
      if (signs.length < 2) return { status: 'pass', detail: 'The home page shows no strong sign of being aimed at children, so this does not apply.' };
      const ads = adHosts(ev);
      const collects = forms(ev).some((f) => inputs(f).some((i) => isEmail(i) || isTel(i) || /name/i.test(fieldText(i))));
      const notice = /\bchild(?:ren)?\b|under (?:the age of )?13|\bcoppa\b|\bparent/i.test(policy(ev));
      if (!ads.length && !collects && notice) return { status: 'pass', detail: `The page mentions children (${list(signs, 3)}), loads no known ad pixel, has no form collecting contact details, and the policy addresses children.` };
      return {
        status: 'manual',
        detail: `The page mentions children (${list(signs, 4)})${ads.length ? ` and loads ad pixels (${list(ads, 3)})` : ''}${collects ? `${ads.length ? ',' : ' and'} has a form that collects contact details` : ''}${notice ? '' : `. The privacy policy ${policy(ev) ? 'never mentions children, COPPA or parents' : 'could not be read'}`}. COPPA penalties run over $50,000 per violation.`,
        fix: 'Is the site, or any part of it, directed at children under 13 (by its content, characters, games or ads), rather than at parents buying for them? If yes: remove ad pixels and behavioural analytics, get verifiable parental consent before collecting any personal data, and add a children\'s privacy notice. If it is for parents, say so in the terms and policy.',
        evidence: ads,
      };
    },
  },
  {
    id: 'us-embeds-before-consent',
    area: 'Cookies and consent',
    title: 'Video, map, social and chat embeds wait for consent',
    fix: 'Show a click-to-load placeholder for each embed, or load it only after consent. Use youtube-nocookie.com and Vimeo\'s dnt=1 for video.',
    rules: [
      { ...EU_COOKIE, cite: 'Art. 5(3); GDPR Art. 6(1)' },
      { ...UK_COOKIE, cite: 'Reg. 6; UK GDPR Art. 6(1)' },
      { region: 'US', law: 'Video Privacy Protection Act and California Invasion of Privacy Act (theories pleaded against video embeds)', cite: '18 U.S.C. 2710; Cal. Penal Code 631' },
    ],
    run: (ev, regions = []) => {
      const EMBEDS = [
        ['YouTube player', /(?:^|\.)youtube\.com\/(?:embed|iframe_api)/i, true],
        ['Vimeo player', /player\.vimeo\.com\/video/i, true],
        ['Google Maps', /maps\.googleapis\.com|google\.com\/maps\/(?:embed|api)|maps\.google\.com/i, false],
        ['Google reCAPTCHA', /google\.com\/recaptcha|recaptcha\.net\/recaptcha/i, false],
        ['X (Twitter) embed', /platform\.twitter\.com|syndication\.twitter\.com/i, false],
        ['Instagram embed', /instagram\.com\/(?:embed|p\/[^/]+\/embed)/i, false],
        ['Facebook social plugin', /facebook\.com\/(?:plugins|v[\d.]+\/plugins)\//i, false],
        ['TikTok embed', /tiktok\.com\/embed/i, false],
        ['Spotify embed', /open\.spotify\.com\/embed/i, false],
        ['chat widget', LIVE_CHAT, false],
      ];
      const reqs = ev.requests ?? [];
      const found = EMBEDS.map(([name, re, video]) => ({ name, video, hits: reqs.filter((r) => re.test(hostPath(r)) && !(name === 'Vimeo player' && /[?&]dnt=(1|true)/.test(r.url))) })).filter((x) => x.hits.length);
      if (!found.length) return { status: 'pass', detail: 'No known video, map, social or chat embed loaded before the visitor clicked anything.' };
      const evidence = found.map((x) => `${x.name}: ${x.hits[0].host}`);
      if (euuk(regions)) return {
        status: 'warn',
        detail: `Before any click, the page loaded ${list(found.map((x) => x.name))}. Each sends the visitor's IP address and device data to the provider, and most set cookies, so EU and UK regulators expect consent first. German courts have awarded damages for this.`,
        fix: `Replace ${list(found.map((x) => x.name))} with a click-to-load placeholder ("Load video from YouTube") or block them in the consent tool until the visitor accepts. Use youtube-nocookie.com and Vimeo's dnt=1 option.`,
        evidence,
      };
      const videos = found.filter((x) => x.video);
      if (!videos.length) return { status: 'pass', detail: `Before any click the page loaded ${list(found.map((x) => x.name))}. US law does not require consent for these; this matters for EU and UK visitors.` };
      return {
        status: 'manual',
        detail: `Before any click the page loaded ${list(videos.map((x) => x.name))}. Plaintiffs have argued that a video embed tells the video company which videos a known visitor watched (Video Privacy Protection Act) and that loading it without notice is wiretapping (California Penal Code 631).`,
        fix: 'Do visitors sign in, subscribe or give an email on this site? If yes, switch to youtube-nocookie.com or Vimeo with dnt=1, or use a click-to-load placeholder, and mention video providers in the privacy policy.',
        evidence,
      };
    },
  },
  {
    id: 'us-font-cdn-requests',
    area: 'Cookies and consent',
    title: 'Web fonts are served from the site itself',
    fix: 'Download the fonts and serve them from the site\'s own domain instead of Google Fonts or Adobe Fonts.',
    rules: [
      { region: 'EU', law: 'GDPR (IP address sent to Google Fonts without a legal basis)', cite: 'Art. 6(1), 44; LG München I, 3 O 17493/20 (20 Jan 2022)' },
      { region: 'UK', law: 'UK GDPR', cite: 'Art. 6(1)' },
    ],
    run: (ev) => {
      const FONTS = /fonts\.googleapis\.com|fonts\.gstatic\.com|use\.typekit\.net|p\.typekit\.net|fast\.fonts\.net|cloud\.typography\.com/i;
      const hosts = [...new Set((ev.requests ?? []).filter((r) => FONTS.test(hostPath(r))).map((r) => r.host))];
      if (!hosts.length) return { status: 'pass', detail: 'The page loads no fonts from Google Fonts, Adobe Fonts or other known font services.' };
      return {
        status: 'warn',
        detail: `The page loads fonts from ${list(hosts)}, which sends every visitor's IP address to that company before any consent. A Munich court awarded damages for this in 2022, and form letters demanding payment followed across Germany and Austria.`,
        fix: `Self-host the fonts: download them (google-webfonts-helper or the Fontsource npm packages), serve them from your own domain, and remove the links to ${list(hosts)}. Adobe Fonts kits need a self-hosting license from the foundry instead.`,
        evidence: hosts,
      };
    },
  },
  {
    id: 'us-unlicensed-media',
    area: 'Content and IP',
    title: 'Images and fonts on the site are licensed',
    fix: 'Replace watermarked previews with licensed files, and keep the license for each stock image and commercial font.',
    rules: [
      { region: 'US', law: 'Copyright Act (statutory damages up to $150,000 per work if willful)', cite: '17 U.S.C. 106, 504' },
      { region: 'UK', law: 'Copyright, Designs and Patents Act 1988', cite: 's. 16, 96-97' },
      { region: 'EU', law: 'InfoSoc Directive', cite: 'Directive 2001/29/EC, Art. 2-3' },
    ],
    run: (ev) => {
      const html = ev.html ?? '';
      const PREVIEW = /image\.shutterstock\.com\/(?:image-photo|image-vector|z)\/|media\.istockphoto\.com\/[^"'\s]*\?s=612x612|media\.gettyimages\.com\/photos|t[34]\.ftcdn\.net\/jpg|st\d?\.depositphotos\.com\/[^"'\s]*stock-photo|thumbs\.dreamstime\.com/i;
      const STOCK = /\b(?:shutterstock_\d{6,}|istockphoto-\d{6,}|gettyimages-\d{6,}|adobestock_\d{6,}|depositphotos_\d{6,}|dreamstime_\w*\d{6,}|bigstock-[\w-]+-\d{6,})/i;
      const COMMERCIAL = /^(?:gotham|proxima nova|avenir(?: next)?|futura(?: pt)?|circular(?: std)?|gt (?:walsheim|america|sectra)|graphik|brandon (?:grotesque|text)|gilroy|sofia pro|museo sans|akzidenz|neue haas|helvetica neue|univers|frutiger|sf pro|din (?:next|pro)|gill sans nova|freight|canela|tiempos|s[öo]hne|apercu|aeonik|founders grotesk|calibre|national 2|harmonia sans|euclid|filson|acumin|neue montreal|pp neue|editorial new|recoleta|cera pro|tt (?:commons|norms|hoves)|basis grotesque|maison neue|atlas grotesk)/i;
      const faces = [...new Set([...html.matchAll(/@font-face\s*\{[^}]*?font-family\s*:\s*["']?([^;"'}]+)/gi)].map((m) => m[1].trim()).filter((f) => COMMERCIAL.test(f)))];
      const previews = urlsOf(ev).filter((u) => PREVIEW.test(u));
      const stock = [...new Set([...html.matchAll(new RegExp(STOCK.source, 'gi'))].map((m) => m[0]))];
      if (previews.length) return {
        status: 'warn',
        detail: `The page loads ${previews.length} image(s) straight from a stock agency's preview server (${list([...new Set(previews.map(hostOf))], 2)}). Preview images are unlicensed comps, often watermarked, and stock agencies send demand letters for them.`,
        fix: 'License each image, download the full file, and serve it from your own site. Remove any preview you have not licensed.',
        evidence: previews.slice(0, 6).map((u) => hostAndPath(u).slice(0, 120)),
      };
      if (!faces.length && !stock.length) return { status: 'pass', detail: 'The page shows no stock-agency file names or self-hosted commercial font families. The scan cannot check licenses for other images, fonts or music.' };
      return {
        status: 'manual',
        detail: `The page uses ${[stock.length && `${stock.length} stock image file(s) (${list(stock, 3)})`, faces.length && `self-hosted commercial font(s) (${list(faces, 3)})`].filter(Boolean).join(' and ')}.`,
        fix: `Do you hold a license that covers web use for ${[stock.length && 'each stock image', faces.length && `the ${list(faces, 3)} web font files (a desktop license does not cover web use; Apple's SF Pro may not be self-hosted at all)`].filter(Boolean).join(' and ')}? Keep the license records, or replace the files with licensed or open alternatives.`,
      };
    },
  },
  {
    id: 'us-sweepstakes-rules',
    area: 'Marketing claims',
    title: 'Giveaways and sweepstakes publish official rules',
    fix: 'Publish official rules for the giveaway, including "No purchase necessary", eligibility, dates, prizes and odds, and link them wherever it is promoted.',
    rules: [
      { region: 'US', law: 'State sweepstakes laws (New York and Florida registration and bond for prizes over $5,000)', cite: 'N.Y. Gen. Bus. Law 369-e; Fla. Stat. 849.094' },
      { region: 'US-CA', law: 'California lottery ban (a purchase requirement turns a giveaway into an illegal lottery)', cite: 'Cal. Penal Code 319; Bus. & Prof. Code 17539.1' },
    ],
    run: (ev) => {
      const SWEEP = /\b(?:giveaway|sweepstakes|enter to win|chance to win|prize draw|raffle|(?:photo|enter (?:our|the)|join (?:our|the)) contest)\b/i;
      const text = ev.pageText ?? '';
      if (!SWEEP.test(text)) return { status: 'pass', detail: 'The home page promotes no giveaway, sweepstakes or contest.' };
      if (/official rules|no purchase necessary/i.test(`${text}\n${linkText(ev)}`)) return { status: 'pass', detail: 'The page promotes a giveaway and mentions official rules or "No purchase necessary".' };
      return {
        status: 'warn',
        detail: `The page promotes a giveaway (${quote(text, SWEEP, 40)}) but shows no official rules or "No purchase necessary". Requiring a purchase to enter makes it an illegal lottery in most states, and New York and Florida require registration for prizes over $5,000.`,
        fix: 'Publish official rules (sponsor, eligibility, start and end dates, how to enter free, prize value, odds, how winners are picked) and put "No purchase necessary. See Official Rules." with a link next to every entry point.',
      };
    },
  },
  {
    id: 'us-gift-card-terms',
    area: 'Pricing and subscriptions',
    title: 'Gift cards do not expire too soon or lose value to fees',
    fix: 'Make gift cards valid for at least five years (with no expiry for California buyers) and remove inactivity fees.',
    rules: [
      { region: 'US', law: 'Credit CARD Act gift card rules', cite: '15 U.S.C. 1693l-1; 12 CFR 1005.20' },
      { region: 'US-CA', law: 'California gift certificate law (no expiry dates or service fees)', cite: 'Civ. Code 1749.5' },
    ],
    run: (ev) => {
      const text = [ev.pageText ?? '', pageText(ev, 'terms'), pageText(ev, 'refund')].join('\n');
      const EXPIRES = /gift ?cards?[^.]{0,150}(?:expire|expiration|dormancy fee|inactivity fee|service fee)|(?:expire|expiration)[^.]{0,100}gift ?cards?/i;
      const m = once(EXPIRES).exec(text);
      if (!m || /(?:never|do not|don['’]t|will not|won['’]t|no)\s+(?:expir|expiration|dormancy|inactivity|fees?)/i.test(m[0])) return { status: 'pass', detail: /gift ?cards?/i.test(text) ? 'The site mentions gift cards, but not an expiry date or fee.' : 'The site does not mention gift cards.' };
      return {
        status: 'warn',
        detail: `The site's gift card wording mentions expiry or fees: ${quote(text, EXPIRES, 20)}. Federal law requires gift cards to last at least five years and limits fees, and California bans expiry dates and service fees on most gift cards.`,
        fix: 'Change the gift card terms so cards last at least five years from the last load (no expiry for California), print the expiry date on the card, and drop inactivity fees.',
      };
    },
  },
  {
    id: 'us-terms-non-disparagement',
    area: 'Legal pages',
    title: 'Terms do not punish customers for honest reviews',
    fix: 'Delete any clause that bars, fines or penalizes customers for negative reviews.',
    rules: [
      { region: 'US', law: 'Consumer Review Fairness Act', cite: '15 U.S.C. 45b' },
      { region: 'US-CA', law: 'California "Yelp law"', cite: 'Civ. Code 1670.8' },
    ],
    run: (ev) => {
      const text = pageText(ev, 'terms');
      if (!text) return { status: 'pass', detail: 'The scan did not read a terms page, so this does not apply. The terms-present check covers a missing link.' };
      const GAG = /non-?disparage(?:ment)?|(?:you|users?|customers?|buyers?)\s+(?:agree|shall|will|may)\s+not[^.]{0,80}(?:disparag|negative (?:review|comment|feedback))|(?:negative|bad|critical) reviews?[^.]{0,80}(?:fee|fine|penalt|charge|liable for)/i;
      if (!GAG.test(text)) return { status: 'pass', detail: 'The terms contain no clause the scan recognised as limiting customer reviews.' };
      return {
        status: 'warn',
        detail: `The terms appear to limit what customers may say about the business: ${quote(text, GAG)}. Federal law voids these clauses in consumer contracts, and the FTC can seek civil penalties for including them.`,
        fix: 'Remove the clause. You may still ban unlawful content such as defamation, harassment or other people\'s private data, but not honest negative reviews.',
      };
    },
  },
  {
    id: 'us-terms-mass-arbitration',
    area: 'Legal pages',
    title: 'Arbitration terms plan for mass arbitration',
    fix: 'Ask a lawyer to add a mass-arbitration (batching or bellwether) provision to the arbitration clause.',
    rules: [
      { region: 'US', law: 'Federal Arbitration Act and AAA Mass Arbitration Supplementary Rules', cite: '9 U.S.C. 2; AAA Mass Arbitration Supplementary Rules (2024)' },
      { region: 'US-CA', law: 'California 30-day arbitration fee rule', cite: 'Code Civ. Proc. 1281.97-1281.98' },
    ],
    run: (ev) => {
      const text = pageText(ev, 'terms');
      if (!/arbitrat/i.test(text) || !/class action|class-action|representative action|class (?:or collective )?waiver/i.test(text)) return { status: 'pass', detail: 'The terms the scan read have no arbitration clause with a class-action waiver, so this does not apply.' };
      if (/mass arbitration|bellwether|batch(?:ed|ing)?\s+(?:arbitration|procedure|proceeding)|mass filing|coordinated (?:proceedings|filings)/i.test(text)) return { status: 'pass', detail: 'The terms require arbitration and include a mass-arbitration provision.' };
      return {
        status: 'manual',
        detail: 'The terms require individual arbitration and waive class actions, but have no mass-arbitration provision. Firms now file thousands of identical arbitrations at once, and the business must pay each filing fee (in California within 30 days or lose the right to arbitrate).',
        fix: 'Has a lawyer reviewed whether to add a mass-arbitration clause (bellwether or batching, per the AAA Mass Arbitration Supplementary Rules) or to drop arbitration? Decide before a dispute starts.',
      };
    },
  },
  {
    id: 'us-template-placeholders',
    area: 'Legal pages',
    title: 'Legal pages contain no template placeholders',
    fix: 'Replace every placeholder in the privacy policy and terms with the business\'s real details.',
    rules: [
      { region: 'US', law: 'FTC Act (a policy must describe actual practices)', cite: '15 U.S.C. 45' },
      { region: 'US-CA', law: 'CalOPPA (policy must identify the operator and its practices)', cite: 'Bus. & Prof. Code 22575(b)' },
    ],
    run: (ev) => {
      const PLACE = /\[(?:your |the )?(?:company|business|website|site|app)(?: name| url)?\]|\[(?:date|email(?: address)?|address|state|country|jurisdiction|phone(?: number)?)\]|\[insert[^\]]{0,40}\]|\byour company name\b|\bcompany name here\b|\blorem ipsum\b|\{\{\s*[\w.]+\s*\}\}|\bXX\/XX\/XXXX\b/i;
      const sources = [['privacy policy', policy(ev), ev.privacyPolicy?.url], ...['terms', 'refund', 'cookies'].map((k) => [`${k} page`, pageText(ev, k), pagesOf(ev, k)[0]?.url])];
      const hits = sources.filter(([, t]) => t && PLACE.test(t));
      if (!hits.length) return { status: 'pass', detail: 'The privacy policy and legal pages the scan read contain no template placeholders.' };
      return {
        status: 'fail',
        detail: `${list(hits.map(([n]) => n))} still contain template placeholders: ${list(hits.map(([, t]) => quote(t, PLACE, 30)), 3)}. A policy that was never filled in does not describe the business, and it shows regulators and customers that nobody read it.`,
        fix: 'Replace each placeholder with the real company name, address, contact email, dates and governing law, then read the whole document against what the site actually does.',
        evidence: hits.map(([n, , u]) => `${n}: ${u ?? '(no address)'}`),
      };
    },
  },
  {
    id: 'us-dmca-agent',
    area: 'Content and IP',
    title: 'Sites with user uploads have a DMCA agent and repeat-infringer policy',
    fix: 'Register a DMCA designated agent at dmca.copyright.gov and add a copyright section with the agent\'s contact details and a repeat-infringer policy to the terms.',
    rules: [{ region: 'US', law: 'DMCA safe harbor', cite: '17 U.S.C. 512(c)(2), 512(i)(1)(A); 37 CFR 201.38' }],
    run: (ev) => {
      const terms = pageText(ev, 'terms');
      const uploads = forms(ev).some((f) => inputs(f).some((i) => i.type === 'file'));
      const ugc = /user[- ]generated content|content (?:that )?you (?:post|upload|submit|share)|\buser content\b|your content/i.test(terms);
      if (!uploads && !ugc) return { status: 'pass', detail: 'The scan saw no upload field and no user-content section in the terms, so this does not apply.' };
      const text = `${terms}\n${policy(ev)}`;
      const agent = /\bdmca\b|digital millennium|designated (?:copyright )?agent|copyright agent/i.test(text);
      const repeat = /repeat(?:ed)? infring/i.test(text);
      if (agent && repeat) return { status: 'pass', detail: 'The site accepts user content and the terms name a DMCA agent and a repeat-infringer policy.' };
      return {
        status: 'manual',
        detail: `The site ${uploads ? 'has an upload field' : 'lets users post content (per its terms)'}, but the terms ${terms ? `never mention ${list([!agent && 'a DMCA or copyright agent', !repeat && 'a repeat-infringer policy'].filter(Boolean))}` : 'were not found'}. Without both, the site loses the DMCA safe harbor and can be sued for what users upload.`,
        fix: 'Is a designated agent registered for this business at dmca.copyright.gov (renewed every three years)? Add a "Copyright and DMCA" section to the terms with that agent\'s contact details and a policy of closing repeat infringers\' accounts.',
      };
    },
  },
  {
    id: 'us-sensitive-form-fields',
    area: 'Privacy and tracking',
    title: 'Forms that ask for sensitive data get opt-in consent',
    fix: 'Add an unticked consent checkbox that names the sensitive data and its use, or stop asking for it.',
    rules: [
      { region: 'US', law: 'State privacy laws (opt-in consent for sensitive data)', cite: 'Va. Code 59.1-578(A)(5); Colo. Rev. Stat. 6-1-1308(7); Tex. Bus. & Com. Code 541.101(b)(4); Conn. Gen. Stat. 42-520(a)(4)' },
      { region: 'US', law: 'Maryland Online Data Privacy Act (sensitive data only when strictly necessary)', cite: 'Md. Code Com. Law 14-4607' },
      { region: 'US-CA', law: 'CCPA/CPRA (right to limit sensitive personal information)', cite: 'Civ. Code 1798.121, 1798.135(a)(2); CCPA Regs 7027' },
    ],
    run: (ev) => {
      const SENS = {
        'Social Security number': /\bssn\b|social.?security/i,
        'health information': /diagnos|medical (?:condition|history)|medications?\b|health (?:condition|history|information)|pregnan|disabilit/i,
        'religion': /religio/i,
        'race or ethnicity': /\brace\b|ethnicit/i,
        'sexual orientation or sex life': /sexual (?:orientation|preference)|sex life/i,
        'citizenship or immigration status': /citizenship|immigration status/i,
        'government ID number': /driver.?s.?licen[cs]e|passport (?:number|no)/i,
        'union membership': /union member/i,
      };
      const hits = forms(ev).map((f) => ({ f, kinds: Object.entries(SENS).filter(([, re]) => inputs(f).some((i) => re.test(fieldText(i)))).map(([k]) => k) })).filter((x) => x.kinds.length);
      if (!hits.length) return { status: 'pass', detail: 'No form on the home page asks for sensitive data (health, SSN, religion, ethnicity, sexual orientation, immigration status).' };
      const bare = hits.filter(({ f }) => !inputs(f).some((i) => isCheckbox(i) && /consent|agree|authori[sz]e|i understand/i.test(i.label ?? '')));
      if (!bare.length) return { status: 'pass', detail: `Forms ask for ${list([...new Set(hits.flatMap((x) => x.kinds))])} and include a consent checkbox. Confirm it names the sensitive data and starts unticked.` };
      const limit = (ev.links ?? []).some((l) => /limit the use|your privacy choices/i.test(l.text));
      return {
        status: 'warn',
        detail: `${bare.length} form(s) ask for ${list([...new Set(bare.flatMap((x) => x.kinds))])} with no consent checkbox. Virginia, Colorado, Texas, Connecticut and most other state privacy laws require opt-in consent before processing sensitive data${limit ? '' : ', and California requires a "Limit the Use of My Sensitive Personal Information" link when it is used beyond what the service needs'}.`,
        fix: `Add an unticked checkbox such as "I consent to [Business] using my health information to [purpose]" and do not submit without it. Ask only for what the service needs${limit ? '' : ', and add a "Limit the Use of My Sensitive Personal Information" link if California law applies'}.`,
        evidence: bare.map((x) => `form ${x.f.action || '(no action)'}: ${x.kinds.join(', ')}`),
      };
    },
  },
  {
    id: 'us-financial-incentive',
    area: 'Privacy and tracking',
    title: 'Discounts for an email address come with a notice of financial incentive',
    fix: 'Add a "Notice of Financial Incentive" to the privacy policy and link it from the sign-up offer.',
    rules: [{ region: 'US-CA', law: 'CCPA/CPRA (notice of financial incentive)', cite: 'Civ. Code 1798.125(b); CCPA Regs 7016' }],
    run: (ev) => {
      const OFFER = /\d+\s?% off|\$\d+ off|discount|coupon|promo code|free shipping on your first|exclusive offers?/i;
      const offers = forms(ev).filter((f) => inputs(f).some(isEmail) && OFFER.test(formWords(f)));
      if (!offers.length) return { status: 'pass', detail: 'The home page has no form offering a discount in exchange for an email address, so this does not apply.' };
      if (/financial incentive/i.test(`${policy(ev)}\n${offers.map(formWords).join('\n')}`)) return { status: 'pass', detail: 'The site offers a discount for an email address and its policy or form includes a notice of financial incentive.' };
      return {
        status: 'warn',
        detail: `A form offers a discount for an email address (${quote(formWords(offers[0]), OFFER, 30)}), and the privacy policy has no notice of financial incentive. California treats this as a financial incentive and has enforced the notice requirement in its retail sweeps. It applies once the business meets a CCPA threshold.`,
        fix: 'Add a "Notice of Financial Incentive" section to the privacy policy (what the offer is, what data it takes, how to withdraw, and a good-faith estimate of the data\'s value), and link it in the sign-up form next to the email field.',
      };
    },
  },
  {
    id: 'us-biometric-policy',
    area: 'Privacy and tracking',
    title: 'Biometric features come with a published retention and destruction policy',
    fix: 'Publish a biometric data policy with a retention schedule and destruction rules, and get written consent before any face, voice or fingerprint scan.',
    rules: [
      { region: 'US', law: 'Illinois Biometric Information Privacy Act ($1,000 to $5,000 per violation)', cite: '740 ILCS 14/15(a)-(b), 14/20' },
      { region: 'US', law: 'Texas and Washington biometric laws', cite: 'Tex. Bus. & Com. Code 503.001; RCW 19.375.020' },
    ],
    run: (ev) => {
      const BIO = /\b(?:face (?:scan|recognition|geometry|match(?:ing)?)|facial (?:recognition|scan|geometry)|voice ?prints?|fingerprint (?:scan|login)|iris scan|virtual try[- ]on|selfie (?:verification|check)|liveness (?:check|detection)|biometric)/i;
      const VENDORS = /veriff\.(?:com|me)|onfido\.com|jumio\.com|withpersona\.com|yoti\.com|banuba\.com|perfectcorp\.com|facetec\.com|incode\.com|faceio\.net/i;
      const vendors = vendorHosts(ev, VENDORS);
      const text = visible(ev);
      if (!vendors.length && !BIO.test(text)) return { status: 'pass', detail: 'The home page shows no face, voice or fingerprint feature and loads no known biometric vendor.' };
      if (/biometric/i.test(policy(ev))) return { status: 'pass', detail: 'The site uses or mentions biometric features and its privacy policy addresses biometric data. Confirm it gives a retention schedule and destruction rule.' };
      return {
        status: 'warn',
        detail: `The site ${vendors.length ? `loads identity or face-scan code (${list(vendors, 2)})` : `mentions a biometric feature (${quote(text, BIO, 40)})`}, and the privacy policy never mentions biometric data. Illinois requires a public retention and destruction policy and written consent before collection, and BIPA class actions over virtual try-on and selfie checks are common.`,
        fix: 'Publish a biometric data policy (what is collected, why, retention period, destruction within 3 years at most), get written consent before the scan, and confirm whether the vendor stores face data.',
        evidence: vendors,
      };
    },
  },
  {
    id: 'us-adult-age-verification',
    area: 'Children',
    title: 'Adult content sites verify age where state law requires it',
    fix: 'Add age verification (ID or a third-party age-assurance service) for visitors from states that require it.',
    rules: [{ region: 'US', law: 'State adult-content age verification laws (Texas, Louisiana, Utah and about 20 others; upheld in Free Speech Coalition v. Paxton, 2025)', cite: 'Tex. Civ. Prac. & Rem. Code 129B; La. R.S. 9:2800.29; Utah Code 78B-3-1002' }],
    run: (ev) => {
      const ADULT = /\b(?:porn(?:ography)?|xxx|nsfw|explicit (?:videos?|content)|adult (?:videos?|content)|nudes?|onlyfans|hentai|erotic(?:a)?)\b/gi;
      const signs = distinct(visible(ev).slice(0, 40000), ADULT);
      if (signs.length < 2) return { status: 'pass', detail: 'The home page shows no sign of adult content, so this does not apply.' };
      const verify = /verify your age|age verification|age assurance|yoti|verifymy|ageverif/i.test(`${ev.pageText ?? ''}\n${ev.html ?? ''}`);
      return {
        status: 'manual',
        detail: `The page has adult-content wording (${list(signs, 3)}). ${verify ? 'It mentions age verification.' : 'The scan saw no age verification, only at most a click-through.'} About 20 states require real age verification (not an "I am 18" button) when a third or more of a site is adult content, with fines up to $10,000 per day in Texas.`,
        fix: 'Is a third or more of the site sexual material harmful to minors? If yes, add ID-based or third-party age verification for visitors from states with these laws, and do not keep the verification data afterwards.',
      };
    },
  },
  {
    id: 'us-age-restricted-goods',
    area: 'Children',
    title: 'Shops selling age-restricted goods check age',
    fix: 'Add an age check at checkout through an age-verification service, and require an adult signature on delivery where law requires it.',
    rules: [
      { region: 'US', law: 'PACT Act (online sales of cigarettes and vaping products)', cite: '15 U.S.C. 375-378' },
      { region: 'US', law: 'Federal Tobacco 21 law', cite: '21 U.S.C. 387f(d)(5)' },
    ],
    run: (ev) => {
      const GOODS = /\b(?:vapes?|vape (?:juice|pens?)|e-?liquids?|e-?cigarettes?|nicotine (?:pouches|salts?)|delta[- ]?[89]|thc|kratom|cigars?|cigarettes|tobacco|hookah)\b/gi;
      const why = sells(ev);
      const goods = distinct(visible(ev).slice(0, 40000), GOODS);
      if (!why || goods.length < 2) return { status: 'pass', detail: 'The scan found no shop selling tobacco, vaping, THC or kratom products, so this does not apply.' };
      const AGE = /\b21\+|over 21|at least 21|21 (?:years|or older)|verify (?:your )?age|age verification|are you (?:over )?21|of legal (?:smoking|drinking) age|adult signature|agechecker|veratad|ageverif|i am 21/i;
      if (AGE.test(`${ev.pageText ?? ''}\n${ev.html ?? ''}\n${linkText(ev)}`)) return { status: 'pass', detail: `The shop sells age-restricted goods (${list(goods, 3)}) and shows an age check or 21+ notice. Confirm checkout verifies age against records, not only a click.` };
      return {
        status: 'warn',
        detail: `The site sells (${why}) age-restricted goods (${list(goods, 3)}) and the scan saw no age gate or age verification. Federal law requires age verification for online vape and tobacco sales and an adult signature on delivery, and many states add their own rules for THC and kratom.`,
        fix: 'Add age verification at checkout through a service such as AgeChecker or Veratad, require an adult signature on delivery, and block shipping to states that ban the product.',
      };
    },
  },
  {
    id: 'us-confirmshaming',
    area: 'Sign-up and checkout',
    title: 'Decline buttons do not shame the visitor',
    fix: 'Use a neutral decline label such as "No thanks".',
    rules: [
      { region: 'US', law: 'FTC Act (dark patterns)', cite: '15 U.S.C. 45; FTC, Bringing Dark Patterns to Light (2022)' },
      { region: 'US-CA', law: 'CCPA/CPRA (consent choices may not use shaming language)', cite: 'CCPA Regs 7004(a)(2)' },
      { region: 'US', law: 'Colorado Privacy Act rules', cite: '4 CCR 904-3, Rule 7.09' },
    ],
    run: (ev) => {
      const SHAME = /^no,? thanks?,? i (?:don['’]?t|do not) (?:want|like|need|care)|i['’]?d? (?:rather|prefer to) pay full price|i (?:don['’]?t|do not) (?:want|like) (?:to )?(?:save|discounts?|deals|money|free)|no,? i (?:hate|prefer not to save)|i['’]?m not interested in saving/i;
      const labels = [...(ev.links ?? []).map((l) => l.text), ...forms(ev).flatMap((f) => f.buttons ?? [])].filter((t) => t && SHAME.test(t.trim()));
      if (!labels.length) return { status: 'pass', detail: 'No decline button or link on the home page uses shaming wording.' };
      return {
        status: 'warn',
        detail: `Decline controls use shaming wording: ${list([...new Set(labels.map((t) => `"${clean(t)}"`))], 3)}. Regulators call this "confirmshaming", a dark pattern, and California voids consent obtained with it.`,
        fix: 'Rename these to a neutral "No thanks" or "Close", the same size and weight as the accept option.',
      };
    },
  },
  {
    id: 'us-reference-pricing',
    area: 'Pricing and subscriptions',
    title: 'Crossed-out "was" prices were real prices',
    fix: 'Show a former price only if the product actually sold at it for a real period recently; otherwise remove the crossed-out price.',
    rules: [
      { region: 'US', law: 'FTC Guides Against Deceptive Pricing', cite: '16 CFR 233.1' },
      { region: 'US-CA', law: 'California former-price rule (prevailing price in the past 3 months)', cite: 'Bus. & Prof. Code 17501' },
    ],
    run: (ev) => {
      const html = ev.html ?? '';
      const STRUCK = /<(?:s|del|strike)\b[^>]*>\s*(?:<[^>]+>\s*)*[$€£]\s?\d|class="[^"]*\b(?:compare-at|compare_at|was-price|price--compare|old-price|price-was|price--was)\b[^"]*"/i;
      const WAS = /\b(?:was|reg(?:ular)?\.?|compare at|originally|list price|msrp)[: ]+[$€£]\s?\d/i;
      if (!STRUCK.test(html) && !WAS.test(ev.pageText ?? '')) return { status: 'pass', detail: 'The home page shows no crossed-out or "was" prices.' };
      return {
        status: 'manual',
        detail: `The page shows former or compare-at prices${WAS.test(ev.pageText ?? '') ? ` (${quote(ev.pageText, WAS, 30)})` : ' (crossed-out prices in the page code)'}. Class actions and California prosecutors target "was" prices the product never really sold at.`,
        fix: 'For each crossed-out price: did the product sell at that price, openly and in good faith, for a real period in the last 90 days? If not, remove it or label it accurately (for example "Manufacturer\'s suggested price" only if stores really charge it).',
      };
    },
  },
];

// Parses the first date in a short string. Ambiguous day/month numbers take the later reading, and a
// bare year counts as 31 December, so the check errs toward calling a policy recent.
const MONTH = /(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?/i;
const mon = (s) => ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'].indexOf(s.slice(0, 3).toLowerCase());
function parseDate(s) {
  let m;
  if ((m = /\b(20\d\d)-(\d{1,2})-(\d{1,2})\b/.exec(s))) return Date.UTC(+m[1], +m[2] - 1, +m[3]);
  if ((m = new RegExp(String.raw`\b${MONTH.source}\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(20\d\d)\b`, 'i').exec(s))) return Date.UTC(+m[3], mon(m[1]), +m[2]);
  if ((m = new RegExp(String.raw`\b(\d{1,2})(?:st|nd|rd|th)?\s+(?:of\s+)?${MONTH.source},?\s+(20\d\d)\b`, 'i').exec(s))) return Date.UTC(+m[3], mon(m[2]), +m[1]);
  if ((m = /\b(\d{1,2})[/.](\d{1,2})[/.](20\d\d)\b/.exec(s))) {
    const [a, b, y] = [+m[1], +m[2], +m[3]];
    const us = a <= 12 ? Date.UTC(y, a - 1, b) : null;
    const eu = b <= 12 ? Date.UTC(y, b - 1, a) : null;
    return Math.max(us ?? 0, eu ?? 0) || null;
  }
  if ((m = new RegExp(String.raw`\b${MONTH.source},?\s+(20\d\d)\b`, 'i').exec(s))) return Date.UTC(+m[2], mon(m[1]), 28);
  if ((m = /\b(20\d\d)\b/.exec(s))) return Date.UTC(+m[1], 11, 31);
  return null;
}
