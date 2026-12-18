// UK and EU rules a live website shows evidence for: national legal notices, consumer contract
// rules (withdrawal, order buttons, cancellation), privacy notice details, cookie housekeeping,
// platform duties for sites that host user content, and pricing displays.
// Country-specific checks run only when the site points at that country: its address (.de, .fr),
// the language of its text or <html lang>, or the currency of its prices.
import { list, trackerHosts, isTrackingCookie, ownLinks, hostPath, AD_HOSTS } from '../checks.mjs';
import { hostOf, sameSite } from '../domains.mjs';

const EU_STATES = new Set(['AT', 'BE', 'BG', 'HR', 'CY', 'CZ', 'DK', 'EE', 'FI', 'FR', 'DE', 'GR', 'HU', 'IE', 'IT', 'LV', 'LT', 'LU', 'MT', 'NL', 'PL', 'PT', 'RO', 'SK', 'SI', 'ES', 'SE']);
const TLD_COUNTRY = { de: 'DE', at: 'AT', fr: 'FR', it: 'IT', es: 'ES', uk: 'UK', ie: 'IE', nl: 'NL', be: 'BE', pl: 'PL', pt: 'PT', se: 'SE', dk: 'DK', fi: 'FI', lu: 'LU', gr: 'GR', cz: 'CZ', sk: 'SK', si: 'SI', hr: 'HR', hu: 'HU', ro: 'RO', bg: 'BG', ee: 'EE', lv: 'LV', lt: 'LT', mt: 'MT', cy: 'CY' };
const COUNTRY_NAME = { DE: 'Germany', AT: 'Austria', FR: 'France', IT: 'Italy', ES: 'Spain', UK: 'the UK', IE: 'Ireland', NL: 'the Netherlands', BE: 'Belgium', PL: 'Poland', PT: 'Portugal', CH: 'Switzerland' };
const LANG_NAME = { de: 'German', fr: 'French', it: 'Italian', es: 'Spanish', nl: 'Dutch', en: 'English', pl: 'Polish', pt: 'Portuguese' };

// Short, frequent words that tell one language from another in a page's visible text.
const STOPWORDS = {
  en: /\b(the|and|for|with|you|your|our|this|that|are|from|we|will|have)\b/gi,
  de: /\b(und|der|die|das|nicht|mit|für|ist|sie|wir|auf|ihre?|oder|zum|zur|bei|werden|eine?)\b/gi,
  fr: /\b(le|les|et|des|pour|vous|est|avec|nous|une|dans|sur|votre|vos|du|aux)\b/gi,
  it: /\b(il|che|per|non|della|sono|una|del|gli|alla|nostro|questo|nostri|delle)\b/gi,
  es: /\b(el|los|las|para|que|del|una|por|nuestro|como|más|está|usted|nuestros)\b/gi,
  nl: /\b(het|een|voor|niet|zijn|onze|wij|jouw|uw|ook|naar|wordt|deze)\b/gi,
};
export function textLang(text = '') {
  const sample = text.slice(0, 30000);
  const scores = Object.entries(STOPWORDS).map(([l, re]) => [l, (sample.match(re) ?? []).length]).sort((a, b) => b[1] - a[1]);
  const [[best, n], [, next]] = scores;
  return n >= 12 && n >= next * 2 ? best : null;
}

const EURO = /€\s?\d|\d\s?€|\bEUR\s?\d|\d\s?EUR\b/;
const POUND = /£\s?\d|\bGBP\s?\d|\d\s?GBP\b/;
const CHF = /\bCHF\s?\d|\d\s?CHF\b/;

// Which countries the site points at, and why. Language alone stands for its main country only
// when nothing says otherwise (German text with CHF prices points at Switzerland, Spanish text with
// dollar prices at Latin America).
export function audience(ev) {
  const text = ev.pageText ?? '';
  const tld = (ev.siteHost ?? '').toLowerCase().split('.').pop();
  const attr = /<html[^>]*?\slang=["']?([a-z]{2,3})(?:[-_]([a-z]{2}))?/i.exec(ev.html ?? '');
  const lang = textLang(text) ?? attr?.[1]?.toLowerCase() ?? null;
  const region = attr && attr[1].toLowerCase() === lang ? attr[2]?.toUpperCase() : undefined;
  const euro = EURO.test(text);
  const pound = POUND.test(text);
  const chf = CHF.test(text);
  const countries = new Set();
  const why = [];
  if (TLD_COUNTRY[tld]) { countries.add(TLD_COUNTRY[tld]); why.push(`a .${tld} address`); }
  if (region) { countries.add(region === 'GB' ? 'UK' : region); why.push(`<html lang="${attr[1]}-${attr[2]}">`); }
  if (!countries.size && lang && lang !== 'en') {
    const guess = { de: chf ? 'CH' : 'DE', fr: euro ? 'FR' : null, it: chf ? 'CH' : 'IT', es: euro ? 'ES' : null, nl: 'NL', pl: 'PL', pt: euro ? 'PT' : null }[lang];
    if (guess) countries.add(guess);
  }
  if (lang && lang !== 'en') why.push(`${LANG_NAME[lang] ?? lang}-language text`);
  if (euro) why.push('prices in euros');
  if (pound) { why.push('prices in pounds'); if (lang === 'en' || !lang) countries.add('UK'); }
  const eu = [...countries].some((c) => EU_STATES.has(c)) || euro || tld === 'eu';
  return { countries, eu, uk: countries.has('UK'), lang, why: list(why) };
}
const targets = (ev, code) => audience(ev).countries.has(code);

const pageOf = (ev, kind) => (ev.pages ?? []).find((p) => p.kind === kind && p.status < 400 && (p.text ?? '').length > 20);
const textOf = (ev, ...kinds) => kinds.map((k) => (k === 'home' ? ev.pageText : k === 'privacy' ? ev.privacyPolicy?.text : pageOf(ev, k)?.text) ?? '').join('\n');
const legalText = (ev) => textOf(ev, 'home', 'terms', 'refund', 'imprint', 'contact', 'pricing', 'privacy');
const termsText = (ev) => textOf(ev, 'terms', 'refund');
const loadedTerms = (ev) => [pageOf(ev, 'terms'), pageOf(ev, 'refund')].filter(Boolean);
const linkTo = (ev, re) => (ev.links ?? []).find((l) => re.test(l.text ?? ''));
const snippet = (text, re, n = 70) => {
  const m = re.exec(text);
  if (!m) return '';
  return text.slice(Math.max(0, m.index - n), m.index + m[0].length + n).replace(/\s+/g, ' ').trim();
};

// Selling to consumers: a shop platform, cart wording, or prices next to plan or subscription wording.
const PRICE = /(?:[€£$]|\b(?:EUR|GBP|USD|CHF)\s?)\d[\d.,]*|\d[\d.,]*\s?(?:€|£|EUR|GBP)(?!\w)/;
const SHOP = /add to (cart|bag|basket)|in den warenkorb|ajouter au panier|aggiungi al carrello|añadir al (carrito|cesta)|buy now|jetzt kaufen|zur kasse|\bcheckout\b|\bwarenkorb\b|\bpanier\b|\bcarrello\b|\bcarrito\b/i;
const SUBSCRIPTION = /\/\s?(mo|month|monat|mois|mese|mes|yr|year|jahr|an)\b|per (month|year|user|seat)|pro (monat|jahr)|monatlich|jährlich|par mois|par an\b|al mese|al mes\b|billed (monthly|annually|yearly)|\bsubscriptions?\b|\babonnement\b|\babo\b|\babbonamento\b|\bsuscripción\b/i;
const salesText = (ev) => textOf(ev, 'home', 'pricing');
export const subscribes = (ev) => PRICE.test(salesText(ev)) && SUBSCRIPTION.test(salesText(ev));
export const sells = (ev) => ev.platform === 'Shopify' || /woocommerce/i.test(ev.html ?? '') || subscribes(ev) || (PRICE.test(salesText(ev)) && SHOP.test(salesText(ev)));
// The scan points at EU or UK consumers when the site does, or when the person scanning chose
// only EU or UK rules.
const consumerScope = (ev, regions = []) => {
  const a = audience(ev);
  const chosen = !regions.includes('US') && !regions.includes('US-CA') && (regions.includes('EU') || regions.includes('UK'));
  return { ...a, any: a.eu || a.uk || chosen, why: a.why || (chosen ? 'you chose only EU or UK rules for this scan' : '') };
};
const notSelling = (ev) => ({ status: 'pass', detail: 'The scanned pages show no cart, shop platform or subscription prices, so the scan saw no sales to consumers.' });
const notTargeted = { status: 'pass', detail: 'The scan saw no sign that the site sells to EU or UK consumers (no EU or UK address, euro or pound prices, or EU language).' };

// Sites that host what visitors post: comments, reviews, forums, uploads, listings.
const UGC_HOSTS = /(disqus\.com|disquscdn\.com|giscus\.app|utteranc\.es|commento\.io|hyvor\.com|cusdis\.com|discourse|vanillaforums|tribe\.so|circle\.so)/i;
const UGC_LINKS = /^(forum|forums)$|write a review|leave a (comment|review)|add a comment|post a comment|create (a )?(post|thread|topic|listing)|new (post|thread|topic)|start a discussion|upload (your|a|photos?|files?)|submit (your|a) (story|post|listing|photo)|become a (seller|vendor|host)|sell on |kommentar schreiben|bewertung schreiben|écrire un avis|laisser un commentaire/i;
export function ugc(ev) {
  const hosts = [...new Set((ev.requests ?? []).filter((r) => UGC_HOSTS.test(r.host ?? '')).map((r) => r.host))];
  const links = ownLinks(ev).filter((l) => UGC_LINKS.test(l.text ?? '')).map((l) => `"${l.text}"`);
  const forms = (ev.forms ?? []).filter((f) => f.inputs.some((i) => i.tag === 'textarea' && /comment|reply|post|review|body|content/i.test(i.name + ' ' + i.label)) && !/contact|enquir|inquir|support/i.test(f.action + ' ' + f.text.slice(0, 200)));
  const signals = [...hosts.map((h) => `comment service ${h}`), ...links.map((l) => `link ${l}`), ...forms.map((f) => `form posting to ${f.action || 'this page'} with a comment field`)];
  return signals;
}
const REPORT = /^(report|flag)\b|report (abuse|content|this|a (post|comment|user|problem|listing))|flag (as )?inappropriate|melden|signaler|segnala|denunciar/i;
const noUgc = { status: 'pass', detail: 'The scanned pages show no comments, reviews, forums, uploads or listings by visitors, so platform rules for user content do not apply to what the scan saw.' };

const COMPANY_FORM = /\b(Ltd|Limited|GmbH|UG|AG|e\.K\.|KG|OHG|SAS|SARL|SASU|EURL|SA|S\.A\.|S\.?r\.?l\.?|S\.p\.A\.|B\.V\.|BV|N\.V\.|Inc\.?|LLC|L\.L\.C\.|LLP|plc|Oy|AB|ApS|A\/S|S\.L\.|SL|Corp\.?|Corporation|Pty)\b/;
const EMAIL = /[\w.+-]+@[\w-]+\.[\w.-]+|\bmailto:|e-?mail:\s*\S/i;
const US_POSTAL = /,?\s(AL|AK|AZ|AR|CA|CO|CT|DE|FL|GA|HI|ID|IL|IN|IA|KS|KY|LA|ME|MD|MA|MI|MN|MS|MO|MT|NE|NV|NH|NJ|NM|NY|NC|ND|OH|OK|OR|PA|RI|SC|SD|TN|TX|UT|VT|VA|WA|WV|WI|WY)\s+\d{5}(-\d{4})?\b/g;
// Privacy policies of EU companies quote their vendors' US addresses ("Google LLC, ... CA 94043").
// Those say nothing about where the site's own business is.
const VENDOR_NAMES = /google|alphabet|meta|facebook|instagram|microsoft|amazon|aws|apple|stripe|paypal|shopify|cloudflare|vercel|netlify|hubspot|mailchimp|intuit|intercom|twitter|linkedin|tiktok|salesforce|zendesk|automattic|wordpress|squarespace|wix|github|openai|anthropic|hotjar|segment|twilio|klaviyo|sentry|calendly|typeform|zoom|slack|atlassian|okta|auth0|sendgrid|vimeo|youtube|pinterest|snap|reddit|oracle|adobe|mixpanel|amplitude|heroku|digitalocean|supabase|firebase|plaid|mongodb|datadog|posthog|fullstory|logrocket|crisp|drift|bing|yahoo|criteo|outbrain|taboola/i;
const EU_UK_FORM = /\b(GmbH|UG \(haftungsbeschränkt\)|SAS|SARL|SASU|EURL|S\.r\.l\.|S\.p\.A\.|B\.V\.|N\.V\.|S\.L\.|Oy|ApS|A\/S|Ltd|plc|LLP)(?=\W|$)/;
// The first US street address in the text that does not belong to a named vendor.
function ownUsAddress(text) {
  for (const m of text.matchAll(US_POSTAL)) {
    const before = text.slice(Math.max(0, m.index - 160), m.index);
    if (!VENDOR_NAMES.test(before)) return text.slice(Math.max(0, m.index - 60), m.index + m[0].length).replace(/\s+/g, ' ').trim();
  }
  return null;
}

export const checks = [
  // ---------- National legal notices ----------
  {
    id: 'eu-impressum-de',
    area: 'Business identity',
    title: 'German or Austrian sites show a complete Impressum',
    fix: 'Add an "Impressum" link to the footer of every page, pointing to a page with the full name and legal form of the business, a postal address, an email address, the people authorized to represent it, and the trade register number and VAT ID if it has them.',
    rules: [
      { region: 'EU', law: 'Germany: Digitale-Dienste-Gesetz (DDG); Austria: E-Commerce-Gesetz and Mediengesetz', cite: 'DDG § 5; MStV § 18; AT ECG § 5, MedienG § 25' },
    ],
    run: (ev) => {
      const a = audience(ev);
      const de = a.countries.has('DE');
      const at = a.countries.has('AT');
      if (!de && !at) return { status: 'pass', detail: 'The site does not point at Germany or Austria (no .de or .at address, German-language text or German locale), so the Impressum rule was not applied.' };
      const country = de ? 'Germany' : 'Austria';
      const link = linkTo(ev, /impressum|imprint|legal notice|offenlegung/i);
      if (!link) return {
        status: 'fail',
        detail: `The site points at ${country} (${a.why}) but the home page has no link labelled "Impressum". German sites without one are a frequent target of warning letters from competitors.`,
        fix: 'Add an "Impressum" link to the footer of every page. The page needs the business name and legal form, a postal address (no PO box), an email address, the people authorized to represent it, and the trade register court and number and VAT ID if the business has them.',
      };
      const p = pageOf(ev, 'imprint');
      if (!p) return { status: 'manual', detail: `The page links "${link.text}", but the scan could not read that page.`, fix: `Open ${link.href ?? 'the Impressum'} and confirm it lists the business name and legal form, postal address, email, representatives, and register number and VAT ID if the business has them.` };
      const t = p.text;
      const missing = [];
      if (!/\b\d{4,5}\s+\p{Lu}[\p{L}-]+/u.test(t) || !/(stra(ß|ss)e|str\.|weg\b|platz\b|allee\b|gasse\b|ring\b|damm\b|ufer\b|\d+\s*[a-z]?\s*,)/i.test(t)) missing.push('a postal address (street and postcode)');
      if (!EMAIL.test(t)) missing.push('an email address');
      if (!/gesch(ä|ae)ftsf(ü|ue)hr|vertret|inhaber|vorstand|owner|managing director|director/i.test(t)) missing.push('the people authorized to represent the business (Geschäftsführer, Inhaber)');
      const registered = /\b(GmbH|UG|AG|KG|OHG|e\.K\.|GmbH & Co)\b/.test(t);
      if (registered && !/(HRB|HRA|Handelsregister|Registergericht|Amtsgericht|Firmenbuch|\bFN\s?\d)/i.test(t)) missing.push('the trade register court and number (the page names a registered legal form)');
      if (/umsatzsteuer|ust-?id|uid/i.test(t) && !/\b(DE\s?\d{9}|ATU\s?\d{8})\b/.test(t)) missing.push('a VAT ID in the format DE123456789 or ATU12345678');
      if (at && !/offenlegung|blattlinie|unternehmensgegenstand|medieninhaber/i.test(t)) missing.push('the Austrian media disclosure (Offenlegung: Medieninhaber, Unternehmensgegenstand)');
      if (!missing.length) return { status: 'pass', detail: `The ${link.text} page lists an address, email and representatives${registered ? ', and register details' : ''}. Check the details are current.`, evidence: [p.url] };
      return {
        status: 'warn',
        detail: `The ${link.text} page at ${p.url} seems to be missing: ${missing.join('; ')}. The search is by pattern, so check by eye.`,
        fix: `Add these to the Impressum at ${p.url}: ${missing.join('; ')}.`,
        evidence: [p.url],
      };
    },
  },
  {
    id: 'eu-mentions-legales-fr',
    area: 'Business identity',
    title: 'French sites show mentions légales, including the host',
    fix: 'Add a "Mentions légales" link to the footer, pointing to a page with the publisher\'s name, address, email or phone, SIREN or RCS number, the director of publication, and the name, address and phone of the hosting company.',
    rules: [{ region: 'EU', law: 'France: Loi pour la confiance dans l\'économie numérique (LCEN)', cite: 'Law 2004-575, Art. 1-1 (formerly 6-III)' }],
    run: (ev) => {
      const a = audience(ev);
      if (!a.countries.has('FR')) return { status: 'pass', detail: 'The site does not point at France (no .fr address, fr-FR locale, or French text with euro prices), so this rule was not applied.' };
      const link = linkTo(ev, /mentions l[ée]gales|informations l[ée]gales|legal notice|imprint/i);
      if (!link) return { status: 'fail', detail: `The site points at France (${a.why}) but the home page has no "Mentions légales" link.`, fix: 'Add a "Mentions légales" link to the footer of every page, with the publisher\'s identity and SIREN or RCS number, the director of publication, and the hosting company\'s name, address and phone.' };
      const p = pageOf(ev, 'imprint');
      if (!p) return { status: 'manual', detail: `The page links "${link.text}", but the scan could not read that page.`, fix: 'Open the mentions légales and confirm they name the publisher (with SIREN or RCS), the director of publication, and the hosting company with its address and phone.' };
      const missing = [];
      if (!/h[ée]berg|hosted by|host(ing)? provider/i.test(p.text)) missing.push('the hosting company (hébergeur) with its address and phone');
      if (!/directeur (de la |de )?publication|directrice de (la )?publication|responsable (de la )?publication/i.test(p.text)) missing.push('the director of publication');
      if (!/\b(SIREN|SIRET|RCS)\b|\b\d{3}\s?\d{3}\s?\d{3}(\s?\d{5})?\b/.test(p.text) && COMPANY_FORM.test(p.text)) missing.push('the SIREN or RCS number');
      if (!EMAIL.test(p.text) && !/t[ée]l[ée]phone|t[ée]l\.?\s*:?\s*\+?\d/i.test(p.text)) missing.push('an email address or phone number');
      if (!missing.length) return { status: 'pass', detail: `The ${link.text} page names the publisher, the director of publication and the host.`, evidence: [p.url] };
      return { status: 'warn', detail: `The ${link.text} page at ${p.url} seems to be missing: ${missing.join('; ')}.`, fix: `Add these to ${p.url}: ${missing.join('; ')}.`, evidence: [p.url] };
    },
  },
  {
    id: 'eu-partita-iva-it',
    area: 'Business identity',
    title: 'Italian sites show the Partita IVA on the home page',
    fix: 'Show "P.IVA" followed by the 11-digit VAT number in the footer of the home page, with the company name and registered address.',
    rules: [{ region: 'EU', law: 'Italy: DPR 633/1972 (VAT)', cite: 'Art. 35' }],
    run: (ev) => {
      const a = audience(ev);
      if (!a.countries.has('IT')) return { status: 'pass', detail: 'The site does not point at Italy (no .it address, it-IT locale or Italian-language text), so this rule was not applied.' };
      const vat = /(p\.?\s?iva|partita\s+iva|vat\s*(no|number)?)\W{0,10}(IT)?\s?\d{11}\b/i;
      if (vat.test(ev.pageText ?? '')) return { status: 'pass', detail: 'The home page shows a Partita IVA with an 11-digit number.' };
      return {
        status: 'warn',
        detail: `The site points at Italy (${a.why}) but the home page text has no "P.IVA" or "Partita IVA" followed by 11 digits. Italian businesses must show it on their website's home page; a business established outside Italy is not bound by this.`,
        fix: 'If the business is Italian, add "P.IVA" and its 11-digit VAT number to the home page footer.',
      };
    },
  },
  {
    id: 'eu-aviso-legal-es',
    area: 'Business identity',
    title: 'Spanish sites show an aviso legal with the NIF',
    fix: 'Add an "Aviso legal" link to the footer, pointing to a page with the business name, address, email, NIF or CIF, and commercial register details.',
    rules: [{ region: 'EU', law: 'Spain: Ley 34/2002 de servicios de la sociedad de la información (LSSI)', cite: 'Art. 10' }],
    run: (ev) => {
      const a = audience(ev);
      if (!a.countries.has('ES')) return { status: 'pass', detail: 'The site does not point at Spain (no .es address, es-ES locale, or Spanish text with euro prices), so this rule was not applied.' };
      const link = linkTo(ev, /aviso legal|legal notice|informaci[oó]n legal/i);
      if (!link) return { status: 'warn', detail: `The site points at Spain (${a.why}) but the home page has no "Aviso legal" link. Providers established in Spain must publish one.`, fix: 'Add an "Aviso legal" link to the footer with the business name, address, email, NIF or CIF and register details.' };
      const p = pageOf(ev, 'imprint');
      if (!p) return { status: 'manual', detail: `The page links "${link.text}", but the scan could not read that page.`, fix: 'Open the aviso legal and confirm it shows the NIF or CIF, address and email.' };
      if (/\b(NIF|CIF|N\.I\.F\.|C\.I\.F\.)\b|\b[A-HJNP-SUVW]-?\d{7}[0-9A-J]\b|\b\d{8}-?[A-Z]\b/.test(p.text)) return { status: 'pass', detail: `The ${link.text} page shows a NIF or CIF.`, evidence: [p.url] };
      return { status: 'warn', detail: `The ${link.text} page at ${p.url} has no NIF or CIF number.`, fix: `Add the NIF or CIF to ${p.url}.`, evidence: [p.url] };
    },
  },
  {
    id: 'eu-uk-company-details',
    area: 'Business identity',
    title: 'UK companies show their registered number and office',
    fix: 'Show the company\'s full registered name, registered number, country of registration ("Registered in England and Wales") and registered office address on the website, usually in the footer or on the contact or terms page.',
    rules: [{ region: 'UK', law: 'Company, LLP and Business (Names and Trading Disclosures) Regulations 2015', cite: 'reg. 24-25; Companies Act 2006 s. 82-84' }],
    run: (ev) => {
      const a = audience(ev);
      // Not the privacy policy: it names vendors such as "Google Ireland Limited".
      const text = textOf(ev, 'home', 'terms', 'imprint', 'contact');
      const ukCompany = [...text.matchAll(/\b[A-Z][\w&'.-]*(\s+[A-Z][\w&'.-]*){0,4}\s+(Ltd\.?|Limited|LLP|plc|PLC)\b/g)].find((m) => !VENDOR_NAMES.test(m[0]));
      if (!a.uk || !ukCompany) return { status: 'pass', detail: a.uk ? 'The scanned pages name no UK limited company, LLP or plc, so the trading disclosure rules were not applied.' : 'The site does not point at the UK (no .uk address, en-GB locale or pound prices), so this rule was not applied.' };
      const number = /(company|registered|registration|reg\.)[^\n]{0,60}?\b(\d{8}|(SC|NI|OC|SO|NC)\d{6})\b/i.test(text);
      const place = /registered in (england|scotland|wales|northern ireland)|registered office/i.test(text);
      const missing = [!number && 'the company registration number', !place && 'the place of registration and registered office address'].filter(Boolean);
      if (!missing.length) return { status: 'pass', detail: `The site names ${ukCompany[0]} with its registration number and place of registration.` };
      return {
        status: 'warn',
        detail: `The site names ${ukCompany[0]} and points at the UK (${a.why}), but the scanned pages have no ${missing.join(' or ')}.`,
        fix: `Add ${missing.join(' and ')} for ${ukCompany[0]} to the footer or the contact page, for example "Registered in England and Wales, company no. 01234567. Registered office: ...".`,
      };
    },
  },
  {
    id: 'eu-dot-eu-holder',
    area: 'Business identity',
    title: 'A .eu domain is held by someone in the EU',
    fix: 'Transfer the .eu domain to an EU-based company, citizen or resident (for example an EU subsidiary), or move the site to a different domain.',
    rules: [{ region: 'EU', law: 'Regulation (EU) 2019/517 (.eu domain)', cite: 'Art. 3' }],
    run: (ev) => {
      if (!/\.eu$/i.test(ev.siteHost ?? '')) return { status: 'pass', detail: 'The site is not on a .eu domain.' };
      const text = textOf(ev, 'home', 'imprint', 'contact', 'terms', 'privacy');
      const address = ownUsAddress(text);
      if (!address || EU_UK_FORM.test(text)) return { status: 'pass', detail: 'The site is on a .eu domain and the scanned pages show no business address outside the EU.' };
      return {
        status: 'warn',
        detail: `The site is on a .eu domain, and the scanned pages give a US address ("${address}"). Only EU companies, citizens and residents (and EEA residents) may hold a .eu domain; EURid can suspend and revoke it.`,
        fix: 'If the domain holder is outside the EU, transfer the domain to an EU entity or person, or move the site.',
      };
    },
  },

  // ---------- Consumer contracts ----------
  {
    id: 'eu-withdrawal-info',
    area: 'Selling online',
    title: 'Shops explain the 14-day right of withdrawal',
    fix: 'Add a section to the terms or returns page explaining the 14-day right to withdraw, how to exercise it, who pays return costs, and include the model withdrawal form.',
    rules: [
      { region: 'EU', law: 'Consumer Rights Directive 2011/83/EU', cite: 'Art. 6(1)(h), Art. 9-10' },
      { region: 'UK', law: 'Consumer Contracts (Information, Cancellation and Additional Charges) Regulations 2013', cite: 'reg. 13, 29-31, Sch. 2' },
    ],
    run: (ev, regions) => {
      if (!sells(ev)) return notSelling(ev);
      const scope = consumerScope(ev, regions);
      if (!scope.any) return notTargeted;
      const pages = loadedTerms(ev);
      if (!pages.length) return { status: 'manual', detail: `The site sells to consumers (${scope.why}) but the scan found no terms or returns page to read.`, fix: 'Confirm the terms or returns page explains the 14-day right to withdraw, and link it from the footer so the scan can find it.' };
      const text = termsText(ev) + '\n' + ev.pageText;
      const fourteen = /\b(14|fourteen|vierzehn|quatorze|quattordici|catorce)\s*(\w+\s)?(days|tage|tagen|jours|giorni|días|dias|dagen)\b/i.test(text);
      const right = /withdraw|cancel(l?ation)? (right|period)|right to cancel|cooling.off|widerruf|r[ée]tractation|recesso|desistimiento|herroeping/i.test(text);
      if (fourteen && right) return { status: 'pass', detail: 'The terms or returns page mentions a 14-day right to withdraw or cancel.', evidence: pages.map((p) => p.url) };
      return {
        status: 'warn',
        detail: `The site sells to consumers (${scope.why}), but the ${list(pages.map((p) => p.kind))} page(s) never mention ${!fourteen ? 'a 14-day period' : 'a right to withdraw or cancel'}. If the information is missing, the withdrawal period runs for an extra 12 months.`,
        fix: `Add a withdrawal section to ${pages[0].url}: the 14-day period, how to withdraw (a clear statement or the model form), who pays return shipping, and the refund deadline.`,
        evidence: pages.map((p) => p.url),
      };
    },
  },
  {
    id: 'eu-digital-withdrawal-waiver',
    area: 'Selling online',
    title: 'Digital products ask for consent to start before the withdrawal period ends',
    fix: 'At checkout for digital content or a service that starts at once, add an unticked checkbox: "I agree that delivery starts now and I understand I lose my right of withdrawal once it is complete." Confirm the choice in the order email.',
    rules: [
      { region: 'EU', law: 'Consumer Rights Directive 2011/83/EU', cite: 'Art. 14(4), 16(m)' },
      { region: 'UK', law: 'Consumer Contracts Regulations 2013', cite: 'reg. 36-37' },
    ],
    run: (ev, regions) => {
      if (!subscribes(ev)) return { status: 'pass', detail: 'The scanned pages show no subscription or plan prices, so the digital-content waiver does not apply to what the scan saw.' };
      const scope = consumerScope(ev, regions);
      if (!scope.any) return notTargeted;
      const text = termsText(ev) + '\n' + (ev.forms ?? []).map((f) => f.text).join('\n');
      if (/(lose|forfeit|waive|loss of) (your |the )?(right (of|to) (withdraw|cancel))|right (of|to) (withdrawal|cancel\w*) (ends|expires|is lost)|widerrufsrecht erlischt|erlöschen des widerrufsrechts|renonce (à|au) (votre |son )?droit de rétractation|perde il diritto di recesso|pierde (el|su) derecho de desistimiento/i.test(text)) return { status: 'pass', detail: 'The terms or checkout text explains that the right of withdrawal ends once the service starts with the customer\'s consent.' };
      return {
        status: 'manual',
        detail: `The site sells subscriptions or plans (${scope.why}). The scanned terms never say the right of withdrawal ends when the customer asks the service to start at once. Without that express consent and acknowledgement, an EU or UK customer can cancel within 14 days and owe nothing for digital content.`,
        fix: 'Does checkout have an unticked box where the customer asks for immediate access and acknowledges losing the withdrawal right? If not, add it, mention it in the terms, and confirm it in the order email.',
      };
    },
  },
  {
    id: 'eu-order-button',
    area: 'Selling online',
    title: 'The final order button says it commits to pay',
    fix: 'Label the final checkout button "Buy now", "Pay now", "Order with obligation to pay" or, in German, "zahlungspflichtig bestellen". Avoid "Continue", "Submit", "Order" or "Start trial" on the button that charges.',
    rules: [
      { region: 'EU', law: 'Consumer Rights Directive 2011/83/EU', cite: 'Art. 8(2); Germany BGB § 312j(3)' },
      { region: 'UK', law: 'Consumer Contracts Regulations 2013', cite: 'reg. 14(3)' },
    ],
    run: (ev) => {
      const pay = (ev.forms ?? []).filter((f) => f.inputs.some((i) => /^cc-(number|exp|csc)/.test(i.autocomplete) || /card.?number|cardnumber|\bcvc\b|\bcvv\b|iban/i.test(i.name + ' ' + i.label)));
      if (!pay.length) return { status: 'pass', detail: 'The scanned pages have no payment form, so there was no final order button to read. Check the checkout by hand if it sits behind a login.' };
      const OK = /\b(pay|buy|purchase|order and pay|order with obligation|subscribe and pay|confirm and pay|place order and pay)\b|zahlungspflichtig|kostenpflichtig|jetzt kaufen|kaufen|payer|commande avec obligation|acheter|paga(re)?|acquista|ordine con obbligo|comprar|pagar|betalen/i;
      const bad = pay.filter((f) => f.buttons.length && !f.buttons.some((b) => OK.test(b)));
      if (!bad.length) return { status: 'pass', detail: `The payment form's button reads "${pay[0].buttons.join('", "') || 'no label'}", which says the click commits to pay.` };
      const labels = [...new Set(bad.flatMap((f) => f.buttons))];
      return {
        status: 'warn',
        detail: `A form that takes card details has a button labelled ${labels.map((b) => `"${b}"`).join(', ')}. EU and UK law requires the button that places the order to say plainly it commits to pay; otherwise the customer is not bound to the contract.`,
        fix: `Rename ${labels.map((b) => `"${b}"`).join(', ')} to "Buy now", "Pay now" or "Order with obligation to pay" (German: "zahlungspflichtig bestellen").`,
        evidence: bad.map((f) => `form ${f.action || '(this page)'}: buttons ${f.buttons.join(' | ')}`),
      };
    },
  },
  {
    id: 'eu-withdrawal-button',
    area: 'Selling online',
    title: 'Shops have an online withdrawal button (EU, from 19 June 2026)',
    fix: 'Add a clearly labelled "Withdraw from contract" function (German: "Vertrag widerrufen") that is always available while the withdrawal period runs, leads to a short confirmation step, and sends the customer an acknowledgement on a durable medium.',
    rules: [{ region: 'EU', law: 'Consumer Rights Directive 2011/83/EU as amended by Directive (EU) 2023/2673', cite: 'Art. 11a (applies from 19 June 2026)' }],
    run: (ev, regions) => {
      if (!sells(ev)) return notSelling(ev);
      const scope = consumerScope(ev, regions);
      if (!scope.eu && !(scope.any && !scope.uk)) return { status: 'pass', detail: 'The scan saw no sign that the site sells to EU consumers, so the EU withdrawal button rule was not applied.' };
      const link = linkTo(ev, /withdraw(al)? (from|of)? ?(the |your |a )?(contract|order|purchase)|withdrawal (button|form)|cancel (the |your )?contract|vertrag(es)? widerrufen|widerruf (erklären|ausüben)|widerrufsbutton|^widerrufen|r[ée]tracter|exercer (mon|votre|le) droit de r[ée]tractation|recedere dal contratto|desistir del contrato|herroepen/i);
      if (link) return { status: 'pass', detail: `The page has a withdrawal control labelled "${link.text}".` };
      return {
        status: 'warn',
        detail: `The site sells to EU consumers (${scope.why}) but no link or button on the home page reads "withdraw from contract" or similar. Since 19 June 2026 online sellers must offer an electronic withdrawal function that is easy to find during the withdrawal period. It may live in the account area, which the scan does not open.`,
        fix: 'Add a "Withdraw from contract" link to the footer or account area that opens a short form (name, order, how to receive the confirmation), with a final "Confirm withdrawal" button, and send an acknowledgement by email.',
      };
    },
  },
  {
    id: 'eu-kuendigungsbutton-de',
    area: 'Selling online',
    title: 'German subscription sites have a "Verträge hier kündigen" button',
    fix: 'Add a footer link labelled "Verträge hier kündigen" that anyone can open without logging in, leading to a form (name, contract, email) and a final "jetzt kündigen" button, with an automatic confirmation email.',
    rules: [{ region: 'EU', law: 'Germany: Bürgerliches Gesetzbuch (Civil Code)', cite: 'BGB § 312k' }],
    run: (ev) => {
      const a = audience(ev);
      if (!a.countries.has('DE')) return { status: 'pass', detail: 'The site does not point at Germany, so the German cancellation button rule was not applied.' };
      if (!subscribes(ev)) return { status: 'pass', detail: 'The site points at Germany but the scanned pages show no subscription or recurring prices.' };
      const exact = linkTo(ev, /vertr(ä|ae)ge hier k(ü|ue)ndigen|vertrag hier k(ü|ue)ndigen/i);
      if (exact) return { status: 'pass', detail: `The page has a cancellation link labelled "${exact.text}".` };
      const other = linkTo(ev, /k(ü|ue)ndig|cancel (subscription|contract|membership)/i);
      if (other) return {
        status: 'warn',
        detail: `The site sells subscriptions to German consumers (${a.why}) and has a link "${other.text}", but not one labelled "Verträge hier kündigen" or an equally plain wording. Courts have treated other labels as missing the button.`,
        fix: `Relabel "${other.text}" to "Verträge hier kündigen", and make sure it opens without logging in.`,
      };
      return {
        status: 'fail',
        detail: `The site sells subscriptions to German consumers (${a.why}) but the home page has no "Verträge hier kündigen" link or button. A missing button lets customers cancel at any time without notice, and is a common basis for warning letters.`,
      };
    },
  },
  {
    id: 'eu-no-refunds-wording',
    area: 'Selling online',
    title: 'Terms do not say "no refunds" without naming statutory rights',
    fix: 'Replace "no refunds" or "all sales final" with your actual return policy, and add "This does not affect your statutory rights, including the 14-day right of withdrawal and remedies for faulty goods."',
    rules: [
      { region: 'UK', law: 'Consumer Rights Act 2015; Digital Markets, Competition and Consumers Act 2024', cite: 'CRA s. 31, 47, 57, 65; DMCC Act Sch. 20 para. 10' },
      { region: 'EU', law: 'Unfair Commercial Practices Directive; Unfair Contract Terms Directive', cite: 'UCPD Annex I point 10; Directive 93/13/EEC' },
    ],
    run: (ev, regions) => {
      const scope = consumerScope(ev, regions);
      if (!sells(ev)) return notSelling(ev);
      if (!scope.any) return notTargeted;
      const text = termsText(ev) + '\n' + (ev.pageText ?? '');
      const re = /\bno refunds?\b|\bnon-?refundable\b|all sales (are )?final|we do not (offer|give|provide|issue) refunds|refunds (are|will) not (be )?(given|issued|offered)|keine (rückerstattung|erstattung)|umtausch ausgeschlossen|aucun remboursement|non rimborsabile|no se (admiten|aceptan) devoluciones/i;
      const m = re.exec(text);
      if (!m) return { status: 'pass', detail: 'The scanned terms and pages have no "no refunds" or "all sales final" wording.' };
      if (/statutory rights|rights under (the )?(consumer|law)|does not affect (your|any) (legal|statutory|consumer) rights|right of withdrawal|gesetzliche(n)? (rechte|gewährleistung)|droits l[ée]gaux|diritti (di legge|del consumatore)|derechos legales/i.test(text)) return { status: 'pass', detail: `The site says "${m[0]}" but also refers to the customer's statutory rights.` };
      return {
        status: 'warn',
        detail: `The site sells to EU or UK consumers (${scope.why}) and says "${snippet(text, re, 50)}", with no mention of statutory rights. Telling consumers they have no refund right when the law gives one is a banned practice in the UK and EU.`,
        fix: `Reword "${m[0]}" to state what you offer beyond the law, and add that it does not affect the customer's statutory rights (14-day withdrawal and remedies for faulty goods or digital content).`,
      };
    },
  },
  {
    id: 'eu-foreign-law-terms',
    area: 'Selling online',
    title: 'Consumer terms keep EU and UK customers\' home-country protections',
    fix: 'Add a consumer carve-out to the governing law and disputes clause: "If you are a consumer in the EU or UK, you also benefit from the mandatory protections of the law of your country of residence and may bring proceedings in your local courts."',
    rules: [
      { region: 'EU', law: 'Rome I Regulation; Brussels Ia Regulation; Unfair Contract Terms Directive', cite: 'Rome I Art. 6; Brussels Ia Art. 17-18; CJEU C-191/15 VKI v Amazon' },
      { region: 'UK', law: 'Consumer Rights Act 2015', cite: 'Part 2, s. 62 and Sch. 2' },
    ],
    run: (ev, regions) => {
      const pages = loadedTerms(ev);
      const scope = consumerScope(ev, regions);
      if (!sells(ev)) return notSelling(ev);
      if (!scope.any) return notTargeted;
      if (!pages.length) return { status: 'pass', detail: 'The scan found no terms page to read, so there was no governing law clause to check. See the terms-present check.' };
      const text = termsText(ev);
      const re = /governed by (and construed in accordance with )?the laws? of (the State of )?(Alabama|Alaska|Arizona|Arkansas|California|Colorado|Connecticut|Delaware|Florida|Georgia|Hawaii|Idaho|Illinois|Indiana|Iowa|Kansas|Kentucky|Louisiana|Maine|Maryland|Massachusetts|Michigan|Minnesota|Mississippi|Missouri|Montana|Nebraska|Nevada|New Hampshire|New Jersey|New Mexico|New York|North Carolina|North Dakota|Ohio|Oklahoma|Oregon|Pennsylvania|Rhode Island|South Carolina|South Dakota|Tennessee|Texas|Utah|Vermont|Virginia|Washington|West Virginia|Wisconsin|Wyoming|the United States)|binding (individual )?arbitration|American Arbitration Association|\bJAMS\b|exclusive jurisdiction of the (state and federal )?courts (located )?in/i;
      const m = re.exec(text);
      if (!m) return { status: 'pass', detail: 'The scanned terms do not choose US law, US courts or arbitration.', evidence: pages.map((p) => p.url) };
      if (/(if you (are|live) (a consumer )?(in|resident in|living in) (the )?(EU|EEA|European Union|UK|United Kingdom))|mandatory (consumer )?(protection )?(laws?|provisions|rules)|courts of (your|the) (country|place) of (residence|domicile)|does not (deprive|affect) you of|consumers? (in|resident in) (the )?(EU|EEA|UK)/i.test(text)) return { status: 'pass', detail: `The terms say "${m[0]}" but carve out the protections of EU or UK consumers' home law.`, evidence: pages.map((p) => p.url) };
      return {
        status: 'warn',
        detail: `The terms say "${snippet(text, re, 40)}" and do not tell EU or UK consumers they keep their home-country protections and courts. Courts treat such a clause as unfair and unenforceable against consumers, and regulators cite it as misleading.`,
        fix: `Add a consumer carve-out next to "${m[0]}" in ${pages[0].url}: consumers in the EU or UK keep the mandatory protections of their home law and can sue in their local courts.`,
        evidence: pages.map((p) => p.url),
      };
    },
  },
  {
    id: 'eu-one-sided-terms',
    area: 'Selling online',
    title: 'Consumer terms do not let the business change prices or terms at will',
    fix: 'Limit change clauses to valid reasons named in the terms, give reasonable advance notice, and let the customer cancel without penalty if they do not accept the change.',
    rules: [
      { region: 'EU', law: 'Unfair Contract Terms Directive 93/13/EEC', cite: 'Art. 3, Annex points (j)-(l)' },
      { region: 'UK', law: 'Consumer Rights Act 2015', cite: 's. 62, Sch. 2 Part 1 paras. 11-15' },
    ],
    run: (ev, regions) => {
      const scope = consumerScope(ev, regions);
      if (!sells(ev)) return notSelling(ev);
      if (!scope.any) return notTargeted;
      const text = termsText(ev);
      const re = /(change|modify|amend|update|increase|alter)\w* (these terms|this agreement|the terms|(the |our )?prices?|fees|the service)[^.]{0,80}(at any time[^.]{0,40}without (prior |any )?notice|without (prior |any )?notice[^.]{0,40}at any time|in our sole discretion without notice)/i;
      const m = re.exec(text);
      if (!m) return { status: 'pass', detail: loadedTerms(ev).length ? 'The scanned terms have no clause letting the business change prices or terms at any time without notice.' : 'The scan found no terms page to read.' };
      return {
        status: 'warn',
        detail: `The terms say "${snippet(text, re, 20)}". Letting the business change prices or terms at any time without notice is on the EU and UK lists of terms that may be unfair, and an unfair term does not bind consumers.`,
        fix: 'Rewrite the clause: name the reasons for a change, give at least 30 days\' notice by email, and let the customer cancel and get a pro-rata refund if they disagree.',
      };
    },
  },
  {
    id: 'eu-preselected-paid-extras',
    area: 'Selling online',
    title: 'No paid extras are ticked in advance',
    fix: 'Leave every checkbox that adds a cost (insurance, gift wrap, priority shipping, donations) unticked, so the customer opts in.',
    rules: [
      { region: 'EU', law: 'Consumer Rights Directive 2011/83/EU', cite: 'Art. 22' },
      { region: 'UK', law: 'Consumer Contracts Regulations 2013', cite: 'reg. 40' },
    ],
    run: (ev) => {
      const ticked = (ev.forms ?? []).flatMap((f) => f.inputs.filter((i) => i.type === 'checkbox' && i.checked && PRICE.test(i.label)));
      if (!ticked.length) return { status: 'pass', detail: 'No checkbox with a price in its label is ticked in advance on the scanned pages.' };
      return {
        status: 'fail',
        detail: `${ticked.length} checkbox(es) that add a cost are ticked before the customer acts: ${list(ticked.map((i) => `"${i.label.slice(0, 80)}"`), 3)}. A consumer who did not tick the box is entitled to a refund of that payment.`,
        fix: `Untick ${list(ticked.map((i) => i.name || i.label.slice(0, 40)), 3)} by default.`,
        evidence: ticked.map((i) => `checked: ${i.name || '(no name)'}: ${i.label.slice(0, 80)}`),
      };
    },
  },
  {
    id: 'eu-card-surcharge',
    area: 'Selling online',
    title: 'Card payments carry no surcharge for EU and UK consumers',
    fix: 'Remove the card or payment surcharge for consumers, and build the cost into prices instead.',
    rules: [
      { region: 'EU', law: 'Payment Services Directive (EU) 2015/2366', cite: 'Art. 62(4)' },
      { region: 'UK', law: 'Consumer Rights (Payment Surcharges) Regulations 2012, as amended 2017', cite: 'reg. 6A' },
    ],
    run: (ev, regions) => {
      const scope = consumerScope(ev, regions);
      if (!sells(ev)) return notSelling(ev);
      if (!scope.any) return notTargeted;
      const text = textOf(ev, 'home', 'terms', 'refund', 'pricing');
      const re = /(card|credit card|debit card|payment|paypal|transaction) (surcharge|fee|processing fee)|surcharge (for|on) (card|credit|debit)|kartengeb(ü|ue)hr|zahlungsgeb(ü|ue)hr|frais (de paiement|bancaires de carte)|commissione (carta|di pagamento)|recargo (por|de) (tarjeta|pago)/i;
      const m = re.exec(text);
      if (!m || /no (card |payment )?(surcharge|fees?)|free of charge|without (any )?(surcharge|fee)|keine (gebühr|zahlungsgebühr)/i.test(snippet(text, re, 30))) return { status: 'pass', detail: 'The scanned pages mention no card or payment surcharge.' };
      return {
        status: 'warn',
        detail: `The site sells to EU or UK consumers (${scope.why}) and mentions "${snippet(text, re, 40)}". Surcharges on consumer card payments (Visa, Mastercard, PayPal and similar) are banned in the EU and UK. A business customer can still be charged one.`,
        fix: `Remove the "${m[0]}" for consumer payments, or confirm it applies only to business customers or to payment methods outside the ban.`,
      };
    },
  },
  {
    id: 'eu-price-reduction',
    area: 'Prices and promotions',
    title: 'Sale prices compare with the lowest price of the last 30 days',
    fix: 'For each price reduction shown to EU consumers, use the lowest price charged in the 30 days before the sale as the "was" price, or show that lowest price next to the sale price.',
    rules: [{ region: 'EU', law: 'Price Indication Directive 98/6/EC as amended by Directive (EU) 2019/2161', cite: 'Art. 6a; CJEU C-330/23 Aldi Süd (2024)' }],
    run: (ev, regions) => {
      const scope = consumerScope(ev, regions);
      if (!scope.eu && !(scope.any && !scope.uk)) return { status: 'pass', detail: 'The scan saw no sign the site sells to EU consumers, so the 30-day price rule was not applied.' };
      const html = ev.html ?? '';
      const struck = /<(s|del|strike)\b[^>]*>[^<]{0,40}\d|class="[^"]*(compare-at|compareat|was-price|price--compare|old-price|price-old|regular-price|line-through|strikethrough|price__sale)[^"]*"/i.exec(html);
      const off = /\b\d{1,2}\s?%\s?(off|rabatt|de r[ée]duction|di sconto|de descuento)\b|-\s?\d{1,2}\s?%(?!\w)|\b(sale|sold|reduziert|soldes|saldi|rebajas)\b.{0,40}[€£]\s?\d/i.exec(ev.pageText ?? '');
      if (!struck && !off) return { status: 'pass', detail: 'The home page shows no crossed-out prices or percentage discounts.' };
      if (/lowest price (in|of|during) the (last|previous|past) 30 days|niedrigste(r)? (gesamt)?preis der letzten 30 tage|prix le plus bas (des|pratiqué au cours des) 30 derniers jours|prezzo più basso (degli|negli) ultimi 30 giorni|precio más bajo de los últimos 30 días/i.test(ev.pageText ?? '')) return { status: 'pass', detail: 'The page shows price reductions and states the lowest price of the last 30 days.' };
      return {
        status: 'manual',
        detail: `The home page shows price reductions (${struck ? `crossed-out price markup "${struck[0].slice(0, 60)}"` : `"${off[0].slice(0, 60)}"`}) to EU shoppers (${scope.why || 'EU rules chosen'}). In the EU the reference price must be the lowest price of the 30 days before the reduction; regulators fine "was" prices that were never really charged.`,
        fix: 'For each crossed-out or "% off" price: is the reference price the lowest price you charged in the 30 days before the sale? If not, change it, or show the 30-day lowest price beside the sale price. A recommended retail price (RRP, UVP) is allowed if labelled as such.',
      };
    },
  },
  {
    id: 'eu-personalised-pricing',
    area: 'Prices and promotions',
    title: 'Personalised prices are disclosed',
    fix: 'If any tool changes prices or discounts per visitor based on their data, tell the customer near the price: "This price was personalised for you based on automated decision-making."',
    rules: [{ region: 'EU', law: 'Consumer Rights Directive 2011/83/EU as amended by Directive (EU) 2019/2161', cite: 'Art. 6(1)(ea)' }],
    run: (ev) => {
      const re = /(dynamicyield\.com|dy-api\.com|nosto\.com|monetate\.net|bluecore\.com|useinsider\.com|optimizely\.com|cdn\.evgnet\.com|evergage\.com|personalization\.salesforce|richrelevance\.com|qubit\.com|coveo\.com|kameleoon\.(com|eu)|abtasty\.com|vwo\.com|wisepops\.com|justuno\.com|prisync\.com|competera\.net|intelligencenode\.com)/i;
      const hosts = [...new Set([...(ev.requests ?? []).map((r) => r.host), ...(ev.scripts ?? []).map((s) => s.host)].filter((h) => h && re.test(h)))];
      if (!hosts.length || !PRICE.test(ev.pageText ?? '')) return { status: 'pass', detail: 'The site loads no known personalisation, testing or pricing tool alongside prices.' };
      if (/personali[sz]ed (price|pricing)|price (was |is )?personali[sz]ed|automated decision.making/i.test(legalText(ev))) return { status: 'pass', detail: `The site loads ${list(hosts, 3)} and mentions personalised pricing.` };
      return {
        status: 'manual',
        detail: `The site shows prices and loads personalisation or testing tools (${list(hosts, 4)}) that can change what each visitor sees. The scan cannot tell whether they change prices.`,
        fix: `Do ${list(hosts, 3)} change prices or discounts per visitor based on their data? If yes, tell the customer next to the price that it was personalised by automated decision-making. If they only change layout or content, nothing is needed.`,
        evidence: hosts,
      };
    },
  },
  {
    id: 'eu-gpsr-product-info',
    area: 'Selling online',
    title: 'Product pages show the manufacturer and an EU contact',
    fix: 'On every product page, show the manufacturer\'s name, postal and electronic address, the EU responsible person if the manufacturer is outside the EU, a product identifier (type, batch or serial), and any warnings or safety information.',
    rules: [{ region: 'EU', law: 'General Product Safety Regulation (EU) 2023/988', cite: 'Art. 19' }],
    run: (ev, regions) => {
      const scope = consumerScope(ev, regions);
      const physical = ev.platform === 'Shopify' || /woocommerce|add to (cart|bag|basket)|in den warenkorb|ajouter au panier|aggiungi al carrello|añadir al carrito|free shipping|kostenloser versand|livraison/i.test((ev.html ?? '').slice(0, 300000) + ' ' + (ev.pageText ?? ''));
      if (!physical || !(scope.eu || (scope.any && !scope.uk))) return { status: 'pass', detail: 'The scan saw no shop for physical goods aimed at EU consumers.' };
      if (/manufacturer|hersteller|fabricant|produttore|fabricante|responsible person|verantwortliche person|personne responsable/i.test(ev.pageText ?? '')) return { status: 'pass', detail: 'The scanned page names a manufacturer or responsible person. Check every product page does.' };
      return {
        status: 'manual',
        detail: `The site appears to sell physical goods to EU consumers (${scope.why || 'EU rules chosen'}). Since 13 December 2024 every online listing must show manufacturer and safety details. The scan reads the home page, not product pages.`,
        fix: 'Do your product pages show the manufacturer\'s name and postal and email address, an EU responsible person if the maker is outside the EU, a product identifier, and warnings or safety information? On Shopify, add these as product metafields shown in the product template.',
      };
    },
  },
  {
    id: 'eu-saas-switching',
    area: 'Selling online',
    title: 'Cloud and SaaS terms cover switching and data export',
    fix: 'Add a switching section to the terms: customers can end the contract with at most 2 months\' notice, export their data in a usable format within 30 days, and (from 12 January 2027) pay no switching charges.',
    rules: [{ region: 'EU', law: 'Data Act, Regulation (EU) 2023/2854', cite: 'Art. 23-29 (from 12 September 2025)' }],
    run: (ev, regions) => {
      const saas = subscribes(ev) && /sign up|start (your )?free trial|get started|create (an )?account|log ?in|dashboard|workspace|per (user|seat)|\bapi\b/i.test(textOf(ev, 'home', 'pricing'));
      const scope = consumerScope(ev, regions);
      if (!saas || !(scope.eu || (scope.any && !scope.uk))) return { status: 'pass', detail: 'The scan saw no online software sold on subscription to EU customers.' };
      const pages = loadedTerms(ev);
      if (!pages.length) return { status: 'manual', detail: 'The site sells online software by subscription, but the scan found no terms page to read.', fix: 'Confirm the terms let customers switch provider or export their data, with notice of 2 months at most.' };
      if (/switch(ing)? (to )?(another|a different) provider|data portability|export (all )?(of )?your (data|content)|exportable|porting|anbieterwechsel|datenexport|portabilit[ée]/i.test(termsText(ev))) return { status: 'pass', detail: 'The terms mention switching provider or exporting data.', evidence: pages.map((p) => p.url) };
      return {
        status: 'warn',
        detail: `The site sells online software by subscription to EU customers (${scope.why || 'EU rules chosen'}), and the terms never mention switching provider or exporting data. The Data Act requires these terms for cloud and SaaS contracts, including with business customers.`,
        fix: `Add a switching and data export section to ${pages[0].url}: notice of 2 months at most, a 30-day transition, export in a structured format, and no switching charges from 12 January 2027.`,
        evidence: pages.map((p) => p.url),
      };
    },
  },
  {
    id: 'eu-review-verification',
    area: 'Prices and promotions',
    title: 'Sites with customer reviews say how they check them',
    fix: 'Next to the reviews, say whether and how you check that reviews come from real customers (for example "Only verified buyers can review, invited by email after delivery").',
    rules: [
      { region: 'EU', law: 'Unfair Commercial Practices Directive as amended by Directive (EU) 2019/2161', cite: 'Art. 7(6); Annex I points 23b-23c' },
      { region: 'UK', law: 'Digital Markets, Competition and Consumers Act 2024', cite: 'Sch. 20 paras. 13-14 (fake reviews)' },
    ],
    run: (ev) => {
      const re = /(trustpilot\.com|judge\.me|yotpo\.com|reviews\.io|stamped\.io|okendo\.io|loox\.io|feefo\.com|bazaarvoice\.com|powerreviews\.com|reviews\.co\.uk|trustedshops\.com|ekomi\.|junip\.co|rivyo\.com|google\.com\/maps\/reviews)/i;
      const hosts = [...new Set([...(ev.requests ?? []).map((r) => r.host), ...(ev.scripts ?? []).map((s) => s.host)].filter((h) => h && re.test(h)))];
      const own = /\b(\d[\d,.]*\s+(customer )?reviews|rated \d(\.\d)? (out of|\/) ?5|★★★★)/i.exec(ev.pageText ?? '');
      if (!hosts.length && !own) return { status: 'pass', detail: 'The home page shows no customer reviews or review widget.' };
      if (/verified (buyer|purchase|customer|review)|how we (check|verify|collect|moderate) reviews|reviews are (checked|verified|moderated)|geprüfte bewertung|verifizierte|avis v[ée]rifi[ée]s|recensioni verificate|opiniones verificadas/i.test(legalText(ev))) return { status: 'pass', detail: 'The site shows reviews and says they are verified or how they are checked.' };
      return {
        status: 'manual',
        detail: `The home page shows customer reviews (${hosts.length ? list(hosts, 3) : `"${own[0]}"`}) and the scanned pages never say whether or how the reviews are checked. In the EU a site showing reviews must say this, and the UK bans fake or selectively shown reviews.`,
        fix: 'How do you make sure reviews come from real customers, and do you show negative ones? Add a short line near the reviews saying so, for example "Verified buyers only; we publish all reviews."',
      };
    },
  },

  // ---------- Privacy notice details ----------
  {
    id: 'eu-privacy-transfers',
    area: 'Privacy notice',
    title: 'Privacy policy explains transfers to the US and other countries',
    fix: 'Add a section on international transfers: which providers receive data outside the EU or UK, and the safeguard for each (EU-US Data Privacy Framework, UK Extension, or standard contractual clauses).',
    rules: [
      { region: 'EU', law: 'GDPR', cite: 'Art. 13(1)(f), Art. 44-46' },
      { region: 'UK', law: 'UK GDPR', cite: 'Art. 13(1)(f), Art. 44-46; UK-US data bridge' },
    ],
    run: (ev) => {
      const US = /(google|googleapis|gstatic|doubleclick|googletagmanager|google-analytics|facebook|fbcdn|meta|stripe|intercom|hotjar|segment|mixpanel|amplitude|hubspot|hs-scripts|hs-analytics|clarity\.ms|bing|linkedin|licdn|twitter|tiktok|snapchat|pinterest|reddit|crisp\.chat|drift|zendesk|klaviyo|mailchimp|posthog|sentry|datadoghq|fullstory|logrocket|calendly|typeform|vimeo|youtube|shopify|openai|anthropic)\./i;
      const hosts = [...new Set((ev.requests ?? []).filter((r) => !sameSite(r.host ?? '', ev.siteHost) && US.test(r.host ?? '')).map((r) => r.host))];
      if (!hosts.length) return { status: 'pass', detail: 'The home page contacted no well-known US provider, so the scan has no transfer to compare with the policy.' };
      const text = ev.privacyPolicy?.text ?? '';
      if (!text) return { status: 'manual', detail: `The page sends visitor data to US providers (${list(hosts, 4)}), but the scan had no privacy policy text to read.`, fix: 'Fix the privacy policy link first (see that finding), then rescan.' };
      if (/international (data )?transfers?|transfer(s|red)? (of )?(your )?(personal )?(data|information) (to|outside)|outside (of )?(the )?(EEA|EU|European (Economic Area|Union)|UK|United Kingdom)|data privacy framework|standard contractual clauses|\bSCCs?\b|adequacy decision|third countr|drittl(a|ä)nd|drittstaat|transferts? (de données )?(hors|vers)|trasferimento|transferencias internacionales/i.test(text)) return { status: 'pass', detail: `The page contacts US providers (${list(hosts, 3)}) and the policy mentions international transfers.` };
      return {
        status: 'warn',
        detail: `The page sends visitor data to US providers (${list(hosts, 4)}), but the privacy policy never mentions international transfers, the Data Privacy Framework, standard contractual clauses, or countries outside the EU or UK.`,
        fix: `Add an international transfers section naming the providers outside the EU and UK (${list(hosts, 4)}) and the safeguard for each: the EU-US Data Privacy Framework (and UK Extension) if the provider is on the Framework list, otherwise standard contractual clauses.`,
        evidence: hosts.map((h) => `request: ${h}`),
      };
    },
  },
  {
    id: 'eu-non-adequate-transfers',
    area: 'Privacy notice',
    title: 'No visitor data goes to providers in China or Russia',
    fix: 'Replace analytics, ad or AI providers based in China or Russia with ones in the EU, UK or a country with an adequacy decision, or put transfer safeguards and a transfer impact assessment in place and tell visitors.',
    rules: [
      { region: 'EU', law: 'GDPR', cite: 'Chapter V, Art. 44-46' },
      { region: 'UK', law: 'UK GDPR', cite: 'Chapter V, Art. 44-46' },
    ],
    run: (ev) => {
      const re = /(^|\.)(hm\.baidu\.com|baidu\.com|cnzz\.com|umeng\.com|umengcloud\.com|aliyuncs\.com|alibaba\.com|alicdn\.com|qq\.com|gtimg\.com|bytedance\.com|byteoversea\.com|pangle\.io|toutiao\.com|tencent\.com|yandex\.(ru|com|net)|mc\.yandex|mail\.ru|vk\.com|top-fwz1\.mail\.ru|deepseek\.com|moonshot\.cn|zhipuai\.cn)$/i;
      const hosts = [...new Set([...(ev.requests ?? []).map((r) => r.host), ...(ev.scripts ?? []).map((s) => s.host)].filter((h) => h && re.test(h) && !sameSite(h, ev.siteHost)))];
      if (!hosts.length) return { status: 'pass', detail: 'The page contacted no known provider based in China or Russia.' };
      return {
        status: 'warn',
        detail: `The page contacts ${list(hosts)}, run by companies in China or Russia. Neither country has an EU or UK adequacy decision, and regulators have fined transfers there (TikTok, EUR 530 million in 2025).`,
        fix: `Replace ${list(hosts, 3)} with a provider in the EU, UK or an adequate country, or load it only after consent and document safeguards and a transfer impact assessment. Name the transfer in the privacy policy.`,
        evidence: hosts.map((h) => `request: ${h}`),
      };
    },
  },
  {
    id: 'eu-privacy-controller',
    area: 'Privacy notice',
    title: 'Privacy policy names who is responsible and how to reach them',
    fix: 'Open the privacy policy with the full name of the business (with its legal form, such as Ltd or GmbH, or the owner\'s name for a sole trader), its postal address, and an email address for privacy questions.',
    rules: [
      { region: 'EU', law: 'GDPR', cite: 'Art. 13(1)(a)-(b)' },
      { region: 'UK', law: 'UK GDPR', cite: 'Art. 13(1)(a)-(b)' },
    ],
    run: (ev) => {
      const text = ev.privacyPolicy?.text ?? '';
      if (text.length < 200) return { status: 'pass', detail: 'The scan had no privacy policy text to read; see the privacy-policy-present check.' };
      const missing = [];
      if (!COMPANY_FORM.test(text) && !/\b(controller|verantwortliche?r?|responsable du traitement|titolare del trattamento|responsable del tratamiento)\b/i.test(text)) missing.push('the name and legal form of the business responsible (the controller)');
      if (!EMAIL.test(text)) missing.push('an email address');
      if (!missing.length) return { status: 'pass', detail: 'The privacy policy names a business and gives an email address.' };
      return {
        status: 'warn',
        detail: `The privacy policy seems to lack ${missing.join(' and ')}. A contact form alone, or a brand name with no legal entity, does not tell people who is responsible for their data.`,
        fix: `Add ${missing.join(' and ')} near the top of the privacy policy, plus a postal address.`,
      };
    },
  },
  {
    id: 'eu-privacy-rights-detail',
    area: 'Privacy notice',
    title: 'Privacy policy lists every GDPR right',
    fix: 'List each right in the privacy policy: access, rectification, erasure, restriction, data portability, objection (including to direct marketing), and withdrawing consent at any time, and say how to use them.',
    rules: [
      { region: 'EU', law: 'GDPR', cite: 'Art. 13(2)(b)-(c), Art. 15-21' },
      { region: 'UK', law: 'UK GDPR', cite: 'Art. 13(2)(b)-(c), Art. 15-21' },
    ],
    run: (ev) => {
      const text = ev.privacyPolicy?.text ?? '';
      if (text.length < 200) return { status: 'pass', detail: 'The scan had no privacy policy text to read; see the privacy-policy-present check.' };
      const rights = {
        'rectification (correcting data)': /rectif|correct(ion)?|berichtig|update (your|inaccurate)/i,
        'restriction of processing': /restrict|einschränkung|limitation du traitement|limitazione|limitación/i,
        'data portability': /portab|übertragbarkeit|portabilit/i,
        'objection, including to direct marketing': /object|widerspruch|opposition|opposizione|oposición/i,
        'withdrawing consent at any time': /withdraw (your )?consent|consent .{0,40}withdraw|widerruf|retirer (votre )?consentement|revocare il consenso|retirar (su|el) consentimiento/i,
      };
      const missing = Object.entries(rights).filter(([, re]) => !re.test(text)).map(([r]) => r);
      if (!missing.length) return { status: 'pass', detail: 'The privacy policy mentions rectification, restriction, portability, objection and withdrawing consent.' };
      return {
        status: 'warn',
        detail: `The privacy policy never mentions: ${missing.join('; ')}. The search is by keyword, so the policy may cover a right in other words. (Access, erasure and complaints are checked by privacy-policy-gdpr.)`,
        fix: `Add the missing rights to the "Your rights" section: ${missing.join('; ')}.`,
      };
    },
  },
  {
    id: 'eu-privacy-complaints-uk',
    area: 'Privacy notice',
    title: 'Privacy policy says how to complain to the business (UK)',
    fix: 'Add a "How to complain to us" section: an email or form for data protection complaints, a promise to acknowledge within 30 days, and the right to then complain to the ICO.',
    rules: [{ region: 'UK', law: 'Data Protection Act 2018 as amended by the Data (Use and Access) Act 2025', cite: 's. 164A (from 19 June 2026)' }],
    run: (ev) => {
      const text = ev.privacyPolicy?.text ?? '';
      if (text.length < 200) return { status: 'pass', detail: 'The scan had no privacy policy text to read; see the privacy-policy-present check.' };
      if (/complain(t|ts)? (to|with) us|complain to us|our complaints? (procedure|process|policy|form)|(make|raise|submit) a (data protection )?complaint (to|with) us|(raise|make) a complaint about (how|our)|if you (are unhappy|have a complaint|wish to complain)[^.]{0,80}(contact|email|write to) us/i.test(text)) return { status: 'pass', detail: 'The privacy policy gives a way to complain to the business itself.' };
      return {
        status: 'warn',
        detail: 'The privacy policy gives no way to complain to the business itself. Since 19 June 2026 UK controllers must accept data protection complaints, acknowledge them within 30 days and respond without undue delay. A line about the ICO alone does not cover this.',
      };
    },
  },
  {
    id: 'eu-privacy-language',
    area: 'Privacy notice',
    title: 'Privacy policy is in the same language as the site',
    fix: 'Publish the privacy policy (and terms) in the language the site addresses its visitors in, and link the translated version from that language\'s pages.',
    rules: [
      { region: 'EU', law: 'GDPR', cite: 'Art. 12(1); France Loi Toubon (Law 94-665)' },
      { region: 'UK', law: 'UK GDPR', cite: 'Art. 12(1)' },
    ],
    run: (ev) => {
      const site = textLang(ev.pageText ?? '');
      const policy = textLang(ev.privacyPolicy?.text ?? '');
      if (!site || !policy || site === policy || site === 'en') return { status: 'pass', detail: site && policy ? `The home page and the privacy policy are both in ${LANG_NAME[site] ?? site}.` : 'The scan could not tell the language of both the home page and the privacy policy, or the site is in English.' };
      return {
        status: 'warn',
        detail: `The home page is in ${LANG_NAME[site] ?? site}, but the privacy policy at ${ev.privacyPolicy.url} is in ${LANG_NAME[policy] ?? policy}. Information must be clear and intelligible to the people the site addresses.`,
        fix: `Publish a ${LANG_NAME[site] ?? site} version of the privacy policy and link it from the ${LANG_NAME[site] ?? site} pages.`,
        evidence: [ev.privacyPolicy.url],
      };
    },
  },
  {
    id: 'eu-representative',
    area: 'Privacy notice',
    title: 'Companies outside the EU and UK name a local representative',
    fix: 'Appoint an EU representative (in a country where you have users) and, if you have UK users, a UK representative. Name them with contact details in the privacy policy. Several firms offer this as a service.',
    rules: [
      { region: 'EU', law: 'GDPR; Digital Services Act (for sites hosting user content)', cite: 'GDPR Art. 27; DSA Art. 13' },
      { region: 'UK', law: 'UK GDPR', cite: 'Art. 27' },
    ],
    run: (ev, regions) => {
      const policy = ev.privacyPolicy?.text ?? '';
      const text = textOf(ev, 'privacy', 'terms', 'imprint', 'contact');
      const abroad = EU_UK_FORM.test(text) ? null : ownUsAddress(text);
      const scope = consumerScope(ev, regions);
      const aimsAtEu = scope.eu || scope.uk || /\bGDPR\b|\bEEA\b|European (Economic Area|Union)|UK GDPR/i.test(policy);
      if (!abroad || !aimsAtEu) return { status: 'pass', detail: abroad ? 'The business appears to be outside the EU and UK, but the scan saw nothing aimed at EU or UK users.' : 'The scanned legal pages show no address outside the EU and UK.' };
      if (/\b(EU|EEA|UK|European|United Kingdom) (data protection |GDPR )?representative|representative in the (EU|EEA|European Union|UK|United Kingdom)|art(icle|\.)?\s*27|vertreter in der (EU|union)|repr[ée]sentant (dans|en|au sein de) (l'UE|l'union)|legal representative/i.test(text)) return { status: 'pass', detail: 'The business is outside the EU or UK and its legal pages name a representative.' };
      const hosting = ugc(ev).length;
      return {
        status: 'warn',
        detail: `The legal pages place the business outside the EU and UK ("${abroad}") while addressing EU or UK users (${scope.why || 'the privacy policy refers to GDPR'}), but name no EU or UK representative.${hosting ? ' The site also hosts user content, so the Digital Services Act requires a legal representative in the EU too.' : ''} The exemption for occasional, low-risk processing rarely fits a site with accounts or tracking.`,
        fix: `Appoint an EU${scope.uk || /UK GDPR|United Kingdom/i.test(policy) ? ' and a UK' : ''} representative and add their name and address to the privacy policy${hosting ? ' and terms' : ''}.`,
      };
    },
  },
  {
    id: 'eu-special-category-data',
    area: 'Privacy notice',
    title: 'Health, dating and other sensitive data has a legal basis and a DPO check',
    fix: 'Record the Art. 9 condition you rely on (usually explicit consent, asked separately), run a data protection impact assessment, decide whether you need a data protection officer, and say all of this in the privacy policy.',
    rules: [
      { region: 'EU', law: 'GDPR', cite: 'Art. 9, 35, 37-39' },
      { region: 'UK', law: 'UK GDPR', cite: 'Art. 9, 35, 37-39' },
    ],
    run: (ev) => {
      const fields = (ev.forms ?? []).flatMap((f) => f.inputs).filter((i) => /diagnos|medicat|symptom|pregnan|religio|sexual.?orient|ethnic|disabilit|health.?condition|blood.?type|hiv|faceprint|voiceprint|biometric|trade.?union|political/i.test(i.name + ' ' + i.label)).map((i) => i.name || i.label.slice(0, 40));
      const topic = /\b(therapy sessions?|online therapy|therapist|mental health|telehealth|telemedicine|symptom checker|fertility|ovulation|period tracker|pregnancy|online doctor|prescriptions? online|dating app|online dating|find (your )?(perfect )?match|gay dating)\b/i.exec(ev.pageText ?? '');
      if (!fields.length && !topic) return { status: 'pass', detail: 'The scanned pages show no health, dating, biometric or other sensitive-data features.' };
      const policy = ev.privacyPolicy?.text ?? '';
      const art9 = /explicit consent|special categor|sensitive (personal )?data|art(icle|\.)?\s*9|besondere kategorien|catégories particulières|categorie particolari|categorías especiales/i.test(policy);
      const dpo = /data protection officer|\bDPO\b|datenschutzbeauftragte|délégué à la protection des données|responsabile della protezione dei dati|delegado de protección de datos/i.test(policy);
      if (art9 && dpo) return { status: 'pass', detail: 'The site handles sensitive data and the privacy policy covers special categories and names a data protection officer.' };
      const seen = fields.length ? `form fields ${list(fields, 4)}` : `the words "${topic[0]}"`;
      return {
        status: 'manual',
        detail: `The scan saw signs of sensitive data (${seen}). The privacy policy ${art9 ? 'covers special categories' : 'never mentions special category data or explicit consent'} and ${dpo ? 'names' : 'does not name'} a data protection officer.`,
        fix: 'Which Art. 9 condition covers this data (usually explicit consent, asked separately from the terms)? Have you done a data protection impact assessment? Is handling this data a core activity at scale (then a DPO is required; in Germany also once 20 or more people routinely process personal data)? Write the answers into the privacy policy.',
      };
    },
  },

  // ---------- Cookies ----------
  {
    id: 'eu-cookie-policy',
    area: 'Cookies and consent',
    title: 'A cookie policy lists the cookies the site sets',
    fix: 'Publish a cookie policy (or a section of the privacy policy) listing each cookie by name, provider, purpose and lifetime, and keep it in step with what the site sets. Most consent tools can generate this table from their scan.',
    rules: [
      { region: 'EU', law: 'ePrivacy Directive', cite: 'Art. 5(3) ("clear and comprehensive information")' },
      { region: 'UK', law: 'PECR', cite: 'Reg. 6(2)' },
    ],
    run: (ev) => {
      const tracking = (ev.cookies ?? []).filter((c) => isTrackingCookie(c, ev.siteHost));
      if (!tracking.length) return { status: 'pass', detail: 'The site set no tracking or third-party cookie before consent, so there was no cookie list to compare with.' };
      const text = textOf(ev, 'cookies', 'privacy');
      // A pop-up policy, or one that loads text the scan cannot see, is not evidence that cookies go unmentioned.
      if (!/cookie/i.test(text) && !pageOf(ev, 'cookies') && ev.privacyPolicy && !ev.privacyPolicy.text?.trim()) return { status: 'manual', detail: `The site sets ${tracking.length} tracking cookie(s). The scan could not read a cookie policy or the privacy policy text, so it could not compare them.`, fix: `Confirm a cookie policy lists at least: ${list(tracking.map((c) => c.name))}, with provider, purpose and lifetime.`, evidence: tracking.map((c) => `cookie: ${c.name}`) };
      if (!/cookie/i.test(text)) return {
        status: 'warn',
        detail: `The site sets ${tracking.length} tracking cookie(s), but the scan found no cookie policy and the privacy policy never mentions cookies.`,
        fix: `Add a cookie policy linked from the footer and the banner, listing at least: ${list(tracking.map((c) => c.name))}, with provider, purpose and lifetime.`,
        evidence: tracking.map((c) => `cookie: ${c.name}`),
      };
      // Analytics cookies carry an account suffix (_ga_ABC123): the policy usually names the prefix.
      // A policy may name the tool ("Google Analytics") rather than each cookie.
      const lower = text.toLowerCase();
      const named = (c) => {
        const base = c.name.replace(/_[A-Z0-9]{6,}$/, '').replace(/[-_]?\d{4,}$/, '');
        return (base.length >= 3 && lower.includes(base.toLowerCase())) || (!!c.ocd?.platform && lower.includes(c.ocd.platform.toLowerCase()));
      };
      const unnamed = tracking.filter((c) => !named(c));
      if (!unnamed.length) return { status: 'pass', detail: `The cookie information names every tracking cookie the scan saw (${list(tracking.map((c) => c.name), 4)}).` };
      return {
        status: 'warn',
        detail: `The site sets ${tracking.length} tracking cookie(s), and ${unnamed.length} are not named in the cookie or privacy policy: ${list(unnamed.map((c) => c.name))}. The cookie list may load in a widget the scan could not read.`,
        fix: `Add these cookies to the cookie list with provider, purpose and lifetime: ${list(unnamed.map((c) => c.name))}.`,
        evidence: unnamed.map((c) => `cookie not in policy: ${c.name}`),
      };
    },
  },
  {
    id: 'eu-cookie-lifetime',
    area: 'Cookies and consent',
    title: 'Tracking cookies last no longer than 13 months',
    fix: 'Shorten the lifetime of tracking cookies to 13 months (395 days) or less in the analytics or ad tool settings, and ask for consent again when it expires.',
    rules: [{ region: 'EU', law: 'ePrivacy Directive as applied by the CNIL', cite: 'Art. 5(3); CNIL guidelines and recommendation of 17 September 2020' }],
    run: (ev) => {
      const a = audience(ev);
      if (!a.countries.has('FR') && a.lang !== 'fr') return { status: 'pass', detail: 'The site does not point at France, where the 13-month cookie limit is set by the regulator, so this was not applied.' };
      const limit = Date.now() / 1000 + 400 * 86400;
      const long = (ev.cookies ?? []).filter((c) => c.expires > limit && isTrackingCookie(c, ev.siteHost));
      if (!long.length) return { status: 'pass', detail: 'No tracking cookie the scan saw lasts more than 13 months.' };
      const days = (c) => Math.round((c.expires - Date.now() / 1000) / 86400);
      return {
        status: 'warn',
        detail: `${long.length} tracking cookie(s) last longer than 13 months: ${list(long.map((c) => `${c.name} (${days(c)} days)`))}. The site points at France (${a.why}), and the French regulator, which fines cookie problems most often, treats 13 months as the limit.`,
        fix: `Shorten the lifetime of ${list(long.map((c) => c.name), 4)} to 395 days or less (in Google Analytics: Admin, Data collection, cookie expiration).`,
        evidence: long.map((c) => `cookie: ${c.name}, expires in ${days(c)} days`),
      };
    },
  },
  {
    id: 'eu-consent-withdraw-link',
    area: 'Cookies and consent',
    title: 'Visitors can reopen cookie settings to change their mind',
    fix: 'Add a "Cookie settings" link to the footer of every page (or the consent tool\'s floating button) that reopens the banner, so withdrawing consent is as easy as giving it.',
    rules: [
      { region: 'EU', law: 'GDPR; ePrivacy Directive', cite: 'GDPR Art. 7(3); ePrivacy Art. 5(3)' },
      { region: 'UK', law: 'UK GDPR; PECR', cite: 'UK GDPR Art. 7(3); PECR reg. 6' },
    ],
    run: (ev) => {
      if (!ev.banner?.found) return { status: 'pass', detail: 'No cookie banner was found, so there is no consent to withdraw. The consent-banner check covers whether one is needed.' };
      const link = linkTo(ev, /cookie[- ]?(settings|preferences|einstellungen|choices|consent)|manage (cookies|consent|(my |your )?preferences)|privacy (settings|preferences|choices)|consent (settings|preferences)|change (your |my )?consent|your privacy choices|gérer (les )?cookies|paramètres (des )?cookies|préférences (de )?cookies|impostazioni (dei )?cookie|configuración de cookies|datenschutz-?einstellungen|privatsphäre-?einstellungen/i);
      if (link) return { status: 'pass', detail: `The page has a "${link.text}" control for changing cookie choices.` };
      const widget = /ot-sdk-show-settings|ot-floating-button|CookiebotWidget|Cookiebot\.renew|cky-btn-revisit|cmplz-manage-consent|termly-display-preferences|iubenda-cs-preferences-link|didomi\.preferences\.show|klaro\.show|uc-privacy-button|usercentrics.*(privacy-button|showSecondLayer)|cc-revoke|osano-cm-window__widget|axeptio_widget|tarteaucitronManager|consentmanager.*cmpwrapper/i.exec(ev.html ?? '');
      if (widget) return { status: 'pass', detail: `The consent tool adds a way to reopen the settings (${widget[0]}).` };
      return {
        status: 'warn',
        detail: 'The site shows a cookie banner, but the scan found no footer link or floating button that reopens it. Visitors who accepted have no clear way to withdraw their consent, which must be as easy as giving it.',
      };
    },
  },
  {
    id: 'eu-banner-implied-consent',
    area: 'Cookies and consent',
    title: 'The banner does not treat browsing as consent',
    fix: 'Remove wording like "by continuing to browse you accept cookies". Load non-essential cookies only after a click on "Accept", and give "Reject" equal weight.',
    rules: [
      { region: 'EU', law: 'GDPR; ePrivacy Directive', cite: 'GDPR Art. 4(11), 7; CJEU C-673/17 Planet49' },
      { region: 'UK', law: 'PECR; UK GDPR', cite: 'PECR reg. 6; UK GDPR Art. 4(11)' },
    ],
    run: (ev) => {
      const text = ev.banner?.found ? ev.banner.text : '';
      const re = /by (continuing to (use|browse|visit)|using|browsing|visiting|staying on|scrolling)( on)? (this|our|the) (site|website|page|webpage)|continu(e|ing) (to browse|to use|browsing)[^.]{0,60}\b(accept|agree|consent)|(use of|using) (this|our) (site|website) (means|indicates|constitutes)|durch die (weitere )?nutzung|wenn sie (weiter )?surfen|en poursuivant (votre )?navigation|continuando (la )?navigazione|si contin[uú]a navegando/i;
      const m = re.exec(text);
      if (!m) return { status: 'pass', detail: ev.banner?.found ? 'The banner text does not say that browsing counts as consent.' : 'No cookie banner was found.' };
      const cookies = (ev.cookies ?? []).filter((c) => isTrackingCookie(c, ev.siteHost));
      return {
        status: cookies.length ? 'fail' : 'warn',
        detail: `The banner says "${snippet(text, re, 50)}". Continuing to browse is not consent under EU or UK law; consent needs a clear click.${cookies.length ? ` The site already set ${cookies.length} tracking cookie(s) before any click.` : ''}`,
        fix: `Remove "${m[0]}" from the banner and hold non-essential cookies until the visitor clicks "Accept".`,
        evidence: [`banner text: "${text.slice(0, 160)}"`],
      };
    },
  },
  {
    id: 'eu-cookie-wall',
    area: 'Cookies and consent',
    title: '"Accept or pay" banners offer a real choice',
    fix: 'If refusing cookies means paying, offer a free option with less personalised (contextual) advertising as well, or let visitors in without tracking. Get advice before using "consent or pay".',
    rules: [
      { region: 'EU', law: 'GDPR', cite: 'Art. 7(4); EDPB Guidelines 05/2020 and Opinion 08/2024' },
      { region: 'UK', law: 'UK GDPR; PECR', cite: 'Art. 7(4); ICO consent or pay guidance (2025)' },
    ],
    run: (ev) => {
      const text = ev.banner?.found ? `${ev.banner.text} ${ev.banner.buttons.join(' ')}` : '';
      const re = /pur.?abo|werbefrei|ad.?free (subscription|version|access)|(accept|agree|zustimmen)[^.]{0,80}\b(or|oder|ou)\b[^.]{0,30}(subscribe|pay|abonnieren|abonnez|abonnement)|subscribe (to (read|browse|continue) )?without (ads|cookies|tracking)|pay or (ok|okay|consent)|sans (publicit|cookies)[^.]{0,30}abonn/i;
      const m = re.exec(text);
      if (!m) return { status: 'pass', detail: ev.banner?.found ? 'The banner does not ask visitors to pay to refuse cookies.' : 'No cookie banner was found.' };
      return {
        status: 'manual',
        detail: `The banner offers a paid way out of tracking ("${snippet(text, re, 40)}"). Regulators accept "consent or pay" only if the price is reasonable and, for large platforms, a free option with less tracking exists.`,
        fix: 'Is the price reasonable, is there a free version with only contextual ads, and does paying switch off all tracking? Record the reasoning, and consider offering the free low-tracking option.',
        evidence: [`banner text: "${ev.banner.text.slice(0, 160)}"`],
      };
    },
  },
  {
    id: 'eu-fingerprinting',
    area: 'Cookies and consent',
    title: 'No device fingerprinting before consent',
    fix: 'Load fingerprinting libraries only after the visitor consents, or limit them to fraud and bot checks on login and payment pages, and name them in the cookie policy.',
    rules: [
      { region: 'EU', law: 'ePrivacy Directive', cite: 'Art. 5(3) (covers any reading of device information, not only cookies); EDPB Guidelines 2/2023' },
      { region: 'UK', law: 'PECR', cite: 'Reg. 6; ICO guidance on storage and access technologies' },
    ],
    run: (ev) => {
      const re = /(fpjs\.io|fpcdn\.io|fpnpmcdn\.net|openfpcdn\.io|fingerprintjs\.com|fingerprint\.com|clientjs\.org|iovation\.com|threatmetrix\.com|online-metrix\.net|seon\.io)/i;
      const hosts = [...new Set([...(ev.requests ?? []).map((r) => hostPath(r)), ...(ev.scripts ?? []).map((s) => s.host)].filter((h) => h && re.test(h)).map((h) => h.split('/')[0]))];
      const inline = (ev.scripts ?? []).filter((s) => s.firstParty && /FingerprintJS|fpPromise|getVisitorId|ClientJS\(\)\.getFingerprint/.test(s.text ?? '')).map((s) => s.url);
      if (!hosts.length && !inline.length) return { status: 'pass', detail: 'The home page loaded no known fingerprinting library before consent.' };
      const fraud = /iovation|threatmetrix|online-metrix|seon/i.test(hosts.join(' '));
      return {
        status: 'warn',
        detail: `Before any click the page loaded fingerprinting code (${list([...hosts, ...inline.map((u) => `${hostOf(u)} script`)], 4)}). Reading device characteristics to recognise a visitor needs consent just like a cookie${fraud ? ', unless it is strictly needed for fraud prevention on a payment or login step' : ''}.`,
        fix: `Load ${list(hosts.length ? hosts : ['the fingerprinting code'], 3)} only after consent, or only on the login or payment step if used for fraud prevention, and name it in the cookie policy.`,
        evidence: [...hosts.map((h) => `request: ${h}`), ...inline.map((u) => `script: ${u}`)],
      };
    },
  },

  // ---------- Marketing ----------
  {
    id: 'eu-marketing-consent',
    area: 'Marketing',
    title: 'Sign-up forms do not bundle marketing consent',
    fix: 'Replace "by signing up you agree to receive marketing" with a separate, unticked checkbox for marketing emails. For existing customers, offer a clear opt-out at sign-up and in every email (the soft opt-in).',
    rules: [
      { region: 'EU', law: 'ePrivacy Directive', cite: 'Art. 13; Germany UWG § 7' },
      { region: 'UK', law: 'PECR', cite: 'Reg. 22' },
    ],
    run: (ev) => {
      const bundled = /by (signing up|creating an account|registering|subscribing|continuing|clicking|placing (your|an) order|checking out)[^.]{0,120}(agree|consent)[^.]{0,40}(to )?receiv\w* (marketing|promotional|newsletters?|offers|updates and offers)|you (agree|consent) to receiv\w* (marketing|promotional)|mit der registrierung[^.]{0,80}(newsletter|werbung)|en (vous inscrivant|créant)[^.]{0,80}(newsletter|offres commerciales)/i;
      const accountForm = (f) => f.inputs.some((i) => i.type === 'password' || /checkout|order|register|signup|sign-up|account/i.test(f.action));
      const hits = (ev.forms ?? []).filter((f) => bundled.test(f.text) && !f.inputs.some((i) => i.type === 'checkbox' && !i.checked && /market|newsletter|offers|promotion|werbung|newsletter|offres/i.test(i.label)));
      const termsHit = bundled.exec(termsText(ev));
      if (!hits.length && !termsHit) return { status: 'pass', detail: (ev.forms ?? []).some(accountForm) ? 'Sign-up and checkout forms on the scanned pages do not bundle marketing consent into the terms.' : 'The scanned pages have no form or terms text that bundles marketing consent.' };
      const where = hits.length ? `a form (${hits[0].action || 'this page'}) says "${snippet(hits[0].text, bundled, 30)}"` : `the terms say "${snippet(termsText(ev), bundled, 30)}"`;
      return {
        status: 'warn',
        detail: `${where[0].toUpperCase()}${where.slice(1)}. Consent to marketing emails must be a separate, free choice. Bundling it into sign-up or terms is not valid consent in the EU, and in the UK only existing customers can be emailed without consent, and only with an opt-out offered at sign-up.`,
        fix: 'Add a separate unticked "Send me news and offers by email" checkbox, or for customers, a clear "Don\'t send me offers" option at sign-up, and remove the bundled wording.',
      };
    },
  },

  // ---------- Platforms with user content ----------
  {
    id: 'eu-ugc-report-function',
    area: 'Platforms and user content',
    title: 'Sites hosting user posts let people report illegal content',
    fix: 'Add a "Report" link on every post, comment, review or listing that opens a form for the reason, the exact location, the reporter\'s name and email, and a good-faith statement. Confirm receipt and tell the reporter and the poster what you decided.',
    rules: [
      { region: 'EU', law: 'Digital Services Act', cite: 'Art. 16-17 (no small-company exemption)' },
      { region: 'UK', law: 'Online Safety Act 2023', cite: 's. 20-21' },
    ],
    run: (ev) => {
      const signals = ugc(ev);
      if (!signals.length) return noUgc;
      const report = linkTo(ev, REPORT);
      const widget = /disqus|giscus|utteranc|discourse/i.test(signals.join(' '));
      if (report) return { status: 'pass', detail: `The site hosts user content (${list(signals, 2)}) and has a "${report.text}" control.` };
      if (/report (illegal|abusive|harmful) content|notice and action|how to report|to report (content|a post|abuse)|meldeverfahren|inhalte melden/i.test(termsText(ev))) return { status: 'pass', detail: 'The site hosts user content and its terms describe how to report content.' };
      return {
        status: 'warn',
        detail: `The site hosts user content (${list(signals, 3)}), but the scanned pages have no "Report" control and the terms describe no way to report content.${widget ? ' The comment service may have its own flag button inside its frame, but you still need a reporting route you control.' : ''} EU and UK rules require one for any service hosting user content, whatever its size.`,
      };
    },
  },
  {
    id: 'eu-ugc-terms',
    area: 'Platforms and user content',
    title: 'Terms for user content cover moderation, illegal content and appeals',
    fix: 'Add a content section to the terms: what is not allowed, how you moderate (including any automated tools), how you remove content or suspend accounts, how users appeal, and how copyright owners report infringement.',
    rules: [
      { region: 'EU', law: 'Digital Services Act; Copyright in the Digital Single Market Directive', cite: 'DSA Art. 14, 17, 20; Directive 2019/790 Art. 17' },
      { region: 'UK', law: 'Online Safety Act 2023', cite: 's. 10(5), 21(4)' },
    ],
    run: (ev) => {
      const signals = ugc(ev);
      if (!signals.length) return noUgc;
      if (!pageOf(ev, 'terms')) return { status: 'manual', detail: `The site hosts user content (${list(signals, 3)}), but the scan found no terms page to read.`, fix: 'Confirm the terms describe banned content, moderation, removal and suspension, appeals, and copyright notices.' };
      const t = termsText(ev);
      const topics = {
        'content moderation': /moderat|review (user )?content|remove (any )?(content|posts?)|take (it )?down/i,
        'illegal content': /illegal content|unlawful content|illegal (material|activity)|rechtswidrige inhalte|contenu illicite/i,
        'account suspension or termination': /suspend|terminat\w* (your )?account|ban (users|you)|sperr/i,
        'appeals or complaints': /appeal|complain|dispute (a|our) decision|beschwerde/i,
        'copyright notices': /copyright|infring|urheberrecht|droit d'auteur/i,
      };
      const missing = Object.entries(topics).filter(([, re]) => !re.test(t)).map(([k]) => k);
      if (!missing.length) return { status: 'pass', detail: 'The terms cover moderation, illegal content, suspension, appeals and copyright.' };
      return {
        status: 'warn',
        detail: `The site hosts user content (${list(signals, 2)}), but its terms never mention: ${missing.join('; ')}.`,
        fix: `Add these to the terms at ${pageOf(ev, 'terms').url}: ${missing.join('; ')}.`,
        evidence: [pageOf(ev, 'terms').url],
      };
    },
  },
  {
    id: 'eu-dsa-contact-point',
    area: 'Platforms and user content',
    title: 'Sites hosting user content name a contact point for users and authorities',
    fix: 'Publish a single point of contact (an email address or form) for users and for EU authorities, say which languages it accepts, and label it as the Digital Services Act contact point in the terms or legal notice.',
    rules: [{ region: 'EU', law: 'Digital Services Act', cite: 'Art. 11-12' }],
    run: (ev) => {
      const signals = ugc(ev);
      if (!signals.length) return noUgc;
      if (/point of contact|contact point|digital services act|\bDSA\b|kontaktstelle|point de contact|punto di contatto|punto de contacto/i.test(legalText(ev))) return { status: 'pass', detail: 'The site hosts user content and its legal pages name a contact point.' };
      return {
        status: 'warn',
        detail: `The site hosts user content (${list(signals, 3)}), but the scanned pages name no Digital Services Act contact point. Every intermediary service offered in the EU, of any size, must publish one for users and one for authorities, with the languages it accepts.`,
      };
    },
  },
  {
    id: 'eu-marketplace-disclosures',
    area: 'Platforms and user content',
    title: 'Marketplaces say who sells and how listings are ranked',
    fix: 'On each listing, say whether the seller is a trader or a private individual (and that consumer law does not apply to private sellers). Explain the main ranking factors in plain words on a page linked from search results. Give sellers terms with ranking and notice periods.',
    rules: [
      { region: 'EU', law: 'Consumer Rights Directive and UCPD as amended by Directive (EU) 2019/2161; Platform-to-Business Regulation', cite: 'CRD Art. 6a; UCPD Art. 7(4a); Regulation 2019/1150 Art. 3, 5' },
      { region: 'UK', law: 'Platform-to-Business Regulation (retained); DMCC Act 2024', cite: 'Regulation 2019/1150 Art. 3, 5' },
    ],
    run: (ev) => {
      const text = ev.pageText ?? '';
      const market = linkTo(ev, /become a (seller|vendor|host)|sell on |start selling|seller (sign ?up|registration|centre|center)|verkäufer werden|devenir vendeur|diventa venditore|vende en/i) ?? /\bsold by\b|\bverkauft von\b|\bvendu par\b|\bvenduto da\b|\bvendido por\b/i.exec(text);
      if (!market) return { status: 'pass', detail: 'The scanned pages show no marketplace with third-party sellers.' };
      const all = legalText(ev);
      const missing = [];
      if (!/\btrader\b|private (seller|individual|person)|professional seller|gewerblich|privatverkäufer|vendeur (professionnel|particulier)|venditore (professionale|privato)|vendedor (profesional|particular)/i.test(all)) missing.push('whether each seller is a trader or a private individual');
      if (!/how (we|listings|results) (are )?rank|ranking (factors|parameters|criteria)|sorted by relevance, (based|which)|how we (order|sort) (results|listings)|ranking|rangfolge|classement|classifica/i.test(all)) missing.push('the main factors that decide ranking');
      if (!missing.length) return { status: 'pass', detail: 'The marketplace explains seller status and ranking.' };
      return {
        status: 'warn',
        detail: `The site looks like a marketplace (${market.text ? `"${market.text}"` : `"${market[0]}"`}), but the scanned pages do not explain ${missing.join(' or ')}.`,
        fix: `Add ${missing.join(' and ')} where shoppers see listings and search results, and put ranking factors and notice periods in the seller terms.`,
      };
    },
  },

  // ---------- UK-specific ----------
  {
    id: 'eu-uk-adult-age-assurance',
    area: 'Platforms and user content',
    title: 'Adult content uses real age checks for UK visitors',
    fix: 'Replace the "I am over 18" button with highly effective age assurance from a provider (facial age estimation, photo ID matching, credit card or open banking checks) before any adult content is shown.',
    rules: [{ region: 'UK', law: 'Online Safety Act 2023', cite: 's. 12, 81 (in force 25 July 2025); Ofcom age assurance guidance' }],
    run: (ev) => {
      const text = `${ev.title ?? ''} ${ev.pageText ?? ''}`;
      const adult = /\b(porn\w*|nsfw|adult (content|videos?|entertainment)|explicit videos?|onlyfans|camgirls?|sex cams?|hentai)\b/i.exec(text);
      if (!adult) return { status: 'pass', detail: 'The home page shows no sign of adult content.' };
      const vendor = /(yoti\.com|veriff\.(com|me)|ageverif|go\.cam|verifymyage|agechecked|incode\.com|persona\.(com|im)|onfido\.com|privately\.(eu|swiss)|vouched\.id|kidentify|luciditi)/i;
      const checks = [...(ev.requests ?? []).map((r) => r.host), ...(ev.scripts ?? []).map((s) => s.host)].filter((h) => h && vendor.test(h));
      if (checks.length) return { status: 'pass', detail: `The site shows adult content and loads an age assurance provider (${list([...new Set(checks)], 2)}).` };
      const selfDeclare = linkTo(ev, /i am (over )?18|i'?m (over )?18|over 18|18\+|enter|i agree.*18/i);
      return {
        status: 'warn',
        detail: `The home page suggests adult content ("${adult[0]}") and the scan saw no age assurance provider${selfDeclare ? `; the only gate is a "${selfDeclare.text}" button` : ''}. Since 25 July 2025 UK law requires highly effective age assurance; ticking a box or entering a birth date does not count. Ofcom has fined sites that relied on self-declaration.`,
      };
    },
  },
  {
    id: 'eu-uk-childrens-code',
    area: 'Privacy notice',
    title: 'Services likely used by children follow the UK Children\'s Code',
    fix: 'Run a data protection impact assessment for child users; set high-privacy defaults (profiles private, location off, no ad profiling); explain privacy in child-friendly words; and check ages proportionate to the risk.',
    rules: [
      { region: 'UK', law: 'Data Protection Act 2018; ICO Age Appropriate Design Code', cite: 's. 123; Code standards 1-15' },
      { region: 'EU', law: 'GDPR', cite: 'Art. 8 (national age of digital consent 13-16)' },
    ],
    run: (ev) => {
      const hits = (ev.pageText ?? '').match(/\b(kids|for children|children'?s (games?|learning|app)|for teens|teenagers|pupils|classroom|homework help|ages? (\d|1[0-5])\s?(-|to|–)\s?1[0-7]|year (\d|1[0-3]) students|primary school)\b/gi) ?? [];
      const accounts = (ev.forms ?? []).some((f) => f.inputs.some((i) => i.type === 'password')) || !!linkTo(ev, /^(sign ?up|register|create (an )?account|join( now| free)?)$/i);
      if (hits.length < 2 || !accounts) return { status: 'pass', detail: 'The scan saw no service aimed at children with sign-up or accounts.' };
      const ads = trackerHosts(ev.requests ?? [], AD_HOSTS);
      return {
        status: 'manual',
        detail: `The site appears aimed at children (${list([...new Set(hits.map((h) => `"${h.toLowerCase()}"`))], 3)}) and offers accounts${ads.length ? `, and loads ad trackers (${list(ads, 3)})` : ''}. Services likely to be used by children must follow the UK Children's Code, and in the EU children under the national age (13 to 16) need a parent's consent.`,
        fix: `Have you done a children's data protection impact assessment? Are profiles private and location and ad profiling off by default${ads.length ? ` (the ${list(ads, 2)} trackers are not)` : ''}? How do you check age, and get a parent's consent below the national age?`,
      };
    },
  },
  {
    id: 'eu-uk-prize-draw',
    area: 'Prices and promotions',
    title: 'UK prize draws that need a purchase offer free entry',
    fix: 'Offer a free entry route (for example by post or an online form) with an equal chance of winning, and say so in the promotion and its terms; or turn the draw into a skill competition with a real test of skill.',
    rules: [{ region: 'UK', law: 'Gambling Act 2005', cite: 's. 14, Sch. 2 (free draws); CAP Code 8' }],
    run: (ev) => {
      const a = audience(ev);
      const text = ev.pageText ?? '';
      const draw = /\b(prize draw|giveaway|sweepstakes?|raffle|win (a|an|the|your)|competition to win|chance to win)\b/i.exec(text);
      if (!draw || !a.uk) return { status: 'pass', detail: draw ? 'The site runs a prize promotion but the scan saw nothing aimed at the UK.' : 'The home page mentions no prize draw or giveaway.' };
      const paid = /(with (every|each|any) (order|purchase)|purchase (required|necessary)|buy (a |any )?\w*\s?to (enter|win)|spend £\s?\d+|tickets? (from|for|at) £\s?\d|£\s?\d[\d.]*\s*(per|a) (ticket|entry))/i.test(text);
      if (!paid) return { status: 'pass', detail: `The home page mentions "${draw[0]}" but no purchase needed to enter.` };
      if (/free (entry|route|postal entry)|no purchase (necessary|required)|enter for free/i.test(legalText(ev))) return { status: 'pass', detail: 'The prize promotion offers a free entry route.' };
      return {
        status: 'warn',
        detail: `The site runs a prize promotion for UK visitors ("${snippet(text, /\b(prize draw|giveaway|sweepstakes?|raffle|win (a|an|the|your)|competition to win|chance to win)\b/i, 40)}") that seems to need a purchase, and the scan found no free entry route. A paid-entry draw without one is an unlicensed lottery.`,
      };
    },
  },
  {
    id: 'eu-uk-finprom',
    area: 'Prices and promotions',
    title: 'UK crypto and investment promotions carry the FCA risk warning',
    fix: 'Have the promotion approved by an FCA-authorised firm (or use a valid exemption), and show the prescribed risk warning: "Don\'t invest unless you\'re prepared to lose all the money you invest. This is a high-risk investment and you should not expect to be protected if something goes wrong."',
    rules: [{ region: 'UK', law: 'Financial Services and Markets Act 2000; FCA cryptoasset promotion rules', cite: 's. 21; COBS 4.12A (from 8 October 2023)' }],
    run: (ev) => {
      const a = audience(ev);
      const text = ev.pageText ?? '';
      const promo = /\b(buy (bitcoin|crypto|ethereum)|crypto(currency)? (trading|exchange|wallet)|staking rewards?|earn (up to )?\d+(\.\d+)?\s?% (apy|apr|yield|returns?)|passive income|invest (now|today)|trading signals|copy trading)\b/i.exec(text);
      if (!promo || !a.uk) return { status: 'pass', detail: promo ? 'The site promotes crypto or investments, but the scan saw nothing aimed at the UK.' : 'The home page has no crypto or investment promotion.' };
      if (/prepared to lose all the money you invest|high-risk investment|capital (is )?at risk|your capital is at risk|authori[sz]ed and regulated by the Financial Conduct Authority|FCA (registered|authori[sz]ed)/i.test(text)) return { status: 'pass', detail: 'The promotion carries a risk warning or FCA authorisation statement.' };
      return {
        status: 'warn',
        detail: `The site promotes crypto or investments to UK visitors ("${promo[0]}") with no FCA risk warning or authorisation statement. Unapproved financial promotions are a criminal offence in the UK, and the FCA takes down such sites.`,
      };
    },
  },
  {
    id: 'eu-medical-device-claims',
    area: 'Prices and promotions',
    title: 'Health apps that diagnose or monitor conditions have device approval',
    fix: 'Either remove claims that the product diagnoses, detects, predicts, monitors or treats a condition, or get it assessed as medical device software (CE mark in the EU, UKCA in Great Britain) before selling.',
    rules: [
      { region: 'EU', law: 'Medical Devices Regulation (EU) 2017/745', cite: 'Art. 2(1), Annex VIII Rule 11' },
      { region: 'UK', law: 'Medical Devices Regulations 2002', cite: 'reg. 2; MHRA software and AI as a medical device guidance' },
    ],
    run: (ev) => {
      const text = ev.pageText ?? '';
      const re = /\b(diagnos(e|es|is|ing)|detects?|detecting|screens? for|predicts?|monitors?|monitoring|treats?|treating)\b[^.]{0,40}\b(cancer|melanoma|diabetes|depression|anxiety disorder|adhd|autism|atrial fibrillation|arrhythmia|heart (disease|condition)|sleep apnea|dementia|alzheimer'?s|parkinson'?s|stroke|skin (cancer|conditions?)|disease|illness|medical conditions?)\b/i;
      const m = re.exec(text);
      if (!m) return { status: 'pass', detail: 'The home page makes no claim to diagnose, detect, monitor or treat a medical condition.' };
      if (/\bCE[- ]mark|\bCE \d{4}\b|\bUKCA\b|medical device (class|regulation|software)|class (I|IIa|IIb|III) medical device|MDR/i.test(legalText(ev))) return { status: 'pass', detail: `The site says "${m[0]}" and mentions a CE or UKCA mark or medical device class.` };
      return {
        status: 'warn',
        detail: `The home page says "${snippet(text, re, 30)}" and the scanned pages mention no CE or UKCA marking. Software whose stated purpose is to diagnose, monitor or treat a condition is a medical device, and selling it without assessment can bring removal orders and fines. A "not medical advice" disclaimer does not change the stated purpose.`,
      };
    },
  },

  // ---------- Accessibility ----------
  {
    id: 'eu-accessibility-statement-content',
    area: 'Accessibility',
    title: 'The accessibility statement has the details the EAA expects',
    fix: 'Make the accessibility statement say which standard the site meets (EN 301 549 / WCAG 2.2 AA), which parts do not yet meet it, how to report a barrier and get the content another way, when it was last reviewed, and which authority enforces it.',
    rules: [
      { region: 'EU', law: 'European Accessibility Act, Directive (EU) 2019/882', cite: 'Art. 13(2), Annex V (from 28 June 2025)' },
      { region: 'UK', law: 'Equality Act 2010', cite: 's. 20, 29 (good practice)' },
    ],
    run: (ev) => {
      const p = pageOf(ev, 'accessibility');
      if (!p) return { status: 'pass', detail: 'The scan found no accessibility statement page to read; the accessibility-statement check covers whether one is linked.' };
      const t = p.text;
      const topics = {
        'the standard the site aims for (WCAG 2.1 or 2.2 AA, EN 301 549)': /WCAG|EN 301 549|BITV|RGAA/i,
        'known problems or parts that do not meet it': /known (issues|limitations|problems)|not (yet )?(fully )?(accessible|conform|meet)|limitations|non-accessible|nicht barrierefrei|non accessible|non conformes?/i,
        'how to report a barrier (email or form)': /feedback|report|contact|@|barriere melden|signaler/i,
        'when it was last reviewed': /(last (reviewed|updated)|prepared on|stand|date)[^.]{0,30}(20\d\d)|20\d\d/i,
        'the enforcement or complaints body': /enforcement|complain|ombudsman|schlichtungsstelle|marktüberwachung|défenseur des droits|AgID|authority|equality advisory/i,
      };
      const missing = Object.entries(topics).filter(([, re]) => !re.test(t)).map(([k]) => k);
      if (!missing.length) return { status: 'pass', detail: 'The accessibility statement names a standard, known problems, a feedback route, a review date and an enforcement body.', evidence: [p.url] };
      return {
        status: 'warn',
        detail: `The accessibility statement at ${p.url} never mentions: ${missing.join('; ')}.`,
        fix: `Add to ${p.url}: ${missing.join('; ')}.`,
        evidence: [p.url],
      };
    },
  },
];
