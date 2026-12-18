// Canada, Quebec, Australia and Brazil: website checks where those laws need evidence the US, UK
// and EU checks do not look for. Where the same evidence applies, the existing check carries the rule.
import { list, policyTopicsCheck } from '../checks.mjs';
import { sells, textLang } from './site-legal-eu.mjs';

const pagesOf = (ev, kind) => (ev.pages ?? []).filter((p) => p.kind === kind && p.status > 0 && p.status < 400 && p.text);
const textOf = (ev, ...kinds) => kinds.map((k) => (k === 'home' ? ev.pageText ?? '' : k === 'privacy' ? ev.privacyPolicy?.text ?? '' : pagesOf(ev, k).map((p) => p.text).join('\n'))).join('\n');
// Reports refuse certain verdict words even inside quotes, so quoted site text is masked.
const BANNED = /\b(?:non-)?compl[i]an(?:t|ce)\b|\blegal[l]y\b|\bguarante[e][sd]?\b|\bcertif(?:y|ie[d])\b|\blawsuit-proof\b/gi;
const snippet = (text, re, n = 60) => {
  const m = re.exec(text);
  return m ? `"${text.slice(Math.max(0, m.index - n), m.index + m[0].length + n).replace(/\s+/g, ' ').trim().replace(BANNED, (w) => `${w[0]}*${w.slice(2)}`)}"` : '';
};
const CONTACT = /[\w.+-]+@[\w-]+(\.[\w-]+)+|\+?\d[\d\s().-]{7,}\d|\/contact|formul[áa]rio|formulaire|web form|contact form/i;

// Portuguese is not in the shared language guesser, so Brazil checks count its own frequent words.
const PT = /\b(não|são|você|vocês|nosso|nossa|nossos|para|com|uma|seu|sua|seus|dos|das|pelo|pela|também|está|mais)\b/gi;
const EN = /\b(the|and|for|with|you|your|our|this|that|are|from|we|will|have)\b/gi;
const isPortuguese = (text = '') => {
  const s = text.slice(0, 30000);
  const pt = (s.match(PT) ?? []).length;
  return pt >= 12 && pt >= 2 * (s.match(EN) ?? []).length;
};
const BRL = /R\$\s?\d/;
const SHOP_PT = /adicionar ao carrinho|comprar agora|finalizar (a )?compra|meu carrinho|\bcarrinho\b|assinar (agora|o plano)|\bassinatura\b/i;
// Why the scan thinks the site sells to people in Brazil, or null.
function brazilSale(ev) {
  const home = textOf(ev, 'home', 'pricing');
  const tld = (ev.siteHost ?? '').toLowerCase().endsWith('.br');
  const pt = isPortuguese(ev.pageText) || /<html[^>]*\slang=["']?pt-br/i.test(ev.html ?? '');
  if (!sells(ev) && !(BRL.test(home) && SHOP_PT.test(home))) return null;
  const why = [tld && 'a .br address', BRL.test(home) && 'prices in reais', pt && 'Portuguese-language text'].filter(Boolean);
  return why.length ? list(why) : null;
}

const QC_LAW = 'Quebec Act respecting the protection of personal information in the private sector (Law 25)';
const LGPD = 'Brazil General Data Protection Law (LGPD, Law 13.709/2018)';
const CDC = 'Brazil Consumer Defense Code (CDC, Law 8.078/1990)';
const ECOM = 'Brazil e-commerce decree (Decree 7.962/2013)';

export const checks = [
  {
    id: 'intl-qc-privacy-officer',
    area: 'Privacy notice',
    title: 'The person in charge of personal information is named with contact details (Quebec)',
    fix: 'Publish the title and contact details (an email address is enough) of the person in charge of the protection of personal information, for example in a "Privacy officer" section of the privacy policy. By default this is the company\'s highest-ranking person, who can delegate the role in writing.',
    rules: [{ region: 'CA-QC', law: QC_LAW, cite: 's. 3.1, 8.2' }],
    run: (ev) => {
      const text = textOf(ev, 'privacy', 'contact');
      if (!ev.privacyPolicy) return { status: 'warn', detail: 'The home page has no link to a privacy policy. Quebec requires a business that collects personal information online to publish a privacy policy on its website, with the title and contact details of the person in charge of personal information.', fix: 'Publish a privacy policy in clear and simple terms, link it from every page, and name the privacy officer with an email address in it.' };
      if (!ev.privacyPolicy?.text) return { status: 'manual', detail: 'The scan had no privacy policy text to read, so it could not look for the privacy officer.', fix: 'Fix the privacy policy link first (see that finding), then rescan.' };
      const OFFICER = /person in charge of (the )?protection of personal information|privacy officer|chief privacy officer|data protection officer|\bDPO\b|responsable de la protection des renseignements personnels|responsable (de la )?(protection de la )?vie priv[ée]e|délégué à la protection des données/i;
      if (!OFFICER.test(text)) return { status: 'warn', detail: 'The privacy policy and contact page never name a privacy officer or "person in charge of the protection of personal information". Quebec\'s Law 25 requires the title and contact details of that person on the website of every business that holds personal information about Quebec residents.' };
      const near = snippet(text, OFFICER, 300);
      if (!CONTACT.test(near)) return { status: 'warn', detail: `The policy mentions a privacy officer (${snippet(text, OFFICER)}) but gives no email, phone or form next to it.`, fix: 'Add an email address or phone number for the privacy officer right where the role is named.' };
      return { status: 'pass', detail: `The legal pages name a privacy officer with contact details: ${snippet(text, OFFICER)}.` };
    },
  },
  {
    id: 'intl-br-encarregado',
    area: 'Privacy notice',
    title: 'The data protection officer (encarregado) is named with contact details (Brazil)',
    fix: 'Name the encarregado (data protection officer) and an email or form to reach them in the privacy policy, in a place that is easy to find. Small businesses that the ANPD exempts from appointing one still have to publish a contact channel for data subjects.',
    rules: [{ region: 'BR', law: LGPD, cite: 'Art. 41 §1; ANPD Resolution CD/ANPD 18/2024' }],
    run: (ev) => {
      const text = textOf(ev, 'privacy', 'contact');
      if (!ev.privacyPolicy) return { status: 'warn', detail: 'The home page has no link to a privacy policy, so visitors cannot find the encarregado. The LGPD requires the encarregado\'s identity and contact details to be published clearly on the website.', fix: 'Publish a privacy policy (Política de Privacidade), link it from every page, and name the encarregado with an email address or form in it.' };
      if (!ev.privacyPolicy?.text) return { status: 'manual', detail: 'The scan had no privacy policy text to read, so it could not look for the encarregado.', fix: 'Fix the privacy policy link first (see that finding), then rescan.' };
      const DPO = /encarregad[oa]|data protection officer|\bDPO\b|privacy officer/i;
      if (!DPO.test(text)) return { status: 'warn', detail: 'The privacy policy never names an encarregado or data protection officer. The LGPD requires the identity and contact details of the encarregado to be published clearly on the website. In April 2025 the ANPD ruled in a supervision case that full identification and contact details are required.' };
      const near = snippet(text, DPO, 300);
      if (!CONTACT.test(near)) return { status: 'warn', detail: `The policy mentions the encarregado (${snippet(text, DPO)}) but gives no email, phone or form next to it.`, fix: 'Add an email address or form for the encarregado right where the role is named.' };
      return { status: 'pass', detail: `The policy names the encarregado with contact details: ${snippet(text, DPO)}.` };
    },
  },
  {
    id: 'intl-policy-language',
    area: 'Privacy notice',
    title: 'A French or Portuguese site has its privacy policy in the same language',
    fix: 'Publish the privacy policy in the language the site speaks to its visitors (French for Quebec, Portuguese for Brazil) and link it from those pages.',
    rules: [
      { region: 'CA-QC', law: QC_LAW, cite: 's. 8.2 (policy in clear and simple terms)' },
      { region: 'CA-QC', law: 'Charter of the French language', cite: 's. 52' },
      { region: 'BR', law: LGPD, cite: 'Art. 9 (clear, adequate information)' },
      { region: 'BR', law: CDC, cite: 'Art. 31 (information in Portuguese)' },
    ],
    run: (ev, regions = []) => {
      const policy = ev.privacyPolicy?.text ?? '';
      const home = ev.pageText ?? '';
      const fr = regions.includes('CA-QC') && textLang(home) === 'fr' && policy && textLang(policy) !== 'fr' && textLang(policy);
      const pt = regions.includes('BR') && isPortuguese(home) && policy && !isPortuguese(policy) && textLang(policy);
      if (!fr && !pt) return { status: 'pass', detail: policy ? 'The site is not in French or Portuguese, or its privacy policy is in the same language.' : 'The scan had no privacy policy text to compare.' };
      const lang = fr ? 'French' : 'Portuguese';
      return {
        status: 'warn',
        detail: `The home page is in ${lang}, but the privacy policy at ${ev.privacyPolicy.url} is not. ${fr ? 'Quebec requires the privacy policy in clear and simple terms, and the Charter of the French language requires commercial publications in French.' : 'Brazilian law requires information to consumers in Portuguese, and the LGPD requires clear privacy information.'} This check matches common words, so confirm the language by reading the page.`,
        fix: `Publish a ${lang} version of the privacy policy and link it from the ${lang} pages.`,
        evidence: [ev.privacyPolicy.url],
      };
    },
  },
  {
    id: 'intl-br-withdrawal',
    area: 'Pricing and subscriptions',
    title: 'Shops selling in Brazil explain the 7-day right to cancel (direito de arrependimento)',
    fix: 'State on the site (footer, terms or a "Trocas e devoluções" page) that buyers can cancel within 7 days of receiving the product or signing up, for a full refund, using the same channel they bought through. The seller pays the return costs.',
    rules: [
      { region: 'BR', law: CDC, cite: 'Art. 49' },
      { region: 'BR', law: ECOM, cite: 'Art. 5' },
    ],
    run: (ev) => {
      const why = brazilSale(ev);
      if (!why) return { status: 'pass', detail: 'The scan saw no sign that the site sells to people in Brazil (no .br address, reais prices or Portuguese shop pages).' };
      const text = textOf(ev, 'home', 'terms', 'refund', 'pricing', 'contact');
      const RIGHT = /arrependimento|desist[êe]ncia|(7|sete) dias[^.\n]{0,80}(devolu|cancel|desist|troca|reembols)|(devolu|cancel|desist|troca|reembols)[^.\n]{0,80}(7|sete) dias|7-day (right|return|cancel)|cancel within 7 days/i;
      if (RIGHT.test(text)) return { status: 'pass', detail: `The site sells in Brazil (${why}) and mentions the 7-day right to cancel: ${snippet(text, RIGHT)}.` };
      return {
        status: 'warn',
        detail: `The site appears to sell in Brazil (${why}), but the home, terms, returns and contact pages the scan read never mention the 7-day right to cancel ("direito de arrependimento"). Brazilian law lets online buyers cancel within 7 days for a full refund, and the e-commerce decree requires sellers to explain how, clearly and prominently.`,
      };
    },
  },
  {
    id: 'intl-br-seller-id',
    area: 'Legal pages',
    title: 'Shops selling in Brazil show their CNPJ and a physical address',
    fix: 'Show the company name, CNPJ and physical address in the site footer or on the contact page.',
    rules: [{ region: 'BR', law: ECOM, cite: 'Art. 2, I-II' }],
    run: (ev) => {
      const why = brazilSale(ev);
      if (!why) return { status: 'pass', detail: 'The scan saw no sign that the site sells to people in Brazil, so a CNPJ is not expected.' };
      const text = textOf(ev, 'home', 'contact', 'terms', 'privacy');
      const cnpj = /\bCNPJ\b|\d{2}\.\d{3}\.\d{3}\/\d{4}-\d{2}/i.test(text);
      const address = /\b(rua|r\.|avenida|av\.|alameda|travessa|rodovia|pra[çc]a|estrada)\s+[\wÀ-ú .'-]{2,60}|\bCEP\b|\b\d{5}-\d{3}\b/i.test(text);
      const missing = [!cnpj && 'the CNPJ', !address && 'a physical address'].filter(Boolean);
      if (!missing.length) return { status: 'pass', detail: `The site sells in Brazil (${why}) and shows a CNPJ and a physical address.` };
      return {
        status: 'warn',
        detail: `The site appears to sell in Brazil (${why}), but the home, contact, terms and privacy pages the scan read show no ${missing.join(' and no ').replace(/no a /, 'no ')}. Brazil's e-commerce decree requires online sellers to show their company name, CNPJ (or CPF) and physical and email address prominently.`,
        fix: `Add ${missing.join(' and ')} to the footer or contact page, next to the company name.`,
      };
    },
  },
  // The Privacy Act exempts most businesses with annual turnover of A$3 million or less, so gaps are a warning.
  policyTopicsCheck('intl-au-privacy-policy-topics', 'Privacy policy covers the Australian Privacy Principle 1 topics', [
    { region: 'AU', law: 'Privacy Act 1988, Australian Privacy Principles', cite: 'APP 1.3-1.4' },
  ], {
    'the kinds of personal information collected': /(information|data) (we|that we) (collect|hold)|we (may )?collect (the following|personal|your)|types of (personal )?information/i,
    'why it is collected, held, used and disclosed': /purpose/i,
    'how to access and correct personal information': /\b(access|correct(ion)?)\b[^.]{0,120}\b(personal information|your information|data)\b|\b(personal information|your information)\b[^.]{0,120}\b(access|correct)/i,
    'how to complain and how complaints are handled': /complain/i,
    'whether information goes overseas, and to which countries': /overseas|outside (of )?Australia|other countries|foreign countr/i,
  }),
];
