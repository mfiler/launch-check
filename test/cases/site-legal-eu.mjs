import { site, page } from './build.mjs';

const DE = 'Willkommen in unserem Shop. Wir liefern die besten Produkte für Sie und Ihre Familie. Das ist nicht nur schön, sondern auch mit Liebe gemacht. Bei uns finden Sie alles für den Alltag und die Freizeit. Die Lieferung ist kostenlos und wir sind für Sie da. Das Team freut sich auf Ihre Bestellung.';
const FR = 'Bienvenue dans notre boutique. Nous livrons les meilleurs produits pour vous et votre famille. Les prix sont avec la TVA et la livraison est offerte sur une commande de 50 €. Découvrez nos collections dans la boutique et profitez des offres pour les membres. Nous sommes à votre écoute du lundi au vendredi.';
const IT = 'Benvenuti nel nostro negozio. Il nostro team è qui per voi con prodotti che sono fatti a mano. Il catalogo delle novità è disponibile per tutti gli utenti, e il servizio clienti risponde alla vostra richiesta. Questo è il negozio che non vi delude, con una spedizione gratuita per gli ordini del mese.';
const ES = 'Bienvenido a nuestra tienda. Los mejores productos para usted y su familia, con envío gratis por compras de más de 50 €. Las ofertas del mes están disponibles para todos los clientes que se registren. Nuestro equipo está aquí para ayudarle como siempre, con una atención que nos distingue.';
const POLICY = 'Privacy policy. This policy explains how we use personal data. ';
const long = (s) => POLICY + s + ' '.repeat(10) + 'We keep this policy up to date and review it every year so that it stays accurate for our visitors and customers.';

const de = (over = {}) => site({ siteHost: 'laden.de', html: '<html lang="de"><body></body></html>', pageText: DE, ...over });
const fr = (over = {}) => site({ siteHost: 'boutique.fr', html: '<html lang="fr"><body></body></html>', pageText: FR, ...over });
const uk = (over = {}) => site({ siteHost: 'shop.co.uk', html: '<html lang="en-GB"><body></body></html>', pageText: 'Shop our range. Add to basket. Mugs from £12.00.', ...over });
const euShop = (over = {}) => site({ pageText: 'Shop our range. Add to cart. Mugs from €12.00.', ...over });
const saas = (over = {}) => site({ pageText: 'Plans for teams. Pro €29 per month, billed monthly. Start your free trial. Log in.', ...over });
const link = (text, href = null) => ({ text, href });
const withLinks = (...extra) => [...site().links, ...extra];
const cookie = (name, extra = {}) => ({ name, domain: '.shop.example', path: '/', httpOnly: false, secure: true, sameSite: 'Lax', expires: Date.now() / 1000 + 30 * 86400, ocd: null, ...extra });
const req = (url) => ({ url, host: new URL(url).hostname, type: 'xhr' });
const payForm = (buttons) => ({ action: '/checkout', method: 'post', inputs: [{ tag: 'input', type: 'text', name: 'cardnumber', autocomplete: 'cc-number', required: true, checked: false, label: 'Card number' }], buttons, text: 'Payment' });
const commentForm = { action: '/comments', method: 'post', inputs: [{ tag: 'textarea', type: '', name: 'comment', autocomplete: '', required: true, checked: false, label: 'Your comment' }], buttons: ['Post comment'], text: 'Leave a comment' };

export const cases = [
  // Impressum
  { id: 'eu-impressum-de', name: 'English .example site: rule not applied', evidence: site(), want: 'pass' },
  { id: 'eu-impressum-de', name: 'German site with no Impressum link', evidence: de(), want: 'fail' },
  { id: 'eu-impressum-de', name: 'German site, complete Impressum', evidence: de({ links: withLinks(link('Impressum', 'https://laden.de/impressum')), pages: [page('imprint', 'Impressum. Laden GmbH, Hauptstraße 5, 10115 Berlin. E-Mail: info@laden.de. Geschäftsführer: Max Muster. Registergericht Amtsgericht Berlin HRB 12345. USt-IdNr: DE123456789.')] }), want: 'pass' },
  { id: 'eu-impressum-de', name: 'German site, Impressum without email or register number', evidence: de({ links: withLinks(link('Impressum', 'https://laden.de/impressum')), pages: [page('imprint', 'Impressum. Laden GmbH, Hauptstraße 5, 10115 Berlin. Geschäftsführer: Max Muster. Telefon 030 1234567.')] }), want: 'warn' },
  { id: 'eu-impressum-de', name: 'Swiss German site with CHF prices: not Germany', evidence: site({ siteHost: 'laden.com', html: '<html><body></body></html>', pageText: `${DE} Preis 20 CHF.` }), want: 'pass' },
  // Mentions légales
  { id: 'eu-mentions-legales-fr', name: 'French site without mentions légales', evidence: fr(), want: 'fail' },
  { id: 'eu-mentions-legales-fr', name: 'French site with complete mentions légales', evidence: fr({ links: withLinks(link('Mentions légales', 'https://boutique.fr/mentions-legales')), pages: [page('imprint', 'Mentions légales. Boutique SAS, RCS Paris 123 456 789. Contact : bonjour@boutique.fr. Directeur de la publication : Jeanne Dupont. Hébergeur : OVH SAS, 2 rue Kellermann, 59100 Roubaix, téléphone 1007.')] }), want: 'pass' },
  { id: 'eu-mentions-legales-fr', name: 'French site, host missing', evidence: fr({ links: withLinks(link('Mentions légales', 'https://boutique.fr/mentions-legales')), pages: [page('imprint', 'Mentions légales. Boutique SAS, RCS Paris 123 456 789. Contact : bonjour@boutique.fr. Directeur de la publication : Jeanne Dupont.')] }), want: 'warn' },
  { id: 'eu-mentions-legales-fr', name: 'Canadian French site with dollar prices: not France', evidence: site({ siteHost: 'boutique.ca', html: '<html lang="fr-CA"></html>', pageText: FR.replace('50 €', '50 $') }), want: 'pass' },
  // Italy
  { id: 'eu-partita-iva-it', name: 'Italian site without P.IVA', evidence: site({ siteHost: 'negozio.it', pageText: IT }), want: 'warn' },
  { id: 'eu-partita-iva-it', name: 'Italian site with P.IVA in footer', evidence: site({ siteHost: 'negozio.it', pageText: `${IT} Negozio S.r.l. P.IVA 01234567890` }), want: 'pass' },
  // Spain
  { id: 'eu-aviso-legal-es', name: 'Spanish site with euros and no aviso legal', evidence: site({ siteHost: 'tienda.com', pageText: ES }), want: 'warn' },
  { id: 'eu-aviso-legal-es', name: 'Mexican Spanish site (no euros): not Spain', evidence: site({ siteHost: 'tienda.mx', pageText: ES.replace('50 €', '$50') }), want: 'pass' },
  { id: 'eu-aviso-legal-es', name: 'Spanish aviso legal with CIF', evidence: site({ siteHost: 'tienda.es', pageText: ES, links: withLinks(link('Aviso legal', 'https://tienda.es/aviso-legal')), pages: [page('imprint', 'Aviso legal. Tienda S.L., CIF B12345678, Calle Mayor 1, Madrid.')] }), want: 'pass' },
  // UK company details
  { id: 'eu-uk-company-details', name: 'UK Ltd without company number', evidence: uk({ pageText: 'Shop our range. Mugs from £12.00. © 2026 Teapot Works Ltd.' }), want: 'warn' },
  { id: 'eu-uk-company-details', name: 'UK Ltd with full disclosures', evidence: uk({ pageText: 'Mugs from £12.00. © 2026 Teapot Works Ltd. Registered in England and Wales, company no. 01234567. Registered office: 1 High St, Leeds.' }), want: 'pass' },
  { id: 'eu-uk-company-details', name: 'UK site whose only Ltd is a vendor in the privacy policy', evidence: uk({ privacyPolicy: { ...site().privacyPolicy, text: long('We use Google Ireland Limited for analytics.') } }), want: 'pass' },
  // .eu
  { id: 'eu-dot-eu-holder', name: '.eu domain with a US company address', evidence: site({ siteHost: 'brand.eu', pages: [page('contact', 'Contact us: Brand Inc., 100 Market St, San Francisco, CA 94105.')] }), want: 'warn' },
  { id: 'eu-dot-eu-holder', name: '.eu domain whose policy quotes Google\'s US address', evidence: site({ siteHost: 'brand.eu', privacyPolicy: { ...site().privacyPolicy, text: long('Brand GmbH uses Google LLC, 1600 Amphitheatre Parkway, Mountain View, CA 94043, USA.') } }), want: 'pass' },
  // Withdrawal info
  { id: 'eu-withdrawal-info', name: 'Not a shop', evidence: site(), want: 'pass' },
  { id: 'eu-withdrawal-info', name: 'Euro shop whose returns page has no 14-day right', evidence: euShop({ pages: [page('refund', 'Returns. We accept returns of unused items. Contact support to start a return.')] }), want: 'warn' },
  { id: 'eu-withdrawal-info', name: 'Euro shop explaining 14-day withdrawal', evidence: euShop({ pages: [page('refund', 'Right of withdrawal. You may withdraw from this contract within 14 days without giving any reason.')] }), want: 'pass' },
  { id: 'eu-withdrawal-info', name: 'US dollar shop, US regions only', evidence: site({ pageText: 'Add to cart. Mugs from $12.' }), regions: ['US', 'EU'], want: 'pass' },
  // Digital waiver
  { id: 'eu-digital-withdrawal-waiver', name: 'SaaS with no waiver wording', evidence: saas(), want: 'manual' },
  { id: 'eu-digital-withdrawal-waiver', name: 'SaaS terms explain losing the withdrawal right', evidence: saas({ pages: [page('terms', 'If you ask us to start the service at once, you lose your right of withdrawal once the service is fully performed.')] }), want: 'pass' },
  // Order button
  { id: 'eu-order-button', name: 'Card form with a "Continue" button', evidence: site({ forms: [payForm(['Continue'])] }), want: 'warn' },
  { id: 'eu-order-button', name: 'Card form with "Pay now"', evidence: site({ forms: [payForm(['Pay now'])] }), want: 'pass' },
  { id: 'eu-order-button', name: 'Newsletter form with "Submit" is not a checkout', evidence: site({ forms: [{ action: '/subscribe', method: 'post', inputs: [{ tag: 'input', type: 'email', name: 'email', autocomplete: 'email', required: true, checked: false, label: 'Email' }], buttons: ['Submit'], text: 'Newsletter' }] }), want: 'pass' },
  // Withdrawal button
  { id: 'eu-withdrawal-button', name: 'Euro shop without a withdrawal button', evidence: euShop(), want: 'warn' },
  { id: 'eu-withdrawal-button', name: 'Euro shop with "Withdraw from contract"', evidence: euShop({ links: withLinks(link('Withdraw from contract', 'https://shop.example/withdraw')) }), want: 'pass' },
  { id: 'eu-withdrawal-button', name: 'UK-only shop: EU rule not applied', evidence: uk(), want: 'pass' },
  // Kündigungsbutton
  { id: 'eu-kuendigungsbutton-de', name: 'German subscription site with no cancel button', evidence: de({ pageText: `${DE} Premium-Abo für 9,99 € / Monat.` }), want: 'fail' },
  { id: 'eu-kuendigungsbutton-de', name: 'German subscription site with "Kündigung" only', evidence: de({ pageText: `${DE} Premium-Abo für 9,99 € / Monat.`, links: withLinks(link('Kündigung', 'https://laden.de/kuendigung')) }), want: 'warn' },
  { id: 'eu-kuendigungsbutton-de', name: 'German subscription site with "Verträge hier kündigen"', evidence: de({ pageText: `${DE} Premium-Abo für 9,99 € / Monat.`, links: withLinks(link('Verträge hier kündigen', 'https://laden.de/kuendigen')) }), want: 'pass' },
  { id: 'eu-kuendigungsbutton-de', name: 'German shop without subscriptions', evidence: de(), want: 'pass' },
  // No refunds
  { id: 'eu-no-refunds-wording', name: 'UK shop: "all sales are final"', evidence: uk({ pages: [page('refund', 'Refunds. All sales are final. We do not accept returns.')] }), want: 'warn' },
  { id: 'eu-no-refunds-wording', name: 'UK shop: no refunds but statutory rights kept', evidence: uk({ pages: [page('refund', 'No refunds for change of mind after 30 days. This does not affect your statutory rights.')] }), want: 'pass' },
  { id: 'eu-no-refunds-wording', name: 'UK shop with ordinary returns', evidence: uk({ pages: [page('refund', 'Return within 30 days for a full refund.')] }), want: 'pass' },
  // Foreign law
  { id: 'eu-foreign-law-terms', name: 'Euro shop terms choose Delaware law', evidence: euShop({ pages: [page('terms', 'These Terms are governed by the laws of the State of Delaware. You agree to binding arbitration.')] }), want: 'warn' },
  { id: 'eu-foreign-law-terms', name: 'Delaware law with EU consumer carve-out', evidence: euShop({ pages: [page('terms', 'These Terms are governed by the laws of the State of Delaware. If you are a consumer in the EU or UK, you also benefit from mandatory provisions of the law of your country of residence.')] }), want: 'pass' },
  // One-sided
  { id: 'eu-one-sided-terms', name: 'Terms change prices at any time without notice', evidence: euShop({ pages: [page('terms', 'We may change our prices at any time without notice.')] }), want: 'warn' },
  { id: 'eu-one-sided-terms', name: 'Terms give notice before changes', evidence: euShop({ pages: [page('terms', 'We may change these terms. We will give you 30 days notice by email and you may cancel.')] }), want: 'pass' },
  // Pre-selected extras
  { id: 'eu-preselected-paid-extras', name: 'Gift wrap for €3 ticked in advance', evidence: site({ forms: [{ action: '/cart', method: 'post', inputs: [{ tag: 'input', type: 'checkbox', name: 'giftwrap', autocomplete: '', required: false, checked: true, label: 'Add gift wrap (€3.00)' }], buttons: ['Checkout'], text: 'Cart' }] }), want: 'fail' },
  { id: 'eu-preselected-paid-extras', name: '"Remember me" ticked has no price', evidence: site({ forms: [{ action: '/login', method: 'post', inputs: [{ tag: 'input', type: 'checkbox', name: 'remember', autocomplete: '', required: false, checked: true, label: 'Remember me' }], buttons: ['Log in'], text: 'Login' }] }), want: 'pass' },
  // Card surcharge
  { id: 'eu-card-surcharge', name: 'UK shop adds a card fee', evidence: uk({ pages: [page('terms', 'A credit card surcharge of 2% applies to all orders.')] }), want: 'warn' },
  { id: 'eu-card-surcharge', name: 'UK shop says no card fees', evidence: uk({ pages: [page('terms', 'We charge no card fees. Payment fee: none, free of charge.')] }), want: 'pass' },
  // Price reductions
  { id: 'eu-price-reduction', name: 'Euro shop with crossed-out prices', evidence: euShop({ html: '<html><body><s>€40.00</s> €29.00</body></html>' }), want: 'manual' },
  { id: 'eu-price-reduction', name: 'Euro shop states the 30-day lowest price', evidence: euShop({ html: '<html><body><s>€40.00</s> €29.00</body></html>', pageText: 'Add to cart. €29.00. Lowest price in the last 30 days: €29.00.' }), want: 'pass' },
  { id: 'eu-price-reduction', name: '<section> and <script> tags are not strikethrough', evidence: euShop({ html: '<html><body><section>Price 12</section><script>var a=1</script></body></html>' }), want: 'pass' },
  // Personalised pricing
  { id: 'eu-personalised-pricing', name: 'Dynamic Yield loads next to prices', evidence: euShop({ requests: [req('https://cdn.dynamicyield.com/api/1/api_dynamic.js?x=1')] }), want: 'manual' },
  { id: 'eu-personalised-pricing', name: 'No personalisation tool', evidence: euShop(), want: 'pass' },
  // GPSR
  { id: 'eu-gpsr-product-info', name: 'Shopify shop for EU buyers', evidence: euShop({ platform: 'Shopify' }), want: 'manual' },
  { id: 'eu-gpsr-product-info', name: 'Shop page names the manufacturer', evidence: euShop({ platform: 'Shopify', pageText: 'Add to cart. €12. Manufacturer: Mugco GmbH, Berlin.' }), want: 'pass' },
  { id: 'eu-gpsr-product-info', name: 'Not a shop', evidence: site(), want: 'pass' },
  // Data Act
  { id: 'eu-saas-switching', name: 'SaaS terms with no export or switching', evidence: saas({ pages: [page('terms', 'Terms of service. You must pay all fees on time.')] }), want: 'warn' },
  { id: 'eu-saas-switching', name: 'SaaS terms cover data export', evidence: saas({ pages: [page('terms', 'You can export your data at any time in CSV format and switch to another provider with 30 days notice.')] }), want: 'pass' },
  // Reviews
  { id: 'eu-review-verification', name: 'Trustpilot widget, no verification wording', evidence: euShop({ requests: [req('https://widget.trustpilot.com/data?x=1')] }), want: 'manual' },
  { id: 'eu-review-verification', name: 'Reviews from verified buyers', evidence: euShop({ pageText: 'Add to cart. €12. 1,204 reviews from verified buyers.' }), want: 'pass' },
  { id: 'eu-review-verification', name: 'No reviews', evidence: euShop(), want: 'pass' },
  // Transfers
  { id: 'eu-privacy-transfers', name: 'Google Analytics loads, policy silent on transfers', evidence: site({ requests: [req('https://region1.google-analytics.com/g/collect?v=2')], privacyPolicy: { ...site().privacyPolicy, text: long('We use analytics to improve the site.') } }), want: 'warn' },
  { id: 'eu-privacy-transfers', name: 'Policy names the Data Privacy Framework', evidence: site({ requests: [req('https://region1.google-analytics.com/g/collect?v=2')], privacyPolicy: { ...site().privacyPolicy, text: long('Google is certified under the EU-US Data Privacy Framework.') } }), want: 'pass' },
  { id: 'eu-privacy-transfers', name: 'No US provider contacted', evidence: site(), want: 'pass' },
  // Non-adequate
  { id: 'eu-non-adequate-transfers', name: 'Yandex Metrica loads', evidence: site({ requests: [req('https://mc.yandex.ru/watch/123?x=1')] }), want: 'warn' },
  { id: 'eu-non-adequate-transfers', name: 'Only EU analytics', evidence: site({ requests: [req('https://plausible.io/api/event')] }), want: 'pass' },
  // Controller
  { id: 'eu-privacy-controller', name: 'Policy names no business and no email', evidence: site({ privacyPolicy: { ...site().privacyPolicy, text: long('Use our contact form for questions about your data.') } }), want: 'warn' },
  { id: 'eu-privacy-controller', name: 'Policy names Shop Ltd and an email', evidence: site({ privacyPolicy: { ...site().privacyPolicy, text: long('Shop Ltd is the controller. Email privacy@shop.example.') } }), want: 'pass' },
  // Rights
  { id: 'eu-privacy-rights-detail', name: 'Policy lists only access and deletion', evidence: site({ privacyPolicy: { ...site().privacyPolicy, text: long('You can request access to your data and its deletion.') } }), want: 'warn' },
  { id: 'eu-privacy-rights-detail', name: 'Policy lists every right', evidence: site({ privacyPolicy: { ...site().privacyPolicy, text: long('You have the right to rectification, to restrict processing, to data portability, to object, and to withdraw your consent at any time.') } }), want: 'pass' },
  // UK complaints
  { id: 'eu-privacy-complaints-uk', name: 'Policy mentions only the ICO', evidence: site({ privacyPolicy: { ...site().privacyPolicy, text: long('You can lodge a complaint with the ICO.') } }), want: 'warn' },
  { id: 'eu-privacy-complaints-uk', name: 'Policy gives a complaint route to the business', evidence: site({ privacyPolicy: { ...site().privacyPolicy, text: long('If you have a complaint, please contact us at privacy@shop.example; our complaints procedure acknowledges within 30 days. You can also complain to the ICO.') } }), want: 'pass' },
  // Language
  { id: 'eu-privacy-language', name: 'German site, English policy', evidence: de({ privacyPolicy: { ...site().privacyPolicy, text: long('We use your data for the following purposes, and we will keep it safe. You have rights that we respect, and our team is here for you with any question that you have about this.') } }), want: 'warn' },
  { id: 'eu-privacy-language', name: 'German site, German policy', evidence: de({ privacyPolicy: { ...site().privacyPolicy, text: `Datenschutzerklärung. ${DE} Wir verarbeiten Ihre Daten nur mit Ihrer Einwilligung.` } }), want: 'pass' },
  // Representative
  { id: 'eu-representative', name: 'US company with a GDPR section and no representative', evidence: site({ privacyPolicy: { ...site().privacyPolicy, text: long('Acme Inc., 100 Market St, San Francisco, CA 94105. If you are in the European Economic Area, GDPR gives you rights.') } }), want: 'warn' },
  { id: 'eu-representative', name: 'US company names an EU representative', evidence: site({ privacyPolicy: { ...site().privacyPolicy, text: long('Acme Inc., 100 Market St, San Francisco, CA 94105. Under GDPR our EU representative is DP-Rep B.V., Amsterdam.') } }), want: 'pass' },
  { id: 'eu-representative', name: 'German company quoting Google\'s US address', evidence: de({ privacyPolicy: { ...site().privacyPolicy, text: long('Laden GmbH. Under GDPR we use Google LLC, 1600 Amphitheatre Parkway, Mountain View, CA 94043.') } }), want: 'pass' },
  // Special category
  { id: 'eu-special-category-data', name: 'Therapy booking with a medication field', evidence: site({ pageText: 'Book online therapy sessions today.', forms: [{ action: '/intake', method: 'post', inputs: [{ tag: 'input', type: 'text', name: 'medication', autocomplete: '', required: false, checked: false, label: 'Current medication' }], buttons: ['Next'], text: 'Intake' }] }), want: 'manual' },
  { id: 'eu-special-category-data', name: 'Ordinary shop', evidence: site(), want: 'pass' },
  { id: 'eu-special-category-data', name: 'Health site whose policy covers Art. 9 and a DPO', evidence: site({ pageText: 'Online therapy sessions.', privacyPolicy: { ...site().privacyPolicy, text: long('We process health data, a special category, only with your explicit consent. Our data protection officer is reachable at dpo@shop.example.') } }), want: 'pass' },
  // Cookie policy
  { id: 'eu-cookie-policy', name: 'Tracking cookies, no cookie information anywhere', evidence: site({ cookies: [cookie('_fbp'), cookie('_ga')] }), want: 'warn' },
  { id: 'eu-cookie-policy', name: 'Cookie page names _ga (covers _ga_ABC123)', evidence: site({ cookies: [cookie('_ga'), cookie('_ga_ABC1234')], pages: [page('cookies', 'Cookie policy. _ga: Google Analytics, 2 years.')] }), want: 'pass' },
  { id: 'eu-cookie-policy', name: 'Cookie page lists nothing the site sets', evidence: site({ cookies: [cookie('_fbp'), cookie('_ttp')], pages: [page('cookies', 'Cookie policy. We use cookies to improve your experience.')] }), want: 'warn' },
  { id: 'eu-cookie-policy', name: 'Privacy policy opens in a pop-up the scan cannot read', evidence: site({ cookies: [cookie('_fbp')], privacyPolicy: { url: null, status: 200, text: '', popup: true, label: 'Privacy policy' } }), want: 'manual' },
  { id: 'eu-cookie-policy', name: 'No tracking cookies', evidence: site(), want: 'pass' },
  // Cookie lifetime
  { id: 'eu-cookie-lifetime', name: 'French site with a two-year _ga cookie', evidence: fr({ cookies: [cookie('_ga', { domain: '.boutique.fr', expires: Date.now() / 1000 + 730 * 86400 })] }), want: 'warn' },
  { id: 'eu-cookie-lifetime', name: 'French site with a 13-month cookie', evidence: fr({ cookies: [cookie('_ga', { domain: '.boutique.fr', expires: Date.now() / 1000 + 390 * 86400 })] }), want: 'pass' },
  { id: 'eu-cookie-lifetime', name: 'Non-French site: CNIL limit not applied', evidence: site({ cookies: [cookie('_ga', { expires: Date.now() / 1000 + 730 * 86400 })] }), want: 'pass' },
  // Withdraw consent
  { id: 'eu-consent-withdraw-link', name: 'Banner but no way to reopen it', evidence: site({ banner: { found: true, text: 'We use cookies.', buttons: ['Accept', 'Reject'] } }), want: 'warn' },
  { id: 'eu-consent-withdraw-link', name: 'Footer "Cookie settings" link', evidence: site({ banner: { found: true, text: 'We use cookies.', buttons: ['Accept', 'Reject'] }, links: withLinks(link('Cookie settings')) }), want: 'pass' },
  { id: 'eu-consent-withdraw-link', name: 'Cookiebot floating widget', evidence: site({ banner: { found: true, text: 'We use cookies.', buttons: ['Accept', 'Reject'] }, html: '<html><body><div id="CookiebotWidget"></div></body></html>' }), want: 'pass' },
  // Implied consent
  { id: 'eu-banner-implied-consent', name: '"By continuing to browse you accept"', evidence: site({ banner: { found: true, text: 'We use cookies. By continuing to browse this site you accept our use of cookies.', buttons: ['OK'] } }), want: 'warn' },
  { id: 'eu-banner-implied-consent', name: 'Implied consent and tracking cookies already set', evidence: site({ banner: { found: true, text: 'By using this website you agree to cookies.', buttons: ['OK'] }, cookies: [cookie('_fbp')] }), want: 'fail' },
  { id: 'eu-banner-implied-consent', name: '"We improve the site by using cookies" is not implied consent', evidence: site({ banner: { found: true, text: 'We improve the site by using cookies. Accept or reject them below.', buttons: ['Accept', 'Reject'] } }), want: 'pass' },
  // Cookie wall
  { id: 'eu-cookie-wall', name: 'Accept or subscribe banner', evidence: site({ banner: { found: true, text: 'Accept cookies and continue for free, or subscribe to our ad-free subscription for €2.99.', buttons: ['Accept', 'Subscribe'] } }), want: 'manual' },
  { id: 'eu-cookie-wall', name: 'Ordinary banner', evidence: site({ banner: { found: true, text: 'We use cookies.', buttons: ['Accept', 'Reject'] } }), want: 'pass' },
  // Fingerprinting
  { id: 'eu-fingerprinting', name: 'FingerprintJS Pro loads before consent', evidence: site({ requests: [req('https://fpjs.io/agent?x=1')] }), want: 'warn' },
  { id: 'eu-fingerprinting', name: 'No fingerprinting library', evidence: site(), want: 'pass' },
  // Marketing consent
  { id: 'eu-marketing-consent', name: 'Sign-up bundles marketing consent', evidence: site({ forms: [{ action: '/signup', method: 'post', inputs: [{ tag: 'input', type: 'email', name: 'email', autocomplete: 'email', required: true, checked: false, label: 'Email' }, { tag: 'input', type: 'password', name: 'password', autocomplete: 'new-password', required: true, checked: false, label: 'Password' }], buttons: ['Create account'], text: 'Create account. By signing up you agree to our Terms and agree to receive marketing emails.' }] }), want: 'warn' },
  { id: 'eu-marketing-consent', name: 'Sign-up with a separate unticked marketing box', evidence: site({ forms: [{ action: '/signup', method: 'post', inputs: [{ tag: 'input', type: 'email', name: 'email', autocomplete: 'email', required: true, checked: false, label: 'Email' }, { tag: 'input', type: 'checkbox', name: 'optin', autocomplete: '', required: false, checked: false, label: 'Send me marketing emails' }], buttons: ['Create account'], text: 'Create account. By signing up you agree to our Terms and agree to receive marketing emails if you tick the box.' }] }), want: 'pass' },
  { id: 'eu-marketing-consent', name: 'Plain newsletter form', evidence: site({ forms: [{ action: '/newsletter', method: 'post', inputs: [{ tag: 'input', type: 'email', name: 'email', autocomplete: 'email', required: true, checked: false, label: 'Email' }], buttons: ['Subscribe'], text: 'Get our newsletter.' }] }), want: 'pass' },
  // UGC report
  { id: 'eu-ugc-report-function', name: 'Comments with no report control', evidence: site({ forms: [commentForm] }), want: 'warn' },
  { id: 'eu-ugc-report-function', name: 'Comments with a "Report" button', evidence: site({ forms: [commentForm], links: withLinks(link('Report')) }), want: 'pass' },
  { id: 'eu-ugc-report-function', name: 'Contact form textarea is not user content', evidence: site({ forms: [{ action: '/contact', method: 'post', inputs: [{ tag: 'textarea', type: '', name: 'message', autocomplete: '', required: true, checked: false, label: 'Message' }], buttons: ['Send'], text: 'Contact us' }] }), want: 'pass' },
  // UGC terms
  { id: 'eu-ugc-terms', name: 'Forum whose terms are silent on moderation', evidence: site({ links: withLinks(link('Forum', 'https://shop.example/forum')), pages: [page('terms', 'Terms. Pay on time. Be nice.')] }), want: 'warn' },
  { id: 'eu-ugc-terms', name: 'Forum with full content terms', evidence: site({ links: withLinks(link('Forum', 'https://shop.example/forum')), pages: [page('terms', 'We moderate posts and remove illegal content. We may suspend your account. You can appeal any decision. Report copyright infringement to legal@shop.example.')] }), want: 'pass' },
  // DSA contact
  { id: 'eu-dsa-contact-point', name: 'Reviews site with no DSA contact point', evidence: site({ links: withLinks(link('Write a review', 'https://shop.example/review')) }), want: 'warn' },
  { id: 'eu-dsa-contact-point', name: 'Reviews site names its DSA contact point', evidence: site({ links: withLinks(link('Write a review', 'https://shop.example/review')), pages: [page('terms', 'Digital Services Act single point of contact: dsa@shop.example (English, German).')] }), want: 'pass' },
  { id: 'eu-dsa-contact-point', name: 'No user content', evidence: site(), want: 'pass' },
  // Marketplace
  { id: 'eu-marketplace-disclosures', name: 'Marketplace with no trader or ranking info', evidence: site({ links: withLinks(link('Become a seller', 'https://shop.example/sell')) }), want: 'warn' },
  { id: 'eu-marketplace-disclosures', name: 'Marketplace explains traders and ranking', evidence: site({ links: withLinks(link('Become a seller', 'https://shop.example/sell')), pageText: 'Each listing shows whether the seller is a trader or a private individual. Ranking factors: relevance and sales.' }), want: 'pass' },
  // Adult
  { id: 'eu-uk-adult-age-assurance', name: 'Adult site with an "I am over 18" button', evidence: site({ pageText: 'Free adult videos. NSFW.', links: withLinks(link('I am over 18')) }), want: 'warn' },
  { id: 'eu-uk-adult-age-assurance', name: 'Adult site with Yoti age checks', evidence: site({ pageText: 'Free adult videos.', requests: [req('https://api.yoti.com/age?x=1')] }), want: 'pass' },
  { id: 'eu-uk-adult-age-assurance', name: 'Shoe shop selling "nude heels"', evidence: site({ pageText: 'Nude heels and explicit colour choices.' }), want: 'pass' },
  // Children's code
  { id: 'eu-uk-childrens-code', name: 'Kids learning app with sign-up', evidence: site({ pageText: 'Fun maths for kids. Homework help for ages 7-11.', links: withLinks(link('Sign up', 'https://shop.example/signup')) }), want: 'manual' },
  { id: 'eu-uk-childrens-code', name: 'Clothes shop with a Kids section, no accounts', evidence: site({ pageText: 'Women. Men. Kids. New in for kids.' }), want: 'pass' },
  // Prize draw
  { id: 'eu-uk-prize-draw', name: 'UK draw needing a purchase', evidence: uk({ pageText: 'Win a car! Tickets from £2.99 per entry. Prize draw closes Friday.' }), want: 'warn' },
  { id: 'eu-uk-prize-draw', name: 'UK draw with free postal entry', evidence: uk({ pageText: 'Win a car! Tickets from £2.99 per entry. Free postal entry route available.' }), want: 'pass' },
  { id: 'eu-uk-prize-draw', name: 'SaaS copy "win more customers" is not a draw', evidence: uk({ pageText: 'Win more customers. Plans from £9.' }), want: 'pass' },
  // Finprom
  { id: 'eu-uk-finprom', name: 'UK crypto staking promotion with no warning', evidence: uk({ pageText: 'Earn up to 12% APY with staking rewards. Prices in £.' }), want: 'warn' },
  { id: 'eu-uk-finprom', name: 'UK crypto promotion with the FCA warning', evidence: uk({ pageText: "Buy bitcoin from £10. Don't invest unless you're prepared to lose all the money you invest." }), want: 'pass' },
  // Medical
  { id: 'eu-medical-device-claims', name: 'App says it detects skin cancer', evidence: site({ pageText: 'Our AI detects skin cancer from a photo in seconds.' }), want: 'warn' },
  { id: 'eu-medical-device-claims', name: 'CE-marked device', evidence: site({ pageText: 'Our app detects atrial fibrillation. CE-marked Class IIa medical device.' }), want: 'pass' },
  { id: 'eu-medical-device-claims', name: 'Uptime monitoring is not medical', evidence: site({ pageText: 'We monitor your servers and detect outages.' }), want: 'pass' },
  // Accessibility statement content
  { id: 'eu-accessibility-statement-content', name: 'Statement with only a promise', evidence: site({ pages: [page('accessibility', 'Accessibility. We care about everyone and try our best.')] }), want: 'warn' },
  { id: 'eu-accessibility-statement-content', name: 'Full statement', evidence: site({ pages: [page('accessibility', 'This site aims to meet WCAG 2.2 AA. Known issues: some PDFs are not accessible. Report a barrier to access@shop.example. Last reviewed 1 June 2026. If unhappy, contact the enforcement authority.')] }), want: 'pass' },
  { id: 'eu-accessibility-statement-content', name: 'No statement page', evidence: site(), want: 'pass' },
];
