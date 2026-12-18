// Cases for checks/site-legal-us.mjs. Each check has a passing case, a failing case, and for pattern
// checks at least one realistic look-alike that must not raise an alarm.
import { site, page } from './build.mjs';

const H = 'shop.example';
const req = (url, type = 'image') => ({ url, host: new URL(url).hostname, type });
const META = req('https://www.facebook.com/tr/?id=123&ev=PageView&dl=https%3A%2F%2Fshop.example%2F');
const form = (inputs, buttons = [], text = '') => ({ action: '/submit', method: 'post', inputs: inputs.map((i) => ({ tag: 'input', type: 'text', name: '', autocomplete: '', required: false, checked: false, label: '', ...i })), buttons, text });
const policy = (text) => ({ url: `https://${H}/privacy`, offsite: false, status: 200, title: 'Privacy policy', text: `Privacy policy. ${text} ${'This policy explains how we handle personal data. '.repeat(5)}` });
const daysAgo = (n) => new Date(Date.now() - n * 864e5).toLocaleDateString('en-US', { month: 'long', day: 'numeric', year: 'numeric' });
const links = (...extra) => [...site().links, ...extra];
const shop = { platform: 'Shopify' };

export const cases = [
  // us-pixel-form-data
  { id: 'us-pixel-form-data', name: 'no pixels', evidence: site(), want: 'pass' },
  { id: 'us-pixel-form-data', name: 'plain email in a pixel URL', evidence: site({ requests: [req('https://www.facebook.com/tr/?id=1&ev=Lead&dl=https%3A%2F%2Fshop.example%2Fthanks%3Femail%3Djane%2540mail.com')] }), want: 'fail' },
  { id: 'us-pixel-form-data', name: 'hashed ud[em] in Meta request', evidence: site({ requests: [req(`https://www.facebook.com/tr/?id=1&ev=Lead&ud[em]=${'a'.repeat(64)}`)] }), want: 'warn' },
  { id: 'us-pixel-form-data', name: 'Meta automatic advanced matching on', evidence: site({ requests: [META], scripts: [{ url: 'https://connect.facebook.net/signals/config/123?v=2', host: 'connect.facebook.net', firstParty: false, text: 'config.set("123", "automaticMatching", {"selectedMatchKeys":["em","ph","fn"]});' }] }), want: 'warn' },
  { id: 'us-pixel-form-data', name: 'Meta config with empty match keys (look-alike)', evidence: site({ requests: [META], scripts: [{ url: 'https://connect.facebook.net/signals/config/123?v=2', host: 'connect.facebook.net', firstParty: false, text: 'config.set("123", "automaticMatching", {"selectedMatchKeys":[]});' }] }), want: 'pass' },
  { id: 'us-pixel-form-data', name: 'pixel plus email form, nothing observed', evidence: site({ requests: [META], forms: [form([{ type: 'email', name: 'email' }], ['Subscribe'])] }), want: 'manual' },
  { id: 'us-pixel-form-data', name: 'support email in page title is not in a tracker request', evidence: site({ requests: [META, req('https://cdn.example.net/img.png?contact=help@shop.example')] }), want: 'pass' },

  // us-clickwrap
  { id: 'us-clickwrap', name: 'no forms', evidence: site(), want: 'pass' },
  { id: 'us-clickwrap', name: 'sign-up with no agreement', evidence: site({ forms: [form([{ type: 'email' }, { type: 'password', autocomplete: 'new-password' }], ['Create account'], 'Create your account')] }), want: 'warn' },
  { id: 'us-clickwrap', name: 'sign-up with "By creating an account you agree"', evidence: site({ forms: [form([{ type: 'email' }, { type: 'password', autocomplete: 'new-password' }], ['Create account'], 'By creating an account, you agree to our Terms of Service and Privacy Policy.')] }), want: 'pass' },
  { id: 'us-clickwrap', name: 'login form is not a sign-up (look-alike)', evidence: site({ forms: [form([{ type: 'email' }, { type: 'password', autocomplete: 'current-password' }], ['Log in'], 'Log in. New here? Sign up')] }), want: 'pass' },
  { id: 'us-clickwrap', name: 'newsletter form is not a contract', evidence: site({ forms: [form([{ type: 'email' }], ['Subscribe'], 'Get our newsletter')] }), want: 'pass' },

  // us-policy-contradicts-tracking
  { id: 'us-policy-contradicts-tracking', name: 'says no selling, ad pixels load', evidence: site({ requests: [META], privacyPolicy: policy('We do not sell your personal information.') }), want: 'warn' },
  { id: 'us-policy-contradicts-tracking', name: 'says no selling but discloses targeted ads (look-alike)', evidence: site({ requests: [META], privacyPolicy: policy('We do not sell your personal information for money. We share data with partners for targeted advertising; use Do Not Sell or Share to opt out.') }), want: 'pass' },
  { id: 'us-policy-contradicts-tracking', name: 'says no selling, no pixels', evidence: site({ privacyPolicy: policy('We do not sell your personal information.') }), want: 'pass' },
  { id: 'us-policy-contradicts-tracking', name: 'says no third-party cookies, third-party cookie set', evidence: site({ requests: [META], cookies: [{ name: '_fbp', domain: '.facebook.com', ocd: null }], privacyPolicy: policy('We do not use third-party cookies.') }), want: 'warn' },

  // us-privacy-policy-us-topics
  { id: 'us-privacy-policy-us-topics', name: 'all topics', evidence: site({ privacyPolicy: policy('We respond to Do Not Track and Global Privacy Control signals. We retain data for 2 years. Email privacy@shop.example to make a request.') }), want: 'pass' },
  { id: 'us-privacy-policy-us-topics', name: 'missing topics', evidence: site(), want: 'warn' },

  // us-privacy-policy-date
  { id: 'us-privacy-policy-date', name: 'updated recently', evidence: site({ privacyPolicy: policy(`Last updated: ${daysAgo(30)}.`) }), want: 'pass' },
  { id: 'us-privacy-policy-date', name: 'updated 3 years ago', evidence: site({ privacyPolicy: policy(`Last updated: ${daysAgo(1100)}.`) }), want: 'warn' },
  { id: 'us-privacy-policy-date', name: 'no date at all', evidence: site({ privacyPolicy: policy('We may update this policy from time to time.') }), want: 'warn' },
  { id: 'us-privacy-policy-date', name: 'ISO date recent, older date also mentioned', evidence: site({ privacyPolicy: policy(`Effective date: 2019-01-01. Last updated: ${new Date(Date.now() - 10 * 864e5).toISOString().slice(0, 10)}`) }), want: 'pass' },

  // us-opt-out-flow
  { id: 'us-opt-out-flow', name: 'opt-out link to a page', evidence: site({ links: links({ text: 'Your Privacy Choices', href: `https://${H}/privacy-choices` }) }), want: 'pass' },
  { id: 'us-opt-out-flow', name: 'opt-out link is mailto', evidence: site({ links: links({ text: 'Do Not Sell or Share My Personal Information', href: 'mailto:privacy@shop.example' }) }), want: 'warn' },
  { id: 'us-opt-out-flow', name: 'policy asks for ID to opt out', evidence: site({ privacyPolicy: policy('To opt out of the sale of your data, send a copy of your government-issued ID.') }), want: 'warn' },
  { id: 'us-opt-out-flow', name: 'ID required only for access requests (look-alike)', evidence: site({ privacyPolicy: policy('For access and deletion requests we verify identity. You can opt out with the toggle on our choices page.') }), want: 'pass' },

  // health
  { id: 'us-health-ad-pixels', name: 'not health', evidence: site({ requests: [META] }), want: 'pass' },
  { id: 'us-health-ad-pixels', name: 'therapy site with Meta pixel', evidence: site({ title: 'Online therapy', pageText: 'Talk to a licensed therapist about anxiety and depression.', requests: [META] }), want: 'warn' },
  { id: 'us-health-ad-pixels', name: 'one passing health word is not a health site (look-alike)', evidence: site({ pageText: 'Our shoes help with anxiety-free mornings. Shop now.', requests: [META] }), want: 'pass' },
  { id: 'us-health-data-policy', name: 'health site with policy link', evidence: site({ title: 'Online therapy', pageText: 'Talk to a licensed therapist about anxiety.', links: links({ text: 'Consumer Health Data Privacy Policy', href: `https://${H}/chd` }) }), want: 'pass' },
  { id: 'us-health-data-policy', name: 'health site without policy link', evidence: site({ title: 'Fertility clinic', pageText: 'IVF and fertility care for patients.' }), want: 'warn' },

  // us-ai-chat-disclosure
  { id: 'us-ai-chat-disclosure', name: 'no chat', evidence: site(), want: 'pass' },
  { id: 'us-ai-chat-disclosure', name: 'AI chat vendor, no disclosure', evidence: site({ requests: [req('https://www.chatbase.co/embed.min.js', 'script')] }), want: 'warn' },
  { id: 'us-ai-chat-disclosure', name: 'AI chat vendor, disclosed', evidence: site({ requests: [req('https://www.chatbase.co/embed.min.js', 'script')], pageText: 'Ask our AI assistant anything.' }), want: 'pass' },
  { id: 'us-ai-chat-disclosure', name: 'human live chat unknown', evidence: site({ requests: [req('https://widget.intercom.io/widget/abc', 'script')] }), want: 'manual' },
  { id: 'us-ai-chat-disclosure', name: '"robots" in page is not a disclosure', evidence: site({ requests: [req('https://www.chatbase.co/embed.min.js', 'script')], pageText: 'We build robots for warehouses.' }), want: 'warn' },

  // us-hidden-fees
  { id: 'us-hidden-fees', name: 'no fees', evidence: site(), want: 'pass' },
  { id: 'us-hidden-fees', name: 'service fee added at checkout', evidence: site({ pageText: 'Tickets from $40. A $6 service fee is added at checkout.' }), want: 'warn' },
  { id: 'us-hidden-fees', name: '"no processing fees" (look-alike)', evidence: site({ pageText: 'No processing fees, ever. Price shown is the price you pay, plus tax.' }), want: 'pass' },

  // us-auto-renewal-terms
  { id: 'us-auto-renewal-terms', name: 'not a subscription', evidence: site(), want: 'pass' },
  { id: 'us-auto-renewal-terms', name: 'monthly price, no renewal wording', evidence: site({ pages: [page('pricing', 'Pro $19/month. Start your free trial.')] }), want: 'warn' },
  { id: 'us-auto-renewal-terms', name: 'monthly price, renews and cancel anytime', evidence: site({ pages: [page('pricing', 'Pro $19/month. Renews automatically. Cancel anytime.')] }), want: 'pass' },

  // us-cancel-online
  { id: 'us-cancel-online', name: 'cancel online', evidence: site({ pages: [page('pricing', 'Pro $19/month. Cancel anytime in your account settings.')] }), want: 'pass' },
  { id: 'us-cancel-online', name: 'cancel by email only', evidence: site({ pages: [page('pricing', 'Pro $19/month.'), page('terms', 'To cancel your subscription, email support@shop.example at least 7 days before renewal.')] }), want: 'warn' },
  { id: 'us-cancel-online', name: 'no subscription', evidence: site({ pages: [page('terms', 'To cancel an order, email us.')] }), want: 'pass' },

  // us-refund-policy
  { id: 'us-refund-policy', name: 'does not sell', evidence: site(), want: 'pass' },
  { id: 'us-refund-policy', name: 'shop without refund policy', evidence: site({ ...shop }), want: 'warn' },
  { id: 'us-refund-policy', name: 'shop with refund page', evidence: site({ ...shop, pages: [page('refund', 'Returns accepted within 30 days.')] }), want: 'pass' },

  // us-sms-consent
  { id: 'us-sms-consent', name: 'contact form with phone, no SMS (look-alike)', evidence: site({ forms: [form([{ type: 'tel', name: 'phone' }], ['Send'], 'Contact us')] }), want: 'pass' },
  { id: 'us-sms-consent', name: 'SMS sign-up without wording', evidence: site({ forms: [form([{ type: 'tel', name: 'phone' }], ['Join'], 'Get 10% off with SMS alerts')] }), want: 'warn' },
  { id: 'us-sms-consent', name: 'SMS sign-up with full wording', evidence: site({ forms: [form([{ type: 'tel', name: 'phone' }], ['Join'], 'By submitting, you agree to receive recurring automated marketing texts. Consent is not a condition of purchase. Msg & data rates may apply. Reply STOP to cancel.')] }), want: 'pass' },

  // us-prechecked-consent
  { id: 'us-prechecked-consent', name: 'unticked boxes', evidence: site({ forms: [form([{ type: 'checkbox', label: 'Email me offers' }])] }), want: 'pass' },
  { id: 'us-prechecked-consent', name: 'pre-ticked marketing box', evidence: site({ forms: [form([{ type: 'checkbox', checked: true, label: 'Email me news and special offers' }])] }), want: 'fail' },
  { id: 'us-prechecked-consent', name: 'pre-ticked "remember me" (look-alike)', evidence: site({ forms: [form([{ type: 'checkbox', checked: true, label: 'Remember me' }])] }), want: 'pass' },
  { id: 'us-prechecked-consent', name: 'banner "by continuing" for EU', regions: ['EU'], evidence: site({ banner: { found: true, text: 'By continuing to use this site you accept cookies.', buttons: ['OK'] } }), want: 'warn' },
  { id: 'us-prechecked-consent', name: 'banner "by continuing" US only', regions: ['US'], evidence: site({ banner: { found: true, text: 'By continuing to use this site you accept cookies.', buttons: ['OK'] } }), want: 'pass' },

  // us-affiliate-disclosure
  { id: 'us-affiliate-disclosure', name: 'no affiliate links', evidence: site(), want: 'pass' },
  { id: 'us-affiliate-disclosure', name: 'Amazon tag link, no disclosure', evidence: site({ links: links({ text: 'Buy on Amazon', href: 'https://www.amazon.com/dp/B0123?tag=mysite-20' }) }), want: 'warn' },
  { id: 'us-affiliate-disclosure', name: 'Amazon link without a tag (look-alike)', evidence: site({ links: links({ text: 'Our Amazon store', href: 'https://www.amazon.com/stores/shop' }) }), want: 'pass' },
  { id: 'us-affiliate-disclosure', name: 'disclosed', evidence: site({ pageText: 'As an Amazon Associate we earn from qualifying purchases.', links: links({ text: 'Buy', href: 'https://amzn.to/3abc' }) }), want: 'pass' },

  // us-fake-urgency
  { id: 'us-fake-urgency', name: 'none', evidence: site(), want: 'pass' },
  { id: 'us-fake-urgency', name: 'random viewer count in code', evidence: site({ html: '<script>var viewers = Math.floor(Math.random() * 20) + 5;</script>' }), want: 'warn' },
  { id: 'us-fake-urgency', name: 'countdown wording', evidence: site({ pageText: 'Sale ends in 02:14:55. Only 3 left in stock!' }), want: 'manual' },
  { id: 'us-fake-urgency', name: 'Math.random in a slider animation (look-alike)', evidence: site({ html: '<script>el.style.left = Math.random() * 100 + "px";</script>' }), want: 'pass' },

  // us-risky-claims
  { id: 'us-risky-claims', name: 'plain copy', evidence: site(), want: 'pass' },
  { id: 'us-risky-claims', name: 'HIPAA claim', evidence: site({ pageText: 'Our app is fully HIPAA compliant.' }), want: 'warn' },
  { id: 'us-risky-claims', name: 'cures anxiety', evidence: site({ pageText: 'Our gummies cure anxiety naturally.' }), want: 'warn' },
  { id: 'us-risky-claims', name: '#1 claim only', evidence: site({ pageText: 'The #1 planner for teams.' }), want: 'manual' },
  { id: 'us-risky-claims', name: 'money-back promise is not a results claim (look-alike)', evidence: site({ pageText: '30-day money-back guarantee on every order.' }), want: 'pass' },

  // us-green-claims
  { id: 'us-green-claims', name: 'none', evidence: site(), want: 'pass' },
  { id: 'us-green-claims', name: 'carbon neutral', evidence: site({ pageText: 'Every order is carbon neutral.' }), want: 'warn' },
  { id: 'us-green-claims', name: 'eco-friendly, US only', regions: ['US'], evidence: site({ pageText: 'Eco-friendly packaging.' }), want: 'manual' },
  { id: 'us-green-claims', name: 'green as a colour (look-alike)', evidence: site({ pageText: 'Available in forest green and navy.' }), want: 'pass' },

  // us-accessibility-claims
  { id: 'us-accessibility-claims', name: 'none', evidence: site(), want: 'pass' },
  { id: 'us-accessibility-claims', name: 'ADA claim with serious failures', evidence: site({ pageText: 'This website is ADA compliant.', axe: { pagesScanned: [], violations: [{ impact: 'serious', help: 'Images need alt text', nodes: 3, helpUrl: '' }] } }), want: 'fail' },
  { id: 'us-accessibility-claims', name: 'overlay widget', evidence: site({ requests: [req('https://acsbapp.com/apps/app/dist/js/app.js', 'script')] }), want: 'warn' },
  { id: 'us-accessibility-claims', name: 'claim, no automated failures', evidence: site({ pageText: 'Fully accessible to everyone.' }), want: 'manual' },

  // us-review-widgets
  { id: 'us-review-widgets', name: 'none', evidence: site(), want: 'pass' },
  { id: 'us-review-widgets', name: 'Judge.me widget', evidence: site({ requests: [req('https://cdn.judge.me/widget.js', 'script')] }), want: 'manual' },

  // us-business-contact
  { id: 'us-business-contact', name: 'does not sell', evidence: site(), want: 'pass' },
  { id: 'us-business-contact', name: 'shop with no address or contact', evidence: site({ ...shop }), want: 'warn' },
  { id: 'us-business-contact', name: 'shop with address and email', evidence: site({ ...shop, pages: [page('contact', 'Shop Inc, 123 Main Street, Austin TX 78701. hello@shop.example')] }), want: 'pass' },

  // us-coppa-signals
  { id: 'us-coppa-signals', name: 'not for kids', evidence: site(), want: 'pass' },
  { id: 'us-coppa-signals', name: 'kids games with pixels', evidence: site({ pageText: 'Fun games for kids! Math for kindergarten and grade 2.', requests: [META] }), want: 'manual' },
  { id: 'us-coppa-signals', name: 'one mention of toddlers (look-alike)', evidence: site({ pageText: 'Strollers for parents of toddlers.' }), want: 'pass' },

  // us-embeds-before-consent
  { id: 'us-embeds-before-consent', name: 'no embeds', evidence: site(), want: 'pass' },
  { id: 'us-embeds-before-consent', name: 'YouTube and Maps before consent (EU)', regions: ['EU'], evidence: site({ requests: [req('https://www.youtube.com/embed/abc', 'sub_frame'), req('https://maps.googleapis.com/maps/api/js', 'script')] }), want: 'warn' },
  { id: 'us-embeds-before-consent', name: 'YouTube nocookie (look-alike)', regions: ['EU'], evidence: site({ requests: [req('https://www.youtube-nocookie.com/embed/abc', 'sub_frame')] }), want: 'pass' },
  { id: 'us-embeds-before-consent', name: 'Maps only, US scan', regions: ['US'], evidence: site({ requests: [req('https://maps.googleapis.com/maps/api/js', 'script')] }), want: 'pass' },
  { id: 'us-embeds-before-consent', name: 'YouTube, US scan', regions: ['US'], evidence: site({ requests: [req('https://www.youtube.com/embed/abc', 'sub_frame')] }), want: 'manual' },

  // us-font-cdn-requests
  { id: 'us-font-cdn-requests', name: 'self-hosted', evidence: site(), want: 'pass' },
  { id: 'us-font-cdn-requests', name: 'Google Fonts', evidence: site({ requests: [req('https://fonts.googleapis.com/css2?family=Inter', 'stylesheet'), req('https://fonts.gstatic.com/s/inter/v1.woff2', 'font')] }), want: 'warn' },
  { id: 'us-font-cdn-requests', name: 'Bunny Fonts (look-alike)', evidence: site({ requests: [req('https://fonts.bunny.net/css?family=inter', 'stylesheet')] }), want: 'pass' },

  // us-unlicensed-media
  { id: 'us-unlicensed-media', name: 'nothing', evidence: site(), want: 'pass' },
  { id: 'us-unlicensed-media', name: 'Shutterstock preview hotlinked', evidence: site({ html: '<img src="https://image.shutterstock.com/image-photo/team-260nw-123456789.jpg">' }), want: 'warn' },
  { id: 'us-unlicensed-media', name: 'self-hosted Gotham', evidence: site({ html: '<style>@font-face { font-family: "Gotham"; src: url(/fonts/gotham.woff2); }</style>' }), want: 'manual' },
  { id: 'us-unlicensed-media', name: 'Helvetica Neue in a system font stack (look-alike)', evidence: site({ html: '<style>body { font-family: "Helvetica Neue", Arial, sans-serif; }</style>' }), want: 'pass' },

  // us-sweepstakes-rules
  { id: 'us-sweepstakes-rules', name: 'none', evidence: site(), want: 'pass' },
  { id: 'us-sweepstakes-rules', name: 'giveaway without rules', evidence: site({ pageText: 'Enter to win a free bike! Buy any item to enter.' }), want: 'warn' },
  { id: 'us-sweepstakes-rules', name: 'giveaway with rules', evidence: site({ pageText: 'Enter to win a free bike! No purchase necessary. See Official Rules.' }), want: 'pass' },

  // us-gift-card-terms
  { id: 'us-gift-card-terms', name: 'gift cards never expire (look-alike)', evidence: site({ pageText: 'Gift cards never expire.' }), want: 'pass' },
  { id: 'us-gift-card-terms', name: 'gift cards expire in 12 months', evidence: site({ pages: [page('terms', 'Gift cards expire 12 months after purchase.')] }), want: 'warn' },

  // us-terms-non-disparagement
  { id: 'us-terms-non-disparagement', name: 'no terms page', evidence: site(), want: 'pass' },
  { id: 'us-terms-non-disparagement', name: 'review gag clause', evidence: site({ pages: [page('terms', 'Customers agree not to post negative reviews of the Company. A $500 fee applies to negative reviews.')] }), want: 'warn' },
  { id: 'us-terms-non-disparagement', name: 'bans defamation only (look-alike)', evidence: site({ pages: [page('terms', 'You agree not to post defamatory or unlawful content.')] }), want: 'pass' },

  // us-terms-mass-arbitration
  { id: 'us-terms-mass-arbitration', name: 'no arbitration', evidence: site({ pages: [page('terms', 'These terms are governed by Texas law.')] }), want: 'pass' },
  { id: 'us-terms-mass-arbitration', name: 'arbitration and class waiver, no mass clause', evidence: site({ pages: [page('terms', 'Disputes go to binding arbitration. You waive any class action.')] }), want: 'manual' },
  { id: 'us-terms-mass-arbitration', name: 'with bellwether clause', evidence: site({ pages: [page('terms', 'Disputes go to binding arbitration. You waive any class action. Mass arbitration: bellwether proceedings apply.')] }), want: 'pass' },

  // us-template-placeholders
  { id: 'us-template-placeholders', name: 'filled in', evidence: site(), want: 'pass' },
  { id: 'us-template-placeholders', name: '[Company Name] left in policy', evidence: site({ privacyPolicy: policy('[Company Name] collects your data.') }), want: 'fail' },
  { id: 'us-template-placeholders', name: 'square brackets in normal prose (look-alike)', evidence: site({ privacyPolicy: policy('Cookies [see the table below] help us remember you.') }), want: 'pass' },

  // us-dmca-agent
  { id: 'us-dmca-agent', name: 'no user content', evidence: site(), want: 'pass' },
  { id: 'us-dmca-agent', name: 'upload field, no DMCA terms', evidence: site({ forms: [form([{ type: 'file', name: 'photo' }], ['Upload'])], pages: [page('terms', 'Be nice.')] }), want: 'manual' },
  { id: 'us-dmca-agent', name: 'upload field with DMCA terms', evidence: site({ forms: [form([{ type: 'file', name: 'photo' }], ['Upload'])], pages: [page('terms', 'Our DMCA designated agent is ... We terminate repeat infringers.')] }), want: 'pass' },

  // us-sensitive-form-fields
  { id: 'us-sensitive-form-fields', name: 'ordinary form', evidence: site({ forms: [form([{ type: 'email', name: 'email' }])] }), want: 'pass' },
  { id: 'us-sensitive-form-fields', name: 'medical history field without consent', evidence: site({ forms: [form([{ name: 'medical_history', label: 'Medical history' }])] }), want: 'warn' },
  { id: 'us-sensitive-form-fields', name: 'with consent checkbox', evidence: site({ forms: [form([{ name: 'medical_history', label: 'Medical history' }, { type: 'checkbox', label: 'I consent to the use of my health information' }])] }), want: 'pass' },

  // us-financial-incentive
  { id: 'us-financial-incentive', name: 'plain newsletter', evidence: site({ forms: [form([{ type: 'email' }], ['Subscribe'], 'Get our newsletter')] }), want: 'pass' },
  { id: 'us-financial-incentive', name: '10% off for email, no notice', evidence: site({ forms: [form([{ type: 'email' }], ['Get my code'], 'Get 10% off your first order')] }), want: 'warn' },
  { id: 'us-financial-incentive', name: 'with notice in policy', evidence: site({ forms: [form([{ type: 'email' }], ['Get my code'], 'Get 10% off your first order')], privacyPolicy: policy('Notice of Financial Incentive: ...') }), want: 'pass' },

  // us-biometric-policy
  { id: 'us-biometric-policy', name: 'none', evidence: site(), want: 'pass' },
  { id: 'us-biometric-policy', name: 'virtual try-on without biometric policy', evidence: site({ pageText: 'Try frames with our virtual try-on.' }), want: 'warn' },
  { id: 'us-biometric-policy', name: 'policy covers biometrics', evidence: site({ pageText: 'Try frames with our virtual try-on.', privacyPolicy: policy('Biometric data is deleted after each session.') }), want: 'pass' },

  // us-adult-age-verification
  { id: 'us-adult-age-verification', name: 'not adult', evidence: site(), want: 'pass' },
  { id: 'us-adult-age-verification', name: 'adult site', evidence: site({ pageText: 'Explicit videos and adult content. NSFW.' }), want: 'manual' },

  // us-age-restricted-goods
  { id: 'us-age-restricted-goods', name: 'ordinary shop', evidence: site({ ...shop }), want: 'pass' },
  { id: 'us-age-restricted-goods', name: 'vape shop without age gate', evidence: site({ ...shop, pageText: 'Disposable vapes and e-liquids, nicotine salts.' }), want: 'warn' },
  { id: 'us-age-restricted-goods', name: 'vape shop with age gate', evidence: site({ ...shop, pageText: 'Disposable vapes and e-liquids. You must be 21+ to enter. Verify your age.' }), want: 'pass' },
  { id: 'us-age-restricted-goods', name: 'blog mentioning tobacco, not selling (look-alike)', evidence: site({ pageText: 'History of tobacco and cigars in Cuba.' }), want: 'pass' },

  // us-confirmshaming
  { id: 'us-confirmshaming', name: 'neutral decline', evidence: site({ links: links({ text: 'No thanks', href: null }) }), want: 'pass' },
  { id: 'us-confirmshaming', name: 'shaming decline', evidence: site({ links: links({ text: "No thanks, I don't want to save money", href: null }) }), want: 'warn' },

  // us-reference-pricing
  { id: 'us-reference-pricing', name: 'no was prices', evidence: site(), want: 'pass' },
  { id: 'us-reference-pricing', name: 'crossed-out price', evidence: site({ html: '<p><s><span>$120</span></s> $60</p>' }), want: 'manual' },
];
