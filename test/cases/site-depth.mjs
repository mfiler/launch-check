// Cases for checks/site-depth.mjs.
import { keyboard, site } from './build.mjs';

const steps = (n, more = {}) => Array.from({ length: n }, (_, id) => ({ id, tag: 'a', text: `Link ${id}`, role: '', href: '', inViewport: true, inDialog: false, inNav: id < 2, indicator: true, ...more }));
const kb = (over) => site({ keyboard: keyboard(over) });
const layer = (toggles, text = 'We use cookies. Choose which categories to allow.') => site({ banner: { found: true, text: 'We use cookies', buttons: ['Accept all', 'Manage preferences'] }, consentLayer: { opened: true, control: 'Manage preferences', url: 'https://shop.example/', text, toggles } });
const toggle = (label, checked, more = {}) => ({ label, checked, disabled: false, legitimateInterest: false, ...more });
const base = site();
const transport = (over) => site({ transport: { ...base.transport, ...over } });
const tls = (over) => transport({ tls: { ...base.transport.tls, ...over } });
const days = (n) => new Date(Date.now() + n * 86400000).toISOString();
const dns = (over) => site({ dns: { ...base.dns, ...over } });

export const cases = [
  // focus visible
  { id: 'deep-keyboard-focus-visible', name: 'every element changes when focused', evidence: site(), want: 'pass' },
  { id: 'deep-keyboard-focus-visible', name: 'false alarm: an iframe with no indicator of its own is ignored', evidence: kb({ steps: [...steps(3), { id: 3, tag: 'iframe', text: '', role: '', href: '', inViewport: true, inDialog: false, inNav: false, indicator: false }] }), want: 'pass' },
  { id: 'deep-keyboard-focus-visible', name: 'outline removed site-wide', evidence: kb({ steps: steps(8, { indicator: false }) }), want: 'fail' },
  { id: 'deep-keyboard-focus-visible', name: 'one control without a focus style', evidence: kb({ steps: [...steps(6), { ...steps(1, { indicator: false })[0], id: 6, text: 'Search' }] }), want: 'warn' },
  { id: 'deep-keyboard-focus-visible', name: 'focus lands on an off-screen menu', evidence: kb({ steps: [...steps(5), { ...steps(1)[0], id: 5, inViewport: false, text: 'Hidden menu link' }] }), want: 'warn' },
  { id: 'deep-keyboard-focus-visible', name: 'walk did not run', evidence: site({ keyboard: { tested: false, error: 'timeout' } }), want: 'manual' },

  // traps
  { id: 'deep-keyboard-no-trap', name: 'focus wraps around the page', evidence: site(), want: 'pass' },
  { id: 'deep-keyboard-no-trap', name: 'false alarm: a cookie dialog holding focus is a modal, not a trap', evidence: kb({ outcome: 'dialog', steps: steps(3, { inDialog: true }) }), want: 'pass' },
  { id: 'deep-keyboard-no-trap', name: 'focus stuck on a widget', evidence: kb({ outcome: 'trap', trap: { tag: 'div', text: 'Editor', cycle: false } }), want: 'fail' },
  { id: 'deep-keyboard-no-trap', name: 'focus cycles in a menu outside any dialog', evidence: kb({ outcome: 'cycle', trap: { tag: 'a', text: 'Shoes', cycle: true } }), want: 'fail' },
  { id: 'deep-keyboard-no-trap', name: 'focus stays in an embedded frame', evidence: kb({ outcome: 'frame' }), want: 'manual' },

  // skip link
  { id: 'deep-keyboard-skip-link', name: 'skip link with a target', evidence: site(), want: 'pass' },
  { id: 'deep-keyboard-skip-link', name: 'false alarm: no skip link but only two header stops', evidence: kb({ skipLink: null, steps: steps(6) }), want: 'pass' },
  { id: 'deep-keyboard-skip-link', name: 'no skip link and a long header', evidence: kb({ skipLink: null, steps: steps(12, { inNav: true }).concat({ ...steps(1)[0], id: 12, inNav: false }) }), want: 'warn' },
  { id: 'deep-keyboard-skip-link', name: 'false alarm: a skip button moves focus in script', evidence: kb({ skipLink: { text: 'Skip to Content', href: null, targetExists: null } }), want: 'pass' },
  { id: 'deep-keyboard-skip-link', name: 'skip link points nowhere', evidence: kb({ skipLink: { text: 'Skip to content', href: '#content', targetExists: false } }), want: 'warn' },

  // navigation
  { id: 'deep-keyboard-nav-reachable', name: 'menu reached', evidence: site(), want: 'pass' },
  { id: 'deep-keyboard-nav-reachable', name: 'false alarm: no header menu at all', evidence: kb({ nav: { present: false, reached: false, passed: false } }), want: 'pass' },
  { id: 'deep-keyboard-nav-reachable', name: 'focus skips the menu', evidence: kb({ nav: { present: true, reached: false, passed: true } }), want: 'fail' },
  { id: 'deep-keyboard-nav-reachable', name: 'false alarm: a sign-up pop-up frame held focus, so the menu is not judged', evidence: kb({ outcome: 'frame', steps: [{ id: 0, tag: 'iframe', text: 'Sign up for offers', role: '', href: '', inViewport: true, inDialog: false, inNav: false, indicator: false }], nav: { present: true, reached: false, passed: true } }), want: 'manual' },
  { id: 'deep-keyboard-nav-reachable', name: 'walk ended before the menu', evidence: kb({ outcome: 'limit', nav: { present: true, reached: false, passed: false } }), want: 'manual' },

  // unreached
  { id: 'deep-keyboard-unreached', name: 'everything reached', evidence: site(), want: 'pass' },
  { id: 'deep-keyboard-unreached', name: 'clickable div with role=button but no tabindex', evidence: kb({ unreached: [{ tag: 'div', role: 'button', text: 'Add to cart' }], unreachedCount: 1 }), want: 'warn' },
  { id: 'deep-keyboard-unreached', name: 'false alarm: cookie dialog held focus, so nothing is judged', evidence: kb({ outcome: 'dialog', unreached: [{ tag: 'a', role: '', text: 'Shop' }], unreachedCount: 1 }), want: 'manual' },

  // IBM Equal Access
  { id: 'deep-equal-access', name: 'nothing beyond axe', evidence: site({ equalAccess: { available: true, pagesScanned: ['https://shop.example/'], duplicates: 4, violations: [] } }), want: 'pass' },
  { id: 'deep-equal-access', name: 'new failures', evidence: site({ equalAccess: { available: true, pagesScanned: ['https://shop.example/'], duplicates: 0, violations: [{ ruleId: 'aria_eventhandler_role_valid', message: 'The <div> element with onclick has no valid ARIA role', count: 2, pages: ['https://shop.example/'], samples: ['<div onclick="go()">'] }] } }), want: 'warn' },
  { id: 'deep-equal-access', name: 'engine not installed', evidence: site({ equalAccess: { available: false, reason: 'not installed' } }), want: 'manual' },

  // pre-ticked consent
  { id: 'deep-consent-preticked', name: 'no banner', evidence: site(), want: 'pass' },
  { id: 'deep-consent-preticked', name: 'all non-essential off', evidence: layer([toggle('Strictly necessary', true, { disabled: true }), toggle('Analytics', false), toggle('Marketing', false)]), want: 'pass' },
  { id: 'deep-consent-preticked', name: 'false alarm: necessary switch on but not locked', evidence: layer([toggle('Strictly necessary cookies', true), toggle('Marketing', false)]), want: 'pass' },
  { id: 'deep-consent-preticked', name: 'analytics and marketing pre-ticked', evidence: layer([toggle('Strictly necessary', true, { disabled: true }), toggle('Analytics', true), toggle('Marketing', true)]), want: 'fail' },
  { id: 'deep-consent-preticked', name: 'US opt-out version of the banner', evidence: layer([toggle('Sale or sharing of personal information', true)], 'Your Privacy Choices. Do not sell or share my personal information.'), want: 'warn' },
  { id: 'deep-consent-preticked', name: 'settings control would not open', evidence: site({ consentLayer: { opened: false, control: 'Cookie settings', error: 'the control could not be clicked' } }), want: 'manual' },

  // legitimate interest
  { id: 'deep-consent-legit-interest', name: 'no legitimate-interest switches', evidence: layer([toggle('Marketing', false)]), want: 'pass' },
  { id: 'deep-consent-legit-interest', name: 'false alarm: legitimate interest only for security', evidence: layer([toggle('Ensure security, prevent fraud', true, { legitimateInterest: true })]), want: 'pass' },
  { id: 'deep-consent-legit-interest', name: 'personalised ads on legitimate interest', evidence: layer([toggle('Create profiles for personalised advertising', true, { legitimateInterest: true })]), want: 'warn' },

  // HTTPS redirect
  { id: 'deep-https-redirect', name: 'redirects to https', evidence: site(), want: 'pass' },
  { id: 'deep-https-redirect', name: 'false alarm: bare domain has no web server', evidence: transport({ redirect: { start: 'http://shop.example/', hops: [{ url: 'http://shop.example/', status: 0, error: 'ENOTFOUND' }], final: 'http://shop.example/', endsHttps: false, servesHttp: false, unreachable: true } }), want: 'pass' },
  { id: 'deep-https-redirect', name: 'serves plain http', evidence: transport({ redirect: { start: 'http://shop.example/', hops: [{ url: 'http://shop.example/', status: 200, location: null }], final: 'http://shop.example/', endsHttps: false, servesHttp: true, unreachable: false } }), want: 'fail' },
  { id: 'deep-https-redirect', name: 'redirect chain ends in an error over http', evidence: transport({ redirect: { start: 'http://shop.example/', hops: [{ url: 'http://shop.example/', status: 301, location: 'http://www.shop.example/' }, { url: 'http://www.shop.example/', status: 404, location: null }], final: 'http://www.shop.example/', endsHttps: false, servesHttp: false, unreachable: false } }), want: 'warn' },

  // TLS certificate
  { id: 'deep-tls-certificate', name: 'valid for 60 days', evidence: site(), want: 'pass' },
  { id: 'deep-tls-certificate', name: 'false alarm: 6-day certificate with 3 days left is normal', evidence: tls({ validFrom: days(-3), validTo: days(3) }), want: 'pass' },
  { id: 'deep-tls-certificate', name: '90-day certificate with 4 days left', evidence: tls({ validFrom: days(-86), validTo: days(4) }), want: 'warn' },
  { id: 'deep-tls-certificate', name: 'expired', evidence: tls({ validFrom: days(-100), validTo: days(-10) }), want: 'fail' },
  { id: 'deep-tls-certificate', name: 'untrusted', evidence: tls({ authorized: false, error: 'SELF_SIGNED_CERT_IN_CHAIN' }), want: 'fail' },
  { id: 'deep-tls-certificate', name: 'no answer on 443', evidence: tls({ ok: false, error: 'ECONNREFUSED' }), want: 'manual' },

  // DKIM
  { id: 'deep-dkim', name: 'google selector found', evidence: site(), want: 'pass' },
  { id: 'deep-dkim', name: 'false alarm: domain that sends no mail', evidence: dns({ mx: false, spf: ['v=spf1 -all'], dkim: { tried: ['google'], found: [] } }), want: 'pass' },
  { id: 'deep-dkim', name: 'no common selector', evidence: dns({ dkim: { tried: ['google', 'default'], found: [] } }), want: 'manual' },
  { id: 'deep-dkim', name: '512-bit key', evidence: dns({ dkim: { tried: ['default'], found: [{ selector: 'default', record: `v=DKIM1; k=rsa; p=${'A'.repeat(124)}` }] } }), want: 'warn' },

  // CAA
  { id: 'deep-caa', name: 'CAA allows the current issuer', evidence: site(), want: 'pass' },
  { id: 'deep-caa', name: 'false alarm: issuer the scan does not know is not compared', evidence: site({ dns: { ...base.dns, caa: { checked: true, name: 'shop.example', records: ['issue someca.example'] } }, transport: { ...base.transport, tls: { ...base.transport.tls, issuer: 'Some Regional CA' } } }), want: 'pass' },
  { id: 'deep-caa', name: 'no CAA record', evidence: dns({ caa: { checked: true, name: null, records: [] } }), want: 'warn' },
  { id: 'deep-caa', name: 'CAA does not allow the current issuer', evidence: dns({ caa: { checked: true, name: 'shop.example', records: ['issue digicert.com'] } }), want: 'warn' },
  { id: 'deep-caa', name: 'lookup failed', evidence: dns({ caa: { checked: false, name: null, records: [] } }), want: 'manual' },
];
