// Each fixture is a small website or app built to be right or wrong in set ways, with the status each
// check must return. A check with no passing and no failing fixture fails the audit.
//
// Run: node test/check-audit.mjs            local fixtures only (needs Google Chrome, about 3 minutes)
//      node test/check-audit.mjs --real     also scan a few real websites (needs the internet)
//      node test/check-audit.mjs --only good,app-good   run some fixtures
//      node test/check-audit.mjs --json out.json        save every result
//
// Website fixtures are served on 127.0.0.1. Chrome is told that every other host does not exist,
// so the fake tracker requests on these pages are recorded by the scanner but never leave the machine.
import { createServer } from 'node:http';
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const argv = process.argv.slice(2);
const opt = (name) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : undefined; };
const only = opt('--only')?.split(',');
const withReal = argv.includes('--real');
const REGIONS = ['US', 'US-CA', 'UK', 'EU'];

// Website fixtures.

// Links get 24px touch targets so the accessible fixtures meet WCAG 2.2 target size (2.5.8).
const doc = (title, body, head = '') => `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${title}</title><style>a, button { display: inline-block; min-height: 24px; min-width: 24px; padding: 4px; }</style>${head}</head><body>${body}</body></html>`;
const pixel = (url) => `new Image().src = ${JSON.stringify(url)};`;
const FB = 'https://www.facebook.com/tr?id=1&ev=PageView';
const track = `document.cookie = '_ga=GA1.1.123.456; path=/; max-age=86400'; ${pixel(FB)}`;

// A consent banner. `onReject` runs on every later visit after "reject" (empty means reject works).
const banner = ({ buttons = ['Accept all', 'Reject all'], onReject = '' } = {}) => `
<div id="cb" role="dialog" aria-label="Cookie consent" style="position:fixed;bottom:0;left:0;right:0;background:#fff;color:#000;padding:16px;border-top:2px solid #000">
  <p>We use cookies for analytics and advertising. You choose whether to allow non-essential cookies.</p>
  ${buttons.map((b, i) => `<button id="b${i}">${b}</button>`).join(' ')}
</div>
<script>
  const choice = document.cookie.match(/consent=(yes|no)/)?.[1];
  const hide = () => document.getElementById('cb').remove();
  const track = () => { ${track} };
  if (choice === 'yes') { hide(); track(); }
  else if (choice === 'no') { hide(); ${onReject} }
  document.querySelectorAll('#cb button').forEach((b) => b.onclick = () => {
    const yes = /accept|yes|agree/i.test(b.textContent);
    document.cookie = 'consent=' + (yes ? 'yes' : 'no') + '; path=/';
    hide(); if (yes) track(); else { ${onReject} }
  });
</script>`;

const FULL_POLICY = `<main><h1>Privacy policy</h1>
<p>This policy explains how Example Shop Ltd, the controller of your personal data, uses personal information. Contact us at privacy@example.test.</p>
<p>Our legal basis for processing is your consent and our legitimate interest in running the shop.</p>
<p>We retain order records for six years, then delete them.</p>
<p>You have the right to access your personal data, the right to erasure, and the right to lodge a complaint with a supervisory authority such as the ICO.</p>
<h2>California residents</h2>
<p>Under the CCPA you can ask which categories of personal information we collect. We do not sell or share personal information. Use the "Do Not Sell or Share My Personal Information" link to opt out.</p></main>`;

const legalLinks = (base, { privacy = true, terms = true, a11y = true, choices = true } = {}) => `<footer><nav aria-label="Legal"><ul>
  ${privacy ? `<li><a href="${base}privacy">Privacy policy</a></li>` : ''}
  ${terms ? `<li><a href="${base}terms">Terms of service</a></li>` : ''}
  ${a11y ? `<li><a href="${base}accessibility">Accessibility statement</a></li>` : ''}
  ${choices ? `<li><a href="${base}choices">Do Not Sell or Share My Personal Information</a></li>` : ''}
  <li><a href="${base}about">About us</a></li></ul></nav></footer>`;

const SAFE_HEADERS = {
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
  'content-security-policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; img-src * data:; frame-src *; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff',
};

const subpages = (base) => ({
  privacy: doc('Privacy policy', FULL_POLICY),
  terms: doc('Terms of service', '<main><h1>Terms of service</h1><p>These terms govern your use of the shop.</p></main>'),
  accessibility: doc('Accessibility statement', '<main><h1>Accessibility statement</h1><p>We aim for WCAG 2.2 AA. Report a barrier to access@example.test.</p></main>'),
  choices: doc('Your privacy choices', '<main><h1>Your privacy choices</h1><p>Opt out of sale or sharing here.</p></main>'),
  about: doc('About us', `<main><h1>About us</h1><p>A shop.</p><a href="${base}">Home</a></main>`),
});

// Each website fixture: pages by path (index is ''), optional headers/status, and the expected status per check.
const SITES = {
  good: {
    why: 'Everything done right: banner whose reject works, full policy, legal links, video without pixel, safe headers',
    headers: SAFE_HEADERS,
    pages: (b) => ({
      '': doc('Example Shop', `<main><h1>Example Shop</h1><p>Hand-made goods.</p>
        <video controls width="320"><source src="${b}clip.mp4" type="video/mp4"><track kind="captions" src="${b}clip.vtt" srclang="en" label="English"></video></main>
        ${legalLinks(b)}${banner()}`),
      ...subpages(b),
    }),
    expect: {
      https: 'fail', 'trackers-before-consent': 'pass', 'reject-works': 'pass', 'consent-banner': 'pass',
      'privacy-policy-present': 'pass', 'privacy-policy-gdpr': 'pass', 'privacy-policy-ccpa': 'pass', 'ccpa-opt-out-link': 'pass',
      'gpc-honored': 'pass', 'pixel-lawsuit-risk': 'pass', 'terms-present': 'pass', 'accessibility-automated': 'pass',
      'hosting-platform': ['manual', /could not tell/], 'security-headers': 'pass', 'video-pixel': ['pass', /has a video player/], 'accessibility-statement': 'pass',
    },
  },
  'no-consent': {
    why: 'Tracks on arrival with no banner, image without alt text, video plus Meta pixel, only an email opt-out link',
    pages: (b) => ({
      '': doc('Tracking Shop', `<main><h1>Tracking Shop</h1><img src="${b}hero.png"><video src="${b}clip.mp4"></video>
        <a href="${b}emails">Opt out of marketing emails</a> <a href="${b}about">About</a></main>
        <script>${track} ${pixel('https://in.hotjar.com/api/v2/client/sites/1/visit-data')}</script>`),
      emails: doc('Email preferences', '<main><h1>Email preferences</h1></main>'),
      about: doc('About', '<main><h1>About</h1></main>'),
    }),
    expect: {
      'trackers-before-consent': 'fail', 'reject-works': 'fail', 'consent-banner': 'fail', 'privacy-policy-present': 'fail',
      'privacy-policy-gdpr': 'manual', 'privacy-policy-ccpa': 'manual', 'ccpa-opt-out-link': 'warn', 'gpc-honored': 'warn',
      'pixel-lawsuit-risk': 'warn', 'terms-present': 'warn', 'accessibility-automated': 'fail', 'security-headers': 'warn',
      'video-pixel': 'warn', 'accessibility-statement': 'warn',
    },
  },
  'yes-only-banner': {
    why: 'Banner buttons are "Yes, I\'m happy" and "Manage options": no reject on the first layer',
    pages: (b) => ({ '': doc('Yes Shop', `<main><h1>Yes Shop</h1></main>${legalLinks(b)}${banner({ buttons: ["Yes, I'm happy", 'Manage options'] })}`), ...subpages(b) }),
    expect: { 'consent-banner': 'warn', 'trackers-before-consent': 'pass' },
  },
  'reject-broken': {
    why: 'Banner offers reject, but rejecting still sets the analytics cookie and fires the Meta pixel',
    pages: (b) => ({ '': doc('Broken Reject Shop', `<main><h1>Broken Reject Shop</h1></main>${legalLinks(b)}${banner({ onReject: 'track();' })}`), ...subpages(b) }),
    expect: { 'reject-works': 'fail', 'consent-banner': 'pass', 'trackers-before-consent': 'pass' },
  },
  'scroll-pixel': {
    why: 'No banner; the Meta pixel and its cookie fire on the first scroll (the "delay until interaction" pattern)',
    pages: (b) => ({
      '': doc('Scroll Shop', `<main><h1>Scroll Shop</h1><div style="height:3000px"></div></main>${legalLinks(b)}
        <script>addEventListener('scroll', () => { document.cookie = '_fbp=fb.1.1.1; path=/; max-age=86400'; ${pixel(FB)} }, { once: true });</script>`),
      ...subpages(b),
    }),
    expect: { 'trackers-before-consent': 'fail', 'reject-works': 'fail', 'pixel-lawsuit-risk': 'warn' },
  },
  'reject-labels': {
    why: 'Banner whose reject button says "Continue without accepting" (wording the French regulator accepts)',
    pages: (b) => ({ '': doc('Label Shop', `<main><h1>Label Shop</h1></main>${legalLinks(b)}${banner({ buttons: ['Accept all', 'Continue without accepting'] })}`), ...subpages(b) }),
    expect: { 'consent-banner': 'pass' },
  },
  'gpc-honoured': {
    why: 'US-style site: Meta pixel loads unless the browser sends Global Privacy Control; "Your Privacy Choices" link',
    pages: (b) => ({
      '': doc('GPC Shop', `<main><h1>GPC Shop</h1></main>${legalLinks(b, { choices: false })}<a href="${b}choices">Your Privacy Choices</a>
        <script>if (!navigator.globalPrivacyControl) { ${pixel(FB)} }</script>`),
      ...subpages(b),
    }),
    expect: { 'gpc-honored': 'pass', 'ccpa-opt-out-link': 'pass', 'pixel-lawsuit-risk': 'warn', 'trackers-before-consent': 'warn' },
  },
  'gpc-crash': {
    why: 'The visit that sends Global Privacy Control fails to load, so the scan has no evidence about GPC',
    dropGpc: true,
    pages: (b) => ({ '': doc('GPC Crash Shop', `<main><h1>GPC Crash Shop</h1></main>${legalLinks(b)}<script>${pixel(FB)}</script>`), ...subpages(b) }),
    expect: { 'gpc-honored': 'manual' },
  },
  'other-pixels': {
    why: 'Ad pixels from networks outside the original lists: Pinterest, Reddit, X, Snap',
    pages: (b) => ({
      '': doc('Pixel Shop', `<main><h1>Pixel Shop</h1></main>${legalLinks(b)}<script>${['https://ct.pinterest.com/v3/?tid=1', 'https://alb.reddit.com/rp.gif?id=1', 'https://analytics.twitter.com/1/i/adsct?p_id=1', 'https://tr.snapchat.com/p'].map(pixel).join(' ')}</script>`),
      ...subpages(b),
    }),
    expect: { 'trackers-before-consent': 'warn', 'pixel-lawsuit-risk': 'warn', 'gpc-honored': 'warn' },
  },
  'thin-policy-wordpress': {
    why: 'WordPress site whose privacy policy names none of the required topics',
    pages: (b) => ({
      '': doc('Thin Shop', `<main><h1>Thin Shop</h1></main>${legalLinks(b)}`, '<meta name="generator" content="WordPress 6.5">'),
      ...subpages(b),
      privacy: doc('Privacy policy', '<main><h1>Privacy policy</h1><p>We respect your privacy and protect the personal information you give us when you place an order. We use it to send your order and may email you about orders. We keep it safe and never print it on the website.</p></main>'),
    }),
    expect: { 'privacy-policy-present': 'pass', 'privacy-policy-gdpr': 'warn', 'privacy-policy-ccpa': 'warn', 'hosting-platform': ['manual', /WordPress/] },
  },
  'broken-policy': {
    why: 'The privacy policy link returns HTTP 404',
    pages: (b) => { const p = subpages(b); delete p.privacy; return { '': doc('Broken Policy Shop', `<main><h1>Broken Policy Shop</h1></main>${legalLinks(b)}`), ...p }; },
    expect: { 'privacy-policy-present': 'fail' },
  },
  'soft-404-policy': {
    why: 'The privacy policy link returns HTTP 200 with a "page not found" message',
    pages: (b) => ({ '': doc('Soft Shop', `<main><h1>Soft Shop</h1></main>${legalLinks(b)}`), ...subpages(b), privacy: doc('Page not found', '<main><h1>Sorry, that page was not found.</h1></main>') }),
    expect: { 'privacy-policy-present': 'fail' },
  },
  'offsite-legal': {
    why: 'Only Google\'s reCAPTCHA privacy and terms links, an "Accessibility Menu" widget button, and headers set to values that switch protection off',
    headers: { 'strict-transport-security': 'max-age=0', 'content-security-policy': 'frame-ancestors *', 'x-content-type-options': 'nosniff' },
    pages: (b) => ({
      '': doc('Widget Shop', `<main><h1>Widget Shop</h1><a href="${b}about">About</a><button>Accessibility Menu</button></main>
        <footer><p>Protected by reCAPTCHA. <a href="https://policies.google.com/privacy">Privacy</a> and <a href="https://policies.google.com/terms">Terms</a> apply.</p></footer>`),
      about: doc('About', '<main><h1>About</h1></main>'),
    }),
    expect: { 'privacy-policy-present': 'fail', 'terms-present': 'warn', 'accessibility-statement': 'warn', 'security-headers': 'warn' },
  },
  'nocookie-video': {
    why: 'A youtube-nocookie.com video next to the Meta pixel',
    pages: (b) => ({ '': doc('Video Shop', `<main><h1>Video Shop</h1><iframe title="Product video" src="https://www.youtube-nocookie.com/embed/abc"></iframe></main>${legalLinks(b)}<script>${pixel(FB)}</script>`), ...subpages(b) }),
    expect: { 'video-pixel': 'warn' },
  },
  'keyboard-good': {
    why: 'Skip link to #main, a header menu, default focus outlines, every control reachable by Tab',
    pages: (b) => ({
      '': doc('Keys Shop', `<a href="#main">Skip to main content</a><header><nav aria-label="Main"><a href="${b}about">About</a> <a href="${b}terms">Shoes</a> <a href="${b}privacy">Socks</a> <a href="${b}choices">Sale</a></nav></header>
        <main id="main"><h1>Keys Shop</h1><a href="${b}about">Read more</a> <button>Add to cart</button> <label>Email <input type="email" name="email"></label></main>${legalLinks(b)}`),
      ...subpages(b),
    }),
    expect: { 'deep-keyboard-focus-visible': 'pass', 'deep-keyboard-no-trap': 'pass', 'deep-keyboard-skip-link': 'pass', 'deep-keyboard-nav-reachable': 'pass', 'deep-keyboard-unreached': 'pass' },
  },
  'keyboard-bad': {
    why: 'Focus outline removed, menu links taken out of the Tab order, a div "button", and a field that swallows Tab',
    pages: (b) => ({
      '': doc('Trap Shop', `<style>*:focus { outline: none; }</style><header><nav aria-label="Main"><a tabindex="-1" href="${b}about">About</a> <a tabindex="-1" href="${b}terms">Shoes</a> <a tabindex="-1" href="${b}privacy">Socks</a></nav></header>
        <main><h1>Trap Shop</h1>${[1, 2, 3, 4, 5, 6].map((i) => `<a href="${b}about#${i}">Item ${i}</a>`).join(' ')}
        <div role="button" onclick="void 0">Buy now</div>
        <input aria-label="Coupon" onkeydown="if (event.key === 'Tab') event.preventDefault()"> <a href="${b}about#after">After the trap</a></main>${legalLinks(b)}`),
      ...subpages(b),
    }),
    expect: { 'deep-keyboard-focus-visible': 'fail', 'deep-keyboard-no-trap': 'fail', 'deep-keyboard-nav-reachable': 'fail', 'deep-keyboard-unreached': 'warn' },
  },
  'consent-settings': {
    why: 'Banner whose "Manage preferences" panel has analytics and marketing pre-ticked and ad profiling on "legitimate interest"',
    pages: (b) => ({
      '': doc('Settings Shop', `<main><h1>Settings Shop</h1></main>${legalLinks(b)}
        <div id="cb" role="dialog" aria-label="Cookie consent" style="position:fixed;bottom:0;left:0;right:0;background:#fff;padding:16px">
          <p>We use cookies for analytics and advertising.</p><button>Accept all</button> <button>Reject all</button> <button id="manage">Manage preferences</button>
          <div id="prefs" hidden><h2>Cookie preferences</h2>
            <label><input type="checkbox" checked disabled> Strictly necessary</label>
            <label><input type="checkbox" checked> Analytics</label>
            <label><input type="checkbox" checked> Marketing</label>
            <label><input type="checkbox" checked> Create profiles for personalised advertising (legitimate interest)</label>
          </div>
        </div><script>document.getElementById('manage').onclick = () => { document.getElementById('prefs').hidden = false; };</script>`),
      ...subpages(b),
    }),
    expect: { 'deep-consent-preticked': 'fail', 'deep-consent-legit-interest': 'warn' },
  },
  'login-pixel': {
    why: 'The home page is clean; the linked sign-in page fires the Meta pixel and has a password form',
    pages: (b) => ({
      '': doc('Login Shop', `<main><h1>Login Shop</h1><a href="${b}login">Sign in</a></main>${legalLinks(b)}`),
      login: doc('Sign in', `<main><h1>Sign in</h1><form method="post" action="${b}session"><label>Email <input type="email" name="email" autocomplete="email"></label>
        <label>Password <input type="password" name="password"></label><button>Sign in</button></form></main><script>${pixel(FB)}</script>`),
      ...subpages(b),
    }),
    expect: { 'pixel-lawsuit-risk': 'warn', 'deep-consent-preticked': 'pass' },
  },
  challenge: {
    why: 'A bot check page ("Just a moment...") returned with HTTP 200 and one link',
    pages: () => ({ '': doc('Just a moment...', '<main><h1>Verifying you are human. This may take a few seconds.</h1><a href="https://www.cloudflare.com/">Cloudflare</a></main>') }),
    blocked: true,
  },
  blocked: {
    why: 'The site answers the scanner with HTTP 403',
    status: 403,
    pages: () => ({ '': doc('Forbidden', '<h1>403 Forbidden</h1>') }),
    blocked: true,
  },
};

// Real sites change, so these assert only what has been stable. Checked on 18 December 2026.
const REAL = {
  'real:example.com': { url: 'https://example.com/', why: 'Plain HTTPS page with no legal links', expect: { https: 'pass', 'privacy-policy-present': 'fail' } },
  'real:neverssl.com': { url: 'http://neverssl.com/', why: 'A site that deliberately stays on plain HTTP', expect: { https: 'fail' } },
  'real:gov.uk': { url: 'https://www.gov.uk/', why: 'Consent banner with a working reject button, accessibility statement', expect: { https: 'pass', 'consent-banner': 'pass', 'reject-works': 'pass', 'accessibility-statement': 'pass', 'privacy-policy-present': 'pass' } },
};

// Written to a temporary folder at run time, so the repository never holds the fake secrets.

const json = (o) => JSON.stringify(o, null, 2);
const FAKE_STRIPE = ['sk', 'live', 'FAKE'.repeat(6) + '00'].join('_');
const FAKE_PEM = ['-----BEGIN', 'PRIVATE KEY-----\nMIIFAKEFAKEFAKE\n-----END PRIVATE KEY-----'].join(' ');

const APPS = {
  'app-good': {
    why: 'Expo app that does each store rule right',
    policy: 'Privacy policy. We use Supabase to store your account and listings and Stripe to take payments for physical goods. '.repeat(8),
    files: (policyUrl) => ({
      'package.json': json({ name: 'good-app', dependencies: { expo: '~53.0.0', 'expo-camera': '*', '@supabase/supabase-js': '*', '@stripe/stripe-react-native': '*', 'expo-apple-authentication': '*', '@react-native-google-signin/google-signin': '*', 'expo-build-properties': '*' } }),
      'app.json': json({ expo: { name: 'GoodApp', plugins: [
        ['expo-camera', { cameraPermission: 'GoodApp uses the camera so you can photograph items you list for trade.', microphonePermission: 'GoodApp records sound only when you film a video of an item you list.' }],
        ['expo-build-properties', { android: { targetSdkVersion: 36 } }],
      ], ios: { privacyManifests: { NSPrivacyAccessedAPITypes: [] }, config: { usesNonExemptEncryption: false } } } }),
      'app/settings.tsx': `import { supabase } from '../lib/supabase';
export const signUp = (email, password) => supabase.auth.signUp({ email, password });
export async function deleteAccount() { await supabase.rpc('delete_account'); }
export const POLICY = '${policyUrl}';
export const Delete = () => <Pressable onPress={deleteAccount} accessibilityLabel="Delete account" />;`,
      'app/chat.tsx': `// Messages between traders.
export function Chat({ messages }) {
  return <View>{messages.map((m) => <Text key={m.id}>{m.text}</Text>)}
    <Pressable onPress={() => reportUser(m.sender)} accessibilityLabel="Report user" />
    <Pressable onPress={() => blockUser(m.sender)} accessibilityLabel="Block user" />
    <Link href="/terms">Terms of use</Link></View>;
}`,
      'app/login.tsx': `import { GoogleSignin } from '@react-native-google-signin/google-signin';
import * as AppleAuthentication from 'expo-apple-authentication';
export const google = () => GoogleSignin.signIn();`,
      'supabase/migrations/001_init.sql': 'create table public.listings (id uuid primary key);\nalter table public.listings enable row level security;\n',
    }),
    expect: {
      'ios-permission-texts': 'pass', 'account-deletion': 'pass', 'ugc-moderation': 'manual', 'sign-in-with-apple': 'pass', 'privacy-manifest': 'pass',
      'tracking-permission': 'pass', 'payments': 'manual', 'privacy-policy-in-app': 'pass', 'providers-disclosed': 'pass', 'store-privacy-labels': ['manual', /kinds of personal data/],
      'children-and-age': 'manual', 'android-permissions': 'pass', 'android-target-sdk': 'pass', 'secrets-in-repo': 'pass', 'backend-access-rules': 'pass',
      'encryption-export': 'pass', 'push-notifications': 'pass', 'app-accessibility': 'manual',
    },
  },
  'app-bad': {
    why: 'test/bad-app plus a fake Stripe live key: every store rule broken',
    copy: 'bad-app',
    files: () => ({ 'app/config.ts': `// Not a real key.\nexport const STRIPE = '${FAKE_STRIPE}';\n` }),
    expect: {
      'ios-permission-texts': 'warn', 'account-deletion': 'fail', 'ugc-moderation': 'fail', 'sign-in-with-apple': 'fail', 'privacy-manifest': 'manual',
      'tracking-permission': 'fail', 'payments': 'pass', 'privacy-policy-in-app': 'fail', 'android-permissions': 'warn', 'android-target-sdk': 'fail',
      'secrets-in-repo': 'fail', 'backend-access-rules': 'fail', 'encryption-export': 'manual', 'push-notifications': 'pass',
    },
  },
  'app-tricky-rn': {
    why: 'React Native app using libraries and patterns outside the original lists',
    files: () => ({
      'package.json': json({ name: 'tricky', dependencies: { 'react-native': '*', 'react-native-camera': '*', 'react-native-google-mobile-ads': '*', '@clerk/clerk-expo': '*', '@notifee/react-native': '*', '@supabase/supabase-js': '*' } }),
      'src/Chat.tsx': `export function Chat({ messages }) { return messages.map((m) => <Text>{m.body}</Text>); }`,
      'src/Auth.tsx': `import { useSignUp, useOAuth } from '@clerk/clerk-expo';
export function Join() { const { signUp } = useSignUp(); const { startOAuthFlow } = useOAuth({ strategy: 'oauth_google' }); }`,
      'src/Shop.tsx': `export const BUY = 'https://buy.stripe.com/test_123';
export const VENDOR_POLICY = 'https://policies.google.com/privacy';`,
      'keys/AuthKey_ABC123.p8': FAKE_PEM,
      'supabase/migrations/001.sql': 'create table public.orders (id int);\n/* alter table public.orders enable row level security; */\ncreate unlogged table public.messages (id int);\n',
    }),
    expect: {
      'ios-permission-texts': 'fail', 'tracking-permission': 'fail', 'account-deletion': 'fail', 'sign-in-with-apple': 'fail', 'ugc-moderation': 'fail',
      'payments': 'manual', 'privacy-policy-in-app': 'manual', 'secrets-in-repo': 'fail', 'backend-access-rules': 'fail', 'push-notifications': 'manual',
    },
  },
  'app-expo-background-location': {
    why: 'Expo location with background location switched on in the plugin options',
    files: () => ({
      'package.json': json({ name: 'bgloc', dependencies: { expo: '~53.0.0', 'expo-location': '*' } }),
      'app.json': json({ expo: { name: 'BgLoc', plugins: [['expo-location', { isAndroidBackgroundLocationEnabled: true, locationWhenInUsePermission: 'BgLoc shows trades near you while you use the app.', locationAlwaysAndWhenInUsePermission: 'BgLoc alerts you to trades near you even when the app is closed.' }]] } }),
    }),
    expect: { 'android-permissions': 'warn', 'ios-permission-texts': 'pass', 'ugc-moderation': 'pass' },
  },
  'app-todo-and-adjust': {
    why: 'Sign-up with only a TODO comment about deletion; Adjust SDK; policy says only "adjust your settings"',
    policy: 'Privacy policy. You can adjust your settings at any time in the app. '.repeat(10),
    files: (policyUrl) => ({
      'package.json': json({ name: 'todo', dependencies: { 'react-native': '*', 'react-native-adjust': '*' } }),
      'src/Auth.tsx': `export const join = (e, p) => supabase.auth.signUp({ email: e, password: p });
// TODO: delete account flow is not built yet
export const POLICY = '${policyUrl}';`,
    }),
    expect: { 'account-deletion': 'fail', 'providers-disclosed': 'warn', 'tracking-permission': 'fail' },
  },
};


function serveSites() {
  const routes = new Map();
  const server = createServer((req, res) => {
    const [, name, ...rest] = new URL(req.url, 'http://x').pathname.split('/');
    const site = SITES[name] ?? APP_POLICIES[name];
    if (!site) { res.writeHead(404); return res.end('Not found'); }
    if (site.dropGpc && req.headers['sec-gpc'] === '1') return req.socket.destroy();
    const pages = routes.get(name);
    const page = pages?.[rest.join('/')];
    if (page === undefined) { res.writeHead(404, { 'content-type': 'text/html' }); return res.end(doc('Not found', '<h1>404 Not found</h1>')); }
    res.writeHead(site.status ?? 200, { 'content-type': 'text/html; charset=utf-8', ...site.headers });
    res.end(page);
  });
  return new Promise((ok) => server.listen(0, '127.0.0.1', () => {
    const origin = `http://127.0.0.1:${server.address().port}`;
    for (const [name, site] of Object.entries(SITES)) routes.set(name, site.pages(`/${name}/`));
    for (const [name, p] of Object.entries(APP_POLICIES)) routes.set(name, { privacy: doc('Privacy policy', `<main><p>${p.text}</p></main>`) });
    ok({ server, origin });
  }));
}
const APP_POLICIES = Object.fromEntries(Object.entries(APPS).filter(([, a]) => a.policy).map(([n, a]) => [`${n}-policy`, { text: a.policy }]));

function buildApp(name, app, origin) {
  const dir = mkdtempSync(join(tmpdir(), `audit-${name}-`));
  if (app.copy) cpSync(fileURLToPath(new URL(`./${app.copy}`, import.meta.url)), dir, { recursive: true });
  for (const [path, text] of Object.entries(app.files(`${origin}/${name}-policy/privacy`))) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), text);
  }
  return dir;
}

const matches = (want, got) => {
  const [status, detail] = Array.isArray(want) ? want : [want];
  return got && got.status === status && (!detail || detail.test(got.detail));
};

async function runOne(name, fixture, origin, engine) {
  const t0 = Date.now();
  let report;
  if (APPS[name]) {
    const dir = buildApp(name, fixture, origin);
    try { report = await engine.scanProject(dir, REGIONS); } finally { rmSync(dir, { recursive: true, force: true }); }
  } else {
    report = await engine.scanWebsite(fixture.url ?? `${origin}/${name}/`, REGIONS);
  }
  const rows = [];
  if (fixture.blocked !== undefined) rows.push({ check: '(blocked)', want: String(fixture.blocked), got: String(report.blocked), ok: report.blocked === fixture.blocked, detail: report.results[0]?.detail });
  for (const [check, want] of Object.entries(fixture.expect ?? {})) {
    const got = report.results.find((r) => r.id === check);
    rows.push({ check, want: Array.isArray(want) ? `${want[0]} ~${want[1]}` : want, got: got?.status ?? '(missing)', ok: matches(want, got), detail: got?.detail });
  }
  return { name, why: fixture.why, seconds: Math.round((Date.now() - t0) / 1000), rows, report };
}

async function pool(items, size, fn) {
  const out = []; let i = 0;
  await Promise.all(Array.from({ length: size }, async () => { while (i < items.length) { const k = i++; out[k] = await fn(items[k]); } }));
  return out;
}

// Every check must have a fixture where it passes and one where it does not (checks that never pass
// by design are listed with the detail they must show instead).
function coverageProblems(checkIds, fixtures) {
  const never = new Set(['hosting-platform', 'store-privacy-labels', 'children-and-age', 'app-accessibility']);
  const statuses = (id) => fixtures.flatMap((f) => Object.entries(f.expect ?? {}).filter(([c]) => c === id).map(([, w]) => (Array.isArray(w) ? w[0] : w)));
  return checkIds.flatMap((id) => {
    const s = statuses(id);
    if (never.has(id)) return s.length >= 1 ? [] : [`${id}: no fixture`];
    return [!s.includes('pass') && `${id}: no fixture where it should pass`, !s.some((x) => x !== 'pass') && `${id}: no fixture where it should not pass`].filter(Boolean);
  });
}

const host = await serveSites();
process.env.SCANNER_CHROME_ARGS ??= JSON.stringify(['--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']);
const engine = await import('../engine.mjs');
const { checks } = await import('../checks.mjs');
const { appChecks } = await import('../app-checks.mjs');

// Real-site cases count toward coverage; without --real they are listed as not run.
const coverage = coverageProblems([...checks, ...appChecks].map((c) => c.id), [...Object.values(SITES), ...Object.values(APPS), ...Object.values(REAL)]);
const local = [...Object.keys(SITES), ...Object.keys(APPS)].filter((n) => !only || only.includes(n));
const results = await pool(local, 4, (n) => runOne(n, SITES[n] ?? APPS[n], host.origin, engine));
host.server.close();

if (withReal) {
  delete process.env.SCANNER_CHROME_ARGS; // real sites need the real network
  const realNames = Object.keys(REAL).filter((n) => !only || only.includes(n));
  results.push(...await pool(realNames, 2, (n) => runOne(n, REAL[n], null, engine)));
}

let failed = 0;
for (const r of results) {
  const bad = r.rows.filter((x) => !x.ok);
  failed += bad.length;
  console.log(`\n${bad.length ? 'FAIL' : 'ok  '} ${r.name} (${r.seconds}s): ${r.why}`);
  for (const x of r.rows) console.log(`  ${x.ok ? 'ok  ' : 'FAIL'} ${x.check.padEnd(26)} want ${x.want.padEnd(10)} got ${x.got}${x.ok ? '' : `  (${x.detail})`}`);
}
if (coverage.length) { console.log('\nCoverage gaps:'); coverage.forEach((c) => console.log(`  FAIL ${c}`)); }
if (!withReal) console.log(`\nNot run: ${Object.keys(REAL).join(', ')} (add --real). Their cases are the only passing case for: https.`);
if (opt('--json')) writeFileSync(opt('--json'), JSON.stringify(results.map(({ report, ...r }) => ({ ...r, results: report.results.map(({ id, status, detail, evidence }) => ({ id, status, detail, evidence })) })), null, 2));
const cases = results.reduce((n, r) => n + r.rows.length, 0);
console.log(failed || coverage.length ? `\n${failed} of ${cases} expectation(s) failed, ${coverage.length} coverage gap(s)` : `\nAll ${cases} expectations met across ${results.length} fixtures. Every check has a passing and a failing case.`);
process.exitCode = failed || coverage.length ? 1 : 0;
