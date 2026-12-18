// The UK statistics-cookie exemption and the essential third-party cookies, checked on hand-made evidence.
// Run: node test/cookie-rules.mjs
import { checks } from '../checks.mjs';

const check = checks.find((c) => c.id === 'trackers-before-consent');
const site = 'shop.example';
const ev = (cookies, urls = []) => ({ siteHost: site, cookies, requests: urls.map((url) => ({ url, host: new URL(url).hostname })) });
const GA = { name: '_ga', domain: `.${site}`, ocd: { platform: 'Google Analytics', category: 'Analytics' } };
const cases = [
  ['UK-only scan, first-party statistics cookie', ev([GA]), ['UK'], 'warn'],
  ['UK and EU scan, first-party statistics cookie', ev([GA]), ['UK', 'EU'], 'fail'],
  ['UK-only scan, statistics plus an ad pixel', ev([GA], ['https://www.facebook.com/tr?id=1']), ['UK'], 'fail'],
  ['Shopify essential cookie from shop.app', ev([{ name: '_shop_app_essential', domain: 'shop.app' }]), ['EU'], 'pass'],
  ['Cloudflare bot cookie from a third party', ev([{ name: '__cf_bm', domain: '.cdn.example', ocd: { platform: 'Cloudflare', category: 'Functional' } }]), ['EU'], 'pass'],
  ['Unknown third-party cookie', ev([{ name: 'uid', domain: '.adnet.example' }]), ['EU'], 'fail'],
];
let failed = 0;
for (const [name, evidence, regions, want] of cases) {
  const got = check.run(evidence, regions).status;
  if (got !== want) failed++;
  console.log(`${got === want ? 'ok  ' : 'FAIL'} ${name}: ${got}${got === want ? '' : ` (expected ${want})`}`);
}
process.exitCode = failed ? 1 : 0;
