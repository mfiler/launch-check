// Recognizes what a website is built or hosted on, from response headers, page HTML and request hosts.
// The first match wins, so site builders come before generic hosts. To add a platform, add one row.
// `advice` is what an owner on that platform should do about cookies, privacy pages and security.
export const PLATFORMS = [
  { name: 'Shopify', test: (h, html) => h['x-shopid'] || h['x-shopify-stage'] || /cdn\.shopify\.com|Shopify\.theme/.test(html),
    advice: 'Shopify has built-in customer privacy settings: turn on its cookie banner, set it to ask before tracking where required, and turn on the "sell or share" opt-out for US states. Shopify apps that respect the Customer Privacy API then follow the visitor\'s choice. Check each installed app\'s own tracking.' },
  { name: 'WordPress', test: (h, html) => /wp-content|wp-includes|<meta name="generator" content="WordPress/i.test(html) || /wp-json/.test(h.link ?? ''),
    advice: 'Use a consent plugin that blocks scripts until the visitor agrees, rather than one that only shows a notice. WordPress can draft a privacy policy page under its privacy settings, but edit it to match the plugins you run. Keep WordPress and every plugin updated, since outdated plugins are the most common way these sites get breached.' },
  { name: 'Wix', test: (h, html) => h['x-wix-request-id'] || /static\.wixstatic\.com|wix-bolt|_wixCIDX/.test(html),
    advice: 'Wix has a built-in cookie banner and privacy settings. Turn the banner on and make sure third-party tools you added through custom code are set to load only after consent.' },
  { name: 'Squarespace', test: (h, html) => /squarespace/i.test(h.server ?? '') || /static1\.squarespace\.com|Static\.SQUARESPACE_CONTEXT/.test(html),
    advice: 'Squarespace has a built-in cookie banner. Use its opt-in mode for UK and EU visitors, and check that code injections and connected analytics respect it.' },
  { name: 'Webflow', test: (h, html) => /data-wf-site|assets\.website-files\.com|webflow\.com\/css/.test(html),
    advice: 'Webflow has no built-in consent manager. Add a consent tool that blocks scripts until the visitor agrees, and load analytics through it.' },
  { name: 'Framer', test: (h, html) => /framerusercontent\.com|<meta name="generator" content="Framer/i.test(html),
    advice: 'Framer offers a cookie banner component. Turn it on and connect your analytics to it so tracking waits for consent.' },
  { name: 'Ghost', test: (h, html) => /<meta name="generator" content="Ghost/i.test(html),
    advice: 'Ghost has no built-in cookie banner. If you add analytics or members tracking, add a consent tool.' },
  { name: 'HubSpot CMS', test: (h, html) => /hs-scripts\.com|hubspot/i.test(h['x-powered-by'] ?? '') || /js\.hs-scripts\.com/.test(html),
    advice: 'HubSpot has its own cookie banner and privacy settings. Turn on its consent banner, and do not let tracking run before consent where required.' },
  { name: 'Vercel (custom code)', test: (h) => h['x-vercel-id'] || /vercel/i.test(h.server ?? ''),
    advice: 'A custom-built site has no built-in consent tool. Add a consent manager that blocks scripts until the visitor agrees, and set security headers in your hosting config.' },
  { name: 'Netlify (custom code)', test: (h) => h['x-nf-request-id'] || /netlify/i.test(h.server ?? ''),
    advice: 'A custom-built site has no built-in consent tool. Add a consent manager, and set security headers in the Netlify headers file.' },
  { name: 'GitHub Pages', test: (h) => /github\.com/i.test(h.server ?? ''),
    advice: 'GitHub Pages cannot set custom security headers. If the site collects personal data, host it somewhere that can.' },
  { name: 'Cloudflare (proxy or Pages)', test: (h) => /cloudflare/i.test(h.server ?? ''),
    advice: 'Cloudflare can add security headers and has a cookie-free analytics option. The site behind it still needs its own consent tool if it uses trackers.' },
];

export function detectPlatform(headers, html) {
  return PLATFORMS.find((p) => { try { return p.test(headers, html); } catch { return false; } }) ?? null;
}
