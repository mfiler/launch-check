// "www.shop.co.uk" and "cdn.shop.co.uk" are one site; "evil-shop.co.uk" and "shop.co.uk.evil.com" are not.
// Covers common two-part country suffixes (co.uk, com.au, co.jp), not the full public suffix list.
const TWO_PART = /^(co|com|org|net|gov|ac|edu|ltd|plc|me|nhs|police|sch|nic|or|ne|go|gob|gouv)\.[a-z]{2}$/;

export function siteOf(host) {
  const parts = String(host).toLowerCase().replace(/\.$/, '').split('.');
  if (parts.length <= 2 || /^\d+$/.test(parts.at(-1))) return parts.join('.'); // short names and IP addresses
  return TWO_PART.test(parts.slice(-2).join('.')) ? parts.slice(-3).join('.') : parts.slice(-2).join('.');
}

export const sameSite = (domainOrHost, host) => siteOf(String(domainOrHost).replace(/^\./, '')) === siteOf(host);

export const hostOf = (url) => { try { return new URL(url).hostname; } catch { return ''; } };

// Vendors whose policy links appear on other sites through widgets (reCAPTCHA, video, payment, sign-in).
// A link to their policy is never the site's own.
export const WIDGET_VENDORS = /(^|\.)(google\.com|gstatic\.com|youtube\.com|recaptcha\.net|hcaptcha\.com|cloudflare\.com|facebook\.com|meta\.com|instagram\.com|twitter\.com|x\.com|linkedin\.com|tiktok\.com|pinterest\.com|apple\.com|microsoft\.com|paypal\.com|stripe\.com|shopify\.com|vimeo\.com|w3\.org|accessibe\.com|userway\.org|audioeye\.com|levelaccess\.com|equalweb\.com)$/i;
