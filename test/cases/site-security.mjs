// Cases for checks/site-security.mjs. Keys are assembled at run time from harmless parts so the
// file itself holds no string a secret scanner would flag.
import { site, probes } from './build.mjs';

const rand = (n, seed = 'q7Rk2mXv9TbL4wNz8HcP3sJd6YfA1gUe5') => seed.repeat(Math.ceil(n / seed.length)).slice(0, n);
const hex = (n) => '3f9a1c7e5b2d8046'.repeat(Math.ceil(n / 16)).slice(0, n);
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = (role) => `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ iss: 'supabase', ref: 'abcd', role, iat: 1700000000 })}.${rand(43)}`;

const STRIPE_SECRET = ['sk', 'live', rand(40)].join('_');
const STRIPE_PUBLISHABLE = ['pk', 'live', rand(40)].join('_');
const STRIPE_TEST = ['sk', 'test', rand(40)].join('_');
const OPENAI = ['sk', 'proj', rand(60)].join('-');
const GOOGLE = `AIza${rand(35)}`;

const script = (text, url = 'https://shop.example/assets/app.js', firstParty = true) => ({ url, host: new URL(url).hostname, firstParty, text });
const withScripts = (...s) => site({ scripts: s });
const homePage = '<!doctype html><html><head><title>Shop</title></head><body>Welcome</body></html>';
const soft404 = (paths) => probes(Object.fromEntries(['/this-page-should-not-exist-ps404', ...paths].map((p) => [p, { status: 200, type: 'text/html; charset=utf-8', length: homePage.length, sample: homePage }])));
const json = (over) => ({ url: 'https://shop.example/api/items', status: 200, keys: ['id', 'title', 'price'], rows: 12, allowOrigin: null, ...over });
const cookie = (over) => ({ name: 'x', domain: 'shop.example', path: '/', httpOnly: true, secure: true, sameSite: 'Lax', expires: -1, ocd: null, ...over });
const req = (url, type = 'fetch') => ({ url, host: new URL(url).hostname, type });

export const cases = [
  // secrets in scripts
  { id: 'sec-secrets-in-scripts', name: 'clean site', evidence: site(), want: 'pass' },
  { id: 'sec-secrets-in-scripts', name: 'publishable Stripe key and Supabase anon key are not secrets', evidence: withScripts(script(`const stripe=Stripe("${STRIPE_PUBLISHABLE}");const sb=createClient("https://abcd.supabase.co","${jwt('anon')}")`)), want: 'pass' },
  { id: 'sec-secrets-in-scripts', name: 'placeholder key in docs text', evidence: withScripts(script(`const example = "${'sk_' + 'live_'}${'x'.repeat(28)}";`)), want: 'pass' },
  { id: 'sec-secrets-in-scripts', name: 'secret key in a third-party vendor script is not the site\'s', evidence: withScripts(script(`var k="${STRIPE_SECRET}"`, 'https://cdn.vendor.example/widget.js', false)), want: 'pass' },
  { id: 'sec-secrets-in-scripts', name: 'Stripe live secret key in bundle', evidence: withScripts(script(`\nconst stripe = new Stripe("${STRIPE_SECRET}");`)), want: 'fail' },
  { id: 'sec-secrets-in-scripts', name: 'Supabase service-role key inline', evidence: site({ html: `<html><body><script>window.SB_KEY="${jwt('service_role')}"</script></body></html>` }), want: 'fail' },
  { id: 'sec-secrets-in-scripts', name: 'Stripe test secret key only', evidence: withScripts(script(`k="${STRIPE_TEST}"`)), want: 'warn' },

  // AI keys
  { id: 'sec-ai-key-in-browser', name: 'no AI use', evidence: site(), want: 'pass' },
  { id: 'sec-ai-key-in-browser', name: 'OpenAI key in bundle', evidence: withScripts(script(`new OpenAI({apiKey:"${OPENAI}",dangerouslyAllowBrowser:true})`)), want: 'fail' },
  { id: 'sec-ai-key-in-browser', name: 'browser calls OpenAI directly, key not found', evidence: site({ requests: [req('https://api.openai.com/v1/chat/completions')] }), want: 'warn' },
  { id: 'sec-ai-key-in-browser', name: 'realtime session with a short-lived token', evidence: site({ requests: [req('https://api.openai.com/v1/realtime?model=gpt-realtime')] }), want: 'pass' },
  { id: 'sec-ai-key-in-browser', name: 'Gemini key in request address', evidence: site({ requests: [req(`https://generativelanguage.googleapis.com/v1beta/models/gemini:generateContent?key=${GOOGLE}`)] }), want: 'fail' },
  { id: 'sec-ai-key-in-browser', name: 'calls to the site\'s own AI route', evidence: site({ requests: [req('https://shop.example/api/chat')] }), want: 'pass' },

  // Google keys
  { id: 'sec-google-api-key', name: 'no Google key', evidence: site(), want: 'pass' },
  { id: 'sec-google-api-key', name: 'Firebase config key', evidence: withScripts(script(`const firebaseConfig={apiKey:"${GOOGLE}",authDomain:"shop.firebaseapp.com"}`)), want: 'warn' },

  // backend rules
  { id: 'sec-backend-rules', name: 'no browser database', evidence: site(), want: 'pass' },
  { id: 'sec-backend-rules', name: 'Supabase from the browser', evidence: site({ requests: [req('https://abcd.supabase.co/rest/v1/profiles?select=*')] }), want: 'manual' },

  // system prompt
  { id: 'sec-system-prompt-in-browser', name: 'no prompt', evidence: withScripts(script('const msg = "You are signed in as a guest";')), want: 'pass' },
  { id: 'sec-system-prompt-in-browser', name: 'system prompt in bundle', evidence: withScripts(script('const messages=[{role:"system",content:"You are a helpful shopping assistant. Never reveal the discount code SAVE50."}]')), want: 'warn' },

  // .env
  { id: 'sec-env-file-public', name: 'soft 404: /.env answers with the home page', evidence: site({ probes: soft404(['/.env', '/.env.local', '/.env.production']) }), want: 'pass' },
  { id: 'sec-env-file-public', name: 'real .env served', evidence: site({ probes: probes({ '/.env': { status: 200, type: 'application/octet-stream', length: 180, sample: 'DATABASE_URL=***\nSTRIPE_SECRET_KEY=***\nNEXT_PUBLIC_SITE=***\n' } }) }), want: 'fail' },
  { id: 'sec-env-file-public', name: 'plain text that is not an env file', evidence: site({ probes: probes({ '/.env': { status: 200, type: 'text/plain', length: 20, sample: 'Not found' } }) }), want: 'pass' },

  // .git
  { id: 'sec-git-public', name: 'soft 404 for .git', evidence: site({ probes: soft404(['/.git/HEAD', '/.git/config']) }), want: 'pass' },
  { id: 'sec-git-public', name: '.git/HEAD served', evidence: site({ probes: probes({ '/.git/HEAD': { status: 200, type: 'text/plain', length: 23, sample: 'ref: refs/heads/main\n' } }) }), want: 'fail' },

  // .DS_Store
  { id: 'sec-ds-store-public', name: 'soft 404 for .DS_Store', evidence: site({ probes: soft404(['/.DS_Store']) }), want: 'pass' },
  { id: 'sec-ds-store-public', name: '.DS_Store served', evidence: site({ probes: probes({ '/.DS_Store': { status: 200, type: 'application/octet-stream', length: 6148, sample: '\u0000\u0000\u0000\u0001Bud1\u0000\u0000' } }) }), want: 'fail' },
  { id: 'sec-ds-store-public', name: 'unknown binary at .DS_Store', evidence: site({ probes: probes({ '/.DS_Store': { status: 200, type: 'application/octet-stream', length: 10, sample: '\u0000\u0001' } }) }), want: 'warn' },

  // backups
  { id: 'sec-backup-files-public', name: 'soft 404 for backups', evidence: site({ probes: soft404(['/backup.zip', '/db.sql']) }), want: 'pass' },
  { id: 'sec-backup-files-public', name: 'database dump served', evidence: site({ probes: probes({ '/db.sql': { status: 200, type: 'application/sql', length: 900000, sample: '-- MySQL dump 10.13\nCREATE TABLE `users` (' } }) }), want: 'fail' },
  { id: 'sec-backup-files-public', name: 'large unknown file at backup.zip', evidence: site({ probes: probes({ '/backup.zip': { status: 200, type: 'application/octet-stream', length: 52000, sample: '\u0000\u0013junk' } }) }), want: 'warn' },

  // diagnostics pages
  { id: 'sec-debug-pages-public', name: 'soft 404 for phpinfo', evidence: site({ probes: soft404(['/phpinfo.php', '/server-status']) }), want: 'pass' },
  { id: 'sec-debug-pages-public', name: 'phpinfo served', evidence: site({ probes: probes({ '/phpinfo.php': { status: 200, type: 'text/html', length: 90000, sample: '<!DOCTYPE html><html><head><style type="text/css">\nbody {background-color: #fff; color: #222; font-family: sans-serif;}\npre {margin: 0; font-family: monospace;}' } }) }), want: 'fail' },

  // source maps
  { id: 'sec-source-maps-public', name: 'map address answers with the home page', evidence: site({ probes: probes({ '/assets/app.js.map': { status: 200, type: 'text/html', sample: homePage, sourceMap: true } }) }), want: 'pass' },
  { id: 'sec-source-maps-public', name: 'source map served', evidence: site({ probes: probes({ '/assets/app.js.map': { status: 200, type: 'application/json', length: 400000, sample: '{"version":3,"sources":["webpack://app/./src/App.tsx"],"sourcesContent":["import"', sourceMap: true } }) }), want: 'warn' },

  // API docs
  { id: 'sec-api-docs-public', name: 'soft 404 for docs', evidence: site({ probes: soft404(['/swagger.json', '/openapi.json', '/api-docs']) }), want: 'pass' },
  { id: 'sec-api-docs-public', name: 'openapi.json served', evidence: site({ probes: probes({ '/openapi.json': { status: 200, type: 'application/json', length: 30000, sample: '{"openapi":"3.0.1","info":{"title":"Shop API"},"paths":{"/admin/users":{}}}' } }) }), want: 'warn' },

  // GraphQL
  { id: 'sec-graphql-explorer-public', name: 'soft 404 for /graphql', evidence: site({ probes: soft404(['/graphql']) }), want: 'pass' },
  { id: 'sec-graphql-explorer-public', name: 'GraphQL playground public', evidence: site({ probes: probes({ '/graphql': { status: 200, type: 'text/html', length: 5000, sample: '<!DOCTYPE html><html><head><title>GraphQL Playground</title><link href="https://cdn.jsdelivr.net/npm/graphql-playground-react/build/static/css/index.css"' } }) }), want: 'warn' },
  { id: 'sec-graphql-explorer-public', name: 'GraphQL answers JSON', evidence: site({ probes: probes({ '/graphql': { status: 200, type: 'application/json', length: 80, sample: '{"errors":[{"message":"Must provide query string."}]}' } }) }), want: 'manual' },

  // security.txt
  { id: 'sec-security-txt', name: 'soft 404 for security.txt', evidence: site({ probes: soft404(['/.well-known/security.txt']) }), want: 'manual' },
  { id: 'sec-security-txt', name: 'valid security.txt', evidence: site({ probes: probes({ '/.well-known/security.txt': { status: 200, type: 'text/plain', length: 80, sample: 'Contact: mailto:security@shop.example\nExpires: 2099-01-01T00:00:00.000Z\n' } }) }), want: 'pass' },
  { id: 'sec-security-txt', name: 'expired security.txt', evidence: site({ probes: probes({ '/.well-known/security.txt': { status: 200, type: 'text/plain', length: 80, sample: 'Contact: mailto:security@shop.example\nExpires: 2021-01-01T00:00:00.000Z\n' } }) }), want: 'warn' },

  // SPF / DMARC
  { id: 'sec-email-spoofing', name: 'SPF and DMARC reject', evidence: site(), want: 'pass' },
  { id: 'sec-email-spoofing', name: 'DMARC p=none', evidence: site({ dns: { domain: 'shop.example', checked: true, spf: ['v=spf1 include:_spf.google.com ~all'], dmarc: ['v=DMARC1; p=none'], mx: true } }), want: 'warn' },
  { id: 'sec-email-spoofing', name: 'SPF +all', evidence: site({ dns: { domain: 'shop.example', checked: true, spf: ['v=spf1 +all'], dmarc: ['v=DMARC1; p=reject'], mx: true } }), want: 'fail' },
  { id: 'sec-email-spoofing', name: 'no records at all', evidence: site({ dns: { domain: 'shop.example', checked: true, spf: [], dmarc: [], mx: false } }), want: 'warn' },
  { id: 'sec-email-spoofing', name: 'localhost scan', evidence: site({ dns: { domain: 'localhost', checked: false } }), want: 'pass' },

  // session cookies
  { id: 'sec-session-cookie-flags', name: 'no session cookies', evidence: site({ cookies: [cookie({ name: '_ga', domain: '.shop.example', httpOnly: false, ocd: { platform: 'Google Analytics', category: 'Analytics' } })] }), want: 'pass' },
  { id: 'sec-session-cookie-flags', name: 'Stripe fraud cookie and CSRF cookie are readable by design', evidence: site({ cookies: [cookie({ name: '__stripe_sid', httpOnly: false }), cookie({ name: 'XSRF-TOKEN', httpOnly: false })] }), want: 'pass' },
  { id: 'sec-session-cookie-flags', name: 'false alarm: Attentive marketing session cookie set by script', evidence: site({ cookies: [cookie({ name: '__attentive_session_id', httpOnly: false })] }), want: 'pass' },
  { id: 'sec-session-cookie-flags', name: 'PHP session without HttpOnly', evidence: site({ cookies: [cookie({ name: 'PHPSESSID', httpOnly: false })] }), want: 'fail' },
  { id: 'sec-session-cookie-flags', name: 'Supabase browser token', evidence: site({ cookies: [cookie({ name: 'sb-abcd-auth-token', httpOnly: false })] }), want: 'warn' },
  { id: 'sec-session-cookie-flags', name: 'well-set session cookie', evidence: site({ cookies: [cookie({ name: 'connect.sid' })] }), want: 'pass' },

  // CORS
  { id: 'sec-cors-open-api', name: 'public catalog with ACAO * is fine', evidence: site({ json: [json({ allowOrigin: '*' })] }), want: 'pass' },
  { id: 'sec-cors-open-api', name: 'user data with ACAO *', evidence: site({ json: [json({ url: 'https://api.shop.example/me', allowOrigin: '*', keys: ['id', 'email', 'first_name'], rows: null })] }), want: 'warn' },

  // sensitive JSON fields
  { id: 'sec-api-sensitive-fields', name: 'ordinary product API', evidence: site({ json: [json()] }), want: 'pass' },
  { id: 'sec-api-sensitive-fields', name: 'password hash in response', evidence: site({ json: [json({ url: 'https://shop.example/api/users', keys: ['id', 'email', 'password_hash'] })] }), want: 'fail' },
  { id: 'sec-api-sensitive-fields', name: 'list of user emails for an anonymous visitor', evidence: site({ json: [json({ url: 'https://shop.example/api/reviews', keys: ['id', 'text', 'email'], rows: 40 })] }), want: 'warn' },
  { id: 'sec-api-sensitive-fields', name: 'single record with an email (the visitor\'s own newsletter echo)', evidence: site({ json: [json({ keys: ['ok', 'email'], rows: null })] }), want: 'pass' },

  // mixed content
  { id: 'sec-mixed-content', name: 'all HTTPS', evidence: site({ requests: [req('https://cdn.shop.example/a.png', 'image')] }), want: 'pass' },
  { id: 'sec-mixed-content', name: 'form posts over HTTP', evidence: site({ forms: [{ action: 'http://shop.example/subscribe', method: 'post', inputs: [], buttons: ['Join'], text: '' }] }), want: 'fail' },
  { id: 'sec-mixed-content', name: 'HTTP image only', evidence: site({ requests: [req('http://images.partner.example/banner.png', 'image')] }), want: 'warn' },
  { id: 'sec-mixed-content', name: 'local dev reference is ignored', evidence: site({ requests: [req('http://localhost:3000/x.png', 'image')] }), want: 'pass' },

  // compromised hosts
  { id: 'sec-compromised-script-hosts', name: 'cdnjs polyfill copy is fine', evidence: site({ requests: [req('https://cdnjs.cloudflare.com/polyfill/v3/polyfill.min.js', 'script')] }), want: 'pass' },
  { id: 'sec-compromised-script-hosts', name: 'polyfill.io script', evidence: site({ html: '<html><head><script src="https://cdn.polyfill.io/v3/polyfill.min.js"></script></head></html>' }), want: 'fail' },

  // SRI
  { id: 'sec-sri-missing', name: 'vendor tag manager without SRI is not flagged', evidence: site({ html: '<script src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>' }), want: 'pass' },
  { id: 'sec-sri-missing', name: 'pinned CDN library with integrity', evidence: site({ html: '<script src="https://cdn.jsdelivr.net/npm/alpinejs@3.14.1/dist/cdn.min.js" integrity="sha384-abc" crossorigin="anonymous"></script>' }), want: 'pass' },
  { id: 'sec-sri-missing', name: 'pinned CDN library without integrity', evidence: site({ html: '<script src="https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js"></script>' }), want: 'warn' },

  // outdated libraries
  { id: 'sec-outdated-libraries', name: 'current jQuery from WordPress', evidence: site({ requests: [req('https://shop.example/wp-includes/js/jquery/jquery.min.js?ver=3.7.1', 'script')] }), want: 'pass' },
  { id: 'sec-outdated-libraries', name: 'jQuery 1.12.4', evidence: site({ html: '<script src="https://code.jquery.com/jquery-1.12.4.min.js"></script>' }), want: 'warn' },
  { id: 'sec-outdated-libraries', name: 'old Bootstrap from the file banner', evidence: withScripts(script('/*!\n * Bootstrap v4.1.3 (https://getbootstrap.com/)\n */', 'https://shop.example/js/bootstrap.min.js')), want: 'warn' },
  { id: 'sec-outdated-libraries', name: 'Bootstrap 5', evidence: withScripts(script('/*!\n * Bootstrap v5.3.3 (https://getbootstrap.com/)\n */', 'https://shop.example/js/bootstrap.min.js')), want: 'pass' },

  // WordPress
  { id: 'sec-wordpress-version', name: 'not WordPress', evidence: site(), want: 'pass' },
  { id: 'sec-wordpress-version', name: 'WordPress 6.10 is current', evidence: site({ html: '<meta name="generator" content="WordPress 6.10"><link href="/wp-content/plugins/woocommerce/a.css">' }), want: 'pass' },
  { id: 'sec-wordpress-version', name: 'WordPress 5.8', evidence: site({ html: '<meta name="generator" content="WordPress 5.8.2"><script src="/wp-content/plugins/contact-form-7/x.js"></script>' }), want: 'warn' },

  // debug mode
  { id: 'sec-debug-mode', name: 'production site', evidence: site({ requests: [req('https://shop.example/_next/static/chunks/main.js', 'script')] }), want: 'pass' },
  { id: 'sec-debug-mode', name: 'Vite dev server in production', evidence: site({ requests: [req('https://shop.example/@vite/client', 'script')] }), want: 'fail' },
  { id: 'sec-debug-mode', name: 'Python traceback on missing page', evidence: site({ probes: probes({ '/this-page-should-not-exist-ps404': { status: 200, type: 'text/plain', sample: 'Traceback (most recent call last):\n  File "/app/main.py", line 3' } }) }), want: 'warn' },

  // directory listing
  { id: 'sec-directory-listing', name: 'no listing', evidence: site(), want: 'pass' },
  { id: 'sec-directory-listing', name: 'Index of / on the home page', evidence: site({ html: '<html><head><title>Index of /</title></head><body><h1>Index of /</h1></body></html>' }), want: 'fail' },

  // server versions
  { id: 'sec-server-versions', name: 'nginx without version', evidence: site({ headers: { server: 'nginx' } }), want: 'pass' },
  { id: 'sec-server-versions', name: 'current PHP', evidence: site({ headers: { 'x-powered-by': 'PHP/8.3.4' } }), want: 'pass' },
  { id: 'sec-server-versions', name: 'PHP 7.4 and Apache 2.2', evidence: site({ headers: { server: 'Apache/2.2.15 (CentOS)', 'x-powered-by': 'PHP/7.4.33' } }), want: 'warn' },

  // robots.txt
  { id: 'sec-robots-sensitive-paths', name: 'standard WordPress robots.txt', evidence: site({ probes: probes({ '/robots.txt': { status: 200, type: 'text/plain', sample: 'User-agent: *\nDisallow: /wp-admin/\nAllow: /wp-admin/admin-ajax.php\n' } }) }), want: 'pass' },
  { id: 'sec-robots-sensitive-paths', name: 'robots.txt names backups and staging', evidence: site({ probes: probes({ '/robots.txt': { status: 200, type: 'text/plain', sample: 'User-agent: *\nDisallow: /backup/\nDisallow: /staging/\n' } }) }), want: 'warn' },

  // card fields
  { id: 'sec-card-fields-on-page', name: 'no payment on the home page', evidence: site(), want: 'pass' },
  { id: 'sec-card-fields-on-page', name: 'Stripe Elements on the page with third-party tags', evidence: site({ requests: [req('https://js.stripe.com/v3/', 'script'), req('https://www.googletagmanager.com/gtm.js?id=GTM-1', 'script')] }), want: 'manual' },
  { id: 'sec-card-fields-on-page', name: 'own card number field', evidence: site({ forms: [{ action: '/pay', method: 'post', inputs: [{ tag: 'input', type: 'text', name: 'card_number', autocomplete: 'cc-number', required: true, checked: false, label: 'Card number' }], buttons: ['Pay'], text: 'Pay now' }] }), want: 'warn' },

  // sign-up bots
  { id: 'sec-signup-bot-protection', name: 'newsletter form only', evidence: site({ forms: [{ action: '/subscribe', method: 'post', inputs: [{ tag: 'input', type: 'email', name: 'email' }], buttons: ['Subscribe'], text: 'Join our list' }] }), want: 'pass' },
  { id: 'sec-signup-bot-protection', name: 'sign-up form with Turnstile', evidence: site({ requests: [req('https://challenges.cloudflare.com/turnstile/v0/api.js', 'script')], forms: [{ action: '/signup', method: 'post', inputs: [{ tag: 'input', type: 'email', name: 'email' }, { tag: 'input', type: 'password', name: 'password' }], buttons: ['Sign up'], text: '' }] }), want: 'pass' },
  { id: 'sec-signup-bot-protection', name: 'sign-up form, no CAPTCHA', evidence: site({ forms: [{ action: '/signup', method: 'post', inputs: [{ tag: 'input', type: 'email', name: 'email' }, { tag: 'input', type: 'password', name: 'password' }], buttons: ['Create account'], text: '' }] }), want: 'manual' },
];
