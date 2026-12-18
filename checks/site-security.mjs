// Security checks a website scan can see: keys shipped to the browser, files that should never be
// public, script supply chain, email spoofing records, session cookies and API responses.
// Every check reads only the evidence collect.mjs and collect-extra.mjs recorded. Probes are
// content-verified, because many hosts answer every address with the home page ("soft 404").
import { list } from '../checks.mjs';
import { hostOf, sameSite } from '../domains.mjs';

const FTC = { region: 'US', law: 'FTC Act (unreasonable data security)', cite: '15 U.S.C. 45' };
const CA_BREACH = { region: 'US-CA', law: 'CCPA/CPRA data-breach right to sue (reasonable security)', cite: 'Civ. Code 1798.150' };
const GDPR32 = { region: 'EU', law: 'GDPR', cite: 'Art. 32' };
const UKGDPR32 = { region: 'UK', law: 'UK GDPR', cite: 'Art. 32' };
const SEC = [FTC, CA_BREACH, GDPR32, UKGDPR32];
const PCI = { region: 'US', law: 'PCI DSS v4.0.1 (card network contracts, not a statute)', cite: 'Req. 6.4.3, 11.6.1; SAQ A eligibility' };

// ---------- shared readers ----------

const scriptsOf = (ev) => ev.scripts ?? [];
// Code the site itself ships: first-party script files plus inline scripts in the page.
const ownCode = (ev) => [
  ...scriptsOf(ev).filter((s) => s.firstParty).map((s) => ({ where: shortUrl(s.url), text: s.text ?? '' })),
  { where: 'inline script in the home page', text: inlineScripts(ev.html ?? '') },
];
const inlineScripts = (html) => [...html.matchAll(/<script\b(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)].map((m) => m[1]).join('\n');
const shortUrl = (u) => { try { const x = new URL(u); return x.hostname + x.pathname; } catch { return String(u).slice(0, 120); } };
const lineOf = (text, index) => text.slice(0, index).split('\n').length;

const probeAt = (ev, path) => (ev.probes ?? []).find((p) => p.path === path);
const baseline = (ev) => probeAt(ev, '/this-page-should-not-exist-ps404');
const looksHtml = (p) => /html/i.test(p?.type ?? '') || /^\s*(<!doctype|<html|<head|<body|<!--)/i.test(p?.sample ?? '');
// A 200 that repeats the soft-404 page is not the file.
const sameAsBaseline = (ev, p) => { const b = baseline(ev); return !!b && b.status === 200 && b.sample && b.sample === p.sample; };
const served = (ev, path) => { const p = probeAt(ev, path); return p && p.status === 200 && !sameAsBaseline(ev, p) ? p : null; };

// Placeholder values in docs and templates are not keys.
const placeholder = (v) => /x{6,}|X{6,}|your|example|placeholder|dummy|sample|\*{3}|0{12}|1234567890|abcdefghij/i.test(v);
const mixed = (v) => /\d/.test(v) && /[A-Za-z]/.test(v);

function decodeJwtRole(token) {
  try { return JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString()).role ?? null; } catch { return null; }
}

// Secret keys: anyone holding one can spend money or read data as the business.
const SECRET_PATTERNS = [
  ['Stripe live secret key', /\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}/g, 'fail'],
  ['Stripe test secret key', /\bsk_test_[0-9a-zA-Z]{20,}/g, 'warn'],
  ['Supabase secret key', /\bsb_secret_[0-9a-zA-Z_-]{20,}/g, 'fail'],
  ['AWS access key', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, 'warn'],
  ['Private key', /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/g, 'fail'],
  ['GitHub token', /\b(?:gh[pousr]_[0-9A-Za-z]{36,}|github_pat_[0-9A-Za-z_]{60,})/g, 'fail'],
  ['Slack token', /\bxox[abpr]-[0-9]{6,}-[0-9A-Za-z-]{10,}/g, 'fail'],
  ['SendGrid API key', /\bSG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}\b/g, 'fail'],
  ['Mailgun API key', /\bkey-[0-9a-f]{32}\b/g, 'warn'],
  ['Twilio auth token or API key', /\b(?:SK[0-9a-f]{32}|AC[0-9a-f]{32}\W{1,6}[0-9a-f]{32})\b/g, 'warn'],
  ['Shopify admin token', /\bshp(?:at|ss|ca|pa)_[0-9a-fA-F]{32}\b/g, 'fail'],
  ['Resend API key', /\bre_[0-9A-Za-z]{8,}_[0-9A-Za-z]{20,}/g, 'fail'],
  ['Shippo live token', /\bshippo_live_[0-9a-f]{20,}/g, 'fail'],
  ['Google service account', /"type"\s*:\s*"service_account"[\s\S]{0,400}"private_key"/g, 'fail'],
];
// AI provider keys. Each call is billed to the key's owner, so a shipped key is an open tab.
const AI_KEY_PATTERNS = [
  ['OpenAI key', /\bsk-(?:proj|svcacct|admin)-[0-9A-Za-z_-]{40,}|\bsk-[0-9A-Za-z]{20}T3BlbkFJ[0-9A-Za-z]{20}\b|\bsk-[0-9A-Za-z]{48}\b/g],
  ['Anthropic key', /\bsk-ant-(?:api|admin)\d{2}-[0-9A-Za-z_-]{80,}/g],
  ['OpenRouter key', /\bsk-or-v1-[0-9a-f]{64}\b/g],
  ['Groq key', /\bgsk_[0-9A-Za-z]{50,}\b/g],
  ['xAI key', /\bxai-[0-9A-Za-z]{70,}\b/g],
  ['Replicate token', /\br8_[0-9A-Za-z]{37}\b/g],
  ['Hugging Face token', /\bhf_[0-9A-Za-z]{34}\b/g],
];
const AI_HOSTS = /^(api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|api\.mistral\.ai|api\.groq\.com|api\.cohere\.(ai|com)|api\.together\.(xyz|ai)|openrouter\.ai|api\.deepseek\.com|api\.x\.ai|api\.perplexity\.ai|api\.replicate\.com|api-inference\.huggingface\.co|api\.elevenlabs\.io|api\.fireworks\.ai)$/i;

function findKeys(ev, patterns) {
  const out = [];
  for (const { where, text } of ownCode(ev)) {
    for (const [kind, re, level] of patterns) {
      for (const m of text.matchAll(re)) {
        if (placeholder(m[0]) || (!/PRIVATE KEY|service_account/.test(kind) && !mixed(m[0]))) continue;
        out.push({ kind, level: level ?? 'fail', where, line: lineOf(text, m.index) });
      }
    }
  }
  return dedupe(out);
}
const dedupe = (items) => [...new Map(items.map((i) => [`${i.kind}|${i.where}`, i])).values()];
const describeKey = (k) => `${k.kind} in ${k.where}, line ${k.line}`;

function supabaseJwts(ev) {
  const out = [];
  for (const { where, text } of ownCode(ev)) {
    for (const m of text.matchAll(/eyJ[0-9A-Za-z_-]{10,}\.eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}/g)) {
      const role = decodeJwtRole(m[0]);
      if (role === 'service_role' || role === 'anon') out.push({ kind: role === 'anon' ? 'Supabase anon key' : 'Supabase service-role key', role, where, line: lineOf(text, m.index) });
    }
  }
  return dedupe(out);
}

// <script src> tags in the rendered page, with their attributes.
const scriptTags = (html) => [...(html ?? '').matchAll(/<script\b([^>]*)>/gi)].map((m) => {
  const attrs = m[1];
  const src = /\bsrc\s*=\s*["']([^"']+)["']/i.exec(attrs)?.[1];
  return src ? { src, integrity: /\bintegrity\s*=/i.test(attrs) } : null;
}).filter(Boolean);

// ---------- checks ----------

export const checks = [
  {
    id: 'sec-secrets-in-scripts',
    area: 'Security',
    title: 'No secret keys in the JavaScript the site sends to visitors',
    fix: 'Revoke the key at the provider now, create a new one, keep it only in server-side environment variables, and call the provider from a server route.',
    rules: [...SEC, { region: 'US', law: 'FTC Act (Drizly order: credentials exposed in code)', cite: '15 U.S.C. 45; In re Drizly (2022)' }],
    run: (ev) => {
      const keys = findKeys(ev, SECRET_PATTERNS);
      const jwts = supabaseJwts(ev);
      const service = jwts.filter((j) => j.role === 'service_role');
      const hits = [...keys, ...service.map((j) => ({ ...j, level: 'fail' }))];
      const publishable = [
        ...ownCode(ev).flatMap(({ where, text }) => [...text.matchAll(/\bpk_live_[0-9A-Za-z]{20,}|\bsb_publishable_[0-9A-Za-z_-]{20,}/g)].map((m) => `${m[0].startsWith('pk_') ? 'Stripe publishable key' : 'Supabase publishable key'} in ${where}`)),
        ...jwts.filter((j) => j.role === 'anon').map((j) => `Supabase anon key in ${j.where}`),
      ];
      const note = publishable.length ? ` Publishable keys seen (meant to be public, not a problem by themselves): ${list([...new Set(publishable)], 4)}.` : '';
      if (!hits.length) return { status: 'pass', detail: `No secret key formats were found in ${scriptsOf(ev).filter((s) => s.firstParty).length} first-party script(s) or the page's inline scripts.${note}` };
      const fail = hits.some((h) => h.level === 'fail');
      return {
        status: fail ? 'fail' : 'warn',
        detail: `The site's own JavaScript contains ${hits.length} secret key(s): ${list(hits.map(describeKey), 5)}. Anyone can read a site's JavaScript, and bots collect keys from it within hours.${fail ? '' : ' These key kinds are lower risk alone (a test key, or an ID that needs a matching secret), but they still belong on a server.'}${note}`,
        fix: `Revoke each key at its provider now (${list([...new Set(hits.map((h) => h.kind))])}), create a new one, store it only in server-side environment variables (never a NEXT_PUBLIC_, VITE_ or EXPO_PUBLIC_ variable), and make the call from a server route.`,
        evidence: hits.map(describeKey),
      };
    },
  },
  {
    id: 'sec-ai-key-in-browser',
    area: 'Security',
    title: 'AI provider keys stay on the server',
    fix: 'Move AI calls to a server route that holds the key, add per-user rate limits, and set a monthly spend cap at the provider.',
    rules: [...SEC, { region: 'US', law: 'OWASP LLM Top 10 (industry standard, not a statute)', cite: 'LLM10:2025 Unbounded Consumption' }],
    run: (ev) => {
      const keys = findKeys(ev, AI_KEY_PATTERNS);
      const calls = [...new Map((ev.requests ?? []).filter((r) => AI_HOSTS.test(r.host ?? hostOf(r.url))).map((r) => [r.host ?? hostOf(r.url), r])).values()];
      const keyInUrl = (ev.requests ?? []).filter((r) => AI_HOSTS.test(r.host ?? hostOf(r.url)) && /[?&](key|api_key|apikey)=/i.test(r.url));
      if (!keys.length && !calls.length) return { status: 'pass', detail: 'No AI provider key was found in the site\'s scripts, and the page made no request straight to an AI provider\'s API.' };
      const ephemeral = calls.length && calls.every((r) => /\/realtime|\/client_secrets|ephemeral/i.test(r.url));
      const evidence = [...keys.map(describeKey), ...calls.map((r) => `browser request: ${shortUrl(r.url)}`)];
      if (keys.length || keyInUrl.length) return {
        status: 'fail',
        detail: `${keys.length ? `The site's JavaScript contains ${list(keys.map(describeKey), 4)}.` : ''}${keyInUrl.length ? ` The browser sent a key in the address of a request to ${list([...new Set(keyInUrl.map((r) => r.host))])}.` : ''} Anyone can copy the key and run up the bill, or use it to reach other data in the account.`.trim(),
        fix: `Revoke the key now (${list([...new Set([...keys.map((k) => `${k.kind.replace(/ (key|token)$/, '')} dashboard`), ...keyInUrl.map((r) => (/googleapis/.test(r.host) ? 'Google Cloud Console or Google AI Studio' : `${r.host} account`))])])}), move the AI call to a server route that holds the new key in a server-side environment variable, remove dangerouslyAllowBrowser if the code sets it, and set a spend cap at the provider.`,
        evidence,
      };
      if (ephemeral) return { status: 'pass', detail: `The page talks to ${list(calls.map((r) => r.host))} through a realtime or short-lived session address, which uses a temporary token rather than the account key.`, evidence };
      return {
        status: 'warn',
        detail: `The browser called ${list(calls.map((r) => r.host))} directly. These APIs need a key in the request header, so the key is in the visitor's browser, unless visitors type in their own key.`,
        fix: 'If the site supplies the key, move these calls to a server route that holds it, rate-limit per user, and set a spend cap at the provider. If visitors bring their own key, say so on the page and keep it out of storage other scripts can read.',
        evidence,
      };
    },
  },
  {
    id: 'sec-google-api-key',
    area: 'Security',
    title: 'Google API keys in the page are restricted',
    fix: 'In Google Cloud Console, under APIs and Services, Credentials, restrict each key to your website addresses and to only the APIs it needs. Make sure the Generative Language (Gemini) API is not allowed.',
    rules: [...SEC, { region: 'US', law: 'OWASP API Security Top 10 (industry standard, not a statute)', cite: 'API8:2023 Security Misconfiguration' }],
    run: (ev) => {
      const seen = new Map();
      for (const { where, text } of ownCode(ev)) {
        for (const m of text.matchAll(/AIza[0-9A-Za-z_-]{35}/g)) {
          const near = text.slice(Math.max(0, m.index - 300), m.index + 300);
          seen.set(m[0], `${/authDomain|firebase/i.test(near) ? 'Firebase config' : 'Google key'} in ${where}`);
        }
      }
      for (const r of ev.requests ?? []) {
        const k = /[?&]key=(AIza[0-9A-Za-z_-]{35})/.exec(r.url)?.[1];
        if (k && !seen.has(k)) seen.set(k, `key sent to ${r.host ?? hostOf(r.url)}`);
      }
      if (!seen.size) return { status: 'pass', detail: 'No Google API key (AIza...) was found in the site\'s scripts or request addresses.' };
      const where = [...seen.values()];
      return {
        status: 'warn',
        detail: `The page exposes ${seen.size} Google API key(s): ${list(where, 4)}. Maps and Firebase keys are meant to be public, but since Gemini launched, an unrestricted key in the same Google Cloud project can also call Gemini and bill the owner. The scan cannot see a key's restrictions without calling Google.`,
        fix: 'In Google Cloud Console, under APIs and Services, Credentials, open each key and set an application restriction (your website addresses) and an API restriction listing only the APIs the page uses (Maps JavaScript, Firebase). Confirm the Generative Language API is not on the list, and put Gemini calls behind a server route with its own key.',
        evidence: where,
      };
    },
  },
  {
    id: 'sec-backend-rules',
    area: 'Security',
    title: 'Database rules protect data the browser can reach',
    fix: 'Turn on row level security for every Supabase table, or write Firebase rules that check the user owns the record, then test with the public key.',
    rules: [...SEC, { region: 'US', law: 'OWASP Top 10 (industry standard, not a statute)', cite: 'A01:2025 Broken Access Control' }],
    run: (ev) => {
      const code = ownCode(ev).map((c) => c.text).join('\n');
      const hosts = (ev.requests ?? []).map((r) => r.host ?? hostOf(r.url));
      const supabase = hosts.some((h) => /\.supabase\.co$/i.test(h)) || /\.supabase\.co\b/.test(code);
      const firebase = hosts.some((h) => /firestore\.googleapis\.com|firebaseio\.com|firebasestorage\.googleapis\.com/i.test(h)) || /firebaseio\.com|firestore\.googleapis|authDomain\s*:\s*["'][^"']+\.firebaseapp\.com/.test(code);
      if (!supabase && !firebase) return { status: 'pass', detail: 'The page shows no sign of a browser-side Supabase or Firebase connection, so this check does not apply.' };
      const names = [supabase && 'Supabase', firebase && 'Firebase'].filter(Boolean);
      return {
        status: 'manual',
        detail: `The browser talks to ${names.join(' and ')} directly with a public key. That key is fine to publish only if the database rules stop each visitor from reading or changing other people's records. The scan cannot read those rules from outside.`,
        fix: `${supabase ? 'In Supabase, open Table Editor and confirm "RLS enabled" on every table and view in the public schema, with no policy that is just "using (true)" on private data. ' : ''}${firebase ? 'In Firebase, confirm Firestore, Realtime Database and Storage rules check request.auth.uid against the record owner, not only "request.auth != null". ' : ''}Then try reading another user's row with the public key to prove it fails.`,
        evidence: names.map((n) => `browser connects to ${n}`),
      };
    },
  },
  {
    id: 'sec-system-prompt-in-browser',
    area: 'Security',
    title: 'AI system prompts are not shipped to the browser',
    fix: 'Keep system prompts on the server and assume anything in them will become public.',
    rules: [FTC, GDPR32, UKGDPR32, { region: 'US', law: 'OWASP LLM Top 10 (industry standard, not a statute)', cite: 'LLM07:2025 System Prompt Leakage' }],
    run: (ev) => {
      const hits = [];
      for (const { where, text } of ownCode(ev)) {
        const m = /role\s*:\s*["']system["']\s*,\s*content\s*:\s*[`"']([^`"']{40,})/.exec(text)
          ?? /[`"'](You are (?:a|an) [^`"']{0,120}(?:assistant|chatbot|AI|agent|bot)\b[^`"']{20,})/.exec(text);
        if (m) hits.push({ where, line: lineOf(text, m.index), secretish: /do not (reveal|share|tell)|never (reveal|mention)|internal|confidential|discount code|password/i.test(m[1]) });
      }
      if (!hits.length) return { status: 'pass', detail: 'No AI system prompt text was found in the site\'s own scripts.' };
      return {
        status: 'warn',
        detail: `AI instructions ship to every visitor in ${list(hits.map((h) => `${h.where}, line ${h.line}`), 4)}${hits.some((h) => h.secretish) ? ', and the text includes words such as "do not reveal" or "confidential", so it holds something meant to stay private' : ''}. A visitor can read or rewrite these instructions, and if the browser sends them, can replace them.`,
        fix: 'Move the system prompt into the server route that calls the AI provider, and remove secrets, discount codes and internal rules from it. The browser should send only the visitor\'s message.',
        evidence: hits.map((h) => `${h.where}, line ${h.line}`),
      };
    },
  },
  {
    id: 'sec-env-file-public',
    area: 'Security',
    title: 'No .env file is served from the site',
    fix: 'Delete the .env file from the public web folder, block dotfiles in the server config, and rotate every key it held.',
    rules: SEC,
    run: (ev) => {
      const exposed = ['/.env', '/.env.local', '/.env.production'].map((p) => served(ev, p))
        .filter((p) => p && !looksHtml(p) && (p.sample.match(/^\s*(?:export\s+)?[A-Z][A-Z0-9_]*\s*=/gm) ?? []).length >= 2);
      if (!exposed.length) return { status: 'pass', detail: 'Requests for /.env, /.env.local and /.env.production returned no environment file (an HTML page answering every address does not count).' };
      const names = [...new Set(exposed.flatMap((p) => [...p.sample.matchAll(/^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=/gm)].map((m) => m[1])))];
      return {
        status: 'fail',
        detail: `Anyone can download ${list(exposed.map((p) => p.path))}. It lists settings such as ${list(names, 6)}. Bots scan every site for this file, so treat every key in it as stolen.`,
        fix: `Remove ${list(exposed.map((p) => p.path))} from the public folder, block files starting with a dot in the server or host config, then rotate every key and password it listed (${list(names, 6)}).`,
        evidence: exposed.map((p) => `${p.path}: HTTP 200, ${p.type || 'no content type'}, variable names ${list(names, 6)}`),
      };
    },
  },
  {
    id: 'sec-git-public',
    area: 'Security',
    title: 'The .git folder is not served from the site',
    fix: 'Block /.git in the server config or deploy only the build output, then rotate any key that was ever committed.',
    rules: SEC,
    run: (ev) => {
      const head = served(ev, '/.git/HEAD');
      const config = served(ev, '/.git/config');
      const hits = [
        head && /^\s*(ref: refs\/|[0-9a-f]{40}\s*$)/.test(head.sample) && '/.git/HEAD',
        config && /^\s*\[core\]/m.test(config.sample) && '/.git/config',
      ].filter(Boolean);
      if (!hits.length) return { status: 'pass', detail: 'Requests for /.git/HEAD and /.git/config returned no git data.' };
      return {
        status: 'fail',
        detail: `The site serves ${list(hits)}. With the .git folder public, free tools download the whole source history, including any key ever committed.`,
        fix: 'Block every path under /.git in the server or host config (or deploy only the build folder), then rotate every key and password that has ever been in the repository history.',
        evidence: hits.map((p) => `${p}: HTTP 200 with git content`),
      };
    },
  },
  {
    id: 'sec-ds-store-public',
    area: 'Security',
    title: 'No .DS_Store file is served from the site',
    fix: 'Delete .DS_Store files from the deployed folder and block dotfiles in the server config.',
    rules: [GDPR32, UKGDPR32, FTC],
    run: (ev) => {
      const p = served(ev, '/.DS_Store');
      if (!p || looksHtml(p)) return { status: 'pass', detail: 'A request for /.DS_Store returned no Mac folder index.' };
      if (/Bud1/.test(p.sample)) return {
        status: 'fail',
        detail: 'The site serves /.DS_Store, a Mac folder index that lists file names in the web folder, including backups and private files that are not linked anywhere.',
        fix: 'Delete .DS_Store files from the deployed folder, add .DS_Store to .gitignore, and block files starting with a dot in the server config.',
        evidence: [`/.DS_Store: HTTP 200, ${p.type || 'no content type'}`],
      };
      return {
        status: 'warn',
        detail: `/.DS_Store returned HTTP 200 with content type ${p.type || '(none)'}, which is not a web page, but the scan could not confirm it is a Mac folder index.`,
        fix: 'Open /.DS_Store on the site. If it downloads a file, delete it from the deployed folder and block dotfiles in the server config.',
        evidence: [`/.DS_Store: HTTP 200, ${p.type || 'no content type'}`],
      };
    },
  },
  {
    id: 'sec-backup-files-public',
    area: 'Security',
    title: 'No backup or database dump is served from the site',
    fix: 'Delete backup and dump files from the web folder and keep backups in private storage.',
    rules: [...SEC, { region: 'EU', law: 'GDPR', cite: 'Art. 33-34 (breach notice within 72 hours)' }],
    run: (ev) => {
      const out = [];
      const zip = served(ev, '/backup.zip');
      if (zip && !looksHtml(zip)) out.push({ path: '/backup.zip', sure: /^PK/.test(zip.sample), p: zip });
      const sql = served(ev, '/db.sql');
      if (sql && !looksHtml(sql)) out.push({ path: '/db.sql', sure: /CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump|-- Dump/i.test(sql.sample), p: sql });
      const real = out.filter((o) => o.sure || o.p.length > 1000);
      if (!real.length) return { status: 'pass', detail: 'Requests for /backup.zip and /db.sql returned no archive or database dump.' };
      const sure = real.some((o) => o.sure);
      return {
        status: sure ? 'fail' : 'warn',
        detail: `${list(real.map((o) => `${o.path} (${o.p.type || 'no content type'}, ${o.p.length} bytes${o.sure ? ', content matches the file type' : ''})`))} can be downloaded by anyone. Site backups and database dumps usually hold customer records and password hashes${sure ? ', which would make this a reportable breach' : ''}.`,
        fix: `Delete ${list(real.map((o) => o.path))} from the web folder now, keep backups in private storage, and check the server logs for past downloads. If it held personal data and was downloaded, breach notice rules apply (72 hours under GDPR Art. 33).`,
        evidence: real.map((o) => `${o.path}: HTTP 200, ${o.p.type || 'no content type'}`),
      };
    },
  },
  {
    id: 'sec-debug-pages-public',
    area: 'Security',
    title: 'No server diagnostics page is public',
    fix: 'Delete phpinfo files and restrict /server-status to localhost.',
    rules: SEC,
    run: (ev) => {
      const hits = [];
      const info = served(ev, '/phpinfo.php');
      if (info && /phpinfo\(\)|PHP Version \d|\.e \{background-color: #ccf|font-family: sans-serif;\}\s*pre \{margin: 0; font-family: monospace;\}/.test(info.sample)) hits.push(['/phpinfo.php', 'PHP configuration page (versions, paths, and often environment variables)']);
      const status = served(ev, '/server-status');
      if (status && /Apache Server Status|<title>Apache Status/i.test(status.sample)) hits.push(['/server-status', 'Apache status page (live visitor addresses and requested URLs)']);
      if (!hits.length) return { status: 'pass', detail: 'Requests for /phpinfo.php and /server-status returned no diagnostics page.' };
      return {
        status: 'fail',
        detail: `Anyone can open ${list(hits.map(([p, what]) => `${p}, a ${what}`))}.`,
        fix: `${hits.some(([p]) => p === '/phpinfo.php') ? 'Delete phpinfo.php from the server. ' : ''}${hits.some(([p]) => p === '/server-status') ? 'In the Apache config, wrap the server-status handler in "Require local" or remove mod_status.' : ''}`.trim(),
        evidence: hits.map(([p]) => `${p}: HTTP 200 with diagnostics content`),
      };
    },
  },
  {
    id: 'sec-source-maps-public',
    area: 'Security',
    title: 'Source maps are not public',
    fix: 'Turn off production source maps, or upload them to your error tracker and delete them from the public build.',
    rules: [GDPR32, UKGDPR32, FTC],
    run: (ev) => {
      const maps = (ev.probes ?? []).filter((p) => p.sourceMap && p.status === 200 && !looksHtml(p) && /"version"\s*:\s*3/.test(p.sample) && /"(sources|mappings|names|file)"/.test(p.sample));
      if (!maps.length) {
        const tried = (ev.probes ?? []).filter((p) => p.sourceMap).length;
        return { status: 'pass', detail: tried ? `None of the ${tried} source map address(es) the scan tried returned a source map.` : 'The scan found no first-party script to try a source map for.' };
      }
      const full = maps.some((p) => /sourcesContent/.test(p.sample));
      return {
        status: 'warn',
        detail: `${list(maps.map((p) => p.path))} ${maps.length === 1 ? 'is' : 'are'} public. A source map rebuilds the original source code${full ? ', and this one embeds the full source text' : ''}, including comments, internal API routes and any key compiled in.`,
        fix: 'Turn off public source maps (Next.js: productionBrowserSourceMaps false; Vite: build.sourcemap false or "hidden"; webpack: devtool "hidden-source-map"), upload maps to your error tracker instead, and delete the .map files from the deployed folder.',
        evidence: maps.map((p) => `${p.path}: HTTP 200, source map JSON`),
      };
    },
  },
  {
    id: 'sec-api-docs-public',
    area: 'Security',
    title: 'API documentation is not public by accident',
    fix: 'Serve Swagger or OpenAPI docs only in development or behind a login.',
    rules: [GDPR32, UKGDPR32, FTC, { region: 'US', law: 'OWASP API Security Top 10 (industry standard, not a statute)', cite: 'API9:2023 Improper Inventory Management' }],
    run: (ev) => {
      const hits = ['/swagger.json', '/openapi.json', '/api-docs'].map((path) => served(ev, path))
        .filter((p) => p && (/"(openapi|swagger)"\s*:/.test(p.sample) || (looksHtml(p) && /swagger-ui|redoc|SwaggerUIBundle/i.test(p.sample))));
      if (!hits.length) return { status: 'pass', detail: 'Requests for /swagger.json, /openapi.json and /api-docs returned no API description.' };
      return {
        status: 'warn',
        detail: `${list(hits.map((p) => p.path))} publishes a map of the site's API: every route, its parameters and data shapes, often including admin and internal routes. Fine for a public developer API; a gift to attackers for a private one.`,
        fix: 'If this API is not meant for outside developers, serve the docs only in development (wrap the Swagger setup in an environment check) or put them behind a login. If it is public, check that no internal or admin route is listed.',
        evidence: hits.map((p) => `${p.path}: HTTP 200, ${p.type || 'no content type'}`),
      };
    },
  },
  {
    id: 'sec-graphql-explorer-public',
    area: 'Security',
    title: 'GraphQL explorer and schema are not public',
    fix: 'Turn off GraphQL introspection and the playground in production.',
    rules: [GDPR32, UKGDPR32, FTC, { region: 'US', law: 'OWASP API Security Top 10 (industry standard, not a statute)', cite: 'API8:2023, API9:2023' }],
    run: (ev) => {
      const p = served(ev, '/graphql');
      if (!p) return { status: 'pass', detail: 'GET /graphql returned no GraphQL explorer or answer.' };
      if (looksHtml(p) && /graphiql|graphql-playground|apollo|altair|embeddable-sandbox/i.test(p.sample)) return {
        status: 'warn',
        detail: '/graphql opens an interactive GraphQL explorer to anyone. Explorers usually run with introspection on, which hands out the full schema: every type, field and mutation.',
        fix: 'Turn off the playground and introspection in production (Apollo Server: introspection: false and no landing page plugin; graphql-yoga: graphiql: false; Hasura: disable the console and set an admin secret).',
        evidence: ['/graphql: HTTP 200, explorer page'],
      };
      if (!looksHtml(p) && /"(errors|data)"\s*:/.test(p.sample)) return {
        status: 'manual',
        detail: '/graphql answers GraphQL requests from anyone. The scan sends no queries, so it cannot tell whether introspection (the full schema) is open.',
        fix: 'Confirm introspection is off in production (send {__schema{types{name}}} from outside and expect an error), and that every resolver checks the signed-in user.',
        evidence: ['/graphql: HTTP 200, GraphQL JSON answer'],
      };
      return { status: 'pass', detail: 'GET /graphql answered, but not with a GraphQL explorer or a GraphQL response.' };
    },
  },
  {
    id: 'sec-security-txt',
    area: 'Security',
    title: 'security.txt tells researchers how to report a problem',
    fix: 'Publish /.well-known/security.txt with a Contact line and an Expires date less than a year out.',
    rules: [GDPR32, UKGDPR32, { region: 'EU', law: 'Cyber Resilience Act (vulnerability handling, for products with digital elements)', cite: 'Reg. (EU) 2024/2847, Annex I Part II; RFC 9116' }],
    run: (ev) => {
      const p = served(ev, '/.well-known/security.txt');
      const valid = p && !looksHtml(p) && /^\s*Contact:/mi.test(p.sample);
      if (!valid) return {
        status: 'manual',
        detail: 'The site has no /.well-known/security.txt file (RFC 9116), so someone who finds a hole has no published way to tell you, and may post it publicly instead.',
        fix: 'Answer: where should a security researcher report a problem? Publish that at /.well-known/security.txt, for example "Contact: mailto:security@yourdomain" and "Expires: " with a date under a year out.',
      };
      const exp = /^\s*Expires:\s*(\S+)/mi.exec(p.sample)?.[1];
      const t = exp ? Date.parse(exp) : NaN;
      if (exp && Number.isFinite(t) && t < Date.now()) return {
        status: 'warn',
        detail: `/.well-known/security.txt expired on ${exp}. Researchers treat an expired file as out of date and may not trust the contact in it.`,
        fix: 'Update the Expires line in /.well-known/security.txt to a date under a year out and confirm the Contact address still works.',
        evidence: [`Expires: ${exp}`],
      };
      return { status: 'pass', detail: `/.well-known/security.txt has a Contact line${exp ? ` and expires ${exp}` : ' (it has no Expires line, which RFC 9116 asks for)'}.` };
    },
  },
  {
    id: 'sec-email-spoofing',
    area: 'Security',
    title: 'SPF and DMARC stop others sending email as this domain',
    fix: 'Add an SPF record listing your email senders and a DMARC record with p=quarantine or p=reject.',
    rules: [FTC, GDPR32, UKGDPR32, { region: 'US', law: 'Google and Yahoo bulk sender requirements (inbox providers, not a statute)', cite: 'February 2024; RFC 7208, RFC 7489' }],
    run: (ev) => {
      const d = ev.dns;
      if (!d?.checked) return { status: 'pass', detail: 'The site runs on an address with no domain name records to read (an IP address or localhost), so this check does not apply.' };
      const spf = d.spf ?? [];
      const dmarc = d.dmarc ?? [];
      const problems = [];
      let fail = false;
      if (spf.some((r) => /[+]all\b/i.test(r) || /\s\?all\b/i.test(r))) { problems.push(`the SPF record ends in ${/[+]all/i.test(spf.join(' ')) ? '+all' : '?all'}, which lets any server send as ${d.domain}`); fail = /[+]all/i.test(spf.join(' ')); }
      if (spf.length > 1) problems.push(`there are ${spf.length} SPF records; receivers treat more than one as an error`);
      if (!spf.length) problems.push(`${d.domain} has no SPF record`);
      const policy = /\bp\s*=\s*(\w+)/i.exec(dmarc[0] ?? '')?.[1]?.toLowerCase();
      if (!dmarc.length) problems.push(`${d.domain} has no DMARC record at _dmarc.${d.domain}`);
      else if (policy === 'none') problems.push('the DMARC policy is p=none, which only reports spoofed mail and still delivers it');
      if (!problems.length) return { status: 'pass', detail: `${d.domain} has an SPF record and a DMARC policy of p=${policy}.`, evidence: [...spf, ...dmarc] };
      const sends = d.mx ? 'receives mail' : 'has no mail servers, but can still be spoofed';
      return {
        status: fail ? 'fail' : 'warn',
        detail: `${d.domain} ${sends}, and ${problems.join('; ')}. Without these, scammers can send invoices and password-reset emails that appear to come from ${d.domain}, and Gmail and Yahoo reject or junk bulk mail from the domain.`,
        fix: `${!spf.length ? `Add a TXT record on ${d.domain}: ${d.mx ? '"v=spf1 include:<your email provider> -all"' : '"v=spf1 -all" (the domain sends no mail)'}. ` : ''}${fail ? 'End the SPF record in -all or ~all, never +all or ?all. ' : ''}${spf.length > 1 ? 'Merge the SPF records into one. ' : ''}${!dmarc.length || policy === 'none' ? `Set a TXT record at _dmarc.${d.domain}: "v=DMARC1; p=quarantine; rua=mailto:dmarc@${d.domain}" once your own senders pass, then move to p=reject.` : ''}`.trim(),
        evidence: [...spf.map((r) => `SPF: ${r}`), ...dmarc.map((r) => `DMARC: ${r}`)],
      };
    },
  },
  {
    id: 'sec-session-cookie-flags',
    area: 'Security',
    title: 'Login and session cookies are protected',
    fix: 'Set Secure, HttpOnly and SameSite=Lax on session cookies in the session or auth library settings.',
    rules: [...SEC, { region: 'US', law: 'OWASP Top 10 (industry standard, not a statute)', cite: 'A07:2025 Identification and Authentication Failures' }],
    run: (ev) => {
      const https = (ev.finalUrl ?? '').startsWith('https://');
      const SERVER_SESSIONS = /^(PHPSESSID|JSESSIONID|ASP\.NET_SessionId|connect\.sid|laravel_session|_session_id|sessionid|session|rack\.session|express:sess|ci_session|CFID|CFTOKEN)$/i;
      const SESSIONISH = /(^|[_.-])(session|sess|sid|auth|jwt|access[_-]?token|refresh[_-]?token|id[_-]?token)([_.-]|$)|^sb-.+-auth-token/i;
      const vendor = /^(__stripe_|_shopify_|_hj|_ga|_gid|ajs_|mp_|_dd_s|__cf|cf_|_cfuvid|__hs|hubspot|_pk_|_clck|_clsk|AWSALB|__Secure-ENID|NID|__Host-GAPS|__attentive|attntv|_fbp|_fbc|_ttp|_tt_|__kla|_kla|_gcl|_uet|_pin|_scid|_rdt|__zlcmid|intercom-|drift|crisp-|_ketch|OptanonConsent|_lr_|_fs_|ab\.storage|__ss|__q_state)/i;
      const auth = (ev.cookies ?? []).filter((c) => sameSite(c.domain ?? '', ev.siteHost) && !vendor.test(c.name) && !/csrf|xsrf/i.test(c.name)
        && !['Analytics', 'Marketing', 'Personalization'].includes(c.ocd?.category) && (SERVER_SESSIONS.test(c.name) || SESSIONISH.test(c.name)));
      const issues = auth.map((c) => {
        const missing = [];
        if (https && !c.secure) missing.push('Secure');
        if (!c.httpOnly) missing.push('HttpOnly');
        if (c.sameSite === 'None' && !c.secure) missing.push('SameSite (set to None without Secure)');
        return { c, missing, server: SERVER_SESSIONS.test(c.name) };
      }).filter((i) => i.missing.length);
      if (!auth.length) return { status: 'pass', detail: 'The home page set no first-party cookie that looks like a login or session cookie, so there was nothing to test. Sign-in pages were not visited.' };
      if (!issues.length) return { status: 'pass', detail: `${list(auth.map((c) => c.name))} ${auth.length === 1 ? 'has' : 'have'} the Secure and HttpOnly flags.` };
      // Server frameworks set HttpOnly on their session cookie by default, so a missing flag there was switched off.
      // Browser auth libraries (Supabase) keep the token readable by script on purpose.
      const fail = issues.some((i) => i.server && i.missing.length);
      return {
        status: fail ? 'fail' : 'warn',
        detail: `${issues.map((i) => `${i.c.name} lacks ${i.missing.join(' and ')}`).join('; ')}.${issues.some((i) => i.missing.includes('HttpOnly')) ? ' Without HttpOnly, any injected script can read the session and take over the account.' : ''}${issues.some((i) => i.missing.includes('Secure')) ? ' Without Secure, the cookie can travel over plain HTTP.' : ''}${issues.some((i) => /^sb-/.test(i.c.name)) ? ' Supabase\'s browser client stores its token this way by design; its server-side auth helpers can set HttpOnly cookies instead.' : ''}`,
        fix: issues.every((i) => /^sb-/.test(i.c.name))
          ? `If the site has user accounts with private data, switch to Supabase's server-side auth (@supabase/ssr) and set cookieOptions to secure: true, httpOnly: true, sameSite: 'lax' for ${list(issues.map((i) => i.c.name))}, and keep a strict Content-Security-Policy so injected scripts cannot run.`
          : `In the session or auth settings, set the cookie options to Secure, HttpOnly and SameSite=Lax for ${list(issues.map((i) => i.c.name))} (for example express-session cookie: { secure: true, httpOnly: true, sameSite: 'lax' }; PHP session.cookie_secure and session.cookie_httponly = 1).`,
        evidence: issues.map((i) => `cookie ${i.c.name} (${i.c.domain}): missing ${i.missing.join(', ')}`),
      };
    },
  },
  {
    id: 'sec-cors-open-api',
    area: 'Security',
    title: 'APIs that return personal data do not allow every website to read them',
    fix: 'Replace Access-Control-Allow-Origin: * with your own site address on API routes that return account data.',
    rules: [...SEC, { region: 'US', law: 'OWASP API Security Top 10 (industry standard, not a statute)', cite: 'API8:2023 Security Misconfiguration' }],
    run: (ev) => {
      const PERSONAL = /^(e-?mail|email_?address|dob|date_?of_?birth|birthday|first_?name|last_?name|user_?id|userid|customer_?id|ip_?address|orders|balance)$/i;
      const open = (ev.json ?? []).filter((j) => j.allowOrigin === '*' || j.allowOrigin === 'null').map((j) => ({ j, fields: (j.keys ?? []).filter((k) => PERSONAL.test(k)) })).filter((x) => x.fields.length);
      if (!open.length) return { status: 'pass', detail: `None of the ${(ev.json ?? []).length} first-party JSON response(s) seen during page load both allowed every origin and returned personal-looking fields.` };
      return {
        status: 'warn',
        detail: `${list(open.map(({ j, fields }) => `${shortUrl(j.url)} (Access-Control-Allow-Origin: ${j.allowOrigin}; fields ${list(fields, 4)})`), 3)}. Any website can read these responses from a visitor's browser. If the data is tied to a token or the visitor's network rather than a cookie, another site can collect it.`,
        fix: `On ${list(open.map(({ j }) => shortUrl(j.url)), 3)}, set Access-Control-Allow-Origin to your own site address (or drop the header if only your pages call it), and check the route requires sign-in for personal data.`,
        evidence: open.map(({ j, fields }) => `${shortUrl(j.url)}: ACAO ${j.allowOrigin}, fields ${fields.join(', ')}`),
      };
    },
  },
  {
    id: 'sec-api-sensitive-fields',
    area: 'Security',
    title: 'API responses do not expose passwords, tokens or other people\'s data',
    fix: 'Select only the fields the page shows, on the server, before sending the response.',
    rules: [...SEC, { region: 'US', law: 'OWASP API Security Top 10 (industry standard, not a statute)', cite: 'API3:2023 Broken Object Property Level Authorization' }],
    run: (ev) => {
      const HARD = /^(password|passwd|password_?hash|hashed_?password|encrypted_?password|pass_?hash|salt|ssn|social_?security(_?number)?|national_?id|tax_?id|card_?number|cc_?number|cvv|cvc|private_?key|client_?secret|secret_?key|api_?secret|otp_?secret|totp_?secret|mfa_?secret|reset_?token|password_?reset_?token)$/i;
      const SOFT = /^(access_?token|refresh_?token|session_?token|auth_?token|api_?key|apikey|secret|stripe_?customer_?id|service_?role_?key)$/i;
      const found = (ev.json ?? []).map((j) => ({
        j,
        hard: (j.keys ?? []).filter((k) => HARD.test(k)),
        soft: (j.keys ?? []).filter((k) => SOFT.test(k)),
        people: (j.rows ?? 0) > 1 && (j.keys ?? []).some((k) => /^(e-?mail|email_?address)$/i.test(k)),
      })).filter((x) => x.hard.length || x.soft.length || x.people);
      if (!found.length) return { status: 'pass', detail: `None of the ${(ev.json ?? []).length} first-party JSON response(s) seen during page load had password, token, ID-number or bulk email fields. Responses after sign-in were not seen.` };
      const fail = found.some((x) => x.hard.length);
      const say = (x) => `${shortUrl(x.j.url)}: ${[...x.hard, ...x.soft].join(', ')}${x.people ? `${x.hard.length || x.soft.length ? ', and ' : ''}email addresses for ${x.j.rows} records` : ''}`;
      return {
        status: fail ? 'fail' : 'warn',
        detail: `Responses the page loaded for an anonymous visitor include sensitive fields: ${list(found.map(say), 4)}. Hiding a field in the page does not hide it; anyone can read the raw response in developer tools. Field names only; the scan kept no values.`,
        fix: `On the server routes behind ${list(found.map((x) => shortUrl(x.j.url)), 3)}, return only the fields the page displays (Supabase: list columns in select() instead of '*'; Prisma: use select; or a response serializer), and never send password hashes, secrets or other people's email addresses to the browser.`,
        evidence: found.map(say),
      };
    },
  },
  {
    id: 'sec-mixed-content',
    area: 'Security',
    title: 'HTTPS pages load nothing over plain HTTP',
    fix: 'Change every http:// script, image, frame and form address to https://.',
    rules: [GDPR32, UKGDPR32, FTC],
    run: (ev) => {
      if (!(ev.finalUrl ?? '').startsWith('https://')) return { status: 'pass', detail: 'The page itself is not on HTTPS, which the HTTPS check reports, so mixed content does not apply.' };
      const local = (u) => /^http:\/\/(localhost|127\.|\[::1\])/i.test(u);
      const forms = (ev.forms ?? []).filter((f) => /^http:\/\//i.test(f.action ?? '') && !local(f.action));
      const active = [
        ...(ev.requests ?? []).filter((r) => /^http:\/\//i.test(r.url) && !local(r.url) && /script|stylesheet|xhr|fetch|websocket/i.test(r.type ?? '')).map((r) => r.url),
        ...[...(ev.html ?? '').matchAll(/<(?:script|iframe)\b[^>]*\bsrc\s*=\s*["'](http:\/\/[^"']+)/gi)].map((m) => m[1]).filter((u) => !local(u)),
      ];
      const passive = (ev.requests ?? []).filter((r) => /^http:\/\//i.test(r.url) && !local(r.url) && /image|media|font/i.test(r.type ?? '')).map((r) => r.url);
      if (!forms.length && !active.length && !passive.length) return { status: 'pass', detail: 'The HTTPS page loaded no script, frame, image or form address over plain HTTP.' };
      const fail = forms.length || active.length;
      const all = [...forms.map((f) => `form posts to ${f.action}`), ...[...new Set(active)].map((u) => `script or frame: ${shortUrl(u)}`), ...[...new Set(passive)].map((u) => `image or media: ${shortUrl(u)}`)];
      return {
        status: fail ? 'fail' : 'warn',
        detail: `The HTTPS page uses plain HTTP for: ${list(all, 5)}. ${forms.length ? 'Whatever visitors type into that form travels unencrypted. ' : ''}${active.length ? 'Browsers block HTTP scripts on HTTPS pages, so these parts may be broken, and anyone on the network could alter them. ' : ''}${!fail ? 'Images over HTTP can be swapped or used to track visitors on shared networks.' : ''}`.trim(),
        fix: `Change these addresses to https:// in the page source or CMS: ${list(all, 5)}. If a host does not support HTTPS, host the file yourself.`,
        evidence: all,
      };
    },
  },
  {
    id: 'sec-compromised-script-hosts',
    area: 'Security',
    title: 'No scripts load from known-compromised hosts',
    fix: 'Remove the script tag and host a copy of the library yourself, or use a maintained CDN.',
    rules: [...SEC, { region: 'US', law: 'OWASP Top 10 (industry standard, not a statute)', cite: 'A03:2025 Software Supply Chain Failures' }],
    run: (ev) => {
      const BAD = /(^|\.)(polyfill\.io|polyfill\.com|polyfillcache\.com|bootcss\.com|bootcdn\.net|staticfile\.org|staticfile\.net|unionadjs\.com|xhsbpza\.com|union\.macoms\.la|newcrbpc\.com)$/i;
      const hosts = new Set([
        ...(ev.requests ?? []).map((r) => r.host ?? hostOf(r.url)),
        ...scriptTags(ev.html).map((t) => hostOf(t.src.startsWith('//') ? `https:${t.src}` : t.src)),
      ].filter((h) => h && BAD.test(h)));
      if (!hosts.size) return { status: 'pass', detail: 'The page loads nothing from polyfill.io, bootcdn, staticfile or the other hosts tied to the 2024 polyfill supply-chain attack.' };
      return {
        status: 'fail',
        detail: `The page loads code from ${list([...hosts])}. In June 2024 the polyfill.io domain and its sister CDNs changed hands and served malware that redirected visitors to scam sites on more than 100,000 websites.`,
        fix: `Remove every script tag pointing at ${list([...hosts])}. Modern browsers rarely need polyfill.io at all; for anything else, host a copy of the library yourself or use cdnjs.cloudflare.com, with an integrity hash.`,
        evidence: [...hosts].map((h) => `script host: ${h}`),
      };
    },
  },
  {
    id: 'sec-sri-missing',
    area: 'Security',
    title: 'Library files from public CDNs carry an integrity hash',
    fix: 'Add integrity="sha384-..." and crossorigin="anonymous" to each pinned CDN script tag.',
    rules: [GDPR32, UKGDPR32, FTC, { region: 'US', law: 'OWASP Top 10 (industry standard, not a statute)', cite: 'A08:2025 Software or Data Integrity Failures' }],
    run: (ev) => {
      // Only pinned library files fit an integrity hash. Vendor tags (analytics, Stripe) change daily by design.
      const CDN = /^(cdnjs\.cloudflare\.com|cdn\.jsdelivr\.net|unpkg\.com|code\.jquery\.com|ajax\.googleapis\.com|ajax\.aspnetcdn\.com|stackpath\.bootstrapcdn\.com|maxcdn\.bootstrapcdn\.com|cdn\.skypack\.dev|esm\.sh|cdn\.rawgit\.com|rawcdn\.githack\.com)$/i;
      const tags = scriptTags(ev.html).map((t) => ({ ...t, host: hostOf(t.src.startsWith('//') ? `https:${t.src}` : t.src) }))
        .filter((t) => CDN.test(t.host) && /[@/-]v?\d+\.\d+/.test(t.src));
      if (!tags.length) return { status: 'pass', detail: 'The page loads no pinned library file from a public CDN, so there is nothing to hash.' };
      const bare = tags.filter((t) => !t.integrity);
      if (!bare.length) return { status: 'pass', detail: `All ${tags.length} pinned CDN script(s) carry an integrity hash.` };
      return {
        status: 'warn',
        detail: `${bare.length} pinned library file(s) load from public CDNs with no integrity hash: ${list(bare.map((t) => shortUrl(t.src.startsWith('//') ? `https:${t.src}` : t.src)), 4)}. If the CDN or the package is compromised, the browser runs the altered code on your page with full access to forms and sessions.`,
        fix: 'Add integrity="sha384-..." crossorigin="anonymous" to each of these script tags (cdnjs and jsDelivr show the hash next to each file, or use srihash.org), or bundle the library with your own code.',
        evidence: bare.map((t) => `no integrity: ${t.src}`),
      };
    },
  },
  {
    id: 'sec-outdated-libraries',
    area: 'Security',
    title: 'Front-end libraries have no well-known security holes',
    fix: 'Update the library to its current version and retest the pages that use it.',
    rules: [GDPR32, UKGDPR32, FTC, { region: 'US', law: 'OWASP Top 10 (industry standard, not a statute)', cite: 'A03:2025 Software Supply Chain Failures' }],
    run: (ev) => {
      const cmp = (a, b) => { const x = a.split('.').map(Number); const y = b.split('.').map(Number); for (let i = 0; i < 3; i++) { if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) - (y[i] ?? 0); } return 0; };
      const before = (fixed) => (v) => cmp(v, fixed) < 0;
      const LIBS = [
        ['jQuery', /jquery[.-]?(\d+\.\d+\.\d+)(?:\.min)?\.js|jquery(?:\.min)?\.js\?ver=(\d+\.\d+\.\d+)|jquery@(\d+\.\d+\.\d+)|jquery\/(\d+\.\d+\.\d+)\//i, /jQuery v(\d+\.\d+\.\d+)|jQuery JavaScript Library v(\d+\.\d+\.\d+)/, before('3.5.0'), '3.5.0', 'cross-site scripting in htmlPrefilter (CVE-2020-11022, CVE-2020-11023)'],
        ['Bootstrap', /bootstrap@(\d+\.\d+\.\d+)|bootstrap\/(\d+\.\d+\.\d+)\//i, /Bootstrap v(\d+\.\d+\.\d+)/, (v) => cmp(v, '3.4.1') < 0 || (cmp(v, '4.0.0') >= 0 && cmp(v, '4.3.1') < 0), '3.4.1 or 4.3.1', 'cross-site scripting in data attributes (CVE-2019-8331)'],
        ['AngularJS', /angular(?:\.js)?@(1\.\d+\.\d+)|angular(?:\.js|js)?\/(1\.\d+\.\d+)\//i, /AngularJS v(1\.\d+\.\d+)/, () => true, null, 'end of life since January 2022, with known unpatched holes'],
        ['Lodash', /lodash@(\d+\.\d+\.\d+)|lodash\.js\/(\d+\.\d+\.\d+)\//i, /^[\s\S]{0,300}Lodash[\s\S]{0,2700}?\bVERSION\s*=\s*["'](4\.\d+\.\d+)["']/, before('4.17.21'), '4.17.21', 'prototype pollution and command injection (CVE-2020-8203, CVE-2021-23337)'],
        ['Moment.js', /moment@(\d+\.\d+\.\d+)|moment\.js\/(\d+\.\d+\.\d+)\//i, null, before('2.29.4'), '2.29.4', 'slow-regex denial of service and path traversal (CVE-2022-31129, CVE-2022-24785)'],
      ];
      const sources = [...(ev.requests ?? []).map((r) => ({ url: r.url })), ...scriptTags(ev.html).map((t) => ({ url: t.src })), ...scriptsOf(ev).map((s) => ({ url: s.url, text: (s.text ?? '').slice(0, 3000) }))];
      const found = new Map();
      for (const [name, urlRe, textRe, bad, fixed, why] of LIBS) {
        for (const s of sources) {
          const m = urlRe.exec(s.url ?? '') ?? (textRe && s.text ? textRe.exec(s.text) : null);
          const v = m?.slice(1).find(Boolean);
          if (v && bad(v)) found.set(name, { name, v, fixed, why, where: shortUrl(s.url) });
        }
      }
      if (!found.size) return { status: 'pass', detail: 'No version of jQuery, Bootstrap, AngularJS, Lodash or Moment.js with a well-known hole was seen in script addresses or file headers. Other libraries were not checked.' };
      const items = [...found.values()];
      return {
        status: 'warn',
        detail: `The page loads ${list(items.map((i) => `${i.name} ${i.v} (${i.why})`), 4)}. Attackers scan for these versions by their file names.`,
        fix: `Update ${list(items.map((i) => (!i.fixed ? `${i.name} (move to a maintained framework)` : `${i.name} to ${i.fixed} or later`)))}, and retest the pages that use ${items.length === 1 ? 'it' : 'them'}.`,
        evidence: items.map((i) => `${i.name} ${i.v} from ${i.where}`),
      };
    },
  },
  {
    id: 'sec-wordpress-version',
    area: 'Security',
    title: 'WordPress core is current',
    fix: 'Turn on WordPress automatic updates for core and plugins.',
    rules: [GDPR32, UKGDPR32, FTC, { region: 'US', law: 'OWASP Top 10 (industry standard, not a statute)', cite: 'A03:2025 Software Supply Chain Failures' }],
    run: (ev) => {
      const html = ev.html ?? '';
      const gen = /<meta[^>]+name=["']generator["'][^>]+content=["']WordPress (\d+\.\d+(?:\.\d+)?)/i.exec(html) ?? /<meta[^>]+content=["']WordPress (\d+\.\d+(?:\.\d+)?)["'][^>]+name=["']generator/i.exec(html);
      const wp = gen || /\/wp-content\/|\/wp-includes\//.test(html);
      if (!wp) return { status: 'pass', detail: 'The site does not look like WordPress, so this check does not apply.' };
      const plugins = [...new Set([...html.matchAll(/\/wp-content\/plugins\/([a-z0-9_-]+)\//gi)].map((m) => m[1]))];
      const v = gen?.[1];
      const [maj, min] = (v ?? '0.0').split('.').map(Number);
      if (v && (maj < 6 || (maj === 6 && min < 4))) return {
        status: 'warn',
        detail: `The page says it runs WordPress ${v}, which is several releases behind and missing later security fixes. Bots match generator tags against known holes.${plugins.length ? ` Plugins visible: ${list(plugins, 8)}.` : ''}`,
        fix: 'Update WordPress core (Dashboard, Updates), turn on automatic updates for core and plugins, delete unused plugins, and remove the generator tag.',
        evidence: [`meta generator: WordPress ${v}`, ...plugins.map((p) => `plugin: ${p}`)],
      };
      return {
        status: 'pass',
        detail: `WordPress${v ? ` ${v}` : ' (version hidden)'}. ${plugins.length ? `Plugins visible: ${list(plugins, 8)}. Most WordPress break-ins come through plugins, so keep plugin auto-updates on.` : 'No plugin paths were visible.'}`,
      };
    },
  },
  {
    id: 'sec-debug-mode',
    area: 'Security',
    title: 'The site does not run in debug or development mode',
    fix: 'Deploy a production build with debug mode off.',
    rules: [...SEC, { region: 'US', law: 'OWASP Top 10 (industry standard, not a statute)', cite: 'A02:2025 Security Misconfiguration; A10:2025' }],
    run: (ev) => {
      const MARKERS = [
        ['Werkzeug debugger (Flask debug mode, lets anyone run code on the server)', /Werkzeug Debugger|__debugger__=yes|The debugger caught an exception in your WSGI application/i],
        ['Django debug page', /You're seeing this error because you have <code>DEBUG = True<\/code>|DisallowedHost at \//i],
        ['Laravel Ignition or Whoops error page', /Whoops! There was an error|ignition-|"Illuminate\\\\|vendor\/laravel\/framework/i],
        ['Next.js development server', /\/_next\/webpack-hmr|__nextjs_original-stack-frame|next-dev-overlay|nextjs__container_errors/i],
        ['Vite development server', /\/@vite\/client|\/@react-refresh/i],
        ['Rails development error page', /Action Controller: Exception caught|<h2[^>]*>Routing Error<\/h2>/i],
        ['ASP.NET detailed error page', /Server Error in '\/' Application|Stack Trace:<\/b>/i],
        ['a stack trace', /Traceback \(most recent call last\)|at [\w$.<>]+ \((?:\/|[A-Z]:\\)[^)]+\.(?:js|ts|mjs):\d+:\d+\)|Fatal error: Uncaught/i],
      ];
      const places = [
        ['home page', ev.html ?? ''],
        ['a missing-page answer', (baseline(ev)?.sample) ?? ''],
        ['request addresses', (ev.requests ?? []).map((r) => r.url).join('\n')],
      ];
      const hits = [];
      for (const [name, re] of MARKERS) for (const [where, text] of places) if (re.test(text)) { hits.push(`${name} in ${where}`); break; }
      const h = ev.headers ?? {};
      if (h['x-debug-token'] || h['x-debug-token-link']) hits.push('Symfony profiler header X-Debug-Token on the home page');
      if (!hits.length) return { status: 'pass', detail: 'The home page and a missing-page answer showed no debug page, development server or stack trace.' };
      const fail = hits.some((x) => /Werkzeug|Django|Ignition|development server|profiler/.test(x));
      return {
        status: fail ? 'fail' : 'warn',
        detail: `The live site shows ${list(hits)}. Debug output reveals source paths, settings and sometimes keys, and some debuggers let anyone run code on the server.`,
        fix: 'Deploy a production build (next build && next start; vite build) and turn debug off (Flask debug=False; Django DEBUG = False; Laravel APP_DEBUG=false; Symfony APP_ENV=prod). Show visitors a plain error page and send details to your logs.',
        evidence: hits,
      };
    },
  },
  {
    id: 'sec-directory-listing',
    area: 'Security',
    title: 'Folders do not list their files',
    fix: 'Turn off directory listing in the server config.',
    rules: [GDPR32, UKGDPR32, FTC],
    run: (ev) => {
      const where = [
        /<title>\s*Index of \//i.test(ev.html ?? '') && 'the home page',
        ...(ev.probes ?? []).filter((p) => p.status === 200 && /<title>\s*Index of \/|<h1>Index of \//i.test(p.sample)).map((p) => p.path),
      ].filter(Boolean);
      if (!where.length) return { status: 'pass', detail: 'No page the scan opened was an automatic folder listing.' };
      return {
        status: 'fail',
        detail: `${list(where).replace(/^t/, 'T')} ${where.length === 1 ? 'is' : 'are'} an automatic "Index of /" folder listing, which shows every file in the folder, including ones never linked.`,
        fix: 'Turn off listings (Apache: Options -Indexes; nginx: autoindex off;) and add an index page to public folders.',
        evidence: where.map((w) => `directory listing: ${w}`),
      };
    },
  },
  {
    id: 'sec-server-versions',
    area: 'Security',
    title: 'Server software is not past end of life',
    fix: 'Upgrade the server software and hide version numbers in response headers.',
    rules: [GDPR32, UKGDPR32, FTC, { region: 'US', law: 'OWASP Top 10 (industry standard, not a statute)', cite: 'A02:2025, A03:2025' }],
    run: (ev) => {
      const h = ev.headers ?? {};
      const banner = `${h.server ?? ''} ${h['x-powered-by'] ?? ''} ${h['x-aspnet-version'] ?? ''}`;
      const old = [];
      const php = /PHP\/(\d+)\.(\d+)/i.exec(banner);
      if (php && (Number(php[1]) < 8 || (Number(php[1]) === 8 && Number(php[2]) < 2))) old.push(`PHP ${php[1]}.${php[2]} (no security fixes since its end of life)`);
      const apache = /Apache\/(\d+)\.(\d+)/i.exec(banner);
      if (apache && Number(apache[1]) === 2 && Number(apache[2]) < 4) old.push(`Apache ${apache[1]}.${apache[2]} (end of life since 2017)`);
      const nginx = /nginx\/(\d+)\.(\d+)/i.exec(banner);
      if (nginx && Number(nginx[1]) === 1 && Number(nginx[2]) < 20) old.push(`nginx 1.${nginx[2]} (years without security fixes)`);
      const iis = /Microsoft-IIS\/(\d+)/i.exec(banner);
      if (iis && Number(iis[1]) < 8) old.push(`IIS ${iis[1]} (runs on an unsupported Windows Server)`);
      const openssl = /OpenSSL\/(\d+)\.(\d+)\.(\d+)/i.exec(banner);
      if (openssl && (Number(openssl[1]) < 3)) old.push(`OpenSSL ${openssl[1]}.${openssl[2]}.${openssl[3]} (end of life)`);
      if (!old.length) return { status: 'pass', detail: banner.trim() ? `Server headers name "${banner.trim().slice(0, 80)}", with no version known to be past end of life.` : 'Server headers name no software version.' };
      return {
        status: 'warn',
        detail: `The Server or X-Powered-By header says the site runs ${list(old)}. Attackers search for these headers and match them to published exploits.`,
        fix: `Upgrade ${list(old.map((o) => o.split(' (')[0]))} to a supported release (or ask your host to), then hide versions (Apache: ServerTokens Prod; nginx: server_tokens off; PHP: expose_php = Off).`,
        evidence: [`Server: ${h.server ?? '-'}`, `X-Powered-By: ${h['x-powered-by'] ?? '-'}`],
      };
    },
  },
  {
    id: 'sec-robots-sensitive-paths',
    area: 'Security',
    title: 'robots.txt does not point to backups or private areas',
    fix: 'Protect private areas with a login and remove their paths from robots.txt.',
    rules: [GDPR32, UKGDPR32, FTC],
    run: (ev) => {
      const p = served(ev, '/robots.txt');
      if (!p || looksHtml(p)) return { status: 'pass', detail: 'The scan found no robots.txt to read, so this check does not apply.' };
      const paths = [...p.sample.matchAll(/^\s*Disallow:\s*(\S+)/gmi)].map((m) => m[1])
        .filter((x) => /backup|\.sql|\.env|\.git|dump|staging|\bdev\b|\btest\b|secret|private|internal|confidential|\.bak|\.zip|old-?site|phpmyadmin/i.test(x));
      if (!paths.length) return { status: 'pass', detail: 'robots.txt names no backup, staging or private-looking paths in the part the scan read.' };
      return {
        status: 'warn',
        detail: `robots.txt asks search engines to skip ${list(paths)}. Robots.txt is public, so it also tells attackers where to look. Anything at these paths is open unless it needs a login.`,
        fix: `Open each of ${list(paths)} in a private window. If it loads without a login, put it behind one or delete it, then remove the line from robots.txt (use a noindex header instead).`,
        evidence: paths.map((x) => `Disallow: ${x}`),
      };
    },
  },
  {
    id: 'sec-card-fields-on-page',
    area: 'Security',
    title: 'Card numbers are typed into the payment provider\'s fields, not the site\'s own',
    fix: 'Use the payment provider\'s hosted fields or checkout page so card numbers never touch your page.',
    rules: [PCI, FTC, CA_BREACH, GDPR32, UKGDPR32],
    run: (ev) => {
      const card = (ev.forms ?? []).flatMap((f) => f.inputs ?? []).filter((i) => /^cc-(number|csc)$/i.test(i.autocomplete ?? '') || /^(card_?number|cardnumber|cc_?number|ccnum|cvv|cvc|card_?cvc|security_?code)$/i.test(i.name ?? ''));
      const iframes = /js\.stripe\.com|checkout\.stripe\.com|braintreegateway\.com|hosted-fields|checkoutshopper-|adyen|squarecdn\.com|paypal\.com\/sdk/i.test((ev.requests ?? []).map((r) => r.url).join(' '));
      if (!card.length) {
        if (!iframes) return { status: 'pass', detail: 'The home page has no card entry fields, so this check does not apply. Checkout pages were not visited.' };
        const third = [...new Set((ev.requests ?? []).filter((r) => r.type === 'script' && !sameSite(r.host ?? hostOf(r.url), ev.siteHost)).map((r) => r.host ?? hostOf(r.url)))];
        return {
          status: 'manual',
          detail: `The page loads a payment provider's card fields alongside ${third.length} third-party script host(s)${third.length ? ` (${list(third, 6)})` : ''}. PCI DSS 4.0 asks merchants to list and approve every script on pages that embed card entry and to detect changes to them.`,
          fix: 'Answer: have you completed the self-assessment questionnaire (usually SAQ A) your payment processor asks for, with an inventory of the scripts on your payment pages and a way to spot unexpected changes? If not, keep analytics and chat tags off checkout pages and complete it.',
          evidence: third.map((h) => `script host: ${h}`),
        };
      }
      return {
        status: 'warn',
        detail: `The site's own form has card fields (${list([...new Set(card.map((i) => i.name || i.autocomplete))])}). Card numbers typed into your own page pass through your code and every script on it, which puts the whole site in PCI scope (SAQ D) and makes it a target for card-skimming scripts.`,
        fix: 'Replace these fields with the payment provider\'s hosted fields (Stripe Elements or Checkout, Braintree Hosted Fields, Square Web Payments) so card data goes straight to the provider in its own frame.',
        evidence: card.map((i) => `input ${i.name || '(no name)'} autocomplete=${i.autocomplete || '-'}`),
      };
    },
  },
  {
    id: 'sec-signup-bot-protection',
    area: 'Security',
    title: 'Sign-up forms are protected from bots',
    fix: 'Add a CAPTCHA (Cloudflare Turnstile, hCaptcha or reCAPTCHA) and a per-address rate limit to sign-up and password-reset routes.',
    rules: [FTC, GDPR32, UKGDPR32, { region: 'US', law: 'OWASP API Security Top 10 (industry standard, not a statute)', cite: 'API6:2023 Unrestricted Access to Sensitive Business Flows' }],
    run: (ev) => {
      const signup = (ev.forms ?? []).filter((f) => (f.inputs ?? []).some((i) => i.type === 'email' || /email/i.test(i.name ?? '')) && (f.inputs ?? []).some((i) => i.type === 'password')
        && /sign ?up|register|create (an )?account|join|get started/i.test(`${(f.buttons ?? []).join(' ')} ${f.text ?? ''}`));
      if (!signup.length) return { status: 'pass', detail: 'The home page has no sign-up form, so this check does not apply.' };
      const captcha = /recaptcha|hcaptcha\.com|challenges\.cloudflare\.com\/turnstile|friendlycaptcha|captcha/i.test(`${(ev.requests ?? []).map((r) => r.url).join(' ')} ${ev.html ?? ''}`);
      if (captcha) return { status: 'pass', detail: 'The page has a sign-up form and loads a CAPTCHA service.' };
      return {
        status: 'manual',
        detail: 'The home page has a sign-up form and loads no CAPTCHA. Bots use open sign-up forms to send confirmation emails to strangers (which ruins the domain\'s email reputation), create fake accounts, and run up per-email or per-SMS bills.',
        fix: 'Answer: does the server limit sign-ups and password resets per IP address and per email address? If not, add Cloudflare Turnstile or hCaptcha to the form and a rate limit on the route that sends the email.',
      };
    },
  },
];
