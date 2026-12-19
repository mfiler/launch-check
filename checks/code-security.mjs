// Security and money-leak checks over an app or web project's source (collect-project.mjs evidence).
// They read code only. None calls a server, so none can confirm a flaw is reachable: pattern matches
// are 'warn' unless the code itself proves the problem.
import { readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { list } from '../app-checks.mjs';
import { CACHE_DIR } from '../home.mjs';
import { callable, selectable } from '../schema.mjs';

// ---------------------------------------------------------------- rules

const sec = (owasp, gdpr = 'Art. 32') => [
  { region: 'US', law: 'FTC Act s.5 (unreasonable data security)', cite: `15 U.S.C. 45; baseline: OWASP ${owasp}` },
  { region: 'US-CA', law: 'CCPA/CPRA data-breach right to sue (reasonable security)', cite: 'Civ. Code 1798.150' },
  { region: 'EU', law: 'GDPR (security of processing)', cite: gdpr },
  { region: 'UK', law: 'UK GDPR (security of processing)', cite: gdpr },
];
// Paid-API abuse is mostly a bill, but an open endpoint also fails the availability duty in Art. 32(1)(b).
const wallet = (owasp) => sec(owasp, 'Art. 32(1)(b)');

// ---------------------------------------------------------------- file helpers

const JS = /\.(jsx?|tsx?|mjs|cjs)$/i;
const NOT_APP = /(^|\/)(__tests__|__mocks__|tests?|spec|e2e|cypress|playwright|fixtures?|mocks?|examples?|stories|storybook|docs?|scripts)\/|\.(test|spec|stories|e2e)\.[cm]?[jt]sx?$|(^|\/)(jest|vitest|playwright|cypress)\.config\./i;
const memo = new WeakMap();
const cached = (ev, key, fn) => {
  if (!memo.has(ev)) memo.set(ev, {});
  const m = memo.get(ev);
  if (!(key in m)) m[key] = fn();
  return m[key];
};
const src = (ev) => cached(ev, 'src', () => ev.files.filter((f) => JS.test(f) && !NOT_APP.test(f)));
const code = (ev, f) => ev.code(f);
const withCode = (ev, re) => src(ev).filter((f) => re.test(code(ev, f)));

const SERVER_PATH = /(^|\/)(src\/)?app\/(.+\/)?route\.[cm]?[jt]s$|(^|\/)pages\/api\/|(^|\/)(api|server|backend|functions|lambdas?|workers?|controllers|handlers)\/|(^|\/)(supabase|netlify)\/(edge-)?functions\/|\+(page\.)?server\.[jt]s$|(^|\/)(server|app|index|main)\.[cm]?[jt]s$/i;
const SERVER_CODE = /['"]use server['"]|from\s+['"]next\/server['"]|\bexpress\(\)|express\.Router\(|\bfastify\(|new Hono\b|Deno\.serve\(|\bonRequest\(|\bonCall\(|https\.onRequest|export\s+default\s*\{\s*(async\s+)?fetch|export\s+(async\s+)?function\s+(action|loader)\b|http\.createServer\(|from\s+['"]firebase-functions|require\(['"](express|firebase-functions)['"]\)/;
const CLIENT_MARK = /^\s*['"]use client['"]/;
const isServer = (ev, f) => !CLIENT_MARK.test(code(ev, f)) && (SERVER_CODE.test(code(ev, f)) || (SERVER_PATH.test(f) && !/(^|\/)(components|hooks)\//.test(f) && !isMobile(ev)));
const isMobile = (ev) => /Expo|React Native|Flutter|Native/.test(ev.framework);
const serverFiles = (ev) => cached(ev, 'server', () => src(ev).filter((f) => isServer(ev, f)));
// Files that ship to a browser or phone: 'use client' files, any non-server file in a mobile app,
// and a Vite or Create React App project's src folder when the project has no server code.
const clientFiles = (ev) => cached(ev, 'client', () => {
  const spa = (ev.deps.vite || ev.deps['react-scripts']) && !ev.deps.next && !serverFiles(ev).length;
  return src(ev).filter((f) => !isServer(ev, f) && (CLIENT_MARK.test(code(ev, f)) || isMobile(ev) || (spa && /(^|\/)src\//.test(f))));
});
const ROUTE_CODE = /export\s+(async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b|export\s+const\s+(GET|POST|PUT|PATCH|DELETE)\s*=|export\s+default\s+(async\s+)?function|\b(app|router|server|api|route|fastify)\.(get|post|put|patch|delete|all)\(\s*['"`]|['"]use server['"]|Deno\.serve\(|\bserve\(\s*(async\s*)?\(?\s*req|\bonRequest\(|\bonCall\(|export\s+default\s*\{\s*(async\s+)?fetch|export\s+(async\s+)?function\s+action\b|export\s+const\s+action\s*=|module\.exports\s*=\s*(async\s+)?(function|\()|exports\.handler\s*=/;
const routes = (ev) => cached(ev, 'routes', () => serverFiles(ev).filter((f) => ROUTE_CODE.test(code(ev, f))));

const REQ = /\b(req|request|ctx|event)\.(body|query|params|json\(\)|formData\(\)|nextUrl|url|queryStringParameters)\b|\bsearchParams\b|await\s+(req|request|c\.req)\.(json|formData|text|parseBody)\(\)|\bc\.req\.|\bformData\.get\(|\bparams\.\w+|\bbody\.\w+|\binput\.\w+|\bargs\.\w+/;
const REQ_ID = /\b(req|request|ctx)\.(body|query|params)\b|\bsearchParams\b|\bparams\.\w+|\bbody\b|\bformData\b|\binput\b|\bquery\.\w+|\buserInput\b|\bmessage\b|\bprompt\b/;

// Auth read on the request. Outbound "Authorization: Bearer <provider key>" headers do not count.
const AUTH = /getServerSession|getServerAuthSession|\bauth\(\)|currentUser\(|getAuth\(|requireAuth|requireUser|requireSession|withAuth|isAuthenticated|ensureAuth|ensureLoggedIn|verifyIdToken|auth\.getUser\(|\bgetUser\(|getSession\(|getToken\(|jwt\.verify|jwtVerify|verifyToken|verifyJwt|\breq\.user\b|\brequest\.auth\b|context\.auth\b|\breq\.auth\b|\bc\.get\(['"](user|jwtPayload|session)|validateRequest|getKindeServerSession|withApiAuthRequired|getAccessToken\(|clerkClient|\bauthenticate\(|passport\.authenticate|req\.session\.(user|userId)|session\?*\.user|headers\.get\(\s*['"]authorization['"]|headers\(\)\.get\(\s*['"]authorization|req\.headers\.authorization|req\.headers\[['"]authorization|req\.get\(['"]authorization|protect\(\)|getCurrentUser|lucia\.validateSession|validateSessionToken|auth\.api\.getSession|getLoggedInUser|requireAdmin|authMiddleware|verifySession|getIronSession|unstable_getServerSession/;
const RATE = /rate[-_ ]?limit|ratelimit|RateLimiter|\blimiter\b|slidingWindow|fixedWindow|tokenBucket|\bthrottle|arcjet|aj\.protect|tooManyRequests|status\(\s*429|status:\s*429|\b429\b|\bquota\b|usage_?count|daily_?limit|credits?\s*(<=?|>=?|-=|--|-\s*1)|remaining_?credits|decrementCredits|consumeCredits|checkCredits|checkUsage|hasCredits/i;
const CAPTCHA = /turnstile|hcaptcha|recaptcha|captcha|friendlycaptcha|altcha|botid|checkBotId|arcjet/i;

const middlewareFiles = (ev) => ev.files.filter((f) => /(^|\/)(src\/)?(middleware|proxy)\.[cm]?[jt]s$/.test(f));
// Next.js middleware (or proxy.ts) that applies to /api and protects or rate limits it covers every route.
function middlewareCovers(ev, re) {
  return middlewareFiles(ev).some((f) => {
    const c = code(ev, f);
    if (!re.test(c)) return false;
    const matcher = c.match(/matcher\s*:\s*(\[[\s\S]*?\]|['"`][^'"`]*['"`])/)?.[1];
    return !matcher || (/api/.test(matcher) && !/\?!\s*(\w+\|)*api/.test(matcher)) || /\(\.\*\)|\/:path\*/.test(matcher) && !/\?!\s*(\w+\|)*api/.test(matcher);
  });
}
// An Express or Hono app that mounts auth or a limiter for every route in a file other than the route file.
const globalUse = (ev, re) => serverFiles(ev).some((f) => [...code(ev, f).matchAll(/\b(app|server|router|api)\.use\(([^;]{0,200})/g)].some((m) => re.test(m[2])));
const AUTH_USE = /auth|jwt|passport|session|clerk|protect|requireUser|ensureLoggedIn|verifyToken/i;
const authCovered = (ev) => cached(ev, 'authCovered', () => middlewareCovers(ev, /protect\(|auth\(|getToken|withAuth|getUser|getSession|redirect\(|NextResponse\.redirect|status:\s*401|updateSession|authMiddleware|clerkMiddleware\([^)]*=>|jwtVerify/) || globalUse(ev, AUTH_USE));
const rateCovered = (ev) => cached(ev, 'rateCovered', () => middlewareCovers(ev, RATE) || globalUse(ev, /limit|throttle|slowDown|arcjet/i) || ev.files.some((f) => /(^|\/)vercel\.json$|(^|\/)wrangler\.(toml|json)$/.test(f) && /rate_?limit/i.test(ev.read(f))));
const hasAuth = (ev, f) => AUTH.test(code(ev, f)) || authCovered(ev);
// Cron jobs, database triggers and some webhooks (Shippo) prove the caller with a shared secret instead of a user session.
const SHARED_SECRET = /headers\.get\(\s*['"`][\w-]*(secret|token|signature|api-key)['"`]\)|searchParams\.get\(\s*['"`](token|secret|key)['"`]\)|verify_cron|CRON_SECRET/i;
const checksSharedSecret = (ev, f) => SHARED_SECRET.test(code(ev, f)) && /(process\.env|Deno\.env\.get|import\.meta\.env|\.rpc\()/.test(code(ev, f));
const hasRate = (ev, f) => RATE.test(code(ev, f)) || rateCovered(ev);

// Match positions in comment-stripped code, with line numbers looked up in the raw file.
function hits(ev, f, re) {
  const c = code(ev, f);
  const raw = ev.read(f);
  const g = new RegExp(re.source, re.flags.includes('g') ? re.flags : `${re.flags}g`);
  const out = [];
  let from = 0;
  for (const m of c.matchAll(g)) {
    const key = m[0].slice(0, 60);
    let i = raw.indexOf(key, from);
    if (i < 0) i = raw.indexOf(key);
    if (i >= 0) from = i + 1;
    out.push({ m, index: m.index, line: i >= 0 ? raw.slice(0, i).split('\n').length : null, file: f });
  }
  return out;
}
const at = (h) => (h.line ? `${h.file}:${h.line}` : h.file);
const allHits = (ev, re, files = src(ev)) => files.flatMap((f) => hits(ev, f, re));
const lineOf = (text, idx) => text.slice(0, idx).split('\n').length;

// The text between a call's opening bracket and its match. Strings are skipped, roughly.
function balanced(s, i) {
  const open = s[i];
  const close = { '(': ')', '{': '}', '[': ']' }[open];
  if (!close) return '';
  let depth = 0;
  let q = null;
  for (let j = i; j < s.length && j < i + 20000; j++) {
    const ch = s[j];
    if (q) { if (ch === '\\') j++; else if (ch === q) q = null; continue; }
    if (ch === '"' || ch === "'" || ch === '`') { q = ch; continue; }
    if (ch === open) depth++;
    else if (ch === close && --depth === 0) return s.slice(i + 1, j);
  }
  return s.slice(i + 1, i + 2000);
}
const argsAt = (c, h) => { const i = c.indexOf('(', h.index); return i < 0 ? '' : balanced(c, i); };
// JS with the text of strings and templates blanked to spaces, keeping the code inside ${...} (nested templates
// included) at the same positions. Each string becomes "" padded with spaces.
function codeOnly(s) {
  let out = '';
  const stack = []; // 'tpl' while inside template text, a number (brace depth) while inside ${...}
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (stack.at(-1) === 'tpl') {
      if (ch === '\\') { out += '  '; i++; } else if (ch === '`') { stack.pop(); out += '"'; } else if (ch === '$' && s[i + 1] === '{') { stack.push(0); i++; out += '  '; } else out += ch === '\n' ? '\n' : ' ';
      continue;
    }
    if (ch === '"' || ch === "'") {
      let j = i + 1;
      while (j < s.length && s[j] !== ch && s[j] !== '\n') j += s[j] === '\\' ? 2 : 1;
      if (j < s.length && s[j] === ch) { out += `"${' '.repeat(j - i - 1)}"`; i = j; } else { j = Math.min(j, s.length); out += `"${' '.repeat(j - i - 1)}`; i = j - 1; }
      continue;
    }
    if (ch === '`') { stack.push('tpl'); out += '"'; continue; }
    if (typeof stack.at(-1) === 'number') {
      if (ch === '{') stack[stack.length - 1]++;
      else if (ch === '}') { if (stack.at(-1) === 0) { stack.pop(); out += ' '; continue; } stack[stack.length - 1]--; }
    }
    out += ch;
  }
  return out;
}
// The expression that starts at i: up to a ; or a line break outside brackets, or a closing bracket it did not open.
function exprAt(s, i) {
  const c = codeOnly(s.slice(i, i + 20000));
  let depth = 0;
  for (let j = 0; j < c.length; j++) {
    const ch = c[j];
    if ('([{'.includes(ch)) depth++;
    else if (')]}'.includes(ch) && --depth < 0) return s.slice(i, i + j);
    else if (!depth && ch === ';') return s.slice(i, i + j);
    else if (!depth && ch === '\n' && !/^\s*[.?:+\-*/|&=,)\]}]/.test(c.slice(j + 1)) && !/[=+\-*/|&?:,([{]\s*$/.test(c.slice(0, j))) return s.slice(i, i + j);
  }
  return s.slice(i, i + 20000);
}
const JS_WORDS = new Set(['true', 'false', 'null', 'undefined', 'return', 'const', 'let', 'var', 'function', 'new', 'typeof', 'if', 'else', 'for', 'of', 'in', 'as', 'number', 'string', 'boolean', 'Math', 'Number', 'String', 'JSON', 'Array', 'NaN', 'Infinity']);
// Whether an expression in file f can only produce fixed text: string and number literals, its own callback
// parameters, and names bound in the same file by const to such expressions (or functions that return them).
function constExpr(ev, f, expr, seen = new Set()) {
  if (seen.size > 12) return false;
  const c = codeOnly(expr);
  const params = new Set();
  for (const m of c.matchAll(/\(([^()]*)\)(?:\s*:\s*[\w<>[\]|, ]+)?\s*=>|\b([A-Za-z_$][\w$]*)\s*=>|\bfunction\s*[\w$]*\s*\(([^()]*)\)/g)) for (const id of (m[1] ?? m[2] ?? m[3]).matchAll(/[A-Za-z_$][\w$]*/g)) params.add(id[0]);
  for (const m of c.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)/g)) params.add(m[1]);
  const free = [...c.matchAll(/(?<![\w$.]|\?\.|\.\s)[A-Za-z_$][\w$]*/g)].map((m) => m[0]).filter((id) => !JS_WORDS.has(id) && !params.has(id));
  const file = code(ev, f);
  return free.every((id) => {
    if (seen.has(id)) return true;
    const next = new Set([...seen, id]);
    const d = file.match(new RegExp(`\\bconst\\s+${id.replace(/\$/g, '\\$')}\\s*(?::[^=]+)?=\\s*`));
    if (d) return constExpr(ev, f, exprAt(file, d.index + d[0].length), next);
    const fn = file.match(new RegExp(`\\bfunction\\s+${id.replace(/\$/g, '\\$')}\\s*\\(([^()]*)\\)[^{]*\\{`));
    if (fn) return constExpr(ev, f, `(${fn[1]}) => {${balanced(file, fn.index + fn[0].length - 1)}}`, next);
    return false;
  });
}
const stripStrings = (s) => s.replace(/'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"/g, '""').replace(/`(?:\\.|[^`\\])*`/g, (t) => `\`${[...t.matchAll(/\$\{([^}]*)\}/g)].map((m) => m[1]).join(' ')}\``);
const evidenceOf = (hs, max = 8) => hs.slice(0, max).map(at).concat(hs.length > max ? [`and ${hs.length - max} more`] : []);
const where = (hs) => list([...new Set(hs.map((h) => h.file))], 4);
const pass = (detail, evidence) => (evidence?.length ? { status: 'pass', detail, evidence } : { status: 'pass', detail });

// Paid services an attacker can make you pay for, matched per file.
const PAID = [
  ['OpenAI', /from\s+['"]openai['"]|require\(\s*['"]openai['"]\)|api\.openai\.com|@ai-sdk\/openai/],
  ['Anthropic', /@anthropic-ai\/sdk|api\.anthropic\.com|@ai-sdk\/anthropic/],
  ['Google Gemini', /@google\/generative-ai|@google\/genai|generativelanguage\.googleapis\.com|@ai-sdk\/google|@google-cloud\/vertexai/],
  ['another AI model API', /groq-sdk|@mistralai\/|cohere-ai|from\s+['"]replicate['"]|api\.replicate\.com|together-ai|@fal-ai\/|elevenlabs|api\.stability\.ai|openrouter\.ai|api\.perplexity\.ai|api\.deepseek\.com|api\.x\.ai|@ai-sdk\/(groq|mistral|xai|deepseek|cohere|perplexity|fireworks|togetherai|amazon-bedrock|azure)|@aws-sdk\/client-bedrock/],
  ['Twilio', /from\s+['"]twilio['"]|require\(\s*['"]twilio['"]\)|api\.twilio\.com/],
  ['Vonage', /@vonage\/|api\.nexmo\.com|rest\.nexmo\.com/],
  ['SendGrid', /@sendgrid\/mail|api\.sendgrid\.com/],
  ['Resend', /from\s+['"]resend['"]|require\(\s*['"]resend['"]\)|api\.resend\.com/],
  ['Postmark', /from\s+['"]postmark['"]|api\.postmarkapp\.com/],
  ['Amazon SES', /@aws-sdk\/client-sesv?2?['"]/],
  ['Mailgun', /mailgun\.js|api\.mailgun\.net/],
  ['Google Maps', /maps\.googleapis\.com|places\.googleapis\.com|routes\.googleapis\.com|@googlemaps\/google-maps-services-js/],
  ['Mapbox', /api\.mapbox\.com/],
];
const paidIn = (ev, f) => PAID.filter(([, re]) => re.test(ev.read(f))).map(([n]) => n);
// A worker that only sends what it claims from a queue: an RPC whose name says claim, dequeue or queue (or whose
// SQL body locks rows with "skip locked"), or a select filtered on a pending status or a null sent_at that it then updates.
// Calling it again only drains the queue, so the spend is capped by whoever can add rows, not by the caller.
function queueClaim(ev, f) {
  const c = code(ev, f);
  if (/\.rpc\(/.test(c)) {
    const fns = ev.schema?.functions ?? new Map();
    const called = [...c.matchAll(/\.rpc\(\s*['"`](\w+)|\brpc\s*:\s*['"`](\w+)|['"`](\w+)['"`]/g)].map((m) => m[1] ?? m[2] ?? (fns.has(m[3].toLowerCase()) ? m[3] : null)).filter(Boolean);
    const names = called.filter((n) => /claim|dequeue|queue|next_batch|lease/i.test(n) || /\bskip\s+locked\b/i.test(fns.get(n.toLowerCase())?.body ?? ''));
    if (names.length) return `claims its work with ${list([...new Set(names)], 2)}`;
  }
  const pending = c.match(/\.(?:eq|in)\(\s*['"`](status|state)['"`]\s*,\s*\[?\s*['"`](pending|queued|unsent|new|ready|scheduled|waiting)['"`]|\.is\(\s*['"`](\w*(?:sent|processed|delivered|notified|emailed)_at)['"`]\s*,\s*null\s*\)/);
  if (pending && /\.update\(/.test(c)) return `sends only rows where ${pending[1] ? `${pending[1]} is "${pending[2]}"` : `${pending[3]} is empty`} and then marks them`;
  return null;
}
const AI_NAMES = ['OpenAI', 'Anthropic', 'Google Gemini', 'another AI model API'];
const aiFiles = (ev) => cached(ev, 'ai', () => src(ev).filter((f) => paidIn(ev, f).some((p) => AI_NAMES.includes(p))));
const usesAI = (ev) => aiFiles(ev).length > 0 || ev.providers.includes('OpenAI') || ev.providers.includes('Anthropic');

// ---------------------------------------------------------------- SQL helpers (Supabase / Postgres)

// The schema model from collect-project.mjs (schema.mjs): statements, tables, policies and functions in migration order.
const sqlFiles = (ev) => ev.schema?.sqlFiles ?? [];
const sqlName = (raw) => raw.replace(/"/g, '').toLowerCase();
const inPublic = (n) => !n.includes('.') || n.startsWith('public.');
const bare = (n) => n.replace(/^public\./, '');
const sqlStatements = (ev) => ev.schema?.statements ?? [];
const sqlTables = (ev) => ev.schema?.tables ?? new Map();
const sqlPolicies = (ev) => ev.schema?.policies ?? [];
const loc = (x) => `${x.file}:${x.line}`;

// ---------------------------------------------------------------- Firebase rules helpers

const rulesFiles = (ev) => ev.files.filter((f) => /(^|\/)[\w.-]*\.rules$|database\.rules\.json$/.test(f));
function firebaseAllows(ev) {
  return cached(ev, 'allows', () => rulesFiles(ev).filter((f) => f.endsWith('.rules')).flatMap((f) => {
    const raw = ev.read(f);
    const text = raw.replace(/\/\/[^\n]*/g, (m) => ' '.repeat(m.length));
    const out = [];
    for (const m of text.matchAll(/allow\s+([a-z,\s]+?)\s*(?::\s*if\s+([^;]+))?;/g)) {
      const before = text.slice(0, m.index);
      const path = [...before.matchAll(/match\s+(\S+)\s*\{/g)].pop()?.[1] ?? '';
      out.push({ file: f, line: lineOf(raw, m.index), ops: m[1].split(/[\s,]+/).filter(Boolean), cond: m[2]?.trim() ?? null, path, storage: /storage/.test(f) || /firebase\.storage|b\/\{bucket\}/.test(text) });
    }
    return out;
  }));
}

// ---------------------------------------------------------------- lockfile helpers

const parseV = (v) => (String(v).match(/^(\d+)\.(\d+)\.(\d+)/) ?? []).slice(1).map(Number);
const cmpV = (a, b) => { const x = parseV(a); const y = parseV(b); for (let i = 0; i < 3; i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) - (y[i] ?? 0); return 0; };
const inRange = (v, lo, hi) => parseV(v).length === 3 && cmpV(v, lo) >= 0 && cmpV(v, hi) < 0;
const lockJson = (ev) => cached(ev, 'lockjson', () => { try { return JSON.parse(ev.read('package-lock.json') || 'null'); } catch { return null; } });
// Installed npm packages: from the lockfile, or the exact versions package.json pins when there is none.
const npmLock = (ev) => (ev.lock ?? []).filter((p) => (p.ecosystem ?? 'npm') === 'npm');
const installed = (ev) => cached(ev, 'installed', () => (npmLock(ev).length ? npmLock(ev) : Object.entries(ev.deps).filter(([, v]) => /^\d+\.\d+\.\d+$/.test(String(v))).map(([name, version]) => ({ name, version, dev: false }))));

// ---------------------------------------------------------------- OSV advisories (offline copy from scripts/update-osv.mjs)

const OSV_DIR = join(CACHE_DIR, 'osv');
const osvMemo = new Map();
function osvData(dir, ecosystem) {
  const file = join(dir, `${ecosystem}.json`);
  const mtime = statSync(file, { throwIfNoEntry: false })?.mtimeMs;
  if (!mtime) return null;
  if (osvMemo.get(file)?.mtime !== mtime) {
    const data = JSON.parse(readFileSync(file, 'utf8'));
    const byName = new Map(Object.entries(data.packages).map(([n, a]) => [ecosystem === 'PyPI' ? pyName(n) : n, a]));
    osvMemo.set(file, { mtime, data, byName });
  }
  return osvMemo.get(file);
}
const pyName = (n) => n.toLowerCase().replace(/[._-]+/g, '-');
// Version order: numeric release parts first, then a pre-release ("-beta.1", "rc1") sorts before its release.
function cmpVersion(a, b) {
  const split = (v) => { const s = String(v).replace(/^v/, '').split('+')[0]; const rel = s.match(/^\d+(\.\d+)*/)?.[0] ?? ''; return [rel.split('.').map(Number), s.slice(rel.length).replace(/^[-.]/, '')]; };
  const [ra, pa] = split(a);
  const [rb, pb] = split(b);
  for (let i = 0; i < Math.max(ra.length, rb.length); i++) if ((ra[i] || 0) !== (rb[i] || 0)) return (ra[i] || 0) - (rb[i] || 0);
  if (!pa || !pb) return pa ? -1 : pb ? 1 : 0;
  const xa = pa.split('.');
  const xb = pb.split('.');
  for (let i = 0; i < Math.max(xa.length, xb.length); i++) {
    if (xa[i] === undefined || xb[i] === undefined) return xa[i] === undefined ? -1 : 1;
    const d = /^\d+$/.test(xa[i]) && /^\d+$/.test(xb[i]) ? Number(xa[i]) - Number(xb[i]) : xa[i].localeCompare(xb[i]);
    if (d) return d;
  }
  return 0;
}
// OSV affected ranges: each "introduced" opens an interval that the next "fixed", "limit" or "last_affected" closes.
function osvAffects(version, adv) {
  if (adv.versions?.length) return adv.versions.includes(version);
  return adv.ranges.some((events) => {
    let lo = null;
    for (const e of events) {
      if (e.introduced !== undefined) lo = e.introduced;
      else if (lo !== null && (e.fixed ?? e.limit) !== undefined) { if ((lo === '0' || cmpVersion(version, lo) >= 0) && cmpVersion(version, e.fixed ?? e.limit) < 0) return true; lo = null; }
      else if (lo !== null && e.last_affected !== undefined) { if ((lo === '0' || cmpVersion(version, lo) >= 0) && cmpVersion(version, e.last_affected) <= 0) return true; lo = null; }
    }
    return lo !== null && (lo === '0' || cmpVersion(version, lo) >= 0);
  });
}

// ---------------------------------------------------------------- checks

export const checks = [
  // ======================= Backend-as-a-service access rules
  {
    id: 'code-supabase-open-policies',
    area: 'Security',
    title: 'Supabase access policies do not let everyone read private rows or change any row',
    fix: 'Replace "using (true)" and role-only conditions with an owner check such as "using (auth.uid() = user_id)", and add the same condition in "with check" for insert and update.',
    rules: sec('A01:2025 Broken Access Control; API1:2023'),
    run: (ev) => {
      const policies = sqlPolicies(ev);
      if (!policies.length) return pass(sqlFiles(ev).length ? 'The SQL files create no row level security policies, so there is no open policy to flag. Table-level protection is covered by the database access rules check.' : 'No Supabase SQL files found, so policy rules do not apply.');
      const tables = sqlTables(ev);
      const SENSITIVE = /^(email|e_mail|phone|phone_number|mobile|address|street|postcode|zip|password|password_hash|hash|token|access_token|refresh_token|api_key|secret|ssn|dob|date_of_birth|birthdate|birthday|stripe_customer_id|customer_id|ip|ip_address|full_name|last_name|lat|lng|latitude|longitude|location|salary|diagnosis|notes)$/;
      const PRIVATE_TABLE = /^(messages?|chats?|conversations?|orders?|payments?|invoices?|documents?|notes?|journals?|health\w*|medical\w*|transactions?|subscriptions?|private\w*|secrets?|api_keys?|tokens?|addresses|bookings?|appointments?)$/;
      const PUBLIC_INSERT = /(waitlist|wait_list|contact|feedback|newsletter|subscribers?|leads?|signups?|inquir|enquir)/;
      const isTrue = (x) => x != null && /^\(*\s*(true|1\s*=\s*1)\s*\)*$/i.test(x);
      const roleOnly = (x) => x != null && /^\(*\s*(auth\.role\(\)\s*=\s*'authenticated'|\(?\s*select\s+auth\.role\(\)\s*\)?\s*=\s*'authenticated'|auth\.uid\(\)\s+is\s+not\s+null|\(?\s*select\s+auth\.uid\(\)\s*\)?\s+is\s+not\s+null)\s*\)*$/i.test(x);
      const fails = [];
      const warns = [];
      const notes = [];
      for (const p of policies) {
        if (!inPublic(p.table)) continue;
        const t = tables.get(bare(p.table));
        const sensitive = (t?.cols ?? []).filter((c) => SENSITIVE.test(c));
        const cond = p.cmd === 'insert' ? p.check : (p.using ?? p.check);
        const open = isTrue(cond) || (p.cmd === 'insert' && isTrue(p.check));
        const signedIn = roleOnly(cond) || (open && /^authenticated$/.test(p.roles.trim()));
        const who = signedIn ? 'any signed-in user' : 'anyone';
        const label = `policy "${p.name}" on ${bare(p.table)} (${p.cmd}) at ${loc(p)}`;
        if (!open && !signedIn) continue;
        if (['update', 'delete', 'all'].includes(p.cmd)) fails.push(`${label}: ${who} can ${p.cmd === 'all' ? 'read, change and delete' : p.cmd} every row`);
        else if (p.cmd === 'insert') {
          if (PUBLIC_INSERT.test(bare(p.table))) notes.push(`${label}: open insert on what looks like a public form table`);
          else warns.push(`${label}: ${who} can add rows, including rows that claim to belong to another user`);
        } else if (sensitive.length) (signedIn ? warns : fails).push(`${label}: ${who} can read every row, including ${list(sensitive, 4)}`);
        else if (PRIVATE_TABLE.test(bare(p.table))) warns.push(`${label}: ${who} can read every row of a table whose name suggests private data`);
        else notes.push(`${label}: open read, which is fine for public content`);
      }
      if (fails.length) return { status: 'fail', detail: `${fails.length} Supabase polic${fails.length === 1 ? 'y lets' : 'ies let'} far more people in than the table needs. Supabase signup is open by default, so "signed in" is close to "anyone".`, fix: `Rewrite the policies listed below so each compares the row's owner column to auth.uid(), for example "using (auth.uid() = user_id) with check (auth.uid() = user_id)". Start with ${fails[0].split(' at ')[0]}.`, evidence: [...fails, ...warns] };
      if (warns.length) return { status: 'warn', detail: `${warns.length} Supabase polic${warns.length === 1 ? 'y looks' : 'ies look'} wider than the data needs. A person should confirm each is meant to be open.`, fix: 'For each policy listed, either compare the owner column to auth.uid() or confirm the rows are meant for every user to see or add.', evidence: warns };
      return pass(`${policies.length} Supabase policies read. None opens private rows or lets anyone change rows.`, notes);
    },
  },
  {
    id: 'code-supabase-anon-pii',
    area: 'Security',
    title: 'Signed-out visitors cannot read email addresses, phone numbers, home addresses or birth dates',
    fix: 'Move contact and identity columns to a separate table that only the owner can read, or stop anon reading them: "revoke select on <table> from anon; grant select (<public columns>) on <table> to anon;".',
    rules: sec('A01:2025 Broken Access Control; API3:2023 Broken Object Property Level Authorization', 'Art. 5(1)(f), 32'),
    run: (ev) => {
      const PII = /^(e_?mail|email_address|contact_email|phone|phone_number|mobile|mobile_number|telephone|address|street\d?|street_address|address_line_?\d|home_address|postcode|postal_code|zip|zip_code|dob|date_of_birth|birth_?date|birthday|ssn|social_security_number|tax_id|national_id|passport_number|ip_address)$/;
      // A condition anon can satisfy: one that never asks who the caller is and calls no function that might.
      const anonCan = (cond) => cond == null || (!/auth\.(uid|jwt|role|email)\s*\(|current_user|session_user|current_setting|'authenticated'/i.test(cond) && !/\b(?!(?:coalesce|lower|upper|now|nullif|greatest|least|length|char_length|trim|in|and|or|not|is|any|array)\b)\w+\s*\(/i.test(cond.replace(/'[^']*'/g, "''")));
      const isTrue = (x) => x != null && /^\(*\s*(true|1\s*=\s*1)\s*\)*$/i.test(x);
      const tables = sqlTables(ev);
      const found = [];
      let piiTables = 0;
      for (const t of tables.values()) {
        const pii = t.cols.filter((c) => PII.test(c));
        if (t.schema !== 'public' || !t.rls || !pii.length) continue;
        piiTables++;
        const cols = selectable(t, 'anon');
        const readable = cols === 'all' ? pii : cols ? pii.filter((c) => cols.has(c)) : [];
        if (!readable.length) continue;
        for (const p of sqlPolicies(ev).filter((x) => bare(x.table) === t.name && ['select', 'all'].includes(x.cmd) && x.permissive && x.roleList.some((r) => r === 'anon' || r === 'public'))) {
          if (isTrue(p.using) || !anonCan(p.using)) continue; // "using (true)" is reported by code-supabase-open-policies
          found.push(`${t.name}.${list(readable, 4)}: policy "${p.name}" at ${p.file}:${p.line} lets signed-out visitors read rows where ${p.using ?? 'any condition holds'}`);
        }
      }
      if (!found.length) return pass(piiTables ? `${piiTables} table(s) with contact or identity columns were read. No policy lets a signed-out visitor read those columns, or anon lacks select on them.` : 'No table with row level security has email, phone, address or birth date columns.');
      return {
        status: 'warn',
        detail: `${found.length} polic${found.length === 1 ? 'y lets' : 'ies let'} anyone with the app's public key, without signing in, read contact or identity columns from every row the condition matches. A script can download them all.`,
        fix: `Move ${list([...new Set(found.map((x) => x.split(':')[0]))], 3)} into an owner-only table, or run "revoke select on ${found[0].split('.')[0]} from anon;" and grant anon only the public columns.`,
        evidence: found,
      };
    },
  },
  {
    id: 'code-supabase-views',
    area: 'Security',
    title: 'Supabase views respect row level security (security_invoker)',
    fix: 'Create each view in the public schema "with (security_invoker = true)" (Postgres 15+), or run "alter view <name> set (security_invoker = true);". For materialized views, revoke select from anon and authenticated.',
    rules: sec('A01:2025 Broken Access Control'),
    run: (ev) => {
      const stmts = sqlStatements(ev);
      const views = new Map();
      for (const s of stmts) {
        const m = s.text.match(/^create\s+(?:or\s+replace\s+)?(?:temp(?:orary)?\s+)?(?:recursive\s+)?(materialized\s+)?view\s+(?:if\s+not\s+exists\s+)?([\w."]+)(.*)$/i);
        if (m) {
          const n = sqlName(m[2]);
          if (!inPublic(n)) continue;
          const head = m[3].split(/\bas\b/i)[0];
          const sources = [...m[3].matchAll(/\b(?:from|join)\s+([\w."]+)/gi)].map((x) => sqlName(x[1]));
          views.set(bare(n), { name: bare(n), mat: !!m[1], invoker: /security_invoker\s*(=\s*(true|on|1|yes))?\s*[,)]/i.test(head), sources, file: s.file, line: s.line, revoked: false });
          continue;
        }
        const a = s.text.match(/^alter\s+view\s+(?:if\s+exists\s+)?([\w."]+)\s+set\s*\(([^)]*)\)/i);
        if (a && views.has(bare(sqlName(a[1]))) && /security_invoker\s*(=\s*(true|on|1|yes))?/i.test(a[2])) views.get(bare(sqlName(a[1]))).invoker = true;
        const r = s.text.match(/^revoke\s+(?:all|select)(?:\s+privileges)?\s+on\s+(?:table\s+)?([\w."]+)\s+from\s+([\w\s,]+)/i);
        if (r && views.has(bare(sqlName(r[1]))) && /anon|public/i.test(r[2])) views.get(bare(sqlName(r[1]))).revoked = true;
        const d = s.text.match(/^drop\s+(?:materialized\s+)?view\s+(?:if\s+exists\s+)?([\w."]+)/i);
        if (d) views.delete(bare(sqlName(d[1])));
      }
      if (!views.size) return pass(sqlFiles(ev).length ? 'The SQL files create no views in the public schema.' : 'No Supabase SQL files found, so views do not apply.');
      const tables = sqlTables(ev);
      const open = [...views.values()].filter((v) => !v.invoker && !v.revoked);
      if (!open.length) return pass(`All ${views.size} public view(s) run with the caller's permissions or are closed to anon.`);
      const bypass = open.filter((v) => v.sources.some((s) => s.startsWith('auth.') || tables.get(bare(s))?.rls));
      const show = (v) => `${v.mat ? 'materialized view' : 'view'} ${v.name} at ${v.file}:${v.line}${v.sources.length ? ` (reads ${list([...new Set(v.sources)], 3)})` : ''}`;
      return {
        status: bypass.length ? 'fail' : 'warn',
        detail: bypass.length
          ? `${bypass.length} view(s) read tables that have row level security, but the view runs with its owner's rights, so anyone with the public key reads every row through the view.`
          : `${open.length} view(s) in the public schema run with their owner's rights instead of the caller's. They skip row level security on any table they read.`,
        fix: `Run "alter view ${open[0].name} set (security_invoker = true);" for ${list(open.filter((v) => !v.mat).map((v) => v.name)) || 'each plain view'}${open.some((v) => v.mat) ? `, and "revoke select on ${open.find((v) => v.mat).name} from anon, authenticated;" for materialized views` : ''}.`,
        evidence: open.map(show),
      };
    },
  },
  {
    id: 'code-supabase-definer-functions',
    area: 'Security',
    title: 'SECURITY DEFINER database functions are not open to anonymous callers',
    fix: 'For each SECURITY DEFINER function in the public schema, add "set search_path = \'\'", check auth.uid() inside it, and run "revoke execute on function <name> from public, anon;" unless anonymous users must call it.',
    rules: sec('A01:2025 Broken Access Control'),
    run: (ev) => {
      const fns = [...(ev.schema?.functions?.values() ?? [])].filter((f) => f.definer && !f.trigger && f.schema === 'public');
      if (!fns.length) return pass(sqlFiles(ev).length ? 'No SECURITY DEFINER functions in the public schema, other than trigger functions, which cannot be called through the API.' : 'No Supabase SQL files found, so database functions do not apply.');
      const bad = fns.filter((f) => callable(f, 'anon') && (!f.searchPath || !f.callerCheck));
      const closed = fns.filter((f) => !callable(f, 'anon'));
      if (!bad.length) return pass(`${fns.length} SECURITY DEFINER function(s) found. ${closed.length ? `${closed.length} have execute revoked from both anon and PUBLIC; the rest set` : 'Each sets'} search_path and check the caller.`);
      // Why anon can still call it: an explicit grant, a revoke that missed one of the two roles, or Supabase's default grant.
      const why = (f) => {
        const g = [...f.grants].reverse().find((x) => x.op === 'grant' && x.roles.some((r) => r === 'anon' || r === 'public'));
        if (g) return `granted to ${g.roles.filter((r) => r === 'anon' || r === 'public').join(' and ')} at ${g.file}:${g.line}`;
        const r = [...f.grants].reverse().find((x) => x.op === 'revoke');
        if (r) return f.execute.has('anon') ? `revoked from ${r.roles.join(', ')} at ${r.file}:${r.line}, but not from anon, which Supabase grants directly` : `revoked from anon at ${r.file}:${r.line}, but not from PUBLIC, which every role belongs to`;
        return 'never revoked, so the default grant to anon applies';
      };
      return {
        status: 'warn',
        detail: `${bad.length} SECURITY DEFINER function(s) run with the owner's rights and anyone with the public key can call them through /rest/v1/rpc. Supabase grants execute to anon by default, and Postgres grants it to PUBLIC, so closing one needs a revoke from both.`,
        fix: `For ${list(bad.map((f) => f.name))}: add "set search_path = ''", check auth.uid() inside the function, and run "revoke execute on function ${bad[0].name} from public, anon;" if signed-out users never call it.`,
        evidence: bad.map((f) => `${f.name} at ${f.file}:${f.line}: ${[!f.searchPath && 'no fixed search_path', !f.callerCheck && 'no caller check inside'].filter(Boolean).join(', ')}; ${why(f)}`),
      };
    },
  },
  {
    id: 'code-storage-buckets',
    area: 'Security',
    title: 'Storage buckets holding private files are not public, and file policies are not open',
    fix: 'Make buckets that hold IDs, documents or invoices private and serve files through short-lived signed URLs. Write storage.objects policies that compare the folder or owner to auth.uid().',
    rules: sec('A01:2025 Broken Access Control'),
    run: (ev) => {
      const PRIVATE = /(^|[_-])(ids?|kyc|identity|identities|passports?|licen[cs]es?|documents?|docs|invoices?|receipts?|private|medical|health|contracts?|statements?|tax|payslips?|verifications?|selfies?|attachments?|records?|reports?|scans?|resumes?|cvs?)($|[_-])/i;
      const buckets = [];
      for (const s of sqlStatements(ev)) {
        const m = s.text.match(/^insert\s+into\s+storage\.buckets\s*\(([^)]*)\)\s*values\s*(.*)$/i);
        if (!m) continue;
        const cols = m[1].split(',').map((c) => c.trim().replace(/"/g, '').toLowerCase());
        for (const row of m[2].matchAll(/\(([^()]*(?:\([^()]*\)[^()]*)*)\)/g)) {
          const vals = row[1].split(/,(?![^(]*\))/).map((v) => v.trim().replace(/^'|'$/g, ''));
          const id = vals[cols.indexOf('id')] ?? vals[cols.indexOf('name')];
          if (/^true$/i.test(vals[cols.indexOf('public')] ?? '')) buckets.push({ id, where: `${s.file}:${s.line}` });
        }
      }
      for (const h of allHits(ev, /createBucket\(\s*['"`]([\w-]+)['"`]\s*,\s*\{[^}]*public\s*:\s*true/)) buckets.push({ id: h.m[1], where: at(h) });
      for (const f of ev.files.filter((p) => /(^|\/)supabase\/config\.toml$/.test(p))) {
        const raw = ev.read(f);
        for (const m of raw.matchAll(/\[storage\.buckets\.([\w-]+)\]([^[]*)/g)) if (/public\s*=\s*true/.test(m[2])) buckets.push({ id: m[1], where: `${f}:${lineOf(raw, m.index)}` });
      }
      const objPolicies = sqlPolicies(ev).filter((p) => p.table === 'storage.objects' && ['insert', 'update', 'delete', 'all'].includes(p.cmd));
      const openObj = objPolicies.filter((p) => {
        const cond = (p.cmd === 'insert' ? p.check : p.using ?? p.check) ?? '';
        return !/auth\.uid\(\)|auth\.jwt\(\)|owner/i.test(cond) && !/^authenticated$/.test(p.roles.trim()) ? true : !/auth\.uid\(\)|auth\.jwt\(\)|owner/i.test(cond) && ['update', 'delete', 'all'].includes(p.cmd);
      });
      const privatePublic = buckets.filter((b) => PRIVATE.test(b.id ?? ''));
      if (!buckets.length && !objPolicies.length) return pass('No Supabase storage buckets or file policies found in the code.');
      const evidence = [
        ...openObj.map((p) => `storage.objects policy "${p.name}" (${p.cmd}) at ${loc(p)} does not tie files to their owner`),
        ...privatePublic.map((b) => `public bucket "${b.id}" at ${b.where}`),
      ];
      if (openObj.some((p) => p.cmd !== 'insert')) return { status: 'fail', detail: `${openObj.length} storage policy(ies) let people change or delete files that are not theirs.`, fix: `Rewrite ${list(openObj.map((p) => `"${p.name}"`))} so the condition includes "(storage.foldername(name))[1] = auth.uid()::text" or "owner_id = auth.uid()::text".`, evidence };
      if (privatePublic.length || openObj.length) return { status: 'warn', detail: `${privatePublic.length ? `${privatePublic.length} public bucket(s) have names that suggest private files. Anyone with a file's URL can open it, with no login and no expiry.` : ''}${openObj.length ? ` ${openObj.length} upload policy(ies) do not tie files to their owner.` : ''}`.trim(), fix: `${privatePublic.length ? `Set ${list(privatePublic.map((b) => `"${b.id}"`))} to private ("update storage.buckets set public = false where id = '${privatePublic[0].id}';") and serve files with createSignedUrl. ` : ''}${openObj.length ? 'Limit uploads to a folder named after auth.uid().' : ''}`.trim(), evidence };
      return pass(`${buckets.length} public bucket(s) (${list(buckets.map((b) => b.id))}) have names that suggest public files such as avatars or images. Confirm none holds private documents.`);
    },
  },
  {
    id: 'code-firebase-rules-scope',
    area: 'Security',
    title: 'Firebase rules limit each user to their own data',
    fix: 'Scope each rule to the owner, for example "match /users/{userId} { allow read, write: if request.auth != null && request.auth.uid == userId; }". Remove test-mode rules that expire on a date.',
    rules: sec('A01:2025 Broken Access Control; API1:2023'),
    run: (ev) => {
      const allows = firebaseAllows(ev);
      const jsonRules = rulesFiles(ev).filter((f) => f.endsWith('.json'));
      if (!allows.length && !jsonRules.length) return pass('No Firebase rules files found.');
      const SCOPED = /request\.auth\.uid|request\.auth\.token|resource\.data|request\.resource\.data|\bget\(|\bexists\(|\bisOwner|\bisAdmin|hasRole|\w+\(\)/;
      const WRITE = (ops) => ops.some((o) => /write|create|update|delete/.test(o));
      const fails = [];
      const warns = [];
      for (const a of allows) {
        const where = `${a.file}:${a.line} (match ${a.path || '?'})`;
        if (a.cond === null) fails.push(`${where}: "allow ${a.ops.join(', ')}" has no condition, so anyone can ${a.ops.join(' and ')}`);
        else if (/request\.time\s*<\s*timestamp\.date/.test(a.cond)) fails.push(`${where}: test-mode rule that lets anyone ${a.ops.join(' and ')} until a date`);
        else if (/^true$/.test(a.cond)) continue; // reported by backend-access-rules
        else if (/request\.auth\s*!=\s*null/.test(a.cond) && !SCOPED.test(a.cond.replace(/request\.auth\s*!=\s*null/g, ''))) {
          if (WRITE(a.ops) || /\{\w+=\*\*\}/.test(a.path)) warns.push(`${where}: any signed-in user can ${a.ops.join(' and ')}${a.storage ? ' any file' : ' every document'} here`);
        }
      }
      for (const f of jsonRules) {
        const raw = ev.read(f);
        for (const m of raw.matchAll(/"\.(read|write)"\s*:\s*"\s*auth\s*!=\s*null\s*"/g)) if (m[1] === 'write') warns.push(`${f}:${lineOf(raw, m.index)}: any signed-in user can write here`);
      }
      if (fails.length) return { status: 'fail', detail: `${fails.length} Firebase rule(s) let anyone, signed in or not, reach the data.`, fix: `Replace the rules at ${list(fails.map((x) => x.split(' ')[0]))} with rules that require request.auth.uid to match the document owner.`, evidence: [...fails, ...warns] };
      if (warns.length) return { status: 'warn', detail: `${warns.length} Firebase rule(s) check only that the user is signed in. Anyone can create an account, so any user can read or change other users' data there.`, fix: `Compare request.auth.uid with the owner in ${list([...new Set(warns.map((x) => x.split(':')[0]))])}, for example "allow write: if request.auth.uid == userId;".`, evidence: warns };
      return pass(`${allows.length} Firebase rule(s) read. Each is scoped to the user or the data.`);
    },
  },
  {
    id: 'code-firebase-app-check',
    area: 'Security',
    title: 'Firebase App Check blocks requests that do not come from your app',
    fix: 'Add Firebase App Check (initializeAppCheck with reCAPTCHA Enterprise on the web, App Attest and Play Integrity on phones) and turn on enforcement for Firestore, Storage, Functions and Firebase AI Logic in the console.',
    rules: wallet('API4:2023, API6:2023'),
    run: (ev) => {
      const firebase = Object.keys(ev.deps).some((d) => /^(firebase|@react-native-firebase\/app)$/.test(d));
      if (!firebase) return pass('Firebase is not used, so App Check does not apply.');
      const appCheck = Object.keys(ev.deps).some((d) => /app-check/.test(d)) || withCode(ev, /initializeAppCheck|appCheck\(\)|firebase\/app-check|AppCheck/).length;
      if (appCheck) return pass('Firebase App Check is set up in the code. Confirm enforcement is on in the console.');
      return { status: 'manual', detail: 'The app uses Firebase but the code never sets up App Check, so scripts can call Firestore, Storage, callable functions and Firebase AI with the public config.', fix: 'Is App Check enforced in the Firebase console for every product the app uses? If not, add initializeAppCheck and turn enforcement on.' };
    },
  },
  {
    id: 'code-baas-open-defaults',
    area: 'Security',
    title: 'Appwrite, PocketBase and Hasura are not left open to everyone',
    fix: 'Give Appwrite documents Role.user(id) permissions instead of Role.any() for writes, set PocketBase collection rules to "@request.auth.id = user", and keep the Hasura admin secret on the server only.',
    rules: sec('A01:2025 Broken Access Control'),
    run: (ev) => {
      const found = [];
      for (const h of allHits(ev, /Permission\.(write|update|delete|create)\(\s*Role\.(any|guests)\(\)/)) found.push([`${at(h)}: Appwrite lets ${h.m[2] === 'any' ? 'anyone' : 'signed-out guests'} ${h.m[1]}`, 'fail']);
      for (const f of ev.files.filter((p) => /pb_schema\.json$|(^|\/)pb_migrations\//.test(p))) {
        const raw = ev.read(f);
        for (const m of raw.matchAll(/"?(listRule|viewRule|createRule|updateRule|deleteRule)"?\s*:\s*""/g)) found.push([`${f}:${lineOf(raw, m.index)}: PocketBase ${m[1]} is an empty string, which lets anyone through`, /update|delete/.test(m[1]) ? 'fail' : 'warn']);
      }
      for (const h of allHits(ev, /x-hasura-admin-secret|HASURA_GRAPHQL_ADMIN_SECRET|HASURA_ADMIN_SECRET/, clientFiles(ev))) found.push([`${at(h)}: Hasura admin secret used in code that ships to users`, 'fail']);
      for (const f of ev.files.filter((p) => /(^|\/)\.env/.test(p))) {
        const raw = ev.read(f);
        for (const m of raw.matchAll(/^\s*(NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_)\w*HASURA\w*(ADMIN|SECRET)\w*\s*=/gm)) found.push([`${f}:${lineOf(raw, m.index)}: Hasura admin secret under a public prefix`, 'fail']);
      }
      if (!found.length) return pass('No open Appwrite, PocketBase or Hasura settings found.');
      const status = found.some(([, s]) => s === 'fail') ? 'fail' : 'warn';
      return { status, detail: `${found.length} backend setting(s) let anyone read or change data.`, fix: 'Change each setting listed to require the signed-in owner, and move any admin secret to server code.', evidence: found.map(([x]) => x) };
    },
  },

  // ======================= Secrets and keys
  {
    id: 'code-ai-key-in-client',
    area: 'Security',
    title: 'AI and other secret keys are not sent to the browser or phone',
    fix: 'Call the AI provider from a server route that holds the key, checks the user and limits use. Remove dangerouslyAllowBrowser, rename env variables so secret keys have no public prefix, then replace the exposed key.',
    rules: [...wallet('LLM10:2025 Unbounded Consumption; A04:2025'), { region: 'App Store', law: 'App Store Review Guidelines', cite: '2.5.2 / 5.1.1 (secure data handling); OWASP M1:2024' }],
    run: (ev) => {
      const PREFIX = '(?:NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_|NUXT_PUBLIC_|GATSBY_|PUBLIC_)';
      const SECRET = /(OPENAI|ANTHROPIC|CLAUDE|GEMINI|GOOGLE_AI|GENAI|GROQ|MISTRAL|COHERE|REPLICATE|ELEVENLABS|DEEPSEEK|PERPLEXITY|OPENROUTER|TOGETHER|FAL_|HUGGING|\bHF_|XAI_|SECRET|SERVICE_ROLE|SERVICE_KEY|PRIVATE_KEY|TWILIO_AUTH|TWILIO_API|SENDGRID|RESEND|POSTMARK|MAILGUN|ADMIN_KEY|DATABASE_URL|DB_PASSWORD|PASSWORD|AWS_SECRET|STRIPE_SK|STRIPE_SECRET)/;
      const PUBLIC_OK = /(PUBLISHABLE|ANON_KEY|_ANON$|SITE_KEY|CLIENT_ID|MEASUREMENT_ID|PROJECT_ID|APP_ID|_URL$(?<!DATABASE_URL))/;
      const found = [];
      for (const h of allHits(ev, /dangerouslyAllowBrowser\s*:\s*true/)) found.push(['fail', `${at(h)}: dangerouslyAllowBrowser is on, so the AI key ships to every visitor`]);
      const nameRe = new RegExp(`\\b${PREFIX}[A-Z0-9_]+`, 'g');
      const seen = new Set();
      for (const f of src(ev)) for (const h of hits(ev, f, nameRe)) {
        const n = h.m[0];
        if (SECRET.test(n.replace(new RegExp(`^${PREFIX}`), '')) && !PUBLIC_OK.test(n) && !seen.has(n)) { seen.add(n); found.push(['fail', `${at(h)}: ${n} is read in code, and its public prefix puts the value into the client bundle`]); }
      }
      for (const f of ev.files.filter((p) => /(^|\/)\.env[^/]*$/.test(p))) {
        const raw = ev.read(f);
        for (const m of raw.matchAll(new RegExp(`^\\s*(?:export\\s+)?(${PREFIX}[A-Z0-9_]+)\\s*=`, 'gm'))) {
          if (SECRET.test(m[1].replace(new RegExp(`^${PREFIX}`), '')) && !PUBLIC_OK.test(m[1]) && !seen.has(m[1])) { seen.add(m[1]); found.push(['fail', `${f}:${lineOf(raw, m.index)}: ${m[1]} is a secret key name with a public prefix`]); }
        }
      }
      const extra = ev.expo?.extra ?? {};
      for (const k of Object.keys(extra)) if (/openai|anthropic|claude|gemini|groq|secret|service_?role|private_?key|api_?secret/i.test(k) && typeof extra[k] === 'string' && extra[k]) found.push(['fail', `app.json expo.extra.${k}: values in expo.extra are bundled into the app`]);
      const AI_SDK = /from\s+['"](openai|@anthropic-ai\/sdk|@google\/generative-ai|@google\/genai|groq-sdk|@mistralai\/mistralai|replicate)['"]|require\(\s*['"](openai|@anthropic-ai\/sdk|@google\/generative-ai|groq-sdk)['"]\)/;
      for (const f of clientFiles(ev)) {
        const h = hits(ev, f, AI_SDK)[0];
        if (h && !found.some(([, x]) => x.startsWith(`${f}:`))) found.push(['warn', `${at(h)}: an AI provider SDK is imported in code that runs on the user's device`]);
      }
      if (!found.length) return pass('No AI or secret key is exposed through dangerouslyAllowBrowser, a public env prefix, expo.extra, or an AI SDK in client code.');
      const status = found.some(([s]) => s === 'fail') ? 'fail' : 'warn';
      return {
        status,
        detail: status === 'fail' ? `The scan found ${found.filter(([s]) => s === 'fail').length} place(s) where a secret key reaches the browser or phone. Anyone can copy it and run up your bill. This report does not show key values.` : 'An AI SDK runs in client code. Unless it talks to your own server, the key it uses is visible to every user.',
        fix: `Move the AI call into a server route (for example app/api/chat/route.ts) that reads the key from a variable without a public prefix, checks the user and rate limits them. Then revoke and replace the key${seen.size ? ` behind ${list([...seen], 3)}` : ''} in the provider's dashboard.`,
        evidence: found.map(([, x]) => x),
      };
    },
  },
  {
    id: 'code-google-api-key',
    area: 'Security',
    title: 'Google API keys in the code are restricted and cannot call Gemini',
    fix: 'In Google Cloud Console, restrict each key to the APIs it needs and to your website referrers or app IDs. Keep the Generative Language (Gemini) API off for any key that ships in a website or app.',
    rules: wallet('A02:2025 Security Misconfiguration; API8:2023'),
    run: (ev) => {
      const found = ev.textFiles.filter((f) => !/package-lock\.json$/.test(f) && /\bAIza[0-9A-Za-z_-]{35}\b/.test(ev.read(f)));
      if (!found.length) return pass('No Google API key (AIza...) found in the code.');
      return { status: 'manual', detail: `A Google API key is in ${list(found, 4)}. Google keys are meant to be public in apps and sites, but an unrestricted key can call any API enabled on the project, including Gemini, and you pay for that. This report does not show the key.`, fix: `In Google Cloud Console > APIs & Services > Credentials, is the key used in ${found[0]} restricted to specific APIs (not Generative Language) and to your site's referrers or your app's bundle ID?`, evidence: found.map((f) => `found in ${f}`) };
    },
  },
  {
    id: 'code-ci-secrets',
    area: 'Security',
    title: 'CI workflows and Docker files hold no literal secrets',
    fix: 'Store secrets in the CI provider\'s secret store and refer to them (for example ${{ secrets.API_KEY }} in GitHub Actions). In docker-compose, read them from an env file that is not committed.',
    rules: sec('A02:2025 Security Misconfiguration; A03:2025'),
    run: (ev) => {
      const files = ev.files.filter((f) => /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$|(^|\/)\.gitlab-ci\.ya?ml$|(^|\/)bitbucket-pipelines\.ya?ml$|(^|\/)(docker-)?compose[^/]*\.ya?ml$|(^|\/)\.circleci\/config\.ya?ml$|(^|\/)netlify\.toml$/.test(f));
      const found = [];
      for (const f of files) {
        const raw = ev.read(f);
        for (const m of raw.matchAll(/^\s*-?\s*([A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY)[A-Z0-9_]*)\s*[:=]\s*["']?([^\s"'#]{8,})/gm)) {
          if (/^\$|\$\{\{|^\$\{|secrets\.|vars\.|env\./.test(m[2]) || /^(changeme|example|placeholder|your[-_]|xxx|test|dummy|postgres|password)/i.test(m[2])) continue;
          found.push(`${f}:${lineOf(raw, m.index)}: ${m[1]} has a literal value`);
        }
      }
      if (!files.length) return pass('No CI workflow or docker-compose files found.');
      if (!found.length) return pass(`${files.length} CI or container file(s) read. Secrets come from the secret store, not literal values.`);
      return { status: 'warn', detail: `${found.length} secret-named setting(s) in CI or container files have literal values. Anyone with the repository has them. This report does not show the values.`, fix: `Move ${list(found.map((x) => x.split(': ')[1].split(' ')[0]), 3)} into the CI secret store, refer to it as \${{ secrets.NAME }}, and replace the old value if it is a real key.`, evidence: found };
    },
  },
  {
    id: 'code-github-actions',
    area: 'Security',
    title: 'GitHub Actions do not run untrusted pull request code with secrets, and third-party actions are pinned',
    fix: 'Do not check out the pull request head in a pull_request_target workflow. Pin third-party actions to a full commit SHA (uses: owner/action@<40-character sha>), as the tj-actions/changed-files compromise in March 2025 showed.',
    rules: sec('A03:2025 Software Supply Chain Failures; A08:2025'),
    run: (ev) => {
      const wf = ev.files.filter((f) => /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/.test(f));
      if (!wf.length) return pass('No GitHub Actions workflows found.');
      const fails = [];
      const warns = [];
      for (const f of wf) {
        const raw = ev.read(f);
        if (/pull_request_target/.test(raw) && /ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref/.test(raw)) fails.push(`${f}: pull_request_target checks out the pull request's own code, which then runs with the repository's secrets`);
        for (const m of raw.matchAll(/uses:\s*['"]?([\w.-]+\/[\w./-]+)@([\w.-]+)/g)) {
          if (/^(actions|github)\//.test(m[1]) || /^[0-9a-f]{40}$/.test(m[2])) continue;
          warns.push(`${f}:${lineOf(raw, m.index)}: ${m[1]}@${m[2]} is not pinned to a commit`);
        }
      }
      if (fails.length) return { status: 'fail', detail: 'A workflow runs code from outside contributors with access to your secrets.', fix: 'Use the pull_request trigger for builds of outside code, or keep pull_request_target but never check out github.event.pull_request.head.', evidence: [...fails, ...warns] };
      if (warns.length) return { status: 'warn', detail: `${warns.length} third-party action(s) are referenced by a tag or branch, which their owner (or an attacker who takes over the account) can move to new code.`, fix: `Pin ${list([...new Set(warns.map((x) => x.split(': ')[1].split(' ')[0]))], 3)} to a full commit SHA, and let Dependabot update the pins.`, evidence: warns };
      return pass(`${wf.length} workflow(s) read. Third-party actions are pinned and no untrusted code runs with secrets.`);
    },
  },
  {
    id: 'code-logged-secrets',
    area: 'Security',
    title: 'Logs do not record passwords, tokens or whole requests',
    fix: 'Log an id and the event name instead of request bodies, headers or credentials. If you use pino or winston, add a redact list for password, token, authorization and card fields.',
    rules: sec('A09:2025 Security Logging and Alerting Failures; CWE-532', 'Art. 5(1)(c), 32'),
    run: (ev) => {
      const SENS = /\b(password|passwd|pwd|secret|apiKey|api_key|accessToken|access_token|refreshToken|refresh_token|idToken|authToken|token|authorization|cardNumber|card_number|cvc|cvv|ssn|req\.headers|request\.headers|req\.body|headers\(\))\b/i;
      const found = [];
      for (const f of src(ev)) {
        const c = code(ev, f);
        for (const h of hits(ev, f, /\b(console\.(log|info|debug|warn|error)|logger\.(info|debug|warn|error|log)|log\.(info|debug|warn|error))\s*\(/)) {
          const args = stripStrings(balanced(c, h.index + h.m[0].length - 1));
          const m = args.match(SENS);
          if (m && !/redact|mask|\.length\b|!!|typeof/.test(args)) found.push(`${at(h)}: logs ${m[0]}`);
        }
      }
      if (!found.length) return pass('No log call found that records passwords, tokens, headers or request bodies.');
      return { status: 'warn', detail: `${found.length} log call(s) may write credentials or personal data to logs, where hosting providers and staff can read them.`, fix: `Remove or mask the value in ${list([...new Set(found.map((x) => x.split(':')[0]))], 3)}; log an id instead.`, evidence: found.slice(0, 12) };
    },
  },

  {
    id: 'code-secret-unset-open',
    area: 'Security',
    title: 'Cron and webhook secret checks refuse the request when the secret is missing',
    fix: 'Make the check fail closed: "if (!secret || given !== secret) return new Response(null, { status: 401 })". In SQL, return false when the stored secret is null or empty. Treat an error from the check as a refusal.',
    rules: sec('A07:2025 Authentication Failures; CWE-636 Not Failing Securely'),
    run: (ev) => {
      const SECRETISH = /secret|token|signature|api_?key|apikey|expected|password|cron/i;
      const ENV = /process\.env|Deno\.env\.get|import\.meta\.env|getenv|\benv\(/;
      const esc = (v) => v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const found = [];
      for (const f of src(ev)) {
        const c = code(ev, f);
        if (!SECRETISH.test(c)) continue;
        const before = found.length;
        // The secret is an env read, or a variable assigned from one.
        const isSecret = (v) => SECRETISH.test(v) && (ENV.test(v) || new RegExp(`\\b${esc(v)}\\s*=\\s*[^;\\n]*(${ENV.source})`).test(c));
        // if (secret && given !== secret) reject: skipped entirely while the secret is unset.
        for (const h of hits(ev, f, /\bif\s*\(\s*([\w.$]+(?:\([^()]*\))?)\s*&&\s*[\w.$?]+(?:\([^()]*\))?(?:\s*\?\?\s*(?:''|""))?\s*!==?\s*([\w.$]+(?:\([^()]*\))?)\s*\)/)) {
          if (h.m[1] === h.m[2] && isSecret(h.m[1])) found.push(`${at(h)}: "if (${h.m[1]} && ... !== ${h.m[2]})" skips the check when ${h.m[1]} is not set`);
        }
        // if (!secret) return true / next(): allows the request while the secret is unset.
        for (const h of hits(ev, f, /\bif\s*\(\s*!\s*([\w.$]+(?:\([^()]*\))?)\s*\)\s*\{?\s*(?:[^{};]*;\s*)?return\s+(true|next\(\))/)) {
          if (isSecret(h.m[1])) found.push(`${at(h)}: returns ${h.m[2]} when ${h.m[1]} is not set`);
        }
        // !secret || given === secret
        for (const h of hits(ev, f, /!\s*([\w.$]+(?:\([^()]*\))?)\s*\|\|\s*[\w.$?()'"`[\]]+\s*===?\s*([\w.$]+(?:\([^()]*\))?)/)) {
          if (h.m[1] === h.m[2] && isSecret(h.m[1])) found.push(`${at(h)}: "!${h.m[1]} || ..." accepts every request when ${h.m[1]} is not set`);
        }
        // const ok = await db.rpc('verify_...'); if (ok.data === false) reject: a failed call leaves data null and gets through.
        for (const h of hits(ev, f, /\bif\s*\(\s*(\w+)\.data\s*===\s*false\s*\)/)) {
          const call = c.match(new RegExp(`\\b${h.m[1]}\\s*=\\s*await\\s+[\\w.]+\\.rpc\\(\\s*['"\`](\\w+)`))?.[1];
          if (call && /verify|check|valid|auth|secret|cron/i.test(call)) found.push(`${at(h)}: rejects only when ${call} returns false; if the call errors, data is null and the request goes through`);
        }
        const job = (ev.crons ?? []).find((x) => f === x.target || f.startsWith(`${x.target}/`) || (x.target.startsWith('/') && new RegExp(`${esc(x.target.slice(1))}[/.]`).test(f)));
        if (job) for (let i = before; i < found.length; i++) found[i] += ` (the ${job.source} job "${job.name}" calls it on schedule ${job.schedule})`;
      }
      // SQL check functions that return true while the stored secret is null or empty.
      for (const fn of ev.schema?.functions?.values() ?? []) {
        if (!/verify|check|valid|auth|secret|cron/i.test(fn.name) || !/returns\s+bool/i.test(fn.body)) continue;
        const body = fn.body.replace(/\s+/g, ' ');
        if (!SECRETISH.test(body)) continue;
        const open = body.match(/coalesce\([^;]*?,\s*''\s*\)\s*=\s*''\s+or\b|\bor\s+coalesce\([^;]*?,\s*''\s*\)\s*=\s*''|\b[\w.]+\s+is\s+null\s+or\b|\bif\s+[\w.]+\s+is\s+null\s+(?:or\s+[\w.]+\s*=\s*''\s+)?then\s+return\s+true/i);
        if (open) found.push(`${fn.file}:${fn.line}: database function ${fn.name} returns true while the stored secret is empty`);
      }
      if (!found.length) return pass('No shared-secret check found that lets requests through when the secret is unset.');
      return {
        status: 'warn',
        detail: `${found.length} shared-secret check(s) let every request through when the secret is not set${found.some((x) => /data is null/.test(x)) ? ', or when the check itself fails' : ''}. If the variable is missing in production (a new environment, a renamed key, a failed deploy), anyone who knows the URL can run the job.`,
        fix: 'Refuse the request when the secret is unset or the check errors: "if (!secret || given !== secret) return 401" in code, "if (ok.error || ok.data !== true) return 401" after an RPC check, and in SQL return false when the stored secret is null or empty.',
        evidence: found,
      };
    },
  },

  // ======================= Denial of wallet and paid-API abuse
  {
    id: 'code-paid-api-auth',
    area: 'Money leaks',
    title: 'Routes that call paid APIs require a signed-in user',
    fix: 'Check the session at the top of each route that calls a paid API (for example "const user = await getUser(); if (!user) return new Response(null, { status: 401 })"), or protect the route in middleware.',
    rules: wallet('LLM10:2025 Unbounded Consumption; API4:2023, API6:2023'),
    run: (ev) => {
      const unauth = routes(ev).map((f) => [f, paidIn(ev, f)]).filter(([f, p]) => p.length && !hasAuth(ev, f) && !/webhook|cron/i.test(f));
      const queued = unauth.filter(([f]) => queueClaim(ev, f));
      const open = unauth.filter(([f]) => !queueClaim(ev, f));
      const paid = routes(ev).filter((f) => paidIn(ev, f).length);
      if (!paid.length) return pass('No server route calls a paid AI, SMS, email or maps API.');
      if (!open.length) return pass(`${paid.length} route(s) call a paid API. ${queued.length ? `${queued.length} need${queued.length === 1 ? 's' : ''} no login because ${queued.length === 1 ? 'it only sends' : 'they only send'} items claimed from a queue, so calling again cannot send more than was queued (whoever can add to the queue sets the cost). The others read the signed-in user or sit` : 'Each reads the signed-in user or sits'} behind auth middleware.`, queued.map(([f]) => `${f}: ${queueClaim(ev, f)}`));
      return { status: 'warn', detail: `${open.length} route(s) call a paid API with no login check the scan could find. Anyone who finds the URL can call it in a loop and you pay for every call.`, fix: `Require a signed-in user in ${list(open.map(([f]) => f), 3)} before the paid call. If the route must be public (a contact form, a demo), add a CAPTCHA and a strict per-IP limit.`, evidence: open.map(([f, p]) => `${f}: calls ${list(p)}`) };
    },
  },
  {
    id: 'code-paid-api-rate-limit',
    area: 'Money leaks',
    title: 'Routes that call paid APIs have a rate limit or per-user quota',
    fix: 'Add a per-user limit (for example @upstash/ratelimit, express-rate-limit or rate-limiter-flexible) and a daily usage counter in the database to each route that calls a paid API.',
    rules: wallet('LLM10:2025 Unbounded Consumption; API4:2023'),
    run: (ev) => {
      const paid = routes(ev).filter((f) => paidIn(ev, f).length && !/webhook|cron/i.test(f));
      if (!paid.length) return pass('No server route calls a paid AI, SMS, email or maps API.');
      const queued = paid.filter((f) => !hasRate(ev, f) && queueClaim(ev, f));
      const open = paid.filter((f) => !hasRate(ev, f) && !queueClaim(ev, f));
      if (!open.length) return pass(`${paid.length} route(s) call a paid API. ${queued.length ? `${queued.length} only send${queued.length === 1 ? 's' : ''} items claimed from a queue, so repeat calls cannot spend more than was queued (whoever can add to the queue sets the cost). The others have` : 'Each has'} a rate limit or usage counter.`, queued.map((f) => `${f}: ${queueClaim(ev, f)}`));
      return { status: 'warn', detail: `${open.length} route(s) call a paid API with no rate limit or usage quota in the code. One user, or a stolen session, can spend without limit.`, fix: `Add a per-user rate limit and a daily cap to ${list(open, 3)}, and set a monthly spend limit in each provider's dashboard.`, evidence: open.map((f) => `${f}: calls ${list(paidIn(ev, f))}`) };
    },
  },
  {
    id: 'code-llm-limits',
    area: 'Money leaks',
    title: 'AI model calls cap the length of each answer',
    fix: 'Pass max_tokens (OpenAI max_completion_tokens or max_output_tokens, AI SDK maxOutputTokens) on every model call, and reject user input over a fixed length before calling the model.',
    rules: wallet('LLM10:2025 Unbounded Consumption'),
    run: (ev) => {
      const CALL = /\.(chat\.completions\.create|responses\.create|completions\.create|generateContent|generateContentStream|sendMessage|sendMessageStream)\s*\(|\b(generateText|streamText|generateObject|streamObject)\s*\(/;
      const LIMIT = /max_tokens|max_completion_tokens|max_output_tokens|maxTokens|maxOutputTokens|maxCompletionTokens|generationConfig|stopWhen|maxSteps/;
      const found = [];
      let calls = 0;
      for (const f of aiFiles(ev)) {
        const c = code(ev, f);
        for (const h of hits(ev, f, CALL)) {
          const args = argsAt(c, h);
          if (!/^\s*\{/.test(args)) continue; // a variable: the scan cannot see what it holds
          calls++;
          if (!LIMIT.test(args) && !LIMIT.test(c.slice(Math.max(0, h.index - 1500), h.index))) found.push(`${at(h)}: ${h.m[0].replace(/\s*\($/, '')} with no output cap`);
        }
      }
      if (!calls) return pass('No AI model call with inline options found.');
      if (!found.length) return pass(`${calls} AI model call(s) found; each sets an output cap.`);
      return { status: 'warn', detail: `${found.length} AI model call(s) set no output token cap, so one request can run to the model's maximum length and cost.`, fix: `Add max_tokens (or maxOutputTokens with the AI SDK) to the calls in ${list([...new Set(found.map((x) => x.split(':')[0]))], 3)}, and cap the length of user input before the call.`, evidence: found };
    },
  },
  {
    id: 'code-agent-loops',
    area: 'Money leaks',
    title: 'Agent loops stop after a fixed number of steps',
    fix: 'Give every loop around a model call a step counter and a hard stop (for example "for (let step = 0; step < 10; step++)"), and set maxIterations or stopWhen in agent frameworks.',
    rules: wallet('LLM10:2025, LLM06:2025'),
    run: (ev) => {
      const found = [];
      for (const f of aiFiles(ev)) {
        const c = code(ev, f);
        for (const h of hits(ev, f, /while\s*\(\s*(true|1|!done|!finished|running)\s*\)|for\s*\(\s*;\s*;\s*\)/)) {
          const body = balanced(c, c.indexOf('{', h.index));
          if (/\.(create|generateContent|sendMessage)\s*\(|generateText|streamText|\.invoke\(|\.chat\(/.test(body) && !/\b(step|steps|iteration|iterations|turn|turns|attempt|attempts|count|counter|rounds?|i)\s*(\+\+|\+=|>=?|<=?)|maxSteps|max_iterations|MAX_\w+/.test(body)) found.push(`${at(h)}: loop around a model call with no step limit`);
        }
        for (const h of hits(ev, f, /maxIterations\s*:\s*(Infinity|\d{3,})|recursionLimit\s*:\s*(Infinity|\d{4,})|maxSteps\s*:\s*(Infinity|\d{3,})/)) found.push(`${at(h)}: step limit set very high (${h.m[0]})`);
      }
      if (!aiFiles(ev).length) return pass('No AI model calls found, so agent loops do not apply.');
      if (!found.length) return pass('No unbounded loop around an AI model call found.');
      return { status: 'warn', detail: `${found.length} loop(s) call an AI model with no step ceiling. A tool error or a prompt-injected instruction can keep it calling, and paying, without end.`, fix: `Add a counter and a hard stop to the loop in ${found[0].split(':').slice(0, 2).join(':')}, and stop when cost or steps pass a limit.`, evidence: found };
    },
  },
  {
    id: 'code-sms-pumping',
    area: 'Money leaks',
    title: 'SMS and phone-code sending is protected from SMS pumping fraud',
    fix: 'Put a CAPTCHA and a per-number and per-IP limit in front of every route that sends a text, allow only the countries you serve (Twilio Geo Permissions or Verify Fraud Guard), and set a spend cap with the SMS provider.',
    rules: wallet('API6:2023 Unrestricted Access to Sensitive Business Flows; API4:2023'),
    run: (ev) => {
      const SEND = /\.messages\.create\s*\(|\.verifications\.create\s*\(|verify\.v2\.services|\.sms\.send\s*\(|vonage\.sms|messagebird\.messages|sns\.publish\s*\(\s*\{[^}]*PhoneNumber|PublishCommand\(\s*\{[^}]*PhoneNumber/;
      const custom = serverFiles(ev).filter((f) => SEND.test(code(ev, f)) && /twilio|vonage|nexmo|messagebird|sns|plivo|telnyx|sinch/i.test(ev.read(f)));
      const open = custom.filter((f) => !hasRate(ev, f) && !CAPTCHA.test(code(ev, f)));
      const hosted = withCode(ev, /signInWithOtp\(\s*\{[^}]*phone|signUp\(\s*\{[^}]*phone|signInWithPhoneNumber|verifyPhoneNumber|PhoneAuthProvider/);
      if (open.length) return { status: 'warn', detail: `${open.length} route(s) send text messages with no rate limit or CAPTCHA. Fraudsters use open SMS routes to send thousands of texts to premium numbers they profit from, billed to you.`, fix: `Add a CAPTCHA, a per-phone-number and per-IP limit, and a country allow-list to ${list(open, 3)}, and turn on Twilio Verify Fraud Guard or Geo Permissions.`, evidence: open.map((f) => `${f}: sends SMS`) };
      if (hosted.length) return { status: 'manual', detail: `The app signs users in with a phone code through ${list(hosted, 3)}. The provider sends the texts and bills you for them.`, fix: 'In the Supabase or Firebase console, have you set SMS rate limits, a CAPTCHA (or App Check), and SMS region allow-listing to only the countries you serve?', evidence: hosted.map((f) => `found in ${f}`) };
      if (custom.length) return pass(`${custom.length} route(s) send SMS and each has a rate limit or CAPTCHA.`);
      return pass('The app sends no text messages.');
    },
  },
  {
    id: 'code-email-abuse',
    area: 'Money leaks',
    title: 'Public routes that send email have a CAPTCHA or rate limit',
    fix: 'Add a CAPTCHA (Turnstile, hCaptcha or reCAPTCHA) and a per-IP and per-address limit to signup, contact and invite routes that send email, so bots cannot use them to bomb inboxes and ruin your sender reputation.',
    rules: wallet('API6:2023 Unrestricted Access to Sensitive Business Flows'),
    run: (ev) => {
      const SEND = /\.emails\.send\s*\(|sgMail\.send\s*\(|\.sendMail\s*\(|\.sendEmail\s*\(|SendEmailCommand|\.messages\.create\s*\([^)]*\bfrom\b[^)]*\bsubject\b|mailgun\.messages|batch\.send\(/;
      const senders = routes(ev).filter((f) => SEND.test(code(ev, f)) && !/webhook|cron/i.test(f));
      if (!senders.length) return pass('No server route sends email.');
      const open = senders.filter((f) => !hasAuth(ev, f) && !hasRate(ev, f) && !CAPTCHA.test(code(ev, f)));
      if (!open.length) return pass(`${senders.length} route(s) send email; each checks the user, a rate limit or a CAPTCHA.`);
      return { status: 'warn', detail: `${open.length} public route(s) send email with no login, CAPTCHA or rate limit. Bots can use them to send mail to any address, which costs money and gets your domain marked as spam.`, fix: `Add a CAPTCHA and a per-IP limit to ${list(open, 3)}.`, evidence: open.map((f) => `${f}: sends email`) };
    },
  },
  {
    id: 'code-upload-limits',
    area: 'Money leaks',
    title: 'File uploads have a size limit',
    fix: 'Set a size limit on every upload path: multer limits.fileSize, formidable maxFileSize, busboy limits, a "content-length-range" condition on S3 presigned posts, request.resource.size in Firebase Storage rules, or file_size_limit on Supabase buckets.',
    rules: wallet('API4:2023 Unrestricted Resource Consumption; CWE-770'),
    run: (ev) => {
      const found = [];
      for (const f of src(ev)) {
        const c = code(ev, f);
        for (const h of hits(ev, f, /\bmulter\s*\(/)) if (!/limits|fileSize/.test(argsAt(c, h))) found.push(`${at(h)}: multer with no limits.fileSize`);
        for (const h of hits(ev, f, /\b(formidable|IncomingForm)\s*\(/)) if (!/maxFileSize|maxTotalFileSize/.test(argsAt(c, h))) found.push(`${at(h)}: formidable with no maxFileSize`);
        for (const h of hits(ev, f, /\b(busboy|Busboy)\s*\(/)) if (!/limits/.test(argsAt(c, h))) found.push(`${at(h)}: busboy with no limits`);
        for (const h of hits(ev, f, /createPresignedPost\s*\(/)) if (!/content-length-range/.test(argsAt(c, h))) found.push(`${at(h)}: S3 presigned post with no content-length-range condition`);
        for (const h of hits(ev, f, /(bodySizeLimit|sizeLimit|limit)\s*:\s*['"`](\d+)\s*(mb|gb)['"`]/i)) if (/gb/i.test(h.m[3]) || Number(h.m[2]) > 50) found.push(`${at(h)}: request body limit raised to ${h.m[2]}${h.m[3]}`);
      }
      for (const a of firebaseAllows(ev).filter((x) => x.storage && x.ops.some((o) => /write|create/.test(o)) && x.cond && x.cond !== 'true')) {
        if (!/request\.resource\.size/.test(a.cond)) found.push(`${a.file}:${a.line}: Firebase Storage write rule with no request.resource.size check`);
      }
      for (const s of sqlStatements(ev).filter((x) => /^insert\s+into\s+storage\.buckets/i.test(x.text) && !/file_size_limit/i.test(x.text))) found.push(`${s.file}:${s.line}: Supabase bucket created with no file_size_limit`);
      const uploads = found.length || withCode(ev, /multer|formidable|busboy|createPresignedPost|uploadBytes|storage\.from\(|\.upload\(/).length;
      if (!uploads) return pass('No file upload code found.');
      if (!found.length) return pass('Upload code found, and each upload path the scan recognises has a size limit.');
      return { status: 'warn', detail: `${found.length} upload path(s) accept files of any size. Large uploads fill storage you pay for and can stall the server.`, fix: `Set a size limit at ${list(found.map((x) => x.split(': ')[0]), 3)} that fits the largest file you expect (for example 5 MB for images).`, evidence: found };
    },
  },
  {
    id: 'code-image-optimizer',
    area: 'Money leaks',
    title: 'The image optimizer accepts only images from your own hosts',
    fix: 'In next.config, list exact hostnames under images.remotePatterns instead of "**" or a bare wildcard, so nobody can make your deployment resize, cache and bill for any image on the internet.',
    rules: wallet('API4:2023; A02:2025'),
    run: (ev) => {
      const cfg = ev.files.filter((f) => /(^|\/)next\.config\.[cm]?[jt]s$/.test(f));
      if (!cfg.length) return pass('No Next.js config found, so the image optimizer does not apply.');
      const found = [];
      for (const f of cfg) for (const h of hits(ev, f, /hostname\s*:\s*['"`](\*\*|\*)['"`]|domains\s*:\s*\[[^\]]*['"`]\*['"`]/)) found.push(`${at(h)}: ${h.m[0]}`);
      if (!found.length) return pass('The Next.js image optimizer is limited to listed hosts, or not configured for remote images.');
      return { status: 'warn', detail: 'The image optimizer accepts images from any host. Anyone can point it at large images and every resize counts against your plan.', fix: `Replace the wildcard in ${found[0].split(': ')[0]} with the exact hosts your images come from.`, evidence: found };
    },
  },
  {
    id: 'code-function-loops',
    area: 'Money leaks',
    title: 'Storage and database triggers do not re-trigger themselves',
    fix: 'In a trigger that writes back to what fired it, return early when the change came from the function (for example skip files under "thumbnails/" or documents where processed is already true).',
    rules: wallet('A06:2025 Insecure Design'),
    run: (ev) => {
      const found = [];
      for (const f of src(ev)) {
        const c = code(ev, f);
        for (const h of hits(ev, f, /onDocument(Written|Updated)\s*\(|\.onWrite\s*\(|\.onUpdate\s*\(/)) {
          const body = c.slice(h.index, h.index + 3000);
          if (/(after|data\.after)\.ref\.(update|set)\(|event\.data\.after\.ref\.(update|set)\(/.test(body) && !/before\.data\(\)|if\s*\([^\n]{0,160}(processed|updatedBy|_source|isEqual|===\s*before)/.test(body)) found.push(`${at(h)}: trigger writes back to the document that fired it`);
        }
        for (const h of hits(ev, f, /onObjectFinalized\s*\(|storage\.object\(\)\.onFinalize\s*\(/)) {
          const body = c.slice(h.index, h.index + 3000);
          if (/\.(upload|save)\s*\(/.test(body) && !/startsWith\(|includes\(|endsWith\(|contentType|metadata/.test(body)) found.push(`${at(h)}: upload trigger saves a file to the same bucket with no path check`);
        }
      }
      if (!found.length) return pass('No storage or database trigger that writes back to its own source without a guard.');
      return { status: 'warn', detail: `${found.length} trigger(s) write back to the thing that fired them with no visible guard, which can loop and run up a bill in hours.`, fix: `Add an early return to ${found[0].split(': ')[0]} for changes the function made itself.`, evidence: found };
    },
  },
  {
    id: 'code-graphql-limits',
    area: 'Money leaks',
    title: 'GraphQL servers limit query depth and cost',
    fix: 'Add a depth and cost limit (graphql-depth-limit, graphql-query-complexity or GraphQL Armor) and turn introspection off in production.',
    rules: wallet('API4:2023 Unrestricted Resource Consumption'),
    run: (ev) => {
      const server = Object.keys(ev.deps).filter((d) => /^(@apollo\/server|apollo-server(-\w+)?|graphql-yoga|@graphql-yoga\/\w+|mercurius|express-graphql|graphql-http|@nestjs\/graphql|type-graphql|@pothos\/core)$/.test(d));
      if (!server.length) return pass('No GraphQL server found.');
      const limit = Object.keys(ev.deps).some((d) => /depth-limit|query-complexity|cost-analysis|graphql-armor|@envelop\/depth-limit|graphql-validation-complexity/.test(d)) || withCode(ev, /depthLimit|queryDepth|maxDepth|costLimit|complexity/).length;
      const intro = allHits(ev, /introspection\s*:\s*true/);
      if (limit && !intro.length) return pass(`GraphQL server (${list(server)}) has a depth or cost limit.`);
      return { status: 'warn', detail: `${!limit ? `The GraphQL server (${list(server)}) has no depth or cost limit, so one nested query can tie up the server and database.` : ''}${intro.length ? ' Introspection is turned on, which publishes the whole schema.' : ''}`.trim(), fix: `${!limit ? 'Add graphql-depth-limit (for example a depth of 7) and a cost limit. ' : ''}${intro.length ? `Set introspection to process.env.NODE_ENV !== 'production' at ${at(intro[0])}.` : ''}`.trim(), evidence: [...server.map((d) => `dependency ${d}`), ...intro.map(at)] };
    },
  },
  {
    id: 'code-redos',
    area: 'Security',
    title: 'Server code has no regular expressions that can hang on crafted input (ReDoS)',
    fix: 'Rewrite regexes with a quantified group that itself contains a quantifier, such as (a+)+ or (\\w+\\s?)*, or validate with a library (validator.js) or a length check first. Never build a RegExp from user input without escaping it.',
    rules: wallet('A10:2025; CWE-1333'),
    run: (ev) => {
      const NESTED = /\((?:\?:)?(?:[^()\\]|\\.)*(?:[+*]|\{\d+,\})(?:[^()\\]|\\.)*\)(?:[+*]|\{\d+,\})/;
      const found = [];
      for (const f of serverFiles(ev)) {
        const c = code(ev, f);
        if (!REQ.test(c)) continue;
        for (const m of c.matchAll(/(?<=[=(,:!&|?{};]\s*|return\s+)\/((?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n[])+)\/[dgimsuy]*/g)) {
          const body = m[1].replace(/\[(?:\\.|[^\]\\])*\]/g, 'x');
          // Only groups made entirely of repeated atoms, like (a+)+ or (\w+\s?)*, backtrack exponentially. A literal separator inside, as in (\w+,)*, does not.
          const risky = [...body.matchAll(new RegExp(NESTED.source, 'g'))].some((g) => !g[0].replace(/^\((\?:)?/, '').replace(/\)(?:[+*]|\{\d+,\})$/, '').replace(/(\\.|\.|x|\w)(?:[+*?]|\{\d+,?\d*\})/g, '').replace(/\|/g, '').length);
          if (risky) found.push(`${f}:${lineOf(ev.read(f), Math.max(0, ev.read(f).indexOf(m[0])))}: /${m[1].slice(0, 60)}/ has a repeated group inside a repeat`);
        }
        for (const h of hits(ev, f, /new RegExp\(\s*(req|request|body|query|params|searchParams|input)\b[\w.]*/)) found.push(`${at(h)}: RegExp built from request data`);
      }
      if (!found.length) return pass('No regex with nested repeats, and no RegExp built from request data, in server code that reads requests.');
      return { status: 'warn', detail: `${found.length} regex(es) in server code that handles requests can take exponential time on crafted input, freezing the server for every user.`, fix: `Rewrite the regex at ${found[0].split(': ')[0]} without a repeat inside a repeat, cap input length before matching, or escape user input before new RegExp.`, evidence: found };
    },
  },
  {
    id: 'code-spend-caps',
    area: 'Money leaks',
    title: 'Paid services have a spend limit and alert',
    fix: 'Set a hard monthly limit and an email alert in each paid service the app calls (OpenAI and Anthropic usage limits, Google Cloud budgets with an alert, Twilio usage triggers, AWS Budgets, Vercel spend management).',
    rules: wallet('LLM10:2025 Unbounded Consumption'),
    run: (ev) => {
      const used = [...new Set(src(ev).flatMap((f) => paidIn(ev, f)))];
      if (!used.length) return pass('The code calls no paid AI, SMS, email or maps API.');
      return { status: 'manual', detail: `The app calls ${list(used)}. Spend limits are set in each provider's dashboard, which the scan cannot see.`, fix: `Have you set a monthly spend limit and a usage alert for ${list(used)}, and for your hosting (Vercel spend management, AWS Budgets, Google Cloud budgets)?` };
    },
  },

  // ======================= Access control and API flaws
  {
    id: 'code-api-auth',
    area: 'Security',
    title: 'API routes that change data check who is calling',
    fix: 'Read the session in every route or server action that writes data and return 401 when there is none. Do not rely on the page hiding a button; the API can be called directly.',
    rules: sec('A01:2025 Broken Access Control; API5:2023'),
    run: (ev) => {
      if (!withCode(ev, AUTH).length && !middlewareFiles(ev).length) return pass('The project has no user login, so per-route login checks do not apply.');
      const WRITE = /prisma\.\w+\.(create|update|upsert|delete|deleteMany|updateMany|createMany)\(|\.(insert|update|upsert|delete)\(\s*[{[\w]|\.from\([^)]*\)\s*\.(insert|update|upsert|delete)\(|db\.(insert|update|delete)\(|\.(add|set|updateDoc|setDoc|deleteDoc|addDoc)\(|\.(findByIdAndUpdate|findOneAndUpdate|updateOne|deleteOne|insertOne|findByIdAndDelete)\(/;
      const PUBLIC_ROUTE = /webhook|auth|login|signin|sign-in|signup|sign-up|register|callback|contact|newsletter|subscribe|waitlist|feedback|cron|health|og|unsubscribe|reset|forgot|verify|track|analytics/i;
      const open = routes(ev).filter((f) => WRITE.test(code(ev, f)) && !PUBLIC_ROUTE.test(f) && !hasAuth(ev, f) && !checksSharedSecret(ev, f));
      if (!open.length) return pass('Every route or server action that writes data reads the signed-in user, or sits behind auth middleware.');
      return { status: 'warn', detail: `${open.length} route(s) or server action(s) write to the database without reading the signed-in user. If the page is the only thing checking login, anyone can call the API directly.`, fix: `Check the session at the start of ${list(open, 3)} and return 401 without one.`, evidence: open.map((f) => `${f}: writes data, no session read`) };
    },
  },
  {
    id: 'code-idor',
    area: 'Security',
    title: 'Routes that load a record by id check that it belongs to the caller',
    fix: 'When a route loads or changes a record by an id from the URL or body, add the owner to the query (for example where: { id, userId: session.user.id }) or check the owner before returning it.',
    rules: sec('A01:2025 Broken Access Control; API1:2023 BOLA'),
    run: (ev) => {
      const ID = /\b(req\.params|params|req\.query|query|searchParams\.get\(\s*['"]|body|req\.body)\.?(id|\w+Id|\w+_id)\b|searchParams\.get\(\s*['"](\w*id)['"]\)/i;
      const ADMIN_DB = /prisma\.|drizzle|SERVICE_ROLE|service_role|serviceRole|firebase-admin|getFirestore\(|mongoose|\.findById\(|knex\(|sql`|pool\.query|db\.query/;
      const OWNER = /\b(userId|user_id|ownerId|owner_id|authorId|author_id|createdBy|created_by|accountId|account_id|tenantId|tenant_id|orgId|org_id|teamId|team_id|uid|session\.user|user\.id|user\?\.id|currentUser|auth\.uid|req\.user|isAdmin|role)\b/;
      const found = routes(ev).filter((f) => { const c = code(ev, f); return ID.test(c) && ADMIN_DB.test(c) && !OWNER.test(c); });
      if (!routes(ev).some((f) => ID.test(code(ev, f)))) return pass('No server route loads a record by an id taken from the request.');
      if (!found.length) return pass('Routes that load records by id also refer to the signed-in user or owner.');
      return { status: 'warn', detail: `${found.length} route(s) load a record by an id from the request using a database client that ignores row rules, and never mention the signed-in user or owner. Changing the id in the URL may show another user's data.`, fix: `In ${list(found, 3)}, filter by the owner as well as the id, or return 404 when the record's owner is not the caller.`, evidence: found.map((f) => `${f}: id from request, no owner check`) };
    },
  },
  {
    id: 'code-mass-assignment',
    area: 'Security',
    title: 'Request bodies are not written to the database whole',
    fix: 'Pick the allowed fields by name (or parse with a zod schema that lists them) before create or update, so a user cannot add role, plan, credits, is_admin or user_id to the request.',
    rules: sec('API3:2023 BOPLA; A01:2025'),
    run: (ev) => {
      const RE = /\.(update|insert|upsert|create|createMany|findByIdAndUpdate|findOneAndUpdate|updateOne|set|setDoc|updateDoc)\(\s*(?:[\w.]+\s*,\s*)?(req\.body|body|await\s+req\.json\(\)|await\s+request\.json\(\)|data|payload|input|\{\s*\.\.\.(req\.body|body|data|payload|input)\s*[,}])|data\s*:\s*(req\.body|body|\{\s*\.\.\.(req\.body|body))\b|Object\.assign\(\s*\w+\s*,\s*(req\.body|body)\s*\)/;
      const found = [];
      for (const f of serverFiles(ev)) {
        const c = code(ev, f);
        for (const h of hits(ev, f, RE)) {
          const name = h.m[2] ?? h.m[4] ?? h.m[6] ?? '';
          // "data", "payload" and "input" count only when they hold the raw body in this file and are not parsed by a schema.
          if (/^(data|payload|input)$/.test(name.replace(/^\{\s*\.\.\./, '')) && !new RegExp(`\\b${name.replace(/^\{\s*\.\.\./, '')}\\s*=\\s*(await\\s+)?(req\\.body|req\\.json\\(\\)|request\\.json\\(\\)|body)\\b`).test(c)) continue;
          if (/\.(parse|safeParse|validate)\(/.test(c) && /zod|yup|joi|valibot|superstruct/.test(c)) continue;
          found.push(`${at(h)}: ${h.m[0].trim().slice(0, 60)}`);
        }
      }
      if (!found.length) return pass('No route writes a whole request body to the database.');
      const risky = [...sqlTables(ev).values(), ...(ev.schema?.prisma ?? []).map((m) => ({ cols: m.fields.map((f) => f.column) }))].filter((t) => t.cols.some((c) => /^(role|is_admin|admin|plan|tier|credits|balance|is_pro|subscription\w*|verified|stripe_customer_id|user_id|owner_id)$/.test(c)));
      return { status: 'warn', detail: `${found.length} place(s) write the request body straight into the database. A user can add fields the form never shows${risky.length ? `, such as ${list([...new Set(risky.flatMap((t) => t.cols.filter((c) => /^(role|is_admin|admin|plan|tier|credits|balance|is_pro|verified|user_id|owner_id)$/.test(c))))], 4)}` : ', such as role, plan or credits'}.`, fix: `List the allowed fields explicitly in ${list([...new Set(found.map((x) => x.split(':')[0]))], 3)}, for example "const { name, bio } = body; await db.update({ name, bio })".`, evidence: found };
    },
  },
  {
    id: 'code-paywall-server',
    area: 'Security',
    title: 'Paid features are enforced on the server, not only in the page',
    fix: 'Check the user\'s plan in the server route or database policy that returns the paid content or runs the paid action, not only in the component that shows or hides it.',
    rules: sec('A01:2025; A06:2025 Insecure Design'),
    run: (ev) => {
      const GATE = /\b(isPro|isPremium|isPaid|hasSubscription|isSubscribed|subscription\??\.status\s*===|plan\s*===\s*['"]|tier\s*===\s*['"]|user\??\.plan\b|isPremiumUser|canAccessPro)\b/;
      const client = clientFiles(ev).filter((f) => GATE.test(code(ev, f)));
      if (!client.length) return pass('No plan or subscription gate found in client code.');
      if (isMobile(ev) && Object.keys(ev.deps).some((d) => /react-native-purchases|expo-iap|react-native-iap/.test(d))) return pass('A mobile app gates features with in-app purchase entitlements. Confirm any server content checks the entitlement too.');
      const server = serverFiles(ev).filter((f) => /plan|subscription|isPro|isPremium|tier|entitlement|stripe/i.test(code(ev, f)));
      const sqlGate = sqlPolicies(ev).some((p) => /plan|subscription|tier|is_pro|premium/i.test(`${p.using} ${p.check}`));
      if (server.length || sqlGate) return pass(`Plan checks appear in client code and in ${server.length ? 'server code' : 'database policies'}.`);
      return { status: 'warn', detail: `Paid features are gated in ${list(client, 3)}, but no server route or database policy checks the plan. Anyone can switch the check off in their browser and use the paid feature.`, fix: 'Check the plan on the server, in the route that returns paid content or in a row level security policy, using a plan value only the server or Stripe webhook can set.', evidence: client.map((f) => `client gate in ${f}`) };
    },
  },
  {
    id: 'code-overshared-responses',
    area: 'Security',
    title: 'API responses do not return whole user records',
    fix: 'Select only the fields the page needs (Prisma select or omit, Supabase .select(\'id, name\')) before returning user records, so password hashes, emails and tokens never leave the server.',
    rules: sec('API3:2023; A01:2025'),
    run: (ev) => {
      const found = [];
      for (const f of routes(ev)) {
        const c = code(ev, f);
        if (!/\.json\(|Response\.json|res\.send\(|return\s+\{/.test(c)) continue;
        for (const h of hits(ev, f, /prisma\.(user|users|account|profile|customer)\.(findMany|findUnique|findFirst|findUniqueOrThrow)\(/)) {
          if (!/select\s*:|omit\s*:/.test(argsAt(c, h))) found.push(`${at(h)}: ${h.m[0].slice(0, -1)} returns every column`);
        }
        for (const h of hits(ev, f, /\.from\(\s*['"`](users?|profiles?|accounts?|customers?)['"`]\s*\)\s*\.select\(\s*(['"`]\*['"`])?\s*\)/)) found.push(`${at(h)}: selects every column of ${h.m[1]}`);
        for (const h of hits(ev, f, /\b(User|Account|Customer)\.(find|findOne|findById)\(/)) if (!/\.select\(|\.lean\(\)\.select|projection|-password/.test(c.slice(h.index, h.index + 300))) found.push(`${at(h)}: ${h.m[0].slice(0, -1)} with no field selection`);
      }
      if (!found.length) return pass('No route returns whole user or account records.');
      return { status: 'warn', detail: `${found.length} route(s) load whole user records and send a response. Unless they strip fields first, hashes, emails, tokens or other users' details go to the browser.`, fix: `Add a field list to the queries at ${list(found.map((x) => x.split(': ')[0]), 3)}.`, evidence: found };
    },
  },
  {
    id: 'code-admin-routes',
    area: 'Security',
    title: 'Admin routes check for an admin role',
    fix: 'In every admin page, layout and API route, check the user\'s role on the server (for example "if (session.user.role !== \'admin\') return 403"), with the role stored where users cannot change it.',
    rules: sec('A01:2025; API5:2023 BFLA'),
    run: (ev) => {
      const ROLE = /\brole\b\s*(===|!==|==|!=|\.includes)|\bisAdmin\b|\bis_admin\b|hasRole|requireAdmin|checkRole|requireRole|permissions?\.|app_metadata|publicMetadata\??\.role|claims\??\.admin|customClaims|ADMIN_EMAILS?|adminEmails?|admins?\.includes/;
      const admin = src(ev).filter((f) => /(^|\/)(app|pages|src\/app|src\/pages|routes|api|server)\/(.*\/)?(admin|dashboard\/admin|internal)(\/|\.|$)/i.test(f) || /\b(app|router)\.(get|post|put|patch|delete|use)\(\s*['"`]\/(api\/)?admin/.test(code(ev, f)));
      if (!admin.length) return pass('No admin routes found.');
      const dirOk = (f) => { const dir = f.slice(0, f.search(/admin/i) + 5); return src(ev).some((g) => g.startsWith(dir) && /layout|middleware|_middleware/.test(g) && ROLE.test(code(ev, g))); };
      const mwOk = middlewareFiles(ev).some((f) => /admin/.test(code(ev, f)) && ROLE.test(code(ev, f)));
      const open = admin.filter((f) => !ROLE.test(code(ev, f)) && !dirOk(f) && !mwOk && !globalUse(ev, /admin|role/i));
      if (!open.length) return pass(`${admin.length} admin file(s) found; each checks a role, or its layout or middleware does.`);
      return { status: 'warn', detail: `${open.length} admin page(s) or route(s) never check for an admin role. Being signed in may be enough to use them.`, fix: `Check the admin role on the server in ${list(open, 3)} or in a shared admin layout or middleware.`, evidence: open.map((f) => `no role check in ${f}`) };
    },
  },
  {
    id: 'code-old-api-versions',
    area: 'Security',
    title: 'Old API versions are retired or kept to the same security',
    fix: 'Remove old API versions, or make sure each has the same login, rate limit and owner checks as the current one.',
    rules: sec('API9:2023 Improper Inventory Management'),
    run: (ev) => {
      const versions = [...new Set(src(ev).map((f) => f.match(/(^|\/)api\/(v\d+)\//)?.[2]).filter(Boolean))];
      if (versions.length < 2) return pass(versions.length ? `One API version (${versions[0]}) found.` : 'No versioned API folders found.');
      return { status: 'manual', detail: `The code has ${versions.length} API versions (${list(versions.sort())}). Old versions often miss checks added later.`, fix: `Is ${versions.sort()[0]} still deployed, and does every route in it have the same login and owner checks as ${versions.sort().pop()}?` };
    },
  },
  {
    id: 'code-api-docs-exposed',
    area: 'Security',
    title: 'API docs are not published in production',
    fix: 'Mount Swagger UI and similar API docs only when NODE_ENV is not production, or put them behind login.',
    rules: sec('API9:2023; A02:2025'),
    run: (ev) => {
      const found = [];
      for (const f of serverFiles(ev)) {
        const c = code(ev, f);
        for (const h of hits(ev, f, /\.use\(\s*['"`][^'"`]*['"`]\s*,\s*swaggerUi\.serve|SwaggerModule\.setup\(|fastifySwaggerUi|redoc\(/)) {
          if (!/NODE_ENV|isProd|isDev|production/.test(c.slice(Math.max(0, h.index - 400), h.index + 200))) found.push(`${at(h)}: API docs mounted with no environment check`);
        }
      }
      if (!found.length) return pass('No API docs mounted without an environment check.');
      return { status: 'warn', detail: 'API docs are served in every environment, which hands attackers a map of every route and parameter.', fix: `Wrap the docs at ${found[0].split(': ')[0]} in "if (process.env.NODE_ENV !== 'production')" or require login.`, evidence: found };
    },
  },

  // ======================= Authentication, sessions and accounts
  {
    id: 'code-auth-rate-limit',
    area: 'Security',
    title: 'Login, signup, password reset and code routes have a rate limit',
    fix: 'Add a rate limit keyed on IP and on the account or email to every login, signup, password-reset and code-verify route (for example 5 tries per 15 minutes), plus a CAPTCHA on signup.',
    rules: sec('A07:2025 Identification and Authentication Failures; API2:2023'),
    run: (ev) => {
      const PATH = /(login|signin|sign-in|log-in|signup|sign-up|register|reset|forgot|otp|verify|magic-?link|2fa|mfa|password)/i;
      const AUTHWORK = /bcrypt|argon2|scrypt|compare\(|verifyPassword|checkPassword|createUser|signUp|signIn|sendMail|emails\.send|otp|resetToken|reset_token|verificationCode|code\s*===|hash\(/i;
      const authRoutes = routes(ev).filter((f) => {
        const c = code(ev, f);
        return (PATH.test(f) || new RegExp(`\\.(post|put)\\(\\s*['"\`][^'"\`]*${PATH.source}`, 'i').test(c)) && AUTHWORK.test(c) && !/\[\.\.\.nextauth\]|\[\.\.\.all\]|\[\.\.\.auth\]|toNextJsHandler|NextAuth\(|handlers\s*[,}]/.test(c + f);
      });
      if (!authRoutes.length) return pass('No custom login, signup, reset or code routes found. Hosted auth (Supabase, Firebase, Clerk, Auth0) applies its own limits; check them in the provider dashboard.');
      const open = authRoutes.filter((f) => !hasRate(ev, f) && !/lockout|failedAttempts|failed_attempts|loginAttempts|login_attempts/i.test(code(ev, f)));
      if (!open.length) return pass(`${authRoutes.length} custom auth route(s) found; each has a rate limit or lockout.`);
      return { status: 'warn', detail: `${open.length} custom auth route(s) have no rate limit or lockout, so attackers can guess passwords, test stolen passwords, or flood reset emails.`, fix: `Add a per-IP and per-account limit to ${list(open, 3)}.`, evidence: open.map((f) => `no rate limit in ${f}`) };
    },
  },
  {
    id: 'code-forwarded-for',
    area: 'Security',
    title: 'Rate limits and IP checks do not trust a header the client can set',
    fix: 'Take the client IP from your host\'s trusted value (request.ip, Cloudflare\'s cf-connecting-ip, or the right-most X-Forwarded-For entry your proxy added), and set Express "trust proxy" to the number of proxies in front of the app, not true.',
    rules: sec('A07:2025; API4:2023'),
    run: (ev) => {
      const vercel = ev.files.some((f) => /(^|\/)vercel\.json$/.test(f)) || Object.keys(ev.deps).some((d) => /^@vercel\//.test(d));
      const found = [];
      for (const h of allHits(ev, /\.set\(\s*['"]trust proxy['"]\s*,\s*true\s*\)/, serverFiles(ev))) found.push(`${at(h)}: trust proxy is true, so req.ip is whatever the client puts first in X-Forwarded-For`);
      if (!vercel) {
        for (const f of serverFiles(ev)) {
          const c = code(ev, f);
          if (!RATE.test(c) && !/\bip\b.*(block|ban|allow|whitelist|allowlist)|blocked_?ips|ip_?allow/i.test(c)) continue;
          for (const h of hits(ev, f, /headers?\.get\(\s*['"]x-forwarded-for['"]\s*\)|headers\[\s*['"]x-forwarded-for['"]\s*\]|req\.get\(\s*['"]x-forwarded-for['"]\s*\)|headers\[\s*['"]x-real-ip['"]\s*\]|headers\.get\(\s*['"]x-real-ip['"]\s*\)/)) found.push(`${at(h)}: rate limit or IP check reads ${h.m[0].match(/x-[\w-]+/)[0]}`);
        }
      }
      if (!found.length) return pass(vercel ? 'The app deploys to Vercel, which overwrites X-Forwarded-For with the real client IP, and Express trust proxy is not set to true.' : 'No rate limit or IP check reads a client-settable forwarding header.');
      return { status: 'warn', detail: `${found.length} place(s) take the client IP from a header the client can set. An attacker sends a new fake IP with each request and is never limited.`, fix: `At ${found[0].split(': ')[0]}, use the IP your host or proxy sets (request.ip, cf-connecting-ip on Cloudflare, or the last X-Forwarded-For entry your own proxy adds), or set "trust proxy" to 1.`, evidence: found };
    },
  },
  {
    id: 'code-password-hashing',
    area: 'Security',
    title: 'Passwords are stored with a slow password hash',
    fix: 'Hash passwords with argon2id, bcrypt (cost 10 or more) or scrypt. Never use MD5, SHA-1 or SHA-256 alone, and never store the plain password. Pre-hash or reject passwords over 72 bytes when using bcrypt.',
    rules: [...sec('A04:2025 Cryptographic Failures; A07:2025'), { region: 'US', law: 'NIST SP 800-63B (password storage)', cite: 's.3.1.1.2' }],
    run: (ev) => {
      const fails = [];
      const warns = [];
      for (const f of src(ev)) {
        const c = code(ev, f);
        for (const h of hits(ev, f, /createHash\(\s*['"](md5|sha1|sha256|sha512)['"]\s*\)|\b(md5|sha1|sha256)\(\s*[\w.]*pass/i)) {
          const near = c.slice(Math.max(0, h.index - 200), h.index + 200);
          if (/pass(word|wd)?\b|pwd/i.test(near) && !/token|checksum|etag|webhook|signature|gravatar|file|integrity/i.test(near)) fails.push(`${at(h)}: ${h.m[1] ?? h.m[2]} used on a password`);
        }
        for (const h of hits(ev, f, /\b(password|passwordHash|password_hash)\s*:\s*(req\.body\.password|body\.password|input\.password|data\.password|password)\s*[,}]/)) {
          if (isServer(ev, f) && /\.(create|insert|upsert|save|add|set)\(/.test(c) && !/bcrypt|argon2|scrypt|pbkdf2|hashPassword|hash\(/i.test(c)) fails.push(`${at(h)}: password written to the database without hashing`);
        }
        for (const h of hits(ev, f, /bcrypt\w*\.hash(Sync)?\(\s*(`[^`]*\$\{[^`]*\$\{|[\w.]+\s*\+\s*[\w.]+)/)) warns.push(`${at(h)}: bcrypt input is joined from several values; bcrypt ignores everything after 72 bytes`);
        for (const h of hits(ev, f, /bcrypt\w*\.(hash|genSalt)(Sync)?\([^)]*,\s*([1-9])\s*\)/)) if (Number(h.m[3]) < 10) warns.push(`${at(h)}: bcrypt cost ${h.m[3]} is below 10`);
      }
      if (fails.length) return { status: 'fail', detail: `${fails.length} place(s) store passwords in a form that can be reversed or cracked quickly if the database leaks.`, fix: `Replace the hashing at ${list(fails.map((x) => x.split(': ')[0]), 3)} with argon2id or bcrypt, and rehash each password at the user's next login.`, evidence: [...fails, ...warns] };
      if (warns.length) return { status: 'warn', detail: `${warns.length} bcrypt use(s) weaken the password hash.`, fix: 'Hash only the password (pre-hash with SHA-256 and base64 if you must add a pepper), and use cost 10 or more.', evidence: warns };
      return pass('No weak password hashing found.');
    },
  },
  {
    id: 'code-password-policy',
    area: 'Security',
    title: 'Passwords must be at least 8 characters',
    fix: 'Require at least 8 characters (15 if passwords are the only factor, per NIST SP 800-63B), allow long passwords, and turn on leaked-password protection (Supabase Auth has a setting for it).',
    rules: [{ region: 'US', law: 'NIST SP 800-63B (memorized secrets); FTC Act s.5', cite: 's.3.1.1.2; 15 U.S.C. 45' }, { region: 'EU', law: 'GDPR (security of processing)', cite: 'Art. 32' }, { region: 'UK', law: 'UK GDPR (security of processing)', cite: 'Art. 32' }],
    run: (ev) => {
      const found = [];
      for (const f of src(ev)) for (const h of hits(ev, f, /password\w*['"]?\s*:\s*(z|yup|Joi|v)\.string\(\)[^,;]{0,80}?\.min\(\s*([1-7])\b|minLength\s*[:=]\s*([1-7])\b[^;\n]{0,80}password|password[^;\n]{0,60}\.length\s*<\s*([1-7])\b/i)) found.push(`${at(h)}: minimum length ${h.m[2] ?? h.m[3] ?? h.m[4]}`);
      for (const f of ev.files.filter((p) => /(^|\/)supabase\/config\.toml$/.test(p))) {
        const raw = ev.read(f);
        const m = raw.match(/minimum_password_length\s*=\s*(\d+)/);
        if (m && Number(m[1]) < 8) found.push(`${f}:${lineOf(raw, m.index)}: Supabase minimum_password_length = ${m[1]}`);
      }
      if (!found.length) return pass('No password rule under 8 characters found.');
      return { status: 'warn', detail: `${found.length} password rule(s) accept passwords shorter than 8 characters, which attackers guess quickly.`, fix: `Raise the minimum to 8 or more at ${list(found.map((x) => x.split(': ')[0]), 3)}${found.some((x) => /supabase/.test(x)) ? ', and set the same value in the Supabase dashboard under Authentication > Providers > Email' : ''}.`, evidence: found };
    },
  },
  {
    id: 'code-mfa',
    area: 'Security',
    title: 'Users and admins can turn on two-factor sign-in',
    fix: 'Offer an authenticator-app or passkey option (Supabase MFA, Firebase multi-factor, Clerk, Auth0, or a TOTP library) and require it for admin accounts. Turn on MFA for your own cloud, domain, GitHub and payment accounts.',
    rules: [...sec('A07:2025'), { region: 'US', law: 'FTC GoDaddy order (2025) requiring MFA', cite: 'In re GoDaddy, FTC 2025' }],
    run: (ev) => {
      const accounts = withCode(ev, /signUp|signInWithPassword|createUserWithEmailAndPassword|signInWithEmailAndPassword|register\(|bcrypt|argon2|NextAuth|betterAuth|lucia|passport/i);
      if (!accounts.length) return pass('No user accounts found, so two-factor sign-in does not apply.');
      const mfa = Object.keys(ev.deps).some((d) => /otplib|speakeasy|@simplewebauthn|webauthn|passkey|@clerk\/|@auth0\/|node-2fa|@otplib/.test(d)) || withCode(ev, /auth\.mfa\.|multiFactor|TotpMultiFactor|PhoneMultiFactor|enrollFactor|twoFactor|two_factor|totp|webauthn|passkey/i).length;
      if (mfa) return pass('The code has a two-factor or passkey option.');
      return { status: 'manual', detail: 'The app has user accounts but the scan found no two-factor or passkey option.', fix: 'Can users, and especially admins, turn on an authenticator app or passkey? Can someone who loses their second factor recover only after proving who they are, not by SMS alone? Is MFA on for your own hosting, domain, GitHub and payment accounts?' };
    },
  },
  {
    id: 'code-otp-codes',
    area: 'Security',
    title: 'One-time codes are 6 or more digits, single-use and short-lived',
    fix: 'Generate codes with crypto.randomInt(0, 1000000) padded to 6 digits, store a hash with an expiry of 10 minutes or less, delete or mark the code used on success, and lock after 5 wrong tries.',
    rules: sec('A07:2025'),
    run: (ev) => {
      const found = [];
      for (const f of src(ev)) {
        const c = code(ev, f);
        for (const h of hits(ev, f, /Math\.floor\(\s*1000\s*\+\s*Math\.random\(\)\s*\*\s*9000\s*\)|randomInt\(\s*1000\s*,\s*(9999|10000)\s*\)|padStart\(\s*4\s*,\s*['"]0['"]\)/)) found.push(`${at(h)}: 4-digit code`);
        if (/\b(otp|verificationCode|verification_code|smsCode|loginCode|login_code|twoFactorCode|resetCode)\b/i.test(c) && isServer(ev, f)) {
          const verify = hits(ev, f, /\b(otp|code|verificationCode|verification_code)\s*(===|!==|==|!=)\s*[\w.]+|compare\(\s*(otp|code)/i)[0];
          if (verify && !/\.delete\(|\.remove\(|used\s*[:=]\s*true|used_at|consumed|deleteMany|\.del\(|expire|null\s*}/i.test(c)) found.push(`${at(verify)}: code checked but never deleted or marked used`);
          for (const h of hits(ev, f, /(expires?\w*|ttl|expiry)\s*[:=]\s*[^;\n]*?(\d+)\s*\*\s*60\s*\*\s*1000/i)) if (Number(h.m[2]) > 10) found.push(`${at(h)}: code lives ${h.m[2]} minutes`);
        }
      }
      if (!found.length) return pass('No short, reusable or long-lived one-time codes found.');
      return { status: 'warn', detail: `${found.length} issue(s) with one-time codes make them easier to guess or replay.`, fix: `At ${found[0].split(': ')[0]}: use 6 digits from crypto.randomInt, expire codes within 10 minutes, and delete each code once used.`, evidence: found };
    },
  },
  {
    id: 'code-password-reset',
    area: 'Security',
    title: 'Password reset links use a fixed site address and expire',
    fix: 'Build reset links from a configured base URL (process.env.APP_URL), not the request\'s Host header, and give each reset token an expiry of an hour or less and a single use.',
    rules: sec('A07:2025; CWE-640'),
    run: (ev) => {
      const found = [];
      for (const f of serverFiles(ev)) {
        const c = code(ev, f);
        if (!/reset|forgot|magic|verify[-_]?email|invite/i.test(c + f)) continue;
        for (const h of hits(ev, f, /req\.headers\.host|req\.get\(\s*['"]host['"]\)|headers\.get\(\s*['"](host|x-forwarded-host|origin)['"]\)|req\.headers\[['"](host|x-forwarded-host)['"]\]|request\.nextUrl\.origin/)) {
          if (/url|link|href|redirectTo|`https?:\/\//i.test(c.slice(h.index - 120, h.index + 160))) found.push(['fail', `${at(h)}: reset or invite link built from the request's Host header`]);
        }
        if (/reset_?token|resetToken|passwordResetToken/i.test(c) && /randomBytes|randomUUID|nanoid|uuid/.test(c) && !/expire|expiry|expires_at|expiresAt|ttl|valid_until/i.test(c)) found.push(['warn', `${f}: reset tokens created with no expiry`]);
      }
      if (!found.length) return pass('No reset link built from the Host header and no reset token without expiry found.');
      const status = found.some(([s]) => s === 'fail') ? 'fail' : 'warn';
      return { status, detail: status === 'fail' ? 'A password reset or invite link takes its address from the request. An attacker requests a reset for a victim with a fake Host header, and the emailed link sends the victim\'s token to the attacker\'s site.' : 'Reset tokens never expire, so an old email can take over the account.', fix: `At ${found[0][1].split(': ')[0]}, build the link from a configured base URL and store an expiry with each token.`, evidence: found.map(([, x]) => x) };
    },
  },
  {
    id: 'code-user-enumeration',
    area: 'Security',
    title: 'Login and reset responses do not reveal whether an email has an account',
    fix: 'Return the same message for a wrong email and a wrong password ("Email or password is incorrect"), and the same reset message whether or not the account exists ("If an account exists, we sent a link").',
    rules: sec('A07:2025'),
    run: (ev) => {
      const found = [];
      for (const f of serverFiles(ev).filter((p) => /login|signin|sign-in|auth|reset|forgot|session/i.test(p) || /signIn|login|forgot|reset/i.test(code(ev, p)))) {
        const raw = ev.read(f);
        const m = raw.match(/['"`]((no|unknown)\s+(user|account)[^'"`]{0,40}|(user|account|email)\s+(not\s+found|does\s*n[o']t\s+exist|is\s+not\s+registered)[^'"`]{0,30})['"`]/i);
        if (m && /(incorrect|wrong|invalid)\s+password|password\s+(is\s+)?(incorrect|wrong|invalid)/i.test(raw) || (m && /reset|forgot/i.test(f + raw))) found.push(`${f}:${lineOf(raw, m.index)}: says "${m[1].slice(0, 40)}"`);
      }
      if (!found.length) return pass('No login or reset route returns a different message for unknown accounts.');
      return { status: 'warn', detail: `${found.length} auth route(s) tell the caller when an email has no account, so anyone can check which emails are registered and target them.`, fix: `Use one message for every failure in ${list(found.map((x) => x.split(':')[0]), 3)}.`, evidence: found };
    },
  },
  {
    id: 'code-jwt-verify',
    area: 'Security',
    title: 'Login tokens are verified with a fixed algorithm, never only decoded',
    fix: 'Verify tokens with jwt.verify(token, key, { algorithms: [\'HS256\'] }) or jose jwtVerify with an algorithms list. Never trust the result of jwt.decode or decodeJwt on the server, and never allow the "none" algorithm.',
    rules: sec('A07:2025; A04:2025'),
    run: (ev) => {
      const fails = [];
      const warns = [];
      for (const f of src(ev)) {
        const c = code(ev, f);
        for (const h of hits(ev, f, /algorithms?\s*:\s*\[?\s*['"]none['"]/i)) fails.push(`${at(h)}: the "none" algorithm is allowed`);
        for (const h of hits(ev, f, /ignoreExpiration\s*:\s*true/)) warns.push(`${at(h)}: token expiry ignored`);
        if (!isServer(ev, f)) continue;
        for (const h of hits(ev, f, /\bjwt\.verify\s*\(|\bverify\s*\(\s*token\s*,/)) {
          const args = argsAt(c, h);
          if (!/algorithms\s*:/.test(args) && !/algorithms\s*:/.test(c)) warns.push(`${at(h)}: jwt.verify with no algorithms list`);
        }
        const decodes = hits(ev, f, /\bjwt\.decode\s*\(|\bdecodeJwt\s*\(|\bjwtDecode\s*\(|\bjwt_decode\s*\(/);
        if (decodes.length && !/jwt\.verify|jwtVerify|verifyIdToken|auth\.getUser|getToken\(|verifyToken|\.verify\(/.test(c)) {
          const use = /\.(sub|userId|user_id|id|role|email|uid|isAdmin)\b/.test(c.slice(decodes[0].index, decodes[0].index + 800));
          (use ? fails : warns).push(`${at(decodes[0])}: token decoded without verifying its signature${use ? ', and its claims are used' : ''}`);
        }
      }
      if (fails.length) return { status: 'fail', detail: `${fails.length} place(s) accept login tokens without checking the signature, so anyone can forge a token for any user.`, fix: `At ${list(fails.map((x) => x.split(': ')[0]), 3)}, verify the token with the secret or public key and a fixed algorithms list before using any claim.`, evidence: [...fails, ...warns] };
      if (warns.length) return { status: 'warn', detail: `${warns.length} token check(s) do not fix the algorithm or skip part of the check.`, fix: `Add algorithms: ['HS256'] (or the one you use) to each verify call at ${list(warns.map((x) => x.split(': ')[0]), 3)}.`, evidence: warns };
      return pass('No JWT decoded without verification and no verify call without a fixed algorithm.');
    },
  },
  {
    id: 'code-hardcoded-session-secret',
    area: 'Security',
    title: 'Token and session secrets come from the environment, not the code',
    fix: 'Read the JWT or session secret from an environment variable with at least 32 random characters (openssl rand -base64 32), fail at startup when it is missing, and replace any secret that was in the code.',
    rules: sec('A04:2025; A07:2025'),
    run: (ev) => {
      const found = [];
      for (const f of src(ev)) {
        for (const h of hits(ev, f, /\bjwt\.(sign|verify)\s*\([^,]+,\s*(['"`])([^'"`$]{0,200})\2/)) found.push(`${at(h)}: jwt.${h.m[1]} uses a literal secret (${h.m[3].length} characters)`);
        for (const h of hits(ev, f, /\b(secret|password|jwtSecret|JWT_SECRET|sessionSecret|cookieSecret)\s*:\s*(['"`])([^'"`$]{1,200})\2/)) {
          const near = code(ev, f).slice(Math.max(0, h.index - 300), h.index);
          if (/session\(|cookieSession|iron|NextAuth|nextauth|betterAuth|jwt|JwtModule|fastifyJwt|sign\(|cookie-parser|cookieParser/i.test(near + h.m[0])) found.push(`${at(h)}: ${h.m[1]} set to a literal (${h.m[3].length} characters)`);
        }
        for (const h of hits(ev, f, /process\.env\.(\w*(SECRET|JWT|SESSION)\w*)\s*(\|\||\?\?)\s*(['"`])[^'"`]+\4/)) found.push(`${at(h)}: ${h.m[1]} falls back to a literal when the variable is missing`);
        for (const h of hits(ev, f, /new TextEncoder\(\)\.encode\(\s*(['"`])[^'"`$]{4,}\1\s*\)/)) if (/jose|jwtVerify|SignJWT/.test(code(ev, f))) found.push(`${at(h)}: jose key built from a literal`);
      }
      if (!found.length) return pass('No literal JWT or session secrets found.');
      return { status: 'fail', detail: `${found.length} token or session secret(s) are written in the code. Anyone with the code can sign their own login tokens or cookies. This report does not show the values.`, fix: `Move the secret at ${found[0].split(': ')[0]} to an environment variable, remove any fallback value, and replace the secret so old copies stop working.`, evidence: found };
    },
  },
  {
    id: 'code-session-cookies',
    area: 'Security',
    title: 'Session cookies are HttpOnly and Secure',
    fix: 'Set session and token cookies with httpOnly: true, secure: true and sameSite: \'lax\' (or \'strict\').',
    rules: sec('A07:2025; A02:2025'),
    run: (ev) => {
      const found = [];
      for (const f of serverFiles(ev)) {
        const c = code(ev, f);
        for (const h of hits(ev, f, /(httpOnly|httponly)\s*:\s*false|secure\s*:\s*false/)) {
          if (/cookie|session/i.test(c.slice(Math.max(0, h.index - 400), h.index + 100)) && !/NODE_ENV|isProd|production|development/.test(c.slice(Math.max(0, h.index - 80), h.index + 80))) found.push(`${at(h)}: ${h.m[0]}`);
        }
        for (const h of hits(ev, f, /(res\.cookie|cookies\(\)\.set|cookies\.set|response\.cookies\.set|setCookie)\(\s*['"`](session|sid|token|auth|jwt|access_token|refresh_token|accessToken|refreshToken)[\w-]*['"`]/i)) {
          const args = argsAt(c, h);
          if (!/httpOnly\s*:\s*true/i.test(args)) found.push(`${at(h)}: ${h.m[2]} cookie set without httpOnly`);
        }
      }
      if (!found.length) return pass('No session or token cookie set without HttpOnly or Secure.');
      return { status: 'warn', detail: `${found.length} session or token cookie(s) are readable by page scripts or sent over plain HTTP, so one injected script or bad network can steal the login.`, fix: `Add httpOnly: true, secure: true and sameSite: 'lax' at ${list(found.map((x) => x.split(': ')[0]), 3)}.`, evidence: found };
    },
  },
  {
    id: 'code-token-storage',
    area: 'Security',
    title: 'Login tokens are not kept in localStorage',
    fix: 'Keep session tokens in an HttpOnly cookie set by the server. On phones use expo-secure-store or the Keychain/Keystore, not AsyncStorage.',
    rules: sec('A07:2025'),
    run: (ev) => {
      const found = [];
      for (const h of allHits(ev, /(localStorage|sessionStorage|AsyncStorage)\.setItem\(\s*['"`]([\w.:-]*(token|jwt|session|auth|access|refresh|bearer)[\w.:-]*)['"`]/i)) found.push(`${at(h)}: ${h.m[1]} stores "${h.m[2]}"`);
      if (!found.length) return pass('No login token written to localStorage, sessionStorage or AsyncStorage by name.');
      return { status: 'warn', detail: `${found.length} place(s) keep login tokens where any script on the page (or anything with access to the phone's storage) can read them.`, fix: `Move the token at ${found[0].split(': ')[0]} into an HttpOnly cookie on the web, or expo-secure-store on phones.`, evidence: found };
    },
  },
  {
    id: 'code-session-lifetime',
    area: 'Security',
    title: 'Login tokens expire',
    fix: 'Give access tokens a short life (15 minutes to a day) with refresh tokens you can revoke, and end sessions on logout and password change.',
    rules: sec('A07:2025'),
    run: (ev) => {
      const found = [];
      for (const f of serverFiles(ev)) {
        const c = code(ev, f);
        for (const h of hits(ev, f, /\bjwt\.sign\s*\(/)) {
          const args = argsAt(c, h);
          const exp = args.match(/expiresIn\s*:\s*['"`]?(\d+)\s*([a-z]*)/i);
          if (!/expiresIn|exp\s*:/.test(args)) found.push(`${at(h)}: token signed with no expiry`);
          else if (exp && ((/^(d|days?)$/i.test(exp[2]) && Number(exp[1]) > 30) || (/^(y|years?)$/i.test(exp[2])) || (!exp[2] && Number(exp[1]) > 2592000))) found.push(`${at(h)}: token lives ${exp[1]}${exp[2]}`);
        }
        for (const h of hits(ev, f, /maxAge\s*:\s*(\d[\d_]*)\s*\*\s*(\d+)\s*\*\s*(\d+)\s*\*\s*(\d+)(?:\s*\*\s*(\d+))?/)) {
          const n = h.m.slice(1).filter(Boolean).map((x) => Number(x.replace(/_/g, ''))).reduce((a, b) => a * b, 1);
          const secs = h.m[5] ? n / 1000 : n;
          if (secs > 60 * 60 * 24 * 90 && /session|cookie|jwt/i.test(c.slice(Math.max(0, h.index - 300), h.index))) found.push(`${at(h)}: session lasts about ${Math.round(secs / 86400)} days`);
        }
      }
      if (!found.length) return pass('No login token without expiry or with a very long life found.');
      return { status: 'warn', detail: `${found.length} token(s) or session(s) never expire or last for months, so a stolen token keeps working.`, fix: `Set a short expiresIn at ${found[0].split(': ')[0]} and use refresh tokens you can revoke.`, evidence: found };
    },
  },
  {
    id: 'code-oauth-email-linking',
    area: 'Security',
    title: 'Social sign-in matches accounts by provider id, not by email',
    fix: 'Link OAuth sign-ins to accounts by the provider\'s user id (sub). Turn off allowDangerousEmailAccountLinking, and link by email only when the provider marks the email verified and you trust that provider.',
    rules: sec('A07:2025'),
    run: (ev) => {
      const found = [];
      for (const h of allHits(ev, /allowDangerousEmailAccountLinking\s*:\s*true/)) found.push(`${at(h)}: allowDangerousEmailAccountLinking is on`);
      for (const f of serverFiles(ev).filter((p) => /callback|oauth|sso/i.test(p) || /profile\.email|claims\.email|idToken|userinfo/i.test(code(ev, p)))) {
        for (const h of hits(ev, f, /(findUnique|findFirst|findOne|where|eq)\(?\s*\{?\s*(where\s*:\s*\{\s*)?email\s*:\s*(profile|claims|userInfo|userinfo|payload|googleUser|githubUser|oauthUser|data)\??\.email/)) found.push(`${at(h)}: account looked up by the email the sign-in provider returned`);
      }
      if (!found.length) return pass('No social sign-in that matches accounts by email found.');
      return { status: 'warn', detail: `${found.length} sign-in path(s) match accounts by email. With a provider that lets users set any email (the nOAuth flaw), an attacker can take over an existing account.`, fix: `Match by the provider's user id at ${found[0].split(': ')[0]}, and check email_verified before any email-based link.`, evidence: found };
    },
  },
  {
    id: 'code-username-normalize',
    area: 'Security',
    title: 'Usernames are normalized before they are compared',
    fix: 'Store and compare usernames after .normalize(\'NFKC\').toLowerCase(), or use a case-insensitive column type (citext), so "Admin" and look-alike Unicode names cannot impersonate existing users.',
    rules: sec('A07:2025'),
    run: (ev) => {
      const signup = serverFiles(ev).filter((f) => /username/.test(code(ev, f)) && /\.(create|insert|upsert)\(/.test(code(ev, f)) && /signup|sign-up|register|user|account|profile/i.test(f + code(ev, f).slice(0, 2000)));
      if (!signup.length) return pass('No custom username registration found.');
      const normalized = withCode(ev, /username[^;\n]{0,80}(\.normalize\(|\.toLowerCase\(\)|\.toLocaleLowerCase\(|mode\s*:\s*['"]insensitive)/).length || sqlStatements(ev).some((s) => /username\s+citext|lower\(\s*username\s*\)/i.test(s.text));
      if (normalized) return pass('Usernames are lower-cased or normalized before use.');
      return { status: 'warn', detail: `Usernames are saved in ${list(signup, 3)} without lower-casing or Unicode normalization, so look-alike names can impersonate other users.`, fix: 'Normalize usernames with .normalize(\'NFKC\').toLowerCase() before saving and comparing, and add a unique index on lower(username).', evidence: signup.map((f) => `found in ${f}`) };
    },
  },
  {
    id: 'code-secret-compare',
    area: 'Security',
    title: 'Secrets and signatures are compared in constant time',
    fix: 'Compare API keys, webhook signatures and tokens with crypto.timingSafeEqual on equal-length buffers (after hashing both sides), not === or !==.',
    rules: sec('A04:2025 Cryptographic Failures'),
    run: (ev) => {
      const SECRETISH = /(secret|signature|apiKey|api_key|token|hmac|digest|password|cronSecret|CRON_SECRET|API_KEY|WEBHOOK)/i;
      const found = [];
      for (const f of serverFiles(ev)) {
        const c = code(ev, f);
        if (/timingSafeEqual|safeCompare|constantTimeEqual|timingSafe|crypto\.subtle\.verify/.test(c)) continue;
        for (const h of hits(ev, f, /([\w.$[\]'"`{}-]+(?:\([^()]*\))?)\s*(===|!==)\s*([\w.$[\]'"`{}-]+(?:\([^()]*\))?)/)) {
          const [l, r] = [h.m[1], h.m[3]];
          if (/^['"`](string|number|boolean|object|undefined|function|bigint|symbol)['"`]$/.test(r)) continue;
          const fromReq = /headers|req\.|request\.|query|body|searchParams|params/;
          const isSecret = (s) => SECRETISH.test(s) && !/\.length|typeof|null|undefined|['"`](Bearer)?['"`]$/.test(s);
          if ((isSecret(l) || isSecret(r)) && (fromReq.test(l) || fromReq.test(r) || /process\.env/.test(l + r))) found.push(`${at(h)}: ${h.m[0].slice(0, 80)}`);
        }
      }
      if (!found.length) return pass('No secret or signature compared with === in server code.');
      return { status: 'warn', detail: `${found.length} secret or signature check(s) use ===, which returns faster the earlier the first wrong character is. Over many requests that timing can leak the secret.`, fix: `Use crypto.timingSafeEqual at ${list(found.map((x) => x.split(': ')[0]), 3)}.`, evidence: found };
    },
  },
  {
    id: 'code-insecure-random',
    area: 'Security',
    title: 'Tokens, codes and passwords use a secure random source, not Math.random()',
    fix: 'Use crypto.randomBytes, crypto.randomUUID, crypto.randomInt or crypto.getRandomValues for anything secret or guessable: tokens, reset links, invite codes, one-time codes, passwords and API keys.',
    rules: sec('A04:2025 Cryptographic Failures; CWE-338'),
    run: (ev) => {
      const SENS = /(token|otp|secret|password|passwd|pwd|invite|nonce|salt|api_?key|apikey|reset|verif\w*code|authcode|auth_code|login_?code|sms_?code|pin\b|pincode|magic|session_?id|sessionid|^code$|confirmation_?code|coupon|promo_?code|voucher|referral_?code)/i;
      const found = [];
      for (const f of src(ev)) {
        const c = code(ev, f);
        for (const h of hits(ev, f, /Math\.random\(\)/)) {
          const start = Math.max(c.lastIndexOf(';', h.index), c.lastIndexOf('\n', h.index - 1), c.lastIndexOf('{', h.index));
          const stmt = c.slice(start + 1, h.index);
          const target = stmt.match(/(?:const|let|var)\s+(\w+)\s*=|(\w+)\s*[:=]\s*[^=]*$|return\b/);
          const fnName = [...c.slice(Math.max(0, h.index - 600), h.index).matchAll(/(?:function\s+(\w+)|(?:const|let)\s+(\w+)\s*=\s*(?:async\s*)?\(|(\w+)\s*\([^)]*\)\s*\{)/g)].pop();
          const names = [target?.[1], target?.[2], fnName?.[1], fnName?.[2], fnName?.[3]].filter(Boolean);
          const hit = names.find((n) => SENS.test(n) || SENS.test(n.replace(/([a-z])([A-Z])/g, '$1_$2')));
          if (hit) found.push(`${at(h)}: Math.random() makes ${hit}`);
        }
      }
      if (!found.length) return pass('Math.random() is not used for tokens, codes or passwords. Uses for animation or layout are fine.');
      return { status: 'fail', detail: `${found.length} token(s), code(s) or password(s) come from Math.random(), whose output can be predicted from a few samples.`, fix: `Replace Math.random() at ${list(found.map((x) => x.split(': ')[0]), 3)} with crypto.randomBytes(32).toString('hex'), crypto.randomUUID() or crypto.randomInt().`, evidence: found };
    },
  },
  {
    id: 'code-weak-crypto',
    area: 'Security',
    title: 'Encryption uses an authenticated mode',
    fix: 'Encrypt with AES-256-GCM (or libsodium secretbox) with a random IV per message. If you must keep AES-CBC, add an HMAC over the IV and ciphertext and check it, in constant time, before decrypting. Never use ECB.',
    rules: sec('A04:2025 Cryptographic Failures'),
    run: (ev) => {
      const found = [];
      for (const f of src(ev)) {
        const c = code(ev, f);
        for (const h of hits(ev, f, /create(De)?[Cc]ipheriv\(\s*['"`](aes-\d+-(cbc|ecb|ctr))['"`]|CryptoJS\.AES\.(en|de)crypt\(|mode\s*:\s*CryptoJS\.mode\.ECB/)) {
          if (h.m[3] === 'ecb' || /ECB/.test(h.m[0])) found.push(['fail', `${at(h)}: AES in ECB mode, which leaks patterns in the data`]);
          else if (!/createHmac|hmac|HmacSHA256/i.test(c)) found.push(['warn', `${at(h)}: ${h.m[2] ?? 'CryptoJS AES (CBC)'} with no MAC, so ciphertext can be altered and padding errors can leak plaintext`]);
        }
        for (const h of hits(ev, f, /createCipher\(\s*['"`]/)) found.push(['fail', `${at(h)}: deprecated createCipher derives the key with MD5 and no IV`]);
      }
      if (!found.length) return pass('No unauthenticated AES mode found.');
      const status = found.some(([s]) => s === 'fail') ? 'fail' : 'warn';
      return { status, detail: `${found.length} encryption call(s) use a mode that does not detect tampering.`, fix: `Switch ${found[0][1].split(': ')[0]} to aes-256-gcm and store the auth tag with the ciphertext.`, evidence: found.map(([, x]) => x) };
    },
  },

  // ======================= Injection and web-client flaws
  {
    id: 'code-sql-injection',
    area: 'Security',
    title: 'Database queries are not built by pasting in request values',
    fix: 'Use parameters (db.query(\'... where id = $1\', [id])), the sql`` tagged template, or the ORM\'s query builder. Never use $queryRawUnsafe or string-built SQL with request values, and validate Mongo filters so a user cannot send {"$gt": ""}.',
    rules: sec('A05:2025 Injection'),
    run: (ev) => {
      const fails = [];
      const warns = [];
      for (const f of serverFiles(ev)) {
        const c = code(ev, f);
        for (const h of hits(ev, f, /\b(query|execute|raw|unsafe|\$queryRawUnsafe|\$executeRawUnsafe|exec|prepare|all|get|run)\s*\(\s*(`[^`]*\$\{[^`]*`|['"][^'"]*(select|insert|update|delete|where)[^'"]*['"]\s*\+)/i)) {
          const text = h.m[2];
          if (!/select|insert|update|delete|where|from|order by|values/i.test(text)) continue;
          const expr = [...text.matchAll(/\$\{([^}]*)\}/g)].map((m) => m[1]).join(' ') + (text.includes('+') ? c.slice(h.index + h.m[0].length, h.index + h.m[0].length + 80) : '');
          if (REQ_ID.test(expr) || /\b(id|email|name|search|q|term|filter|sort|order|user)\b/i.test(expr)) fails.push(`${at(h)}: SQL built from ${expr.trim().slice(0, 40)}`);
          else if (!/^[\sA-Z_.]*$/.test(expr)) warns.push(`${at(h)}: SQL built with \${${expr.trim().slice(0, 30)}}`);
        }
        for (const h of hits(ev, f, /\$(queryRawUnsafe|executeRawUnsafe)\(\s*[\w]/)) warns.push(`${at(h)}: ${h.m[1]} with a variable`);
        for (const h of hits(ev, f, /\.(find|findOne|findOneAndUpdate|deleteMany|updateMany|countDocuments)\(\s*(req\.body|req\.query|body|query)\s*[,)]|\$where\s*:\s*[^'"`]/)) fails.push(`${at(h)}: Mongo filter taken straight from the request`);
        for (const h of hits(ev, f, /\.(find|findOne)\(\s*\{\s*\w+\s*:\s*(req\.body|req\.query)\.\w+\s*[,}]/)) if (!/mongo-sanitize|sanitizeFilter|express-mongo-sanitize|String\(|z\.string|typeof/.test(c)) warns.push(`${at(h)}: Mongo filter value from the request is not forced to a string`);
      }
      if (fails.length) return { status: 'fail', detail: `${fails.length} quer${fails.length === 1 ? 'y is' : 'ies are'} built from request values, so a user can rewrite the query to read or delete any data.`, fix: `Use parameters at ${list(fails.map((x) => x.split(': ')[0]), 3)}.`, evidence: [...fails, ...warns] };
      if (warns.length) return { status: 'warn', detail: `${warns.length} quer${warns.length === 1 ? 'y is' : 'ies are'} built with string pasting. The scan cannot tell where the values come from.`, fix: `Use parameters or sql\`\` templates at ${list(warns.map((x) => x.split(': ')[0]), 3)}.`, evidence: warns };
      return pass('No SQL or Mongo query built from request values found.');
    },
  },
  {
    id: 'code-raw-html',
    area: 'Security',
    title: 'User content and AI output are not inserted as raw HTML',
    fix: 'Render text as text. When HTML is needed (Markdown, rich text, AI answers), clean it with DOMPurify (isomorphic-dompurify on the server) or rehype-sanitize first.',
    rules: sec('A05:2025 Injection (XSS); LLM05:2025 Improper Output Handling'),
    run: (ev) => {
      const SANITIZE = /DOMPurify|dompurify|sanitize-html|sanitizeHtml|xss\(|rehype-sanitize|sanitize\(|isomorphic-dompurify|escapeHtml|he\.encode/;
      const found = [];
      for (const f of src(ev)) {
        const c = code(ev, f);
        if (SANITIZE.test(c)) continue;
        for (const h of hits(ev, f, /dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*/)) {
          const v = exprAt(c, h.index + h.m[0].length).trim();
          if (/^(JSON\.stringify\(|jsonLd|structuredData|schema)/.test(v) || constExpr(ev, f, v)) continue;
          found.push(`${at(h)}: dangerouslySetInnerHTML with ${v.slice(0, 40)}`);
        }
        for (const h of hits(ev, f, /\.(innerHTML|outerHTML)\s*\+?=\s*|document\.write\(\s*(?!['"])|insertAdjacentHTML\(\s*['"]\w+['"]\s*,\s*(?!['"`][^$]*['"`])/)) {
          if (h.m[1] && constExpr(ev, f, exprAt(c, h.index + h.m[0].length))) continue;
          found.push(`${at(h)}: ${c.slice(h.index, h.index + 50).split('\n')[0]}`);
        }
        for (const h of hits(ev, f, /rehype-raw|rehypeRaw/)) found.push(`${at(h)}: rehype-raw renders raw HTML from Markdown with no rehype-sanitize`);
        for (const h of hits(ev, f, /\bv-html\s*=/)) found.push(`${at(h)}: v-html`);
      }
      if (!found.length) return pass('No raw HTML insertion of non-constant content without a sanitizer found.');
      const ai = found.filter((x) => aiFiles(ev).includes(x.split(':')[0]) || /message|completion|answer|response|content|markdown|output/i.test(x));
      return { status: 'warn', detail: `${found.length} place(s) insert HTML that is not a fixed string and is not cleaned first. If any of it comes from a user${usesAI(ev) ? ', a web page, or an AI answer (which a prompt can steer)' : ''}, it can run script in other users' sessions.`, fix: `Wrap the value at ${found[0].split(': ')[0]} in DOMPurify.sanitize(), or render it as text.${ai.length ? ' Treat AI output as untrusted user input.' : ''}`, evidence: found };
    },
  },
  {
    id: 'code-eval',
    area: 'Security',
    title: 'User input and AI output never reach eval, new Function or a template compiler',
    fix: 'Remove eval and new Function on dynamic text. Render templates from files you wrote and pass user data only as variables, never as the template. Parse JSON with JSON.parse.',
    rules: sec('A05:2025 Injection; LLM05:2025'),
    run: (ev) => {
      const fails = [];
      const warns = [];
      const TAINT = /\b(req|request|body|query|params|searchParams|input|userInput|message|prompt|completion|response|answer|output|content|text|data|code|expression|formula)\b/i;
      for (const f of src(ev)) {
        const c = code(ev, f);
        for (const h of hits(ev, f, /(?<![\w.$])eval\s*\(|new\s+Function\s*\(|vm\.(runInNewContext|runInThisContext|runInContext|compileFunction)\s*\(|new\s+vm\.Script\s*\(|\bnew\s+VM\s*\(|(ejs|handlebars|Handlebars|nunjucks|pug|_|lodash|dot|doT|mustache|Mustache)\.(render|compile|renderString|template)\s*\(/)) {
          const args = argsAt(c, h);
          if (!args.trim() || args.split(',').every((a) => /^\s*(['"`])[^$'"`]*\1\s*$/.test(a))) continue;
          if (/\.(render|compile|renderString|template)/.test(h.m[0]) && !/renderString|compile|template/.test(h.m[0]) && /^\s*['"][\w./-]+['"]/.test(args)) continue;
          const first = /Function/.test(h.m[0]) ? args : args.split(',')[0];
          if (TAINT.test(first) && isServer(ev, f)) fails.push(`${at(h)}: ${h.m[0].replace(/\s*\($/, '')} runs ${first.trim().slice(0, 40)}`);
          else warns.push(`${at(h)}: ${h.m[0].replace(/\s*\($/, '')} on a non-constant value`);
        }
        for (const h of hits(ev, f, /set(Timeout|Interval)\(\s*(?!['"`(]|function|async|\w+\s*=>|\(\s*\)|\w+\s*[,)])[\w.]+\s*\+/)) warns.push(`${at(h)}: set${h.m[1]} with a built string`);
      }
      if (fails.length) return { status: 'fail', detail: `${fails.length} place(s) run text that comes from a request or an AI answer as code. Anyone who controls that text can run any command on your server.`, fix: `Remove the dynamic code execution at ${list(fails.map((x) => x.split(': ')[0]), 3)}. For maths or formulas use a parser such as mathjs.evaluate with a limited scope.`, evidence: [...fails, ...warns] };
      if (warns.length) return { status: 'warn', detail: `${warns.length} place(s) run dynamic text as code or compile a dynamic template. The scan cannot see where the text comes from.`, fix: `Confirm the value at ${warns[0].split(': ')[0]} can never come from a user, or remove the eval.`, evidence: warns };
      return pass('No eval, new Function or template compile on dynamic text found.');
    },
  },
  {
    id: 'code-command-injection',
    area: 'Security',
    title: 'Shell commands are not built from variables',
    fix: 'Use execFile or spawn with an argument array and no shell (execFile(\'convert\', [input, output])), and validate every argument against an allow-list.',
    rules: sec('A05:2025 Injection'),
    run: (ev) => {
      const fails = [];
      const warns = [];
      for (const f of src(ev).filter((p) => /child_process|execa|shelljs|zx/.test(code(ev, p)))) {
        const c = code(ev, f);
        for (const h of hits(ev, f, /\b(exec|execSync|spawn|spawnSync|execa|execaCommand|\$|shell\.exec)\s*\(\s*(`[^`]*\$\{|[\w.]+\s*\+|['"][^'"]*['"]\s*\+)/)) {
          const args = argsAt(c, h);
          if (/^spawn/.test(h.m[1]) && !/shell\s*:\s*true/.test(args)) continue;
          (REQ_ID.test(args) || /\b(req|body|query|params|filename|fileName|url|path|name)\b/.test(args) ? fails : warns).push(`${at(h)}: ${h.m[1]} with a built command`);
        }
      }
      if (fails.length) return { status: 'fail', detail: `${fails.length} shell command(s) include request or file-name values. A value such as "; rm -rf /" runs as a command.`, fix: `Switch ${list(fails.map((x) => x.split(': ')[0]), 3)} to execFile with an argument array.`, evidence: [...fails, ...warns] };
      if (warns.length) return { status: 'warn', detail: `${warns.length} shell command(s) are built from variables.`, fix: `Use execFile with an argument array at ${warns[0].split(': ')[0]}.`, evidence: warns };
      return pass('No shell command built from variables found.');
    },
  },
  {
    id: 'code-path-traversal',
    area: 'Security',
    title: 'File paths from requests cannot escape their folder',
    fix: 'Resolve the path with path.resolve(base, name) and reject it unless it starts with the base folder plus a separator, or look files up by an id in the database instead of by name.',
    rules: sec('A01:2025 Broken Access Control; CWE-22'),
    run: (ev) => {
      const found = [];
      for (const f of serverFiles(ev)) {
        const c = code(ev, f);
        if (/\.startsWith\(\s*(base|root|dir|uploads?Dir|BASE|ROOT|UPLOAD)|path\.basename\(|sanitize-filename|isPathInside|path\.relative\(/.test(c)) continue;
        for (const h of hits(ev, f, /\b(readFile|readFileSync|createReadStream|sendFile|download|unlink|unlinkSync|writeFile|writeFileSync|rm|rmSync|path\.join|path\.resolve)\s*\(/)) {
          const args = argsAt(c, h);
          if (/\b(req|request)\.(params|query|body)|searchParams\.get|params\.\w+|query\.\w+|body\.\w+/.test(args)) found.push(`${at(h)}: ${h.m[1]} with a request value`);
        }
      }
      if (!found.length) return pass('No file read or write with a path taken from the request.');
      return { status: 'warn', detail: `${found.length} file operation(s) use a path from the request with no folder check. A name like "../../.env" can read or overwrite files outside the folder.`, fix: `Resolve and check the path at ${found[0].split(': ')[0]} against the base folder before use.`, evidence: found };
    },
  },
  {
    id: 'code-prototype-pollution',
    area: 'Security',
    title: 'Request bodies are not deep-merged into objects',
    fix: 'Do not deep-merge request bodies. Parse them with a schema (zod) first, or use a merge that skips __proto__, constructor and prototype keys. Update lodash to 4.17.21 or later.',
    rules: sec('A05:2025; A08:2025'),
    run: (ev) => {
      const found = [];
      for (const h of allHits(ev, /\b(merge|mergeWith|defaultsDeep|deepmerge|deepMerge|extend|assignIn|set|setWith)\s*\(\s*(true\s*,\s*)?[\w.{}[\]]*\s*,\s*(req\.body|req\.query|body|await\s+req\.json\(\))/, serverFiles(ev))) found.push(`${at(h)}: ${h.m[1]} with the request body`);
      const lodash = installed(ev).filter((p) => /^(lodash|lodash\.merge|lodash\.defaultsdeep|lodash\.set)$/.test(p.name) && parseV(p.version).length && cmpV(p.version, p.name === 'lodash' ? '4.17.21' : '4.6.2') < 0);
      for (const p of lodash) found.push(`${p.name}@${p.version} has known prototype pollution flaws (CVE-2020-8203, CVE-2021-23337)`);
      if (!found.length) return pass('No deep merge of request bodies and no vulnerable lodash version found.');
      return { status: 'warn', detail: `${found.length} deep merge(s) of request data or vulnerable merge libraries. A body with "__proto__" can change every object in the server, which can bypass checks or crash it.`, fix: `${found.some((x) => /^lodash/.test(x)) ? 'Update lodash to 4.17.21 or later. ' : ''}Validate the body with a schema before merging at ${found.find((x) => x.includes(':'))?.split(': ')[0] ?? 'each merge'}.`, evidence: found };
    },
  },
  {
    id: 'code-xxe',
    area: 'Security',
    title: 'XML parsers do not load external entities',
    fix: 'Turn off external entities: drop noent: true in libxmljs, set disallow-doctype-decl on Java parsers, or use a parser that never resolves them (fast-xml-parser, xml2js).',
    rules: sec('A02:2025; A05:2025'),
    run: (ev) => {
      const found = [];
      for (const h of allHits(ev, /noent\s*:\s*true|parseXml(String)?\([^)]*noent/)) found.push(`${at(h)}: libxmljs with noent: true resolves external entities`);
      for (const f of ev.files.filter((p) => /\.(java|kt)$/.test(p))) {
        const c = code(ev, f);
        if (/(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\.newInstance/.test(c) && !/disallow-doctype-decl|FEATURE_SECURE_PROCESSING|IS_SUPPORTING_EXTERNAL_ENTITIES|external-general-entities/.test(c)) found.push(`${f}: Java XML parser with external entities left on`);
      }
      if (!found.length) return pass('No XML parser set to load external entities.');
      return { status: 'fail', detail: `${found.length} XML parser(s) resolve external entities, so an uploaded XML file can read server files or call internal addresses.`, fix: `Turn off entity resolution at ${found[0].split(': ')[0]}.`, evidence: found };
    },
  },
  {
    id: 'code-open-redirect',
    area: 'Security',
    title: 'Redirects to a URL from the request are limited to your own site',
    fix: 'Redirect only to relative paths that start with a single "/" (not "//"), or to hosts on an allow-list. Fall back to "/" otherwise.',
    rules: sec('A01:2025; CWE-601'),
    run: (ev) => {
      const found = [];
      for (const f of serverFiles(ev).concat(clientFiles(ev))) {
        const c = code(ev, f);
        for (const h of hits(ev, f, /\b(redirect|res\.redirect|NextResponse\.redirect|Response\.redirect|router\.push|window\.location(\.href)?\s*=|location\.assign)\s*\(?\s*(?:\w+\.)?(req\.query\.\w+|req\.body\.\w+|searchParams\.get\(\s*['"](next|redirect|redirect_?to|redirectTo|returnTo|return_to|returnUrl|callbackUrl|url|to|dest|continue)['"]\s*\)|(next|redirectTo|returnTo|returnUrl|callbackUrl|redirectUrl)\b)/)) {
          const near = c.slice(Math.max(0, h.index - 600), h.index + 200);
          if (/startsWith\(\s*['"]\/['"]|allowedHosts|allowlist|whitelist|isSafeRedirect|isRelative|new URL\([^)]*\)\.(origin|host)\s*===|sameOrigin|safeRedirect/.test(near)) continue;
          found.push(`${at(h)}: redirects to ${h.m[3].slice(0, 40)}`);
        }
      }
      if (!found.length) return pass('No redirect to a request-supplied URL without a check found.');
      return { status: 'warn', detail: `${found.length} redirect(s) go to a URL taken from the request with no check, so a link on your domain can send users to a phishing page.`, fix: `At ${found[0].split(': ')[0]}, accept the target only if it starts with "/" and not "//", otherwise redirect to "/".`, evidence: found };
    },
  },
  {
    id: 'code-csrf',
    area: 'Security',
    title: 'Cookie-based sessions are protected from cross-site requests',
    fix: 'Keep session cookies on sameSite: \'lax\' or \'strict\'. If you need sameSite: \'none\', add CSRF tokens (csrf-csrf, lusca) to every state-changing route. Never change data on a GET request.',
    rules: sec('A01:2025; CWE-352'),
    run: (ev) => {
      const found = [];
      const csrf = Object.keys(ev.deps).some((d) => /csurf|csrf|lusca|tiny-csrf|@fastify\/csrf/.test(d));
      if (!csrf) for (const h of allHits(ev, /sameSite\s*:\s*['"]none['"]/i, serverFiles(ev))) found.push(`${at(h)}: session cookie with sameSite none and no CSRF protection`);
      for (const h of allHits(ev, /\b(app|router)\.get\(\s*['"`][^'"`]*\/(delete|remove|destroy|logout-all|transfer|approve|unsubscribe-all|promote|ban)\b/i, serverFiles(ev))) found.push(`${at(h)}: GET route that changes data`);
      if (!found.length) return pass('No cookie set to sameSite none without CSRF protection, and no GET route that changes data.');
      return { status: 'warn', detail: `${found.length} route(s) or cookie(s) let another site trigger actions with the user's session.`, fix: `At ${found[0].split(': ')[0]}: use POST for changes and keep sameSite at lax, or add CSRF tokens.`, evidence: found };
    },
  },
  {
    id: 'code-cors',
    area: 'Security',
    title: 'CORS does not let any website make signed-in requests',
    fix: 'List the exact origins allowed (origin: [\'https://yourapp.com\']) whenever credentials are allowed. Never echo the request\'s Origin header back without checking it against that list.',
    rules: sec('A02:2025 Security Misconfiguration; API8:2023'),
    run: (ev) => {
      const fails = [];
      const warns = [];
      for (const f of serverFiles(ev).concat(ev.files.filter((p) => /(^|\/)(vercel\.json|netlify\.toml|next\.config\.[cm]?[jt]s|_headers)$/.test(p)))) {
        const c = /\.(json|toml)$|_headers$/.test(f) ? ev.read(f) : code(ev, f);
        const credentials = /credentials\s*:\s*true|Access-Control-Allow-Credentials['"]?\s*[,:]\s*['"]true/i.test(c);
        if (!credentials) continue;
        const rel = (re) => [...c.matchAll(new RegExp(re.source, 'g'))].map((m) => `${f}:${lineOf(c, m.index)}`);
        for (const w of rel(/origin\s*:\s*true|origin\s*:\s*\(\s*\w+\s*,\s*(cb|callback)\s*\)\s*=>\s*(cb|callback)\(\s*null\s*,\s*true\s*\)/)) fails.push(`${w}: CORS reflects every origin with credentials`);
        for (const w of rel(/Access-Control-Allow-Origin['"]?\s*,\s*(req\.headers\.origin|request\.headers\.get\(\s*['"]origin['"]\)|origin)\s*\)/)) if (!/allowed|whitelist|allowlist|includes\(\s*origin/i.test(c)) fails.push(`${w}: Allow-Origin copied from the request with credentials`);
        for (const w of rel(/origin\s*:\s*['"]\*['"]|Access-Control-Allow-Origin['"]?\s*[,:]\s*['"]\*['"]/)) warns.push(`${w}: Allow-Origin * together with credentials`);
      }
      if (fails.length) return { status: 'fail', detail: `${fails.length} CORS setting(s) let any website send requests with your users' cookies and read the answers.`, fix: `Replace the origin setting at ${fails[0].split(': ')[0]} with a list of your own domains.`, evidence: [...fails, ...warns] };
      if (warns.length) return { status: 'warn', detail: 'CORS allows any origin and also allows credentials. Browsers refuse this pair, so the setting is broken, and a later "fix" often reflects every origin.', fix: `List your own domains as the allowed origins at ${warns[0].split(': ')[0]}.`, evidence: warns };
      return pass('No CORS setting allows every origin with credentials.');
    },
  },
  {
    id: 'code-websocket-origin',
    area: 'Security',
    title: 'WebSocket servers check the Origin and the user',
    fix: 'Check the Origin header and the user\'s session when a WebSocket connects (verifyClient or the upgrade handler for ws, io.use() middleware and a cors origin list for socket.io).',
    rules: sec('A01:2025; A07:2025'),
    run: (ev) => {
      const found = [];
      for (const f of serverFiles(ev)) {
        const c = code(ev, f);
        if (/new\s+(WebSocketServer|WebSocket\.Server)\s*\(/.test(c) && !/verifyClient|headers\.origin|req\.headers\[['"]origin|on\(\s*['"]upgrade['"]/.test(c) && !AUTH.test(c)) found.push(`${f}: ws server with no Origin or auth check`);
        if (/new\s+Server\s*\(|socketIo\(|require\(['"]socket\.io['"]\)\(/.test(c) && /socket\.io/.test(c)) {
          if (/origin\s*:\s*['"]\*['"]|origin\s*:\s*true/.test(c) && !/io\.use\(|handshake\.auth|allowRequest/.test(c)) found.push(`${f}: socket.io accepts any origin with no auth middleware`);
        }
      }
      if (!found.length) return pass('No WebSocket server without an Origin or login check found.');
      return { status: 'warn', detail: `${found.length} WebSocket server(s) accept connections from any site without checking who is connecting, so another site can open a socket with your user's cookies.`, fix: `Add an Origin allow-list and a session check on connect in ${list(found.map((x) => x.split(':')[0]), 3)}.`, evidence: found };
    },
  },

  // ======================= SSRF, uploads and webhooks
  {
    id: 'code-ssrf',
    area: 'Security',
    title: 'Server fetches of user-supplied URLs block internal addresses',
    fix: 'Before fetching a URL from a user, allow only http and https, resolve the host and refuse private, loopback, link-local and metadata addresses (169.254.169.254), and turn off redirects or re-check each hop. Libraries such as request-filtering-agent do this.',
    rules: sec('A01:2025 (SSRF); API7:2023'),
    run: (ev) => {
      const found = [];
      const GUARD = /isPrivate|private_?ip|privateIp|ipaddr|is-ip|ssrf|request-filtering-agent|ssrf-req-filter|allowedHosts|allowlist|whitelist|ALLOWED_(HOSTS|DOMAINS)|blockedHosts|169\.254|isAllowedUrl|validateUrl/i;
      for (const f of serverFiles(ev)) {
        const c = code(ev, f);
        if (GUARD.test(c)) continue;
        const tainted = new Set([...c.matchAll(/(?:const|let|var)\s+(?:\{\s*([\w\s,]+)\s*\}|(\w+))\s*=\s*(?:await\s+)?(?:req\.body|req\.query|body|await\s+req(?:uest)?\.json\(\)|[\w.]*searchParams\.get\([^)]*\))/g)].flatMap((m) => (m[1] ?? m[2]).split(',').map((s) => s.trim().split(/\s*:\s*/).pop())));
        for (const h of hits(ev, f, /\b(fetch|axios\.(?:get|post|request)|axios|got|got\.(?:get|post)|ky|request|needle|superagent\.get|http\.get|https\.get|page\.goto|puppeteer\.\w+\.goto)\s*\(\s*([^,)]+)/)) {
          const arg = h.m[2].trim();
          const direct = /^(req\.(body|query|params)\.\w+|body\.\w+|searchParams\.get\(|url\b|imageUrl|link|target|src|webhookUrl|callbackUrl|feedUrl)/.test(arg);
          const viaVar = [...tainted].some((t) => t && new RegExp(`^\`?[^\`]*\\$?\\{?\\b${t}\\b`).test(arg) && /url|link|src|href|target|endpoint|site|domain|uri|feed|image/i.test(t));
          if ((direct && (REQ.test(c))) || viaVar) found.push(`${at(h)}: ${h.m[1]} on ${arg.slice(0, 40)}`);
        }
      }
      if (!found.length) return pass('No server fetch of a request-supplied URL without an address check found.');
      return { status: 'warn', detail: `${found.length} server request(s) fetch a URL the user supplies with no check on the address. An attacker can make your server read internal services or the cloud metadata address, which hands out credentials.`, fix: `Validate the URL at ${found[0].split(': ')[0]}: https only, resolve the host, refuse private and metadata IPs, and follow no redirects.`, evidence: found };
    },
  },
  {
    id: 'code-upload-types',
    area: 'Security',
    title: 'Uploads check the real file type and do not accept SVG or HTML unsanitized',
    fix: 'Check the file\'s first bytes on the server (the file-type package), not its name or the browser\'s MIME type. Reject SVG and HTML, or sanitize SVG and serve uploads from a separate domain or with Content-Disposition: attachment.',
    rules: sec('A06:2025; A05:2025; CWE-434'),
    run: (ev) => {
      const found = [];
      const uploadFiles = src(ev).filter((f) => /multer|formidable|busboy|upload|createPresignedPost|getSignedUrl|storage\.from\(|uploadBytes|formData\.get\(/i.test(code(ev, f)));
      for (const f of uploadFiles) {
        const c = code(ev, f);
        if (!/svg-sanitizer|DOMPurify|sanitizeSvg|isomorphic-dompurify/.test(c)) for (const h of hits(ev, f, /['"`](image\/svg\+xml|text\/html)['"`]|['"`]\.?svg['"`]\s*[,\]]/)) found.push(`${at(h)}: upload accepts ${h.m[1] ?? 'SVG'}`);
        if (/fileFilter/.test(c) && /extname\(\s*file\.originalname|originalname\.(endsWith|match|split)|file\.mimetype/.test(c) && !/file-type|fileTypeFromBuffer|magic|mmmagic|fileTypeFromFile/.test(c)) found.push(`${f}: upload type checked by name or browser-sent MIME type only`);
      }
      if (!uploadFiles.length) return pass('No server upload code found.');
      if (!found.length) return pass('Upload code does not accept SVG or HTML and does not rely on the file name alone.');
      return { status: 'warn', detail: `${found.length} upload path(s) accept files whose type is only claimed, or accept SVG or HTML, which can carry script that runs on your domain.`, fix: `Check file bytes with the file-type package and drop SVG and HTML at ${found[0].split(': ')[0]}.`, evidence: found };
    },
  },
  {
    id: 'code-public-cloud-buckets',
    area: 'Security',
    title: 'Cloud storage buckets are not public by policy',
    fix: 'Keep S3, Google Cloud Storage and Azure containers private, leave S3 Block Public Access on, and serve files through signed URLs or a CDN with origin access control.',
    rules: sec('A01:2025; A02:2025'),
    run: (ev) => {
      const files = ev.files.filter((f) => /\.(json|ya?ml|[cm]?[jt]s|toml)$/.test(f) && !NOT_APP.test(f) && !/package(-lock)?\.json$|tsconfig/.test(f));
      const found = [];
      for (const f of files) {
        const raw = /\.[cm]?[jt]s$/.test(f) ? code(ev, f) : ev.read(f);
        for (const m of raw.matchAll(/["']?Principal["']?\s*:\s*(["']\*["']|\{\s*["']?AWS["']?\s*:\s*["']\*["']\s*\})|["']?(ACL|acl)["']?\s*:\s*["'](public-read|public-read-write)["']|BlockPublic(Acls|Policy)["']?\s*:\s*false|blockPublicAccess\s*:\s*(s3\.)?BlockPublicAccess\.NONE|publicReadAccess\s*:\s*true|["']allUsers["']|PublicAccess\s*[:=]\s*["']?(Blob|Container)/g)) {
          if (/Principal/.test(m[0]) && !/s3:GetObject|s3:\*|s3:PutObject|s3:ListBucket/.test(raw)) continue;
          found.push(`${f}:${lineOf(raw, m.index)}: ${m[0].replace(/\s+/g, ' ').slice(0, 50)}`);
        }
      }
      if (!found.length) return pass('No public bucket policy, public ACL or disabled Block Public Access found in the code.');
      return { status: 'warn', detail: `${found.length} storage setting(s) make a bucket or its files public. Anyone who guesses or finds a file name can download it.`, fix: `Remove the public setting at ${found[0].split(': ')[0]} unless the bucket holds only public assets, and serve private files through signed URLs.`, evidence: found };
    },
  },
  {
    id: 'code-presigned-urls',
    area: 'Security',
    title: 'Signed file URLs expire within an hour',
    fix: 'Give signed download and upload URLs a short life (expiresIn of 3600 seconds or less), and pin the content type and size on upload URLs.',
    rules: sec('A01:2025; API4:2023'),
    run: (ev) => {
      const found = [];
      for (const f of src(ev)) {
        const c = code(ev, f);
        for (const h of hits(ev, f, /getSignedUrl\(|createSignedUrl\(|createSignedUrls\(|getSignedUrlPromise\(|generate_presigned_url\(|\.getSignedUrl\(\s*\{/)) {
          const args = argsAt(c, h);
          const m = args.match(/expiresIn\s*:\s*([\d_*\s]+)|expires\s*:\s*([\d_*\s]+)|,\s*([\d_*\s]+)\s*(,|$)/);
          const raw = (m?.[1] ?? m?.[2] ?? m?.[3] ?? '').replace(/_/g, '');
          const secs = raw && /^[\d*\s]+$/.test(raw) ? raw.split('*').map((x) => Number(x.trim())).reduce((a, b) => a * b, 1) : null;
          if (secs && secs > 3600) found.push(`${at(h)}: signed URL valid for ${secs >= 86400 ? `${Math.round(secs / 86400)} day(s)` : `${Math.round(secs / 3600)} hour(s)`}`);
        }
      }
      if (!found.length) return pass('No signed file URL valid for more than an hour found.');
      return { status: 'warn', detail: `${found.length} signed URL(s) stay valid for more than an hour. A link that is forwarded, logged or cached keeps working for that long.`, fix: `Lower the expiry at ${found[0].split(': ')[0]} to 3600 seconds or less and create a fresh link when needed.`, evidence: found };
    },
  },
  {
    id: 'code-webhook-signature',
    area: 'Money leaks',
    title: 'Payment and auth webhooks verify the sender\'s signature',
    fix: 'Verify each webhook before acting on it: stripe.webhooks.constructEvent(rawBody, signature, secret) for Stripe, the svix Webhook.verify for Clerk and Resend, or the provider\'s HMAC check. Read the raw body (await req.text(), express.raw) because parsed JSON breaks the signature.',
    rules: [...sec('A08:2025 Software or Data Integrity Failures; API10:2023'), { region: 'US', law: 'PCI DSS v4.0 (secure payment processing)', cite: 'Req. 6.2.4' }],
    run: (ev) => {
      const VERIFY = /constructEvent(Async)?\s*\(|webhooks\.(verify|unwrap)|new\s+Webhook\(|wh\.verify\(|svix|verifyWebhook|verifySignature|validateWebhook|createHmac|timingSafeEqual|verifyHeader|validateRequest\(|Webhooks\.verify|crypto\.subtle\.verify|verify_webhook|paddle\.webhooks\.unmarshal|lemonsqueezy/i;
      const hooks = serverFiles(ev).filter((f) => /webhook/i.test(f) || /\b(app|router)\.post\(\s*['"`][^'"`]*webhook/i.test(code(ev, f)) || /checkout\.session\.completed|invoice\.(paid|payment_succeeded)|customer\.subscription\.|user\.created|payment_intent\.succeeded/.test(code(ev, f)));
      if (!hooks.length) return pass('No webhook handler found.');
      const open = hooks.filter((f) => !VERIFY.test(code(ev, f)) && !checksSharedSecret(ev, f));
      const stripe = open.filter((f) => /stripe|checkout\.session|payment_intent|invoice\./i.test(code(ev, f)));
      const rawBroken = [];
      for (const f of hooks.filter((p) => /constructEvent/.test(code(ev, p)))) {
        const c = code(ev, f);
        if (/constructEvent(Async)?\(\s*(JSON\.stringify|await\s+req\.json\(\)|req\.body\s*,)/.test(c) && !/express\.raw|bodyParser\.raw|rawBody|buffer\(|req\.text\(\)|request\.text\(\)/.test(c + serverFiles(ev).map((x) => code(ev, x)).join('\n'))) rawBroken.push(`${f}: signature checked against parsed JSON, which never matches`);
      }
      if (stripe.length) return { status: 'fail', detail: `${stripe.length} Stripe webhook handler(s) act on events without checking Stripe's signature. Anyone can post a fake "payment succeeded" event and get the product free.`, fix: `In ${list(stripe, 3)}, read the raw body and call stripe.webhooks.constructEvent(body, req.headers['stripe-signature'], process.env.STRIPE_WEBHOOK_SECRET) before anything else.`, evidence: stripe.map((f) => `no signature check in ${f}`) };
      if (open.length || rawBroken.length) return { status: 'warn', detail: `${open.length + rawBroken.length} webhook handler(s) do not verify the sender, or verify against the parsed body.`, fix: `Verify the provider's signature on the raw body in ${list([...open, ...rawBroken.map((x) => x.split(':')[0])], 3)}.`, evidence: [...open.map((f) => `no signature check in ${f}`), ...rawBroken] };
      return pass(`${hooks.length} webhook handler(s) found; each verifies a signature.`);
    },
  },
  {
    id: 'code-webhook-replay',
    area: 'Money leaks',
    title: 'Webhook handlers ignore events they have already processed',
    fix: 'Store each event.id in a processed_events table with a unique key and skip events already in it, or make every write an upsert keyed on the Stripe object id, because providers resend events.',
    rules: wallet('A06:2025 Insecure Design'),
    run: (ev) => {
      const hooks = serverFiles(ev).filter((f) => /constructEvent|webhooks\.verify|new\s+Webhook\(/.test(code(ev, f)));
      if (!hooks.length) return pass('No verified webhook handler found.');
      const CREDIT = /credits?\s*[:+]|balance\s*[:+]|increment|\.insert\(|\.create\(|addCredits|grant|sendEmail|emails\.send|\.add\(/i;
      const open = hooks.filter((f) => { const c = code(ev, f); return CREDIT.test(c) && !/event\.id|evt\.id|processed_?events|webhook_?events|idempoten|upsert|onConflict|ON CONFLICT|unique/i.test(c); });
      if (!open.length) return pass(`${hooks.length} webhook handler(s) record event ids or use upserts.`);
      return { status: 'warn', detail: `${open.length} webhook handler(s) add credits, rows or emails without remembering which events they handled. Providers resend events, so a customer can be credited twice.`, fix: `Save event.id with a unique constraint in ${list(open, 3)} and return 200 early when it is already saved.`, evidence: open.map((f) => `no event id check in ${f}`) };
    },
  },

  // ======================= Payments and business logic
  {
    id: 'code-client-prices',
    area: 'Money leaks',
    title: 'Prices and amounts come from the server, not the request',
    fix: 'Send only product or price ids from the browser. Look up the amount on the server (your database or a Stripe Price id) and pass that to Stripe.',
    rules: [...wallet('A06:2025 Insecure Design; API6:2023'), { region: 'US', law: 'PCI DSS v4.0 (secure payment processing)', cite: 'Req. 6.2.4' }],
    run: (ev) => {
      const fails = [];
      const warns = [];
      for (const f of serverFiles(ev).filter((p) => /paymentIntents\.create|checkout\.sessions\.create|charges\.create|invoiceItems\.create|prices\.create|createOrder|orders\.create/.test(code(ev, p)))) {
        const c = code(ev, f);
        const fromBody = new Set([...c.matchAll(/(?:const|let|var)\s+\{([^}]+)\}\s*=\s*(?:await\s+)?(?:req\.body|body|await\s+req(?:uest)?\.json\(\)|req\.query|input|data)(?!\w)/g)].flatMap((m) => m[1].split(',').map((s) => s.trim().split(/\s*[:=]\s*/)[0])));
        for (const h of hits(ev, f, /\b(amount|unit_amount|unit_amount_decimal|price|total|value)\s*:\s*([^,}\n]+)/)) {
          const v = h.m[2].trim();
          if (/\b(req\.body|req\.query|body|input|data)\.\w*(amount|price|total|cost|value)/i.test(v)) fails.push(`${at(h)}: ${h.m[1]} taken from the request (${v.slice(0, 40)})`);
          else if (/(Math\.round|Number|parseInt|parseFloat)?\(?\s*(\w+)/.test(v) && fromBody.has(v.replace(/^(Math\.round|Number|parseInt|parseFloat)\(\s*|\s*\*\s*100\)?|\)$/g, '').trim())) fails.push(`${at(h)}: ${h.m[1]} uses "${v.slice(0, 30)}" read from the request body`);
          else if (/\b(item|i|product|line|cartItem|p)\.(price|amount|unit_amount)\b/.test(v) && /(items|cart|lineItems|products)\b/.test([...fromBody].join(' ') + c.match(/(req\.body|body)\.(items|cart|lineItems|products)/)?.[0])) warns.push(`${at(h)}: ${h.m[1]} from ${v.slice(0, 30)}, which may come from the browser's cart`);
        }
      }
      if (fails.length) return { status: 'fail', detail: `${fails.length} payment(s) take the amount from the request, so a buyer can edit it and pay one cent.`, fix: `At ${list(fails.map((x) => x.split(': ')[0]), 3)}, accept a product id from the browser and look the price up on the server or use a Stripe Price id.`, evidence: [...fails, ...warns] };
      if (warns.length) return { status: 'warn', detail: `${warns.length} payment line(s) use prices from a cart that may come from the browser.`, fix: 'Rebuild the cart on the server from product ids and your own price list before creating the payment.', evidence: warns };
      return pass('No payment amount taken from the request found.');
    },
  },
  {
    id: 'code-success-page-fulfilment',
    area: 'Money leaks',
    title: 'Purchases are fulfilled from the verified webhook, not the success page',
    fix: 'Grant the plan or credits in the signed checkout.session.completed webhook. If the success page must update access, retrieve the session from Stripe on the server and check payment_status === \'paid\' first.',
    rules: wallet('A06:2025 Insecure Design'),
    run: (ev) => {
      const pages = src(ev).filter((f) => /success|thank-?you|payment-complete|checkout\/complete/i.test(f));
      const found = pages.filter((f) => { const c = code(ev, f); return /(plan|credits?|is_?pro|is_?premium|subscription|tier|paid)\s*:/.test(c) && /\.(update|upsert|insert|set|updateDoc|setDoc)\(/.test(c) && !/sessions\.retrieve|payment_status|retrieve\(/.test(c); });
      if (!pages.length) return pass('No payment success page found.');
      if (!found.length) return pass('Success pages do not grant plans or credits, or check the payment with Stripe first.');
      return { status: 'fail', detail: `${found.length} success page(s) grant a plan or credits without checking the payment with Stripe. Anyone can open the success URL and upgrade for free.`, fix: `Move fulfilment to the webhook, or in ${list(found, 3)} call stripe.checkout.sessions.retrieve(session_id) and check payment_status before writing.`, evidence: found.map((f) => `grants access in ${f}`) };
    },
  },
  {
    id: 'code-stripe-idempotency',
    area: 'Money leaks',
    title: 'Charges, refunds and payouts are sent with an idempotency key',
    fix: 'Pass { idempotencyKey } (for example the order id) as the second argument to Stripe calls that move money, so a retried request cannot charge, refund or pay out twice.',
    rules: wallet('A06:2025 Insecure Design'),
    run: (ev) => {
      const found = [];
      for (const f of serverFiles(ev)) {
        const c = code(ev, f);
        for (const h of hits(ev, f, /\.(charges|refunds|transfers|payouts)\.create\s*\(/)) {
          const after = c.slice(h.index, h.index + 1500);
          if (!/idempotencyKey|idempotency_key|Idempotency-Key/.test(after)) found.push(`${at(h)}: ${h.m[1]}.create with no idempotency key`);
        }
      }
      if (!found.length) return pass('No Stripe charge, refund, transfer or payout call without an idempotency key.');
      return { status: 'warn', detail: `${found.length} Stripe call(s) that move money have no idempotency key, so a network retry or double click can move it twice.`, fix: `Add { idempotencyKey: <order or refund id> } at ${found[0].split(': ')[0]}.`, evidence: found };
    },
  },
  {
    id: 'code-card-testing',
    area: 'Money leaks',
    title: 'Custom payment routes are protected from card testing',
    fix: 'Require login, a CAPTCHA or a strict rate limit on routes that create PaymentIntents or SetupIntents, or use Stripe Checkout or Payment Links, which have bot protection built in. Turn on Stripe Radar rules for card testing.',
    rules: [...wallet('API6:2023 Unrestricted Access to Sensitive Business Flows'), { region: 'US', law: 'Card network fraud monitoring programs (Visa VAMP)', cite: 'Visa Acquirer Monitoring Program, 2025' }],
    run: (ev) => {
      const pay = routes(ev).filter((f) => /paymentIntents\.create|setupIntents\.create/.test(code(ev, f)));
      if (!pay.length) return pass('No custom PaymentIntent or SetupIntent route found.');
      const open = pay.filter((f) => !hasAuth(ev, f) && !hasRate(ev, f) && !CAPTCHA.test(code(ev, f)));
      if (!open.length) return pass(`${pay.length} payment route(s) found; each checks the user, a rate limit or a CAPTCHA.`);
      return { status: 'warn', detail: `${open.length} route(s) create payments for anyone with no login, CAPTCHA or rate limit. Fraudsters use such routes to test stolen cards, which brings fees, disputes and a frozen Stripe account.`, fix: `Add a CAPTCHA and a per-IP limit to ${list(open, 3)}, or switch to Stripe Checkout.`, evidence: open.map((f) => `open payment route ${f}`) };
    },
  },
  {
    id: 'code-balance-race',
    area: 'Money leaks',
    title: 'Credits and balances change in one atomic step',
    fix: 'Change credits in the database in one statement (update ... set credits = credits - 1 where id = $1 and credits > 0, a Postgres function called with rpc, Prisma { decrement: 1 }, or a transaction with a row lock), not by reading, subtracting in code and writing back.',
    rules: wallet('A06:2025; CWE-362'),
    run: (ev) => {
      const found = [];
      for (const f of serverFiles(ev)) {
        const c = code(ev, f);
        for (const h of hits(ev, f, /\b(credits|balance|tokens_?left|remaining|quota|uses)\s*:\s*[\w.?]+\.(credits|balance|tokens_?left|remaining|quota|uses)\s*[-+]\s*[\w.]+/)) {
          if (!/\$transaction|transaction\(|FOR UPDATE|\.rpc\(|decrement|increment|runTransaction|FieldValue\.increment|\$inc/.test(c)) found.push(`${at(h)}: ${h.m[0].slice(0, 60)}`);
        }
      }
      if (!found.length) return pass('No read-then-write change to credits or balances found.');
      return { status: 'warn', detail: `${found.length} place(s) read a balance, change it in code and write it back. Many requests sent at once all read the same balance, so users can spend credits they do not have.`, fix: `Use an atomic update at ${found[0].split(': ')[0]}, for example Prisma { credits: { decrement: 1 } } with a where credits > 0 condition, or a Postgres function.`, evidence: found };
    },
  },
  {
    id: 'code-coupon-limits',
    area: 'Money leaks',
    title: 'Coupons and promotion codes have a redemption limit',
    fix: 'Set max_redemptions (and expires_at) on every Stripe coupon and promotion code the code creates, and restrict first-purchase codes with restrictions.first_time_transaction.',
    rules: wallet('API6:2023'),
    run: (ev) => {
      const found = [];
      for (const f of serverFiles(ev)) {
        const c = code(ev, f);
        for (const h of hits(ev, f, /\.(coupons|promotionCodes)\.create\s*\(/)) if (!/max_redemptions|expires_at|redeem_by/.test(argsAt(c, h))) found.push(`${at(h)}: ${h.m[1]}.create with no redemption limit or expiry`);
      }
      if (!found.length) return pass('No coupon or promotion code created without a limit.');
      return { status: 'warn', detail: `${found.length} coupon(s) can be used without limit. Codes leak to deal sites within days.`, fix: `Add max_redemptions and an expiry at ${found[0].split(': ')[0]}.`, evidence: found };
    },
  },
  {
    id: 'code-iap-receipts',
    area: 'Money leaks',
    title: 'In-app purchases are confirmed on a server',
    fix: 'Validate purchases on a server (App Store Server API, Google Play Developer API purchases.products/subscriptions get) or use RevenueCat, and grant access from that result, not from the purchase callback on the phone.',
    rules: [...wallet('M3:2024, M7:2024'), { region: 'App Store', law: 'App Store Review Guidelines', cite: '3.1.1 (In-App Purchase)' }, { region: 'Google Play', law: 'Google Play Developer Policy', cite: 'Payments (verify purchases)' }],
    run: (ev) => {
      const iap = Object.keys(ev.deps).filter((d) => /^(react-native-iap|expo-iap|expo-in-app-purchases|in_app_purchase)$/.test(d));
      if (!iap.length) return pass(Object.keys(ev.deps).some((d) => /react-native-purchases/.test(d)) ? 'In-app purchases go through RevenueCat, which checks receipts on its servers.' : 'No direct in-app purchase library found.');
      const server = ev.textFiles.some((f) => /verifyReceipt|validateReceipt|api\.storekit\.itunes\.apple\.com|androidpublisher|purchases\.(products|subscriptions)|appstoreconnect|app-store-server-api|validatePurchase|verifyPurchase/i.test(ev.read(f)));
      if (server) return pass(`Purchases use ${list(iap)} and the code calls a receipt check.`);
      return { status: 'warn', detail: `The app sells through ${list(iap)} but no code checks receipts with Apple or Google. Modified apps can fake a successful purchase.`, fix: 'Send the purchase token to your server and check it with the App Store Server API or the Google Play Developer API before granting access, or use RevenueCat.' };
    },
  },

  // ======================= Supply chain and dependencies
  {
    id: 'code-vulnerable-deps',
    area: 'Security',
    title: 'No installed package has a well-known serious vulnerability',
    fix: 'Update each listed package to the fixed version or later, run npm audit (or OSV-Scanner) for the full list, and turn on Dependabot or Renovate.',
    rules: sec('A03:2025 Software Supply Chain Failures'),
    run: (ev) => {
      // A short list of widely exploited advisories, each with a source. It does not replace npm audit or OSV-Scanner.
      const ADVISORIES = [
        { name: 'next', ranges: [['15.0.0', '15.0.5'], ['15.1.0', '15.1.9'], ['15.2.0', '15.2.6'], ['15.3.0', '15.3.6'], ['15.4.0', '15.4.8'], ['15.5.0', '15.5.7'], ['16.0.0', '16.0.7']], severity: 'fail', what: 'remote code execution through React Server Components', src: 'CVE-2025-66478 / CVE-2025-55182' },
        { name: 'react-server-dom-webpack', ranges: [['19.0.0', '19.0.1'], ['19.1.0', '19.1.2'], ['19.2.0', '19.2.1']], severity: 'fail', what: 'remote code execution in React Server Components', src: 'CVE-2025-55182' },
        { name: 'react-server-dom-turbopack', ranges: [['19.0.0', '19.0.1'], ['19.1.0', '19.1.2'], ['19.2.0', '19.2.1']], severity: 'fail', what: 'remote code execution in React Server Components', src: 'CVE-2025-55182' },
        { name: 'react-server-dom-parcel', ranges: [['19.0.0', '19.0.1'], ['19.1.0', '19.1.2'], ['19.2.0', '19.2.1']], severity: 'fail', what: 'remote code execution in React Server Components', src: 'CVE-2025-55182' },
        { name: 'next', ranges: [['11.1.4', '12.3.5'], ['13.0.0', '13.5.9'], ['14.0.0', '14.2.25'], ['15.0.0', '15.2.3']], severity: 'warn', what: 'middleware can be skipped with the x-middleware-subrequest header (self-hosted apps)', src: 'CVE-2025-29927' },
        { name: 'vm2', ranges: [['0.0.0', '999.0.0']], severity: 'fail', what: 'sandbox escape with no fix; the project is discontinued', src: 'CVE-2023-37466' },
        { name: 'jsonwebtoken', ranges: [['0.0.0', '9.0.0']], severity: 'warn', what: 'weak key and algorithm handling', src: 'CVE-2022-23539 / CVE-2022-23540 / CVE-2022-23541' },
        { name: 'lodash', ranges: [['0.0.0', '4.17.21']], severity: 'warn', what: 'prototype pollution and command injection in template', src: 'CVE-2020-8203 / CVE-2021-23337' },
        { name: 'axios', ranges: [['1.0.0', '1.8.2'], ['0.0.0', '0.30.0']], severity: 'warn', what: 'requests can be sent to an attacker-chosen host (SSRF) and credentials leaked', src: 'CVE-2025-27152' },
        { name: 'xml2js', ranges: [['0.0.0', '0.5.0']], severity: 'warn', what: 'prototype pollution', src: 'CVE-2023-0842' },
        { name: 'node-fetch', ranges: [['0.0.0', '2.6.7'], ['3.0.0', '3.1.1']], severity: 'warn', what: 'cookies and auth headers forwarded to other hosts on redirect', src: 'CVE-2022-0235' },
        { name: 'ws', ranges: [['5.0.0', '5.2.4'], ['6.0.0', '6.2.3'], ['7.0.0', '7.5.10'], ['8.0.0', '8.17.1']], severity: 'warn', what: 'a request with many headers crashes the server', src: 'CVE-2024-37890' },
        { name: 'express', ranges: [['0.0.0', '4.20.0']], severity: 'warn', what: 'open redirect and script injection in res.redirect', src: 'CVE-2024-29041 / CVE-2024-43796' },
        { name: 'path-to-regexp', ranges: [['0.1.0', '0.1.12']], severity: 'warn', what: 'routes that hang on crafted URLs (ReDoS)', src: 'CVE-2024-45296 / CVE-2024-52798' },
        { name: 'cross-spawn', ranges: [['7.0.0', '7.0.5']], severity: 'warn', what: 'ReDoS', src: 'CVE-2024-21538' },
        { name: 'minimist', ranges: [['0.0.0', '1.2.6']], severity: 'warn', what: 'prototype pollution', src: 'CVE-2021-44906' },
        { name: 'semver', ranges: [['7.0.0', '7.5.2']], severity: 'warn', what: 'ReDoS', src: 'CVE-2022-25883' },
        { name: 'multer', ranges: [['0.0.0', '2.0.0']], severity: 'warn', what: 'crafted uploads crash the server', src: 'CVE-2025-47935 / CVE-2025-47944' },
        { name: 'form-data', ranges: [['0.0.0', '2.5.4'], ['3.0.0', '3.0.4'], ['4.0.0', '4.0.4']], severity: 'warn', what: 'predictable multipart boundary allows parameter injection', src: 'CVE-2025-7783' },
        { name: 'tar', ranges: [['0.0.0', '6.2.1']], severity: 'warn', what: 'crafted archives exhaust memory', src: 'CVE-2024-28863' },
      ];
      const found = [];
      for (const p of installed(ev)) {
        for (const a of ADVISORIES.filter((x) => x.name === p.name)) {
          if (a.ranges.some(([lo, hi]) => inRange(p.version, lo, hi))) found.push({ sev: p.dev ? 'warn' : a.severity, text: `${p.name}@${p.version}${p.dev ? ' (development only)' : ''}: ${a.what} (${a.src}, https://nvd.nist.gov/vuln/detail/${a.src.split(' ')[0]})` });
        }
      }
      if (!installed(ev).length) return pass('No package-lock.json or exact versions found, so installed versions cannot be read. See the lockfile check.');
      if (!found.length) return pass(`${installed(ev).length} installed package(s) checked against a short list of widely exploited advisories; none matched. Run npm audit for the full picture.`);
      const status = found.some((x) => x.sev === 'fail') ? 'fail' : 'warn';
      return { status, detail: `${found.length} installed package version(s) have a well-known, published vulnerability.`, fix: `Update ${list([...new Set(found.map((x) => x.text.split('@')[0]))], 4)} to a fixed version (npm install <name>@latest), then run npm audit for anything this short list does not cover.`, evidence: found.map((x) => x.text) };
    },
  },
  {
    id: 'code-known-vulns',
    area: 'Security',
    title: 'No installed package version is listed in the OSV vulnerability database',
    fix: 'Update each listed package to the version named after "fixed in", reinstall to refresh the lockfile, and rescan. Run "node scripts/update-osv.mjs" weekly so the local copy of the database stays current.',
    rules: sec('A03:2025 Software Supply Chain Failures'),
    run: (ev) => {
      const dir = ev.osvDir ?? OSV_DIR;
      const lock = ev.lock ?? [];
      if (!lock.length) return pass('No lockfile found, so installed versions cannot be read. See the lockfile check.');
      const ecos = [...new Set(lock.map((p) => p.ecosystem ?? 'npm'))];
      const loaded = Object.fromEntries(ecos.map((e) => [e, osvData(dir, e)]).filter(([, d]) => d));
      const missing = ecos.filter((e) => !loaded[e]);
      const update = `node scripts/update-osv.mjs ${missing.join(' ')}`.trim();
      if (!Object.keys(loaded).length) return { status: 'manual', detail: `The scan has no local copy of the OSV vulnerability database for ${list(ecos)}, so it could not look up the ${lock.length} installed package versions. Scans never download it themselves.`, fix: `Run "${update}" in the Launch Check folder (it downloads the database once), then rescan. Or run "npm audit" or OSV-Scanner in the project.` };
      const found = [];
      for (const p of lock) {
        const eco = p.ecosystem ?? 'npm';
        const advisories = loaded[eco]?.byName.get(eco === 'PyPI' ? pyName(p.name) : p.name) ?? [];
        for (const a of advisories) {
          if (!osvAffects(p.version, a)) continue;
          const serious = a.severity === 'MALICIOUS' || a.severity === 'CRITICAL' || a.severity === 'HIGH';
          const fixedIn = a.fixed.filter((v) => cmpVersion(v, p.version) > 0).sort(cmpVersion)[0];
          found.push({
            name: p.name,
            serious,
            fail: serious && !p.dev && !p.buildOnly,
            text: `${p.name}@${p.version}${eco === 'npm' ? '' : ` (${eco})`}${p.dev ? ', development only' : p.buildOnly ? ', build tools only' : ''}: ${a.severity === 'MALICIOUS' ? 'malware' : (a.severity ?? 'unrated').toLowerCase()}, ${a.summary || a.id} (${[a.id, ...a.aliases].join(', ')})${fixedIn ? `; fixed in ${fixedIn}` : '; no fixed version yet'}`,
          });
        }
      }
      const ages = Object.values(loaded).map((d) => Math.floor((Date.now() - Date.parse(d.data.fetchedAt)) / 864e5));
      const age = Math.max(...ages);
      const note = `${missing.length ? ` No local copy for ${list(missing)}; run "${update}" to add it.` : ''}${age > 30 ? ` The local copy is ${age} days old; run "node scripts/update-osv.mjs" to refresh it.` : ''}`;
      if (!found.length) {
        const checked = lock.filter((p) => loaded[p.ecosystem ?? 'npm']).length;
        if (age > 30 || missing.length) return { status: 'manual', detail: `${checked} installed package version(s) checked against the OSV database; none matched.${note}`, fix: `Run "${missing.length ? update : 'node scripts/update-osv.mjs'}" and rescan.` };
        return pass(`${checked} installed package version(s) checked against the OSV database (downloaded ${age} day(s) ago); none has a published advisory.`);
      }
      found.sort((a, b) => b.fail - a.fail);
      const names = [...new Set(found.map((x) => x.name))];
      return {
        status: found.some((x) => x.fail) ? 'fail' : 'warn',
        detail: `${found.length} published advisor${found.length === 1 ? 'y applies' : 'ies apply'} to ${names.length} installed package(s)${found.some((x) => x.fail) ? ', including high or critical ones in packages the app or server can load when it runs' : found.some((x) => x.serious) ? '. The high or critical ones are only in development or build tools, such as the Expo command line, which do not ship to users but do run on developer and build machines' : ''}.${note}`,
        fix: `Update ${list(names, 4)} to the "fixed in" version shown, reinstall, and rescan. Where no fix exists, replace the package.`,
        evidence: found.slice(0, 20).map((x) => x.text).concat(found.length > 20 ? [`and ${found.length - 20} more`] : []),
      };
    },
  },
  {
    id: 'code-compromised-packages',
    area: 'Security',
    title: 'No installed package version was hijacked to carry malware',
    fix: 'Remove the listed versions (pin a clean version and reinstall from a fresh lockfile), then rotate every secret that was on any machine or CI runner that installed them: npm, GitHub and cloud tokens and API keys.',
    rules: sec('A03:2025 Software Supply Chain Failures'),
    run: (ev) => {
      // Versions published by attackers after maintainer accounts were taken over. Sources: each project's advisory or GitHub's (GHSA) malware advisories.
      const BAD = {
        chalk: ['5.6.1'], debug: ['4.4.2'], 'ansi-styles': ['6.2.2'], 'strip-ansi': ['7.1.1'], 'color-convert': ['3.1.1'], 'color-name': ['2.0.1'], 'wrap-ansi': ['9.0.1'], 'ansi-regex': ['6.2.1'], 'supports-color': ['10.2.1'], 'chalk-template': ['1.1.1'], 'slice-ansi': ['7.1.1'], 'has-ansi': ['6.0.1'], 'simple-swizzle': ['0.2.3'], 'color-string': ['2.1.1'], 'error-ex': ['1.3.3'], 'is-arrayish': ['0.3.3'], backslash: ['0.2.1'], 'supports-hyperlinks': ['4.1.1'],
        '@ctrl/tinycolor': ['4.1.1', '4.1.2'],
        nx: ['20.9.0', '20.10.0', '20.11.0', '20.12.0', '21.5.0', '21.6.0', '21.7.0', '21.8.0'],
        'eslint-config-prettier': ['8.10.1', '9.1.1', '10.1.6', '10.1.7'], is: ['3.3.1', '5.0.0'],
        '@solana/web3.js': ['1.95.6', '1.95.7'], '@lottiefiles/lottie-player': ['2.0.5', '2.0.6', '2.0.7'], '@rspack/core': ['1.1.7'], '@rspack/cli': ['1.1.7'],
        'ua-parser-js': ['0.7.29', '0.8.0', '1.0.0'], coa: ['2.0.3', '2.0.4', '2.1.1', '2.1.3', '3.0.1', '3.1.3'], rc: ['1.2.9', '1.3.9', '2.3.9'],
        'event-stream': ['3.3.6'], 'flatmap-stream': ['0.1.1'], 'node-ipc': ['10.1.1', '10.1.2', '10.1.3'], colors: ['1.4.1', '1.4.2', '1.4.44-liberty-2'], faker: ['6.6.6'],
      };
      const lock = installed(ev);
      if (!lock.length) return pass('No package-lock.json or exact versions found, so installed versions cannot be read.');
      const found = lock.filter((p) => BAD[p.name]?.includes(p.version)).map((p) => `${p.name}@${p.version}${p.dev ? ' (development only, still runs on your machine and CI)' : ''}`);
      if (!found.length) return pass(`${lock.length} installed package(s) checked against known hijacked versions (2018 to 2025 incidents, including the September 2025 chalk/debug and Shai-Hulud attacks); none matched. The OSV malicious-package feed has the full list.`);
      return { status: 'fail', detail: `${found.length} installed package version(s) were published by attackers and carry malware that steals keys or crypto.`, fix: `Pin clean versions of ${list(found.map((x) => x.split('@').slice(0, -1).join('@') || x), 4)}, delete node_modules and reinstall, then rotate every token and key on machines and CI runners that installed them.`, evidence: found };
    },
  },
  {
    id: 'code-typosquats',
    area: 'Security',
    title: 'Dependency names are not one letter away from popular packages',
    fix: 'Check each listed name on npmjs.com. If it is a misspelling of a popular package (or a name an AI assistant made up), uninstall it, install the real package, and rotate any keys on machines that installed it.',
    rules: sec('A03:2025; LLM09:2025'),
    run: (ev) => {
      const TOP = ['react', 'react-dom', 'express', 'lodash', 'axios', 'next', 'openai', 'stripe', 'dotenv', 'mongoose', 'prisma', 'typescript', 'webpack', 'eslint', 'prettier', 'tailwindcss', 'firebase', 'jsonwebtoken', 'bcrypt', 'bcryptjs', 'nodemailer', 'chalk', 'commander', 'moment', 'dayjs', 'zod', 'uuid', 'cors', 'helmet', 'morgan', 'body-parser', 'cookie-parser', 'socket.io', 'redis', 'ioredis', 'sequelize', 'mysql2', 'sqlite3', 'puppeteer', 'playwright', 'vite', 'vitest', 'jest', 'mocha', 'electron', 'graphql', 'apollo-server', 'request', 'cheerio', 'multer', 'passport', 'sharp', 'twilio', 'resend', 'svelte', 'vue', 'nuxt', 'angular', 'expo', 'react-native', 'crypto-js', 'node-fetch', 'colors', 'discord.js', 'ethers', 'web3', 'anthropic', '@anthropic-ai/sdk', '@supabase/supabase-js', 'supabase', 'framer-motion', 'react-router-dom', 'react-hook-form', 'yup', 'formik', 'classnames', 'clsx', 'date-fns', 'nodemon', 'concurrently', 'cross-env', 'rimraf', 'esbuild', 'rollup', 'babel-core', 'core-js'];
      const REAL = new Set(['preact', 'nuxt', 'next', 'vite', 'yup', 'jest', 'react', 'redux', 'ws', 'got', 'pg', 'expo', 'vitest', 'request', 'requests', 'colors', 'color', 'chalk', 'moment', 'mocha', 'mongodb', 'redis', 'ioredis', 'uuid', 'uuidv4', 'cors', 'helmet', 'zod', 'nanoid', 'sass', 'less', 'jose', 'nest', 'ky', 'web3', 'ethers', 'esbuild', 'rollup', 'svelte', 'vue', 'clsx', 'swr', 'hono', 'react-dom', 'bcrypt', 'bcryptjs', 'cookie', 'cookies', 'dayjs', 'jsdom', 'jquery', 'pino', 'winston', 'sharp', 'shark', 'lodash', 'lodash-es', 'tsx', 'tsc', 'tsup', 'ts-node', 'yarn', 'npm', 'react-native', 'expo-router']);
      const dist = (a, b) => {
        if (Math.abs(a.length - b.length) > 1) return 9;
        const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
        for (let j = 1; j <= b.length; j++) d[0][j] = j;
        for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++) d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1), i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1] ? d[i - 2][j - 2] + 1 : 9);
        return d[a.length][b.length];
      };
      const found = [];
      for (const n of Object.keys(ev.deps)) {
        if (REAL.has(n) || TOP.includes(n) || n.length < 5 || n.startsWith('@types/')) continue;
        const near = TOP.find((t) => t.length >= 5 && dist(n, t) === 1);
        if (near && !(ev.deps[near])) found.push(`${n} is one letter from ${near}`);
      }
      if (!Object.keys(ev.deps).length) return pass('No package.json dependencies found.');
      if (!found.length) return pass(`${Object.keys(ev.deps).length} dependency name(s) checked; none is one letter away from a popular package.`);
      return { status: 'warn', detail: `${found.length} dependency name(s) are one letter away from a popular package, a common way to slip malware in, and a common AI-assistant mistake.`, fix: `Look up ${list(found.map((x) => x.split(' ')[0]), 4)} on npmjs.com and replace any misspelling with the real package.`, evidence: found };
    },
  },
  {
    id: 'code-install-scripts',
    area: 'Security',
    title: 'Packages that run code at install time are known and expected',
    fix: 'Review each listed package\'s install script on npmjs.com. Set ignore-scripts=true in .npmrc (or use pnpm, which asks before running them) and allow only the packages that need a build step.',
    rules: sec('A03:2025 Software Supply Chain Failures'),
    run: (ev) => {
      const lj = lockJson(ev);
      if (!lj?.packages) return pass('No package-lock.json with install-script data found.');
      if (/ignore-scripts\s*=\s*true/.test(ev.read('.npmrc'))) return pass('.npmrc sets ignore-scripts=true, so packages cannot run code at install.');
      const KNOWN = /^(@?esbuild|esbuild|sharp|@swc\/core|bcrypt|canvas|sqlite3|better-sqlite3|protobufjs|core-js|core-js-pure|fsevents|@parcel\/watcher|puppeteer|playwright|playwright-core|prisma|@prisma\/client|@prisma\/engines|husky|unrs-resolver|msw|cypress|electron|es5-ext|nodemon|@sentry\/cli|@sentry\/profiling-node|node-sass|sass-embedded|deasync|bufferutil|utf-8-validate|cpu-features|ssh2|argon2|re2|@biomejs\/biome|lefthook|simple-git-hooks|@tailwindcss\/oxide|lightningcss|@napi-rs\/\w+|@nestjs\/core|nx|turbo|@vercel\/speed-insights|@vercel\/analytics|styled-components|spawn-sync|dtrace-provider|grpc|@grpc\/grpc-js|leveldown|keytar|node-pty|@scarf\/scarf|unix-dgram|edgedriver|geckodriver|chromedriver|@datadog\/\w+|dd-trace|@contrast\/\w+|newrelic|aws-crt|@aws-crt\/\w+|@cloudflare\/workerd-\w+|workerd|fibers|iltorb|gifsicle|mozjpeg|optipng-bin|pngquant-bin|jpegtran-bin|cwebp-bin|@ffmpeg-installer\/\w+|ffmpeg-static|@expo\/\w+|expo-\w+|detox|@react-native\/\w+|react-native-\w+|yarn|pnpm|@bundled-es-modules\/\w+|@firebase\/\w+|protoc|@apollo\/\w+|@nx\/\w+|@swc\/\w+|@rollup\/\w+|@img\/\w+|ngrok|supabase)$/;
      const scripts = Object.entries(lj.packages).filter(([k, v]) => k.startsWith('node_modules/') && v.hasInstallScript).map(([k, v]) => ({ name: k.replace(/^.*node_modules\//, ''), version: v.version, dev: !!v.dev }));
      const unknown = scripts.filter((p) => !KNOWN.test(p.name));
      if (!scripts.length) return pass('No installed package runs an install script.');
      if (!unknown.length) return pass(`${scripts.length} package(s) run install scripts, all of them well-known build steps (${list(scripts.map((p) => p.name), 4)}).`);
      return { status: 'warn', detail: `${unknown.length} package(s) run their own code during npm install, with access to your files and keys. Most supply-chain attacks, including the 2025 Shai-Hulud worm, spread this way.`, fix: `Check why ${list(unknown.map((p) => p.name), 4)} need an install script, set ignore-scripts=true in .npmrc, and run only the scripts you approve (npm rebuild <name>).`, evidence: unknown.slice(0, 15).map((p) => `${p.name}@${p.version}${p.dev ? ' (dev)' : ''}`) };
    },
  },
  {
    id: 'code-lockfile',
    area: 'Security',
    title: 'Dependencies are locked to exact versions',
    fix: 'Commit the lockfile (package-lock.json, pnpm-lock.yaml, yarn.lock or bun.lock) and install with npm ci (or pnpm install --frozen-lockfile) in CI and deploys.',
    rules: sec('A03:2025; A08:2025'),
    run: (ev) => {
      if (!Object.keys(ev.deps).length) return pass('No package.json dependencies found.');
      const lockNames = ['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lockb', 'bun.lock', 'npm-shrinkwrap.json'];
      const has = lockNames.find((n) => ev.files.includes(n) || ev.read(n));
      const found = [];
      if (!has) found.push('No lockfile next to package.json, so every install can pull newer, unreviewed versions');
      if (has && ev.tracked && !ev.tracked.includes(has)) found.push(`${has} exists but is not committed to git`);
      for (const f of ev.files.filter((p) => /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/.test(p))) {
        const raw = ev.read(f);
        const m = raw.match(/run:\s*npm\s+(install|i)\b(?!\s+-g)/);
        if (m && has === 'package-lock.json') found.push(`${f}:${lineOf(raw, m.index)}: CI runs "npm ${m[1]}" instead of "npm ci"`);
      }
      if (!found.length) return pass(`${has} locks the dependency versions.`);
      return { status: 'warn', detail: found[0], fix: has ? 'Commit the lockfile and use "npm ci" in CI.' : 'Run npm install once to create package-lock.json and commit it.', evidence: found };
    },
  },
  {
    id: 'code-deprecated-packages',
    area: 'Security',
    title: 'Direct dependencies are not deprecated or abandoned',
    fix: 'Replace deprecated packages with their maintained successors (for example request with fetch or undici, node-sass with sass, crypto-js with the built-in crypto module, vm2 with isolated-vm).',
    rules: sec('A03:2025 Software Supply Chain Failures'),
    run: (ev) => {
      const KNOWN = { request: 'fetch or undici', 'request-promise': 'fetch or undici', 'node-sass': 'sass', 'crypto-js': 'the built-in crypto module', vm2: 'isolated-vm', 'express-graphql': 'graphql-http', 'apollo-server-express': '@apollo/server', 'apollo-server': '@apollo/server', 'react-scripts': 'Vite or Next.js', csurf: 'csrf-csrf', 'node-uuid': 'uuid', 'bcrypt-nodejs': 'bcrypt', '@supabase/auth-helpers-nextjs': '@supabase/ssr', 'next-auth': null, 'tslint': 'eslint', querystring: 'URLSearchParams', 'har-validator': null, mkdirp: null };
      const direct = Object.keys(ev.deps);
      if (!direct.length) return pass('No package.json dependencies found.');
      const lj = lockJson(ev)?.packages ?? {};
      const found = direct.filter((d) => KNOWN[d] || lj[`node_modules/${d}`]?.deprecated).map((d) => `${d}${KNOWN[d] ? `: use ${KNOWN[d]}` : `: ${String(lj[`node_modules/${d}`].deprecated).slice(0, 80)}`}`);
      if (!found.length) return pass(`${direct.length} direct dependencies checked; none is marked deprecated.`);
      return { status: 'warn', detail: `${found.length} direct dependenc${found.length === 1 ? 'y is' : 'ies are'} deprecated. Security flaws found in them will not be fixed.`, fix: `Replace ${list(found.map((x) => x.split(':')[0]), 4)} with the maintained alternative listed.`, evidence: found };
    },
  },
  {
    id: 'code-ai-supply-chain',
    area: 'Security',
    title: 'MCP servers and AI models are pinned and do not run remote code',
    fix: 'Pin MCP servers to an exact version (npx -y package@1.2.3) and prefer ones from publishers you trust. Load models without trust_remote_code, and prefer safetensors over pickle files.',
    rules: sec('LLM03:2025 Supply Chain; A03:2025'),
    run: (ev) => {
      const found = [];
      for (const f of ev.files.filter((p) => /(^|\/)(\.mcp\.json|mcp\.json|\.cursor\/mcp\.json|\.vscode\/mcp\.json|claude_desktop_config\.json|\.windsurf\/mcp\.json)$/.test(p))) {
        let cfg = null;
        try { cfg = JSON.parse(ev.read(f)); } catch { continue; }
        for (const [name, s] of Object.entries(cfg?.mcpServers ?? cfg?.servers ?? {})) {
          if (!/^(npx|bunx|pnpm|uvx)$/.test(s?.command ?? '')) continue;
          const pkg = (s.args ?? []).find((a) => !String(a).startsWith('-') && !/^dlx$/.test(a));
          if (pkg && !/@\d+\.\d+/.test(String(pkg).replace(/^@[^/]+\//, '')) && !/==\d/.test(pkg)) found.push(`${f}: MCP server "${name}" runs ${pkg} at whatever version is newest`);
        }
      }
      for (const h of allHits(ev, /trust_remote_code\s*[:=]\s*(true|True)|trustRemoteCode\s*:\s*true/)) found.push(`${at(h)}: model loading runs code from the model repository`);
      if (!found.length) return pass('No unpinned MCP server or model loaded with remote code found.');
      return { status: 'warn', detail: `${found.length} AI tool or model setting(s) run code that can change without notice. A taken-over package or model repository runs on your machine with your keys.`, fix: `Pin an exact version at ${found[0].split(': ')[0]}.`, evidence: found };
    },
  },

  // ======================= Live-site exposure, seen from the code
  {
    id: 'code-source-maps',
    area: 'Security',
    title: 'Production builds do not publish source maps',
    fix: 'Turn off public source maps (productionBrowserSourceMaps: false in Next.js, build.sourcemap: false or \'hidden\' in Vite) and upload them to your error tracker instead.',
    rules: sec('A02:2025 Security Misconfiguration'),
    run: (ev) => {
      const found = [];
      for (const f of ev.files.filter((p) => /(^|\/)(next|vite|webpack|nuxt|astro|svelte)\.config\.[cm]?[jt]s$/.test(p))) {
        for (const h of hits(ev, f, /productionBrowserSourceMaps\s*:\s*true|sourcemap\s*:\s*(true|['"]inline['"])|devtool\s*:\s*['"](source-map|inline-source-map|eval-source-map)['"]/)) {
          if (!/NODE_ENV|mode\s*===|isDev|development/.test(code(ev, f).slice(Math.max(0, h.index - 150), h.index + 80))) found.push(`${at(h)}: ${h.m[0]}`);
        }
      }
      if (!found.length) return pass('No build config publishes source maps in production.');
      return { status: 'warn', detail: 'The production build publishes source maps, which hand anyone your original source code, comments and any hidden routes.', fix: `Remove or set to 'hidden' the setting at ${found[0].split(': ')[0]}.`, evidence: found };
    },
  },
  {
    id: 'code-debug-mode',
    area: 'Security',
    title: 'Production settings do not turn on debug mode',
    fix: 'Set DEBUG and APP_DEBUG to false in production settings and turn on detailed error pages only in development.',
    rules: sec('A02:2025; A10:2025'),
    run: (ev) => {
      const found = [];
      for (const f of ev.files.filter((p) => /(^|\/)(\.env\.production[^/]*|\.env\.prod[^/]*|app\.yaml|production\.(json|ya?ml)|fly\.toml|render\.yaml)$/.test(p))) {
        const raw = ev.read(f);
        for (const m of raw.matchAll(/^\s*(DEBUG|APP_DEBUG|FLASK_DEBUG|DJANGO_DEBUG|NEXT_PUBLIC_DEBUG)\s*[=:]\s*["']?(true|1|on|yes)\b/gim)) found.push(`${f}:${lineOf(raw, m.index)}: ${m[1]} is on`);
      }
      for (const h of allHits(ev, /app\.use\(\s*errorhandler\(\)\s*\)/, serverFiles(ev))) if (!/NODE_ENV|development/.test(code(ev, h.file).slice(Math.max(0, h.index - 150), h.index))) found.push(`${at(h)}: errorhandler() shows stack traces in every environment`);
      if (!found.length) return pass('No debug switch turned on in production settings.');
      return { status: 'warn', detail: `${found.length} production setting(s) turn on debug output, which can show code, settings and secrets to visitors.`, fix: `Turn the setting at ${found[0].split(': ')[0]} off for production.`, evidence: found };
    },
  },
  {
    id: 'code-error-details',
    area: 'Security',
    title: 'Error responses do not send stack traces to users',
    fix: 'Log the full error on the server and send users a short message with an id ("Something went wrong, reference abc123").',
    rules: sec('A10:2025 Mishandling of Exceptional Conditions; A02:2025'),
    run: (ev) => {
      const found = allHits(ev, /(json|send|Response)\s*\(\s*\{?[^)]{0,80}\b(err|error|e|ex|exception)\.stack\b/, serverFiles(ev)).map((h) => `${at(h)}: response includes ${h.m[2]}.stack`);
      if (!found.length) return pass('No response sends an error stack trace.');
      return { status: 'warn', detail: `${found.length} response(s) send the error's stack trace, which shows file paths, library versions and code to attackers.`, fix: `Send a generic message at ${found[0].split(': ')[0]} and log the stack on the server.`, evidence: found };
    },
  },
  {
    id: 'code-fail-open',
    area: 'Security',
    title: 'Auth and payment checks deny access when they fail',
    fix: 'When a login, permission, signature or payment check throws, return 401, 403 or 400. Never call next(), return true or continue from the catch block.',
    rules: sec('A10:2025 Mishandling of Exceptional Conditions'),
    run: (ev) => {
      const found = [];
      for (const f of serverFiles(ev).concat(middlewareFiles(ev))) {
        const c = code(ev, f);
        if (!/auth|verify|token|session|permission|role|signature|payment|jwt/i.test(c)) continue;
        for (const h of hits(ev, f, /catch\s*(\(\s*\w*\s*\))?\s*\{/)) {
          const body = balanced(c, c.indexOf('{', h.index)).replace(/console\.\w+\([^)]*\);?|logger\.\w+\([^)]*\);?/g, '').trim();
          const tryBody = c.slice(Math.max(0, h.index - 600), h.index);
          // In a helper that answers "must we block?", returning true from the catch denies access.
          const fn = [...c.slice(0, h.index).matchAll(/function\s+(\w+)|(\w+)\s*=\s*(?:async\s*)?(?:\([^)]*\)|\w+)\s*=>/g)].pop();
          if (/need|require|block|deny|reject|forbid|must|lock|missing|invalid|expired|unauthori|stepup|step_up/i.test(fn?.[1] ?? fn?.[2] ?? '') && /true/.test(body)) continue;
          if (/^(return\s+)?(next\(\)|true|NextResponse\.next\(\)|\{\s*(valid|ok|authorized|allowed)\s*:\s*true\s*\})\s*;?$/.test(body) && /verify|auth|token|session|permission|signature|jwt/i.test(tryBody)) found.push(`${at(h)}: the catch block lets the request through`);
        }
      }
      if (!found.length) return pass('No auth or payment check that lets requests through when it fails.');
      return { status: 'warn', detail: `${found.length} security check(s) allow the request when they throw, so a malformed token or a provider outage turns the check off.`, fix: `Return 401 or 403 from the catch block at ${found[0].split(': ')[0]}.`, evidence: found };
    },
  },

  // ======================= AI and LLM features
  {
    id: 'code-prompt-injection',
    area: 'AI',
    title: 'User or fetched text is kept out of system prompts when the model has tools',
    fix: 'Keep the system prompt fixed. Pass user and fetched text as a user message marked as data, give the model only the tools the task needs, check every tool argument against an allow-list, and ask the user to confirm actions.',
    rules: sec('LLM01:2025 Prompt Injection'),
    run: (ev) => {
      const found = [];
      for (const f of aiFiles(ev)) {
        const c = code(ev, f);
        const tools = /\btools\s*[:,}]|tool_choice|functions\s*:|\btool\(\s*\{|tool_use|\.bindTools\(|createReactAgent|AgentExecutor/.test(c);
        if (!tools) continue;
        for (const h of hits(ev, f, /role\s*:\s*['"](system|developer)['"]\s*,\s*content\s*:\s*(`[^`]*\$\{[^`]*`|['"][^'"]*['"]\s*\+\s*\w+)|\b(system|instructions)\s*:\s*(`[^`]*\$\{[^`]*`|['"][^'"]*['"]\s*\+\s*\w+)/)) {
          const inner = h.m[0];
          const expr = [...inner.matchAll(/\$\{([^}]*)\}/g)].map((m) => m[1]).join(' ') + (inner.match(/\+\s*(\w+)/)?.[1] ?? '');
          if (/^\s*[A-Z][A-Z0-9_]*\s*$/.test(expr) || /^\s*(new Date\(\)[\w.()]*|date|today|now|locale|lang|language|appName|model)\s*$/i.test(expr)) continue;
          if (REQ_ID.test(expr) || /message|input|query|question|content|text|html|page|document|doc|email|body|userName|name|bio|search|results?|context|fetched|scraped/i.test(expr)) found.push(`${at(h)}: system prompt includes \${${expr.trim().slice(0, 30)}} and the model has tools`);
        }
      }
      if (!aiFiles(ev).length) return pass('No AI model calls found.');
      if (!found.length) return pass('No system prompt that mixes in user or fetched text while tools are available.');
      return { status: 'warn', detail: `${found.length} system prompt(s) mix in text a user or web page controls, and the model can call tools. That text can rewrite the instructions and make the model use the tools for an attacker.`, fix: `At ${found[0].split(': ')[0]}, move the variable into a user message, wrap it as quoted data, and check tool arguments on the server.`, evidence: found };
    },
  },
  {
    id: 'code-ai-tool-actions',
    area: 'AI',
    title: 'AI tools that delete, send or pay ask a person first',
    fix: 'For tools that delete data, send messages or move money, require the user to confirm (AI SDK needsApproval, or a confirm step in your UI), and run them with the user\'s own permissions, not a service or admin key.',
    rules: sec('LLM06:2025 Excessive Agency'),
    run: (ev) => {
      const found = [];
      const RISKY = /^(delete|remove|drop|destroy|send|email|sms|text|post|publish|transfer|pay|refund|charge|purchase|buy|cancel|update_?user|update_?role|grant|execute|run_?sql|run_?query|sql|shell|exec|write_?file|create_?payment)/i;
      for (const f of aiFiles(ev)) {
        const c = code(ev, f);
        const names = [
          ...[...c.matchAll(/\b(\w+)\s*:\s*tool\(\s*\{/g)].map((m) => m[1]),
          ...[...c.matchAll(/(?:type\s*:\s*['"]function['"][\s\S]{0,80}?)?name\s*:\s*['"](\w+)['"][\s\S]{0,300}?(?:parameters|input_schema|inputSchema)\s*:/g)].map((m) => m[1]),
        ];
        const risky = [...new Set(names.filter((n) => RISKY.test(n) || RISKY.test(n.replace(/([a-z])([A-Z])/g, '$1_$2'))))];
        if (risky.length && !/needsApproval|requireApproval|requiresConfirmation|confirm\(|awaitingConfirmation|human_in_the_loop|humanInTheLoop|approval/i.test(c)) {
          found.push(`${f}: tools ${list(risky, 4)} run without a confirmation step${/SERVICE_ROLE|service_role|firebase-admin|ADMIN_KEY/.test(c) ? ', with an admin database key' : ''}`);
        }
      }
      if (!found.length) return pass(aiFiles(ev).length ? 'No AI tool that deletes, sends or pays without a confirmation step.' : 'No AI model calls found.');
      return { status: 'warn', detail: `${found.length} AI feature(s) let the model delete, send or pay on its own. One prompt-injected message can make it act for an attacker.`, fix: `Add a confirmation step for those tools in ${list(found.map((x) => x.split(':')[0]), 3)}, and run them with the signed-in user's permissions.`, evidence: found };
    },
  },
  {
    id: 'code-system-prompt-client',
    area: 'AI',
    title: 'System prompts and their secrets stay on the server',
    fix: 'Keep system prompts in server code. Put no keys, passwords, internal URLs or "do not reveal" rules in a prompt; assume users can extract any prompt.',
    rules: sec('LLM07:2025 System Prompt Leakage'),
    run: (ev) => {
      const found = [];
      for (const f of clientFiles(ev)) for (const h of hits(ev, f, /role\s*:\s*['"](system|developer)['"]|\bsystemPrompt\s*[=:]\s*[`'"]|SYSTEM_PROMPT\s*=\s*[`'"]/)) found.push(['warn', `${at(h)}: system prompt in code that ships to users`]);
      for (const f of src(ev)) for (const h of hits(ev, f, /(system|systemPrompt|SYSTEM_PROMPT|instructions)\s*[:=]\s*`[^`]*(api[_ ]?key|password|secret|token\s*[:=]|do not (reveal|share|tell)|never (reveal|share|disclose))[^`]*`/i)) found.push(['warn', `${at(h)}: system prompt holds ${/reveal|share|tell|disclose/i.test(h.m[2]) ? 'a "do not reveal" rule' : 'a secret-like value'}`]);
      if (!found.length) return pass('No system prompt in client code and none holding secrets.');
      return { status: 'warn', detail: `${found.length} system prompt(s) are visible to users or hold things meant to stay hidden. Users can read client code, and models repeat their prompt when asked cleverly.`, fix: `Move the prompt at ${found[0][1].split(': ')[0]} to the server and take secrets out of it; enforce rules in code, not in the prompt.`, evidence: found.map(([, x]) => x) };
    },
  },
  {
    id: 'code-rag-filter',
    area: 'AI',
    title: 'Document search for the AI is filtered to the current user',
    fix: 'Pass the signed-in user or tenant id as a filter to every vector search (match_documents filter, Pinecone namespace or metadata filter, pgvector where user_id = ...), and protect the embeddings table with row level security.',
    rules: sec('LLM02:2025; LLM08:2025 Vector and Embedding Weaknesses'),
    run: (ev) => {
      const found = [];
      for (const f of src(ev)) {
        const c = code(ev, f);
        for (const h of hits(ev, f, /\.rpc\(\s*['"]match_\w*['"]|\.similaritySearch(WithScore)?\(|index\.query\(|\.namespace\(|vectorStore\.\w*search\w*\(|\.query\(\s*\{\s*(vector|topK)/i)) {
          if (/\.namespace\(/.test(h.m[0])) continue;
          const args = argsAt(c, h);
          if (!/filter|user_?id|userId|tenant|org_?id|orgId|namespace|owner|account|team/i.test(args + c.slice(Math.max(0, h.index - 200), h.index))) found.push(`${at(h)}: vector search with no user or tenant filter`);
        }
      }
      if (!found.length) return pass('No vector search without a user or tenant filter found.');
      return { status: 'warn', detail: `${found.length} vector search(es) look across every user's documents. The AI can quote one customer's data to another.`, fix: `Add a user or tenant filter at ${found[0].split(': ')[0]}, unless the documents are public.`, evidence: found };
    },
  },
  {
    id: 'code-ai-vendor-terms',
    area: 'AI',
    title: 'AI providers are set not to train on or keep user data',
    fix: 'Use the provider\'s API settings that exclude training (the default for OpenAI and Anthropic API traffic), ask for zero data retention where you handle sensitive data, sign the provider\'s data processing addendum, and name the provider in your privacy policy.',
    rules: [{ region: 'EU', law: 'GDPR (processor contracts)', cite: 'Art. 28' }, { region: 'UK', law: 'UK GDPR (processor contracts)', cite: 'Art. 28' }, { region: 'US', law: 'FTC Act s.5 (deceptive data practices); OWASP LLM02:2025, LLM09:2025', cite: '15 U.S.C. 45' }],
    run: (ev) => {
      if (!usesAI(ev)) return pass('No AI provider found in the code.');
      const providers = [...new Set(src(ev).flatMap((f) => paidIn(ev, f)).filter((p) => AI_NAMES.includes(p)))];
      return { status: 'manual', detail: `User data goes to ${list(providers.length ? providers : ['an AI provider'])}. Training, retention and contract terms are set in the provider's account, which the scan cannot see.`, fix: `Is model training off and retention as short as possible for ${list(providers.length ? providers : ['each AI provider'])}, is a data processing addendum signed, and can your chatbot promise refunds, discounts, or medical or legal advice that would bind you?` };
    },
  },

  // ======================= Operations, logging and response
  {
    id: 'code-iam-wildcards',
    area: 'Security',
    title: 'Cloud permissions are not granted with wildcards',
    fix: 'Replace "Action": "*" and "Resource": "*" with the specific actions and resources each role needs, and never use root account keys in the app.',
    rules: sec('A01:2025 (least privilege)'),
    run: (ev) => {
      const found = [];
      for (const f of ev.files.filter((p) => /\.(json|ya?ml|[cm]?[jt]s)$/.test(p) && !NOT_APP.test(p) && !/package(-lock)?\.json$|tsconfig|\.eslintrc/.test(p))) {
        const raw = ev.read(f);
        for (const m of raw.matchAll(/["']?Action["']?\s*:\s*(\[\s*)?["']\*["']|actions\s*:\s*\[\s*["']\*["']\s*\]|iamRoleStatements[\s\S]{0,200}?Action:\s*["']?\*["']?/g)) if (/Effect["']?\s*:\s*["']?Allow|effect\s*:\s*iam\.Effect\.ALLOW|iamRoleStatements/.test(raw)) found.push(`${f}:${lineOf(raw, m.index)}: allows every action`);
      }
      if (!found.length) return pass('No cloud permission policy grants every action.');
      return { status: 'warn', detail: `${found.length} cloud permission(s) allow every action. A leaked key or a flaw in the app then reaches everything in the account.`, fix: `List only the needed actions at ${found[0].split(': ')[0]}.`, evidence: found };
    },
  },
  {
    id: 'code-id-documents',
    area: 'Privacy',
    title: 'Identity documents and selfies are kept only as long as needed',
    fix: 'Store ID scans and selfies in a private bucket, delete them once verification is done (or use a verification provider that keeps them), limit who can view them, and state the retention period in the privacy policy.',
    rules: [{ region: 'EU', law: 'GDPR (storage limitation; special category data; security)', cite: 'Art. 5(1)(e), 9, 32' }, { region: 'UK', law: 'UK GDPR (storage limitation; security)', cite: 'Art. 5(1)(e), 32' }, { region: 'US', law: 'FTC Act s.5 data-minimization orders; state biometric laws (Illinois BIPA, Texas CUBI)', cite: '15 U.S.C. 45; 740 ILCS 14/15' }, { region: 'US-CA', law: 'CCPA/CPRA sensitive personal information', cite: 'Civ. Code 1798.121' }],
    run: (ev) => {
      const ID = /\b(passport|driver'?s?[_ -]?licen[cs]e|drivers?_?license|id_?card|idCard|id_?document|idDocument|identity_?document|national_?id|selfie|kyc|government_?id|governmentId|id_?front|id_?back|idFront|idBack)\b/i;
      const uploads = src(ev).filter((f) => ID.test(code(ev, f)) && /upload|storage|bucket|putObject|uploadBytes|\.from\(|formData|multer|ImagePicker|launchCamera/i.test(code(ev, f)));
      if (!uploads.length) return pass('No upload of ID documents or selfies found.');
      const deletion = withCode(ev, /(delete|remove|purge|cleanup)\w*\([^)]*(id|kyc|selfie|passport|licen)/i).length || ev.files.some((f) => /lifecycle|retention/i.test(f));
      return { status: 'manual', detail: `The app handles ID documents or selfies in ${list(uploads, 3)}.${deletion ? ' Some deletion code exists.' : ' The scan found no code that deletes them.'}`, fix: 'How long are ID images kept, who can view them, are they in a private bucket, and does the privacy policy state the retention period? If face matching is used, have you collected written biometric consent (Illinois BIPA)?', evidence: uploads.map((f) => `found in ${f}`) };
    },
  },
  {
    id: 'code-private-cache',
    area: 'Security',
    title: 'Pages and API answers for signed-in users are not cached publicly',
    fix: 'Send Cache-Control: private, no-store on responses that depend on the signed-in user, and never s-maxage or public on them, so a CDN does not serve one user\'s data to the next.',
    rules: sec('A02:2025 Security Misconfiguration'),
    run: (ev) => {
      const found = [];
      for (const f of routes(ev).concat(middlewareFiles(ev))) {
        const c = code(ev, f);
        if (!AUTH.test(c)) continue;
        for (const h of hits(ev, f, /['"]Cache-Control['"]\s*[,:]\s*['"`][^'"`]*(public|s-maxage)[^'"`]*['"`]/i)) found.push(`${at(h)}: ${h.m[0].slice(0, 60)} on a response that reads the session`);
      }
      if (!found.length) return pass('No signed-in response marked as publicly cacheable.');
      return { status: 'warn', detail: `${found.length} response(s) read the signed-in user but tell CDNs they may cache and share the answer.`, fix: `Change the header at ${found[0].split(': ')[0]} to "private, no-store".`, evidence: found };
    },
  },
  {
    id: 'code-security-ops',
    area: 'Security',
    title: 'Someone is alerted to errors, odd sign-ins and spend spikes',
    fix: 'Add an error tracker (such as Sentry), log sign-ins, password changes and admin actions, set alerts for spend and error spikes, and turn on deployment protection for preview builds.',
    rules: [...sec('A09:2025 Security Logging and Alerting Failures'), { region: 'EU', law: 'GDPR (breach notice within 72 hours)', cite: 'Art. 33' }, { region: 'UK', law: 'UK GDPR (breach notice within 72 hours)', cite: 'Art. 33' }],
    run: (ev) => {
      const hasServer = serverFiles(ev).length > 0 || ev.providers.includes('Supabase') || ev.providers.includes('Firebase / Google');
      if (!hasServer) return pass('The project has no server code or hosted database, so security monitoring does not apply here.');
      const tracker = Object.keys(ev.deps).some((d) => /^@sentry\/|bugsnag|rollbar|@datadog\/|dd-trace|@highlight-run|@axiomhq|@logtail|newrelic|@opentelemetry|honeybadger|@appsignal|posthog/.test(d));
      const preview = ev.files.some((f) => /(^|\/)(vercel\.json|netlify\.toml)$/.test(f)) || Object.keys(ev.deps).some((d) => /^@vercel\//.test(d));
      const qs = [!tracker && 'There is no error tracker in the dependencies. Who finds out when the app throws errors?', 'Who is alerted to unusual sign-ins, spend spikes or mass data exports, and could you reconstruct what happened within the 72 hours GDPR allows for a breach notice?', preview && 'Is deployment protection on for preview builds, and do previews use separate keys and data from production?'].filter(Boolean);
      return { status: 'manual', detail: `Monitoring and alerting live outside the code.${tracker ? ' An error tracker is installed.' : ''}`, fix: qs.join(' ') };
    },
  },
];
