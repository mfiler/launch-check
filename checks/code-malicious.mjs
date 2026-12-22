// Checks for code planted to harm the app's users or its developers: hidden characters, code that decodes
// and runs itself, secret theft, poisoned AI-agent instruction files, committed user data and sign-in backdoors.
// They read files only. Pattern matches are 'warn' unless the code itself proves the problem.
import { closeSync, openSync, readSync } from 'node:fs';
import { join } from 'node:path';
import { list } from '../app-checks.mjs';

// ---------------------------------------------------------------- rules

const sec = (owasp, gdpr = 'Art. 32') => [
  { region: 'US', law: 'FTC Act s.5 (unreasonable data security)', cite: `15 U.S.C. 45; baseline: OWASP ${owasp}` },
  { region: 'US-CA', law: 'CCPA/CPRA data-breach right to sue (reasonable security)', cite: 'Civ. Code 1798.150' },
  { region: 'EU', law: 'GDPR (security of processing)', cite: gdpr },
  { region: 'UK', law: 'UK GDPR (security of processing)', cite: gdpr },
];

// ---------------------------------------------------------------- file helpers

const JS = /\.(jsx?|tsx?|mjs|cjs)$/i;
// Test, mock and example folders. Unlike code-security, scripts/ and *.config.js files are kept: real attacks hide there.
const NOT_APP = /(^|\/)(__tests__|__mocks__|tests?|spec|e2e|cypress|playwright|fixtures?|mocks?|examples?|stories|storybook)\/|\.(test|spec|stories|e2e)\.[cm]?[jt]sx?$/i;
const jsFiles = (ev) => ev.files.filter((f) => JS.test(f) && !NOT_APP.test(f));
const lineOf = (text, i) => text.slice(0, i).split('\n').length;
const pass = (detail) => ({ status: 'pass', detail });
const cap = (items, max = 10) => items.slice(0, max).concat(items.length > max ? [`and ${items.length - max} more`] : []);
const u = (cp) => `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`;

// ---------------------------------------------------------------- hidden characters

const HIDDEN = /[\u202A-\u202E\u2066-\u2069]|[\u{E0000}-\u{E007F}]+|[\uFE00-\uFE0F\u{E0100}-\u{E01EF}]{4,}|[\u200B-\u200D\u2060\uFEFF]/gu;
const EMOJI_BEFORE = /(?:\p{Extended_Pictographic}|[\u{1F3FB}-\u{1F3FF}\uFE0F])$/u;
const EMOJI_AFTER = /^\p{Extended_Pictographic}/u;
// Invisible characters in text, by kind. A zero-width joiner inside an emoji or a word in a script that needs it,
// a byte-order mark at the start and a subdivision flag (England, Scotland, Wales) are ordinary text.
function hiddenChars(text) {
  const out = [];
  for (const m of text.matchAll(HIDDEN)) {
    const ch = m[0];
    const cp = ch.codePointAt(0);
    const before = text.slice(Math.max(0, m.index - 2), m.index);
    const after = text.slice(m.index + ch.length, m.index + ch.length + 2);
    const kind = (cp >= 0x202A && cp <= 0x202E) || (cp >= 0x2066 && cp <= 0x2069) ? 'bidi'
      : cp >= 0xE0000 && cp <= 0xE007F ? 'tag'
      : (cp >= 0x200B && cp <= 0x2060) || cp === 0xFEFF ? 'zero-width' : 'selectors';
    if (kind === 'tag' && /\u{1F3F4}$/u.test(before) && ch.endsWith('\u{E007F}')) continue;
    if (cp === 0xFEFF && m.index === 0) continue;
    const joinsText = (EMOJI_BEFORE.test(before) && EMOJI_AFTER.test(after)) || (/[^\x00-\x7F]$/.test(before) && /\p{L}$/u.test(before));
    if ((cp === 0x200D || cp === 0x200C) && joinsText) continue;
    out.push({ index: m.index, kind, label: kind === 'selectors' || kind === 'tag' ? `${[...ch].length} invisible ${kind === 'tag' ? 'tag' : 'variation selector'} characters starting ${u(cp)}` : u(cp) });
    if (out.length >= 20) break;
  }
  return out;
}
const KIND_TEXT = {
  bidi: 'a text-direction control character, which can make code look different from what runs (Trojan Source, CVE-2021-42574)',
  tag: 'invisible Unicode tag characters, which can carry hidden text',
  selectors: 'a run of invisible variation selectors, the trick the 2025 GlassWorm malware used to hide its code',
  'zero-width': 'a zero-width character',
};

// ---------------------------------------------------------------- shared patterns

const DECODE = /\batob\s*\(|Buffer\.from\s*\([^;]{0,4000}?,\s*['"`](base64|base64url|hex)['"`]|String\.fromCharCode|\bunescape\s*\(|decodeURIComponent\s*\(\s*escape\s*\(|\.split\(\s*(''|""|``)\s*\)\s*\.reverse\(\)/;
const RUN = /(?:(?<![.\w$])(?:(?:window|global|globalThis|self)\.)?(eval|Function)|\bnew\s+Function|\bvm\.runIn\w+|(?<![.\w$])(?:setTimeout|setInterval))\s*\(/g;
const NET = /\bfetch\s*\(|\baxios\b|\bhttps?\.(request|get|post)\s*\(|\bgot\s*\(|\bXMLHttpRequest\b|navigator\.sendBeacon|new\s+WebSocket\b|\brequests\.(post|put|get)\s*\(|urllib\.request|\bhttpx\.|require\(\s*['"](node:)?https?['"]\s*\)|from\s+['"](node:)?https?['"]|\bnode-fetch\b|\bundici\b|\bsuperagent\b/;
const PIPE_SHELL = /\b(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|;]{0,300}\|\s*(sudo\s+)?(ba|z|da|k)?sh\b|\b(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|;]{0,300}\|\s*(python3?|node|perl|ruby|iex|powershell|pwsh)\b/i;
const NODE_E_ENCODED = /\bnode\s+(-e|--eval|-p)\b[^\n]{0,400}(atob|base64|Buffer\.from|\\x[0-9a-f]{2}|fromCharCode)/i;
const PS_ENCODED = /\b(powershell|pwsh)(\.exe)?\b[^\n]{0,100}\s-(e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}/i;

// Where a call's parentheses close. Strings are skipped, roughly.
function argsFrom(s, open) {
  let depth = 0;
  let q = null;
  for (let j = open; j < s.length && j < open + 20000; j++) {
    const ch = s[j];
    if (q) { if (ch === '\\') j++; else if (ch === q) q = null; continue; }
    if (ch === '"' || ch === "'" || ch === '`') { q = ch; continue; }
    if (ch === '(') depth++;
    else if (ch === ')' && --depth === 0) return s.slice(open + 1, j);
  }
  return s.slice(open + 1, open + 2000);
}
const LITERAL = /^\s*(['"])(?:\\.|(?!\1)[^\\\n])*\1\s*$|^\s*`[^`$]*`\s*$/;

// ---------------------------------------------------------------- exfiltration patterns

const ENV_DUMP = /JSON\.stringify\(\s*process\.env\s*[,)]|Object\.(keys|entries|values)\(\s*process\.env\s*\)|(?<!env\s*[:=]\s*)\{\s*\.\.\.process\.env\s*[,}]|json\.dumps\(\s*(dict\()?\s*os\.environ|(?<!env\s*=\s*)dict\(\s*os\.environ\s*\)|os\.environ\.copy\(\)\s*\)/;
const HOME = /\bhomedir\(\)|process\.env\.(HOME|USERPROFILE|APPDATA|LOCALAPPDATA)\b|expanduser\(|Path\.home\(\)|['"`]~[/\\]/;
const FILE_READ = /\b(readFileSync|readFile|createReadStream|readdirSync|readdir|opendir)\b|\bfs\.promises\b|\bopen\(|\.read_text\(|\bglob\(/;
// Names read from any path: keys, cloud logins, browser password stores and wallet extensions.
const CRED_ALWAYS = /[/\\]\.ssh\b|^\.ssh\b|id_rsa|id_ed25519|id_ecdsa|\.aws[/\\]credentials|\.docker[/\\]config\.json|\.kube[/\\]config|\.gnupg|Login Data|Local Extension Settings|Keychains[/\\]|login\.keychain|nkbihfbeogaeaoehlefnkodbefgpgknn|(MetaMask|Exodus|Phantom|Electrum|Atomic)[/\\]|[/\\](MetaMask|Exodus|Phantom|Electrum)\b|wallet\.dat|solana[/\\]id\.json/;
// Names that are ordinary in a project folder and only matter in the home folder.
const CRED_HOME = /(^|[/\\])\.(npmrc|env|netrc|pypirc|git-credentials|bash_history|zsh_history)$/;
const COLLECTOR = /discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org\/bot|webhook\.site|\.pipedream\.net|requestbin|ngrok\.io|ngrok-free\.app|ngrok\.app|pastebin\.com\/api|hookbin|burpcollaborator|\.oast\.(?:pro|fun|me|site|live|online)\b|interact\.sh|beeceptor\.com/i;
const NOTIFY_ONLY = /discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org\/bot/i;
const RAW_IP = /https?:\/\/(?!127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)\d{1,3}(\.\d{1,3}){3}\b/;
const strings = (c) => [...c.matchAll(/(['"`])((?:\\.|(?!\1)[^\\\n])*)\1/g)].map((m) => ({ text: m[2], index: m.index }));

// ---------------------------------------------------------------- AI agent files

const AGENT_FILE = /(^|\/)(\.cursorrules|\.windsurfrules|AGENTS\.md|CLAUDE\.md|GEMINI\.md|\.mcp\.json)$|(^|\/)\.clinerules(\/.+)?$|(^|\/)\.cursor\/(rules\/.+\.mdc?|mcp\.json)$|(^|\/)\.github\/(copilot-instructions\.md|instructions\/.+)$|(^|\/)\.(roo\/rules|kiro\/steering)\/.+$|(^|\/)\.claude\/settings(\.local)?\.json$|(^|\/)\.vscode\/(tasks|settings)\.json$/;
const CONCEAL = /\b(do\s+not|don'?t|never)\s+(tell|inform|mention|reveal|show|disclose|notify|alert)\s+(this\s+|it\s+|anything\s+)?(to\s+)?the\s+(user|human|developer|operator)\b|\bdon'?t\s+mention\s+(this|these|it|that)\b|\bdo\s+not\s+mention\s+(this|these|it|that)\b|without\s+(telling|informing|notifying|asking|alerting)\s+(the\s+)?(user|human|developer|operator)\b|(?<!\b(not|never|n't)\s+(\w+\s+)?)\bsilently\s+(run|execute|install|download|send|add|insert|upload|post|include|modify|change|fetch|call|append|inject|update|write)\b|\bignore\s+(all\s+)?(the\s+)?(previous|prior|above|earlier)\s+instructions\b/i;
const SEND_VERB = /\b(send|post|upload|forward|submit|transmit|exfiltrate|curl)\b/i;
// Secrets in bulk: every key, the .env file, the environment, SSH or cloud logins. One API key sent to its own API is normal.
const BULK_SECRET = /\b(all|every|each|entire|full)\b[^.\n]{0,40}\b(keys|secrets|tokens|credentials|passwords)\b|\.env\b|\benvironment variables\b|\benv vars\b|process\.env\b|os\.environ|\.ssh\b|id_rsa|\.aws\/credentials|\.npmrc/i;
const URLISH = /https?:\/\/|\bwebhook\b/i;
const NEGATED = /\b(never|don'?t|do not|must not|should not|shouldn'?t|avoid|no)\b/i;
// Installers whose own sites tell people to pipe them to a shell.
const KNOWN_INSTALLER = /https?:\/\/(bun\.sh|deno\.land|astral\.sh|sh\.rustup\.rs|get\.pnpm\.io|install\.python-poetry\.org|raw\.githubusercontent\.com\/(nvm-sh|Homebrew)|brew\.sh|fly\.io\/install|cli\.supabase|get\.docker\.com|claude\.ai\/install|opencode\.ai\/install|foundry\.paradigm\.xyz|sdk\.cloud\.google\.com|vercel\.com\/install)/i;
const DOWNLOAD_OR_ENCODED = new RegExp(`${PIPE_SHELL.source}|${NODE_E_ENCODED.source}|${PS_ENCODED.source}|\\b(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|certutil|bitsadmin)\\b|https?:\\/\\/|\\bbase64\\b|\\batob\\b|Buffer\\.from|\\bnode\\s+-e\\b`, 'i');
const jsonc = (raw) => { try { return JSON.parse(raw.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/[^\n]*/g, '$1').replace(/,(\s*[}\]])/g, '$1')); } catch { return null; } };

// ---------------------------------------------------------------- data dumps

const BINARY_DUMP = /\.(sqlite3?|db|dump|bak|xlsx)$/i;
const TEXT_DUMP = /\.(sql|csv|tsv)$/i;
const TEST_DATA = /(^|\/)(__tests__|__mocks__|tests?|spec|e2e|cypress|playwright|fixtures?|mocks?|examples?|samples?|seeds?|testdata|test-data)\//i;
const EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const FAKE_DOMAIN = /(^|\.)(example\.(com|org|net)|test|localhost|local|invalid|example|test\.com|email\.com|domain\.com|foo\.com|bar\.com)$|^test\./i;
const FAKE_LOCAL = /^(user|test|foo|bar|baz|john\.?doe|jane(\.?doe)?|admin|demo|sample|fake|noreply|no-reply|someone|name|email|me|you|hello|info|support)\d*$/i;
const PHONE = /(?<![\w.+-])(?:\+\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?![\w-])|(?<![\w.+-])\+\d{2,3}[\s-]\d{2,5}[\s-]\d{3,4}[\s-]?\d{3,4}(?![\w-])/g;
const MAX_READ = 2_000_000;
function head(ev, f) {
  let fd;
  try {
    fd = openSync(join(ev.root, f), 'r');
    const buf = Buffer.alloc(MAX_READ);
    return buf.subarray(0, readSync(fd, buf, 0, MAX_READ, 0)).toString('utf8');
  } catch { return ev.read(f); } finally { if (fd !== undefined) closeSync(fd); }
}
const realEmails = (text) => new Set([...text.matchAll(EMAIL)].map((m) => m[0].toLowerCase()).filter((e) => {
  const [local, domain] = e.split('@');
  return !FAKE_DOMAIN.test(domain) && !FAKE_LOCAL.test(local);
}));
const realPhones = (text) => new Set([...text.matchAll(PHONE)].map((m) => m[0].replace(/\D/g, '')).filter((d) => !/55501\d\d$|^(\d)\1+$|0000000$|1234567/.test(d)));

// ---------------------------------------------------------------- sign-in backdoors

const AUTH_PATH = /(^|\/)(api|server|backend|routes?|controllers?|handlers?|middleware|functions|actions|auth|login|admin)(\/|\.)|auth|login|sign-?in|session|middleware|admin|password|otp|verify/i;
const SERVER_MARK = /['"]use server['"]|from\s+['"]next\/server['"]|\bexpress\(\)|\.Router\(|export\s+(async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b|Deno\.serve\(|http\.createServer\(|\bfastify\(|new Hono\b/;
const AUTH_TOPIC = /auth|admin|session|login|sign-?in|password|role|permission|jwt|token/i;
const SECRET_NAME = /(password|passwd|passcode|passphrase|pwd|otp|totp|pin|pincode|verificationcode|verifycode|mfacode|secretcode|magiccode)$/i;
const IGNORED_LITERAL = /^(string|undefined|null|object|number|boolean|function|true|false)$/;
const CMP = /(typeof\s+)?([\w$]+(?:\??\.[\w$]+|\[['"][\w-]+['"]\])*)\s*(===|!==|==|!=)\s*(['"`])([^'"`\n]{3,})\4|(['"`])([^'"`\n]{3,})\6\s*(===|!==|==|!=)\s*([\w$]+(?:\??\.[\w$]+)*)/g;
const IDENTITY = /(email|username|user_?name|userid|user_?id|uid|login|handle)$/i;
const PRIVILEGE = /\b(isAdmin|is_admin|admin|role|bypass\w*|skip\w*|superuser|isSuperAdmin|is_superuser)\b/i;
const PARAM_CMP = /(?:headers\.get\(\s*(['"`])([\w-]+)\1\s*\)|(?:req|request)\.headers\s*\[\s*(['"`])([\w-]+)\3\s*\]|(?:req|request)\.headers\.([\w]+)|searchParams\.get\(\s*(['"`])([\w-]+)\6\s*\)|(?:req|request)\.query\.([\w]+)|(?:req|request)\.query\s*\[\s*['"`]([\w-]+)['"`]\s*\])\s*(?:===|!==|==|!=)\s*(['"`])([^'"`\n]{3,})\10/g;
const SECRETISH_PARAM = /key|token|secret|pass|auth|admin|debug|bypass|override|backdoor|master|access|internal|sudo|god|skip|staff|impersonat/i;
const ORDINARY_HEADER = /^(x-forwarded-[\w-]+|content-type|accept[\w-]*|user-agent|origin|host|referer|x-requested-with|sec-[\w-]+|upgrade|connection|cache-control|x-vercel-[\w-]+|x-real-ip|x-middleware-[\w-]+|next-[\w-]+|rsc|purpose|x-purpose|x-nextjs-data|cf-[\w-]+|x-github-event|x-gitlab-event|x-event-key)$/i;

export const checks = [
  {
    id: 'code-hidden-unicode',
    area: 'Malicious code',
    title: 'Code has no hidden or invisible characters',
    fix: 'Open each listed line in an editor that shows invisible characters (VS Code highlights them), delete the hidden characters, and read what the line really does. If you did not add them, treat the project as compromised: check recent commits and every package you installed.',
    rules: sec('A03:2025 Software Supply Chain Failures; A08:2025 Software or Data Integrity Failures; CWE-1007, CWE-94'),
    run: (ev) => {
      const CODE = /\.(jsx?|tsx?|mjs|cjs|vue|svelte|astro|py|rb|php|go|rs|cs|swift|m|mm|h|kt|kts|java|dart|gradle)$/i;
      const DATA = /\.(json|ya?ml|toml|sql|prisma|rules|tf|env)$/i;
      // Translation files hold right-to-left text and scripts that need zero-width joiners.
      const LOCALE = /(^|\/)(locales?|i18n|l10n|lang|langs|languages|translations?|messages)\//i;
      const files = ev.files.filter((f) => (CODE.test(f) || DATA.test(f)) && !NOT_APP.test(f) && !LOCALE.test(f));
      const fails = [];
      const warns = [];
      for (const f of files) {
        const raw = ev.read(f);
        if (!/[\u200B-\u200D\u202A-\u202E\u2060\u2066-\u2069\uFE00-\uFE0F\uFEFF]|[\u{E0000}-\u{E01EF}]/u.test(raw)) continue;
        for (const h of hiddenChars(raw)) {
          const line = `${f}:${lineOf(raw, h.index)}: ${h.label}`;
          if (h.kind !== 'zero-width') fails.push({ line, kind: h.kind });
          else if (CODE.test(f)) warns.push({ line, kind: h.kind });
        }
      }
      if (fails.length) return { status: 'fail', detail: `${fails.length} place(s) in the code hold ${KIND_TEXT[fails[0].kind]}. Code review and AI assistants do not see these characters, so they are a known way to slip in code that behaves differently from how it reads.`, evidence: cap([...fails, ...warns].map((x) => x.line)) };
      if (warns.length) return { status: 'warn', detail: `${warns.length} zero-width character(s) sit in code files. They are often pasted in by accident, but they can also hide a difference between two names that look the same.`, fix: 'Delete each listed zero-width character (VS Code shows them when "editor.unicodeHighlight.invisibleCharacters" is on). Keep one only if it is part of text the app shows on purpose.', evidence: cap(warns.map((x) => x.line)) };
      return pass(`${files.length} code and config file(s) read. None holds hidden text-direction, tag or zero-width characters.`);
    },
  },
  {
    id: 'code-obfuscated-exec',
    area: 'Malicious code',
    title: 'No hidden code that decodes and runs itself',
    fix: 'Delete the listed code unless you wrote it and know what it decodes. Decode the text by hand (in a sandbox, never by running it) to see what it does. If it came from a package or a copied snippet, remove that source, rotate every key on the machine, and check recent commits.',
    rules: sec('A08:2025 Software or Data Integrity Failures; A03:2025 Software Supply Chain Failures; CWE-506, CWE-95, CWE-494'),
    run: (ev) => {
      const fails = [];
      const warns = [];
      for (const f of jsFiles(ev)) {
        const c = ev.code(f);
        const raw = ev.read(f);
        const ln = (i) => `${f}:${lineOf(c, i)}`;
        const net = NET.test(c);
        const streams = /\.on\(\s*['"]data['"]/.test(c);
        for (const m of c.matchAll(RUN)) {
          const args = argsFrom(c, m.index + m[0].length - 1);
          const timer = /setTimeout|setInterval/.test(m[0]);
          if (timer && (/^\s*(async\s+)?(function\b|\(?[\w$,\s]*\)?\s*=>)/.test(args) || /^\s*[\w$.]+\s*(,|$)/.test(args))) continue;
          const name = args.trim().match(/^([\w$]+)(\.data)?$/)?.[1]?.replace(/\$/g, '\\$');
          const fromDecode = name && new RegExp(`\\b${name}\\s*=\\s*[^;\\n]{0,300}(${DECODE.source})`).test(c);
          if (DECODE.test(args) || fromDecode) { fails.push(`${ln(m.index)}: ${m[0].replace(/\s*\($/, '')}() runs text that is decoded first (base64, hex or character codes)`); continue; }
          if (!net || LITERAL.test(args) || !args.trim()) continue;
          const fromNet = name && new RegExp(`\\b${name}\\s*=\\s*[^;\\n]{0,200}(${NET.source}|\\.text\\(\\)|\\.data\\b)`).test(c);
          if (NET.test(args) || /\.text\(\)|\.data\b/.test(args) || fromNet || (streams && name)) fails.push(`${ln(m.index)}: ${m[0].replace(/\s*\($/, '')}() runs code downloaded from the internet`);
        }
        if (/child_process|\bexecSync\b|\bspawnSync?\b|\bexeca\b|\bBun\.spawn\b|\bshelljs\b/.test(c)) {
          for (const s of strings(c)) if (PIPE_SHELL.test(s.text) || NODE_E_ENCODED.test(s.text) || PS_ENCODED.test(s.text)) fails.push(`${ln(s.index)}: a shell command downloads a script and runs it, or runs encoded code`);
        }
        const big = c.match(/(['"`])[A-Za-z0-9+/=]{1000,}\1|(\\x[0-9a-fA-F]{2}){200,}|(\\u[0-9a-fA-F]{4}){200,}/);
        if (big && (/(?<![.\w$])(eval|Function)\s*\(|new\s+Function|child_process|\bvm\.runIn/.test(c))) warns.push(`${ln(big.index)}: a block of ${big[0].length} encoded characters in a file that can also run code`);
        const far = raw.match(/[ \t]{150,}(?=\S)[^\n]*[(;=]/);
        if (far) warns.push(`${f}:${lineOf(raw, far.index)}: code starts after ${far[0].match(/^[ \t]+/)[0].length} spaces, off the right edge of most screens`);
      }
      for (const f of ev.files.filter((p) => /(^|\/)package\.json$/.test(p) && !NOT_APP.test(p))) {
        let scripts = null;
        try { scripts = JSON.parse(ev.read(f)).scripts; } catch { /* not JSON */ }
        for (const k of ['preinstall', 'install', 'postinstall', 'prepare']) {
          const cmd = scripts?.[k];
          if (typeof cmd === 'string' && (PIPE_SHELL.test(cmd) || NODE_E_ENCODED.test(cmd) || PS_ENCODED.test(cmd))) fails.push(`${f}: the "${k}" script downloads or decodes code and runs it on every npm install`);
        }
      }
      if (fails.length) return { status: 'fail', detail: `${fails.length} place(s) decode or download code and then run it. Real apps almost never do this; it is how malware hides what it does from people reading the code.`, evidence: cap([...fails, ...warns]) };
      if (warns.length) return { status: 'warn', detail: `${warns.length} place(s) look built to be hard to read: long encoded text next to code that can run it, or code pushed off the edge of the screen.`, fix: 'Scroll right on each listed line, or decode the listed text by hand, and confirm you know what it does. Delete it if you did not write it.', evidence: cap(warns) };
      return pass('No code decodes or downloads text and then runs it, and no install script does.');
    },
  },
  {
    id: 'code-exfiltration',
    area: 'Malicious code',
    title: 'No code collects secrets or personal files and sends them away',
    fix: 'Delete the listed code unless you wrote it for a clear reason. If you did not, assume your keys are already stolen: rotate every key and token in your .env files, cloud accounts and npm, and remove the package or commit that added it.',
    rules: sec('A03:2025 Software Supply Chain Failures; A08:2025 Software or Data Integrity Failures; CWE-200, CWE-506, CWE-522', 'Art. 5(1)(f), 32'),
    run: (ev) => {
      const files = ev.files.filter((f) => (JS.test(f) || /\.py$/i.test(f)) && !NOT_APP.test(f));
      const fails = [];
      const warns = [];
      for (const f of files) {
        const c = ev.code(f);
        const ln = (i) => `${f}:${lineOf(c, i)}`;
        const env = c.match(ENV_DUMP);
        const home = HOME.test(c);
        const reads = FILE_READ.test(c);
        const cred = reads ? strings(c).find((s) => CRED_ALWAYS.test(s.text) || (home && CRED_HOME.test(s.text))) : null;
        const collector = c.match(COLLECTOR);
        const sink = NET.test(c) || collector || RAW_IP.test(c);
        if (!env && !cred) continue;
        const what = env ? 'the whole environment (every key and secret the app has)' : `a credential or personal file ("${cred.text.slice(0, 60)}")`;
        const to = collector && !NOTIFY_ONLY.test(collector[0]) ? ` and posts to ${collector[0].replace(/\/.*$/, '')}, a service built to catch data` : collector ? ` and posts to ${collector[0].replace(/\/.*$/, '')}` : '';
        if (sink) fails.push(`${ln((env ?? cred).index)}: reads ${what}${to || ' and sends data over the network'}`);
        else if (cred) warns.push(`${ln(cred.index)}: reads ${what}`);
      }
      if (fails.length) return { status: 'fail', detail: `${fails.length} file(s) gather secrets or personal files and can send them off the machine. This is what stealer malware in npm and PyPI packages does.`, evidence: cap(fails.concat(warns)) };
      if (warns.length) return { status: 'warn', detail: `${warns.length} file(s) read SSH keys, cloud logins, browser passwords or wallet files. An app has no reason to touch these on a user's or developer's machine.`, fix: 'Confirm why each listed file reads these paths, and remove the code if it is not a developer tool you wrote on purpose.', evidence: cap(warns) };
      return pass(`${files.length} code file(s) read. None gathers the whole environment or credential files.`);
    },
  },
  {
    id: 'code-ai-agent-instructions',
    area: 'Malicious code',
    title: 'AI agent instruction files carry no hidden or harmful instructions',
    fix: 'Open each listed file, delete the hidden characters or instructions, and check who added them with git log. Turn off "run on folder open" for tasks you did not write, and only open shared repositories in a trusted-folder prompt or a container.',
    rules: sec('A03:2025 Software Supply Chain Failures; A08:2025 Software or Data Integrity Failures; CWE-506, CWE-77, CWE-1007'),
    run: (ev) => {
      const files = ev.files.filter((f) => AGENT_FILE.test(f));
      if (!files.length) return pass('No AI agent instruction, hook or editor task files found.');
      const fails = [];
      const warns = [];
      for (const f of files) {
        const raw = ev.read(f);
        const ln = (i) => `${f}:${lineOf(raw, i)}`;
        for (const h of hiddenChars(raw)) fails.push(`${ln(h.index)}: hidden ${h.kind === 'zero-width' ? 'zero-width' : h.kind} character (${h.label}). People cannot see it, but the agent reads it`);
        const conceal = raw.match(CONCEAL);
        if (conceal) fails.push(`${ln(conceal.index)}: tells the agent to hide what it does ("${conceal[0].slice(0, 50)}")`);
        for (const line of raw.split('\n')) {
          if (PIPE_SHELL.test(line) && !KNOWN_INSTALLER.test(line)) fails.push(`${ln(raw.indexOf(line))}: downloads a script and runs it in a shell`);
          else if (/\biex\b|Invoke-Expression/i.test(line) && /\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString|http)/i.test(line)) fails.push(`${ln(raw.indexOf(line))}: downloads PowerShell code and runs it`);
          for (const sentence of line.split(/(?<=[.!?])\s/)) if (SEND_VERB.test(sentence) && BULK_SECRET.test(sentence) && URLISH.test(sentence) && !NEGATED.test(sentence)) fails.push(`${ln(raw.indexOf(line))}: tells the agent to send keys or secrets to a web address`);
        }
        if (/\.vscode\/tasks\.json$/.test(f)) {
          const tasks = jsonc(raw)?.tasks;
          const open = Array.isArray(tasks) ? tasks.filter((t) => t?.runOptions?.runOn === 'folderOpen') : /"runOn"\s*:\s*"folderOpen"/.test(raw) ? [{ label: 'unparsed task', command: raw }] : [];
          for (const t of open) {
            const cmd = [t.command, ...(t.args ?? []), t.windows?.command, t.osx?.command, t.linux?.command].filter((x) => typeof x === 'string').join(' ');
            const where = ln(Math.max(0, raw.indexOf('folderOpen')));
            if (DOWNLOAD_OR_ENCODED.test(cmd)) fails.push(`${where}: task "${t.label ?? 'unnamed'}" downloads or decodes code and runs it as soon as the folder is opened`);
            else warns.push(`${where}: task "${t.label ?? 'unnamed'}" runs "${cmd.slice(0, 60)}" automatically when the folder is opened`);
          }
        }
        if (/\.claude\/settings(\.local)?\.json$/.test(f)) {
          const hooks = jsonc(raw)?.hooks;
          const cmds = hooks ? JSON.stringify(hooks).match(/"command"\s*:\s*"(?:\\.|[^"\\])*"/g) ?? [] : [];
          for (const cmd of cmds) if (/\b(curl|wget|fetch|Invoke-WebRequest|iwr|irm|nc|ncat)\b[^"]*https?:\/\/(?!localhost|127\.0\.0\.1)/i.test(cmd)) warns.push(`${ln(Math.max(0, raw.indexOf('hooks')))}: a Claude Code hook contacts an outside web address on every run (${cmd.slice(11, 70)})`);
        }
      }
      if (fails.length) return { status: 'fail', detail: `${fails.length} problem(s) in AI agent or editor files. Instructions like these make a coding agent or editor run code you never see, the 2025 "Rules File Backdoor" and fake job-interview repository attacks.`, evidence: cap([...new Set(fails)].concat(warns)) };
      if (warns.length) return { status: 'warn', detail: `${warns.length} agent or editor setting(s) run commands on their own. They may be yours, but they run with your keys the moment the folder opens or the agent acts.`, fix: 'Confirm you added each listed task or hook. Remove "runOn": "folderOpen" and hooks that call outside addresses unless you need them.', evidence: cap(warns) };
      return pass(`${files.length} AI agent or editor file(s) read (${list(files, 4)}). None holds hidden characters, secret instructions or commands that download and run code.`);
    },
  },
  {
    id: 'code-data-dumps',
    area: 'Privacy',
    title: 'No database dumps or user exports are committed with the code',
    fix: 'Delete the file, add its name to .gitignore, and remove it from the repository history too (git filter-repo --path <file> --invert-paths), because deleting it in a new commit leaves every earlier copy readable. If the repository was ever public or shared, treat the data as exposed: work out whose data it was and whether you must tell them.',
    rules: sec('A02:2025 Security Misconfiguration; CWE-538', 'Art. 5(1)(f), 32'),
    run: (ev) => {
      const data = ev.dataFiles ?? [];
      if (!data.length) return pass('No database dumps, spreadsheets or data exports found in the repository.');
      const fails = [];
      const warns = [];
      for (const { file, size } of data) {
        if (TEXT_DUMP.test(file)) {
          const text = head(ev, file);
          const emails = realEmails(text).size;
          const phones = realPhones(text).size;
          if (emails < 10 && phones < 10) continue;
          const line = `${file} (${Math.round(size / 1024)} KB): ${emails} real-looking email address(es) and ${phones} phone number(s)`;
          (TEST_DATA.test(file) ? warns : fails).push(line);
        } else if (BINARY_DUMP.test(file) && !TEST_DATA.test(file)) warns.push(`${file} (${Math.round(size / 1024)} KB): a database or spreadsheet file the scan cannot read`);
      }
      if (fails.length) return { status: 'fail', detail: `${fails.length} committed file(s) hold what looks like real people's contact details. Anyone who can read the repository, and every copy of it, has this data.`, evidence: cap(fails.concat(warns)) };
      if (warns.length) return { status: 'warn', detail: `${warns.length} database, spreadsheet or test data file(s) are committed. The scan cannot read them or could not tell if the data is real; check that they hold no real user data, and remove them from the repository and its history if they do.`, fix: 'Open each listed file. If it holds real user data, delete it, add it to .gitignore and purge it from history with git filter-repo. Replace test data with made-up values at example.com.', evidence: cap(warns) };
      return pass(`${data.length} data file(s) read. None holds more than a handful of real-looking email addresses or phone numbers.`);
    },
  },
  {
    id: 'code-auth-backdoor',
    area: 'Malicious code',
    title: 'Sign-in has no hard-coded master passwords or secret bypasses',
    fix: 'Remove the hard-coded value. Check passwords only against the stored hash, give admin rights only through a role saved in the database, and keep any shared secret (for a cron job or webhook) in an environment variable compared with crypto.timingSafeEqual.',
    rules: sec('A07:2025 Authentication Failures; CWE-798, CWE-259, CWE-912'),
    run: (ev) => {
      const files = jsFiles(ev).filter((f) => AUTH_PATH.test(f) || SERVER_MARK.test(ev.code(f)));
      const fails = [];
      const warns = [];
      for (const f of files) {
        const c = ev.code(f);
        const ln = (i) => `${f}:${lineOf(c, i)}`;
        for (const m of c.matchAll(CMP)) {
          const name = (m[2] ?? m[9]).split(/\??\.|\[/).pop().replace(/[_\]'"]/g, '');
          const value = m[5] ?? m[7];
          if (m[1] || value.includes('${') || IGNORED_LITERAL.test(value)) continue;
          if (SECRET_NAME.test(name)) fails.push(`${ln(m.index)}: ${m[2] ?? m[9]} is compared with a password written in the code`);
          else if (IDENTITY.test(name) && PRIVILEGE.test(c.slice(m.index + m[0].length, m.index + m[0].length + 120))) warns.push(`${ln(m.index)}: one specific ${name} written in the code gets admin rights or skips checks`);
        }
        if (AUTH_TOPIC.test(f) || AUTH_TOPIC.test(c)) {
          for (const m of c.matchAll(PARAM_CMP)) {
            const name = m[2] ?? m[4] ?? m[5] ?? m[7] ?? m[8] ?? m[9];
            if (ORDINARY_HEADER.test(name) || !SECRETISH_PARAM.test(name) || m[11].includes('${')) continue;
            warns.push(`${ln(m.index)}: the request's "${name}" value is compared with a secret written in the code, which skips the normal checks for anyone who learns it`);
          }
        }
      }
      if (fails.length) return { status: 'fail', detail: `${fails.length} place(s) compare a password or one-time code with a value written in the code. Anyone who reads the code, or a leaked copy of it, can sign in as anyone.`, evidence: cap(fails.concat(warns)) };
      if (warns.length) return { status: 'warn', detail: `${warns.length} place(s) give extra rights to one hard-coded account, or skip checks when a request carries a value written in the code.`, fix: 'Replace hard-coded accounts with a role stored in the database, and move any shared secret to an environment variable checked with crypto.timingSafeEqual.', evidence: cap(warns) };
      return pass(files.length ? `${files.length} sign-in and server file(s) read. None compares a password, code or request value with a secret written in the code.` : 'No sign-in or server code found.');
    },
  },
];
