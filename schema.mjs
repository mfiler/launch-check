// A database schema model built from SQL migrations (applied in file order) and Prisma schema files.
// It records what the API roles can reach: tables with row level security and per-role SELECT grants,
// policies, and functions with their EXECUTE grants, following Postgres and Supabase defaults.

// Supabase grants every API role full rights on new public tables and functions through default privileges,
// and Postgres grants EXECUTE on new functions to PUBLIC, which every role belongs to.
const API_ROLES = ['anon', 'authenticated', 'service_role'];

const lineOf = (text, idx) => text.slice(0, idx).split('\n').length;
const sqlName = (raw) => raw.replace(/"/g, '').toLowerCase();
const inPublic = (n) => !n.includes('.') || n.startsWith('public.');
const bare = (n) => n.replace(/^public\./, '');
const rolesOf = (s) => s.toLowerCase().replace(/"/g, '').split(/\s*,\s*/).map((r) => r.trim().replace(/^group\s+/, '')).filter(Boolean);
// Splits on commas outside brackets.
const splitTop = (s) => { const out = []; let depth = 0; let cur = ''; for (const ch of s) { if (ch === '(') depth++; if (ch === ')') depth--; if (ch === ',' && !depth) { out.push(cur); cur = ''; } else cur += ch; } return out.concat(cur).map((x) => x.trim()).filter(Boolean); };

export function balanced(s, i) {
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

// Statements across the files in order. `text` has dollar-quoted bodies blanked and whitespace collapsed; `full` keeps them.
function statements(files, read) {
  const out = [];
  for (const f of files) {
    const raw = read(f);
    const clean = raw.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' ')).replace(/--[^\n]*/g, (m) => ' '.repeat(m.length));
    const bodies = [];
    const masked = clean.replace(/\$(\w*)\$[\s\S]*?\$\1\$/g, (m) => { bodies.push(m); return `$$${bodies.length - 1}$$`.padEnd(m.length, ' '); });
    let start = 0;
    for (let i = 0; i <= masked.length; i++) {
      if (i === masked.length || masked[i] === ';') {
        const text = masked.slice(start, i).trim();
        if (text) {
          const full = text.replace(/\$\$(\d+)\$\$/g, (_, n) => bodies[n] ?? '');
          out.push({ file: f, line: lineOf(raw, start + (masked.slice(start, i).length - masked.slice(start, i).trimStart().length)), text: text.replace(/\s+/g, ' '), full });
        }
        start = i + 1;
      }
    }
  }
  return out;
}

// A role's SELECT right on a table: 'all' columns, a Set of columns, or null.
const addSelect = (cur, cols) => (cur === 'all' || !cols ? 'all' : new Set([...(cur ?? []), ...cols]));
const dropSelect = (cur, cols) => (!cols ? null : cur instanceof Set ? new Set([...cur].filter((c) => !cols.includes(c))) : cur);

export function parseSql(files, read) {
  const stmts = statements(files, read);
  const tables = new Map();
  const policies = new Map();
  const functions = new Map();
  const defaults = { table: new Set(API_ROLES), fn: new Set(['public', ...API_ROLES]) };

  // "select, update (a, b)" -> { select: null | [cols], ... }
  const privileges = (s) => Object.fromEntries(splitTop(s).map((p) => { const m = p.match(/^(\w+)(?:\s+privileges)?\s*(?:\((.*)\))?$/i); return m ? [m[1].toLowerCase(), m[2] ? m[2].split(',').map((c) => sqlName(c.trim())) : null] : [p, null]; }));

  for (const s of stmts) {
    const t = s.text;
    let m = t.match(/^create\s+(?:(?:global|local)\s+)?(?:(?:temp|temporary|unlogged)\s+)?table\s+(?:if\s+not\s+exists\s+)?([\w."]+)\s*\(/i);
    if (m) {
      const n = sqlName(m[1]);
      if (/\bif\s+not\s+exists\b/i.test(t) && tables.has(bare(n))) continue;
      const body = balanced(t, t.indexOf('(', m[0].length - 1));
      const cols = splitTop(body).map((c) => c.split(/\s+/)[0]?.replace(/"/g, '').toLowerCase()).filter((c) => c && !/^(constraint|primary|unique|foreign|check|exclude|like)$/.test(c));
      tables.set(bare(n), { name: bare(n), schema: inPublic(n) ? 'public' : n.split('.')[0], cols, rls: tables.get(bare(n))?.rls ?? false, file: s.file, line: s.line, select: Object.fromEntries([...defaults.table].map((r) => [r, 'all'])) });
      continue;
    }
    m = t.match(/^alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?([\w."]+)\s+(enable|disable)\s+row\s+level\s+security/i);
    if (m && tables.has(bare(sqlName(m[1])))) tables.get(bare(sqlName(m[1]))).rls = m[2].toLowerCase() === 'enable';
    m = t.match(/^alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?([\w."]+)\s+(add\s+.*)$/i);
    if (m && tables.has(bare(sqlName(m[1])))) {
      for (const part of splitTop(m[2])) {
        const c = part.match(/^add\s+(?:column\s+)?(?:if\s+not\s+exists\s+)?"?(\w+)/i);
        if (c && !/^(constraint|primary|unique|foreign|check)$/i.test(c[1])) tables.get(bare(sqlName(m[1]))).cols.push(c[1].toLowerCase());
      }
    }
    m = t.match(/^drop\s+table\s+(?:if\s+exists\s+)?(.+?)(?:\s+(?:cascade|restrict))?$/i);
    if (m) for (const n of splitTop(m[1])) tables.delete(bare(sqlName(n)));

    m = t.match(/^create\s+policy\s+("[^"]+"|\w+)\s+on\s+([\w."]+)(.*)$/i);
    if (m) {
      const rest = m[3];
      const cmd = (rest.match(/\bfor\s+(all|select|insert|update|delete)\b/i)?.[1] ?? 'all').toLowerCase();
      const roles = (rest.match(/\bto\s+([\w\s,"]+?)(?=\s+using|\s+with\s+check|$)/i)?.[1] ?? 'public').toLowerCase().replace(/"/g, '');
      const clause = (re) => { const i = rest.search(re); return i < 0 ? null : balanced(rest, rest.indexOf('(', i)).trim(); };
      const table = sqlName(m[2]);
      policies.set(`${table}|${m[1]}`, { name: m[1].replace(/"/g, ''), table, cmd, roles, roleList: rolesOf(roles), using: clause(/\busing\s*\(/i), check: clause(/\bwith\s+check\s*\(/i), permissive: !/\bas\s+restrictive\b/i.test(rest), file: s.file, line: s.line });
      continue;
    }
    m = t.match(/^drop\s+policy\s+(?:if\s+exists\s+)?("[^"]+"|\w+)\s+on\s+([\w."]+)/i);
    if (m) policies.delete(`${sqlName(m[2])}|${m[1]}`);

    m = t.match(/^create\s+(?:or\s+replace\s+)?function\s+([\w."]+)\s*\(/i);
    if (m) {
      const n = sqlName(m[1]);
      const prev = functions.get(bare(n));
      functions.set(bare(n), {
        name: bare(n), schema: inPublic(n) ? 'public' : n.split('.')[0], file: s.file, line: s.line,
        definer: /\bsecurity\s+definer\b/i.test(t),
        trigger: /\breturns\s+(trigger|event_trigger)\b/i.test(t),
        searchPath: /\bset\s+search_path\b/i.test(t),
        callerCheck: /auth\.uid\(\)|auth\.jwt\(\)|auth\.role\(\)|current_user|session_user|current_setting\(\s*'request\.jwt|raise\s+exception/i.test(s.full),
        body: s.full,
        // "create or replace" keeps the grants of the function it replaces.
        execute: prev?.execute ?? new Set(defaults.fn),
        grants: prev?.grants ?? [],
      });
      continue;
    }
    m = t.match(/^drop\s+function\s+(?:if\s+exists\s+)?(.+?)(?:\s+(?:cascade|restrict))?$/i);
    if (m) for (const n of splitTop(m[1])) functions.delete(bare(sqlName(n.replace(/\(.*$/, ''))));

    // grant / revoke on functions
    m = t.match(/^(grant|revoke)\s+(?:grant\s+option\s+for\s+)?(execute|all)(?:\s+privileges)?\s+on\s+(?:(all\s+functions\s+in\s+schema\s+[\w",\s]+?)|(?:function|routine)s?\s+(.+?))\s+(?:to|from)\s+([\w\s,"]+?)(?:\s+(?:cascade|restrict|granted\s+by\s+\w+))?$/i);
    if (m) {
      const roles = rolesOf(m[5]);
      const targets = m[3] ? [...functions.values()].filter((f) => f.schema === 'public' || !/\bpublic\b/i.test(m[3])) : splitTop(m[4]).map((x) => functions.get(bare(sqlName(x.replace(/\(.*$/s, '').trim())))).filter(Boolean);
      for (const f of targets) {
        for (const r of roles) (m[1].toLowerCase() === 'grant' ? f.execute.add(r) : f.execute.delete(r));
        f.grants.push({ op: m[1].toLowerCase(), roles, file: s.file, line: s.line });
      }
      continue;
    }
    m = t.match(/^alter\s+default\s+privileges\b.*?\b(grant|revoke)\s+(?:grant\s+option\s+for\s+)?(.+?)\s+on\s+(tables|functions|routines)\s+(?:to|from)\s+([\w\s,"]+?)(?:\s+(?:cascade|restrict))?$/i);
    if (m) {
      const set = /tables/i.test(m[3]) ? defaults.table : defaults.fn;
      if (/tables/i.test(m[3]) && !/\b(all|select)\b/i.test(m[2])) continue;
      for (const r of rolesOf(m[4])) (m[1].toLowerCase() === 'grant' ? set.add(r) : set.delete(r));
      continue;
    }
    // grant / revoke on tables
    m = t.match(/^(grant|revoke)\s+(?:grant\s+option\s+for\s+)?(.+?)\s+on\s+(?:(all\s+tables\s+in\s+schema\s+[\w",\s]+?)|(?:table\s+)?(.+?))\s+(?:to|from)\s+([\w\s,"]+?)(?:\s+(?:cascade|restrict|with\s+grant\s+option|granted\s+by\s+\w+))?$/i);
    if (m && !/^(sequence|schema|database|function|routine|type|domain|foreign|language|large|tablespace|procedure)/i.test(m[4] ?? '')) {
      const priv = privileges(m[2]);
      const sel = 'all' in priv ? priv.all : 'select' in priv ? priv.select : undefined;
      if (sel === undefined) continue;
      const targets = m[3] ? [...tables.values()].filter((x) => x.schema === 'public') : splitTop(m[4]).map((x) => tables.get(bare(sqlName(x)))).filter(Boolean);
      for (const tb of targets) for (const r of rolesOf(m[5])) tb.select[r] = m[1].toLowerCase() === 'grant' ? addSelect(tb.select[r], sel) : dropSelect(tb.select[r], sel);
    }
  }
  return { statements: stmts, tables, policies: [...policies.values()], functions };
}

// What a role can SELECT from a table, counting PUBLIC grants: 'all', a Set of columns, or null.
export function selectable(table, role) {
  const a = table.select[role];
  const p = table.select.public;
  if (a === 'all' || p === 'all') return 'all';
  if (!a && !p) return null;
  return new Set([...(a ?? []), ...(p ?? [])]);
}
// Whether a role (anon by default) can call a function, counting PUBLIC.
export const callable = (fn, role = 'anon') => fn.execute.has(role) || fn.execute.has('public');

export function parsePrisma(files, read) {
  const models = [];
  for (const f of files) {
    const raw = read(f);
    for (const m of raw.matchAll(/^\s*model\s+(\w+)\s*\{([\s\S]*?)^\s*\}/gm)) {
      const fields = m[2].split('\n').map((l) => l.replace(/\/\/.*$/, '').trim()).filter((l) => l && !l.startsWith('@@'))
        .map((l) => l.match(/^(\w+)\s+([\w[\]?]+)(.*)$/)).filter(Boolean)
        .map(([, name, type, attrs]) => ({ name, type, column: (attrs.match(/@map\(\s*"([^"]+)"/)?.[1] ?? name).toLowerCase(), attrs: attrs.trim() }));
      models.push({ name: m[1], table: (m[2].match(/@@map\(\s*"([^"]+)"/)?.[1] ?? m[1]).toLowerCase(), fields, file: f, line: lineOf(raw, m.index) });
    }
  }
  return models;
}
