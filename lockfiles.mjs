// Reads installed package versions from lockfiles: npm, yarn (v1 and berry), pnpm, Flutter (pubspec.lock),
// CocoaPods (Podfile.lock), Bundler (Gemfile.lock) and Python (requirements.txt, poetry.lock).
// Every entry has the same shape: { name, version, license, dev, ecosystem }, plus buildOnly for npm lockfiles. Ecosystem names follow OSV.
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const LOCKFILE = /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|pubspec\.lock|Podfile\.lock|Gemfile\.lock|requirements[\w.-]*\.txt|poetry\.lock)$/;
const unquote = (s) => s.trim().replace(/^(['"])(.*)\1$/, '$2');
// "@scope/name@range" -> "@scope/name"
const nameOf = (descriptor) => { const d = unquote(descriptor); const i = d.indexOf('@', 1); return i < 0 ? d : d.slice(0, i); };

// A YAML subset: nested block mappings by indentation. Lists and flow values are kept as raw strings.
export function yamlMap(text) {
  const root = {};
  const stack = [{ indent: -1, obj: root }];
  for (const line of text.split('\n')) {
    if (!line.trim() || /^\s*#/.test(line) || /^\s*-/.test(line)) continue;
    const m = line.match(/^(\s*)("(?:[^"\\]|\\.)*"|'[^']*'|[^:]+?):(?:\s+(.*))?$/);
    if (!m) continue;
    const indent = m[1].length;
    while (stack.at(-1).indent >= indent) stack.pop();
    const parent = stack.at(-1).obj;
    const key = unquote(m[2]);
    if (m[3] === undefined || m[3] === '') { parent[key] = {}; stack.push({ indent, obj: parent[key] }); } else parent[key] = unquote(m[3].replace(/\s+#.*$/, ''));
  }
  return root;
}

// Marks entries reachable only from devDependencies as dev. `edges(key)` lists the keys an entry depends on.
function markDev(entries, prodRoots, edges) {
  const prod = new Set();
  const queue = [...prodRoots];
  while (queue.length) {
    const k = queue.pop();
    if (prod.has(k) || !entries.has(k)) continue;
    prod.add(k);
    queue.push(...edges(k));
  }
  for (const [k, e] of entries) e.dev = !prod.has(k);
}

// Packages that run only while building or developing. Code reached only through them never ships to users.
const BUILD_TOOLS = new Set(['@expo/cli', '@expo/metro-config', '@expo/prebuild-config', '@expo/config-plugins', 'expo-module-scripts', 'metro',
  '@react-native/dev-middleware', '@react-native/community-cli-plugin', '@react-native-community/cli', '@react-native/metro-config',
  '@react-native/babel-preset', 'babel-preset-expo', '@babel/core', 'eslint', 'typescript', 'jest', 'webpack', 'vite', 'prettier']);

// npm resolves a dependency from the nearest node_modules folder upwards.
function npmResolve(packages, from, name) {
  for (let dir = from; ; ) {
    const key = `${dir ? `${dir}/` : ''}node_modules/${name}`;
    if (packages[key]) return key;
    if (!dir) return null;
    const cut = dir.lastIndexOf('/node_modules/');
    dir = cut < 0 ? '' : dir.slice(0, cut);
  }
}

// Keys reachable from the project's own production dependencies, walking through build tools or not.
function npmReachable(packages, throughTools) {
  const root = packages[''] ?? {};
  const seen = new Set();
  const queue = Object.keys({ ...root.dependencies, ...root.optionalDependencies, ...root.peerDependencies }).map((d) => npmResolve(packages, '', d));
  while (queue.length) {
    const k = queue.pop();
    if (!k || seen.has(k)) continue;
    const v = packages[k];
    if (!throughTools && BUILD_TOOLS.has(v.name ?? k.replace(/^.*node_modules\//, ''))) continue;
    seen.add(k);
    for (const d of Object.keys({ ...v.dependencies, ...v.optionalDependencies, ...v.peerDependencies })) queue.push(npmResolve(packages, k, d));
  }
  return seen;
}

function npmLock(text) {
  const j = JSON.parse(text);
  if (j.packages) {
    const shipped = npmReachable(j.packages, false);
    const reached = npmReachable(j.packages, true);
    return Object.entries(j.packages).filter(([k]) => k.includes('node_modules/')).map(([k, v]) => ({
      name: v.name ?? k.replace(/^.*node_modules\//, ''), version: v.version ?? '', license: typeof v.license === 'string' ? v.license : '',
      dev: !!v.dev, buildOnly: !v.dev && reached.has(k) && !shipped.has(k), ecosystem: 'npm', installScript: !!v.hasInstallScript, deprecated: v.deprecated ?? null,
    }));
  }
  // lockfileVersion 1: nested "dependencies", no licences.
  const out = [];
  const visit = (deps) => { for (const [name, v] of Object.entries(deps ?? {})) { out.push({ name, version: v.version ?? '', license: '', dev: !!v.dev, ecosystem: 'npm' }); visit(v.dependencies); } };
  visit(j.dependencies);
  return out;
}

function yarnLock(text, pkg) {
  const entries = new Map(); // descriptor -> entry
  const byKey = new Map();
  for (const block of text.split(/\n(?=\S)/)) {
    const head = block.split('\n')[0].match(/^(.+):\s*$/);
    if (!head || /^__metadata|^#/.test(head[1])) continue;
    const descriptors = head[1].replace(/"/g, '').split(/,\s*/);
    if (descriptors.some((d) => /@(workspace|link|portal|patch):/.test(d) && !/@patch:.*npm%3A/.test(d))) continue;
    const version = block.match(/^\s+version:?\s+"?([^"\s]+)"?/m)?.[1];
    if (!version) continue;
    const deps = [];
    const depBlock = block.match(/^\s+(?:dependencies|optionalDependencies):\s*\n((?:\s{4,}.+\n?)+)/m)?.[1] ?? '';
    for (const d of depBlock.split('\n')) {
      const m = d.match(/^\s+"?([^\s":]+)"?:?\s+"?([^"]+)"?$/);
      if (m) deps.push([unquote(m[1]), m[2].trim()]);
    }
    const e = { name: nameOf(descriptors[0].replace(/@npm:/, '@')), version, license: '', dev: false, ecosystem: 'npm', deps };
    const key = `${e.name}@${version}`;
    if (!byKey.has(key)) byKey.set(key, e);
    for (const d of descriptors) entries.set(d.replace(/@npm:/, '@'), byKey.get(key));
  }
  const keyOf = (dep) => { const e = entries.get(`${dep[0]}@${dep[1].replace(/^npm:/, '')}`); return e && `${e.name}@${e.version}`; };
  const prodRoots = Object.entries({ ...pkg.dependencies, ...pkg.optionalDependencies }).map(keyOf).filter(Boolean);
  markDev(byKey, prodRoots, (k) => byKey.get(k).deps.map(keyOf).filter(Boolean));
  return [...byKey.values()].map(({ deps, ...e }) => e);
}

function pnpmLock(text) {
  const y = yamlMap(text);
  const out = new Map();
  // v5/v6 keys look like "/name@1.0.0" or "/name/1.0.0"; v9 like "name@1.0.0(peer@2)".
  const parse = (k) => {
    const s = k.replace(/^\//, '').replace(/\(.*$/, '');
    const m = s.match(/^(@?[^@/]+(?:\/[^@/]+)?)[@/](\d[^/_]*)/);
    return m ? { name: m[1], version: m[2] } : null;
  };
  for (const [k, v] of Object.entries(y.packages ?? {})) {
    const p = parse(k);
    if (p) out.set(`${p.name}@${p.version}`, { ...p, license: '', dev: v.dev === 'true', ecosystem: 'npm' });
  }
  // v9 records no dev flag; walk the snapshots graph from the importers' production dependencies.
  if (y.snapshots && y.importers) {
    const snap = y.snapshots;
    const edges = (key) => Object.entries(snap[key]?.dependencies ?? {}).concat(Object.entries(snap[key]?.optionalDependencies ?? {})).map(([n, v]) => `${n}@${v}`);
    const prodRoots = Object.values(y.importers).flatMap((imp) => Object.entries(imp.dependencies ?? {}).concat(Object.entries(imp.optionalDependencies ?? {})).map(([n, v]) => `${n}@${typeof v === 'object' ? v.version : v}`));
    const seen = new Set();
    const queue = [...prodRoots];
    while (queue.length) { const k = queue.pop(); if (seen.has(k)) continue; seen.add(k); queue.push(...edges(k)); }
    const prod = new Set([...seen].map((k) => { const p = parse(k); return p && `${p.name}@${p.version}`; }));
    for (const [k, e] of out) e.dev = !prod.has(k);
  }
  return [...out.values()];
}

function pubspecLock(text) {
  const y = yamlMap(text);
  return Object.entries(y.packages ?? {}).filter(([, v]) => v.source !== 'sdk').map(([name, v]) => ({ name, version: v.version ?? '', license: '', dev: v.dependency === 'direct dev', ecosystem: 'Pub' }));
}

function podfileLock(text) {
  const pods = text.split(/^PODS:\s*$/m)[1]?.split(/^\S/m)[0] ?? '';
  const out = new Map();
  for (const m of pods.matchAll(/^ {2}- "?([^\s("]+) \(([^)]+)\)"?:?\s*$/gm)) {
    const name = m[1].split('/')[0];
    if (!out.has(name)) out.set(name, { name, version: m[2], license: '', dev: false, ecosystem: 'CocoaPods' });
  }
  return [...out.values()];
}

function gemfileLock(text) {
  const out = [];
  for (const section of text.split(/^(?=GEM\s*$)/m).filter((s) => s.startsWith('GEM'))) {
    const specs = section.split(/^\s+specs:\s*$/m)[1]?.split(/^\S/m)[0] ?? '';
    for (const m of specs.matchAll(/^ {4}([\w.-]+) \(([^)]+)\)\s*$/gm)) out.push({ name: m[1], version: m[2].split('-')[0], license: '', dev: false, ecosystem: 'RubyGems' });
  }
  return out;
}

function requirementsTxt(text, file) {
  const dev = /dev|test/i.test(file);
  return [...text.matchAll(/^\s*([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*==\s*([\w.!+-]+)/gm)].map((m) => ({ name: m[1].toLowerCase().replace(/[._]+/g, '-'), version: m[2], license: '', dev, ecosystem: 'PyPI' }));
}

function poetryLock(text) {
  return text.split(/^\[\[package\]\]\s*$/m).slice(1).map((b) => ({
    name: (b.match(/^name\s*=\s*"([^"]+)"/m)?.[1] ?? '').toLowerCase().replace(/[._]+/g, '-'),
    version: b.match(/^version\s*=\s*"([^"]+)"/m)?.[1] ?? '',
    license: '',
    dev: /^category\s*=\s*"dev"/m.test(b) || /^groups\s*=\s*\[\s*"dev"\s*\]/m.test(b),
    ecosystem: 'PyPI',
  })).filter((p) => p.name && p.version);
}

const PARSERS = [
  [/(^|\/)(package-lock|npm-shrinkwrap)\.json$/, npmLock],
  [/(^|\/)yarn\.lock$/, yarnLock],
  [/(^|\/)pnpm-lock\.yaml$/, pnpmLock],
  [/(^|\/)pubspec\.lock$/, pubspecLock],
  [/(^|\/)Podfile\.lock$/, podfileLock],
  [/(^|\/)Gemfile\.lock$/, gemfileLock],
  [/(^|\/)requirements[\w.-]*\.txt$/, requirementsTxt],
  [/(^|\/)poetry\.lock$/, poetryLock],
];

// The lockfiles in `paths` (relative to root) plus the usual root-level names, which the file walk skips when over 1 MB.
export function readLockfiles(root, paths) {
  const ROOT_NAMES = ['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'pubspec.lock', 'ios/Podfile.lock', 'Gemfile.lock', 'poetry.lock', 'requirements.txt'];
  const found = [...new Set([...paths.filter((p) => LOCKFILE.test(p)), ...ROOT_NAMES.filter((p) => existsSync(join(root, p)))])].sort();
  const lock = [];
  const seen = new Map();
  const files = [];
  for (const f of found) {
    const parser = PARSERS.find(([re]) => re.test(f))?.[1];
    let text;
    try { text = readFileSync(join(root, f), 'utf8'); } catch { continue; }
    const dir = f.includes('/') ? f.slice(0, f.lastIndexOf('/')) : '';
    let pkg = {};
    try { pkg = JSON.parse(readFileSync(join(root, dir, 'package.json'), 'utf8')); } catch { /* no package.json next to it */ }
    let entries;
    try { entries = parser(text, pkg, f) ?? []; } catch { continue; }
    if (!entries.length) continue;
    files.push(f);
    for (const e of entries) {
      const k = `${e.ecosystem}|${e.name}|${e.version}`;
      if (!e.name || !e.version) continue;
      if (seen.has(k)) { seen.get(k).dev &&= e.dev; continue; }
      seen.set(k, e);
      if (e.ecosystem === 'npm' && !e.license) e.license = installedLicense(join(root, dir), e.name, e.version);
      lock.push(e);
    }
  }
  return { lock, lockFiles: files };
}

// yarn and pnpm record no licences; read them from node_modules when the project is installed.
function installedLicense(dir, name, version) {
  for (const p of [join(dir, 'node_modules', name, 'package.json'), join(dir, 'node_modules', '.pnpm', `${name.replace('/', '+')}@${version}`, 'node_modules', name, 'package.json')]) {
    try {
      const j = JSON.parse(readFileSync(p, 'utf8'));
      if (j.version === version) return typeof j.license === 'string' ? j.license : j.license?.type ?? '';
    } catch { /* not installed here */ }
  }
  return '';
}
