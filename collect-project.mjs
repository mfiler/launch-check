// Reads an app's source folder (Expo, React Native, Flutter, native iOS or Android) and records the
// evidence the app checks need. It never runs the project's code: app.config.js is not evaluated.
import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';

const SKIP_DIRS = new Set(['node_modules', '.git', 'Pods', 'build', 'dist', 'web-build', '.expo', '.next', '.gradle', 'DerivedData', '.turbo', 'coverage', 'vendor']);
const TEXT_EXT = /\.(js|jsx|ts|tsx|mjs|cjs|json|swift|m|mm|h|kt|kts|java|dart|gradle|xml|plist|xcprivacy|sql|rules|html|md|yml|yaml|toml|env|properties|txt)$|(^|\/)\.env[^/]*$/i;
const SOURCE_EXT = /\.(js|jsx|ts|tsx|mjs|swift|m|mm|kt|java|dart|html)$/i;

// iOS permission keys each library needs, and the Expo plugin option that sets the text.
const IOS_PERMISSIONS = {
  'expo-image-picker': { cameraPermission: 'NSCameraUsageDescription', photosPermission: 'NSPhotoLibraryUsageDescription', microphonePermission: 'NSMicrophoneUsageDescription' },
  'expo-camera': { cameraPermission: 'NSCameraUsageDescription', microphonePermission: 'NSMicrophoneUsageDescription' },
  'expo-media-library': { photosPermission: 'NSPhotoLibraryUsageDescription', savePhotosPermission: 'NSPhotoLibraryAddUsageDescription' },
  'expo-location': { locationWhenInUsePermission: 'NSLocationWhenInUseUsageDescription', locationAlwaysAndWhenInUsePermission: 'NSLocationAlwaysAndWhenInUseUsageDescription' },
  'expo-contacts': { contactsPermission: 'NSContactsUsageDescription' },
  'expo-calendar': { calendarPermission: 'NSCalendarsUsageDescription', remindersPermission: 'NSRemindersUsageDescription' },
  'expo-local-authentication': { faceIDPermission: 'NSFaceIDUsageDescription' },
  'expo-tracking-transparency': { userTrackingPermission: 'NSUserTrackingUsageDescription' },
  'expo-av': { microphonePermission: 'NSMicrophoneUsageDescription' },
  'expo-audio': { microphonePermission: 'NSMicrophoneUsageDescription' },
  'expo-sensors': { motionPermission: 'NSMotionUsageDescription' },
  'react-native-vision-camera': { _: 'NSCameraUsageDescription' },
  'react-native-image-picker': { _: 'NSPhotoLibraryUsageDescription' },
  'react-native-contacts': { _: 'NSContactsUsageDescription' },
  '@react-native-community/geolocation': { _: 'NSLocationWhenInUseUsageDescription' },
};

// Outside services the app sends data to, found by package name or by code that calls them.
const PROVIDERS = [
  { name: 'Supabase', deps: /^@supabase\//, code: /supabase\.co/ },
  { name: 'Firebase / Google', deps: /^(firebase|@react-native-firebase\/)/ },
  { name: 'Stripe', deps: /^(@stripe\/|stripe$)/, code: /api\.stripe\.com|Stripe\(/ },
  { name: 'Expo (EAS updates and push notifications)', deps: /^(expo-updates|expo-notifications)$/ },
  { name: 'Sentry', deps: /^@sentry\// },
  { name: 'RevenueCat', deps: /^react-native-purchases/ },
  { name: 'OneSignal', deps: /onesignal/i },
  { name: 'Segment', deps: /^@segment\// },
  { name: 'Amplitude', deps: /amplitude/i },
  { name: 'Mixpanel', deps: /mixpanel/i },
  { name: 'PostHog', deps: /posthog/i },
  { name: 'Meta (Facebook) SDK', deps: /react-native-fbsdk|facebook/i },
  { name: 'AppsFlyer', deps: /appsflyer/i },
  { name: 'Adjust', deps: /adjust/i },
  { name: 'Branch', deps: /react-native-branch/i },
  { name: 'Google Maps', deps: /react-native-maps/ },
  { name: 'Shippo', code: /api\.goshippo\.com|shippo/i },
  { name: 'Twilio', deps: /twilio/i, code: /api\.twilio\.com/ },
  { name: 'SendGrid', deps: /sendgrid/i, code: /api\.sendgrid\.com/ },
  { name: 'Resend', deps: /^resend$/, code: /api\.resend\.com/ },
  { name: 'Postmark', deps: /postmark/i, code: /api\.postmarkapp\.com/ },
  { name: 'OpenAI', deps: /^openai$/, code: /api\.openai\.com/ },
  { name: 'Anthropic', deps: /^@anthropic-ai\//, code: /api\.anthropic\.com/ },
];
export const TRACKING_PROVIDERS = ['Meta (Facebook) SDK', 'AppsFlyer', 'Adjust', 'Branch', 'Segment', 'Amplitude', 'Mixpanel'];

// Secret formats. Only the file, line and kind are recorded, never the value.
const SECRET_PATTERNS = [
  ['Stripe live secret key', /\b(sk|rk)_live_[0-9a-zA-Z]{20,}/],
  ['Supabase secret key', /\bsb_secret_[0-9a-zA-Z_-]{20,}/],
  ['AWS access key', /\bAKIA[0-9A-Z]{16}\b/],
  ['Private key', /-----BEGIN (RSA |EC |OPENSSH |)PRIVATE KEY-----/],
  ['Shippo live token', /\bshippo_live_[0-9a-f]{20,}/],
  ['GitHub token', /\bgh[pousr]_[0-9A-Za-z]{30,}/],
  ['Slack token', /\bxox[abpr]-[0-9A-Za-z-]{10,}/],
  ['OpenAI key', /\bsk-(proj-)?[0-9A-Za-z_-]{30,}/],
  ['Anthropic key', /\bsk-ant-[0-9A-Za-z_-]{30,}/],
  ['Google service account', /"type":\s*"service_account"/],
];

function walk(root) {
  const out = [];
  const visit = (dir) => {
    for (const name of readdirSync(dir)) {
      if (SKIP_DIRS.has(name)) continue;
      const full = join(dir, name);
      const st = statSync(full, { throwIfNoEntry: false });
      if (!st) continue;
      if (st.isDirectory()) visit(full);
      else if (st.size < 1_000_000 && TEXT_EXT.test(name)) out.push(relative(root, full).split(sep).join('/'));
    }
  };
  visit(root);
  return out;
}

function gitTrackedFiles(root) {
  if (!existsSync(join(root, '.git'))) return null;
  try { return execFileSync('git', ['-C', root, 'ls-files'], { encoding: 'utf8', maxBuffer: 50_000_000 }).split('\n').filter(Boolean); } catch { return null; }
}

const readJson = (path) => { try { return JSON.parse(readFileSync(path, 'utf8')); } catch { return null; } };

// Parse the CREATE TABLE and ENABLE ROW LEVEL SECURITY statements across all migrations, in order.
function supabaseTables(files, read) {
  const tables = new Map(); // name -> { rls, file }
  const name = (raw) => raw.replace(/"/g, '').replace(/^public\./i, '').toLowerCase();
  for (const f of files.filter((p) => /supabase\/migrations\/.*\.sql$/.test(p)).sort()) {
    const sql = read(f).replace(/--[^\n]*/g, '');
    for (const m of sql.matchAll(/create\s+table\s+(?:if\s+not\s+exists\s+)?([\w."]+)/gi)) {
      const n = name(m[1]);
      if (n.includes('.')) continue; // other schemas are not exposed through the public API
      if (!tables.has(n)) tables.set(n, { rls: false, file: f });
    }
    for (const m of sql.matchAll(/alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?([\w."]+)\s+(enable|disable)\s+row\s+level\s+security/gi)) {
      const t = tables.get(name(m[1]));
      if (t) t.rls = m[2].toLowerCase() === 'enable';
    }
    for (const m of sql.matchAll(/drop\s+table\s+(?:if\s+exists\s+)?([\w."]+)/gi)) tables.delete(name(m[1]));
  }
  return [...tables].map(([table, v]) => ({ table, ...v }));
}

async function fetchText(url) {
  try {
    const res = await fetch(url, { redirect: 'follow', signal: AbortSignal.timeout(15000) });
    const html = await res.text();
    return { url, status: res.status, text: html.replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>/gi, ' ').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ') };
  } catch (e) {
    return { url, status: 0, text: '', error: e.message };
  }
}

export async function collectProject(root) {
  if (!existsSync(root) || !statSync(root).isDirectory()) throw new Error(`Not a folder: ${root}`);
  const files = walk(root);
  const tracked = gitTrackedFiles(root);
  const cache = new Map();
  const read = (p) => { if (!cache.has(p)) cache.set(p, (() => { try { return readFileSync(join(root, p), 'utf8'); } catch { return ''; } })()); return cache.get(p); };
  const sourceFiles = files.filter((p) => SOURCE_EXT.test(p));
  const grep = (re) => sourceFiles.filter((p) => re.test(read(p)));

  const pkg = readJson(join(root, 'package.json')) ?? {};
  const deps = { ...pkg.dependencies, ...pkg.devDependencies };
  const expo = readJson(join(root, 'app.json'))?.expo ?? readJson(join(root, 'app.config.json'))?.expo ?? null;
  const framework = deps.expo ? 'Expo (React Native)' : deps['react-native'] ? 'React Native'
    : existsSync(join(root, 'pubspec.yaml')) ? 'Flutter'
    : files.some((p) => /\.xcodeproj\//.test(p) || p.endsWith('Info.plist')) && !files.some((p) => p.endsWith('AndroidManifest.xml')) ? 'Native iOS'
    : files.some((p) => p.endsWith('AndroidManifest.xml')) ? 'Native Android' : 'Unknown';

  // iOS permission texts: Expo plugin options, Expo infoPlist, then any native Info.plist.
  const iosStrings = {};
  const pluginOptions = {};
  for (const entry of expo?.plugins ?? []) {
    const [plugin, opts] = Array.isArray(entry) ? entry : [entry, {}];
    pluginOptions[plugin] = opts ?? {};
    for (const [opt, key] of Object.entries(IOS_PERMISSIONS[plugin] ?? {})) {
      if (opts?.[opt] === false) iosStrings[key] = false; // explicitly turned off
      else if (typeof opts?.[opt] === 'string') iosStrings[key] = opts[opt];
    }
  }
  for (const [k, v] of Object.entries(expo?.ios?.infoPlist ?? {})) if (/UsageDescription$/.test(k)) iosStrings[k] = v;
  for (const p of files.filter((f) => /(^|\/)Info\.plist$/.test(f) && !/Pods\//.test(f))) {
    for (const m of read(p).matchAll(/<key>(NS\w+UsageDescription)<\/key>\s*<string>([\s\S]*?)<\/string>/g)) iosStrings[m[1]] ??= m[2];
  }
  // Which permission keys the app needs, from the libraries it uses.
  const iosNeeded = {};
  for (const [lib, opts] of Object.entries(IOS_PERMISSIONS)) {
    if (!deps[lib]) continue;
    for (const [opt, key] of Object.entries(opts)) {
      if (pluginOptions[lib]?.[opt] === false || iosStrings[key] === false) continue;
      if (opt === 'microphonePermission' && lib === 'expo-image-picker' && !pluginOptions[lib]) continue; // only needed for video
      if (lib === 'expo-media-library' && opt === 'savePhotosPermission' && !grep(/saveToLibraryAsync|createAssetAsync/).length) continue;
      (iosNeeded[key] ??= []).push(lib);
    }
  }

  const androidPermissions = new Set(expo?.android?.permissions ?? []);
  for (const p of files.filter((f) => f.endsWith('AndroidManifest.xml'))) {
    for (const m of read(p).matchAll(/<uses-permission[^>]*android:name="([^"]+)"/g)) androidPermissions.add(m[1]);
  }
  if (deps['expo-location']) ['android.permission.ACCESS_FINE_LOCATION', 'android.permission.ACCESS_COARSE_LOCATION'].forEach((x) => androidPermissions.add(x));
  if (deps['expo-contacts']) androidPermissions.add('android.permission.READ_CONTACTS');
  if (deps['expo-camera']) androidPermissions.add('android.permission.CAMERA');

  const secrets = [];
  for (const p of (tracked ?? files).filter((f) => TEXT_EXT.test(f))) {
    const lines = read(p).split('\n');
    lines.forEach((line, i) => {
      for (const [kind, re] of SECRET_PATTERNS) if (re.test(line)) secrets.push({ file: p, line: i + 1, kind, envVar: line.match(/^\s*(?:export\s+)?([A-Za-z0-9_]+)\s*=/)?.[1] ?? null });
    });
    // A Supabase service-role JWT grants full database access. Decode the payload to tell it from the public anon key.
    for (const m of read(p).matchAll(/eyJ[0-9A-Za-z_-]{10,}\.(eyJ[0-9A-Za-z_-]{10,})\.[0-9A-Za-z_-]{10,}/g)) {
      try { if (/"role"\s*:\s*"service_role"/.test(Buffer.from(m[1], 'base64url').toString())) secrets.push({ file: p, line: read(p).slice(0, m.index).split('\n').length, kind: 'Supabase service-role key' }); } catch { /* not a JWT */ }
    }
  }
  const trackedEnvFiles = (tracked ?? []).filter((f) => /(^|\/)\.env(\.|$)/.test(f) && !/\.example$|\.sample$/.test(f));

  const providers = PROVIDERS.filter((p) => (p.deps && Object.keys(deps).some((d) => p.deps.test(d))) || (p.code && grep(p.code).length)).map((p) => p.name);

  const privacyUrls = [...new Set(sourceFiles.flatMap((p) => [...read(p).matchAll(/https?:\/\/[^\s'"`)<>]*privacy[^\s'"`)<>]*/gi)].map((m) => m[0])))];
  const privacyPolicy = privacyUrls.length ? await fetchText(privacyUrls[0]) : null;

  // Google Play's target Android version: native build files first, then expo-build-properties.
  const gradle = files.filter((p) => /android\/(app\/)?build\.gradle(\.kts)?$/.test(p)).map(read).join('\n');
  const gradleTarget = gradle.match(/targetSdk(?:Version)?\s*[=(]?\s*(\d{2})/)?.[1];
  const buildProps = (expo?.plugins ?? []).find((e) => Array.isArray(e) && e[0] === 'expo-build-properties')?.[1];
  const android = {
    targetSdk: Number(gradleTarget ?? buildProps?.android?.targetSdkVersion) || null,
    targetFrom: gradleTarget ? 'android/build.gradle' : buildProps?.android?.targetSdkVersion ? 'expo-build-properties in app.json' : null,
    expoSdk: Number(String(deps.expo ?? '').match(/(\d+)\./)?.[1]) || null,
    hasNativeFolder: files.some((p) => p.startsWith('android/')),
  };

  const rulesFiles = files.filter((p) => /(firestore|storage|database)\.rules$|database\.rules\.json$/.test(p));

  return {
    root, appName: expo?.name ?? pkg.name ?? root.split(/[\\/]/).pop(), framework, deps, expo, pluginOptions,
    files, sourceFiles, tracked, grep, read,
    iosStrings, iosNeeded, androidPermissions: [...androidPermissions],
    privacyManifest: !!expo?.ios?.privacyManifests || files.some((p) => p.endsWith('PrivacyInfo.xcprivacy')),
    encryptionDeclared: expo?.ios?.config?.usesNonExemptEncryption !== undefined || expo?.ios?.infoPlist?.ITSAppUsesNonExemptEncryption !== undefined
      || files.some((p) => p.endsWith('Info.plist') && /ITSAppUsesNonExemptEncryption/.test(read(p))),
    android, secrets, trackedEnvFiles, providers, privacyUrls, privacyPolicy,
    supabase: files.some((p) => p.startsWith('supabase/migrations/')) ? supabaseTables(files, read) : null,
    firebaseRules: rulesFiles.map((p) => ({ file: p, open: /allow\s+read\s*,\s*write\s*:\s*if\s+true|allow\s+(read|write)\s*:\s*if\s+true|"\.(read|write)"\s*:\s*true/.test(read(p)) })),
  };
}
