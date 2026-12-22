// Reads an app's source folder (Expo, React Native, Flutter, native iOS or Android) and records the
// evidence the app checks need. It never runs the project's code: app.config.js is not evaluated.
import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { readLockfiles } from './lockfiles.mjs';
import { parsePrisma, parseSql } from './schema.mjs';
import { netFetch } from './net-guard.mjs';

const SKIP_DIRS = new Set(['node_modules', '.git', 'Pods', 'build', 'dist', 'web-build', '.expo', '.next', '.nuxt', '.svelte-kit', '.output', '.vercel', '.gradle', 'DerivedData', '.turbo', 'coverage', 'vendor', '__pycache__', '.venv', 'venv', '.terraform']);
// Web frameworks, server languages, infrastructure and email templates as well as mobile code.
const TEXT_EXT = /\.(js|jsx|ts|tsx|mjs|cjs|vue|svelte|astro|py|rb|php|go|rs|cs|json|swift|m|mm|h|kt|kts|java|dart|gradle|xml|plist|xcprivacy|entitlements|pbxproj|lock|sql|prisma|rules|html|hbs|handlebars|mjml|liquid|ejs|njk|md|mdx|mdc|yml|yaml|toml|tf|env|properties|txt|csv|tsv|p8|pem|key|css)$|(^|\/)(\.env[^/]*|Dockerfile[^/]*|Podfile\.lock|\.cursorrules|\.windsurfrules|\.clinerules)$/i;
// Database dumps and user exports, found by name whatever their size or format.
const DATA_EXT = /\.(sqlite3?|db|dump|bak|sql|csv|tsv|xlsx)$/i;
// Test fixtures and stories hold sample data, not the shipped app. Secrets are still searched there.
const TEST_PATH = /(^|\/)(test|tests|__tests__|__mocks__|spec|fixtures?|e2e|cypress|stories)\/|\.(test|spec|stories)\.[a-z]+$/i;
const SOURCE_EXT = /\.(js|jsx|ts|tsx|mjs|cjs|vue|svelte|astro|py|rb|php|go|swift|m|mm|kt|java|dart|html|hbs|handlebars|mjml|liquid|ejs|njk)$/i;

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
  'react-native-geolocation-service': { _: 'NSLocationWhenInUseUsageDescription' },
  'react-native-camera': { _: 'NSCameraUsageDescription', _video: 'NSMicrophoneUsageDescription' },
  'react-native-image-crop-picker': { _: 'NSPhotoLibraryUsageDescription', _camera: 'NSCameraUsageDescription' },
  '@react-native-camera-roll/camera-roll': { _: 'NSPhotoLibraryUsageDescription', _save: 'NSPhotoLibraryAddUsageDescription' },
  '@react-native-community/cameraroll': { _: 'NSPhotoLibraryUsageDescription', _save: 'NSPhotoLibraryAddUsageDescription' },
  'expo-barcode-scanner': { cameraPermission: 'NSCameraUsageDescription' },
  'react-native-ble-plx': { _: 'NSBluetoothAlwaysUsageDescription' },
  'react-native-ble-manager': { _: 'NSBluetoothAlwaysUsageDescription' },
  'react-native-health': { _: 'NSHealthShareUsageDescription', _update: 'NSHealthUpdateUsageDescription' },
  '@react-native-voice/voice': { _: 'NSSpeechRecognitionUsageDescription', _mic: 'NSMicrophoneUsageDescription' },
  'react-native-audio-recorder-player': { _: 'NSMicrophoneUsageDescription' },
  'react-native-biometrics': { _: 'NSFaceIDUsageDescription' },
  'react-native-nfc-manager': { _: 'NFCReaderUsageDescription' },
};
// A library whose name suggests a protected permission but is not in the table above. Its needs are unknown.
const SENSITIVE_LIB = /(?:^|[-/@.])(?:camera\w*|photos?|image-picker|media\w*|location|geolocation|contacts|calendars?|microphone|audio-record\w*|bluetooth|ble|health\w*|motion|speech\w*|voice|biometrics?|face-?id|nfc\w*)(?:$|[-/.])/i;

// Outside services the app sends data to, found by package name or by code that calls them.
const PROVIDERS = [
  { name: 'Supabase', deps: /^@supabase\//, code: /supabase\.co/ },
  { name: 'Firebase / Google', deps: /^(firebase|@react-native-firebase\/)/ },
  { name: 'Stripe', deps: /^(@stripe\/|stripe$)/, code: /api\.stripe\.com|(buy|checkout)\.stripe\.com|Stripe\(/ },
  { name: 'PayPal', deps: /paypal/i, code: /paypal\.com/i },
  { name: 'Braintree', deps: /braintree/i, code: /braintreegateway\.com/i },
  { name: 'Square', deps: /square-in-app-payments|^square$|react-native-square/i, code: /squareup\.com/i, disclose: /square,? inc|squareup\.com|\bblock,? inc/i },
  { name: 'Paddle', deps: /paddle/i, code: /paddle\.com/i },
  { name: 'Lemon Squeezy', deps: /lemonsqueezy/i, code: /lemonsqueezy\.com/i, disclose: /lemon ?squeezy/i },
  { name: 'Expo (EAS updates and push notifications)', deps: /^(expo-updates|expo-notifications)$/, disclose: /\bexpo\b/i },
  { name: 'Sentry', deps: /^@sentry\// },
  { name: 'RevenueCat', deps: /^react-native-purchases/ },
  { name: 'OneSignal', deps: /onesignal/i },
  { name: 'Segment', deps: /^@segment\//, disclose: /twilio segment|segment\.(com|io)/i },
  { name: 'Amplitude', deps: /amplitude/i },
  { name: 'Mixpanel', deps: /mixpanel/i },
  { name: 'PostHog', deps: /posthog/i },
  { name: 'Meta (Facebook) SDK', deps: /react-native-fbsdk|facebook/i, disclose: /\b(facebook|meta platforms|meta)\b/i },
  { name: 'AppsFlyer', deps: /appsflyer/i },
  { name: 'Adjust', deps: /adjust/i, disclose: /adjust gmbh|adjust\.(com|io)|adjust sdk/i },
  { name: 'Branch', deps: /react-native-branch/i, disclose: /branch metrics|branch\.io/i },
  { name: 'Google Mobile Ads', deps: /^(react-native-google-mobile-ads|expo-ads-admob)$|admob/i, disclose: /\b(google|admob)\b/i },
  { name: 'AppLovin', deps: /applovin/i },
  { name: 'ironSource', deps: /ironsource/i },
  { name: 'Unity Ads', deps: /unity-?ads/i },
  { name: 'Chartboost', deps: /chartboost/i },
  { name: 'Vungle / Liftoff', deps: /vungle|liftoff/i, disclose: /\b(vungle|liftoff)\b/i },
  { name: 'TikTok', deps: /tiktok/i },
  { name: 'Snap', deps: /snapchat|snap-?kit|^@snap\//i, disclose: /snap,? inc|snapchat|snap\.com/i },
  { name: 'Google Maps', deps: /react-native-maps/ },
  { name: 'Shippo', code: /api\.goshippo\.com|shippo/i },
  { name: 'Twilio', deps: /twilio/i, code: /api\.twilio\.com/ },
  { name: 'SendGrid', deps: /sendgrid/i, code: /api\.sendgrid\.com/ },
  { name: 'Resend', deps: /^resend$/, code: /api\.resend\.com/, disclose: /resend\.com|resend,? inc/i },
  { name: 'Postmark', deps: /postmark/i, code: /api\.postmarkapp\.com/ },
  { name: 'OpenAI', deps: /^openai$/, code: /api\.openai\.com/ },
  { name: 'Anthropic', deps: /^@anthropic-ai\//, code: /api\.anthropic\.com/ },
];
export const TRACKING_PROVIDERS = ['Meta (Facebook) SDK', 'AppsFlyer', 'Adjust', 'Branch', 'Segment', 'Amplitude', 'Mixpanel',
  'Google Mobile Ads', 'AppLovin', 'ironSource', 'Unity Ads', 'Chartboost', 'Vungle / Liftoff', 'TikTok', 'Snap'];
export const PAYMENT_PROVIDERS = ['Stripe', 'PayPal', 'Braintree', 'Square', 'Paddle', 'Lemon Squeezy'];
// How a privacy policy names each provider: a whole brand name, or a brand form for names that are also English words.
const escape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
export const PROVIDER_DISCLOSURE = Object.fromEntries(PROVIDERS.map((p) => [p.name, p.disclose ?? new RegExp(`\\b${escape(p.name.split(/[ (/]/)[0])}\\b`, 'i')]));

// Push libraries. Each sends a device token to an outside service.
export const PUSH_LIB = /^(expo-notifications|@notifee\/react-native|react-native-push-notification|react-native-notifications|@react-native-firebase\/messaging|react-native-onesignal|onesignal-expo-plugin)$/;

// Privacy policies of vendors the app uses. Linking one is not the app's own policy.
const VENDOR_HOST = /(^|\.)(google\.com|apple\.com|stripe\.com|supabase\.(com|io)|expo\.(dev|io)|firebase\.com|clerk\.(com|dev)|facebook\.com|meta\.com|auth0\.com|amazon\.com|microsoft\.com|onesignal\.com|sentry\.io|revenuecat\.com|amplitude\.com|mixpanel\.com|posthog\.com|segment\.(com|io)|twilio\.com|adjust\.com|appsflyer\.com|branch\.io|paypal\.com|squareup\.com|paddle\.com|lemonsqueezy\.com|openai\.com|anthropic\.com|applovin\.com|unity\.com|tiktok\.com|snap\.com|github\.com)$/i;
const isVendorUrl = (u) => { try { return VENDOR_HOST.test(new URL(u).hostname); } catch { return false; } };

// Source with comments removed: // line comments (at line start or after whitespace, so "https://" survives) and /* */ blocks.
const stripComments = (text) => text.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/(^|\s)\/\/[^\n]*/g, '$1');

// Secret formats. Only the file, line and kind are recorded, never the value.
const SECRET_PATTERNS = [
  ['Stripe live secret key', /\b(sk|rk)_live_[0-9a-zA-Z]{20,}/],
  ['Supabase secret key', /\bsb_secret_[0-9a-zA-Z_-]{20,}/],
  ['AWS access key', /\bAKIA[0-9A-Z]{16}\b/],
  ['Private key', /-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED |)PRIVATE KEY-----/],
  ['Shippo live token', /\bshippo_live_[0-9a-f]{20,}/],
  ['GitHub token', /\bgh[pousr]_[0-9A-Za-z]{30,}/],
  ['Slack token', /\bxox[abpr]-[0-9A-Za-z-]{10,}/],
  ['OpenAI key', /\bsk-(proj-)?[0-9A-Za-z_-]{30,}/],
  ['Anthropic key', /\bsk-ant-[0-9A-Za-z_-]{30,}/],
  ['Google service account', /"type":\s*"service_account"/],
];

function walk(root, dataFiles = []) {
  const out = [];
  const visit = (dir) => {
    for (const name of readdirSync(dir)) {
      if (SKIP_DIRS.has(name)) continue;
      const full = join(dir, name);
      const st = statSync(full, { throwIfNoEntry: false });
      if (!st) continue;
      // Claude Code and git keep whole copies of the project in worktree folders.
      if (st.isDirectory()) { if (!(name === 'worktrees' && /(^|[\\/])\.(claude|git)$/.test(dir))) visit(full); }
      else {
        const path = relative(root, full).split(sep).join('/');
        if (st.size < 1_000_000 && TEXT_EXT.test(name)) out.push(path);
        if (DATA_EXT.test(name)) dataFiles.push({ file: path, size: st.size });
      }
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

// Plain text of an HTML or Markdown document.
const docText = (raw, file) => (/\.html?$/i.test(file)
  ? raw.replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>/gi, ' ').replace(/<[^>]+>/g, ' ').replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/&#39;|&rsquo;/g, "'")
  : raw.replace(/^---[\s\S]*?\n---/, ' ').replace(/[#*_`>|]/g, ' ').replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')).replace(/\s+/g, ' ').trim();

// Scheduled jobs: Vercel crons, Supabase pg_cron jobs in migrations, GitHub Actions schedules, Netlify and Cloudflare crons.
function readCrons(files, read, statements) {
  const crons = [];
  const lineOf = (text, i) => text.slice(0, i).split('\n').length;
  for (const f of files.filter((p) => /(^|\/)vercel\.json$/.test(p))) {
    let j = null;
    try { j = JSON.parse(read(f)); } catch { /* not JSON */ }
    for (const c of j?.crons ?? []) crons.push({ source: 'Vercel', file: f, line: lineOf(read(f), read(f).indexOf(c.path)), name: c.path, schedule: c.schedule, target: c.path });
  }
  const jobs = new Map();
  for (const s of statements) {
    for (const m of s.full.matchAll(/cron\.schedule\s*\(\s*(?:'([^']*)'\s*,\s*)?'([^']*)'\s*,\s*(\$(\w*)\$[\s\S]*?\$\4\$|'(?:[^']|'')*')/gi)) {
      const body = m[3];
      const fn = body.match(/functions\/v1\/([\w-]+)/)?.[1];
      const name = m[1] ?? fn ?? body.replace(/\s+/g, ' ').slice(0, 40);
      jobs.set(name, { source: 'Supabase pg_cron', file: s.file, line: s.line, name, schedule: m[2], target: fn ? `supabase/functions/${fn}` : body.replace(/^\$\w*\$|\$\w*\$$|^'|'$/g, '').replace(/\s+/g, ' ').trim().slice(0, 80) });
    }
    for (const m of s.full.matchAll(/cron\.unschedule\s*\(\s*'([^']*)'/gi)) if (!/cron\.schedule/i.test(s.full)) jobs.delete(m[1]);
  }
  crons.push(...jobs.values());
  for (const f of files.filter((p) => /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/.test(p))) {
    const raw = read(f);
    for (const m of raw.matchAll(/^\s*-?\s*cron:\s*['"]([^'"]+)['"]/gm)) crons.push({ source: 'GitHub Actions', file: f, line: lineOf(raw, m.index), name: f.split('/').pop(), schedule: m[1], target: raw.match(/https?:\/\/[^\s'"]+/)?.[0] ?? f });
  }
  for (const f of files.filter((p) => /(^|\/)(netlify\.toml|wrangler\.toml)$/.test(p))) {
    const raw = read(f);
    for (const m of raw.matchAll(/\[functions\.["']?([\w-]+)["']?\]\s*\n\s*schedule\s*=\s*["']([^"']+)["']/g)) crons.push({ source: 'Netlify', file: f, line: lineOf(raw, m.index), name: m[1], schedule: m[2], target: `netlify/functions/${m[1]}` });
    for (const m of raw.matchAll(/crons\s*=\s*\[([^\]]*)\]/g)) for (const s of m[1].matchAll(/["']([^"']+)["']/g)) crons.push({ source: 'Cloudflare', file: f, line: lineOf(raw, m.index), name: 'scheduled worker', schedule: s[1], target: f });
  }
  return crons;
}

async function fetchText(url) {
  try {
    const res = await netFetch(url, { redirect: 'follow', signal: AbortSignal.timeout(15000) });
    const html = await res.text();
    return { url, status: res.status, text: html.replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>/gi, ' ').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ') };
  } catch (e) {
    return { url, status: 0, text: '', error: e.message };
  }
}

export async function collectProject(root) {
  if (!existsSync(root) || !statSync(root).isDirectory()) throw new Error(`Not a folder: ${root}`);
  const allDataFiles = [];
  const files = walk(root, allDataFiles);
  const tracked = gitTrackedFiles(root);
  const trackedSet = tracked && new Set(tracked);
  const dataFiles = trackedSet ? allDataFiles.filter((d) => trackedSet.has(d.file)) : allDataFiles;
  const cache = new Map();
  const read = (p) => { if (!cache.has(p)) cache.set(p, (() => { try { return readFileSync(join(root, p), 'utf8'); } catch { return ''; } })()); return cache.get(p); };
  const appFiles = files.filter((p) => !TEST_PATH.test(p));
  const sourceFiles = appFiles.filter((p) => SOURCE_EXT.test(p));
  const codeCache = new Map();
  const code = (p) => { if (!codeCache.has(p)) codeCache.set(p, stripComments(read(p))); return codeCache.get(p); };
  const grep = (re) => sourceFiles.filter((p) => re.test(code(p)));

  const pkg = readJson(join(root, 'package.json')) ?? {};
  const deps = { ...pkg.dependencies, ...pkg.devDependencies };
  const expo = readJson(join(root, 'app.json'))?.expo ?? readJson(join(root, 'app.config.json'))?.expo ?? null;
  const framework = deps.expo ? 'Expo (React Native)' : deps['react-native'] ? 'React Native'
    : existsSync(join(root, 'pubspec.yaml')) ? 'Flutter'
    : appFiles.some((p) => /\.xcodeproj\//.test(p) || p.endsWith('Info.plist')) && !appFiles.some((p) => p.endsWith('AndroidManifest.xml')) ? 'Native iOS'
    : appFiles.some((p) => p.endsWith('AndroidManifest.xml')) ? 'Native Android' : 'Unknown';

  // iOS permission texts: Expo plugin options, Expo infoPlist, then any native Info.plist.
  const iosStrings = {};
  const pluginOptions = {};
  for (const entry of expo?.plugins ?? []) {
    const [plugin, opts] = Array.isArray(entry) ? entry : [entry, {}];
    pluginOptions[plugin] = opts ?? {};
    for (const [opt, key] of Object.entries(IOS_PERMISSIONS[plugin] ?? {})) {
      if (opts?.[opt] === false) iosStrings[key] = false;
      else if (typeof opts?.[opt] === 'string') iosStrings[key] = opts[opt];
    }
  }
  for (const [k, v] of Object.entries(expo?.ios?.infoPlist ?? {})) if (/UsageDescription$/.test(k)) iosStrings[k] = v;
  for (const p of appFiles.filter((f) => /(^|\/)Info\.plist$/.test(f) && !/Pods\//.test(f))) {
    for (const m of read(p).matchAll(/<key>((?:NS|NFC)\w*UsageDescription)<\/key>\s*<string>([\s\S]*?)<\/string>/g)) iosStrings[m[1]] ??= m[2];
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
  const iosUnknownLibs = Object.keys(deps).filter((d) => !IOS_PERMISSIONS[d] && SENSITIVE_LIB.test(d));

  const androidPermissions = new Set(expo?.android?.permissions ?? []);
  for (const p of appFiles.filter((f) => f.endsWith('AndroidManifest.xml'))) {
    for (const m of read(p).matchAll(/<uses-permission[^>]*android:name="([^"]+)"/g)) androidPermissions.add(m[1]);
  }
  // Permissions that Expo config plugins add at build time.
  if (deps['expo-location']) ['android.permission.ACCESS_FINE_LOCATION', 'android.permission.ACCESS_COARSE_LOCATION'].forEach((x) => androidPermissions.add(x));
  if (deps['expo-location'] && pluginOptions['expo-location']?.isAndroidBackgroundLocationEnabled) androidPermissions.add('android.permission.ACCESS_BACKGROUND_LOCATION');
  if (deps['expo-media-library']) androidPermissions.add('android.permission.READ_MEDIA_IMAGES');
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

  const privacyUrls = [...new Set(sourceFiles.flatMap((p) => [...read(p).matchAll(/https?:\/\/[^\s'"`)<>]*privacy[^\s'"`)<>]*/gi)].map((m) => m[0]).filter((u) => !/[${}]/.test(u))))];
  const ownPrivacyUrl = privacyUrls.find((u) => !isVendorUrl(u));
  let privacyPolicy = ownPrivacyUrl ? await fetchText(ownPrivacyUrl) : null;
  const vendorPrivacyUrls = privacyUrls.filter(isVendorUrl);

  // Google Play's target Android version: native build files first, then expo-build-properties.
  const gradle = appFiles.filter((p) => /android\/(app\/)?build\.gradle(\.kts)?$/.test(p)).map(read).join('\n');
  const gradleTarget = gradle.match(/targetSdk(?:Version)?\s*[=(]?\s*(\d{2})/)?.[1];
  const buildProps = (expo?.plugins ?? []).find((e) => Array.isArray(e) && e[0] === 'expo-build-properties')?.[1];
  const android = {
    targetSdk: Number(gradleTarget ?? buildProps?.android?.targetSdkVersion) || null,
    targetFrom: gradleTarget ? 'android/build.gradle' : buildProps?.android?.targetSdkVersion ? 'expo-build-properties in app.json' : null,
    expoSdk: Number(String(deps.expo ?? '').match(/(\d+)\./)?.[1]) || null,
    hasNativeFolder: appFiles.some((p) => p.startsWith('android/')),
  };

  // Every installed package with its version and licence, from whichever lockfiles the project has.
  const { lock, lockFiles } = readLockfiles(root, appFiles);
  const textFiles = appFiles.filter((f) => TEXT_EXT.test(f));
  const grepAll = (re) => textFiles.filter((p) => re.test(read(p)));

  // Database schema: SQL migrations in order (Supabase folders, or any SQL in a Supabase project) and Prisma models.
  const sqlFiles = appFiles.filter((f) => /\.sql$/i.test(f) && !/(^|\/)seed[^/]*\.sql$/i.test(f) && (/(^|\/)supabase\//.test(f) || providers.includes('Supabase'))).sort();
  const schema = { sqlFiles, ...parseSql(sqlFiles, read), prisma: parsePrisma(appFiles.filter((f) => /\.prisma$/.test(f)), read) };

  // Legal pages kept in the repo. Policy checks fall back to them when the live privacy URL cannot be read.
  const legalDocs = {};
  for (const f of appFiles.filter((p) => /^(?:(?:web|public|docs?|legal|static|site|www|content)\/(?:[\w-]+\/)*)?[\w.-]*(privacy|terms|tos|refund|returns?|cancellation)[\w.-]*\.(html?|mdx?|txt)$/i.test(p))) {
    const name = f.split('/').pop().toLowerCase();
    const kind = /privacy/.test(name) ? 'privacy' : /terms|tos/.test(name) ? 'terms' : 'refund';
    const text = docText(read(f), f);
    if (text.length > 300 && text.length > (legalDocs[kind]?.text.length ?? 0)) legalDocs[kind] = { file: f, text };
  }
  const livePolicyRead = privacyPolicy && privacyPolicy.status >= 200 && privacyPolicy.status < 400 && privacyPolicy.text.length > 500;
  if (!livePolicyRead && legalDocs.privacy) privacyPolicy = { url: null, status: null, ...privacyPolicy, text: legalDocs.privacy.text, textFrom: legalDocs.privacy.file };

  const crons = readCrons(appFiles, read, schema.statements);

  const rulesFiles = appFiles.filter((p) => /(firestore|storage|database)\.rules$|database\.rules\.json$/.test(p));

  return {
    root, appName: expo?.name ?? pkg.name ?? root.split(/[\\/]/).pop(), framework, deps, expo, pluginOptions,
    files: appFiles, sourceFiles, textFiles, tracked, grep, grepAll, read, code, lock, lockFiles,
    iosStrings, iosNeeded, iosUnknownLibs, androidPermissions: [...androidPermissions],
    privacyManifest: !!expo?.ios?.privacyManifests || appFiles.some((p) => p.endsWith('PrivacyInfo.xcprivacy')),
    encryptionDeclared: expo?.ios?.config?.usesNonExemptEncryption !== undefined || expo?.ios?.infoPlist?.ITSAppUsesNonExemptEncryption !== undefined
      || appFiles.some((p) => p.endsWith('Info.plist') && /ITSAppUsesNonExemptEncryption/.test(read(p))),
    android, secrets, trackedEnvFiles, dataFiles, providers, privacyUrls, privacyPolicy, vendorPrivacyUrls, legalDocs, crons,
    schema,
    supabase: appFiles.some((p) => p.startsWith('supabase/migrations/')) ? [...schema.tables.values()].filter((t) => t.schema === 'public').map((t) => ({ table: t.name, rls: t.rls, file: t.file })) : null,
    firebaseRules: rulesFiles.map((p) => ({ file: p, open: /allow\s+read\s*,\s*write\s*:\s*if\s+true|allow\s+(read|write)\s*:\s*if\s+true|"\.(read|write)"\s*:\s*true/.test(read(p)) })),
  };
}
