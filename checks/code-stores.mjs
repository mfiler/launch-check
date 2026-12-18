// App Store and Google Play checks, plus the mobile items of the OWASP Mobile Top 10, read from an
// app's source folder. Each check is pure over the evidence collect-project.mjs gathers. Build-only
// signals (merged manifests, compiled frameworks) are out of reach here, so those checks read the
// source and say so.
import { APPLE, PLAY, list } from '../app-checks.mjs';
import { TRACKING_PROVIDERS } from '../collect-project.mjs';

// ---------- shared helpers ----------

const SEC = (owasp) => [
  { region: 'US', law: `FTC Act (unreasonable data security); OWASP Mobile Top 10 2024 ${owasp} as the measure`, cite: '15 U.S.C. 45' },
  { region: 'EU', law: 'GDPR (security of processing)', cite: 'Art. 32' },
  { region: 'UK', law: 'UK GDPR (security of processing)', cite: 'Art. 32' },
];
const NO_APP = { status: 'pass', detail: 'No mobile app found in this project, so this store check does not apply.' };
const NO_IOS = { status: 'pass', detail: 'No iPhone app found in this project, so this App Store check does not apply.' };
const NO_ANDROID = { status: 'pass', detail: 'No Android app found in this project, so this Google Play check does not apply.' };

const capConfigs = (ev) => ev.files.filter((f) => /(^|\/)capacitor\.config\.(json|ts|js)$/.test(f));
const cordovaConfigs = (ev) => ev.files.filter((f) => /(^|\/)config\.xml$/.test(f) && /<widget\b/.test(ev.read(f)));
const isHybrid = (ev) => !!(ev.deps['@capacitor/core'] || ev.deps['cordova-ios'] || ev.deps['cordova-android']) || capConfigs(ev).length > 0 || cordovaConfigs(ev).length > 0;
const isApp = (ev) => ev.framework !== 'Unknown' || isHybrid(ev);
function hasIos(ev) {
  if (!isApp(ev)) return false;
  if (isHybrid(ev)) return !!(ev.deps['@capacitor/ios'] || ev.deps['cordova-ios'] || ev.files.some((f) => f.startsWith('ios/')));
  if (ev.framework === 'Native Android') return false;
  const p = ev.expo?.platforms;
  return !Array.isArray(p) || p.includes('ios');
}
function hasAndroid(ev) {
  if (!isApp(ev)) return false;
  if (isHybrid(ev)) return !!(ev.deps['@capacitor/android'] || ev.deps['cordova-android'] || ev.files.some((f) => f.startsWith('android/')));
  if (ev.framework === 'Native iOS') return false;
  const p = ev.expo?.platforms;
  return !Array.isArray(p) || p.includes('android');
}

// Flutter dependencies from pubspec.yaml (name -> version text).
function pubspec(ev) {
  const text = ev.files.includes('pubspec.yaml') ? ev.read('pubspec.yaml') : '';
  const out = {};
  let inDeps = false;
  for (const line of text.split('\n')) {
    if (/^(dependencies|dev_dependencies):/.test(line)) { inDeps = true; continue; }
    if (/^\S/.test(line)) inDeps = false;
    const m = inDeps && line.match(/^ {2}([a-z0-9_]+):\s*(.*)$/);
    if (m) out[m[1]] = m[2].trim();
  }
  return out;
}
const allDeps = (ev) => ({ ...ev.deps, ...pubspec(ev) });
const depsMatching = (ev, re) => Object.keys(allDeps(ev)).filter((d) => re.test(d));

// App code: source files that ship in the app, not servers, scripts, tests or build config.
const NOT_APP_CODE = /^(server|backend|api|functions|supabase|scripts|tools|docs?|e2e|cypress|tests?)\/|(^|\/)(__tests__|__mocks__)\/|\.(test|spec)\.[jt]sx?$|\+api\.[jt]sx?$|(^|\/)(metro|babel|jest|eslint|tailwind|webpack|vite|next)\.config\.[cm]?[jt]s$/i;
const appFiles = (ev) => ev.sourceFiles.filter((f) => !NOT_APP_CODE.test(f));
const UI_EXT = /\.(tsx|jsx|js|dart|swift|kt|java|html)$/;
const uiFiles = (ev) => appFiles(ev).filter((f) => UI_EXT.test(f));

const lineAt = (text, index) => text.slice(0, index).split('\n').length;
// First place each file matches. Matched on comment-free code, located in the raw text for a line number.
function find(ev, re, fileList = appFiles(ev)) {
  const out = [];
  for (const f of fileList) {
    if (!re.test(ev.code(f))) continue;
    const raw = ev.read(f);
    const m = re.exec(raw);
    out.push({ file: f, line: m ? lineAt(raw, m.index) : null });
  }
  return out;
}
// Every matching line, skipping comment lines and lines that match `skip`.
function lines(ev, re, fileList, skip) {
  const out = [];
  for (const f of fileList) {
    if (!re.test(ev.code(f))) continue;
    ev.read(f).split('\n').forEach((l, i) => {
      if (re.test(l) && !/^\s*(\/\/|\*|#|<!--)/.test(l) && !(skip && skip.test(l))) out.push({ file: f, line: i + 1 });
    });
  }
  return out;
}
const at = (h) => (h.line ? `${h.file}:${h.line}` : h.file);
const where = (hits, max = 6) => hits.slice(0, max).map(at);
const uniqFiles = (hits) => [...new Set(hits.map((h) => h.file))];

const ver = (s) => { const m = String(s ?? '').match(/(\d+)\.(\d+)(?:\.(\d+))?/); return m ? [+m[1], +m[2], +(m[3] ?? 0)] : null; };
const older = (a, b) => { for (let i = 0; i < 3; i++) if ((a[i] ?? 0) !== (b[i] ?? 0)) return (a[i] ?? 0) < (b[i] ?? 0); return false; };
const depVersion = (ev, name) => ver(ev.lock.find((p) => p.name === name && (p.ecosystem ?? 'npm') === 'npm')?.version) ?? ver(ev.deps[name]);

const manifests = (ev) => ev.files.filter((f) => /AndroidManifest\.xml$/.test(f) && !/\/src\/(debug|androidTest|test)\//.test(f));
const plists = (ev) => ev.files.filter((f) => /(^|\/)Info\.plist$/.test(f));
const gradleFiles = (ev) => ev.files.filter((f) => /(^|\/)(build\.gradle(\.kts)?|libs\.versions\.toml)$/.test(f));
const gradleText = (ev) => gradleFiles(ev).map((f) => ev.read(f)).join('\n');
const short = (p) => p.replace(/^android\.permission\./, '');
const perms = (ev) => new Set(ev.androidPermissions);

// AI services, by package or by API host in any source file (app or backend).
const AI_DEPS = [
  ['OpenAI', /^(openai|dart_openai|openai_dart|react-native-openai)$/], ['Anthropic', /^(@anthropic-ai\/sdk|anthropic_sdk_dart)$/],
  ['Google Gemini', /^(@google\/generative-ai|@google\/genai|google_generative_ai|firebase_vertexai|firebase_ai|@react-native-firebase\/(vertexai|ai))$/],
  ['Replicate', /^replicate$/], ['ElevenLabs', /^(elevenlabs|@elevenlabs\/.+)$/], ['Groq', /^groq-sdk$/], ['Mistral', /^@mistralai\/.+$/],
  ['Vercel AI SDK', /^(ai|@ai-sdk\/.+)$/], ['LangChain', /^(langchain|@langchain\/.+)$/], ['Cohere', /^cohere-ai$/],
];
const AI_HOSTS = [
  ['OpenAI', /api\.openai\.com/], ['Anthropic', /api\.anthropic\.com/], ['Google Gemini', /generativelanguage\.googleapis\.com|aiplatform\.googleapis\.com/],
  ['Replicate', /api\.replicate\.com/], ['ElevenLabs', /api\.elevenlabs\.io/], ['Groq', /api\.groq\.com/], ['Mistral', /api\.mistral\.ai/],
  ['OpenRouter', /openrouter\.ai\/api/], ['Perplexity', /api\.perplexity\.ai/], ['DeepSeek', /api\.deepseek\.com/], ['xAI', /api\.x\.ai/],
  ['Together AI', /api\.together\.(xyz|ai)/], ['Cohere', /api\.cohere\.(ai|com)/],
];
function aiServices(ev) {
  const names = new Set();
  const deps = Object.keys(allDeps(ev));
  const found = [];
  for (const [n, re] of AI_DEPS) { const d = deps.filter((x) => re.test(x)); if (d.length) { names.add(n); found.push(`package ${d[0]}`); } }
  for (const [n, re] of AI_HOSTS) { const h = find(ev, re, ev.sourceFiles); if (h.length) { names.add(n); found.push(...where(h, 2)); } }
  return { names: [...names], evidence: found };
}

// In-app purchase libraries.
const IAP_DEPS = /^(react-native-purchases(-ui)?|react-native-iap|expo-iap|expo-in-app-purchases|@superwall\/react-native-superwall|expo-superwall|react-native-adapty|@adapty\/react-native-ui|react-native-qonversion|in_app_purchase|purchases_flutter|purchases_ui_flutter|superwallkit_flutter|adapty_flutter|@capgo\/capacitor-purchases|@revenuecat\/purchases-capacitor|cordova-plugin-purchase)$/;
const IAP_CODE = /Product\.products\(for:|SKProductsRequest|SubscriptionStoreView|BillingClient\.newBuilder|queryProductDetails/;
function iap(ev) {
  const deps = depsMatching(ev, IAP_DEPS);
  const code = find(ev, IAP_CODE);
  return deps.length || code.length ? { deps, code } : null;
}
const SUBSCRIPTION = /subscri|auto-?renew|monthly|yearly|annual|weekly|entitlement|getOfferings|offerings|requestSubscription|subscriptionPeriod/i;
const HOSTED_PAYWALL = /RevenueCatUI|presentPaywall|<Paywall\b|PaywallView|Superwall\.(shared\.)?register|usePlacement|AdaptyPaywall|createPaywallView|PaywallFooter/;

// Sign-in code.
const LOGIN = /signInWithPassword|signInWithOtp|signInWithPhoneNumber|signInWithEmailAndPassword|createUserWithEmailAndPassword|signInWithOAuth|signInWithIdToken|signInWithCredential|useSignIn\b|useSignUp\b|useAuth0|loginWithRedirect|webAuth\.authorize|GoogleSignin\.signIn|AppleAuthentication\.signInAsync|Auth\.signIn|verifyPhoneNumber|PhoneAuthProvider|signInWithEmailLink|sendSignInLinkToEmail|FirebaseAuth\.instance|Amplify\.Auth|signIn\(\s*\{/;

// User content, the same idea app-checks uses for moderation.
function ugcFiles(ev) {
  const screenish = (f) => /screen|app\/|page|view|component/i.test(f) || /chat|message|comment|post(?!css|hog|gres)|listing|review|feed|forum|inbox|conversation/i.test(f.split('/').pop());
  return find(ev, /\b(chat|messages?|comments?|posts?|feed|inbox|conversations?)\b/i, uiFiles(ev)).filter((h) => screenish(h.file));
}

const AD_SDK = /^(react-native-google-mobile-ads|expo-ads-admob|react-native-admob|google_mobile_ads|react-native-applovin-max|applovin_max|ironsource-mediation|react-native-ironsource|unity_ads_plugin|react-native-unity-ads|react-native-fbads|react-native-chartboost|chartboost|vungle|react-native-appodeal|appodeal_flutter|react-native-startapp)$/i;
const ANALYTICS_SDK = /^(@react-native-firebase\/analytics|firebase_analytics|@amplitude\/.+|amplitude_flutter|mixpanel-react-native|mixpanel_flutter|posthog-react-native|posthog_flutter|@segment\/analytics-react-native|segment_analytics|react-native-appsflyer|appsflyer_sdk|react-native-adjust|adjust_sdk|react-native-branch|react-native-fbsdk-next|facebook_app_events|@bugsnag\/.+|@datadog\/mobile-react-native|react-native-clarity)$/i;
const trackers = (ev) => [...new Set([...ev.providers.filter((p) => TRACKING_PROVIDERS.includes(p) || p === 'PostHog'), ...depsMatching(ev, AD_SDK), ...depsMatching(ev, ANALYTICS_SDK)])];

const HEALTH_DEPS = /^(react-native-health|@kingstinct\/react-native-healthkit|react-native-health-connect|expo-health-connect|react-native-google-fit|health|flutter_health_connect|react-native-healthkit)$/;

const LOCAL_HOST = /^https?:\/\/(localhost|127\.0\.0\.1|0\.0\.0\.0|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|\[::1\])([:/]|$)/i;
const hostOfUrl = (u) => { try { return new URL(u).host; } catch { return u; } };

// iOS entitlements from app.json and any .entitlements file the scan can read.
function entitlements(ev) {
  const out = new Map(Object.entries(ev.expo?.ios?.entitlements ?? {}).map(([k, v]) => [k, 'app.json ios.entitlements' + (v === false ? ' (off)' : '')]));
  for (const f of [...new Set([...(ev.tracked ?? []), ...ev.files])].filter((p) => p.endsWith('.entitlements'))) {
    for (const m of ev.read(f).matchAll(/<key>([^<]+)<\/key>/g)) out.set(m[1], f);
  }
  return out;
}

// Background modes from Info.plist files and app.json.
function backgroundModes(ev) {
  const modes = new Map();
  for (const m of ev.expo?.ios?.infoPlist?.UIBackgroundModes ?? []) modes.set(m, 'app.json ios.infoPlist');
  for (const f of plists(ev)) {
    const arr = ev.read(f).match(/<key>UIBackgroundModes<\/key>\s*<array>([\s\S]*?)<\/array>/);
    for (const m of arr?.[1].matchAll(/<string>([^<]+)<\/string>/g) ?? []) modes.set(m[1], f);
  }
  if (ev.pluginOptions['expo-location']?.isIosBackgroundLocationEnabled) modes.set('location', 'expo-location plugin (isIosBackgroundLocationEnabled)');
  return modes;
}

// Android components parsed from the source manifests.
function components(ev) {
  const out = [];
  for (const f of manifests(ev)) {
    const text = ev.read(f);
    for (const m of text.matchAll(/<(activity-alias|activity|service|receiver|provider)\b([^>]*?)(\/>|>([\s\S]*?)<\/\1>)/g)) {
      const attrs = m[2];
      out.push({
        file: f, line: lineAt(text, m.index), kind: m[1], attrs, body: m[4] ?? '',
        name: attrs.match(/android:name="([^"]+)"/)?.[1] ?? '(unnamed)',
        exported: attrs.match(/android:exported="(true|false)"/)?.[1] ?? null,
      });
    }
  }
  return out;
}

// Store-level SDK requirements: versions known to ship without Apple's required privacy manifest.
const POD_MIN = { SnapKit: [5, 7, 0], 'lottie-ios': [4, 4, 0], FBSDKCoreKit: [17, 0, 0], GoogleSignIn: [7, 1, 0] };
const APPLE_LISTED_PODS = /^(Abseil|AFNetworking|Alamofire|AppAuth|BoringSSL-GRPC|Capacitor|Charts|Cordova|DKImagePickerController|DKPhotoGallery|FBAEMKit|FBLPromises|FBSDKCoreKit|FBSDKCoreKit_Basics|FBSDKLoginKit|FBSDKShareKit|Firebase\w*|FMDB|GoogleDataTransport|GoogleSignIn|GoogleToolboxForMac|GoogleUtilities|gRPC-C\+\+|GTMAppAuth|GTMSessionFetcher|hermes-engine|IQKeyboardManager(Swift)?|Kingfisher|leveldb-library|lottie-ios|MBProgressHUD|nanopb|OneSignal\w*|OpenSSL-Universal|OrderedSet|PromisesObjC|PromisesSwift|Protobuf|ReachabilitySwift|RealmSwift|RxCocoa|RxRelay|RxSwift|SDWebImage|SnapKit|Starscream|SVProgressHUD|SwiftyGif|SwiftyJSON|Toast|UnityFramework)$/;
const APPLE_LISTED_FLUTTER = /^(connectivity_plus|device_info_plus|file_picker|flutter_inappwebview|flutter_local_notifications|fluttertoast|geolocator_apple|image_picker_ios|package_info_plus|path_provider|share_plus|sqflite|url_launcher|video_player_avfoundation|webview_flutter_wkwebview|shared_preferences|image_picker|geolocator|video_player|webview_flutter)$/;
const APPLE_LISTED_NPM = /^(@react-native-firebase\/.+|react-native-onesignal|onesignal-expo-plugin|react-native-fbsdk-next|@react-native-google-signin\/google-signin|lottie-react-native|react-native-fast-image|@capacitor\/ios|cordova-ios)$/;
function podLock(ev) {
  const path = ['ios/Podfile.lock', 'Podfile.lock', 'ios/App/Podfile.lock'].find((p) => ev.read(p));
  if (!path) return { path: null, pods: {} };
  const pods = {};
  for (const m of ev.read(path).matchAll(/^ {2}- "?([\w+.-]+)(?:\/[\w+.-]+)? \(([\d.]+)\)"?:?$/gm)) pods[m[1]] ??= m[2];
  return { path, pods };
}

// ---------- the checks ----------

export const checks = [
  {
    id: 'store-web-wrapper',
    area: 'Store review',
    title: 'The app is more than a wrapper around a website',
    fix: 'Ship the app\'s screens inside the app and add features a website cannot offer (push notifications, offline use, camera, widgets). Apple rejects apps that only show a website under guideline 4.2.',
    rules: [APPLE('4.2, 4.2.2 Minimum functionality'), PLAY('Spam and Minimum Functionality')],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const remote = [];
      const dev = [];
      for (const f of capConfigs(ev)) {
        const m = ev.read(f).match(/server["']?\s*:\s*\{[^}]*?\burl["']?\s*:\s*["'`](https?:\/\/[^"'`]+)/s);
        if (m) (LOCAL_HOST.test(m[1]) ? dev : remote).push(`${f}: server.url loads ${hostOfUrl(m[1])}`);
      }
      for (const f of cordovaConfigs(ev)) {
        const m = ev.read(f).match(/<content[^>]*src="(https?:\/\/[^"]+)"/);
        if (m) (LOCAL_HOST.test(m[1]) ? dev : remote).push(`${f}: <content src> loads ${hostOfUrl(m[1])}`);
      }
      if (remote.length) return {
        status: 'fail',
        detail: 'The app\'s main screen loads a live website instead of screens shipped inside the app. Apple rejects this as a web wrapper under guideline 4.2.',
        fix: `Remove server.url (Capacitor) or the remote <content src> (Cordova) so the app loads its bundled web assets, then add native features such as push, offline use or the camera. ${remote[0]}.`,
        evidence: remote,
      };
      if (dev.length) return {
        status: 'warn',
        detail: 'The app config points at a development server on your own machine. A build made with this setting shows a blank screen to the reviewer.',
        fix: `Remove the development server.url before building for release: ${dev[0]}.`,
        evidence: dev,
      };
      // A React Native or Flutter app whose only real screen is one WebView of a website.
      const screens = uiFiles(ev).filter((f) => /\.(tsx|jsx|dart)$/.test(f));
      const webview = find(ev, /<WebView\b[\s\S]{0,300}?uri\s*:\s*['"`]https:\/\/|WebViewController\(\)[\s\S]{0,300}?loadRequest\(\s*Uri\.parse\(\s*['"]https:\/\/|InAppWebView\([\s\S]{0,300}?url:\s*WebUri\(\s*['"]https:\/\//, screens);
      if (webview.length && screens.length <= 3) return {
        status: 'warn',
        detail: `The app has ${screens.length} screen file(s), and one of them shows a website in a WebView. Apple often rejects this as a web wrapper under guideline 4.2.`,
        fix: `Build the main screens natively instead of loading the website in ${webview[0].file}, and add features a website cannot offer (push notifications, offline use, camera).`,
        evidence: where(webview),
      };
      if (isHybrid(ev)) {
        const plugins = depsMatching(ev, /^(@capacitor\/(?!core$|cli$|ios$|android$).+|@capacitor-community\/.+|@capawesome\/.+|capacitor-.+|cordova-plugin-.+|@awesome-cordova-plugins\/.+)$/);
        if (plugins.length < 2) return {
          status: 'manual',
          detail: `This is a ${ev.deps['@capacitor/core'] || capConfigs(ev).length ? 'Capacitor' : 'Cordova'} app that loads its own bundled pages, with ${plugins.length ? `one native plugin (${plugins[0]})` : 'no native plugins'}. Apple asks whether such apps do more than the website.`,
          fix: 'Check that the app offers something the website does not, such as push notifications, offline use, the camera or widgets, and say so in the App Review notes.',
          evidence: plugins,
        };
        return { status: 'pass', detail: `The hybrid app bundles its own pages and uses ${plugins.length} native plugins (${list(plugins, 4)}).` };
      }
      return { status: 'pass', detail: 'The app\'s screens ship inside the app, not as a remote website.' };
    },
  },
  {
    id: 'store-ai-data-consent',
    area: 'Store review',
    title: 'The app asks before sending personal data to an AI service',
    fix: 'Before the first AI request, show a screen that names the AI provider, says what is sent (text, photos, voice), and asks the user to agree. Store the answer and do not send data until they agree.',
    rules: [APPLE('5.1.2(i) (third-party AI, November 2025)'), { region: 'EU', law: 'GDPR (transparency, recipients)', cite: 'Art. 13(1)(e)' }, { region: 'UK', law: 'UK GDPR (transparency, recipients)', cite: 'Art. 13(1)(e)' }],
    run: (ev) => {
      if (!hasIos(ev)) return NO_IOS;
      const ai = aiServices(ev);
      if (!ai.names.length) return { status: 'pass', detail: 'No AI service found in the app or its backend code.' };
      const NAMES = 'AI|OpenAI|ChatGPT|GPT|Anthropic|Claude|Gemini|Google AI|Mistral|ElevenLabs|Replicate|Groq|Perplexity|DeepSeek|Grok|Llama|third[- ]party AI';
      const consent = find(ev, new RegExp(`(consent|agree|allow|permission|opt.?in|share|send)[^\\n]{0,120}\\b(${NAMES})\\b|\\b(${NAMES})\\b[^\\n]{0,120}\\b(consent|agree|permission|opt.?in)|aiConsent|ai_consent|hasAcceptedAi|acceptedAiTerms|aiDataSharing|AI_CONSENT`, 'i'), uiFiles(ev));
      if (consent.length) return { status: 'pass', detail: `The app sends data to ${list(ai.names)} and has code that asks for agreement before AI use. Check that the screen names ${ai.names[0]} and what data is sent.`, evidence: where(consent, 3) };
      return {
        status: 'warn',
        detail: `The app sends data to ${list(ai.names)}, but the scan found no screen that names the AI provider and asks the user to agree first. Since November 2025 Apple rejects apps that share personal data with a third-party AI without explicit permission.`,
        fix: `Add a consent screen before the first AI request that says the user's data goes to ${list(ai.names)}, what is sent, and why, with "Agree" and "Not now" buttons. Save the answer and skip AI calls until the user agrees. Name ${list(ai.names)} in the privacy policy too.`,
        evidence: ai.evidence.slice(0, 6),
      };
    },
  },
  {
    id: 'store-sdk-privacy-manifests',
    area: 'Store review',
    title: 'Third-party SDKs on Apple\'s list ship their privacy manifest',
    fix: 'Update each SDK on Apple\'s commonly used SDK list to a version that ships PrivacyInfo.xcprivacy (and a signature when it is a binary framework), then rebuild. Apple refuses uploads that include old versions (ITMS-91061).',
    rules: [APPLE('Third-party SDK requirements (privacy manifests and signatures)'), APPLE('5.1.1')],
    run: (ev) => {
      if (!hasIos(ev)) return NO_IOS;
      const problems = [];
      const expo = ev.android?.expoSdk;
      if (expo && expo < 50) problems.push(`Expo SDK ${expo}: Expo added privacy manifests for its libraries in SDK 50. Upgrade to a current Expo SDK.`);
      const rn = depVersion(ev, 'react-native');
      if (!expo && rn && rn[0] === 0 && rn[1] < 74) problems.push(`react-native ${rn.join('.')}: React Native added a privacy manifest for its core and Hermes in 0.74 (and late 0.72 and 0.73 patches). Upgrade, or add PrivacyInfo.xcprivacy by hand.`);
      if (ev.deps['react-native-fast-image']) problems.push('react-native-fast-image pins an SDWebImage version without a privacy manifest and is no longer maintained. Replace it with expo-image or the maintained @d11/react-native-fast-image fork.');
      const cordova = depVersion(ev, 'cordova-ios');
      if (cordova && older(cordova, [7, 1, 0])) problems.push(`cordova-ios ${cordova.join('.')}: privacy manifest support starts in cordova-ios 7.1.0.`);
      const cap = depVersion(ev, '@capacitor/ios');
      if (cap && cap[0] < 5) problems.push(`@capacitor/ios ${cap.join('.')}: Capacitor 4 and older ship without a privacy manifest. Upgrade to Capacitor 6 or later.`);
      const flutter = pubspec(ev);
      for (const name of ['wakelock', 'package_info']) if (flutter[name] !== undefined) problems.push(`${name} (Flutter) is discontinued and never shipped a privacy manifest. Replace it with ${name === 'wakelock' ? 'wakelock_plus' : 'package_info_plus'}.`);
      const pods = podLock(ev);
      for (const [pod, min] of Object.entries(POD_MIN)) {
        const v = ver(pods.pods[pod]);
        if (v && older(v, min)) problems.push(`${pod} ${pods.pods[pod]} in ${pods.path}: the privacy manifest starts in ${min.join('.')}.`);
      }
      if (pods.pods.AFNetworking) problems.push(`AFNetworking ${pods.pods.AFNetworking} in ${pods.path}: no release ships a privacy manifest. Replace it, for example with URLSession or Alamofire.`);
      if (problems.length) return {
        status: 'warn',
        detail: `${problems.length} SDK(s) on Apple's list look older than the first version with a privacy manifest. App Store Connect refuses uploads that include them (ITMS-91061).`,
        fix: `Update or replace each SDK listed under "What the scan saw", starting with ${problems[0].split(':')[0]}, then rebuild and upload again.`,
        evidence: problems,
      };
      const listed = [...depsMatching(ev, APPLE_LISTED_NPM), ...Object.keys(flutter).filter((d) => APPLE_LISTED_FLUTTER.test(d)), ...Object.keys(pods.pods).filter((p) => APPLE_LISTED_POD(p))];
      return {
        status: 'pass',
        detail: listed.length
          ? `No known outdated SDK found. ${listed.length} SDK(s) on Apple's list are in use (${list(listed, 5)}); keep them current, since the source cannot show which compiled version ships.`
          : 'No SDK on Apple\'s privacy manifest list was found at a version known to lack one.',
      };
    },
  },
  {
    id: 'store-reviewer-access',
    area: 'Store review',
    title: 'App reviewers can sign in',
    fix: 'Give a working demo account in App Store Connect (App Review Information) and in the Play Console (App content > App access). If sign-in needs a code by SMS or email, add a test number or account that accepts a fixed code.',
    rules: [APPLE('2.1(a) App Completeness (demo account)'), PLAY('App access declaration')],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const login = find(ev, LOGIN);
      if (!login.length) return { status: 'pass', detail: 'No sign-in code found, so reviewers need no account.' };
      const phone = find(ev, /signInWithOtp\(\s*\{\s*phone|signInWithPhoneNumber|verifyPhoneNumber|PhoneAuthProvider|strategy:\s*['"]phone_code['"]|preparePhoneNumberVerification|sendSmsCode|sms_code/);
      const other = find(ev, /signInWithPassword|signInWithEmailAndPassword|signInWithOAuth|signInWithIdToken|GoogleSignin|AppleAuthentication|oauth_\w+|password\s*[:=]|secureTextEntry|loginWithRedirect|webAuth\.authorize/);
      if (phone.length && !other.length) return {
        status: 'warn',
        detail: 'The only way to sign in is a code sent by SMS. Apple and Google reviewers cannot receive texts at your test number, so the app is rejected as "Information Needed" under guideline 2.1.',
        fix: `Add a reviewer phone number that accepts a fixed code (Firebase "Phone numbers for testing", or a Supabase test OTP), and enter the number and code in App Store Connect App Review Information and the Play Console App access form. Sign-in code: ${at(phone[0])}.`,
        evidence: where(phone),
      };
      const magic = find(ev, /signInWithOtp\(\s*\{\s*email|sendSignInLinkToEmail|signInWithEmailLink|strategy:\s*['"](email_code|email_link)['"]/);
      if (magic.length && !other.length) return {
        status: 'manual',
        detail: 'Sign-in works by a code or link sent by email. Reviewers cannot read your inbox, so they need an account that does not depend on it.',
        fix: 'Create a reviewer account that accepts a fixed code (or a password sign-in for that one account), and enter it in App Store Connect App Review Information and the Play Console App access form.',
        evidence: where(magic),
      };
      return {
        status: 'manual',
        detail: 'The app has a sign-in screen. Apple and Google reject the app if the reviewer cannot get past it.',
        fix: 'Have you entered a working demo account, with any 2-step code it needs, in App Store Connect (App Review Information) and in the Play Console (App content > App access)? Check the account still works on the day you submit.',
        evidence: where(login, 3),
      };
    },
  },
  {
    id: 'store-paywall-disclosures',
    area: 'Store review',
    title: 'Subscription paywall shows price, period, renewal terms and links',
    fix: 'On the paywall, show the price from the store product, the billing period, that it renews until cancelled, any free-trial terms, and links to the terms of use (EULA) and privacy policy.',
    rules: [APPLE('3.1.2(a), 3.1.2(c)'), PLAY('Subscriptions'), { region: 'US-CA', law: 'California Automatic Renewal Law', cite: 'Bus. & Prof. Code 17602' }, { region: 'EU', law: 'Consumer Rights Directive (pre-contract information)', cite: 'Art. 6, 8(2)' }],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const store = iap(ev);
      if (!store) return { status: 'pass', detail: 'No in-app purchase library found.' };
      if (!find(ev, SUBSCRIPTION).length) return { status: 'pass', detail: 'The app has in-app purchases but no sign of subscriptions, so the subscription paywall rules do not apply.' };
      const hosted = find(ev, HOSTED_PAYWALL);
      const paywall = [...new Set([
        ...find(ev, /purchasePackage|purchaseStoreProduct|requestSubscription|requestPurchase|purchaseProduct|buyProduct|\.purchase\(|getOfferings|fetchProducts|getProducts|getSubscriptions|Product\.products\(for:|SubscriptionStoreView|launchBillingFlow/).map((h) => h.file),
        ...uiFiles(ev).filter((f) => /paywall|subscri|premium|upgrade|pricing/i.test(f.split('/').pop())),
      ])];
      if (!paywall.length && hosted.length) return { status: 'manual', detail: `The app shows a paywall from a hosted paywall tool (${at(hosted[0])}), whose text lives in that tool's dashboard.`, fix: 'In the paywall tool\'s dashboard, confirm the paywall shows the store price, the billing period, that it renews until cancelled, trial terms, and links to the terms of use and privacy policy.', evidence: where(hosted, 3) };
      if (!paywall.length) return { status: 'manual', detail: 'The app sells subscriptions, but the scan could not find the paywall screen.', fix: 'Confirm the paywall shows the store price, billing period, renewal terms, trial terms, and links to the terms of use and privacy policy.' };
      const text = paywall.map((f) => ev.read(f)).join('\n');
      const all = uiFiles(ev).map((f) => ev.read(f)).join('\n');
      const missing = [
        !/priceString|localizedPrice|displayPrice|localizedPriceString|formattedPrice|product\.price|\.price\b|introPrice/.test(text) && 'the price taken from the store product',
        !/per month|\/\s?mo(nth)?\b|monthly|yearly|annual|per year|\/\s?y(ea)?r\b|weekly|per week|subscriptionPeriod|periodUnit|billingPeriod|packageType|period/i.test(text) && 'the billing period',
        !/renew|cancel (any ?time|at any time)/i.test(text) && 'that the subscription renews until cancelled',
        !/terms|EULA|stdeula/i.test(text) && 'a link to the terms of use (EULA)',
        !/privacy/i.test(text) && 'a link to the privacy policy',
        hasAndroid(ev) && !/play\.google\.com\/store\/account\/subscriptions|showManageSubscriptions|deepLinkToSubscriptions|managementURL|manageSubscriptions|openManageSubscription/i.test(all) && 'a way to manage or cancel the subscription (Google Play)',
      ].filter(Boolean);
      const hardPrice = /['"`>][^'"`<\n]*[$€£]\s?\d+(?:[.,]\d{2})?/.test(text) && !/priceString|localizedPrice|displayPrice|formattedPrice/.test(text);
      if (!missing.length && !hardPrice) return { status: 'pass', detail: `The paywall code (${list(paywall, 3)}) shows the store price, period, renewal wording, and terms and privacy links.` };
      return {
        status: 'warn',
        detail: `The paywall code (${list(paywall, 3)}) does not show ${missing.length ? list(missing, 6) : 'a price read from the store'}${hardPrice ? '. It also has a typed-in price, which will be wrong in other countries' : ''}. Apple rejects subscription paywalls without these under guideline 3.1.2.`,
        fix: `In ${paywall[0]}, add ${missing.length ? list(missing, 6) : 'the store price'}${hardPrice ? ', and replace the typed-in price with the product\'s priceString' : ''}.`,
        evidence: paywall.slice(0, 4),
      };
    },
  },
  {
    id: 'store-restore-purchases',
    area: 'Store review',
    title: 'Users can restore earlier purchases',
    fix: 'Add a "Restore Purchases" button (for example in settings and on the paywall) that calls the library\'s restore function, such as Purchases.restorePurchases() in RevenueCat or AppStore.sync() in StoreKit 2.',
    rules: [APPLE('3.1.1 (restore mechanism)'), PLAY('Payments')],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const store = iap(ev);
      if (!store) return { status: 'pass', detail: 'No in-app purchase library found.' };
      const restore = find(ev, /\brestore(Purchases?|Transactions|CompletedTransactions|All)?\b|AppStore\.sync\(|getAvailablePurchases|syncPurchases|restorePurchase/i);
      if (restore.length) return { status: 'pass', detail: 'Restore purchases code found.', evidence: where(restore, 3) };
      const hosted = find(ev, /RevenueCatUI|presentPaywall|<Paywall\b|PaywallView/);
      if (hosted.length) return { status: 'pass', detail: 'The app uses RevenueCat\'s paywall, which includes a restore button.', evidence: where(hosted, 2) };
      const subs = find(ev, SUBSCRIPTION).length > 0;
      return {
        status: subs ? 'fail' : 'warn',
        detail: `The app sells in-app purchases (${list(store.deps.length ? store.deps : where(store.code, 2))}) but the scan found no restore function and no "Restore" text. Apple rejects apps with subscriptions or non-consumable purchases that cannot be restored.`,
        fix: `Add a "Restore Purchases" button on the paywall and in settings that calls ${store.deps.some((d) => /purchases/.test(d)) ? 'Purchases.restorePurchases()' : store.deps.some((d) => /iap/.test(d)) ? 'getAvailablePurchases() and re-grants what it returns' : 'AppStore.sync() or your library\'s restore function'}.${subs ? '' : ' If you sell only consumables (such as coins), restore is not required: say so in the App Review notes.'}`,
      };
    },
  },
  {
    id: 'store-xcode-sdk',
    area: 'Store review',
    title: 'iPhone builds use Xcode 26 and the iOS 26 SDK',
    fix: 'Build with Xcode 26 or later. In Expo, upgrade to SDK 54 or later and do not pin an older EAS build image in eas.json.',
    rules: [APPLE('SDK minimum requirements (Xcode 26 and iOS 26 SDK since 28 April 2026)')],
    run: (ev) => {
      if (!hasIos(ev)) return NO_IOS;
      const eas = ev.files.includes('eas.json') ? ev.read('eas.json') : '';
      const pinned = [...eas.matchAll(/"image"\s*:\s*"([^"]+)"/g)].map((m) => m[1]).filter((img) => { const x = img.match(/xcode-(\d+)/i); return x && +x[1] < 26; });
      if (pinned.length) return { status: 'fail', detail: `eas.json pins a build image with an Xcode older than 26 (${pinned.join(', ')}). App Store Connect has refused such uploads since 28 April 2026.`, fix: 'Change the ios "image" in eas.json to "latest" or an image with Xcode 26 or later.', evidence: pinned.map((p) => `eas.json image: ${p}`) };
      const expo = ev.android?.expoSdk;
      if (expo && expo < 54) return { status: 'warn', detail: `The app uses Expo SDK ${expo}. Expo SDK 54 is the first release built for Xcode 26 and the iOS 26 SDK, which App Store Connect has required since 28 April 2026. Older SDKs often fail to build with Xcode 26 or need patches.`, fix: `Upgrade from Expo SDK ${expo} to SDK 54 or later (npx expo install expo@latest --fix), then build with the default EAS image.` };
      if (expo) return { status: 'pass', detail: `Expo SDK ${expo} builds with Xcode 26 on EAS by default.` };
      return { status: 'manual', detail: 'The source does not show which Xcode version builds the app.', fix: 'Confirm the release build uses Xcode 26 or later with the iOS 26 SDK. Uploads built with older Xcode versions have been refused since 28 April 2026.' };
    },
  },
  {
    id: 'store-android-16kb-pages',
    area: 'Store review',
    title: 'Android native code supports 16 KB memory pages',
    fix: 'Upgrade to React Native 0.77 or later (Expo SDK 53 or later), Android Gradle Plugin 8.5.1 or later and NDK r28 or later, update native SDKs, and check each .so file is 16 KB aligned with Android Studio\'s APK Analyzer.',
    rules: [PLAY('16 KB page size requirement (apps targeting Android 15 and later)')],
    run: (ev) => {
      if (!hasAndroid(ev)) return NO_ANDROID;
      const problems = [];
      const expo = ev.android?.expoSdk;
      const rn = depVersion(ev, 'react-native');
      if (expo && expo < 53) problems.push(`Expo SDK ${expo}: 16 KB support starts in Expo SDK 53.`);
      else if (!expo && rn && rn[0] === 0 && rn[1] < 77) problems.push(`react-native ${rn.join('.')}: 16 KB support starts in React Native 0.77.`);
      const gradle = gradleText(ev);
      const agp = ver(gradle.match(/com\.android\.tools\.build:gradle:([\d.]+)/)?.[1] ?? gradle.match(/^\s*agp\s*=\s*"([\d.]+)"/m)?.[1] ?? gradle.match(/id[\s(]+["']com\.android\.application["'][)\s]+version\s+["']([\d.]+)/)?.[1]);
      if (agp && older(agp, [8, 5, 1])) problems.push(`Android Gradle Plugin ${agp.join('.')}: versions before 8.5.1 do not package native libraries for 16 KB pages.`);
      const ndk = ver(gradle.match(/ndkVersion\s*=?\s*["']([\d.]+)["']/)?.[1]);
      if (ndk && ndk[0] < 27) problems.push(`NDK ${ndk.join('.')}: NDK r27 and older build 4 KB aligned libraries by default; r28 aligns to 16 KB.`);
      if (problems.length) return {
        status: expo || rn ? 'fail' : 'warn',
        detail: `The Android build uses tools older than the first versions with 16 KB page support. Google Play requires 16 KB support for new apps and updates targeting Android 15 and later, and API 36 is now the minimum target.`,
        fix: `Upgrade ${list(problems.map((p) => p.split(':')[0]))}, rebuild, and check every .so file in the bundle is 16 KB aligned with Android Studio's APK Analyzer.`,
        evidence: problems,
      };
      const native = expo || rn || ev.framework === 'Flutter' || ev.files.some((f) => /CMakeLists\.txt$|Android\.mk$|\.cpp$/.test(f)) || /externalNativeBuild/.test(gradle);
      if (!native) return { status: 'pass', detail: 'No native (C or C++) code found in the Android app.' };
      if (expo || rn) return { status: 'pass', detail: `${expo ? `Expo SDK ${expo}` : `React Native ${rn.join('.')}`} supports 16 KB pages. Native SDKs added on top can still ship 4 KB aligned libraries, so check the APK Analyzer once.` };
      return { status: 'manual', detail: `The ${ev.framework === 'Flutter' ? 'Flutter app' : 'app'} ships native code, and the source does not show whether it is 16 KB aligned.`, fix: 'Open the release bundle in Android Studio\'s APK Analyzer and confirm every .so file shows 16 KB alignment. Upgrade Flutter, the NDK or the native SDK that ships any 4 KB aligned library.' };
    },
  },
  {
    id: 'store-android-foreground-services',
    area: 'Store review',
    title: 'Android foreground services declare their type',
    fix: 'Give each <service> a foregroundServiceType, add the matching FOREGROUND_SERVICE_<TYPE> permission, and fill in the Foreground service declaration in the Play Console with a short video for each type.',
    rules: [PLAY('Foreground service requirements (Android 14 service types)')],
    run: (ev) => {
      if (!hasAndroid(ev)) return NO_ANDROID;
      const p = perms(ev);
      const types = new Map();
      for (const x of p) { const m = x.match(/^android\.permission\.FOREGROUND_SERVICE_(\w+)$/); if (m) types.set(m[1].toLowerCase(), 'permission'); }
      const fgs = components(ev).filter((c) => c.kind === 'service' && /foregroundServiceType/.test(c.attrs));
      for (const c of fgs) for (const t of c.attrs.match(/foregroundServiceType="([^"]+)"/)[1].split('|')) types.set(t.trim().replace(/[A-Z]/g, (ch) => `_${ch.toLowerCase()}`), `${c.file}:${c.line}`);
      if (ev.pluginOptions['expo-location']?.isAndroidForegroundServiceEnabled || ev.pluginOptions['expo-location']?.isAndroidBackgroundLocationEnabled) types.set('location', 'expo-location plugin');
      if (ev.deps['react-native-track-player']) types.set('media_playback', 'react-native-track-player');
      const plain = p.has('android.permission.FOREGROUND_SERVICE') || ev.deps['react-native-background-actions'] || ev.deps['@notifee/react-native'] && find(ev, /asForegroundService\s*:\s*true/).length;
      if (!types.size && !plain) return { status: 'pass', detail: 'No Android foreground service found.' };
      if (!types.size) return {
        status: 'warn',
        detail: 'The app runs a foreground service but declares no service type. On Android 14 and later, startForeground() crashes without one, and Google Play asks for a declaration of each type.',
        fix: 'Add android:foregroundServiceType to the <service> in AndroidManifest.xml (for example dataSync or mediaPlayback), add the matching FOREGROUND_SERVICE_<TYPE> permission, and file the Foreground service declaration in the Play Console.',
        evidence: [p.has('android.permission.FOREGROUND_SERVICE') ? 'FOREGROUND_SERVICE permission' : 'foreground service library', ...['react-native-background-actions', '@notifee/react-native'].filter((d) => ev.deps[d])],
      };
      return {
        status: 'manual',
        detail: `The app declares ${types.size} foreground service type(s): ${list([...types.keys()])}. Google Play reviews each one against its allowed uses.`,
        fix: `Have you filed the Foreground service declaration in the Play Console (App content) for ${list([...types.keys()])}, with a short video of the feature that needs each one? Remove any type the app does not need.`,
        evidence: [...types].map(([t, src]) => `${t} (${src})`),
      };
    },
  },
  {
    id: 'store-android-special-permissions',
    area: 'Store review',
    title: 'Special Android permissions have an approved use',
    fix: 'Remove each special permission the app\'s core feature does not need. Keep exact alarms only for alarm, timer or calendar features, and file the matching Play Console declaration for each one kept.',
    rules: [PLAY('Exact alarm permission policy'), PLAY('Device and Network Abuse (battery optimization, drawing over apps)')],
    run: (ev) => {
      if (!hasAndroid(ev)) return NO_ANDROID;
      const SPECIAL = {
        'android.permission.USE_EXACT_ALARM': 'Allowed only for alarm clock, timer and calendar apps. Google Play rejects other apps that request it.',
        'android.permission.SCHEDULE_EXACT_ALARM': 'For features that need an alarm at an exact time. Google Play asks for a declaration, and Android 14 makes the user grant it in settings.',
        'android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS': 'Asking to skip battery optimization is allowed only when the core feature breaks without it. Google Play removes other apps that ask.',
        'android.permission.SYSTEM_ALERT_WINDOW': 'Drawing over other apps needs the user to grant it in settings, and Google Play removes apps that use it to cover or interfere with other apps.',
        'android.permission.BIND_DEVICE_ADMIN': 'Device admin is reserved for device management apps.',
      };
      const hits = [...perms(ev)].filter((x) => SPECIAL[x]);
      if (!hits.length) return { status: 'pass', detail: 'None of the special Android permissions this check covers is requested (exact alarms, battery optimization, drawing over other apps).' };
      return {
        status: 'warn',
        detail: `The app requests ${hits.length} special permission(s) that Google Play allows only for specific uses: ${list(hits.map(short))}.`,
        fix: `Remove ${list(hits.map(short))} unless the app's main feature needs it, and file the matching declaration in the Play Console for each one kept. A library can add these: check android/app/src/main/AndroidManifest.xml and the merged manifest.`,
        evidence: hits.map((x) => `${short(x)}: ${SPECIAL[x]}`),
      };
    },
  },
  {
    id: 'store-restricted-capabilities',
    area: 'Store review',
    title: 'VPN, monitoring and accessibility-service features meet store rules',
    fix: 'Publish VPN and device management apps from an organization developer account, file Google\'s VpnService or AccessibilityService declaration with a video and an in-app disclosure, and never sell or share the data these features see.',
    rules: [APPLE('5.4 VPN apps, 5.5 Mobile device management'), PLAY('VpnService policy'), PLAY('Use of the AccessibilityService API'), PLAY('Stalkerware')],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const ent = entitlements(ev);
      const comps = components(ev);
      const found = [];
      const vpn = find(ev, /NEVPNManager|NETunnelProviderManager|NEPacketTunnelProvider|VpnService\.Builder|extends\s+VpnService|:\s*VpnService\(\)/, ev.sourceFiles);
      if (vpn.length || comps.some((c) => /BIND_VPN_SERVICE/.test(c.attrs)) || [...ent.keys()].some((k) => /networkextension/.test(k)) || depsMatching(ev, /vpn/i).length) found.push('VPN: Apple requires an organization account and a declared data policy (5.4). Google Play requires the VpnService declaration and that the VPN is the core feature.');
      if ([...ent.keys()].some((k) => /family-controls/.test(k)) || find(ev, /import\s+FamilyControls|import\s+ManagedSettings|AuthorizationCenter\.shared/, ev.sourceFiles).length) found.push('Family Controls (Screen Time): needs Apple\'s approval of the entitlement; monitoring another person\'s device needs their notice (5.5, Google Play Stalkerware policy).');
      const a11y = comps.filter((c) => /BIND_ACCESSIBILITY_SERVICE/.test(c.attrs));
      if (a11y.length || find(ev, /extends\s+AccessibilityService|:\s*AccessibilityService\(\)/, ev.sourceFiles).length) found.push('Android AccessibilityService: Google Play allows it mainly for tools that help people with disabilities; any other use needs a declaration, a prominent in-app disclosure, consent and a video.');
      if (!found.length) return { status: 'pass', detail: 'No VPN, Screen Time monitoring or Android accessibility service found.' };
      return {
        status: 'warn',
        detail: `The app uses ${found.length} capability(ies) that both stores restrict to specific developers and uses.`,
        fix: 'For each item under "What the scan saw", file the store declaration it names and publish from an organization account where required. Remove the capability if it is not the app\'s core feature.',
        evidence: [...found, ...where(vpn, 2), ...a11y.map((c) => `${c.file}:${c.line}`)],
      };
    },
  },
  {
    id: 'store-cleartext-traffic',
    area: 'Security',
    title: 'The app does not allow unencrypted (http) connections',
    fix: 'Remove NSAllowsArbitraryLoads from Info.plist and usesCleartextTraffic="true" from AndroidManifest.xml, and move every server to https. If one host truly needs http, allow only that host.',
    rules: [APPLE('App Transport Security (exceptions need a reason at review)'), PLAY('Android network security configuration; Device and Network Abuse'), ...SEC('M5')],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const hard = [];
      const soft = [];
      for (const f of manifests(ev)) {
        const t = ev.read(f); const m = /android:usesCleartextTraffic="true"/.exec(t);
        if (m) hard.push(`${f}:${lineAt(t, m.index)} sets usesCleartextTraffic="true"`);
      }
      for (const f of ev.files.filter((p) => /res\/xml\/[\w-]+\.xml$/.test(p) && !/\/src\/debug\//.test(p))) {
        const t = ev.read(f); const m = /<base-config[^>]*cleartextTrafficPermitted="true"/.exec(t);
        if (m) hard.push(`${f}:${lineAt(t, m.index)} allows http to every host`);
      }
      const props = (ev.expo?.plugins ?? []).find((e) => Array.isArray(e) && e[0] === 'expo-build-properties')?.[1];
      if (props?.android?.usesCleartextTraffic === true) hard.push('app.json expo-build-properties sets android.usesCleartextTraffic to true');
      if (ev.expo?.ios?.infoPlist?.NSAppTransportSecurity?.NSAllowsArbitraryLoads === true) hard.push('app.json ios.infoPlist sets NSAllowsArbitraryLoads to true');
      for (const [d, v] of Object.entries(ev.expo?.ios?.infoPlist?.NSAppTransportSecurity?.NSExceptionDomains ?? {})) if (v?.NSExceptionAllowsInsecureHTTPLoads && !/^(localhost|127\.0\.0\.1)$/.test(d)) soft.push(`app.json allows http to ${d}`);
      for (const f of plists(ev)) {
        const t = ev.read(f);
        const m = /<key>NSAllowsArbitraryLoads<\/key>\s*<true\s*\/>/.exec(t);
        if (m) hard.push(`${f}:${lineAt(t, m.index)} sets NSAllowsArbitraryLoads to true`);
        for (const d of t.matchAll(/<key>([\w.-]+)<\/key>\s*<dict>((?:(?!<\/dict>)[\s\S])*?)<\/dict>/g)) {
          if (/<key>NSExceptionAllowsInsecureHTTPLoads<\/key>\s*<true\s*\/>/.test(d[2]) && !/^(localhost|127\.0\.0\.1)$/.test(d[1])) soft.push(`${f}:${lineAt(t, d.index)} allows http to ${d[1]}`);
        }
      }
      if (hard.length) return {
        status: 'fail',
        detail: 'The app allows unencrypted http connections to any server, so logins and personal data can be read or changed on public Wi-Fi. Apple asks for a reason at review.',
        fix: `Remove the setting at ${hard[0].split(' ')[0]}, move every server the app calls to https, and allow http only for a named host that cannot use https.`,
        evidence: hard,
      };
      if (soft.length) return {
        status: 'warn',
        detail: `The app allows unencrypted http to ${soft.length} named host(s). Data sent to them can be read on the network, and Apple asks why at review.`,
        fix: `Move ${list(soft.map((s) => s.split(' ').pop()))} to https and remove the exception, or write the reason in the App Review notes.`,
        evidence: soft,
      };
      return { status: 'pass', detail: 'No setting in the source allows unencrypted http connections.' };
    },
  },
  {
    id: 'store-android-debuggable',
    area: 'Security',
    title: 'Android release builds are not debuggable',
    fix: 'Remove android:debuggable="true" from AndroidManifest.xml and debuggable true from the release build type. Gradle sets it for debug builds only.',
    rules: [PLAY('Upload checks (debuggable builds are refused)'), ...SEC('M8')],
    run: (ev) => {
      if (!hasAndroid(ev)) return NO_ANDROID;
      const hits = [];
      for (const f of manifests(ev)) { const t = ev.read(f); const m = /android:debuggable="true"/.exec(t); if (m) hits.push(`${f}:${lineAt(t, m.index)}`); }
      for (const f of gradleFiles(ev)) {
        const t = ev.read(f);
        const rel = /release\s*\{([^{}]*(\{[^{}]*\}[^{}]*)*)\}/.exec(t);
        const m = rel && /(isDebuggable|debuggable)\s*=?\s*true/.exec(rel[1]);
        if (m) hits.push(`${f}:${lineAt(t, rel.index + rel[0].indexOf(m[0]))} (release build type)`);
      }
      if (!hits.length) return { status: 'pass', detail: 'No release build is marked debuggable.' };
      return { status: 'fail', detail: 'The Android release is marked debuggable. Google Play refuses debuggable uploads, and anyone with the phone could read the app\'s data and step through its code.', fix: `Remove the debuggable setting at ${hits[0]}.`, evidence: hits };
    },
  },
  {
    id: 'store-android-release-signing',
    area: 'Security',
    title: 'Android release is signed with a private upload key kept out of the code',
    fix: 'Create an upload key, sign release builds with it (or let EAS manage it), enroll in Play App Signing, and keep the keystore and its passwords out of git.',
    rules: [PLAY('Play App Signing; upload key requirements'), ...SEC('M1')],
    run: (ev) => {
      if (!hasAndroid(ev)) return NO_ANDROID;
      const keystores = (ev.tracked ?? []).filter((f) => /\.(jks|keystore)$/i.test(f) && !/(^|\/)debug\.keystore$/i.test(f));
      const passwords = [];
      const debugSigned = [];
      for (const f of gradleFiles(ev)) {
        const t = ev.read(f);
        const rel = /buildTypes\s*\{[\s\S]*?release\s*\{([^{}]*(\{[^{}]*\}[^{}]*)*)\}/.exec(t);
        if (rel && /signingConfig\s*=?\s*signingConfigs\.(debug|getByName\(\s*["']debug["']\s*\))/.test(rel[1])) debugSigned.push(`${f}:${lineAt(t, rel.index + rel[0].indexOf('release'))}`);
        for (const m of t.matchAll(/(storePassword|keyPassword)\s*=?\s*["'][^"'$]{4,}["']/g)) passwords.push(`${f}:${lineAt(t, m.index)} (${m[1]} typed into the build file)`);
      }
      if (keystores.length || passwords.length) return {
        status: 'fail',
        detail: `${keystores.length ? `A signing keystore is tracked by git (${list(keystores, 3)})` : 'A signing password is typed into a build file'}. Anyone with the code can sign an app as you.`,
        fix: `Remove ${keystores.length ? keystores[0] : 'the password'} from git history, enroll in Play App Signing and ask Google to reset the upload key, and read passwords from environment variables or gradle.properties outside the repository.`,
        evidence: [...keystores.map((k) => `${k} is tracked by git`), ...passwords],
      };
      if (debugSigned.length) {
        const managed = ev.files.includes('eas.json');
        return {
          status: managed ? 'warn' : 'fail',
          detail: `The release build type signs with the debug key (${debugSigned[0]}). Google Play refuses debug-signed uploads.${managed ? ' EAS Build replaces the key when it builds, so this matters only for local release builds.' : ''}`,
          fix: `In ${debugSigned[0].split(':')[0]}, create a release signingConfig that reads the upload keystore and passwords from gradle.properties or environment variables, and use it in buildTypes.release.`,
          evidence: debugSigned,
        };
      }
      return { status: 'pass', detail: 'No debug-signed release, tracked keystore or typed-in signing password found.' };
    },
  },
  {
    id: 'store-exported-components',
    area: 'Security',
    title: 'Android components other apps can open are protected',
    fix: 'Set android:exported="false" on every activity, service, receiver and provider that other apps do not need, or protect it with android:permission.',
    rules: [PLAY('App Security Improvement program'), ...SEC('M8')],
    run: (ev) => {
      if (!hasAndroid(ev)) return NO_ANDROID;
      const comps = components(ev);
      if (!comps.length) return { status: 'pass', detail: 'No Android manifest components in the source. Expo and library components appear only in the merged manifest at build time.' };
      const open = comps.filter((c) => {
        if (c.exported !== 'true' || /android:(permission|readPermission|writePermission)=/.test(c.attrs)) return false;
        if (c.kind === 'provider') return true;
        const filters = /<intent-filter/.test(c.body);
        if (c.kind === 'activity' || c.kind === 'activity-alias') return !filters;
        if (c.kind === 'receiver') return !filters || [...c.body.matchAll(/<action android:name="([^"]+)"/g)].some((m) => !/^android\./.test(m[1]));
        return true; // services
      });
      if (!open.length) return { status: 'pass', detail: `None of the ${comps.length} components in the source manifests is open to other apps without protection.` };
      return {
        status: 'warn',
        detail: `${open.length} Android component(s) are exported with no permission, so any app on the phone can start them or read from them.`,
        fix: `Set android:exported="false" on ${list(open.map((c) => c.name), 4)} unless another app must reach it, and add android:permission if it must.`,
        evidence: open.slice(0, 8).map((c) => `${c.kind} ${c.name} at ${c.file}:${c.line}`),
      };
    },
  },
  {
    id: 'store-deep-link-verification',
    area: 'Security',
    title: 'App links and sign-in redirects cannot be taken over by another app',
    fix: 'Add android:autoVerify="true" to https intent filters and host assetlinks.json on the domain, and use the authorization code flow with PKCE for sign-in redirects that come back through a custom scheme.',
    rules: [PLAY('Android App Links verification'), APPLE('Universal Links (associated domains)'), ...SEC('M3')],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const hits = [];
      for (const f of manifests(ev)) {
        const t = ev.read(f);
        for (const m of t.matchAll(/<intent-filter([^>]*)>([\s\S]*?)<\/intent-filter>/g)) {
          if (/android\.intent\.action\.VIEW/.test(m[2]) && /android:scheme="https?"/.test(m[2]) && !/autoVerify="true"/.test(m[1])) hits.push(`${f}:${lineAt(t, m.index)} https link without autoVerify`);
        }
      }
      for (const [i, filt] of (ev.expo?.android?.intentFilters ?? []).entries()) {
        if ([].concat(filt.data ?? []).some((d) => /^https?$/.test(d?.scheme)) && !filt.autoVerify) hits.push(`app.json android.intentFilters[${i}] https link without autoVerify`);
      }
      const implicit = find(ev, /response_?[Tt]ype\s*[:=]\s*(['"]token['"]|ResponseType\.Token)|flowType\s*:\s*['"]implicit['"]|usePKCE\s*:\s*false/);
      for (const h of implicit) hits.push(`${at(h)} signs in without PKCE (token returned in the redirect)`);
      if (!hits.length) return { status: 'pass', detail: 'No unverified https app links and no sign-in redirect without PKCE found.' };
      return {
        status: 'warn',
        detail: `${hits.length} link or sign-in setting(s) can be claimed by another app on the phone, which could then receive the user's sign-in code or the link's data.`,
        fix: 'Add android:autoVerify="true" to each https intent filter and publish /.well-known/assetlinks.json on that domain. For sign-in, use the authorization code flow with PKCE (the default in expo-auth-session and Supabase\'s pkce flowType).',
        evidence: hits,
      };
    },
  },
  {
    id: 'store-insecure-token-storage',
    area: 'Security',
    title: 'Login tokens are kept in the phone\'s secure storage',
    fix: 'Keep tokens and passwords in the Keychain or Android Keystore (expo-secure-store, react-native-keychain, flutter_secure_storage, EncryptedSharedPreferences), not in AsyncStorage, SharedPreferences or UserDefaults.',
    rules: [...SEC('M9'), { region: 'US-CA', law: 'CCPA/CPRA data-breach right to sue', cite: 'Civ. Code 1798.150' }],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const KEY = '[^\'"`\\n]*(token|jwt|session|password|passwd|secret|refresh|credential|api_?key|apikey)[^\'"`\\n]*';
      const hits = [
        ...find(ev, new RegExp(`AsyncStorage\\.(setItem|multiSet)\\(\\s*\\[?\\s*\\[?\\s*['"\`]${KEY}['"\`]|AsyncStorage\\.setItem\\(\\s*[A-Z_]*(TOKEN|SESSION|PASSWORD|SECRET|AUTH)[A-Z_]*\\s*,`, 'i')).map((h) => ({ ...h, how: 'AsyncStorage' })),
        ...find(ev, new RegExp(`\\.putString\\(\\s*"${KEY}"`, 'i')).map((h) => ({ ...h, how: 'SharedPreferences' })),
        ...find(ev, new RegExp(`(prefs|preferences|sharedPreferences|sp)\\w*\\.setString\\(\\s*['"]${KEY}['"]`, 'i')).map((h) => ({ ...h, how: 'SharedPreferences (Flutter)' })),
        ...find(ev, new RegExp(`UserDefaults[^\\n]*\\.set\\([^\\n]*forKey:\\s*"${KEY}"`, 'i')).map((h) => ({ ...h, how: 'UserDefaults' })),
        ...find(ev, new RegExp(`(storage|mmkv)\\.set\\(\\s*['"]${KEY}['"]`, 'i')).filter((h) => /new MMKV\(\s*\)|createMMKV\(\s*\)/.test(ev.code(h.file))).map((h) => ({ ...h, how: 'unencrypted MMKV' })),
      ];
      // Supabase's React Native setup keeps the session (access and refresh tokens) in whatever storage it is given.
      for (const h of find(ev, /createClient\([\s\S]{0,400}?storage\s*:\s*AsyncStorage/)) if (!/SecureStore|LargeSecureStore|Keychain/.test(ev.code(h.file))) hits.push({ ...h, how: 'Supabase session in AsyncStorage' });
      if (!hits.length) return { status: 'pass', detail: 'No login token or password written to plain device storage was found.' };
      const backup = ev.expo ? ev.expo.android?.allowBackup !== false : manifests(ev).some((f) => /android:allowBackup="true"/.test(ev.read(f)));
      return {
        status: 'warn',
        detail: `${hits.length} place(s) save a login token, session or password in plain device storage, which other tools can read on a rooted phone or from a backup.${backup && hasAndroid(ev) ? ' Android backups are on (allowBackup), so this storage is also copied to the user\'s cloud backup.' : ''}`,
        fix: `Move these values to secure storage (expo-secure-store, react-native-keychain, flutter_secure_storage or EncryptedSharedPreferences), starting at ${at(hits[0])}. For Supabase, use the LargeSecureStore pattern from Supabase's React Native guide.${backup && hasAndroid(ev) ? ' Set android.allowBackup to false in app.json (or the manifest) unless backups are needed.' : ''}`,
        evidence: hits.slice(0, 8).map((h) => `${at(h)} (${h.how})`),
      };
    },
  },
  {
    id: 'store-bundled-server-keys',
    area: 'Security',
    title: 'Server-only keys are not built into the app',
    fix: 'Call AI, email, SMS and admin APIs from your server or an edge function, keep their keys there, and have the app call your server with the user\'s session.',
    rules: [...SEC('M1'), { region: 'US-CA', law: 'CCPA/CPRA data-breach right to sue', cite: 'Civ. Code 1798.150' }],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const SERVER = 'SECRET|SERVICE_ROLE|PRIVATE_KEY|OPENAI|ANTHROPIC|CLAUDE|GEMINI|GROQ|MISTRAL|ELEVENLABS|REPLICATE|DEEPSEEK|PERPLEXITY|SENDGRID|RESEND|POSTMARK|MAILGUN|TWILIO_AUTH';
      const hits = [];
      const envNames = new RegExp(`\\bEXPO_PUBLIC_[A-Z0-9_]*(${SERVER})[A-Z0-9_]*\\b`);
      for (const f of [...appFiles(ev), ...ev.textFiles.filter((p) => /(^|\/)\.env[^/]*$|app\.config\.|eas\.json$/.test(p))]) {
        const t = ev.read(f); const m = envNames.exec(t);
        if (m) hits.push(`${f}:${lineAt(t, m.index)}: ${m[0]} is built into the app because of its EXPO_PUBLIC_ prefix`);
      }
      const rnEnv = new RegExp(`from\\s+['"](@env|react-native-dotenv)['"]|Config\\.[A-Z0-9_]*(${SERVER})`);
      for (const h of find(ev, rnEnv)) {
        const names = [...ev.read(h.file).matchAll(new RegExp(`\\b[A-Z0-9_]*(${SERVER})[A-Z0-9_]*\\b`, 'g'))].map((m) => m[0]);
        if (names.length) hits.push(`${at(h)}: ${names[0]} is read through react-native-config or @env, which builds every value into the app`);
      }
      for (const h of find(ev, new RegExp(`(String\\.fromEnvironment|dotenv\\.env\\[|dotenv\\.get\\()\\s*\\(?\\s*['"][A-Z0-9_]*(${SERVER})`))) hits.push(`${at(h)}: a server key is read inside the Flutter app`);
      const direct = find(ev, /api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|api\.elevenlabs\.io|api\.groq\.com|api\.replicate\.com|api\.sendgrid\.com|api\.resend\.com|api\.twilio\.com/).filter((h) => /Authorization|x-api-key|xi-api-key|Bearer|apiKey|api_key|key=/.test(ev.code(h.file)));
      for (const h of direct) hits.push(`${at(h)}: the app calls a paid API directly with a key`);
      for (const h of find(ev, /new\s+(OpenAI|Anthropic)\s*\(|dangerouslyAllowBrowser\s*:\s*true|GoogleGenerativeAI\s*\(/)) if (!hits.some((x) => x.startsWith(h.file))) hits.push(`${at(h)}: an AI SDK client is created inside the app`);
      for (const [k, v] of Object.entries(ev.expo?.extra ?? {})) if (typeof v === 'string' && v.length >= 20 && /secret|service_?role|private|openai|anthropic/i.test(k)) hits.push(`app.json expo.extra.${k}: a server key is stored in the app config, which ships in the app`);
      if (!hits.length) return { status: 'pass', detail: 'No server-only key is read or used inside the app code.' };
      return {
        status: 'fail',
        detail: `${hits.length} place(s) put a server-only key inside the app. Anyone can unpack the app and use the key, running up your bill or reading your data. This report does not show key values.`,
        fix: `Move the call to your server or an edge function and keep the key there, then revoke and replace the key. Start with ${hits[0].split(':').slice(0, 2).join(':')}.`,
        evidence: hits.slice(0, 8),
      };
    },
  },
  {
    id: 'store-tls-validation',
    area: 'Security',
    title: 'The app checks server certificates',
    fix: 'Delete the code that accepts any certificate (trust-all TrustManager, hostname verifier that returns true, handler.proceed() on SSL errors, badCertificateCallback returning true) and let the system validate certificates.',
    rules: [...SEC('M5'), PLAY('App Security Improvement program (unsafe TrustManager, SSL error handler)')],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const PATTERNS = [
        [/checkServerTrusted\s*\([^)]*\)\s*(:\s*Unit\s*)?(throws\s+[\w.,\s]+)?\{\s*\}/, 'a TrustManager whose checkServerTrusted accepts every certificate'],
        [/HostnameVerifier\s*\{\s*_?\w*,\s*_?\w*\s*->\s*true\s*\}|verify\s*\(\s*(String|\w+\s*:\s*String)[^)]*\)\s*(:\s*Boolean)?\s*\{\s*return\s+true|ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|hostnameVerifier\s*\{\s*_\s*,\s*_\s*->\s*true\s*\}/, 'a hostname verifier that accepts every host'],
        [/onReceivedSslError[\s\S]{0,300}?\.proceed\(\s*\)/, 'a WebView that continues past SSL errors (handler.proceed())'],
        [/badCertificateCallback\s*=\s*\([^)]*\)\s*(=>\s*true|\{\s*return\s+true)/, 'a Dart HttpClient that accepts bad certificates'],
        [/rejectUnauthorized\s*:\s*false|disableAllSecurity\s*:\s*true|trustAllCerts/, 'a request setting that turns off certificate checks'],
        [/\.useCredential\s*,\s*URLCredential\(\s*trust:\s*\w+\.protectionSpace\.serverTrust!?\s*\)/, 'a URLSession delegate that trusts any server'],
      ];
      const hits = PATTERNS.flatMap(([re, what]) => find(ev, re).filter((h) => !/URLSession/.test(what) || !/SecTrustEvaluate/.test(ev.code(h.file))).map((h) => `${at(h)}: ${what}`));
      if (!hits.length) return { status: 'pass', detail: 'No code that turns off certificate checks was found.' };
      return { status: 'fail', detail: `${hits.length} place(s) turn off certificate checks, so anyone on the same network can read and change the app's traffic, including logins.`, fix: `Remove the code at ${hits[0].split(':').slice(0, 2).join(':')} and let the system validate certificates. For a development server, use a trusted certificate instead.`, evidence: hits };
    },
  },
  {
    id: 'store-webview-bridge',
    area: 'Security',
    title: 'WebViews do not give web pages access to the app',
    fix: 'Limit WebViews to your own https pages (originWhitelist with your domain), check the origin in onMessage, remove addJavascriptInterface for pages you do not control, and turn off file access from file URLs.',
    rules: [...SEC('M4, M8'), PLAY('App Security Improvement program (WebView)')],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const hits = [
        ...find(ev, /addJavascriptInterface\(/).map((h) => `${at(h)}: addJavascriptInterface exposes app code to the page`),
        ...find(ev, /setAllowFileAccessFromFileURLs\(\s*true|setAllowUniversalAccessFromFileURLs\(\s*true|allowFileAccessFromFileURLs(=\{true\}|\s*=\s*true)|allowUniversalAccessFromFileURLs(=\{true\}|\s*=\s*true)/).map((h) => `${at(h)}: pages loaded from files can read other files or sites`),
        ...find(ev, /originWhitelist=\{\s*\[\s*['"]\*['"]\s*\]\s*\}/).filter((h) => /onMessage=/.test(ev.code(h.file)) && /uri\s*:\s*(?!['"`]file:)/.test(ev.code(h.file)) && !/nativeEvent\.url|event\.nativeEvent\.origin|startsWith\(\s*['"]https:\/\//.test(ev.code(h.file)))
          .map((h) => `${at(h)}: a WebView open to every origin passes page messages to the app without checking where they came from`),
      ];
      if (!hits.length) return { status: 'pass', detail: 'No WebView bridge or file access setting that a web page could abuse was found.' };
      return { status: 'warn', detail: `${hits.length} WebView setting(s) let a web page reach into the app. If the WebView ever shows a page you do not control, that page can call app code or read files.`, fix: `At ${hits[0].split(':').slice(0, 2).join(':')}, limit the WebView to your own https domain and check the origin of each message before acting on it.`, evidence: hits };
    },
  },
  {
    id: 'store-weak-crypto',
    area: 'Security',
    title: 'Encryption in the app uses a sound mode and no built-in key',
    fix: 'Use AES-GCM (or the platform\'s CryptoKit / Jetpack Security / expo-crypto helpers) with a random IV for each message, and keep keys in the Keychain or Android Keystore, never in the code.',
    rules: [...SEC('M10')],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const PATTERNS = [
        [/Cipher\.getInstance\(\s*"(AES|DES|DESede|RC4|ARCFOUR|Blowfish)(\/ECB[^"]*)?"\s*\)|Cipher\.getInstance\(\s*"[^"]*\/ECB\//, 'ECB mode or an old cipher (Java/Kotlin)'],
        [/kCCOptionECBMode|kCCAlgorithmDES|kCCAlgorithm3DES/, 'ECB mode or DES (CommonCrypto)'],
        [/AESMode\.ecb|IV\.fromLength\(/, 'ECB mode or an all-zero IV (Dart encrypt)'],
        [/CryptoJS\.mode\.ECB|createCipheriv\(\s*['"](aes-\d+-ecb|des)/i, 'ECB mode or DES (JavaScript)'],
        [/CryptoJS\.(AES|TripleDES|DES|RC4|Rabbit)\.(en|de)crypt\([^,]+,\s*['"`][^'"`]{4,}['"`]/, 'a key typed into the code (CryptoJS)'],
        [/Key\.fromUtf8\(\s*['"][^'"]{4,}['"]|SecretKeySpec\(\s*"[^"]{4,}"\.(toByteArray|getBytes)|SymmetricKey\(\s*data:\s*"[^"]{4,}"/, 'an encryption key typed into the code'],
      ];
      const hits = PATTERNS.flatMap(([re, what]) => find(ev, re).map((h) => `${at(h)}: ${what}`));
      if (!hits.length) return { status: 'pass', detail: 'No weak cipher mode or key typed into the code was found.' };
      return { status: 'fail', detail: `${hits.length} place(s) encrypt data in a way that can be undone without the user: ECB mode, a fixed IV, an old cipher, or a key written into the code that anyone can pull from the app.`, fix: `At ${hits[0].split(':').slice(0, 2).join(':')}, switch to AES-GCM with a random IV and keep the key in the Keychain or Android Keystore.`, evidence: hits };
    },
  },
  {
    id: 'store-sensitive-logs',
    area: 'Security',
    title: 'The app does not write tokens or passwords to the device log',
    fix: 'Remove log calls that print tokens, sessions, passwords or codes, and strip console logs from release builds (babel-plugin-transform-remove-console in React Native).',
    rules: [...SEC('M6')],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const stripped = ev.files.some((f) => /(^|\/)(babel\.config\.[cm]?js|\.babelrc(\.json)?)$/.test(f) && /transform-remove-console/.test(ev.read(f)));
      const CALL = /\b(console\.(log|info|debug|warn)|Log\.[dviwe]|debugPrint|print|NSLog|os_log|Logger\.\w+|logger\.\w+)\s*\(([^\n]*)\)/;
      const SECRET = /\b(access_?token|refresh_?token|id_?token|accessToken|refreshToken|idToken|password|passwd|jwt|apiKey|api_key|secret|otp|session)\b/i;
      const hits = [];
      for (const f of appFiles(ev)) {
        if (!CALL.test(ev.code(f))) continue;
        ev.read(f).split('\n').forEach((l, i) => {
          if (/^\s*(\/\/|\*)/.test(l) || /__DEV__|kDebugMode|isDebug|BuildConfig\.DEBUG/.test(l)) return;
          const m = l.match(CALL);
          if (!m) return;
          if (/^console\./.test(m[1]) && stripped) return;
          // Only identifiers count: drop string literal text but keep ${...} expressions.
          const args = m[3].replace(/`([^`]*)`/g, (_, s) => (s.match(/\$\{[^}]*\}/g) ?? []).join(' ')).replace(/'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"/g, ' ');
          if (SECRET.test(args)) hits.push(`${f}:${i + 1}`);
        });
      }
      if (!hits.length) return { status: 'pass', detail: stripped ? 'Console logs are stripped from release builds, and no native log prints a token or password.' : 'No log call prints a token, session or password.' };
      return { status: 'warn', detail: `${hits.length} log call(s) print a token, session, password or code. Release builds keep these logs, and other tools on the phone or a crash report can read them.`, fix: `Remove the value from the log at ${hits[0]}${hits.length > 1 ? ' and the others listed' : ''}, or log only that it exists. In React Native, add babel-plugin-transform-remove-console for production.`, evidence: hits.slice(0, 8) };
    },
  },
  {
    id: 'store-safetynet',
    area: 'Store review',
    title: 'The app does not rely on the retired SafetyNet Attestation API',
    fix: 'Replace SafetyNet Attestation with the Play Integrity API (and App Attest on iOS), and verify the verdict on your server.',
    rules: [PLAY('Broken Functionality; SafetyNet Attestation shutdown (migrate to Play Integrity)')],
    run: (ev) => {
      if (!hasAndroid(ev)) return NO_ANDROID;
      const hits = [
        ...gradleFiles(ev).filter((f) => /play-services-safetynet/.test(ev.read(f))).map((f) => `${f}: play-services-safetynet dependency`),
        ...find(ev, /SafetyNet\.getClient|SafetyNetApi|SafetyNetClient/, ev.sourceFiles).map((h) => `${at(h)}: SafetyNet call`),
        ...depsMatching(ev, /safetynet|safety_net/i).map((d) => `package ${d}`),
      ];
      if (!hits.length) return { status: 'pass', detail: 'No SafetyNet use found.' };
      return { status: 'fail', detail: 'The app uses SafetyNet Attestation, which Google has shut down. Device checks that depend on it fail, which can lock users out of sign-in or payments.', fix: `Replace SafetyNet with the Play Integrity API and check the verdict on your server. Start with ${hits[0].split(':')[0]}.`, evidence: hits };
    },
  },
  {
    id: 'store-play-billing-version',
    area: 'Store review',
    title: 'Google Play Billing Library is a version Google still accepts',
    fix: 'Update to Play Billing Library 8 or later (or a RevenueCat, react-native-iap or expo-iap version built on it). Google blocks new apps and updates that use a deprecated version each August.',
    rules: [PLAY('Play Billing Library deprecation schedule')],
    run: (ev) => {
      if (!hasAndroid(ev)) return NO_ANDROID;
      const gradle = gradleText(ev);
      const m = gradle.match(/com\.android\.billingclient:billing(?:-ktx)?:(\d+)\.(\d+)/) ?? gradle.match(/billing(?:-ktx)?\s*=\s*"(\d+)\.(\d+)/);
      const rc = depVersion(ev, 'react-native-purchases');
      if (m && +m[1] < 8) return { status: 'fail', detail: `The app uses Play Billing Library ${m[1]}.${m[2]}. Since 31 August 2026 (extensions ended 1 November 2026), Google Play blocks new apps and updates on version 7 and older.`, fix: 'Update com.android.billingclient:billing to version 8 or later and test purchases, since some methods changed.', evidence: [`billing ${m[1]}.${m[2]} in the Gradle files`] };
      if (rc && rc[0] < 8) return { status: 'warn', detail: `react-native-purchases ${rc.join('.')} is built on a Play Billing Library version Google no longer accepts for updates.`, fix: 'Upgrade react-native-purchases to the current major version and test purchases in a Play test track.', evidence: [`react-native-purchases ${rc.join('.')}`] };
      if (m || rc || iap(ev)) return { status: 'pass', detail: `No deprecated Play Billing Library version found${m ? ` (billing ${m[1]}.${m[2]})` : ''}. Library wrappers set the version at build time, so check the Play Console's warnings after each upload.` };
      return { status: 'pass', detail: 'No Google Play Billing use found.' };
    },
  },
  {
    id: 'store-play-console-declarations',
    area: 'Store review',
    title: 'Play Console declarations match what the code uses',
    fix: 'In the Play Console (App content), answer the Advertising ID, Ads, Financial features and Health apps declarations to match the SDKs and features in the app. Every app must submit the Financial features and Health apps forms, even with "none".',
    rules: [PLAY('Advertising ID declaration'), PLAY('Ads declaration'), PLAY('Financial features declaration'), PLAY('Health apps declaration')],
    run: (ev) => {
      if (!hasAndroid(ev)) return NO_ANDROID;
      const p = perms(ev);
      const ads = depsMatching(ev, AD_SDK);
      const idUsers = [...ads, ...depsMatching(ev, /^(@react-native-firebase\/analytics|firebase_analytics|react-native-appsflyer|appsflyer_sdk|react-native-adjust|adjust_sdk|react-native-fbsdk-next|facebook_app_events|react-native-branch)$/)];
      const fin = depsMatching(ev, /^(react-native-plaid-link-sdk|plaid_flutter|ethers|web3|@solana\/web3\.js|@walletconnect\/.+|@reown\/.+|bitcoinjs-lib|viem|wagmi|@coinbase\/.+|@stripe\/stripe-terminal-react-native|@moov-io\/.+|dwolla.*|unit-.+|@unit-finance\/.+)$/);
      const health = [...depsMatching(ev, HEALTH_DEPS), ...[...p].filter((x) => /^android\.permission\.health\./.test(x)).map(short)];
      const items = [
        (p.has('com.google.android.gms.permission.AD_ID') || idUsers.length) && `Advertising ID: answer "Yes, the app uses advertising ID" (${list(p.has('com.google.android.gms.permission.AD_ID') ? ['AD_ID permission', ...idUsers] : idUsers, 4)}).`,
        ads.length && `Ads: answer "Yes, my app contains ads" (${list(ads, 3)}). The store listing shows the "Contains ads" label.`,
        fin.length && `Financial features: the answer is not "none" (${list(fin, 3)}).`,
        health.length && `Health apps: the answer is not "none" (${list(health, 3)}).`,
      ].filter(Boolean);
      if (!items.length) return { status: 'pass', detail: 'No ads, advertising ID, financial or health SDKs found. Every Play app must still submit the Financial features and Health apps forms, answering "none".' };
      return { status: 'manual', detail: `The code shows ${items.length} Play Console declaration(s) that must not be answered "no" or "none". A wrong answer blocks releases or removes the app.`, fix: 'Do the answers in Play Console App content match each item under "What the scan saw"?', evidence: items };
    },
  },
  {
    id: 'store-background-modes',
    area: 'Store review',
    title: 'iPhone background modes and "Always" location match real features',
    fix: 'Remove each UIBackgroundModes entry and the "Always" location request unless a feature needs it (audio playback, calls, background location tracking), and describe that feature in the App Review notes.',
    rules: [APPLE('2.5.4 (background services)'), APPLE('5.1.5 (location services)')],
    run: (ev) => {
      if (!hasIos(ev)) return NO_IOS;
      const deps = Object.keys(allDeps(ev)).join(' ');
      const code = (re) => find(ev, re, ev.sourceFiles).length > 0;
      const NEED = {
        audio: () => /expo-av|expo-audio|expo-video|react-native-track-player|react-native-sound|react-native-video|react-native-audio|just_audio|audioplayers|audio_service|agora|livekit|webrtc|twilio/.test(deps) || code(/AVAudioPlayer|AVPlayer\b|AVAudioSession/),
        voip: () => /callkeep|voip-push|callkit|flutter_callkit|twilio-voice|agora|stream-video|livekit|webrtc/i.test(deps) || code(/CXProvider|PKPushRegistry/),
        location: () => code(/startLocationUpdatesAsync|startGeofencingAsync|allowsBackgroundLocationUpdates|startMonitoringSignificantLocationChanges|enableBackgroundMode|requestBackgroundPermissionsAsync/) || /background-geolocation|background_location/.test(deps),
        fetch: () => /background-fetch|background-task|workmanager|background_fetch/.test(deps) || code(/BGTaskScheduler|registerTaskAsync/),
        processing: () => /background-fetch|background-task|workmanager|background_fetch/.test(deps) || code(/BGTaskScheduler|BGProcessingTask|registerTaskAsync/),
        'remote-notification': () => /notifications|messaging|onesignal|notifee|push/i.test(deps) || code(/registerForRemoteNotifications/),
        'bluetooth-central': () => /ble-plx|ble-manager|flutter_blue|bluetooth/i.test(deps) || code(/CBCentralManager/),
      };
      const modes = backgroundModes(ev);
      const unused = [...modes].filter(([m]) => NEED[m] && !NEED[m]()).map(([m, src]) => `${m} (declared in ${src}) with no feature found that needs it`);
      const always = typeof ev.iosStrings.NSLocationAlwaysAndWhenInUseUsageDescription === 'string' || ev.pluginOptions['expo-location']?.locationAlwaysAndWhenInUsePermission;
      if (always && !NEED.location()) unused.push('"Always" location permission text is set, but no background location code was found');
      if (!modes.size && !always) return { status: 'pass', detail: 'The app declares no iPhone background modes and no "Always" location access.' };
      if (!unused.length) return { status: 'pass', detail: `Each declared background mode (${list([...modes.keys()])}) has code that uses it.` };
      return { status: 'warn', detail: `${unused.length} background permission(s) have no feature in the code that needs them. Apple rejects apps that declare background modes or "Always" location they do not use.`, fix: `Remove ${list(unused.map((u) => u.split(' ')[0]))} from UIBackgroundModes or the location plugin options, or point the reviewer to the feature that uses it in the App Review notes.`, evidence: unused };
    },
  },
  {
    id: 'store-remote-code',
    area: 'Store review',
    title: 'The app does not download and run code',
    fix: 'Ship all executable code in the store build. Over-the-air JavaScript updates (expo-updates, CodePush) are allowed for fixes that do not change what the app is for, but eval of downloaded code and loading downloaded dex files are not.',
    rules: [APPLE('2.5.2, 3.3.1(B) of the Developer Program License Agreement'), PLAY('Device and Network Abuse (downloading executable code)')],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const hits = [
        ...find(ev, /\bDexClassLoader\b|\bInMemoryDexClassLoader\b/, ev.sourceFiles).map((h) => `${at(h)}: loads dex code at run time`),
        ...find(ev, /\beval\s*\(\s*(await\s+)?\w*(response|res|data|body|script|remote|code|text|payload)\w*\b|new\s+Function\s*\(\s*(await\s+)?\w*(response|data|body|script|remote|code|text|payload)/i)
          .filter((h) => /fetch\(|axios|XMLHttpRequest|\.get\(/.test(ev.code(h.file))).map((h) => `${at(h)}: runs text fetched from the network as code`),
        ...depsMatching(ev, /jspatch|rollout|react-native-dynamic-bundle|react-native-remote-component/i).map((d) => `package ${d} loads code after install`),
      ];
      if (!hits.length) return { status: 'pass', detail: 'No code that downloads and runs new executable code was found.' };
      return { status: 'warn', detail: `${hits.length} place(s) appear to run code downloaded after install. Both stores ban this, and Apple can end the developer account for it.`, fix: `Remove the run-time code loading at ${hits[0].split(':').slice(0, 2).join(':')}. Ship the code in the build, or use expo-updates or CodePush within Apple's rules for JavaScript updates.`, evidence: hits };
    },
  },
  {
    id: 'store-backend-reachable',
    area: 'Store review',
    title: 'The app calls servers a reviewer can reach',
    fix: 'Point release builds at your public https server by domain name. Reviewers are outside your network and often on IPv6-only networks, so localhost, private addresses, tunnels and fixed IPv4 addresses fail at review.',
    rules: [APPLE('2.1(a) App Completeness'), APPLE('2.5.5 (IPv6-only networks)')],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const DEV = /__DEV__|kDebugMode|isDev|IS_DEV|development|DEBUG|NODE_ENV|emulator|simulator|\?\?|\|\|/i;
      const local = lines(ev, /['"`](https?|wss?):\/\/(localhost|127\.0\.0\.1|0\.0\.0\.0|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|[\w-]+\.ngrok(-free)?\.(io|app|dev)|[\w-]+\.local\b|[\w.-]+\.loca\.lt|[\w-]+\.trycloudflare\.com)/, appFiles(ev), DEV);
      const ipv4 = lines(ev, /['"`]https?:\/\/(?!(127|10|192\.168|0)\.)(\d{1,3}\.){3}\d{1,3}[:/'"`]/, appFiles(ev), DEV);
      if (!local.length && !ipv4.length) return { status: 'pass', detail: 'No development or fixed-IP server address found in the app code.' };
      return {
        status: 'warn',
        detail: `${local.length ? `${local.length} server address(es) point to a development machine or tunnel` : ''}${local.length && ipv4.length ? ', and ' : ''}${ipv4.length ? `${ipv4.length} use a fixed IPv4 address, which fails on IPv6-only networks` : ''}. If a release build uses them, the reviewer sees network errors and rejects the app under guideline 2.1.`,
        fix: `Replace the address at ${at((local[0] ?? ipv4[0]))} with your public https domain, or wrap it in a __DEV__ check so release builds never use it.`,
        evidence: where([...local, ...ipv4], 8),
      };
    },
  },
  {
    id: 'store-placeholder-content',
    area: 'Store review',
    title: 'No placeholder text or unfinished screens',
    fix: 'Replace "lorem ipsum", "coming soon" and TODO text with real content, or hide the unfinished feature before you submit.',
    rules: [APPLE('2.1(a), 2.2 (no demo or beta content)'), PLAY('Minimum Functionality')],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const hits = lines(ev, /[Ll]orem ipsum|\b[Cc]oming [Ss]oon\b|COMING SOON|>\s*(?:TODO|TBD|FIXME)\b|['"`](?:TODO|TBD|[Pp]laceholder text)['"`]/, uiFiles(ev), /placeholder=|placeholder:|accessibilityHint/);
      if (!hits.length) return { status: 'pass', detail: 'No placeholder text found in the app screens.' };
      return { status: 'warn', detail: `${hits.length} screen text(s) look unfinished ("lorem ipsum", "coming soon" or TODO). Apple rejects apps with placeholder content as incomplete.`, fix: `Replace the text at ${at(hits[0])} with real content, or hide the feature until it works.`, evidence: where(hits, 8) };
    },
  },
  {
    id: 'store-template-leftovers',
    area: 'Store review',
    title: 'App ID and screens are not left from a template',
    fix: 'Set a bundle identifier and package name on your own domain (for example com.yourbrand.app) and replace the starter screens. Google Play refuses com.example package names, and Apple rejects unchanged templates under 4.3.',
    rules: [APPLE('4.3 (spam), 2.1(a)'), PLAY('Spam and Minimum Functionality; package name rules')],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const BAD = /^(com\.example|com\.yourcompany|com\.mycompany|com\.companyname|org\.reactjs\.native\.example|io\.ionic\.starter|com\.test)(\.|$)/i;
      const ids = [
        ['app.json ios.bundleIdentifier', ev.expo?.ios?.bundleIdentifier], ['app.json android.package', ev.expo?.android?.package],
        ...gradleFiles(ev).flatMap((f) => [...ev.read(f).matchAll(/applicationId\s*=?\s*["']([\w.]+)["']/g)].map((m) => [f, m[1]])),
        ...capConfigs(ev).map((f) => [f, ev.read(f).match(/appId["']?\s*:\s*["']([\w.]+)["']/)?.[1]]),
        ...cordovaConfigs(ev).map((f) => [f, ev.read(f).match(/<widget[^>]*\bid="([\w.]+)"/)?.[1]]),
      ].filter(([, id]) => id && BAD.test(id));
      const text = lines(ev, /Open up App\.(js|tsx?) to start working on your app|Edit app\/\(tabs\)\/index\.tsx to see changes|You have pushed the button this many times|Welcome to React Native|Tap the Explore tab to learn more|This app includes example code to help you get started/, uiFiles(ev));
      if (ids.length) return { status: 'fail', detail: `The app ID is still a template value (${ids.map(([, id]) => id).join(', ')}). Google Play refuses com.example package names, and the ID cannot change after the first upload.`, fix: `Change ${ids[0][0]} to an ID on your own domain, such as com.yourbrand.${(ev.appName ?? 'app').toLowerCase().replace(/[^a-z0-9]/g, '') || 'app'}, before the first upload.`, evidence: ids.map(([f, id]) => `${f}: ${id}`) };
      if (text.length) return { status: 'warn', detail: 'Starter template text is still in the app screens. Apple rejects unchanged templates as spam (4.3) or incomplete (2.1).', fix: `Replace the starter screen at ${at(text[0])} with the app's real content.`, evidence: where(text) };
      return { status: 'pass', detail: 'The app ID and screens do not match known starter templates.' };
    },
  },
  {
    id: 'store-trademark-names',
    area: 'Store review',
    title: 'The app name does not use another company\'s brand',
    fix: 'Choose a name that does not include another company\'s product or brand (Apple, iPhone, ChatGPT, Instagram and similar) or a government agency. Describe compatibility in the description instead, for example "works with".',
    rules: [APPLE('4.1, 5.2.1, 5.2.5'), PLAY('Impersonation; Intellectual Property')],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const names = [
        ['app.json name', ev.expo?.name], ['app.json ios.infoPlist.CFBundleDisplayName', ev.expo?.ios?.infoPlist?.CFBundleDisplayName],
        ...plists(ev).flatMap((f) => [...ev.read(f).matchAll(/<key>CFBundle(Display)?Name<\/key>\s*<string>([^<$]+)<\/string>/g)].map((m) => [f, m[2]])),
        ...ev.files.filter((f) => /res\/values\/strings\.xml$/.test(f)).map((f) => [f, ev.read(f).match(/<string name="app_name"[^>]*>([^<]+)</)?.[1]]),
        ...capConfigs(ev).map((f) => [f, ev.read(f).match(/appName["']?\s*:\s*["']([^"']+)["']/)?.[1]]),
      ].filter(([, n]) => n);
      const TM = /\b(apple|iphone|ipad|ios|siri|facetime|app store|chatgpt|openai|gpt|claude|anthropic|gemini|google|youtube|instagram|facebook|whatsapp|tiktok|snapchat|netflix|spotify|uber|amazon|twitter|telegram|discord|reddit|pinterest|linkedin|airbnb|paypal|venmo|minecraft|roblox|fortnite|pokemon|irs|nhs|dmv|fbi|cdc|medicare|hmrc)\b/i;
      const hits = names.filter(([, n]) => TM.test(n));
      if (!hits.length) return { status: 'pass', detail: names.length ? `The app name (${names[0][1]}) does not include a known brand or agency name.` : 'No app display name found to compare.' };
      return { status: 'warn', detail: `The app name "${hits[0][1]}" includes "${hits[0][1].match(TM)[0]}", a brand or agency the app does not own. Apple and Google reject or remove apps that use others' names, and the owner can file a complaint.`, fix: `Rename the app in ${hits[0][0]} (and the store listing) without "${hits[0][1].match(TM)[0]}". Say "works with" in the description if the app connects to that service.`, evidence: hits.map(([f, n]) => `${f}: ${n}`) };
    },
  },
  {
    id: 'store-ipad-layout',
    area: 'Store review',
    title: 'iPad support is tested when the app runs on iPad',
    fix: 'Either test every screen on an iPad simulator and supply iPad screenshots, or set ios.supportsTablet to false in app.json (TARGETED_DEVICE_FAMILY to 1 in Xcode) so the app runs as an iPhone app.',
    rules: [APPLE('2.4.1 (iPad)'), APPLE('2.3.3 (screenshots)')],
    run: (ev) => {
      if (!hasIos(ev)) return NO_IOS;
      const tablet = ev.expo?.ios?.supportsTablet === true || plists(ev).some((f) => /<key>UIDeviceFamily<\/key>\s*<array>[\s\S]*?<integer>2<\/integer>/.test(ev.read(f)));
      if (!tablet) return { status: 'pass', detail: 'The app does not declare iPad support.' };
      const fixed = lines(ev, /\b(width|minWidth|maxWidth)\s*:\s*(320|360|375|390|393|414|428|430)\b/, uiFiles(ev));
      if (fixed.length >= 3) return { status: 'warn', detail: `The app declares iPad support, and ${fixed.length} styles use a fixed iPhone width. Apple reviews iPad layouts and rejects screens that are cut off or unusable.`, fix: `Replace fixed widths such as ${at(fixed[0])} with flexible layouts (flex, percentages or useWindowDimensions), test on an iPad simulator, and supply iPad screenshots. Or set ios.supportsTablet to false.`, evidence: where(fixed) };
      return { status: 'manual', detail: 'The app declares iPad support (ios.supportsTablet is true, the Expo default).', fix: 'Have you tested every screen on an iPad simulator and prepared iPad screenshots? If not, set ios.supportsTablet to false so the app runs as an iPhone app on iPad.' };
    },
  },
  {
    id: 'store-forced-sign-up',
    area: 'Store review',
    title: 'People can use features that need no account before signing up',
    fix: 'Let people browse or try features that do not need an account before asking them to sign up, and ask for an account only at the point a feature needs one.',
    rules: [APPLE('5.1.1(v) (account sign-in)')],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      if (!find(ev, LOGIN).length) return { status: 'pass', detail: 'No sign-in code found.' };
      const gate = find(ev, /<Redirect\s+href=\{?\s*['"`]\/?(\(auth\)\/)?(sign-?in|login|auth|welcome|onboarding)|router\.replace\(\s*['"`]\/?(\(auth\)\/)?(sign-?in|login)|initialRouteName=\{?\s*['"](Login|SignIn|Auth|Welcome)['"]|initialRoute:\s*['"]\/(login|signin|auth)['"]/, appFiles(ev).filter((f) => /(^|\/)(app\/(_layout|index)|App|main|index|navigation\/\w+|routes?\/?\w*)\.(tsx|jsx|js|ts|dart)$/.test(f)));
      if (!gate.length) return { status: 'pass', detail: 'The first screen is not a sign-in screen.' };
      return { status: 'manual', detail: `The app opens on a sign-in screen (${at(gate[0])}). Apple rejects apps that require an account before features that do not need one.`, fix: 'Can people use any feature that does not need an account (browsing, reading, trying a tool) before signing up? If yes, let them reach it without signing in. If every feature needs an account, explain why in the App Review notes.', evidence: where(gate, 2) };
    },
  },
  {
    id: 'store-review-prompts',
    area: 'Store review',
    title: 'The app does not reward or steer ratings',
    fix: 'Ask for ratings only with the system prompt (StoreReview.requestReview, SKStoreReviewController or the Play In-App Review API), never offer anything for a rating, and do not ask only happy users.',
    rules: [APPLE('5.6.1 (system review prompt), 3.2.2(x)'), PLAY('Ratings, Reviews and Installs')],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const hits = [
        ...lines(ev, /(rate|review)[^\n]{0,60}\b(unlock|reward|coins?|gems?|bonus|free (month|week|premium|credits?))\b/i, uiFiles(ev)),
        ...lines(ev, /\b(give|leave|rate|review)\s+(us|it|the app|our app)\b[^\n]{0,30}\b(5|five)[ -]?stars?\b|\b(5|five)[ -]?stars?\b[^\n]{0,40}\b(app store|play store|google play)\b/i, uiFiles(ev)),
      ];
      if (!hits.length) return { status: 'pass', detail: 'No rewarded or steered rating request found.' };
      return { status: 'warn', detail: `${hits.length} screen text(s) tie a rating to a reward or ask for five stars. Apple and Google remove apps that buy or steer reviews.`, fix: `Remove the reward or star request at ${at(hits[0])} and use the system review prompt with no condition attached.`, evidence: where(hits) };
    },
  },
  {
    id: 'store-financial-features',
    area: 'Store review',
    title: 'Crypto, lending and mining features meet store rules',
    fix: 'Crypto exchanges and wallets must come from a licensed or registered business in each country they serve; loan apps must stay under 36% APR with more than 60 days to repay; on-device mining is banned.',
    rules: [APPLE('3.1.5 (cryptocurrencies), 3.2.2(ix) (loans), 2.4.2 (mining)'), PLAY('Financial Services (crypto, personal loans)')],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const mining = [...depsMatching(ev, /xmrig|coinhive|cryptonight|coin-?miner|monero-?miner/i), ...where(find(ev, /CoinHive|xmrig|cryptonight/i))];
      if (mining.length) return { status: 'fail', detail: 'The app includes crypto mining code. Apple and Google ban mining on the device.', fix: `Remove ${mining[0]}.`, evidence: mining };
      const crypto = depsMatching(ev, /^(ethers|web3|@solana\/web3\.js|@walletconnect\/.+|@reown\/.+|bitcoinjs-lib|viem|wagmi|@coinbase\/.+|@thirdweb-dev\/.+|@metamask\/.+|@privy-io\/.+|@dynamic-labs\/.+|tronweb|xrpl|web3dart|walletconnect_flutter_v2|reown_appkit)$/);
      const loans = lines(ev, /\b(payday loans?|cash advances?|personal loans?|instant loans?|loan amount|interest rate|repayment)\b|\bAPR\b/, uiFiles(ev));
      if (!crypto.length && !loans.length) return { status: 'pass', detail: 'No crypto wallet, exchange or lending feature found.' };
      const items = [
        crypto.length && `Crypto (${list(crypto, 3)}): is the exchange or wallet run by a business licensed or registered where it is offered, and are NFT or token unlocks of app features sold through in-app purchase?`,
        loans.length && `Lending (${at(loans[0])}): is every loan under 36% APR with more than 60 days to repay, and are the APR and costs shown before the user agrees?`,
      ].filter(Boolean);
      return { status: 'manual', detail: 'The app has crypto or lending features, which both stores restrict.', fix: items.join(' '), evidence: [...crypto, ...where(loans, 3)] };
    },
  },
  {
    id: 'store-gambling',
    area: 'Store review',
    title: 'Real-money games and sweepstakes meet store rules',
    fix: 'Real-money gambling needs a license in each place it is offered, geolocation limits, a free download and (on iOS) submission by the licensed company. Sweepstakes need official rules saying Apple and Google are not sponsors.',
    rules: [APPLE('5.3, 5.3.3, 5.3.4'), PLAY('Real-Money Gambling, Games and Contests')],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const hits = [...lines(ev, /\b(sportsbook|casino|slot machines?|real[- ]money|sweepstakes?|wager(s|ing)?|place (a|your) bets?|betting odds|daily fantasy|cash prizes?)\b/i, uiFiles(ev)), ...depsMatching(ev, /geocomply/i).map((d) => ({ file: `package ${d}` }))];
      if (!hits.length) return { status: 'pass', detail: 'No gambling, betting or sweepstakes text found.' };
      return { status: 'manual', detail: `The app mentions betting, casino games or prizes (${at(hits[0])}).`, fix: 'If real money or prizes are involved: do you hold a gambling license for each region, limit play by location, and submit from the licensed company? For sweepstakes, are official rules shown, saying Apple and Google are not sponsors?', evidence: where(hits) };
    },
  },
  {
    id: 'store-health-data',
    area: 'Store review',
    title: 'Health data is used only for health features, never ads',
    fix: 'Do not share HealthKit or Health Connect data with ad or analytics SDKs, request only the data types the feature uses, and file Google Play\'s Health apps and Health Connect declarations.',
    rules: [APPLE('5.1.3 (health and health research)'), PLAY('Health Content and Services; Health Connect'), { region: 'US', law: 'Washington My Health My Data Act', cite: 'RCW 19.373' }, { region: 'US', law: 'FTC Health Breach Notification Rule', cite: '16 CFR 318' }],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const ent = entitlements(ev);
      const health = [...depsMatching(ev, HEALTH_DEPS), ...where(find(ev, /HKHealthStore|HealthConnectClient/, ev.sourceFiles), 2), ...[...ent.keys()].filter((k) => /healthkit/.test(k)).map((k) => `entitlement ${k}`)];
      const hcTypes = [...perms(ev)].filter((x) => /^android\.permission\.health\./.test(x)).map((x) => x.replace('android.permission.health.', ''));
      if (!health.length && !hcTypes.length) return { status: 'pass', detail: 'No HealthKit or Health Connect use found.' };
      const ads = trackers(ev);
      if (ads.length) return { status: 'warn', detail: `The app reads health data and also includes ad or analytics SDKs (${list(ads, 4)}). Apple bans using HealthKit data for ads or data mining, and in Washington and other states health data shared with ad tools can lead to private lawsuits.`, fix: `Make sure no health value reaches ${list(ads, 4)}: send no health events or properties, and remove ad SDKs from health screens. Disclose health data in the privacy label and policy.`, evidence: [...health, ...hcTypes.map((t) => `Health Connect: ${t}`)] };
      return { status: 'manual', detail: `The app reads health data (${list([...health, ...hcTypes], 4)}).`, fix: `Does each requested data type${hcTypes.length ? ` (${list(hcTypes, 6)})` : ''} match a feature the user sees, and have you filed Google Play's Health apps and Health Connect declarations? Health data must never be used for ads or stored in iCloud by HealthKit apps.`, evidence: health };
    },
  },
  {
    id: 'store-medical-claims',
    area: 'Store review',
    title: 'Medical claims are backed by regulatory clearance',
    fix: 'Remove claims that the app diagnoses, treats or measures a medical condition with the phone\'s sensors, or hold the matching clearance (FDA, CE or UKCA) and name it in the review notes. Add a disclaimer for dosage and symptom tools.',
    rules: [APPLE('1.4.1 (medical apps)'), PLAY('Health Content and Services (medical functionality)'), { region: 'US', law: 'FTC Act (deceptive health claims)', cite: '15 U.S.C. 45, 52' }],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const hits = lines(ev, /\b(diagnos(e|es|is|ing)|detects? (cancer|disease|melanoma|covid|diabetes)|measures? (your )?(blood pressure|blood oxygen|blood sugar|glucose)|SpO2|dosage calculator|dose calculator|FDA[- ](approved|cleared))\b/i, uiFiles(ev));
      if (!hits.length) return { status: 'pass', detail: 'No medical diagnosis, measurement or dosage claims found in the app text.' };
      return { status: 'manual', detail: `The app text makes ${hits.length} medical claim(s) (${at(hits[0])}). Apple and Google ask for regulatory clearance for apps that diagnose, measure or dose.`, fix: 'Does the app hold FDA, CE or UKCA clearance for these claims? If not, remove the claims and add a "not medical advice" disclaimer to dosage and symptom tools.', evidence: where(hits) };
    },
  },
  {
    id: 'store-ai-content-safety',
    area: 'Store review',
    title: 'AI-generated content can be reported and is filtered',
    fix: 'Add a way to report or flag each AI response inside the app, and filter prompts and output (for example OpenAI\'s moderation endpoint or Gemini safety settings). Set the age rating to match AI content.',
    rules: [PLAY('AI-Generated Content'), APPLE('1.1, 1.2 (user-generated content)')],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const ai = aiServices(ev);
      if (!ai.names.length) return { status: 'pass', detail: 'No AI service found.' };
      const report = find(ev, /report(Message|Response|Content|Output|Answer)?\b|flag(Content|Message|Response)|thumbs.?down|ThumbsDown|feedback/i, uiFiles(ev));
      const filter = find(ev, /moderations|omni-moderation|text-moderation|safetySettings|HarmBlockThreshold|guardrail|contentFilter|content_filter|moderat(e|ion)/i, ev.sourceFiles);
      if (report.length && filter.length) return { status: 'pass', detail: 'The app has a way to report AI output and a content filter.', evidence: [...where(report, 2), ...where(filter, 2)] };
      const missing = [!report.length && 'a way for users to report or flag AI output inside the app', !filter.length && 'a content filter on prompts or output'].filter(Boolean);
      return { status: 'warn', detail: `The app generates content with ${list(ai.names)}, but the scan found no ${missing.join(' and no ')}. Google Play requires in-app reporting for AI-generated content, and Apple treats AI output as user content under 1.2.`, fix: `Add ${missing.join(' and ')}, for example a "Report" action on each AI message and a call to OpenAI's moderation endpoint or Gemini safety settings.`, evidence: ai.evidence.slice(0, 4) };
    },
  },
  {
    id: 'store-deepfake-features',
    area: 'Store review',
    title: 'No "undress" or deceptive face-swap features',
    fix: 'Remove features that create sexual images of real people or undress them. For face swaps, require the consent of the person shown, block sexual and political deception output, and label results as AI-made.',
    rules: [APPLE('1.1.4, 1.1.6'), PLAY('Inappropriate Content; AI-Generated Content'), { region: 'US', law: 'TAKE IT DOWN Act (non-consensual intimate images)', cite: 'Pub. L. 119-12' }],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const nudify = lines(ev, /\b(undress(ing|er)?|nudify|nudifier|remove (her |his |their )?clothes|deepnude|clothes remover|x-?ray (camera|vision))\b/i, [...uiFiles(ev), ...ev.sourceFiles.filter((f) => /prompt/i.test(f))]);
      if (nudify.length) return { status: 'fail', detail: 'The app has "undress" or nudify features. Both stores remove these apps and ban their developers, and US law now treats such images as a crime.', fix: `Remove the feature at ${at(nudify[0])}.`, evidence: where(nudify) };
      const swap = [...lines(ev, /\b(face[- ]?swap|faceswap|deep ?fake)\b/i, uiFiles(ev)), ...depsMatching(ev, /faceswap|face-swap|deepfake/i).map((d) => ({ file: `package ${d}` }))];
      if (!swap.length) return { status: 'pass', detail: 'No undress, nudify or face-swap feature found.' };
      return { status: 'manual', detail: `The app has a face-swap feature (${at(swap[0])}).`, fix: 'Does the app block sexual output and impersonation of real people without their consent, and label swapped images and videos as AI-made?', evidence: where(swap) };
    },
  },
  {
    id: 'store-random-chat',
    area: 'Store review',
    title: 'No anonymous random chat with strangers',
    fix: 'Require accounts, add reporting and blocking, and filter content. Apple rejects random or anonymous chat apps under 1.2 even with moderation, so consider a different matching model.',
    rules: [APPLE('1.2 (random or anonymous chat)'), PLAY('User Generated Content')],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const hits = lines(ev, /\b(random (chat|match(ing)?|stranger|video chat)|talk to strangers|chat ?roulette|omegle|meet strangers|anonymous chat|chat anonymously)\b/i, uiFiles(ev));
      if (!hits.length) return { status: 'pass', detail: 'No random or anonymous chat feature found.' };
      return { status: 'warn', detail: `The app offers random or anonymous chat (${at(hits[0])}). Apple rejects these apps under guideline 1.2.`, fix: 'Match people through accounts and shared interests instead of random strangers, and keep reporting, blocking and content filters.', evidence: where(hits) };
    },
  },
  {
    id: 'store-push-payload-privacy',
    area: 'Store review',
    title: 'Push notifications do not carry sensitive personal data',
    fix: 'Keep codes, passwords, balances and health details out of push notification text. Send a generic message ("You have a new update") and show the details after the user opens the app.',
    rules: [APPLE('4.5.4 (push notifications)'), { region: 'EU', law: 'GDPR (security, data minimisation)', cite: 'Art. 5(1)(c), 32' }, { region: 'UK', law: 'UK GDPR (security, data minimisation)', cite: 'Art. 5(1)(c), 32' }],
    run: (ev) => {
      const senders = find(ev, /sendPushNotificationsAsync|exp\.host\/--\/api\/v2\/push|messaging\(\)\.send|getMessaging\(\)\.send|admin\.messaging\(\)|sendEachForMulticast|onesignal\.com\/(api|notifications)|apns|sendNotification/, ev.sourceFiles);
      if (!senders.length) return { status: 'pass', detail: 'No code that sends push notifications was found.' };
      const hits = lines(ev, /(title|body|subtitle|contents|alert|message)\s*:\s*[^\n]*`[^`]*\$\{[^}]*(otp|passcode|verification|password|balance|diagnos|ssn|card_?number|cardNumber|pin)\b[^}]*\}/i, uniqFiles(senders));
      if (!hits.length) return { status: 'pass', detail: 'The push sending code does not put codes, passwords, balances or health details in notification text.' };
      return { status: 'warn', detail: `${hits.length} push notification(s) include sensitive values in their text, which show on the lock screen. Apple bans sensitive personal data in push notifications.`, fix: `At ${at(hits[0])}, send a generic message and show the value inside the app after sign-in.`, evidence: where(hits) };
    },
  },
  {
    id: 'store-ios-entitlements',
    area: 'Store review',
    title: 'Special iPhone capabilities match features in the app',
    fix: 'Remove entitlements the app does not use (HealthKit, Apple Pay, critical alerts, push-to-talk, CarPlay), and request Apple\'s approval for the ones that need it before submitting.',
    rules: [APPLE('2.5.1, 4.5 (Apple services)')],
    run: (ev) => {
      if (!hasIos(ev)) return NO_IOS;
      const ent = entitlements(ev);
      const deps = Object.keys(allDeps(ev)).join(' ');
      const code = (re) => find(ev, re, ev.sourceFiles).length > 0;
      const NEED = [
        [/healthkit/, 'HealthKit', () => /health/i.test(deps) || code(/HKHealthStore/)],
        [/in-app-payments/, 'Apple Pay', () => /stripe|apple-pay|applepay|pay_ios|braintree|adyen|square/i.test(deps) || code(/PKPaymentRequest|PlatformPay|ApplePay|applePay/)],
        [/critical-alerts/, 'Critical alerts (needs Apple\'s approval)', () => false],
        [/push-to-talk/, 'Push to Talk', () => code(/PTChannelManager/)],
        [/carplay/, 'CarPlay (needs Apple\'s approval)', () => false],
      ];
      const hits = [];
      for (const [k, src] of ent) for (const [re, name, used] of NEED) if (re.test(k) && !/\(off\)/.test(src) && !used()) hits.push(`${name}: ${k} in ${src}${/approval/.test(name) ? '' : ' with no code that uses it'}`);
      const keyboards = plists(ev).filter((f) => /<key>RequestsOpenAccess<\/key>\s*<true\s*\/>/.test(ev.read(f)));
      for (const f of keyboards) hits.push(`Keyboard extension with full access (RequestsOpenAccess) in ${f}: explain why it needs network access`);
      if (!hits.length) return { status: 'pass', detail: ent.size ? `Each special entitlement found (${list([...ent.keys()], 4)}) has code that uses it.` : 'No special entitlements found.' };
      return { status: 'warn', detail: `${hits.length} special capability(ies) have no matching feature or need Apple's approval. Apple rejects apps that request capabilities they do not use.`, fix: 'Remove each entitlement under "What the scan saw" that the app does not use, and request approval in the developer account for critical alerts or CarPlay before you submit.', evidence: hits };
    },
  },
  {
    id: 'store-contacts-photos-upload',
    area: 'Store review',
    title: 'The app does not upload the whole address book or photo library',
    fix: 'Upload only the contacts or photos the user picks (contact picker, photo picker), say why before you ask, and never build a database from users\' address books.',
    rules: [APPLE('5.1.2(ii)-(iii)'), PLAY('User Data (prominent disclosure)'), { region: 'EU', law: 'GDPR (lawful basis, data minimisation)', cite: 'Art. 5(1)(c), 6' }, { region: 'UK', law: 'UK GDPR (lawful basis, data minimisation)', cite: 'Art. 5(1)(c), 6' }],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const SEND = /fetch\(|axios|\.insert\(|\.upsert\(|setDoc\(|addDoc\(|\.add\(|http\.post|uploadBytes|putFile|\.upload\(/;
      const contacts = find(ev, /getContactsAsync|Contacts\.getAll|CNContactStore|ContactsContract|FlutterContacts\.getContacts|ContactsService\.getContacts/).filter((h) => SEND.test(ev.code(h.file)));
      const photos = find(ev, /MediaLibrary\.getAssetsAsync|CameraRoll\.getPhotos|PHAsset\.fetchAssets|getAssetListPaged|getAssetPathList/).filter((h) => SEND.test(ev.code(h.file)));
      const hits = [...contacts.map((h) => `${at(h)}: reads all contacts and sends data in the same file`), ...photos.map((h) => `${at(h)}: reads the photo library and uploads in the same file`)];
      if (!hits.length) return { status: 'pass', detail: 'No code reads the whole address book or photo library and uploads it in the same place.' };
      return { status: 'warn', detail: `${hits.length} file(s) read the user's whole address book or photo library and send data to a server. Apple and Google ban bulk uploads of contacts or photos without clear consent.`, fix: `In ${hits[0].split(':')[0]}, upload only what the user picks (contact or photo picker), or show a screen that says what is uploaded and why and get consent first.`, evidence: hits };
    },
  },
  {
    id: 'store-permission-priming',
    area: 'Store review',
    title: 'Screens before permission prompts do not pressure the user',
    fix: 'Explain the benefit in neutral words before the system prompt, offer a way to continue without granting it, and never offer a reward for allowing tracking.',
    rules: [APPLE('5.1.1(iv), 5.1.2(i) (no incentives for tracking)')],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const askers = find(ev, /request\w*Permissions?Async|requestPermission|PermissionsAndroid\.request|requestTrackingPermissions|requestAuthorization|Permission\.\w+\.request\(\)/, uiFiles(ev));
      const hits = lines(ev, /\b(tap|press|select|choose|click)\s+["“'']?(allow|ok)\b|\bmust (allow|enable|grant|accept)\b|\b(required|needed) to (continue|use (the|this) app)\b|\bwon'?t work (without|unless)\b|(allow|enable) tracking[^\n]{0,60}\b(reward|coins?|free|bonus|unlock)/i, uniqFiles(askers));
      if (!hits.length) return { status: 'pass', detail: askers.length ? 'Screens that ask for permissions do not use pressure wording.' : 'No permission requests found.' };
      return { status: 'warn', detail: `${hits.length} text(s) next to a permission request tell the user to allow it or say the app will not work otherwise. Apple rejects pre-permission screens that steer the answer.`, fix: `Rewrite the text at ${at(hits[0])} to explain the benefit, and add a "Not now" option that lets the user continue.`, evidence: where(hits) };
    },
  },
  {
    id: 'store-tracking-before-consent',
    area: 'Store review',
    title: 'Tracking SDKs wait for the App Tracking Transparency answer',
    fix: 'Start tracking SDKs only after the user answers the tracking prompt: turn off Facebook auto-logging until then, and set timeToWaitForATTUserAuthorization in AppsFlyer.',
    rules: [APPLE('5.1.2(i), App Tracking Transparency'), { region: 'EU', law: 'ePrivacy Directive', cite: 'Art. 5(3)' }, { region: 'UK', law: 'PECR', cite: 'Reg. 6' }],
    run: (ev) => {
      if (!hasIos(ev)) return NO_IOS;
      const hits = [];
      const fb = ev.pluginOptions['react-native-fbsdk-next'];
      if (fb && (fb.isAutoInitEnabled === true || fb.autoLogAppEventsEnabled === true || fb.advertiserIDCollectionEnabled === true)) hits.push('app.json react-native-fbsdk-next plugin turns on auto-init, auto-logging or advertiser ID collection at launch');
      for (const f of plists(ev)) { const t = ev.read(f); const m = /<key>(FacebookAutoLogAppEventsEnabled|FacebookAdvertiserIDCollectionEnabled)<\/key>\s*<true\s*\/>/.exec(t); if (m) hits.push(`${f}:${lineAt(t, m.index)} sets ${m[1]} to true`); }
      for (const h of find(ev, /appsFlyer\.initSdk\s*\(|AppsFlyerLib\.shared\(\)\.start\(/)) if (!/timeToWaitForATTUserAuthorization|waitForATTUserAuthorization/.test(ev.code(h.file))) hits.push(`${at(h)} starts AppsFlyer without waiting for the tracking answer (timeToWaitForATTUserAuthorization)`);
      if (!hits.length) return { status: 'pass', detail: trackers(ev).length ? 'No tracking SDK setting that starts before the tracking prompt was found.' : 'No tracking SDK found.' };
      return { status: 'warn', detail: `${hits.length} tracking SDK setting(s) start sending data at launch, before the user answers Apple's tracking prompt. Reviewers check traffic before the prompt.`, fix: 'Turn off auto-init and auto-logging until the user answers the tracking prompt, then start the SDK. For AppsFlyer, set timeToWaitForATTUserAuthorization (for example 10 seconds).', evidence: hits };
    },
  },
  {
    id: 'store-fingerprinting',
    area: 'Store review',
    title: 'Device fingerprinting is not used to identify users',
    fix: 'Use device-signal SDKs only for fraud prevention, declare them in the privacy label and privacy manifest, and never use them to recognize users across apps or after they decline tracking.',
    rules: [APPLE('5.1.2(i) (fingerprinting), required reason API rules'), { region: 'EU', law: 'ePrivacy Directive', cite: 'Art. 5(3)' }, { region: 'UK', law: 'PECR', cite: 'Reg. 6' }],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const sdks = depsMatching(ev, /fingerprintjs|^@fingerprint\/|fpjs|seon|sardine|incognia|iovation|threatmetrix|^@sift\/|sift-react-native/i);
      if (!sdks.length) return { status: 'pass', detail: 'No device fingerprinting SDK found.' };
      return { status: 'manual', detail: `The app includes a device fingerprinting or fraud SDK (${list(sdks)}). Apple bans fingerprinting to identify users, even with tracking consent.`, fix: `Is ${list(sdks)} used only to stop fraud, declared in the App Privacy label and privacy manifest, and never used to recognize users across apps or ads?`, evidence: sdks };
    },
  },
  {
    id: 'store-age-assurance',
    area: 'Children',
    title: 'Store age signals are used where state app store laws apply',
    fix: 'Read the age range the store provides (Apple Declared Age Range, Google Play Age Signals API), apply parental consent for minors where the law requires it, and use that data only for age assurance.',
    rules: [{ region: 'US', law: 'Texas App Store Accountability Act (enforcement stayed in May 2026)', cite: 'Tex. Bus. & Com. Code ch. 121' }, { region: 'US', law: 'Utah App Store Accountability Act', cite: 'SB 142 (2025)' }, { region: 'US', law: 'Louisiana app store age verification', cite: 'HB 570 (2025)' }, { region: 'US-CA', law: 'Digital Age Assurance Act (from 2027)', cite: 'AB 1043 (2025)' }],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const minors = [...ugcFiles(ev).map((h) => at(h)), ...where(find(ev, /age.?gate|date.?of.?birth|birthdate|under.?1[3-8]|for kids|for children/i, uiFiles(ev)), 2)];
      if (!find(ev, LOGIN).length || !minors.length) return { status: 'pass', detail: 'No accounts with features likely to involve minors (chat, posts, age checks) were found.' };
      const api = find(ev, /DeclaredAgeRange|requestAgeRange|AgeRangeService|AgeSignals|ageSignals|age-signals|age_signals/, ev.sourceFiles);
      if (api.length) return { status: 'pass', detail: 'The app reads the store\'s age signal.', evidence: where(api, 2) };
      return { status: 'manual', detail: 'The app has accounts and features that minors may use, and the scan found no use of the stores\' age signal APIs.', fix: 'Is the app offered in Texas, Utah, Louisiana or (from 2027) California? If so, read the age range from Apple\'s Declared Age Range and Google Play\'s Age Signals API, get parental consent where the law requires it, and use that data only for age checks.', evidence: minors.slice(0, 4) };
    },
  },
  {
    id: 'store-age-rating-answers',
    area: 'Children',
    title: 'Age rating answers cover what the code does',
    fix: 'In App Store Connect (age rating questionnaire) and the Play Console (IARC content rating), answer "yes" to each feature the app has: user content or chat, AI-generated content, unrestricted web access, gambling-like mechanics, and medical or health topics.',
    rules: [APPLE('2.3.6 (age rating), age rating questionnaire (2025 update)'), PLAY('Content ratings (IARC)')],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const items = [
        ugcFiles(ev).length && `User-generated content or messaging (${ugcFiles(ev)[0].file})`,
        aiServices(ev).names.length && `AI-generated content (${list(aiServices(ev).names, 3)})`,
        find(ev, /<WebView\b[^>]*source=\{\s*\{\s*uri:\s*(?!['"`])/, uiFiles(ev)).length && 'Unrestricted web access (a WebView that loads any address)',
        lines(ev, /\b(loot ?box|gacha|lucky (draw|spin)|spin the wheel|mystery box)\b/i, uiFiles(ev)).length && 'Gambling-like mechanics (loot boxes or random rewards)',
        (depsMatching(ev, HEALTH_DEPS).length || lines(ev, /\b(medication|symptoms?|diagnos\w*|therapy|mental health)\b/i, uiFiles(ev)).length) && 'Medical or wellness topics',
      ].filter(Boolean);
      if (!items.length) return { status: 'pass', detail: 'The code shows none of the features that raise the age rating (user content, AI content, open web access, gambling-like rewards, health topics).' };
      return { status: 'manual', detail: `The code shows ${items.length} feature(s) that change the age rating answers. A wrong answer leads to rejection or removal.`, fix: `Did you answer "yes" for each of these in App Store Connect and the Play Console content rating: ${items.map((i) => i.split(' (')[0]).join('; ')}?`, evidence: items };
    },
  },
  {
    id: 'store-ugc-terms-agreement',
    area: 'Store review',
    title: 'Users agree to content rules before they post',
    fix: 'At sign-up or before the first post, show "By continuing you agree to the Terms" with a link to terms that ban objectionable content and abusive users, and record the agreement.',
    rules: [APPLE('1.2 (user-generated content: terms)'), PLAY('User Generated Content (terms)')],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const ugc = ugcFiles(ev);
      if (!ugc.length) return { status: 'pass', detail: 'No user posts, comments or messages found.' };
      const agree = find(ev, /by (signing up|continuing|creating an account|tapping|registering|using|joining)[^\n]{0,80}(agree|accept)|I (agree|accept)[^\n]{0,40}(terms|EULA|rules|guidelines|community)|accept(ed)?Terms|agreeToTerms|termsAccepted|acceptTerms|hasAcceptedTerms|agreedToTerms/i, uiFiles(ev));
      if (agree.length) return { status: 'pass', detail: 'The app asks users to agree to its terms.', evidence: where(agree, 2) };
      return { status: 'warn', detail: 'The app has user posts or messages, but the scan found no step where users agree to terms that ban objectionable content. Apple and Google require that agreement for apps with user content.', fix: 'Add "By continuing you agree to the Terms of Use" with a link (or a checkbox) to the sign-up screen, and make sure the terms ban objectionable content and abusive users.', evidence: where(ugc, 3) };
    },
  },
  {
    id: 'store-support-contact',
    area: 'Store review',
    title: 'Users can find a way to contact you from the app',
    fix: 'Add a "Contact us" or "Help" item in settings that opens a support page or a mailto: link, and enter the same support URL in App Store Connect and the Play Console.',
    rules: [APPLE('1.5 (developer information)'), PLAY('Developer contact information')],
    run: (ev) => {
      if (!isApp(ev) || !uiFiles(ev).length) return NO_APP;
      const contact = find(ev, /mailto:|support@|\/support\b|\/contact\b|\/help\b|contact us|get help|help center|customer support|Intercom|zendesk|crisp|helpscout|freshdesk/i, uiFiles(ev));
      if (contact.length) return { status: 'pass', detail: 'The app has a way to contact support.', evidence: where(contact, 2) };
      return { status: 'warn', detail: 'The scan found no contact link, support page or email in the app. Apple requires an easy way to reach the developer, and apps with accounts, purchases or user content are checked for it.', fix: 'Add a "Contact us" item in settings that opens your support page or a mailto: link, and use the same support URL in the store listings.' };
    },
  },
  {
    id: 'store-ad-placement',
    area: 'Store review',
    title: 'Full-screen ads do not appear at app launch',
    fix: 'Show interstitial and app-open ads only at natural breaks (after a level, between screens), cap how often they appear, and never show one the moment the app opens.',
    rules: [PLAY('Ads (disruptive and unexpected ads)'), APPLE('4.10, 5.6')],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      if (!depsMatching(ev, AD_SDK).length) return { status: 'pass', detail: 'No ad SDK found.' };
      const roots = appFiles(ev).filter((f) => /(^|\/)(app\/_layout|App|main|index)\.(tsx|jsx|js|ts|dart)$/.test(f));
      const hits = find(ev, /(InterstitialAd|AppOpenAd|RewardedInterstitialAd|showInterstitial|AppOpenAdManager)[\s\S]{0,1500}?\.show\(/, roots);
      if (!hits.length) return { status: 'pass', detail: 'No full-screen ad is shown from the app\'s root screen.' };
      return { status: 'warn', detail: `A full-screen ad is set up and shown in the app's root file (${at(hits[0])}). Google Play removes apps whose ads appear unexpectedly at launch.`, fix: `Move the ad in ${hits[0].file} to a natural break in the app, such as after a task or between screens, and limit how often it shows.`, evidence: where(hits) };
    },
  },
  {
    id: 'store-deceptive-claims',
    area: 'Store review',
    title: 'No fake warnings or impossible features',
    fix: 'Remove fake system warnings ("virus detected", "your phone is slow") and claims the app cannot deliver (battery boosters, RAM cleaners), and do not hide the app\'s launcher icon.',
    rules: [PLAY('Deceptive Behavior; Mobile Unwanted Software'), APPLE('2.3.1, 2.3.8')],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const hits = [
        ...lines(ev, /\b(virus(es)? (detected|found)|your (phone|device) is (infected|slow|at risk|overheating)|boost (your )?battery|battery (booster|doctor)|speed up your phone|phone cleaner|ram cleaner|junk cleaner|cpu cooler)\b/i, uiFiles(ev)).map((h) => `${at(h)}: fake warning or impossible feature`),
        ...find(ev, /setComponentEnabledSetting[\s\S]{0,200}COMPONENT_ENABLED_STATE_DISABLED/, ev.sourceFiles).map((h) => `${at(h)}: hides an app component, possibly the launcher icon`),
      ];
      if (!hits.length) return { status: 'pass', detail: 'No fake system warnings or icon hiding found.' };
      return { status: 'warn', detail: `${hits.length} place(s) look like fake warnings, impossible claims or a hidden icon. Google Play and Apple remove apps for deceptive behavior.`, fix: `Remove ${hits[0].split(': ')[0]} or reword it to describe what the app really does.`, evidence: hits };
    },
  },
  {
    id: 'store-iap-products-review',
    area: 'Store review',
    title: 'In-app products are ready for review and failures are handled',
    fix: 'Submit every product the app sells with this version ("Ready to Submit" in App Store Connect, active in the Play Console), and show a message with a retry button when products fail to load.',
    rules: [APPLE('2.1(b) (in-app purchase items)'), PLAY('Payments')],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const store = iap(ev);
      if (!store) return { status: 'pass', detail: 'No in-app purchase library found.' };
      const ids = new Set();
      for (const f of appFiles(ev)) {
        const t = ev.code(f);
        for (const m of t.matchAll(/(skus|productIds|productIdentifiers|products\(for)\s*:?\s*\[([^\]]*)\]/g)) for (const s of m[2].matchAll(/['"]([\w.-]+)['"]/g)) ids.add(s[1]);
        for (const m of t.matchAll(/['"]((?:[a-z0-9_-]+\.){2,}[a-z0-9_]*(monthly|yearly|annual|weekly|pro|premium|lifetime|plus)\w*)['"]/gi)) ids.add(m[1]);
      }
      const empty = find(ev, /products\.length\s*===?\s*0|offerings?\.current\s*(==|===)\s*null|!offerings?\.current|!products|no products|unavailable|couldn'?t load|failed to load|try again/i);
      return {
        status: 'manual',
        detail: `The app sells in-app purchases${ids.size ? ` (${list([...ids], 5)})` : ' with product IDs set in a dashboard'}.${empty.length ? '' : ' The scan found no message for when products fail to load, which reviewers see when products are not yet approved.'}`,
        fix: `Is every product ${ids.size ? `(${list([...ids], 5)}) ` : ''}"Ready to Submit" and attached to this version in App Store Connect, and active in the Play Console?${empty.length ? '' : ' Add a message with a retry button for when products fail to load.'}`,
        evidence: [...ids].slice(0, 8),
      };
    },
  },
  {
    id: 'store-listing-metadata',
    area: 'Store review',
    title: 'Store listing text avoids banned claims and names',
    fix: 'Remove "#1", "best", prices, other apps\' or brands\' names and "free" (when there are in-app purchases) from the app name, subtitle and keywords, and keep the name to 30 characters.',
    rules: [APPLE('2.3.1, 2.3.7 (metadata)'), PLAY('Store Listing and Promotion; Metadata')],
    run: (ev) => {
      const meta = ev.files.filter((f) => /(^|\/)fastlane\/metadata\/.+\.txt$/.test(f));
      if (!meta.length) return { status: 'pass', detail: 'No store listing text (fastlane/metadata) in the project to check.' };
      const hits = [];
      const paid = !!iap(ev);
      for (const f of meta) {
        const t = ev.read(f).trim();
        const name = f.split('/').pop();
        if (/^(name|title)\.txt$/.test(name) && t.length > 30) hits.push(`${f}: the name is ${t.length} characters (limit 30)`);
        if (!/^(name|title|subtitle|short_description|keywords|promotional_text)\.txt$/.test(name)) continue;
        const m = t.match(/#\s?1\b|\bnumber one\b|\bbest\b|\btop[- ]rated\b|[$€£]\s?\d|\b(chatgpt|instagram|tiktok|whatsapp|snapchat|youtube|facebook|netflix|spotify)\b/i) ?? (paid && t.match(/\bfree\b/i));
        if (m) hits.push(`${f}: "${m[0]}"`);
      }
      if (!hits.length) return { status: 'pass', detail: `The ${meta.length} store listing file(s) avoid ranking claims, prices and other brands' names.` };
      return { status: 'warn', detail: `${hits.length} listing text(s) use words the stores reject in names, subtitles and keywords: rankings, prices, other brands, or "free" on an app with purchases.`, fix: `Edit ${hits[0].split(':')[0]} to remove ${hits[0].split(': ')[1]}.`, evidence: hits };
    },
  },
  {
    id: 'store-prominent-disclosure',
    area: 'Store review',
    title: 'Sensitive Android data is explained in the app before it is collected',
    fix: 'Before the system prompt, show a screen in the app that says what data is collected (for example contacts or background location), how it is used, and asks the user to agree. It must be separate from the privacy policy.',
    rules: [PLAY('User Data: Prominent Disclosure and Consent'), PLAY('Location permissions (background location)')],
    run: (ev) => {
      if (!hasAndroid(ev)) return NO_ANDROID;
      const SENSITIVE = ['ACCESS_BACKGROUND_LOCATION', 'READ_CONTACTS', 'QUERY_ALL_PACKAGES', 'READ_SMS', 'RECEIVE_SMS', 'READ_CALL_LOG', 'READ_PHONE_NUMBERS', 'GET_ACCOUNTS'];
      const p = [...perms(ev)].map(short).filter((x) => SENSITIVE.includes(x));
      if (components(ev).some((c) => /BIND_ACCESSIBILITY_SERVICE/.test(c.attrs))) p.push('AccessibilityService');
      if (!p.length) return { status: 'pass', detail: 'The app requests none of the Android data types that need an in-app disclosure (background location, contacts, SMS, call log, installed apps).' };
      const disclosure = find(ev, /\b(we|this app|the app)\s+(collects?|uses?|accesses|reads?|uploads?|shares?)\b[^\n]{0,100}\b(location|contacts|installed apps|sms|messages|call log|phone number|accounts)\b|why we (need|ask)|how we use (your|this)/i, uiFiles(ev));
      if (disclosure.length) return { status: 'pass', detail: `The app requests ${list(p)} and has text explaining the data use. Check it appears before the system prompt and asks for agreement.`, evidence: where(disclosure, 2) };
      return { status: 'warn', detail: `The app requests ${list(p)}, but the scan found no in-app screen that explains what is collected and why. Google Play rejects apps that collect this data without a prominent disclosure before the request.`, fix: `Add a screen before the ${list(p)} request that says what the app collects, how it is used and whether it is shared, with "Agree" and "No thanks" buttons, and request the permission only after "Agree".`, evidence: p };
    },
  },
  {
    id: 'store-kids-sdks',
    area: 'Children',
    title: 'Apps for children leave out ads and analytics SDKs that are not approved for kids',
    fix: 'In an app for children, remove third-party analytics and ad SDKs, or use only ad SDK versions on Google\'s Families list with child-directed settings, and put links out of the app and purchases behind a parental gate.',
    rules: [APPLE('1.3 (Kids category), 5.1.4'), PLAY('Families policy; Families ads SDK requirements'), { region: 'US', law: 'COPPA', cite: '16 CFR 312.5' }, { region: 'UK', law: 'Age Appropriate Design Code', cite: 'Standards 7, 12' }],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const kids = [
        ...lines(ev, /\b(for kids|for children|kids mode|toddlers?|preschool(ers)?|children'?s app|made for kids|ages? [2-9] ?(to|-) ?1[0-2])\b/i, uiFiles(ev)),
        ...find(ev, /tagForChildDirectedTreatment\s*:\s*true|setTagForChildDirectedTreatment\(\s*(true|TAG_FOR_CHILD_DIRECTED_TREATMENT_TRUE)|tagForUnderAgeOfConsent\s*:\s*true/),
        ...ev.files.filter((f) => /fastlane\/metadata\/.*(primary|secondary)_category\.txt$/.test(f) && /KIDS/i.test(ev.read(f))).map((f) => ({ file: f })),
      ];
      if (!kids.length) return { status: 'pass', detail: 'No sign that the app is aimed at children.' };
      const sdks = trackers(ev);
      if (sdks.length) return { status: 'warn', detail: `The app looks aimed at children (${at(kids[0])}) and includes ad or analytics SDKs (${list(sdks, 5)}). Apple's Kids category bans most third-party ads and analytics, and Google Play requires Families-listed ad SDK versions with no advertising ID sent for children.`, fix: `Remove ${list(sdks, 5)} from the kids experience, or keep only ad SDK versions on Google's Families list with child-directed settings, and declare the target audience in the Play Console.`, evidence: [...where(kids, 3), ...sdks.map((s) => `SDK: ${s}`)] };
      const outbound = find(ev, /Linking\.openURL|openBrowserAsync|launchUrl\(|UIApplication\.shared\.open/, uiFiles(ev));
      const gate = find(ev, /parental ?gate|parentGate|ParentalGate|ask a grown-?up|ask a parent/i, uiFiles(ev));
      if ((outbound.length || iap(ev)) && !gate.length) return { status: 'warn', detail: `The app looks aimed at children and ${outbound.length ? 'opens links outside the app' : 'sells in-app purchases'}, but no parental gate was found.`, fix: 'Put a parental gate (a task a young child cannot do) in front of every link out of the app and every purchase.', evidence: [...where(kids, 2), ...where(outbound, 2)] };
      return { status: 'pass', detail: 'The app looks aimed at children and includes no ad or analytics SDKs; links and purchases are gated or absent.', evidence: where(kids, 2) };
    },
  },
  {
    id: 'store-external-checkout',
    area: 'Store review',
    title: 'Links to web checkout are shown only where the store allows them',
    fix: 'Show links or buttons to web checkout only on storefronts that allow them (the US App Store since May 2025, and regions where you hold an entitlement), checked with the store\'s storefront API. Elsewhere use in-app purchase for digital goods.',
    rules: [APPLE('3.1.1, 3.1.1(a), 3.1.3'), PLAY('Payments (US external offers program)'), { region: 'US', law: 'Epic v. Apple injunction (N.D. Cal., 30 April 2025)', cite: 'Case No. 4:20-cv-05640' }],
    run: (ev) => {
      if (!isApp(ev)) return NO_APP;
      const links = [
        ...find(ev, /(checkout|buy)\.stripe\.com|checkout\.paddle|lemonsqueezy\.com\/checkout|\/checkout\b|\/pricing\b|\/upgrade\b|\/billing\b/, uiFiles(ev)).filter((h) => /Linking\.openURL|openBrowserAsync|openAuthSessionAsync|launchUrl|UIApplication\.shared\.open|<a\s|href=/.test(ev.code(h.file))),
        ...lines(ev, /(upgrade|subscribe|buy|purchase)[^\n]{0,40}\bon (our|the) (website|web)\b|visit [^\n]{0,30}(website|\.com)[^\n]{0,30}to (upgrade|subscribe|buy)/i, uiFiles(ev)),
      ];
      if (!links.length) return { status: 'pass', detail: 'No link or text that sends users to a web checkout was found.' };
      const storefront = find(ev, /Storefront\.current|SKStorefront|getStorefront|storefront\w*\.countryCode|countryCode\s*===?\s*['"]USA?['"]|getBillingConfig|isExternalOfferAvailable|ExternalPurchaseLink/, ev.sourceFiles);
      if (storefront.length) return { status: 'pass', detail: 'The app links to web checkout and checks the storefront before showing the link.', evidence: [...where(links, 2), ...where(storefront, 2)] };
      return { status: 'warn', detail: `The app sends users to web checkout (${at(links[0])}) without checking which storefront they use. Since May 2025 that is allowed on the US App Store, but outside the US Apple and Google still reject it for digital goods unless you hold their regional entitlement.`, fix: `Show the link only when the storefront is the US (Storefront.current?.countryCode === "USA" in StoreKit, or your purchase library's getStorefront) or a region where you hold the entitlement. Sell digital goods through in-app purchase elsewhere. Physical goods and real-world services may link out anywhere.`, evidence: where(links) };
    },
  },
];

// Pods on Apple's commonly used SDK list (used for the informational note in store-sdk-privacy-manifests).
function APPLE_LISTED_POD(name) { return APPLE_LISTED_PODS.test(name); }
