// Reads a built app file (.ipa, .apk or .aab), the thing the stores review, and records evidence.
// Fields that mean the same as in collect-project.mjs keep their names so the app checks run on them.
// Checks run on it through runOnBuiltApp, which turns a read of a source-only field into a manual result.
import { readFileSync } from 'node:fs';
import { basename } from 'node:path';
import { dexClasses, elfLoadAlignment, parseAxml, parsePlist, parseProtoXml, readZip } from './binary-formats.mjs';

export const BINARY_EXT = /\.(ipa|apk|aab)$/i;

// A whole name inside symbol text, where "_" and digits can touch it (_OBJC_CLASS_$_AppsFlyerLib, 12AppsFlyerLib).
const names = (...list) => new RegExp(`(?<![A-Za-z])(${list.join('|')})(?![A-Za-z])`);

// SDKs found by DEX class prefix (Android) or by framework or class name (iOS). Names match collect-project.mjs.
export const SDKS = [
  { name: 'Meta (Facebook) SDK', dex: /^com\/facebook\/(FacebookSdk|appevents|login|share|gamingservices)\b/, ios: names('FBSDKCoreKit', 'FBAEMKit', 'FBSDKLoginKit', 'FBSDKShareKit', 'FBSDKAppEvents') },
  { name: 'Firebase / Google', dex: /^com\/google\/firebase\//, ios: names('FirebaseCore', 'FirebaseAnalytics', 'FirebaseMessaging', 'FirebaseAuth', 'FirebaseFirestore', 'FirebaseCrashlytics', 'FirebaseInstallations', 'FIRApp') },
  { name: 'AppsFlyer', dex: /^com\/appsflyer\//, ios: names('AppsFlyerLib') },
  { name: 'Branch', dex: /^io\/branch\//, ios: names('BranchSDK', 'BNCPreferenceHelper') },
  { name: 'Adjust', dex: /^com\/adjust\/sdk\//, ios: names('AdjustSdk', 'ADJConfig') },
  { name: 'OneSignal', dex: /^com\/onesignal\//, ios: names('OneSignal', 'OneSignalCore', 'OneSignalFramework') },
  { name: 'Google Mobile Ads', dex: /^com\/google\/android\/gms\/ads\/(MobileAds|AdView|interstitial|rewarded)\b/, ios: names('GoogleMobileAds', 'GADMobileAds') },
  { name: 'AppLovin', dex: /^com\/applovin\//, ios: names('AppLovinSDK', 'ALSdk') },
  { name: 'ironSource', dex: /^com\/ironsource\//, ios: names('IronSource', 'IronSourceSDK') },
  { name: 'Unity Ads', dex: /^com\/unity3d\/ads\//, ios: names('UnityAds') },
  { name: 'Chartboost', dex: /^com\/chartboost\//, ios: names('Chartboost', 'ChartboostSDK') },
  { name: 'Vungle / Liftoff', dex: /^com\/vungle\//, ios: names('VungleSDK', 'VungleAds') },
  { name: 'TikTok', dex: /^com\/(tiktok|bytedance\/sdk\/openadsdk)\//, ios: names('TikTokBusinessSDK', 'TikTokOpenSDK') },
  { name: 'Snap', dex: /^com\/snap\/(kit|corekit|creativekit|loginkit)\//, ios: names('SCSDKCoreKit', 'SCSDKLoginKit', 'SCSDKCreativeKit') },
  { name: 'Amplitude', dex: /^com\/amplitude\//, ios: names('Amplitude', 'AmplitudeSwift') },
  { name: 'Mixpanel', dex: /^com\/mixpanel\//, ios: names('Mixpanel') },
  { name: 'Segment', dex: /^com\/segment\/analytics\//, ios: names('SEGAnalytics', 'Segment_Analytics') },
  { name: 'Sentry', dex: /^io\/sentry\//, ios: names('SentrySDK', 'Sentry') },
  { name: 'RevenueCat', dex: /^com\/revenuecat\//, ios: names('RevenueCat') },
  { name: 'Stripe', dex: /^com\/stripe\/android\//, ios: names('StripeCore', 'StripePayments', 'StripePaymentSheet', 'STPAPIClient') },
  { name: 'PostHog', dex: /^com\/posthog\//, ios: names('PostHog') },
];

// How the app was built, from files only that toolkit ships.
const STACKS = [
  ['Flutter', /(^|\/)(libflutter\.so|Flutter\.framework\/)/],
  ['React Native', /(^|\/)(libreactnativejni\.so|libreact_featureflagsjni\.so|index\.android\.bundle|main\.jsbundle|React\.framework\/|hermes\.framework\/)/],
  ['Unity', /(^|\/)(libunity\.so|UnityFramework\.framework\/)/],
  ['Capacitor or Cordova', /(^|\/)(public\/cordova\.js|www\/cordova\.js|Capacitor\.framework\/|Cordova\.framework\/)/],
];

const AD_ID = 'com.google.android.gms.permission.AD_ID';
const NEEDS_SOURCE = 'Not checked. The scan read a built app, not source code, and this check needs the source.';

export function collectBinary(file) {
  const ext = file.match(BINARY_EXT)?.[1].toLowerCase();
  if (!ext) throw new Error(`Not a built app file (.ipa, .apk or .aab): ${file}`);
  const zip = readZip(readFileSync(file));
  const names = [...zip.keys()];
  const builtWith = STACKS.filter(([, re]) => names.some((n) => re.test(n))).map(([s]) => s);
  const evidence = ext === 'ipa' ? readIpa(zip, names) : readAndroid(zip, names, ext);
  Object.assign(evidence, { root: file, appName: evidence.appName || basename(file) });
  evidence.binary = { ...evidence.binary, file: basename(file), kind: ext, builtWith };
  return evidence;
}

// Runs one check on built-app evidence. A check that reads a field a built app does not provide is
// reported as manual, even if it caught the error itself. Each run gets a fresh view, so a value a
// check cached from a failed read cannot reach the next check.
const OTHER_PLATFORM = { androidPermissions: 'Android', android: 'Android', iosStrings: 'iPhone', privacyManifest: 'iPhone', encryptionDeclared: 'iPhone' };
export function runOnBuiltApp(check, evidence, regions) {
  const platform = evidence.binary.platform === 'ios' ? 'iPhone' : 'Android';
  let missing = null;
  const view = new Proxy(evidence, {
    get(target, key) {
      if (typeof key === 'symbol' || key in target) return target[key];
      missing ??= OTHER_PLATFORM[key] && OTHER_PLATFORM[key] !== platform ? `Not checked. This check reads the ${OTHER_PLATFORM[key]} app, and the scan read the ${platform} build.` : NEEDS_SOURCE;
      throw new Error(missing);
    },
  });
  let outcome, error;
  try { outcome = check.run(view, regions); } catch (e) { error = e; }
  if (missing) return { status: 'manual', notRun: true, detail: missing, fix: 'Scan the app\'s source folder for this check, or check this item by hand.' };
  if (error) throw error;
  return outcome;
}

function readIpa(zip, names) {
  const app = names.map((n) => n.match(/^Payload\/([^/]+\.app)\//)?.[1]).find(Boolean);
  if (!app) throw new Error('The .ipa has no Payload/<name>.app folder.');
  const base = `Payload/${app}/`;
  const plistAt = (n) => { try { return zip.has(n) ? parsePlist(zip.get(n).read()) : null; } catch { return null; } };
  const info = plistAt(`${base}Info.plist`) ?? {};
  const inApp = names.filter((n) => n.startsWith(base)).map((n) => n.slice(base.length));

  // Embedded frameworks, and the privacy manifests each one carries in its folder or in a resource bundle.
  const frameworks = [...new Set(inApp.map((n) => n.match(/^Frameworks\/([^/]+)\.framework\//)?.[1]).filter(Boolean))];
  const manifests = inApp.filter((n) => n.endsWith('PrivacyInfo.xcprivacy'));
  const hasManifest = (fw) => manifests.some((m) => m.startsWith(`Frameworks/${fw}.framework/`) || new RegExp(`(^|/)${fw}(_Privacy)?\\.bundle/`).test(m));

  // The main executable: framework and class names of statically linked SDKs show up in its symbols.
  const exe = zip.get(`${base}${info.CFBundleExecutable ?? app.replace(/\.app$/, '')}`)?.read() ?? Buffer.alloc(0);
  const exeText = exe.toString('latin1');
  const providers = SDKS.filter((s) => frameworks.some((f) => s.ios.test(f)) || s.ios.test(exeText)).map((s) => s.name);

  // embedded.mobileprovision is a signed CMS envelope around an XML property list.
  let profile = null;
  const prov = zip.get(`${base}embedded.mobileprovision`)?.read().toString('latin1');
  const xml = prov?.slice(prov.indexOf('<?xml'), prov.indexOf('</plist>') + 8);
  if (xml?.startsWith('<?xml')) {
    try {
      const p = parsePlist(Buffer.from(xml, 'latin1'));
      const kind = p.ProvisionsAllDevices ? 'enterprise' : Array.isArray(p.ProvisionedDevices) ? (p.Entitlements?.['get-task-allow'] ? 'development' : 'ad hoc') : 'App Store';
      profile = { name: p.Name ?? '', kind, entitlements: p.Entitlements ?? {}, expires: p.ExpirationDate ?? null };
    } catch { /* unreadable profile is reported as missing */ }
  }
  // The code signature's own entitlements win over the profile's, since they are what the app runs with.
  const signed = exeText.match(/<key>get-task-allow<\/key>\s*<(true|false)\/>/)?.[1];
  const getTaskAllow = signed ? signed === 'true' : profile?.entitlements['get-task-allow'] === true ? true : profile ? false : null;

  const iosStrings = Object.fromEntries(Object.entries(info).filter(([k, v]) => /^(NS|NFC)\w*UsageDescription$/.test(k) && typeof v === 'string'));
  const ats = info.NSAppTransportSecurity ?? {};
  return {
    appName: info.CFBundleDisplayName ?? info.CFBundleName ?? app.replace(/\.app$/, ''),
    framework: 'Native iOS',
    providers,
    iosStrings,
    privacyManifest: inApp.includes('PrivacyInfo.xcprivacy'),
    encryptionDeclared: info.ITSAppUsesNonExemptEncryption !== undefined,
    binary: {
      platform: 'ios',
      bundleId: info.CFBundleIdentifier ?? null,
      version: info.CFBundleShortVersionString ?? null,
      frameworks: frameworks.map((name) => ({ name, privacyManifest: hasManifest(name) })),
      privacyManifests: manifests,
      profile,
      getTaskAllow,
      allowsArbitraryLoads: ats.NSAllowsArbitraryLoads === true,
      insecureDomains: Object.entries(ats.NSExceptionDomains ?? {}).filter(([, v]) => v?.NSExceptionAllowsInsecureHTTPLoads === true).map(([d]) => d),
    },
  };
}

function readAndroid(zip, names, ext) {
  // An AAB has modules (base/, feature/) with manifest/, dex/ and lib/ folders; an APK has them at the root.
  const manifestName = ext === 'aab' ? 'base/manifest/AndroidManifest.xml' : 'AndroidManifest.xml';
  if (!zip.has(manifestName)) throw new Error(`The .${ext} has no ${manifestName}.`);
  const buf = zip.get(manifestName).read();
  const manifest = ext === 'aab' ? parseProtoXml(buf) : parseAxml(buf);
  const kids = (el, name) => el.children.filter((c) => c.name === name);
  const attr = (el, name) => el.attrs[name] ?? el.attrs[`android:${name}`];

  const sdk = kids(manifest, 'uses-sdk')[0];
  const targetSdk = Number(sdk && attr(sdk, 'targetSdkVersion')) || null;
  const application = kids(manifest, 'application')[0] ?? { attrs: {}, children: [] };
  const permissions = [...kids(manifest, 'uses-permission'), ...kids(manifest, 'uses-permission-sdk-23')].map((p) => attr(p, 'name')).filter(Boolean);

  const components = ['activity', 'activity-alias', 'service', 'receiver', 'provider'].flatMap((type) => kids(application, type).map((c) => {
    const filters = kids(c, 'intent-filter');
    const values = (f, tag) => kids(f, tag).map((x) => attr(x, 'name'));
    const declared = attr(c, 'exported');
    return {
      type, name: attr(c, 'name') ?? '(unnamed)',
      // Without android:exported, a component with an intent filter is open (before API 31); a provider is open before API 17.
      exported: declared !== undefined ? declared === true || declared === 'true' : type === 'provider' ? (targetSdk ?? 0) < 17 : filters.length > 0,
      permission: attr(c, 'permission') ?? (type === 'provider' && attr(c, 'readPermission') && attr(c, 'writePermission') ? attr(c, 'readPermission') : null),
      launcher: filters.some((f) => values(f, 'action').includes('android.intent.action.MAIN') && values(f, 'category').includes('android.intent.category.LAUNCHER')),
      browsable: filters.length > 0 && filters.every((f) => values(f, 'category').includes('android.intent.category.BROWSABLE')),
    };
  }));

  // Native libraries for the 64-bit ABIs Google Play checks for 16 KB page support.
  const nativeLibs = names.filter((n) => /(^|\/)lib\/[^/]+\/[^/]+\.so$/.test(n)).map((n) => {
    const abi = n.match(/lib\/([^/]+)\//)[1];
    const entry = zip.get(n);
    let loadAlign = null;
    if (/^(arm64-v8a|x86_64)$/.test(abi)) try { loadAlign = elfLoadAlignment(entry.read()).loadAlign; } catch { /* not an ELF file */ }
    return { path: n, abi, loadAlign, stored: entry.method === 0, zipOffset: entry.dataOffset };
  });

  const classes = names.filter((n) => /(^|\/)(dex\/)?classes\d*\.dex$/.test(n)).flatMap((n) => { try { return dexClasses(zip.get(n).read()); } catch { return []; } });
  const providers = SDKS.filter((s) => classes.some((c) => s.dex.test(c))).map((s) => s.name);
  const packages = [...new Set(classes.map((c) => c.split('/').slice(0, 3).join('/')))].sort();

  const cleartext = attr(application, 'usesCleartextTraffic');
  return {
    appName: attr(manifest, 'package'),
    framework: 'Native Android',
    providers,
    androidPermissions: permissions,
    android: { targetSdk, targetFrom: `the AndroidManifest.xml inside the .${ext}`, expoSdk: null, hasNativeFolder: true },
    binary: {
      platform: 'android',
      package: attr(manifest, 'package') ?? null,
      versionName: attr(manifest, 'versionName') ?? null,
      minSdk: Number(sdk && attr(sdk, 'minSdkVersion')) || null,
      debuggable: attr(application, 'debuggable') === true || attr(application, 'debuggable') === 'true',
      usesCleartextTraffic: cleartext === undefined ? null : cleartext === true || cleartext === 'true',
      networkSecurityConfig: attr(application, 'networkSecurityConfig') ?? null,
      components,
      nativeLibs,
      dexClassCount: classes.length,
      dexPackages: packages,
      adIdPermission: permissions.includes(AD_ID),
    },
  };
}
