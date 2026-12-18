// Cases for checks/code-stores.mjs. Each runs the real project collector on a small temporary app.
import { project } from './build.mjs';

const PKG = (deps = {}, base = { expo: '~54.0.0', 'react-native': '0.81.4' }) => ({ name: 'pantry', dependencies: { ...base, ...deps } });
const APPJ = (expo = {}) => ({ expo: { name: 'Pantry', ios: { bundleIdentifier: 'com.pantry.app' }, android: { package: 'com.pantry.app' }, ...expo } });
const HOME = 'import { Text } from \'react-native\';\nexport default function Home() { return <Text>Your pantry</Text>; }\n';
// An Expo app with one screen; add files, dependencies or app.json settings per case.
const app = (files = {}, deps = {}, expo = {}) => () => project({ 'package.json': PKG(deps), 'app.json': APPJ(expo), 'app/index.tsx': HOME, ...files });
const bareRn = (files = {}, deps = {}) => () => project({ 'package.json': PKG(deps, { 'react-native': '0.76.2' }), 'App.tsx': HOME, ...files });
const manifest = (body, perms = '') => `<manifest xmlns:android="http://schemas.android.com/apk/res/android">${perms}<application>${body}</application></manifest>`;
const MAIN = 'android/app/src/main/AndroidManifest.xml';
const clean = app();

const CHAT = `import { Text } from 'react-native';
import { supabase } from '../lib/supabase';
export default function Chat() {
  async function send(t) { await supabase.auth.signInWithPassword({ email, password }); }
  return <Text>Messages</Text>;
}
`;
const OPENAI_CHAT = `export async function ask(prompt) {
  const res = await fetch('https://api.openai.com/v1/chat/completions', { method: 'POST', body: JSON.stringify({ prompt }) });
  return res.json();
}
`;
const PAYWALL_BAD = `import Purchases from 'react-native-purchases';
import { Text } from 'react-native';
export default function Paywall() {
  const offerings = Purchases.getOfferings();
  const buy = (pkg) => Purchases.purchasePackage(pkg);
  return <Text>Pro for $9.99 per month</Text>;
}
`;
const PAYWALL_GOOD = `import Purchases from 'react-native-purchases';
import { Text } from 'react-native';
export default function Paywall({ pkg }) {
  const offerings = Purchases.getOfferings();
  const buy = () => Purchases.purchasePackage(pkg);
  const restore = () => Purchases.restorePurchases();
  const manage = () => Purchases.showManageSubscriptions();
  return <Text>{pkg.product.priceString} per month. Renews automatically until you cancel. Terms of Use. Privacy Policy.</Text>;
}
`;

export const cases = [
  { id: 'store-web-wrapper', name: 'Expo app with its own screens', evidence: clean, want: 'pass' },
  { id: 'store-web-wrapper', name: 'Capacitor server.url loads a live site', evidence: () => project({ 'package.json': { dependencies: { '@capacitor/core': '6.0.0', '@capacitor/ios': '6.0.0' } }, 'capacitor.config.json': { appId: 'com.pantry.app', appName: 'Pantry', server: { url: 'https://pantry.com' } } }), want: 'fail' },
  { id: 'store-web-wrapper', name: 'Capacitor server.url left on a dev machine', evidence: () => project({ 'package.json': { dependencies: { '@capacitor/core': '6.0.0', '@capacitor/ios': '6.0.0' } }, 'capacitor.config.json': { appId: 'com.pantry.app', server: { url: 'http://192.168.1.5:5173' } } }), want: 'warn' },
  { id: 'store-web-wrapper', name: 'One-screen React Native WebView of a website', evidence: app({ 'app/index.tsx': 'import { WebView } from \'react-native-webview\';\nexport default () => <WebView source={{ uri: \'https://pantry.com\' }} />;\n' }, { 'react-native-webview': '13.0.0' }), want: 'warn' },

  { id: 'store-ai-data-consent', name: 'No AI service', evidence: clean, want: 'pass' },
  { id: 'store-ai-data-consent', name: 'Calls OpenAI with no consent screen', evidence: app({ 'lib/ai.ts': OPENAI_CHAT }), want: 'warn' },
  { id: 'store-ai-data-consent', name: 'Consent screen names OpenAI', evidence: app({ 'lib/ai.ts': OPENAI_CHAT, 'app/consent.tsx': 'export default () => <Text>I agree to send my messages to OpenAI to get answers.</Text>;\n' }), want: 'pass' },

  { id: 'store-sdk-privacy-manifests', name: 'Current Expo SDK', evidence: clean, want: 'pass' },
  { id: 'store-sdk-privacy-manifests', name: 'react-native-fast-image pins an old SDWebImage', evidence: app({}, { 'react-native-fast-image': '8.6.3' }), want: 'warn' },

  { id: 'store-reviewer-access', name: 'No sign-in', evidence: clean, want: 'pass' },
  { id: 'store-reviewer-access', name: 'Phone code is the only sign-in', evidence: app({ 'app/login.tsx': 'export async function go(phone) { await supabase.auth.signInWithOtp({ phone }); }\n' }), want: 'warn' },
  { id: 'store-reviewer-access', name: 'Email and password sign-in', evidence: app({ 'app/login.tsx': 'export async function go(email, password) { await supabase.auth.signInWithPassword({ email, password }); }\n' }), want: 'manual' },

  { id: 'store-paywall-disclosures', name: 'No in-app purchases', evidence: clean, want: 'pass' },
  { id: 'store-paywall-disclosures', name: 'Paywall with typed price and no links', evidence: app({ 'app/paywall.tsx': PAYWALL_BAD }, { 'react-native-purchases': '9.0.0' }), want: 'warn' },
  { id: 'store-paywall-disclosures', name: 'Paywall with store price, period, renewal and links', evidence: app({ 'app/paywall.tsx': PAYWALL_GOOD }, { 'react-native-purchases': '9.0.0' }), want: 'pass' },

  { id: 'store-restore-purchases', name: 'Paywall with restore', evidence: app({ 'app/paywall.tsx': PAYWALL_GOOD }, { 'react-native-purchases': '9.0.0' }), want: 'pass' },
  { id: 'store-restore-purchases', name: 'Subscriptions with no restore', evidence: app({ 'app/paywall.tsx': PAYWALL_BAD }, { 'react-native-purchases': '9.0.0' }), want: 'fail' },

  { id: 'store-xcode-sdk', name: 'Expo SDK 54', evidence: clean, want: 'pass' },
  { id: 'store-xcode-sdk', name: 'Expo SDK 52', evidence: () => project({ 'package.json': PKG({}, { expo: '~52.0.0', 'react-native': '0.76.5' }), 'app.json': APPJ(), 'app/index.tsx': HOME }), want: 'warn' },
  { id: 'store-xcode-sdk', name: 'eas.json pins an Xcode 16 image', evidence: app({ 'eas.json': { build: { production: { ios: { image: 'macos-sequoia-15.3-xcode-16.2' } } } } }), want: 'fail' },

  { id: 'store-android-16kb-pages', name: 'Expo SDK 54', evidence: clean, want: 'pass' },
  { id: 'store-android-16kb-pages', name: 'React Native 0.76', evidence: bareRn(), want: 'fail' },

  { id: 'store-android-foreground-services', name: 'No foreground service', evidence: clean, want: 'pass' },
  { id: 'store-android-foreground-services', name: 'FOREGROUND_SERVICE with no type', evidence: app({ [MAIN]: manifest('<service android:name=".Sync" android:exported="false" />', '<uses-permission android:name="android.permission.FOREGROUND_SERVICE" />') }), want: 'warn' },
  { id: 'store-android-foreground-services', name: 'Typed foreground service', evidence: app({ [MAIN]: manifest('<service android:name=".Sync" android:exported="false" android:foregroundServiceType="dataSync" />', '<uses-permission android:name="android.permission.FOREGROUND_SERVICE" /><uses-permission android:name="android.permission.FOREGROUND_SERVICE_DATA_SYNC" />') }), want: 'manual' },

  { id: 'store-android-special-permissions', name: 'No special permissions', evidence: clean, want: 'pass' },
  { id: 'store-android-special-permissions', name: 'USE_EXACT_ALARM in a pantry app', evidence: app({}, {}, { android: { package: 'com.pantry.app', permissions: ['android.permission.USE_EXACT_ALARM'] } }), want: 'warn' },

  { id: 'store-restricted-capabilities', name: 'No VPN or monitoring', evidence: clean, want: 'pass' },
  { id: 'store-restricted-capabilities', name: 'VPN tunnel in Swift', evidence: app({ 'ios/Tunnel/Tunnel.swift': 'import NetworkExtension\nlet m = NEVPNManager.shared()\n' }), want: 'warn' },

  { id: 'store-cleartext-traffic', name: 'No cleartext settings', evidence: clean, want: 'pass' },
  { id: 'store-cleartext-traffic', name: 'Debug-only manifest allows cleartext for Metro', evidence: app({ 'android/app/src/debug/AndroidManifest.xml': '<manifest><application android:usesCleartextTraffic="true" /></manifest>' }), want: 'pass' },
  { id: 'store-cleartext-traffic', name: 'Release manifest allows cleartext', evidence: app({ [MAIN]: '<manifest xmlns:android="x"><application android:usesCleartextTraffic="true"></application></manifest>' }), want: 'fail' },
  { id: 'store-cleartext-traffic', name: 'One http exception domain', evidence: app({}, {}, { ios: { bundleIdentifier: 'com.pantry.app', infoPlist: { NSAppTransportSecurity: { NSExceptionDomains: { 'legacy.pantry.com': { NSExceptionAllowsInsecureHTTPLoads: true } } } } } }), want: 'warn' },

  { id: 'store-android-debuggable', name: 'Not debuggable', evidence: clean, want: 'pass' },
  { id: 'store-android-debuggable', name: 'Manifest marks the app debuggable', evidence: app({ [MAIN]: '<manifest xmlns:android="x"><application android:debuggable="true"></application></manifest>' }), want: 'fail' },

  { id: 'store-android-release-signing', name: 'No native Android build files', evidence: clean, want: 'pass' },
  { id: 'store-android-release-signing', name: 'Bare React Native release signed with the debug key', evidence: bareRn({ 'android/app/build.gradle': 'android {\n  buildTypes {\n    debug { signingConfig signingConfigs.debug }\n    release {\n      signingConfig signingConfigs.debug\n      minifyEnabled false\n    }\n  }\n}\n' }), want: 'fail' },
  { id: 'store-android-release-signing', name: 'Expo prebuild with EAS (key replaced at build)', evidence: app({ 'eas.json': { build: { production: {} } }, 'android/app/build.gradle': 'android {\n  buildTypes {\n    release {\n      signingConfig signingConfigs.debug\n    }\n  }\n}\n' }), want: 'warn' },

  { id: 'store-exported-components', name: 'Launcher activity with intent filter', evidence: app({ [MAIN]: manifest('<activity android:name=".MainActivity" android:exported="true"><intent-filter><action android:name="android.intent.action.MAIN" /></intent-filter></activity>') }), want: 'pass' },
  { id: 'store-exported-components', name: 'Exported content provider with no permission', evidence: app({ [MAIN]: manifest('<provider android:name=".FilesProvider" android:authorities="com.pantry.files" android:exported="true" />') }), want: 'warn' },

  { id: 'store-deep-link-verification', name: 'No app links', evidence: clean, want: 'pass' },
  { id: 'store-deep-link-verification', name: 'https intent filter without autoVerify', evidence: app({ [MAIN]: manifest('<activity android:name=".Main" android:exported="true"><intent-filter><action android:name="android.intent.action.VIEW" /><category android:name="android.intent.category.BROWSABLE" /><data android:scheme="https" android:host="pantry.com" /></intent-filter></activity>') }), want: 'warn' },

  { id: 'store-insecure-token-storage', name: 'AsyncStorage holds only a theme setting', evidence: app({ 'lib/prefs.ts': 'import AsyncStorage from \'@react-native-async-storage/async-storage\';\nexport const save = () => AsyncStorage.setItem(\'theme\', \'dark\');\n' }), want: 'pass' },
  { id: 'store-insecure-token-storage', name: 'Auth token in AsyncStorage', evidence: app({ 'lib/auth.ts': 'import AsyncStorage from \'@react-native-async-storage/async-storage\';\nexport const save = (t) => AsyncStorage.setItem(\'authToken\', t);\n' }), want: 'warn' },

  { id: 'store-bundled-server-keys', name: 'Public Supabase anon key in the app', evidence: app({ 'lib/supabase.ts': 'export const key = process.env.EXPO_PUBLIC_SUPABASE_ANON_KEY;\n' }), want: 'pass' },
  { id: 'store-bundled-server-keys', name: 'OpenAI key with an EXPO_PUBLIC_ prefix', evidence: app({ 'lib/ai.ts': 'export const key = process.env.EXPO_PUBLIC_OPENAI_API_KEY;\n' }), want: 'fail' },

  { id: 'store-tls-validation', name: 'No certificate overrides', evidence: clean, want: 'pass' },
  { id: 'store-tls-validation', name: 'WebView proceeds past SSL errors', evidence: app({ 'android/app/src/main/java/com/pantry/Web.kt': 'class W : WebViewClient() {\n  override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) {\n    handler.proceed()\n  }\n}\n' }), want: 'fail' },

  { id: 'store-webview-bridge', name: 'No WebView bridge', evidence: clean, want: 'pass' },
  { id: 'store-webview-bridge', name: 'addJavascriptInterface', evidence: app({ 'android/app/src/main/java/com/pantry/Web.kt': 'fun setup(w: WebView) { w.addJavascriptInterface(Bridge(), "Native") }\n' }), want: 'warn' },

  { id: 'store-weak-crypto', name: 'No encryption code', evidence: clean, want: 'pass' },
  { id: 'store-weak-crypto', name: 'CryptoJS with a typed-in key', evidence: app({ 'lib/crypt.ts': 'import CryptoJS from \'crypto-js\';\nexport const enc = (d) => CryptoJS.AES.encrypt(d, \'pantrysecret123\').toString();\n' }), want: 'fail' },

  { id: 'store-sensitive-logs', name: 'Log mentions tokens only in text', evidence: app({ 'lib/auth.ts': 'export function done() { console.log(\'token refreshed\'); }\n' }), want: 'pass' },
  { id: 'store-sensitive-logs', name: 'Log prints the access token', evidence: app({ 'lib/auth.ts': 'export function done(session) { console.log(\'got\', session.access_token); }\n' }), want: 'warn' },

  { id: 'store-safetynet', name: 'No SafetyNet', evidence: clean, want: 'pass' },
  { id: 'store-safetynet', name: 'SafetyNet dependency', evidence: app({ 'android/app/build.gradle': 'dependencies { implementation "com.google.android.gms:play-services-safetynet:18.0.1" }\n' }), want: 'fail' },

  { id: 'store-play-billing-version', name: 'No billing', evidence: clean, want: 'pass' },
  { id: 'store-play-billing-version', name: 'Billing Library 6', evidence: app({ 'android/app/build.gradle': 'dependencies { implementation "com.android.billingclient:billing:6.0.1" }\n' }), want: 'fail' },
  { id: 'store-play-billing-version', name: 'Billing Library 7', evidence: app({ 'android/app/build.gradle': 'dependencies { implementation "com.android.billingclient:billing:7.1.1" }\n' }), want: 'fail' },
  { id: 'store-play-billing-version', name: 'false alarm: old billing only in a test fixture', evidence: app({ 'test/fixtures/old-app/android/app/build.gradle': 'dependencies { implementation "com.android.billingclient:billing:6.0.1" }\n' }), want: 'pass' },

  { id: 'store-play-console-declarations', name: 'No ads, financial or health SDKs', evidence: clean, want: 'pass' },
  { id: 'store-play-console-declarations', name: 'AdMob SDK', evidence: app({}, { 'react-native-google-mobile-ads': '14.0.0' }), want: 'manual' },

  { id: 'store-background-modes', name: 'No background modes', evidence: clean, want: 'pass' },
  { id: 'store-background-modes', name: 'Audio mode with no audio library', evidence: app({}, {}, { ios: { bundleIdentifier: 'com.pantry.app', infoPlist: { UIBackgroundModes: ['audio'] } } }), want: 'warn' },

  { id: 'store-remote-code', name: 'No run-time code loading', evidence: clean, want: 'pass' },
  { id: 'store-remote-code', name: 'eval of fetched text', evidence: app({ 'lib/plugin.ts': 'export async function load(u) { const res = await fetch(u); const code = await res.text(); eval(code); }\n' }), want: 'warn' },

  { id: 'store-backend-reachable', name: 'localhost only in a __DEV__ branch', evidence: app({ 'lib/api.ts': 'export const API = __DEV__ ? \'http://localhost:3000\' : \'https://api.pantry.com\';\n' }), want: 'pass' },
  { id: 'store-backend-reachable', name: 'Hard-coded LAN address', evidence: app({ 'lib/api.ts': 'export const API = \'http://192.168.1.20:3000\';\n' }), want: 'warn' },

  { id: 'store-placeholder-content', name: 'Real text', evidence: clean, want: 'pass' },
  { id: 'store-placeholder-content', name: 'Coming soon screen', evidence: app({ 'app/stats.tsx': 'export default () => <Text>Coming soon</Text>;\n' }), want: 'warn' },
  { id: 'store-placeholder-content', name: "false alarm: a step state named 'todo'", evidence: app({ 'app/steps.tsx': "const state = i < 2 ? 'done' : 'todo';\nexport default () => <Text style={{ color: state === 'todo' ? 'grey' : 'black' }}>Step</Text>;\n" }), want: 'pass' },

  { id: 'store-template-leftovers', name: 'Own bundle ID', evidence: clean, want: 'pass' },
  { id: 'store-template-leftovers', name: 'com.example bundle ID', evidence: app({}, {}, { ios: { bundleIdentifier: 'com.example.pantry' } }), want: 'fail' },
  { id: 'store-template-leftovers', name: 'Starter screen text', evidence: app({ 'app/index.tsx': 'export default () => <Text>Open up App.tsx to start working on your app!</Text>;\n' }), want: 'warn' },

  { id: 'store-trademark-names', name: 'Own name', evidence: clean, want: 'pass' },
  { id: 'store-trademark-names', name: 'Name uses ChatGPT', evidence: app({}, {}, { name: 'ChatGPT Pantry' }), want: 'warn' },

  { id: 'store-ipad-layout', name: 'iPhone only', evidence: clean, want: 'pass' },
  { id: 'store-ipad-layout', name: 'supportsTablet true', evidence: app({}, {}, { ios: { bundleIdentifier: 'com.pantry.app', supportsTablet: true } }), want: 'manual' },

  { id: 'store-forced-sign-up', name: 'No sign-in', evidence: clean, want: 'pass' },
  { id: 'store-forced-sign-up', name: 'Root layout redirects to sign-in', evidence: app({ 'app/_layout.tsx': 'export default function L() { if (!session) return <Redirect href="/(auth)/sign-in" />; return <Stack />; }\n', 'app/(auth)/sign-in.tsx': 'export const go = (email, password) => supabase.auth.signInWithPassword({ email, password });\n' }), want: 'manual' },

  { id: 'store-review-prompts', name: 'No rating request', evidence: clean, want: 'pass' },
  { id: 'store-review-prompts', name: 'Rate 5 stars to unlock', evidence: app({ 'app/rate.tsx': 'export default () => <Text>Rate us 5 stars to unlock premium recipes!</Text>;\n' }), want: 'warn' },
  { id: 'store-review-prompts', name: 'false alarm: users rate each other 1 to 5 stars', evidence: app({ 'app/review.tsx': 'export default () => <Text>Review your trade partner: 1 to 5 stars and an optional comment.</Text>;\n' }), want: 'pass' },

  { id: 'store-financial-features', name: 'No crypto or lending', evidence: clean, want: 'pass' },
  { id: 'store-financial-features', name: 'ethers wallet', evidence: app({}, { ethers: '6.13.0' }), want: 'manual' },

  { id: 'store-gambling', name: 'No betting text', evidence: clean, want: 'pass' },
  { id: 'store-gambling', name: 'Place your bets', evidence: app({ 'app/game.tsx': 'export default () => <Text>Place your bets on tonight\'s match</Text>;\n' }), want: 'manual' },

  { id: 'store-health-data', name: 'No health data', evidence: clean, want: 'pass' },
  { id: 'store-health-data', name: 'HealthKit with AppsFlyer', evidence: app({}, { 'react-native-health': '1.19.0', 'react-native-appsflyer': '6.15.0' }), want: 'warn' },
  { id: 'store-health-data', name: 'HealthKit with no ad SDKs', evidence: app({}, { 'react-native-health': '1.19.0' }), want: 'manual' },

  { id: 'store-medical-claims', name: 'No medical claims', evidence: clean, want: 'pass' },
  { id: 'store-medical-claims', name: 'Measures blood pressure with the camera', evidence: app({ 'app/bp.tsx': 'export default () => <Text>Measure your blood pressure with your camera</Text>;\n' }), want: 'manual' },

  { id: 'store-ai-content-safety', name: 'No AI', evidence: clean, want: 'pass' },
  { id: 'store-ai-content-safety', name: 'AI chat with no report or filter', evidence: app({ 'lib/ai.ts': OPENAI_CHAT }), want: 'warn' },

  { id: 'store-deepfake-features', name: 'No image tricks', evidence: clean, want: 'pass' },
  { id: 'store-deepfake-features', name: 'Undress feature', evidence: app({ 'app/magic.tsx': 'export default () => <Text>Undress any photo</Text>;\n' }), want: 'fail' },

  { id: 'store-random-chat', name: 'No random chat', evidence: clean, want: 'pass' },
  { id: 'store-random-chat', name: 'Talk to strangers', evidence: app({ 'app/meet.tsx': 'export default () => <Text>Talk to strangers now</Text>;\n' }), want: 'warn' },

  { id: 'store-push-payload-privacy', name: 'No push sending', evidence: clean, want: 'pass' },
  { id: 'store-push-payload-privacy', name: 'Push body carries the one-time code', evidence: app({ 'supabase/functions/notify/index.ts': 'await fetch(\'https://exp.host/--/api/v2/push/send\', { method: \'POST\', body: JSON.stringify({ to, body: `Your code is ${otp}` }) });\n' }), want: 'warn' },

  { id: 'store-ios-entitlements', name: 'No entitlements', evidence: clean, want: 'pass' },
  { id: 'store-ios-entitlements', name: 'HealthKit entitlement with no HealthKit code', evidence: app({}, {}, { ios: { bundleIdentifier: 'com.pantry.app', entitlements: { 'com.apple.developer.healthkit': true } } }), want: 'warn' },

  { id: 'store-contacts-photos-upload', name: 'No contacts access', evidence: clean, want: 'pass' },
  { id: 'store-contacts-photos-upload', name: 'Reads all contacts and posts them', evidence: app({ 'lib/friends.ts': 'import * as Contacts from \'expo-contacts\';\nexport async function sync() { const { data } = await Contacts.getContactsAsync(); await fetch(\'https://api.pantry.com/friends\', { method: \'POST\', body: JSON.stringify(data) }); }\n' }, { 'expo-contacts': '14.0.0' }), want: 'warn' },

  { id: 'store-permission-priming', name: 'No permission request', evidence: clean, want: 'pass' },
  { id: 'store-permission-priming', name: 'Tap Allow to continue', evidence: app({ 'app/loc.tsx': 'import * as Location from \'expo-location\';\nexport default () => { const ask = () => Location.requestForegroundPermissionsAsync(); return <Text>Tap Allow to continue</Text>; };\n' }), want: 'warn' },

  { id: 'store-tracking-before-consent', name: 'No tracking SDK', evidence: clean, want: 'pass' },
  { id: 'store-tracking-before-consent', name: 'AppsFlyer starts without waiting', evidence: app({ 'app/_layout.tsx': 'import appsFlyer from \'react-native-appsflyer\';\nappsFlyer.initSdk({ devKey: k, appId: \'id1\' });\n' }, { 'react-native-appsflyer': '6.15.0' }), want: 'warn' },

  { id: 'store-fingerprinting', name: 'No fingerprinting SDK', evidence: clean, want: 'pass' },
  { id: 'store-fingerprinting', name: 'FingerprintJS Pro', evidence: app({}, { '@fingerprintjs/fingerprintjs-pro-react-native': '3.0.0' }), want: 'manual' },

  { id: 'store-age-assurance', name: 'No accounts', evidence: clean, want: 'pass' },
  { id: 'store-age-assurance', name: 'Chat with accounts', evidence: app({ 'app/chat.tsx': CHAT }), want: 'manual' },

  { id: 'store-age-rating-answers', name: 'Nothing that raises the rating', evidence: clean, want: 'pass' },
  { id: 'store-age-rating-answers', name: 'Chat screen', evidence: app({ 'app/chat.tsx': CHAT }), want: 'manual' },

  { id: 'store-ugc-terms-agreement', name: 'No user content', evidence: clean, want: 'pass' },
  { id: 'store-ugc-terms-agreement', name: 'Chat with no terms agreement', evidence: app({ 'app/chat.tsx': CHAT }), want: 'warn' },

  { id: 'store-support-contact', name: 'Settings has a mailto link', evidence: app({ 'app/settings.tsx': 'export default () => <Button onPress={() => Linking.openURL(\'mailto:help@pantry.com\')} title="Contact us" />;\n' }), want: 'pass' },
  { id: 'store-support-contact', name: 'No contact anywhere', evidence: clean, want: 'warn' },

  { id: 'store-ad-placement', name: 'No ads', evidence: clean, want: 'pass' },
  { id: 'store-ad-placement', name: 'Interstitial shown from the root layout', evidence: app({ 'app/_layout.tsx': 'import { InterstitialAd } from \'react-native-google-mobile-ads\';\nconst ad = InterstitialAd.createForAdRequest(id);\nuseEffect(() => { ad.load(); ad.show(); }, []);\n' }, { 'react-native-google-mobile-ads': '14.0.0' }), want: 'warn' },

  { id: 'store-deceptive-claims', name: 'No fake warnings', evidence: clean, want: 'pass' },
  { id: 'store-deceptive-claims', name: 'Virus detected banner', evidence: app({ 'app/scan.tsx': 'export default () => <Text>Virus detected! Clean now</Text>;\n' }), want: 'warn' },

  { id: 'store-iap-products-review', name: 'No in-app purchases', evidence: clean, want: 'pass' },
  { id: 'store-iap-products-review', name: 'react-native-iap with SKUs', evidence: app({ 'app/shop.tsx': 'import { getProducts } from \'react-native-iap\';\nexport const load = () => getProducts({ skus: [\'com.pantry.pro.monthly\'] });\n' }, { 'react-native-iap': '12.15.0' }), want: 'manual' },

  { id: 'store-listing-metadata', name: 'No fastlane metadata', evidence: clean, want: 'pass' },
  { id: 'store-listing-metadata', name: 'Name claims #1', evidence: app({ 'fastlane/metadata/en-US/name.txt': 'Pantry #1 Grocery List\n' }), want: 'warn' },

  { id: 'store-prominent-disclosure', name: 'No sensitive Android data', evidence: clean, want: 'pass' },
  { id: 'store-prominent-disclosure', name: 'Contacts with no disclosure screen', evidence: app({}, { 'expo-contacts': '14.0.0' }), want: 'warn' },

  { id: 'store-kids-sdks', name: 'Not aimed at children', evidence: app({}, { 'react-native-google-mobile-ads': '14.0.0' }), want: 'pass' },
  { id: 'store-kids-sdks', name: 'Kids game with AdMob', evidence: app({ 'app/index.tsx': 'export default () => <Text>Fun cooking games for kids</Text>;\n' }, { 'react-native-google-mobile-ads': '14.0.0' }), want: 'warn' },

  { id: 'store-external-checkout', name: 'No web checkout link', evidence: clean, want: 'pass' },
  { id: 'store-external-checkout', name: 'Stripe link with no storefront check', evidence: app({ 'app/upgrade.tsx': 'export default () => <Button onPress={() => Linking.openURL(\'https://buy.stripe.com/abc123\')} title="Upgrade" />;\n' }), want: 'warn' },
  { id: 'store-external-checkout', name: 'Stripe link gated to the US storefront', evidence: app({ 'app/upgrade.tsx': 'const us = (await getStorefront()) === \'USA\';\nexport default () => us && <Button onPress={() => Linking.openURL(\'https://buy.stripe.com/abc123\')} title="Upgrade" />;\n' }), want: 'pass' },
];
