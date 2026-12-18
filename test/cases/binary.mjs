// Cases for checks/binary.mjs. Each builds a real .apk, .aab or .ipa in code and runs the real collector.
import { aab, apk, ipa } from '../binary-fixtures.mjs';

const OK = { aligns: [0x4000, 0x4000] };
const OLD = { aligns: [0x1000, 0x1000] };
const devProfile = { Name: 'Shop Dev', ProvisionedDevices: ['00008110-000A'], Entitlements: { 'get-task-allow': true } };
const service = (name, attrs = {}) => ({ name: 'service', attrs: { name, ...attrs }, children: [] });
const receiverWithFilter = (name, attrs = {}) => ({ name: 'receiver', attrs: { name, ...attrs }, children: [{ name: 'intent-filter', attrs: {}, children: [{ name: 'action', attrs: { name: 'com.shop.PING' } }] }] });
const deepLink = { name: 'activity', attrs: { name: 'com.shop.app.LinkActivity', exported: true }, children: [{ name: 'intent-filter', attrs: {}, children: [{ name: 'action', attrs: { name: 'android.intent.action.VIEW' } }, { name: 'category', attrs: { name: 'android.intent.category.BROWSABLE' } }] }] };

export const cases = [
  { id: 'bin-android-16kb-pages', name: '64-bit libraries aligned to 16 KB', evidence: () => apk({ libs: { 'arm64-v8a/libapp.so': OK, 'x86_64/libapp.so': OK } }), want: 'pass' },
  { id: 'bin-android-16kb-pages', name: 'a 4 KB aligned arm64 library', evidence: () => apk({ libs: { 'arm64-v8a/libapp.so': OK, 'arm64-v8a/libold.so': OLD } }), want: 'fail' },
  { id: 'bin-android-16kb-pages', name: 'false alarm: 4 KB aligned 32-bit libraries are not covered', evidence: () => apk({ libs: { 'armeabi-v7a/libold.so': OLD, 'arm64-v8a/libapp.so': OK } }), want: 'pass' },
  { id: 'bin-android-16kb-pages', name: 'an uncompressed library at an unaligned zip offset', evidence: () => apk({ libs: { 'arm64-v8a/libapp.so': { ...OK, store: true } } }), want: 'fail' },
  { id: 'bin-android-16kb-pages', name: 'false alarm: uncompressed library zip-aligned to 16 KB', evidence: () => apk({ libs: { 'arm64-v8a/libapp.so': { ...OK, store: true, align: 0x4000 } } }), want: 'pass' },
  { id: 'bin-android-16kb-pages', name: 'a 4 KB aligned library in an app bundle', evidence: () => aab({ libs: { 'x86_64/libold.so': OLD } }), want: 'fail' },
  { id: 'bin-android-16kb-pages', name: 'no native code', evidence: () => apk(), want: 'pass' },

  { id: 'bin-android-debuggable', name: 'release build', evidence: () => apk(), want: 'pass' },
  { id: 'bin-android-debuggable', name: 'debuggable APK', evidence: () => apk({ application: { debuggable: true } }), want: 'fail' },
  { id: 'bin-android-debuggable', name: 'debuggable APK with attribute names stripped by the shrinker', evidence: () => apk({ application: { debuggable: true }, stripNames: true }), want: 'fail' },
  { id: 'bin-android-debuggable', name: 'debuggable app bundle', evidence: () => aab({ application: { debuggable: true } }), want: 'fail' },
  { id: 'bin-android-debuggable', name: 'false alarm: debuggable="false" set explicitly', evidence: () => aab({ application: { debuggable: false } }), want: 'pass' },

  { id: 'bin-cleartext-traffic', name: 'Android default on a current target', evidence: () => apk(), want: 'pass' },
  { id: 'bin-cleartext-traffic', name: 'usesCleartextTraffic="true"', evidence: () => apk({ application: { usesCleartextTraffic: true } }), want: 'warn' },
  { id: 'bin-cleartext-traffic', name: 'old target allows http by default', evidence: () => apk({ targetSdk: 27 }), want: 'warn' },
  { id: 'bin-cleartext-traffic', name: 'iPhone build with ATS turned off', evidence: () => ipa({ info: { NSAppTransportSecurity: { NSAllowsArbitraryLoads: true } } }), want: 'warn' },
  { id: 'bin-cleartext-traffic', name: 'false alarm: iPhone ATS with only an https exception domain', evidence: () => ipa({ info: { NSAppTransportSecurity: { NSExceptionDomains: { 'api.shop.example': { NSIncludesSubdomains: true } } } } }), want: 'pass' },

  { id: 'bin-ios-sdk-privacy-manifests', name: 'listed SDK ships its manifest', evidence: () => ipa({ frameworks: { FirebaseCore: { privacyManifest: true }, MyKit: {} } }), want: 'pass' },
  { id: 'bin-ios-sdk-privacy-manifests', name: 'listed SDK without a manifest', evidence: () => ipa({ frameworks: { FBSDKCoreKit: {}, Alamofire: { privacyManifest: true } } }), want: 'warn' },
  { id: 'bin-ios-sdk-privacy-manifests', name: 'false alarm: an unlisted framework without a manifest', evidence: () => ipa({ frameworks: { ShopDesignKit: {} } }), want: 'pass' },

  { id: 'bin-tracking-sdk-permission', name: 'no trackers in the DEX', evidence: () => apk({ classes: ['com/facebook/react/ReactActivity', 'com/google/firebase/FirebaseApp'] }), want: 'pass' },
  { id: 'bin-tracking-sdk-permission', name: 'AppsFlyer in the DEX without AD_ID', evidence: () => apk({ classes: ['com/appsflyer/AppsFlyerLib'] }), want: 'warn' },
  { id: 'bin-tracking-sdk-permission', name: 'AppsFlyer with AD_ID declared', evidence: () => aab({ classes: ['com/appsflyer/AppsFlyerLib'], permissions: ['com.google.android.gms.permission.AD_ID'] }), want: 'manual' },
  { id: 'bin-tracking-sdk-permission', name: 'iPhone build with the Meta SDK and no tracking text', evidence: () => ipa({ frameworks: { FBSDKCoreKit: { privacyManifest: true } } }), want: 'fail' },
  { id: 'bin-tracking-sdk-permission', name: 'statically linked AppsFlyer with no tracking text', evidence: () => ipa({ exe: 'OBJC_CLASS_$_AppsFlyerLib' }), want: 'fail' },
  { id: 'bin-tracking-sdk-permission', name: 'iPhone build with a tracking SDK and the tracking text', evidence: () => ipa({ binaryPlist: true, info: { NSUserTrackingUsageDescription: 'We use this to measure which ads brought you to the shop.' }, frameworks: { AppsFlyerLib: {} } }), want: 'manual' },

  { id: 'bin-android-exported-components', name: 'only the launcher and a web link are open', evidence: () => apk({ components: [deepLink, service('com.shop.SyncService', { exported: false })] }), want: 'pass' },
  { id: 'bin-android-exported-components', name: 'exported service without a permission', evidence: () => apk({ components: [service('com.shop.SyncService', { exported: true })] }), want: 'warn' },
  { id: 'bin-android-exported-components', name: 'old target: intent filter exports a receiver by default', evidence: () => apk({ targetSdk: 30, components: [receiverWithFilter('com.shop.PingReceiver')] }), want: 'warn' },
  { id: 'bin-android-exported-components', name: 'false alarm: exported receiver guarded by a permission', evidence: () => aab({ components: [receiverWithFilter('com.google.firebase.iid.FirebaseInstanceIdReceiver', { exported: true, permission: 'com.google.android.c2dm.permission.SEND' })] }), want: 'pass' },

  { id: 'bin-ios-development-profile', name: 'App Store profile', evidence: () => ipa(), want: 'pass' },
  { id: 'bin-ios-development-profile', name: 'development profile', evidence: () => ipa({ profile: devProfile }), want: 'fail' },
  { id: 'bin-ios-development-profile', name: 'ad hoc profile', evidence: () => ipa({ profile: { Name: 'Shop Ad Hoc', ProvisionedDevices: ['00008110-000A'], Entitlements: { 'get-task-allow': false } } }), want: 'warn' },
  { id: 'bin-ios-development-profile', name: 'no profile in the .ipa', evidence: () => ipa({ profile: null }), want: 'manual' },

  { id: 'bin-ios-get-task-allow', name: 'distribution entitlements', evidence: () => ipa(), want: 'pass' },
  { id: 'bin-ios-get-task-allow', name: 'development entitlements in the profile', evidence: () => ipa({ profile: devProfile }), want: 'warn' },
  { id: 'bin-ios-get-task-allow', name: 'signature entitlements override a distribution profile', evidence: () => ipa({ exe: '<plist><dict><key>get-task-allow</key><true/></dict></plist>' }), want: 'warn' },
  { id: 'bin-ios-get-task-allow', name: 'false alarm: Android build', evidence: () => apk(), want: 'pass' },
];
