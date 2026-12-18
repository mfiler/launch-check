// Checks that only a built app file (.ipa, .apk, .aab) can answer: what the compiler, the linker and the
// signing step produced. Each reads ev.binary from collect-binary.mjs. Source scans skip them.
import { APPLE, PLAY, list } from '../app-checks.mjs';
import { TRACKING_PROVIDERS } from '../collect-project.mjs';

const SEC = (owasp) => [
  { region: 'US', law: `FTC Act (unreasonable data security); OWASP Mobile Top 10 2024 ${owasp} as the measure`, cite: '15 U.S.C. 45' },
  { region: 'EU', law: 'GDPR (security of processing)', cite: 'Art. 32' },
  { region: 'UK', law: 'UK GDPR (security of processing)', cite: 'Art. 32' },
];
const isIos = (ev) => ev.binary.platform === 'ios';
const NOT_IOS = { status: 'pass', detail: 'The scanned file is an Android build, so this App Store check does not apply to it.' };
const NOT_ANDROID = { status: 'pass', detail: 'The scanned file is an iPhone build, so this Google Play check does not apply to it.' };
const PAGE_16K = 0x4000;

// SDKs on Apple's list of commonly used third-party SDKs that must ship a privacy manifest (Apple, 2024).
const APPLE_LISTED_SDKS = new Set(['Abseil', 'AFNetworking', 'Alamofire', 'AppAuth', 'BoringSSL', 'openssl_grpc', 'Capacitor', 'Charts', 'connectivity_plus', 'Cordova', 'device_info_plus', 'DKImagePickerController', 'DKPhotoGallery', 'FBAEMKit', 'FBLPromises', 'FBSDKCoreKit', 'FBSDKCoreKit_Basics', 'FBSDKLoginKit', 'FBSDKShareKit', 'file_picker', 'FirebaseABTesting', 'FirebaseAuth', 'FirebaseCore', 'FirebaseCoreDiagnostics', 'FirebaseCoreExtension', 'FirebaseCoreInternal', 'FirebaseCrashlytics', 'FirebaseDynamicLinks', 'FirebaseFirestore', 'FirebaseInstallations', 'FirebaseMessaging', 'FirebaseRemoteConfig', 'Flutter', 'flutter_inappwebview', 'flutter_local_notifications', 'fluttertoast', 'FMDB', 'geolocator_apple', 'GoogleDataTransport', 'GoogleSignIn', 'GoogleToolboxForMac', 'GoogleUtilities', 'grpcpp', 'GTMAppAuth', 'GTMSessionFetcher', 'hermes', 'image_picker_ios', 'IQKeyboardManager', 'IQKeyboardManagerSwift', 'Kingfisher', 'leveldb', 'Lottie', 'MBProgressHUD', 'nanopb', 'OneSignal', 'OneSignalCore', 'OneSignalExtension', 'OneSignalOutcomes', 'OpenSSL', 'OrderedSet', 'package_info', 'package_info_plus', 'path_provider', 'path_provider_ios', 'Promises', 'Protobuf', 'Reachability', 'RealmSwift', 'RxCocoa', 'RxRelay', 'RxSwift', 'SDWebImage', 'share_plus', 'shared_preferences_ios', 'SnapKit', 'sqflite', 'Starscream', 'SVProgressHUD', 'SwiftyGif', 'SwiftyJSON', 'Toast', 'UnityFramework', 'url_launcher', 'url_launcher_ios', 'video_player_avfoundation', 'wakelock', 'webview_flutter_wkwebview']);

export const checks = [
  {
    id: 'bin-android-16kb-pages',
    area: 'Store review',
    title: 'Every 64-bit native library is 16 KB aligned',
    fix: 'Rebuild with Android Gradle Plugin 8.5.1 or later and NDK r28 or later, and update each SDK that ships a 4 KB aligned library. Then check every .so file in Android Studio\'s APK Analyzer.',
    rules: [PLAY('16 KB page size requirement (apps targeting Android 15 and later)')],
    run: (ev) => {
      if (isIos(ev)) return NOT_ANDROID;
      const libs = ev.binary.nativeLibs.filter((l) => /^(arm64-v8a|x86_64)$/.test(l.abi));
      if (!libs.length) return { status: 'pass', detail: 'The app ships no 64-bit native libraries, so 16 KB page support needs nothing from it.' };
      const unread = libs.filter((l) => l.loadAlign === null);
      const elf = libs.filter((l) => l.loadAlign !== null && l.loadAlign < PAGE_16K);
      // An APK that stores a library uncompressed loads it straight from the zip, so its position in the zip must be 16 KB aligned too.
      const zip = ev.binary.kind === 'apk' ? libs.filter((l) => l.stored && l.zipOffset % PAGE_16K !== 0) : [];
      const bad = [...elf.map((l) => `${l.path}: LOAD segments aligned to ${l.loadAlign / 1024} KB`), ...zip.map((l) => `${l.path}: stored uncompressed at a zip offset that is not 16 KB aligned`)];
      if (bad.length) return {
        status: 'fail',
        detail: `${bad.length} of the app's ${libs.length} 64-bit native libraries do not support 16 KB memory pages. Google Play requires 16 KB support for new apps and updates targeting Android 15 and later.`,
        fix: elf.length
          ? `Update or rebuild ${list(elf.map((l) => l.path.split('/').pop()), 4)} with NDK r28 or later (or the linker flag -Wl,-z,max-page-size=16384), and update the SDK that ships it.${zip.length ? ' Build with Android Gradle Plugin 8.5.1 or later so it zip-aligns uncompressed libraries to 16 KB.' : ''}`
          : 'Build with Android Gradle Plugin 8.5.1 or later, which zip-aligns uncompressed native libraries to 16 KB, or run zipalign -P 16 before signing.',
        evidence: bad,
      };
      if (unread.length) return { status: 'manual', detail: `The scan could not read ${unread.length} of the app's 64-bit native libraries as ELF files.`, fix: `Open the build in Android Studio's APK Analyzer and confirm ${list(unread.map((l) => l.path), 3)} show 16 KB alignment.`, evidence: unread.map((l) => l.path) };
      return { status: 'pass', detail: `All ${libs.length} 64-bit native libraries are 16 KB aligned.` };
    },
  },
  {
    id: 'bin-android-debuggable',
    area: 'Store review',
    title: 'The Android build is not debuggable',
    fix: 'Build the release variant (./gradlew bundleRelease or an EAS production profile) instead of the debug one, and remove android:debuggable="true" from every AndroidManifest.xml.',
    rules: [PLAY('Upload checks (debuggable builds are refused)'), ...SEC('M8')],
    run: (ev) => {
      if (isIos(ev)) return NOT_ANDROID;
      return ev.binary.debuggable
        ? { status: 'fail', detail: 'The built app has android:debuggable="true". Google Play refuses debuggable uploads, and anyone holding the phone could read the app\'s data and step through its code.' }
        : { status: 'pass', detail: 'The built app is not marked debuggable.' };
    },
  },
  {
    id: 'bin-cleartext-traffic',
    area: 'Security',
    title: 'The built app does not allow unencrypted (http) connections',
    fix: 'Move every server the app talks to onto https, then remove the setting that allows http: NSAllowsArbitraryLoads in Info.plist, or usesCleartextTraffic="true" in AndroidManifest.xml. If one host truly needs http, allow only that host.',
    rules: [APPLE('App Transport Security (exceptions need a reason at review)'), PLAY('Android network security configuration'), ...SEC('M5')],
    run: (ev) => {
      const b = ev.binary;
      if (isIos(ev)) {
        if (b.allowsArbitraryLoads) return { status: 'warn', detail: 'Info.plist sets NSAllowsArbitraryLoads, which turns off App Transport Security, so the app may send data over plain http. Apple asks for a reason at review.' };
        if (b.insecureDomains.length) return { status: 'warn', detail: `Info.plist allows plain http to ${list(b.insecureDomains)}.`, fix: `Move ${list(b.insecureDomains)} to https and remove its NSExceptionAllowsInsecureHTTPLoads entry.`, evidence: b.insecureDomains };
        return { status: 'pass', detail: 'App Transport Security is on, with no http exceptions in Info.plist.' };
      }
      if (b.usesCleartextTraffic === true) return { status: 'warn', detail: 'The manifest sets usesCleartextTraffic="true", so the app may send data over plain http that anyone on the same Wi-Fi can read.' };
      if (b.networkSecurityConfig) return { status: 'manual', detail: 'The app uses a network security config file, which the scan does not read, so it cannot tell whether http is allowed.', fix: 'Open res/xml/network_security_config.xml and confirm no base-config or domain-config sets cleartextTrafficPermitted="true".' };
      if (b.usesCleartextTraffic === null && (ev.android.targetSdk ?? 0) < 28) return { status: 'warn', detail: `The app targets API ${ev.android.targetSdk ?? 'unknown'}, where Android allows plain http unless the app turns it off.`, fix: 'Raise the target to the version Google Play requires (which blocks http by default), or set usesCleartextTraffic="false".' };
      return { status: 'pass', detail: 'The built app does not allow plain http.' };
    },
  },
  {
    id: 'bin-ios-sdk-privacy-manifests',
    area: 'Store review',
    title: 'Embedded SDKs on Apple\'s list ship their privacy manifests',
    fix: 'Update each listed SDK to a version that includes PrivacyInfo.xcprivacy (most did in 2024), then rebuild. Xcode\'s privacy report (Product > Archive, then right-click the archive) lists every manifest in the app.',
    rules: [APPLE('5.1.1; third-party SDK privacy manifest and signature requirement')],
    run: (ev) => {
      if (!isIos(ev)) return NOT_IOS;
      const missing = ev.binary.frameworks.filter((f) => APPLE_LISTED_SDKS.has(f.name) && !f.privacyManifest).map((f) => f.name);
      const listed = ev.binary.frameworks.filter((f) => APPLE_LISTED_SDKS.has(f.name));
      if (!listed.length) return { status: 'pass', detail: 'No embedded framework is on Apple\'s list of SDKs that must include a privacy manifest. Statically linked SDKs are not visible as frameworks, so check Xcode\'s privacy report once.' };
      if (!missing.length) return { status: 'pass', detail: `All ${listed.length} embedded SDKs on Apple's list ship a privacy manifest.` };
      // The SDK list is from Apple's 2024 announcement as remembered, not re-read for this release, so this warns.
      return { status: 'warn', detail: `${missing.length} embedded SDK(s) on Apple's list of commonly used SDKs have no privacy manifest. App Store Connect rejects uploads where a listed SDK lacks one.`, fix: `Update ${list(missing, 4)} to a version that ships PrivacyInfo.xcprivacy, then rebuild and check Xcode's privacy report.`, evidence: missing.map((m) => `Frameworks/${m}.framework has no PrivacyInfo.xcprivacy`) };
    },
  },
  {
    id: 'bin-tracking-sdk-permission',
    area: 'Store review',
    title: 'Tracking SDKs in the build have the matching permission',
    fix: 'On iPhone, add NSUserTrackingUsageDescription and show Apple\'s tracking prompt before any tracking SDK starts. On Android, keep the com.google.android.gms.permission.AD_ID permission when an SDK uses the advertising ID, and declare it in the Play Console.',
    rules: [APPLE('5.1.2(i), App Tracking Transparency'), PLAY('Advertising ID'), { region: 'US-CA', law: 'CCPA/CPRA "sharing" for ads', cite: 'Civ. Code 1798.120' }, { region: 'EU', law: 'ePrivacy Directive', cite: 'Art. 5(3)' }, { region: 'UK', law: 'PECR', cite: 'Reg. 6' }],
    run: (ev) => {
      const trackers = ev.providers.filter((p) => TRACKING_PROVIDERS.includes(p));
      if (!trackers.length) return { status: 'pass', detail: `No known ad or tracking SDK found in the ${isIos(ev) ? 'app\'s frameworks or executable' : 'app\'s compiled code'}.` };
      if (isIos(ev)) return ev.iosStrings.NSUserTrackingUsageDescription
        ? { status: 'manual', detail: `The build contains tracking SDKs (${list(trackers)}) and the tracking prompt text.`, fix: `Confirm ${list(trackers)} start only after the user answers Apple's tracking prompt, and stay off if they decline.` }
        : { status: 'fail', detail: `The build contains tracking SDKs (${list(trackers)}) but Info.plist has no NSUserTrackingUsageDescription, so the app cannot show Apple's tracking prompt.`, fix: `Add NSUserTrackingUsageDescription and show the tracking prompt before ${list(trackers)} start. If an SDK does not track, turn its advertising identifier collection off.`, evidence: trackers };
      return ev.binary.adIdPermission
        ? { status: 'manual', detail: `The build contains tracking SDKs (${list(trackers)}) and the AD_ID permission.`, fix: 'Answer "Yes, the app uses advertising ID" in the Play Console\'s advertising ID declaration, and list the data in the Data safety form.' }
        : { status: 'warn', detail: `The build contains tracking SDKs (${list(trackers)}) but not the AD_ID permission. Apps targeting Android 13 and later then read the advertising ID as zeros, and the Play Console declaration must match.`, fix: `If ${list(trackers)} need the advertising ID, keep com.google.android.gms.permission.AD_ID in the manifest and declare it in the Play Console. If not, answer "No" in that declaration.`, evidence: trackers };
    },
  },
  {
    id: 'bin-android-exported-components',
    area: 'Security',
    title: 'Components other apps can open are protected (built manifest)',
    fix: 'Set android:exported="false" on every activity, service, receiver and provider that other apps do not need, or protect it with android:permission. Library components arrive through manifest merging, so override them with tools:node or tools:replace.',
    rules: [PLAY('App Security Improvement program'), ...SEC('M8')],
    run: (ev) => {
      if (isIos(ev)) return NOT_ANDROID;
      // The launcher screen and web-link screens are meant to be opened from outside.
      const open = ev.binary.components.filter((c) => c.exported && !c.permission && !c.launcher && !c.browsable);
      if (!open.length) return { status: 'pass', detail: `None of the ${ev.binary.components.length} components in the built manifest is open to other apps without a permission, apart from the launcher and web-link screens.` };
      return {
        status: 'warn',
        detail: `${open.length} component(s) in the built manifest are exported with no permission, so any app on the phone can start them or read from them. Some come from libraries through manifest merging.`,
        fix: `Set android:exported="false" on ${list(open.map((c) => c.name), 4)} unless another app must reach it, and add android:permission if it must.`,
        evidence: open.map((c) => `${c.type} ${c.name}`),
      };
    },
  },
  {
    id: 'bin-ios-development-profile',
    area: 'Store review',
    title: 'The iPhone build is signed for App Store distribution',
    fix: 'Archive the app in Xcode (or run an EAS production build) and export it with the App Store Connect method, which signs it with an App Store distribution profile.',
    rules: [APPLE('App Store Connect uploads must be signed with an App Store distribution profile')],
    run: (ev) => {
      if (!isIos(ev)) return NOT_IOS;
      const p = ev.binary.profile;
      if (!p) return { status: 'manual', detail: 'The .ipa has no readable embedded.mobileprovision, so the scan cannot tell how it was signed.', fix: 'Export the archive again with the App Store Connect method, then rescan the new .ipa.' };
      if (p.kind === 'App Store') return { status: 'pass', detail: `Signed with the App Store distribution profile "${p.name}".` };
      return {
        status: p.kind === 'development' ? 'fail' : 'warn',
        detail: `The build is signed with ${p.kind === 'development' ? 'a development' : p.kind === 'ad hoc' ? 'an ad hoc' : 'an in-house (enterprise)'} profile ("${p.name}"), which App Store Connect does not accept. ${p.kind === 'enterprise' ? 'This file is for installing inside one company.' : 'This file installs only on the test devices listed in the profile.'}`,
        evidence: [`profile type: ${p.kind}`],
      };
    },
  },
  {
    id: 'bin-ios-get-task-allow',
    area: 'Security',
    title: 'The iPhone build does not allow a debugger to attach',
    fix: 'Export with the App Store Connect method so the get-task-allow entitlement is false. A development export leaves it true.',
    rules: [APPLE('Distribution signing (get-task-allow must be false)'), ...SEC('M7')],
    run: (ev) => {
      if (!isIos(ev)) return NOT_IOS;
      const v = ev.binary.getTaskAllow;
      if (v === null) return { status: 'manual', detail: 'The scan found no signing entitlements in the build.', fix: 'Run codesign -d --entitlements - on the app and confirm get-task-allow is false.' };
      // Based on Apple's distribution signing rules as remembered, so this warns rather than fails.
      return v
        ? { status: 'warn', detail: 'The build is signed with get-task-allow set to true, so a debugger can attach to it. That marks a development build, which App Store Connect rejects, and it lets anyone with the phone inspect the app while it runs.' }
        : { status: 'pass', detail: 'get-task-allow is false, as in a distribution build.' };
    },
  },
];
