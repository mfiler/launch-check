// The app check registry. Each check is a pure function over the evidence collect-project.mjs gathered
// from an app's source folder. Same shape as checks.mjs, so the engine and report treat both alike.
import { TRACKING_PROVIDERS } from './collect-project.mjs';

const APPLE = (cite) => ({ region: 'App Store', law: 'App Store Review Guidelines', cite });
const PLAY = (cite) => ({ region: 'Google Play', law: 'Google Play Developer Policy', cite });
const files = (list, max = 5) => list.slice(0, max).map((f) => `found in ${f}`);
const isExpo = (ev) => ev.framework.startsWith('Expo');

const GENERIC_TEXT = /^\s*(allow\s+\$\(PRODUCT_NAME\)|this app (needs|requires|uses)|we need|needs? access|access (your|to))/i;

const RESTRICTED_ANDROID = {
  'android.permission.ACCESS_BACKGROUND_LOCATION': 'Background location needs a Play Console declaration, an in-app disclosure, and a review.',
  'android.permission.READ_SMS': 'SMS access is allowed only for default SMS apps and a few listed exceptions.',
  'android.permission.SEND_SMS': 'SMS access is allowed only for default SMS apps and a few listed exceptions.',
  'android.permission.READ_CALL_LOG': 'Call log access is allowed only for default phone apps and a few listed exceptions.',
  'android.permission.QUERY_ALL_PACKAGES': 'Seeing all installed apps needs a declared, approved reason.',
  'android.permission.MANAGE_EXTERNAL_STORAGE': 'All-files access needs a declared, approved reason.',
  'android.permission.REQUEST_INSTALL_PACKAGES': 'Installing other apps needs a declared, approved reason.',
  'android.permission.READ_MEDIA_IMAGES': 'Under the Photo and Video Permissions policy, broad photo access is allowed only when it is core to the app. Otherwise use the Android photo picker, which needs no permission.',
  'android.permission.READ_MEDIA_VIDEO': 'Under the Photo and Video Permissions policy, broad video access is allowed only when it is core to the app. Otherwise use the Android photo picker.',
  'android.permission.USE_FULL_SCREEN_INTENT': 'Full-screen notifications are limited to calling and alarm apps.',
};

export const appChecks = [
  {
    id: 'ios-permission-texts',
    area: 'Store review',
    title: 'Every iPhone permission prompt explains why the app needs it',
    fix: 'Write one specific sentence per permission saying what the app does with it, for example "This app uses your camera so you can photograph items you list." In Expo, set it in the library\'s plugin options in app.json.',
    rules: [APPLE('5.1.1(i)-(ii)')],
    run: (ev) => {
      const needed = Object.entries(ev.iosNeeded);
      if (!needed.length) return { status: 'pass', detail: 'The app uses no library that asks for a protected iPhone permission.' };
      const problems = [];
      for (const [key, libs] of needed) {
        const text = ev.iosStrings[key];
        if (!text) problems.push(`${key} (used by ${libs.join(', ')}): ${isExpo(ev) ? 'no text set, so Expo inserts generic default text, which Apple often rejects' : 'missing, so the app crashes when it asks'}`);
        else if (GENERIC_TEXT.test(text) || text.length < 25) problems.push(`${key}: "${text}" is too generic. Say what the app does with it.`);
      }
      if (!problems.length) return { status: 'pass', detail: `All ${needed.length} permission prompts have specific text.`, evidence: needed.map(([k]) => `${k}: "${ev.iosStrings[k]}"`) };
      return { status: problems.some((p) => /crashes/.test(p)) ? 'fail' : 'warn', detail: `${problems.length} of ${needed.length} permission prompts need better text.`, evidence: problems };
    },
  },
  {
    id: 'account-deletion',
    area: 'Store review',
    title: 'Users can delete their account inside the app',
    fix: 'Add a "Delete account" option in the app\'s settings that deletes the account and its data, not only deactivates it. Google Play also needs a web page where people can ask for deletion without the app.',
    rules: [APPLE('5.1.1(v)'), PLAY('User Data: account deletion'), { region: 'US-CA', law: 'CCPA/CPRA right to delete', cite: 'Civ. Code 1798.105' }, { region: 'EU', law: 'GDPR right to erasure', cite: 'Art. 17' }, { region: 'UK', law: 'UK GDPR right to erasure', cite: 'Art. 17' }],
    run: (ev) => {
      const accounts = ev.grep(/signUp|signInWith|createUserWith|register\(|auth\(\)\.create|FirebaseAuth|Auth\.signIn/);
      if (!accounts.length) return { status: 'pass', detail: 'No sign-up code found, so in-app account deletion does not apply.' };
      const deletion = ev.grep(/delete.{0,25}account|deleteAccount|delete_account|deleteUser|account.{0,25}delet/i);
      return deletion.length
        ? { status: 'pass', detail: 'Account deletion code found. Confirm it deletes data, not only hides it, and give Google Play a web link for deletion requests.', evidence: files(deletion) }
        : { status: 'fail', detail: 'The app lets people create accounts, but no account deletion code was found.', evidence: files(accounts) };
    },
  },
  {
    id: 'ugc-moderation',
    area: 'Store review',
    title: 'User content can be reported and users can be blocked',
    fix: 'Apps where users post content or message each other need all of these: a way to report content or a user, a way to block a user, a filter or review process for objectionable content, terms that forbid abusive content, and published contact details. Act on reports within 24 hours.',
    rules: [APPLE('1.2'), PLAY('User Generated Content')],
    run: (ev) => {
      const ugc = ev.grep(/\b(chat|messages?|comments?|listings?|posts?|reviews?)\b/i).filter((f) => /screen|app\/|page|view|component/i.test(f));
      const uploads = ev.grep(/launchImageLibraryAsync|launchCameraAsync|storage\.from\(|uploadBytes|putFile/);
      if (!ugc.length && !uploads.length) return { status: 'pass', detail: 'No sign of user posts, messages or uploads.' };
      const report = ev.grep(/report.{0,30}(user|listing|post|message|content|problem|abuse)|reportUser|reportContent|reportListing/i);
      const block = ev.grep(/block(ed)?.{0,15}(user|trader|account|person)|blockUser|blocked/i);
      const terms = ev.grep(/terms/i);
      const missing = [!report.length && 'report button', !block.length && 'block user', !terms.length && 'terms of use'].filter(Boolean);
      if (missing.length) return { status: 'fail', detail: `The app has user content or messaging, but no code was found for: ${missing.join(', ')}.`, evidence: files([...ugc, ...uploads]) };
      return { status: 'manual', detail: 'Report, block and terms code were all found. A person must confirm that objectionable content is filtered and reports are acted on within 24 hours.', evidence: [...files(report, 2), ...files(block, 2)] };
    },
  },
  {
    id: 'sign-in-with-apple',
    area: 'Store review',
    title: 'Sign in with Apple is offered next to other social logins',
    fix: 'If the app offers Google, Facebook or another third-party login, also offer Sign in with Apple (expo-apple-authentication in Expo), or another login that limits data to name and email and hides the email.',
    rules: [APPLE('4.8')],
    run: (ev) => {
      const social = ev.grep(/signInWithOAuth|GoogleSignin|LoginManager\.logIn|provider:\s*['"](google|facebook|github|twitter|discord|linkedin)/i);
      const socialDeps = Object.keys(ev.deps).filter((d) => /google-signin|fbsdk|expo-auth-session/.test(d));
      if (!social.length && !socialDeps.length) return { status: 'pass', detail: 'No third-party login found. Email or phone sign-in does not require Sign in with Apple.' };
      const apple = ev.deps['expo-apple-authentication'] || ev.deps['@invertase/react-native-apple-authentication'] || ev.grep(/provider:\s*['"]apple['"]|ASAuthorizationAppleID/).length;
      return apple ? { status: 'pass', detail: 'Third-party login and Sign in with Apple both found.' } : { status: 'fail', detail: 'The app offers third-party login but no Sign in with Apple.', evidence: [...files(social, 3), ...socialDeps] };
    },
  },
  {
    id: 'privacy-manifest',
    area: 'Store review',
    title: 'iPhone privacy manifest',
    fix: 'Declare the app\'s own use of "required reason" APIs (such as UserDefaults, file timestamps, disk space and system boot time) in a privacy manifest. In Expo, add them under ios.privacyManifests in app.json. After each build, generate Xcode\'s privacy report from the archive and check it lists every library.',
    rules: [APPLE('5.1.1; privacy manifest requirement since May 2024')],
    run: (ev) => {
      if (ev.privacyManifest) return { status: 'pass', detail: 'An app-level privacy manifest is declared.' };
      return isExpo(ev)
        ? { status: 'manual', detail: 'No app-level privacy manifest in app.json. Expo\'s own libraries include their manifests, but anything the app or other libraries use must be declared. Apple rejects uploads that are missing required reasons.' }
        : { status: 'warn', detail: 'No PrivacyInfo.xcprivacy file found in the project.' };
    },
  },
  {
    id: 'tracking-permission',
    area: 'Store review',
    title: 'Tracking SDKs ask permission first (App Tracking Transparency)',
    fix: 'Before any tracking SDK runs, show Apple\'s tracking prompt (expo-tracking-transparency) with a specific NSUserTrackingUsageDescription, and do not track if the user says no. On Android, declare advertising ID use in the Play Console.',
    rules: [APPLE('5.1.2(i), App Tracking Transparency'), PLAY('Advertising ID'), { region: 'US-CA', law: 'CCPA/CPRA "sharing" for ads', cite: 'Civ. Code 1798.120' }, { region: 'EU', law: 'ePrivacy Directive', cite: 'Art. 5(3)' }, { region: 'UK', law: 'PECR', cite: 'Reg. 6' }],
    run: (ev) => {
      const trackers = ev.providers.filter((p) => TRACKING_PROVIDERS.includes(p));
      if (!trackers.length) return { status: 'pass', detail: 'No known ad or tracking SDK found.' };
      const att = ev.deps['expo-tracking-transparency'] || ev.deps['react-native-tracking-transparency'] || ev.iosStrings.NSUserTrackingUsageDescription;
      return att ? { status: 'manual', detail: `Tracking SDKs (${trackers.join(', ')}) and the tracking prompt are both present. Confirm the SDKs wait for the answer.` }
        : { status: 'fail', detail: `Tracking SDKs found (${trackers.join(', ')}) without Apple's tracking prompt.` };
    },
  },
  {
    id: 'payments',
    area: 'Store review',
    title: 'Payments use the method each store requires',
    fix: 'Physical goods and real-world services (such as shipping a product) may use Stripe or similar. Digital content, subscriptions and in-app features must use Apple and Google in-app purchase, apart from the narrow exceptions in each store\'s rules.',
    rules: [APPLE('3.1.1, 3.1.3(e)'), PLAY('Payments')],
    run: (ev) => {
      const stripe = ev.providers.includes('Stripe');
      const iap = Object.keys(ev.deps).some((d) => /react-native-purchases|react-native-iap|expo-iap/.test(d));
      if (!stripe && !iap) return { status: 'pass', detail: 'No payment code found.' };
      return { status: 'manual', detail: `${[stripe && 'Stripe', iap && 'in-app purchase'].filter(Boolean).join(' and ')} found. A person must confirm that anything digital is sold through in-app purchase.` };
    },
  },
  {
    id: 'privacy-policy-in-app',
    area: 'Legal pages',
    title: 'The app links to a privacy policy that loads',
    fix: 'Link the privacy policy inside the app (for example in settings and at sign-up) and enter the same URL in App Store Connect and the Play Console.',
    rules: [APPLE('5.1.1(i)'), PLAY('User Data'), { region: 'US-CA', law: 'CalOPPA (covers apps)', cite: 'Cal. Bus. & Prof. Code 22575' }, { region: 'EU', law: 'GDPR', cite: 'Art. 12-13' }, { region: 'UK', law: 'UK GDPR', cite: 'Art. 12-13' }],
    run: (ev) => {
      if (!ev.privacyPolicy) return { status: 'fail', detail: 'No privacy policy URL found in the app\'s code.' };
      const ok = ev.privacyPolicy.status >= 200 && ev.privacyPolicy.status < 400 && ev.privacyPolicy.text.length > 500;
      return ok ? { status: 'pass', detail: 'The app links to a privacy policy that loads.', evidence: [ev.privacyPolicy.url] }
        : { status: 'fail', detail: `The privacy policy link did not load properly (HTTP ${ev.privacyPolicy.status}${ev.privacyPolicy.error ? `, ${ev.privacyPolicy.error}` : ''}).`, evidence: [ev.privacyPolicy.url] };
    },
  },
  {
    id: 'providers-disclosed',
    area: 'Legal pages',
    title: 'The privacy policy names the services that receive user data',
    fix: 'List each outside service that receives personal data in the privacy policy, with what it gets and why, and sign each one\'s data processing agreement.',
    rules: [{ region: 'EU', law: 'GDPR (recipients and processors)', cite: 'Art. 13(1)(e), 28' }, { region: 'UK', law: 'UK GDPR', cite: 'Art. 13(1)(e), 28' }, { region: 'US-CA', law: 'CCPA/CPRA (categories of third parties)', cite: 'Civ. Code 1798.110, 1798.100(d)' }, APPLE('5.1.2(i)')],
    run: (ev) => {
      if (!ev.providers.length) return { status: 'pass', detail: 'No outside services detected in the code.' };
      if (!ev.privacyPolicy?.text) return { status: 'manual', detail: `Detected services: ${ev.providers.join(', ')}. No privacy policy text to compare.` };
      const text = ev.privacyPolicy.text.toLowerCase();
      const missing = ev.providers.filter((p) => !text.includes(p.split(/[ (/]/)[0].toLowerCase()));
      return missing.length
        ? { status: 'warn', detail: `The privacy policy does not mention ${missing.length} of ${ev.providers.length} services the app uses. The policy may describe them generally ("payment processors") instead, so check.`, evidence: missing.map((m) => `not named: ${m}`) }
        : { status: 'pass', detail: `The privacy policy names all ${ev.providers.length} services the app uses.`, evidence: ev.providers };
    },
  },
  {
    id: 'store-privacy-labels',
    area: 'Store review',
    title: 'Draft answers for the App Store privacy label and Play Data safety form',
    fix: 'Compare this list with what you declared in App Store Connect ("App Privacy") and the Play Console ("Data safety"). Both stores remove or reject apps whose labels are wrong.',
    rules: [APPLE('5.1.2; App Privacy details'), PLAY('Data safety section')],
    run: (ev) => {
      const d = ev.deps, g = (re) => ev.grep(re).length > 0;
      const data = [
        (g(/signInWith|signUp|email/i)) && 'Email address (account)',
        (d['expo-image-picker'] || d['expo-camera'] || d['react-native-image-picker']) && 'Photos or videos',
        (d['expo-location'] || d['react-native-maps']) && 'Location',
        d['expo-contacts'] && 'Contacts',
        g(/\b(chat|messages?)\b/i) && 'Messages between users',
        ev.providers.includes('Stripe') && 'Payment and purchase history (through Stripe)',
        g(/address(Line|_line)|shipping.?address|postal|zip.?code/i) && 'Physical address',
        g(/phone(Number|_number)?\b/i) && 'Phone number',
        d['expo-notifications'] && 'Device ID (push token)',
        ev.providers.includes('Sentry') && 'Crash and performance data',
        ev.providers.some((p) => TRACKING_PROVIDERS.includes(p)) && 'Usage data and identifiers for advertising',
        g(/date.?of.?birth|birthday|birthdate|\bdob\b/i) && 'Date of birth or age',
      ].filter(Boolean);
      return { status: 'manual', detail: `From the code, the app likely collects ${data.length} kinds of personal data. This is a starting list, not a complete one.`, evidence: data };
    },
  },
  {
    id: 'children-and-age',
    area: 'Children',
    title: 'Age limits and children\'s data',
    fix: 'Set a clear minimum age and enforce it. Under 13 in the US triggers COPPA (verifiable parental consent). In the UK, a service likely to be used by under-18s must follow the Children\'s Code. In the EU, the age of digital consent is 13 to 16 depending on the country.',
    rules: [{ region: 'US', law: 'COPPA', cite: '15 U.S.C. 6501; 16 CFR 312' }, { region: 'UK', law: 'Age Appropriate Design Code (Children\'s Code)', cite: 'Data Protection Act 2018 s. 123' }, { region: 'EU', law: 'GDPR (child consent)', cite: 'Art. 8' }, APPLE('1.3, 5.1.4'), PLAY('Families')],
    run: (ev) => {
      const gate = ev.grep(/age.?gate|date.?of.?birth|birthdate|birthday|minimum.?age|you must be|years old|over.?1[3-8]|under.?1[3-8]/i);
      const ages = [...new Set(gate.flatMap((f) => [...ev.read(f).matchAll(/\b(1[3-8]|21)\b(?=\s*(\+|years|or older|and over)|\s*[)}\]]?\s*(;|,)?\s*\/\/.*age)|(?:at least|minimum age(?: of)?|over|must be)\s+(1[3-8]|21)\b/gi)].map((m) => Number(m[1] ?? m[3])).filter(Boolean)))].sort();
      if (!gate.length) return { status: 'manual', detail: 'No age check found. If children could use the app, add one, and do not market to them.' };
      const min = ages.length ? Math.min(...ages) : null;
      const teens = min !== null && min < 18
        ? ` If ${min} to 17 year olds can sign up, the UK Children's Code applies (high privacy settings by default, no nudging, minimal data), and California requires opt-in consent before selling or sharing data of anyone under 16 (Civ. Code 1798.120(c)).`
        : '';
      return { status: teens ? 'warn' : 'manual', detail: `Age check code found${ages.length ? ` mentioning age ${ages.join(' or ')}` : ''}. Confirm the minimum age is enforced at sign-up and matches the age rating you chose in each store.${teens}`, evidence: files(gate) };
    },
  },
  {
    id: 'android-permissions',
    area: 'Store review',
    title: 'Android permissions Google Play restricts',
    fix: 'Remove each restricted permission the app does not truly need, or file the matching declaration in the Play Console. For photos, use the Android photo picker instead of broad media access.',
    rules: [PLAY('Permissions and APIs that access sensitive information; Photo and Video Permissions')],
    run: (ev) => {
      const perms = new Set(ev.androidPermissions);
      if (ev.deps['expo-media-library']) perms.add('android.permission.READ_MEDIA_IMAGES'); // added by the library's config plugin
      const hits = [...perms].filter((p) => RESTRICTED_ANDROID[p]);
      if (!hits.length) return { status: 'pass', detail: `No restricted Android permissions among the ${perms.size} found.` };
      return { status: 'warn', detail: `${hits.length} restricted permission(s) need a reason Google accepts.`, evidence: hits.map((p) => `${p.replace('android.permission.', '')}: ${RESTRICTED_ANDROID[p]}${p === 'android.permission.READ_MEDIA_IMAGES' && ev.deps['expo-media-library'] ? ' (added by expo-media-library)' : ''}`) };
    },
  },
  {
    id: 'android-target-sdk',
    area: 'Store review',
    title: 'Android app targets a version Google Play still accepts',
    fix: 'Raise the target Android version to the one Google Play currently requires (API 35, Android 15, since 31 August 2025; Google raises it each August). In Expo, upgrade the Expo SDK at least once a year, since each SDK sets the target for you.',
    rules: [PLAY('Target API level requirements')],
    run: (ev) => {
      const a = ev.android;
      const MIN = 35; // requirement for new apps and updates from 31 August 2025
      if (a.targetSdk) return a.targetSdk >= MIN
        ? { status: 'pass', detail: `Targets API ${a.targetSdk} (set in ${a.targetFrom}). Google raises the minimum each August, so check again then.` }
        : { status: 'fail', detail: `Targets API ${a.targetSdk} (set in ${a.targetFrom}). Google Play has required API ${MIN} or higher for new apps and updates since 31 August 2025.` };
      if (a.expoSdk) return { status: 'manual', detail: `Expo SDK ${a.expoSdk} sets the target version during the build. Confirm in the build log or Play Console that it is API ${MIN} or higher.` };
      if (!a.hasNativeFolder && !Object.keys(ev.deps).length) return { status: 'pass', detail: 'No Android app in this project.' };
      return { status: 'manual', detail: 'The target Android version could not be read from this project. Check it in the Play Console.' };
    },
  },
  {
    id: 'secrets-in-repo',
    area: 'Security',
    title: 'No secret keys committed to the code',
    fix: 'Move each secret to the server or the build service\'s secret storage, then revoke and replace the key, because anyone with a copy of the repository history still has it. Keep only public keys in the app.',
    rules: [{ region: 'US-CA', law: 'CCPA/CPRA data-breach right to sue', cite: 'Civ. Code 1798.150' }, { region: 'US', law: 'FTC Act (unreasonable data security)', cite: '15 U.S.C. 45' }, { region: 'EU', law: 'GDPR', cite: 'Art. 32' }, { region: 'UK', law: 'UK GDPR', cite: 'Art. 32' }],
    run: (ev) => {
      // Without git (an upload), a local .env file is usually never committed. Its secrets leak only if a
      // public prefix bundles them into the app that ships to every phone or browser.
      const BUNDLED = /^(EXPO_PUBLIC_|NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_)/;
      const localEnv = (s) => !ev.tracked && /(^|\/)\.env/.test(s.file) && !BUNDLED.test(s.envVar ?? '');
      const leaked = ev.secrets.filter((s) => !localEnv(s));
      const local = ev.secrets.filter(localEnv);
      const where = (s) => `${s.kind} at ${s.file}:${s.line}${s.envVar ? ` (${s.envVar}${BUNDLED.test(s.envVar) ? ', bundled into the app by its public prefix' : ''})` : ''}`;
      if (leaked.length) return { status: 'fail', detail: `${leaked.length} secret key(s) found in ${ev.tracked ? 'files tracked by git' : 'code or settings that ship with the app'}. Values are not shown.`, evidence: leaked.map(where) };
      if (local.length) return { status: 'manual', detail: `${local.length} secret key(s) are in local env files. That is fine only if those files are never committed and the keys are used on a server, not in the app.`, evidence: local.map(where) };
      const note = ev.trackedEnvFiles.length ? ` ${ev.trackedEnvFiles.join(', ')} is tracked by git but holds no known secret format, so it looks like public settings only.` : '';
      return { status: 'pass', detail: `No known secret key formats found in ${ev.tracked ? `${ev.tracked.length} tracked files` : `${ev.files.length} files`}.${note}` };
    },
  },
  {
    id: 'backend-access-rules',
    area: 'Security',
    title: 'Database tables are protected by access rules',
    fix: 'Turn on row level security for every Supabase table in the public schema and write policies for each, or lock Firebase rules to signed-in owners. A table without rules can be read by anyone who has the app\'s public key, which is inside every copy of the app.',
    rules: [{ region: 'US-CA', law: 'CCPA/CPRA data-breach right to sue', cite: 'Civ. Code 1798.150' }, { region: 'US', law: 'FTC Act (unreasonable data security)', cite: '15 U.S.C. 45' }, { region: 'EU', law: 'GDPR', cite: 'Art. 25, 32' }, { region: 'UK', law: 'UK GDPR', cite: 'Art. 25, 32' }],
    run: (ev) => {
      if (ev.firebaseRules.some((r) => r.open)) return { status: 'fail', detail: 'Firebase rules allow anyone to read or write.', evidence: ev.firebaseRules.filter((r) => r.open).map((r) => r.file) };
      if (ev.supabase) {
        const open = ev.supabase.filter((t) => !t.rls);
        return open.length
          ? { status: 'fail', detail: `${open.length} of ${ev.supabase.length} Supabase tables have no row level security in the migrations.`, evidence: open.map((t) => `${t.table} (created in ${t.file})`) }
          : { status: 'pass', detail: `All ${ev.supabase.length} Supabase tables created in the migrations turn on row level security. This does not check that each policy is correct.` };
      }
      if (ev.providers.includes('Supabase') || ev.providers.includes('Firebase / Google')) return { status: 'manual', detail: 'The app uses a hosted database, but its access rules are not in this folder. Check them in the provider\'s dashboard.' };
      return { status: 'pass', detail: 'No hosted database found.' };
    },
  },
  {
    id: 'encryption-export',
    area: 'Store review',
    title: 'Encryption export answer is set',
    fix: 'Set ITSAppUsesNonExemptEncryption in the app (ios.config.usesNonExemptEncryption in Expo). Apps that only use HTTPS and standard system encryption can usually answer false.',
    rules: [APPLE('App Store Connect export questions'), { region: 'US', law: 'Export Administration Regulations', cite: '15 CFR 740.17' }],
    run: (ev) => ev.encryptionDeclared ? { status: 'pass', detail: 'The encryption export answer is set in the app.' } : { status: 'manual', detail: 'Not set in the app, so App Store Connect asks on every upload.' },
  },
  {
    id: 'push-notifications',
    area: 'Store review',
    title: 'Push notifications are not used for marketing without consent',
    fix: 'Use push for transactional messages. Send marketing pushes only to users who opted in, and give them a way to opt out inside the app.',
    rules: [APPLE('4.5.4'), { region: 'EU', law: 'ePrivacy Directive (direct marketing)', cite: 'Art. 13' }, { region: 'UK', law: 'PECR (direct marketing)', cite: 'Reg. 22' }],
    run: (ev) => {
      if (!ev.deps['expo-notifications'] && !ev.providers.includes('OneSignal') && !ev.deps['@react-native-firebase/messaging']) return { status: 'pass', detail: 'No push notification library found.' };
      const settings = ev.grep(/notification.{0,40}(setting|preference|toggle|switch)|(setting|preference).{0,40}notification/i);
      return { status: 'manual', detail: `Push notifications are used.${settings.length ? ' Notification settings code was found.' : ' No in-app notification settings found.'} A person must confirm marketing pushes are opt-in.`, evidence: files(settings, 3) };
    },
  },
  {
    id: 'app-accessibility',
    area: 'Accessibility',
    title: 'Buttons have labels for screen readers',
    fix: 'Give every icon-only button an accessibilityLabel (React Native) or accessibility label (native), then test every screen with VoiceOver and TalkBack.',
    rules: [{ region: 'US', law: 'ADA Title III (courts are split on apps)', cite: '42 U.S.C. 12182' }, { region: 'EU', law: 'European Accessibility Act (covers e-commerce apps)', cite: 'Directive (EU) 2019/882' }, { region: 'UK', law: 'Equality Act 2010', cite: 's. 20, 29' }],
    run: (ev) => {
      const count = (re) => ev.sourceFiles.reduce((n, f) => n + (ev.read(f).match(re)?.length ?? 0), 0);
      const pressables = count(/onPress=/g);
      const labels = count(/accessibilityLabel=|aria-label=|accessibilityHint=/g);
      if (!pressables) return { status: 'manual', detail: 'No React Native buttons found to count. Test with VoiceOver and TalkBack.' };
      const ratio = labels / pressables;
      return { status: ratio < 0.25 ? 'warn' : 'manual', detail: `${labels} accessibility labels for ${pressables} tappable elements (${Math.round(ratio * 100)}%). Buttons with visible text do not need one, so this is a rough sign. Test with VoiceOver and TalkBack.` };
    },
  },
];
