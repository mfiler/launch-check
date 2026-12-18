# Launch Check fix list: BadApp

Scan of the source code of BadApp on 2026-12-18. Rules for: United States, California, United Kingdom, European Union, Canada, Quebec, Australia, Brazil, App Store, Google Play.
8 to fix, 6 to review, 21 for the owner to answer, 202 with no issue found.

## Instructions for the AI agent

You are fixing problems an automated launch check found in this project.

1. Work through "Fix" first, then "Review". Each item lists the files and lines the scan saw under "Where".
2. Open each place, confirm the problem is real, and make the smallest change that removes it. Keep the project's existing style.
3. If an item is a false alarm, change nothing for it and say why in your summary.
4. Never weaken security to clear an item: do not turn off checks, delete tests, widen permissions or remove data.
5. Do not invent facts only the owner knows, such as a company address, a named privacy officer, prices or what data is collected. Leave a clear TODO and add it to your questions for the owner.
6. Do not act on "Owner questions". They need a person's decision. Repeat them to the owner.
7. When you finish, list what you changed per item number and what is left, then ask the owner to run Launch Check again.

## Fix (8)

### 1. Users can delete their account inside the app

- Check id: `account-deletion`
- Problem: The app lets people create an account, but the scan found no code that deletes one.
- Fix: Add a "Delete account" option in the app's settings that deletes the account and its data, not only deactivates it. Google Play also needs a web page where people can ask for deletion without the app.
- Rule: App Store Review Guidelines, 5.1.1(v); Google Play Developer Policy, User Data: account deletion; CCPA/CPRA right to delete, Civ. Code 1798.105 (California); GDPR right to erasure, Art. 17 (European Union); UK GDPR right to erasure, Art. 17 (United Kingdom)
- Where:
  - found in app/chat.tsx

### 2. Users can report content and block other users

- Check id: `ugc-moderation`
- Problem: The app has user posts, messages or uploads, but the scan found no code for: report button, block user, terms of use.
- Fix: Add report button, block user, terms of use. Apple and Google also require a filter or review process for objectionable content, published contact details, and action on reports within 24 hours.
- Rule: App Store Review Guidelines, 1.2; Google Play Developer Policy, User Generated Content
- Where:
  - found in app/chat.tsx

### 3. Sign in with Apple is offered next to other social logins

- Check id: `sign-in-with-apple`
- Problem: The app offers a third-party login, such as Google, but not Sign in with Apple.
- Fix: Add Sign in with Apple (expo-apple-authentication in Expo) next to the existing logins, or another login that collects only name and email and lets the user hide their email.
- Rule: App Store Review Guidelines, 4.8
- Where:
  - found in app/chat.tsx
  - react-native-fbsdk-next
  - @react-native-google-signin/google-signin

### 4. Tracking SDKs ask permission first (App Tracking Transparency)

- Check id: `tracking-permission`
- Problem: The app has tracking SDKs (Meta (Facebook) SDK) but never shows Apple's tracking prompt.
- Fix: Show Apple's tracking prompt (expo-tracking-transparency) with a specific NSUserTrackingUsageDescription before Meta (Facebook) SDK start, and keep them off if the user declines. On Android, declare advertising ID use in the Play Console.
- Rule: App Store Review Guidelines, 5.1.2(i), App Tracking Transparency; Google Play Developer Policy, Advertising ID; CCPA/CPRA "sharing" for ads, Civ. Code 1798.120 (California); ePrivacy Directive, Art. 5(3) (European Union); PECR, Reg. 6 (United Kingdom)

### 5. The app links to a privacy policy that loads

- Check id: `privacy-policy-in-app`
- Problem: The app's code contains no privacy policy URL.
- Fix: Publish the privacy policy at a public URL and link it inside the app, then enter the same URL in App Store Connect and the Play Console.
- Rule: App Store Review Guidelines, 5.1.1(i); Google Play Developer Policy, User Data; CalOPPA (covers apps), Cal. Bus. & Prof. Code 22575 (California); GDPR, Art. 12-13 (European Union); UK GDPR, Art. 12-13 (United Kingdom); Quebec private sector privacy act (Law 25), s. 8.2 (Quebec); Privacy Act 1988, APP 1.3 (Australia); LGPD, Art. 9 (Brazil)

### 6. Android app targets a version Google Play still accepts

- Check id: `android-target-sdk`
- Problem: The app targets API 33 (set in android/build.gradle). Google Play has required API 36 or higher for new apps and updates since 31 August 2026.
- Fix: Raise targetSdkVersion in android/build.gradle from 33 to 36 or higher, then test the app on Android 16.
- Rule: Google Play Developer Policy, Target API level requirements

### 7. Database tables are protected by access rules

- Check id: `backend-access-rules`
- Problem: 1 of 2 Supabase tables never turn on row level security in the migrations, so anyone with the app's public key can read them.
- Fix: Add a migration that runs "alter table <name> enable row level security;" for messages, and write a policy for each.
- Rule: CCPA/CPRA data-breach right to sue, Civ. Code 1798.150 (California); FTC Act (unreasonable data security), 15 U.S.C. 45 (United States); GDPR, Art. 25, 32 (European Union); UK GDPR, Art. 25, 32 (United Kingdom)
- Where:
  - messages (created in supabase/migrations/001_init.sql)

### 8. Sign-up shows "By signing up you agree to the Terms" with a link

- Check id: `law-signup-clickwrap`
- Problem: People can create an account (app/chat.tsx), but no "you agree to the Terms" wording or checkbox was found. Without it, US courts often refuse to enforce the terms, including arbitration and class-action waivers.
- Fix: Next to the sign-up button, add "By creating an account, you agree to our Terms of Service and Privacy Policy" with both linked, and store the time and terms version each user accepted.
- Rule: Contract formation online (Berman v. Freedom Financial Network, 9th Cir. 2022; Nguyen v. Barnes & Noble, 9th Cir. 2014), 30 F.4th 849; 763 F.3d 1171 (United States)
- Where:
  - app/chat.tsx:3

## Review (6)

### 9. Each iPhone permission prompt says why the app needs it

- Check id: `ios-permission-texts`
- Problem: 5 of 5 permission prompts have missing or generic text.
- Fix: Write one sentence for each of NSCameraUsageDescription, NSMicrophoneUsageDescription, NSPhotoLibraryUsageDescription, NSLocationWhenInUseUsageDescription, NSLocationAlwaysAndWhenInUseUsageDescription saying what the app does with it, for example "This app uses your camera so you can photograph items you list." In Expo, set it in each library's plugin options in app.json.
- Rule: App Store Review Guidelines, 5.1.1(i)-(ii)
- Where:
  - NSCameraUsageDescription (used by expo-camera): no text set, so Expo inserts its generic default, which Apple often rejects
  - NSMicrophoneUsageDescription (used by expo-camera): no text set, so Expo inserts its generic default, which Apple often rejects
  - NSPhotoLibraryUsageDescription (used by expo-media-library): no text set, so Expo inserts its generic default, which Apple often rejects
  - NSLocationWhenInUseUsageDescription: "Allow $(PRODUCT_NAME) to use your location." does not say what the app does with it
  - NSLocationAlwaysAndWhenInUseUsageDescription (used by expo-location): no text set, so Expo inserts its generic default, which Apple often rejects

### 10. Android permissions Google Play restricts

- Check id: `android-permissions`
- Problem: The app requests 2 permission(s) Google Play restricts, each needing a reason Google accepts.
- Fix: Remove each of these the app does not need, or file its declaration in the Play Console: ACCESS_BACKGROUND_LOCATION, READ_MEDIA_IMAGES. For photos, use the Android photo picker instead of broad media access.
- Rule: Google Play Developer Policy, Permissions and APIs that access sensitive information; Photo and Video Permissions
- Where:
  - ACCESS_BACKGROUND_LOCATION: Background location needs a Play Console declaration, an in-app disclosure, and a review.
  - READ_MEDIA_IMAGES: Under the Photo and Video Permissions policy, broad photo access is allowed only when it is core to the app. Otherwise use the Android photo picker, which needs no permission. (added by expo-media-library)

### 11. Dependencies are locked to exact versions

- Check id: `code-lockfile`
- Problem: No lockfile next to package.json, so every install can pull newer, unreviewed versions
- Fix: Run npm install once to create package-lock.json and commit it.
- Rule: FTC Act s.5 (unreasonable data security), 15 U.S.C. 45; baseline: OWASP A03:2025; A08:2025 (United States); CCPA/CPRA data-breach right to sue (reasonable security), Civ. Code 1798.150 (California); GDPR (security of processing), Art. 32 (European Union); UK GDPR (security of processing), Art. 32 (United Kingdom)
- Where:
  - No lockfile next to package.json, so every install can pull newer, unreviewed versions

### 12. Users agree to content rules before they post

- Check id: `store-ugc-terms-agreement`
- Problem: The app has user posts or messages, but the scan found no step where users agree to terms that ban objectionable content. Apple and Google require that agreement for apps with user content.
- Fix: Add "By continuing you agree to the Terms of Use" with a link (or a checkbox) to the sign-up screen, and make sure the terms ban objectionable content and abusive users.
- Rule: App Store Review Guidelines, 1.2 (user-generated content: terms); Google Play Developer Policy, User Generated Content (terms)
- Where:
  - app/chat.tsx:1

### 13. Users can find a way to contact you from the app

- Check id: `store-support-contact`
- Problem: The scan found no contact link, support page or email in the app. Apple requires an easy way to reach the developer, and apps with accounts, purchases or user content are checked for it.
- Fix: Add a "Contact us" item in settings that opens your support page or a mailto: link, and use the same support URL in the store listings.
- Rule: App Store Review Guidelines, 1.5 (developer information); Google Play Developer Policy, Developer contact information

### 14. Sensitive Android data is explained in the app before it is collected

- Check id: `store-prominent-disclosure`
- Problem: The app requests ACCESS_BACKGROUND_LOCATION, but the scan found no in-app screen that explains what is collected and why. Google Play rejects apps that collect this data without a prominent disclosure before the request.
- Fix: Add a screen before the ACCESS_BACKGROUND_LOCATION request that says what the app collects, how it is used and whether it is shared, with "Agree" and "No thanks" buttons, and request the permission only after "Agree".
- Rule: Google Play Developer Policy, User Data: Prominent Disclosure and Consent; Google Play Developer Policy, Location permissions (background location)
- Where:
  - ACCESS_BACKGROUND_LOCATION

## Owner questions (21)

- **iPhone privacy manifest is declared** (`privacy-manifest`). app.json declares no app-level privacy manifest. Expo's own libraries ship their manifests, but the app's own use of required-reason APIs must be declared, and Apple rejects uploads that leave one out. To do: Add the app's required-reason API uses under ios.privacyManifests in app.json, then check Xcode's privacy report after the build.
- **The privacy policy names the services that receive user data** (`providers-disclosed`). The app uses Supabase, Meta (Facebook) SDK, but the scan had no privacy policy text to compare. To do: Fix the privacy policy link first (see that finding), then rescan.
- **Draft answers for the App Store privacy label and Play Data safety form** (`store-privacy-labels`). The code suggests the app collects 5 kinds of personal data, listed under "What the scan saw". The list is a starting point and may be incomplete. To do: Compare this list with what you declared in App Store Connect ("App Privacy") and the Play Console ("Data safety"). Both stores remove or reject apps whose labels are wrong.
- **Minimum age is set and enforced** (`children-and-age`). The scan found no age check in the code. To do: If children could use the app, add an age check at sign-up, and do not market the app to them.
- **Encryption export answer is set** (`encryption-export`). The app does not set the encryption export answer, so App Store Connect asks on every upload. To do: Set ITSAppUsesNonExemptEncryption in the app (ios.config.usesNonExemptEncryption in Expo). Apps that only use HTTPS and standard system encryption can usually answer false.
- **Buttons have labels for screen readers** (`app-accessibility`). The scan found no React Native buttons to count. To do: Test every screen with VoiceOver and TalkBack.
- **Users and admins can turn on two-factor sign-in** (`code-mfa`). The app has user accounts but the scan found no two-factor or passkey option. To do: Can users, and especially admins, turn on an authenticator app or passkey? Can someone who loses their second factor recover only after proving who they are, not by SMS alone? Is MFA on for your own hosting, domain, GitHub and payment accounts?
- **Someone is alerted to errors, odd sign-ins and spend spikes** (`code-security-ops`). Monitoring and alerting live outside the code. To do: There is no error tracker in the dependencies. Who finds out when the app throws errors? Who is alerted to unusual sign-ins, spend spikes or mass data exports, and could you reconstruct what happened within the 72 hours GDPR allows for a breach notice?
- **App reviewers can sign in** (`store-reviewer-access`). The app has a sign-in screen. Apple and Google reject the app if the reviewer cannot get past it. To do: Have you entered a working demo account, with any 2-step code it needs, in App Store Connect (App Review Information) and in the Play Console (App content > App access)? Check the account still works on the day you submit.
- **Play Console declarations match what the code uses** (`store-play-console-declarations`). The code shows 1 Play Console declaration(s) that must not be answered "no" or "none". A wrong answer blocks releases or removes the app. To do: Do the answers in Play Console App content match each item under "What the scan saw"?
- **Store age signals are used where state app store laws apply** (`store-age-assurance`). The app has accounts and features that minors may use, and the scan found no use of the stores' age signal APIs. To do: Is the app offered in Texas, Utah, Louisiana or (from 2027) California? If so, read the age range from Apple's Declared Age Range and Google Play's Age Signals API, get parental consent where the law requires it, and use that data only for age checks.
- **Age rating answers cover what the code does** (`store-age-rating-answers`). The code shows 1 feature(s) that change the age rating answers. A wrong answer leads to rejection or removal. To do: Did you answer "yes" for each of these in App Store Connect and the Play Console content rating: User-generated content or messaging?
- **The app reads the device's age range signal** (`law-age-signals`). The mobile app has accounts (app/chat.tsx) but never requests the age range from Apple or Google. To do: From 1 January 2027 California requires apps to request the age signal and treat it as actual knowledge of age. Add Apple's Declared Age Range API and Google's Play Age Signals API at launch, and apply minor protections to users under 18.
- **No GPL, AGPL or SSPL code in a closed app** (`law-copyleft-licenses`). The project has npm dependencies but no lockfile, so the scan could not read their licences. To do: Run "npx license-checker --production --summary" and look for GPL, AGPL, SSPL and LGPL.
- **Precise location is not passed to ad or location-data SDKs** (`law-location-data-sale`). The app reads location (expo-location) and includes ad SDKs (Meta (Facebook) SDK), which collect location when the app has permission, including in the background. To do: Confirm Meta (Facebook) SDK do not receive precise location (turn it off in their settings), or get opt-in consent that names them. Selling precise location is banned in Maryland and needs opt-in consent in other states.
- **People can get a copy of their data and ask for corrections** (`law-data-rights-requests`). The app has accounts (app/chat.tsx), but the scan found no data export feature. To do: How does a user get a copy of their data or correct it? Add a "Download my data" option or name an email address for requests in the privacy policy, and answer within one month (GDPR) or 45 days (California).
- **Old personal data is deleted on a schedule** (`law-data-retention`). The app stores user accounts but has no code that deletes old data. To do: How long do you keep each kind of personal data, and what deletes it after that? Write the periods in the privacy policy and add a scheduled clean-up job.
- **A data breach plan names who notifies whom, and when** (`law-breach-response`). The app stores personal data (@supabase/supabase-js, Supabase). Breach notice deadlines start when you find out, so the plan has to exist before. To do: Do you have a written breach plan naming who notifies the regulator within 72 hours (EU, UK) and affected users (every US state has a law), and a security program in writing (required in New York and Massachusetts)?
- **Each service that receives personal data has a data agreement** (`law-vendor-contracts`). The app sends personal data to 2 outside service(s): Supabase, Meta (Facebook) SDK. To do: For each of Supabase, Meta (Facebook) SDK: have you accepted its data processing agreement, and for EU or UK users, is it on the Data Privacy Framework list (dataprivacyframework.gov) or covered by standard contractual clauses?
- **The privacy policy explains transfers outside the EU and UK** (`law-transfer-disclosure`). The app uses Supabase, Meta (Facebook) SDK, but the scan had no privacy policy text to read. To do: Confirm the privacy policy explains transfers outside the EU and UK and the safeguard used.
- **Someone is ready to report exploited vulnerabilities to ENISA** (`law-cra-vulnerability-reporting`). This is an installable app (Expo (React Native)), which the Cyber Resilience Act treats as a product with digital elements when offered in the EU. To do: Who reports an actively exploited vulnerability or serious incident to ENISA within 24 hours, and where do security researchers report problems to you?

---

An automated scan produced this report. It is not legal advice. A report with no issues found does not mean a site or app is compliant or safe from lawsuits, because the scan checks only what software can see. Have a qualified lawyer review anything that matters.
