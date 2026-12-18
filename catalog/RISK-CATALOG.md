# Risk catalog

Everything a small company's website or app can be sued, fined, rejected, breached or billed for, and whether Privacy Scanner can catch it. Researched on 18 December 2026 from statutes, regulators, Apple and Google's own documents, OWASP, and published incidents. 495 risks in four areas.

This is a research list, not legal advice. Laws in it changed as recently as this month, and some entries rely on law-firm summaries rather than the primary text; those entries say so.

## How to read it

Each risk lists the rule it comes from, who it applies to, what it has cost companies, how the scanner could catch it, and whether it does today.

"How to catch it" names where the signal is:
- **live-site**: the public website, loaded in Chrome. Only ordinary page loads and single requests to public addresses. The scanner never attacks or load-tests a server.
- **code**: the project's source files, read but never run.
- **build**: a compiled `.ipa`, `.apk` or `.aab`.
- **manual**: software cannot tell. It goes on a "check by hand" list with a clear question.

The word in brackets says how much to trust a finding:
- **reliable**: a clear signal with few false alarms. Can be a "Fix" in the report.
- **flag for review**: a likely problem a person should confirm. A "Review" item.
- **check by hand**: no signal. A question for the owner.

| Area | Risks | Already checked | Planned | New | Software can catch reliably |
|---|---|---|---|---|---|
| [Security and money leaks](#security-and-money-leaks) | 150 | 8 | 28 | 114 | 51 |
| [US law](#us-law) | 128 | 17 | 14 | 97 | 29 |
| [UK and EU law](#uk-and-eu-law) | 106 | 11 | 13 | 82 | 18 |
| [App stores](#app-stores) | 111 | 25 | 2 | 84 | 37 |
| **Total** | **495** | **61** | **57** | **377** | **135** |

260 entries have no published figure for what that specific mistake has cost. They say "unsourced" instead of a guess.

## Build these first

Ranked by cost, how often small companies hit it, and how reliably software can catch it.

**Security and money leaks**
1. Secret keys in the JavaScript a live site sends to every visitor (the scanner checks code today, not the live site).
2. Public `.env` and `.git` files on the live site. One request each; mass-scanned by attackers.
3. AI provider keys used straight from the browser (`dangerouslyAllowBrowser`, or a browser request to OpenAI or Anthropic carrying a key).
4. Database access rules: Supabase tables and views that skip row level security, `using (true)` policies, Firebase rules that only check "signed in", open Firebase Storage.
5. Routes that call paid services (AI, SMS, email, maps) with no login, rate limit or per-user quota.
6. Payment webhooks with no signature check, and prices taken from the request instead of the server.
7. Login tokens checked without a fixed algorithm, `Math.random()` tokens, and rate limits that trust `X-Forwarded-For`.
8. Third-party scripts with no integrity hash, and scripts from known-compromised CDNs such as polyfill.io.

**Lawsuits and fines**
9. Form and search text sent to ad pixels (Meta and TikTok "advanced matching"): the core of California wiretap suits.
10. Browsewrap instead of clickwrap: no "By clicking you agree to the Terms" next to the signup or checkout button, so arbitration and class-action waivers fail.
11. A privacy policy that contradicts what the scan saw ("we do not sell or share" while ad pixels load), or one missing required sections.
12. Opt-out flows that demand a login, ID or a long form (the basis of California fines on Tractor Supply and Todd Snyder).
13. Health-related sites with ad pixels and no consumer health data policy (Washington My Health My Data Act; anyone can sue).
14. AI chatbots with no "you are talking to AI" notice (California SB 1001; EU AI Act Art. 50 since August 2026).
15. Hidden fees added at checkout (California SB 478), subscriptions with no renewal wording or online cancel path, and no EU withdrawal button (since 19 June 2026).
16. German Impressum missing or incomplete, and no German "cancel contracts here" button: the most common warning letters in Germany.
17. Non-EU companies with no EU representative named (GDPR Art. 27).
18. GPL or AGPL code inside a closed product or SaaS.

**App store rejections**
19. Web wrappers with too little native function (Apple 4.2): the largest design rejection.
20. Personal data sent to an AI service without asking first (Apple 5.1.2(i), November 2025).
21. Third-party SDKs missing their privacy manifest or signature: the upload is refused outright.
22. No working reviewer account, or a phone-code-only login reviewers cannot pass (Apple 2.1, the biggest rejection section).
23. Paywalls missing price, renewal period, terms and privacy links, or Restore Purchases.
24. Out-of-date build tools: Xcode 26 and the iOS 26 SDK for uploads, Android API 36, 16 KB memory pages.
25. Kids apps with ad or analytics SDKs not approved for children.

## Existing checks to correct

The research found five places where today's checks are out of date. The first four were confirmed against current sources on 18 December 2026.

1. **`android-target-sdk`** treats API 35 as current. Google Play has required API 36 for new apps and updates since 31 August 2026 ([Google Play](https://support.google.com/googleplay/android-developer/answer/11926878), [Android developers](https://developer.android.com/google/play/requirements/target-sdk)).
2. **`pixel-lawsuit-risk`**: California SB 690, signed 30 September 2026, removes private lawsuits under CIPA's pen-register section (638.51) for website and app conduct; only the Attorney General can sue. Wiretap suits under sections 631 and 632 continue ([Morgan Lewis](https://www.morganlewis.com/pubs/2026/10/california-eliminates-private-right-of-action-under-cipas-pen-register-and-trap-and-trace-provision), [Duane Morris](https://blogs.duanemorris.com/classactiondefense/2026/10/06/california-legislature-halts-class-actions-alleging-that-common-website-advertising-technologies-are-pen-registers-and-trap-and-trace-devices/)). The effective date is not confirmed here; California's default would be 1 January 2027.
3. **`video-pixel`**: the Supreme Court ruled 9 to 0 on 9 December 2026 (*Salazar v. Paramount Global*) that a newsletter subscriber can be a "consumer" under the VPPA, which widens who can sue ([SCOTUSblog](https://scotusblog.com/2026/12/supreme-court-allows-suit-over-data-sharing-based-on-decades-old-video-privacy-law-to-proceed/), [Cleary Gottlieb](https://www.clearygottlieb.com/news-and-insights/publication-listing/unanimous-supreme-court-broadens-consumer-privacy-protections-under-1988-video-privacy-law)).
4. **`trackers-before-consent` for the UK**: since 5 February 2026 the UK lets a site set analytics cookies without consent if it offers an opt-out. The exemption is narrow. It does not cover third-party analytics that combine the data with their own or use it for their own purposes, and advertising cookies still need consent ([GOV.UK](https://www.gov.uk/guidance/data-use-and-access-act-2025-data-protection-and-privacy-changes), [ICO](https://ico.org.uk/about-the-ico/what-we-do/legislation-we-cover/data-use-and-access-act-2025/the-data-use-and-access-act-2025-what-does-it-mean-for-organisations)). A UK scan should treat first-party statistics with an opt-out as a review item and keep failing advertising trackers.
5. **`accessibility-automated`** should also name California's Unruh Act ($4,000 minimum per violation), which drives most California accessibility suits. Not re-checked here.

## Same check, several laws

These pairs came up in more than one area. Each becomes one check that names every law it breaks, the way the scanner already works:
exported Android components; cleartext traffic and debuggable builds; deep links without verification; unlicensed images, fonts and music; risky marketing claims; fake urgency and countdown timers; app store age-signal laws; video and map embeds before consent; Google Fonts and other CDN requests; affiliate and influencer disclosure; breach response plans.

## Contents

- [Security and money leaks](#security-and-money-leaks)
  - [Backend-as-a-service access rules (Supabase, Firebase, others)](#backend-as-a-service-access-rules-supabase-firebase-others) (12)
  - [Secrets and keys](#secrets-and-keys) (8)
  - [Denial of wallet and paid-API abuse](#denial-of-wallet-and-paid-api-abuse) (15)
  - [Access control and API flaws](#access-control-and-api-flaws) (10)
  - [Authentication, sessions and accounts](#authentication-sessions-and-accounts) (19)
  - [Injection and web-client flaws](#injection-and-web-client-flaws) (14)
  - [SSRF, uploads and webhooks](#ssrf-uploads-and-webhooks) (8)
  - [Payments and business logic](#payments-and-business-logic) (8)
  - [Supply chain and dependencies](#supply-chain-and-dependencies) (10)
  - [Live-site exposure (passive, single requests)](#live-site-exposure-passive-single-requests) (20)
  - [AI and LLM features (OWASP LLM Top 10 2025)](#ai-and-llm-features-owasp-llm-top-10-2025) (8)
  - [Mobile-specific (OWASP Mobile Top 10 2024)](#mobile-specific-owasp-mobile-top-10-2024) (11)
  - [Operations, logging and response](#operations-logging-and-response) (7)
- [US law](#us-law)
  - [State comprehensive privacy laws](#state-comprehensive-privacy-laws) (19)
  - [Wiretap, pen-register and tracking suits](#wiretap-pen-register-and-tracking-suits) (12)
  - [Biometrics](#biometrics) (4)
  - [Health data](#health-data) (6)
  - [Children and teens](#children-and-teens) (9)
  - [Accessibility](#accessibility) (8)
  - [Calls, texts and email](#calls-texts-and-email) (10)
  - [Subscriptions and pricing](#subscriptions-and-pricing) (9)
  - [Advertising and FTC Act](#advertising-and-ftc-act) (15)
  - [AI and bots](#ai-and-bots) (5)
  - [Content, IP and platform liability](#content-ip-and-platform-liability) (9)
  - [Terms, contracts and disputes](#terms-contracts-and-disputes) (6)
  - [Data security, breach and data brokers](#data-security-breach-and-data-brokers) (8)
  - [Other sector rules that websites trip](#other-sector-rules-that-websites-trip) (8)
- [UK and EU law](#uk-and-eu-law)
  - [GDPR and UK GDPR: basics](#gdpr-and-uk-gdpr-basics) (23)
  - [Cookies, trackers and ePrivacy](#cookies-trackers-and-eprivacy) (14)
  - [Marketing communications](#marketing-communications) (4)
  - [UK-specific data protection](#uk-specific-data-protection) (3)
  - [UK Online Safety Act](#uk-online-safety-act) (6)
  - [EU Digital Services Act and related platform rules](#eu-digital-services-act-and-related-platform-rules) (8)
  - [EU AI Act](#eu-ai-act) (5)
  - [Accessibility](#accessibility) (4)
  - [Consumer contracts and online selling](#consumer-contracts-and-online-selling) (15)
  - [Advertising, pricing and dark patterns](#advertising-pricing-and-dark-patterns) (10)
  - [Business identity and legal notices](#business-identity-and-legal-notices) (8)
  - [Products, software liability and data-sharing laws](#products-software-liability-and-data-sharing-laws) (5)
  - [Copyright in site content](#copyright-in-site-content) (1)
- [App stores](#app-stores)
  - [Apple: completeness and performance (Guideline 2)](#apple-completeness-and-performance-guideline-2) (13)
  - [Apple: design, spam and minimum functionality (Guideline 4)](#apple-design-spam-and-minimum-functionality-guideline-4) (10)
  - [Apple: business and payments (Guideline 3)](#apple-business-and-payments-guideline-3) (13)
  - [Apple: privacy and data (Guideline 5.1)](#apple-privacy-and-data-guideline-5-1) (21)
  - [Apple: safety and content (Guideline 1)](#apple-safety-and-content-guideline-1) (14)
  - [Google Play: data and disclosure](#google-play-data-and-disclosure) (14)
  - [Google Play: build and account requirements](#google-play-build-and-account-requirements) (20)
  - [Cross-store: secrets, backend and security that reviewers or attackers find](#cross-store-secrets-backend-and-security-that-reviewers-or-attackers-find) (6)
- [Considered and left out](#considered-and-left-out)

## Security and money leaks

### Backend-as-a-service access rules (Supabase, Firebase, others)

#### Supabase table without row level security
A table in the public schema never runs `enable row level security`, so anyone holding the anon key (shipped in every copy of the app) can read and write every row.

- **Rule:** OWASP A01:2025; API1:2023 (BOLA); legal hook FTC Act s.5, Cal. Civ. Code 1798.150, GDPR Art. 32
- **Applies to:** any app using Supabase
- **Cost:** Lovable-generated apps, CVE-2025-48757 (CVSS 9.3), researcher found 170 of 1,645 sampled apps exposing data (vendor-disputed CVE). Moltbook (Jan 2026): RLS off, about 35,000 emails, private messages and 1.5m agent API keys readable.  ,
- **How to catch it:** code: parse SQL migrations for `create table` in `public` without a matching `enable row level security` (reliable)
- **Status:** already checked
- **Sources:** [1](https://supabase.com/docs/guides/database/postgres/row-level-security) [2](https://nvd.nist.gov/vuln/detail/CVE-2025-48757) [3](https://wiz.io/blog/exposed-moltbook-database-reveals-millions-of-api-keys)

#### Supabase policy that allows everyone (`using (true)`)
RLS is on, but a policy says `using (true)` or `with check (true)` for `anon` or `authenticated` on a table with user data, which is the same as no protection.

- **Rule:** OWASP A01:2025; API1:2023
- **Applies to:** Supabase apps
- **Cost:** same incidents as above; CVE-2025-48757 covers "insufficient" policies, not only missing ones.
- **How to catch it:** code: SQL migrations, `create policy ... using (true)` or `with check (true)` on insert/update/delete, or select on tables with columns like email, phone, user_id (reliable)
- **Status:** on the roadmap
- **Sources:** [1](https://supabase.com/docs/guides/database/postgres/row-level-security) [2](https://nvd.nist.gov/vuln/detail/CVE-2025-48757)

#### Supabase policy that checks the wrong owner column
A policy compares a client-supplied column, or checks `auth.uid() is not null` instead of `auth.uid() = user_id`, so any signed-in user reads everyone's rows.

- **Rule:** OWASP A01:2025; API1:2023
- **Applies to:** Supabase apps with accounts
- **Cost:** unsourced
- **How to catch it:** code: policies on user tables whose `using` clause does not reference `auth.uid()` compared to a column, or only tests `auth.role() = 'authenticated'` (flag for review)
- **Status:** new
- **Sources:** [1](https://supabase.com/docs/guides/database/postgres/row-level-security)

#### Supabase or Postgres view without security_invoker
Views run as their owner by default and skip the RLS of the tables beneath, so a view in `public` leaks rows the table protects.

- **Rule:** OWASP A01:2025
- **Applies to:** Supabase apps
- **Cost:** unsourced
- **How to catch it:** code: `create view` in `public` without `with (security_invoker = true)` (Postgres 15+) (reliable)
- **Status:** on the roadmap
- **Sources:** [1](https://supabase.com/docs/guides/database/database-advisors?lint=0010_security_definer_view)

#### SECURITY DEFINER function callable by anon
A `security definer` function exposed through the API runs with owner rights, bypassing RLS for any caller.

- **Rule:** OWASP A01:2025
- **Applies to:** Supabase apps with RPC functions
- **Cost:** unsourced
- **How to catch it:** code: `create function ... security definer` in an exposed schema without `revoke execute ... from anon` and without `set search_path` (flag for review)
- **Status:** new
- **Sources:** [1](https://supabase.com/docs/guides/database/functions#security-definer-vs-invoker)

#### Supabase service_role key in client code
The service_role key bypasses all RLS. If it sits in a `NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_` variable or in front-end code, every visitor has full database control.

- **Rule:** OWASP A01:2025, A04:2025; M1:2024
- **Applies to:** Supabase apps
- **Cost:** unsourced (full-database exposure; see breach-cost floor above)
- **How to catch it:** code: JWT with `"role":"service_role"` or `sb_secret_` key in client-bundled paths or public-prefix env vars; live-site: same pattern in loaded JS bundles (reliable)
- **Status:** already checked
- **Sources:** [1](https://supabase.com/docs/guides/api/api-keys)

#### Supabase storage bucket marked public with private content
A bucket created with `public: true` serves every object to anyone with the URL, including IDs, selfies or invoices.

- **Rule:** OWASP A01:2025
- **Applies to:** Supabase apps with uploads
- **Cost:** Tea app (July 2025, Firebase bucket, same class): about 72,000 images including 13,000 selfies and ID photos leaked.
- **How to catch it:** code: `insert into storage.buckets ... public true` or `createBucket(..., { public: true })`; bucket name suggests private content (id, kyc, avatar, documents, invoices) (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://supabase.com/docs/guides/storage/buckets/fundamentals) [2](https://simonwillison.net/2025/Jul/26/official-statement-from-tea/)

#### Firebase Realtime Database or Firestore rules open
Rules like `allow read, write: if true`, `".read": true`, or test-mode rules with a far-off date let anyone read or wipe the database.

- **Rule:** OWASP A01:2025; M8:2024
- **Applies to:** Firebase apps
- **Cost:** March 2024 scan found about 900 sites exposing about 125m records, including about 19m plaintext passwords.
- **How to catch it:** code: `firestore.rules`, `database.rules.json` (reliable)
- **Status:** already checked
- **Sources:** [1](https://firebase.google.com/docs/rules/insecure-rules) [2](https://www.theregister.com/2024/03/18/google_firebase_cloud_security/)

#### Firebase rules that only check "signed in"
`allow read, write: if request.auth != null` lets any user (including one who just self-registered) read every other user's documents.

- **Rule:** OWASP A01:2025; API1:2023
- **Applies to:** Firebase apps with sign-up open to the public
- **Cost:** unsourced
- **How to catch it:** code: rules whose only condition is `request.auth != null` on collections not scoped by `request.auth.uid` (flag for review)
- **Status:** new
- **Sources:** [1](https://firebase.google.com/docs/rules/insecure-rules#content-owner-only_access)

#### Firebase Storage rules open
`storage.rules` allow public read or write, exposing uploads or letting strangers host files on your bill.

- **Rule:** OWASP A01:2025
- **Applies to:** Firebase apps with uploads
- **Cost:** Tea app, as above.
- **How to catch it:** code: `storage.rules` with `if true` or no path scoping; build: `*.appspot.com` / `firebasestorage` bucket in APK strings (reliable)
- **Status:** new
- **Sources:** [1](https://firebase.google.com/docs/storage/security) [2](https://www.engadget.com/cybersecurity/tea-app-suffers-breach-exposing-thousands-of-user-images-190731414.html)

#### Firebase App Check not enforced
Without App Check, scripts can call your Firebase backend and callable functions directly, running up reads and function costs.

- **Rule:** OWASP API4:2023, API6:2023
- **Applies to:** Firebase apps
- **Cost:** unsourced
- **How to catch it:** code: no `initializeAppCheck` / `firebase_app_check` import (flag for review)
- **Status:** new
- **Sources:** [1](https://firebase.google.com/docs/app-check)

#### Other BaaS with open defaults (Appwrite, PocketBase, Convex, Hasura, Parse)
Collections created with "any" read/write permissions or a Hasura admin secret in the client.

- **Rule:** OWASP A01:2025
- **Applies to:** apps using these backends
- **Cost:** unsourced
- **How to catch it:** code: Appwrite `Permission.read(Role.any())` on user data, PocketBase collection rules empty string, `HASURA_GRAPHQL_ADMIN_SECRET` or `x-hasura-admin-secret` in client code (flag for review)
- **Status:** new
- **Sources:** [1](https://appwrite.io/docs/advanced/platform/permissions)

### Secrets and keys

#### Secret keys committed to the repository
Live keys for Stripe, AWS, OpenAI, database URLs and so on sit in tracked files or git history.

- **Rule:** OWASP A04:2025, A02:2025; M1:2024; FTC Drizly order requires repo scanning
- **Applies to:** everyone
- **Cost:** 23.8m new secrets leaked on public GitHub in 2024; 70% of 2022 leaks still valid two years later. Leaked Gemini key: USD 82,314 bill in about 48 hours (2026).  ,
- **How to catch it:** code: secret-format regexes over tracked files and history (reliable)
- **Status:** already checked
- **Sources:** [1](https://ftc.gov/news-events/news/press-releases/2022/10/ftc-takes-action-against-drizly-its-ceo-james-cory-rellas-security-failures-exposed-data-25-million) [2](https://blog.gitguardian.com/the-state-of-secrets-sprawl-2025/) [3](https://www.theregister.com/2026/03/03/gemini_api_key_82314_dollar_charge/)

#### Secrets in shipped client bundles (live site)
A server key ends up in the JavaScript a browser downloads, through a public env prefix or a direct import.

- **Rule:** OWASP A04:2025, A02:2025
- **Applies to:** any site with a JS build
- **Cost:** EnrichLead (Mar 2025): AI-built SaaS shut down within days after keys in front-end code were drained and paywall bypassed (secondary source).
- **How to catch it:** live-site: run secret-format regexes over every loaded script and inline script (`sk_live_`, `sk-`, `sk-ant-`, `AKIA`, `SG.`, Twilio `SK`/auth token, `service_role` JWT, `-----BEGIN PRIVATE KEY`) (reliable)
- **Status:** new
- **Sources:** [1](https://owasp.org/Top10/2025/0x00_2025-Introduction/) [2](https://vibegraveyard.ai/story/enrichlead-vibe-coded-saas-shutdown/)

#### Unrestricted Google API key now able to reach Gemini
A Maps or Firebase browser key with no API or referrer restriction becomes a paid Gemini key once the Generative Language API is enabled on the same project.

- **Rule:** OWASP A02:2025; API8:2023
- **Applies to:** sites and apps with Google Maps, Firebase or other Google browser keys
- **Cost:** 2,863 live public keys could call Gemini (Truffle Security, Feb 2026); USD 82,314 bill in one case.
- **How to catch it:** live-site + code + build: find `AIza...` keys; flag for a person to confirm API and referrer/app restrictions in Cloud Console (cannot be seen from outside without calling Google, which we do not do) (flag for review)
- **Status:** new
- **Sources:** [1](https://cloud.google.com/docs/authentication/api-keys#adding-api-restrictions) [2](https://trufflesecurity.com/blog/google-api-keys-werent-secrets-but-then-gemini-changed-the-rules)

#### AI provider key used directly from the browser or app
The front end calls `api.openai.com`, `api.anthropic.com` or similar with a key, so anyone can lift it and run up the bill.

- **Rule:** OWASP LLM10:2025 (Unbounded Consumption); A04:2025; M1:2024
- **Applies to:** AI features
- **Cost:** METR reported USD 600,000 of usage from stolen AI keys unnoticed for weeks.
- **How to catch it:** live-site: browser requests to AI provider hosts with an `Authorization`/`x-api-key` header; code: `dangerouslyAllowBrowser: true` (OpenAI/Anthropic SDKs), provider SDK imported in client components or mobile code (reliable)
- **Status:** new
- **Sources:** [1](https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/) [2](https://www.itpro.com/security/cyber-attacks/hackers-ran-up-a-usd600-000-ai-bill-after-swiping-api-keys-says-metr-and-nobody-realized-for-weeks)

#### Hardcoded keys in mobile app bundles
Keys in `Info.plist`, `strings.xml`, `google-services.json` misuse, Dart constants or React Native JS bundle are extractable from the store download.

- **Rule:** OWASP M1:2024 (Improper Credential Usage); MASVS-STORAGE/CRYPTO
- **Applies to:** mobile apps
- **Cost:** unsourced
- **How to catch it:** code + build: secret regexes over source and over decompiled `.ipa`/`.apk` strings and `index.android.bundle` (reliable)
- **Status:** already checked
- **Sources:** [1](https://owasp.org/www-project-mobile-top-10/2023-risks/m1-improper-credential-usage)

#### Secrets in CI config, Dockerfiles and IaC
Keys written into `.github/workflows`, `Dockerfile ENV`, `docker-compose.yml`, Terraform vars or `vercel.json`.

- **Rule:** OWASP A02:2025, A03:2025
- **Applies to:** anyone with CI or containers
- **Cost:** unsourced
- **How to catch it:** code: secret regexes plus `ENV .*KEY=` in Dockerfiles and literal values in workflow `env:` blocks (reliable)
- **Status:** new
- **Sources:** [1](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions)

#### GitHub Actions `pull_request_target` or unpinned third-party actions
Workflows that run fork code with secrets, or use `@main` tags of third-party actions, leak secrets when an action is hijacked (tj-actions/changed-files, March 2025, CVE-2025-30066).

- **Rule:** OWASP A03:2025, A08:2025
- **Applies to:** repos using GitHub Actions
- **Cost:** unsourced
- **How to catch it:** code: `pull_request_target` with checkout of PR head; `uses: owner/action@<branch or tag>` instead of a commit SHA (flag for review)
- **Status:** new
- **Sources:** [1](https://nvd.nist.gov/vuln/detail/CVE-2025-30066)

#### Secrets or PII written to logs
`console.log(req.body)`, logging headers, tokens, passwords or full user objects sends secrets and PII to log vendors and keeps them forever.

- **Rule:** OWASP A09:2025; CWE-532; GDPR Art. 5(1)(c), 32
- **Applies to:** everyone
- **Cost:** unsourced
- **How to catch it:** code: log calls whose argument includes `password`, `token`, `authorization`, `req.headers`, `req.body`, `card`, `ssn` (flag for review)
- **Status:** new
- **Sources:** [1](https://cwe.mitre.org/data/definitions/532.html)

### Denial of wallet and paid-API abuse

#### Paid API route with no login
A server route calls OpenAI, Anthropic, Replicate, ElevenLabs, Twilio, SendGrid, Resend or Google Maps and has no auth check, so anyone can call it in a loop on your bill.

- **Rule:** OWASP LLM10:2025; API4:2023, API6:2023
- **Applies to:** any app with paid third-party calls
- **Cost:** unsourced per incident; scale of AI-key abuse above (USD 82k, USD 600k)
- **How to catch it:** code: route handlers (Next.js `app/api`, `pages/api`, Express, Supabase/Firebase functions, Workers) importing a paid SDK or calling its host, with no session/JWT check on the path (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/)

#### Paid API route with no rate limit or per-user quota
Signed-in route calls a paid API with no per-user cap; one free account can burn thousands.

- **Rule:** OWASP LLM10:2025; API4:2023
- **Applies to:** AI and messaging features
- **Cost:** unsourced
- **How to catch it:** code: same routes with no rate-limit library (upstash/ratelimit, express-rate-limit, rate-limiter-flexible, Cloudflare rate limiting rules) and no usage counter table (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/)

#### No max_tokens or input size limit on LLM calls
Users send huge prompts or ask for unbounded output; each request costs dollars.

- **Rule:** OWASP LLM10:2025
- **Applies to:** AI features
- **Cost:** unsourced
- **How to catch it:** code: LLM SDK calls without `max_tokens`/`max_output_tokens`, request bodies passed through without length checks (flag for review)
- **Status:** new
- **Sources:** [1](https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/)

#### Agent loops with no step or cost ceiling
Tool-calling loops (`while` until done, recursive agents) can run forever on a hostile or confusing input.

- **Rule:** OWASP LLM10:2025, LLM06:2025
- **Applies to:** agent features
- **Cost:** unsourced
- **How to catch it:** code: agent frameworks with `maxSteps`/`max_iterations` unset, or hand-written loops around LLM calls with no counter (flag for review)
- **Status:** new
- **Sources:** [1](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/)

#### No spend cap or budget alert at cloud and API providers
With no hard limit, a leak or attack is discovered on the invoice.

- **Rule:** OWASP API4:2023
- **Applies to:** everyone on usage billing
- **Cost:** Netlify free-tier static site billed USD 104,500 after a traffic flood (Feb 2024, later waived).
- **How to catch it:** manual: "Do OpenAI/Anthropic, Twilio, your host (Vercel/Netlify/AWS/GCP/Firebase) and email sender each have a hard spend limit and an alert?" (check by hand)
- **Status:** on the roadmap
- **Sources:** [1](https://vercel.com/docs/spend-management) [2](https://answers.netlify.com/t/netlify-billing-horror-story/113392)

#### SMS pumping through OTP or invite routes
Fraudsters trigger texts to premium numbers they share revenue on, via signup, phone verification, "text me the app" or invite routes.

- **Rule:** OWASP API6:2023 (sensitive business flows); API4:2023
- **Applies to:** apps that send SMS
- **Cost:** Twitter/X claimed about USD 60m a year (unverified, company claim).
- **How to catch it:** code: Twilio/Vonage/MessageBird/Supabase phone auth/Firebase phone auth send calls reachable without CAPTCHA, rate limit or country allow-list; no Twilio Verify Fraud Guard / geo-permissions note (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://www.twilio.com/docs/verify/preventing-toll-fraud) [2](https://www.techtarget.com/cybersecurity/feature/SMS-pumping-attacks-and-how-to-mitigate-them)

#### Email bombing and sender reputation loss through signup or contact forms
Bots use your signup, magic-link, invite or contact form to send mail to victims; your sender gets suspended and bounces burn your domain reputation.

- **Rule:** OWASP API6:2023
- **Applies to:** apps that send transactional email
- **Cost:** unsourced
- **How to catch it:** code: email-send calls in unauthenticated routes with no CAPTCHA (Turnstile, hCaptcha, reCAPTCHA) or rate limit; live-site: forms with email field and no CAPTCHA script loaded (flag for review)
- **Status:** new
- **Sources:** [1](https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/)

#### Unbounded uploads
No file size or count limit lets one user fill storage and egress, or crash the server.

- **Rule:** OWASP API4:2023; CWE-770
- **Applies to:** apps with uploads
- **Cost:** unsourced
- **How to catch it:** code: multer/busboy/formidable without `limits`, Next.js body size raised, Supabase/Firebase storage rules without size checks, S3 presigned POST without `content-length-range` (reliable)
- **Status:** on the roadmap
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)

#### Image optimization or resize endpoint open to any source or size
`next/image` with `remotePatterns: [{ hostname: '**' }]`, or a resize function taking arbitrary width, lets anyone use your paid image optimizer as a free CDN.

- **Rule:** OWASP API4:2023; A02:2025
- **Applies to:** Next.js and image-proxy sites
- **Cost:** unsourced
- **How to catch it:** code: `next.config` `images.remotePatterns` wildcard host or `domains` unset with `unoptimized` false; resize handlers reading `w`/`width` without an allow-list (reliable)
- **Status:** new
- **Sources:** [1](https://nextjs.org/docs/app/api-reference/components/image#remotepatterns)

#### Serverless recursion and self-triggering functions
A function writes to the bucket, queue or table that triggers it, or calls its own URL, looping until the bill stops it.

- **Rule:** OWASP A06:2025 (Insecure Design)
- **Applies to:** serverless apps
- **Cost:** Lambda@Edge self-inflicted loop, USD 4.5k bill in about a day. AWS stops only some loop types and alerts can lag up to 3.5 hours.  ,
- **How to catch it:** code: storage/DB trigger functions that write back to the same bucket/collection/table; functions that `fetch` their own deployment URL (flag for review)
- **Status:** new
- **Sources:** [1](https://docs.aws.amazon.com/lambda/latest/dg/invocation-recursion.html) [2](https://medium.com/@ruslanfg/i-ddosed-myself-using-aws-cloudfront-and-lambda-edge-and-got-a-4-5k-bill-3d3f57b64cbd) [3](https://docs.aws.amazon.com/lambda/latest/dg/invocation-recursion.html)

#### Large public files served from metered hosting
Big videos, audio or downloads on metered bandwidth with no CDN cache or rate limit can be fetched in a loop.

- **Rule:** OWASP API4:2023
- **Applies to:** sites on usage-billed hosts
- **Cost:** Netlify case above: 190TB over four days aimed at one 3.4MB file.
- **How to catch it:** live-site: assets over a size threshold served by a metered host (from response headers); code: large files in `public/` (flag for review)
- **Status:** new
- **Sources:** [1](https://answers.netlify.com/t/add-automated-kill-switch-or-rate-limiting-to-prevent-excess-billing-from-ddos-attacks/113359) [2](https://answers.netlify.com/t/netlify-billing-horror-story/113392)

#### Unauthenticated maps, geocoding or search proxies
A server proxy to Google Maps, Mapbox, Algolia or a scraping API with no auth lets others use your quota.

- **Rule:** OWASP API4:2023
- **Applies to:** apps with location/search features
- **Cost:** unsourced
- **How to catch it:** code: routes that forward to maps/geocode/places/search hosts without session check (flag for review)
- **Status:** new
- **Sources:** [1](https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/)

#### GraphQL with no depth or cost limit
Nested queries make one request cost thousands of database reads.

- **Rule:** OWASP API4:2023
- **Applies to:** GraphQL APIs
- **Cost:** unsourced
- **How to catch it:** code: Apollo/Yoga/Mercurius server without depth-limit or cost-analysis plugin; introspection enabled in production (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html)

#### Regex that can hang the server (ReDoS)
A regex with nested quantifiers on user input pins the CPU, taking the app down and raising compute bills.

- **Rule:** OWASP A10:2025; CWE-1333
- **Applies to:** everyone
- **Cost:** unsourced
- **How to catch it:** code: safe-regex style analysis on regex literals applied to request data (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://owasp.org/www-community/attacks/Regular_expression_Denial_of_Service_-_ReDoS)

#### Free-tier and trial abuse
Unlimited sign-ups with disposable emails each get free credits on a paid backend.

- **Rule:** OWASP API6:2023
- **Applies to:** freemium AI and SaaS apps
- **Cost:** unsourced
- **How to catch it:** code: free credit grant on signup with no email verification, CAPTCHA or device/IP limit (flag for review)
- **Status:** new
- **Sources:** [1](https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/)

### Access control and API flaws

#### Auth checked only in the front end
Pages hide buttons or redirect when logged out, but the API routes behind them accept any caller.

- **Rule:** OWASP A01:2025; API5:2023 (BFLA)
- **Applies to:** apps with accounts
- **Cost:** Base44 (July 2025): platform-level auth bypass let anyone register into private apps with only a public app_id.
- **How to catch it:** code: API handlers (and Next.js server actions) with no session/JWT read while the matching page uses a client-side guard; middleware matcher that excludes `/api` (flag for review)
- **Status:** new
- **Sources:** [1](https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/) [2](https://wiz.io/blog/critical-vulnerability-base44)

#### IDOR on API routes (object id from request, no owner check)
`/api/orders/[id]` loads the record by id without checking it belongs to the caller.

- **Rule:** OWASP A01:2025; API1:2023
- **Applies to:** apps with per-user data
- **Cost:** unsourced
- **How to catch it:** code: handlers that query by `params.id`/`req.query.id` and never compare to the session user id, especially when the DB client uses a service/admin key (flag for review)
- **Status:** new
- **Sources:** [1](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/)

#### Mass assignment (client can set role, price, plan, owner)
Handlers spread `req.body` into an update or insert, so a user sets `role: 'admin'`, `isPaid: true` or `credits: 1e6`.

- **Rule:** OWASP API3:2023 (BOPLA); A01:2025
- **Applies to:** apps with roles or paid plans
- **Cost:** EnrichLead paywall bypass (secondary source).
- **How to catch it:** code: `update(req.body)`, `{...body}` into ORM create/update, Supabase `.update(body)` on tables with role/plan/credit columns; client-writable RLS policies on those columns (flag for review)
- **Status:** new
- **Sources:** [1](https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/) [2](https://vibegraveyard.ai/story/enrichlead-vibe-coded-saas-shutdown/)

#### Paywall or plan enforced only in the client
Premium features unlock based on a client flag or localStorage, so anyone can flip it.

- **Rule:** OWASP A01:2025, A06:2025
- **Applies to:** freemium apps
- **Cost:** see EnrichLead above
- **How to catch it:** code: `isPro`/`plan`/`subscription` checks only in client components with no server-side check on the matching route (flag for review)
- **Status:** new
- **Sources:** [1](https://owasp.org/Top10/2025/0x00_2025-Introduction/)

#### Excessive data in API responses
Endpoints return whole user rows (password hash, email, phone, tokens) and the front end hides them.

- **Rule:** OWASP API3:2023; A01:2025
- **Applies to:** apps with APIs
- **Cost:** unsourced
- **How to catch it:** live-site: JSON responses seen during page load containing keys like `password`, `hash`, `token`, `email` of other users; code: `select('*')` returned straight to client (flag for review)
- **Status:** new
- **Sources:** [1](https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/)

#### Admin routes or panels unprotected
`/admin`, `/dashboard/admin`, `/api/admin/*` with no role check, or an admin panel (Strapi, Directus, phpMyAdmin, Adminer, Django admin) open to the internet with defaults.

- **Rule:** OWASP A01:2025; API5:2023
- **Applies to:** everyone
- **Cost:** unsourced
- **How to catch it:** code: admin routes without a role check; live-site: one GET to well-known admin paths, report only a 200 with a login page or panel (no login attempts) (flag for review)
- **Status:** new
- **Sources:** [1](https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/)

#### Old or shadow API versions and staging hosts left online
`/api/v1` without the fixes of v2, or `staging.`/`dev.` hosts with debug and real data.

- **Rule:** OWASP API9:2023 (Improper Inventory Management)
- **Applies to:** apps with APIs
- **Cost:** unsourced
- **How to catch it:** live-site: certificate transparency names for the domain (crt.sh) showing dev/staging/test hosts that resolve publicly; code: multiple API version folders (flag for review)
- **Status:** new
- **Sources:** [1](https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/)

#### Open API docs (Swagger/OpenAPI, GraphQL introspection) in production
Public docs map every endpoint for attackers, including internal ones.

- **Rule:** OWASP API9:2023, A02:2025
- **Applies to:** apps with APIs
- **Cost:** unsourced
- **How to catch it:** live-site: GET `/swagger`, `/api-docs`, `/openapi.json`, `/docs`; code: swagger-ui mounted without env guard, `introspection: true` (flag for review)
- **Status:** new
- **Sources:** [1](https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/)

#### Trusting third-party API responses
Data from a partner API or webhook is used without validation and flows into SQL, HTML or redirects.

- **Rule:** OWASP API10:2023 (Unsafe Consumption of APIs)
- **Applies to:** apps with integrations
- **Cost:** unsourced
- **How to catch it:** code: fetch results passed into raw SQL, `dangerouslySetInnerHTML`, or redirects without schema validation (flag for review)
- **Status:** new
- **Sources:** [1](https://owasp.org/API-Security/editions/2023/en/0xaa-unsafe-consumption-of-apis/)

#### Predictable ids and enumerable resources
Sequential integer ids for users, invoices or files make scraping trivial when combined with any access gap.

- **Rule:** OWASP API1:2023
- **Applies to:** apps with APIs
- **Cost:** unsourced
- **How to catch it:** code: `serial`/`autoincrement` primary keys on user-facing tables exposed in URLs (flag for review)
- **Status:** new
- **Sources:** [1](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/)

### Authentication, sessions and accounts

#### No rate limit on login, signup, password reset or OTP
Unlimited attempts allow credential stuffing, OTP guessing and SMS/email cost abuse.

- **Rule:** OWASP A07:2025; API2:2023; ICO 23andMe penalty
- **Applies to:** apps with accounts
- **Cost:** 23andMe fined GBP 2.31m by ICO for credential-stuffing failures.
- **How to catch it:** code: custom auth routes with no rate limiter or lockout; hosted auth (Supabase, Firebase, Clerk, Auth0) noted as provider-limited, with a manual item to confirm limits (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html) [2](https://ico.org.uk/about-the-ico/media-centre/news-and-blogs/2025/06/23andme-fined-for-failing-to-protect-uk-users-genetic-data)

#### Rate limit keyed on X-Forwarded-For
Rate limits or IP allow-lists that trust a client-set header can be bypassed by changing it each request.

- **Rule:** OWASP A07:2025; API4:2023
- **Applies to:** apps with rate limits
- **Cost:** unsourced
- **How to catch it:** code: limiter key or IP check reading `x-forwarded-for` directly; Express `trust proxy` set to `true` (reliable)
- **Status:** on the roadmap
- **Sources:** [1](https://expressjs.com/en/guide/behind-proxies.html)

#### Weak password storage
Passwords stored plain, base64, MD5, SHA-1/256 unsalted, instead of bcrypt/scrypt/argon2.

- **Rule:** OWASP A04:2025, A07:2025; NIST SP 800-63B s.3.1.1.2
- **Applies to:** apps with their own login
- **Cost:** Firebase 2024 scan: about 19m plaintext passwords exposed.
- **How to catch it:** code: password fields written without a known KDF; `createHash('md5'|'sha1'|'sha256')` near `password` (reliable)
- **Status:** new
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) [2](https://www.malwarebytes.com/blog/news/2024/03/19-million-plaintext-passwords-exposed-by-incorrectly-configured-firebase-instances)

#### bcrypt with input over 72 bytes
bcrypt ignores bytes after 72, so pre-concatenated values (user id + password, long passphrases) collide.

- **Rule:** OWASP A04:2025
- **Applies to:** apps using bcrypt
- **Cost:** unsourced
- **How to catch it:** code: bcrypt hashing of concatenated strings or without length cap (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#bcrypt)

#### Weak password policy
No minimum length, or no breached-password check, so stuffed credentials work.

- **Rule:** NIST SP 800-63B s.3.1.1.2; OWASP A07:2025
- **Applies to:** apps with passwords
- **Cost:** unsourced
- **How to catch it:** code: password validation min length under 8; no HaveIBeenPwned/leaked-password option (Supabase has a toggle) (flag for review)
- **Status:** new
- **Sources:** [1](https://pages.nist.gov/800-63-4/sp800-63b.html)

#### No MFA option for users or admins
Account takeover is one password away; FTC now names missing MFA as unreasonable security.

- **Rule:** FTC GoDaddy order (2025); OWASP A07:2025
- **Applies to:** apps holding money, health, or sensitive data; all admin consoles
- **Cost:** GoDaddy order requires MFA and biennial outside assessments.
- **How to catch it:** code: no TOTP/WebAuthn/passkey library or provider MFA setting; manual: MFA on your own cloud, registrar, GitHub and payment accounts (flag for review)
- **Status:** new
- **Sources:** [1](https://www.ftc.gov/news-events/news/press-releases/2025/01/ftc-takes-action-against-godaddy-alleged-lax-data-security-its-website-hosting-services) [2](https://www.ftc.gov/news-events/news/press-releases/2025/01/ftc-takes-action-against-godaddy-alleged-lax-data-security-its-website-hosting-services)

#### Reusable or non-expiring 2FA and OTP codes
Codes not invalidated after use or with long lifetimes can be replayed or guessed.

- **Rule:** OWASP A07:2025
- **Applies to:** apps with OTP
- **Cost:** unsourced
- **How to catch it:** code: OTP verify paths that do not delete/mark the code used; expiry over 10 minutes; codes shorter than 6 digits (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html)

#### Insecure password reset flow
Reset links built from the `Host` header, tokens that never expire, tokens reused, or reset that reveals whether an email exists.

- **Rule:** OWASP A07:2025; CWE-640
- **Applies to:** apps with own auth
- **Cost:** unsourced
- **How to catch it:** code: reset URL built from `req.headers.host`; reset tokens without expiry; different responses for known and unknown emails (flag for review)
- **Status:** new
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)

#### JWT verified without a fixed algorithm, or decoded without verifying
`jwt.decode` used for auth, or `verify` without an `algorithms` list, accepts forged tokens.

- **Rule:** OWASP A07:2025, A04:2025
- **Applies to:** apps using JWT
- **Cost:** unsourced
- **How to catch it:** code: `jwt.decode(` result used for identity; `jwt.verify(` without `algorithms`; `none` allowed (reliable)
- **Status:** on the roadmap
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html)

#### Hardcoded or weak JWT and session secrets
`secret`, `changeme`, or a short literal as `JWT_SECRET`/`NEXTAUTH_SECRET` lets anyone mint sessions.

- **Rule:** OWASP A04:2025, A07:2025
- **Applies to:** apps with sessions
- **Cost:** unsourced
- **How to catch it:** code: literal secrets passed to jwt/session libraries, or under 32 chars, or copied from docs examples (reliable)
- **Status:** new
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)

#### Session cookie flags missing
Session cookies without `Secure`, `HttpOnly` and `SameSite` can be stolen by script or sent cross-site.

- **Rule:** OWASP A07:2025; A02:2025
- **Applies to:** sites with logins
- **Cost:** unsourced
- **How to catch it:** live-site: Set-Cookie headers for cookies named like session/sid/auth/token lacking flags; code: cookie options in session config (reliable)
- **Status:** new
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#cookies)

#### Auth tokens kept in localStorage
Any XSS can read long-lived tokens from localStorage.

- **Rule:** OWASP A07:2025
- **Applies to:** SPAs with auth
- **Cost:** unsourced
- **How to catch it:** code: `localStorage.setItem` with token/jwt/session keys (flag for review)
- **Status:** new
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html#local-storage)

#### Sessions never expire or survive logout and password change
Stolen sessions stay valid forever.

- **Rule:** OWASP A07:2025
- **Applies to:** apps with sessions
- **Cost:** unsourced
- **How to catch it:** code: JWT without `exp` or with very long `expiresIn`; no revocation on password change (flag for review)
- **Status:** new
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)

#### OAuth account linking by email (nOAuth)
Matching social logins to accounts by email, not the provider's stable subject id, lets an attacker who controls that email at another provider take over.

- **Rule:** OWASP A07:2025
- **Applies to:** apps with social login
- **Cost:** unsourced
- **How to catch it:** code: OAuth callback looking up users by `email` claim; `allowDangerousEmailAccountLinking: true` (Auth.js) (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://authjs.dev/reference/core/providers#allowdangerousemailaccountlinking)

#### Usernames compared without Unicode normalization
Look-alike or differently encoded usernames collide, enabling account takeover through reset or impersonation.

- **Rule:** OWASP A07:2025
- **Applies to:** apps with usernames
- **Cost:** unsourced
- **How to catch it:** code: username uniqueness/lookup without `.normalize('NFKC')` and case folding (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html)

#### Account recovery weaker than login
Recovery by SMS or support chat bypasses MFA; SIM swap takes the account.

- **Rule:** OWASP A07:2025; FTC GoDaddy order requires a non-phone MFA option
- **Applies to:** apps with MFA
- **Cost:** unsourced
- **How to catch it:** manual: "Can a user who lost MFA recover without proving identity beyond an SMS?"; code: recovery paths that disable MFA after only email/SMS (check by hand)
- **Status:** new
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html#resetting-mfa)

#### User enumeration in login and signup responses
Different messages for "no such user" and "wrong password" feed credential stuffing.

- **Rule:** OWASP A07:2025
- **Applies to:** apps with own auth
- **Cost:** unsourced
- **How to catch it:** code: distinct error strings per branch in login/reset handlers (flag for review)
- **Status:** new
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#authentication-and-error-messages)

#### Secrets compared with `===`
Non-constant-time comparison of tokens, HMACs or API keys leaks them by timing.

- **Rule:** OWASP A04:2025
- **Applies to:** apps verifying secrets
- **Cost:** unsourced
- **How to catch it:** code: `===`/`==` between a header/body value and a secret/signature variable; no `timingSafeEqual` (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://nodejs.org/api/crypto.html#cryptotimingsafeequala-b)

#### `Math.random()` for tokens, codes or passwords
Predictable values for reset tokens, OTPs or invite codes.

- **Rule:** OWASP A04:2025; CWE-338
- **Applies to:** everyone
- **Cost:** unsourced
- **How to catch it:** code: `Math.random` in functions or variables named token/code/otp/secret/password/invite (reliable)
- **Status:** on the roadmap
- **Sources:** [1](https://cwe.mitre.org/data/definitions/338.html)

### Injection and web-client flaws

#### SQL or NoSQL injection
User input concatenated into SQL or Mongo queries.

- **Rule:** OWASP A05:2025
- **Applies to:** apps with databases
- **Cost:** unsourced
- **How to catch it:** code: template strings into `query(`, `$queryRawUnsafe`, `sequelize.query`, `knex.raw`, Supabase `.rpc` building SQL; Mongo queries built from `req.body` objects (`$where`, operator injection) (reliable)
- **Status:** new
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)

#### Cross-site scripting through raw HTML sinks
User content rendered with `dangerouslySetInnerHTML`, `v-html`, `innerHTML` or Markdown with HTML enabled.

- **Rule:** OWASP A05:2025
- **Applies to:** sites showing user content
- **Cost:** unsourced
- **How to catch it:** code: those sinks fed by non-constant values without DOMPurify or similar (flag for review)
- **Status:** new
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)

#### `eval`, `new Function` or template injection with user input
User input reaching an evaluator or server-side template compile runs code on your server.

- **Rule:** OWASP A05:2025
- **Applies to:** everyone
- **Cost:** unsourced
- **How to catch it:** code: `eval`, `new Function`, `vm.run*`, `ejs.render`/`handlebars.compile`/`nunjucks.renderString` with request data (reliable)
- **Status:** on the roadmap
- **Sources:** [1](https://owasp.org/Top10/2025/0x00_2025-Introduction/)

#### Command injection
Request data passed to `exec`, `spawn` with `shell: true`, or Python `subprocess(..., shell=True)`.

- **Rule:** OWASP A05:2025
- **Applies to:** apps that shell out (image, PDF, video tools)
- **Cost:** unsourced
- **How to catch it:** code: those calls with interpolated variables (reliable)
- **Status:** new
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html)

#### Path traversal in file reads and downloads
`fs.readFile(path.join(dir, req.query.file))` serves any file, including `.env`.

- **Rule:** OWASP A01:2025
- **Applies to:** apps that serve files
- **Cost:** unsourced
- **How to catch it:** code: fs calls with request-derived paths without normalization and prefix check (flag for review)
- **Status:** new
- **Sources:** [1](https://owasp.org/www-community/attacks/Path_Traversal)

#### Prototype pollution through deep merge
Deep-merging request bodies lets `__proto__` keys change app-wide behavior.

- **Rule:** OWASP A05:2025, A08:2025
- **Applies to:** Node apps
- **Cost:** unsourced
- **How to catch it:** code: `merge`/`defaultsDeep`/`extend(true,` with request bodies; vulnerable lodash versions (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/Prototype_Pollution_Prevention_Cheat_Sheet.html)

#### XML parsers with external entities on (XXE)
Parsing uploaded XML, SVG, DOCX or SAML with entities enabled reads server files or makes internal requests.

- **Rule:** OWASP A02:2025, A05:2025
- **Applies to:** apps parsing XML
- **Cost:** unsourced
- **How to catch it:** code: libxmljs `noent: true`, Python `lxml` without `resolve_entities=False`, Java parsers without disallow-doctype (reliable)
- **Status:** on the roadmap
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html)

#### Open redirect
`?next=` or `?redirect=` sent straight to `res.redirect`, used for phishing and OAuth token theft.

- **Rule:** OWASP A01:2025; CWE-601
- **Applies to:** apps with login redirects
- **Cost:** unsourced
- **How to catch it:** code: redirects to request-supplied URLs without allow-list (flag for review)
- **Status:** new
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html)

#### CSRF on cookie-authenticated state changes
Cookie sessions without SameSite or CSRF tokens let other sites trigger actions.

- **Rule:** OWASP A01:2025; CWE-352
- **Applies to:** cookie-auth apps
- **Cost:** unsourced
- **How to catch it:** code: POST/PUT/DELETE handlers on cookie auth with `SameSite=None` or no CSRF middleware; GET routes that change state (flag for review)
- **Status:** new
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)

#### CORS misconfiguration
Reflecting any `Origin` with `Access-Control-Allow-Credentials: true`, or `*` on authenticated APIs, lets any site read user data.

- **Rule:** OWASP A02:2025; API8:2023
- **Applies to:** apps with APIs
- **Cost:** unsourced
- **How to catch it:** code: `cors({ origin: true, credentials: true })`, `origin: '*'` on auth routes, manual echo of `req.headers.origin`; live-site: ACAO header on responses already loaded (reliable)
- **Status:** new
- **Sources:** [1](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS)

#### WebSocket server with no Origin or auth check
Any site can open a socket as the user (cross-site WebSocket hijacking).

- **Rule:** OWASP A01:2025
- **Applies to:** realtime apps
- **Cost:** unsourced
- **How to catch it:** code: `ws`/socket.io servers without `verifyClient`/origin check or auth on connect (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html)

#### Content-Security-Policy missing or weak
Without CSP, any injected or compromised script runs freely; `unsafe-inline`/`*` give little protection.

- **Rule:** OWASP A02:2025, A05:2025
- **Applies to:** all sites
- **Cost:** unsourced
- **How to catch it:** live-site: response header (reliable)
- **Status:** already checked
- **Sources:** [1](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP)

#### Clickjacking protection missing
Site can be framed to trick clicks.

- **Rule:** OWASP A02:2025
- **Applies to:** all sites
- **Cost:** unsourced
- **How to catch it:** live-site: `frame-ancestors` or `X-Frame-Options` (reliable)
- **Status:** already checked
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html)

#### Referrer leaks tokens in URLs
Reset tokens or session ids in query strings leak to third-party scripts via Referer and analytics.

- **Rule:** OWASP A02:2025; CWE-598
- **Applies to:** apps with emailed links
- **Cost:** unsourced
- **How to catch it:** live-site: missing or permissive `Referrer-Policy`; code: tokens placed in query strings on pages that load third-party scripts (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Referrer-Policy)

### SSRF, uploads and webhooks

#### SSRF in URL-fetch features
"Import from URL", link previews, webhooks-out or AI browse tools fetch any URL, including cloud metadata (169.254.169.254) and internal services.

- **Rule:** OWASP A01:2025 (SSRF merged); API7:2023
- **Applies to:** apps that fetch user-supplied URLs
- **Cost:** unsourced (Capital One 2019 is the classic SSRF breach; USD 80m OCC penalty,
- **How to catch it:** code: `fetch`/`axios`/`got`/`requests.get` on request-derived URLs without a private-range block and DNS-rebinding-safe resolver (flag for review)
- **Status:** new
- **Sources:** [1](https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/) [2](https://www.occ.gov/news-issuances/news-releases/2020/nr-occ-2020-101.html)

#### Upload type checked only by extension or client
Files accepted by name or browser-reported MIME; HTML or scripts get served from your domain.

- **Rule:** OWASP A06:2025; CWE-434
- **Applies to:** apps with uploads
- **Cost:** unsourced
- **How to catch it:** code: upload handlers with no server-side magic-byte check; `accept=` only in HTML (flag for review)
- **Status:** new
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)

#### SVG and HTML uploads served inline from your origin
An uploaded SVG with script runs as your site (stored XSS) when served with `image/svg+xml` from the main domain.

- **Rule:** OWASP A05:2025
- **Applies to:** apps accepting avatars and images
- **Cost:** unsourced
- **How to catch it:** code: allowed types include `image/svg+xml` or `.svg` with no sanitizer and files served from the app origin without `Content-Disposition: attachment` or a separate domain (flag for review)
- **Status:** new
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)

#### Public cloud buckets (S3, GCS, R2, Azure Blob)
Bucket policy or ACL allows public list or read of private files.

- **Rule:** OWASP A01:2025, A02:2025
- **Applies to:** apps with file storage
- **Cost:** Unit 42 extortion campaign stole data from cloud storage via leaked keys and held it for ransom (2024).
- **How to catch it:** code: IaC/bucket policies with `Principal: "*"`, `public-read` ACL, `allUsers`; live-site: bucket URLs loaded by the page that return an XML listing on the bucket root (single GET) (reliable)
- **Status:** on the roadmap
- **Sources:** [1](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html) [2](https://unit42.paloaltonetworks.com/large-scale-cloud-extortion-operation/)

#### Presigned URLs with long expiry or no content-type pinning
Upload URLs valid for days, or that accept any type and size, get reused for hosting malware on your bill.

- **Rule:** OWASP A01:2025; API4:2023
- **Applies to:** apps using presigned uploads
- **Cost:** unsourced
- **How to catch it:** code: `expiresIn` over 1 hour on presign; no `Content-Type`/size conditions (flag for review)
- **Status:** new
- **Sources:** [1](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-presigned-url.html)

#### Malware in user uploads shared to other users
Files uploaded by one user and downloaded by others are not scanned.

- **Rule:** OWASP A06:2025
- **Applies to:** file-sharing features
- **Cost:** unsourced
- **How to catch it:** code: no scanning step (ClamAV, provider malware scan) between upload and share (flag for review)
- **Status:** new
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)

#### Stripe (or other) webhook signature not verified
The webhook route trusts the JSON body, so anyone can post a fake `checkout.session.completed` and unlock paid features.

- **Rule:** OWASP A08:2025; API10:2023
- **Applies to:** apps taking payments or receiving webhooks (Stripe, Paddle, Lemon Squeezy, RevenueCat, Clerk, GitHub, Twilio)
- **Cost:** unsourced
- **How to catch it:** code: webhook routes that parse JSON without `stripe.webhooks.constructEvent`/`constructEventAsync` or the provider's verify function; body parsed as JSON before verification (breaks raw-body check) (reliable)
- **Status:** new
- **Sources:** [1](https://docs.stripe.com/webhooks#verify-events)

#### Webhook handler not idempotent
Providers retry; handlers that grant credits or send goods on every delivery double-credit.

- **Rule:** OWASP A06:2025
- **Applies to:** payment and fulfilment webhooks
- **Cost:** unsourced
- **How to catch it:** code: webhook handlers that insert/credit without checking a stored event id (flag for review)
- **Status:** new
- **Sources:** [1](https://docs.stripe.com/webhooks#handle-duplicate-events)

### Payments and business logic

#### Trusting client-sent prices or amounts
Checkout creates a charge from `req.body.amount` or `price`, so a buyer pays one cent.

- **Rule:** OWASP A06:2025; API6:2023
- **Applies to:** anything that sells
- **Cost:** unsourced
- **How to catch it:** code: `paymentIntents.create({ amount: req.body... })`, `price_data.unit_amount` from client input, line items built from client prices (reliable)
- **Status:** new
- **Sources:** [1](https://docs.stripe.com/payments/accept-a-payment)

#### Fulfilment on the success page instead of the webhook
Granting access when the browser reaches `/success?session_id=` lets people skip payment or reuse links.

- **Rule:** OWASP A06:2025
- **Applies to:** Stripe Checkout users
- **Cost:** unsourced
- **How to catch it:** code: plan/credit writes in success-page handlers without retrieving and checking the session `payment_status` (flag for review)
- **Status:** new
- **Sources:** [1](https://docs.stripe.com/checkout/fulfillment)

#### Missing idempotency keys on charges and payouts
Network retries or double clicks create duplicate charges, leading to refunds and disputes.

- **Rule:** OWASP A06:2025
- **Applies to:** apps creating charges server-side
- **Cost:** unsourced
- **How to catch it:** code: Stripe create calls without `idempotencyKey` (flag for review)
- **Status:** new
- **Sources:** [1](https://docs.stripe.com/api/idempotent_requests)

#### Card testing through unprotected checkout or "add card" forms
Bots validate stolen cards through your form; you pay fees, disputes and may be placed in card-network monitoring.

- **Rule:** card network monitoring programs; OWASP API6:2023
- **Applies to:** anyone taking cards with a custom form
- **Cost:** Stripe says small merchants can go bankrupt from card testing in a few hours.
- **How to catch it:** code: custom PaymentIntent/SetupIntent routes with no auth, CAPTCHA or rate limit; live-site: custom card form with no CAPTCHA and not Stripe Checkout/Payment Links (flag for review)
- **Status:** new
- **Sources:** [1](https://docs.stripe.com/disputes/prevention/card-testing) [2](https://stripe.com/newsroom/news/card-testing-surge)

#### Race conditions on credits, coupons and balances
Read-then-write balance updates let parallel requests spend credits or a coupon many times.

- **Rule:** OWASP A06:2025; CWE-362
- **Applies to:** apps with credits, wallets, coupons, invite rewards
- **Cost:** unsourced
- **How to catch it:** code: select-then-update of balance/credits without a transaction, row lock or atomic decrement (flag for review)
- **Status:** new
- **Sources:** [1](https://cwe.mitre.org/data/definitions/362.html)

#### Coupon and referral abuse
Coupons without usage caps, referral rewards without fraud checks.

- **Rule:** OWASP API6:2023
- **Applies to:** apps with promotions
- **Cost:** unsourced
- **How to catch it:** code: coupon creation without `max_redemptions`; referral credit on signup before payment (flag for review)
- **Status:** new
- **Sources:** [1](https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/)

#### Payment page scripts unmanaged (PCI DSS 4.0)
Third-party scripts on pages that host or embed card entry can skim cards (Magecart); PCI DSS 4.0 requires an inventory and tamper detection for payment-page scripts, and SAQ A merchants must confirm their site is not susceptible to script attacks.

- **Rule:** PCI DSS v4.0.1 Req. 6.4.3, 11.6.1; SAQ A eligibility
- **Applies to:** sites with checkout pages
- **Cost:** unsourced (card-brand fines are contractual and not published)
- **How to catch it:** live-site: count third-party scripts on pages containing card iframes or checkout; manual: "Have you completed the SAQ your processor asks for?" (flag for review)
- **Status:** new
- **Sources:** [1](https://blog.pcisecuritystandards.org/faq-clarifies-new-saq-a-eligibility-criteria-for-e-commerce-merchants)

#### In-app purchase receipts trusted on the client
Mobile apps unlock content without server-side receipt validation, so jailbroken devices get it free.

- **Rule:** OWASP M3:2024, M7:2024
- **Applies to:** apps with IAP
- **Cost:** unsourced
- **How to catch it:** code: purchase flows with no server validation call or RevenueCat/App Store Server API (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/documentation/appstoreserverapi)

### Supply chain and dependencies

#### Known vulnerable dependency versions
Lockfile pins a version with a published CVE (Next.js middleware bypass CVE-2025-29927 is a recent example).

- **Rule:** OWASP A03:2025
- **Applies to:** everyone
- **Cost:** unsourced
- **How to catch it:** code: OSV-Scanner over lockfiles (npm, pnpm, yarn, pip, Pub, Gradle, CocoaPods, SPM) (reliable)
- **Status:** on the roadmap
- **Sources:** [1](https://nvd.nist.gov/vuln/detail/CVE-2025-29927)

#### Packages compromised by a worm or hijack
Installing a trojaned version steals developer and CI secrets on install.

- **Rule:** OWASP A03:2025
- **Applies to:** everyone using npm/PyPI
- **Cost:** Shai-Hulud worm: over 500 npm packages (Sept 2025), 600 to 800 packages and 25,000 repos in the November wave.
- **How to catch it:** code: OSV malicious-package advisories (MAL- ids) against lockfile versions (reliable)
- **Status:** on the roadmap
- **Sources:** [1](https://osv.dev/list?ecosystem=npm&q=MAL-) [2](https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem)

#### Typosquatted or slopsquatted package names
A dependency name one letter off a popular package, or a name an AI assistant invented that an attacker registered.

- **Rule:** OWASP A03:2025; LLM09:2025 (package hallucination)
- **Applies to:** everyone, especially AI-generated code
- **Cost:** unsourced
- **How to catch it:** code: dependency names within edit distance 1-2 of top packages; packages under 30 days old or with very low downloads (needs registry metadata lookup) (flag for review)
- **Status:** new
- **Sources:** [1](https://genai.owasp.org/llmrisk/llm092025-misinformation/)

#### Dependencies with install scripts
`preinstall`/`postinstall` scripts run arbitrary code on every developer and CI machine.

- **Rule:** OWASP A03:2025
- **Applies to:** npm users
- **Cost:** see Shai-Hulud above
- **How to catch it:** code: lockfile `hasInstallScript: true` entries; note if `ignore-scripts` or pnpm `onlyBuiltDependencies` is set (flag for review)
- **Status:** new
- **Sources:** [1](https://kb.cert.org/vuls/id/534320)

#### Lockfile missing or not committed
Every install pulls new versions, including a freshly hijacked one.

- **Rule:** OWASP A03:2025, A08:2025
- **Applies to:** everyone
- **Cost:** unsourced
- **How to catch it:** code: package.json without lockfile; CI using `npm install` instead of `npm ci` (reliable)
- **Status:** new
- **Sources:** [1](https://docs.npmjs.com/cli/v10/commands/npm-ci)

#### Abandoned or deprecated packages
Unmaintained dependencies never get fixes and are prime takeover targets.

- **Rule:** OWASP A03:2025
- **Applies to:** everyone
- **Cost:** unsourced
- **How to catch it:** code: npm `deprecated` field in lockfile; last publish over 2 years (registry metadata) (flag for review)
- **Status:** new
- **Sources:** [1](https://owasp.org/Top10/2025/0x00_2025-Introduction/)

#### Third-party scripts from CDNs without SRI, or from risky domains
A script loaded from a CDN you do not control can be swapped for malware.

- **Rule:** OWASP A08:2025, A03:2025
- **Applies to:** all sites
- **Cost:** polyfill.io (June 2024): domain changed hands and injected malicious redirects into more than 100,000 sites.
- **How to catch it:** live-site: `<script src>` on third-party hosts with a fixed version path and no `integrity`; flag known-bad domains (polyfill.io, bootcss, bootcdn, staticfile) as fail (reliable)
- **Status:** new
- **Sources:** [1](https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity) [2](https://www.bleepingcomputer.com/news/security/polyfillio-javascript-supply-chain-attack-impacts-over-100K-sites/)

#### Outdated front-end libraries visible on the live site
Old jQuery, Bootstrap, Angular.js or WordPress plugin versions with known XSS.

- **Rule:** OWASP A03:2025
- **Applies to:** all sites
- **Cost:** unsourced
- **How to catch it:** live-site: version strings in script URLs and banners, matched to OSV/retire.js data (flag for review)
- **Status:** new
- **Sources:** [1](https://retirejs.github.io/retire.js/)

#### CMS core and plugins out of date (WordPress, etc.)
Most WordPress compromises come through outdated plugins.

- **Rule:** OWASP A03:2025
- **Applies to:** WordPress and similar sites
- **Cost:** unsourced
- **How to catch it:** live-site: `meta generator`, `/wp-content/plugins/<name>/` paths with `ver=` query, `readme.txt` version (single GET) (flag for review)
- **Status:** new
- **Sources:** [1](https://wordpress.org/documentation/article/hardening-wordpress/)

#### AI model, plugin and MCP server supply chain
Pulling models, LangChain tools or MCP servers from unvetted sources runs untrusted code with your keys.

- **Rule:** OWASP LLM03:2025
- **Applies to:** AI apps
- **Cost:** unsourced
- **How to catch it:** code: `trust_remote_code=True`, pickle model loads, MCP server configs pointing at unpinned `npx` packages (flag for review)
- **Status:** new
- **Sources:** [1](https://genai.owasp.org/llmrisk/llm032025-supply-chain/)

### Live-site exposure (passive, single requests)

#### Public `.env` file
`/.env` served as a static file gives away every key.

- **Rule:** OWASP A02:2025
- **Applies to:** all sites
- **Cost:** Unit 42: campaign scanned 230m targets, harvested keys from 110,000 domains' `.env` files and extorted victims (2024).
- **How to catch it:** live-site: one GET each to `/.env`, `/.env.local`, `/.env.production`; fail only if body looks like `KEY=value` lines (not an HTML 200 fallback) (reliable)
- **Status:** new
- **Sources:** [1](https://unit42.paloaltonetworks.com/large-scale-cloud-extortion-operation/) [2](https://unit42.paloaltonetworks.com/large-scale-cloud-extortion-operation/)

#### Public `.git` directory
`/.git/` lets anyone rebuild the source and history, including deleted secrets.

- **Rule:** OWASP A02:2025
- **Applies to:** self-hosted sites
- **Cost:** 4,500 of the top 1m sites exposed `.git` (Truffle); EMERALDWHALE stole 15,000+ cloud credentials via exposed git config (Sysdig, 2024).  ,
- **How to catch it:** live-site: GET `/.git/HEAD`; fail if body starts `ref: refs/` (reliable)
- **Status:** new
- **Sources:** [1](https://intruder.io/research/api-keys-bank-details-disciplinary-files-what-28-000-exposed-git-repos-gave-up) [2](https://trufflesecurity.com/blog/4500-of-the-top-1-million-websites-leaked-source-code-secrets) [3](https://sysdig.com/blog/emeraldwhale/)

#### Public source maps
`.map` files reveal full original source, comments, internal endpoints and sometimes keys.

- **Rule:** OWASP A02:2025
- **Applies to:** sites with bundled JS; published npm packages
- **Cost:** Claude Code's full source exposed via a shipped source map (March 2026).
- **How to catch it:** live-site: `sourceMappingURL` comment in loaded scripts and the `.map` URL returns JSON; code: `productionBrowserSourceMaps: true`, Vite `build.sourcemap: true`, `.map` in npm `files` (reliable)
- **Status:** new
- **Sources:** [1](https://developer.mozilla.org/en-US/docs/Glossary/Source_map) [2](https://infoq.com/news/2026/04/claude-code-source-leak)

#### Backup, dump and archive files at public paths
`backup.zip`, `db.sql`, `site.tar.gz`, `wp-config.php.bak` left in the web root.

- **Rule:** OWASP A02:2025
- **Applies to:** self-hosted sites
- **Cost:** unsourced
- **How to catch it:** live-site: small fixed list of GETs (HEAD where possible); fail only on non-HTML content types with plausible size (reliable)
- **Status:** new
- **Sources:** [1](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information)

#### Directory listing enabled
Folder indexes list every file, including uploads and backups.

- **Rule:** OWASP A02:2025
- **Applies to:** self-hosted sites
- **Cost:** unsourced
- **How to catch it:** live-site: "Index of /" title on asset folders already referenced by the page (reliable)
- **Status:** new
- **Sources:** [1](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/)

#### Debug mode or dev server in production
Django DEBUG, Laravel debug/Ignition, Flask debugger, Rails dev pages or Next.js dev server expose source, env and sometimes a console.

- **Rule:** OWASP A02:2025, A10:2025
- **Applies to:** all sites
- **Cost:** unsourced
- **How to catch it:** live-site: tell-tale debug pages or `__nextjs_original-stack-frame`, `X-Debug-Token`, Werkzeug, Whoops markers on the pages already loaded (including the site's own 404); code: `DEBUG = True`, `APP_DEBUG=true` in production config (reliable)
- **Status:** new
- **Sources:** [1](https://owasp.org/Top10/2025/0x00_2025-Introduction/)

#### Verbose errors and stack traces shown to users
Error responses include stack traces, SQL, file paths or env values.

- **Rule:** OWASP A10:2025 (Mishandling of Exceptional Conditions); A02:2025
- **Applies to:** everyone
- **Cost:** unsourced
- **How to catch it:** code: error handlers returning `err.stack`/`err.message` to clients; live-site: stack-trace patterns in any loaded response (flag for review)
- **Status:** new
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html)

#### Fail-open error handling
Auth or payment checks that `catch` and continue, granting access when the provider is down.

- **Rule:** OWASP A10:2025
- **Applies to:** everyone
- **Cost:** unsourced
- **How to catch it:** code: try/catch around auth/permission/payment verification where the catch path returns success or `next()` (flag for review)
- **Status:** new
- **Sources:** [1](https://owasp.org/Top10/2025/0x00_2025-Introduction/)

#### Exposed monitoring and infrastructure endpoints
`/actuator`, `/server-status`, `/metrics`, `/phpinfo.php`, `/graphql` playground, Firebase/Supabase studio or Elasticsearch/Kibana open.

- **Rule:** OWASP A02:2025
- **Applies to:** self-hosted sites
- **Cost:** unsourced
- **How to catch it:** live-site: short fixed list of GETs, report only recognisable bodies (reliable)
- **Status:** new
- **Sources:** [1](https://owasp.org/www-project-web-security-testing-guide/latest/)

#### HTTPS and HSTS
Plain HTTP or no HSTS allows interception and downgrade.

- **Rule:** OWASP A04:2025; GDPR Art. 32
- **Applies to:** all sites
- **Cost:** unsourced
- **How to catch it:** live-site: final URL scheme; HSTS header (reliable)
- **Status:** already checked
- **Sources:** [1](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security)

#### HTTP not redirected, weak TLS or expiring certificate
`http://` serves content instead of redirecting; TLS 1.0/1.1 still on; certificate near expiry causes an outage.

- **Rule:** OWASP A04:2025; NIST SP 800-52r2
- **Applies to:** all sites
- **Cost:** unsourced
- **How to catch it:** live-site: request `http://` origin and check for redirect; read negotiated TLS version and cert expiry from the normal connection (reliable)
- **Status:** new
- **Sources:** [1](https://csrc.nist.gov/pubs/sp/800/52/r2/final)

#### Mixed content
HTTPS pages load scripts, forms or images over HTTP.

- **Rule:** OWASP A04:2025
- **Applies to:** all sites
- **Cost:** unsourced
- **How to catch it:** live-site: any `http://` subresource request or form action on an HTTPS page (reliable)
- **Status:** new
- **Sources:** [1](https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content)

#### Forms posting to third parties or over HTTP
Login or contact forms submit to plain HTTP or an unexpected host.

- **Rule:** OWASP A04:2025
- **Applies to:** all sites
- **Cost:** unsourced
- **How to catch it:** live-site: `form[action]` scheme and host (reliable)
- **Status:** new
- **Sources:** [1](https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content)

#### security.txt missing
Researchers who find a flaw have no way to tell you, so it goes public or to a buyer instead.

- **Rule:** RFC 9116
- **Applies to:** all sites
- **Cost:** unsourced
- **How to catch it:** live-site: GET `/.well-known/security.txt`, check `Contact` and `Expires` (reliable)
- **Status:** new
- **Sources:** [1](https://www.rfc-editor.org/rfc/rfc9116)

#### SPF, DKIM and DMARC missing for the sending domain
Anyone can send email as your domain (invoice fraud, phishing your users), and Gmail/Yahoo reject or spam your mail.

- **Rule:** Google and Yahoo bulk sender requirements (Feb 2024); RFC 7489
- **Applies to:** any domain that sends email
- **Cost:** unsourced (deliverability loss; BEC losses are large but not per small firm)
- **How to catch it:** live-site: DNS TXT for SPF and `_dmarc`; DKIM selectors for detected senders (google, s1/s2 for SendGrid, resend, mailgun); flag `p=none`, missing record, SPF `+all` (reliable)
- **Status:** new
- **Sources:** [1](https://support.google.com/a/answer/81126)

#### Dangling DNS and subdomain takeover
A CNAME points at a deleted Heroku, Vercel, Netlify, S3, Azure or GitHub Pages resource that someone else can claim and serve content from your subdomain.

- **Rule:** OWASP A02:2025
- **Applies to:** any domain with subdomains
- **Cost:** unsourced; over 8,000 dangling Azure resources found in Jan to Apr 2024 research.
- **How to catch it:** live-site: subdomains from certificate transparency, resolve CNAMEs, match target and the provider's documented "not found" fingerprint on one GET (flag for review)
- **Status:** new
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/Subdomain%5FTakeover%5FPrevention%5FCheat%5FSheet.html) [2](https://www.trendmicro.com/vinfo/gb/security/news/virtualization-and-cloud/its-by-design-the-use-after-free-of-azure-cloud)

#### Domain registrar lock and DNSSEC/CAA
Domain hijack through registrar account takeover; any CA can issue certificates for your domain.

- **Rule:** OWASP A02:2025
- **Applies to:** all domains
- **Cost:** unsourced
- **How to catch it:** live-site: WHOIS/RDAP status `clientTransferProhibited`; CAA record present; manual: registrar MFA (flag for review)
- **Status:** new
- **Sources:** [1](https://www.icann.org/resources/pages/epp-status-codes-2014-06-16-en)

#### Server version banners
`Server: Apache/2.4.29`, `X-Powered-By: PHP/7.2` tell attackers which CVEs to try and flag end-of-life stacks.

- **Rule:** OWASP A02:2025
- **Applies to:** self-hosted sites
- **Cost:** unsourced
- **How to catch it:** live-site: headers; match end-of-life versions (flag for review)
- **Status:** new
- **Sources:** [1](https://owasp.org/www-project-secure-headers/)

#### Robots.txt and sitemap revealing private paths
`Disallow: /admin-secret` or sitemaps listing staging or private pages.

- **Rule:** OWASP A02:2025
- **Applies to:** all sites
- **Cost:** unsourced
- **How to catch it:** live-site: read robots.txt and sitemap; flag admin/backup/staging/api paths (flag for review)
- **Status:** new
- **Sources:** [1](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/03-Review_Webserver_Metafiles_for_Information_Leakage)

#### Preview and staging deployments publicly reachable with production data
Vercel/Netlify preview URLs are public by default and often use production keys.

- **Rule:** OWASP API9:2023
- **Applies to:** sites on preview-deploy hosts
- **Cost:** unsourced
- **How to catch it:** code: same env values for preview and production in config; manual: "Is deployment protection on for previews?" (flag for review)
- **Status:** new
- **Sources:** [1](https://vercel.com/docs/deployment-protection)

### AI and LLM features (OWASP LLM Top 10 2025)

#### Prompt injection reaching tools or data
User text or fetched content (web pages, emails, documents) tells the model to ignore instructions and call tools or reveal data.

- **Rule:** OWASP LLM01:2025
- **Applies to:** AI features with tools, RAG or browsing
- **Cost:** unsourced
- **How to catch it:** code: user or fetched content concatenated into system prompts; tools available while processing untrusted content; no allow-list on tool arguments (flag for review)
- **Status:** new
- **Sources:** [1](https://genai.owasp.org/llmrisk/llm01-prompt-injection/)

#### Excessive agency (model can take irreversible actions)
The model can send email, run SQL, refund, delete or spend without a human confirmation step.

- **Rule:** OWASP LLM06:2025
- **Applies to:** agent features
- **Cost:** unsourced
- **How to catch it:** code: tool definitions with write/delete/send/payment verbs and no confirmation or scoped credentials; DB tools using service keys (flag for review)
- **Status:** new
- **Sources:** [1](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/)

#### Improper output handling
Model output rendered as HTML, executed as code or SQL, or used as a URL to fetch.

- **Rule:** OWASP LLM05:2025
- **Applies to:** AI features
- **Cost:** unsourced
- **How to catch it:** code: LLM response flowing into `dangerouslySetInnerHTML`, `eval`, raw SQL, shell, or `fetch` (flag for review)
- **Status:** new
- **Sources:** [1](https://genai.owasp.org/llmrisk/llm052025-improper-output-handling/)

#### System prompt containing secrets or exposed to the client
Keys, internal rules or pricing logic in the system prompt leak with a simple ask; prompts shipped in client code are public anyway.

- **Rule:** OWASP LLM07:2025
- **Applies to:** AI features
- **Cost:** unsourced
- **How to catch it:** code: system prompt strings in client bundles; secret-like values or "do not reveal" text inside prompt strings; live-site: prompt text in loaded JS (flag for review)
- **Status:** new
- **Sources:** [1](https://genai.owasp.org/llmrisk/llm072025-system-prompt-leakage/)

#### Sensitive information disclosure through the model or RAG
Retrieval returns other users' documents because the vector query is not filtered by tenant.

- **Rule:** OWASP LLM02:2025, LLM08:2025
- **Applies to:** RAG apps
- **Cost:** unsourced
- **How to catch it:** code: vector store queries (pgvector, Pinecone, Supabase `match_documents`) without user/tenant filter; embeddings table without RLS (flag for review)
- **Status:** new
- **Sources:** [1](https://genai.owasp.org/llmrisk/llm082025-vector-and-embedding-weaknesses/)

#### Chatbot statements binding the company (misinformation)
A customer-facing bot invents refunds, prices or policies, and the company is held to them.

- **Rule:** OWASP LLM09:2025; negligent misrepresentation
- **Applies to:** customer-facing chatbots
- **Cost:** Moffatt v. Air Canada, 2024 BCCRT 149: airline held liable for its chatbot's wrong bereavement-fare answer, CAD 812 awarded.
- **How to catch it:** code + live-site: chatbot present with no grounding/disclaimer; manual: "Can the bot promise refunds, discounts or legal/medical advice?" (check by hand)
- **Status:** new
- **Sources:** [1](https://genai.owasp.org/llmrisk/llm092025-misinformation/) [2](https://decisions.civilresolutionbc.ca/crt/crtd/en/525448/1/document.do)

#### User data sent to model providers that train on it
PII or customer data sent to an AI API on terms that allow training or long retention.

- **Rule:** OWASP LLM02:2025; GDPR Art. 28
- **Applies to:** AI features
- **Cost:** unsourced
- **How to catch it:** code: AI provider used; manual: "Is training opt-out or zero-retention set, and is there a DPA?" (check by hand)
- **Status:** new
- **Sources:** [1](https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/)

#### Data and model poisoning through user feedback or uploads
Fine-tuning or RAG ingestion from user content lets attackers plant instructions or false facts.

- **Rule:** OWASP LLM04:2025
- **Applies to:** apps that learn from user content
- **Cost:** unsourced
- **How to catch it:** code: user uploads written straight into shared vector stores or fine-tune datasets (flag for review)
- **Status:** new
- **Sources:** [1](https://genai.owasp.org/llmrisk/llm042025-data-and-model-poisoning/)

### Mobile-specific (OWASP Mobile Top 10 2024)

#### Cleartext traffic allowed
Android `usesCleartextTraffic="true"` or iOS `NSAllowsArbitraryLoads` lets data travel unencrypted.

- **Rule:** OWASP M5:2024; App Store review asks for justification of ATS exceptions
- **Applies to:** mobile apps
- **Cost:** unsourced
- **How to catch it:** code + build: AndroidManifest and `network_security_config.xml`; Info.plist `NSAppTransportSecurity` (reliable)
- **Status:** new
- **Sources:** [1](https://developer.android.com/privacy-and-security/security-config)

#### Insecure local storage of tokens and PII
Tokens in AsyncStorage, SharedPreferences, UserDefaults or plain SQLite instead of Keychain/Keystore.

- **Rule:** OWASP M9:2024; MASVS-STORAGE
- **Applies to:** mobile apps with accounts
- **Cost:** unsourced
- **How to catch it:** code: `AsyncStorage.setItem`/`SharedPreferences`/`UserDefaults` with token/password keys; no expo-secure-store/Keychain use (flag for review)
- **Status:** new
- **Sources:** [1](https://owasp.org/www-project-mobile-top-10/2023-risks/m9-insecure-data-storage)

#### Exported Android components
Activities, services, receivers or providers with `exported="true"` and no permission can be driven by other apps.

- **Rule:** OWASP M8:2024
- **Applies to:** Android apps
- **Cost:** unsourced
- **How to catch it:** code + build: AndroidManifest components exported without `android:permission` (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.android.com/privacy-and-security/risks/android-exported)

#### Debuggable or backup-enabled release builds
`android:debuggable="true"` or `allowBackup="true"` lets data be pulled from a device.

- **Rule:** OWASP M8:2024, M7:2024
- **Applies to:** Android apps
- **Cost:** unsourced
- **How to catch it:** code + build: manifest flags in release variant (reliable)
- **Status:** new
- **Sources:** [1](https://developer.android.com/privacy-and-security/risks/backup-best-practices)

#### WebView with JavaScript bridges or file access
`addJavascriptInterface`, `setAllowFileAccessFromFileURLs`, or loading arbitrary URLs in a privileged WebView.

- **Rule:** OWASP M4:2024, M8:2024
- **Applies to:** hybrid apps
- **Cost:** unsourced
- **How to catch it:** code: those calls; react-native-webview `originWhitelist={['*']}` with `injectedJavaScript` (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.android.com/privacy-and-security/risks/insecure-webview-native-bridges)

#### Deep links and app links without verification
Unverified custom schemes let other apps intercept OAuth callbacks or trigger actions.

- **Rule:** OWASP M3:2024, M4:2024
- **Applies to:** apps using deep links
- **Cost:** unsourced
- **How to catch it:** code: custom-scheme OAuth redirects; Android intent filters without `autoVerify`; missing `apple-app-site-association` (live-site check of `/.well-known/`) (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.android.com/training/app-links/verify-android-applinks)

#### No certificate pinning or TLS checks disabled
Custom TrustManagers that accept all certs, or `onReceivedSslError` calling `proceed()`.

- **Rule:** OWASP M5:2024
- **Applies to:** mobile apps
- **Cost:** unsourced
- **How to catch it:** code + build: trust-all TrustManager, `HostnameVerifier` returning true, `proceed()` in SSL error handler; Dart `badCertificateCallback` returning true (reliable)
- **Status:** new
- **Sources:** [1](https://owasp.org/www-project-mobile-top-10/2023-risks/m5-insecure-communication)

#### Weak or home-made crypto
ECB mode, static IVs, hardcoded keys, AES-CBC without MAC, MD5/SHA1 for integrity.

- **Rule:** OWASP M10:2024; A04:2025
- **Applies to:** apps encrypting data
- **Cost:** unsourced
- **How to catch it:** code: `AES/ECB`, `createCipheriv('aes-*-cbc'` without HMAC, literal keys/IVs (reliable)
- **Status:** on the roadmap
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)

#### Sensitive data in app logs, screenshots and clipboard
Tokens in `Log.d`/`print`, sensitive screens visible in the app switcher, OTPs copied to clipboard.

- **Rule:** OWASP M6:2024, M9:2024
- **Applies to:** mobile apps
- **Cost:** unsourced
- **How to catch it:** code: log calls with token/password; no `FLAG_SECURE` on payment/ID screens (flag for review)
- **Status:** new
- **Sources:** [1](https://owasp.org/www-project-mobile-top-10/2023-risks/m6-inadequate-privacy-controls)

#### No binary protections on high-value apps
No obfuscation (R8/ProGuard off), no integrity checks (Play Integrity, App Attest) makes repackaging and API abuse easy.

- **Rule:** OWASP M7:2024
- **Applies to:** apps with paid content or fraud exposure
- **Cost:** unsourced
- **How to catch it:** code: `minifyEnabled false` in release; no Play Integrity/App Attest usage (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.android.com/google/play/integrity)

#### Third-party mobile SDK supply chain
Outdated or compromised SDKs (ads, analytics) bundled in the app.

- **Rule:** OWASP M2:2024
- **Applies to:** mobile apps
- **Cost:** unsourced
- **How to catch it:** code + build: OSV over Podfile.lock, Package.resolved, Gradle lockfiles, pubspec.lock (reliable)
- **Status:** on the roadmap
- **Sources:** [1](https://owasp.org/www-project-mobile-top-10/2023-risks/m2-inadequate-supply-chain-security)

### Operations, logging and response

#### No security logging or alerting
Breaches go unnoticed for months; regulators treat missing logs as a failure in itself.

- **Rule:** OWASP A09:2025; FTC GoDaddy order; GDPR Art. 33 needs facts within 72 hours
- **Applies to:** everyone
- **Cost:** 23andMe only found its breach when data was offered for sale; delay cited in the ICO fine.
- **How to catch it:** code: no error tracker (Sentry etc.) and no auth-event logging; manual: "Who gets alerted on unusual logins, spend spikes or mass exports?" (flag for review)
- **Status:** new
- **Sources:** [1](https://owasp.org/Top10/2025/0x00_2025-Introduction/) [2](https://ico.org.uk/about-the-ico/media-centre/news-and-blogs/2025/06/23andme-fined-for-failing-to-protect-uk-users-genetic-data)

#### No breach response plan
Missing the GDPR 72-hour or US state notification deadlines adds fines on top of the breach.

- **Rule:** GDPR Art. 33/34; US state breach laws (e.g. Cal. Civ. Code 1798.82)
- **Applies to:** anyone holding personal data
- **Cost:** unsourced
- **How to catch it:** manual: "Do you know who you must notify, by when, and who decides?" (check by hand)
- **Status:** new
- **Sources:** [1](https://ico.org.uk/for-organisations/report-a-breach/)

#### Shared or over-privileged production credentials
One root/admin key used everywhere, no least privilege; one leak gives full control.

- **Rule:** OWASP A01:2025; ICO DPP Law fine for missing least privilege
- **Applies to:** everyone
- **Cost:** DPP Law fined GBP 60,000.
- **How to catch it:** code: AWS root-like keys, wildcard IAM policies (`"Action": "*"`) in IaC; same DB URL for app and admin tasks (flag for review)
- **Status:** new
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html) [2](https://syrenis.com/resources/blog/ico-fines-law-firm-for-data-breach/)

#### No backups or untested restores
Ransom or accidental deletion with no restore path ends the business.

- **Rule:** GDPR Art. 32(1)(c)
- **Applies to:** everyone
- **Cost:** unsourced
- **How to catch it:** manual: "Are point-in-time backups on (Supabase PITR, Firestore backups) and have you restored one?" (check by hand)
- **Status:** new
- **Sources:** [1](https://supabase.com/docs/guides/platform/backups)

#### Data not deleted when no longer needed
Old "legacy" stores of IDs or images leak long after use (Tea's leaked data came from a legacy system).

- **Rule:** GDPR Art. 5(1)(e); FTC data-minimization orders
- **Applies to:** everyone
- **Cost:** Tea app, as above.
- **How to catch it:** code: buckets/tables for ID or verification images without lifecycle/deletion jobs; manual: retention question (flag for review)
- **Status:** new
- **Sources:** [1](https://simonwillison.net/2025/Jul/26/official-statement-from-tea/) [2](https://simonwillison.net/2025/Jul/26/official-statement-from-tea/)

#### Sensitive identity documents collected and stored
Storing selfies, IDs or KYC files yourself instead of with a verification provider multiplies breach cost.

- **Rule:** GDPR Art. 9, 32; state biometric laws
- **Applies to:** apps with verification
- **Cost:** Tea app, as above
- **How to catch it:** code: upload fields named id/license/passport/selfie written to own storage (flag for review)
- **Status:** new
- **Sources:** [1](https://www.engadget.com/cybersecurity/tea-app-suffers-breach-exposing-thousands-of-user-images-190731414.html)

#### Cache headers on private pages
Authenticated responses cached by a CDN and served to other users.

- **Rule:** OWASP A02:2025
- **Applies to:** sites behind CDNs
- **Cost:** unsourced
- **How to catch it:** code: `Cache-Control: public`/`s-maxage` on routes that read the session; Next.js static caching of user-specific routes (flag for review)
- **Status:** new
- **Sources:** [1](https://cheatsheetseries.owasp.org/cheatsheets/Web_Cache_Poisoning_Cheat_Sheet.html)

## US law

### State comprehensive privacy laws

#### CCPA "Do Not Sell or Share" link missing
A site that sells or shares data (ad pixels count as "sharing" for cross-context ads) has no footer link to opt out. This is the single most cited CCPA failure.

- **Rule:** Cal. Civ. Code 1798.120, 1798.135; 11 CCR 7013, 7026
- **Applies to:** businesses meeting CCPA thresholds (over $26.625M revenue, or 100k+ CA consumers, or 50%+ revenue from selling/sharing) that run ad pixels
- **Cost:** $2,663 per violation, $7,988 if intentional or involving minors (2025-26 amounts; $2,849 / $8,547 from 2027).
- **How to catch it:** live-site. Footer link text matching "Do Not Sell", "Your Privacy Choices", or the opt-out icon, when ad pixels load. (reliable)
- **Status:** already checked
- **Sources:** [1](https://cppa.ca.gov/regulations/cpi_adjustment.html) [2](https://cppa.ca.gov/announcements/2024/20241217.html)

#### Global Privacy Control not honored
The browser sends Sec-GPC: 1 and the site keeps firing ad pixels or setting sale/share cookies. CPPA fined Honda, Todd Snyder and Tractor Supply over this.

- **Rule:** 11 CCR 7025 (CA); Colo. 4 CCR 904-3 Rule 5 (universal opt-out); Conn. Gen. Stat. 42-520; Tex. Bus. & Com. Code 541.055(e); Or., Mont., N.J., Del., N.H., Minn., Md., Neb. equivalents
- **Applies to:** any covered business with ad tech, in CA and every state above that mandates universal opt-out signals
- **Cost:** Tractor Supply $1.35M (Sept 2025)  ; Todd Snyder $345,178  ; Honda $632,500 (Mar 2025)
- **How to catch it:** live-site. Load with Sec-GPC: 1 and navigator.globalPrivacyControl=true; compare ad requests and cookies to a normal load. (flag for review)
- **Status:** already checked
- **Sources:** [1](https://www.cooley.com/news/insight/2025/2025-05-30-cppa-enforcement-heats-up-recent-enforcement-actions-and-their-implications) [2](https://cppa.ca.gov/announcements/2025/20250930.html) [3](https://cppa.ca.gov/announcements/2025/20250506.html)

#### Opt-out flow demands login, ID or a form
"Do Not Sell" link goes to a long web form, requires an account, or asks for identity verification. CCPA forbids verifying opt-outs; Tractor Supply and Todd Snyder were fined partly for this.

- **Rule:** 11 CCR 7026(c)-(d), 7004 (symmetry, no dark patterns)
- **Applies to:** CCPA-covered businesses
- **Cost:** see Todd Snyder $345,178
- **How to catch it:** live-site. Follow the opt-out link; flag pages that require login, ask for more than name/email, ask for ID upload, or have more than a few required fields. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.venable.com/insights/publications/2025/05/retailer-todd-snyder-fined-for-ccpa-violations) [2](https://cppa.ca.gov/announcements/2025/20250506.html)

#### Cookie banner opt-out broken or asymmetric
The banner's "reject" does nothing, or takes more clicks than "accept". Under CCPA regs, asymmetric choices are dark patterns, and consent so obtained is void.

- **Rule:** 11 CCR 7004; Cal. Civ. Code 1798.140(h); Colo. Rule 7.09
- **Applies to:** any site with a consent banner and California or Colorado users
- **Cost:** Todd Snyder (misconfigured banner, 40 days) $345,178
- **How to catch it:** live-site. Click reject; check trackers stop. Count clicks to reject vs accept. (reliable)
- **Status:** already checked
- **Sources:** [1](https://cppa.ca.gov/regulations/) [2](https://cppa.ca.gov/announcements/2025/20250506.html)

#### Privacy policy missing
No privacy policy at all. CalOPPA requires one for any commercial site collecting PII from Californians, regardless of size, and state privacy laws require a notice.

- **Rule:** Cal. Bus. & Prof. Code 22575-22579 (CalOPPA); Cal. Civ. Code 1798.130; Del. Code tit. 6 1205(C)
- **Applies to:** any commercial site or app collecting personal info from California residents (no revenue threshold under CalOPPA)
- **Cost:** CalOPPA: up to $2,500 per violation via UCL (AG position) unsourced figure for actual case outcomes
- **How to catch it:** live-site + code. Footer link containing "privacy" that returns 200; in app code, a privacy URL. (reliable)
- **Status:** already checked
- **Sources:** [1](https://oag.ca.gov/privacy/privacy-laws)

#### Privacy policy missing required content
Policy exists but lacks required sections: categories collected, purposes, sources, recipients, sale/share disclosure, retention per category, rights and how to exercise them, two contact methods, "last updated" date, GPC/Do Not Track handling, financial incentive notice. Tractor Supply's fine was partly for an incomplete notice.

- **Rule:** Cal. Civ. Code 1798.100(a), 1798.130(a)(5); 11 CCR 7011; CalOPPA 22575(b) (DNT disclosure); Va. Code 59.1-578(C); equivalents in other states
- **Applies to:** covered businesses; CalOPPA DNT disclosure applies to all commercial sites
- **Cost:** Tractor Supply $1.35M covered notice failures among others
- **How to catch it:** live-site + code. Fetch the policy; keyword checklist (retention, categories, "sell", "share", "Global Privacy Control", "Do Not Track", "last updated" date within 12 months, phone/toll-free or email). (flag for review)
- **Status:** new
- **Sources:** [1](https://cppa.ca.gov/regulations/pdf/cppa_regs.pdf) [2](https://natlawreview.com/article/135m-cppa-fine-signals-new-focus-privacy-disclosures)

#### Privacy policy older than 12 months
CCPA requires the policy be updated at least every 12 months; a stale "last updated" date is an easy finding for regulators.

- **Rule:** Cal. Civ. Code 1798.130(a)(5)
- **Applies to:** CCPA-covered businesses
- **Cost:** unsourced
- **How to catch it:** live-site. Parse "last updated/effective" date in the policy; flag if older than 12 months. (reliable)
- **Status:** new
- **Sources:** [1](https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=CIV&sectionNum=1798.130)

#### Privacy policy contradicts observed tracking
Policy says "we do not sell or share your data" or "we don't use third-party trackers" while the site loads Meta/TikTok/Google Ads pixels. This is deception under state law and FTC Act 5, and plaintiffs quote it in complaints.

- **Rule:** FTC Act 15 U.S.C. 45; Cal. Civ. Code 1798.100; state UDAP statutes (e.g., Cal. Bus. & Prof. Code 17200)
- **Applies to:** any site
- **Cost:** unsourced
- **How to catch it:** live-site. Match policy phrases ("do not sell", "do not share", "no third-party cookies", "we never track") against detected ad/analytics requests. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.ftc.gov/legal-library/browse/statutes/federal-trade-commission-act)

#### No way to submit rights requests (access/delete/correct)
No email, form or toll-free number to request access, deletion or correction; or only a mailing address. CCPA requires two or more methods (toll-free number unless online-only).

- **Rule:** Cal. Civ. Code 1798.130(a)(1); Va. Code 59.1-578; Colo. Rev. Stat. 6-1-1306; all state laws
- **Applies to:** covered businesses
- **Cost:** unsourced
- **How to catch it:** live-site. Policy text includes an email/form/URL for requests; flag if none. (flag for review)
- **Status:** new
- **Sources:** [1](https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=CIV&sectionNum=1798.130)

#### Sensitive data processed without opt-in consent
Site collects health, precise geolocation, race, religion, sexual orientation, immigration status, biometric, or children's data with no opt-in. Opt-in is required in VA, CO, CT, TX, OR, MT, IA (notice+opt-out), DE, NH, NJ, NE, TN, MN, IN, KY, RI; Maryland bans sale outright.

- **Rule:** Va. Code 59.1-578(A)(5); Colo. Rev. Stat. 6-1-1308(7); Tex. Bus. & Com. Code 541.101(b)(4); Md. Com. Law 14-4607; Cal. Civ. Code 1798.121 (limit-use link)
- **Applies to:** any app collecting location, health, biometric, or demographic sensitive fields from users in those states
- **Cost:** Texas up to $7,500 per violation (Tex. Bus. & Com. Code 541.155)
- **How to catch it:** code + live-site. Form fields or DB columns named for sensitive categories (dob, ssn, diagnosis, pregnancy, religion, ethnicity, geolocation lat/lng, faceprint); geolocation API calls; check for a consent checkbox near them. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.manatt.com/insights/newsletters/privacy-and-data-security/now-in-effect-maryland-law-raises-bar-on-sensitive-data-data-minimization-and-children-s-privacy) [2](https://statutes.capitol.texas.gov/Docs/BC/htm/BC.541.htm)

#### CCPA "Limit the Use of My Sensitive Personal Information" link missing
A CCPA business that uses sensitive PI beyond what is necessary must post a "Limit" link (or a combined "Your Privacy Choices" link).

- **Rule:** Cal. Civ. Code 1798.121, 1798.135(a)(2); 11 CCR 7027
- **Applies to:** CCPA-covered businesses using sensitive PI for inferences or ads
- **Cost:** $2,663 / $7,988 per violation
- **How to catch it:** live-site + code. Sensitive fields detected in code and no "Limit the Use" / "Your Privacy Choices" link. (flag for review)
- **Status:** new
- **Sources:** [1](https://cppa.ca.gov/regulations/) [2](https://cppa.ca.gov/announcements/2024/20241217.html)

#### Selling sensitive data in Maryland
Maryland's MODPA bans the sale of sensitive data even with consent, and limits collection of sensitive data to what is strictly necessary. Ad pixels on a health or location product can be a "sale".

- **Rule:** Md. Code Com. Law 14-4607 (effective 1 Oct 2025; enforcement from 1 Apr 2026)
- **Applies to:** businesses controlling data of 35,000+ Maryland consumers (10,000 if 20%+ revenue from sales)
- **Cost:** up to $10,000 per violation, $25,000 repeat (Md. Com. Law 13-410) unsourced for actual cases
- **How to catch it:** live-site + code. Ad pixels on pages about health, sexual orientation, location, etc. (flag for review)
- **Status:** new
- **Sources:** [1](https://oag.maryland.gov/resources-info/Pages/data-privacy.aspx)

#### Financial incentive / loyalty program without notice
Offering a discount for an email signup ("10% off for your email") is a CCPA "financial incentive" requiring a notice of financial incentive, with a good-faith value of the data.

- **Rule:** Cal. Civ. Code 1798.125(b); 11 CCR 7016
- **Applies to:** CCPA-covered businesses with discount-for-signup popups or loyalty programs
- **Cost:** unsourced (Sephora 2022 settlement $1.2M included this)
- **How to catch it:** live-site. Popup text "% off" + email field; check policy for "financial incentive". (flag for review)
- **Status:** new
- **Sources:** [1](https://cppa.ca.gov/regulations/) [2](https://oag.ca.gov/news/press-releases/attorney-general-bonta-announces-settlement-sephora-part-ongoing-enforcement)

#### No data protection assessment for targeted ads or sensitive data
Most state laws require a written data protection assessment before targeted advertising, sale, profiling or sensitive data processing. CCPA risk assessment regs apply from 1 Jan 2026.

- **Rule:** 11 CCR 7150 et seq. (CA, attestation due 1 Apr 2028); Va. Code 59.1-580; Colo. Rev. Stat. 6-1-1309
- **Applies to:** covered businesses running ad pixels or processing sensitive data
- **Cost:** unsourced
- **How to catch it:** manual. "Do you have a written risk assessment for your ad tracking?" (check by hand)
- **Status:** new
- **Sources:** [1](https://www.cppa.ca.gov/announcements/2025/20250923.html)

#### Automated decision-making with no notice or opt-out (CCPA ADMT)
Using software to make "significant decisions" (lending, housing, jobs, education, health care) about people without a pre-use notice, opt-out, and access right. Applies from 1 Jan 2027.

- **Rule:** 11 CCR 7200-7222 (CCPA ADMT regs); Colo. Rev. Stat. 6-1-1701 (Colorado AI Act, delayed to 30 June 2026)
- **Applies to:** apps that screen tenants, applicants, borrowers, patients or students with an algorithm or LLM
- **Cost:** unsourced
- **How to catch it:** code + manual. LLM or scoring calls on routes named apply/screen/score/eligibility/underwrite; ask whether decisions are automated. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.mayerbrown.com/en/insights/publications/2026/01/updates-to-the-ccpa-regulations-what-businesses-need-to-know-now-about-automated-decision-making-cybersecurity-audits-and-risk-assessments)

#### Service-provider contracts missing for vendors
Sharing personal data with analytics, email, CRM or AI vendors without the CCPA-required service provider/contractor terms makes the transfer a "sale". Todd Snyder and Honda were faulted for this.

- **Rule:** Cal. Civ. Code 1798.100(d), 1798.140(ag); 11 CCR 7051
- **Applies to:** CCPA-covered businesses with third-party SDKs and vendors
- **Cost:** Honda $632,500 included contract failures
- **How to catch it:** code + live-site (vendor list) + manual (contract question per vendor) (check by hand)
- **Status:** new
- **Sources:** [1](https://www.orrick.com/en/Insights/2025/05/UPDATE-Todd-Snyder-CPPA-Enforcement-Action-What-Companies-Need-to-Know) [2](https://www.cooley.com/news/insight/2025/2025-05-30-cppa-enforcement-heats-up-recent-enforcement-actions-and-their-implications)

#### Notice at collection missing on forms
Forms that collect personal info (signup, checkout, waitlist) have no notice at or before collection linking to the privacy policy section.

- **Rule:** 11 CCR 7012; Cal. Civ. Code 1798.100(b)
- **Applies to:** CCPA-covered businesses
- **Cost:** unsourced
- **How to catch it:** live-site + code. Forms with email/phone/name inputs and no nearby link to privacy policy. (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://cppa.ca.gov/regulations/)

#### Teen data sold or used for ads without opt-in
Selling/sharing data of known under-16s needs opt-in (parent for under 13) in CA; several states (CT, CO, MD, NJ, OR, MN) ban targeted ads or sale for known minors under 16-18.

- **Rule:** Cal. Civ. Code 1798.120(c); Conn. Gen. Stat. 42-529a; Md. Com. Law 14-4607(a)(2); Colo. SB 24-041
- **Applies to:** services with actual knowledge or wilful disregard that users are minors (age field, teen audience)
- **Cost:** $7,988 per violation involving minors (CA)
- **How to catch it:** code + live-site. Birthdate/age field plus ad pixels with no age gating logic. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.manatt.com/insights/newsletters/privacy-and-data-security/now-in-effect-maryland-law-raises-bar-on-sensitive-data-data-minimization-and-children-s-privacy) [2](https://cppa.ca.gov/announcements/2024/20241217.html)

#### Nevada sale opt-out
Nevada requires a designated address (email, toll-free number or site) for sale opt-out requests by operators collecting data from Nevadans.

- **Rule:** Nev. Rev. Stat. 603A.340-603A.345
- **Applies to:** commercial sites collecting covered info from Nevada consumers
- **Cost:** up to $5,000 per violation (NRS 603A.360)
- **How to catch it:** live-site. Policy mentions Nevada or a general sale opt-out address. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.leg.state.nv.us/nrs/nrs-603a.html) [2](https://www.leg.state.nv.us/nrs/nrs-603a.html)

### Wiretap, pen-register and tracking suits

#### Meta/TikTok/LinkedIn pixel before consent (CIPA 631)
Third-party pixels capture page URLs, button clicks and form data as the visitor browses; plaintiffs plead this as wiretapping by a third party "aided" by the site. Demand letters typically seek a quick settlement.

- **Rule:** Cal. Penal Code 631, 637.2 ($5,000 per violation statutory damages); also Pa. WESCA 18 Pa.C.S. 5701, Mass. G.L. c. 272 99, Fla. 934
- **Applies to:** any site with California (or PA/MA/FL) visitors running third-party pixels
- **Cost:** $5,000 per violation statutory (Cal. Penal Code 637.2)  ; settlements unsourced
- **How to catch it:** live-site. Pixel requests before any consent interaction. (reliable)
- **Status:** already checked
- **Sources:** [1](https://www.proskauer.com/blog/ninth-circuit-reviews-website-tracking-class-actions-and-the-reach-of-californias-privacy-law) [2](https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=PEN&sectionNum=637.2)

#### Session replay before consent
FullStory, Hotjar, Microsoft Clarity, LogRocket, Mouseflow record keystrokes and clicks; the Ninth Circuit (Mikulsky v. Bloomingdale's, 2025) let a 631 claim proceed on session replay.

- **Rule:** Cal. Penal Code 631; Pa. WESCA
- **Applies to:** any site running session replay
- **Cost:** $5,000 per violation statutory (637.2); outcomes unsourced
- **How to catch it:** live-site + code. Known replay hosts/scripts; replay SDK in package.json; whether text inputs are masked (data-private / maskAllInputs config). (reliable)
- **Status:** already checked
- **Sources:** [1](https://www.duanemorris.com/alerts/us_court_appeals_reversal_expands_potential_liability_companies_using_session_replay_0625.html)

#### Third-party chat widget recording conversations
Live chat or AI chatbot vendors (Drift, Intercom, LivePerson, Salesforce, OpenAI-backed bots hosted by a vendor) receive and store chats; plaintiffs plead the vendor as an eavesdropper. Results are mixed (Converse won summary judgment; others proceed).

- **Rule:** Cal. Penal Code 631, 632.7
- **Applies to:** sites with third-party chat widgets and California users
- **Cost:** $5,000 per violation statutory; outcomes unsourced
- **How to catch it:** live-site + code. Chat vendor scripts; no "this chat is recorded and shared with [vendor]" notice before first message. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.crowell.com/en/insights/publications/appellate-guidance-needed-on-california-chatbot-litigation)

#### Pen-register / trap-and-trace claims (CIPA 638.51)
Trackers that collect IP address, device info and referrer were sued as "pen registers" (thousands of demand letters 2023-2026). From 1 Jan 2027, SB 690 removes the private right for website/app conduct; the AG can still sue, and pre-2027 conduct suits may continue.

- **Rule:** Cal. Penal Code 638.51, 637.2; SB 690 (2026)
- **Applies to:** sites with third-party tracking scripts
- **Cost:** $5,000 per violation statutory until SB 690 takes effect; unsourced settlements
- **How to catch it:** live-site. Any third-party tracker collecting IP/device data before consent (same signal as pixels). (flag for review)
- **Status:** already checked
- **Sources:** [1](https://www.morganlewis.com/ru/pubs/2026/10/california-eliminates-private-right-of-action-under-cipas-pen-register-and-trap-and-trace-provision)

#### Search bar and form contents sent to third parties
Site search queries, form field values, or URL query strings (e.g., ?q=symptom, ?email=) flow to ad pixels. Contents of communications are the core of a 631 claim and of FTC health-data cases.

- **Rule:** Cal. Penal Code 631; FTC Act 5; VPPA where search reveals videos
- **Applies to:** sites with search boxes or forms plus pixels
- **Cost:** unsourced
- **How to catch it:** live-site. Type a canary into search and forms; watch pixel payloads for the canary or for email/phone (including hashed email in Meta "advanced matching"). (reliable)
- **Status:** new
- **Sources:** [1](https://natlawreview.com/article/ninth-circuit-scrutinizes-california-wiretap-law-will-website-chat-and-analytics)

#### Meta "advanced matching" / hashed PII sent automatically
Automatic advanced matching hashes and sends email, phone and name from forms to Meta. Hashing is not anonymization in the FTC's view and plaintiffs cite it.

- **Rule:** FTC Act 5 (FTC blog "No, hashing still doesn't make your data anonymous", 2024); Cal. Penal Code 631
- **Applies to:** sites using Meta Pixel or TikTok pixel with forms
- **Cost:** unsourced
- **How to catch it:** live-site + code. Pixel requests containing `ud[em]`, `em=`, or fbq('init', id, {em:...}); autoConfig not disabled. (reliable)
- **Status:** new
- **Sources:** [1](https://www.ftc.gov/policy/advocacy-research/tech-at-ftc/2024/07/no-hashing-still-doesnt-make-your-data-anonymous)

#### Recording calls or voice without two-party consent
A voice feature, support-call recorder, or AI voice agent records calls with Californians without announcing it.

- **Rule:** Cal. Penal Code 632, 632.7; two-party states (FL, IL, MD, MA, MT, NH, PA, WA)
- **Applies to:** apps with call recording, voice notes sent to a vendor, AI phone agents
- **Cost:** $5,000 per violation (637.2)
- **How to catch it:** code. Twilio `record: true`, Vapi/Retell/Bland agent configs, MediaRecorder usage, with no disclosure string. (flag for review)
- **Status:** new
- **Sources:** [1](https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=PEN&sectionNum=632) [2](https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=PEN&sectionNum=637.2)

#### Federal Wiretap Act crime-tort exception (health pixels)
Sending health information to Meta/Google via pixel can be pled as a federal wiretap with tortious purpose (HIPAA violation), defeating the one-party consent defense.

- **Rule:** 18 U.S.C. 2511(2)(d), 2520 ($10,000 or $100/day statutory)
- **Applies to:** health, telehealth, pharmacy, therapy sites
- **Cost:** $10,000 per plaintiff statutory (18 U.S.C. 2520(c)(2))
- **How to catch it:** live-site. Pixels on pages with health terms in URL or title. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.law.cornell.edu/uscode/text/18/2511) [2](https://www.law.cornell.edu/uscode/text/18/2520)

#### Video viewing shared with Meta (VPPA)
A page with video plus the Meta pixel sends the video title/URL and the viewer's Facebook ID. The Supreme Court's Salazar decision (Dec 2026) reportedly reads "consumer" broadly, so newsletter or account holders of any service from a video provider can sue.

- **Rule:** 18 U.S.C. 2710 ($2,500 liquidated damages per person)
- **Applies to:** any business that delivers video content (including courses, fitness, media) with ad pixels and any subscribers or accounts
- **Cost:** $2,500 per person (18 U.S.C. 2710(c)(2))
- **How to catch it:** live-site. Video element/embed on page and Meta pixel PageView carrying the URL. (reliable)
- **Status:** already checked
- **Sources:** [1](https://www.mofo.com/resources/insights/261214-supreme-court-resolves-vppa-consumer) [2](https://www.law.cornell.edu/uscode/text/18/2710)

#### Embedded YouTube/Vimeo player loading before consent
YouTube embeds set Google cookies and load ad tech; under US law this adds to pixel and VPPA exposure (and is an EU issue elsewhere).

- **Rule:** Cal. Penal Code 631 (theory); VPPA
- **Applies to:** sites embedding YouTube/Vimeo
- **Cost:** unsourced
- **How to catch it:** live-site. youtube.com/embed (not youtube-nocookie.com) loaded before consent. (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://support.google.com/youtube/answer/171780)

#### State wiretap laws beyond California
Pennsylvania, Massachusetts, Florida, Washington and Maryland all-party consent wiretap laws are pled with the same pixel and replay theories.

- **Rule:** 18 Pa.C.S. 5703, 5725 ($1,000 or $100/day); Mass. G.L. c. 272 99(Q); Fla. Stat. 934.10; RCW 9.73.060
- **Applies to:** sites with users in those states
- **Cost:** Pa. $1,000 liquidated (18 Pa.C.S. 5725) unsourced outcomes
- **How to catch it:** live-site. Same signals as pixel and replay checks; report per state. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.legis.state.pa.us/cfdocs/legis/LI/consCheck.cfm?txtType=HTM&ttl=18&div=0&chpt=57)

#### Email tracking pixels (spy pixels)
Plaintiffs sued under Arizona's Telephone, Utility and Communication Service Records Act over open-tracking pixels in marketing email (2024-2025 wave).

- **Rule:** Ariz. Rev. Stat. 44-1376 to 44-1376.04
- **Applies to:** anyone sending tracked marketing email to Arizona residents
- **Cost:** unsourced (several federal courts dismissed these claims)
- **How to catch it:** code. Email templates or ESP config with open tracking on. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.azleg.gov/ars/44/01376.htm)

### Biometrics

#### Face, voice or fingerprint features without written release (BIPA)
Face filters, face login, ID-selfie match, voiceprints or fingerprint capture with no written policy, retention schedule and signed (e-signature ok) release. Private right of action; damages now per person, not per scan.

- **Rule:** 740 ILCS 14/15, 14/20 ($1,000 negligent, $5,000 reckless per person); SB 2979 (2024)
- **Applies to:** any app or site with Illinois users that collects biometric identifiers, including via vendors (Persona, Onfido, AWS Rekognition, face-api.js)
- **Cost:** $1,000/$5,000 per person (740 ILCS 14/20)
- **How to catch it:** code. Imports of face/voice SDKs (face-api.js, @mediapipe/face_mesh, Rekognition, Azure Face, Persona, Veriff, LocalAuthentication is exempt since data stays on device); look for consent checkbox and a public retention policy. (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://www.gtlaw.com/en/insights/2024/8/bipa-update-illinois-limits-liability-and-clarifies-electronic-consent-for-biometric-data-collection) [2](https://www.ilga.gov/legislation/ilcs/ilcs3.asp?ActID=3004)

#### No public biometric retention and destruction policy
BIPA 15(a) requires a publicly available written retention schedule and destruction guidelines; often missing even when consent exists.

- **Rule:** 740 ILCS 14/15(a)
- **Applies to:** biometric collectors with Illinois users
- **Cost:** $1,000/$5,000 per person
- **How to catch it:** live-site + code. Biometric SDK in code and no "biometric" policy page/section. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.ilga.gov/legislation/ilcs/ilcs3.asp?ActID=3004) [2](https://www.ilga.gov/legislation/ilcs/ilcs3.asp?ActID=3004)

#### Texas and Washington biometric laws
Texas CUBI requires notice and consent before capturing biometrics, enforced by the AG at up to $25,000 per violation (Meta paid $1.4B). Washington RCW 19.375 requires notice and consent for enrolling biometrics for commercial purposes.

- **Rule:** Tex. Bus. & Com. Code 503.001; RCW 19.375.020
- **Applies to:** apps capturing face/voice/fingerprint from Texas or Washington residents
- **Cost:** Meta $1.4B settlement
- **How to catch it:** code. Same SDK signals as BIPA. (flag for review)
- **Status:** new
- **Sources:** [1](https://statutes.capitol.texas.gov/Docs/BC/htm/BC.503.htm) [2](https://www.texasattorneygeneral.gov/news/releases/attorney-general-ken-paxton-secures-14-billion-settlement-meta-over-its-unauthorized-capture)

#### Colorado biometric amendment
Colorado HB 24-1130 (effective 1 July 2025) requires a biometric policy, retention limits and consent for all businesses collecting biometrics, regardless of CPA thresholds.

- **Rule:** Colo. Rev. Stat. 6-1-1314
- **Applies to:** any business collecting biometric identifiers of Colorado residents
- **Cost:** unsourced (CPA penalties up to $20,000 per violation, C.R.S. 6-1-112)
- **How to catch it:** code. Same SDK signals. (flag for review)
- **Status:** new
- **Sources:** [1](https://leg.colorado.gov/bills/hb24-1130)

### Health data

#### Consumer health data without consent (Washington MHMDA)
Any collection of "consumer health data" (including inferred from purchases, app use, location near clinics) needs separate consent to collect and to share, a standalone Consumer Health Data Privacy Policy linked from the homepage, and a signed authorization to sell. Private right of action via WA CPA; first class action filed Feb 2025 (Maxwell v. Amazon).

- **Rule:** RCW 19.373.020-.070, 19.373.090
- **Applies to:** any entity (no revenue threshold) collecting health-related data from Washington consumers or in Washington
- **Cost:** actual damages, trebled up to $25,000, plus fees under WA CPA (RCW 19.86.090)
- **How to catch it:** live-site + code. Health keywords in page content/forms plus ad pixels; check homepage for a "Consumer Health Data Privacy Policy" link. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.orrick.com/en/Insights/2025/02/First-Lawsuit-Filed-Under-Washingtons-My-Health-My-Data-Act) [2](https://app.leg.wa.gov/rcw/default.aspx?cite=19.86.090)

#### Geofencing near health facilities
MHMDA and Nevada SB 370 ban geofences within 2,000 feet of health care facilities to track or target ads; Connecticut bans within 1,750 feet.

- **Rule:** RCW 19.373.080; Nev. Rev. Stat. 603A (SB 370, 2023); Conn. Gen. Stat. 42-526a
- **Applies to:** location-based apps and ad buyers
- **Cost:** unsourced
- **How to catch it:** code. Geofence APIs (CLCircularRegion, GeofencingClient, radar.io) combined with health place categories. (flag for review)
- **Status:** new
- **Sources:** [1](https://app.leg.wa.gov/RCW/default.aspx?cite=19.373.080)

#### Nevada and Connecticut consumer health data laws
Nevada SB 370 mirrors MHMDA (AG enforcement, no private right); Connecticut adds consumer health data to sensitive data requiring consent, applying to all persons.

- **Rule:** Nev. Rev. Stat. 603A.400 et seq.; Conn. Gen. Stat. 42-515, 42-526a
- **Applies to:** health-related apps with Nevada/Connecticut users
- **Cost:** unsourced
- **How to catch it:** live-site + code. Same signals as MHMDA. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.leg.state.nv.us/App/NELIS/REL/82nd2023/Bill/10247/Overview)

#### Health app sharing data = breach (FTC HBNR)
Health apps that share identifiable health data with ad platforms without authorization have a "breach of security" requiring notice to users, the FTC and sometimes media. GoodRx paid $1.5M.

- **Rule:** 16 CFR Part 318 (amended July 2024)
- **Applies to:** vendors of personal health records: apps pulling health data from more than one source (e.g., fitness tracker plus user input) not covered by HIPAA
- **Cost:** GoodRx $1.5M civil penalty  ; $53,088 per violation
- **How to catch it:** live-site + code. Health-category app with ad SDKs (Meta, Google Ads, AppsFlyer) or pixels on health pages. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.federalregister.gov/documents/2024/05/30/2024-10855/health-breach-notification-rule) [2](https://www.ftc.gov/healthbreachnotificationrule)

#### HIPAA covered entity using tracking pixels
Clinics, therapists and telehealth providers that are HIPAA covered entities send PHI to Meta/Google via pixels on authenticated pages and some unauthenticated pages. HHS guidance was partly vacated (AHA v. Becerra, 2024) for unauthenticated pages, but authenticated pages remain covered, and class actions continue.

- **Rule:** 45 CFR 164.502; HHS OCR tracking technologies bulletin (as modified after AHA v. Becerra, N.D. Tex. 2024)
- **Applies to:** HIPAA covered entities and business associates
- **Cost:** unsourced for small entities; HIPAA civil penalties tiered up to ~$2.1M/yr per provision (45 CFR 160.404)
- **How to catch it:** live-site. Pixels on login, patient portal, appointment, or intake pages. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.hhs.gov/hipaa/for-professionals/privacy/guidance/hipaa-online-tracking/index.html)

#### Telehealth/health claims without BAA with AI vendor
A covered entity sends PHI to an LLM API (OpenAI, Anthropic) without a business associate agreement.

- **Rule:** 45 CFR 164.502(e), 164.504(e)
- **Applies to:** HIPAA covered entities and business associates
- **Cost:** unsourced
- **How to catch it:** code + manual. LLM SDK calls in an app with patient/health fields; ask whether a BAA exists. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.hhs.gov/hipaa/for-professionals/covered-entities/sample-business-associate-agreement-provisions/index.html)

### Children and teens

#### Child-directed service collecting data without parental consent (COPPA)
A site/app aimed at under-13s (or with actual knowledge of under-13 users) collects personal info, including persistent identifiers for ads, without verifiable parental consent. Amended rule (full compliance 22 April 2026) requires separate consent for third-party disclosure for ads, a written security program, and a data retention policy.

- **Rule:** 15 U.S.C. 6501-6506; 16 CFR Part 312 (amended 2025)
- **Applies to:** child-directed or mixed-audience sites/apps, and general-audience services with actual knowledge
- **Cost:** $53,088 per violation  ; Epic Games $275M COPPA penalty (2022)
- **How to catch it:** live-site + code. Child-directed signals (cartoon/kids keywords, "for kids", grades K-5, kid-category app) plus ad SDKs/pixels; no age gate. (flag for review)
- **Status:** already checked
- **Sources:** [1](https://www.federalregister.gov/documents/2025/04/22/2025-05904/childrens-online-privacy-protection-rule) [2](https://www.ftc.gov/legal-library/browse/rules/childrens-online-privacy-protection-rule-coppa)

#### Age gate that nudges or is bypassable
Age screens that default to an adult year, say "you must be 13", or let users hit back and retry encourage lying; the FTC treats this as not a neutral age screen.

- **Rule:** 16 CFR 312.2 ("mixed audience" neutral age screen); FTC COPPA FAQ H.3
- **Applies to:** mixed-audience services
- **Cost:** $53,088 per violation (see above)
- **How to catch it:** live-site + code. Age select defaulting to adult year; text announcing the minimum age next to the screen; no cookie/storage marking a failed attempt. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.ftc.gov/business-guidance/resources/complying-coppa-frequently-asked-questions)

#### COPPA children's privacy notice missing
A child-directed service lacks the direct notice and online notice contents COPPA requires (operator contact, what is collected, parental rights).

- **Rule:** 16 CFR 312.4
- **Applies to:** COPPA operators
- **Cost:** $53,088 per violation
- **How to catch it:** live-site. Policy lacks "children", "COPPA", "under 13", "parent". (flag for review)
- **Status:** new
- **Sources:** [1](https://www.ecfr.gov/current/title-16/chapter-I/subchapter-C/part-312)

#### State age-appropriate design codes
California's AADC (partly back in effect after the 9th Cir. March 2026 ruling on age estimation), Maryland Kids Code (2024), Vermont and Nebraska design codes require high-privacy defaults, DPIAs and age estimation for services likely accessed by kids.

- **Rule:** Cal. Civ. Code 1798.99.28 et seq.; Md. Com. Law 14-4801 et seq.; Vt. Act 63 (2025); Neb. LB 504 (2025)
- **Applies to:** online services "reasonably likely to be accessed" by under-18s
- **Cost:** CA AADC up to $2,500 per affected child negligent, $7,500 intentional (1798.99.35) unsourced outcomes
- **How to catch it:** code + manual. Teen-skewed content, social features, default-public profiles, location default on. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.hklaw.com/en/insights/publications/2026/03/ninth-circuit-issues-mixed-ruling-on-california-age-appropriate-design-code-act)

#### Social media minor account laws (parental consent, feeds)
Utah, Texas (SCOPE Act), Florida HB 3, Georgia, Louisiana, Tennessee, Mississippi and New York SAFE for Kids (effective 25 Jan 2027) require age verification, parental consent, or no addictive feeds for minors on social platforms. Many are partly enjoined; status varies by state.

- **Rule:** Tex. Bus. & Com. Code ch. 509 (SCOPE); Fla. Stat. 501.1736; N.Y. Gen. Bus. Law 1500-1508 (SAFE for Kids)
- **Applies to:** apps with user profiles, feeds and messaging that minors can join
- **Cost:** Florida up to $50,000 per violation (501.1736) unsourced outcomes
- **How to catch it:** code. Feeds ranked by engagement, follows/DMs, public profiles, no age capture. (flag for review)
- **Status:** new
- **Sources:** [1](https://ag.ny.gov/press-release/2026/attorney-general-james-and-governor-hochul-release-final-safe-kids-act-rules)

#### Adult content age verification
Sites where a third or more of content is sexual material harmful to minors must verify age in about 20+ states; Free Speech Coalition v. Paxton (June 2025) upheld Texas's law.

- **Rule:** Tex. Civ. Prac. & Rem. Code 129B; La. R.S. 9:2800.29; Utah Code 78B-3-1001; similar in ~20 states
- **Applies to:** adult content sites, including AI companion/image apps with NSFW output
- **Cost:** Texas up to $10,000/day plus $250,000 if a minor accesses (129B.006)
- **How to catch it:** live-site + code. NSFW keywords, age-gate presence, verification vendor (Yoti, VerifyMy). (flag for review)
- **Status:** new
- **Sources:** [1](https://www.supremecourt.gov/opinions/24pdf/23-1122_3e04.pdf) [2](https://statutes.capitol.texas.gov/Docs/CP/htm/CP.129B.htm)

#### App store age signal laws (developer duties)
Texas's App Store Accountability Act (in effect after the 5th Circuit stay and Supreme Court's July 2026 refusal to block it) and Utah/Louisiana/Alabama versions require developers to use the store's age signal and get parental consent for minors.

- **Rule:** Tex. Bus. & Com. Code ch. 121 (SB 2420); Utah Code 13-75
- **Applies to:** apps distributed via app stores to users in those states
- **Cost:** unsourced
- **How to catch it:** code. Absence of Apple Declared Age Range API / Play Age Signals API calls in apps with minor users. (flag for review)
- **Status:** new
- **Sources:** [1](https://fpf.org/blog/comparing-enacted-app-store-accountability-acts/)

#### California Digital Age Assurance Act
From 1 Jan 2027, developers must request and honor the OS age bracket signal under AB 1043.

- **Rule:** Cal. Civ. Code 1798.500 et seq. (AB 1043, 2025)
- **Applies to:** app developers serving California users
- **Cost:** up to $2,500 per affected child negligent, $7,500 intentional (unsourced)
- **How to catch it:** code. Same signal as above. (flag for review)
- **Status:** new
- **Sources:** [1](https://leginfo.legislature.ca.gov/faces/billNavClient.xhtml?bill_id=202520260AB1043)

#### Companion chatbots and minors (California SB 243)
AI companion chatbots must disclose they are AI, run suicide-prevention protocols, remind minors to take breaks and block sexual content for minors. Private right of action.

- **Rule:** Cal. Bus. & Prof. Code 22601 et seq. (SB 243, 2025)
- **Applies to:** apps offering AI companions or persona chat
- **Cost:** $1,000 per violation statutory plus fees (unsourced in this search; per bill text)
- **How to catch it:** code. LLM calls with persona/character system prompts, no AI disclosure string, no crisis-referral logic. (flag for review)
- **Status:** new
- **Sources:** [1](https://epic.org/california-tech-legislation-roundup-numerous-privacy-and-ai-laws-enacted-and-six-vetoed/)

### Accessibility

#### Website fails WCAG (ADA Title III)
Blind or low-vision plaintiffs sue over missing alt text, unlabeled form fields, keyboard traps, low contrast. Serial filers target e-commerce and restaurants in NY, FL, IL.

- **Rule:** 42 U.S.C. 12182; DOJ guidance (March 2022) citing WCAG
- **Applies to:** businesses open to the public with a website, especially those with a physical location or e-commerce
- **Cost:** 3,117 federal website suits in 2025, up 27%  ; settlements typically five figures, unsourced
- **How to catch it:** live-site. axe-core WCAG 2.2 AA. (reliable)
- **Status:** already checked
- **Sources:** [1](https://www.ada.gov/resources/web-guidance/) [2](https://www.jdsupra.com/legalnews/federal-court-website-accessibility-1182174/)

#### California Unruh Act accessibility damages
Unruh adds $4,000 minimum statutory damages per visit for ADA violations; state-court suits in California carry this.

- **Rule:** Cal. Civ. Code 51, 52(a)
- **Applies to:** businesses serving California users
- **Cost:** $4,000 per violation minimum (Civ. Code 52)
- **How to catch it:** live-site. Same axe signal. (reliable)
- **Status:** already checked
- **Sources:** [1](https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=CIV&sectionNum=51) [2](https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=CIV&sectionNum=52)

#### New York State and City human rights law accessibility
NY plaintiffs add NYSHRL and NYCHRL claims; New York has the most website accessibility filings.

- **Rule:** N.Y. Exec. Law 296; N.Y.C. Admin. Code 8-107
- **Applies to:** businesses with NY users
- **Cost:** 1,021 federal website suits in NY in 2025
- **How to catch it:** live-site (same axe signal) (reliable)
- **Status:** already checked
- **Sources:** [1](https://www.jdsupra.com/legalnews/federal-court-website-accessibility-1182174/) [2](https://www.jdsupra.com/legalnews/federal-court-website-accessibility-1182174/)

#### Accessibility overlay used as the fix
Overlay widgets (accessiBe, UserWay, AudioEye toolbar) do not fix underlying code and have been named in suits; FTC fined accessiBe $1M (2025) for claiming its tool made sites compliant.

- **Rule:** ADA Title III; FTC Act 5 (accessiBe order)
- **Applies to:** sites relying on overlays
- **Cost:** accessiBe $1M FTC settlement
- **How to catch it:** live-site. Overlay script hosts (acsbapp.com, userway.org, etc.) and still failing axe tests. (reliable)
- **Status:** new
- **Sources:** [1](https://www.ftc.gov/news-events/news/press-releases/2025/01/ftc-order-requires-online-accessibility-company-accessibe-pay-1-million-misrepresenting-its-ai-powered-web) [2](https://www.ftc.gov/news-events/news/press-releases/2025/01/ftc-order-requires-online-accessibility-company-accessibe-pay-1-million-misrepresenting-its-ai-powered-web)

#### Claiming "ADA compliant" or "fully accessible"
Claims of full ADA/WCAG compliance on a failing site are deceptive and are quoted in complaints.

- **Rule:** FTC Act 5; state UDAP
- **Applies to:** any site
- **Cost:** unsourced
- **How to catch it:** live-site. Text "ADA compliant", "100% accessible", "WCAG compliant" with axe failures. (reliable)
- **Status:** new
- **Sources:** [1](https://www.ftc.gov/business-guidance/advertising-marketing)

#### Mobile app inaccessible
Apps without accessibility labels, dynamic type, or screen reader support draw Title III suits, especially companion apps of physical businesses (Robles v. Domino's covered the app).

- **Rule:** 42 U.S.C. 12182; Robles v. Domino's, 913 F.3d 898 (9th Cir. 2019)
- **Applies to:** consumer apps of businesses open to the public
- **Cost:** unsourced
- **How to catch it:** code + build. Missing accessibilityLabel/contentDescription on image buttons, fixed font sizes. (flag for review)
- **Status:** already checked
- **Sources:** [1](https://levelaccess.com/ninth-circuit-reverses-robles-v-dominos-pizza-llc-holds-ada-title-iii-suits-dont-violate-due-process-rights/)

#### No accessibility statement or contact
No way for disabled users to report barriers; not required by ADA text but cited by DOJ settlements and helps defense.

- **Rule:** DOJ settlements; WCAG 2.2 best practice
- **Applies to:** all sites
- **Cost:** unsourced
- **How to catch it:** live-site. Footer link "accessibility". (reliable)
- **Status:** already checked
- **Sources:** [1](https://www.ada.gov/resources/web-guidance/)

#### PDFs and videos without captions or tags
Menus, price lists and forms as untagged PDFs, and videos without captions, are common claims that automated page tests miss.

- **Rule:** ADA Title III; WCAG 1.2.2, 1.1.1
- **Applies to:** restaurants, schools, course creators
- **Cost:** unsourced
- **How to catch it:** live-site. Linked PDFs lacking tags (check StructTreeRoot); <video> without <track kind="captions">; YouTube embeds without cc_load_policy. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.w3.org/TR/WCAG22/)

### Calls, texts and email

#### SMS signup with no TCPA consent wording
Phone number field for marketing texts with no clear written consent: no disclosure of autodialed marketing texts, consent not a condition of purchase, frequency, "Msg & data rates may apply", STOP/HELP, link to terms/privacy. TCPA class actions are among the most common consumer suits.

- **Rule:** 47 U.S.C. 227(b), 227(c); 47 CFR 64.1200(a)(2), (f)(9); CTIA Messaging Principles
- **Applies to:** any business sending marketing texts (Klaviyo, Attentive, Postscript, Twilio)
- **Cost:** $500 per text, $1,500 if willful (47 U.S.C. 227(b)(3))
- **How to catch it:** live-site + code. tel input or SMS opt-in widget; missing "STOP", "msg & data rates", "not a condition of purchase", "autodialed/automated" wording; pre-checked box. (reliable)
- **Status:** on the roadmap
- **Sources:** [1](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-B/part-64/subpart-L/section-64.1200) [2](https://www.law.cornell.edu/uscode/text/47/227)

#### Pre-checked SMS or marketing consent box
Consent via pre-checked box is not prior express written consent, and is a dark pattern under state privacy laws.

- **Rule:** 47 CFR 64.1200(f)(9); 11 CCR 7004
- **Applies to:** forms with marketing consent checkboxes
- **Cost:** $500-$1,500 per text (47 U.S.C. 227)
- **How to catch it:** live-site + code. input[type=checkbox][checked] near marketing/SMS wording. (reliable)
- **Status:** new
- **Sources:** [1](https://www.law.cornell.edu/uscode/text/47/227)

#### Florida FTSA and Oklahoma OTSA texts
State mini-TCPAs cover "automated systems" more broadly than federal law; Oklahoma has 8pm-8am quiet hours and caps; Florida requires 15-day STOP cure before suit since 2023. Maryland's Stop the Spam Calls Act (2024) and others add exposure.

- **Rule:** Fla. Stat. 501.059; Okla. Stat. tit. 15 775C.1 et seq.; Md. Com. Law 14-4501
- **Applies to:** senders of marketing texts to FL, OK, MD (also WA, MI, NJ, others) residents
- **Cost:** $500 per violation statutory (Fla. Stat. 501.059(10))  ; OTSA class actions
- **How to catch it:** code. SMS send jobs without recipient-timezone quiet-hours logic; STOP handling present. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.goodwinlaw.com/en/insights/publications/2023/06/alerts-otherindustries-dpc-florida-amends-mini-tcpa) [2](https://www.flsenate.gov/Laws/Statutes/2024/501.059) [3](https://tcpaworld.com/2023/06/23/the-otsa-train-rolls-on-more-class-actions-pour-in-as-oklahoma-mini-tcpa-litigation-shifts-into-high-gear/)

#### Texting outside quiet hours
TCPA bars telephone solicitations before 8am or after 9pm recipient local time; Florida/Oklahoma/others narrow to 8am-8pm. Scheduled campaigns in server time violate this.

- **Rule:** 47 CFR 64.1200(c)(1); Fla. Stat. 501.616(6); Okla. Stat. tit. 15 775C.4
- **Applies to:** marketing SMS senders
- **Cost:** $500 per message (227(c)(5))
- **How to catch it:** code. Cron/scheduled sends with fixed UTC times and no per-recipient timezone. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-B/part-64/subpart-L/section-64.1200) [2](https://www.law.cornell.edu/uscode/text/47/227)

#### Opt-out (STOP) not honored promptly
FCC's 2024 revocation rule (effective April 2025) requires honoring opt-out by any reasonable means within 10 business days.

- **Rule:** 47 CFR 64.1200(a)(10) (2024 order)
- **Applies to:** SMS and call senders
- **Cost:** $500-$1,500 per message
- **How to catch it:** code. Inbound SMS webhook with no STOP/UNSUBSCRIBE/CANCEL/END/QUIT handling and suppression list. (flag for review)
- **Status:** new
- **Sources:** [1](https://docs.fcc.gov/public/attachments/FCC-24-24A1.pdf)

#### Calling/texting numbers on the Do Not Call registry
Marketing texts or calls to numbers on the National DNC list without written consent or an established business relationship; texts count as calls.

- **Rule:** 47 CFR 64.1200(c)(2); 16 CFR 310.4(b)(1)(iii) (TSR)
- **Applies to:** outbound sales texting/calling
- **Cost:** $500 per message (227(c)(5)); TSR $53,088 per call
- **How to catch it:** manual. "Do you scrub lists against the National DNC registry?" (check by hand)
- **Status:** new
- **Sources:** [1](https://www.ftc.gov/legal-library/browse/rules/telemarketing-sales-rule)

#### AI voice calls without consent
FCC ruled (Feb 2024) AI-generated voices are "artificial or prerecorded voice" under TCPA, so AI outbound calls need prior express (written for marketing) consent.

- **Rule:** 47 U.S.C. 227(b)(1); FCC Declaratory Ruling FCC 24-17
- **Applies to:** apps using AI voice agents for outbound calls
- **Cost:** $500-$1,500 per call
- **How to catch it:** code. Outbound call APIs (Twilio calls.create, Vapi, Retell, Bland) with TTS. (flag for review)
- **Status:** new
- **Sources:** [1](https://docs.fcc.gov/public/attachments/FCC-24-17A1.pdf)

#### Marketing email missing unsubscribe or postal address (CAN-SPAM)
Commercial email lacking a working opt-out, a valid physical postal address, honest From/subject lines, or opt-outs not honored within 10 business days.

- **Rule:** 15 U.S.C. 7704; 16 CFR Part 316
- **Applies to:** anyone sending commercial email
- **Cost:** up to $53,088 per email  ; Verkada $2.95M
- **How to catch it:** code. Email templates (React Email, MJML, Handlebars, ESP JSON) lacking unsubscribe link/merge tag or address. (reliable)
- **Status:** on the roadmap
- **Sources:** [1](https://www.ftc.gov/business-guidance/resources/can-spam-act-compliance-guide-business) [2](https://www.ftc.gov/business-guidance/resources/can-spam-act-compliance-guide-business)

#### California anti-spam law (misleading headers)
California allows recipients to sue for $1,000 per email with falsified or misrepresented header info or misleading subject lines; not fully preempted by CAN-SPAM for falsity.

- **Rule:** Cal. Bus. & Prof. Code 17529.5
- **Applies to:** commercial email to California addresses
- **Cost:** $1,000 per email (17529.5(b)(1)(B))
- **How to catch it:** code. From name not matching the brand; "RE:" or "FWD:" in marketing subjects. (flag for review)
- **Status:** new
- **Sources:** [1](https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=BPC&sectionNum=17529.5) [2](https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=BPC&sectionNum=17529.5)

#### Refer-a-friend / tell-a-friend email
If a business offers a reward for forwarding or sends emails to friends' addresses entered by users, the business is the "sender" and CAN-SPAM applies.

- **Rule:** 16 CFR 316.2(m), 316.5
- **Applies to:** apps with invite/referral flows
- **Cost:** up to $53,088 per email
- **How to catch it:** code. Invite endpoints that send email to user-entered addresses with promotional content and no unsubscribe. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.ftc.gov/business-guidance/resources/can-spam-act-compliance-guide-business)

### Subscriptions and pricing

#### Auto-renewal terms not shown clearly before purchase
Subscription checkout without clear and conspicuous disclosure that it renews, the price, frequency, cancellation method, and trial end, near the buy button. California ARL suits are common.

- **Rule:** 15 U.S.C. 8403 (ROSCA); Cal. Bus. & Prof. Code 17602(a)(1); N.Y. Gen. Bus. Law 527-a; ~30 state ARLs
- **Applies to:** any recurring billing (Stripe Billing, Paddle, LemonSqueezy, RevenueCat)
- **Cost:** ROSCA violations up to $53,088 each; FTC Amazon Prime $2.5B settlement (Sept 2025)
- **How to catch it:** live-site + code. Stripe subscription/price recurring in code; checkout page lacking "renews", "per month", "cancel anytime" text near the CTA. (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://btlaw.com/en/insights/alerts/2025/california-expands-automatic-renewal-law-new-requirements-now-in-effect) [2](https://www.ftc.gov/news-events/news/press-releases/2025/09/ftc-secures-historic-25-billion-settlement-against-amazon)

#### No express affirmative consent to renewal
California (from July 2025) requires express affirmative consent to the renewal terms, separate from other terms acceptance in practice; ROSCA requires express informed consent.

- **Rule:** Cal. Bus. & Prof. Code 17602(a)(2) (AB 2863); 15 U.S.C. 8403(2)
- **Applies to:** subscriptions sold to Californians
- **Cost:** unsourced
- **How to catch it:** live-site + code. Checkout with no checkbox or explicit button wording ("Start subscription, renews at $X/mo"). (flag for review)
- **Status:** new
- **Sources:** [1](https://www.cooley.com/news/insight/2025/2025-06-04-california-automatic-renewal-law-amendments-take-effect-on-july-1-2025)

#### No online cancellation path
Customers who signed up online must be able to cancel online, immediately, without calling or chatting; California allows a single save offer only if the user can decline and proceed.

- **Rule:** Cal. Bus. & Prof. Code 17602(d); N.Y. GBL 527-a(4); Minn. Stat. 325G.56-.62 (2025); 15 U.S.C. 8403(3)
- **Applies to:** online subscriptions
- **Cost:** unsourced (FTC v. Adobe pending; Amazon $2.5B above)
- **How to catch it:** code + live-site. Account pages lacking a cancel route or Stripe customer portal link; cancel flows that only show "contact us". (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://www.cooley.com/news/insight/2025/2025-06-04-california-automatic-renewal-law-amendments-take-effect-on-july-1-2025)

#### Free trial converts without notice
Free trials converting to paid need disclosure of when and how much, and some states require a reminder before conversion (CA for trials over 31 days, NY, VA, CO, others).

- **Rule:** Cal. Bus. & Prof. Code 17602(b); Va. Code 59.1-207.46; Colo. Rev. Stat. 6-1-732
- **Applies to:** trial offers
- **Cost:** unsourced
- **How to catch it:** code. Stripe trial_period_days with no reminder email job/template. (flag for review)
- **Status:** new
- **Sources:** [1](https://fenwick.com/insights/publications/california-tightens-requirements-for-automatically-renewing-subscriptions)

#### Post-purchase acknowledgment email missing
ARLs require an acknowledgment, in a retainable form, with terms and how to cancel; and annual reminders for CA subscriptions (AB 2863) plus 15-45 day notice before renewal for terms of a year or more.

- **Rule:** Cal. Bus. & Prof. Code 17602(a)(3), (b)
- **Applies to:** subscriptions
- **Cost:** unsourced
- **How to catch it:** code. Subscription created webhook without a confirmation email template mentioning cancellation. (flag for review)
- **Status:** new
- **Sources:** [1](https://dwt.com/insights/2024/10/ab-2863-updates-california-automatic-renewal-law)

#### Hidden or drip-priced mandatory fees (California SB 478)
Advertised price excludes mandatory fees (service, processing, convenience) added at checkout. Private class actions allowed under CLRA.

- **Rule:** Cal. Civ. Code 1770(a)(29); FTC Rule on Unfair or Deceptive Fees, 16 CFR Part 464 (live-event tickets and short-term lodging only); Minn., Colo., Mass., Va. junk fee laws
- **Applies to:** any California-facing seller; FTC rule only for tickets and short-term rentals
- **Cost:** CLRA actual damages, punitive and fees; class actions filed
- **How to catch it:** code + live-site. Checkout code adding "service fee"/"processing fee"/"convenience fee" line items not in listed price. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.oag.ca.gov/news/press-releases/landmark-price-transparency-law-set-go-effect-july-1-attorney-general-bonta) [2](https://www.mytotalretail.com/article/the-price-is-not-right-early-lawsuits-signal-strict-enforcement-of-californias-new-drip-pricing-law)

#### Fake urgency and countdown timers
Timers that reset, fake "only 2 left" stock, or fake "X people viewing" are deceptive dark patterns the FTC targets.

- **Rule:** FTC Act 5; FTC "Bringing Dark Patterns to Light" (2022); state UDAP
- **Applies to:** e-commerce
- **Cost:** unsourced
- **How to catch it:** live-site + code. Countdown widgets that restart on reload; random-number "viewers" scripts (Math.random in stock/viewers widgets); known urgency apps (Hurrify, FOMO). (flag for review)
- **Status:** new
- **Sources:** [1](https://www.ftc.gov/reports/bringing-dark-patterns-light)

#### Fake "was" prices / reference pricing
Strike-through "was $X" prices that were never charged violate federal guides and California's law that the former price must be the prevailing price in the prior 3 months.

- **Rule:** 16 CFR 233.1; Cal. Bus. & Prof. Code 17501
- **Applies to:** retailers
- **Cost:** unsourced
- **How to catch it:** live-site. <s>/<del> price elements; manual check of price history. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.ecfr.gov/current/title-16/chapter-I/subchapter-B/part-233)

#### Surveillance / algorithmic pricing disclosure (New York)
New York's Algorithmic Pricing Disclosure Act (in force Nov 2025) requires "THIS PRICE WAS SET BY AN ALGORITHM USING YOUR PERSONAL DATA" when personalized pricing is used.

- **Rule:** N.Y. Gen. Bus. Law 349-a
- **Applies to:** sellers using personal data to set prices for New York consumers
- **Cost:** up to $1,000 per violation (unsourced in this search)
- **How to catch it:** code. Price computed from user attributes/location/history. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.nysenate.gov/legislation/laws/GBS/349-A)

### Advertising and FTC Act

#### Fake or bought reviews (Consumer Review Rule)
Fake reviews, AI-written testimonials, reviews by insiders without disclosure, suppressing negative reviews, or buying reviews. FTC sent its first warning letters under the rule in Dec 2025.

- **Rule:** 16 CFR Part 465
- **Applies to:** any business displaying reviews or testimonials
- **Cost:** $53,088 per violation (2025)
- **How to catch it:** live-site + code (review). Hardcoded testimonial arrays in source, placeholder/stock avatars, identical star counts; review widget filters showing only 4-5 stars. (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://www.ecfr.gov/current/title-16/chapter-I/subchapter-D/part-465) [2](https://www.kelleydrye.com/viewpoints/blogs/ad-law-access/ftc-warns-companies-of-potential-violations-of-the-consumer-review-rule)

#### Review gating or suppression
Asking only happy customers for public reviews, or hiding low ratings, is banned review suppression.

- **Rule:** 16 CFR 465.7; Consumer Review Fairness Act 15 U.S.C. 45b (contract gag clauses)
- **Applies to:** businesses with review flows
- **Cost:** $53,088 per violation
- **How to catch it:** code. Logic sending a review-request link only when rating >= 4. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.ecfr.gov/current/title-16/chapter-I/subchapter-D/part-465)

#### Non-disparagement clause in terms (CRFA)
Terms that ban or penalize customer reviews are void and illegal.

- **Rule:** 15 U.S.C. 45b; Cal. Civ. Code 1670.8
- **Applies to:** any business with form contracts
- **Cost:** Cal. Civ. Code 1670.8: $2,500 first, $5,000 after
- **How to catch it:** live-site. Terms text "disparage", "negative review", "review penalty". (reliable)
- **Status:** new
- **Sources:** [1](https://www.ftc.gov/business-guidance/resources/consumer-review-fairness-act-what-businesses-need-know) [2](https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=CIV&sectionNum=1670.8)

#### Influencer or affiliate disclosure missing
Affiliate links and paid endorsements without clear "ad"/"I earn a commission" disclosures near the claim.

- **Rule:** 16 CFR Part 255 (Endorsement Guides, 2023)
- **Applies to:** sites with affiliate links, sponsored posts, ambassador programs
- **Cost:** unsourced
- **How to catch it:** live-site. Affiliate URL patterns (amzn.to, tag=, ?ref=, impact.com, shareasale) with no disclosure text on the page. (reliable)
- **Status:** new
- **Sources:** [1](https://www.ftc.gov/business-guidance/resources/ftcs-endorsement-guides-what-people-are-asking)

#### Unsubstantiated or risky marketing claims
"Guaranteed", "#1", "clinically proven", "doctor recommended", "cures", "risk-free", income claims, "military-grade encryption", "HIPAA compliant", "GDPR compliant" without evidence.

- **Rule:** FTC Act 5, 12; FTC Policy Statement on Substantiation; FTC Business Opportunity Rule 16 CFR 437 (income claims)
- **Applies to:** any site
- **Cost:** unsourced
- **How to catch it:** live-site. Phrase list on marketing pages. (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://www.ftc.gov/legal-library/browse/ftc-policy-statement-regarding-advertising-substantiation)

#### AI capability claims ("AI washing")
Claiming a product uses AI, replaces lawyers, or earns money with AI without proof. FTC's Operation AI Comply (Sept 2024) hit DoNotPay ($193k) and others.

- **Rule:** FTC Act 5
- **Applies to:** any AI product
- **Cost:** DoNotPay $193,000
- **How to catch it:** live-site. "AI lawyer", "replace your doctor", "guaranteed income", "100% accurate" near AI wording. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.ftc.gov/news-events/news/press-releases/2024/09/ftc-announces-crackdown-deceptive-ai-claims-schemes) [2](https://www.ftc.gov/news-events/news/press-releases/2024/09/ftc-announces-crackdown-deceptive-ai-claims-schemes)

#### "Made in USA" claims
Unqualified "Made in USA" requires all or virtually all US content; FTC rule makes violations penalty-eligible.

- **Rule:** 16 CFR Part 323; Cal. Bus. & Prof. Code 17533.7
- **Applies to:** product sellers
- **Cost:** $53,088 per violation (rule)
- **How to catch it:** live-site. Phrase "Made in USA"/"Made in America" or flag icons near product. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.ecfr.gov/current/title-16/chapter-I/subchapter-B/part-323)

#### Green / environmental claims
"Eco-friendly", "carbon neutral", "biodegradable" without substantiation; California requires disclosure of offset details.

- **Rule:** 16 CFR Part 260 (Green Guides); Cal. Health & Safety Code 44475 (AB 1305)
- **Applies to:** product sellers
- **Cost:** AB 1305 up to $2,500/day (unsourced in this search)
- **How to catch it:** live-site. Phrase list. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.ecfr.gov/current/title-16/chapter-I/subchapter-B/part-260)

#### Data security or privacy promises not kept
"Bank-level security", "end-to-end encrypted", "we never share your data" while code shows otherwise; FTC deception cases (Zoom, Chegg).

- **Rule:** FTC Act 5
- **Applies to:** any app
- **Cost:** unsourced
- **How to catch it:** live-site + code. Claims compared to code (no E2E crypto library; analytics SDKs present). (flag for review)
- **Status:** new
- **Sources:** [1](https://www.ftc.gov/business-guidance/privacy-security)

#### Dark patterns in signup and consent
Confirmshaming ("No, I don't want to save money"), hidden opt-outs, forced continuity, sneaking items into carts.

- **Rule:** FTC Act 5; 11 CCR 7004 (CA); Colo. Rule 7.09; Conn. Gen. Stat. 42-515(12)
- **Applies to:** any site
- **Cost:** Epic Games $245M FTC dark patterns refunds (2022)
- **How to catch it:** live-site. Decline link text with shaming words; pre-added cart items; hidden close buttons. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.ftc.gov/reports/bringing-dark-patterns-light) [2](https://www.ftc.gov/news-events/news/press-releases/2022/12/fortnite-video-game-maker-epic-games-pay-more-half-billion-dollars-over-ftc-allegations)

#### Business contact details missing
California requires online sellers to show the seller's legal name and address (or a way to get it); many state laws and the INFORM Act for marketplaces require seller identity.

- **Rule:** Cal. Civ. Code 1789.3; INFORM Consumers Act 15 U.S.C. 45f (marketplaces)
- **Applies to:** online sellers to Californians; marketplaces with high-volume third-party sellers
- **Cost:** unsourced
- **How to catch it:** live-site. Footer/contact page with no address, legal entity, or email. (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=CIV&sectionNum=1789.3)

#### Refund/return policy not posted
California requires a conspicuous return policy if the seller doesn't give full refund within 7 days; New York requires posting refund policy; Florida and others similar.

- **Rule:** Cal. Civ. Code 1723; N.Y. Gen. Bus. Law 218-a; Fla. Stat. 501.142
- **Applies to:** retail sellers
- **Cost:** NY up to $100 per violation (GBL 218-a) unsourced outcomes
- **How to catch it:** live-site. Shop/Stripe detected and no "refund"/"returns" page. (reliable)
- **Status:** on the roadmap
- **Sources:** [1](https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=CIV&sectionNum=1723)

#### Shipping time promises (Mail Order Rule)
Not shipping within stated time (or 30 days if none) without offering consent to delay or a refund.

- **Rule:** 16 CFR Part 435
- **Applies to:** online sellers of physical goods
- **Cost:** $53,088 per violation (rule)
- **How to catch it:** live-site + manual. Shipping time claims on pages; manual for practice. (check by hand)
- **Status:** new
- **Sources:** [1](https://www.ftc.gov/business-guidance/resources/business-guide-ftcs-mail-internet-or-telephone-order-merchandise-rule)

#### Sweepstakes or giveaway without official rules
Giveaways requiring purchase (illegal lottery), no "no purchase necessary" alternative, no official rules; NY and FL require registration and bonding for prizes over $5,000; Rhode Island for retail over $500.

- **Rule:** N.Y. Gen. Bus. Law 369-e; Fla. Stat. 849.094; state lottery laws; DMPEA 39 U.S.C. 3001(k)
- **Applies to:** sites running contests or giveaways
- **Cost:** unsourced
- **How to catch it:** live-site. "giveaway", "sweepstakes", "win" with no "official rules" or "no purchase necessary". (flag for review)
- **Status:** new
- **Sources:** [1](https://www.dos.ny.gov/)

#### Gift cards with expiry or fees
Gift cards expiring under 5 years or charging dormancy fees violate federal law; California bans expiry entirely.

- **Rule:** 15 U.S.C. 1693l-1 (CARD Act); 12 CFR 1005.20; Cal. Civ. Code 1749.5
- **Applies to:** sellers of gift cards
- **Cost:** unsourced
- **How to catch it:** live-site + code. Gift card pages with "expires" text. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.ecfr.gov/current/title-12/chapter-X/part-1005/subpart-A/section-1005.20)

### AI and bots

#### Undisclosed bot in sales or political chat (California SB 1001)
Using a bot to incentivize a sale or influence a vote while hiding that it is a bot.

- **Rule:** Cal. Bus. & Prof. Code 17940-17943
- **Applies to:** sites with chatbots selling to Californians
- **Cost:** UCL penalties up to $2,500 per violation (Bus. & Prof. Code 17206) unsourced outcomes
- **How to catch it:** live-site + code. Chat widget or LLM chat endpoint with no "AI"/"bot"/"virtual assistant" disclosure. (flag for review)
- **Status:** new
- **Sources:** [1](https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=BPC&sectionNum=17941)

#### AI disclosure in regulated interactions (Utah, other states)
Utah's AI Policy Act requires disclosing generative AI when asked (and up front in regulated occupations); Maine and others added chatbot disclosure; Texas TRAIGA (Jan 2026) bans certain AI uses (manipulation to self-harm, CSAM, unlawful discrimination).

- **Rule:** Utah Code 13-75-103; 10 M.R.S. 1500-RR (Maine 2025); Tex. Bus. & Com. Code ch. 551 (TRAIGA)
- **Applies to:** consumer-facing AI chat
- **Cost:** Utah $2,500 per violation (unsourced in this search)
- **How to catch it:** code. LLM chat endpoints without disclosure string. (flag for review)
- **Status:** new
- **Sources:** [1](https://le.utah.gov/xcode/Title13/Chapter75/13-75.html)

#### AI-generated content provenance (California AI Transparency Act)
Large genAI providers (1M+ monthly users) must offer detection tools and embed latent disclosures in images/video/audio; delayed to Aug 2026 by AB 853.

- **Rule:** Cal. Bus. & Prof. Code 22757 et seq. (SB 942, AB 853)
- **Applies to:** genAI image/video/audio providers with 1M+ monthly California users
- **Cost:** $5,000 per violation per day (unsourced in this search)
- **How to catch it:** code. Image/video generation endpoints; C2PA/watermark absent. (flag for review)
- **Status:** new
- **Sources:** [1](https://pillsburylaw.com/en/news-and-insights/new-california-ai-laws.html)

#### AI hiring tools (NYC AEDT, Illinois, Colorado)
Using automated tools to screen job applicants in NYC requires an annual bias audit, public summary, and candidate notice; Illinois HB 3773 (Jan 2026) bans discriminatory AI use and requires notice; Illinois AI Video Interview Act needs consent.

- **Rule:** N.Y.C. Admin. Code 20-870 to 20-874 (Local Law 144); 820 ILCS 42; 775 ILCS 5/2-102(L)
- **Applies to:** sites with careers pages using AI screening, or HR-tech products
- **Cost:** NYC $500-$1,500 per violation per day (20-873)
- **How to catch it:** code + live-site. Resume parsing/LLM scoring on application routes; ATS vendor with AI scoring; careers page lacking AEDT notice. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.nyc.gov/site/dca/about/automated-employment-decision-tools.page) [2](https://www.nyc.gov/site/dca/about/automated-employment-decision-tools.page)

#### Deepfakes and right of publicity
Using a real person's voice or likeness (AI voice clone, celebrity image) in ads without consent. Tennessee ELVIS Act, California Civ. Code 3344, NY Civ. Rights Law 50-51; federal TAKE IT DOWN Act (2025) requires platforms to remove nonconsensual intimate imagery within 48 hours (compliance May 2026).

- **Rule:** Cal. Civ. Code 3344; Tenn. Code 47-25-1101 (ELVIS Act); TAKE IT DOWN Act, Pub. L. 119-12
- **Applies to:** AI image/voice apps; any site using faces in marketing; platforms hosting user images
- **Cost:** Cal. Civ. Code 3344 greater of $750 or actual damages plus profits
- **How to catch it:** code + manual. Voice clone/face swap APIs; platforms with image uploads lacking an NCII takedown form. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.congress.gov/bill/119th-congress/senate-bill/146) [2](https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=CIV&sectionNum=3344)

### Content, IP and platform liability

#### No DMCA designated agent
Sites hosting user uploads lose safe harbor without an agent registered with the Copyright Office (renew every 3 years, $6) and listed on the site.

- **Rule:** 17 U.S.C. 512(c)(2); 37 CFR 201.38
- **Applies to:** any site or app with user-generated content
- **Cost:** statutory damages up to $150,000 per work willful (17 U.S.C. 504(c))
- **How to catch it:** live-site + code (upload features) + manual (registration lookup at dmca.copyright.gov). Terms lacking "DMCA"/"copyright agent". (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://www.copyright.gov/dmca-directory/) [2](https://www.law.cornell.edu/uscode/text/17/504)

#### No repeat-infringer policy
DMCA safe harbor also requires adopting and reasonably implementing a policy to terminate repeat infringers (Cox, BMG cases).

- **Rule:** 17 U.S.C. 512(i)(1)(A)
- **Applies to:** UGC platforms
- **Cost:** see 504(c)
- **How to catch it:** live-site. Terms lacking "repeat infringer". (reliable)
- **Status:** new
- **Sources:** [1](https://www.law.cornell.edu/uscode/text/17/512)

#### Unlicensed images, fonts or music
Stock photos copied from Google Images draw demand letters (Getty, PicRights, Copytrack); commercial fonts embedded without a web license; background music in videos.

- **Rule:** 17 U.S.C. 106, 504
- **Applies to:** any site
- **Cost:** up to $150,000 per work willful (504(c)); demand letters unsourced
- **How to catch it:** live-site + code. Image metadata (IPTC copyright, Getty/Shutterstock IDs in filenames or watermarks); @font-face for commercial families (Helvetica Neue, Gotham, Proxima Nova) self-hosted without license file. (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://www.copyright.gov/help/faq/faq-infringement.html)

#### Trademark conflict in name or domain
Product name or domain confusingly similar to a registered mark; cease-and-desist forcing a rebrand. Using others' marks in ad keywords or meta tags.

- **Rule:** 15 U.S.C. 1114, 1125(a), 1125(d) (ACPA up to $100,000 per domain)
- **Applies to:** every startup
- **Cost:** ACPA $1,000-$100,000 per domain (15 U.S.C. 1117(d))
- **How to catch it:** manual (with live-site help: query USPTO for the brand name). (check by hand)
- **Status:** new
- **Sources:** [1](https://www.uspto.gov/trademarks/search) [2](https://www.law.cornell.edu/uscode/text/15/1117)

#### GPL/AGPL code in a closed product
Shipping GPL code in a distributed app, or running AGPL code as a network service, triggers source-disclosure obligations; failure is copyright infringement (Artifex v. Hancom).

- **Rule:** 17 U.S.C. 501; GPL-3.0 s.4-6; AGPL-3.0 s.13
- **Applies to:** apps and SaaS with copyleft dependencies
- **Cost:** unsourced
- **How to catch it:** code. Lockfile licenses (license-checker / package.json "license"), flag GPL/AGPL/SSPL in shipped dependencies; app bundles too. (reliable)
- **Status:** new
- **Sources:** [1](https://www.gnu.org/licenses/agpl-3.0.html)

#### Missing open-source attribution notices
MIT, BSD, Apache licenses require keeping copyright and license notices in distributed copies; apps often ship none.

- **Rule:** MIT/BSD notice condition; Apache-2.0 s.4
- **Applies to:** distributed apps (mobile, desktop, bundled JS)
- **Cost:** unsourced
- **How to catch it:** code + build. No licenses/acknowledgements screen or third-party notices file. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.apache.org/licenses/LICENSE-2.0)

#### Scraped or AI training data without rights
Scraping sites against their terms or using copyrighted content to train/fine-tune or display; suits under copyright, contract and CFAA.

- **Rule:** 17 U.S.C. 501; 18 U.S.C. 1030; site terms
- **Applies to:** apps that scrape or ingest third-party content
- **Cost:** unsourced
- **How to catch it:** code. Scraping libraries (puppeteer, cheerio, scrapy) against third-party domains. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.copyright.gov/ai/)

#### Section 230 limits (own content, design defects, promises)
Section 230 does not protect content you create (AI-generated outputs arguably yours), promises to remove content (Barnes v. Yahoo), product design defect claims, IP, or federal criminal law. FOSTA carve-out for sex trafficking.

- **Rule:** 47 U.S.C. 230(c), (e)
- **Applies to:** UGC platforms and AI apps
- **Cost:** unsourced
- **How to catch it:** manual. "Does your app generate content with AI or promise to remove content?" (check by hand)
- **Status:** new
- **Sources:** [1](https://www.law.cornell.edu/uscode/text/47/230)

#### No way to report illegal content or CSAM
Providers who learn of CSAM must report to NCMEC; platforms without reporting tools miss it; TAKE IT DOWN Act requires an NCII notice-and-removal process.

- **Rule:** 18 U.S.C. 2258A; TAKE IT DOWN Act s.3
- **Applies to:** platforms hosting user images/video
- **Cost:** 18 U.S.C. 2258A(e): up to $850,000 first failure for large providers, $600,000 smaller (REPORT Act 2024)
- **How to catch it:** code. Image upload features with no report endpoint/button. (flag for review)
- **Status:** already checked
- **Sources:** [1](https://www.law.cornell.edu/uscode/text/18/2258A) [2](https://www.law.cornell.edu/uscode/text/18/2258A)

### Terms, contracts and disputes

#### Terms of service missing
No terms means no arbitration, no liability limits, no license terms, no DMCA process.

- **Rule:** contract law
- **Applies to:** all sites and apps
- **Cost:** unsourced
- **How to catch it:** live-site. Footer link "terms". (reliable)
- **Status:** already checked
- **Sources:** [1](https://www.law.cornell.edu/wex/contract)

#### Browsewrap instead of clickwrap
Terms only linked in the footer are usually unenforceable; courts (Berman v. Freedom Financial, 9th Cir. 2022) require conspicuous notice next to the action button and an unambiguous assent action. Arbitration and class waivers then fail.

- **Rule:** Berman v. Freedom Fin. Network, 30 F.4th 849 (9th Cir. 2022); Nguyen v. Barnes & Noble (9th Cir. 2014)
- **Applies to:** sites relying on arbitration or liability limits
- **Cost:** unsourced (lost arbitration often means facing a class action)
- **How to catch it:** live-site + code. Signup/checkout buttons with no adjacent "By clicking X you agree to Terms" text with a visible link, or a checkbox. (reliable)
- **Status:** new
- **Sources:** [1](https://cdn.ca9.uscourts.gov/datastore/opinions/2022/03/30/21-16499.pdf)

#### Arbitration clause invites mass arbitration
An arbitration clause with a class waiver but no mass-arbitration protocol lets plaintiff firms file thousands of individual arbitrations, each costing the company AAA/JAMS fees.

- **Rule:** FAA 9 U.S.C. 2; AAA Mass Arbitration Supplementary Rules; Cal. Code Civ. Proc. 1281.97 (30-day fee payment rule)
- **Applies to:** consumer terms with arbitration
- **Cost:** unsourced
- **How to catch it:** live-site. Terms contain "arbitration" and "class action waiver" but no "mass arbitration"/"bellwether" provision. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.adr.org/sites/default/files/Mass_Arbitration_Supplementary_Rules.pdf)

#### Unenforceable or illegal terms
Clauses waiving all warranties for consumers in states that bar it, unilateral modification without notice, waiving statutory rights, or public injunctive relief waivers (McGill, Cal.) void the clause or the whole arbitration agreement.

- **Rule:** McGill v. Citibank, 2 Cal.5th 945 (2017); N.J. TCCWNA N.J.S.A. 56:12-15 ($100 per consumer)
- **Applies to:** consumer terms
- **Cost:** TCCWNA $100 per aggrieved consumer (56:12-17)
- **How to catch it:** live-site. Terms phrases like "to the fullest extent" without "some jurisdictions do not allow" savings clause; "we may change these terms at any time without notice". (flag for review)
- **Status:** new
- **Sources:** [1](https://law.justia.com/cases/california/supreme-court/2017/s224086.html) [2](https://law.justia.com/codes/new-jersey/title-56/section-56-12-17/)

#### Minors entering contracts
Contracts with minors are voidable; teen users can disaffirm terms (R.A. v. Epic Games).

- **Rule:** Cal. Fam. Code 6710
- **Applies to:** apps with teen users and paid features
- **Cost:** unsourced
- **How to catch it:** code. No age check before purchases. (flag for review)
- **Status:** new
- **Sources:** [1](https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=FAM&sectionNum=6710)

#### Copying another company's terms or privacy policy
A copied policy names another company, lists practices you don't have, and is itself copyright infringement; misstatements become deception.

- **Rule:** FTC Act 5; 17 U.S.C. 501
- **Applies to:** AI-generated or template policies
- **Cost:** unsourced
- **How to catch it:** live-site. Policy text mentions a company name or domain different from the site's own; leftover placeholders ("[Company Name]", "Lorem ipsum"). (reliable)
- **Status:** new
- **Sources:** [1](https://www.ftc.gov/business-guidance/privacy-security)

### Data security, breach and data brokers

#### No breach notification process
All 50 states require notifying affected residents (some within 30 days: CO, FL, WA, ME; CA with AG copy for 500+); many small companies don't know until sued.

- **Rule:** Cal. Civ. Code 1798.82; N.Y. Gen. Bus. Law 899-aa; Fla. Stat. 501.171; all states
- **Applies to:** anyone holding personal information (name + SSN/ID/account/medical/login credentials)
- **Cost:** unsourced (CCPA 1798.150 adds $100-$750 per consumer per incident statutory damages
- **How to catch it:** manual. "Do you have a written breach response plan?" (check by hand)
- **Status:** new
- **Sources:** [1](https://www.ncsl.org/technology-and-communication/security-breach-notification-laws) [2](https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=CIV&sectionNum=1798.150)

#### CCPA data breach private right of action
A breach of unencrypted, unredacted personal info caused by failure to maintain reasonable security gives Californians statutory damages without proving harm.

- **Rule:** Cal. Civ. Code 1798.150
- **Applies to:** CCPA-covered businesses
- **Cost:** $100-$750 per consumer per incident (1798.150(a)(1)(A))
- **How to catch it:** code. Plaintext storage of sensitive fields (SSN, password columns not hashed), public buckets, open DB rules (cross-reference security catalog). (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=CIV&sectionNum=1798.150)

#### "Reasonable security" program duties (NY SHIELD, Mass. 201 CMR 17)
NY SHIELD requires reasonable administrative, technical and physical safeguards for NY residents' data; Massachusetts requires a written information security program (WISP), encryption in transit and on laptops. FTC Safeguards Rule for non-bank financial apps.

- **Rule:** N.Y. Gen. Bus. Law 899-bb; 201 CMR 17.00; 16 CFR Part 314 (fintech, tax prep, lenders)
- **Applies to:** anyone holding NY/MA residents' private info; financial apps
- **Cost:** NY up to $5,000 per violation (899-bb(2)(d))
- **How to catch it:** manual + code (encryption at rest config, password hashing). (check by hand)
- **Status:** new
- **Sources:** [1](https://www.mass.gov/regulations/201-CMR-1700-standards-for-the-protection-of-personal-information-of-ma-residents) [2](https://www.nysenate.gov/legislation/laws/GBS/899-BB)

#### SSN handling
Displaying full SSNs, requiring SSN transmitted over the internet without encryption, or using SSN as login is unlawful in many states.

- **Rule:** Cal. Civ. Code 1798.85; N.Y. Gen. Bus. Law 399-ddd
- **Applies to:** apps collecting SSNs
- **Cost:** unsourced
- **How to catch it:** code. ssn fields stored or rendered unmasked; ssn in URLs. (flag for review)
- **Status:** new
- **Sources:** [1](https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=CIV&sectionNum=1798.85)

#### Data broker not registered (California Delete Act and others)
A business that sells personal info of consumers it has no direct relationship with must register (CA, TX, OR, VT) and, in California, process DROP deletion requests every 45 days from 1 Aug 2026.

- **Rule:** Cal. Civ. Code 1798.99.80-.89; Tex. Bus. & Com. Code ch. 509; Or. Rev. Stat. 646A.593; 9 V.S.A. 2430
- **Applies to:** lead-gen, people-search, enrichment, scraping-for-sale startups
- **Cost:** $200 per day per unprocessed deletion request (CA)  ; first enforcement Aug 2026
- **How to catch it:** code + manual. Data enrichment APIs (Clearbit, Apollo, People Data Labs) plus resale endpoints; ask about business model. (flag for review)
- **Status:** new
- **Sources:** [1](https://cppa.ca.gov/data_brokers) [2](https://privacy.ca.gov/drop-for-data-brokers/) [3](https://www.gov.ca.gov/2026/08/13/icymi-california-takes-historic-action-against-data-brokers/)

#### PCI DSS card data handling
Handling raw card numbers on your own server makes you PCI-scoped; contracts with processors impose fines and liability after breaches. Not law, but contractually binding and Nevada/Washington reference it.

- **Rule:** PCI DSS v4.0.1; Nev. Rev. Stat. 603A.215; RCW 19.255.020
- **Applies to:** sellers taking cards
- **Cost:** unsourced
- **How to catch it:** code. Card number inputs posted to own backend instead of Stripe Elements/Checkout iframe; card fields in DB schema. (reliable)
- **Status:** new
- **Sources:** [1](https://www.pcisecuritystandards.org/document_library/)

#### Gramm-Leach-Bliley privacy notice (fintech)
Fintech apps that are "financial institutions" (lending, budgeting with account aggregation, tax prep) need a GLBA privacy notice and Safeguards Rule program with a qualified individual and breach notice to the FTC for 500+ customers.

- **Rule:** 15 U.S.C. 6801-6809; 16 CFR 313 (Reg P via CFPB 12 CFR 1016); 16 CFR 314.4(j)
- **Applies to:** fintech
- **Cost:** unsourced
- **How to catch it:** code. Plaid/MX/Finicity SDKs plus no GLBA notice. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.ftc.gov/business-guidance/resources/ftc-safeguards-rule-what-your-business-needs-know)

#### CFPB open banking / Section 1033 (fintech)
Rule on personal financial data rights is being reconsidered in 2025-2026; compliance dates stayed. Monitor only.

- **Rule:** 12 CFR Part 1033
- **Applies to:** data aggregators and fintech
- **Cost:** unsourced
- **How to catch it:** manual (check by hand)
- **Status:** new
- **Sources:** [1](https://www.consumerfinance.gov/personal-financial-data-rights/)

### Other sector rules that websites trip

#### Health/medical claims for supplements and devices
Disease claims for supplements or unapproved device claims (e.g., "detects cancer") on an app or store.

- **Rule:** 21 U.S.C. 343(r)(6); FDA device rules (21 U.S.C. 321(h)); FTC Health Products Compliance Guidance (2022)
- **Applies to:** supplement, wellness and health-AI startups
- **Cost:** unsourced
- **How to catch it:** live-site. Disease words (cure, treat, prevent, diagnose) near product pages. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.ftc.gov/business-guidance/resources/health-products-compliance-guidance)

#### Online sale of age-restricted goods
Selling vapes, alcohol, CBD or firearms accessories online without age verification at sale and delivery (PACT Act for vapes).

- **Rule:** 15 U.S.C. 375-378 (PACT Act); state laws
- **Applies to:** e-commerce in restricted categories
- **Cost:** unsourced
- **How to catch it:** live-site. Product keywords plus no age verification step. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.atf.gov/alcohol-tobacco/pact-act)

#### Fair Credit Reporting Act (background checks, tenant screening)
Apps that assemble background or tenant reports become consumer reporting agencies; users of reports need permissible purpose and adverse action notices.

- **Rule:** 15 U.S.C. 1681 et seq.
- **Applies to:** HR, rental, dating safety apps
- **Cost:** $100-$1,000 per consumer willful statutory (1681n)
- **How to catch it:** code. Background-check APIs (Checkr, TransUnion SmartMove) or scraping public records for decisions. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.ftc.gov/legal-library/browse/statutes/fair-credit-reporting-act) [2](https://www.law.cornell.edu/uscode/text/15/1681n)

#### Student data (FERPA, SOPIPA)
Ed-tech used by K-12 schools can't use student data for ads or profiling (SOPIPA and 40+ similar state laws).

- **Rule:** Cal. Bus. & Prof. Code 22584 (SOPIPA); 20 U.S.C. 1232g
- **Applies to:** K-12 ed-tech
- **Cost:** unsourced
- **How to catch it:** code + live-site. School/classroom features plus ad SDKs. (flag for review)
- **Status:** new
- **Sources:** [1](https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=BPC&sectionNum=22584)

#### Shine the Light disclosure
California businesses with 20+ employees sharing personal info with third parties for their direct marketing must answer "Shine the Light" requests or offer an opt-out.

- **Rule:** Cal. Civ. Code 1798.83
- **Applies to:** businesses with 20+ employees sharing data for others' marketing
- **Cost:** up to $3,000 per willful violation (1798.84)
- **How to catch it:** live-site. Policy lacks "Shine the Light"/1798.83. (flag for review)
- **Status:** new
- **Sources:** [1](https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=CIV&sectionNum=1798.83) [2](https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=CIV&sectionNum=1798.84)

#### Do Not Track disclosure (CalOPPA)
CalOPPA requires the policy to say how the site responds to Do Not Track signals; commonly missing.

- **Rule:** Cal. Bus. & Prof. Code 22575(b)(5)
- **Applies to:** commercial sites collecting PII from Californians
- **Cost:** unsourced
- **How to catch it:** live-site. Policy lacks "Do Not Track". (reliable)
- **Status:** new
- **Sources:** [1](https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=BPC&sectionNum=22575)

#### Minor's content removal ("eraser" law)
California requires sites directed to minors (or with actual knowledge) to let registered minors remove content they posted, and to tell them how.

- **Rule:** Cal. Bus. & Prof. Code 22581
- **Applies to:** UGC services with minor users
- **Cost:** unsourced
- **How to catch it:** code + live-site. UGC with no delete-post function; no notice. (flag for review)
- **Status:** new
- **Sources:** [1](https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=BPC&sectionNum=22581)

#### Account deletion parity (California and state laws)
Apps that let users sign up online but require email/phone to delete accounts conflict with CCPA deletion-method rules and (for minors) eraser law; app stores require it too.

- **Rule:** Cal. Civ. Code 1798.105, 1798.130(a)(1)
- **Applies to:** apps with accounts
- **Cost:** unsourced
- **How to catch it:** code. No delete-account route. (reliable)
- **Status:** already checked
- **Sources:** [1](https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=CIV&sectionNum=1798.105)

## UK and EU law

### GDPR and UK GDPR: basics

#### Privacy notice missing or unreachable
No privacy notice, or one that is not reachable from every page and at each point where data is collected. This is the first thing a regulator or complainant checks.

- **Rule:** GDPR Art. 12-14; UK GDPR Art. 12-14
- **Applies to:** any site or app collecting personal data (including IP addresses via analytics) from EU/UK users. Non-EU/UK companies caught via Art. 3(2) if they offer goods/services to, or monitor, people in the EU/UK.
- **Cost:** max EUR 20m or 4% of worldwide turnover (Art. 83(5)); UK max GBP 17.5m or 4%
- **How to catch it:** live-site + code. Footer link to a privacy page on every page scanned; in code, a privacy route/page exists. (reliable)
- **Status:** already checked
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2016/679/oj) [2](https://www.legislation.gov.uk/ukpga/2018/12/section/157)

#### Privacy notice has no lawful basis per purpose
Notice lists what is collected but not the legal basis (consent, contract, legitimate interests, legal obligation) for each purpose, or names "legitimate interests" without saying what the interest is. Common in AI-generated or US-template policies.

- **Rule:** GDPR Art. 13(1)(c)-(d), Art. 6
- **Applies to:** all controllers with EU/UK users; non-EU/UK caught via Art. 3(2)
- **Cost:** max EUR 20m or 4% (Art. 83(5)(b)); typical small-company outcome is an order to fix plus a modest fine, unsourced
- **How to catch it:** live-site. Fetch privacy page, search for "lawful basis"/"legal basis"/"Art. 6"/"legitimate interest"/"Rechtsgrundlage"/"base légale". (flag for review)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2016/679/oj)

#### Privacy notice missing retention periods
No statement of how long data is kept, or only "as long as necessary". Regulators treat vague retention as a breach of Art. 13(2)(a).

- **Rule:** GDPR Art. 13(2)(a), Art. 5(1)(e)
- **Applies to:** all controllers with EU/UK users; non-EU/UK caught via Art. 3(2)
- **Cost:** max EUR 20m or 4%; unsourced for small firms
- **How to catch it:** live-site. Privacy page has no "retain"/"retention"/"keep ... for"/"Speicherdauer"/"durée de conservation" with a number or criterion. (flag for review)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2016/679/oj)

#### Privacy notice does not list data subject rights or the right to complain to a regulator
Notice omits the rights to access, rectify, erase, restrict, port, object, withdraw consent, or the right to complain to a supervisory authority (ICO, CNIL, etc.). US-style CCPA policies often miss the regulator complaint line.

- **Rule:** GDPR Art. 13(2)(b)-(d); UK GDPR same
- **Applies to:** all controllers with EU/UK users; non-EU/UK caught
- **Cost:** max EUR 20m or 4%; unsourced for small firms
- **How to catch it:** live-site. Keyword set for each right plus "supervisory authority"/"ICO"/"data protection authority"/"lodge a complaint". (flag for review)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2016/679/oj)

#### Privacy notice does not identify the controller and contact details
Policy says "we" without the legal entity name, address and contact email. Also fails e-commerce information rules.

- **Rule:** GDPR Art. 13(1)(a)-(b)
- **Applies to:** all controllers; non-EU/UK caught
- **Cost:** max EUR 20m or 4%; unsourced
- **How to catch it:** live-site. Privacy page lacks a company-form token (Ltd, GmbH, SAS, Inc, LLC, B.V.) plus an email or postal address. (flag for review)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2016/679/oj)

#### Privacy notice does not mention international transfers when US providers are present
The site loads or the code calls US providers (Google, Meta, Vercel, Supabase US region, OpenAI, Stripe), but the notice is silent on transfers outside the EEA/UK and the safeguard used (Data Privacy Framework, UK Extension, SCCs).

- **Rule:** GDPR Art. 13(1)(f), Art. 44-46; EU-US DPF adequacy decision 2023/1795; UK-US data bridge
- **Applies to:** any controller sending EU/UK data to non-adequate countries; non-EU/UK caught
- **Cost:** max EUR 20m or 4% (Art. 83(5)(c)); unsourced for small firms
- **How to catch it:** live-site + code. Third-party hosts/SDKs mapped to US vendors; privacy page lacks "transfer"/"Data Privacy Framework"/"standard contractual clauses"/"adequacy". (flag for review)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/dec_impl/2023/1795/oj) [2](https://www.gov.uk/government/publications/uk-us-data-bridge-supporting-documents)

#### US vendor not certified under the Data Privacy Framework
The DPF only covers US companies that self-certified. Small US vendors (analytics, chat widgets, AI APIs) often are not, so transfers need SCCs plus a transfer impact assessment. The DPF itself survived the General Court (Latombe, 3 Sept 2025) but is under appeal (C-703/25 P), so a fall-back plan is prudent.

- **Rule:** GDPR Art. 45-46; Decision 2023/1795; Latombe v Commission T-553/23
- **Applies to:** EU/UK controllers and non-EU firms serving EU users that use US processors
- **Cost:** pre-DPF, CNIL, Garante and the Austrian DSB ordered sites to stop using Google Analytics (orders, no fine on the website); see CNIL source
- **How to catch it:** code + manual. Map detected vendors to a list; check the public DPF list by hand. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.dataprivacyframework.gov/list) [2](https://iapp.org/news/a/european-general-court-dismisses-latombe-challenge-upholds-eu-us-data-privacy-framework) [3](https://www.cnil.fr/en/use-google-analytics-and-data-transfers-united-states-cnil-orders-website-manager-comply) [4](https://www.garanteprivacy.it/web/guest/home/docweb/-/docweb-display/docweb/9782890)

#### Data sent to Chinese or other non-adequate providers
SDKs or APIs from providers in China or other countries with no adequacy (TikTok pixel, some analytics/AI APIs, cheap CDNs) move personal data there. The DPC fined TikTok EUR 530m in 2025 over EEA-to-China transfers.

- **Rule:** GDPR Chapter V
- **Applies to:** anyone with EU/UK users; non-EU/UK caught
- **Cost:** TikTok EUR 530m (DPC, May 2025; index page):
- **How to catch it:** live-site + code. Requests to known Chinese/Russian vendor domains; SDK package names (e.g. DeepSeek, Baidu, Alibaba Cloud, ByteDance pixels). (flag for review)
- **Status:** new
- **Sources:** [1](https://www.dataprotection.ie/en/news-media/latest-news) [2](https://www.dataprotection.ie/en/news-media/latest-news)

#### No EU or UK Art. 27 representative for a company outside the EU/UK
A US (or UK) startup with EU users must appoint a representative in the EU (and an EU startup with UK users a UK representative), and name it in the notice. Often forgotten.

- **Rule:** GDPR Art. 27; UK GDPR Art. 27
- **Applies to:** controllers/processors with no EU (or UK) establishment that are caught by Art. 3(2); exempt if processing is occasional, not large-scale special-category, and low risk
- **Cost:** Dutch AP fined Locatefamily.com EUR 525,000 for no EU representative (2021)
- **How to catch it:** live-site. Company address outside the EU/UK in privacy/terms page, and no "representative"/"Art. 27"/"EU representative" text. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.edpb.europa.eu/node/2676_en)

#### No processor agreement (DPA) with vendors
Every vendor that handles user data for you (host, database, email sender, analytics, AI API, support chat) needs an Art. 28 contract. Most offer click-through DPAs that founders never accept.

- **Rule:** GDPR Art. 28(3)
- **Applies to:** all controllers; non-EU/UK caught
- **Cost:** max EUR 10m or 2% (Art. 83(4)); unsourced for small firms
- **How to catch it:** code + manual. List processors from package.json/SDKs/env var names; checklist "signed or accepted DPA for each?". (check by hand)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2016/679/oj)

#### Privacy notice does not name recipients or categories of recipients
Third parties found on the site or in code (ad pixels, analytics, AI APIs) are not named in the notice.

- **Rule:** GDPR Art. 13(1)(e)
- **Applies to:** all controllers; non-EU/UK caught
- **Cost:** max EUR 20m or 4%; unsourced
- **How to catch it:** live-site + code. Cross-check detected vendors against names in the privacy page text. (flag for review)
- **Status:** already checked
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2016/679/oj)

#### Joint controllership for embedded social plugins and pixels
Embedding a Facebook Like button, Meta pixel or similar makes the site a joint controller for the collection and transmission, so it needs consent and must inform users itself.

- **Rule:** CJEU C-40/17 Fashion ID; GDPR Art. 26
- **Applies to:** EU/UK sites with social plugins; non-EU caught
- **Cost:** unsourced
- **How to catch it:** live-site. Social plugin and pixel hosts (connect.facebook.net, platform.twitter.com, linkedin insight) loading before consent. (reliable)
- **Status:** already checked
- **Sources:** [1](https://curia.europa.eu/juris/liste.jsf?num=C-40/17)

#### No records of processing (ROPA)
Controllers must keep a record of processing. The under-250-staff exemption does not apply when processing is not occasional, which covers almost every app.

- **Rule:** GDPR Art. 30(5)
- **Applies to:** all controllers; non-EU/UK caught
- **Cost:** max EUR 10m or 2%; unsourced
- **How to catch it:** manual. "Do you have a written record of what data you process, why, where and for how long?" (check by hand)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2016/679/oj)

#### No breach response plan (72-hour notification)
A personal data breach must be reported to the regulator within 72 hours unless unlikely to cause risk, and to users if high risk. Small teams miss the deadline because nobody knows the process.

- **Rule:** GDPR Art. 33-34; UK GDPR same
- **Applies to:** all controllers; non-EU/UK caught (report to lead authority or every authority concerned if no EU establishment)
- **Cost:** max EUR 10m or 2% for notification failures; unsourced
- **How to catch it:** manual. "Who decides within 72 hours whether to notify, and to which regulator?" (check by hand)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2016/679/oj)

#### No way to exercise data subject rights (access, deletion, export)
Users cannot request access, erasure or export, or requests go unanswered past one month. DSAR complaints are the top complaint type at most regulators.

- **Rule:** GDPR Art. 12(3), 15-20
- **Applies to:** all controllers; non-EU/UK caught
- **Cost:** max EUR 20m or 4%; unsourced for small firms
- **How to catch it:** code + live-site. Account deletion and data export routes or functions; privacy page names a contact for rights requests. (flag for review)
- **Status:** already checked
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2016/679/oj)

#### Automated decisions with legal or similar effect
An AI feature that decides on credit, hiring, pricing eligibility or account bans without human review needs a lawful basis, safeguards and specific notice. The UK DUAA relaxed this except for special-category data.

- **Rule:** GDPR Art. 22, Art. 13(2)(f); UK GDPR Art. 22A-22D (as inserted by DUAA 2025)
- **Applies to:** controllers using automated decision-making on EU/UK users; non-EU caught
- **Cost:** max EUR 20m or 4%; unsourced
- **How to catch it:** code. LLM or scoring output used to approve/reject/ban without a human step (review); privacy page lacks "automated decision". (flag for review)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2016/679/oj) [2](https://www.cliffordchance.com/insights/resources/blogs/talking-tech/en/articles/2025/07/uk-data-reform-what-you-need-to-know-about-the-data-use-and-access-act.html)

#### Special category data collected without an Art. 9 condition
Health, sexual orientation, religion, biometric (face/voice ID), ethnicity or political data collected via forms or inferred by AI needs explicit consent or another Art. 9 condition, usually a DPIA, and sometimes a DPO.

- **Rule:** GDPR Art. 9, Art. 35, Art. 37(1)(c)
- **Applies to:** health, dating, fitness, mental health, HR, biometric login apps; non-EU caught
- **Cost:** max EUR 20m or 4%; Grindr was fined NOK 65m by Norway's Datatilsynet (unsourced URL here)
- **How to catch it:** code + live-site. Schema/form field names (diagnosis, medication, pregnant, religion, sexual_orientation, ethnicity, faceprint, voiceprint); health/dating keywords on site. (flag for review)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2016/679/oj)

#### No DPIA for high-risk processing
Large-scale tracking, special-category data, children's data, AI profiling or new tech need a DPIA before launch.

- **Rule:** GDPR Art. 35
- **Applies to:** high-risk processors; non-EU caught
- **Cost:** max EUR 10m or 2%; unsourced
- **How to catch it:** manual, triggered by code signals (special-category fields, AI profiling, child signals). (check by hand)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2016/679/oj)

#### No DPO where one is required
Core activities of large-scale regular monitoring (ad tech, location tracking) or large-scale special-category data require a DPO, published in the notice.

- **Rule:** GDPR Art. 37-39
- **Applies to:** those firms only; non-EU caught
- **Cost:** max EUR 10m or 2%; unsourced
- **How to catch it:** manual, triggered by code signals; live-site check for "data protection officer" when triggered. (check by hand)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2016/679/oj)

#### Children's consent below the national digital age
Where consent is the basis for an online service offered to a child, a parent must consent below the national age (13 in the UK, Belgium, Denmark; 14 Spain, Italy; 15 France; 16 Germany, Ireland, Netherlands). Sign-ups with no age step on services likely to attract teens break this.

- **Rule:** GDPR Art. 8; UK GDPR Art. 8 (age 13)
- **Applies to:** information society services offered to children; non-EU caught
- **Cost:** max EUR 10m or 2%; TikTok fined GBP 12.7m by ICO partly for under-13s without parental consent
- **How to catch it:** code + live-site. Sign-up with no age/birthdate field on apps with child-appeal signals (games, school, cartoon art, "kids"). (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://ico.org.uk/about-the-ico/media-centre/news-and-blogs/2023/04/ico-fines-tiktok-127-million-for-misusing-children-s-data/)

#### Sending personal data to AI APIs without disclosure or safeguards
User chats, uploads or CRM data sent to OpenAI/Anthropic/Google with no notice, no DPA, no transfer basis, and sometimes used for training. Garante has pursued AI firms (OpenAI, Replika's maker Luka).

- **Rule:** GDPR Art. 5, 6, 13, 28, 44
- **Applies to:** any app with AI features; non-EU caught
- **Cost:** Garante reportedly fined OpenAI EUR 15m (Dec 2024) and Luka EUR 5m (2025); URLs not verified, so unsourced
- **How to catch it:** code. AI SDK imports or API hosts; privacy page lacks the vendor name or "artificial intelligence". (flag for review)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2016/679/oj)

#### GDPR damages claims from individuals
Any GDPR breach can found a claim for non-material damage with no seriousness threshold, so letter-writers and claims firms target small sites (Google Fonts, trackers). Courts award small sums, but legal costs follow.

- **Rule:** GDPR Art. 82; CJEU C-300/21 Österreichische Post
- **Applies to:** EU establishments and non-EU firms caught by Art. 3(2); UK courts keep a de minimis threshold
- **Cost:** LG München I awarded EUR 100 plus an injunction with a penalty of up to EUR 250,000 for repeat (Google Fonts, 2022)
- **How to catch it:** live-site. Same signals as the tracker and font checks. (flag for review)
- **Status:** new
- **Sources:** [1](https://curia.europa.eu/juris/liste.jsf?num=C-300/21) [2](https://www.wbs.legal/it-und-internet-recht/datenschutzrecht/google-webfont-musterschreiben-61157/)

#### Privacy notice not in the users' language
A site targeting France or Germany in their language but with an English-only privacy notice or terms fails the "intelligible" test and national language rules.

- **Rule:** GDPR Art. 12(1); France Loi Toubon (Law 94-665)
- **Applies to:** sites targeting specific EU countries; non-EU caught
- **Cost:** unsourced
- **How to catch it:** live-site. `<html lang>` and homepage language vs language of the privacy and terms pages. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.legifrance.gouv.fr/loda/id/JORFTEXT000000349929)

### Cookies, trackers and ePrivacy

#### Trackers or non-essential cookies set before consent
Analytics, ads, session replay or social cookies (and pixels, local storage, fingerprinting) fire before the user chooses. The single most enforced cookie failure.

- **Rule:** ePrivacy Directive Art. 5(3) as implemented (e.g. France art. 82 Loi Informatique et Libertés, Germany TDDDG § 25); UK PECR reg. 6
- **Applies to:** any site or app with EU/UK users; non-EU caught by the national laws and regulators (CNIL fined Google and Shein from Ireland/US entities)
- **Cost:** CNIL fined Google EUR 325m and Shein EUR 150m (Sept 2025); TikTok EUR 5m (2023)
- **How to catch it:** live-site. Requests and cookies before any banner interaction. (reliable)
- **Status:** already checked
- **Sources:** [1](https://www.cnil.fr/en/cookies-and-advertisements-inserted-between-emails-google-fined-325-million-euros-cnil) [2](https://techcrunch.com/2023/01/12/tiktok-cnil-cookie-fine/)

#### Reject not as easy as accept
"Accept all" on the first layer with "reject" hidden in settings, or reject styled as a faint link. CNIL issued two rounds of orders on this (Dec 2024, Nov 2025); ICO named it as a key failure.

- **Rule:** ePrivacy Art. 5(3) with GDPR Art. 4(11), 7; EDPB cookie banner taskforce report (2023); UK PECR reg. 6
- **Applies to:** sites with EU/UK users; non-EU caught
- **Cost:** CNIL fined American Express EUR 40,000 (2023) for reject on the second layer; AEPD fined Vueling EUR 30,000 for no way to refuse
- **How to catch it:** live-site. First-layer reject button present and of comparable size/contrast to accept; reject actually stops trackers. (reliable)
- **Status:** already checked
- **Sources:** [1](https://www.hsfkramer.com/it/notes/data/2025-posts/cnil-enforcement-practical-lessons-from-the-american-express-cookie-fine) [2](https://www.genbeta.com/actualidad/aedp-multa-a-vueling-30-000-euros-obligar-a-usuarios-a-aceptar-las-cookies-su-web) [3](https://www.edpb.europa.eu/our-work-tools/our-documents/report/report-work-undertaken-cookie-banner-taskforce_en)

#### Pre-ticked boxes or "by continuing you accept" consent
Pre-checked purpose toggles, scroll-to-consent or "continue browsing means you agree" are not valid consent.

- **Rule:** CJEU C-673/17 Planet49; GDPR Art. 4(11)
- **Applies to:** sites with EU/UK users; non-EU caught
- **Cost:** unsourced
- **How to catch it:** live-site. Open the banner's settings layer and read checkbox/toggle default state; banner text matching "by continuing"/"by using this site". (reliable)
- **Status:** new
- **Sources:** [1](https://curia.europa.eu/juris/liste.jsf?num=C-673/17)

#### No way to withdraw cookie consent later
Once accepted, there is no "cookie settings" link to change the choice. Withdrawal must be as easy as giving consent.

- **Rule:** GDPR Art. 7(3); ePrivacy Art. 5(3)
- **Applies to:** sites with EU/UK users; non-EU caught
- **Cost:** unsourced
- **How to catch it:** live-site. After accepting, look for a footer link or floating icon that reopens the consent tool (common CMP hooks: OneTrust, Cookiebot, Didomi re-open functions). (reliable)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2016/679/oj)

#### Cookie wall without a real alternative
Content blocked until the user accepts tracking. EDPB says this is not freely given; CNIL tolerates it only with a fair alternative. Pay-or-OK models are under scrutiny.

- **Rule:** GDPR Art. 7(4); EDPB Guidelines 05/2020 on consent
- **Applies to:** sites with EU/UK users; non-EU caught
- **Cost:** unsourced
- **How to catch it:** live-site. Banner with no reject and content obscured (overlay with no close). (flag for review)
- **Status:** new
- **Sources:** [1](https://www.edpb.europa.eu/our-work-tools/our-documents/guidelines/guidelines-052020-consent-under-regulation-2016679_en)

#### Cookie lifetimes too long
CNIL recommends tracker lifetimes of 13 months maximum and consent choices re-asked at least every 13 months (6 months recommended for refusal/consent storage). Long-lived IDs are flagged in audits.

- **Rule:** CNIL cookie guidelines and recommendation (2020)
- **Applies to:** sites with French users; non-EU caught
- **Cost:** unsourced
- **How to catch it:** live-site. Expiry of non-essential cookies over 395 days. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.cnil.fr/fr/cookies-et-autres-traceurs/regles/cookies/que-dit-la-loi)

#### UK: analytics cookies allowed without consent only with an opt-out
Since 5 February 2026 UK sites may set first-party statistical and appearance cookies without consent, but must give clear information and a simple way to object. Sites that relied on the exemption but give no opt-out still breach PECR; EU visitors still need consent.

- **Rule:** PECR reg. 6 as amended by Data (Use and Access) Act 2025 s.112 and Sch. 12
- **Applies to:** UK-targeted sites; non-UK caught
- **Cost:** PECR max raised from GBP 500,000 to GBP 17.5m or 4% of turnover
- **How to catch it:** live-site. On a UK scan, analytics loading before consent becomes "needs an opt-out" rather than a fail; look for an analytics opt-out link. EU scans keep the fail. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.cliffordchance.com/insights/resources/blogs/talking-tech/en/articles/2026/02/key-aspects-of-the-data--use-and-access--act-take-effect.html) [2](https://www.mishcon.com/news/fines-for-cookie-contraventions-more-likely-as-a-result-of-law-change)

#### Google Fonts or other CDN assets sending IPs to the US without consent
Fonts, scripts or images loaded from Google, jsDelivr, cdnjs, unpkg or Gravatar disclose visitor IPs to a third party. German courts awarded damages, and a wave of warning letters followed.

- **Rule:** GDPR Art. 6(1); LG München I 3 O 17493/20 (20 Jan 2022)
- **Applies to:** sites with EU (mainly German) visitors; non-EU caught
- **Cost:** EUR 100 damages plus injunction (LG München I); mass letters demanded about EUR 100-170 each
- **How to catch it:** live-site. Requests to fonts.googleapis.com/fonts.gstatic.com and public CDNs; fix is self-hosting. (reliable)
- **Status:** on the roadmap
- **Sources:** [1](https://www.ihk.de/bergische/recht-und-steuern/wettbewerbsrecht/google-fonts-5646176) [2](https://www.ra-plutte.de/lg-muenchen-dynamische-einbindung-google-web-fonts-ist-dsgvo/)

#### Video, map and chat embeds loading before consent
YouTube, Vimeo, Google Maps, Intercom/Crisp chat widgets and reCAPTCHA set cookies or send data on page load.

- **Rule:** ePrivacy Art. 5(3); GDPR Art. 6
- **Applies to:** sites with EU/UK users; non-EU caught
- **Cost:** unsourced
- **How to catch it:** live-site. youtube.com/embed (vs youtube-nocookie), maps.googleapis, widget hosts, google.com/recaptcha before consent. (reliable)
- **Status:** on the roadmap
- **Sources:** [1](https://eur-lex.europa.eu/eli/dir/2002/58/oj)

#### Fingerprinting and device storage outside cookies
Canvas/audio fingerprinting libraries, localStorage IDs and tracking pixels need the same consent as cookies. ICO's 2026 storage-and-access guidance covers fingerprinting explicitly.

- **Rule:** ePrivacy Art. 5(3); PECR reg. 6; ICO guidance on storage and access technologies
- **Applies to:** sites and apps with EU/UK users; non-EU caught
- **Cost:** unsourced
- **How to catch it:** live-site + code. FingerprintJS and similar libraries; localStorage writes of IDs before consent. (flag for review)
- **Status:** new
- **Sources:** [1](https://ico.org.uk/for-organisations/direct-marketing-and-privacy-and-electronic-communications/guide-to-pecr/cookies-and-similar-technologies/)

#### Google Analytics and similar tools without EU configuration
Even with the DPF, analytics needs consent in the EU unless it qualifies for an exemption (e.g. CNIL's audience-measurement exemption for tools like Matomo configured strictly). Earlier decisions in Austria, France and Italy found GA use unlawful.

- **Rule:** ePrivacy Art. 5(3); GDPR Chapter V; CNIL audience measurement exemption
- **Applies to:** sites with EU users; non-EU caught
- **Cost:** orders to stop using GA (CNIL, Garante, DSB); no fine on site operators at that time
- **How to catch it:** live-site. GA4 hits before consent; Consent Mode default state. (reliable)
- **Status:** already checked
- **Sources:** [1](https://www.cnil.fr/en/use-google-analytics-and-data-transfers-united-states-cnil-orders-website-manager-comply)

#### IAB TCF banners using "legitimate interest" for ad vendors
TCF banners that pre-enable hundreds of vendors on "legitimate interest" are a known enforcement target; the CJEU held the TC string is personal data.

- **Rule:** CJEU C-604/22 IAB Europe; GDPR Art. 6
- **Applies to:** ad-funded sites with EU users; non-EU caught
- **Cost:** Belgian APD fined IAB Europe EUR 250,000 (2022), unsourced URL
- **How to catch it:** live-site. `__tcfapi` present; read vendor consents and legitimate-interest flags. (flag for review)
- **Status:** new
- **Sources:** [1](https://curia.europa.eu/juris/liste.jsf?num=C-604/22)

#### Email open-tracking pixels without consent
Tracking pixels in newsletters read data from the device. CNIL issued a 2025 recommendation requiring consent for individual open tracking.

- **Rule:** ePrivacy Art. 5(3); CNIL recommendation on email tracking pixels (2025)
- **Applies to:** senders to EU recipients, France first; non-EU caught
- **Cost:** unsourced
- **How to catch it:** code. Email templates or sender settings with open tracking enabled (Resend/SendGrid/Mailchimp tracking flags, 1x1 images). (flag for review)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/dir/2002/58/oj)

#### Cookie policy missing or not listing cookies
No page listing each cookie, its purpose, provider and duration.

- **Rule:** ePrivacy Art. 5(3) ("clear and comprehensive information"); PECR reg. 6(2)
- **Applies to:** sites with EU/UK users; non-EU caught
- **Cost:** AEPD fined a site EUR 5,000 over its cookie policy and panel (PS/00393/2022)
- **How to catch it:** live-site. Link to a cookie policy; compare cookies seen against names on that page. (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://www.aepd.es/documento/reposicion-ps-00393-2022.pdf)

### Marketing communications

#### Marketing emails or SMS without prior consent (EU/UK opt-in)
The EU and UK require prior consent for marketing email/SMS to individuals, except the soft opt-in for existing customers with an opt-out at collection. Newsletter boxes that are pre-ticked or bundled into terms acceptance fail.

- **Rule:** ePrivacy Art. 13; PECR reg. 22; Germany UWG § 7
- **Applies to:** anyone emailing EU/UK individuals; non-EU caught
- **Cost:** ICO issued ten PECR penalties totalling GBP 1,445,000 in 2025/26, mostly marketing; PECR max now GBP 17.5m or 4%
- **How to catch it:** live-site + code. Signup/checkout forms with a pre-checked marketing checkbox or no marketing choice; terms text "you agree to receive marketing". (reliable)
- **Status:** new
- **Sources:** [1](https://www.stephensonharwood.com/media/uhniz4tq/stephenson-harwood-the-ico-at-a-turning-point.pdf)

#### No unsubscribe link or sender identity in marketing emails
Every marketing message must identify the sender and give a simple opt-out.

- **Rule:** ePrivacy Art. 13(4); PECR reg. 23
- **Applies to:** email senders to EU/UK; non-EU caught
- **Cost:** as above
- **How to catch it:** code. Email templates lacking an unsubscribe link or company name. (reliable)
- **Status:** on the roadmap
- **Sources:** [1](https://www.legislation.gov.uk/uksi/2003/2426/regulation/23)

#### No double opt-in proof for newsletter sign-ups (Germany)
German courts require the sender to prove consent; double opt-in is the accepted way. Without it, a single complaint wins.

- **Rule:** UWG § 7(2); GDPR Art. 7(1)
- **Applies to:** senders to German recipients; non-EU caught
- **Cost:** unsourced
- **How to catch it:** code. Newsletter signup handler sends no confirmation email / stores no confirmed flag. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.gesetze-im-internet.de/uwg_2004/__7.html)

#### "Refer a friend" emails sent by the service
The ICO treats referral emails the service sends to a friend's address as the service's own marketing, needing that friend's consent.

- **Rule:** PECR reg. 22 ("instigate")
- **Applies to:** UK; non-UK caught
- **Cost:** unsourced
- **How to catch it:** code. Invite/referral endpoints that email arbitrary addresses with promotional content. (flag for review)
- **Status:** new
- **Sources:** [1](https://ico.org.uk/for-organisations/direct-marketing-and-privacy-and-electronic-communications/)

### UK-specific data protection

#### No ICO data protection fee paid
Almost every UK business processing personal data must pay the ICO fee (GBP 52+). The ICO issues fixed penalties to non-payers.

- **Rule:** Data Protection (Charges and Information) Regulations 2018
- **Applies to:** UK-established controllers; not overseas firms with no UK establishment
- **Cost:** penalties up to GBP 4,350 (ICO)
- **How to catch it:** manual. "Registered with the ICO? Registration number?" (optionally match name against the public register). (check by hand)
- **Status:** new
- **Sources:** [1](https://ico.org.uk/for-organisations/data-protection-fee/)

#### No data protection complaints procedure (DUAA)
Since 19 June 2026, controllers must have a way for people to complain to them, acknowledge within 30 days and respond without undue delay.

- **Rule:** UK GDPR/DPA 2018 s.164A as inserted by DUAA 2025 s.103
- **Applies to:** UK GDPR controllers; non-UK caught
- **Cost:** unsourced
- **How to catch it:** live-site. Privacy page lacks a "how to complain to us" route (separate from the ICO line). (flag for review)
- **Status:** new
- **Sources:** [1](https://usercentrics.com/knowledge-hub/data-use-and-access-act-2025-duaa-compliance/)

#### UK Age Appropriate Design Code (Children's Code)
Services "likely to be accessed" by under-18s in the UK must default to high privacy, turn off geolocation and profiling by default, avoid nudges, and do a DPIA. Applies even if the service is not aimed at children.

- **Rule:** DPA 2018 s.123; ICO Age Appropriate Design Code; DUAA s.81 ("children's higher protection matters")
- **Applies to:** UK users; non-UK caught
- **Cost:** TikTok GBP 12.7m (ICO 2023)
- **How to catch it:** code + live-site. Child-appeal signals plus ad SDKs, precise location, public profiles by default, streaks/nudges. (flag for review)
- **Status:** new
- **Sources:** [1](https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/childrens-information/childrens-code-guidance-and-resources/)

### UK Online Safety Act

#### No illegal content risk assessment for a user-to-user service
Any service where users can post content other users see (comments, chat, DMs, profiles, uploads, forums) with UK links must do and record an illegal content risk assessment. Ofcom has fined small and offshore services.

- **Rule:** Online Safety Act 2023 s.9, s.23 (records); in force from 16 March 2025
- **Applies to:** user-to-user services with a significant number of UK users or targeting the UK; non-UK caught. Exempt: comments/reviews only on the provider's own content (Sch. 1 para 4), internal business tools, email/SMS only.
- **Cost:** suicide forum GBP 950,000; 4chan GBP 50,000 for no risk assessment plus GBP 20,000 for ignoring requests; max GBP 18m or 10% of revenue
- **How to catch it:** code + manual. UGC features in code (messages, comments on other users' posts, uploads, public profiles) trigger a "check by hand: risk assessment on file?" item. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.ofcom.org.uk/online-safety/illegal-and-harmful-content/ofcom-fines-online-suicide-forum-950000) [2](https://www.ofcom.org.uk/online-safety/illegal-and-harmful-content/investigation-into-4chan-and-its-compliance-with-duties-to-protect-its-users-from-illegal-content) [3](https://www.legislation.gov.uk/ukpga/2023/50/schedule/13)

#### No children's access assessment or children's risk assessment
User-to-user services must assess whether children can access them; if so, carry out a children's risk assessment and apply child safety measures (since July 2025).

- **Rule:** OSA 2023 s.11-13, s.35-37
- **Applies to:** as above; non-UK caught
- **Cost:** max GBP 18m or 10%
- **How to catch it:** manual, triggered by UGC signals; "Do you use highly effective age assurance? If not, you must assume children can access." (check by hand)
- **Status:** new
- **Sources:** [1](https://www.ofcom.org.uk/online-safety/protecting-children)

#### No content reporting or complaints mechanism
User-to-user services must let users report illegal content and complain, and must act on reports.

- **Rule:** OSA 2023 s.20-21; EU DSA Art. 16 (similar)
- **Applies to:** UGC services with UK users; non-UK caught
- **Cost:** max GBP 18m or 10%
- **How to catch it:** code + live-site. UGC features present but no "report" action/endpoint, no moderation queue, no reporting route in the terms. (flag for review)
- **Status:** already checked
- **Sources:** [1](https://www.legislation.gov.uk/ukpga/2023/50)

#### Terms of service silent on illegal content protections
Terms must say how users are protected from illegal content and how complaints work, in clear language.

- **Rule:** OSA 2023 s.10(5), s.21(4)
- **Applies to:** UGC services with UK users; non-UK caught
- **Cost:** max GBP 18m or 10%
- **How to catch it:** live-site. Terms page on a UGC site lacks "illegal content"/"report"/"complaint". (flag for review)
- **Status:** new
- **Sources:** [1](https://www.legislation.gov.uk/ukpga/2023/50)

#### Adult content without highly effective age assurance
Services publishing or allowing pornographic content must use highly effective age assurance (not a "I am 18" click). Applies to AI companion and image-generation apps that allow explicit output.

- **Rule:** OSA 2023 Part 5 s.81 (provider content), s.12 (user content); from 25 July 2025
- **Applies to:** UK users; non-UK caught
- **Cost:** AVS Group GBP 1m plus GBP 50,000 (Ofcom, Dec 2025)
- **How to catch it:** live-site + code. Adult keywords or NSFW toggles; age gate that is a self-declaration only; no age assurance vendor SDK. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.ofcom.org.uk/online-safety/protecting-children/ofcom-fines-porn-company-1million-for-not-having-robust-age-checks)

#### Ignoring Ofcom information requests
Failing to answer a statutory information notice is a separate, quickly fined breach.

- **Rule:** OSA 2023 s.100-102
- **Applies to:** in-scope services; non-UK caught
- **Cost:** 4chan GBP 20,000
- **How to catch it:** manual. "Is there a monitored contact address Ofcom could write to?" (check by hand)
- **Status:** new
- **Sources:** [1](https://www.ofcom.org.uk/online-safety/illegal-and-harmful-content/ofcom-fines-online-file-sharing-service-20000)

### EU Digital Services Act and related platform rules

#### No single point of contact for users and authorities
Every intermediary (including hosting of user content) must publish an electronic point of contact for authorities and one for users, not relying solely on automated tools.

- **Rule:** DSA Art. 11-12
- **Applies to:** all intermediary services offered in the EU, any size; non-EU caught
- **Cost:** member states set fines up to 6% of turnover (Art. 52)
- **How to catch it:** live-site. Contact page/email; terms mentioning a DSA contact point. (flag for review)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2022/2065/oj)

#### No EU legal representative under the DSA
Non-EU intermediaries offering services in the EU must appoint a legal representative in a member state and tell the regulator. Separate from the GDPR Art. 27 representative.

- **Rule:** DSA Art. 13
- **Applies to:** non-EU intermediaries only
- **Cost:** up to 6% (Art. 52)
- **How to catch it:** live-site. Non-EU address and no "legal representative" text. (flag for review)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2022/2065/oj)

#### Terms lack content moderation information
Terms must describe content restrictions, moderation, algorithmic tools and the complaint process, in plain language.

- **Rule:** DSA Art. 14
- **Applies to:** all intermediaries; non-EU caught
- **Cost:** up to 6%
- **How to catch it:** live-site. Terms page lacks "moderation"/"remove content"/"suspend". (flag for review)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2022/2065/oj)

#### No notice-and-action mechanism or statements of reasons
Hosting services must let anyone report illegal content electronically, and give users a statement of reasons when removing or restricting their content or account.

- **Rule:** DSA Art. 16-17 (no small-company exemption); Art. 18 (report threats to life)
- **Applies to:** any hosting of user content, any size; non-EU caught
- **Cost:** up to 6%
- **How to catch it:** code + live-site. UGC features but no report flow; ban/remove code paths that send no notice to the user. (flag for review)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2022/2065/oj)

#### Online marketplaces: trader status and ranking disclosure
Marketplaces must tell buyers whether each seller is a trader (and so whether consumer rights apply), and explain main ranking parameters. Applies regardless of size (unlike DSA Art. 30 traceability, which exempts micro and small platforms).

- **Rule:** Consumer Rights Directive Art. 6a and UCPD Art. 7(4a) as inserted by Omnibus Directive 2019/2161; DSA Art. 29-30 for larger platforms
- **Applies to:** marketplaces with EU users; non-EU caught
- **Cost:** Omnibus fines at least 4% of turnover or EUR 2m in coordinated actions
- **How to catch it:** live-site + code. Multi-seller listings with no "sold by a trader/private individual" label; no "how we rank" text. (flag for review)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/dir/2019/2161/oj)

#### Platform-to-business terms for marketplaces and app directories
Services that connect business users with consumers (marketplaces, booking, plugin stores) must give 15 days' notice of terms changes, state ranking parameters and reasons for delisting.

- **Rule:** Regulation 2019/1150 (P2B), retained in UK law
- **Applies to:** intermediaries with business users in the EU/UK serving EU/UK consumers; non-EU caught; small firms exempt only from the internal complaint system
- **Cost:** national enforcement; unsourced
- **How to catch it:** live-site. Seller terms lacking notice period and ranking text. (flag for review)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2019/1150/oj)

#### No contact point for terrorist content removal orders
Hosting providers must remove terrorist content within one hour of a removal order and have a contact point (and an EU legal representative if non-EU).

- **Rule:** Regulation 2021/784 (TCO)
- **Applies to:** hosting services offered in the EU; non-EU caught
- **Cost:** up to 4% of turnover for systematic failures
- **How to catch it:** manual, triggered by UGC signals. (check by hand)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2021/784/oj)

#### Copyright: user uploads with no takedown process
Hosting providers lose the liability shield if they do not act on notices; platforms whose main purpose is sharing large amounts of user-uploaded works face Art. 17 licensing and filtering duties (new services under 3 years and EUR 10m turnover get a lighter regime).

- **Rule:** DSA Art. 6; DSM Directive 2019/790 Art. 17
- **Applies to:** UGC hosts in the EU; non-EU caught
- **Cost:** copyright damages; unsourced
- **How to catch it:** live-site. Terms lack a copyright notice process. (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://eur-lex.europa.eu/eli/dir/2019/790/oj)

### EU AI Act

#### Chatbot does not tell users they are talking to AI
AI systems that interact with people must disclose it, unless obvious. In force since 2 August 2026.

- **Rule:** AI Act Art. 50(1)
- **Applies to:** providers of AI systems used in the EU; non-EU caught (Art. 2(1)(c))
- **Cost:** up to EUR 15m or 3% (for SMEs, the lower of the two) (Art. 99)
- **How to catch it:** code + live-site. LLM SDK plus chat UI with no "AI" disclosure near the input or first message. (flag for review)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2024/1689/oj) [2](https://www.goodwinlaw.com/en/insights/publications/2026/08/alerts-technology-dpc-eu-ai-act-transparency-obligations-now-in-force)

#### AI-generated images, audio or video not marked
Systems that generate synthetic media must mark output in machine-readable form (watermark/metadata such as C2PA); deployers publishing deepfakes must label them. Systems already on the market have until 2 December 2026 for marking.

- **Rule:** AI Act Art. 50(2) and 50(4)
- **Applies to:** apps that generate media with AI for EU users; non-EU caught
- **Cost:** up to EUR 15m or 3% (SMEs lower)
- **How to catch it:** code. Image/video/voice generation API calls with no C2PA/metadata step; no "AI-generated" label on output. (flag for review)
- **Status:** new
- **Sources:** [1](https://cms.law/en/esp/legal-updates/eu-ai-act-developments-key-political-agreement-on-the-digital-omnibus-on-ai-implementation-timeline-and-transparency-consultation)

#### AI-generated text published as news or public information
Deployers publishing AI-generated text to inform the public on matters of public interest must disclose it, unless human-edited under editorial responsibility.

- **Rule:** AI Act Art. 50(4)
- **Applies to:** AI-written blogs/news for EU readers; non-EU caught
- **Cost:** up to EUR 15m or 3%
- **How to catch it:** manual. (check by hand)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2024/1689/oj)

#### Emotion recognition or biometric categorisation features
Emotion recognition at work or in education is banned; elsewhere, emotion recognition and biometric categorisation require notice to the people exposed.

- **Rule:** AI Act Art. 5(1)(f) (from 2 Feb 2025), Art. 50(3)
- **Applies to:** EU users; non-EU caught
- **Cost:** prohibited practices up to EUR 35m or 7%
- **How to catch it:** code. Face/emotion analysis APIs (e.g. "emotion", "sentiment from face", AWS Rekognition DetectFaces emotions). (flag for review)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2024/1689/oj)

#### No AI literacy measures for staff
Providers and deployers must take measures to ensure staff using AI have sufficient AI literacy (since 2 Feb 2025).

- **Rule:** AI Act Art. 4
- **Applies to:** EU providers/deployers; non-EU providers caught
- **Cost:** no direct fine under Art. 99; aggravating factor
- **How to catch it:** manual. (check by hand)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2024/1689/oj)

### Accessibility

#### European Accessibility Act: e-commerce site or app not accessible
Since 28 June 2025, consumer e-commerce services, banking, e-books, transport ticketing and their apps must meet the accessibility requirements (in practice EN 301 549 / WCAG 2.1 AA). Microenterprises (under 10 staff and under EUR 2m turnover/balance sheet) are exempt for services, not for products.

- **Rule:** Directive 2019/882; Germany BFSG; France loi 2005-102 as amended
- **Applies to:** anyone selling to EU consumers online, including non-EU firms
- **Cost:** Germany up to EUR 100,000 per violation; Czech fines EUR 800-1,000 for missing accessibility statements (Aug 2026); French court order against Carrefour (June 2026)
- **How to catch it:** live-site. Automated axe-style checks on key pages (product, cart, checkout, login). (flag for review)
- **Status:** already checked
- **Sources:** [1](https://eur-lex.europa.eu/eli/dir/2019/882/oj) [2](https://www.taylorwessing.com/en/insights-and-events/insights/2026/06/the-eaa-and-bfsg-recap-and-update) [3](https://www.levelaccess.com/blog/eaa-compliance-in-2026-how-enforcement-has-evolved-and-what-to-expect-next/)

#### EAA accessibility information missing
Service providers must publish how the service meets the requirements (in terms or a statement). Germany's warning letters and Czech fines target this.

- **Rule:** Directive 2019/882 Art. 13(2), Annex V
- **Applies to:** as above
- **Cost:** as above
- **How to catch it:** live-site. Accessibility statement link. (reliable)
- **Status:** already checked
- **Sources:** [1](https://eur-lex.europa.eu/eli/dir/2019/882/oj)

#### Ask about microenterprise status before flagging EAA
False alarms. A two-person SaaS selling to consumers may be exempt for services; a B2B-only tool is out of scope. The report should ask.

- **Rule:** Directive 2019/882 Art. 4(5), Art. 3(23)
- **Applies to:** small sellers
- **Cost:** n/a
- **How to catch it:** manual. "Fewer than 10 staff and under EUR 2m turnover? Selling to consumers?" (check by hand)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/dir/2019/882/oj)

#### UK Equality Act duty to make reasonable adjustments
Service providers must not put disabled users at a substantial disadvantage. Private claims over websites are rare but possible.

- **Rule:** Equality Act 2010 s.20, s.29
- **Applies to:** services provided in Great Britain; non-UK caught if providing services in GB
- **Cost:** unsourced
- **How to catch it:** live-site. Same signals as accessibility checks. (flag for review)
- **Status:** already checked
- **Sources:** [1](https://www.legislation.gov.uk/ukpga/2010/15/section/20)

### Consumer contracts and online selling

#### 14-day withdrawal right not explained
Distance sellers must tell consumers about the 14-day right of withdrawal and give the model form. If not, the period extends by up to 12 months, so refunds can be demanded long after.

- **Rule:** Consumer Rights Directive 2011/83 Art. 6(1)(h), Art. 10; UK Consumer Contracts Regulations 2013 reg. 13, 31
- **Applies to:** B2C distance sales to EU/UK consumers; non-EU caught when targeting them
- **Cost:** withdrawal period extended by 12 months (statutory)
- **How to catch it:** live-site. Terms/refund page lacks "14 days"/"withdrawal"/"cancel"/"Widerruf"/"rétractation". (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://eur-lex.europa.eu/eli/dir/2011/83/oj) [2](https://www.legislation.gov.uk/uksi/2013/3134)

#### Digital content and SaaS: no express consent to start during withdrawal period
To stop a consumer from cancelling and refunding digital content or a service started immediately, the seller must get express consent and an acknowledgement that the right is lost (content) or pay-per-use (services). Without the checkbox, a consumer can claim a full refund after using it.

- **Rule:** CRD Art. 16(m), Art. 14(4); UK CCRs reg. 36-37
- **Applies to:** SaaS, digital downloads, courses, apps sold on the web to EU/UK consumers; non-EU caught
- **Cost:** full refund exposure; unsourced
- **How to catch it:** live-site + code. Checkout (Stripe Checkout `consent_collection`, custom forms) with no checkbox mentioning withdrawal/cancellation right. (flag for review)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/dir/2011/83/oj)

#### Order button not labelled as a payment obligation
The final order button must say "order with obligation to pay" or equivalent ("Pay now", "Buy now", German "zahlungspflichtig bestellen"). With "Continue", "Submit" or "Start free trial" before charging, the consumer is not bound in Germany and the EU.

- **Rule:** CRD Art. 8(2); BGB § 312j(3)-(4); UK CCRs reg. 14(3)
- **Applies to:** B2C online sales; non-EU caught
- **Cost:** contract not binding (statutory); German warning letters unsourced
- **How to catch it:** live-site + code. Final checkout button text; trial-to-paid flows whose button lacks pay wording. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.gesetze-im-internet.de/bgb/__312j.html)

#### No electronic withdrawal button (EU, from 19 June 2026)
Online sellers must offer an easy "withdraw from contract here" function for contracts concluded online that carry a withdrawal right, with a two-step confirmation and an acknowledgement.

- **Rule:** CRD Art. 11a as inserted by Directive 2023/2673
- **Applies to:** B2C online sellers to EU consumers; non-EU caught
- **Cost:** fines up to EUR 2m or 4% of turnover cited for Germany; cease-and-desist letters
- **How to catch it:** live-site + code. Account/order pages or footer with a withdrawal link and form. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.hoganlovells.com/en/publications/eu-consumer-protection-law-update-new-mandatory-withdrawal-button-what-online-traders-need-to-know) [2](https://heuking.de/en/news-events/newsletter-articles/detail/new-cancellation-button-what-companies-must-implement-by-june-19-2026.html)

#### No German subscription cancellation button
Since July 2022, websites offering subscriptions to German consumers must have a clearly labelled "Verträge hier kündigen" button leading to a cancellation page. A favourite of warning-letter senders; if missing, consumers can cancel at any time.

- **Rule:** BGB § 312k
- **Applies to:** subscriptions sold online to German consumers; non-EU caught
- **Cost:** warning letters and injunctions, unsourced figure
- **How to catch it:** live-site + code. Subscription/billing signals (Stripe subscriptions, "per month") on a German-language or Germany-targeted site, with no "kündigen" button in footer or account. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.gesetze-im-internet.de/bgb/__312k.html)

#### Pre-contract information incomplete
Before purchase, consumers must see trader identity and address, total price including taxes and delivery, payment and delivery terms, contract duration and renewal, minimum term, and digital content functionality/compatibility.

- **Rule:** CRD Art. 6, Art. 8; UK CCRs Sch. 2
- **Applies to:** B2C online sales; non-EU caught
- **Cost:** Omnibus fines at least 4% or EUR 2m in coordinated cases
- **How to catch it:** live-site. Checkout/pricing pages lack renewal term, total price or trader identity. (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://eur-lex.europa.eu/eli/dir/2011/83/oj)

#### Extra paid options pre-selected
Pre-ticked add-ons (insurance, priority, donations) at checkout are void; the consumer gets a refund.

- **Rule:** CRD Art. 22; UK CCRs reg. 40
- **Applies to:** B2C; non-EU caught
- **Cost:** refund of the add-on (statutory)
- **How to catch it:** live-site + code. Checked checkboxes with a price in checkout markup. (reliable)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/dir/2011/83/oj)

#### Prices shown without VAT or with hidden fees to consumers
Consumer prices must include VAT and all mandatory charges. "+VAT" pricing on a B2C page, or booking/service fees added at the last step (drip pricing), is unlawful. The UK DMCC Act made drip pricing an explicit CMA target.

- **Rule:** Price Indication Directive 98/6; UCPD Art. 7(4)(c); DMCC Act 2024 s.226-230 and CMA guidance
- **Applies to:** B2C pricing; non-EU/UK caught
- **Cost:** UK up to 10% of global turnover (CMA)
- **How to catch it:** live-site. "excl. VAT"/"+ VAT" on pages with consumer signals; fee lines appearing only in final checkout. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.legislation.gov.uk/ukpga/2024/13/contents) [2](https://eur-lex.europa.eu/eli/dir/1998/6/oj)

#### Card payment surcharges
Surcharges for consumer card payments are banned in the UK and for most EU consumer cards.

- **Rule:** PSD2 Art. 62(4); UK Consumer Rights (Payment Surcharges) Regulations 2012 (as amended 2017)
- **Applies to:** B2C; non-EU caught for EU consumers
- **Cost:** refund of surcharge; unsourced fines
- **How to catch it:** live-site + code. "card fee"/"surcharge"/"processing fee" text in checkout. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.legislation.gov.uk/uksi/2012/3110) [2](https://eur-lex.europa.eu/eli/dir/2015/2366/oj)

#### Card payments without Strong Customer Authentication support
EU/UK card issuers decline payments not using SCA (3-D Secure). Legacy Stripe Charges API or custom card flows fail for EU customers, with lost revenue rather than fines.

- **Rule:** PSD2 Art. 97; RTS (EU) 2018/389; UK equivalent
- **Applies to:** merchants taking EU/UK cards; non-EU caught in effect
- **Cost:** failed payments; unsourced
- **How to catch it:** code. `stripe.charges.create`, tokens-API flows without PaymentIntents/SetupIntents; no `handleNextAction`/`confirmCardPayment`. (reliable)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/dir/2015/2366/oj)

#### "No refunds" or terms excluding statutory rights
Terms saying "all sales final", "no refunds" or excluding liability for faulty goods/digital content mislead consumers about statutory rights. Blacklisted in the UK.

- **Rule:** UK Consumer Rights Act 2015 s.31, s.47, s.57, s.65; UCPD Annex I point 10; Unfair Terms Directive 93/13
- **Applies to:** B2C; non-UK/EU caught
- **Cost:** UK CMA up to 10% of turnover via DMCC; unsourced in practice
- **How to catch it:** live-site. Terms/refund page text "no refunds", "all sales are final", "not liable for any". (flag for review)
- **Status:** new
- **Sources:** [1](https://www.legislation.gov.uk/ukpga/2015/15)

#### Foreign governing law and court in consumer terms
US templates choosing Delaware/California law and courts or mandatory US arbitration for EU/UK consumers. The consumer keeps home-country protections, and a clause suggesting otherwise can be unfair. Class-action waivers and arbitration clauses are also generally unenforceable against EU consumers.

- **Rule:** Rome I Regulation Art. 6; Brussels Ia Art. 17-18; CJEU C-191/15 VKI v Amazon; UK CRA Part 2
- **Applies to:** non-EU/UK firms selling to EU/UK consumers
- **Cost:** unsourced
- **How to catch it:** live-site. Terms naming a US state law/court or arbitration with no consumer carve-out. (flag for review)
- **Status:** new
- **Sources:** [1](https://curia.europa.eu/juris/liste.jsf?num=C-191/15)

#### One-sided change and termination clauses
"We may change these terms at any time without notice" or price changes without a right to cancel are presumptively unfair for consumers.

- **Rule:** Unfair Terms Directive 93/13 Annex points (j)-(l); UK CRA Sch. 2
- **Applies to:** B2C; non-EU/UK caught
- **Cost:** unsourced
- **How to catch it:** live-site. Terms phrases "at any time without notice", "sole discretion". (flag for review)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/dir/1993/13/oj)

#### Geo-blocking EU consumers
Blocking or auto-redirecting EU users by country without consent, refusing cards issued in another member state, or different terms by nationality.

- **Rule:** Regulation 2018/302 Art. 3-5
- **Applies to:** traders selling in the EU; non-EU traders caught when they offer to EU customers
- **Cost:** national fines; unsourced
- **How to catch it:** live-site + code. Scans from several EU regions (roadmap item 7); country-based redirects or card-country checks in code. (flag for review)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2018/302/oj)

#### UK subscription contracts regime (DMCC Act, expected spring 2027)
New rules on pre-contract information, reminder notices before renewals and trial ends, a 14-day cooling-off on renewal, and easy online exit. Not in force yet; building it now avoids a rebuild.

- **Rule:** DMCC Act 2024 Part 4 Chapter 2
- **Applies to:** subscriptions sold to UK consumers; non-UK caught
- **Cost:** CMA up to 10% of global turnover once in force
- **How to catch it:** code + live-site. Subscription signals; no renewal reminder emails in templates; no online cancel path. (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://cms.law/en/gbr/legal-updates/cancel-culture-uk-subscription-contracts-regime-takes-shape) [2](https://brodies.com/insights/commercial-contracts-and-outsourcing/the-dmcca-subscription-contracts-the-timeline-just-got-shorter/)

### Advertising, pricing and dark patterns

#### Fake or unverified reviews and testimonials
Fake reviews, paid reviews without disclosure, and hiding negative reviews are banned outright in the UK since April 2025. In the EU, sites showing reviews must say whether and how they check reviews come from real customers.

- **Rule:** DMCC Act 2024 Sch. 20 paras 13-14; UCPD Art. 7(6), Annex I 23b-23c (Omnibus)
- **Applies to:** any site showing reviews to UK/EU consumers; non-UK/EU caught
- **Cost:** CMA up to 10% of turnover; CMA has levied about GBP 6.2m under the new powers
- **How to catch it:** live-site + code. Review widgets (Trustpilot, Judge.me, Yotpo, static testimonial blocks) and no "how we verify reviews" text. (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://cms.law/en/gbr/legal-updates/cancel-culture-uk-subscription-contracts-regime-takes-shape) [2](https://eur-lex.europa.eu/eli/dir/2019/2161/oj)

#### Price reductions not based on the 30-day lowest price
Any announced discount must be calculated from the lowest price in the prior 30 days. Strikethrough "was" prices that were never charged are the classic violation.

- **Rule:** Price Indication Directive Art. 6a; CJEU C-330/23 Aldi Süd (26 Sept 2024)
- **Applies to:** sellers to EU consumers; non-EU caught
- **Cost:** Omnibus fines at least 4% or EUR 2m in coordinated cases
- **How to catch it:** live-site. Strikethrough prices, "% off", "sale" badges; flag for a person to confirm the reference price (re-scan history can show prices that never changed). (flag for review)
- **Status:** new
- **Sources:** [1](https://curia.europa.eu/jcms/upload/docs/application/pdf/2024-09/cp240152en.pdf)

#### Fake urgency and scarcity
Countdown timers that reset, "only 2 left" when untrue, and "offer ends today" every day are banned practices.

- **Rule:** UCPD Annex I point 7; DMCC Act Sch. 20 para 7
- **Applies to:** B2C; non-EU/UK caught
- **Cost:** CMA up to 10%; unsourced EU figures
- **How to catch it:** live-site. Countdown elements whose value resets on reload or across two scans; stock counters that never change. (flag for review)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/dir/2005/29/oj) [2](https://www.legislation.gov.uk/ukpga/2024/13/contents)

#### Personalised pricing not disclosed
If prices are personalised by automated profiling, consumers must be told.

- **Rule:** CRD Art. 6(1)(ea) (Omnibus)
- **Applies to:** B2C in the EU; non-EU caught
- **Cost:** Omnibus fines
- **How to catch it:** code + manual. Pricing logic keyed on user attributes. (check by hand)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/dir/2019/2161/oj)

#### Generic environmental claims
Since 27 September 2026, generic claims like "eco-friendly", "green", "climate neutral" (based on offsetting) and unofficial sustainability labels are banned in the EU unless backed by recognised excellent environmental performance. UK CMA enforces the Green Claims Code.

- **Rule:** Directive 2024/825 (Empowering Consumers for the Green Transition), UCPD Annex I points 2a, 4a, 4b, 4c; UK DMCC/CMA Green Claims Code
- **Applies to:** B2C in the EU/UK; non-EU caught
- **Cost:** Omnibus fines; UK up to 10%
- **How to catch it:** live-site. Keyword list: eco-friendly, sustainable, carbon neutral, climate positive, green, biodegradable, "net zero". (flag for review)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/dir/2024/825/oj)

#### Undisclosed affiliate links and sponsored content
Affiliate links or paid placements without "ad"/"affiliate" disclosure are hidden advertising.

- **Rule:** UCPD Annex I point 11; UK CAP Code 2.1; DMCC Act Sch. 20
- **Applies to:** content sites; non-UK/EU caught
- **Cost:** ASA rulings (reputational); CMA up to 10%
- **How to catch it:** live-site. Affiliate URL patterns (amazon `tag=`, `ref=`, impact/awin/shareasale) and no disclosure text on the page. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.asa.org.uk/advice-online/affiliate-marketing.html)

#### Risky absolute and compliance claims
"#1", "guaranteed", "GDPR compliant", "clinically proven", "100% secure" without evidence are misleading actions.

- **Rule:** UCPD Art. 6; UK DMCC Act s.226; CAP Code 3.7
- **Applies to:** B2C; non-EU/UK caught
- **Cost:** unsourced
- **How to catch it:** live-site. Keyword list. (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://eur-lex.europa.eu/eli/dir/2005/29/oj)

#### UK prize draws and giveaways
A giveaway where entry requires payment and the winner is chosen by chance is an illegal lottery unless there is a free entry route or real skill test.

- **Rule:** Gambling Act 2005 s.14 and Sch. 2
- **Applies to:** UK promotions; non-UK caught when targeting UK
- **Cost:** unsourced
- **How to catch it:** live-site. "win", "giveaway", "prize draw" with purchase requirement and no free-entry text. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.legislation.gov.uk/ukpga/2005/19/section/14)

#### UK financial promotions (crypto, investment)
Promoting crypto or investments to UK users without FCA authorisation or approval is a criminal offence; the FCA issues alerts and takes sites down.

- **Rule:** FSMA 2000 s.21; FCA cryptoasset promotion rules (Oct 2023)
- **Applies to:** UK-facing promotions; non-UK caught
- **Cost:** criminal offence, up to 2 years; unsourced fines
- **How to catch it:** live-site. Crypto/investment keywords ("returns", "yield", "staking", "invest") with no FCA risk warning text. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.fca.org.uk/firms/financial-promotions-and-adverts)

#### Health or diagnostic claims that make the app a medical device
Software intended to diagnose, monitor or treat a condition is a medical device needing CE/UKCA marking. Wellness apps drift into this through marketing copy.

- **Rule:** EU MDR 2017/745 Art. 2(1), Annex VIII Rule 11; UK MDR 2002
- **Applies to:** health apps in EU/UK; non-EU caught
- **Cost:** market withdrawal; unsourced
- **How to catch it:** live-site + code. "diagnose", "detect [condition]", "treat", "monitor your [condition]" with no CE mark mention. (flag for review)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2017/745/oj)

### Business identity and legal notices

#### German Impressum missing or incomplete
German-targeted commercial sites (and many social profiles) need an easily reachable Impressum with name, legal form, representative, address, email plus a second fast contact, register and number, VAT ID. One of the most common warning-letter triggers.

- **Rule:** DDG § 5 (formerly TMG § 5); MStV § 18 for editorial content
- **Applies to:** providers of digital services targeting Germany; non-EU caught in practice when targeting Germany
- **Cost:** fine up to EUR 50,000 (DDG § 33) plus competitor warning letters
- **How to catch it:** live-site. Link text "Impressum" within one click; page contains address, email, register number, VAT ID pattern (DE + 9 digits). (reliable)
- **Status:** new
- **Sources:** [1](https://www.gesetze-im-internet.de/ddg/__5.html) [2](https://www.e-recht24.de/impressum/13073-impressum-und-abmahnungen.html)

#### Austrian Impressum and Offenlegung
Austrian sites need ECG § 5 information and a media-law disclosure (Offenlegung).

- **Rule:** E-Commerce-Gesetz § 5; Mediengesetz § 25
- **Applies to:** sites targeting Austria
- **Cost:** unsourced
- **How to catch it:** live-site. "Impressum"/"Offenlegung" page and contents. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.ris.bka.gv.at/GeltendeFassung.wxe?Abfrage=Bundesnormen&Gesetzesnummer=20001703)

#### French mentions légales missing
French sites must publish publisher identity, RCS number, host name and address, publication director.

- **Rule:** LCEN (Law 2004-575) Art. 1-1 (formerly 6-III)
- **Applies to:** sites published by or targeting France
- **Cost:** criminal penalty up to 1 year and EUR 75,000 for individuals (higher for companies), per the LCEN
- **How to catch it:** live-site. "Mentions légales" link; page names the host (hébergeur). (reliable)
- **Status:** new
- **Sources:** [1](https://www.legifrance.gouv.fr/loda/id/JORFTEXT000000801164)

#### Italian VAT number missing from website
Italian VAT-registered businesses must show their Partita IVA on the website homepage.

- **Rule:** DPR 633/1972 Art. 35
- **Applies to:** Italian businesses
- **Cost:** unsourced
- **How to catch it:** live-site. "P.IVA"/"Partita IVA" plus 11 digits on the homepage of Italian-language sites. (reliable)
- **Status:** new
- **Sources:** [1](https://www.normattiva.it/uri-res/N2Ls?urn:nir:stato:decreto.del.presidente.della.repubblica:1972-10-26;633)

#### Spanish LSSI identification missing
Spanish sites must show name, address, email, registry details and NIF.

- **Rule:** LSSI (Ley 34/2002) Art. 10
- **Applies to:** providers established in Spain
- **Cost:** unsourced
- **How to catch it:** live-site. "Aviso legal" page with NIF/CIF pattern. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.boe.es/buscar/act.php?id=BOE-A-2002-13758)

#### EU e-commerce identity information missing
All online service providers must show name, geographic address, email, trade register and number, VAT number, and regulator or profession details if applicable.

- **Rule:** E-Commerce Directive 2000/31 Art. 5; UK Electronic Commerce (EC Directive) Regulations 2002 reg. 6
- **Applies to:** EU/UK-established providers; non-EU sellers caught by consumer law equivalents (CRD Art. 6)
- **Cost:** UK: damages and injunctions (reg. 13); unsourced
- **How to catch it:** live-site. Contact/legal page with address, email, company and VAT number patterns. (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://eur-lex.europa.eu/eli/dir/2000/31/oj) [2](https://www.legislation.gov.uk/uksi/2002/2013/regulation/6)

#### UK company trading disclosures
UK companies must show their registered name, company number, place of registration and registered office address on their website.

- **Rule:** Company, LLP and Business (Names and Trading Disclosures) Regulations 2015 reg. 24-25; Companies Act 2006 s.84
- **Applies to:** UK companies
- **Cost:** criminal fine (level 3) plus daily default fine, per the regulations
- **How to catch it:** live-site. "Registered in England and Wales", company number pattern (8 chars), registered office. (reliable)
- **Status:** new
- **Sources:** [1](https://www.legislation.gov.uk/uksi/2015/17)

#### .eu domain held by a non-EU company
Only EU/EEA residents, citizens and organisations may hold .eu names. A US or post-Brexit UK company can lose its domain.

- **Rule:** Regulation 2019/517 Art. 3
- **Applies to:** non-EU holders only
- **Cost:** domain revocation
- **How to catch it:** live-site. .eu domain plus a non-EU company address on the site. (flag for review)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2019/517/oj)

### Products, software liability and data-sharing laws

#### Software is now a "product" under the new Product Liability Directive
For products placed on the EU market from 9 December 2026, software (including SaaS-delivered and AI systems) is covered by strict liability for defects causing death, injury, psychological harm or data destruction. Failing to supply security updates can make software defective. Non-EU makers are reached via importers, authorised representatives, fulfilment services and even platforms.

- **Rule:** Directive 2024/2853 Art. 4, 7, 8, 11
- **Applies to:** anyone placing software on the EU market; non-EU caught via the supply chain; free non-commercial open source excluded
- **Cost:** uncapped damages; unsourced
- **How to catch it:** manual. "Do your terms and insurance account for strict liability? Do you have a security update policy?" (check by hand)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/dir/2024/2853/oj)

#### Cyber Resilience Act: vulnerability reporting for software products
Since 11 September 2026, manufacturers of products with digital elements (including apps and downloadable software sold in the EU) must report actively exploited vulnerabilities and severe incidents to ENISA within 24 hours. Full essential requirements and CE marking apply from 11 December 2027. Pure SaaS is mostly out unless it is a remote processing component of a product.

- **Rule:** Regulation 2024/2847 Art. 14, Art. 71
- **Applies to:** manufacturers placing software products on the EU market; non-EU caught
- **Cost:** up to EUR 15m or 2.5% for essential-requirement breaches (Art. 64)
- **How to catch it:** manual, plus code signal (published app/desktop/firmware). "Who reports to ENISA within 24 hours?" (check by hand)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2024/2847/oj)

#### General Product Safety Regulation for online sellers of physical goods
Since 13 December 2024, online listings of consumer products must show manufacturer details, an EU responsible person, product identifiers, and warnings. Non-EU sellers need an EU economic operator.

- **Rule:** Regulation 2023/988 Art. 16, 19
- **Applies to:** shops selling physical goods to EU consumers; non-EU caught
- **Cost:** national penalties; unsourced
- **How to catch it:** live-site. Shopify/WooCommerce product pages without manufacturer/EU contact fields. (flag for review)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2023/988/oj)

#### Data Act: cloud switching terms for SaaS
Data processing services (SaaS, PaaS, IaaS) must let customers switch and export data, with contract terms covering a maximum two-month notice, a 30-day transition, and exportable data; switching charges are abolished from 12 January 2027.

- **Rule:** Regulation 2023/2854 Art. 23-29 (applies from 12 Sept 2025)
- **Applies to:** SaaS offered to EU customers, any size (custom-built services partly exempt, Art. 31); non-EU caught
- **Cost:** national penalties; unsourced
- **How to catch it:** live-site + code. Terms lack "switching"/"data export"/"portability" for business customers; no export function in code. (flag for review)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2023/2854/oj)

#### Data Act: companion apps for connected devices
Makers of connected products and their apps must give users access to device data and pre-contract information about data generated. Micro and small enterprises are exempt from the data-sharing duties in Chapter II unless they are partnered with a bigger firm.

- **Rule:** Regulation 2023/2854 Art. 3-5, Art. 7
- **Applies to:** IoT products sold in the EU; non-EU caught
- **Cost:** unsourced
- **How to catch it:** code. BLE/IoT SDKs in the app; manual question on company size. (flag for review)
- **Status:** new
- **Sources:** [1](https://eur-lex.europa.eu/eli/reg/2023/2854/oj)

### Copyright in site content

#### Unlicensed images, fonts or music on the site
Stock photos copied from search results draw demand letters from agencies (PicRights, Getty, Copytrack) and German photographer warning letters. Commercial fonts self-hosted without a web licence also draw claims.

- **Rule:** Copyright, Designs and Patents Act 1988; InfoSoc Directive 2001/29; German UrhG § 97
- **Applies to:** any site; non-EU caught when targeting
- **Cost:** unsourced
- **How to catch it:** manual (planned check-by-hand item); code can list font files and flag commercial foundry names. (check by hand)
- **Status:** on the roadmap
- **Sources:** [1](https://www.legislation.gov.uk/ukpga/1988/48)

## App stores

### Apple: completeness and performance (Guideline 2)

#### App crashes or has obvious bugs at review
The reviewer hits a crash, blank screen or dead button, and the app is rejected under 2.1. This is the single most common rejection category.

- **Rule:** App Review Guideline 2.1(a) App Completeness
- **Applies to:** every iOS app submission
- **Cost:** rejection. Performance section total was 1,354,418 rejections in 2025 (
- **How to catch it:** code + build. Code: no crash reporter (Sentry/Crashlytics/Bugsnag) and no error boundary in React Native/Flutter; `fatalError(`/`!` force-unwraps on network data in Swift. Build: missing architectures, debug build. Real crashes need a person or a device run. (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/) [2](https://www.apple.com/legal/app-store/transparency/2025/)

#### Placeholder content, "lorem ipsum", "coming soon" or test data left in
Apple rejects apps with placeholder text, empty sections, test buttons or "beta" labels as incomplete.

- **Rule:** App Review Guideline 2.1(a), 2.2 (beta/demo/trial versions not allowed in App Store)
- **Applies to:** every iOS app
- **Cost:** rejection (Performance section total, see above)
- **How to catch it:** code. Grep UI strings for `lorem ipsum`, `TODO`, `coming soon`, `placeholder`, `test@`, `example.com`, `beta`, `debug menu`. (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/)

#### No working demo account or demo mode for reviewers
If the app needs a login and the reviewer has no working credentials (or the account needs SMS/2FA they can't receive), Apple rejects under 2.1 "Information Needed". Google Play rejects the same way when "App access" instructions are missing.

- **Rule:** App Review Guideline 2.1(a) (demo account or full-featured demo mode); Google Play "App access" declaration in Play Console
- **Applies to:** apps with sign-in, invite-only or paywalled features
- **Cost:** rejection and a lost review cycle (Performance section total); Google: rejection
- **How to catch it:** code + manual. Code: login screen present (auth SDK found) means flag "provide a reviewer account in App Store Connect / Play App access". Phone-OTP-only login (Firebase phone auth, Supabase `signInWithOtp({phone})`) means flag "reviewer cannot receive your SMS, add a demo bypass". Whether the account works is manual. (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/) [2](https://support.google.com/googleplay/android-developer/answer/9859455)

#### Backend not live, or features blocked by geo or server at review time
The reviewer (often outside your country, on IPv6-only networks) gets network errors because the staging server is down or the API is geo-fenced. Apple rejects for 2.1 and specifically requires IPv6 support.

- **Rule:** App Review Guideline 2.1(a), 2.5.5 (must work on IPv6-only networks)
- **Applies to:** apps with a backend
- **Cost:** rejection (Performance section total)
- **How to catch it:** code. API base URL points to `localhost`, `10.x`, `192.168.x`, `ngrok`, `*.local`, or a hard-coded IPv4 address (breaks IPv6-only); `NSAllowsArbitraryLoads` combined with `http://` URLs. (reliable)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/)

#### In-app purchases not submitted with the build, or not working in sandbox
The app shows a paywall but the IAP products are not attached to the submission or fail to load in sandbox, so the reviewer can't buy and rejects under 2.1.

- **Rule:** App Review Guideline 2.1(b)
- **Applies to:** apps selling IAP or subscriptions
- **Cost:** rejection (Performance section total)
- **How to catch it:** code + manual. Code: product IDs referenced in code (RevenueCat offerings, `react-native-iap` SKUs, StoreKit `Product.products(for:)`) are listed so a person can confirm each is "Ready to Submit" and attached. No empty-state if products fail to load. (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/)

#### Metadata does not match the app (screenshots, description, name)
Screenshots show features not in the build, mockups instead of real UI, the description makes claims the app doesn't support, or keywords stuff competitor names. Apple rejects under 2.3. Google treats it as "Misleading metadata".

- **Rule:** App Review Guideline 2.3, 2.3.1, 2.3.3, 2.3.7 (name 30 chars, no keyword stuffing, no prices/other app names in metadata); Google Play Metadata policy
- **Applies to:** every app listing
- **Cost:** rejection; Google: rejection or removal (unsourced counts)
- **How to catch it:** manual (listing lives in App Store Connect / Play Console). Code: if `app.json`/`fastlane/metadata` holds descriptions, grep for competitor brand names, "#1", "best", "free" when IAP exists, prices. (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/) [2](https://support.google.com/googleplay/android-developer/answer/9898842)

#### Hidden, dormant or undocumented features (feature flags, remote code)
Features turned on by a server flag after approval, or code downloaded at runtime that changes app behavior, breach 2.3.1 and 2.5.2. Apple treats this as deceptive and can terminate the developer account.

- **Rule:** App Review Guideline 2.3.1(a), 2.5.2 (no downloading executable code); DPLA 3.3.1(B)
- **Applies to:** apps with remote config or over-the-air updates
- **Cost:** removal and possible account termination; 2024 removals for DPLA 3.2(f) fraud: 38,315 (
- **How to catch it:** code. Over-the-air JS updates (expo-updates, CodePush) are allowed if they don't change primary purpose, so flag as review. `eval`/`new Function` on fetched code, `dlopen` of downloaded files, JSPatch-style libraries = high. (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/) [2](https://www.macrumors.com/2025/05/30/app-store-2024-transparency-report/)

#### Built with an outdated SDK / Xcode
Since 28 April 2026 App Store Connect refuses uploads not built with Xcode 26 and the iOS 26 SDK. The upload fails before review.

- **Rule:** Apple upcoming requirements, SDK minimum (2.5.x software requirements)
- **Applies to:** all iOS submissions
- **Cost:** upload blocked (hard gate)
- **How to catch it:** build (read `DTSDKName`/`DTXcode` in Info.plist of the .ipa); code: Expo SDK version maps to Xcode used by EAS image (`eas.json` `image`), Flutter/Podfile `platform :ios`. (reliable)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/news/upcoming-requirements/?id=04282026a)

#### Private or non-public API use
Calling private Apple frameworks or selectors gets an automatic rejection at upload or review.

- **Rule:** App Review Guideline 2.5.1
- **Applies to:** native iOS code and native modules
- **Cost:** rejection (Performance section total)
- **How to catch it:** code + build. Code: `NSClassFromString(@"_UI`, `performSelector` with underscore selectors, `/System/Library/PrivateFrameworks`. Build: string scan of the binary for known private symbols. (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/)

#### Background modes declared but not used (or misused)
Declaring `UIBackgroundModes` (audio, location, voip, fetch) without a feature that needs it, or using audio/VoIP to keep the app alive, is rejected under 2.5.4.

- **Rule:** App Review Guideline 2.5.4
- **Applies to:** iOS apps with UIBackgroundModes
- **Cost:** rejection (Performance section total)
- **How to catch it:** code. Read Info.plist / `app.json` `ios.infoPlist.UIBackgroundModes` and `expo-location` `isIosBackgroundLocationEnabled`. Flag `audio` with no audio player dependency, `voip` with no CallKit/PushKit, `location` with no background location code. (reliable)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/)

#### Battery drain, excessive heat, crypto mining on device
Apps that mine crypto on device or run unrelated background work are rejected.

- **Rule:** App Review Guideline 2.4.2
- **Applies to:** all iOS apps
- **Cost:** rejection
- **How to catch it:** code. Mining libraries (coinhive-style, `xmrig`), `BGProcessingTask` with no clear use. (reliable)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/)

#### iPad layout broken on an iPhone-only app run on iPad
iPhone apps run on iPad at review; an unusable layout, or `UIRequiresFullScreen` misuse, triggers rejection under 2.4.1. If `supportsTablet` is true, iPad screenshots and a working iPad UI are required.

- **Rule:** App Review Guideline 2.4.1
- **Applies to:** iOS apps
- **Cost:** rejection
- **How to catch it:** code. `ios.supportsTablet: true` in app.json / `TARGETED_DEVICE_FAMILY` includes 2 means flag "supply iPad screenshots and test on iPad". Hard-coded widths (`width: 375`) are a review flag. (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/)

#### Links that go nowhere (support URL, privacy URL, terms URL dead)
Apple requires a working Support URL and privacy policy URL; a 404 or parked domain causes a 1.5 / 5.1.1 rejection. Google requires a working privacy policy URL.

- **Rule:** App Review Guideline 1.5 (developer information), 5.1.1(i); Google Play User Data policy
- **Applies to:** every app listing
- **Cost:** rejection
- **How to catch it:** code + live-site. Collect every URL in app code and config (`expo.ios.config`, Settings screen, `Linking.openURL`), fetch each, flag 4xx/5xx/parked page. The privacy policy URL is already checked. (reliable)
- **Status:** already checked
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/)

### Apple: design, spam and minimum functionality (Guideline 4)

#### Web wrapper / minimum functionality (4.2)
An app that is just a WebView of the website, or too thin to be "app-like", is rejected under 4.2 / 4.2.2. Vibe-coded apps built with Capacitor or one-screen WebView wrappers hit this often.

- **Rule:** App Review Guideline 4.2, 4.2.2; Google Play "Minimum functionality" (Spam policy)
- **Applies to:** Capacitor/Cordova/WebView-shell apps, very simple apps
- **Cost:** rejection. Design section total 415,532 rejections in 2025 ( 2024 removals under 4.0 Design: 42,252 (
- **How to catch it:** code + build. Capacitor/Cordova project whose `server.url` points to a remote site; single `WebView` component as the root screen loading `https://`; no native modules used (no push, camera, offline, etc.). Count screens/routes. (reliable)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/) [2](https://support.google.com/googleplay/android-developer/answer/9898783) [3](https://www.apple.com/legal/app-store/transparency/2025/) [4](https://www.macrumors.com/2025/05/30/app-store-2024-transparency-report/)

#### Spam, template apps and duplicate submissions (4.3)
Apps built from a commercial template or app generator, or several near-identical apps, are rejected as spam. Repeat offenders lose their developer account. App generators must be submitted by the content provider.

- **Rule:** App Review Guideline 4.3(a), 4.3(b), 4.2.6
- **Applies to:** template/white-label apps, developers shipping many similar apps
- **Cost:** rejection; 2024 removals under 4.3.0: 294 ( account termination possible
- **How to catch it:** code. Bundle ID or display name still matches a known template (`com.example`, `com.codecanyon`, starter-kit names); unchanged boilerplate (Expo default icon/splash `assets/icon.png` hash, "Welcome to Expo" text, default Flutter counter app). (reliable)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/) [2](https://www.macrumors.com/2025/05/30/app-store-2024-transparency-report/)

#### Copycat apps and use of others' names or icons (4.1)
Names, icons or UI that imitate another app or brand (including "for ChatGPT", "Instagram helper") are rejected or removed; IP complaints remove apps. Copycats were the top guideline in 2025 removals.

- **Rule:** App Review Guideline 4.1, 5.2.1, 5.2.5 (Apple trademarks); DPLA 6.3; Google Play Impersonation and Intellectual Property policies
- **Applies to:** all apps
- **Cost:** removal; 2025 removals under 4.1: 279; 2024 removals for DPLA 6.3 IP infringement: 425 ( ;
- **How to catch it:** code. App name/display name (app.json `name`, `CFBundleDisplayName`, `android:label`) contains a third-party trademark (OpenAI, ChatGPT, Instagram, TikTok, WhatsApp, Apple, iPhone, Google...); Apple device frames or Apple logos in assets (manual). (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/) [2](https://support.google.com/googleplay/android-developer/answer/9888374) [3](https://www.apple.com/legal/app-store/transparency/2025/) [4](https://www.macrumors.com/2025/05/30/app-store-2024-transparency-report/)

#### Login services: Sign in with Apple or equivalent privacy login (4.8)
An app that offers Google/Facebook login as its main sign-in must also offer a login that limits data to name and email and lets users hide their email (in practice Sign in with Apple).

- **Rule:** App Review Guideline 4.8
- **Applies to:** iOS apps with third-party social login
- **Cost:** rejection (Design section total)
- **How to catch it:** code. Existing check. (reliable)
- **Status:** already checked
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/)

#### Forced sign-up before using non-account features
Apple rejects apps that require registration before features that don't need an account (5.1.1(v)). Common with "sign in to continue" on first launch of a content app.

- **Rule:** App Review Guideline 5.1.1(v)
- **Applies to:** apps with accounts
- **Cost:** rejection (Legal section total 495,673 in 2025,
- **How to catch it:** code + manual. Initial route is an auth screen and every route is behind an auth guard (expo-router `(auth)` redirect in root layout, Flutter `initialRoute: '/login'`). Whether features need an account is a person's call. (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/) [2](https://www.apple.com/legal/app-store/transparency/2025/)

#### Requires users to rate, review, or install other apps to unlock features
Incentivized reviews, custom review prompts, or "download our other app to continue" are rejected.

- **Rule:** App Review Guideline 3.2.2(x), 5.6.1 (must use SKStoreReviewController), 4.10 (monetizing built-in capabilities)
- **Applies to:** all apps
- **Cost:** rejection
- **How to catch it:** code. Custom "rate us 5 stars" modals with links to `itms-apps://...action=write-review` combined with a reward; strings like "rate us to unlock". (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/)

#### Mini apps, games and plug-ins that run code not in the binary (4.7)
HTML5 mini-games, chatbots and plug-ins are allowed only with restrictions (only web content, offered through the app's own store with IAP for digital goods, age-rating per item). AI "app builders" that run user-generated apps hit this.

- **Rule:** App Review Guideline 4.7, 4.7.1-4.7.5
- **Applies to:** apps hosting third-party HTML5/JS content
- **Cost:** rejection (Design section total)
- **How to catch it:** code. Loads arbitrary user/third-party JS bundles into a WebView or JS engine; "app builder"/"playground" features. (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/)

#### Extensions and widgets that don't follow the rules
Keyboard extensions that need full access without reason, widgets showing ads, or extensions without a working container app are rejected.

- **Rule:** App Review Guideline 4.4, 4.4.1
- **Applies to:** apps with app extensions
- **Cost:** rejection
- **How to catch it:** code. Extension targets in Xcode project / `expo-apple-targets`; keyboard extension with `RequestsOpenAccess` true. (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/)

#### Apple sites, services and trademarks misused
Using Apple product images, "iPhone" in the app name, or Apple Music/Pay marks incorrectly gets rejected.

- **Rule:** App Review Guideline 5.2.5, 4.5
- **Applies to:** all iOS apps
- **Cost:** rejection
- **How to catch it:** code. Name contains "iPhone", "iOS", "Apple", "Siri"; `apple_logo` assets. (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/)

#### Accessibility basics missing
Not a common rejection cause on its own, but Apple now shows Accessibility Nutrition Labels on product pages, and unlabeled controls fail VoiceOver. It is an ADA lawsuit risk too.

- **Rule:** Apple Accessibility Nutrition Labels; App Review Guideline 4.0 (design)
- **Applies to:** all apps
- **Cost:** unsourced (store); see ADA area for lawsuits
- **How to catch it:** code. Existing check. (flag for review)
- **Status:** already checked
- **Sources:** [1](https://developer.apple.com/help/app-store-connect/manage-app-accessibility/overview-of-accessibility-nutrition-labels)

### Apple: business and payments (Guideline 3)

#### Digital goods sold without in-app purchase (3.1.1)
Selling subscriptions, premium features, credits or digital content through Stripe or PayPal inside the app, outside the US storefront exception, gets the app rejected. Business is the fourth-largest rejection section.

- **Rule:** App Review Guideline 3.1.1, 3.1.3; Google Play Payments policy
- **Applies to:** apps that sell anything digital
- **Cost:** rejection; Business section total 283,820 rejections in 2025 (
- **How to catch it:** code. Existing check: Stripe/PayPal SDK or checkout URL present with no IAP library. (flag for review)
- **Status:** already checked
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/) [2](https://support.google.com/googleplay/android-developer/answer/9858738) [3](https://www.apple.com/legal/app-store/transparency/2025/)

#### US external purchase links used outside the US storefront
Since May 2025 (Epic injunction), apps on the US storefront may link and button out to web checkout with no Apple entitlement. Showing the same link in other storefronts still breaks 3.1.1 / 3.1.3 unless the app holds the regional entitlement (EU, Korea, Japan, etc.). Google allowed US external links and alternative billing from 29 Oct 2025 through 1 Nov 2027, and Google requires transaction reporting and fees from 22 July 2026 for enrolled developers.

- **Rule:** App Review Guideline 3.1.1(a), 3.1.3; Epic v. Apple injunction (N.D. Cal., 30 Apr 2025); Google Play Payments policy, US programs
- **Applies to:** apps that link to web checkout
- **Cost:** rejection outside US; Google: policy violation outside US, fees from July 2026
- **How to catch it:** code. External checkout link (`stripe.com/checkout`, `buy.stripe.com`, `/pricing`, `Linking.openURL(...checkout)`) present without a storefront check (`Storefront.current?.countryCode`, `SKStorefront`, `getStorefront`) gating it to the US. (flag for review)
- **Status:** new
- **Sources:** [1](https://www.macrumors.com/2025/05/01/apple-updates-u-s-app-review-guidelines-epic/) [2](https://support.google.com/googleplay/android-developer/answer/15582165)

#### Subscription paywall missing required disclosures (3.1.2)
Paywalls must show price, period, what the user gets, and links to terms (EULA) and privacy policy. Free-trial terms must be clear. A hidden close button or a misleading "free" label gets rejected. It is also an automatic-renewal law risk.

- **Rule:** App Review Guideline 3.1.2(a), 3.1.2(c); Schedule 2 of the Apple DPLA (Terms of Use link in metadata); Google Play Subscriptions policy
- **Applies to:** apps selling auto-renewing subscriptions
- **Cost:** rejection (Business section total)
- **How to catch it:** code. Paywall screen (RevenueCat `Paywall`, Superwall, Adapty, custom) with no Terms/EULA link and no privacy link on the same screen, no "renews"/"auto-renew"/period text, price string not from the store product (`localizedPrice`/`priceString`) but hard-coded. (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/) [2](https://support.google.com/googleplay/android-developer/answer/9900533)

#### No "Restore Purchases" for non-consumable IAP or subscriptions
Apple requires a restore mechanism for restorable purchases; missing it is a common 3.1.1 rejection.

- **Rule:** App Review Guideline 3.1.1 ("must use a restore mechanism")
- **Applies to:** apps selling non-consumables or subscriptions
- **Cost:** rejection (Business section total)
- **How to catch it:** code. IAP library present, but no call to `restorePurchases` / `AppStore.sync` / `restoreTransactions` / `Purchases.restorePurchases`, and no "Restore" string. (reliable)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/)

#### Paid features shown but locked behind an external account (reader-app rules)
Apps that unlock content bought elsewhere must qualify as "reader" apps or multiplatform services (3.1.1, 3.1.3(a)/(b)). Otherwise an "already a member? log in" app with no IAP route is rejected.

- **Rule:** App Review Guideline 3.1.3(a), 3.1.3(b)
- **Applies to:** SaaS companion apps
- **Cost:** rejection
- **How to catch it:** code + manual. Login present, no IAP library, server-side entitlements (`plan`, `isPro`), with copy like "upgrade on our website". (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/)

#### Loot boxes, tips, donations and credits rules
Loot boxes must disclose odds; tipping digital creators must use IAP; non-profit donations need approval; credits/gems must not expire.

- **Rule:** App Review Guideline 3.1.1 (loot box odds, credits don't expire), 3.1.6, 3.2.1(vi), 3.2.2(iv)
- **Applies to:** games, creator apps, charity apps
- **Cost:** rejection
- **How to catch it:** code. Random reward / gacha code with no odds screen; "tip"/"donate" flows using Stripe; "expires" near credits. (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/)

#### Payday and high-cost personal loans
Apple bars loans with APR above 36% or full repayment due in 60 days or less. Since Nov 2025 Apple also adds explicit rules against predatory loan apps. Google bans US loans at 36% APR or more, bans repayment within 60 days, requires disclosures, and requires the Financial features declaration from every app.

- **Rule:** App Review Guideline 3.2.2(ix); Google Play Financial Services policy (Personal loans)
- **Applies to:** lending, BNPL, cash-advance apps
- **Cost:** rejection or removal
- **How to catch it:** code + manual. Strings like "APR", "loan", "cash advance", "payday"; numeric APR constants above 36. (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/) [2](https://support.google.com/googleplay/android-developer/answer/9876821)

#### Google Play Financial features declaration not filed
Every app must complete the Financial features declaration in Play Console, even apps with none. A missing form blocks publishing.

- **Rule:** Google Play Financial Services policy, Financial features declaration
- **Applies to:** every Play app
- **Cost:** publishing blocked
- **How to catch it:** manual (Play Console form). Code: financial SDKs (Plaid, Stripe Treasury, Unit, crypto wallets) mean flag that the answer is not "none". (check by hand)
- **Status:** new
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/13849271)

#### Crypto: wallets, exchanges, mining, ICOs
Exchanges must be from licensed organizations in each region; apps may not reward crypto for tasks; no on-device mining; NFT viewing ok, but unlocking features with NFTs must use IAP. Google requires crypto exchange and software wallet apps to be registered or licensed in several markets.

- **Rule:** App Review Guideline 3.1.5, 2.4.2; Google Play Financial Services policy (Cryptocurrency exchanges and software wallets)
- **Applies to:** crypto and Web3 apps
- **Cost:** rejection or removal
- **How to catch it:** code. Dependencies like `ethers`, `web3`, `@solana/web3.js`, WalletConnect, `bitcoinjs-lib`. (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/) [2](https://support.google.com/googleplay/android-developer/answer/9876821)

#### Real-money gambling, sweepstakes and contests
Real-money gaming needs licensing, geo-restriction, must be free on the store, and on iOS must be submitted by the legal entity. Sweepstakes must have official rules and say Apple isn't a sponsor. Google limits gambling apps to approved countries and requires an application.

- **Rule:** App Review Guideline 5.3, 5.3.3, 5.3.4; Google Play Real-Money Gambling, Games and Contests policy
- **Applies to:** betting, fantasy sports, casino, sweepstakes
- **Cost:** rejection or removal
- **How to catch it:** code. Strings "bet", "wager", "casino", "sweepstakes", "odds"; geolocation SDKs (GeoComply); payouts. (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/) [2](https://support.google.com/googleplay/android-developer/answer/9877032)

#### Developer Program fraud, fake reviews, manipulating charts (DPLA 3.2(f))
Buying reviews, rank manipulation or bait-and-switch leads to removal and account termination. Fraud was the second most common 2024 removal reason.

- **Rule:** Apple DPLA 3.2(f), Guideline 5.6, 5.6.3; Google Play Ratings, Reviews and Installs policy
- **Applies to:** all developers
- **Cost:** 38,315 removals under DPLA 3.2(f) in 2024 ( Google banned ~80,000 developer accounts in 2025 (
- **How to catch it:** manual (check by hand)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/) [2](https://www.macrumors.com/2025/05/30/app-store-2024-transparency-report/) [3](https://blog.google/security/keeping-google-play-android-app-ecosystem-safe-2025/)

#### EU DSA trader status not provided
Apps in the EU storefronts must show trader status (and, for traders, address, phone and email). Apple removed apps without it from the EU App Store starting 17 Feb 2025. Google Play also requires DSA trader declarations.

- **Rule:** EU Digital Services Act Art. 30-31; App Store Connect trader requirement; Google Play DSA trader status
- **Applies to:** apps distributed in the EU
- **Cost:** removal from 27 EU storefronts; over 135,000 apps removed in the first two days (
- **How to catch it:** manual (App Store Connect / Play Console). Code: none. (check by hand)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/news/?id=einwn76m) [2](https://techcrunch.com/2025/02/18/apple-purges-apps-without-contact-info-from-eu-app-store-as-dsa-deadline-hits) [3](https://www.gsmarena.com/apple_suspends_over_135000_apps_across_eu_app_stores-news-66619.php)

#### Export compliance (encryption) answer missing
Without `ITSAppUsesNonExemptEncryption`, every build is held for the export compliance question; a wrong answer can mean needing a CCATS/annual self-classification report. Apple's 2024 removals for export control (DPLA 4.8) were 285.

- **Rule:** US EAR 740.17; Apple export compliance; DPLA 4.8
- **Applies to:** all iOS apps
- **Cost:** build held (delay); 285 removals in 2024 (
- **How to catch it:** code + build. Existing check reads the Info.plist key. (reliable)
- **Status:** already checked
- **Sources:** [1](https://developer.apple.com/documentation/security/complying-with-encryption-export-regulations) [2](https://www.macrumors.com/2025/05/30/app-store-2024-transparency-report/)

### Apple: privacy and data (Guideline 5.1)

#### No in-app account deletion
Apps that let users create accounts must let them start deletion in the app (not just deactivate, not just email). Google requires an in-app path and a public web deletion link.

- **Rule:** App Review Guideline 5.1.1(v); Google Play account deletion requirement (User Data policy)
- **Applies to:** apps with account creation
- **Cost:** rejection (Legal section total); Google: update blocked, removal
- **How to catch it:** code. Existing check. (reliable)
- **Status:** already checked
- **Sources:** [1](https://developer.apple.com/support/offering-account-deletion-in-your-app/) [2](https://support.google.com/googleplay/android-developer/answer/13327111)

#### Google Play web deletion link missing or not working
Besides the in-app option, Play requires a web URL (entered in the Data safety form) where users who uninstalled can request deletion. It must name the app or developer as on the store listing.

- **Rule:** Google Play account deletion requirement
- **Applies to:** Android apps with accounts
- **Cost:** update blocked or removal
- **How to catch it:** live-site + code. Look for `/delete-account`, `/account-deletion`, `/data-deletion` on the app's website; fetch and check it names the app and describes what is deleted and retention. (flag for review)
- **Status:** new
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/13327111)

#### Permission purpose strings missing or vague
Each iOS permission needs a usage string; vague text ("This app needs camera access") is rejected under 5.1.1(ii). A missing key crashes the app when it asks.

- **Rule:** App Review Guideline 5.1.1(ii), 5.1.1(iv)
- **Applies to:** iOS apps requesting protected resources
- **Cost:** rejection (Legal section total)
- **How to catch it:** code. Existing check. (reliable)
- **Status:** already checked
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/)

#### Custom pre-permission screens that steer users ("Allow" only)
Pre-prompt screens may not have only an "Allow"/"Continue" button, may not bribe users to accept, and may not use words that mimic the system prompt. Apple also rejects apps that refuse to work unless permission is granted.

- **Rule:** App Review Guideline 5.1.1(iv), 5.1.2(i) (ATT: no incentives)
- **Applies to:** apps with priming screens
- **Cost:** rejection
- **How to catch it:** code. Screen immediately before `requestPermissionsAsync`/`requestTrackingPermissionsAsync` with a single button; text like "tap Allow", "required to continue". (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/)

#### Tracking without App Tracking Transparency
Ads/attribution SDKs (Meta, AppsFlyer, Adjust, Branch, AdMob) that track across apps must wait for ATT consent. Fingerprinting is banned even with consent.

- **Rule:** App Review Guideline 5.1.2(i), App Tracking Transparency
- **Applies to:** iOS apps with ad/attribution SDKs
- **Cost:** rejection (Legal section total)
- **How to catch it:** code + build. Existing check. (reliable)
- **Status:** already checked
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/)

#### ATT prompt shown but tracking starts before the answer
SDKs initialized at app start (Facebook SDK auto-init, AppsFlyer start) fire before the user answers ATT, so the reviewer sees tracking traffic.

- **Rule:** App Review Guideline 5.1.2(i)
- **Applies to:** iOS apps with tracking SDKs
- **Cost:** rejection
- **How to catch it:** code. `FacebookAutoLogAppEventsEnabled`/`autoInitEnabled` true in plist/app.json; SDK `start()`/`init()` in root before `requestTrackingPermissionsAsync`. Build: plist keys. (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/)

#### Fingerprinting and device-signal collection
Collecting device signals (IP plus fonts, disk space, boot time) to identify users is banned. Required-reason APIs exist to stop this.

- **Rule:** App Review Guideline 5.1.2(i); required reason API rules
- **Applies to:** iOS apps
- **Cost:** rejection
- **How to catch it:** code + build. Fingerprinting SDKs (FingerprintJS Pro mobile, some fraud SDKs); reading `systemUptime`/disk space and sending them to analytics. (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/documentation/bundleresources/describing-use-of-required-reason-api)

#### Sharing personal data with third-party AI without consent
Since 13 Nov 2025, apps must disclose and get explicit permission before sharing personal data with third-party AI (OpenAI, Anthropic, Google Gemini APIs, etc.). AI wrapper apps that send user text, photos or voice to an LLM with no consent screen are at risk.

- **Rule:** App Review Guideline 5.1.2(i) (Nov 2025 revision)
- **Applies to:** iOS apps calling external AI APIs with user data
- **Cost:** rejection (Legal section total)
- **How to catch it:** code. Calls to `api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`, Replicate, ElevenLabs, or SDKs (`openai`, `@anthropic-ai/sdk`, `@google/generative-ai`) from the app or its backend, and no consent screen/flag naming the AI provider before first use. (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/news/?id=ey6d8onl) [2](https://techcrunch.com/2025/11/13/apples-new-app-review-guidelines-clamp-down-on-apps-sharing-personal-data-with-third-party-ai)

#### Privacy policy missing from app or listing
Both stores require a privacy policy URL in the listing and accessible in the app; it must name what is collected, how, third parties and deletion.

- **Rule:** App Review Guideline 5.1.1(i); Google Play User Data policy
- **Applies to:** all apps
- **Cost:** rejection
- **How to catch it:** code + live-site. Existing checks. (reliable)
- **Status:** already checked
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/)

#### Privacy nutrition label does not match what the app collects
App Store privacy label answers that leave out data the SDKs collect (e.g. "Data Not Collected" with Firebase Analytics) lead to rejection, and Apple can remove apps for inaccurate labels.

- **Rule:** App Store Connect App Privacy details; App Review Guideline 5.1.1, 2.3
- **Applies to:** all iOS apps
- **Cost:** rejection or removal (unsourced counts)
- **How to catch it:** code + build. Existing check drafts answers from SDKs found. Build mode would catch SDKs not in source. (flag for review)
- **Status:** already checked
- **Sources:** [1](https://developer.apple.com/app-store/app-privacy-details/)

#### Privacy manifest missing, or app's own required-reason APIs undeclared
Since 1 May 2024 uploads that use required-reason APIs (UserDefaults, file timestamps, disk space, boot time, active keyboards) without a declared reason are refused (ITMS-91053).

- **Rule:** Apple privacy manifest requirement; required reason API
- **Applies to:** all iOS apps
- **Cost:** upload refused
- **How to catch it:** code + build. Existing check for an app-level manifest. Build: read every `PrivacyInfo.xcprivacy` in the .ipa and compare with API symbols. (reliable)
- **Status:** already checked
- **Sources:** [1](https://developer.apple.com/documentation/bundleresources/describing-use-of-required-reason-api)

#### Listed third-party SDKs without their privacy manifest or signature
Apple keeps a list of common SDKs (Firebase, Alamofire, AFNetworking, SDWebImage, OneSignal, Flutter plugins, etc.) that must ship their own privacy manifest and, when included as binaries, a signature. Old versions trigger ITMS-91061 and the upload is refused.

- **Rule:** Apple Third-party SDK requirements
- **Applies to:** iOS apps using listed SDKs
- **Cost:** upload refused
- **How to catch it:** code + build. Compare lockfile versions (Podfile.lock, package-lock, pubspec.lock) against the first version of each listed SDK that ships a manifest. Build: check each listed framework folder has `PrivacyInfo.xcprivacy` and `_CodeSignature`. (reliable)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/support/third-party-SDK-requirements)

#### Location: background location without clear need, or precise when approximate would do
Requesting "Always" location without a feature that needs it gets rejected (5.1.5). Google requires a background location declaration, a video and prominent disclosure, and rejects most apps that ask.

- **Rule:** App Review Guideline 5.1.5, 5.1.1(iii) (data minimization); Google Play Location permissions policy (background location)
- **Applies to:** apps using location
- **Cost:** rejection; Google: rejection until declaration approved
- **How to catch it:** code. `NSLocationAlwaysAndWhenInUseUsageDescription`, `ACCESS_BACKGROUND_LOCATION`, `expo-location` `requestBackgroundPermissionsAsync`, geofencing APIs; flag when no geofence/tracking feature evident. (reliable)
- **Status:** already checked
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/) [2](https://support.google.com/googleplay/android-developer/answer/9799150)

#### Contacts and photo library harvested or uploaded in bulk
Uploading the whole address book or photo library to build a database, or for "find friends" without consent, is banned.

- **Rule:** App Review Guideline 5.1.2(ii)-(iii); Google Play User Data policy
- **Applies to:** social apps
- **Cost:** rejection or removal
- **How to catch it:** code. `Contacts.getContactsAsync` / `CNContactStore` results sent to a network call; `MediaLibrary.getAssetsAsync` loops with upload. (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/)

#### Health data (HealthKit, Health Connect) misuse
HealthKit data may not be used for ads or data mining, stored in iCloud, or written false; the app needs a privacy policy and clear purpose. Google requires the Health apps declaration from all apps and a Health Connect declaration with justification for each data type.

- **Rule:** App Review Guideline 5.1.3, 27.x in DPLA; Google Play Health Content and Services policy; Health Connect policy
- **Applies to:** fitness and health apps
- **Cost:** rejection; Google: publishing blocked without declaration
- **How to catch it:** code. `HealthKit` entitlement, `react-native-health`, `expo-health`, `health` Flutter plugin, `androidx.health.connect`; with ad SDKs present = high-risk combo. (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/) [2](https://support.google.com/googleplay/android-developer/answer/13996367)

#### Google Play Health apps declaration not filed
Every Play app (including test tracks) must complete the Health apps declaration since 31 Aug 2024; health apps need a privacy policy in-app and in Console.

- **Rule:** Google Play Health apps declaration
- **Applies to:** every Play app
- **Cost:** publishing blocked
- **How to catch it:** manual. Code hint: health/fitness/medical dependencies mean the answer is not "none". (check by hand)
- **Status:** new
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/13996367)

#### Medical claims, dosage calculators, diagnosis without clearance
Apps claiming to diagnose, measure (blood pressure, oxygen) with phone sensors, or calculate dosages need regulatory clearance (FDA/CE) or are rejected. Google requires regulatory proof or a disclaimer for medical functionality.

- **Rule:** App Review Guideline 1.4.1, 5.1.3; Google Play Health Content and Services (medical functionality)
- **Applies to:** health and wellness apps
- **Cost:** rejection or removal
- **How to catch it:** code + manual. Strings like "diagnose", "detect cancer", "measure blood pressure", "dosage", "FDA approved". (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/) [2](https://support.google.com/googleplay/android-developer/answer/16679511)

#### Kids category: third-party analytics or ads, links out without parental gate
Kids Category apps may not send personal data to third parties, generally may not include third-party analytics or ads, and must put links and purchases behind a parental gate.

- **Rule:** App Review Guideline 1.3, 5.1.4; COPPA
- **Applies to:** apps in the Kids category or aimed at children
- **Cost:** rejection or removal (Safety section total 151,159 in 2025,
- **How to catch it:** code. Existing check covers age gating. New: kids signals (`Kids` in app.json category, "for kids" strings, children rating) plus ad/analytics SDKs; `Linking.openURL` without a gate. (flag for review)
- **Status:** already checked
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/) [2](https://www.apple.com/legal/app-store/transparency/2025/)

#### Google Families policy: ads SDKs not self-certified for kids
If the target audience includes only children, ads must come from Families self-certified ads SDK versions. Apps with children in the audience must also avoid sending AAID, IMEI, location and other identifiers from kids, and must use Families-compliant SDKs.

- **Rule:** Google Play Families policy; Families Self-Certified Ads SDK Policy
- **Applies to:** Android apps whose target audience includes children
- **Cost:** rejection or removal
- **How to catch it:** code + build. Ad SDK versions in Gradle/package lockfiles vs the certified list; `com.google.android.gms.permission.AD_ID` in manifest with kids audience. (flag for review)
- **Status:** new
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/9893335) [2](https://support.google.com/googleplay/android-developer/answer/12918983)

#### Age rating questionnaire out of date or wrong
Apple moved to 4+/9+/13+/16+/18+ and required new answers (in-app controls, capabilities, medical/wellness topics, violent themes) by 31 Jan 2026; updates are blocked until answered. Wrong answers (e.g. UGC or AI chat not declared) lead to rejection. Google uses IARC; a wrong rating can mean removal.

- **Rule:** App Store Connect age ratings (2025 update); App Review Guideline 2.3.6; Google Play content ratings (IARC)
- **Applies to:** all apps
- **Cost:** updates blocked until answered; rejection for wrong rating
- **How to catch it:** manual. Code hint: UGC, chat, AI generation, web browsing, gambling-like mechanics, or health topics in code mean flag "answer yes to the matching age rating question". (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/support/upcoming-requirements/requirement-20260131a) [2](https://support.google.com/googleplay/android-developer/answer/9898843)

#### State app store age-verification laws (Texas, Utah, Louisiana, California)
Texas's App Store Accountability Act (effective 1 Jan 2026; enforcement status in flux after a May 2026 Fifth Circuit stay) requires developers to use the age category and parental consent signals the stores send, rate each in-app purchase type, and limit use of the age data. Apple (Declared Age Range) and Google (Play Age Signals) provide APIs.

- **Rule:** Tex. Bus. & Com. Code ch. 121; Utah SB 142; La. HB 570; Cal. AB 1043 (Digital Age Assurance Act, 2027)
- **Applies to:** apps available in those states, especially ones with minors
- **Cost:** state AG enforcement, private actions; amounts unsourced
- **How to catch it:** code. No use of Apple `DeclaredAgeRange` or Google Play Age Signals API in an app with accounts/minor-relevant features. (flag for review)
- **Status:** new
- **Sources:** [1](https://statutes.capitol.texas.gov/Docs/BC/htm/BC.121.v3.htm) [2](https://www.venable.com/insights/publications/2025/12/new-app-developer-compliance-requirements)

### Apple: safety and content (Guideline 1)

#### User-generated content with no reporting, blocking or filtering
Apps with UGC or chat need a filter, a report mechanism with timely response, block-user, and published contact info. UGC was the second most-cited guideline in 2025 removals. Google's UGC policy requires the same plus terms that ban objectionable content.

- **Rule:** App Review Guideline 1.2; Google Play User Generated Content policy
- **Applies to:** social, chat, marketplace, comment and AI-generation apps
- **Cost:** removal; 2025 removals under 1.2: 241 (
- **How to catch it:** code. Existing check. (flag for review)
- **Status:** already checked
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/) [2](https://support.google.com/googleplay/android-developer/answer/9876937) [3](https://www.apple.com/legal/app-store/transparency/2025/)

#### No EULA/terms that users must agree to for UGC
Apple expects UGC apps to require agreement to terms that ban objectionable content before posting; Google requires the same.

- **Rule:** App Review Guideline 1.2; Google Play UGC policy
- **Applies to:** UGC apps
- **Cost:** rejection
- **How to catch it:** code. UGC features present but no terms acceptance (checkbox, "By continuing you agree") in signup. (flag for review)
- **Status:** new
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/9876937)

#### Generative AI with no content filter or in-app reporting
Google requires apps that generate content with AI to let users flag offensive output inside the app and to prevent prohibited content (deepfake sexual material, election deception). Apple treats AI output as UGC under 1.2 and requires a matching age rating.

- **Rule:** Google Play AI-Generated Content policy; App Review Guideline 1.2, 1.1
- **Applies to:** AI chatbot, image/video/voice generation apps
- **Cost:** rejection or removal
- **How to catch it:** code. LLM/image-gen SDKs or API calls present with no report/flag action near generated output and no moderation call (OpenAI moderation endpoint, safety settings). (flag for review)
- **Status:** new
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/13985936)

#### "Undress", face-swap and deepfake features
Apps that create non-consensual sexual images or realistic deepfakes of real people are removed and developers banned. Both stores purged "nudify" apps.

- **Rule:** App Review Guideline 1.1.4, 1.1.6; Google Play Inappropriate Content and AI-Generated Content policies
- **Applies to:** image/video generation apps
- **Cost:** removal and account termination (unsourced counts)
- **How to catch it:** code. Face-swap SDKs, prompts or strings like "undress", "remove clothes", "nudify". (reliable)
- **Status:** new
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/13985936)

#### Random or anonymous chat ("chat roulette") apps
Apple specifically rejects anonymous chat, random video chat and prank call apps; also apps used for objectification ("hot or not").

- **Rule:** App Review Guideline 1.2 (random/anonymous chat), 1.1.7
- **Applies to:** social apps
- **Cost:** rejection
- **How to catch it:** code. Random matching + chat without accounts; WebRTC random pairing. (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/)

#### Physical harm: drugs, weapons, unsafe dares
Apps facilitating sale of controlled substances, unlicensed drugs, weapons or dangerous challenges are rejected.

- **Rule:** App Review Guideline 1.4; Google Play Restricted Content
- **Applies to:** marketplace and health apps
- **Cost:** rejection
- **How to catch it:** code (strings) + manual (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/)

#### Developer contact info missing
Apple requires an easy way to contact the developer (support URL); UGC and paid apps need it for 1.5. Google requires a contact email and, for organizations, a verified address.

- **Rule:** App Review Guideline 1.5; Google Play Developer account requirements
- **Applies to:** all apps
- **Cost:** rejection
- **How to catch it:** code + live-site. No support URL or `mailto:` in the app; support page 404. (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/)

#### VPN apps not from organizations or that sell data
VPN apps must use NEVPNManager, be submitted by an organization account, declare data collection, and never sell or share data. Google requires VpnService to be core functionality, with a declaration.

- **Rule:** App Review Guideline 5.4; Google Play VpnService policy
- **Applies to:** VPN, ad-block and network filtering apps
- **Cost:** rejection
- **How to catch it:** code. `NetworkExtension` entitlement, `NEVPNManager`, Android `BIND_VPN_SERVICE`. (reliable)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/) [2](https://support.google.com/googleplay/android-developer/answer/12564964)

#### Mobile device management, parental control and monitoring apps
MDM and stalkerware-like monitoring are restricted: MDM must come from approved enterprises; monitoring others' devices without notice is banned. Google's Stalkerware policy requires persistent notice and an icon.

- **Rule:** App Review Guideline 5.5; Google Play Stalkerware / Isolated Content policy
- **Applies to:** parental-control, employee monitoring apps
- **Cost:** rejection or removal
- **How to catch it:** code. `com.apple.developer.family-controls`, MDM profiles, Android accessibility service plus location plus SMS reading. (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/) [2](https://support.google.com/googleplay/android-developer/answer/9888077)

#### Push notifications used for ads or required to use the app
Push must not be required, must not send sensitive data, and may only be used for marketing if the user opted in with clear language and can opt out in the app.

- **Rule:** App Review Guideline 4.5.4
- **Applies to:** apps with push
- **Cost:** rejection
- **How to catch it:** code. Existing check. (flag for review)
- **Status:** already checked
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/)

#### Sensitive data in push payloads
Personal or confidential data (health, messages, one-time codes plus account info) in a push body is banned and leaks on lock screens.

- **Rule:** App Review Guideline 4.5.4
- **Applies to:** apps sending push from a backend
- **Cost:** rejection (unsourced)
- **How to catch it:** code. Backend push sends (`expo-server-sdk`, FCM `send`, APNs) whose body includes user fields like `email`, `diagnosis`, `balance`, `message.text`. (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/)

#### Apple Pay, Wallet, CallKit, SiriKit and other entitlement misuse
Entitlements requested without a matching feature (HealthKit, Apple Pay merchant IDs, iCloud, critical alerts, CarPlay) are rejected, and some need Apple's prior approval.

- **Rule:** App Review Guideline 2.5.x, 4.5; entitlements documentation
- **Applies to:** iOS apps with entitlements
- **Cost:** rejection
- **How to catch it:** code + build. Read `.entitlements` / `ios.entitlements` in app.json; flag `critical-alerts`, `healthkit`, `in-app-payments`, `push-to-talk` with no matching code. (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/app-store/review/guidelines/)

#### Non-public (debug) settings shipped: ATS disabled, dev menus, test endpoints
`NSAllowsArbitraryLoads` true needs justification, and Apple may ask why. Debug menus and `usesCleartextTraffic` expose data and draw reviewer attention.

- **Rule:** App Transport Security (Apple); Google Play Mobile Unwanted Software / security best practice
- **Applies to:** iOS and Android apps
- **Cost:** rejection request for justification (unsourced)
- **How to catch it:** code + build. `NSAllowsArbitraryLoads: true`, `android:usesCleartextTraffic="true"`, `debuggable=true` in release. (reliable)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/documentation/bundleresources/information-property-list/nsapptransportsecurity)

#### Vulnerable or malicious SDKs bundled
SDKs flagged by Google for data harvesting (e.g. some SDKs removed for location harvesting) or with known security flaws lead to Play warnings, blocked updates and removal. Google's SDK Index marks outdated or policy-violating SDK versions and Play Console blocks some.

- **Rule:** Google Play SDK policy (User Data, Device and Network Abuse); Google Play SDK Index
- **Applies to:** Android apps
- **Cost:** update blocked or removal
- **How to catch it:** code + build. Compare SDK versions in Gradle/lockfiles with SDK Index "outdated" or "policy issue" flags; Exodus signatures in build. (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://developer.android.com/distribute/sdk-index)

### Google Play: data and disclosure

#### Data safety form inaccurate or incomplete
The Data safety section must match what the app and every SDK collect and share. A mismatch found by Google's review means rejection, a blocked update, or removal.

- **Rule:** Google Play User Data policy, Data safety section
- **Applies to:** every Play app (including those collecting nothing)
- **Cost:** update blocked or removal (unsourced counts); 255,000+ apps kept from excessive data access in 2025 (
- **How to catch it:** code + build. Existing check drafts answers. Build would catch transitive SDKs. (flag for review)
- **Status:** already checked
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/10787469) [2](https://blog.google/security/keeping-google-play-android-app-ecosystem-safe-2025/)

#### Prominent disclosure and consent missing before collecting personal or sensitive data
If an app collects personal data users wouldn't expect (contacts, installed apps, location in background, SMS), it must show an in-app disclosure that says what and why, separate from the privacy policy, followed by an affirmative consent. A missing disclosure is a common Play rejection.

- **Rule:** Google Play User Data policy, Prominent Disclosure and Consent requirement
- **Applies to:** Android apps collecting sensitive data
- **Cost:** rejection or removal
- **How to catch it:** code. Sensitive permission or data access (background location, contacts, `QUERY_ALL_PACKAGES`, SMS, accessibility) with no screen shown before the system prompt (no component/text containing "we collect"/"we use your" before the request call). (flag for review)
- **Status:** new
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/10144311)

#### Advertising ID: AD_ID permission and declaration mismatch
Apps targeting Android 13+ that use the advertising ID must declare `com.google.android.gms.permission.AD_ID` and answer the Advertising ID declaration in Console; a mismatch blocks releases. Ads ID must not be linked to persistent identifiers without consent.

- **Rule:** Google Play Advertising ID policy; Play Console Advertising ID declaration
- **Applies to:** Android apps with ads or analytics SDKs
- **Cost:** release blocked
- **How to catch it:** code + build. Merged manifest has AD_ID (often added by Firebase/AdMob) vs user's answer; flag presence so a person matches the declaration. (flag for review)
- **Status:** new
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/6048248)

#### Restricted permissions: SMS and Call Log
SMS and Call Log permissions are allowed only for the default SMS/phone handler or a small list of exceptions, with a declaration. Apps requesting them for OTP or "backup" get rejected.

- **Rule:** Google Play Permissions policy, SMS and Call Log permissions
- **Applies to:** Android apps
- **Cost:** rejection or removal
- **How to catch it:** code + build. `READ_SMS`, `RECEIVE_SMS`, `SEND_SMS`, `READ_CALL_LOG`, `PROCESS_OUTGOING_CALLS` in manifest (including merged from libraries). Existing check covers restricted permission list. (reliable)
- **Status:** already checked
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/10208820)

#### All files access (MANAGE_EXTERNAL_STORAGE)
Only file managers, backup, antivirus and similar may use All files access; others are rejected.

- **Rule:** Google Play Permissions policy, All files access
- **Applies to:** Android apps
- **Cost:** rejection
- **How to catch it:** code + build. `MANAGE_EXTERNAL_STORAGE` in manifest. (reliable)
- **Status:** already checked
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/10467955)

#### Photo and video permissions (READ_MEDIA_IMAGES / VIDEO)
Apps with one-off photo use must use the system photo picker; broad media permissions need a declaration and are only for apps whose core feature needs them. Non-compliant apps are subject to removal since 28 May 2025.

- **Rule:** Google Play Photo and Video Permissions policy
- **Applies to:** Android apps
- **Cost:** update blocked; removal
- **How to catch it:** code + build. `READ_MEDIA_IMAGES`/`READ_MEDIA_VIDEO` in merged manifest (expo-image-picker older versions, expo-media-library add them). (reliable)
- **Status:** already checked
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/14115180)

#### Package visibility (QUERY_ALL_PACKAGES)
Querying all installed apps is restricted to apps that need it as core functionality (launchers, antivirus, banking fraud checks) and requires a declaration.

- **Rule:** Google Play Package (App) Visibility policy
- **Applies to:** Android apps
- **Cost:** rejection
- **How to catch it:** code + build. `QUERY_ALL_PACKAGES` in manifest; often pulled in by SDKs. (reliable)
- **Status:** already checked
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/10158779)

#### Accessibility Service API misuse
Using AccessibilityService for anything other than helping users with disabilities needs a declaration, prominent disclosure and video; non-accessibility uses (auto-clicking, reading screens) are removed.

- **Rule:** Google Play Use of the AccessibilityService API policy
- **Applies to:** Android apps
- **Cost:** rejection or removal
- **How to catch it:** code + build. `BIND_ACCESSIBILITY_SERVICE` service in manifest; `accessibilityservice` XML. (reliable)
- **Status:** new
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/10964491)

#### Exact alarms, full-screen intents and other special permissions
`USE_EXACT_ALARM` is only for alarm/clock/calendar apps; `USE_FULL_SCREEN_INTENT` only for calls and alarms (since Jan 2025 for Android 14+ targets); `REQUEST_INSTALL_PACKAGES` only for app installers. Each needs a declaration.

- **Rule:** Google Play Exact Alarm permission policy; Full-screen intent policy; Request Install Packages policy
- **Applies to:** Android apps
- **Cost:** rejection
- **How to catch it:** code + build. These permissions in merged manifest (notification libraries like notifee add some). (reliable)
- **Status:** new
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/13392821) [2](https://support.google.com/googleplay/android-developer/answer/12253906)

#### Foreground service types not declared or not justified
Apps targeting Android 14+ must declare each foreground service type in the manifest and in Play Console with a use case; types are reviewed. Missing manifest type crashes at `startForeground()`.

- **Rule:** Google Play Foreground service requirements; Android 14 FGS types
- **Applies to:** Android apps with foreground services
- **Cost:** rejection; runtime crash
- **How to catch it:** code + build. `<service>` with `foregroundServiceType` and matching `FOREGROUND_SERVICE_*` permissions; flag `dataSync`, `specialUse`, `location`, `mediaPlayback` for declaration; services without a type. (reliable)
- **Status:** new
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/13392821) [2](https://developer.android.com/about/versions/14/changes/fgs-types-required)

#### Background location on Android
Background location requires a feature that clearly benefits the user, a declaration form and video, and a prominent disclosure. Most requests are rejected.

- **Rule:** Google Play Location permissions policy
- **Applies to:** Android apps
- **Cost:** rejection until approved
- **How to catch it:** code + build. `ACCESS_BACKGROUND_LOCATION` in manifest. (reliable)
- **Status:** already checked
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/9799150)

#### Health Connect data types requested without need
Each Health Connect data type must be justified; requesting more than the feature uses leads to rejection of the declaration.

- **Rule:** Google Play Health Connect policy
- **Applies to:** Android health apps
- **Cost:** rejection
- **How to catch it:** code + build. `android.permission.health.*` permissions vs Health Connect calls in code. (flag for review)
- **Status:** new
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/12991134)

#### Device and network abuse: interfering with other apps, scraping, ad fraud
Apps that modify other apps, download executable code outside Play (APKs/dex), bypass system power management, or interfere with ads are removed.

- **Rule:** Google Play Device and Network Abuse policy
- **Applies to:** Android apps
- **Cost:** removal and possible account ban
- **How to catch it:** code + build. `DexClassLoader` on downloaded files, `REQUEST_INSTALL_PACKAGES`, `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`. (flag for review)
- **Status:** new
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/9888379)

#### Mobile unwanted software: hidden data collection, misleading permission use
Collecting data without disclosure, behaving differently than described, or being hard to uninstall is treated as unwanted software and can trigger Play Protect warnings and removal.

- **Rule:** Google Play Mobile Unwanted Software policy
- **Applies to:** Android apps
- **Cost:** removal; Play Protect warnings
- **How to catch it:** code + build. Combination of undisclosed SDKs and sensitive permissions; hiding launcher icon (`setComponentEnabledSetting` on launcher activity). (flag for review)
- **Status:** new
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/9970222)

### Google Play: build and account requirements

#### Target API level below Google's current minimum
New apps and updates must target API 36 (Android 16) since 31 Aug 2026 (extension to 1 Nov 2026). Existing apps below the minimum become invisible to new users on newer devices.

- **Rule:** Google Play Target API level requirements
- **Applies to:** every Play app
- **Cost:** update rejected; reduced distribution
- **How to catch it:** code + build. Existing check (note: its MIN constant is 35, which is out of date; the current figure is 36). (reliable)
- **Status:** already checked
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/11926878)

#### 16 KB memory page size not supported
Apps with native code (.so libraries, common in React Native, Flutter, game engines, ML SDKs) must be 16 KB aligned; Google's docs say updates without support can't be released from 1 Feb 2027 (an earlier deadline of 1 Nov 2025 applied to new apps and updates targeting Android 15+).

- **Rule:** Google Play 16 KB page size requirement
- **Applies to:** Android apps with native libraries
- **Cost:** update blocked
- **How to catch it:** code + build. Code: Android Gradle Plugin < 8.5.1, NDK < r28, React Native < 0.77, Expo SDK < 53, old native SDK versions. Build: check ELF `p_align` of each `.so` in the .aab/.apk for 16 KB. (reliable)
- **Status:** new
- **Sources:** [1](https://developer.android.com/guide/practices/page-sizes)

#### New personal account: 12 testers for 14 days before production
Personal developer accounts created after 13 Nov 2023 must run a closed test with at least 12 opted-in testers continuously for 14 days before applying for production. Unplanned, this adds two weeks or more to launch; Google can also refuse production access after review.

- **Rule:** Google Play app testing requirements for new personal developer accounts
- **Applies to:** solo developers with new personal Play accounts (organization accounts are exempt)
- **Cost:** launch delay of at least 14 days
- **How to catch it:** manual ("Is your Play account personal and created after Nov 2023?") (check by hand)
- **Status:** new
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/14151465)

#### Android developer verification for sideloaded and store apps
Since 30 Sep 2026 apps installed on certified devices in Brazil, Indonesia, Singapore and Thailand must come from a verified developer and registered package name; global rollout planned for 2027. Unregistered apps get blocked or friction-heavy installs.

- **Rule:** Android developer verification (Android Developer Console)
- **Applies to:** Android apps distributed in those countries, including outside Play
- **Cost:** install blocked for users in covered countries
- **How to catch it:** manual (verification status); code: note the package name and signing key to register. (check by hand)
- **Status:** new
- **Sources:** [1](https://support.google.com/android-developer-console/answer/16561738) [2](https://developer.android.com/developer-verification/guides)

#### Inactive developer account closed
Accounts over a year old with low installs, unverified contacts and 180 days unused, or accounts that never shipped an app, are closed permanently with no fee refund.

- **Rule:** Google Play inactive developer accounts policy
- **Applies to:** small developers with dormant accounts
- **Cost:** account closure
- **How to catch it:** manual (check by hand)
- **Status:** new
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/11605267)

#### Developer identity verification and D-U-N-S for organizations
Both stores require verified identity; organizations need a D-U-N-S number (Apple and Google). Mismatched legal names delay enrollment by days or weeks.

- **Rule:** Apple Developer Program enrollment; Google Play developer account verification
- **Applies to:** new developers
- **Cost:** launch delay (unsourced)
- **How to catch it:** manual (check by hand)
- **Status:** new
- **Sources:** [1](https://developer.apple.com/support/D-U-N-S/) [2](https://support.google.com/googleplay/android-developer/answer/10841920)

#### Play Integrity / SafetyNet still in use
The SafetyNet Attestation API is shut down; apps that depend on it for login or fraud checks break. Not a policy rejection, but a "broken functionality" risk.

- **Rule:** Play Integrity API migration; Google Play Broken Functionality
- **Applies to:** Android apps doing device attestation
- **Cost:** broken app; possible rejection under broken functionality
- **How to catch it:** code + build. `com.google.android.gms:play-services-safetynet`, `SafetyNet.getClient`. (reliable)
- **Status:** new
- **Sources:** [1](https://developer.android.com/google/play/integrity/migration)

#### Broken functionality, crashes, and ANRs above bad-behavior thresholds
Apps that crash, don't load, or have user-perceived crash rate over 1.09% or ANR rate over 0.47% get lower visibility and warnings; non-functional apps are rejected.

- **Rule:** Google Play Minimum Functionality policy; Android vitals bad behavior thresholds
- **Applies to:** Android apps
- **Cost:** rejection; reduced visibility
- **How to catch it:** code + manual. Same signals as Apple 2.1 crash item; vitals are manual. (flag for review)
- **Status:** new
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/9898783) [2](https://developer.android.com/topic/performance/vitals)

#### Release signing: debug key or lost upload key
Builds signed with a debug key are refused; losing the upload key without Play App Signing delays every update.

- **Rule:** Play App Signing requirement (AAB required for new apps since Aug 2021)
- **Applies to:** Android apps
- **Cost:** upload refused; delay
- **How to catch it:** code + build. `signingConfig signingConfigs.debug` in release build type; APK instead of AAB for a new app; keystore files committed to repo (also a secret leak). (reliable)
- **Status:** new
- **Sources:** [1](https://developer.android.com/studio/publish/app-signing)

#### Debuggable release or cleartext traffic
`android:debuggable="true"` builds are refused by Play; `usesCleartextTraffic` exposes user data.

- **Rule:** Google Play upload checks; Android network security config
- **Applies to:** Android apps
- **Cost:** upload refused
- **How to catch it:** code + build. Manifest attributes. (reliable)
- **Status:** new
- **Sources:** [1](https://developer.android.com/privacy-and-security/security-config)

#### Google Play Billing Library out of date
Google requires a recent Play Billing Library major version for new apps and updates (deprecated versions are blocked each August). Old `react-native-iap` or RevenueCat versions pin an old library.

- **Rule:** Google Play Billing Library deprecation schedule
- **Applies to:** Android apps with IAP
- **Cost:** update blocked
- **How to catch it:** code + build. `com.android.billingclient:billing` version in Gradle/lockfile; versions of wrapper libraries. (reliable)
- **Status:** new
- **Sources:** [1](https://developer.android.com/google/play/billing/deprecation-faq)

#### Digital goods sold outside Google Play Billing (outside US exception)
Outside the US (and EEA/other alternative-billing countries), digital goods must use Play Billing. Linking out to web checkout for non-US users is a violation.

- **Rule:** Google Play Payments policy
- **Applies to:** Android apps selling digital goods
- **Cost:** rejection or removal
- **How to catch it:** code. Same signal as Apple payments; Play `getBillingConfig` country check absent. (flag for review)
- **Status:** already checked
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/9858738)

#### Subscription: hard-to-cancel, misleading free trial, no clear terms
Google requires clear trial terms, price, frequency, and an easy way to cancel and manage subscriptions (link to Play subscription center). Violations lead to rejection.

- **Rule:** Google Play Subscriptions policy
- **Applies to:** Android apps with subscriptions
- **Cost:** rejection or removal
- **How to catch it:** code. Paywall checks as in Apple 3.1.2; no link to `https://play.google.com/store/account/subscriptions`. (flag for review)
- **Status:** new
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/9900533)

#### Deceptive behavior: fake system dialogs, fake features, misleading claims
UI that mimics system warnings, claims impossible features (phone as breathalyzer, battery booster, "cleaner" apps), or changes behavior after install is removed.

- **Rule:** Google Play Deceptive Behavior policy; App Review Guideline 2.3.1, 2.3.8
- **Applies to:** all apps
- **Cost:** removal; account ban for repeat
- **How to catch it:** code + manual. Strings like "virus detected", "your phone is slow", "boost battery"; custom alerts styled as system. (flag for review)
- **Status:** new
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/9888077)

#### Impersonation of brands, governments or other developers
Apps that imply affiliation with a brand or government (e.g. "Official IRS", logos of banks) are removed; government apps must come from the government.

- **Rule:** Google Play Impersonation policy; App Review Guideline 5.2.1, 4.1
- **Applies to:** all apps
- **Cost:** removal
- **How to catch it:** code. Third-party trademarks or government agency names in app name, icon text or splash strings. (flag for review)
- **Status:** new
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/9888374)

#### Ads policy: disruptive or deceptive ads, ads in lock screen, unexpected interstitials
Full-screen ads on app start, ads that can't be closed, ads disguised as content, or ads outside the app UI are removed.

- **Rule:** Google Play Ads policy; App Review Guideline 4.10/5.6
- **Applies to:** ad-supported apps
- **Cost:** removal (unsourced)
- **How to catch it:** code. Interstitial `show()` in app start/root mount; app open ads with no frequency cap. (flag for review)
- **Status:** new
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/9857753)

#### Store listing assets and policy-sensitive metadata (Play)
Icons with "free"/"#1"/price badges, screenshots with misleading content, or user testimonials in descriptions are rejected under Store Listing and Promotion.

- **Rule:** Google Play Store Listing and Promotion policy
- **Applies to:** Android listings
- **Cost:** rejection
- **How to catch it:** manual (Console); code if `fastlane/metadata/android` exists. (flag for review)
- **Status:** new
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/9898842)

#### Government apps, election and news apps declarations
News apps must complete the News declaration and show publisher info; government-related apps must be from or authorized by the agency.

- **Rule:** Google Play News and Magazines policy; Government apps requirements
- **Applies to:** news and civic apps
- **Cost:** rejection
- **How to catch it:** manual. Code hint: RSS/news feeds. (check by hand)
- **Status:** new
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/10286498)

#### App content declarations incomplete (content rating, target audience, ads)
Play blocks publishing until App content is complete: privacy policy, ads, app access, content rating, target audience, news, COVID, data safety, government apps, financial, health.

- **Rule:** Google Play Console App content requirements
- **Applies to:** every Play app
- **Cost:** publishing blocked
- **How to catch it:** manual. Scanner can pre-fill a checklist from code signals (ads SDK = "contains ads: yes"). (flag for review)
- **Status:** on the roadmap
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/9859455)

#### "Contains ads" declaration wrong
Declaring "no ads" while an ads SDK shows ads (including house ads via SDK) is a policy violation; the label shows on the listing.

- **Rule:** Google Play Ads declaration
- **Applies to:** Android apps with ads SDKs
- **Cost:** rejection (unsourced)
- **How to catch it:** code + build. AdMob, AppLovin, Unity Ads, ironSource dependencies. (reliable)
- **Status:** new
- **Sources:** [1](https://support.google.com/googleplay/android-developer/answer/9859455)

### Cross-store: secrets, backend and security that reviewers or attackers find

#### API keys and secrets in the app bundle
Anything in the app binary can be extracted. Server keys (OpenAI, Stripe secret, Supabase service_role) shipped in an app get abused and run up bills.

- **Rule:** OWASP MASVS-STORAGE / MASVS-CRYPTO; OWASP Mobile Top 10 M1 (Improper Credential Usage)
- **Applies to:** all apps
- **Cost:** unsourced (bills, breaches)
- **How to catch it:** code + build. Existing secrets check; build scans JS bundle (`main.jsbundle`, `index.android.bundle`), `libapp.so` strings for Flutter. (reliable)
- **Status:** already checked
- **Sources:** [1](https://mas.owasp.org/MASVS/)

#### Backend database exposed (Firebase, Supabase rules)
Open Firestore/RTDB or Supabase tables without row level security are readable by anyone holding the public key from the app.

- **Rule:** OWASP MASVS-NETWORK; OWASP API1:2023
- **Applies to:** apps with BaaS backends
- **Cost:** breach (unsourced)
- **How to catch it:** code. Existing check. (reliable)
- **Status:** already checked
- **Sources:** [1](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/)

#### Tokens stored in plain AsyncStorage / SharedPreferences
Session tokens and personal data stored unencrypted are readable on rooted or backed-up devices.

- **Rule:** OWASP MASVS-STORAGE-1; OWASP Mobile Top 10 M9 (Insecure Data Storage)
- **Applies to:** all apps
- **Cost:** unsourced
- **How to catch it:** code. `AsyncStorage.setItem('token'` / `SharedPreferences` storing `token`, `password`, instead of expo-secure-store / Keychain / EncryptedSharedPreferences. Android `allowBackup="true"` with tokens. (flag for review)
- **Status:** new
- **Sources:** [1](https://mas.owasp.org/MASVS/05-MASVS-STORAGE/)

#### Deep links and app links not verified
Custom URL schemes can be hijacked by another app to steal OAuth codes; unverified App Links let others intercept links.

- **Rule:** OWASP MASVS-PLATFORM; Android App Links verification; Apple Universal Links
- **Applies to:** apps using OAuth redirects or deep links
- **Cost:** unsourced
- **How to catch it:** code + live-site. OAuth redirect URI on custom scheme with no PKCE; `autoVerify` missing; `/.well-known/assetlinks.json` and `apple-app-site-association` missing or wrong on the domain. (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.android.com/training/app-links/verify-android-applinks)

#### Exported Android components with no permission
Activities, services or providers with `exported="true"` and no permission let other apps read data or trigger actions; Play's pre-launch report and security scans flag these.

- **Rule:** OWASP MASVS-PLATFORM-1; Android 12 exported requirement
- **Applies to:** Android apps
- **Cost:** unsourced
- **How to catch it:** code + build. Merged manifest components exported without `android:permission`; content providers with `grantUriPermissions`. (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.android.com/privacy-and-security/risks/android-exported)

#### WebView with JavaScript bridge loading remote content
`addJavascriptInterface` or React Native WebView `onMessage` handlers that trust any origin let a malicious page call native code; Google Play flagged unsafe WebView implementations in its App Security Improvement program.

- **Rule:** Google Play App Security Improvement program; OWASP MASVS-PLATFORM-2
- **Applies to:** apps with WebViews
- **Cost:** Play warnings, update blocked for listed vulnerabilities
- **How to catch it:** code. `addJavascriptInterface`, `setAllowFileAccessFromFileURLs(true)`, RN WebView `originWhitelist={['*']}` with `injectedJavaScript`/`onMessage`. (flag for review)
- **Status:** new
- **Sources:** [1](https://developer.android.com/privacy-and-security/risks/insecure-webview-native-bridges)

## Considered and left out

Each research pass listed what it dropped and why.

### Security and money leaks
- HTTP/2 Rapid Reset, request smuggling, cache poisoning internals, SAML signature bypass: fixed by the host or a library update; covered by the dependency check (roadmap 1b says so).
- Active scanning of live servers (login brute force tests, fuzzing, port scans, IDOR probing): against the brief; only passive single requests are listed.
- Verifying whether a found key is live by calling the provider: that is using someone's credential; report the key and tell the owner to rotate.
- DDoS resilience and WAF tuning: not visible without load testing; the spend-cap manual item covers the money side.
- Phishing and social engineering of staff: not visible to a scanner.
- Insider threat and employee access reviews: process, not code; partly covered by "over-privileged credentials".
- Physical and endpoint security of the founder's laptop: out of scope.
- Cloud console settings (budget caps, IAM users, MFA on root): invisible in most repos; kept only as manual items.
- Cyber insurance requirements: contract-specific, unsourced.
- SOC 2 / ISO 27001 readiness: sales requirement, not a pre-launch loss; would swamp the report.
- Penetration-test-only findings (business logic unique to one app): need a human tester.
- Clickjacking on mobile, tapjacking: low frequency for small apps.
- Side-channel and timing attacks beyond `===` comparisons: too rare and noisy to flag.
- Crypto wallet and smart-contract risks: separate domain with its own tooling.
- HIPAA Security Rule specifics: belongs to the health/regulated-data area; this file links through GDPR/FTC hooks instead.
- Browser extension security: not a website or app deliverable for most targets.

### US law
- Sales tax nexus and marketplace facilitator laws: real money, but not visible to a scanner; belongs to an accounting tool.
- Employment law generally (wage, classification of contractors): no website signal; only AI hiring tools kept.
- Securities law for crowdfunding or token sales: rare for target users, and no reliable signal beyond keywords; could be added as a phrase flag later.
- Export controls (EAR) for encryption: covered by the app-store area (`encryption-export`).
- Antitrust, patents: no scanner signal; patent trolls exist but are not detectable.
- HIPAA in depth (BAAs, risk analysis): only the web-visible parts kept.
- FTC click-to-cancel rule as a separate entry: vacated July 2025; folded into ARL/ROSCA entries.
- TCPA one-to-one consent rule: vacated January 2025; not an obligation.
- Federal Fees Rule beyond tickets/lodging: rule scope is limited; state laws carry the risk.
- State insurance, lending and money-transmitter licensing: real exposure for fintech, but needs a person and a lawyer, not a scanner; flag via GLBA entry.
- Unclaimed property for gift card balances: accounting matter.
- Lottery-style loot boxes: no US law in force found.
- Kids Online Safety Act (federal): not enacted as of this date.
- American Privacy Rights Act (federal): not enacted.
- Colorado AI Act details: in force from 30 June 2026 for "high-risk" systems, folded into the ADMT entry; narrow for most small startups.
- Political ad disclosure laws: rare for target users.

### UK and EU law
- NIS2 (Directive 2022/2555): applies to medium and large entities; small firms only if they are DNS, TLD, trust service or public electronic communications providers. Not typical for startups.
- DSA Art. 15 transparency reports, Art. 20-28 (internal complaints, dark patterns ban, ad transparency, minors protection, recommender transparency) and Art. 30-32 (trader traceability): micro and small platforms are exempt (Art. 15(2), 19, 29).
- DSA user-number publication (Art. 24(2)): sits in the section micro/small platforms are exempt from; worth a note in docs, not a check.
- EU Online Dispute Resolution link: the ODR platform closed on 20 July 2025 (Regulation 2024/3228), so the old duty to link it is gone.
- AI Act high-risk duties (hiring, credit scoring, education): pushed to December 2027 and later by the Digital Omnibus; revisit in 2027.
- Digital Fairness Act: still a proposal; no duties yet.
- Pay-or-OK and EDPB Opinion 08/2024: aimed at large platforms.
- Political Advertising Regulation 2024/900: only if a startup runs political ads; niche.
- Google EU User Consent Policy and Consent Mode v2: platform policy, not law; belongs in the ad-platform area.
- Whistleblowing Directive, pay transparency, UK Modern Slavery statements: employee-count or turnover thresholds above small startups, and not visible online.
- UK FCA Consumer Duty and EU MiCA: only regulated financial firms.
- Ofcom online safety fees: only providers with GBP 250m+ revenue.
- VAT OSS, digital services taxes and sales-tax-style rules: not visible to a scanner beyond the VAT number check above.
- Trademark clearance: not detectable; legal search needed.
- Text and data mining opt-out (DSM Art. 4): relevant to scrapers and AI trainers, not a pre-launch site check.
- ePrivacy confidentiality for chat apps (number-independent interpersonal communications): real but rarely enforced against small apps; covered indirectly by the encryption/security area.
- Swiss nFADP, Norway and other EEA specifics: Norway is covered by GDPR; Switzerland is outside the assigned area.
- AVMSD video-sharing platform rules: national, and largely overtaken by the DSA and UK OSA for small services.
- Data minimisation on forms (asking for birthdate or phone for no reason): real GDPR principle, but too subjective for a useful automated flag.
- Security of processing (GDPR Art. 32) and PCI DSS: pure security, covered by the security area.

### App stores
- Apple Arcade, Game Center, CarPlay, visionOS-specific and tvOS guidelines: rare for small startups; can be added per platform later.
- Enterprise and Custom App distribution (Apple Business Manager): not public-store risk.
- EU alternative app marketplaces and Core Technology Fee: niche for small startups, no code signal.
- China ICP filing for apps in the Chinese App Store: real removal cause (government takedowns) but needs a person and is out of the brief's jurisdictions.
- App Store Search Ads and Google Ads policies: advertising, not store review.
- Exact rejection counts per sub-guideline (e.g. 4.2 alone, 5.1.1(v) alone): Apple publishes only section totals and a top-10 removal list, so per-rule frequency is unsourced.
- Exact developer-fee or commission amounts for US external links: changing under litigation; not a pre-launch safety signal.
- Review time delays and expedited review: operational, not detectable.
- Play pre-launch report crashes: Google runs it after upload; the scanner can only point to it.
- Apple Family Sharing for IAP, Promoted IAP, offer codes: optional features, low rejection risk.
- Wear OS, Android TV, Automotive target levels: separate lower minimums; add only if a project has those modules.
- 2026 Apple notarization for EU alternative distribution: niche.
- Google Play "Restrict Minor Access" / Play Age Signals as a standalone entry: merged into the state age-verification entry.
- SDK-level malware (e.g. supply-chain trojans in npm packages): belongs to the dependency vulnerability area (OSV), not store policy.
