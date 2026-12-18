// Law checks that read an app's or web app's source folder: email and texts, subscriptions and checkout,
// AI features, children, sensitive data, tracking SDKs, user content, licences and privacy rights.
// Each check is a pure function over the evidence collect-project.mjs gathered. Same shape as checks.mjs.
import { list } from '../app-checks.mjs';
import { TRACKING_PROVIDERS } from '../collect-project.mjs';

// ---------- helpers ----------

// Tests, mocks, stories and seed data describe the app without being the app, so they never count as a signal.
const TEST_FILE = /(^|\/)(__tests__|__mocks__|tests?|e2e|cypress|playwright|fixtures?|mocks?|stories|\.storybook|examples?|seeds?)\/|\.(test|spec|stories|mock|e2e)\.[a-z]+$/i;
const src = (ev) => ev.sourceFiles.filter((f) => !TEST_FILE.test(f));
const grep = (ev, re) => src(ev).filter((f) => re.test(ev.code(f)));
// Text files that are not code (locale JSON, SQL, YAML, app.json), skipping lockfiles and docs.
const dataFiles = (ev) => ev.textFiles.filter((f) => !TEST_FILE.test(f) && !ev.sourceFiles.includes(f) && !/(^|\/)(package(-lock)?\.json|yarn\.lock|pnpm-lock\.yaml|tsconfig[\w.]*\.json|[\w.-]*\.md|\.env[^/]*)$/i.test(f));
const grepData = (ev, re) => dataFiles(ev).filter((f) => re.test(ev.read(f)));
const deps = (ev, re) => Object.keys(ev.deps ?? {}).filter((d) => re.test(d));
const pkg = (ev) => { try { return JSON.parse(ev.read('package.json') || '{}'); } catch { return {}; } };
const prodDeps = (ev) => Object.keys(pkg(ev).dependencies ?? {});

// "file:line" of the first match, with the line counted in the raw file.
function at(ev, f, re) {
  const raw = ev.read(f);
  const m = raw.match(new RegExp(re.source, re.flags.replace('g', '')));
  return m ? `${f}:${raw.slice(0, m.index).split('\n').length}` : f;
}
const where = (ev, fs, re, max = 5) => fs.slice(0, max).map((f) => at(ev, f, re));
const names = (fs, max = 4) => list(fs, max);

// The words a person sees: string literals that contain a space, and JSX text. Identifiers such as
// props.children or import paths are left out, so they cannot look like content.
const STR_RE = /(['"`])((?:\\.|(?!\1)[^\\\n])*?)\1|>([^<>{}]*[A-Za-z][^<>{}]*)</g;
const uiCache = new WeakMap();
function uiText(ev, f) {
  let m = uiCache.get(ev);
  if (!m) uiCache.set(ev, (m = new Map()));
  if (!m.has(f)) {
    const text = ev.sourceFiles.includes(f) ? ev.code(f) : ev.read(f);
    m.set(f, [...text.matchAll(STR_RE)].map((x) => (x[3] ?? x[2] ?? '').trim()).filter((s) => s.includes(' ') || /^[A-Z]/.test(s)).join('\n'));
  }
  return m.get(f);
}
const uiFiles = (ev) => [...src(ev), ...dataFiles(ev).filter((f) => /\.(json|html|ya?ml|xml|strings|arb)$/i.test(f))];
const grepUi = (ev, re) => uiFiles(ev).filter((f) => re.test(uiText(ev, f)));

const MOBILE = (ev) => /Expo|React Native|Flutter|Native/.test(ev.framework ?? '');
const ACCOUNTS = /sign_?up|signInWith|createUserWith|register\(|auth\(\)\.create|FirebaseAuth|Auth\.signIn|useAuth0|webAuth\.authorize|loginWithRedirect|signInWithPassword|signInWithOtp|<SignUp\b|SignUpButton|useSignUp\(/i;
const accounts = (ev) => grep(ev, ACCOUNTS);
const DB_DEPS = /^(@supabase\/[\w-]+|firebase|@react-native-firebase\/(firestore|database)|prisma|@prisma\/client|mongoose|mongodb|drizzle-orm|pg|postgres|mysql2?|sequelize|typeorm|knex|kysely|@planetscale\/database|@neondatabase\/serverless|@vercel\/postgres|@libsql\/client|better-sqlite3|convex|@aws-sdk\/client-dynamodb|@upstash\/redis)$/;
const storesData = (ev) => deps(ev, DB_DEPS).length > 0 || ev.files.some((f) => /\.sql$/i.test(f)) || ev.providers.includes('Supabase') || ev.providers.includes('Firebase / Google');
const trackers = (ev) => ev.providers.filter((p) => TRACKING_PROVIDERS.includes(p));

// AI model calls.
const LLM_DEPS = /^(openai|@anthropic-ai\/sdk|ai|@ai-sdk\/[\w-]+|langchain|@langchain\/[\w-]+|@google\/generative-ai|@google\/genai|groq-sdk|@mistralai\/mistralai|cohere-ai|together-ai|ollama|@huggingface\/inference|llamaindex|@openrouter\/[\w-]+|@fal-ai\/[\w-]+|replicate)$/;
const LLM_CODE = /api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|api\.groq\.com|api\.mistral\.ai|openrouter\.ai\/api|api\.deepseek\.com|chat\.completions\.create|responses\.create\(|messages\.create\(\s*\{[\s\S]{0,300}?\bmodel\s*:|generateText\(|streamText\(|generateObject\(|useChat\(|ChatOpenAI|ChatAnthropic|generateContent\(|getGenerativeModel\(/;
const llmFiles = (ev) => grep(ev, LLM_CODE);
const usesLlm = (ev) => deps(ev, LLM_DEPS).length > 0 || llmFiles(ev).length > 0;

// Disclosure text that tells a person they are dealing with AI. System prompts ("You are a helpful
// AI assistant") are written for the model, not the user, so lines that look like one are skipped.
const AI_DISCLOSURE = /\b(AI|A\.I\.)[ -](assistant|chat(bot)?|bot|agent|helper|companion|coach|tutor|model|generated|powered|responses?|answers?|character|friend)\b|\bpowered by (AI|GPT|ChatGPT|OpenAI|Claude|Anthropic|Gemini|Llama)\b|artificial intelligence|virtual assistant|\bchat ?bot\b|\b(chatting|talking|speaking) (with|to) (an? )?(AI|bot|virtual|automated)|not a (real )?(human|person)|automated assistant|\bI('m| am) an AI\b/i;
const SYSTEM_PROMPT_LINE = /\byou are (a|an|the)\b|role\s*:\s*['"]system|\bsystem(Prompt|_prompt|Message)?\s*[:=]|instructions\s*[:=]|\bprompt\s*[:=]/i;
const disclosureFiles = (ev) => uiFiles(ev).filter((f) => (ev.sourceFiles.includes(f) ? ev.code(f) : ev.read(f)).split('\n').some((l) => !SYSTEM_PROMPT_LINE.test(l) && AI_DISCLOSURE.test(l)));

// Email.
const EMAIL_SEND = /resend\.(emails|batch|broadcasts)\.|sgMail\.send|\.sendMail\(|sendEmail(WithTemplate|Batch)?\(|SendEmailCommand|SendBulkEmailCommand|SendTemplatedEmailCommand|sendTransacEmail|api\.(resend\.com|sendgrid\.com|postmarkapp\.com|mailgun\.net)|campaigns\.(create|send)|loops\.(sendTransactionalEmail|createContact|sendEvent)/;
const EMAIL_PATH = /(^|\/)(e?mails?|mailers?|newsletters?|campaigns?|templates?\/e?mails?)\/|e?mail[-_.]?(template|layout|footer)|newsletter|\.email\.[jt]sx?$/i;
const emailFiles = (ev) => src(ev).filter((f) => EMAIL_PATH.test(f) || EMAIL_SEND.test(ev.code(f)) || /@react-email\/|<mjml/.test(ev.code(f)));
const MARKETING_PATH = /newsletter|marketing|campaign|promo|digest|broadcast|announcement|drip|nurture|winback|win-back/i;
const MARKETING_WORDS = /\b(newsletters?|marketing|promotional|promotions?|campaigns?|broadcasts?|weekly digest|drip|nurture|win-?back|re-?engag\w*|special offer|limited[- ]time|black friday|cyber monday|\d+% off|coupon code|sale ends|shop now)\b|resend\.broadcasts|campaigns\.(create|send)/i;
// Platforms that build marketing emails in their own editor and add an unsubscribe link and address footer themselves.
const ESP_MARKETING_DEPS = /^(@mailchimp\/[\w-]+|mailchimp-api-v3|@klaviyo\/[\w-]+|klaviyo-api|loops|convertkit-api|customerio-node|@customerio\/[\w-]+|@getbrevo\/brevo|sib-api-v3-sdk|@sendinblue\/[\w-]+)$/;
const UNSUB = /unsubscribe|opt[- ]?out|List-Unsubscribe|manage (your )?(email )?(preferences|subscriptions?)|email preferences|RESEND_UNSUBSCRIBE_URL|\*\|UNSUB\|\*|asm_\w*unsubscribe|%unsubscribe_url%|\{\{\s*unsubscribe/i;
const STREET = /\b\d{1,6}\s+[A-Z0-9][\w.'-]*(\s+[\w.'-]+){0,4}\s+(Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Way|Court|Ct|Place|Pl|Suite|Ste|Square|Sq|Parkway|Pkwy|Highway|Hwy|Terrace)\b|\bP\.?\s?O\.?\s+Box\s+\d+|\b(postal|physical|company|mailing|business|sender)[_ ]?address\b|\b(postal|physical|company|mailing|business|sender)Address\b|\*\|LIST:ADDRESS(LINE)?\|\*/i;
const POSTCODE = /,\s*[A-Z]{2}\s+\d{5}\b|\b[A-Z]{1,2}\d[A-Z\d]?\s\d[A-Z]{2}\b|\b\d{5}\s+[A-Z][a-zäöüß]+/;
const hasAddress = (t) => STREET.test(t) || POSTCODE.test(t);

// Text messages.
const SMS_DEPS = /^(twilio|@vonage\/server-sdk|@vonage\/messages|@vonage\/sms|messagebird|plivo|telnyx|@aws-sdk\/client-sns|@aws-sdk\/client-pinpoint-sms-voice-v2|@sinch\/sdk-core|@bandwidth\/messaging|clicksend|textmagic-rest-client)$/;
const SMS_SEND = /messages\.create\(\s*\{[\s\S]{0,400}?\bto\s*:|\.sms\.send\(|PublishCommand\(\s*\{[\s\S]{0,200}?PhoneNumber|SendTextMessageCommand|\bsend_?sms\s*\(|\bsendSms\s*\(|\bsendSMS\s*\(|\bsendText(Message)?\s*\(|api\.twilio\.com\/[^'"`]*Messages|rest\.nexmo\.com\/sms/;
const OTP_WORDS = /\b(otp|one[- ]time|verification code|verify|login code|security code|passcode|2fa|two[- ]factor|your code)\b/i;
const MARKETING_SMS = /\b(promo(tion(al)?)?|sale|\d+% off|discount|coupon|deals?|offers?|marketing|campaign|broadcast|newsletter|shop now|limited time|flash sale|new arrivals?)\b|for\s*\(\s*(const|let)\s+\w+\s+of\s+(subscribers|contacts|customers|users|audience|recipients)\b|(subscribers|contacts|customers|recipients|audience)\.(map|forEach)\(/i;
const smsFiles = (ev) => grep(ev, SMS_SEND);
const TCPA_WORDS = /msg (&|and) data rates|message (&|and) data rates|reply stop|text stop|stop to (opt[- ]?out|unsubscribe|cancel|end|quit)|not a condition of (any )?purchase|autodialed|automated (marketing )?(text|message|technology)|recurring (automated )?(marketing )?(text|message)s?/i;

// Subscriptions and checkout.
const SUB_CODE = /mode\s*:\s*['"]subscription['"]|subscriptions\.create\(|recurring\s*:\s*\{\s*interval|interval\s*:\s*['"](month|year|week)['"]|createSubscription|requestSubscription|getSubscriptions|purchasePackage|Purchases\.(configure|purchase)|SKProductSubscription|subscriptionPeriod|ProductType\.SUBS|BillingClient\.ProductType\.SUBS|lemonsqueezy[\s\S]{0,80}subscription|Paddle\.Checkout/i;
const IAP_DEPS = /^(react-native-purchases|react-native-iap|expo-iap|expo-in-app-purchases|purchases_flutter|in_app_purchase)$/;
const MOR = /paddle|lemonsqueezy|lemon squeezy|@lemonsqueezy|fastspring|gumroad/i; // merchants of record handle consumer law for the seller
const subscriptionFiles = (ev) => grep(ev, SUB_CODE);
const iap = (ev) => deps(ev, IAP_DEPS).length > 0 || grep(ev, /requestSubscription|purchasePackage|SKProductSubscription|ProductType\.SUBS/).length > 0;
const DIRECT_CHECKOUT = /checkout\.sessions\.create|paymentIntents\.create|subscriptions\.create\(|PaymentElement|CardElement|CardField|initPaymentSheet|presentPaymentSheet|confirmPayment\(|createCheckoutSession|buy\.stripe\.com|checkout\.stripe\.com/;
const checkoutFiles = (ev) => grep(ev, DIRECT_CHECKOUT);
const RENEW_TEXT = /auto(matically)?[- ]?renew|renews? (automatically|each|every|monthly|yearly|annually|weekly|on|at|until)|will renew|billed (monthly|yearly|annually|weekly|every)|recurring (charge|billing|payment|subscription)|until (you )?cancel|cancel any ?time|charged (monthly|annually|yearly|weekly|every)/i;
const CANCEL_CODE = /billingPortal\.sessions\.create|billing\.stripe\.com\/p\/login|subscriptions\.(cancel|del)\(|cancel_at_period_end|cancelSubscription|cancel_subscription|customer_portal|customerPortal|managementURL|showManageSubscriptions|manageSubscriptions|apps\.apple\.com\/account\/subscriptions|play\.google\.com\/store\/account\/subscriptions|deepLinkToSubscriptions|openSubscriptionManagement/i;
const CONTACT_TO_CANCEL = /(email|contact|write to|reach out to|message|call) (us|support|our team)[^.\n]{0,60}\bcancel|\bcancel[^.\n]{0,60}(email|contact|write to|reach out to|call) (us|support)/i;

// Personal data in the code.
const ROWS = (ev, re) => [...grep(ev, re), ...grepData(ev, re)];
const CONSENT = /consent|opt_?in|optIn|agree/i;

// Run a list of { name, re } patterns and return the names found, each with where it was first seen.
function found(ev, patterns, fileList) {
  const out = [];
  for (const p of patterns) {
    const fs = fileList.filter((f) => p.re.test(ev.sourceFiles.includes(f) ? ev.code(f) : ev.read(f)));
    if (fs.length) out.push({ name: p.name, files: fs, where: at(ev, fs[0], p.re) });
  }
  return out;
}

// ---------- rules ----------
const CANSPAM = { region: 'US', law: 'CAN-SPAM Act', cite: '15 U.S.C. 7704(a)(3), (a)(5); 16 CFR 316' };
const PECR_MKT = { region: 'UK', law: 'PECR (direct marketing)', cite: 'Reg. 22-23' };
const EPRIV_MKT = { region: 'EU', law: 'ePrivacy Directive (direct marketing)', cite: 'Art. 13' };
const CASL = (cite) => ({ region: 'CA', law: "Canada's Anti-Spam Legislation (CASL)", cite });
const SPAM_AU = (cite) => ({ region: 'AU', law: 'Spam Act 2003', cite });
const TCPA = { region: 'US', law: 'TCPA', cite: '47 U.S.C. 227(b), (c); 47 CFR 64.1200(a)(2), (f)(9)' };
const ARL_CA = { region: 'US-CA', law: 'California Automatic Renewal Law', cite: 'Bus. & Prof. Code 17602' };
const ROSCA = { region: 'US', law: 'ROSCA (and state automatic renewal laws such as N.Y. Gen. Bus. Law 527-a)', cite: '15 U.S.C. 8403' };
const GDPR = (cite) => ({ region: 'EU', law: 'GDPR', cite });
const UKGDPR = (cite) => ({ region: 'UK', law: 'UK GDPR', cite });
const CCPA = (cite) => ({ region: 'US-CA', law: 'CCPA/CPRA', cite });
const AIACT = (cite) => ({ region: 'EU', law: 'EU AI Act', cite });
const FTC5 = { region: 'US', law: 'FTC Act (unfair or deceptive practices)', cite: '15 U.S.C. 45' };

export const checks = [
  // ---------- email ----------
  {
    id: 'law-email-unsubscribe',
    area: 'Email and texts',
    title: 'Marketing emails carry an unsubscribe link and a postal address',
    fix: 'Add an unsubscribe link (and a List-Unsubscribe header) and the business postal address to the footer of every marketing email, and stop sending to anyone who unsubscribes within 10 business days.',
    rules: [CANSPAM, { region: 'UK', law: 'PECR (direct marketing)', cite: 'Reg. 23' }, { region: 'EU', law: 'ePrivacy Directive (direct marketing)', cite: 'Art. 13(4)' }, CASL('s. 6(2), 11(3) (unsubscribe within 10 business days); SOR/2012-36 s. 2 (name, mailing address and a phone, email or web address)'), SPAM_AU('s. 17-18 (unsubscribe within 5 working days)')],
    run: (ev) => {
      const ef = emailFiles(ev);
      if (!ef.length) return { status: 'pass', detail: 'No code that sends email or email templates found.' };
      const mk = ef.filter((f) => MARKETING_PATH.test(f) || MARKETING_WORDS.test(ev.code(f)));
      if (!mk.length) return { status: 'pass', detail: `The project sends email (${names(ef)}), but none of it reads as marketing. Receipts, password resets and other transactional emails do not need an unsubscribe link.` };
      const esp = deps(ev, ESP_MARKETING_DEPS);
      const footerFiles = [...new Set([...ef, ...src(ev).filter((f) => /footer/i.test(f) && /e?mail/i.test(f))])];
      const noUnsub = mk.filter((f) => !UNSUB.test(ev.code(f)));
      const sharedUnsub = footerFiles.filter((f) => !mk.includes(f) && UNSUB.test(ev.code(f)) && /footer|layout/i.test(f));
      const address = footerFiles.some((f) => hasAddress(ev.read(f)));
      if (noUnsub.length && !sharedUnsub.length) {
        if (esp.length) return { status: 'manual', detail: `Marketing emails are sent through ${list(esp)}, which adds its own footer, and the code has no unsubscribe link of its own in ${names(noUnsub)}.`, fix: `Confirm each campaign in ${list(esp)} shows the unsubscribe link and your postal address, and that code-sent marketing in ${names(noUnsub)} includes both too.`, evidence: noUnsub.slice(0, 5) };
        return { status: 'fail', detail: `${noUnsub.length} marketing email file(s) have no unsubscribe link: ${names(noUnsub)}.${address ? '' : ' No postal address was found in the email code either.'}`, fix: `Add an unsubscribe link and a List-Unsubscribe header to ${names(noUnsub)}${address ? '' : ', and add the business postal address (a PO box or registered mail drop is accepted)'}. Honour each opt-out within 10 business days.`, evidence: where(ev, noUnsub, MARKETING_WORDS) };
      }
      if (!address) return { status: 'warn', detail: `Marketing emails (${names(mk)}) have an unsubscribe link, but the scan found no postal address in the email code.`, fix: `Add the business postal address to the footer used by ${names(mk)}. CAN-SPAM requires a valid physical address in every commercial email; PECR and the ePrivacy Directive require the sender's identity.`, evidence: mk.slice(0, 5) };
      return { status: 'pass', detail: `Marketing emails (${names(mk)}) have an unsubscribe link and a postal address.` };
    },
  },
  {
    id: 'law-email-marketing-consent',
    area: 'Email and texts',
    title: 'Marketing emails go only to people who opted in',
    fix: 'Store a marketing opt-in flag (with the date and the wording shown) when people sign up, and send marketing only to those who ticked it. Existing customers may get emails about similar products if they were offered an opt-out at sign-up.',
    rules: [EPRIV_MKT, PECR_MKT, { region: 'EU', law: 'Germany: Act Against Unfair Competition (UWG)', cite: 's. 7(2)' }, CASL('s. 6(1) (express or implied consent)'), SPAM_AU('s. 16 (consent)')],
    run: (ev) => {
      const mk = emailFiles(ev).filter((f) => MARKETING_PATH.test(f) || MARKETING_WORDS.test(ev.code(f)));
      if (!mk.length) return { status: 'pass', detail: 'No marketing email code found.' };
      const OPTIN = /marketing_?(opt_?in|consent|emails?_?(ok|allowed|enabled)?|subscribed)|newsletter_?(opt_?in|consent|subscribed|signup)|email_?(opt_?in|consent)|opt_?in|optIn|accepts?_?marketing|subscribed|consent/i;
      const flag = ROWS(ev, OPTIN);
      if (flag.length) return { status: 'pass', detail: `Marketing emails are sent, and the code records an opt-in or consent (${names(flag)}). Confirm the send list filters on it.`, evidence: where(ev, flag.filter((f) => ev.sourceFiles.includes(f)), OPTIN) };
      return { status: 'warn', detail: `Marketing emails are sent (${names(mk)}), but the code never records a marketing opt-in or consent, so the list is probably everyone who signed up.`, fix: `Add an unticked "Email me news and offers" box at sign-up, store the answer with a timestamp, and filter the send list in ${names(mk)} on it.`, evidence: mk.slice(0, 5) };
    },
  },
  {
    id: 'law-newsletter-double-opt-in',
    area: 'Email and texts',
    title: 'Newsletter sign-ups are confirmed by email (double opt-in)',
    fix: 'After someone signs up, send a confirmation email with a link, and add them to the list only when they click it. Store the time of the click as proof of consent.',
    rules: [{ region: 'EU', law: 'Germany: Act Against Unfair Competition (UWG)', cite: 's. 7(2)' }, GDPR('Art. 7(1)')],
    run: (ev) => {
      const ADD = /contacts\.create\(|audiences\.|lists\/[^'"`]*\/members|addListMember|setListMember|addSubscriber|createContact|from\(\s*['"]\w*subscribers?['"]\s*\)\s*\.\s*(insert|upsert)|collection\(\s*['"]\w*subscribers?['"]|insert\s+into\s+\w*subscribers?/i;
      const signup = grep(ev, ADD).filter((f) => /newsletter|subscribe|waitlist|mailing/i.test(f + ev.code(f)));
      if (!signup.length) return { status: 'pass', detail: 'No newsletter or mailing list sign-up code found.' };
      const CONFIRM = /confirm(ation)?[_-]?(token|link|url|email)|double[_ -]?opt|doubleOptin|verify[_-]?(token|email)|status\s*:\s*['"]pending['"]|confirmed_?at|isConfirmed|confirmed\s*:\s*false/i;
      const confirm = grep(ev, CONFIRM);
      if (confirm.length) return { status: 'pass', detail: `Newsletter sign-up code found, with a confirmation step (${names(confirm)}).` };
      return { status: 'warn', detail: `Sign-ups are added to the mailing list straight away in ${names(signup)}, with no confirmation email. German courts treat a list without double opt-in as unproven consent.`, fix: `In ${names(signup)}, add new sign-ups as pending, send a confirmation link, and add them to the list only after they click it. Keep the click time as proof.`, evidence: where(ev, signup, ADD) };
    },
  },
  {
    id: 'law-email-open-tracking',
    area: 'Email and texts',
    title: 'Emails do not track opens without consent',
    fix: 'Turn off open tracking in the email provider (or for marketing emails only, after consent), and remove 1x1 tracking images from templates. Click tracking for aggregate statistics is a smaller step but still needs a mention in the privacy policy.',
    rules: [{ region: 'EU', law: 'ePrivacy Directive (storage and access on a device)', cite: 'Art. 5(3)' }, { region: 'UK', law: 'PECR', cite: 'Reg. 6' }, { region: 'US', law: 'Arizona Telephone, Utility and Communication Service Records Act', cite: 'Ariz. Rev. Stat. 44-1376 to 44-1376.04' }],
    run: (ev) => {
      const TRACK = /open_?tracking\s*[:=]\s*(true|\{\s*enable\s*:\s*true)|track_?opens\s*[:=]\s*true|trackOpens\s*[:=]\s*true|TrackOpens\s*[:=]\s*true|openTracking\s*:\s*\{\s*enable\s*:\s*true|['"]o:tracking-opens['"]\s*:\s*['"]?(yes|true)|<img[^>]*\b(width=["']?1["']?\s+height=["']?1["']?|height=["']?1["']?\s+width=["']?1["']?)/i;
      const hits = [...grep(ev, TRACK), ...grepData(ev, TRACK)];
      if (!hits.length) return { status: 'pass', detail: 'No email open tracking found in the code. Tracking turned on in the email provider\'s dashboard would not show here.' };
      return { status: 'warn', detail: `Email open tracking is turned on in ${names(hits)}. An open-tracking pixel reads data from the reader's device, which needs consent in the EU and UK.`, fix: `Remove the open tracking setting or 1x1 image in ${names(hits)}, or turn it on only for recipients who agreed to it, and mention it in the privacy policy.`, evidence: where(ev, hits, TRACK) };
    },
  },
  {
    id: 'law-email-misleading-subject',
    area: 'Email and texts',
    title: 'Marketing email subjects do not pretend to be replies',
    fix: 'Remove "RE:" and "FWD:" from marketing subject lines, and use a From name that matches the brand.',
    rules: [{ region: 'US', law: 'CAN-SPAM Act', cite: '15 U.S.C. 7704(a)(1)-(2)' }, { region: 'US-CA', law: 'California anti-spam law', cite: 'Bus. & Prof. Code 17529.5' }],
    run: (ev) => {
      const RE = /subject\s*[:=]\s*[`'"]\s*(re|fwd?|fw)\s*:/i;
      const hits = emailFiles(ev).filter((f) => RE.test(ev.code(f)));
      if (!hits.length) return { status: 'pass', detail: 'No email subject line starting with "RE:" or "FWD:" found.' };
      return { status: 'warn', detail: `An email subject starts with "RE:" or "FWD:" in ${names(hits)}, which suggests an earlier conversation that did not happen. If this is a marketing email, California allows each recipient to sue for $1,000 per message.`, fix: `Rewrite the subject in ${names(hits)} so it describes the email without "RE:" or "FWD:".`, evidence: where(ev, hits, RE) };
    },
  },
  {
    id: 'law-referral-emails',
    area: 'Email and texts',
    title: 'Invite-a-friend emails follow marketing email rules',
    fix: 'Treat referral emails as your own marketing: include an unsubscribe link and your postal address, check the recipient against your opt-out list before sending, and do not offer a reward per address submitted.',
    rules: [{ region: 'US', law: 'CAN-SPAM Rule (forward-to-a-friend)', cite: '16 CFR 316.2(m), 316.5' }, { region: 'UK', law: 'PECR ("instigating" marketing)', cite: 'Reg. 22' }, EPRIV_MKT],
    run: (ev) => {
      const REF = /invite(Friend|User|Email)?\s*\(|sendInvite|referFriend|referral|refer[-_ ]a[-_ ]friend|inviteFriends?/i;
      const PROMO = /\b(discount|\d+% off|free (month|trial|credit)|credit|reward|earn|bonus|\$\d+ off|£\d+ off|€\d+ off|get \$\d+)\b/i;
      const files = grep(ev, REF).filter((f) => EMAIL_SEND.test(ev.code(f)) || /email/i.test(f));
      if (!files.length) return { status: 'pass', detail: 'No invite or referral code that emails other people found.' };
      const promo = files.filter((f) => PROMO.test(ev.code(f)));
      const noUnsub = files.filter((f) => !UNSUB.test(ev.code(f)));
      if (promo.length && noUnsub.length) return { status: 'warn', detail: `Referral emails with an offer (${names(promo)}) are sent to addresses users type in, with no unsubscribe link. The law treats you as the sender.`, fix: `Add an unsubscribe link and your postal address to the referral email in ${names(noUnsub)}, and check each address against your opt-out list before sending.`, evidence: where(ev, promo, PROMO) };
      return { status: 'manual', detail: `The app emails people that users invite (${names(files)}).`, fix: 'Confirm invite emails are plain invitations without promotions, or that they carry an unsubscribe link and your postal address and skip addresses on your opt-out list. In the UK, promotional invites need the recipient\'s own consent.', evidence: where(ev, files, REF) };
    },
  },

  // ---------- texts and calls ----------
  {
    id: 'law-sms-consent',
    area: 'Email and texts',
    title: 'Marketing texts are sent only with written consent',
    fix: 'Before sending marketing texts, collect consent with an unticked box and wording that names your brand and says: recurring automated marketing texts, consent is not a condition of purchase, message and data rates may apply, reply STOP to cancel. Store the time, number and wording.',
    rules: [TCPA, { region: 'US', law: 'Florida Telephone Solicitation Act; Oklahoma Telephone Solicitation Act', cite: 'Fla. Stat. 501.059; Okla. Stat. tit. 15, 775C.1 et seq.' }, PECR_MKT, EPRIV_MKT],
    run: (ev) => {
      const sms = smsFiles(ev);
      if (!sms.length && !deps(ev, SMS_DEPS).length) return { status: 'pass', detail: 'No code that sends text messages found.' };
      if (!sms.length) return { status: 'pass', detail: `${list(deps(ev, SMS_DEPS))} is installed, but the scan found no code that sends a text message (verification codes through a verify service do not count).` };
      const marketing = sms.filter((f) => MARKETING_SMS.test(ev.code(f)));
      const otpOnly = sms.every((f) => OTP_WORDS.test(ev.code(f)) && !MARKETING_SMS.test(ev.code(f)));
      if (otpOnly) return { status: 'pass', detail: `Texts are sent only for verification codes (${names(sms)}), which do not need marketing consent.` };
      const wording = [...grep(ev, TCPA_WORDS), ...grepData(ev, TCPA_WORDS)];
      if (marketing.length && !wording.length) return { status: 'fail', detail: `Marketing or bulk texts are sent from ${names(marketing)}, but no consent wording ("Msg & data rates may apply", "Reply STOP", "not a condition of purchase") appears anywhere in the app. TCPA damages are $500 to $1,500 per text.`, fix: `Add an unticked SMS consent box where phone numbers are collected, with the full TCPA wording, store each consent with a timestamp, and send from ${names(marketing)} only to numbers that consented.`, evidence: where(ev, marketing, MARKETING_SMS) };
      if (marketing.length) return { status: 'manual', detail: `Marketing texts are sent from ${names(marketing)}, and consent wording appears in ${names(wording)}.`, fix: 'Confirm the consent box is unticked by default, names your brand, and that the send list includes only numbers that consented, with the time and wording stored.', evidence: where(ev, wording, TCPA_WORDS) };
      return { status: 'manual', detail: `The app sends texts from ${names(sms)}, and the scan could not tell whether any are marketing.`, fix: 'Confirm which texts are marketing. Marketing texts need prior express written consent with the TCPA wording; reminders and order updates need the number\'s owner to have given it for that purpose.', evidence: where(ev, sms, SMS_SEND) };
    },
  },
  {
    id: 'law-sms-opt-out',
    area: 'Email and texts',
    title: 'Replies such as STOP stop all further texts',
    fix: 'Handle inbound texts: treat STOP, UNSUBSCRIBE, CANCEL, END, QUIT, REVOKE, OPT OUT and plain-language requests as an opt-out, save the number to a do-not-text list, check that list before every send, and honour it within 10 business days.',
    rules: [{ region: 'US', law: 'TCPA (2024 revocation of consent rules)', cite: '47 CFR 64.1200(a)(10)' }, { region: 'US', law: 'Florida Telephone Solicitation Act', cite: 'Fla. Stat. 501.059' }, CASL('s. 6(2)(c), 11(3) (texts too; within 10 business days)'), SPAM_AU('s. 18 (texts too; within 5 working days)')],
    run: (ev) => {
      const sms = smsFiles(ev).filter((f) => !(OTP_WORDS.test(ev.code(f)) && !MARKETING_SMS.test(ev.code(f))));
      if (!sms.length) return { status: 'pass', detail: 'The app sends no texts other than verification codes.' };
      const STOP = /['"`](STOP|UNSUBSCRIBE|STOPALL|CANCEL|END|QUIT|OPTOUT|OPT-OUT|OPT OUT|REVOKE)['"`]|\b(stop|unsubscribe)\b[^\n]{0,40}(includes|===|==|\.test|match)|(includes|===|==|\.test|match)[^\n]{0,40}\b(stop|unsubscribe)\b|opted_?out|optedOut|sms_?opt_?out|do_?not_?text|suppress/i;
      const handled = grep(ev, STOP);
      if (handled.length) return { status: 'pass', detail: `Texts are sent from ${names(sms)}, and the code handles opt-out replies (${names(handled)}).`, evidence: where(ev, handled, STOP) };
      return { status: 'warn', detail: `Texts are sent from ${names(sms)}, but no code handles STOP replies or keeps a do-not-text list. Twilio and similar services block standard keywords on their side, but the app also has to honour other ways of saying stop.`, fix: 'Add an inbound text webhook that records STOP, UNSUBSCRIBE, CANCEL, END, QUIT, REVOKE and plain-language requests in a do-not-text list, and check that list before every send.', evidence: where(ev, sms, SMS_SEND) };
    },
  },
  {
    id: 'law-sms-quiet-hours',
    area: 'Email and texts',
    title: 'Scheduled texts respect quiet hours in the recipient\'s time zone',
    fix: 'Before sending a scheduled marketing text, work out the recipient\'s local time (from their area code or saved time zone) and hold it until 8am to 8pm there. Florida and Oklahoma also cap marketing texts at 3 per 24 hours on the same subject.',
    rules: [{ region: 'US', law: 'TCPA (calling hours)', cite: '47 CFR 64.1200(c)(1)' }, { region: 'US', law: 'Florida Telephone Solicitation Act; Oklahoma Telephone Solicitation Act', cite: 'Fla. Stat. 501.059(8), 501.616(6); Okla. Stat. tit. 15, 775C.4' }],
    run: (ev) => {
      const sms = smsFiles(ev).filter((f) => !(OTP_WORDS.test(ev.code(f)) && !MARKETING_SMS.test(ev.code(f))));
      if (!sms.length) return { status: 'pass', detail: 'The app sends no texts other than verification codes.' };
      const SCHED = /cron\.schedule|node-cron|schedule\(\s*['"][\d*/ ,-]+['"]|@Scheduled|setInterval\(|schedules?\.create|inngest|trigger\.dev|repeat\s*:\s*\{|pg_cron|cron\s*:\s*['"]|sendAt|send_at|scheduledAt|scheduled_at|scheduleType/i;
      const scheduled = [...grep(ev, SCHED), ...grepData(ev, /"crons"|cron:|schedule:/)];
      if (!scheduled.length) return { status: 'pass', detail: `Texts are sent from ${names(sms)} when users act, not on a schedule, so quiet hours are unlikely to apply.` };
      const TZ = /time_?zone|timeZone|\btz\b|Intl\.DateTimeFormat|luxon|moment-timezone|date-fns-tz|setZone|quiet_?hours|quietHours|area_?code|areaCode/i;
      const tz = [...sms, ...scheduled].filter((f) => TZ.test(ev.sourceFiles.includes(f) ? ev.code(f) : ev.read(f)));
      if (tz.length) return { status: 'pass', detail: `Scheduled texts are sent, and the code handles the recipient's time zone (${names(tz)}).` };
      return { status: 'warn', detail: `Texts are sent from ${names(sms)} and the project runs scheduled jobs (${names(scheduled)}), but no code works out the recipient's local time. A batch at 9am Eastern reaches California at 6am.`, fix: `In ${names(sms)}, look up each recipient's time zone and send marketing texts only between 8am and 8pm local time.`, evidence: where(ev, sms, SMS_SEND) };
    },
  },
  {
    id: 'law-voice-calls',
    area: 'Email and texts',
    title: 'AI or recorded phone calls have consent and a recording notice',
    fix: 'Get prior express written consent before an AI or prerecorded voice calls someone for marketing (prior express consent for other calls), say at the start of each call that it is automated and recorded, and let the person opt out during the call.',
    rules: [{ region: 'US', law: 'TCPA (artificial or prerecorded voice)', cite: '47 U.S.C. 227(b)(1); FCC 24-17' }, { region: 'US-CA', law: 'California Invasion of Privacy Act (recording)', cite: 'Penal Code 632, 632.7' }, { region: 'US', law: 'All-party consent recording laws (FL, IL, MD, MA, MT, NH, PA, WA)', cite: 'e.g. Fla. Stat. 934.03; 18 Pa.C.S. 5703' }],
    run: (ev) => {
      const VOICE = /calls\.create\(|@vapi-ai|vapi\.(calls|start)|api\.vapi\.ai|retell|api\.bland\.ai|bland\.ai|synthflow|<Say\b|\.say\(|VoiceResponse/i;
      const v = [...grep(ev, VOICE), ...deps(ev, /^(@vapi-ai\/[\w-]+|retell-sdk|retell-client-js-sdk)$/)];
      if (!v.length) return { status: 'pass', detail: 'No phone call or voice agent code found.' };
      const vf = v.filter((f) => ev.sourceFiles.includes(f));
      const REC = /record\s*:\s*true|\.record\(|<Record\b|recordingStatusCallback|recordingEnabled\s*:\s*true|Record\s*=\s*['"]?true|startRecording|recordCall/;
      const DISCLOSE = /(call|conversation) (is|may be|will be) (being )?recorded|recorded for (quality|training)|recording this call|this is an automated|you('re| are) (speaking|talking) (with|to) an? (AI|automated|virtual)/i;
      const rec = vf.filter((f) => REC.test(ev.code(f)));
      const disclosed = grep(ev, DISCLOSE);
      if (rec.length && !disclosed.length) return { status: 'warn', detail: `Calls are recorded in ${names(rec)}, but no "this call is recorded" notice was found. California and other all-party consent states let each caller sue.`, fix: `Play a notice such as "This call is recorded" at the start of every call recorded in ${names(rec)}, before any conversation.`, evidence: where(ev, rec, REC) };
      return { status: 'manual', detail: `The app places or answers phone calls with code (${names(vf.length ? vf : v)}).${disclosed.length ? ' A recording or AI notice was found.' : ''}`, fix: 'Confirm that every number called by an AI or prerecorded voice gave prior express consent (written consent for marketing), and that each call opens by saying it is automated and recorded.', evidence: vf.length ? where(ev, vf, VOICE) : v };
    },
  },

  // ---------- subscriptions and checkout ----------
  {
    id: 'law-auto-renewal-disclosure',
    area: 'Subscriptions and checkout',
    title: 'Subscription terms say it renews, how much and how to cancel',
    fix: 'Next to the subscribe button, state in plain words that the subscription renews automatically until cancelled, the price and billing period, and how to cancel. Get the person\'s agreement to those terms before charging.',
    rules: [ROSCA, ARL_CA, { region: 'UK', law: 'Digital Markets, Competition and Consumers Act 2024 (subscription contracts, expected spring 2027)', cite: 'Part 4, Chapter 2' }],
    run: (ev) => {
      const subs = subscriptionFiles(ev);
      if (!subs.length && !deps(ev, IAP_DEPS).length) return { status: 'pass', detail: 'No subscription code found.' };
      const text = [...grepUi(ev, RENEW_TEXT)];
      if (text.length) return { status: 'pass', detail: `The app sells subscriptions, and renewal wording appears in ${names(text)}. Confirm it sits next to the subscribe button.`, evidence: where(ev, text.filter((f) => ev.sourceFiles.includes(f)), RENEW_TEXT) };
      return { status: 'warn', detail: `The app sells subscriptions (${names(subs.length ? subs : deps(ev, IAP_DEPS))}), but no wording such as "renews automatically" or "cancel anytime" appears in the app. Missing renewal terms are the most common basis of automatic renewal suits and FTC cases.`, fix: 'Next to the subscribe button, add for example: "Renews automatically at $X per month until you cancel. Cancel anytime in Settings." Show it before the charge.', evidence: subs.length ? where(ev, subs, SUB_CODE) : deps(ev, IAP_DEPS) };
    },
  },
  {
    id: 'law-subscription-cancel-online',
    area: 'Subscriptions and checkout',
    title: 'Subscribers can cancel online, without contacting support',
    fix: 'Add a cancel button in account settings (for Stripe, a link to the customer portal from billingPortal.sessions.create), reachable in the same way people signed up. For app store subscriptions, link to the store\'s subscription settings.',
    rules: [{ region: 'US-CA', law: 'California Automatic Renewal Law', cite: 'Bus. & Prof. Code 17602(d)' }, { region: 'US', law: 'ROSCA; N.Y. Gen. Bus. Law 527-a(4); Minn. Stat. 325G.56-.62', cite: '15 U.S.C. 8403(3)' }, { region: 'UK', law: 'Digital Markets, Competition and Consumers Act 2024 (expected spring 2027)', cite: 'Part 4, Chapter 2' }],
    run: (ev) => {
      const subs = subscriptionFiles(ev);
      if (!subs.length && !deps(ev, IAP_DEPS).length) return { status: 'pass', detail: 'No subscription code found.' };
      const cancel = grep(ev, CANCEL_CODE);
      if (cancel.length) return { status: 'pass', detail: `A cancel path was found in ${names(cancel)}.`, evidence: where(ev, cancel, CANCEL_CODE) };
      const directSubs = subs.filter((f) => !/requestSubscription|purchasePackage|SKProductSubscription|ProductType\.SUBS|Purchases\./.test(ev.code(f)));
      if (!directSubs.length) return { status: 'pass', detail: 'Subscriptions are sold through Apple or Google in-app purchase, which people cancel in the store\'s settings. A link to those settings inside the app still helps.' };
      const contact = grepUi(ev, CONTACT_TO_CANCEL);
      if (contact.length) return { status: 'fail', detail: `The app tells people to contact you to cancel (${names(contact)}), and the scan found no cancel button or billing portal. California, New York and the FTC require cancelling online in the same way people signed up.`, fix: 'Replace "contact us to cancel" with a cancel button in account settings, for example a link to the Stripe customer portal (billingPortal.sessions.create).', evidence: where(ev, contact, CONTACT_TO_CANCEL) };
      return { status: 'warn', detail: `Subscriptions are created in ${names(directSubs)}, but the scan found no way to cancel online: no billing portal, no subscription cancel call.`, fix: 'Add a cancel button in account settings that calls the subscription cancel API, or link to the Stripe customer portal (billingPortal.sessions.create).', evidence: where(ev, directSubs, SUB_CODE) };
    },
  },
  {
    id: 'law-subscription-emails',
    area: 'Subscriptions and checkout',
    title: 'Subscribers get a confirmation email and a reminder before a trial converts',
    fix: 'Send an email after each sign-up that repeats the renewal terms and says how to cancel, and send a reminder 3 to 21 days before a free trial turns into a paid plan (7 days for trials of a year or more in California). In Stripe these can be turned on under Settings, Billing, Subscriptions and emails.',
    rules: [{ region: 'US-CA', law: 'California Automatic Renewal Law', cite: 'Bus. & Prof. Code 17602(a)(3), (b)' }, { region: 'US', law: 'State free-trial notice laws (Virginia, Colorado)', cite: 'Va. Code 59.1-207.46; Colo. Rev. Stat. 6-1-732' }],
    run: (ev) => {
      const subs = subscriptionFiles(ev).filter((f) => !/requestSubscription|purchasePackage|SKProductSubscription|ProductType\.SUBS|Purchases\./.test(ev.code(f)));
      if (!subs.length) return { status: 'pass', detail: 'No subscriptions sold outside the app stores. Apple and Google send their own renewal emails.' };
      const TRIAL = /trial_period_days|trial_end|trialPeriodDays|trial_settings|trial\s*:\s*\{/;
      const trials = grep(ev, TRIAL);
      const REMIND = /trial_will_end|trial.{0,40}(ending|ends|remind|expir)/i;
      const CONFIRM = /customer\.subscription\.created|checkout\.session\.completed|invoice\.paid/;
      const remind = grep(ev, REMIND).filter((f) => /webhook|email|mail|notify/i.test(f + ev.code(f)));
      const confirm = grep(ev, CONFIRM).filter((f) => EMAIL_SEND.test(ev.code(f)) || /sendEmail|sendMail|send\w*Email/.test(ev.code(f)));
      const missing = [!confirm.length && 'a confirmation email after sign-up', trials.length && !remind.length && 'a reminder before the free trial converts'].filter(Boolean);
      if (!missing.length) return { status: 'pass', detail: `Subscription emails found (${names([...confirm, ...remind])}).` };
      return { status: 'manual', detail: `The scan found no code that sends ${missing.join(' or ')}${trials.length ? ` (trials are set in ${names(trials)})` : ''}. Stripe can send these itself, which would not show in the code.`, fix: `Confirm ${missing.join(' and ')} are sent, either from your code or by turning them on in Stripe under Settings, Billing, Subscriptions and emails. The confirmation must repeat the renewal terms and say how to cancel.`, evidence: where(ev, trials.length ? trials : subs, trials.length ? TRIAL : SUB_CODE) };
    },
  },
  {
    id: 'law-eu-withdrawal-button',
    area: 'Subscriptions and checkout',
    title: 'EU customers have an online withdrawal button',
    fix: 'Add a clearly labelled "Withdraw from contract here" function in the account or order pages, available for the whole 14-day withdrawal period, that confirms the withdrawal by email.',
    rules: [{ region: 'EU', law: 'Consumer Rights Directive, as amended by Directive (EU) 2023/2673 (from 19 June 2026)', cite: 'Art. 11a' }],
    run: (ev) => {
      const co = checkoutFiles(ev);
      if (!co.length) return { status: 'pass', detail: 'No direct checkout code found. App store and merchant-of-record sales are handled by the store or the reseller.' };
      if (MOR.test(Object.keys(ev.deps ?? {}).join(' ')) && !grep(ev, /stripe/i).length) return { status: 'pass', detail: 'Sales go through a merchant of record, which is the seller and handles withdrawals.' };
      const WITHDRAW = /withdraw(al)?\b[^.\n]{0,40}(contract|order|purchase)|right of withdrawal|right to withdraw|withdraw from (the |this |your )?contract|Widerruf|rétractation|recesso|desistimiento|herroeping|odstąpienie/i;
      const w = grepUi(ev, WITHDRAW);
      if (w.length) return { status: 'pass', detail: `Withdrawal wording found in ${names(w)}. Confirm it is a button that works online, not only a notice.` };
      return { status: 'warn', detail: `The app takes payment directly (${names(co)}), but no withdrawal function or wording was found. Since 19 June 2026, online sellers to EU consumers must offer a withdrawal button.`, fix: 'Add a "Withdraw from contract here" button in the account or order pages that lets a customer withdraw within 14 days and sends a confirmation email. Business-only sellers can skip this.', evidence: where(ev, co, DIRECT_CHECKOUT) };
    },
  },
  {
    id: 'law-digital-withdrawal-waiver',
    area: 'Subscriptions and checkout',
    title: 'Digital purchases ask for consent to start before the withdrawal period ends',
    fix: 'At checkout for digital content or a service that starts at once, add an unticked box: "I want access now and understand I lose my right to withdraw once it starts" (for services, pro-rata payment applies), and confirm it in the order email.',
    rules: [{ region: 'EU', law: 'Consumer Rights Directive', cite: 'Art. 14(4), 16(m)' }, { region: 'UK', law: 'Consumer Contracts Regulations 2013', cite: 'Reg. 36-37' }],
    run: (ev) => {
      const co = checkoutFiles(ev);
      const digital = subscriptionFiles(ev).length > 0 || grep(ev, /download|credits|tokens|premium|unlock|license_?key|access_?granted|plan/i).some((f) => co.includes(f));
      if (!co.length || !digital) return { status: 'pass', detail: 'No direct sale of digital content or services found.' };
      const WAIVE = /lose (your|the) right (of|to) (withdraw|cancel)|waive[^.\n]{0,40}(withdraw|cancel)|(consent|agree) to (the )?immediate (access|performance|start)|start (immediately|right away)[^.\n]{0,80}(withdraw|cancel)|right of withdrawal[^.\n]{0,80}(lose|expire|end)|cooling[- ]off[^.\n]{0,80}(lose|waive|end)|Widerrufsrecht erlischt|vorzeitig erlischt/i;
      const w = grepUi(ev, WAIVE);
      if (w.length) return { status: 'pass', detail: `Consent wording for an immediate start found in ${names(w)}.` };
      return { status: 'warn', detail: `The app sells digital access directly (${names(co)}), but no checkout wording asks the buyer to agree to start now and lose the 14-day withdrawal right. Without it, EU and UK buyers can withdraw and claim a full refund after using the service.`, fix: 'Add an unticked box at checkout: "I want access now and understand I lose my right to withdraw once it starts", and repeat it in the confirmation email. Stripe Checkout can show it with custom_text and a required checkbox.', evidence: where(ev, co, DIRECT_CHECKOUT) };
    },
  },
  {
    id: 'law-german-checkout-buttons',
    area: 'Subscriptions and checkout',
    title: 'German checkout and cancel buttons use the required wording',
    fix: 'Label the final order button "zahlungspflichtig bestellen" (or equally clear, such as "jetzt kaufen"), and add a permanently visible "Verträge hier kündigen" button that leads to a two-step cancellation page with a "jetzt kündigen" button.',
    rules: [{ region: 'EU', law: 'German Civil Code (BGB)', cite: 's. 312j(3), 312k' }],
    run: (ev) => {
      const DE_FILES = /(^|\/)(locales?|i18n|lang|languages|translations|messages)\/de([-_]DE)?(\.json|\.ya?ml|\/)|(^|\/)de([-_]DE)?\.(json|ya?ml)$/i;
      const DE_WORDS = /\b(Anmelden|Registrieren|Abonnement|Warenkorb|Datenschutzerklärung|Impressum|Einstellungen|monatlich|Konto)\b/;
      const de = [...ev.files.filter((f) => DE_FILES.test(f)), ...grepUi(ev, DE_WORDS)];
      const co = checkoutFiles(ev);
      if (!de.length || !co.length) return { status: 'pass', detail: de.length ? 'German text found, but no direct checkout.' : 'No German-language interface found.' };
      const subs = subscriptionFiles(ev).length > 0;
      const CANCEL_DE = /Verträge? hier kündigen|hier kündigen|Kündigungsbutton|jetzt kündigen/i;
      const ORDER_DE = /zahlungspflichtig (bestellen|abonnieren|buchen)|kostenpflichtig (bestellen|abonnieren|buchen)|jetzt (kaufen|bezahlen)|kaufen\b/i;
      const problems = [subs && !grepUi(ev, CANCEL_DE).length && 'no "Verträge hier kündigen" cancel button for subscriptions', !grepUi(ev, ORDER_DE).length && 'no order button labelled "zahlungspflichtig bestellen" or "jetzt kaufen"'].filter(Boolean);
      if (!problems.length) return { status: 'pass', detail: 'German checkout and cancel button wording found.' };
      return { status: subs && problems[0].includes('kündigen') ? 'fail' : 'warn', detail: `The app has a German interface (${names(de)}) and takes payment, but has ${problems.join(', and ')}. A missing cancel button makes subscriptions cancellable at any time and draws warning letters; an unclear order button means no contract is formed.`, fix: `Add the missing wording: ${problems.map((p) => p.replace(/^no /, '')).join('; ')}.`, evidence: [...de.slice(0, 2), ...where(ev, co, DIRECT_CHECKOUT, 2)] };
    },
  },
  {
    id: 'law-hidden-fees',
    area: 'Subscriptions and checkout',
    title: 'Mandatory fees are in the first price shown',
    fix: 'Include every mandatory fee (service, processing, booking, convenience) in the price first shown to the customer. Only government taxes and shipping may be added at checkout.',
    rules: [{ region: 'US-CA', law: 'California Consumers Legal Remedies Act (SB 478)', cite: 'Civ. Code 1770(a)(29)' }, { region: 'US', law: 'FTC Rule on Unfair or Deceptive Fees (tickets and lodging); Minnesota, Colorado, Massachusetts and Virginia fee laws', cite: '16 CFR 464' }],
    run: (ev) => {
      const FEE = /(['"`][^'"`\n]*\b(service|processing|convenience|booking|handling|resort|cleaning|admin(istrative)?|small order|platform|transaction) fee\b[^'"`\n]*['"`])|\b(serviceFee|processingFee|convenienceFee|bookingFee|handlingFee|adminFee|platformFee|transactionFee|service_fee|processing_fee|convenience_fee|booking_fee|handling_fee|admin_fee|transaction_fee)\b/i;
      const CART = /total|subtotal|line_?items|checkout|cart|amount/i;
      const hits = grep(ev, FEE).filter((f) => CART.test(ev.code(f)) && !/application_fee/.test(ev.code(f).match(FEE)?.[0] ?? ''));
      if (!hits.length) return { status: 'pass', detail: 'No service, processing or booking fee added at checkout found.' };
      return { status: 'warn', detail: `Checkout code adds a fee in ${names(hits)}. In California, a mandatory fee not included in the first price shown is a deceptive practice, and customers can sue.`, fix: `If the fee in ${names(hits)} is mandatory, include it in every price shown from the first product page. If it is optional (such as a tip or insurance), let customers decline it.`, evidence: where(ev, hits, FEE) };
    },
  },
  {
    id: 'law-card-surcharge',
    area: 'Subscriptions and checkout',
    title: 'No surcharge for paying by consumer card in the EU or UK',
    fix: 'Remove card surcharges for EU and UK consumers. Build the cost of card processing into the price instead.',
    rules: [{ region: 'EU', law: 'Payment Services Directive 2 (PSD2)', cite: 'Art. 62(4)' }, { region: 'UK', law: 'Consumer Rights (Payment Surcharges) Regulations 2012 (as amended 2017)', cite: 'Reg. 6A' }],
    run: (ev) => {
      const SUR = /surcharge|['"`][^'"`\n]*\b(card|credit card|card payment|card processing) fee\b|cardFee|card_fee|creditCardFee/i;
      const hits = grep(ev, SUR).filter((f) => /total|amount|checkout|cart|price/i.test(ev.code(f)));
      if (!hits.length) return { status: 'pass', detail: 'No card surcharge found in checkout code.' };
      return { status: 'warn', detail: `Checkout code adds a card fee or surcharge in ${names(hits)}. EU and UK law bans surcharges on consumer cards.`, fix: `Remove the surcharge in ${names(hits)} for EU and UK consumers, or limit it to business cards.`, evidence: where(ev, hits, SUR) };
    },
  },
  {
    id: 'law-prechecked-boxes',
    area: 'Subscriptions and checkout',
    title: 'Marketing, text message and paid add-on boxes start unticked',
    fix: 'Make every marketing, newsletter, SMS and paid add-on checkbox start unticked, so people opt in themselves.',
    rules: [{ region: 'US', law: 'TCPA (written consent)', cite: '47 CFR 64.1200(f)(9)' }, CCPA('11 CCR 7004 (consent and dark patterns)'), GDPR('Art. 4(11), 7 (Planet49, C-673/17)'), EPRIV_MKT, PECR_MKT, { region: 'EU', law: 'Consumer Rights Directive (pre-ticked extra payments)', cite: 'Art. 22' }, { region: 'UK', law: 'Consumer Contracts Regulations 2013', cite: 'Reg. 40' }],
    run: (ev) => {
      const CONSENT_WORDS = /marketing|newsletter|promo|offers|updates|sms|text messages?|subscribe|opt[_ -]?in|consent/i;
      const PRICE = /[$€£]\s?\d|\d+[.,]\d{2}\s?(USD|EUR|GBP|€)|\bprice\b|add-?on|insurance|protection plan|warranty|donat/i;
      const DEFAULTS = [
        /defaultChecked(?!\s*=\s*\{\s*false)/g,
        /<input[^>]*type=["']checkbox["'][^>]*\schecked(\s|\/?>|=["']checked)/g,
        /(checked|value|isChecked|isSelected|defaultValue)\s*=\s*\{\s*true\s*\}/g,
        /const\s*\[\s*\w*(marketing|newsletter|promo|sms|optIn|optin|subscribe|offers|consent|addOn|addon|insurance|protection|warranty)\w*\s*,\s*\w+\s*\]\s*=\s*useState\(\s*true\s*\)/gi,
        /\b\w*(marketing|newsletter|promo|sms|optIn|opt_in|offers|consent)\w*\s*:\s*true\b(?=[^\n]*(useForm|defaultValues|initial)|)/gi,
      ];
      const hits = [];
      for (const f of src(ev)) {
        const c = ev.code(f);
        for (const re of DEFAULTS) {
          for (const m of c.matchAll(re)) {
            const win = c.slice(Math.max(0, m.index - 300), m.index + 300);
            const named = /useState|:\s*true/.test(m[0]);
            const kind = PRICE.test(win) && !CONSENT_WORDS.test(m[0]) ? 'paid add-on' : CONSENT_WORDS.test(named ? m[0] : win) ? 'marketing or SMS consent' : null;
            if (!kind || (/:\s*true/.test(m[0]) && !/defaultValues|initialValues|initialState|defaults/i.test(win))) continue;
            const line = c.slice(0, m.index).split('\n').length;
            hits.push({ where: `${f}:${line}`, kind, strong: named || CONSENT_WORDS.test(c.slice(m.index - 120, m.index + 120)) || kind === 'paid add-on' });
          }
        }
      }
      const SQL_DEF = /(marketing|newsletter|promo|sms|email)_?\w*(opt_?in|consent|subscribed|emails?)\s+boolean\s+(not\s+null\s+)?default\s+true/i;
      for (const f of grepData(ev, SQL_DEF)) hits.push({ where: at(ev, f, SQL_DEF), kind: 'marketing consent column that defaults to yes', strong: true });
      if (!hits.length) return { status: 'pass', detail: 'No pre-ticked marketing, SMS or paid add-on checkbox found.' };
      const strong = hits.filter((h) => h.strong);
      const kinds = [...new Set(hits.map((h) => h.kind))];
      return { status: strong.length ? 'fail' : 'warn', detail: `${hits.length} checkbox or setting(s) start as yes: ${kinds.join(', ')}. A pre-ticked box is not consent under GDPR, PECR or the TCPA, and pre-ticked paid extras must be refunded in the EU and UK.`, fix: `Set these to start unticked (false): ${list(hits.map((h) => h.where), 4)}.`, evidence: hits.slice(0, 6).map((h) => `${h.kind} at ${h.where}`) };
    },
  },
  {
    id: 'law-signup-clickwrap',
    area: 'Contracts',
    title: 'Sign-up shows "By signing up you agree to the Terms" with a link',
    fix: 'Directly above or below the sign-up and checkout buttons, add "By creating an account, you agree to our Terms of Service and Privacy Policy" with both linked, or an unticked "I agree" checkbox. Store the time and the terms version each user accepted.',
    rules: [{ region: 'US', law: 'Contract formation online (Berman v. Freedom Financial Network, 9th Cir. 2022; Nguyen v. Barnes & Noble, 9th Cir. 2014)', cite: '30 F.4th 849; 763 F.3d 1171' }],
    run: (ev) => {
      const acc = accounts(ev);
      if (!acc.length) return { status: 'pass', detail: 'No sign-up code found.' };
      const ASSENT = /by (signing up|creating (an|your) account|clicking|continuing|registering|tapping|joining|signing in|proceeding|subscribing|using)[^.<\n]{0,120}(agree|accept|consent)|I (have read and )?(agree|accept)[^.<\n]{0,60}(terms|conditions)|agree to (the|our) (terms|conditions)|accept (the|our) (terms|conditions)|acceptTerms|agreeToTerms|termsAccepted|accepted_?terms|terms_?accepted|agreedToTerms|terms_?of_?service\s*:\s*['"]required/i;
      const assent = [...grep(ev, ASSENT), ...grepData(ev, ASSENT)];
      if (assent.length) {
        const linked = assent.filter((f) => /terms/i.test(ev.read(f).replace(ASSENT, '')) || /href|Link|onPress|openURL|url/i.test(ev.read(f)));
        return linked.length ? { status: 'pass', detail: `Terms agreement wording found next to sign-up (${names(assent)}).`, evidence: where(ev, assent, ASSENT) }
          : { status: 'warn', detail: `Terms agreement wording found in ${names(assent)}, but no link to the terms next to it.`, fix: `Link the words "Terms of Service" in ${names(assent)} to the terms page.`, evidence: where(ev, assent, ASSENT) };
      }
      const HOSTED = /<SignUp\b|SignUpButton|<SignIn\b|loginWithRedirect|webAuth\.authorize|<Auth\b[^>]*supabaseClient/;
      const hosted = grep(ev, HOSTED);
      if (hosted.length) return { status: 'manual', detail: `Sign-up uses a hosted screen (${names(hosted)}), so the agreement wording is set in the provider, not in this code.`, fix: 'Turn on the provider\'s legal consent setting (in Clerk: "Require express consent to legal documents"; in Auth0: the terms text on the sign-up prompt) and link your Terms of Service and Privacy Policy.', evidence: where(ev, hosted, HOSTED) };
      return { status: 'fail', detail: `People can create an account (${names(acc)}), but no "you agree to the Terms" wording or checkbox was found. Without it, US courts often refuse to enforce the terms, including arbitration and class-action waivers.`, fix: 'Next to the sign-up button, add "By creating an account, you agree to our Terms of Service and Privacy Policy" with both linked, and store the time and terms version each user accepted.', evidence: where(ev, acc, ACCOUNTS) };
    },
  },

  // ---------- AI ----------
  {
    id: 'law-ai-chat-disclosure',
    area: 'AI',
    title: 'AI chat tells people they are talking to AI',
    fix: 'Show "You are chatting with an AI assistant" in the chat window before or with the first message, and in the assistant\'s name or avatar.',
    rules: [{ region: 'US-CA', law: 'California Bot Disclosure Law (SB 1001)', cite: 'Bus. & Prof. Code 17940-17943' }, { region: 'US', law: 'Utah Artificial Intelligence Policy Act; Maine; Texas TRAIGA', cite: 'Utah Code 13-75-103; 10 M.R.S. 1500-RR; Tex. Bus. & Com. Code ch. 551' }, AIACT('Art. 50(1) (from 2 August 2026)')],
    run: (ev) => {
      if (!usesLlm(ev)) return { status: 'pass', detail: 'No AI model calls found.' };
      const CHAT = /useChat\(|role\s*:\s*['"](user|assistant)['"]|messages\.map\(|<(Chat|Message|ChatInput|Conversation)\w*\b|GiftedChat/;
      const chat = grep(ev, CHAT).filter((f) => /chat|assistant|bot|conversation|companion|tutor|coach|support|message/i.test(f) || /useChat\(|GiftedChat/.test(ev.code(f)));
      if (!chat.length) return { status: 'pass', detail: 'The app calls an AI model, but no chat interface was found.' };
      const d = disclosureFiles(ev);
      if (d.length) return { status: 'pass', detail: `AI chat found, with AI disclosure wording in ${names(d)}.` };
      return { status: 'warn', detail: `The app has an AI chat (${names(chat)}), but no wording tells people they are talking to AI. The EU AI Act requires it from 2 August 2026, and California requires it for bots that sell or persuade.`, fix: `Add "You are chatting with an AI assistant" to the chat screen in ${names(chat, 2)}, visible before the first reply.`, evidence: where(ev, chat, CHAT) };
    },
  },
  {
    id: 'law-companion-chatbot',
    area: 'AI',
    title: 'Companion chatbots disclose AI and handle self-harm',
    fix: 'For a companion or character chatbot: say clearly that it is AI (and remind minors every 3 hours), detect suicide and self-harm talk and point to crisis services such as 988, block sexual content for minors, and publish the crisis protocol.',
    rules: [{ region: 'US-CA', law: 'California Companion Chatbots law (SB 243)', cite: 'Bus. & Prof. Code 22601 et seq.' }, AIACT('Art. 50(1)')],
    run: (ev) => {
      if (!usesLlm(ev)) return { status: 'pass', detail: 'No AI model calls found.' };
      const PERSONA = /\b(companion|girlfriend|boyfriend|best friend|virtual (friend|partner)|role-?play|stay in character|in character|your persona|emotional support|AI friend)\b/i;
      const persona = grep(ev, PERSONA).filter((f) => LLM_CODE.test(ev.code(f)) || /prompt|persona|character/i.test(f + ev.code(f)));
      if (!persona.length) return { status: 'pass', detail: 'The app calls an AI model, but no companion or character persona was found.' };
      const CRISIS = /suicid|self[- ]harm|\b988\b|crisis (text )?line|hotline|samaritans|lifeline/i;
      const crisis = grep(ev, CRISIS);
      const disclosed = disclosureFiles(ev);
      const missing = [!disclosed.length && 'a notice that the companion is AI', !crisis.length && 'suicide and self-harm detection with a referral to crisis services'].filter(Boolean);
      if (!missing.length) return { status: 'manual', detail: `Companion chatbot found (${names(persona)}), with AI disclosure and crisis wording.`, fix: 'Confirm minors get a reminder every 3 hours that the companion is AI, sexual content is blocked for minors, and the crisis protocol is published.', evidence: where(ev, persona, PERSONA) };
      return { status: 'warn', detail: `The app runs a companion or character chatbot (${names(persona)}) with no ${missing.join(' and no ')}. California has required both since 1 January 2026, and users can sue for $1,000 per violation.`, fix: `Add ${missing.join(' and ')}. Publish the crisis protocol on your site.`, evidence: where(ev, persona, PERSONA) };
    },
  },
  {
    id: 'law-ai-content-labels',
    area: 'AI',
    title: 'AI-generated images, audio and video are labelled',
    fix: 'Label AI-generated media where it is shown ("Made with AI") and keep the provider\'s C2PA content credentials or watermark in the file. For voice cloning or face swaps, get written consent from the person whose voice or face is used.',
    rules: [AIACT('Art. 50(2), 50(4)'), { region: 'US-CA', law: 'California AI Transparency Act (SB 942, AB 853)', cite: 'Bus. & Prof. Code 22757 et seq.' }, { region: 'US-CA', law: 'Right of publicity', cite: 'Civ. Code 3344' }, { region: 'US', law: 'Tennessee ELVIS Act; TAKE IT DOWN Act', cite: 'Tenn. Code 47-25-1101; Pub. L. 119-12' }],
    run: (ev) => {
      const GEN = /images\.(generate|edit)\(|dall-?e|gpt-image|stability\.ai|stable-diffusion|black-forest-labs|flux-(pro|dev|schnell)|fal-ai\/|textToSpeech|text_to_speech|audio\.speech\.create|elevenlabs|runwayml|lumalabs|videos?\.generate|generateImage\(|experimental_generateImage|imagen/i;
      const CLONE = /voices\.add|voice[_-]?clon|cloneVoice|face[_-]?swap|faceswap|inswapper|roop|deepfake/i;
      const gen = grep(ev, GEN);
      const clone = grep(ev, CLONE);
      if (!gen.length && !clone.length) return { status: 'pass', detail: 'No AI image, audio or video generation found.' };
      const LABEL = /c2pa|content credentials|watermark|ai[- ]generated|generated (by|with) ai|made with ai|created with ai|synthid/i;
      const label = [...grep(ev, LABEL), ...grepUi(ev, LABEL)];
      if (clone.length) return { status: 'warn', detail: `The app clones voices or swaps faces (${names(clone)}). Using a real person's voice or likeness without consent can be sued on in California and Tennessee, and intimate deepfakes must be removed within 48 hours of a report.`, fix: `Before a voice or face is used in ${names(clone)}, get the person's written consent and verify it is them; label the output as AI-generated; add a report-and-remove process for deepfakes.`, evidence: where(ev, clone, CLONE) };
      if (label.length) return { status: 'pass', detail: `The app generates media (${names(gen)}), and labelling or content credential code was found (${names(label)}).` };
      return { status: 'warn', detail: `The app generates images, audio or video with AI (${names(gen)}), but nothing labels the output as AI-generated. From 2 August 2026 the EU AI Act requires machine-readable marking, and visible labels for deepfakes.`, fix: `Show a "Made with AI" label next to media generated in ${names(gen)}, and keep the provider's C2PA metadata or watermark when saving the file.`, evidence: where(ev, gen, GEN) };
    },
  },
  {
    id: 'law-ai-vendor-disclosure',
    area: 'AI',
    title: 'The privacy policy says personal data goes to an AI service',
    fix: 'In the privacy policy, name each AI provider, say what user data it receives (chat text, files, images), why, where it is processed, and whether the provider may train on it. Turn off training on your data in the provider\'s settings.',
    rules: [GDPR('Art. 13(1)(e)-(f), 28'), UKGDPR('Art. 13(1)(e)-(f), 28'), CCPA('Civ. Code 1798.100(a)')],
    run: (ev) => {
      if (!usesLlm(ev)) return { status: 'pass', detail: 'No AI model calls found.' };
      const aiDeps = deps(ev, LLM_DEPS);
      const t = ev.privacyPolicy?.text;
      if (!t) return { status: 'manual', detail: `The app sends data to an AI service (${list(aiDeps.length ? aiDeps : ['found in code'])}), but the scan had no privacy policy text to compare.`, fix: 'Confirm the privacy policy names each AI provider and what user data it receives.' };
      if (/artificial intelligence|\bAI\b|machine learning|language model|\bLLM\b|OpenAI|Anthropic|Gemini|Mistral|Groq/.test(t)) return { status: 'pass', detail: 'The app uses an AI service, and the privacy policy mentions AI processing.' };
      return { status: 'warn', detail: `The app sends data to an AI service (${list(aiDeps.length ? aiDeps : ['found in code'])}), but the privacy policy never mentions AI or an AI provider.`, fix: 'Add a section to the privacy policy naming each AI provider, what user data it receives, why, where it is processed, and whether it may be used for training.', evidence: where(ev, llmFiles(ev), LLM_CODE) };
    },
  },
  {
    id: 'law-automated-decisions',
    area: 'AI',
    title: 'Automated decisions about people have notice and a human review',
    fix: 'If AI or a score decides who is approved, hired, banned or priced, tell people before the decision, explain the main factors, let them ask for a human to review it, and keep records. For hiring in New York City, run a yearly bias audit and publish it.',
    rules: [GDPR('Art. 22, 13(2)(f)'), UKGDPR('Art. 22A-22D'), CCPA('11 CCR 7200-7222 (automated decision-making technology)'), { region: 'US', law: 'Colorado AI Act; NYC Local Law 144; Illinois Human Rights Act', cite: 'Colo. Rev. Stat. 6-1-1701; N.Y.C. Admin. Code 20-870; 775 ILCS 5/2-102(L)' }],
    run: (ev) => {
      if (!usesLlm(ev) && !grep(ev, /risk_?score|fraud_?score|credit_?score/i).length) return { status: 'pass', detail: 'No AI model calls or scoring code found.' };
      const DECIDE = /\b(approve[ds]?|reject(ed|ion)?|eligib\w*|underwrit\w*|credit_?(score|worth\w*|limit)|loan|tenant|rental_?application|applicants?|candidates?|resumes?|hiring|screening|insurance_?(quote|premium)|fraud_?score|risk_?score|ban(User)?|suspend(User|Account)?)\b/i;
      const hits = grep(ev, DECIDE).filter((f) => LLM_CODE.test(ev.code(f)) || /score|model|predict/i.test(ev.code(f).match(DECIDE)?.[0] ?? ''));
      if (!hits.length) return { status: 'pass', detail: 'AI is used, but not in code that approves, rejects, screens or bans people.' };
      const hiring = hits.filter((f) => /applicant|candidate|resume|hiring|screening/i.test(ev.code(f)));
      return { status: 'manual', detail: `AI or a score appears in code that makes decisions about people (${names(hits)})${hiring.length ? `, including hiring (${names(hiring)})` : ''}.`, fix: `Confirm a person reviews these decisions before they take effect, or that people are told, can contest them and can ask for human review.${hiring.length ? ' For hiring, NYC requires a yearly independent bias audit and notice to candidates, and Illinois bars AI that discriminates.' : ''}`, evidence: where(ev, hits, DECIDE) };
    },
  },

  // ---------- children ----------
  {
    id: 'law-kids-ads',
    area: 'Children',
    title: 'Apps for children or students carry no ad or tracking SDKs',
    fix: 'In an app for children or schools, remove ad and tracking SDKs (or use only ones approved for kids and turn off personalised ads), collect only what the app needs, and get verifiable parental consent before collecting personal data from under-13s.',
    rules: [{ region: 'US', law: 'COPPA', cite: '15 U.S.C. 6501-6506; 16 CFR 312 (amended 2025)' }, { region: 'US-CA', law: 'Student Online Personal Information Protection Act; CCPA (under 16)', cite: 'Bus. & Prof. Code 22584; Civ. Code 1798.120(c)' }, { region: 'UK', law: 'Age Appropriate Design Code (Children\'s Code)', cite: 'Data Protection Act 2018 s. 123' }, GDPR('Art. 8')],
    run: (ev) => {
      const CHILD = /\b(for kids|kids'? (app|games?|learning)|children'?s (app|games?|stories|learning)|toddlers?|preschool(ers)?|kindergarten|nursery rhymes?|ages? [2-9] ?(-|to|–) ?1[0-2]|grades? (k|[1-5])\b|elementary school|bedtime stor(y|ies)|for children)\b/i;
      const SCHOOL = /\b(classroom|teacher dashboard|K-12|school district|homework|students?)\b/i;
      const name = `${ev.appName ?? ''} ${ev.expo?.description ?? ''}`;
      const child = grepUi(ev, CHILD);
      const school = grepUi(ev, SCHOOL);
      const isChild = CHILD.test(name) || child.length >= 2;
      const isSchool = school.length >= 3 && grepUi(ev, /classroom|teacher|K-12|school/i).length >= 2;
      if (!isChild && !isSchool) return { status: 'pass', detail: 'No sign that the app is aimed at children or schools.' };
      const ads = [...trackers(ev), ...deps(ev, /^(react-ga4?|@next\/third-parties|react-facebook-pixel|@segment\/[\w-]+|posthog-js|mixpanel-browser|@amplitude\/[\w-]+)$/)];
      const kind = isChild ? 'children' : 'students';
      const sig = isChild ? (CHILD.test(name) ? [`app name or description: "${name.trim()}"`] : where(ev, child, CHILD)) : where(ev, school, SCHOOL);
      if (ads.length) return { status: 'warn', detail: `The app looks aimed at ${kind}, and it includes ad or tracking SDKs: ${list(ads)}. Sending children's data to ad networks without verifiable parental consent is the most common COPPA case.`, fix: `Remove ${list(ads)} from the ${kind} experience, or use an SDK approved for kids with personalised ads off, and get verifiable parental consent before collecting data from under-13s.`, evidence: sig };
      if (accounts(ev).length) return { status: 'manual', detail: `The app looks aimed at ${kind} and lets people create accounts.`, fix: `Confirm you get verifiable parental consent before collecting personal data from children under 13 (COPPA), and apply the UK Children's Code's high-privacy defaults.${isSchool ? ' For schools, sign a data agreement with each school and never use student data for ads.' : ''}`, evidence: sig };
      return { status: 'pass', detail: `The app looks aimed at ${kind}, but has no ad or tracking SDK and no accounts.`, evidence: sig };
    },
  },
  {
    id: 'law-neutral-age-screen',
    area: 'Children',
    title: 'Age check asks for a birth date neutrally',
    fix: 'Ask for the full date of birth with no default year and no hint of the minimum age, and remember a failed attempt so the person cannot simply go back and change it. A checkbox saying "I am over 13" is not a neutral age screen.',
    rules: [{ region: 'US', law: 'COPPA (mixed-audience age screen)', cite: '16 CFR 312.2; FTC COPPA FAQ H.3' }, { region: 'UK', law: 'Age Appropriate Design Code (Children\'s Code)', cite: 'Standard 3 (age-appropriate application)' }],
    run: (ev) => {
      const BOX = /I('m| am) (at least |over |older than )?(1[3-8]|21)\b|I confirm (that )?I('m| am) (at least |over )?(1[3-8]|21)|(1[3-8]|21) (years old )?or older\??\s*$/im;
      const box = grepUi(ev, BOX).filter((f) => /checkbox|Checkbox|Switch|toggle|confirm|onPress|onClick|type=["']checkbox/i.test(ev.read(f)));
      const DEFAULT_YEAR = /useState\(\s*(19[5-9]\d|200[0-9])\s*\)|getFullYear\(\)\s*-\s*(1[8-9]|2\d)\b[^\n]*(default|initial|useState)|(default|initial)\w*\s*[:=]\s*(19[5-9]\d|200[0-9])\b/i;
      const dob = grep(ev, /date.?of.?birth|birth_?date|birthday|\bdob\b/i);
      const yearDefault = dob.filter((f) => DEFAULT_YEAR.test(ev.code(f)));
      if (!box.length && !dob.length) return { status: 'pass', detail: 'No age check found, so its design does not apply (see the "Minimum age" item).' };
      if (box.length) return { status: 'warn', detail: `The age check is a self-declaration such as "I am over 13" (${names(box)}). It tells children which answer to give, so the FTC does not treat it as a neutral age screen.`, fix: `Replace the checkbox in ${names(box)} with a date-of-birth field that has no default and no hint of the minimum age, and block retries after an under-age answer.`, evidence: where(ev, box, BOX) };
      if (yearDefault.length) return { status: 'warn', detail: `The birth date picker starts at an adult year (${names(yearDefault)}), which nudges children past the age check.`, fix: `Start the date picker in ${names(yearDefault)} empty, with no default year.`, evidence: where(ev, yearDefault, DEFAULT_YEAR) };
      return { status: 'pass', detail: `The age check asks for a date of birth (${names(dob)}) with no adult default.` };
    },
  },
  {
    id: 'law-age-signals',
    area: 'Children',
    title: 'The app reads the device\'s age range signal',
    fix: 'Request the age range from the operating system when the app starts (Apple\'s Declared Age Range API on iOS, the Play Age Signals API on Android) and treat users under 18 by the rules for minors: parental consent where required, no targeted ads, private-by-default profiles.',
    rules: [{ region: 'US-CA', law: 'California Digital Age Assurance Act (AB 1043, from 1 January 2027)', cite: 'Civ. Code 1798.500 et seq.' }, { region: 'US', law: 'Utah App Store Accountability Act; Texas App Store Accountability Act; social media minor laws (Texas SCOPE, Florida, New York SAFE for Kids)', cite: 'Utah Code 13-75; Tex. Bus. & Com. Code ch. 121, 509; Fla. Stat. 501.1736; N.Y. Gen. Bus. Law 1500-1508' }],
    run: (ev) => {
      if (!MOBILE(ev)) return { status: 'pass', detail: 'Not a mobile app, so app store age signals do not apply.' };
      const acc = accounts(ev);
      if (!acc.length) return { status: 'pass', detail: 'The mobile app has no accounts, so age signals matter less. Check again if you add sign-up.' };
      const SIGNAL = /DeclaredAgeRange|AgeRangeService|requestAgeRange|AgeSignals|ageSignals|age-signals|age-range/;
      const s = [...grep(ev, SIGNAL), ...deps(ev, /age-?(range|signal)/i)];
      if (s.length) return { status: 'pass', detail: `The app requests the device age signal (${names(s)}).` };
      const social = grep(ev, /\b(follow(ers|ing)?|direct message|feed|public profile|friends?)\b/i).filter((f) => /screen|page|feed|profile|chat/i.test(f));
      return { status: 'manual', detail: `The mobile app has accounts (${names(acc)}) but never requests the age range from Apple or Google.${social.length ? ` It also has social features (${names(social)}), which several states restrict for minors.` : ''}`, fix: 'From 1 January 2027 California requires apps to request the age signal and treat it as actual knowledge of age. Add Apple\'s Declared Age Range API and Google\'s Play Age Signals API at launch, and apply minor protections to users under 18.', evidence: where(ev, acc, ACCOUNTS, 3) };
    },
  },
  {
    id: 'law-adult-age-verification',
    area: 'Children',
    title: 'Adult content sits behind real age verification',
    fix: 'Put adult content behind an age assurance method regulators accept (ID document check, facial age estimation, credit card check, or a provider such as Yoti or VerifyMy). A "Yes, I am 18" button is not enough in the UK or in the US states with age verification laws.',
    rules: [{ region: 'UK', law: 'Online Safety Act 2023', cite: 's. 12, s. 81 (from 25 July 2025)' }, { region: 'US', law: 'State adult content age verification laws (about 20 states, e.g. Texas, Louisiana, Utah)', cite: 'Tex. Civ. Prac. & Rem. Code 129B; La. R.S. 9:2800.29; Utah Code 78B-3-1001' }],
    run: (ev) => {
      const ADULT = /\bnsfw\b|adults? only|explicit content|\bporn\w*|\bxxx\b|erotic|18\+ (only|content)|sexually explicit/i;
      const MOD = /report|flag|violat|prohibit|not allowed|reason|block|policy|guideline/i;
      const adult = uiFiles(ev).filter((f) => uiText(ev, f).split('\n').some((l) => ADULT.test(l) && !MOD.test(l)));
      const toggle = grep(ev, /show_?nsfw|showNsfw|nsfw_?enabled|allowNsfw|isAdult(Content)?\s*:/i);
      if (adult.length < 2 && !toggle.length) return { status: 'pass', detail: 'No sign of adult content.' };
      const AV = /yoti|verifymy|agechecked|persona|veriff|incode|age_?verif|ageVerif|age[- ]assurance|go\.cam|privately|k-id/i;
      const av = [...grep(ev, AV), ...deps(ev, AV)];
      const hits = [...new Set([...adult, ...toggle])];
      if (av.length) return { status: 'manual', detail: `Adult content signals found (${names(hits)}), with age verification code (${names(av)}).`, fix: 'Confirm the age check runs before any adult content is shown, including previews, and covers every UK and US-state visitor.', evidence: where(ev, hits, ADULT) };
      return { status: 'warn', detail: `The app appears to offer adult content (${names(hits)}), but no age verification provider or check was found.`, fix: 'Add age assurance (ID check, facial age estimation or a provider such as Yoti) before adult content is shown to UK users and visitors from US states with age verification laws.', evidence: where(ev, hits, ADULT) };
    },
  },

  // ---------- user content ----------
  {
    id: 'law-dmca-takedown',
    area: 'Content and copyright',
    title: 'User uploads have a copyright and takedown process',
    fix: 'Register a DMCA designated agent at dmca.copyright.gov ($6, renew every 3 years), name the agent and a takedown address in the terms, and set up a process to remove reported intimate images within 48 hours (TAKE IT DOWN Act).',
    rules: [{ region: 'US', law: 'DMCA safe harbor', cite: '17 U.S.C. 512(c)(2); 37 CFR 201.38' }, { region: 'US', law: 'TAKE IT DOWN Act (notice and removal from 19 May 2026)', cite: 'Pub. L. 119-12, s. 3' }],
    run: (ev) => {
      const UPLOAD = /type=["']file["']|launchImageLibraryAsync|launchCameraAsync|DocumentPicker|getDocumentAsync|storage\.from\([^)]*\)\s*\.upload|uploadBytes|putFile\(|PutObjectCommand|createPresignedPost|getSignedUrl|multer|formidable|busboy|UploadButton|UploadDropzone|useUploadThing|upload_preset|cloudinary/;
      const up = grep(ev, UPLOAD);
      if (!up.length) return { status: 'pass', detail: 'No user upload code found.' };
      const DMCA = /dmca|copyright agent|designated agent|copyright infringement|takedown/i;
      const terms = [...grepUi(ev, DMCA), ...(DMCA.test(ev.privacyPolicy?.text ?? '') ? ['privacy policy'] : []), ...(DMCA.test(ev.legalDocs?.terms?.text ?? '') ? [ev.legalDocs.terms.file] : [])];
      return { status: 'manual', detail: `People can upload files or images (${names(up)}).${terms.length ? ` Copyright or takedown wording found in ${names(terms)}.` : ' No DMCA or takedown wording found in the app.'}`, fix: `Have you registered a DMCA designated agent at dmca.copyright.gov, and is the registration less than 3 years old? Without it you lose the safe harbor for what users upload. Also confirm the terms name a takedown address${terms.length ? '' : ' (none found in the app)'} and that reported intimate images are removed within 48 hours.`, evidence: where(ev, up, UPLOAD) };
    },
  },
  {
    id: 'law-online-safety-duties',
    area: 'Content and copyright',
    title: 'User-to-user features have UK and EU platform records',
    fix: 'For a service where users share content with each other: write and keep an illegal content risk assessment and a children\'s access assessment (UK Online Safety Act), and send a statement of reasons to users whose content or account you restrict (EU Digital Services Act).',
    rules: [{ region: 'UK', law: 'Online Safety Act 2023', cite: 's. 9, 20-21, 23, 35' }, { region: 'EU', law: 'Digital Services Act', cite: 'Art. 16-17' }],
    run: (ev) => {
      const ugcFile = (f) => /screen|app\/|page|view|component|route|api/i.test(f) || /chat|message|comment|post(?!css|hog|gres)|review|feed|forum|inbox|conversation/i.test(f.split('/').pop());
      const UGC = /\b(comments?|posts?|messages?|threads?|replies|reviews?)\b[^\n]{0,60}\.(insert|create|add|push|set)\(|from\(\s*['"](comments|posts|messages|threads|replies|reviews)['"]\s*\)\s*\.\s*insert|collection\(\s*['"](comments|posts|messages|chats)['"]|sendMessage\(|createPost\(|addComment\(/i;
      const ugc = grep(ev, UGC).filter(ugcFile);
      if (!ugc.length) return { status: 'pass', detail: 'No user-to-user posting or messaging found.' };
      const REMOVE = /ban(User)?\(|suspend(User|Account)\(|removePost|hidePost|deletePost|takedown|moderat/i;
      const NOTIFY = /statement of reasons|notify\w*\(|sendEmail|sendMail|notification/i;
      const removal = grep(ev, REMOVE);
      const silent = removal.filter((f) => !NOTIFY.test(ev.code(f)));
      return { status: 'manual', detail: `Users can post or message each other (${names(ugc)}).${silent.length ? ` Content removal or bans in ${names(silent)} send the user no notice.` : ''}`, fix: `Confirm you have a written illegal content risk assessment and children's access assessment on file (required for UK users, with fines up to 10% of turnover), and that users get a statement of reasons when their content or account is restricted (EU).${silent.length ? ` Add a notice to the user in ${names(silent)}.` : ''}`, evidence: where(ev, ugc, UGC) };
    },
  },
  {
    id: 'law-delete-own-posts',
    area: 'Content and copyright',
    title: 'Users can delete what they posted',
    fix: 'Let users delete their own posts, comments and uploads, and tell them how. California requires this for users under 18, and GDPR gives everyone a right to erasure.',
    rules: [{ region: 'US-CA', law: 'California Privacy Rights for Minors in the Digital World ("eraser" law)', cite: 'Bus. & Prof. Code 22581' }, GDPR('Art. 17'), UKGDPR('Art. 17')],
    run: (ev) => {
      const CREATE = /from\(\s*['"](posts|comments|reviews|listings|messages|photos|stories)['"]\s*\)\s*\.\s*insert|collection\(\s*['"](posts|comments|reviews|listings|stories)['"]\s*\)\s*\.\s*add|\b(createPost|addComment|createComment|createReview|createListing|publishPost|submitPost)\s*\(|(post|comment|review|listing)s?\.create\(/i;
      const create = grep(ev, CREATE);
      if (!create.length) return { status: 'pass', detail: 'No code that publishes user posts or comments found.' };
      const DELETE = /from\(\s*['"](posts|comments|reviews|listings|messages|photos|stories)['"]\s*\)\s*\.\s*delete|\b(deletePost|deleteComment|removePost|removeComment|deleteReview|deleteListing|unpublish\w*)\s*\(|(post|comment|review|listing)s?\.(delete|destroy|remove)\(|\.doc\([^)]*\)\.delete\(|deleteDoc\(/i;
      const del = grep(ev, DELETE);
      if (del.length) return { status: 'pass', detail: `Users can publish content (${names(create)}) and delete it (${names(del)}).` };
      return { status: 'warn', detail: `Users can publish posts or comments (${names(create)}), but no code lets them delete their own.`, fix: `Add a delete option to each post, comment and upload created in ${names(create)}, and say in the help or terms how to use it.`, evidence: where(ev, create, CREATE) };
    },
  },
  {
    id: 'law-reviews',
    area: 'Content and copyright',
    title: 'Reviews are not filtered and testimonials are real',
    fix: 'Ask every customer for a review, not only happy ones, and publish negative reviews on the same terms. Use only testimonials from real customers, with their permission, and disclose any payment or freebie.',
    rules: [{ region: 'US', law: 'FTC Consumer Review Rule', cite: '16 CFR 465.2, 465.7' }, FTC5, { region: 'UK', law: 'Digital Markets, Competition and Consumers Act 2024', cite: 'Sch. 20 paras 13-14' }, { region: 'EU', law: 'Unfair Commercial Practices Directive', cite: 'Art. 7(6); Annex I 23b-23c' }],
    run: (ev) => {
      const GATE = /(rating|stars?|score|nps)\s*(>=|>)\s*[3-9][\s\S]{0,300}?(requestReview|StoreReview|InAppReview|reviewUrl|review_url|leave a review|writeReview|openStoreReview|requestReviewAsync|trustpilot|g\.page|google\.com\/maps[^'"`]*review)/i;
      const TESTIMONIALS = /(testimonials|reviews|quotes)\s*(:\s*[\w[\]<>]+\s*)?=\s*\[\s*\{[\s\S]{0,400}?\b(rating|stars|quote|avatar)\s*:/i;
      const gate = grep(ev, GATE);
      const fake = grep(ev, TESTIMONIALS);
      if (gate.length) return { status: 'warn', detail: `The app asks for a public review only after a high rating (${names(gate)}). Sending only happy customers to review sites misrepresents the overall rating.`, fix: `In ${names(gate)}, offer the review link to every customer, whatever rating they give.`, evidence: where(ev, gate, GATE) };
      if (fake.length) return { status: 'manual', detail: `Testimonials or reviews are written into the code (${names(fake)}).`, fix: 'Confirm each testimonial is from a real customer, used with permission, reflects their actual experience, and discloses any payment or free product. The FTC fines up to $53,088 per fake review.', evidence: where(ev, fake, TESTIMONIALS) };
      return { status: 'pass', detail: 'No review filtering or hard-coded testimonials found.' };
    },
  },
  {
    id: 'law-fake-urgency',
    area: 'Subscriptions and checkout',
    title: 'Stock counts, viewer counts and timers are real',
    fix: 'Show stock levels, "people viewing" counts and countdowns only from real data, and end an offer when the timer says it ends.',
    rules: [FTC5, { region: 'EU', law: 'Unfair Commercial Practices Directive', cite: 'Annex I point 7' }, { region: 'UK', law: 'Digital Markets, Competition and Consumers Act 2024', cite: 'Sch. 20 para 7' }],
    run: (ev) => {
      const URG = /viewers?|watching|people (are )?(viewing|looking)|in stock|left in stock|only \d+ left|stock_?left|itemsLeft|sold in the last|bought in the last|recently (bought|purchased)|someone in/i;
      const hits = [];
      for (const f of src(ev)) {
        const c = ev.code(f);
        for (const m of c.matchAll(/Math\.random\(\)/g)) {
          const win = c.slice(Math.max(0, m.index - 200), m.index + 200);
          if (URG.test(win)) { hits.push(`${f}:${c.slice(0, m.index).split('\n').length}`); break; }
        }
      }
      const TIMER = /(offer|sale|deal|discount|price) (ends|expires) in|hurry|ends in\s*\{/i;
      const timers = grep(ev, TIMER).filter((f) => /Date\.now\(\)\s*\+|useState\(\s*\d+\s*\*\s*60/.test(ev.code(f)) && !/new Date\(\s*['"]\d{4}-/.test(ev.code(f)));
      const apps = deps(ev, /hurrify|fomo|countdown-urgency|fake-?(sales|notification)/i);
      if (!hits.length && !timers.length && !apps.length) return { status: 'pass', detail: 'No made-up stock counts, viewer counts or restarting timers found.' };
      const ev2 = [...hits, ...where(ev, timers, TIMER), ...apps];
      return { status: 'warn', detail: `${hits.length ? 'Stock or viewer counts come from Math.random(). ' : ''}${timers.length ? 'A countdown starts from the moment the page loads, so it restarts for each visitor. ' : ''}${apps.length ? `Urgency app installed: ${list(apps)}.` : ''}`.trim(), fix: 'Replace random counts with real stock or traffic data, and tie each countdown to the actual end date of the offer.', evidence: ev2.slice(0, 6) };
    },
  },
  {
    id: 'law-gift-card-expiry',
    area: 'Subscriptions and checkout',
    title: 'Gift cards do not expire too soon or lose value to fees',
    fix: 'Make gift cards valid for at least 5 years from purchase (no expiry at all in California and several other states), and charge no dormancy or inactivity fees in the first year.',
    rules: [{ region: 'US', law: 'Credit CARD Act (gift cards)', cite: '15 U.S.C. 1693l-1; 12 CFR 1005.20' }, { region: 'US-CA', law: 'California gift certificate law', cite: 'Civ. Code 1749.5' }],
    run: (ev) => {
      const gc = grep(ev, /gift_?card|giftCard|gift card/i);
      if (!gc.length) return { status: 'pass', detail: 'No gift card code found.' };
      const EXP = /expir\w*|valid (for|until)|dormancy|inactivity fee|expires_?at|expiresAt|expiry/i;
      const ex = gc.filter((f) => EXP.test(ev.code(f)));
      if (!ex.length) return { status: 'pass', detail: `Gift cards found (${names(gc)}), with no expiry or dormancy fee.` };
      return { status: 'warn', detail: `Gift card code sets an expiry or fee (${names(ex)}). Federal law requires at least 5 years, and California bans expiry dates on most gift cards.`, fix: `In ${names(ex)}, remove the expiry (or set it to at least 5 years outside California) and drop any inactivity fee.`, evidence: where(ev, ex, EXP) };
    },
  },

  // ---------- licences ----------
  {
    id: 'law-copyleft-licenses',
    area: 'Content and copyright',
    title: 'No GPL, AGPL or SSPL code in a closed app',
    fix: 'Replace each strong copyleft package with a permissively licensed one (MIT, BSD, Apache-2.0), move it to devDependencies if only build tools use it, or release your own code under a compatible licence.',
    rules: [{ region: 'US', law: 'Copyright Act (licence conditions)', cite: '17 U.S.C. 501; GPL-3.0 s. 4-6; AGPL-3.0 s. 13' }],
    run: (ev) => {
      const own = String(pkg(ev).license ?? '');
      if (/GPL|SSPL/i.test(own)) return { status: 'pass', detail: `The project is itself licensed ${own}, so copyleft dependencies fit.` };
      const lock = ev.lock ?? [];
      if (!lock.length) {
        if (prodDeps(ev).length) return { status: 'manual', detail: 'The project has npm dependencies but no lockfile, so the scan could not read their licences.', fix: 'Run "npx license-checker --production --summary" and look for GPL, AGPL, SSPL and LGPL.' };
        if (ev.files.some((f) => /pubspec\.yaml$|build\.gradle(\.kts)?$/.test(f))) return { status: 'manual', detail: 'The project uses Flutter or Gradle packages but has no lockfile the scan can read, so it could not list their licences.', fix: 'List licences with "flutter pub deps" plus a licence tool, or the Gradle license plugin, and look for GPL, AGPL and SSPL.' };
        return { status: 'pass', detail: 'No third-party packages to check.' };
      }
      // Lockfiles outside npm (and yarn or pnpm projects that are not installed) record no licences.
      const unread = [...new Set(lock.filter((p) => !p.dev).map((p) => p.ecosystem ?? 'npm'))].filter((eco) => { const all = lock.filter((p) => !p.dev && (p.ecosystem ?? 'npm') === eco); return all.filter((p) => !p.license).length > all.length / 2; });
      const shipped = lock.filter((p) => !p.dev && p.license && !/\bOR\b/i.test(p.license) && !/exception/i.test(p.license));
      const strong = shipped.filter((p) => /\b(AGPL|SSPL)|Commons Clause|BUSL|Elastic-2/i.test(p.license));
      const gpl = shipped.filter((p) => /(^|[^L])GPL/i.test(p.license) && !strong.includes(p));
      const lgpl = MOBILE(ev) ? shipped.filter((p) => /LGPL/i.test(p.license)) : [];
      const fmt = (p) => `${p.name}@${p.version} (${p.license})`;
      if (strong.length) return { status: 'fail', detail: `${strong.length} shipped package(s) carry a licence that requires releasing your source or bars running it as a service: ${list(strong.map(fmt), 4)}.`, fix: `Replace ${list(strong.map((p) => p.name), 4)} with permissively licensed packages, or move them to devDependencies if only tooling uses them. AGPL applies even when users only reach the code over a network.`, evidence: strong.slice(0, 8).map(fmt) };
      if (gpl.length || lgpl.length) return { status: 'warn', detail: `${gpl.length + lgpl.length} shipped package(s) are GPL or LGPL: ${list([...gpl, ...lgpl].map(fmt), 4)}. Code that ships to phones or browsers is distributed, which triggers the GPL's source release terms.`, fix: `Replace ${list([...gpl, ...lgpl].map((p) => p.name), 4)} with permissively licensed packages, or confirm they run only on your server (GPL, not AGPL) and are never sent to users.`, evidence: [...gpl, ...lgpl].slice(0, 8).map(fmt) };
      const TOOL = { npm: '"npx license-checker --production --summary" after installing', Pub: '"flutter pub deps" with a licence tool such as flutter_oss_licenses', CocoaPods: 'LicensePlist', RubyGems: '"bundle exec license_finder"', PyPI: '"pip-licenses"' };
      if (unread.length) return { status: 'manual', detail: `${shipped.length ? `None of the ${shipped.length} shipped packages with a recorded licence is GPL, AGPL or SSPL, but the` : 'The'} ${list(unread)} lockfile records no licences, so the scan could not check ${lock.filter((p) => !p.dev && unread.includes(p.ecosystem ?? 'npm')).length} package(s).`, fix: `List their licences with ${list(unread.map((e) => TOOL[e] ?? 'a licence tool'))}, and look for GPL, AGPL and SSPL.` };
      return { status: 'pass', detail: `None of the ${shipped.length} shipped packages with a recorded licence is GPL, AGPL or SSPL.` };
    },
  },
  {
    id: 'law-oss-notices',
    area: 'Content and copyright',
    title: 'The app includes open-source licence notices',
    fix: 'Add an "Open-source licences" screen in settings (react-native-oss-license, LicensePlist on iOS, the oss-licenses plugin on Android) listing each package\'s copyright and licence text.',
    rules: [{ region: 'US', law: 'Copyright Act (licence conditions)', cite: '17 U.S.C. 501; MIT and BSD notice clause; Apache-2.0 s. 4' }],
    run: (ev) => {
      if (!MOBILE(ev)) return { status: 'pass', detail: 'Not a mobile app. Web bundlers usually keep licence comments in the shipped files.' };
      const n = (ev.lock ?? []).filter((p) => !p.dev).length;
      if (!n) return { status: 'pass', detail: 'No third-party packages recorded in a lockfile.' };
      const NOTICE = /acknowledg(e)?ments|open[- ]source licen[cs]es|third[- ]party (notices|licen[cs]es|software)|OssLicenses|oss-licenses|licenses\.json|react-native-oss-license|license-checker|LicensePlist|aboutlibraries/i;
      const notes = [...grep(ev, NOTICE), ...grepData(ev, NOTICE), ...ev.files.filter((f) => /(^|\/)(THIRD[_-]PARTY|NOTICES?|LICENSES|licenses|acknowledgements)[\w.-]*$/i.test(f))];
      if (notes.length) return { status: 'pass', detail: `Licence notices found (${names(notes)}).` };
      return { status: 'warn', detail: `The app ships ${n} open-source packages but has no licence notices screen or file. MIT, BSD and Apache licences require their notice in every copy.`, fix: 'Generate the notices with react-native-oss-license or license-checker and show them on an "Open-source licences" screen in settings.' };
    },
  },
  {
    id: 'law-font-licenses',
    area: 'Content and copyright',
    title: 'Commercial fonts bundled in the app are licensed for it',
    fix: 'Check each commercial font\'s licence covers app or web embedding for your number of users, or switch to an open font (Google Fonts, SIL Open Font License). Apple\'s SF Pro may be used only in apps for Apple platforms.',
    rules: [{ region: 'US', law: 'Copyright Act', cite: '17 U.S.C. 106, 504' }, { region: 'UK', law: 'Copyright, Designs and Patents Act 1988', cite: 's. 16' }, { region: 'EU', law: 'InfoSoc Directive', cite: 'Directive 2001/29/EC' }],
    run: (ev) => {
      const FONT = /['"`][^'"`\n]*(Helvetica ?Neue|HelveticaNeue|Gotham|Proxima ?Nova|ProximaNova|Futura|Avenir|Circular(Std)?|SF-?Pro|SFPro|Brandon ?Grotesque|Graphik|GT-?(Walsheim|America|Eesti)|Neue ?Haas|Akzidenz|Gilroy|Sofia ?Pro|Museo ?Sans|Founders ?Grotesk|Freight ?(Text|Sans|Display))[^'"`\n]*\.(otf|ttf|woff2?)['"`]/i;
      const hits = [...grep(ev, FONT), ...grepData(ev, FONT)];
      if (!hits.length) return { status: 'pass', detail: 'No bundled commercial font files found.' };
      return { status: 'manual', detail: `The app bundles commercial font files (${names(hits)}).`, fix: 'Do you hold a licence for each of these fonts that covers app or web embedding for your audience size? Foundries audit apps and send invoices; switch to an open font if not.', evidence: where(ev, hits, FONT) };
    },
  },
  {
    id: 'law-scraping',
    area: 'Content and copyright',
    title: 'Scraped data is used with the site owner\'s permission',
    fix: 'Check the terms of each site you scrape, prefer an official API, do not scrape behind a login, and do not reuse copyrighted text or images (including as AI training data) without a licence.',
    rules: [{ region: 'US', law: 'Copyright Act; Computer Fraud and Abuse Act', cite: '17 U.S.C. 501; 18 U.S.C. 1030' }, GDPR('Art. 6, 14 (personal data from scraping)')],
    run: (ev) => {
      const LIBS = /^(crawlee|@crawlee\/[\w-]+|x-ray|crawler|node-crawler|@mendable\/firecrawl-js|firecrawl|apify-client|apify|scrapingbee|@browserbasehq\/sdk|puppeteer-extra-plugin-stealth|cheerio)$/;
      const prod = prodDeps(ev).filter((d) => LIBS.test(d));
      const files = grep(ev, /crawl|scrape|firecrawl|cheerio\.load|\.goto\(\s*[`'"]https?:/i).filter((f) => /fetch\(|axios|got\(|\.goto\(|crawl|scrape/i.test(ev.code(f)));
      if (!prod.length || !files.length) return { status: 'pass', detail: 'No web scraping code found.' };
      return { status: 'manual', detail: `The app scrapes other websites with ${list(prod)} (${names(files)}).`, fix: 'Do the sites you scrape allow it in their terms and robots.txt, and do you avoid logged-in pages, personal data and reusing copyrighted content or AI training without a licence?', evidence: where(ev, files, /crawl|scrape|firecrawl|cheerio\.load|\.goto\(/i) };
    },
  },

  // ---------- sensitive data ----------
  {
    id: 'law-biometric-consent',
    area: 'Sensitive data',
    title: 'Face and voice data is collected only with written consent',
    fix: 'Before scanning a face or voice: show what is collected, why and for how long, get a signed or ticked written release, publish a biometric retention and destruction policy (delete within 3 years at most), and never sell the data. Face ID or fingerprint unlock that stays on the device is not affected.',
    rules: [{ region: 'US', law: 'Illinois Biometric Information Privacy Act', cite: '740 ILCS 14/15, 14/20' }, { region: 'US', law: 'Texas and Washington biometric laws; Colorado biometric amendment', cite: 'Tex. Bus. & Com. Code 503.001; RCW 19.375.020; Colo. Rev. Stat. 6-1-1314' }, GDPR('Art. 9'), UKGDPR('Art. 9'), AIACT('Art. 5(1)(f), 50(3)')],
    run: (ev) => {
      const BIO_DEPS = /^(face-api\.js|@vladmandic\/face-api|@mediapipe\/(face_mesh|face_detection|tasks-vision)|@tensorflow-models\/(face-landmarks-detection|blazeface|face-detection)|@aws-sdk\/client-rekognition|@azure\/cognitiveservices-face|@azure-rest\/ai-vision-face|persona-react-native|react-native-persona|@persona\/[\w-]+|@veriff\/[\w-]+|@onfido\/[\w-]+|onfido-sdk-ui|@jumio\/[\w-]+|@sumsub\/[\w-]+|@idenfy\/[\w-]+|expo-face-detector|react-native-vision-camera-face-detector|@react-native-ml-kit\/face-detection|@picovoice\/eagle[\w-]*|@regulaforensics\/[\w-]+|hume)$/;
      const BIO_CODE = /IndexFacesCommand|SearchFacesByImage|CompareFacesCommand|DetectFacesCommand|indexFaces|compareFaces|identity\.verificationSessions|verificationSessions\.create|VNDetectFaceLandmarksRequest|FaceLandmarker|withFaceDescriptors?|faceDescriptor|voices\.add|voice[_-]?clon|speaker[_-]?(recognition|verification)|voiceprint|faceprint|face_?embedding/i;
      const EMOTION = /Attributes\s*:\s*\[[^\]]*['"](ALL|EMOTIONS)['"]|withFaceExpressions|emotion(Recognition|Detection)|detectEmotion|facial_?expression/i;
      const d = deps(ev, BIO_DEPS);
      const code = grep(ev, BIO_CODE);
      const emotion = grep(ev, EMOTION);
      if (!d.length && !code.length && !emotion.length) return { status: 'pass', detail: 'No face, voice or identity verification SDK found. On-device unlock (Face ID, fingerprint) does not count.' };
      const NOTICE = /biometric|face (data|scan|geometry|template)|facial (data|geometry|recognition)|voice ?print/i;
      const notice = grepUi(ev, NOTICE);
      const sig = [...d, ...where(ev, [...code, ...emotion], new RegExp(`${BIO_CODE.source}|${EMOTION.source}`, 'i'))];
      const emo = emotion.length ? ` Emotion recognition (${names(emotion)}) is banned in EU workplaces and schools and needs a notice everywhere else in the EU.` : '';
      if (notice.length) return { status: 'manual', detail: `The app processes face or voice data (${list(sig, 4)}), and biometric wording appears in ${names(notice)}.${emo}`, fix: 'Confirm each user gives a written release before the scan, a public biometric retention and destruction policy exists, and the data is deleted when its purpose ends (3 years at most). Illinois awards $1,000 to $5,000 per person.', evidence: sig.slice(0, 6) };
      return { status: 'warn', detail: `The app processes face or voice data (${list(sig, 4)}), but no biometric consent or notice wording was found.${emo}`, fix: 'Before the first scan, show a biometric notice and get a written release (an unticked "I agree" box with the notice), publish a retention and destruction policy, and delete the data within 3 years. Illinois awards $1,000 to $5,000 per person scanned without one.', evidence: sig.slice(0, 6) };
    },
  },
  {
    id: 'law-health-data',
    area: 'Sensitive data',
    title: 'Health data has its own consent and is not sent to ad platforms',
    fix: 'Get separate opt-in consent to collect and to share health data, publish a Consumer Health Data Privacy Policy linked from the home page, keep health data away from ad and analytics SDKs, and sign a business associate agreement with any AI or cloud vendor if you work for HIPAA-covered providers.',
    rules: [{ region: 'US', law: 'Washington My Health My Data Act; Nevada and Connecticut consumer health data laws', cite: 'RCW 19.373.020-.080; Nev. Rev. Stat. 603A.400 et seq.; Conn. Gen. Stat. 42-526a' }, { region: 'US', law: 'FTC Health Breach Notification Rule', cite: '16 CFR 318' }, { region: 'US', law: 'HIPAA (business associates)', cite: '45 CFR 164.502(e), 164.504(e)' }, GDPR('Art. 9'), UKGDPR('Art. 9')],
    run: (ev) => {
      const HEALTH_DEPS = /^(react-native-health|react-native-health-connect|@kingstinct\/react-native-healthkit|expo-health-connect|react-native-google-fit|@ovalmoney\/react-native-fitness|capacitor-health)$/;
      const TERMS = /\b(diagnos(is|es)|medications?|prescriptions?|symptoms?|pregnan(t|cy)|menstrua\w*|ovulation|fertility|blood_?pressure|blood_?glucose|glucose|heart_?rate|mental_?health|therapist|health_?condition|medical_?(history|records?|conditions?)|allerg(y|ies)|disabilit(y|ies)|reproductive|insulin|patients?)\b/gi;
      const termSet = new Map();
      for (const f of [...src(ev), ...dataFiles(ev).filter((x) => /\.(sql|json)$/i.test(x))]) {
        for (const m of (ev.sourceFiles.includes(f) ? ev.code(f) : ev.read(f)).matchAll(TERMS)) { const k = m[1].toLowerCase().replace(/_/g, '').replace(/s$/, ''); if (!termSet.has(k)) termSet.set(k, f); }
      }
      const sdk = [...deps(ev, HEALTH_DEPS), ...grep(ev, /HKHealthStore|HealthConnectClient|HKQuantityType/).map((f) => `${f} (health platform API)`)];
      if (!sdk.length && termSet.size < 3) return { status: 'pass', detail: 'No sign that the app handles health data.' };
      const sig = [...sdk, ...[...termSet].slice(0, 5).map(([k, f]) => `"${k}" in ${f}`)];
      const ads = trackers(ev);
      const ai = usesLlm(ev) ? ' The app also sends data to an AI service; if you work for HIPAA-covered providers, that vendor needs a business associate agreement.' : '';
      if (ads.length) return { status: 'warn', detail: `The app handles health data and includes ad or tracking SDKs (${list(ads)}). Sharing health data with them without authorisation is a breach under the FTC rule, and Washington lets anyone sue.${ai}`, fix: `Keep health screens and events out of ${list(ads)}, get separate opt-in consent before any sharing, and publish a Consumer Health Data Privacy Policy linked from the home page.`, evidence: sig.slice(0, 6) };
      return { status: 'manual', detail: `The app handles health data (${list(sig, 4)}).${ai}`, fix: 'Do you have separate opt-in consent to collect health data and to share it, and a Consumer Health Data Privacy Policy linked from the home page (Washington, Nevada, Connecticut)? Do not geofence clinics or similar places.', evidence: sig.slice(0, 6) };
    },
  },
  {
    id: 'law-sensitive-data-consent',
    area: 'Sensitive data',
    title: 'Sensitive personal data is collected only with opt-in consent',
    fix: 'Collect sensitive data (religion, ethnicity, sexual orientation, immigration status, precise location, government ID) only if the app needs it, behind an unticked consent box that says why, and offer California users a "Limit the Use of My Sensitive Personal Information" link if you use it beyond the service.',
    rules: [{ region: 'US', law: 'State privacy laws (sensitive data opt-in): Virginia, Colorado, Texas, Maryland and others', cite: 'Va. Code 59.1-578(A)(5); Colo. Rev. Stat. 6-1-1308(7); Tex. Bus. & Com. Code 541.101(b)(4); Md. Com. Law 14-4607' }, CCPA('Civ. Code 1798.121, 1798.135(a)(2)'), GDPR('Art. 9, 35'), UKGDPR('Art. 9, 35')],
    run: (ev) => {
      const KINDS = [
        { name: 'religion', re: /\breligio(n|us)(_?\w+)?\b|\bfaith\b(?=\s*[:=,)])/i },
        { name: 'ethnicity or race', re: /\b(ethnicity|ethnic_?origin|racial_?\w*)\b/i },
        { name: 'sexual orientation', re: /sexual_?orientation|sexualOrientation/i },
        { name: 'gender identity', re: /gender_?identity|genderIdentity/i },
        { name: 'citizenship or immigration status', re: /\b(citizenship(_?status)?|immigration_?status|immigrationStatus|visa_?status)\b/i },
        { name: 'union membership', re: /union_?member/i },
        { name: 'political views', re: /political_?(affiliation|views|party|opinion)|politicalAffiliation/i },
        { name: 'criminal record', re: /criminal_?(record|history)|criminalRecord/i },
        { name: 'government ID number', re: /passport_?(number|no)\b|passportNumber|drivers?_?licen[cs]e_?(number|no)|driversLicenseNumber|national_?id(_?number)?\b/i },
      ];
      const hits = found(ev, KINDS, [...src(ev), ...dataFiles(ev).filter((f) => /\.(sql|json)$/i.test(f))]);
      if (!hits.length) return { status: 'pass', detail: 'No fields for religion, ethnicity, sexual orientation, immigration status, criminal record or government ID found.' };
      const consent = hits.some((h) => h.files.some((f) => CONSENT.test(ev.read(f))));
      return { status: consent ? 'manual' : 'warn', detail: `The app stores sensitive data: ${hits.map((h) => h.name).join(', ')}.${consent ? ' Consent code appears in the same files.' : ' No consent code appears next to it.'}`, fix: `${consent ? 'Confirm the consent is opt-in, specific to this data, and recorded.' : 'Add an unticked consent box explaining why each sensitive field is needed, or remove fields the app does not need.'} EU and UK: name an Article 9 condition and do a DPIA. California: offer a "Limit the Use of My Sensitive Personal Information" link if you use it beyond the service.`, evidence: hits.map((h) => `${h.name} at ${h.where}`) };
    },
  },
  {
    id: 'law-location-data-sale',
    area: 'Sensitive data',
    title: 'Precise location is not passed to ad or location-data SDKs',
    fix: 'Do not give precise location to ad networks or location-data brokers. Remove location-data SDKs, turn off location sharing in ad SDK settings, and collect location only while the feature that needs it is in use.',
    rules: [{ region: 'US', law: 'Maryland Online Data Privacy Act (ban on selling sensitive data)', cite: 'Md. Com. Law 14-4607' }, CCPA('Civ. Code 1798.121'), FTC5, GDPR('Art. 6, 7'), UKGDPR('Art. 6, 7')],
    run: (ev) => {
      const LOC = /^(expo-location|react-native-geolocation-service|@react-native-community\/geolocation|react-native-background-geolocation|react-native-location|geolocator|location)$/;
      const loc = [...deps(ev, LOC), ...grep(ev, /navigator\.geolocation|CLLocationManager|FusedLocationProviderClient|getCurrentPositionAsync|watchPositionAsync/).slice(0, 2)];
      if (!loc.length) return { status: 'pass', detail: 'The app does not read the device location.' };
      const BROKER = /^(@foursquare\/[\w-]+|pilgrim-sdk|react-native-radar|radar-sdk-js|@cuebiq\/[\w-]+|xmode|@outlogic\/[\w-]+|huq-sdk|tamoco|gimbal|@inmarket\/[\w-]+|@safegraph\/[\w-]+|unacast)$/i;
      const brokers = deps(ev, BROKER);
      const ads = ev.providers.filter((p) => ['Google Mobile Ads', 'AppLovin', 'ironSource', 'Unity Ads', 'Chartboost', 'Vungle / Liftoff', 'Meta (Facebook) SDK', 'TikTok', 'Snap'].includes(p));
      const bg = ev.androidPermissions.includes('android.permission.ACCESS_BACKGROUND_LOCATION') || !!ev.iosStrings.NSLocationAlwaysAndWhenInUseUsageDescription;
      if (brokers.length) return { status: 'warn', detail: `The app reads location (${list(loc)}) and includes location-data SDKs (${list(brokers)})${bg ? ', with background location' : ''}. The FTC has banned companies from selling such data, and Maryland bans selling sensitive data outright.`, fix: `Remove ${list(brokers)} unless location data stays with you, and get opt-in consent that names each recipient before any location is shared.`, evidence: [...loc, ...brokers] };
      if (ads.length) return { status: 'manual', detail: `The app reads location (${list(loc)}) and includes ad SDKs (${list(ads)}), which collect location when the app has permission${bg ? ', including in the background' : ''}.`, fix: `Confirm ${list(ads)} do not receive precise location (turn it off in their settings), or get opt-in consent that names them. Selling precise location is banned in Maryland and needs opt-in consent in other states.`, evidence: [...loc, ...ads] };
      return { status: 'pass', detail: `The app reads location (${list(loc)}) but includes no ad or location-data SDK.` };
    },
  },
  {
    id: 'law-ssn-handling',
    area: 'Sensitive data',
    title: 'Social Security numbers are masked, encrypted and never in URLs',
    fix: 'Collect a Social Security number only if the law or a service needs it, encrypt it at rest, show only the last 4 digits, and never put it in a URL, log or email.',
    rules: [{ region: 'US-CA', law: 'California SSN confidentiality law', cite: 'Civ. Code 1798.85' }, { region: 'US', law: 'New York SSN protection law', cite: 'Gen. Bus. Law 399-ddd' }, CCPA('Civ. Code 1798.150 (data breach right to sue)')],
    run: (ev) => {
      const SSN = /\b(ssn|social_?security(_?number)?|socialSecurityNumber)\b/i;
      const hits = [...grep(ev, SSN), ...grepData(ev, SSN).filter((f) => /\.sql$/i.test(f))];
      if (!hits.length) return { status: 'pass', detail: 'No Social Security number fields found.' };
      const URL_SSN = /[?&]ssn=|\/\$\{[^}]*ssn[^}]*\}|searchParams\.(get|set)\(\s*['"]ssn/i;
      const inUrl = grep(ev, URL_SSN);
      if (inUrl.length) return { status: 'fail', detail: `A Social Security number is put in a URL in ${names(inUrl)}. URLs end up in logs, browser history and analytics.`, fix: `Send the number in a POST body over HTTPS in ${names(inUrl)}, never in the URL.`, evidence: where(ev, inUrl, URL_SSN) };
      const SAFE = /mask|last_?4|last4|lastFour|encrypt|pgp_sym_encrypt|pgsodium|vault|kms|hash/i;
      const safe = hits.filter((f) => SAFE.test(ev.read(f)));
      if (safe.length) return { status: 'manual', detail: `Social Security numbers are handled in ${names(hits)}, with masking or encryption code in ${names(safe)}.`, fix: 'Confirm the full number is encrypted at rest, shown only as the last 4 digits, and kept out of logs and emails.', evidence: where(ev, hits, SSN) };
      return { status: 'warn', detail: `Social Security numbers are handled in ${names(hits)}, with no masking or encryption code nearby. A leak of SSNs lets every Californian affected sue for $100 to $750.`, fix: `Encrypt the SSN field at rest, show only the last 4 digits, and keep it out of logs in ${names(hits)}.`, evidence: where(ev, hits, SSN) };
    },
  },
  {
    id: 'law-card-data',
    area: 'Sensitive data',
    title: 'Card numbers go straight to the payment provider',
    fix: 'Collect card details only in the payment provider\'s hosted fields or page (Stripe Elements, Checkout, Payment Sheet), so card numbers never touch your server or database. Never store the CVC.',
    rules: [{ region: 'US', law: 'Nevada security law (requires PCI DSS); Washington card data law', cite: 'Nev. Rev. Stat. 603A.215; RCW 19.255.020; PCI DSS v4.0.1 Req. 3' }, GDPR('Art. 32'), UKGDPR('Art. 32')],
    run: (ev) => {
      const COL = /\b(card_?number|cardNumber|credit_?card_?(number|no)|\bcvv\b|\bcvc\b|cvv2|card_?cvc|security_?code)\b/i;
      const sql = grepData(ev, /(card_?number|credit_?card|cvv|cvc)\w*\s+(text|varchar|char|bigint|integer|numeric)/i);
      const SEND = /(fetch|axios\.\w+|post)\([^)]*\)?[\s\S]{0,300}?(cardNumber|card_number|cvv|cvc)\b|body\s*:\s*JSON\.stringify\(\s*\{[^}]*\b(cardNumber|card_number|cvv|cvc)\b/;
      const send = grep(ev, SEND).filter((f) => !/api\.stripe\.com|braintree|adyen|square/i.test(ev.code(f)));
      const inputs = grep(ev, /autoComplete=["']cc-number|autocomplete=["']cc-number|name=["'](card_?number|cardNumber|cvv|cvc)["']|textContentType=["']creditCardNumber/i);
      if (sql.length || send.length) return { status: 'fail', detail: `${sql.length ? `Card number or CVC columns are defined in ${names(sql)}. ` : ''}${send.length ? `Card details are sent to your own server in ${names(send)}.` : ''}`.trim(), fix: 'Remove card columns and server-side card handling, and collect card details with the payment provider\'s hosted fields so your systems never see the number. Storing the CVC is never allowed.', evidence: [...where(ev, sql, /(card_?number|credit_?card|cvv|cvc)/i), ...where(ev, send, COL)] };
      if (inputs.length && !grep(ev, /CardElement|PaymentElement|CardField|CardForm|initPaymentSheet|hostedFields|HostedFields|stripe\.elements|useStripe/).length) return { status: 'warn', detail: `The app has its own card number fields (${names(inputs)}) and no payment provider hosted fields.`, fix: 'Replace the card fields with Stripe Elements or Payment Sheet (or your provider\'s hosted fields).', evidence: where(ev, inputs, /cc-number|card_?number|cardNumber|cvv|cvc|creditCardNumber/i) };
      return { status: 'pass', detail: inputs.length ? 'Card fields use the payment provider\'s hosted elements.' : 'No card number fields or card columns found.' };
    },
  },
  {
    id: 'law-sca-payments',
    area: 'Subscriptions and checkout',
    title: 'Card payments support 3-D Secure (Strong Customer Authentication)',
    fix: 'Move from the Charges and Tokens APIs to Payment Intents (or Checkout), and handle the extra authentication step with confirmPayment or handleNextAction.',
    rules: [{ region: 'EU', law: 'Payment Services Directive 2 (PSD2)', cite: 'Art. 97; RTS (EU) 2018/389' }, { region: 'UK', law: 'Payment Services Regulations 2017', cite: 'Reg. 100' }],
    run: (ev) => {
      const OLD = /charges\.create\(|stripe\.createToken\(|tokens\.create\(|Stripe\.card\.createToken/;
      const old = grep(ev, OLD);
      if (!old.length) return { status: 'pass', detail: 'No legacy Stripe Charges or Tokens API calls found.' };
      const NEW = /paymentIntents\.(create|confirm)|setupIntents\.create|confirmCardPayment|confirmPayment|handleNextAction|handleCardAction|checkout\.sessions\.create|initPaymentSheet/;
      if (grep(ev, NEW).length) return { status: 'pass', detail: `Legacy charge code exists (${names(old)}), but the app also uses Payment Intents or Checkout. Confirm EU and UK cards go through the newer flow.` };
      return { status: 'fail', detail: `Card payments use Stripe's legacy Charges or Tokens API (${names(old)}), which cannot run 3-D Secure. EU and UK banks decline most such payments.`, fix: `Replace the calls in ${names(old)} with Payment Intents or Stripe Checkout, and handle authentication with confirmPayment.`, evidence: where(ev, old, OLD) };
    },
  },
  {
    id: 'law-security-privacy-claims',
    area: 'Sensitive data',
    title: 'Privacy and security promises match the code',
    fix: 'Change any promise the code does not keep: remove "end-to-end encrypted" unless only the users\' devices hold the keys, and remove "we never share your data" while ad or analytics SDKs receive it.',
    rules: [FTC5, CCPA('Civ. Code 1798.100'), GDPR('Art. 5(1)(a), 13'), UKGDPR('Art. 5(1)(a), 13')],
    run: (ev) => {
      const texts = [...uiFiles(ev).map((f) => [f, uiText(ev, f)]), ...(ev.privacyPolicy?.text ? [['privacy policy', ev.privacyPolicy.text]] : [])];
      const E2E = /end[- ]to[- ]end encrypt/i;
      const NOSHARE = /we (do not|don't|never) (sell|share)( or (sell|share))? (your )?(personal )?(data|information)|no (tracking|trackers)|we (do not|don't|never) track/i;
      const e2e = texts.filter(([, t]) => E2E.test(t)).map(([f]) => f);
      const noshare = texts.filter(([, t]) => NOSHARE.test(t)).map(([f]) => f);
      const crypto = deps(ev, /^(libsodium-wrappers|libsodium-wrappers-sumo|tweetnacl|@signalapp\/[\w-]+|libsignal\w*|@matrix-org\/olm|olm|openpgp|react-native-libsodium|@noble\/(ciphers|curves)|@virgilsecurity\/[\w-]+)$/).length || grep(ev, /crypto\.subtle\.(encrypt|deriveKey|generateKey)|CryptoKit|SecKeyCreateEncryptedData/).length;
      const ads = trackers(ev);
      const problems = [];
      if (e2e.length && !crypto) problems.push(`"end-to-end encrypted" is claimed (${names(e2e)}), but no end-to-end encryption library or key code was found`);
      if (noshare.length && ads.length) problems.push(`"we do not share" or "no tracking" is claimed (${names(noshare)}), but the app includes ${list(ads)}`);
      if (!e2e.length && !noshare.length) return { status: 'pass', detail: 'No end-to-end encryption or "we never share" promise found to compare with the code.' };
      if (!problems.length) return { status: 'pass', detail: 'Privacy and security promises found, and nothing in the code contradicts them.' };
      return { status: 'warn', detail: `${problems.join('. ')}. A privacy promise the product does not keep is a deceptive practice, and the FTC's most common privacy case.`, fix: 'Reword the promise to describe what the app really does, or change the code to keep it.', evidence: [...e2e, ...noshare].slice(0, 5) };
    },
  },

  // ---------- tracking ----------
  {
    id: 'law-sdk-before-consent',
    area: 'Cookies and consent',
    title: 'Analytics and ad SDKs start only after consent',
    fix: 'Start analytics, ad and fingerprinting SDKs only after the user accepts in a consent banner (or, for Google tags, set Consent Mode defaults to denied first). Cookieless, first-party statistics with an opt-out are a lighter case in the UK.',
    rules: [{ region: 'EU', law: 'ePrivacy Directive (storage and access on a device)', cite: 'Art. 5(3)' }, { region: 'UK', law: 'PECR (as amended by the Data (Use and Access) Act 2025)', cite: 'Reg. 6' }, GDPR('Art. 6(1)(a), 7')],
    run: (ev) => {
      const SDKS = [
        { name: 'Google Analytics or Tag Manager', re: /gtag\(\s*['"]config['"]|ReactGA4?\.initialize|<GoogleAnalytics\b|<GoogleTagManager\b|googletagmanager\.com\/gtag\/js|getAnalytics\(/ },
        { name: 'Meta Pixel or SDK', re: /fbq\(\s*['"]init['"]|ReactPixel\.init|connect\.facebook\.net\/[^'"`]*fbevents|Settings\.initializeSDK/ },
        { name: 'PostHog', re: /posthog\.init\(|<PostHogProvider\b/ },
        { name: 'Mixpanel', re: /mixpanel\.init\(/ },
        { name: 'Amplitude', re: /amplitude\.init\(|getInstance\(\)\.init\(/ },
        { name: 'Segment', re: /analytics\.load\(|AnalyticsBrowser\.load\(/ },
        { name: 'TikTok Pixel', re: /ttq\.load\(/ },
        { name: 'Hotjar', re: /hotjar\.initialize|Hotjar\.init\(|static\.hotjar\.com/ },
        { name: 'Microsoft Clarity', re: /clarity\.init\(|clarity\.ms\/tag|Clarity\.initialize/ },
        { name: 'LinkedIn Insight', re: /snap\.licdn\.com|_linkedin_partner_id/ },
        { name: 'AppsFlyer', re: /appsFlyer\.initSdk|AppsFlyerLib/ },
        { name: 'Adjust', re: /Adjust\.(create|initSdk)|new AdjustConfig/ },
        { name: 'Google Mobile Ads', re: /mobileAds\(\)\.initialize|MobileAds\.initialize/ },
        { name: 'FingerprintJS or similar', re: /FingerprintJS\.load|@fingerprintjs\/|ThumbmarkJS|getFingerprint\(|new ClientJS\(/ },
      ];
      const inits = found(ev, SDKS, src(ev));
      if (!inits.length) return { status: 'pass', detail: 'No analytics, ad or fingerprinting SDK start-up code found.' };
      const GATE = /consent|cookie_?(accepted|choice|preferences)|cookies?(Accepted|Consent|Choice|Preferences)|hasAccepted|acceptedCookies|opt_?in|optIn|opt_out_capturing_by_default|optOut(Tracking|Capturing)?|analytics_storage|ad_storage|gdpr|trackingStatus|requestTrackingPermissions|getTrackingPermissions|AdsConsent|cookieless_mode|persistence\s*:\s*['"]memory['"]|disableCookies/i;
      const CMP = /cookiebot|onetrust|react-cookie-consent|vanilla-cookieconsent|cookieconsent|@consent-manager|klaro|usercentrics|didomi|iubenda|termly|osano|cookieyes|tarteaucitron|@c15t|^c15t$|consent/i;
      const cmp = deps(ev, CMP);
      const ungated = inits.filter((i) => !i.files.every((f) => GATE.test(ev.code(f))) && !i.files.some((f) => GATE.test(ev.code(f))));
      if (!ungated.length) return { status: 'pass', detail: `${inits.map((i) => i.name).join(', ')} start in code that checks consent.`, evidence: inits.map((i) => i.where) };
      const ev2 = ungated.map((i) => `${i.name} at ${i.where}`);
      if (!cmp.length) return { status: 'fail', detail: `${ungated.map((i) => i.name).join(', ')} start with no consent check, and the project has no consent banner library. For EU and UK users this stores or reads data on the device without consent.`, fix: `Add a consent banner, and start ${list(ungated.map((i) => i.name))} only after the user accepts (for Google, set Consent Mode defaults to denied).`, evidence: ev2 };
      return { status: 'warn', detail: `A consent library is installed (${list(cmp)}), but ${ungated.map((i) => i.name).join(', ')} start in files that never check consent.`, fix: `Wrap the start-up of ${list(ungated.map((i) => i.name))} in the consent check, or load them through the consent library's blocking feature.`, evidence: ev2 };
    },
  },
  {
    id: 'law-session-replay',
    area: 'Cookies and consent',
    title: 'Session replay masks typed text and waits for consent',
    fix: 'Turn on full input and text masking in the session replay tool (maskAllInputs, maskAllText), exclude checkout, health and account pages, and start recording only after consent.',
    rules: [{ region: 'US-CA', law: 'California Invasion of Privacy Act (wiretapping)', cite: 'Penal Code 631' }, { region: 'US', law: 'Pennsylvania Wiretapping and Electronic Surveillance Control Act', cite: '18 Pa.C.S. 5703, 5725' }, { region: 'EU', law: 'ePrivacy Directive', cite: 'Art. 5(3)' }, { region: 'UK', law: 'PECR', cite: 'Reg. 6' }],
    run: (ev) => {
      const ALWAYS = /^(@fullstory\/browser|@fullstory\/react-native|logrocket|logrocket-react|@logrocket\/react-native|@hotjar\/browser|react-hotjar|smartlook-client|smartlook-react-native-wrapper|@microsoft\/clarity|react-native-clarity|@openreplay\/tracker|highlight\.run|@highlight-run\/[\w-]+|rrweb|@sentry\/replay|@uxcam\/[\w-]+|react-native-ux-cam|@contentsquare\/[\w-]+|mouseflow)$/;
      const OPT_IN = /replayIntegration\(|new Replay\(|sessionReplaySampleRate\s*:\s*[1-9]|session_recording\s*:|startSessionRecording\(|enableSessionReplay|sessionReplay\s*:\s*\{/;
      const tools = [...deps(ev, ALWAYS), ...grep(ev, OPT_IN).map((f) => `replay turned on in ${f}`)];
      if (!tools.length) return { status: 'pass', detail: 'No session replay tool found.' };
      const MASK = /maskAllInputs\s*:\s*true|maskAllText\s*:\s*true|maskInputOptions|maskTextSelector|data-private|data-(hj|cs|fs)-?(suppress|mask|exclude)|fs-exclude|fs-mask|ph-no-capture|maskAllImages|blockAllMedia|data-clarity-mask|defaultPrivacyLevel\s*:\s*['"]mask|inputSanitizer|redactText|maskInputFn|privacy\s*:\s*\{/i;
      const GATE = /consent|opt_?in|optIn|cookies?(Accepted|Consent)|hasAccepted|gdpr/i;
      const masked = grep(ev, MASK);
      const gated = grep(ev, /replay|record|logrocket|fullstory|hotjar|clarity|smartlook|openreplay|highlight|uxcam|mouseflow/i).some((f) => GATE.test(ev.code(f)));
      const missing = [!masked.length && 'no input or text masking', !gated && 'no consent check before recording'].filter(Boolean);
      if (!missing.length) return { status: 'pass', detail: `Session replay (${list(tools)}) is configured with masking (${names(masked)}) and a consent check.` };
      return { status: 'warn', detail: `Session replay (${list(tools)}) records visitors with ${missing.join(' and ')}. Recording what people type without consent is the basis of most California wiretap suits.`, fix: `Set maskAllInputs and maskAllText (or the tool's equivalent), exclude checkout and account pages, and start ${list(tools)} only after consent.`, evidence: tools.slice(0, 5) };
    },
  },
  {
    id: 'law-pixel-advanced-matching',
    area: 'Cookies and consent',
    title: 'Ad pixels are not sent users\' emails or phone numbers',
    fix: 'Remove email, phone and name fields from Meta Pixel init and TikTok identify calls (hashing does not make them anonymous), and turn off Automatic Advanced Matching in Meta Events Manager, unless users agreed to that sharing.',
    rules: [{ region: 'US-CA', law: 'California Invasion of Privacy Act', cite: 'Penal Code 631' }, FTC5, CCPA('Civ. Code 1798.120, 1798.135'), GDPR('Art. 6, 26')],
    run: (ev) => {
      const AM = /fbq\(\s*['"]init['"]\s*,\s*[^,)]+,\s*\{[^}]*\b(em|ph|fn|ln|external_id|zp|ct|db)\s*:|ReactPixel\.init\([^,]+,\s*\{[^}]*\b(em|ph)\s*:|ttq\.identify\(\s*\{[^}]*\b(email|phone_number|sha256_email|sha256_phone_number)\s*:|user_data\s*:\s*\{[^}]*\b(em|ph)\s*:/;
      const hits = grep(ev, AM);
      if (!hits.length) return { status: 'pass', detail: 'No email or phone data passed to Meta or TikTok pixels in the code. Automatic Advanced Matching set in Events Manager would not show here.' };
      return { status: 'warn', detail: `Users' email, phone or name data is sent to an ad platform in ${names(hits)}. Hashed identifiers still identify people, and this is the core claim in pixel wiretap suits.`, fix: `Remove the personal fields from the calls in ${names(hits)}, or send them only for users who agreed to ad sharing, and say so in the privacy policy.`, evidence: where(ev, hits, AM) };
    },
  },
  {
    id: 'law-chat-widget-notice',
    area: 'Cookies and consent',
    title: 'Third-party chat widgets say chats are recorded and shared',
    fix: 'Show "This chat is recorded and shared with [vendor] to answer you; see our Privacy Policy" before the first message in the chat widget.',
    rules: [{ region: 'US-CA', law: 'California Invasion of Privacy Act', cite: 'Penal Code 631, 632.7' }],
    run: (ev) => {
      const CHAT_DEPS = /^(@intercom\/messenger-js-sdk|react-use-intercom|@intercom\/intercom-react-native|react-native-intercom|crisp-sdk-web|react-native-crisp-chat-sdk|@livechat\/widget-react|tawkto-react|@tawk\.to\/tawk-messenger-react|react-zendesk|@hubspot\/[\w-]+|drift-chat|@papercups-io\/[\w-]+|@chatwoot\/[\w-]+)$/;
      const CHAT_CODE = /widget\.intercom\.io|client\.crisp\.chat|embed\.tawk\.to|js\.driftt\.com|static\.zdassets\.com|cdn\.livechatinc\.com|js\.hs-scripts\.com|Intercom\(\s*['"]boot/;
      const w = [...deps(ev, CHAT_DEPS), ...grep(ev, CHAT_CODE)];
      if (!w.length) return { status: 'pass', detail: 'No third-party chat widget found.' };
      const NOTE = /chats? (is|are|may be) (recorded|monitored|stored|shared)|conversations? (is|are|may be) (recorded|monitored|stored)|recorded and shared/i;
      const note = grepUi(ev, NOTE);
      if (note.length) return { status: 'pass', detail: `Chat widget found (${list(w)}), with a recording notice (${names(note)}).` };
      return { status: 'manual', detail: `A third-party chat widget is installed (${list(w)}), and no "this chat is recorded" notice was found in the code.`, fix: 'Does the widget show, before the first message, that the chat is recorded and shared with the vendor? Set it in the widget\'s welcome message. California wiretap suits target chat widgets without one.', evidence: w.slice(0, 4) };
    },
  },

  // ---------- privacy rights and data handling ----------
  {
    id: 'law-data-rights-requests',
    area: 'Privacy rights',
    title: 'People can get a copy of their data and ask for corrections',
    fix: 'Offer a way to request a copy of personal data (ideally a "Download my data" button), to correct it, and to delete it, and name the contact for these requests in the privacy policy. Answer within one month (GDPR) or 45 days (California).',
    rules: [GDPR('Art. 12(3), 15-16, 20'), UKGDPR('Art. 12(3), 15-16, 20'), CCPA('Civ. Code 1798.106, 1798.110, 1798.130(a)(1)')],
    run: (ev) => {
      const acc = accounts(ev);
      if (!acc.length) return { status: 'pass', detail: 'No accounts, so there is little personal data to export.' };
      const EXPORT = /export.{0,20}(data|account)|download.{0,20}(your|my) data|data.?export|exportUserData|takeout|data_?(access_?)?request|dsar|privacy_?request|right to (access|know)/i;
      const ex = grep(ev, EXPORT);
      if (ex.length) return { status: 'pass', detail: `A data export or rights request feature was found (${names(ex)}).`, evidence: where(ev, ex, EXPORT) };
      const t = ev.privacyPolicy?.text ?? '';
      const policyRights = /(access|copy of|correct|rectif|portab)[^.]{0,120}(request|contact|email|writing)|(request|contact|email)[^.]{0,120}(access|copy of|correct|rectif|portab)/i.test(t) && /@|contact form|toll[- ]free/i.test(t);
      if (policyRights) return { status: 'pass', detail: 'No export button, but the privacy policy explains how to ask for access or correction and gives a contact.' };
      return { status: 'manual', detail: `The app has accounts (${names(acc)}), but the scan found no data export feature${t ? ' and the privacy policy does not say how to ask for a copy or correction' : ''}.`, fix: 'How does a user get a copy of their data or correct it? Add a "Download my data" option or name an email address for requests in the privacy policy, and answer within one month (GDPR) or 45 days (California).' };
    },
  },
  {
    id: 'law-deletion-erases-data',
    area: 'Privacy rights',
    title: 'Deleting an account erases the data, not only hides it',
    fix: 'When a user deletes their account, delete (or fully anonymise) their rows in every table and storage bucket and the sign-in record itself, and tell processors to delete too. Keep only what a law requires, such as invoices.',
    rules: [GDPR('Art. 17'), UKGDPR('Art. 17'), CCPA('Civ. Code 1798.105')],
    run: (ev) => {
      const DEL = /delete.{0,25}account|deleteAccount|delete_account|deleteUser|account.{0,25}delet/i;
      const del = grep(ev, DEL);
      if (!del.length) return { status: 'pass', detail: 'No account deletion code found to inspect (the "Users can delete their account" item covers its absence).' };
      const HARD = /\.delete\(\)|\.delete\(\s*\{|deleteUser\(|admin\.deleteUser|auth\.admin\.deleteUser|delete_user|DELETE\s+FROM|\.destroy\(|deleteMany\(|deleteOne\(|\.remove\(\)|deleteDoc\(|user\.delete\(|currentUser\.delete\(|\.rpc\(\s*['"]delete/i;
      const SOFT = /deleted_?at\s*[:=]|is_?deleted\s*[:=]\s*true|isDeleted\s*[:=]\s*true|deactivat\w*|disabled\s*:\s*true|status\s*:\s*['"](deleted|inactive|deactivated)['"]/i;
      const hard = del.filter((f) => HARD.test(ev.code(f)));
      const soft = del.filter((f) => SOFT.test(ev.code(f)));
      if (!hard.length && soft.length) return { status: 'warn', detail: `Account deletion in ${names(soft)} only marks the account as deleted or deactivated. The personal data stays.`, fix: `In ${names(soft)}, delete or anonymise the user's rows and the sign-in record after any short grace period, and schedule a job that purges soft-deleted accounts.`, evidence: where(ev, soft, SOFT) };
      if (ev.providers.includes('Supabase') && hard.length && !grep(ev, /auth\.admin\.deleteUser|delete_user|deleteUser|\.rpc\(\s*['"]delete/i).length) return { status: 'warn', detail: `Account deletion in ${names(hard)} deletes rows, but never deletes the Supabase sign-in record, so the email address and login stay in auth.users.`, fix: 'Call supabase.auth.admin.deleteUser(id) from a server function (or a security-definer database function) as part of account deletion.', evidence: where(ev, hard, HARD) };
      if (hard.length) return { status: 'pass', detail: `Account deletion deletes data (${names(hard)}). Confirm it covers every table, file and outside service.` };
      return { status: 'manual', detail: `Account deletion code found (${names(del)}), but the scan could not see what it deletes.`, fix: 'Confirm deletion removes the user\'s rows, uploaded files and the sign-in record, and tells processors such as email and analytics services to delete too.', evidence: where(ev, del, DEL) };
    },
  },
  {
    id: 'law-data-retention',
    area: 'Privacy rights',
    title: 'Old personal data is deleted on a schedule',
    fix: 'Decide how long each kind of personal data is kept (for example: inactive accounts 2 years, logs 90 days), write it in the privacy policy, and add a scheduled job that deletes or anonymises data past that age.',
    rules: [GDPR('Art. 5(1)(e), 13(2)(a)'), UKGDPR('Art. 5(1)(e), 13(2)(a)'), CCPA('Civ. Code 1798.100(a)(3)')],
    run: (ev) => {
      if (!storesData(ev) || !accounts(ev).length) return { status: 'pass', detail: 'No database of user accounts found.' };
      const PURGE = /retention|purge|expireAfterSeconds|ttl\s*[:=]|cron\.schedule\([^)]*delete|delete[\s\S]{0,200}(older than|interval\s*'|created_at\s*<|createdAt\s*:\s*\{\s*(lt|\$lt)|subDays|subMonths)|cleanup_?old|deleteExpired|delete_expired|anonymi[sz]e/i;
      const jobs = [...grep(ev, PURGE), ...grepData(ev, PURGE).filter((f) => /\.sql$/i.test(f))];
      if (jobs.length) return { status: 'pass', detail: `Data retention or clean-up code found (${names(jobs)}).`, evidence: where(ev, jobs, PURGE) };
      const policy = /retain|retention|keep (your|personal)[^.]{0,60}(for|until)|stored for/i.test(ev.privacyPolicy?.text ?? '');
      return { status: 'manual', detail: `The app stores user accounts but has no code that deletes old data${policy ? ', although the privacy policy mentions retention' : ''}.`, fix: 'How long do you keep each kind of personal data, and what deletes it after that? Write the periods in the privacy policy and add a scheduled clean-up job.' };
    },
  },
  {
    id: 'law-breach-response',
    area: 'Privacy rights',
    title: 'A data breach plan names who notifies whom, and when',
    fix: 'Write a one-page breach plan: who decides, how to contain it, notifying the regulator within 72 hours (EU and UK), affected users without delay (US states, many within 30 to 60 days), and payment or health partners. Keep a log of every incident.',
    rules: [GDPR('Art. 33-34'), UKGDPR('Art. 33-34'), { region: 'US-CA', law: 'California data breach law', cite: 'Civ. Code 1798.82, 1798.150' }, { region: 'US', law: 'State breach and security laws (e.g. N.Y. SHIELD Act, Mass. 201 CMR 17)', cite: 'N.Y. Gen. Bus. Law 899-aa, 899-bb; 201 CMR 17.00' }],
    run: (ev) => {
      if (!storesData(ev) && !accounts(ev).length) return { status: 'pass', detail: 'The project stores no user accounts or database, so breach notification is unlikely to apply.' };
      return { status: 'manual', detail: `The app stores personal data (${list([...deps(ev, DB_DEPS), ...ev.providers.filter((p) => /Supabase|Firebase/.test(p))].slice(0, 3)) || 'accounts'}). Breach notice deadlines start when you find out, so the plan has to exist before.`, fix: 'Do you have a written breach plan naming who notifies the regulator within 72 hours (EU, UK) and affected users (every US state has a law), and a security program in writing (required in New York and Massachusetts)?' };
    },
  },
  {
    id: 'law-vendor-contracts',
    area: 'Privacy rights',
    title: 'Each service that receives personal data has a data agreement',
    fix: 'Accept or sign each vendor\'s data processing agreement (most are in the account settings), confirm it limits use to providing the service, and for US vendors serving EU or UK users confirm the vendor is on the Data Privacy Framework list or the agreement includes standard contractual clauses.',
    rules: [GDPR('Art. 28(3), 45-46'), UKGDPR('Art. 28(3), 45-46'), CCPA('Civ. Code 1798.100(d), 1798.140(ag); 11 CCR 7051')],
    run: (ev) => {
      if (!ev.providers.length) return { status: 'pass', detail: 'No outside services found in the code.' };
      return { status: 'manual', detail: `The app sends personal data to ${ev.providers.length} outside service(s): ${list(ev.providers, 8)}.`, fix: `For each of ${list(ev.providers, 8)}: have you accepted its data processing agreement, and for EU or UK users, is it on the Data Privacy Framework list (dataprivacyframework.gov) or covered by standard contractual clauses?` };
    },
  },
  {
    id: 'law-transfer-disclosure',
    area: 'Privacy rights',
    title: 'The privacy policy explains transfers outside the EU and UK',
    fix: 'Add a section to the privacy policy saying personal data goes to the United States and other countries, naming the safeguard used (EU-US Data Privacy Framework, UK Extension, or standard contractual clauses) and how to get a copy.',
    rules: [GDPR('Art. 13(1)(f), 44-46'), UKGDPR('Art. 13(1)(f), 44-46')],
    run: (ev) => {
      if (!ev.providers.length) return { status: 'pass', detail: 'No outside services found, so no transfers to disclose.' };
      const t = ev.privacyPolicy?.text;
      if (!t) return { status: 'manual', detail: `The app uses ${list(ev.providers)}, but the scan had no privacy policy text to read.`, fix: 'Confirm the privacy policy explains transfers outside the EU and UK and the safeguard used.' };
      if (/transfer|data privacy framework|standard contractual clauses|adequacy|outside (the )?(EEA|EU|European Economic Area|UK|United Kingdom)|international(ly)?/i.test(t)) return { status: 'pass', detail: 'The privacy policy mentions international transfers.' };
      return { status: 'warn', detail: `The app sends data to services that mostly process it in the US (${list(ev.providers)}), but the privacy policy never mentions international transfers.`, fix: 'Add a transfers section naming the countries and the safeguard (Data Privacy Framework or standard contractual clauses) for each service.' };
    },
  },
  {
    id: 'law-non-adequate-transfers',
    area: 'Privacy rights',
    title: 'No personal data goes to providers in China, Russia or similar countries',
    fix: 'Switch to a provider in the EU, UK, or a country with an adequacy decision (or a US provider on the Data Privacy Framework list). If you must keep it, do a transfer impact assessment, sign standard contractual clauses, and tell users in the privacy policy.',
    rules: [GDPR('Chapter V (Art. 44-49)'), UKGDPR('Chapter V')],
    run: (ev) => {
      const HOSTS = [
        { name: 'DeepSeek', re: /api\.deepseek\.com|deepseek-(chat|reasoner)/i },
        { name: 'Alibaba Cloud (Qwen, DashScope)', re: /dashscope\.aliyuncs\.com|aliyuncs\.com/i },
        { name: 'Zhipu (GLM)', re: /open\.bigmodel\.cn/i },
        { name: 'Moonshot (Kimi)', re: /api\.moonshot\.cn/i },
        { name: 'Baidu', re: /aip\.baidubce\.com|qianfan\.baidubce/i },
        { name: 'ByteDance Volcano Engine', re: /volces\.com|volcengine/i },
        { name: 'Tencent Cloud', re: /tencentcloudapi\.com/i },
        { name: 'MiniMax', re: /api\.minimax\.chat|api\.minimaxi/i },
        { name: 'Yandex', re: /yandex\.(ru|net|com)\/|appmetrica/i },
      ];
      const DEP = /^(jpush-react-native|jcore-react-native|react-native-umeng[\w-]*|@umeng\/[\w-]+|getui[\w-]*|@appmetrica\/[\w-]+|react-native-appmetrica[\w-]*|@volcengine\/[\w-]+|tencentcloud-sdk-nodejs[\w-]*|@alicloud\/[\w-]+|ali-oss|baidu-aip-sdk|pangle[\w-]*)$/;
      const hits = found(ev, HOSTS, src(ev));
      const d = deps(ev, DEP);
      if (!hits.length && !d.length) return { status: 'pass', detail: 'No providers based in China, Russia or similar countries found.' };
      const what = [...hits.map((h) => `${h.name} at ${h.where}`), ...d];
      return { status: 'warn', detail: `Personal data may go to providers in countries without an EU or UK adequacy decision: ${list([...hits.map((h) => h.name), ...d])}. Regulators have fined and blocked such transfers (Italy and others acted against DeepSeek in 2025).`, fix: 'Replace these providers with ones in the EU, UK or an adequate country, or do a transfer impact assessment, sign standard contractual clauses and disclose the transfer in the privacy policy.', evidence: what.slice(0, 6) };
    },
  },

  // ---------- sector rules ----------
  {
    id: 'law-fintech-glba',
    area: 'Privacy rights',
    title: 'Financial account data has a privacy notice and a security program',
    fix: 'If you connect to people\'s bank accounts, send a privacy notice that meets the Gramm-Leach-Bliley Act, keep a written information security program under the FTC Safeguards Rule (with a named person in charge), and report breaches of 500 or more people to the FTC within 30 days.',
    rules: [{ region: 'US', law: 'Gramm-Leach-Bliley Act; FTC Safeguards Rule', cite: '15 U.S.C. 6801-6809; 16 CFR 313, 314' }],
    run: (ev) => {
      const FIN = /^(plaid|react-plaid-link|react-native-plaid-link-sdk|@plaid\/[\w-]+|mx-platform-node|@mxenabled\/[\w-]+|finicity[\w-]*|teller-connect-react|@teller-io\/[\w-]+|yodlee[\w-]*|@akoya\/[\w-]+|@moov\/[\w-]+)$/;
      const d = [...deps(ev, FIN), ...grep(ev, /production\.plaid\.com|api\.finicity\.com|api\.teller\.io/)];
      if (!d.length) return { status: 'pass', detail: 'No bank account connection SDK found.' };
      return { status: 'manual', detail: `The app connects to people's financial accounts (${list(d)}).`, fix: 'Do you give users a Gramm-Leach-Bliley privacy notice, and keep a written information security program with a named person in charge (FTC Safeguards Rule)?' };
    },
  },
  {
    id: 'law-background-checks',
    area: 'Privacy rights',
    title: 'Background and tenant checks follow the Fair Credit Reporting Act',
    fix: 'Before running a background or credit check, give a standalone disclosure and get written permission; before rejecting someone because of it, send a pre-adverse action notice with a copy of the report, wait, then send the adverse action notice.',
    rules: [{ region: 'US', law: 'Fair Credit Reporting Act', cite: '15 U.S.C. 1681b, 1681m' }],
    run: (ev) => {
      const BG = /^(checkr|@checkr\/[\w-]+|certn[\w-]*|goodhire[\w-]*|@sterling\/[\w-]+|hireright[\w-]*)$/;
      const d = [...deps(ev, BG), ...grep(ev, /api\.checkr\.com|api\.certn\.co|smartmove|mysmartmove|api\.goodhire\.com|backgroundCheck|background_check|tenant_?screening/i)];
      if (!d.length) return { status: 'pass', detail: 'No background check or tenant screening code found.' };
      return { status: 'manual', detail: `The app runs background, credit or tenant checks (${list(d)}).`, fix: 'Do you get written permission after a standalone disclosure before each check, and send pre-adverse and adverse action notices before turning someone down because of a report?' };
    },
  },
  {
    id: 'law-data-broker',
    area: 'Privacy rights',
    title: 'Data enrichment or resale is registered where required',
    fix: 'If you collect or sell data about people who are not your customers, register as a data broker in California (and handle deletion requests from the state\'s DROP platform), Texas, Oregon and Vermont.',
    rules: [{ region: 'US-CA', law: 'California Delete Act', cite: 'Civ. Code 1798.99.80-.89' }, { region: 'US', law: 'Texas, Oregon and Vermont data broker laws', cite: 'Tex. Bus. & Com. Code ch. 509; Or. Rev. Stat. 646A.593; 9 V.S.A. 2430' }],
    run: (ev) => {
      const ENRICH = /person\.clearbit\.com|clearbit|api\.apollo\.io|apollo\.io\/api|peopledatalabs|api\.fullcontact\.com|api\.pipl\.com|api\.hunter\.io|proxycurl|nubela\.co|zoominfo|lusha|rocketreach/i;
      const d = [...grep(ev, ENRICH), ...deps(ev, /clearbit|peopledatalabs|fullcontact|pipl|hunter|proxycurl|zoominfo|apollo-io/i)];
      if (!d.length) return { status: 'pass', detail: 'No data enrichment or people-search service found.' };
      return { status: 'manual', detail: `The app looks people up in enrichment or people-search services (${names(d)}).`, fix: 'Do you sell or share data about people you have no direct relationship with? If so, register as a data broker in California, Texas, Oregon and Vermont, and process California DROP deletion requests every 45 days from August 2026.' };
    },
  },
  {
    id: 'law-medical-claims',
    area: 'Sensitive data',
    title: 'Health claims do not make the app an unregistered medical device',
    fix: 'Remove claims that the app diagnoses, detects, treats or prevents a condition, or get the app classified and CE (or UKCA) marked as medical device software before selling it in the EU or UK.',
    rules: [{ region: 'EU', law: 'Medical Device Regulation 2017/745', cite: 'Art. 2(1); Annex VIII Rule 11' }, { region: 'UK', law: 'Medical Devices Regulations 2002', cite: 'Reg. 2' }],
    run: (ev) => {
      const CLAIM = /\b(diagnos(e|es|ing)|detects?|screens? for|treats?|cures?|prevents?)\s+(your\s+)?(skin cancer|cancer|melanoma|diabetes|depression|anxiety|adhd|autism|sleep apnea|atrial fibrillation|afib|dementia|alzheimer'?s|heart disease|hypertension|insomnia|disease|illness|medical conditions?)\b/i;
      const hits = grepUi(ev, CLAIM);
      if (!hits.length) return { status: 'pass', detail: 'No diagnose, detect or treat claims found in the app text.' };
      if (grepUi(ev, /\bCE[- ]mark|UKCA|medical device|class (I|IIa|IIb)\b/i).length) return { status: 'pass', detail: `Medical claims found (${names(hits)}), with a medical device or CE marking mention.` };
      return { status: 'warn', detail: `The app text claims to diagnose, detect or treat a condition (${names(hits)}), with no medical device or CE marking mention. Software with a medical purpose is a medical device in the EU and UK.`, fix: `Reword the claims in ${names(hits)} to general wellness wording, or get the app classified and CE or UKCA marked before selling it there.`, evidence: where(ev, hits, CLAIM) };
    },
  },
  {
    id: 'law-cra-vulnerability-reporting',
    area: 'Security',
    title: 'Someone is ready to report exploited vulnerabilities to ENISA',
    fix: 'Name who reports actively exploited vulnerabilities and serious incidents in the app to ENISA\'s single reporting platform within 24 hours (from 11 September 2026), publish a security contact (security.txt or a page), and keep shipping security updates.',
    rules: [{ region: 'EU', law: 'Cyber Resilience Act', cite: 'Regulation (EU) 2024/2847, Art. 14' }],
    run: (ev) => {
      if (!MOBILE(ev)) return { status: 'pass', detail: 'Not an installable app. The Cyber Resilience Act covers software products, not pure web services.' };
      return { status: 'manual', detail: `This is an installable app (${ev.framework}), which the Cyber Resilience Act treats as a product with digital elements when offered in the EU.`, fix: 'Who reports an actively exploited vulnerability or serious incident to ENISA within 24 hours, and where do security researchers report problems to you?' };
    },
  },
  {
    id: 'law-connected-device-data',
    area: 'Privacy rights',
    title: 'Users of a connected device can get its data',
    fix: 'If the app is the companion to a connected device you sell, let users access and export the data the device and app generate, and share it with a third party at their request, free of charge.',
    rules: [{ region: 'EU', law: 'Data Act', cite: 'Regulation (EU) 2023/2854, Art. 3-5' }],
    run: (ev) => {
      const BLE = /^(react-native-ble-plx|react-native-ble-manager|@capacitor-community\/bluetooth-le|flutter_blue_plus|flutter_blue|react-native-wifi-reborn|react-native-nfc-manager|aws-iot-device-sdk[\w-]*|mqtt)$/;
      const d = deps(ev, BLE);
      if (!d.length) return { status: 'pass', detail: 'No Bluetooth or device connection libraries found.' };
      return { status: 'manual', detail: `The app talks to devices (${list(d)}).`, fix: 'Is this the companion app to a device you sell in the EU? If so, can users access and export the device data, and send it to another service, as the Data Act requires (small and micro companies are partly exempt)?' };
    },
  },
];
