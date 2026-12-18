// Cases for checks/code-legal.mjs. Each runs the real project collector on a few temporary files.
import { project } from './build.mjs';

const P = (files, extra = {}) => async () => ({ ...(await project(files)), ...extra });
const pk = (dependencies = {}, devDependencies = {}, more = {}) => ({ name: 'app', version: '1.0.0', dependencies, devDependencies, ...more });
const expo = (dependencies = {}, app = { name: 'Shop', slug: 'shop' }) => ({ 'package.json': pk({ expo: '~54.0.0', 'react-native': '0.81.0', ...dependencies }), 'app.json': { expo: app } });
const policy = (text) => ({ privacyPolicy: { url: 'https://shop.example/legal', status: 200, text } });
const lock = (packages) => ({ name: 'app', lockfileVersion: 3, packages: { '': {}, ...Object.fromEntries(packages.map(([n, license, dev]) => [`node_modules/${n}`, { version: '1.0.0', license, ...(dev ? { dev: true } : {}) }])) } });

const NEWSLETTER = `import { Html, Text } from '@react-email/components';
export default function Weekly() { return <Html><Text>This week's newsletter: 20% off everything, shop now.</Text></Html>; }`;
const SUB_CHECKOUT = { 'package.json': pk({ stripe: '^17.0.0' }), 'app/api/checkout/route.ts': "export async function POST() { return stripe.checkout.sessions.create({ mode: 'subscription', line_items: [{ price: 'price_1', quantity: 1 }] }); }" };
const PROMO_SMS = "import twilio from 'twilio';\nconst client = twilio(sid, token);\nexport async function blast(subscribers) {\n  for (const user of subscribers) await client.messages.create({ body: 'Flash sale: 20% off today', to: user.phone, from: '+15550001111' });\n}\n";
const OTP_SMS = "export async function sendCode(to, code) { return client.messages.create({ body: `Your verification code is ${code}`, to, from: '+15550001111' }); }";
const SIGNUP = "export async function signUpUser(email, password) { return supabase.auth.signUp({ email, password }); }";
const CHAT_PAGE = "import { useChat } from '@ai-sdk/react';\nexport default function Chat() { const { messages } = useChat(); return <div>{messages.map((m) => <p key={m.id}>{m.content}</p>)}</div>; }";
const LLM_CALL = "export async function ask(q) { return openai.chat.completions.create({ model: 'gpt-4o', messages: [{ role: 'user', content: q }] }); }";

export const cases = [
  // email
  { id: 'law-email-unsubscribe', name: 'no email code', evidence: P({ 'src/index.ts': 'export const x = 1;' }), want: 'pass' },
  { id: 'law-email-unsubscribe', name: 'false alarm: password reset email is transactional', evidence: P({ 'emails/reset-password.tsx': "import { Html, Text } from '@react-email/components';\nexport default () => <Html><Text>Click the link to reset your password.</Text></Html>;" }), want: 'pass' },
  { id: 'law-email-unsubscribe', name: 'newsletter with no unsubscribe', evidence: P({ 'emails/newsletter.tsx': NEWSLETTER }), want: 'fail' },
  { id: 'law-email-unsubscribe', name: 'newsletter with unsubscribe but no address', evidence: P({ 'emails/newsletter.tsx': NEWSLETTER.replace('shop now.', 'shop now. <a href={unsubscribeUrl}>Unsubscribe</a>') }), want: 'warn' },
  { id: 'law-email-unsubscribe', name: 'newsletter with unsubscribe and address', evidence: P({ 'emails/newsletter.tsx': NEWSLETTER.replace('shop now.', 'shop now. <a href={unsubscribeUrl}>Unsubscribe</a> Shop Inc, 123 Main Street, Springfield, IL 62701') }), want: 'pass' },

  { id: 'law-email-marketing-consent', name: 'newsletter sent with no opt-in recorded', evidence: P({ 'emails/newsletter.tsx': NEWSLETTER }), want: 'warn' },
  { id: 'law-email-marketing-consent', name: 'newsletter with a marketing opt-in column', evidence: P({ 'emails/newsletter.tsx': NEWSLETTER, 'lib/db.ts': "export const sendList = () => db.from('profiles').select('email').eq('marketing_opt_in', true);" }), want: 'pass' },

  { id: 'law-newsletter-double-opt-in', name: 'sign-up added straight to the list', evidence: P({ 'app/api/newsletter/route.ts': 'export async function POST(req) { const { email } = await req.json(); await resend.contacts.create({ email, audienceId }); }' }), want: 'warn' },
  { id: 'law-newsletter-double-opt-in', name: 'sign-up confirmed by email', evidence: P({ 'app/api/newsletter/route.ts': "export async function POST(req) { const { email } = await req.json(); await resend.contacts.create({ email, audienceId, unsubscribed: true }); await sendConfirmationEmail(email, confirmation_token); }" }), want: 'pass' },
  { id: 'law-newsletter-double-opt-in', name: 'no newsletter', evidence: P({ 'src/a.ts': 'export {}' }), want: 'pass' },

  { id: 'law-email-open-tracking', name: 'SendGrid open tracking on', evidence: P({ 'lib/mail.ts': "sgMail.send({ to, from, subject: 'Hi', trackingSettings: { openTracking: { enable: true } } });" }), want: 'warn' },
  { id: 'law-email-open-tracking', name: 'false alarm: Postmark open tracking turned off', evidence: P({ 'lib/mail.ts': "client.sendEmail({ From: 'a@shop.example', To: to, TrackOpens: false });" }), want: 'pass' },

  { id: 'law-email-misleading-subject', name: 'marketing subject starts with RE:', evidence: P({ 'emails/promo.ts': "await resend.emails.send({ to, subject: 'RE: your discount', html });" }), want: 'warn' },
  { id: 'law-email-misleading-subject', name: 'plain subject', evidence: P({ 'emails/promo.ts': "await resend.emails.send({ to, subject: 'Our spring sale', html });" }), want: 'pass' },

  { id: 'law-referral-emails', name: 'referral email with reward and no unsubscribe', evidence: P({ 'app/api/invite/route.ts': "export async function inviteFriend(friendEmail) { await resend.emails.send({ to: friendEmail, subject: 'You are invited', html: 'Join and get a free month credit' }); }" }), want: 'warn' },
  { id: 'law-referral-emails', name: 'plain team invite', evidence: P({ 'app/api/invite/route.ts': "export async function inviteUser(email) { await resend.emails.send({ to: email, subject: 'Join my team', html: 'Accept the invitation' }); }" }), want: 'manual' },
  { id: 'law-referral-emails', name: 'no invites', evidence: P({ 'src/a.ts': 'export {}' }), want: 'pass' },

  // texts and calls
  { id: 'law-sms-consent', name: 'no SMS', evidence: P({ 'src/a.ts': 'export {}' }), want: 'pass' },
  { id: 'law-sms-consent', name: 'false alarm: verification codes only', evidence: P({ 'package.json': pk({ twilio: '^5.0.0' }), 'lib/sms.ts': OTP_SMS }), want: 'pass' },
  { id: 'law-sms-consent', name: 'promo texts with no consent wording', evidence: P({ 'package.json': pk({ twilio: '^5.0.0' }), 'jobs/promo.ts': PROMO_SMS }), want: 'fail' },
  { id: 'law-sms-consent', name: 'promo texts with consent wording', evidence: P({ 'jobs/promo.ts': PROMO_SMS, 'components/PhoneForm.tsx': 'export default () => <p>Msg & data rates may apply. Reply STOP to cancel.</p>;' }), want: 'manual' },

  { id: 'law-sms-opt-out', name: 'promo texts with no STOP handling', evidence: P({ 'jobs/promo.ts': PROMO_SMS }), want: 'warn' },
  { id: 'law-sms-opt-out', name: 'inbound webhook handles STOP', evidence: P({ 'jobs/promo.ts': PROMO_SMS, 'app/api/sms/route.ts': "export async function POST(req) { const body = (await req.formData()).get('Body'); if (String(body).trim().toUpperCase() === 'STOP') await markOptedOut(); }" }), want: 'pass' },
  { id: 'law-sms-opt-out', name: 'verification codes only', evidence: P({ 'lib/sms.ts': OTP_SMS }), want: 'pass' },

  { id: 'law-sms-quiet-hours', name: 'cron job sends promo texts at a fixed time', evidence: P({ 'jobs/promo.ts': `${PROMO_SMS}\ncron.schedule('0 9 * * *', () => blast(all));` }), want: 'warn' },
  { id: 'law-sms-quiet-hours', name: 'cron job checks recipient time zone', evidence: P({ 'jobs/promo.ts': `${PROMO_SMS}\ncron.schedule('0 * * * *', () => blast(all.filter((u) => localHour(u.timeZone) >= 8)));` }), want: 'pass' },
  { id: 'law-sms-quiet-hours', name: 'texts only on user action', evidence: P({ 'jobs/promo.ts': PROMO_SMS }), want: 'pass' },

  { id: 'law-voice-calls', name: 'recorded calls with no notice', evidence: P({ 'app/api/call/route.ts': "export async function POST() { await client.calls.create({ to, from, twiml: '<Response><Say>Hello</Say></Response>', record: true }); }" }), want: 'warn' },
  { id: 'law-voice-calls', name: 'outbound calls without recording', evidence: P({ 'app/api/call/route.ts': "export async function POST() { await client.calls.create({ to, from, url }); }" }), want: 'manual' },
  { id: 'law-voice-calls', name: 'no calls', evidence: P({ 'src/a.ts': 'export {}' }), want: 'pass' },

  // subscriptions and checkout
  { id: 'law-auto-renewal-disclosure', name: 'subscription with no renewal wording', evidence: P(SUB_CHECKOUT), want: 'warn' },
  { id: 'law-auto-renewal-disclosure', name: 'subscription with renewal wording', evidence: P({ ...SUB_CHECKOUT, 'components/Pricing.tsx': 'export default () => <p>Renews automatically at $9 per month until you cancel.</p>;' }), want: 'pass' },
  { id: 'law-auto-renewal-disclosure', name: 'no subscriptions', evidence: P({ 'src/a.ts': 'export {}' }), want: 'pass' },

  { id: 'law-subscription-cancel-online', name: 'contact us to cancel', evidence: P({ ...SUB_CHECKOUT, 'components/Account.tsx': 'export default () => <p>Contact support to cancel your plan.</p>;' }), want: 'fail' },
  { id: 'law-subscription-cancel-online', name: 'no cancel path at all', evidence: P(SUB_CHECKOUT), want: 'warn' },
  { id: 'law-subscription-cancel-online', name: 'Stripe billing portal', evidence: P({ ...SUB_CHECKOUT, 'app/api/portal/route.ts': 'export async function POST() { return stripe.billingPortal.sessions.create({ customer }); }' }), want: 'pass' },
  { id: 'law-subscription-cancel-online', name: 'in-app purchase only', evidence: P({ ...expo({ 'react-native-purchases': '^8.0.0' }), 'app/paywall.tsx': 'await Purchases.purchasePackage(pkg);' }), want: 'pass' },

  { id: 'law-subscription-emails', name: 'trial with no reminder or confirmation', evidence: P({ ...SUB_CHECKOUT, 'app/api/checkout/route.ts': "export async function POST() { return stripe.checkout.sessions.create({ mode: 'subscription', subscription_data: { trial_period_days: 14 } }); }" }), want: 'manual' },
  { id: 'law-subscription-emails', name: 'webhook sends both emails', evidence: P({ ...SUB_CHECKOUT, 'app/api/webhook/route.ts': "if (event.type === 'customer.subscription.created') await resend.emails.send({ to, subject: 'Welcome' });\nif (event.type === 'customer.subscription.trial_will_end') await resend.emails.send({ to, subject: 'Your trial ends soon' });" }), want: 'pass' },
  { id: 'law-subscription-emails', name: 'no subscriptions', evidence: P({ 'src/a.ts': 'export {}' }), want: 'pass' },

  { id: 'law-eu-withdrawal-button', name: 'direct checkout with no withdrawal function', evidence: P(SUB_CHECKOUT), want: 'warn' },
  { id: 'law-eu-withdrawal-button', name: 'withdrawal button present', evidence: P({ ...SUB_CHECKOUT, 'app/orders/page.tsx': 'export default () => <button>Withdraw from contract here</button>;' }), want: 'pass' },
  { id: 'law-eu-withdrawal-button', name: 'no checkout', evidence: P({ 'src/a.ts': 'export {}' }), want: 'pass' },

  { id: 'law-digital-withdrawal-waiver', name: 'subscription checkout with no immediate-start consent', evidence: P(SUB_CHECKOUT), want: 'warn' },
  { id: 'law-digital-withdrawal-waiver', name: 'immediate-start consent shown', evidence: P({ ...SUB_CHECKOUT, 'components/Consent.tsx': 'export default () => <label>I want access now and understand I lose the right to withdraw once it starts.</label>;' }), want: 'pass' },
  { id: 'law-digital-withdrawal-waiver', name: 'no checkout', evidence: P({ 'src/a.ts': 'export {}' }), want: 'pass' },

  { id: 'law-german-checkout-buttons', name: 'German subscription with no cancel button', evidence: P({ ...SUB_CHECKOUT, 'locales/de.json': { title: 'Abonnement', buy: 'Weiter' } }), want: 'fail' },
  { id: 'law-german-checkout-buttons', name: 'German buttons present', evidence: P({ ...SUB_CHECKOUT, 'locales/de.json': { title: 'Abonnement', buy: 'Zahlungspflichtig bestellen', cancel: 'Verträge hier kündigen' } }), want: 'pass' },
  { id: 'law-german-checkout-buttons', name: 'English only', evidence: P(SUB_CHECKOUT), want: 'pass' },

  { id: 'law-hidden-fees', name: 'service fee added at checkout', evidence: P({ 'lib/cart.ts': 'export function total(subtotal) { const serviceFee = subtotal * 0.05; return subtotal + serviceFee; }' }), want: 'warn' },
  { id: 'law-hidden-fees', name: 'false alarm: Stripe Connect application fee', evidence: P({ 'app/api/checkout/route.ts': 'stripe.checkout.sessions.create({ line_items, payment_intent_data: { application_fee_amount: 100 } });' }), want: 'pass' },

  { id: 'law-card-surcharge', name: 'card fee added', evidence: P({ 'lib/cart.ts': 'export function total(amount) { const cardFee = amount * 0.03; return amount + cardFee; }' }), want: 'warn' },
  { id: 'law-card-surcharge', name: 'no surcharge', evidence: P({ 'lib/cart.ts': 'export const total = (amount) => amount;' }), want: 'pass' },

  { id: 'law-prechecked-boxes', name: 'marketing opt-in starts as true', evidence: P({ 'components/Signup.tsx': 'const [marketingOptIn, setMarketingOptIn] = useState(true);\nexport default () => <input type="checkbox" checked={marketingOptIn} />;' }), want: 'fail' },
  { id: 'law-prechecked-boxes', name: 'false alarm: remember me starts ticked', evidence: P({ 'components/Login.tsx': 'const [remember, setRemember] = useState(true);\nexport default () => <label><input type="checkbox" checked={remember} /> Remember me</label>;' }), want: 'pass' },

  { id: 'law-signup-clickwrap', name: 'sign-up with no terms wording', evidence: P({ 'app/signup.tsx': SIGNUP }), want: 'fail' },
  { id: 'law-signup-clickwrap', name: 'sign-up with linked terms wording', evidence: P({ 'app/signup.tsx': `${SIGNUP}\nexport default () => <p>By creating an account, you agree to our <Link href="/terms">Terms</Link></p>;` }), want: 'pass' },
  { id: 'law-signup-clickwrap', name: 'hosted Clerk sign-up', evidence: P({ 'app/sign-up/page.tsx': "import { SignUp } from '@clerk/nextjs';\nexport default () => <SignUp />;" }), want: 'manual' },
  { id: 'law-signup-clickwrap', name: 'no accounts', evidence: P({ 'src/a.ts': 'export {}' }), want: 'pass' },

  // AI
  { id: 'law-ai-chat-disclosure', name: 'AI chat with no disclosure', evidence: P({ 'package.json': pk({ ai: '^5.0.0' }), 'app/chat/page.tsx': CHAT_PAGE }), want: 'warn' },
  { id: 'law-ai-chat-disclosure', name: 'false alarm: system prompt is not a disclosure', evidence: P({ 'app/chat/page.tsx': CHAT_PAGE, 'app/api/chat/route.ts': "const system = 'You are a helpful AI assistant';\nexport const POST = () => streamText({ model, system });" }), want: 'warn' },
  { id: 'law-ai-chat-disclosure', name: 'AI chat with disclosure', evidence: P({ 'app/chat/page.tsx': CHAT_PAGE.replace('<div>{', '<div><p>You are chatting with an AI assistant.</p>{') }), want: 'pass' },
  { id: 'law-ai-chat-disclosure', name: 'no AI', evidence: P({ 'src/a.ts': 'export {}' }), want: 'pass' },

  { id: 'law-companion-chatbot', name: 'companion persona with no crisis handling', evidence: P({ 'lib/companion.ts': `const systemPrompt = "Your name is Mia, the user's companion. Stay in character.";\n${LLM_CALL}` }), want: 'warn' },
  { id: 'law-companion-chatbot', name: 'companion with disclosure and crisis referral', evidence: P({ 'lib/companion.ts': `const systemPrompt = "Your name is Mia, the user's companion. Stay in character.";\n${LLM_CALL}\nconst crisis = /suicide|self-harm/;`, 'app/chat.tsx': 'export default () => <p>Mia is an AI companion, not a person. In crisis? Call 988.</p>;' }), want: 'manual' },
  { id: 'law-companion-chatbot', name: 'plain AI summariser', evidence: P({ 'lib/summary.ts': LLM_CALL }), want: 'pass' },

  { id: 'law-ai-content-labels', name: 'image generation with no label', evidence: P({ 'app/api/image/route.ts': "export const POST = async () => openai.images.generate({ model: 'gpt-image-1', prompt });" }), want: 'warn' },
  { id: 'law-ai-content-labels', name: 'image generation with label', evidence: P({ 'app/api/image/route.ts': "export const POST = async () => openai.images.generate({ model: 'gpt-image-1', prompt });", 'components/Img.tsx': 'export default () => <span>AI-generated</span>;' }), want: 'pass' },
  { id: 'law-ai-content-labels', name: 'voice cloning', evidence: P({ 'lib/voice.ts': 'export const clone = (files) => elevenlabs.voices.add({ name, files });' }), want: 'warn' },
  { id: 'law-ai-content-labels', name: 'no generation', evidence: P({ 'src/a.ts': 'export {}' }), want: 'pass' },

  { id: 'law-ai-vendor-disclosure', name: 'policy never mentions AI', evidence: P({ 'package.json': pk({ openai: '^5.0.0' }), 'lib/ai.ts': LLM_CALL }, policy('We collect your email to run the service.')), want: 'warn' },
  { id: 'law-ai-vendor-disclosure', name: 'policy names OpenAI', evidence: P({ 'package.json': pk({ openai: '^5.0.0' }), 'lib/ai.ts': LLM_CALL }, policy('We send your messages to OpenAI to generate answers.')), want: 'pass' },
  { id: 'law-ai-vendor-disclosure', name: 'policy kept in the repo (web/privacy.html) names the AI provider', evidence: P({ 'package.json': pk({ openai: '^5.0.0' }), 'lib/ai.ts': LLM_CALL, 'web/privacy.html': `<html><body><h1>Privacy policy</h1><p>${'We collect your email address and the messages you write so the service works. '.repeat(5)}We send your messages to OpenAI to generate answers.</p><script>var x = 'OpenAI';</script></body></html>` }), want: 'pass' },
  { id: 'law-ai-vendor-disclosure', name: 'policy kept in the repo (docs/privacy.md) never mentions AI', evidence: P({ 'package.json': pk({ openai: '^5.0.0' }), 'lib/ai.ts': LLM_CALL, 'docs/privacy.md': `# Privacy policy\n\n${'We collect your email address so you can sign in and so we can reach you about your account. '.repeat(5)}` }), want: 'warn' },
  { id: 'law-ai-vendor-disclosure', name: 'no policy text', evidence: P({ 'package.json': pk({ openai: '^5.0.0' }), 'lib/ai.ts': LLM_CALL }), want: 'manual' },

  { id: 'law-automated-decisions', name: 'AI screens job candidates', evidence: P({ 'app/api/screen/route.ts': `${LLM_CALL}\nexport async function screen(candidate) { const r = await ask(candidate.resume); if (r.score > 7) approve(candidate); }` }), want: 'manual' },
  { id: 'law-automated-decisions', name: 'AI summariser only', evidence: P({ 'lib/summary.ts': LLM_CALL }), want: 'pass' },

  // children
  { id: 'law-kids-ads', name: 'kids app with ad SDK', evidence: P(expo({ 'react-native-google-mobile-ads': '^14.0.0' }, { name: 'Kids Learning Games', slug: 'kids', description: 'Fun learning games for kids ages 3-8' })), want: 'warn' },
  { id: 'law-kids-ads', name: 'kids app with accounts and no ads', evidence: P({ ...expo({}, { name: 'Kids Learning Games', slug: 'kids' }), 'app/signup.tsx': SIGNUP }), want: 'manual' },
  { id: 'law-kids-ads', name: 'false alarm: props.children in an ordinary app', evidence: P({ ...expo({ 'react-native-google-mobile-ads': '^14.0.0' }), 'components/Card.tsx': 'export default (props) => <View>{props.children}</View>;' }), want: 'pass' },

  { id: 'law-neutral-age-screen', name: 'I am 13 or older checkbox', evidence: P({ 'app/age.tsx': 'export default () => <View><Checkbox onPress={confirm} /><Text>I am 13 or older</Text></View>;' }), want: 'warn' },
  { id: 'law-neutral-age-screen', name: 'date of birth with no default', evidence: P({ 'app/age.tsx': 'const [dateOfBirth, setDob] = useState(null);' }), want: 'pass' },

  { id: 'law-age-signals', name: 'mobile app with accounts and no age signal', evidence: P({ ...expo(), 'app/signup.tsx': SIGNUP }), want: 'manual' },
  { id: 'law-age-signals', name: 'mobile app requests age range', evidence: P({ ...expo(), 'app/signup.tsx': SIGNUP, 'lib/age.ts': 'export const range = () => DeclaredAgeRange.requestAgeRange([13, 16, 18]);' }), want: 'pass' },
  { id: 'law-age-signals', name: 'web app', evidence: P({ 'package.json': pk({ next: '15.0.0' }), 'app/signup.tsx': SIGNUP }), want: 'pass' },

  { id: 'law-adult-age-verification', name: 'NSFW toggle with no age verification', evidence: P({ 'app/settings.tsx': 'const prefs = { showNsfw: true };' }), want: 'warn' },
  { id: 'law-adult-age-verification', name: 'NSFW toggle with Yoti', evidence: P({ 'app/settings.tsx': 'const prefs = { showNsfw: true };\nawait yoti.startAgeCheck();' }), want: 'manual' },
  { id: 'law-adult-age-verification', name: 'false alarm: report reasons list', evidence: P({ 'components/Report.tsx': "export const reasons = ['Spam', 'Sexually explicit', 'Harassment'];" }), want: 'pass' },

  // user content
  { id: 'law-dmca-takedown', name: 'photo uploads', evidence: P({ 'app/new.tsx': 'const r = await ImagePicker.launchImageLibraryAsync();' }), want: 'manual' },
  { id: 'law-dmca-takedown', name: 'no uploads', evidence: P({ 'src/a.ts': 'export {}' }), want: 'pass' },

  { id: 'law-online-safety-duties', name: 'users message each other', evidence: P({ 'app/chat/[id].tsx': "await supabase.from('messages').insert({ body, to });" }), want: 'manual' },
  { id: 'law-online-safety-duties', name: 'no user-to-user features', evidence: P({ 'src/a.ts': 'export {}' }), want: 'pass' },

  { id: 'law-delete-own-posts', name: 'posts with no delete', evidence: P({ 'app/new-post.tsx': "await supabase.from('posts').insert({ body });" }), want: 'warn' },
  { id: 'law-delete-own-posts', name: 'posts with delete', evidence: P({ 'app/new-post.tsx': "await supabase.from('posts').insert({ body });", 'app/post.tsx': "await supabase.from('posts').delete().eq('id', id);" }), want: 'pass' },

  { id: 'law-reviews', name: 'review link only after a high rating', evidence: P({ 'app/rate.tsx': 'if (rating >= 4) { await StoreReview.requestReview(); } else { openFeedbackForm(); }' }), want: 'warn' },
  { id: 'law-reviews', name: 'hard-coded testimonials', evidence: P({ 'components/Testimonials.tsx': "const testimonials = [{ name: 'Ann', quote: 'Great!', rating: 5 }];" }), want: 'manual' },
  { id: 'law-reviews', name: 'no reviews', evidence: P({ 'src/a.ts': 'export {}' }), want: 'pass' },

  { id: 'law-fake-urgency', name: 'random viewer count', evidence: P({ 'components/Viewers.tsx': 'const viewers = Math.floor(Math.random() * 20) + 5;\nexport default () => <p>{viewers} people are viewing this</p>;' }), want: 'warn' },
  { id: 'law-fake-urgency', name: 'false alarm: Math.random in a confetti animation', evidence: P({ 'components/Confetti.tsx': 'const x = Math.random() * width; const rotate = Math.random() * 360;' }), want: 'pass' },

  { id: 'law-gift-card-expiry', name: 'gift card expires after a year', evidence: P({ 'lib/giftcards.ts': 'export const issue = () => ({ giftCard: code, expiresAt: addYears(new Date(), 1) });' }), want: 'warn' },
  { id: 'law-gift-card-expiry', name: 'gift card without expiry', evidence: P({ 'lib/giftcards.ts': 'export const issue = () => ({ giftCard: code, balance });' }), want: 'pass' },

  // licences
  { id: 'law-copyleft-licenses', name: 'AGPL package shipped', evidence: P({ 'package.json': pk({ ghostscript4js: '1.0.0' }), 'package-lock.json': lock([['ghostscript4js', 'AGPL-3.0', false], ['react', 'MIT', false]]) }), want: 'fail' },
  { id: 'law-copyleft-licenses', name: 'GPL package shipped', evidence: P({ 'package.json': pk({ gpllib: '1.0.0' }), 'package-lock.json': lock([['gpllib', 'GPL-3.0', false]]) }), want: 'warn' },
  { id: 'law-copyleft-licenses', name: 'GPL package from an installed yarn project', evidence: P({ 'package.json': pk({ gpllib: '^1.0.0' }, { devlib: '^1.0.0' }), 'yarn.lock': 'gpllib@^1.0.0:\n  version "1.0.0"\n\ndevlib@^1.0.0:\n  version "2.0.0"\n', 'node_modules/gpllib/package.json': { name: 'gpllib', version: '1.0.0', license: 'GPL-3.0' }, 'node_modules/devlib/package.json': { name: 'devlib', version: '2.0.0', license: 'AGPL-3.0' } }), want: 'warn' },
  { id: 'law-copyleft-licenses', name: 'Flutter lockfile with no licences needs a manual check', evidence: P({ 'pubspec.yaml': 'name: app', 'pubspec.lock': 'packages:\n  http:\n    dependency: "direct main"\n    source: hosted\n    version: "1.2.0"\n' }), want: 'manual' },
  { id: 'law-copyleft-licenses', name: 'false alarm: GPL only in dev tools and dual licences', evidence: P({ 'package.json': pk({ jszip: '1.0.0' }), 'package-lock.json': lock([['jszip', '(MIT OR GPL-3.0-or-later)', false], ['gpltool', 'GPL-3.0', true]]) }), want: 'pass' },

  { id: 'law-oss-notices', name: 'mobile app with no notices', evidence: P({ ...expo({ react: '19.0.0' }), 'package-lock.json': lock([['react', 'MIT', false]]) }), want: 'warn' },
  { id: 'law-oss-notices', name: 'mobile app with notices file', evidence: P({ ...expo({ react: '19.0.0' }), 'package-lock.json': lock([['react', 'MIT', false]]), 'THIRD_PARTY_NOTICES.txt': 'react MIT' }), want: 'pass' },

  { id: 'law-font-licenses', name: 'bundled Gotham font', evidence: P({ 'app/_layout.tsx': "useFonts({ 'Gotham-Bold': require('../assets/fonts/Gotham-Bold.otf') });" }), want: 'manual' },
  { id: 'law-font-licenses', name: 'open font', evidence: P({ 'app/_layout.tsx': "useFonts({ Inter: require('../assets/fonts/Inter-Regular.ttf') });" }), want: 'pass' },

  { id: 'law-scraping', name: 'crawler fetching other sites', evidence: P({ 'package.json': pk({ crawlee: '^3.0.0' }), 'lib/crawl.ts': "export async function crawl(url) { const html = await fetch(url).then((r) => r.text()); return html; }" }), want: 'manual' },
  { id: 'law-scraping', name: 'false alarm: cheerio parsing own email HTML', evidence: P({ 'package.json': pk({ cheerio: '^1.0.0' }), 'lib/email.ts': 'export const text = (html) => cheerio.load(html).text();' }), want: 'pass' },

  // sensitive data
  { id: 'law-biometric-consent', name: 'face SDK with no notice', evidence: P({ 'package.json': pk({ 'face-api.js': '^0.22.0' }), 'lib/face.ts': 'const d = await faceapi.detectSingleFace(img).withFaceDescriptor();' }), want: 'warn' },
  { id: 'law-biometric-consent', name: 'face SDK with biometric notice', evidence: P({ 'package.json': pk({ 'face-api.js': '^0.22.0' }), 'app/consent.tsx': 'export default () => <p>We collect biometric data (a scan of your face geometry) to verify you.</p>;' }), want: 'manual' },
  { id: 'law-biometric-consent', name: 'false alarm: Face ID unlock on device', evidence: P(expo({ 'expo-local-authentication': '^15.0.0' })), want: 'pass' },

  { id: 'law-health-data', name: 'health app with Meta SDK', evidence: P(expo({ 'react-native-health': '^1.19.0', 'react-native-fbsdk-next': '^13.0.0' })), want: 'warn' },
  { id: 'law-health-data', name: 'health fields without trackers', evidence: P({ 'supabase/migrations/001.sql': 'create table entries (id uuid, symptoms text, medication text, diagnosis text);' }), want: 'manual' },
  { id: 'law-health-data', name: 'false alarm: one allergies field in a recipe app', evidence: P({ 'lib/recipe.ts': 'export const filter = (recipes, allergies) => recipes;' }), want: 'pass' },

  { id: 'law-sensitive-data-consent', name: 'religion and ethnicity columns', evidence: P({ 'supabase/migrations/001.sql': 'create table profiles (id uuid, religion text, ethnicity text);' }), want: 'warn' },
  { id: 'law-sensitive-data-consent', name: 'no sensitive fields', evidence: P({ 'supabase/migrations/001.sql': 'create table profiles (id uuid, name text);' }), want: 'pass' },

  { id: 'law-location-data-sale', name: 'location with a location-data SDK', evidence: P(expo({ 'expo-location': '^19.0.0', 'react-native-radar': '^3.0.0' })), want: 'warn' },
  { id: 'law-location-data-sale', name: 'location with an ad SDK', evidence: P(expo({ 'expo-location': '^19.0.0', 'react-native-google-mobile-ads': '^14.0.0' })), want: 'manual' },
  { id: 'law-location-data-sale', name: 'location only', evidence: P(expo({ 'expo-location': '^19.0.0' })), want: 'pass' },

  { id: 'law-ssn-handling', name: 'SSN in a URL', evidence: P({ 'lib/lookup.ts': 'export const find = (ssn) => fetch(`/api/lookup?ssn=${ssn}`);' }), want: 'fail' },
  { id: 'law-ssn-handling', name: 'SSN stored with no masking', evidence: P({ 'lib/user.ts': "export const save = (ssn) => db.from('people').insert({ ssn });" }), want: 'warn' },
  { id: 'law-ssn-handling', name: 'no SSN', evidence: P({ 'src/a.ts': 'export {}' }), want: 'pass' },

  { id: 'law-card-data', name: 'card number column', evidence: P({ 'supabase/migrations/001.sql': 'create table cards (id uuid, card_number text, cvv text);' }), want: 'fail' },
  { id: 'law-card-data', name: 'Stripe CardField', evidence: P({ 'app/pay.tsx': 'export default () => <CardField postalCodeEnabled />;' }), want: 'pass' },

  { id: 'law-sca-payments', name: 'legacy Charges API', evidence: P({ 'app/api/pay/route.ts': 'await stripe.charges.create({ amount, currency, source: token });' }), want: 'fail' },
  { id: 'law-sca-payments', name: 'Payment Intents', evidence: P({ 'app/api/pay/route.ts': 'await stripe.paymentIntents.create({ amount, currency });' }), want: 'pass' },

  { id: 'law-security-privacy-claims', name: 'claims end-to-end encryption with no crypto', evidence: P({ 'app/home.tsx': 'export default () => <p>All messages are end-to-end encrypted.</p>;' }), want: 'warn' },
  { id: 'law-security-privacy-claims', name: 'claim backed by a crypto library', evidence: P({ 'package.json': pk({ tweetnacl: '^1.0.3' }), 'app/home.tsx': 'export default () => <p>All messages are end-to-end encrypted.</p>;' }), want: 'pass' },

  // tracking
  { id: 'law-sdk-before-consent', name: 'PostHog starts with no consent and no banner', evidence: P({ 'app/providers.tsx': "posthog.init('phc_key', { api_host: 'https://eu.posthog.com' });" }), want: 'fail' },
  { id: 'law-sdk-before-consent', name: 'banner installed but PostHog not gated', evidence: P({ 'package.json': pk({ 'react-cookie-consent': '^9.0.0' }), 'app/providers.tsx': "posthog.init('phc_key');" }), want: 'warn' },
  { id: 'law-sdk-before-consent', name: 'PostHog starts after consent', evidence: P({ 'app/providers.tsx': "if (cookieConsent === 'accepted') posthog.init('phc_key');" }), want: 'pass' },

  { id: 'law-session-replay', name: 'LogRocket with no masking or consent', evidence: P({ 'package.json': pk({ logrocket: '^9.0.0' }), 'app/init.ts': "LogRocket.init('app/id');" }), want: 'warn' },
  { id: 'law-session-replay', name: 'LogRocket masked and gated', evidence: P({ 'package.json': pk({ logrocket: '^9.0.0' }), 'app/init.ts': "if (hasConsent) LogRocket.init('app/id', { dom: { inputSanitizer: true } });" }), want: 'pass' },

  { id: 'law-pixel-advanced-matching', name: 'email passed to Meta Pixel', evidence: P({ 'app/pixel.ts': "fbq('init', '123456', { em: user.email });" }), want: 'warn' },
  { id: 'law-pixel-advanced-matching', name: 'plain pixel init', evidence: P({ 'app/pixel.ts': "fbq('init', '123456');" }), want: 'pass' },

  { id: 'law-chat-widget-notice', name: 'Intercom with no notice', evidence: P({ 'package.json': pk({ 'react-use-intercom': '^5.0.0' }) }), want: 'manual' },
  { id: 'law-chat-widget-notice', name: 'Intercom with notice', evidence: P({ 'package.json': pk({ 'react-use-intercom': '^5.0.0' }), 'components/Help.tsx': 'export default () => <p>This chat is recorded and shared with Intercom.</p>;' }), want: 'pass' },

  // privacy rights and data handling
  { id: 'law-data-rights-requests', name: 'accounts with no export or request route', evidence: P({ 'app/signup.tsx': SIGNUP }), want: 'manual' },
  { id: 'law-data-rights-requests', name: 'policy explains requests', evidence: P({ 'app/signup.tsx': SIGNUP }, policy('You can request a copy of your data by emailing help@shop.example.')), want: 'pass' },
  { id: 'law-data-rights-requests', name: 'export button', evidence: P({ 'app/signup.tsx': SIGNUP, 'app/settings.tsx': 'export const exportUserData = () => api.get("/me/export");' }), want: 'pass' },

  { id: 'law-deletion-erases-data', name: 'soft delete only', evidence: P({ 'app/settings.tsx': "export async function deleteAccount(id) { await db.from('profiles').update({ deleted_at: new Date() }).eq('id', id); }" }), want: 'warn' },
  { id: 'law-deletion-erases-data', name: 'hard delete', evidence: P({ 'app/api/delete-account/route.ts': 'export async function deleteAccount(id) { await supabase.auth.admin.deleteUser(id); }' }), want: 'pass' },

  { id: 'law-data-retention', name: 'accounts with no clean-up job', evidence: P({ 'package.json': pk({ '@supabase/supabase-js': '^2.0.0' }), 'app/signup.tsx': SIGNUP }), want: 'manual' },
  { id: 'law-data-retention', name: 'scheduled purge', evidence: P({ 'package.json': pk({ '@supabase/supabase-js': '^2.0.0' }), 'app/signup.tsx': SIGNUP, 'supabase/migrations/002.sql': "select cron.schedule('purge-logs', '0 3 * * *', $$delete from logs where created_at < now() - interval '90 days'$$);" }), want: 'pass' },

  { id: 'law-breach-response', name: 'stores accounts', evidence: P({ 'app/signup.tsx': SIGNUP }), want: 'manual' },
  { id: 'law-breach-response', name: 'static site', evidence: P({ 'src/a.ts': 'export {}' }), want: 'pass' },

  { id: 'law-vendor-contracts', name: 'uses Stripe', evidence: P({ 'package.json': pk({ stripe: '^17.0.0' }) }), want: 'manual' },
  { id: 'law-vendor-contracts', name: 'no vendors', evidence: P({ 'src/a.ts': 'export {}' }), want: 'pass' },

  { id: 'law-transfer-disclosure', name: 'policy silent on transfers', evidence: P({ 'package.json': pk({ stripe: '^17.0.0' }) }, policy('We use Stripe for payments.')), want: 'warn' },
  { id: 'law-transfer-disclosure', name: 'policy covers transfers', evidence: P({ 'package.json': pk({ stripe: '^17.0.0' }) }, policy('Stripe processes data in the US under the Data Privacy Framework.')), want: 'pass' },

  { id: 'law-non-adequate-transfers', name: 'DeepSeek API', evidence: P({ 'lib/ai.ts': "export const ask = (q) => fetch('https://api.deepseek.com/chat/completions', { method: 'POST', body: q });" }), want: 'warn' },
  { id: 'law-non-adequate-transfers', name: 'no such providers', evidence: P({ 'src/a.ts': 'export {}' }), want: 'pass' },

  // sector rules
  { id: 'law-fintech-glba', name: 'Plaid Link', evidence: P({ 'package.json': pk({ 'react-plaid-link': '^3.0.0' }) }), want: 'manual' },
  { id: 'law-fintech-glba', name: 'no bank connections', evidence: P({ 'src/a.ts': 'export {}' }), want: 'pass' },
  { id: 'law-background-checks', name: 'Checkr', evidence: P({ 'package.json': pk({ checkr: '^1.0.0' }) }), want: 'manual' },
  { id: 'law-background-checks', name: 'none', evidence: P({ 'src/a.ts': 'export {}' }), want: 'pass' },
  { id: 'law-data-broker', name: 'Apollo enrichment', evidence: P({ 'lib/enrich.ts': "export const enrich = (email) => fetch('https://api.apollo.io/v1/people/match', { method: 'POST' });" }), want: 'manual' },
  { id: 'law-data-broker', name: 'none', evidence: P({ 'src/a.ts': 'export {}' }), want: 'pass' },
  { id: 'law-medical-claims', name: 'detects skin cancer claim', evidence: P({ 'app/home.tsx': 'export default () => <p>Our app detects skin cancer from a photo.</p>;' }), want: 'warn' },
  { id: 'law-medical-claims', name: 'wellness wording', evidence: P({ 'app/home.tsx': 'export default () => <p>Track your daily steps.</p>;' }), want: 'pass' },
  { id: 'law-cra-vulnerability-reporting', name: 'mobile app', evidence: P(expo()), want: 'manual' },
  { id: 'law-cra-vulnerability-reporting', name: 'web app', evidence: P({ 'package.json': pk({ next: '15.0.0' }) }), want: 'pass' },
  { id: 'law-connected-device-data', name: 'Bluetooth device app', evidence: P(expo({ 'react-native-ble-plx': '^3.0.0' })), want: 'manual' },
  { id: 'law-connected-device-data', name: 'no device libraries', evidence: P(expo()), want: 'pass' },
];
