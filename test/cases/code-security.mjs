// Cases for checks/code-security.mjs. Each runs the real project collector on a few small files.
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { project } from './build.mjs';

const NEXT = { name: 'app', dependencies: { next: '15.5.7', react: '19.2.1' } };
const pkg = (deps = {}, dev = {}) => ({ name: 'app', dependencies: { ...NEXT.dependencies, ...deps }, devDependencies: dev });
const c = (id, name, files, want) => ({ id, name, evidence: () => project({ 'package.json': NEXT, ...files }), want });
const lock = (pkgs) => ({ name: 'app', lockfileVersion: 3, packages: { '': {}, ...Object.fromEntries(pkgs.map(([n, v, extra]) => [`node_modules/${n}`, { version: v, ...extra }])) } });
const MIG = 'supabase/migrations/001_init.sql';
const route = (body) => ({ 'app/api/x/route.ts': body });
// A local OSV copy in the shape scripts/update-osv.mjs writes.
const osv = (ecosystems) => {
  const dir = mkdtempSync(join(tmpdir(), 'osv-'));
  for (const [ecosystem, packages] of Object.entries(ecosystems)) writeFileSync(join(dir, `${ecosystem}.json`), JSON.stringify({ ecosystem, fetchedAt: new Date().toISOString(), records: 1, packages }));
  return dir;
};
const OSV = osv({
  npm: {
    lodash: [{ id: 'GHSA-p6mc-m468-83gw', aliases: ['CVE-2020-8203'], summary: 'Prototype Pollution in lodash', severity: 'HIGH', ranges: [[{ introduced: '3.7.0' }, { fixed: '4.17.19' }]], versions: [], fixed: ['4.17.19'] }],
    next: [{ id: 'GHSA-pre', aliases: [], summary: 'Canary-only bug', severity: 'MODERATE', ranges: [[{ introduced: '15.0.0-canary.0' }, { last_affected: '15.0.0-rc.1' }]], versions: [], fixed: [] }],
  },
  PyPI: { Django: [{ id: 'PYSEC-2023-225', aliases: ['CVE-2023-46695'], summary: 'Denial of service in UsernameField', severity: null, ranges: [], versions: ['4.2.6', '4.2.5'], fixed: ['4.2.7'] }] },
});
const withOsv = (files, dir = OSV) => async () => ({ ...(await project({ 'package.json': NEXT, ...files })), osvDir: dir });

export const cases = [
  // ---------- Supabase policies
  c('code-supabase-open-policies', 'owner-scoped policies pass', { [MIG]: `create table profiles (id uuid primary key, user_id uuid, email text);
alter table profiles enable row level security;
create policy "own" on profiles for select using (auth.uid() = user_id);
create policy "own update" on profiles for update using (auth.uid() = user_id) with check (auth.uid() = user_id);` }, 'pass'),
  c('code-supabase-open-policies', 'update using (true) fails', { [MIG]: `create table profiles (id uuid primary key, user_id uuid, role text);
alter table profiles enable row level security;
create policy "anyone edits" on profiles for update using (true);` }, 'fail'),
  c('code-supabase-open-policies', 'select using (true) on a table with email fails', { [MIG]: `create table customers (id uuid primary key, email text, phone text);
alter table customers enable row level security;
create policy "read all" on customers for select using (true);` }, 'fail'),
  c('code-supabase-open-policies', 'false alarm: public products readable by all and a waitlist insert pass', { [MIG]: `create table products (id uuid primary key, title text, price int);
alter table products enable row level security;
create policy "public read" on products for select using (true);
create table waitlist (id uuid primary key, email text);
alter table waitlist enable row level security;
create policy "join" on waitlist for insert with check (true);` }, 'pass'),
  c('code-supabase-open-policies', 'authenticated-only role check on messages warns', { [MIG]: `create table messages (id uuid primary key, body text);
alter table messages enable row level security;
create policy "signed in" on messages for select using (auth.role() = 'authenticated');` }, 'warn'),

  // ---------- views
  c('code-supabase-views', 'view with security_invoker passes', { [MIG]: `create table orders (id uuid, user_id uuid);
alter table orders enable row level security;
create view my_orders with (security_invoker = true) as select * from orders;` }, 'pass'),
  c('code-supabase-views', 'view over an RLS table without invoker fails', { [MIG]: `create table orders (id uuid, user_id uuid);
alter table orders enable row level security;
create view order_list as select * from orders;` }, 'fail'),
  c('code-supabase-views', 'view fixed by a later alter view passes', { [MIG]: `create table orders (id uuid);
alter table orders enable row level security;
create view order_list as select * from orders;
alter view order_list set (security_invoker = true);` }, 'pass'),

  // ---------- definer functions
  c('code-supabase-definer-functions', 'trigger function is ignored', { [MIG]: `create function public.handle_new_user() returns trigger language plpgsql security definer set search_path = '' as $$ begin insert into public.profiles (id) values (new.id); return new; end; $$;` }, 'pass'),
  c('code-supabase-definer-functions', 'definer RPC with no caller check warns', { [MIG]: `create or replace function public.get_all_emails() returns setof text language sql security definer as $$ select email from auth.users; $$;` }, 'warn'),
  c('code-supabase-definer-functions', 'definer RPC revoked from anon passes', { [MIG]: `create function public.admin_stats() returns int language sql security definer as $$ select 1; $$;
revoke execute on function public.admin_stats from public, anon;` }, 'pass'),

  c('code-supabase-definer-functions', 'revoked from PUBLIC only still warns: Supabase grants anon directly', { [MIG]: `create function public.admin_stats() returns int language sql security definer as $$ select 1; $$;
revoke all on function public.admin_stats() from public;` }, 'warn'),
  c('code-supabase-definer-functions', 'a later grant to anon reopens a revoked function', { [MIG]: `create function public.list_users() returns setof text language sql security definer as $$ select email from auth.users; $$;
revoke execute on function public.list_users() from public, anon, authenticated;
grant execute on function public.list_users() to anon;` }, 'warn'),
  c('code-supabase-definer-functions', 'drop and re-create after a revoke restores the default grant', { [MIG]: `create function public.list_users() returns setof text language sql security definer as $$ select 1; $$;
revoke execute on function public.list_users() from public, anon;
drop function public.list_users();
create function public.list_users() returns setof text language sql security definer as $$ select email from auth.users; $$;` }, 'warn'),
  c('code-supabase-definer-functions', 'false alarm: create or replace keeps an earlier revoke, and one revoke can name several functions', { [MIG]: `create function public.a(x int) returns int language sql security definer as $$ select 1; $$;
create function public.b() returns int language sql security definer as $$ select 2; $$;
revoke execute on function public.a(int), public.b() from public, anon;
create or replace function public.a(x int) returns int language sql security definer as $$ select 3; $$;` }, 'pass'),
  c('code-supabase-definer-functions', 'false alarm: default privileges revoked before the function is created', { [MIG]: `alter default privileges in schema public revoke execute on functions from public, anon;
create function public.a() returns int language sql security definer as $$ select 1; $$;` }, 'pass'),

  // ---------- shared secrets that fail open
  c('code-secret-unset-open', 'cron route checks the secret only when it is set', route("export async function GET(req) {\n  const secret = process.env.CRON_SECRET;\n  if (secret && req.headers.get('authorization') !== secret) return new Response(null, { status: 401 });\n  await runJobs();\n}"), 'warn'),
  c('code-secret-unset-open', 'verify helper returns true when the secret is missing', { 'server/verify.js': "export function verifyWebhook(req) {\n  const expected = process.env.WEBHOOK_SECRET;\n  if (!expected) return true;\n  return req.headers['x-signature'] === expected;\n}" }, 'warn'),
  c('code-secret-unset-open', 'SQL verify function and an RPC check that ignores errors', {
    [MIG]: `create function public.verify_cron(p_secret text) returns boolean language sql stable security definer set search_path = public as $$
  select coalesce((select cron_secret from private.app_config where id = 1), '') = ''
      or coalesce((select cron_secret from private.app_config where id = 1), '') = coalesce(p_secret, '');
$$;`,
    'supabase/functions/sweep/index.ts': "Deno.serve(async (req) => {\n  const cronOk = await admin.rpc('verify_cron', { p_secret: req.headers.get('x-cron-secret') ?? '' });\n  if (cronOk.data === false) return Response.json({ error: 'Not allowed.' }, { status: 401 });\n  return Response.json({ ok: true });\n});",
  }, 'warn'),
  c('code-secret-unset-open', 'false alarm: checks that refuse when the secret is missing pass', {
    'supabase/functions/shippo-webhook/index.ts': "Deno.serve(async (req) => {\n  const token = Deno.env.get('SHIPPO_WEBHOOK_TOKEN');\n  const given = new URL(req.url).searchParams.get('token') ?? '';\n  if (!token || given !== token) return Response.json({ error: 'Not allowed.' }, { status: 401 });\n  return Response.json({ ok: true });\n});",
    'supabase/functions/stripe-webhook/index.ts': "Deno.serve(async (req) => {\n  const secret = Deno.env.get('STRIPE_WEBHOOK_SECRET');\n  if (!secret) return new Response('Missing secret', { status: 500 });\n  return new Response('ok');\n});",
    'src/lib/push.ts': "export async function unregister() { const savedToken = await load(); if (!savedToken) return; await drop(savedToken); }",
  }, 'pass'),

  // ---------- PII readable by anon
  c('code-supabase-anon-pii', 'public-profile policy exposes email to signed-out visitors', { [MIG]: `create table profiles (id uuid primary key, handle text, email text, is_public boolean);
alter table profiles enable row level security;
create policy "public profiles" on profiles for select using (is_public);` }, 'warn'),
  c('code-supabase-anon-pii', 'policy written for anon on a table with phone numbers', { [MIG]: `create table sellers (id uuid primary key, name text, phone text, status text);
alter table sellers enable row level security;
create policy "browse" on sellers for select to anon using (status = 'active');` }, 'warn'),
  c('code-supabase-anon-pii', 'false alarm: anon may only select the public columns', { [MIG]: `create table profiles (id uuid primary key, handle text, email text, is_public boolean);
alter table profiles enable row level security;
create policy "public profiles" on profiles for select using (is_public);
revoke select on profiles from anon;
grant select (id, handle) on profiles to anon;` }, 'pass'),
  c('code-supabase-anon-pii', 'false alarm: the policy is for signed-in owners only', { [MIG]: `create table profiles (id uuid primary key, email text);
alter table profiles enable row level security;
create policy "own" on profiles for select to authenticated using (auth.uid() = id);` }, 'pass'),

  // ---------- buckets
  c('code-storage-buckets', 'public avatars bucket passes', { [MIG]: `insert into storage.buckets (id, name, public, file_size_limit) values ('avatars', 'avatars', true, 1048576);` }, 'pass'),
  c('code-storage-buckets', 'public id-documents bucket warns', { [MIG]: `insert into storage.buckets (id, name, public) values ('id-documents', 'id-documents', true);` }, 'warn'),
  c('code-storage-buckets', 'storage delete policy with no owner check fails', { [MIG]: `create policy "anyone deletes" on storage.objects for delete using (bucket_id = 'files');` }, 'fail'),

  // ---------- Firebase rules
  c('code-firebase-rules-scope', 'owner-scoped rules pass', { 'firestore.rules': `rules_version = '2';
service cloud.firestore { match /databases/{database}/documents {
  match /users/{userId} { allow read, write: if request.auth != null && request.auth.uid == userId; }
} }` }, 'pass'),
  c('code-firebase-rules-scope', 'signed-in-only write warns', { 'firestore.rules': `service cloud.firestore { match /databases/{database}/documents {
  match /posts/{id} { allow read, write: if request.auth != null; }
} }` }, 'warn'),
  c('code-firebase-rules-scope', 'test-mode date rule fails', { 'firestore.rules': `service cloud.firestore { match /databases/{database}/documents {
  match /{document=**} { allow read, write: if request.time < timestamp.date(2027, 1, 1); }
} }` }, 'fail'),
  c('code-firebase-rules-scope', 'storage rule with no condition fails', { 'storage.rules': `service firebase.storage { match /b/{bucket}/o { match /{allPaths=**} { allow read, write; } } }` }, 'fail'),

  // ---------- App Check
  { id: 'code-firebase-app-check', name: 'no Firebase passes', evidence: () => project({ 'package.json': NEXT }), want: 'pass' },
  { id: 'code-firebase-app-check', name: 'Firebase without App Check asks', evidence: () => project({ 'package.json': pkg({ firebase: '11.0.0' }), 'lib/fb.ts': "import { initializeApp } from 'firebase/app';\nexport const app = initializeApp({});" }), want: 'manual' },
  { id: 'code-firebase-app-check', name: 'Firebase with App Check passes', evidence: () => project({ 'package.json': pkg({ firebase: '11.0.0' }), 'lib/fb.ts': "import { initializeAppCheck } from 'firebase/app-check';\ninitializeAppCheck(app, {});" }), want: 'pass' },

  // ---------- other BaaS
  c('code-baas-open-defaults', 'Appwrite Role.any write fails', { 'lib/db.ts': "await db.createDocument(DB, COL, id, data, [Permission.write(Role.any())]);" }, 'fail'),
  c('code-baas-open-defaults', 'Appwrite read for any and write for the user passes', { 'lib/db.ts': "await db.createDocument(DB, COL, id, data, [Permission.read(Role.any()), Permission.write(Role.user(uid))]);" }, 'pass'),

  // ---------- AI key in client
  c('code-ai-key-in-client', 'dangerouslyAllowBrowser fails', { 'components/Chat.tsx': "'use client';\nimport OpenAI from 'openai';\nconst ai = new OpenAI({ apiKey: key, dangerouslyAllowBrowser: true });" }, 'fail'),
  c('code-ai-key-in-client', 'NEXT_PUBLIC_OPENAI_API_KEY fails', { 'lib/ai.ts': 'export const key = process.env.NEXT_PUBLIC_OPENAI_API_KEY;' }, 'fail'),
  c('code-ai-key-in-client', 'false alarm: public Supabase anon key and Stripe publishable key pass', { '.env.local': 'NEXT_PUBLIC_SUPABASE_URL=https://x.supabase.co\nNEXT_PUBLIC_SUPABASE_ANON_KEY=abc\nNEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk\n', 'app/api/chat/route.ts': "import OpenAI from 'openai';\nconst ai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });" }, 'pass'),
  { id: 'code-ai-key-in-client', name: 'AI SDK in an Expo screen warns', evidence: () => project({ 'package.json': { name: 'm', dependencies: { expo: '54.0.0', openai: '5.0.0' } }, 'app/chat.tsx': "import OpenAI from 'openai';\nconst ai = new OpenAI({ baseURL: proxy });" }), want: 'warn' },

  // ---------- Google key
  c('code-google-api-key', 'no Google key passes', { 'lib/a.ts': 'export const x = 1;' }, 'pass'),
  c('code-google-api-key', 'Google key asks about restrictions', { 'lib/maps.ts': `export const MAPS = '${'AIza'}${'Sy'}${'x'.repeat(33)}';` }, 'manual'),

  // ---------- CI secrets
  c('code-ci-secrets', 'secrets from the store pass', { '.github/workflows/ci.yml': 'jobs:\n  b:\n    env:\n      API_KEY: ${{ secrets.API_KEY }}\n' }, 'pass'),
  c('code-ci-secrets', 'literal token warns', { '.github/workflows/ci.yml': 'jobs:\n  b:\n    env:\n      DEPLOY_TOKEN: abcd1234efgh5678\n' }, 'warn'),
  c('code-ci-secrets', 'false alarm: compose with placeholder password passes', { 'docker-compose.yml': 'services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: postgres\n' }, 'pass'),

  // ---------- GitHub Actions
  c('code-github-actions', 'pinned and first-party actions pass', { '.github/workflows/ci.yml': 'on: push\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: tj-actions/changed-files@0123456789abcdef0123456789abcdef01234567\n' }, 'pass'),
  c('code-github-actions', 'third-party action on a tag warns', { '.github/workflows/ci.yml': 'on: push\njobs:\n  b:\n    steps:\n      - uses: tj-actions/changed-files@v45\n' }, 'warn'),
  c('code-github-actions', 'pull_request_target with head checkout fails', { '.github/workflows/pr.yml': 'on: pull_request_target\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n' }, 'fail'),

  // ---------- logging
  c('code-logged-secrets', 'logging a token warns', { 'app/api/login/route.ts': "export async function POST(req) { const { token } = await req.json(); console.log('token', token); }" }, 'warn'),
  c('code-logged-secrets', 'false alarm: a message that mentions a password passes', { 'app/api/login/route.ts': "export async function POST(req) { console.log('Invalid password for user', userId); }" }, 'pass'),

  // ---------- paid API auth / rate limit
  c('code-paid-api-auth', 'OpenAI route with no login warns', route("import OpenAI from 'openai';\nexport async function POST(req) { const { prompt } = await req.json(); return Response.json(await new OpenAI().chat.completions.create({ model: 'gpt-4o', messages: [{ role: 'user', content: prompt }], max_tokens: 500 })); }"), 'warn'),
  c('code-paid-api-auth', 'OpenAI route that reads the user passes', route("import OpenAI from 'openai';\nimport { auth } from '@clerk/nextjs/server';\nexport async function POST(req) { const { userId } = await auth(); if (!userId) return new Response(null, { status: 401 }); }"), 'pass'),
  c('code-paid-api-auth', 'false alarm: outbound Authorization header to OpenAI does not count as a login, but middleware protecting /api does', { 'app/api/x/route.ts': "export async function POST(req) { await fetch('https://api.openai.com/v1/chat/completions', { headers: { Authorization: `Bearer ${process.env.OPENAI_API_KEY}` } }); }", 'middleware.ts': "import { clerkMiddleware } from '@clerk/nextjs/server';\nexport default clerkMiddleware(async (auth) => { await auth.protect(); });\nexport const config = { matcher: ['/(api|trpc)(.*)'] };" }, 'pass'),
  c('code-paid-api-auth', 'false alarm: a public worker that only sends emails it claims from a queue passes', { 'supabase/functions/send-emails/index.ts': "import { Resend } from 'resend';\nDeno.serve(async () => {\n  const { data: rows } = await admin.rpc('claim_pending_emails', { n: 20 });\n  for (const row of rows ?? []) await new Resend(k).emails.send({ to: row.email });\n  return new Response('ok');\n});" }, 'pass'),
  c('code-paid-api-auth', 'a public route that sends whatever it is given still warns', { 'supabase/functions/send-email/index.ts': "import { Resend } from 'resend';\nDeno.serve(async (req) => {\n  const { to } = await req.json();\n  const { data } = await admin.rpc('log_email', { to });\n  await new Resend(k).emails.send({ to });\n  return new Response('ok');\n});" }, 'warn'),
  c('code-paid-api-rate-limit', 'false alarm: a worker that selects pending rows and marks them sent passes', route("import twilio from 'twilio';\nexport async function POST() {\n  const { data } = await supabase.from('sms_outbox').select('*').eq('status', 'pending').limit(50);\n  for (const m of data) { await client.messages.create({ to: m.to, body: m.body }); await supabase.from('sms_outbox').update({ status: 'sent' }).eq('id', m.id); }\n}"), 'pass'),
  c('code-paid-api-rate-limit', 'paid route with Upstash limiter passes', route("import Anthropic from '@anthropic-ai/sdk';\nimport { Ratelimit } from '@upstash/ratelimit';\nexport async function POST(req) { const { success } = await ratelimit.limit(ip); }"), 'pass'),
  c('code-paid-api-rate-limit', 'paid route with no limiter warns', route("import { Resend } from 'resend';\nexport async function POST(req) { await new Resend(k).emails.send({}); }"), 'warn'),

  // ---------- LLM limits
  c('code-llm-limits', 'call with max_tokens passes', route("import OpenAI from 'openai';\nexport async function POST() { await ai.chat.completions.create({ model: 'gpt-4o', messages, max_tokens: 400 }); }"), 'pass'),
  c('code-llm-limits', 'call without an output cap warns', route("import OpenAI from 'openai';\nexport async function POST() { await ai.chat.completions.create({ model: 'gpt-4o', messages }); }"), 'warn'),
  c('code-llm-limits', 'false alarm: options passed in a variable are not judged', route("import OpenAI from 'openai';\nexport async function POST() { await ai.chat.completions.create(params); }"), 'pass'),

  // ---------- agent loops
  c('code-agent-loops', 'while(true) around a model call warns', route("import OpenAI from 'openai';\nexport async function POST() { while (true) { const r = await ai.chat.completions.create({ messages, max_tokens: 100 }); if (!r.tool_calls) break; } }"), 'warn'),
  c('code-agent-loops', 'loop with a step counter passes', route("import OpenAI from 'openai';\nexport async function POST() { let step = 0; while (true) { step++; if (step >= 10) break; await ai.chat.completions.create({ messages, max_tokens: 100 }); } }"), 'pass'),

  // ---------- SMS
  c('code-sms-pumping', 'open Twilio route warns', { 'app/api/otp/route.ts': "import twilio from 'twilio';\nexport async function POST(req) { const { phone } = await req.json(); await client.messages.create({ to: phone, body: 'code' }); }" }, 'warn'),
  c('code-sms-pumping', 'Twilio route with a limit passes', { 'app/api/otp/route.ts': "import twilio from 'twilio';\nexport async function POST(req) { await ratelimit.limit(ip); await client.messages.create({ to: phone }); }" }, 'pass'),
  c('code-sms-pumping', 'Supabase phone sign-in asks about provider limits', { 'components/Login.tsx': "'use client';\nawait supabase.auth.signInWithOtp({ phone });" }, 'manual'),

  // ---------- email abuse
  c('code-email-abuse', 'contact route with Turnstile passes', { 'app/api/contact/route.ts': "import { Resend } from 'resend';\nexport async function POST(req) { await verifyTurnstile(token); await resend.emails.send({}); }" }, 'pass'),
  c('code-email-abuse', 'open contact route warns', { 'app/api/contact/route.ts': "import { Resend } from 'resend';\nexport async function POST(req) { await resend.emails.send({}); }" }, 'warn'),

  // ---------- uploads
  c('code-upload-limits', 'multer with a file size limit passes', { 'server/upload.js': "const express = require('express');\nconst upload = multer({ dest: 'u/', limits: { fileSize: 5e6 } });" }, 'pass'),
  c('code-upload-limits', 'multer with no limit warns', { 'server/upload.js': "const express = require('express');\nconst upload = multer({ dest: 'u/' });" }, 'warn'),

  // ---------- image optimizer
  c('code-image-optimizer', 'listed hosts pass', { 'next.config.js': "module.exports = { images: { remotePatterns: [{ hostname: 'cdn.example.com' }] } };" }, 'pass'),
  c('code-image-optimizer', 'wildcard host warns', { 'next.config.js': "module.exports = { images: { remotePatterns: [{ protocol: 'https', hostname: '**' }] } };" }, 'warn'),

  // ---------- function loops
  c('code-function-loops', 'trigger writing to itself warns', { 'functions/index.js': "const { onDocumentWritten } = require('firebase-functions/v2/firestore');\nexports.f = onDocumentWritten('posts/{id}', async (event) => { await event.data.after.ref.update({ count: 1 }); });" }, 'warn'),
  c('code-function-loops', 'trigger with a guard passes', { 'functions/index.js': "const { onDocumentWritten } = require('firebase-functions/v2/firestore');\nexports.f = onDocumentWritten('posts/{id}', async (event) => { if (event.data.after.data().processed) return; await event.data.after.ref.update({ processed: true }); });" }, 'pass'),

  // ---------- GraphQL
  { id: 'code-graphql-limits', name: 'Apollo with no depth limit warns', evidence: () => project({ 'package.json': pkg({ '@apollo/server': '4.0.0' }), 'server/index.ts': "const server = new ApolloServer({ typeDefs, resolvers });" }), want: 'warn' },
  { id: 'code-graphql-limits', name: 'Apollo with depth limit passes', evidence: () => project({ 'package.json': pkg({ '@apollo/server': '4.0.0', 'graphql-depth-limit': '1.1.0' }), 'server/index.ts': "const server = new ApolloServer({ validationRules: [depthLimit(7)] });" }), want: 'pass' },

  // ---------- ReDoS
  c('code-redos', 'nested repeat on request data warns', route("export async function POST(req) { const { email } = await req.json(); const ok = /^([a-zA-Z0-9]+)*@example\\.com$/.test(email); }"), 'warn'),
  c('code-redos', 'false alarm: a plain regex passes', route("export async function POST(req) { const { email } = await req.json(); const ok = /^[^@\\s]+@[^@\\s]+$/.test(email); }"), 'pass'),

  // ---------- spend caps
  c('code-spend-caps', 'no paid API passes', { 'lib/a.ts': 'export const a = 1;' }, 'pass'),
  c('code-spend-caps', 'paid API asks about spend limits', route("import OpenAI from 'openai';"), 'manual'),

  // ---------- API auth
  c('code-api-auth', 'write route with no session warns when the app has login', { 'app/api/notes/route.ts': "export async function POST(req) { const b = await req.json(); await prisma.note.create({ data: { text: b.text } }); }", 'lib/auth.ts': "export const s = () => getServerSession();" }, 'warn'),
  c('code-api-auth', 'false alarm: job route guarded by a shared cron secret passes', { 'app/api/send-push/route.ts': "export async function POST(req) { if (req.headers.get('x-cron-secret') !== process.env.CRON_SECRET) return new Response(null, { status: 401 }); await prisma.note.update({ where: { id: 1 }, data: { sent: true } }); }", 'lib/auth.ts': "export const s = () => getServerSession();" }, 'pass'),
  c('code-api-auth', 'write route that reads the session passes', { 'app/api/notes/route.ts': "export async function POST(req) { const session = await getServerSession(); await prisma.note.create({ data: { text: 'x', userId: session.user.id } }); }" }, 'pass'),
  c('code-api-auth', 'false alarm: public waitlist route passes', { 'app/api/waitlist/route.ts': "export async function POST(req) { await prisma.lead.create({ data: { email } }); }", 'lib/auth.ts': "export const s = () => getServerSession();" }, 'pass'),

  // ---------- IDOR
  c('code-idor', 'record loaded by id with no owner warns', { 'app/api/invoices/[id]/route.ts': "export async function GET(req, { params }) { const inv = await prisma.invoice.findUnique({ where: { id: params.id } }); return Response.json(inv); }" }, 'warn'),
  c('code-idor', 'owner in the query passes', { 'app/api/invoices/[id]/route.ts': "export async function GET(req, { params }) { const session = await auth(); const inv = await prisma.invoice.findFirst({ where: { id: params.id, userId: session.user.id } }); }" }, 'pass'),

  // ---------- mass assignment
  c('code-mass-assignment', 'update with the whole body warns', { 'app/api/profile/route.ts': "export async function PATCH(req) { const body = await req.json(); await supabase.from('profiles').update(body).eq('id', id); }" }, 'warn'),
  c('code-mass-assignment', 'picked fields pass', { 'app/api/profile/route.ts': "export async function PATCH(req) { const { name, bio } = await req.json(); await supabase.from('profiles').update({ name, bio }).eq('id', id); }" }, 'pass'),
  c('code-mass-assignment', 'false alarm: schema-parsed body passes', { 'app/api/profile/route.ts': "import { z } from 'zod';\nexport async function PATCH(req) { const data = Schema.parse(await req.json()); await prisma.user.update({ where: { id }, data }); }" }, 'pass'),

  // ---------- paywall
  c('code-paywall-server', 'client-only plan gate warns', { 'components/Pro.tsx': "'use client';\nexport default function P({ user }) { return isPro ? <Pro/> : null; }", 'app/api/report/route.ts': "export async function GET() { return Response.json(await getReport()); }" }, 'warn'),
  c('code-paywall-server', 'plan also checked on the server passes', { 'components/Pro.tsx': "'use client';\nexport default function P() { return isPro ? <Pro/> : null; }", 'app/api/report/route.ts': "export async function GET() { if (user.plan !== 'pro') return new Response(null, { status: 403 }); }" }, 'pass'),

  // ---------- overshared responses
  c('code-overshared-responses', 'whole user record returned warns', { 'app/api/users/route.ts': "export async function GET() { const users = await prisma.user.findMany(); return Response.json(users); }" }, 'warn'),
  c('code-overshared-responses', 'selected fields pass', { 'app/api/users/route.ts': "export async function GET() { const users = await prisma.user.findMany({ select: { id: true, name: true } }); return Response.json(users); }" }, 'pass'),

  // ---------- admin
  c('code-admin-routes', 'admin route without role check warns', { 'app/api/admin/users/route.ts': "export async function DELETE(req) { const s = await auth(); await prisma.user.delete({ where: { id } }); }" }, 'warn'),
  c('code-admin-routes', 'admin route with role check passes', { 'app/api/admin/users/route.ts': "export async function DELETE(req) { const s = await auth(); if (s.user.role !== 'admin') return new Response(null, { status: 403 }); }" }, 'pass'),

  // ---------- API versions
  c('code-old-api-versions', 'one version passes', { 'app/api/v1/a/route.ts': 'export async function GET() {}' }, 'pass'),
  c('code-old-api-versions', 'two versions ask', { 'app/api/v1/a/route.ts': 'export async function GET() {}', 'app/api/v2/a/route.ts': 'export async function GET() {}' }, 'manual'),

  // ---------- API docs
  c('code-api-docs-exposed', 'swagger mounted always warns', { 'server/index.js': "const app = express();\napp.use('/docs', swaggerUi.serve, swaggerUi.setup(spec));" }, 'warn'),
  c('code-api-docs-exposed', 'swagger behind an env check passes', { 'server/index.js': "const app = express();\nif (process.env.NODE_ENV !== 'production') { app.use('/docs', swaggerUi.serve, swaggerUi.setup(spec)); }" }, 'pass'),

  // ---------- auth rate limit
  c('code-auth-rate-limit', 'custom login with no limit warns', { 'app/api/login/route.ts': "import bcrypt from 'bcryptjs';\nexport async function POST(req) { const ok = await bcrypt.compare(pw, user.hash); }" }, 'warn'),
  c('code-auth-rate-limit', 'custom login with a limiter passes', { 'app/api/login/route.ts': "import bcrypt from 'bcryptjs';\nexport async function POST(req) { await ratelimit.limit(ip); const ok = await bcrypt.compare(pw, user.hash); }" }, 'pass'),
  c('code-auth-rate-limit', 'false alarm: NextAuth catch-all route passes', { 'app/api/auth/[...nextauth]/route.ts': "import NextAuth from 'next-auth';\nconst handler = NextAuth({ providers: [Credentials({ authorize: async (c) => bcrypt.compare(c.password, h) })] });\nexport { handler as GET, handler as POST };" }, 'pass'),

  // ---------- X-Forwarded-For
  c('code-forwarded-for', 'limiter keyed on X-Forwarded-For warns', { 'server/index.js': "const app = express();\nconst key = req.headers['x-forwarded-for']; await limiter.consume(key);" }, 'warn'),
  { id: 'code-forwarded-for', name: 'false alarm: same code on Vercel passes', evidence: () => project({ 'package.json': NEXT, 'vercel.json': '{}', 'app/api/x/route.ts': "export async function POST(req) { const ip = req.headers.get('x-forwarded-for'); await ratelimit.limit(ip); }" }), want: 'pass' },
  c('code-forwarded-for', 'trust proxy true warns', { 'server/index.js': "const app = express();\napp.set('trust proxy', true);" }, 'warn'),

  // ---------- password hashing
  c('code-password-hashing', 'sha256 password fails', { 'server/auth.js': "const express = require('express');\nconst hash = crypto.createHash('sha256').update(password).digest('hex');" }, 'fail'),
  c('code-password-hashing', 'bcrypt passes', { 'server/auth.js': "const express = require('express');\nconst hash = await bcrypt.hash(password, 12);" }, 'pass'),
  c('code-password-hashing', 'false alarm: sha256 for a file checksum passes', { 'server/files.js': "const express = require('express');\nconst sum = crypto.createHash('sha256').update(fileBuffer).digest('hex');" }, 'pass'),
  c('code-password-hashing', 'bcrypt of joined strings warns', { 'server/auth.js': "const express = require('express');\nconst hash = await bcrypt.hash(`${email}${password}`, 12);" }, 'warn'),

  // ---------- password policy
  c('code-password-policy', 'min 6 warns', { 'lib/schema.ts': "export const s = z.object({ password: z.string().min(6) });" }, 'warn'),
  c('code-password-policy', 'min 8 passes', { 'lib/schema.ts': "export const s = z.object({ password: z.string().min(8) });" }, 'pass'),

  // ---------- MFA
  c('code-mfa', 'no accounts passes', { 'lib/a.ts': 'export const a = 1;' }, 'pass'),
  c('code-mfa', 'accounts without MFA ask', { 'components/Login.tsx': "'use client';\nawait supabase.auth.signInWithPassword({ email, password });" }, 'manual'),
  c('code-mfa', 'Supabase MFA passes', { 'components/Login.tsx': "'use client';\nawait supabase.auth.signInWithPassword({ email, password });\nawait supabase.auth.mfa.enroll({ factorType: 'totp' });" }, 'pass'),

  // ---------- OTP
  c('code-otp-codes', '4-digit code warns', { 'app/api/otp/route.ts': "export async function POST() { const otp = Math.floor(1000 + Math.random() * 9000); await save(otp, { expiresAt: 5 }); }" }, 'warn'),
  c('code-otp-codes', '6-digit single-use code passes', { 'app/api/otp/route.ts': "export async function POST() { const otp = crypto.randomInt(0, 1000000); if (otp === stored.code) { await db.otp.delete({ where: { id } }); } }" }, 'pass'),

  // ---------- password reset
  c('code-password-reset', 'reset link from the Host header fails', { 'app/api/forgot/route.ts': "export async function POST(req) { const link = `https://${req.headers.get('host')}/reset?token=${t}`; }" }, 'fail'),
  c('code-password-reset', 'reset link from APP_URL passes', { 'app/api/forgot/route.ts': "export async function POST(req) { const token = randomBytes(32); const resetToken = { token, expiresAt }; const link = `${process.env.APP_URL}/reset?token=${token}`; }" }, 'pass'),

  // ---------- enumeration
  c('code-user-enumeration', 'distinct messages warn', { 'app/api/login/route.ts': "export async function POST() { if (!user) return Response.json({ error: 'User not found' }); if (!ok) return Response.json({ error: 'Incorrect password' }); }" }, 'warn'),
  c('code-user-enumeration', 'one message passes', { 'app/api/login/route.ts': "export async function POST() { if (!user || !ok) return Response.json({ error: 'Email or password is incorrect' }); }" }, 'pass'),

  // ---------- JWT
  c('code-jwt-verify', 'decode used for identity fails', { 'app/api/me/route.ts': "import jwt from 'jsonwebtoken';\nexport async function GET(req) { const p = jwt.decode(token); const user = await db.user(p.sub); }" }, 'fail'),
  c('code-jwt-verify', 'verify without algorithms warns', { 'app/api/me/route.ts': "import jwt from 'jsonwebtoken';\nexport async function GET(req) { const p = jwt.verify(token, process.env.JWT_SECRET); }" }, 'warn'),
  c('code-jwt-verify', 'verify with algorithms passes', { 'app/api/me/route.ts': "import jwt from 'jsonwebtoken';\nexport async function GET(req) { const p = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] }); }" }, 'pass'),
  c('code-jwt-verify', 'false alarm: client decoding a token to show expiry passes', { 'components/Session.tsx': "'use client';\nimport { jwtDecode } from 'jwt-decode';\nconst { exp } = jwtDecode(token);" }, 'pass'),

  // ---------- hardcoded secrets
  c('code-hardcoded-session-secret', 'literal jwt secret fails', { 'server/auth.js': "const token = jwt.sign({ id }, 'mysecret123');" }, 'fail'),
  c('code-hardcoded-session-secret', 'env secret passes', { 'server/auth.js': "const token = jwt.sign({ id }, process.env.JWT_SECRET, { expiresIn: '1h' });" }, 'pass'),
  c('code-hardcoded-session-secret', 'env fallback literal fails', { 'server/auth.js': "const secret = process.env.JWT_SECRET || 'dev-secret';" }, 'fail'),

  // ---------- session cookies
  c('code-session-cookies', 'token cookie without httpOnly warns', { 'server/index.js': "const app = express();\nres.cookie('token', t, { secure: true });" }, 'warn'),
  c('code-session-cookies', 'httpOnly cookie passes', { 'server/index.js': "const app = express();\nres.cookie('token', t, { httpOnly: true, secure: true, sameSite: 'lax' });" }, 'pass'),
  c('code-session-cookies', 'false alarm: secure false only in development passes', { 'server/index.js': "const app = express();\napp.use(session({ cookie: { httpOnly: true, secure: process.env.NODE_ENV === 'production' } }));" }, 'pass'),

  // ---------- token storage
  c('code-token-storage', 'token in localStorage warns', { 'components/Login.tsx': "'use client';\nlocalStorage.setItem('accessToken', t);" }, 'warn'),
  c('code-token-storage', 'false alarm: theme in localStorage passes', { 'components/Theme.tsx': "'use client';\nlocalStorage.setItem('theme', 'dark');" }, 'pass'),

  // ---------- session lifetime
  c('code-session-lifetime', 'jwt with no expiry warns', { 'server/auth.js': "const express = require('express');\nconst t = jwt.sign({ id }, process.env.S);" }, 'warn'),
  c('code-session-lifetime', 'jwt with 1h passes', { 'server/auth.js': "const express = require('express');\nconst t = jwt.sign({ id }, process.env.S, { expiresIn: '1h' });" }, 'pass'),

  // ---------- OAuth linking
  c('code-oauth-email-linking', 'dangerous linking warns', { 'auth.ts': "export const { handlers } = NextAuth({ providers: [Google({ allowDangerousEmailAccountLinking: true })] });" }, 'warn'),
  c('code-oauth-email-linking', 'default linking passes', { 'auth.ts': "export const { handlers } = NextAuth({ providers: [Google] });" }, 'pass'),

  // ---------- usernames
  c('code-username-normalize', 'raw username saved warns', { 'app/api/register/route.ts': "export async function POST(req) { const { username } = await req.json(); await prisma.user.create({ data: { username } }); }" }, 'warn'),
  c('code-username-normalize', 'lower-cased username passes', { 'app/api/register/route.ts': "export async function POST(req) { const { username: raw } = await req.json(); const username = raw.normalize('NFKC').toLowerCase(); await prisma.user.create({ data: { username } }); }" }, 'pass'),

  // ---------- secret compare
  c('code-secret-compare', '=== on an API key warns', { 'app/api/cron/route.ts': "export async function GET(req) { if (req.headers.get('x-api-key') !== process.env.API_KEY) return new Response(null, { status: 401 }); }" }, 'warn'),
  c('code-secret-compare', 'false alarm: typeof check on a password field passes', { 'app/api/login/route.ts': "export async function POST(req) { const body = await req.json(); const password = typeof body.password === 'string' ? body.password : ''; return Response.json({ ok: !!password }); }" }, 'pass'),
  c('code-secret-compare', 'timingSafeEqual passes', { 'app/api/cron/route.ts': "import { timingSafeEqual } from 'crypto';\nexport async function GET(req) { if (!timingSafeEqual(a, b)) return new Response(null, { status: 401 }); }" }, 'pass'),

  // ---------- Math.random
  c('code-insecure-random', 'reset token from Math.random fails', { 'lib/tokens.ts': "export function makeResetToken() { return Math.random().toString(36).slice(2); }" }, 'fail'),
  c('code-insecure-random', 'false alarm: Math.random for animation passes', { 'components/Confetti.tsx': "'use client';\nconst delay = Math.random() * 500;\nconst x = Math.random() * width;" }, 'pass'),
  c('code-insecure-random', 'invite code from Math.random fails', { 'lib/invite.ts': "const inviteCode = Math.random().toString(36).substring(2, 8);" }, 'fail'),

  // ---------- weak crypto
  c('code-weak-crypto', 'AES-CBC without MAC warns', { 'lib/enc.ts': "const c = crypto.createCipheriv('aes-256-cbc', key, iv);" }, 'warn'),
  c('code-weak-crypto', 'AES-GCM passes', { 'lib/enc.ts': "const c = crypto.createCipheriv('aes-256-gcm', key, iv);" }, 'pass'),
  c('code-weak-crypto', 'ECB fails', { 'lib/enc.ts': "const c = crypto.createCipheriv('aes-128-ecb', key, null);" }, 'fail'),

  // ---------- SQL injection
  c('code-sql-injection', 'template SQL with request value fails', { 'server/db.js': "const express = require('express');\napp.get('/u', async (req, res) => { const r = await pool.query(`select * from users where id = ${req.query.id}`); });" }, 'fail'),
  c('code-sql-injection', 'parameterized query passes', { 'server/db.js': "const express = require('express');\napp.get('/u', async (req, res) => { const r = await pool.query('select * from users where id = $1', [req.query.id]); });" }, 'pass'),
  c('code-sql-injection', 'false alarm: sql tagged template passes', { 'server/db.js': "const express = require('express');\nconst r = await db.query(sql`select * from users where id = ${id}`);" }, 'pass'),

  // ---------- raw HTML
  c('code-raw-html', 'dangerouslySetInnerHTML with a message warns', { 'components/Msg.tsx': "'use client';\nexport const M = ({ message }) => <div dangerouslySetInnerHTML={{ __html: message.content }} />;" }, 'warn'),
  c('code-raw-html', 'sanitized HTML passes', { 'components/Msg.tsx': "'use client';\nimport DOMPurify from 'dompurify';\nexport const M = ({ m }) => <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(m) }} />;" }, 'pass'),
  c('code-raw-html', 'false alarm: a template built only from constants in the same file passes', { 'src/lib/badges.web.ts': "const stops = (colors: [number, string][]) =>\n  colors.map(([at, c]) => `<stop offset=\"${at}\" stop-color=\"${c}\"/>`).join('');\nconst gold = stops([\n  [0, '#B97A2C'],\n  [1, '#A96B25'],\n]);\nconst IDS = ['betagear', 'goldcheck'];\nexport function setup() {\n  const el = document.createElement('div');\n  el.innerHTML = `<svg><defs>${IDS\n    .map((id) => `<linearGradient id=\"${id}\">${gold}</linearGradient>`)\n    .join('')}</defs></svg>`;\n}" }, 'pass'),
  c('code-raw-html', 'a template with a value bound from user data warns', { 'src/lib/card.web.ts': "const BADGE = '<b>new</b>';\nexport function render(el, user) {\n  const name = user.name;\n  el.innerHTML = `${BADGE}<span>${name}</span>`;\n}" }, 'warn'),
  c('code-raw-html', 'a template mapping over an argument warns', { 'src/lib/list.web.ts': "export function show(el, items) {\n  el.innerHTML = items.map((i) => `<li>${i.title}</li>`).join('');\n}" }, 'warn'),
  c('code-raw-html', 'false alarm: JSON-LD script passes', { 'app/page.tsx': "export default function P() { return <script type=\"application/ld+json\" dangerouslySetInnerHTML={{ __html: JSON.stringify(ld) }} />; }" }, 'pass'),

  // ---------- eval
  c('code-eval', 'eval of request data fails', route("export async function POST(req) { const { expression } = await req.json(); return Response.json(eval(expression)); }"), 'fail'),
  c('code-eval', 'false alarm: eval of a literal passes', { 'lib/g.ts': "const g = new Function('return this')();" }, 'pass'),
  c('code-eval', 'new Function on a variable in client code warns', { 'components/Calc.tsx': "'use client';\nconst f = new Function('x', formula);" }, 'warn'),

  // ---------- command injection
  c('code-command-injection', 'exec with a file name fails', { 'server/convert.js': "const { exec } = require('child_process');\nexec(`convert ${req.body.filename} out.png`);" }, 'fail'),
  c('code-command-injection', 'execFile with an array passes', { 'server/convert.js': "const { execFile } = require('child_process');\nexecFile('convert', [input, 'out.png']);" }, 'pass'),

  // ---------- path traversal
  c('code-path-traversal', 'readFile with a request path warns', { 'server/files.js': "const express = require('express');\napp.get('/f', (req, res) => res.sendFile(path.join(__dirname, 'files', req.query.name)));" }, 'warn'),
  c('code-path-traversal', 'basename passes', { 'server/files.js': "const express = require('express');\napp.get('/f', (req, res) => res.sendFile(path.join(dir, path.basename(req.query.name))));" }, 'pass'),

  // ---------- prototype pollution
  c('code-prototype-pollution', 'merge with the body warns', { 'server/settings.js': "const express = require('express');\napp.post('/s', (req, res) => { _.merge(settings, req.body); });" }, 'warn'),
  c('code-prototype-pollution', 'no deep merge passes', { 'server/settings.js': "const express = require('express');\napp.post('/s', (req, res) => { settings.theme = String(req.body.theme); });" }, 'pass'),

  // ---------- XXE
  c('code-xxe', 'noent true fails', { 'server/xml.js': "const doc = libxmljs.parseXml(text, { noent: true });" }, 'fail'),
  c('code-xxe', 'default parse passes', { 'server/xml.js': "const doc = libxmljs.parseXml(text);" }, 'pass'),

  // ---------- open redirect
  c('code-open-redirect', 'redirect to ?next warns', { 'app/api/login/route.ts': "export async function GET(req) { const url = new URL(req.url); return NextResponse.redirect(url.searchParams.get('next')); }" }, 'warn'),
  c('code-open-redirect', 'relative-only check passes', { 'app/api/login/route.ts': "export async function GET(req) { const next = url.searchParams.get('next'); if (!next.startsWith('/') || next.startsWith('//')) return NextResponse.redirect('/'); return NextResponse.redirect(next); }" }, 'pass'),

  // ---------- CSRF
  c('code-csrf', 'sameSite none with no CSRF warns', { 'server/index.js': "const app = express();\napp.use(session({ cookie: { httpOnly: true, sameSite: 'none', secure: true } }));" }, 'warn'),
  c('code-csrf', 'lax cookies pass', { 'server/index.js': "const app = express();\napp.use(session({ cookie: { httpOnly: true, sameSite: 'lax' } }));" }, 'pass'),

  // ---------- CORS
  c('code-cors', 'origin true with credentials fails', { 'server/index.js': "const app = express();\napp.use(cors({ origin: true, credentials: true }));" }, 'fail'),
  c('code-cors', 'listed origin passes', { 'server/index.js': "const app = express();\napp.use(cors({ origin: ['https://app.example'], credentials: true }));" }, 'pass'),
  c('code-cors', 'false alarm: Supabase edge function with * and no credentials passes', { 'supabase/functions/hello/index.ts': "const corsHeaders = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'authorization' };\nDeno.serve(async (req) => new Response('ok', { headers: corsHeaders }));" }, 'pass'),

  // ---------- WebSocket
  c('code-websocket-origin', 'ws server with no check warns', { 'server/ws.js': "const express = require('express');\nconst wss = new WebSocketServer({ server });\nwss.on('connection', (s) => {});" }, 'warn'),
  c('code-websocket-origin', 'ws server with verifyClient passes', { 'server/ws.js': "const express = require('express');\nconst wss = new WebSocketServer({ server, verifyClient: ({ origin }) => origin === APP });" }, 'pass'),

  // ---------- SSRF
  c('code-ssrf', 'fetching a user URL warns', route("export async function POST(req) { const { url } = await req.json(); const page = await fetch(url); }"), 'warn'),
  c('code-ssrf', 'allow-listed fetch passes', route("export async function POST(req) { const { url } = await req.json(); if (!ALLOWED_HOSTS.includes(new URL(url).host)) return; await fetch(url); }"), 'pass'),

  // ---------- upload types
  c('code-upload-types', 'SVG accepted warns', { 'app/api/upload/route.ts': "const ok = ['image/png', 'image/svg+xml'];\nexport async function POST(req) { const f = (await req.formData()).get('file'); await upload(f); }" }, 'warn'),
  c('code-upload-types', 'PNG and JPEG only passes', { 'app/api/upload/route.ts': "const ok = ['image/png', 'image/jpeg'];\nexport async function POST(req) { const f = (await req.formData()).get('file'); await upload(f); }" }, 'pass'),

  // ---------- public cloud buckets
  c('code-public-cloud-buckets', 'public-read ACL warns', { 'infra/stack.ts': "new s3.Bucket(this, 'B', { publicReadAccess: true });" }, 'warn'),
  c('code-public-cloud-buckets', 'private bucket passes', { 'infra/stack.ts': "new s3.Bucket(this, 'B', { blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL });" }, 'pass'),

  // ---------- presigned URLs
  c('code-presigned-urls', 'week-long signed URL warns', { 'lib/files.ts': "const url = await getSignedUrl(s3, cmd, { expiresIn: 60 * 60 * 24 * 7 });" }, 'warn'),
  c('code-presigned-urls', '15-minute signed URL passes', { 'lib/files.ts': "const url = await getSignedUrl(s3, cmd, { expiresIn: 900 });" }, 'pass'),

  // ---------- webhook signature
  c('code-webhook-signature', 'Stripe webhook without verification fails', { 'app/api/webhooks/stripe/route.ts': "export async function POST(req) { const event = await req.json(); if (event.type === 'checkout.session.completed') await grant(event.data.object); }" }, 'fail'),
  c('code-webhook-signature', 'false alarm: Shippo webhook checks a secret token in its URL', { 'app/api/shippo-webhook/route.ts': "export async function POST(req) { const url = new URL(req.url); if (url.searchParams.get('token') !== process.env.SHIPPO_WEBHOOK_TOKEN) return new Response(null, { status: 401 }); const e = await req.json(); return Response.json({ got: e.event }); }" }, 'pass'),
  c('code-webhook-signature', 'constructEvent on the raw body passes', { 'app/api/webhooks/stripe/route.ts': "export async function POST(req) { const body = await req.text(); const event = stripe.webhooks.constructEvent(body, sig, secret); if (event.type === 'checkout.session.completed') {} }" }, 'pass'),

  // ---------- webhook replay
  c('code-webhook-replay', 'credits granted without event id warns', { 'app/api/webhooks/stripe/route.ts': "export async function POST(req) { const event = stripe.webhooks.constructEvent(await req.text(), sig, s); await supabase.rpc('add', { credits: 100 }); await db.insert({ credits: 100 }); }" }, 'warn'),
  c('code-webhook-replay', 'event id stored passes', { 'app/api/webhooks/stripe/route.ts': "export async function POST(req) { const event = stripe.webhooks.constructEvent(await req.text(), sig, s); await db.processed_events.insert({ id: event.id }); }" }, 'pass'),

  // ---------- client prices
  c('code-client-prices', 'amount from the body fails', { 'app/api/pay/route.ts': "export async function POST(req) { const { amount } = await req.json(); await stripe.paymentIntents.create({ amount: amount, currency: 'usd' }); }" }, 'fail'),
  c('code-client-prices', 'price looked up on the server passes', { 'app/api/pay/route.ts': "export async function POST(req) { const { productId } = await req.json(); const p = await db.product(productId); await stripe.paymentIntents.create({ amount: p.priceCents, currency: 'usd' }); }" }, 'pass'),

  // ---------- success page
  c('code-success-page-fulfilment', 'success page grants plan fails', { 'app/success/page.tsx': "export default async function S() { await supabase.from('profiles').update({ plan: 'pro' }).eq('id', uid); }" }, 'fail'),
  c('code-success-page-fulfilment', 'success page that retrieves the session passes', { 'app/success/page.tsx': "export default async function S({ searchParams }) { const s = await stripe.checkout.sessions.retrieve(searchParams.session_id); if (s.payment_status === 'paid') await supabase.from('profiles').update({ plan: 'pro' }); }" }, 'pass'),

  // ---------- idempotency
  c('code-stripe-idempotency', 'refund without a key warns', { 'app/api/refund/route.ts': "export async function POST() { await stripe.refunds.create({ payment_intent: pi }); }" }, 'warn'),
  c('code-stripe-idempotency', 'refund with a key passes', { 'app/api/refund/route.ts': "export async function POST() { await stripe.refunds.create({ payment_intent: pi }, { idempotencyKey: orderId }); }" }, 'pass'),

  // ---------- card testing
  c('code-card-testing', 'open PaymentIntent route warns', { 'app/api/intent/route.ts': "export async function POST() { await stripe.paymentIntents.create({ amount: 500, currency: 'usd' }); }" }, 'warn'),
  c('code-card-testing', 'PaymentIntent route behind login passes', { 'app/api/intent/route.ts': "export async function POST() { const s = await auth(); await stripe.paymentIntents.create({ amount: 500, currency: 'usd' }); }" }, 'pass'),

  // ---------- balance race
  c('code-balance-race', 'read-then-write credits warns', { 'app/api/use/route.ts': "export async function POST() { const u = await prisma.user.findUnique({ where: { id } }); await prisma.user.update({ where: { id }, data: { credits: u.credits - 1 } }); }" }, 'warn'),
  c('code-balance-race', 'atomic decrement passes', { 'app/api/use/route.ts': "export async function POST() { await prisma.user.update({ where: { id }, data: { credits: { decrement: 1 } } }); }" }, 'pass'),

  // ---------- coupons
  c('code-coupon-limits', 'coupon without limit warns', { 'app/api/coupon/route.ts': "export async function POST() { await stripe.coupons.create({ percent_off: 50 }); }" }, 'warn'),
  c('code-coupon-limits', 'coupon with limit passes', { 'app/api/coupon/route.ts': "export async function POST() { await stripe.coupons.create({ percent_off: 50, max_redemptions: 100 }); }" }, 'pass'),

  // ---------- IAP
  { id: 'code-iap-receipts', name: 'react-native-iap without server check warns', evidence: () => project({ 'package.json': { name: 'm', dependencies: { expo: '54.0.0', 'react-native-iap': '12.0.0' } }, 'app/shop.tsx': "await requestPurchase({ sku });" }), want: 'warn' },
  { id: 'code-iap-receipts', name: 'RevenueCat passes', evidence: () => project({ 'package.json': { name: 'm', dependencies: { expo: '54.0.0', 'react-native-purchases': '8.0.0' } } }), want: 'pass' },

  // ---------- vulnerable deps
  c('code-vulnerable-deps', 'Next 15.2.0 (RSC RCE) fails', { 'package-lock.json': lock([['next', '15.2.0']]) }, 'fail'),
  c('code-vulnerable-deps', 'patched versions pass', { 'package-lock.json': lock([['next', '15.5.7'], ['lodash', '4.17.21'], ['axios', '1.12.0']]) }, 'pass'),
  c('code-vulnerable-deps', 'old lodash warns', { 'package-lock.json': lock([['lodash', '4.17.15']]) }, 'warn'),
  { id: 'code-known-vulns', name: 'no local OSV copy asks for the update command', evidence: withOsv({ 'package-lock.json': lock([['lodash', '4.17.15']]) }, mkdtempSync(join(tmpdir(), 'osv-'))), want: 'manual' },
  { id: 'code-known-vulns', name: 'lodash inside an advisory range fails', evidence: withOsv({ 'package-lock.json': lock([['lodash', '4.17.15']]) }), want: 'fail' },
  { id: 'code-known-vulns', name: 'Django version listed for PyPI warns (no severity given)', evidence: withOsv({ 'requirements.txt': 'django==4.2.6\n' }), want: 'warn' },
  { id: 'code-known-vulns', name: 'false alarm: the fixed version and a release after a canary-only range pass', evidence: withOsv({ 'package-lock.json': lock([['lodash', '4.17.19'], ['next', '15.0.0']]), 'requirements.txt': 'django==4.2.7\n' }), want: 'pass' },
  { id: 'code-known-vulns', name: 'vulnerable package reached only through a build tool warns', evidence: withOsv({ 'package-lock.json': { name: 'app', lockfileVersion: 3, packages: { '': { dependencies: { expo: '1.0.0' } }, 'node_modules/expo': { version: '1.0.0', dependencies: { '@expo/cli': '1.0.0' } }, 'node_modules/@expo/cli': { version: '1.0.0', dependencies: { lodash: '4.17.15' } }, 'node_modules/lodash': { version: '4.17.15' } } } }), want: 'warn' },
  { id: 'code-known-vulns', name: 'vulnerable package the app itself depends on fails even when a build tool also uses it', evidence: withOsv({ 'package-lock.json': { name: 'app', lockfileVersion: 3, packages: { '': { dependencies: { '@expo/cli': '1.0.0', lodash: '4.17.15' } }, 'node_modules/@expo/cli': { version: '1.0.0', dependencies: { lodash: '4.17.15' } }, 'node_modules/lodash': { version: '4.17.15' } } } }), want: 'fail' },
  { id: 'code-known-vulns', name: 'vulnerable package used only in development warns', evidence: withOsv({ 'package-lock.json': lock([['lodash', '4.0.0', { dev: true }]]) }), want: 'warn' },
  c('code-vulnerable-deps', 'old lodash in yarn.lock warns', { 'yarn.lock': 'lodash@^4.17.15:\n  version "4.17.15"\n  resolved "https://registry.yarnpkg.com/lodash"\n' }, 'warn'),
  c('code-vulnerable-deps', 'old axios in pnpm-lock.yaml warns', { 'pnpm-lock.yaml': "lockfileVersion: '9.0'\n\npackages:\n\n  axios@1.6.0:\n    resolution: {integrity: sha512-x}\n" }, 'warn'),
  c('code-vulnerable-deps', 'false alarm: a Dart package that shares an npm name is not matched', { 'pubspec.lock': 'packages:\n  ws:\n    dependency: "direct main"\n    source: hosted\n    version: "7.0.0"\n' }, 'pass'),

  // ---------- compromised
  c('code-compromised-packages', 'hijacked debug 4.4.2 fails', { 'package-lock.json': lock([['debug', '4.4.2']]) }, 'fail'),
  c('code-compromised-packages', 'clean debug passes', { 'package-lock.json': lock([['debug', '4.4.1'], ['chalk', '5.6.2']]) }, 'pass'),

  // ---------- typosquats
  { id: 'code-typosquats', name: 'expresss warns', evidence: () => project({ 'package.json': pkg({ expresss: '1.0.0' }) }), want: 'warn' },
  { id: 'code-typosquats', name: 'false alarm: preact and real names pass', evidence: () => project({ 'package.json': pkg({ preact: '10.0.0', 'lodash-es': '4.17.21', axios: '1.12.0' }) }), want: 'pass' },

  // ---------- install scripts
  c('code-install-scripts', 'unknown install script warns', { 'package-lock.json': lock([['esbuild', '0.25.0', { hasInstallScript: true }], ['weird-helper', '1.0.0', { hasInstallScript: true }]]) }, 'warn'),
  c('code-install-scripts', 'well-known build steps pass', { 'package-lock.json': lock([['esbuild', '0.25.0', { hasInstallScript: true }], ['sharp', '0.34.0', { hasInstallScript: true }]]) }, 'pass'),

  // ---------- lockfile
  c('code-lockfile', 'no lockfile warns', { 'lib/a.ts': 'export {};' }, 'warn'),
  c('code-lockfile', 'lockfile present passes', { 'package-lock.json': lock([['next', '15.5.7']]) }, 'pass'),

  // ---------- deprecated
  { id: 'code-deprecated-packages', name: 'request warns', evidence: () => project({ 'package.json': pkg({ request: '2.88.2' }) }), want: 'warn' },
  c('code-deprecated-packages', 'current packages pass', {}, 'pass'),

  // ---------- AI supply chain
  c('code-ai-supply-chain', 'unpinned MCP server warns', { '.mcp.json': { mcpServers: { fs: { command: 'npx', args: ['-y', '@acme/mcp-server'] } } } }, 'warn'),
  c('code-ai-supply-chain', 'pinned MCP server passes', { '.mcp.json': { mcpServers: { fs: { command: 'npx', args: ['-y', '@acme/mcp-server@1.2.3'] } } } }, 'pass'),

  // ---------- source maps
  c('code-source-maps', 'productionBrowserSourceMaps warns', { 'next.config.js': 'module.exports = { productionBrowserSourceMaps: true };' }, 'warn'),
  c('code-source-maps', 'default config passes', { 'next.config.js': 'module.exports = { reactStrictMode: true };' }, 'pass'),

  // ---------- debug
  c('code-debug-mode', 'APP_DEBUG=true in production warns', { '.env.production': 'APP_DEBUG=true\n' }, 'warn'),
  c('code-debug-mode', 'debug off passes', { '.env.production': 'APP_DEBUG=false\n' }, 'pass'),

  // ---------- error details
  c('code-error-details', 'stack in response warns', { 'server/index.js': "const app = express();\napp.use((err, req, res, next) => res.status(500).json({ error: err.stack }));" }, 'warn'),
  c('code-error-details', 'generic message passes', { 'server/index.js': "const app = express();\napp.use((err, req, res, next) => { console.error(err); res.status(500).json({ error: 'Something went wrong' }); });" }, 'pass'),

  // ---------- fail open
  c('code-fail-open', 'catch calls next() after token check warns', { 'server/auth.js': "const express = require('express');\nfunction requireUser(req, res, next) { try { req.user = jwt.verify(token, k, { algorithms: ['HS256'] }); next(); } catch (e) { next(); } }" }, 'warn'),
  c('code-fail-open', 'false alarm: step-up helper returns true (deny) when the token is unreadable', { 'app/api/ship/route.ts': "async function needsStepUp(token) { try { const claims = JSON.parse(atob(token.split('.')[1])); return claims.aal !== 'aal2'; } catch { return true; } }\nexport async function POST(req) { if (await needsStepUp(req.headers.get('authorization'))) return new Response(null, { status: 403 }); }" }, 'pass'),
  c('code-fail-open', 'false alarm: helper named missing2fa returns true (deny) on a bad token', { 'app/api/ship/route.ts': "async function missing2fa(token) { try { const claims = JSON.parse(atob(token.split('.')[1])); return claims.aal !== 'aal2'; } catch { return true; } }\nexport async function POST(req) { if (await missing2fa(req.headers.get('authorization'))) return new Response(null, { status: 403 }); }" }, 'pass'),
  c('code-fail-open', 'catch returns 401 passes', { 'server/auth.js': "const express = require('express');\nfunction requireUser(req, res, next) { try { req.user = jwt.verify(token, k, { algorithms: ['HS256'] }); next(); } catch (e) { return res.status(401).end(); } }" }, 'pass'),

  // ---------- prompt injection
  c('code-prompt-injection', 'user text in the system prompt with tools warns', route("import OpenAI from 'openai';\nexport async function POST(req) { const { message } = await req.json(); await ai.chat.completions.create({ max_tokens: 200, tools, messages: [{ role: 'system', content: `You help. The user said: ${message}` }] }); }"), 'warn'),
  c('code-prompt-injection', 'fixed system prompt passes', route("import OpenAI from 'openai';\nexport async function POST(req) { const { message } = await req.json(); await ai.chat.completions.create({ max_tokens: 200, tools, messages: [{ role: 'system', content: 'You help.' }, { role: 'user', content: message }] }); }"), 'pass'),
  c('code-prompt-injection', 'false alarm: date in the system prompt passes', route("import OpenAI from 'openai';\nexport async function POST(req) { await ai.chat.completions.create({ max_tokens: 200, tools, messages: [{ role: 'system', content: `Today is ${today}` }] }); }"), 'pass'),

  // ---------- tool actions
  c('code-ai-tool-actions', 'delete tool with no confirmation warns', route("import { openai } from '@ai-sdk/openai';\nconst tools = { deleteAccount: tool({ description: 'x', execute: async () => {} }) };"), 'warn'),
  c('code-ai-tool-actions', 'read-only tools pass', route("import { openai } from '@ai-sdk/openai';\nconst tools = { getWeather: tool({ description: 'x', execute: async () => {} }) };"), 'pass'),

  // ---------- system prompt client
  c('code-system-prompt-client', 'system prompt in a client component warns', { 'components/Chat.tsx': "'use client';\nconst messages = [{ role: 'system', content: 'You are a bot' }];" }, 'warn'),
  c('code-system-prompt-client', 'system prompt on the server passes', route("import OpenAI from 'openai';\nconst messages = [{ role: 'system', content: 'You are a bot' }];"), 'pass'),

  // ---------- RAG filter
  c('code-rag-filter', 'match_documents with no filter warns', route("export async function POST() { const { data } = await supabase.rpc('match_documents', { query_embedding: e, match_count: 5 }); }"), 'warn'),
  c('code-rag-filter', 'match_documents with a user filter passes', route("export async function POST() { const { data } = await supabase.rpc('match_documents', { query_embedding: e, filter: { user_id: user.id } }); }"), 'pass'),

  // ---------- AI vendor terms
  c('code-ai-vendor-terms', 'no AI passes', {}, 'pass'),
  c('code-ai-vendor-terms', 'AI provider asks about training and DPA', route("import Anthropic from '@anthropic-ai/sdk';"), 'manual'),

  // ---------- IAM
  c('code-iam-wildcards', 'Action * warns', { 'infra/policy.json': { Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }] } }, 'warn'),
  c('code-iam-wildcards', 'specific actions pass', { 'infra/policy.json': { Statement: [{ Effect: 'Allow', Action: ['s3:GetObject'], Resource: 'arn:aws:s3:::b/*' }] } }, 'pass'),

  // ---------- ID documents
  c('code-id-documents', 'passport upload asks about retention', { 'components/Verify.tsx': "'use client';\nawait supabase.storage.from('kyc').upload(`passport/${uid}.jpg`, file);" }, 'manual'),
  c('code-id-documents', 'avatar upload passes', { 'components/Avatar.tsx': "'use client';\nawait supabase.storage.from('avatars').upload(`${uid}.jpg`, file);" }, 'pass'),

  // ---------- private cache
  c('code-private-cache', 'public cache on a session route warns', route("export async function GET() { const s = await getServerSession(); return new Response(JSON.stringify(s), { headers: { 'Cache-Control': 'public, s-maxage=600' } }); }"), 'warn'),
  c('code-private-cache', 'private cache passes', route("export async function GET() { const s = await getServerSession(); return new Response('x', { headers: { 'Cache-Control': 'private, no-store' } }); }"), 'pass'),

  // ---------- security ops
  c('code-security-ops', 'no server code passes', { 'lib/a.ts': 'export {};' }, 'pass'),
  c('code-security-ops', 'server code asks about monitoring', route('export async function GET() {}'), 'manual'),
];
