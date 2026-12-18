// Hosted mode accounts: email + password, and sign-in sessions. No outside service.
//
// <data>/accounts.json
//   { users: [{ id: uuid, email: lowercase string, password: 'scrypt$N$r$p$salt$hash', createdAt: iso }],
//     sessions: { <sha256 of the cookie token>: { userId, csrf, expires: ms } } }
// The cookie holds a random token; the file holds only its hash, so a leaked file signs no one in.
import { createHash, randomBytes, randomUUID, scrypt, timingSafeEqual } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { writeAtomic } from './workspace.mjs';

const scryptAsync = promisify(scrypt);
const N = 32768, R = 8, P = 1, KEYLEN = 64;
export const SESSION_DAYS = 30;
const userError = (message, status = 400) => Object.assign(new Error(message), { status });
const sha256 = (s) => createHash('sha256').update(s).digest('hex');

async function hashPassword(password, salt = randomBytes(16)) {
  const key = await scryptAsync(password, salt, KEYLEN, { N, r: R, p: P, maxmem: 256 * N * R });
  return `scrypt$${N}$${R}$${P}$${salt.toString('base64')}$${key.toString('base64')}`;
}

async function passwordMatches(password, stored) {
  const [, n, r, p, salt, hash] = stored.split('$');
  const want = Buffer.from(hash, 'base64');
  const got = await scryptAsync(password, Buffer.from(salt, 'base64'), want.length, { N: Number(n), r: Number(r), p: Number(p), maxmem: 256 * Number(n) * Number(r) });
  return timingSafeEqual(got, want);
}
// Unknown emails still pay for one hash, so response time does not reveal which emails have accounts.
const DUMMY = hashPassword('not a real password');

export function cleanEmail(email) {
  const text = String(email ?? '').trim().toLowerCase();
  if (text.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(text)) throw userError('Type a valid email address.');
  return text;
}

function checkPassword(password) {
  if (typeof password !== 'string' || password.length < 10) throw userError('Use a password of at least 10 characters.');
  if (password.length > 200) throw userError('Keep the password under 200 characters.');
}

export function openAccounts(dataDir) {
  const file = join(dataDir, 'accounts.json');
  const read = () => (existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : { users: [], sessions: {} });
  const update = (change) => { const db = read(); const result = change(db); writeAtomic(file, JSON.stringify(db, null, 2)); return result; };

  const newSession = (userId) => {
    const token = randomBytes(32).toString('base64url');
    const csrf = randomBytes(32).toString('base64url');
    update((db) => {
      const now = Date.now();
      for (const [k, s] of Object.entries(db.sessions)) if (s.expires < now) delete db.sessions[k];
      db.sessions[sha256(token)] = { userId, csrf, expires: now + SESSION_DAYS * 864e5 };
    });
    return { token, csrf };
  };

  return {
    async signUp(email, password) {
      const clean = cleanEmail(email);
      checkPassword(password);
      const hashed = await hashPassword(password);
      const user = update((db) => {
        if (db.users.some((u) => u.email === clean)) throw userError('An account with that email already exists. Sign in instead.', 409);
        const u = { id: randomUUID(), email: clean, password: hashed, createdAt: new Date().toISOString() };
        db.users.push(u);
        return u;
      });
      return { user: { id: user.id, email: user.email }, ...newSession(user.id) };
    },
    async signIn(email, password) {
      const clean = String(email ?? '').trim().toLowerCase();
      const user = read().users.find((u) => u.email === clean);
      const ok = await passwordMatches(String(password ?? ''), user?.password ?? (await DUMMY));
      if (!user || !ok) throw userError('That email and password do not match an account.', 401);
      return { user: { id: user.id, email: user.email }, ...newSession(user.id) };
    },
    // The signed-in account for a cookie token, or null.
    session(token) {
      if (!token) return null;
      const db = read();
      const s = db.sessions[sha256(token)];
      if (!s || s.expires < Date.now()) return null;
      const user = db.users.find((u) => u.id === s.userId);
      return user ? { userId: user.id, email: user.email, csrf: s.csrf } : null;
    },
    signOut(token) { update((db) => { delete db.sessions[sha256(token)]; }); },
  };
}

export function sameToken(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}
