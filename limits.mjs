// Limits for the server: rate limits, the scan queue, scan timeouts and deleting old reports.
import { readdirSync, rmSync, statSync } from 'node:fs';
import { join } from 'node:path';

const tooMany = (message, retryAfter) => Object.assign(new Error(message), { status: 429, retryAfter });

// Fixed-window counters in memory. hit() throws a 429 once `key` has been used more than `max` times in the window.
export function rateLimiter() {
  const windows = new Map(); // key -> { count, resetAt }
  return function hit(key, max, windowMs, message) {
    const now = Date.now();
    if (windows.size > 100_000) for (const [k, w] of windows) if (w.resetAt <= now) windows.delete(k);
    let w = windows.get(key);
    if (!w || w.resetAt <= now) windows.set(key, (w = { count: 0, resetAt: now + windowMs }));
    if (++w.count > max) {
      const minutes = Math.ceil((w.resetAt - now) / 60_000);
      throw tooMany(`${message} Try again in ${minutes} minute${minutes === 1 ? '' : 's'}.`, Math.ceil((w.resetAt - now) / 1000));
    }
  };
}

// Runs at most `concurrency` scans at once, first come first served. Each owner (an account) may have
// at most `perOwner` scans waiting or running; run() refuses more with a 429.
export function scanQueue({ concurrency, perOwner }) {
  let running = 0;
  const waiting = [];
  const pending = new Map(); // owner -> scans waiting or running
  const pump = () => {
    while (running < concurrency && waiting.length) {
      const { owner, job, ok, fail } = waiting.shift();
      running++;
      Promise.resolve().then(job).then(ok, fail).finally(() => {
        running--;
        const n = pending.get(owner) - 1;
        n ? pending.set(owner, n) : pending.delete(owner);
        pump();
      });
    }
  };
  return {
    room: (owner) => perOwner - (pending.get(owner) ?? 0),
    run(owner, job) {
      if ((pending.get(owner) ?? 0) >= perOwner) throw tooMany(`You already have ${perOwner} scans waiting or running. Wait for one to finish.`);
      pending.set(owner, (pending.get(owner) ?? 0) + 1);
      return new Promise((ok, fail) => { waiting.push({ owner, job, ok, fail }); pump(); });
    },
  };
}

// Runs scan(signal) and stops it after `ms`. Waits for the stopped scan to wind down, so its browser
// is closed before the queue starts the next one.
export async function withTimeout(ms, scan) {
  if (!Number.isFinite(ms)) return scan(undefined);
  const stop = new AbortController();
  const work = scan(stop.signal);
  const LATE = Symbol('late');
  let timer;
  try {
    const result = await Promise.race([work, new Promise((ok) => { timer = setTimeout(() => ok(LATE), ms); })]);
    if (result !== LATE) return result;
    stop.abort();
    await work.catch(() => {});
    throw new Error(`The scan took longer than ${Math.round(ms / 1000)} seconds and was stopped.`);
  } finally {
    clearTimeout(timer);
  }
}

// Deletes files under each folder whose last change is older than maxAgeMs, then any folders left empty.
export function deleteOlderThan(dirs, maxAgeMs) {
  const cutoff = Date.now() - maxAgeMs;
  const sweep = (dir) => {
    let entries;
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      const path = join(dir, e.name);
      if (e.isDirectory()) {
        sweep(path);
        try { if (!readdirSync(path).length) rmSync(path, { recursive: true }); } catch { /* removed meanwhile */ }
      } else if (e.isFile() && statSync(path).mtimeMs < cutoff) rmSync(path, { force: true });
    }
  };
  dirs.forEach(sweep);
}
