// Compares a scan of a website or an app with its previous scan and lists what changed.
// A change is one of:
//   { kind: 'worse' | 'better', checkId, title, from, to }        a check's status moved
//   { kind: 'appeared' | 'gone', checkId, title, items }          the scan saw new things, or stopped seeing them
//   { kind: 'unreachable', detail }                              the site blocked the scan this time (websites only)
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const RANK = { pass: 0, manual: 1, warn: 2, fail: 3 };

// Evidence lines carry counts that move every week ("(3 element(s))"). Compare what was seen, not how many.
const normalize = (line) => line.replace(/\(\d+ element\(s\)\)/, '').replace(/\?application=axeAPI$/, '').trim();

export function diffReports(previous, current) {
  if (!previous) return [];
  if (current.blocked && !previous.blocked) return [{ kind: 'unreachable', detail: `The site blocked this scan (HTTP ${current.httpStatus}). Last time it did not.` }];
  if (current.blocked || previous.blocked) return [];
  const changes = [];
  for (const now of current.results) {
    const before = previous.results.find((r) => r.id === now.id);
    if (!before) continue; // a check added to the tool since the last run is not a change on the site
    if (RANK[now.status] !== RANK[before.status]) {
      changes.push({ kind: RANK[now.status] > RANK[before.status] ? 'worse' : 'better', checkId: now.id, title: now.title, from: before.status, to: now.status });
    }
    const was = new Set((before.evidence ?? []).map(normalize));
    const is = new Set((now.evidence ?? []).map(normalize));
    const appeared = [...is].filter((x) => !was.has(x));
    const gone = [...was].filter((x) => !is.has(x));
    if (appeared.length) changes.push({ kind: 'appeared', checkId: now.id, title: now.title, status: now.status, items: appeared });
    if (gone.length) changes.push({ kind: 'gone', checkId: now.id, title: now.title, items: gone });
  }
  return changes;
}

// Two history layouts share diffReports:
//   command line: <history>/<YYYY-MM-DD>/<host>.json, one folder per batch run (previousRunDir, loadPrevious)
//   web page:     <target folder>/<stamp>.json, one folder per website or app (listScans, latestScan)

// The previous run is the newest dated folder before this one.
// One folder per run, named by UTC time so name order is time order: 2026-12-18_17-30-05-123.
// Older folders named by date alone (2026-12-18) still sort before any run from that day.
export const runFolderName = (date = new Date()) => date.toISOString().replace('T', '_').replace(/[:.]/g, '-').replace(/Z$/, '');

export function previousRunDir(historyDir, currentName) {
  if (!existsSync(historyDir)) return null;
  const earlier = readdirSync(historyDir).filter((d) => /^\d{4}-\d{2}-\d{2}/.test(d) && d < currentName).sort();
  return earlier.length ? join(historyDir, earlier.at(-1)) : null;
}

export function loadPrevious(dir, host) {
  const file = dir && join(dir, `${host}.json`);
  return file && existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : null;
}

// Every saved scan of one target, oldest first. File names are timestamps, so name order is time order.
const scanFiles = (dir) => existsSync(dir) ? readdirSync(dir).filter((f) => /^\d{4}-.*\.json$/.test(f)).sort() : [];
const readScan = (dir, f) => JSON.parse(readFileSync(join(dir, f), 'utf8'));

export const listScans = (dir) => scanFiles(dir).map((f) => ({ stamp: f.slice(0, -5), report: readScan(dir, f) }));

export function latestScan(dir) {
  const newest = scanFiles(dir).at(-1);
  return newest ? readScan(dir, newest) : null;
}

const STATUS = { fail: 'Fix', warn: 'Review', manual: 'Check by hand', pass: 'No issue found' };

// One plain-English sentence per change, shared by the terminal output and the HTML reports.
export function describe(change) {
  switch (change.kind) {
    case 'worse': return `Got worse: "${change.title}" went from ${STATUS[change.from]} to ${STATUS[change.to]}.`;
    case 'better': return `Improved: "${change.title}" went from ${STATUS[change.from]} to ${STATUS[change.to]}.`;
    case 'appeared': return `New under "${change.title}": ${change.items.join('; ')}`;
    case 'gone': return `No longer seen under "${change.title}": ${change.items.join('; ')}`;
    case 'unreachable': return change.detail;
  }
}

// New evidence under a passing check (say, a new privacy policy URL) is news, not a problem.
export const isBad = (change) => change.kind === 'worse' || change.kind === 'unreachable' || (change.kind === 'appeared' && change.status !== 'pass');
