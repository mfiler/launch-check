// History folders for `scan.mjs --history`: every run gets its own folder, and a second run on the
// same day compares with the first instead of overwriting it.
// Run: node test/history.mjs
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { previousRunDir, runFolderName } from '../changes.mjs';

let failed = 0;
const expect = (ok, what) => { if (!ok) failed++; console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}`); };

const morning = runFolderName(new Date('2026-12-18T09:00:00.000Z'));
const evening = runFolderName(new Date('2026-12-18T17:30:05.123Z'));
expect(morning === '2026-12-18_09-00-00-000', `folder name is readable and sortable (${morning})`);
expect(morning < evening, 'a later run on the same day sorts after an earlier one');
expect('2026-12-18' < morning, 'an old date-only folder sorts before runs from that day');

const dir = mkdtempSync(join(tmpdir(), 'history-test-'));
for (const name of ['2026-12-11', morning]) mkdirSync(join(dir, name));
expect(previousRunDir(dir, evening) === join(dir, morning), 'the evening run compares with the morning run');
expect(previousRunDir(dir, morning) === join(dir, '2026-12-11'), 'the morning run compares with last week');
expect(previousRunDir(dir, '2026-12-11') === null, 'the first run has nothing earlier');
rmSync(dir, { recursive: true, force: true });

console.log(failed ? `\n${failed} history expectation(s) failed` : 'All history expectations met');
process.exitCode = failed ? 1 : 0;
