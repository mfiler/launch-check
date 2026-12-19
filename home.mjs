// Where Launch Check keeps its caches, clients and reports. A copy of the repository keeps them in its own folder;
// an npm install (npx launch-check) keeps them in ~/.launch-check, because npm may replace its package folder at any time.
import { homedir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const PACKAGE = fileURLToPath(new URL('.', import.meta.url));
export const HOME = process.env.LAUNCH_CHECK_HOME
  ?? (/[\\/]node_modules[\\/]/.test(PACKAGE) ? join(homedir(), '.launch-check') : PACKAGE);
export const CACHE_DIR = join(HOME, '.cache');
