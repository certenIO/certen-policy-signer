/** No test runs on an accumulate.js that is not repaired: its hashes of transactions with a deadline are not Accumulate's, and tests made with it pass all the same. */
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';

export const ROOT = join(import.meta.dirname, '..', '..');
/** What `scripts/fix-accumulate-encoding.mjs --check` says about the library installed in `cwd`: null when it is repaired. */
export function notRepaired(cwd = ROOT): string | null {
  const r = spawnSync(process.execPath, [join(ROOT, 'scripts', 'fix-accumulate-encoding.mjs'), '--check'], { cwd, encoding: 'utf8' });
  return r.status === 0 ? null : r.stderr.trim() || `the check of accumulate.js did not run: ${String(r.error ?? r.status)}`;
}
export default function setup(): void {
  const why = notRepaired();
  if (why !== null) throw new Error(why);
}
