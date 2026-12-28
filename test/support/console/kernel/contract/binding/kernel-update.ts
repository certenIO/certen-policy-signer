/**
 * VR T-408: what a change of verifiers leaves a kernel account with for the next update of Accumulate. THE SAME FILE IN THE SIGNER (src/binding/kernel-update.ts)
 * AND IN THE CONSOLE (src/contract/binding/kernel-update.ts), and the rule of the CERTEN SDK (`forUpdate`, packages/sdk/src/kernel/partition.ts). All three
 * are held to one file of cases, test/fixtures/kernel/update-coming.json.
 *
 * An adapter of statement version 4 proves nothing from the update KourouPatch1 on. A change that goes back to version 4 alone runs today, and from the update on
 * the account can neither pay nor take back the change: for good. So once a release list names a pair of version 5 (a row with a `role`) for the partition of
 * the account, a change must leave the account one of them, or the verifier that the validators still sign for. The level that runs today is not asked for:
 * the day before the update is when it matters. Pure.
 */
export interface UpdateRow { address: string; name: string; partition?: string; role?: string }
/** One chain of a release list. `nobodySigns`: the verifiers on it for which nobody signs any more. */
export interface UpdateChain { verifiers: readonly UpdateRow[]; nobodySigns?: readonly string[] }
export interface UpdateChange {
  /** Null: the list does not name the chain. */
  chain: UpdateChain | null;
  /** The partition of Accumulate that the account is on, and the one it is about to be moved to. Null: not known, or none. */
  partition: string | null;
  movingTo: string | null;
  /** The verifiers the account has now. Null: not known. */
  current: readonly string[] | null;
  /** In the order of the change. Setting a helper is not one of them. */
  ops: readonly { add: boolean; address: string }[];
}
/**
 * `kept`: one that lasts stays, or the change takes none away, or the list has none. `unprepared`: the account had none and has none yet, and the change only
 * makes room. `lost`: it goes back to, or stays with, what proves nothing from the update on. `unknown`: that hangs on what is not known here.
 */
export type ForUpdate = 'kept' | 'unprepared' | 'lost' | 'unknown';

const low = (a: string): string => a.toLowerCase();
const same = (a: string, b: string): boolean => a.trim().toLowerCase() === b.trim().toLowerCase();
const NOBODY = '0x' + '00'.repeat(20);

/** The rows for the next rules of Accumulate, for which somebody signs, of these partitions; of any when none is given. */
export function rowsForUpdate(chain: UpdateChain | null, homes: readonly string[]): UpdateRow[] {
  const dead = new Set((chain?.nobodySigns ?? []).map(low));
  return (chain?.verifiers ?? []).filter((r) => r.role !== undefined && r.partition !== undefined && !dead.has(low(r.address)) && (homes.length === 0 || homes.some((p) => same(p, r.partition!))));
}

export function forUpdate(c: UpdateChange): ForUpdate {
  const last = new Map(c.ops.map((o) => [low(o.address), o.add]));
  const homes = [c.partition, c.movingTo].filter((p): p is string => p !== null);
  const next = rowsForUpdate(c.chain, homes);
  if (last.size === 0 || next.length === 0) return 'kept';
  const dead = new Set((c.chain?.nobodySigns ?? []).map(low));
  // What the validators sign for reads no level, for as long as they sign. It is `V`, or `V` and a number, and its row names no partition.
  const ofValidators = (r: UpdateRow): boolean => r.role === undefined && r.partition === undefined && /^v\d*$/i.test(r.name) && !dead.has(low(r.address));
  const lasts = (a: string): boolean => next.some((r) => low(r.address) === a) || (c.chain?.verifiers ?? []).some((r) => low(r.address) === a && ofValidators(r));
  const adds = [...last].filter(([, there]) => there).map(([a]) => a);
  const takes = [...last].some(([a, there]) => !there && lasts(a));
  const now = c.current === null ? null : c.current.map(low).filter((a) => a !== NOBODY);
  const after = [...(now ?? []).filter((a) => last.get(a) !== false), ...adds].filter(lasts);
  if (after.length > 0) {
    // Without the partition a pair of any one counts, and what stays can be the pair of another one.
    const reads = new Set([...after, ...[...last.keys()].filter(lasts)].flatMap((a) => next.filter((r) => low(r.address) === a).map((r) => low(r.partition!))));
    return takes && homes.length === 0 && reads.size > 1 ? 'unknown' : 'kept';
  }
  if (!takes && adds.length === 0) return now === null ? 'kept' : 'unprepared';
  return now === null ? 'unknown' : 'lost';
}
