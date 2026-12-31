/**
 * VR T-408: what a change of verifiers leaves a kernel account with for the next update of Accumulate. THE SAME FILE IN THE SIGNER (src/binding/kernel-update.ts)
 * AND IN THE CONSOLE (src/contract/binding/kernel-update.ts), and the rule of the CERTEN SDK (`forUpdate`, packages/sdk/src/kernel/partition.ts). All three
 * are held to one file of cases, test/fixtures/kernel/update-coming.json.
 *
 * An adapter of statement version 4 proves nothing from the update KourouPatch1 on. A change that goes back to version 4 alone runs today, and from the update on
 * the account can neither pay nor take back the change: for good. So once a release list names a pair of version 5 (rows with a `role`) for the partition of
 * the account, a change must leave the account a whole pair: the one for payments and the one for changes of control, over one anchor. Half of one is none: the one
 * for changes of control lets no payment through, and with the one for payments alone nothing is left to change the verifiers with at the next update. The verifier
 * of the validators counts only while the list says that somebody signs for it. The level that runs today is not asked for: the day before the update is when it
 * matters. Pure.
 */
export interface UpdateRow { address: string; name: string; partition?: string; role?: string; anchor?: string }
/** One chain of a release list. `nobodySigns`, `somebodySigns`: the verifiers on it for which nobody signs any more, and those of the validators for which somebody does. Of one that stands in both nobody does. */
export interface UpdateChain { verifiers: readonly UpdateRow[]; nobodySigns?: readonly string[]; somebodySigns?: readonly string[] }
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
 * `kept`: a whole pair stays, or nothing that lasts is taken away, or the list has none of version 5. `elsewhere`: the list has some, but none for this partition, so nothing was
 * compared: say it, and go on. `unprepared`: the account had no pair and has none yet, and the change only makes room. `lost`: it goes back to, or stays with, what proves nothing
 * from the update on. `unknown`: that hangs on what is not known here. `unlisted`: the list has nothing for the chain, so nothing can be checked: as with no list.
 */
export type ForUpdate = 'kept' | 'elsewhere' | 'unprepared' | 'lost' | 'unknown' | 'unlisted';

const low = (a: string): string => a.toLowerCase();
const same = (a: string, b: string): boolean => a.trim().toLowerCase() === b.trim().toLowerCase();
const NOBODY = '0x' + '00'.repeat(20);

/**
 * A name with a blank at an end, or anywhere a sign that nobody sees or a blank that is no space. A list with one is refused: `V1 ` reads as `V1` to a person and is another name here (T-448, T-460).
 * U+2800 is the empty braille pattern, which Unicode does not call ignorable. The producer refuses the same names (certen-zk-kernel-adapter services/discovery/manifest.py, frayed_name).
 */
export const frayedName = (name: string): boolean => /^ | $|[^\S ]|[\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}\u2800]/u.test(name);

/** The verifier that the validators signed for: `V`, or `V` and a number. It is told what every partition did, so its row names none, and it reads no level. */
const ofValidators = (r: UpdateRow): boolean => r.role === undefined && r.anchor === undefined && r.partition === undefined && /^v\d*$/i.test(r.name);

/**
 * T-431: the row of a released verifier for which nobody signs any more: one that `nobodySigns` names, and that of the validators unless `somebodySigns` names it. Added to an account it
 * proves nothing, and whoever has its old keys can move what the account holds. So it is never added; to take it away is always right. A list can hold an address twice: every row is looked at.
 */
export function deadRow(chain: UpdateChain | null, address: string): UpdateRow | undefined {
  const a = low(address), named = (list: readonly string[] | undefined): boolean => (list ?? []).some((x) => low(x) === a);
  const rows = (chain?.verifiers ?? []).filter((r) => low(r.address) === a);
  if (named(chain?.nobodySigns)) return rows[0];
  return named(chain?.somebodySigns) ? undefined : rows.find(ofValidators);
}

/** The rows for the next rules of Accumulate, for which somebody signs, of these partitions; of any when none is given. */
export function rowsForUpdate(chain: UpdateChain | null, homes: readonly string[]): UpdateRow[] {
  const dead = new Set((chain?.nobodySigns ?? []).map(low));
  return (chain?.verifiers ?? []).filter((r) => r.role !== undefined && r.partition !== undefined && !dead.has(low(r.address)) && (homes.length === 0 || homes.some((p) => same(p, r.partition!))));
}

/** The whole pairs for the next rules that the list names for a partition of the change: the one for payments and the one for changes of control, over one anchor. */
function pairsOf(c: UpdateChange): [string, string][] {
  const next = rowsForUpdate(c.chain, [c.partition, c.movingTo].filter((p): p is string => p !== null));
  return next.filter((a) => a.role === 'payments' && a.anchor !== undefined).flatMap((a) => next
    .filter((b) => b.role === 'control' && b.anchor !== undefined && low(b.anchor) === low(a.anchor!) && same(b.partition!, a.partition!)).map((b): [string, string] => [low(a.address), low(b.address)]));
}
/** Whether these verifiers hold a whole pair for the next rules on a partition of the change, or one of the validators for which somebody signs. */
function wholeOf(c: UpdateChange): (set: readonly string[]) => boolean {
  const pairs = pairsOf(c), signed = signedOf(c.chain);
  return (set) => set.some(signed) || pairs.some((pair) => pair.every((a) => set.includes(a)));
}
/** One of the validators for which the list says that somebody signs. */
function signedOf(chain: UpdateChain | null): (a: string) => boolean {
  const dead = new Set((chain?.nobodySigns ?? []).map(low)), alive = new Set((chain?.somebodySigns ?? []).map(low));
  return (a) => (chain?.verifiers ?? []).some((r) => low(r.address) === a && ofValidators(r) && alive.has(a) && !dead.has(a));
}

export function forUpdate(c: UpdateChange): ForUpdate {
  const last = new Map(c.ops.map((o) => [low(o.address), o.add]));
  const homes = [c.partition, c.movingTo].filter((p): p is string => p !== null);
  if (last.size === 0) return 'kept';
  const rows = c.chain?.verifiers ?? [];
  if (rows.length === 0) return 'unlisted';
  if (rowsForUpdate(c.chain, []).length === 0) return 'kept';
  const next = rowsForUpdate(c.chain, homes);
  if (next.length === 0) return 'elsewhere';
  const dead = new Set((c.chain?.nobodySigns ?? []).map(low)), signed = signedOf(c.chain);
  const lasts = (a: string): boolean => next.some((r) => low(r.address) === a) || signed(a);
  // Of version 4, and somebody signs: it proves today, so it can still bring in a pair.
  const today = (a: string): boolean => rows.some((r) => low(r.address) === a && !ofValidators(r) && r.role === undefined && r.anchor === undefined && !dead.has(a)
    && (r.partition === undefined || homes.length === 0 || homes.some((p) => same(p, r.partition!))));
  const whole = wholeOf(c);
  const adds = [...last].filter(([, there]) => there).map(([a]) => a);
  const takes = [...last].some(([a, there]) => !there && lasts(a));
  const now = c.current === null ? null : c.current.map(low).filter((a) => a !== NOBODY);
  const after = [...(now ?? []).filter((a) => last.get(a) !== false), ...adds];
  if (whole(after)) {
    // Without the partition a pair of any one counts, and what stays can be the pair of another one.
    const reads = new Set([...after, ...last.keys()].filter(lasts).flatMap((a) => next.filter((r) => low(r.address) === a).map((r) => low(r.partition!))));
    return takes && homes.length === 0 && reads.size > 1 ? 'unknown' : 'kept';
  }
  if (now === null) return !takes && adds.length === 0 ? 'kept' : 'unknown';
  return adds.length === 0 && !whole(now) && after.some(today) ? 'unprepared' : 'lost';
}

/**
 * VR T-514: what the change does to verifiers that the list does not name. Such a one can be what keeps the account alive, a pair that a list of before does not know yet, or a stranger's:
 * nobody can tell from here, so it is neither taken away nor left alone without a word.
 * `goes`: one is taken away, and no whole pair that the list knows stays. `room` (T-552): the same, and the account is full, so the pair that the list names for its partition cannot come first; one
 * goes, in a change of its own, and one that the list knows to work stays. The CERTEN SDK (`kernelNext`) says to do so. Only while there are two or more that the list does not name: the last one stays,
 * and what makes room is one that the list names, or two changes would take a pair away that the list does not know. `alone`: something is taken away, and of what
 * stays the list knows none that works. `unknown`: what the account has is not known, so nobody can say what stays; or where it is is not, and `who` goes and nothing that stays reads the same partition.
 * `fine`: none of these. `who`: the verifiers it is about. A list knows one also by naming it in `nobodySigns`: that is the word with which a stranger's is taken away.
 * No list has to be the right one for this: with one of before the update as with the next, a pair of version 5 is not taken away and version 4 left alone. Pure.
 */
export interface Unlisted { verdict: 'fine' | 'room' | 'goes' | 'alone' | 'unknown'; who: string[] }
export function unlisted(c: UpdateChange): Unlisted {
  const last = new Map(c.ops.map((o) => [low(o.address), o.add])), rows = c.chain?.verifiers ?? [];
  const gone = [...last].filter(([, there]) => !there).map(([a]) => a), adds = [...last].filter(([, there]) => there).map(([a]) => a);
  if (gone.length === 0 || rows.length === 0) return { verdict: 'fine', who: [] };
  const marked = new Set((c.chain?.nobodySigns ?? []).map(low)), homes = [c.partition, c.movingTo].filter((p): p is string => p !== null);
  const now = [...new Set((c.current ?? []).map(low).filter((a) => a !== NOBODY))];
  const after = [...new Set([...now.filter((a) => last.get(a) !== false), ...adds])];
  const live = (a: string): UpdateRow[] => (deadRow(c.chain, a) === undefined ? rows.filter((r) => low(r.address) === a) : []);
  const works = after.some((a) => live(a).some((r) => r.partition === undefined || homes.length === 0 || homes.some((p) => same(p, r.partition!))));
  const unnamed = (a: string): boolean => a !== NOBODY && !marked.has(a) && !rows.some((r) => low(r.address) === a), strange = gone.filter(unnamed);
  if (strange.length > 0 && !wholeOf(c)(after)) {
    const full = now.filter(unnamed).length > 1 && pairsOf(c).some((pair) => now.length + pair.filter((a) => !now.includes(a)).length > 4);
    return { verdict: c.current !== null && full && works && homes.length > 0 && gone.length === 1 && adds.length === 0 ? 'room' : 'goes', who: strange };
  }
  if (!works) return c.current === null ? { verdict: 'unknown', who: [] } : { verdict: 'alone', who: after };
  // Without the partition one of any counts, and what stays can read another one than what goes.
  const read = (partition: string): boolean => after.some((a) => live(a).some((r) => r.partition === undefined || same(r.partition, partition)));
  const lost = homes.length > 0 ? [] : gone.filter((a) => live(a).some((r) => r.partition !== undefined && !read(r.partition)));
  return lost.length > 0 ? { verdict: 'unknown', who: lost } : { verdict: 'fine', who: [] };
}
