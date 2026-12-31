/**
 * VR T-514: a release list and the one that follows it, in one setting. THE SAME FILE IN THE SIGNER (src/binding/kernel-release.ts) AND IN THE CONSOLE
 * (src/contract/binding/kernel-release.ts), so that both change over in the same second.
 *
 *   {"release": "...", "chains": {...}, "later": [{"validFrom": "1798826400", "sha256": "...", "list": {"release": "...", "chains": {...}}}]}
 *
 * `validFrom` is the second from which the list goes by, as in CERTEN's published release list, and nothing else decides: no restart, and nobody at that hour. `sha256` is the sum of
 * JSON.stringify(list), so that a list that somebody changed is not the one that was meant. All of them are read at the start: one that cannot be used is found then, and not on the day.
 */
import { createHash } from 'node:crypto';

export interface LaterList<L> { validFrom: string; sha256: string; list: L }
export interface DatedList { release?: string; later?: readonly LaterList<DatedList>[] }

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const MEMBERS = ['validFrom', 'sha256', 'list'];
const OF_LIST = ['release', 'kernelCreationHash', 'routing', 'chains', 'later'], OF_CHAIN = ['verifiers', 'helpers', 'nobodySigns', 'somebodySigns'];

/**
 * VR T-546: a member of a list, or of one of its chains, that nobody reads, or undefined. With `Later` for `later` the list would not change over on the day, and with `nobodysigns` a verifier for which
 * nobody signs would count: a misspelt member must not read as one that is not there.
 */
export function oddMember(list: Record<string, unknown>): string | undefined {
  const odd = (x: object, known: readonly string[], at: string): string | undefined => {
    const k = Object.keys(x).find((m) => !known.includes(m));
    return k === undefined ? undefined : `${at}it has a member ${JSON.stringify(k)} that nobody here knows (${known.join(', ')})`;
  };
  const chains = isObj(list['chains']) ? Object.entries(list['chains']) : [];
  return odd(list, OF_LIST, '') ?? chains.map(([id, c]) => (isObj(c) ? odd(c, OF_CHAIN, `chain ${id}: `) : undefined)).find((x) => x !== undefined);
}

/** The sum by which a list is named: that of the list itself, without those that follow it. */
export function sumOf(list: object): string {
  const { later: _later, ...own } = list as Record<string, unknown>;
  return createHash('sha256').update(JSON.stringify(own)).digest('hex');
}

/** Why the lists that follow cannot be used, or undefined. `read` throws when what it gets is no list. */
export function laterProblem(later: unknown, read: (list: unknown) => void): string | undefined {
  if (!Array.isArray(later)) return 'later is no list';
  let before = 0;
  for (const [i, x] of later.entries()) {
    const at = `later, ${i}`;
    if (!isObj(x)) return `${at}: it is no object`;
    const odd = Object.keys(x).find((k) => !MEMBERS.includes(k));
    if (odd !== undefined) return `${at}: it has a member ${JSON.stringify(odd)} that nobody here knows (${MEMBERS.join(', ')})`;
    if (typeof x['validFrom'] !== 'string' || !/^[1-9]\d{0,11}$/.test(x['validFrom'])) return `${at}: its validFrom is no time in seconds, written as text`;
    if (Number(x['validFrom']) <= before) return `${at}: its validFrom is not after that of the one before it`;
    before = Number(x['validFrom']);
    if (!isObj(x['list'])) return `${at}: it holds no list`;
    if (x['list']['later'] !== undefined) return `${at}: a list that follows has none that follow it. Put them beside each other`;
    const is = sumOf(x['list']);
    if (is !== x['sha256']) return `${at}: its list has the sha256 ${is}, and not ${String(x['sha256']).slice(0, 80)}`;
    try { read(x['list']); } catch (e) { return `${at}: ${e instanceof Error ? e.message : String(e)}`; }
  }
  return undefined;
}

/** The list that goes by at this time: the last of those that have begun, else the first. */
export function releaseAt<L extends DatedList>(list: L, nowMs: number): L {
  const begun = (list.later ?? []).filter((x) => Number(x.validFrom) * 1000 <= nowMs);
  return begun.length === 0 ? list : (begun[begun.length - 1]!.list as L);
}

/** The list that follows the one of now, and when, if it begins within this time. */
export function listSoon<L extends DatedList>(list: L, nowMs: number, withinMs: number): { fromMs: number; list: L } | undefined {
  const next = (list.later ?? []).find((x) => Number(x.validFrom) * 1000 > nowMs);
  return next === undefined || Number(next.validFrom) * 1000 - nowMs > withinMs ? undefined : { fromMs: Number(next.validFrom) * 1000, list: next.list as L };
}

const short = (l: DatedList): string => `${typeof l.release === 'string' ? l.release.replace(/[^\w.:-]/g, '?').slice(0, 60) : 'without a name'}, sha256 ${sumOf(l).slice(0, 12)}`;

/** Which list was asked, in words: when the console and the signer do not have the same one, their answers differ, and this says why. */
export function listWords(list: DatedList, nowMs: number): string {
  const next = (list.later ?? []).find((x) => Number(x.validFrom) * 1000 > nowMs);
  return `${short(releaseAt(list, nowMs))}${next === undefined ? '' : `; from ${new Date(Number(next.validFrom) * 1000).toISOString().slice(0, 16)}Z on ${short(next.list)}`}`;
}
