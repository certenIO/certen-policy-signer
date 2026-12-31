/**
 * The list of released verifiers a seat holds a change of control to (kernel-spec INTENT_WIRE section 5; the shape is the SDK's KernelReleaseList).
 *
 *   SEAT_KERNEL_RELEASE_LIST   the list as JSON text: {"kernelCreationHash": "0x..", "chains": {"<chain id>": {"verifiers": [{"address", "codeHash", "name"}]}}}.
 *                              Unset: no change of control of a kernel account can be approved at this seat (`release_list_missing`).
 *                              `helpers` beside `verifiers`, with the same rows: the contracts that may be set as an account's helper. Without it none may.
 *                              `later` beside `chains`: the lists that follow, each from its `validFrom` on (src/contract/binding/kernel-release.ts, the signer's file).
 *
 * On a Midnight network a verifier is an attestor record: `address` is its 32-byte id, which fixes the record, and `codeHash` is not looked at.
 * A malformed list refuses to start: a list that is silently ignored would refuse, and one that is half read could allow.
 *
 * STATEMENT VERSION 5. Such a verifier reads the blocks of one `partition` of Accumulate and is one of two over one `anchor`: `role` `payments` (adapter A) or `control`
 * (adapter C, which takes a change of control when Accumulate has rules that A does not know). No contract refuses a verifier of another partition, or one half alone, and an
 * account that gets one can stand still for good. So a change is held to the rules of the SDK (`verifierProblems`), as far as they can be known here: which verifiers an account
 * has now is known only when the signer says it (`kernelNow`). Where the account is, it works out from Accumulate's routing table, which the list carries as `routing`.
 */
import { laterProblem, listWords, oddMember, releaseAt, type LaterList } from '../contract/binding/kernel-release.js';
import { deadRow, forUpdate, frayedName, unlisted, type ForUpdate, type Unlisted, type UpdateChange } from '../contract/binding/kernel-update.js';
import { partitionOf, routes, routingProblem, samePartition, strangeMember, type KernelRoutingTable } from './partition.js';

export interface KernelReleaseVerifier {
  address: string;
  codeHash: string;
  name: string;
  /** The partition of Accumulate whose blocks it reads, e.g. `BVN1`. A row that names one is compared with the account's. */
  partition?: string;
  role?: 'payments' | 'control';
  /** The anchor that both halves of a pair read. */
  anchor?: string;
  /** Not in the SDK's shape; held to the role where somebody left it in the row. */
  statementVersion?: number;
}

export interface KernelReleaseList {
  release?: string;
  kernelCreationHash: string;
  chains: Record<string, { verifiers: KernelReleaseVerifier[]; /** The helpers an account may be given. */ helpers?: KernelReleaseVerifier[]; /** The verifiers for which nobody signs any more. */ nobodySigns?: string[]; /** The verifiers of the validators for which somebody signs: only such a one lasts when Accumulate changes its rules (T-408). */ somebodySigns?: string[] }>;
  /** The lists that follow this one, each from its time on. */
  later?: LaterList<KernelReleaseList>[];
  /** `routing` of a node's answer to `network-status`. Without it nobody here can say on which partition an account is. */
  routing?: KernelRoutingTable;
}

export class KernelReleaseListError extends Error {
  override name = 'KernelReleaseListError';
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const HASH = /^0x[0-9a-f]{64}$/i;
const low = (a: string): string => a.toLowerCase();

const MEMBERS = ['address', 'codeHash', 'name', 'partition', 'role', 'anchor', 'statementVersion'];

/** What is wrong with a row beyond address, code hash and name, or undefined. A row of today has nothing beyond them. */
function rowProblem(x: Record<string, unknown>): string | undefined {
  // a misspelt `Role` would make a verifier of version 5 one of today, which is held to less
  const odd = strangeMember(x, MEMBERS);
  if (odd !== undefined) return `it has a member ${JSON.stringify(odd)} that this console does not know (${MEMBERS.join(', ')})`;
  const { role, anchor, partition, statementVersion: v } = x;
  if (role !== undefined && role !== 'payments' && role !== 'control') return `its role ${JSON.stringify(role)} is none this console knows (payments, control)`;
  if (partition !== undefined && !(typeof partition === 'string' && /^[a-z][a-z0-9_-]*$/i.test(partition))) return 'its partition is no name of one, such as BVN1';
  if (v !== undefined && v !== 4 && v !== 5) return `its statement version ${JSON.stringify(v)} is none this console knows (4, 5)`;
  if (v !== undefined && (v === 5) !== (role !== undefined)) return `a verifier for statement version ${v} ${v === 5 ? 'has' : 'has no'} role`;
  if (role === undefined) return anchor === undefined ? undefined : 'it names an anchor and no role, so nobody can say whether it is for payments or for changes of control';
  if (typeof anchor !== 'string' || !/^0x[0-9a-f]{40}$/i.test(anchor)) return 'it has a role, and its anchor is no address';
  if (/^0x0+$/.test(anchor)) return 'its anchor is the zero address';
  return partition === undefined ? 'it has a role and does not say which partition of Accumulate it reads' : undefined;
}

export function kernelReleaseFromEnv(env: Record<string, string | undefined>): KernelReleaseList | null {
  const text = (env['SEAT_KERNEL_RELEASE_LIST'] ?? '').trim();
  if (text === '') return null;
  let v: unknown;
  try { v = JSON.parse(text); } catch { throw new KernelReleaseListError('SEAT_KERNEL_RELEASE_LIST is not a release list: not JSON'); }
  return readList(v);
}

function readList(v: unknown): KernelReleaseList {
  const bad = (why: string): never => { throw new KernelReleaseListError(`SEAT_KERNEL_RELEASE_LIST is not a release list: ${why}`); };
  if (!isObj(v) || typeof v['kernelCreationHash'] !== 'string' || !HASH.test(v['kernelCreationHash']) || !isObj(v['chains'])) return bad('it needs kernelCreationHash and chains');
  const unread = oddMember(v);
  if (unread !== undefined) return bad(unread);
  const table = v['routing'] === undefined ? undefined : routingProblem(v['routing']);
  if (table !== undefined) return bad(`its routing: ${table}`);
  for (const [id, chain] of Object.entries(v['chains'])) {
    if (!/^[1-9][0-9]*$/.test(id) || !isObj(chain) || !Array.isArray(chain['verifiers'])) return bad(`chain ${id}`);
    if (chain['helpers'] !== undefined && !Array.isArray(chain['helpers'])) return bad(`chain ${id}: its helpers are no list`);
    for (const mark of ['nobodySigns', 'somebodySigns']) {
      const marked = chain[mark];
      if (marked !== undefined && !(Array.isArray(marked) && marked.every((a) => typeof a === 'string' && /^0x(?:[0-9a-f]{40}|[0-9a-f]{64})$/i.test(a)))) return bad(`chain ${id}: its ${mark} is no list of addresses`);
    }
    for (const [what, rows] of [['verifier', chain['verifiers']], ['helper', chain['helpers'] ?? []]] as [string, unknown[]][]) {
      const seen = new Map<string, boolean>();
      for (const [i, x] of rows.entries()) {
        if (!isObj(x) || typeof x['address'] !== 'string' || !/^0x(?:[0-9a-f]{40}|[0-9a-f]{64})$/i.test(x['address']) || typeof x['codeHash'] !== 'string' || !HASH.test(x['codeHash']) || typeof x['name'] !== 'string') {
          return bad(`chain ${id}, ${what} ${i}`);
        }
        if (frayedName(x['name'])) return bad(`chain ${id}, ${what} ${i}: its name ${JSON.stringify(x['name'])} starts or ends with a blank, or holds a sign that nobody sees`);
        const problem = rowProblem(x);
        if (problem !== undefined) return bad(`chain ${id}, ${what} ${i}: ${problem}`);
        // two rows of today for one address say the same; with a role or a partition they can contradict each other
        const [address, special] = [low(x['address']), x['role'] !== undefined || x['partition'] !== undefined];
        if (seen.has(address) && (special || seen.get(address))) return bad(`chain ${id}, ${what} ${i}: its address stands there twice`);
        seen.set(address, special);
        if (x['partition'] !== undefined && v['routing'] !== undefined && !routes(v['routing'] as KernelRoutingTable, x['partition'] as string)) return bad(`chain ${id}, ${what} ${i}: it reads partition ${x['partition']}, which its routing does not name`);
      }
    }
    // an anchor is a contract of its own, and it reads the blocks of one partition
    const verifiers = chain['verifiers'] as KernelReleaseVerifier[];
    for (const [i, x] of verifiers.entries()) {
      if (x.anchor === undefined) continue;
      if (verifiers.some((y) => low(y.address) === low(x.anchor!))) return bad(`chain ${id}, verifier ${i}: its anchor ${x.anchor} is a verifier of the list`);
      const other = verifiers.slice(0, i).find((y) => y.anchor !== undefined && low(y.anchor) === low(x.anchor!) && !samePartition(y.partition!, x.partition!));
      if (other !== undefined) return bad(`chain ${id}, verifier ${i}: it reads partition ${x.partition} over anchor ${x.anchor}, and ${other.name} reads ${other.partition} over the same one`);
    }
  }
  const next = v['later'] === undefined ? undefined : laterProblem(v['later'], readList);
  if (next !== undefined) return bad(next);
  return v as unknown as KernelReleaseList;
}

/** The list that goes by at this time. */
export const releaseNow = (list: KernelReleaseList | null, nowMs: number): KernelReleaseList | null => (list === null ? null : releaseAt(list, nowMs));

/** Which list is asked, for whoever compares this console's answer with the signer's. */
export const releaseWords = (list: KernelReleaseList, nowMs: number): string => listWords(list, nowMs);

const rowsOf = (list: KernelReleaseList, chainId: bigint): KernelReleaseVerifier[] => (Object.hasOwn(list.chains, String(chainId)) ? list.chains[String(chainId)]!.verifiers : []);

/** The row of a verifier: by its address, and by its code hash where that is given. */
export function releasedRow(list: KernelReleaseList, chainId: bigint, v: { address: string; codeHash?: string }): KernelReleaseVerifier | undefined {
  return rowsOf(list, chainId).find((x) => low(x.address) === v.address && (v.codeHash === undefined || low(x.codeHash) === v.codeHash));
}

/** The row of a helper, by its address and its code hash. A released verifier is no released helper. */
export function releasedHelper(list: KernelReleaseList, chainId: bigint, h: { address: string; codeHash: string }): KernelReleaseVerifier | undefined {
  const helpers = Object.hasOwn(list.chains, String(chainId)) ? list.chains[String(chainId)]!.helpers : undefined;
  return helpers?.find((x) => low(x.address) === h.address && low(x.codeHash) === h.codeHash);
}

/** Why this helper must not be approved, or null. Code and rule are the SDK's; to take the helper away (the zero address) is always allowed. */
export function helperRefusal(list: KernelReleaseList, chainId: bigint, h: { address: string; codeHash: string }): { code: 'helper_not_released'; detail: string } | null {
  if (/^0x0+$/.test(h.address) || releasedHelper(list, chainId, h) !== undefined) return null;
  return { code: 'helper_not_released', detail: `helper ${h.address} with code ${h.codeHash} is not on the list of released helpers for chain ${chainId}. A helper can say yes to any signature question in the account's name` };
}

/** The verifier that the validators sign for: `V`, or `V` and a number, as in the SDK. It is told what every partition did, so its row names none. */
export const isValidatorVerifier = (r: KernelReleaseVerifier): boolean => r.role === undefined && r.partition === undefined && /^v\d*$/i.test(r.name);

/** What to say once at the start, or null: the rows that cannot be added to an account because nobody wrote the partition into them. Everything else works with such a list. */
export function kernelReleaseWarning(list: KernelReleaseList | null): string | null {
  const lists = list === null ? [] : [list, ...(list.later ?? []).map((x) => x.list)];
  const bare = [...new Set(lists.flatMap((l) => Object.entries(l.chains)).flatMap(([id, c]) => c.verifiers
    .filter((r) => r.partition === undefined && !isValidatorVerifier(r) && r.address.length === 42).map((r) => `${r.name} (${low(r.address)}) on chain ${id}`)))];
  return bare.length === 0 ? null : `SEAT_KERNEL_RELEASE_LIST does not say which partition of Accumulate these verifiers read: ${bare.join(', ')}. A change of control that adds one is refused (verifier_partition_unknown) until its row has "partition", as the published list names it, and the list has "routing". Payments are not touched`;
}

export interface VerifierChange {
  chainId: bigint;
  /** The data account the change is written to. */
  account: string;
  /** What it does, in its order. `codeHash` where the network has one. */
  ops: { op: 'add' | 'remove'; address: string; codeHash?: string }[];
  /** The verifiers the account has now, by the word of the signer. Null: it did not say. */
  now: readonly string[] | null;
}
export interface VerifierRefusal { code: 'release_list_missing' | 'verifier_not_released' | 'verifier_partition_unknown' | 'verifier_partition' | 'control_pair_incomplete' | 'control_pair_order' | 'update_coming' | 'update_coming_unknown' | 'verifiers_unknown' | 'nobody_signs'; detail: string }

/** Why this change of verifiers must not be approved, or null. */
export function verifierRefusal(list: KernelReleaseList, change: VerifierChange): VerifierRefusal | null {
  const { chainId, account, ops } = change;
  if (ops.length > 0 && rowsOf(list, chainId).length === 0) {
    return { code: 'release_list_missing', detail: `this console's list of released verifiers (SEAT_KERNEL_RELEASE_LIST) names none for chain ${chainId}, so a change of who controls the money there cannot be checked` };
  }
  const added = ops.filter((o) => o.op === 'add');
  const stranger = added.find((o) => releasedRow(list, chainId, o) === undefined);
  if (stranger !== undefined) return { code: 'verifier_not_released', detail: `${stranger.address} is not on the list of released verifiers for chain ${chainId}` };

  const word = (r: KernelReleaseVerifier): string => `${r.name} (${low(r.address)})`;
  for (const o of added) {
    const row = releasedRow(list, chainId, o)!;
    if (row.partition === undefined) {
      // an attestor record of Midnight (no code hash) is that of no partition, for the SDK too
      if (o.codeHash === undefined || isValidatorVerifier(row)) continue;
      return { code: 'verifier_partition_unknown', detail: `the list of released verifiers does not say which partition of Accumulate ${word(row)} reads, so nobody here can see whether ${account} could pay through it. Write "partition" into its row in SEAT_KERNEL_RELEASE_LIST, as the published list names it (BVN1, without the network before it), and "routing" beside "chains"` };
    }
    const home = partitionOf(list.routing, account);
    if (home === null) {
      return { code: 'verifier_partition_unknown', detail: `${word(row)} reads partition ${row.partition} of Accumulate, and ${list.routing === undefined
        ? 'this console\'s list of released verifiers has no routing table (routing), so it is not known' : `the routing table in this console's list does not say`} whether ${account} is on it` };
    }
    if (!samePartition(home, row.partition)) return { code: 'verifier_partition', detail: `${word(row)} reads partition ${row.partition} of Accumulate, and ${account} is on ${home}: it can prove nothing that the account writes. If Accumulate is about to move the account to ${row.partition}, this console is not told of that, and it takes such a pair only once the account is there` };
  }

  // the last operation on an address is the one that counts
  const last = new Map(ops.map((o) => [o.address, o.op]));
  /** After the change: there, not there, or not known, which is when the signer did not say what the account has. */
  const has = (r: KernelReleaseVerifier): boolean | undefined => (last.has(low(r.address)) ? last.get(low(r.address)) === 'add' : change.now?.includes(low(r.address)));
  for (const [address, op] of last) {
    const row = releasedRow(list, chainId, { address });
    if (row?.role === undefined) continue;
    const others = rowsOf(list, chainId).filter((x) => x.role !== undefined && x.role !== row.role && low(x.anchor!) === low(row.anchor!) && samePartition(x.partition!, row.partition!));
    const names = others.map(word).join(' and ');
    if (op === 'add' && !others.some((x) => has(x) === true)) {
      return { code: 'control_pair_incomplete', detail: `${word(row)} is added without ${others.length === 0 ? 'its other half, which the list of released verifiers does not name' : names}. ${row.role === 'payments'
        ? 'When Accumulate changes its rules, the one for payments stops, and nothing is left to change the verifiers with' : 'The one for changes of control never lets a payment through'}. Both are added in one change${change.now === null ? '; whether the account has the other one already is not known here' : ', and the account does not have the other one'}` };
    }
    // One that stays with another half of its own is still a pair.
    const staying = others.filter((x) => has(x) !== false && !rowsOf(list, chainId).some((y) => y.role === row.role && low(y.address) !== address && low(y.anchor!) === low(row.anchor!) && samePartition(y.partition!, row.partition!) && has(y) === true));
    if (op === 'remove' && staying.length > 0) {
      return { code: 'control_pair_incomplete', detail: `${word(row)} is removed and ${staying.map(word).join(' and ')} ${change.now === null ? 'can stay' : 'stays'} without it. ${row.role === 'payments'
        ? 'No payment gets through that one' : 'When Accumulate changes its rules, nothing is left to change the verifiers with'}. Both are removed in one change` };
    }
  }
  const pairAdded = added.some((o) => releasedRow(list, chainId, o)!.role !== undefined);
  if (pairAdded && ops.some((o) => o.op === 'remove')) {
    return { code: 'control_pair_order', detail: 'this change adds a new pair of verifiers and removes one at once. The verifier that proves a change cannot be removed by it, and the new pair has proven nothing yet. First add the new pair; when it works, remove the old verifiers in a second change' };
  }
  // T-408: going back to what proves nothing from Accumulate's next update on. A record of Midnight (no address of 20 bytes) reads no level.
  const left = leavesForUpdate(list, change);
  const end = 'From KourouPatch1 on the account could not pay, or could never be changed again, and nobody could help it then';
  if (left === 'lost') return { code: 'update_coming', detail: `after this change ${account} has no whole pair of verifiers for the next rules of Accumulate on chain ${chainId}, though the list of released verifiers names one: one for payments and one for changes of control, over one anchor. ${end}` };
  if (left === 'unknown') {
    return { code: 'update_coming_unknown', detail: `it is not known whether ${account} still has a whole pair of verifiers for the next rules of Accumulate on chain ${chainId} after this change. ${change.now === null
      ? 'The signer did not say which verifiers the account has now (kernelNow)' : 'The list of released verifiers has no routing table that says on which partition of Accumulate the account is'}. ${end}` };
  }
  // T-431: as in the SDK and the signer.
  const dead = added.map((o) => deadRow(list.chains[String(chainId)] ?? null, o.address)).find((r) => r !== undefined);
  if (dead !== undefined) return { code: 'nobody_signs', detail: `nobody signs for verifier ${dead.name} (${low(dead.address)}) any more: added, it proves nothing, and whoever has its old keys could move what the account holds` };
  // T-514: the same rule as the signer's, with whichever list this console has.
  const strange = unlistedIn(list, change), them = strange.who.length === 1 ? 'it' : 'them';
  // T-546: as in the signer, which would refuse it after the approval, for good.
  if (strange.verdict === 'unknown') {
    return { code: 'verifiers_unknown', detail: strange.who.length === 0
      ? `this takes a verifier away from ${account} on chain ${chainId}, and the signer did not say which verifiers the account has now (kernelNow), so it is not known whether one that works stays. The signer needs a node for this network (relay.evm); the item opens again when it asks next. Do not deny it for this: a denied item is final`
      : `this takes ${strange.who.join(' and ')} away from ${account} on chain ${chainId}, and nothing that stays reads the same partition of Accumulate. The list of released verifiers has no routing table that says on which partition the account is, so ${them === 'it' ? 'this can be its own one' : 'one of these can be its own'}` };
  }
  if (strange.verdict === 'goes') {
    return { code: 'verifiers_unknown', detail: `this takes ${strange.who.join(' and ')} away, and the list of released verifiers does not name ${them} for chain ${chainId}, so nobody here can tell whether that is what ${account} needs after the next update of Accumulate: a pair for it that a list of before does not know, or a stranger's. No whole pair that the list names stays. Take the list that names ${them}, or, to be rid of a stranger's, add a pair of the list first (where there is no room for one, take away one that the list names, or, of several that it does not name, a single one, in a change of its own), or name it in "nobodySigns" of the chain` };
  }
  if (strange.verdict === 'alone') {
    return { code: 'verifiers_unknown', detail: `after this change ${account} has ${strange.who.length === 0 ? 'no verifier' : `only ${strange.who.join(' and ')}`} on chain ${chainId}, and the list of released verifiers names none of ${strange.who.length === 0 ? 'its own' : 'them'} as one that works there. Whether the account could still pay, or ever be changed again, nobody here can tell` };
  }
  return null;
}

/** T-514: what the change does to verifiers that the list does not name. */
export const unlistedIn = (list: KernelReleaseList, change: VerifierChange): Unlisted => unlisted(asked(list, change));

/** What the change leaves the account with for the next update of Accumulate: the rule that the SDK and the signer hold it to as well. */
export function leavesForUpdate(list: KernelReleaseList, change: VerifierChange): ForUpdate {
  return forUpdate(asked(list, change));
}

function asked(list: KernelReleaseList, change: VerifierChange): UpdateChange {
  const ops = change.ops.filter((o) => o.address.length === 42).map((o) => ({ add: o.op === 'add', address: o.address }));
  const id = String(change.chainId);
  return { chain: Object.hasOwn(list.chains, id) ? list.chains[id]! : null, partition: partitionOf(list.routing, change.account), movingTo: null, current: change.now, ops };
}
