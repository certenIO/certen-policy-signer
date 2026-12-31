/**
 * VR T-408: a change of who controls a kernel account that would lock it at the next update of Accumulate gets no approval of this signer, under any policy.
 * The rule is binding/kernel-update.ts. It needs two facts that the transaction does not hold: which verifiers are released (`kernel.release_list_file`, the
 * list in the form of the CERTEN SDK and of the approval console), and which the account has now, which the kernel says itself (`verifiers()`, asked at the
 * node of its chain in `relay.evm`), together with its `epoch()`: a change that was written for a later state of the account is not judged on this one, or two
 * that are each right alone could lock it one after the other. What is not known is refused by name and never guessed. A reject is never withheld for any of this.
 *
 * T-426: whoever an added verifier or helper obeys can move everything the account holds. So one that the list does not name, with this code, gets no approval
 * here either, as in the console and the SDK. On Midnight a verifier is an attestor record, whose id fixes it. Taking one away gives nobody power.
 *
 * T-514: but it can leave the account with nothing that works. Of a verifier that the list does not name nobody here knows whether it is that: a pair of version 5 that the list of
 * before does not have, or a stranger's. So it is neither taken away nor left alone, whichever list this signer has. The list can carry the one that follows it (`later`): it goes by from its
 * `validFrom` on, by the clock alone, and in the console in the same second (binding/kernel-release.ts). Every refusal names the list that was asked.
 *
 * T-552: an account without room for the pair of the list may let one of several such verifiers go, in a change of its own; the log says which. T-546: a reject is final, so a change that the list of now
 * refuses and the next one allows waits when that one begins within minutes: the clock of the console, or of whoever approved it, can be ahead of this one.
 */
import { keccak256 } from './core/calldata-keccak.js';
import { rpcOver, type Rpc } from './binding/evm-execution.js';
import { readKernelIntent } from './binding/kernel-entry.js';
import { kernelPayload } from './binding/kernel-amounts.js';
import { isMidnightChain, readMidnightPayload } from './binding/kernel-midnight.js';
import { partitionOf, routingProblem, strangeMember, type KernelRoutingTable } from './binding/kernel-partition.js';
import { laterProblem, listSoon, listWords, oddMember, releaseAt, sumOf, type LaterList } from './binding/kernel-release.js';
import { deadRow, forUpdate, frayedName, rowsForUpdate, unlisted, type UpdateChain, type UpdateChange, type UpdateRow } from './binding/kernel-update.js';
import type { Logger } from './logger.js';
import { makeUpstream } from './relay.js';
import { evmNodes, nodeOf } from './evm-node.js';
import type { KernelNow } from './types.js';

interface CodeRow { address: string; codeHash: string }
/** The reader below has seen to it that each row has a code hash. */
export type ReleaseChain = Omit<UpdateChain, 'verifiers'> & { verifiers: readonly (UpdateRow & CodeRow)[]; helpers?: readonly CodeRow[] };
export interface KernelReleaseList { release?: string; /** The lists that follow, each from its time on. */ later?: LaterList<KernelReleaseList>[]; kernelCreationHash: string; chains: Record<string, ReleaseChain>; routing?: KernelRoutingTable }

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const VERIFIER = /^0x(?:[0-9a-f]{40}|[0-9a-f]{64})$/i;
const HASH = /^0x[0-9a-f]{64}$/i;
const MEMBERS = ['address', 'codeHash', 'name', 'partition', 'role', 'anchor', 'statementVersion'];

/** The list, or why it is none. A half-read list could let a change through, so a row that is not understood refuses the boot. */
export function readKernelReleaseList(v: unknown): KernelReleaseList {
  const bad = (why: string): never => { throw new Error(`it is not a release list: ${why}`); };
  if (!isObj(v) || typeof v['kernelCreationHash'] !== 'string' || !isObj(v['chains'])) return bad('it needs kernelCreationHash and chains');
  const unread = oddMember(v);
  if (unread !== undefined) return bad(unread);
  const table = v['routing'] === undefined ? undefined : routingProblem(v['routing']);
  if (table !== undefined) return bad(`its routing: ${table}`);
  for (const [id, chain] of Object.entries(v['chains'])) {
    if (!/^[1-9][0-9]*$/.test(id) || !isObj(chain) || !Array.isArray(chain['verifiers'])) return bad(`chain ${id}`);
    const dead = chain['nobodySigns'];
    if (dead !== undefined && !(Array.isArray(dead) && dead.every((a) => typeof a === 'string' && VERIFIER.test(a)))) return bad(`chain ${id}: its nobodySigns is no list of addresses`);
    const alive = chain['somebodySigns'];
    if (alive !== undefined && !(Array.isArray(alive) && alive.every((a) => typeof a === 'string' && VERIFIER.test(a)))) return bad(`chain ${id}: its somebodySigns is no list of addresses`);
    for (const [i, x] of (chain['verifiers'] as unknown[]).entries()) {
      const at = `chain ${id}, verifier ${i}`;
      if (!isObj(x) || typeof x['address'] !== 'string' || !VERIFIER.test(x['address']) || typeof x['name'] !== 'string') return bad(at);
      if (frayedName(x['name'])) return bad(`${at}: its name ${JSON.stringify(x['name'])} starts or ends with a blank, or holds a sign that nobody sees`);
      if (typeof x['codeHash'] !== 'string' || !HASH.test(x['codeHash'])) return bad(`${at}: its codeHash is no hash`);
      const odd = strangeMember(x, MEMBERS);
      if (odd !== undefined) return bad(`${at}: it has a member ${JSON.stringify(odd)} that this signer does not know (${MEMBERS.join(', ')})`);
      if (x['partition'] !== undefined && !(typeof x['partition'] === 'string' && x['partition'].trim() !== '')) return bad(`${at}: its partition is no name of one`);
      if (x['role'] !== undefined && x['role'] !== 'payments' && x['role'] !== 'control') return bad(`${at}: its role is none this signer knows (payments, control)`);
      if (x['role'] !== undefined && x['partition'] === undefined) return bad(`${at}: it has a role and does not say which partition of Accumulate it reads`);
      if (x['role'] !== undefined && !(typeof x['anchor'] === 'string' && VERIFIER.test(x['anchor']))) return bad(`${at}: it has a role, and its anchor is no address, so nobody can say which is its other half`);
    }
    const helpers = chain['helpers'];
    if (helpers !== undefined && !(Array.isArray(helpers) && helpers.every((x) => isObj(x) && typeof x['address'] === 'string' && VERIFIER.test(x['address']) && typeof x['codeHash'] === 'string' && HASH.test(x['codeHash'])
      && typeof x['name'] === 'string' && strangeMember(x, MEMBERS) === undefined))) {
      return bad(`chain ${id}: its helpers are no list of an address, a codeHash and a name each`);
    }
    const frayed = ((helpers ?? []) as { name: string }[]).find((x) => frayedName(x.name));
    if (frayed !== undefined) return bad(`chain ${id}: the name ${JSON.stringify(frayed.name)} of a helper starts or ends with a blank, or holds a sign that nobody sees`);
  }
  const next = v['later'] === undefined ? undefined : laterProblem(v['later'], readKernelReleaseList);
  if (next !== undefined) return bad(next);
  return v as unknown as KernelReleaseList;
}

/** How long before the next list begins a change that it allows waits for it. More than a clock that is kept is off, and no longer than a person waits. */
const SOON_MS = 10 * 60_000;
/** These refusals say that nobody looked what the account has, so asking it can end them. */
const NOT_LOOKED = ['kernel_update_coming_unknown', 'kernel_verifiers_unknown'];

const selector = (f: string): string => '0x' + Buffer.from(keccak256(Buffer.from(f, 'utf8'))).toString('hex').slice(0, 8);
const [VERIFIERS, EPOCH] = [selector('verifiers()'), selector('epoch()')];
/** The four places of the kernel. An answer that is not that, or that names nobody, is no answer: a kernel always has a verifier. */
async function readNow(rpc: Rpc, chainId: bigint, kernel: string): Promise<{ epoch: string; verifiers: string[] }> {
  const id = await rpc('eth_chainId', []);
  if (typeof id !== 'string' || !/^0x[0-9a-f]+$/i.test(id) || BigInt(id) !== chainId) throw new Error(`the node for chain ${chainId} is one of another chain`);
  const read = async (): Promise<string> => {
    const e = await rpc('eth_call', [{ to: kernel, data: EPOCH }, 'latest']);
    if (typeof e !== 'string' || !/^0x[0-9a-f]{64}$/i.test(e)) throw new Error(`what ${kernel} answers to epoch() is not an epoch`);
    return e.toLowerCase();
  };
  const epoch = await read();
  const raw = await rpc('eth_call', [{ to: kernel, data: VERIFIERS }, 'latest']);
  const words = typeof raw === 'string' && /^0x[0-9a-f]{512}$/i.test(raw) ? [0, 1, 2, 3].map((i) => raw.slice(2 + 64 * i, 66 + 64 * i).toLowerCase()) : [];
  const set = words.filter((w) => !/^0+$/.test(w));
  if (set.length === 0 || set.some((w) => !w.startsWith('00'.repeat(12)))) throw new Error(`what ${kernel} answers to verifiers() is not a list of verifiers`);
  // A change can run between the two: then the verifiers are not those of that epoch.
  if (await read() !== epoch) throw new Error(`${kernel} was changed while it was read`);
  return { epoch, verifiers: set.map((w) => '0x' + w.slice(24)) };
}

interface Change { chainId: bigint; kernel: string; account: string; epoch: string; midnight: boolean; ops: { add: boolean; address: string }[]; gives: Gives[] }
/** What the change gives power over the account to. `codeHash` where the network has one. */
interface Gives { what: 'verifier' | 'helper'; address: string; codeHash?: string }
/** The operations of a CONTROL leg that add or remove a verifier, or set a helper. Undefined: this is no such change, or it only takes the helper away. On Midnight every one is, of attestor records, and `ops` stays empty: the update does not reach them. */
function changeOf(rawTransaction: unknown): Change | undefined {
  const reading = readKernelIntent(rawTransaction);
  // what cannot be read is refused elsewhere, by its own name
  if (reading === undefined || !reading.ok) return undefined;
  const i = reading.legs.findIndex((l) => l.kind === 'control');
  const leg = reading.legs[i];
  if (leg === undefined) return undefined;
  const about = { chainId: leg.chainId, kernel: leg.kernel, account: (rawTransaction as { header: { principal: string } }).header.principal, epoch: '0x' + leg.epoch.replace(/^0x/, '').toLowerCase() };
  const hex = kernelPayload(rawTransaction, i);
  if (isMidnightChain(leg.chainId)) {
    const p = readMidnightPayload(hex, { chainId: leg.chainId, kernel: leg.kernel, kind: 'control' });
    if (typeof p === 'string' || p.kind !== 'control') return undefined;           // refused elsewhere, by its own name
    return { ...about, midnight: true, ops: [], gives: p.ops.filter((o) => o.add).map((o) => ({ what: 'verifier' as const, address: '0x' + o.id })) };
  }
  const word = (k: number): string => hex.slice(64 * k, 64 * (k + 1));
  const all = Array.from({ length: Number(BigInt('0x' + word(2))) }, (_, k) => (
    { kind: BigInt('0x' + word(3 + 3 * k)), address: '0x' + word(4 + 3 * k).slice(24).toLowerCase(), codeHash: '0x' + word(5 + 3 * k).toLowerCase() }));
  const ops = all.filter((o) => o.kind === 1n || o.kind === 2n).map((o) => ({ add: o.kind === 1n, address: o.address }));
  // the zero address as helper is none
  const gives = all.filter((o) => o.kind === 1n || (o.kind === 3n && !/^0x0+$/.test(o.address)))
    .map((o): Gives => ({ what: o.kind === 1n ? 'verifier' : 'helper', address: o.address, codeHash: o.codeHash }));
  if (ops.length === 0 && gives.length === 0) return undefined;
  return { ...about, midnight: false, ops, gives };
}

/** `now`: absent when it was not needed, or no node of the chain is configured. `unreadable`: there is one, and it did not say. */
export interface KernelLook { now?: KernelNow; unreadable?: string }
export interface KernelWait { error: 'kernel_verifiers_unreadable' | 'kernel_epoch_differs' | 'kernel_release_list_changes'; reason: string }
export interface KernelControlRefusal { lastError: 'kernel_release_list_missing' | 'kernel_verifier_not_released' | 'kernel_helper_not_released' | 'kernel_verifier_nobody_signs' | 'kernel_verifiers_unknown' | 'kernel_update_coming' | 'kernel_update_coming_unknown'; reason: string; evidence: Record<string, unknown> }

export class KernelControlCheck {
  constructor(private readonly d: { list?: KernelReleaseList; rpcs?: ReadonlyMap<bigint, Rpc>; nodes?: (chainId: bigint) => Promise<Rpc | undefined>; /** The clock that says which list goes by. */ now?: () => number } = {}) {}

  /** The list that goes by now. */
  private list(): KernelReleaseList | undefined {
    return this.d.list === undefined ? undefined : releaseAt(this.d.list, this.now());
  }
  private now(): number { return (this.d.now ?? Date.now)(); }

  private chainOf(chainId: bigint, list = this.list()): ReleaseChain | null {
    const chains = list?.chains ?? {};
    return Object.hasOwn(chains, String(chainId)) ? chains[String(chainId)]! : null;
  }

  /** Whether the verdict of this list hangs on what the account has. What is taken away can be the last that works (T-514). */
  private asks(c: Change, list = this.list()): boolean {
    const chain = this.chainOf(c.chainId, list);
    return c.ops.length > 0 && (rowsForUpdate(chain, []).length > 0 || (chain !== null && c.ops.some((o) => !o.add)));
  }

  /** What the account has now, asked only where the answer decides something. */
  async look(rawTransaction: unknown): Promise<KernelLook> {
    const c = changeOf(rawTransaction);
    if (c === undefined || !this.asks(c)) return {};
    const rpc = this.d.rpcs?.get(c.chainId) ?? await this.d.nodes?.(c.chainId);
    if (rpc === undefined) return {};
    try { return { now: { chainId: String(c.chainId), kernel: c.kernel, ...await readNow(rpc, c.chainId, c.kernel) } }; } catch (e) { return { unreadable: e instanceof Error ? e.message : String(e) }; }
  }

  /** No verdict yet, so no yes: ask again. The node is there and did not say what the account has, or the account is not in the state that the change was written for. */
  wait(rawTransaction: unknown, look: KernelLook): KernelWait | undefined {
    if (look.unreadable !== undefined) return { error: 'kernel_verifiers_unreadable', reason: look.unreadable };
    const c = changeOf(rawTransaction);
    if (c === undefined) return undefined;
    if (look.now === undefined || look.now.epoch === c.epoch) return this.waitForList(c, look);
    return { error: 'kernel_epoch_differs', reason: `this change is written for epoch ${c.epoch} of kernel ${c.kernel}, and the account is in ${look.now.epoch}: another change comes before it, or has run since it was made. It is judged when the account is in its epoch, and until then it cannot run either` };
  }

  /** T-546: the list of now refuses the change, and the next one, which begins within minutes, allows it, or has to ask the account first. */
  private waitForList(c: Change, look: KernelLook): KernelWait | undefined {
    const soon = this.d.list === undefined ? undefined : listSoon(this.d.list, this.now(), SOON_MS);
    const why = soon === undefined ? undefined : this.judge(c, look, this.list());
    if (soon === undefined || why === undefined) return undefined;
    const then = this.judge(c, look, soon.list);
    if (then !== undefined && !(NOT_LOOKED.includes(then.lastError) && !this.asks(c) && this.asks(c, soon.list))) return undefined;
    return { error: 'kernel_release_list_changes', reason: `the release list of now does not allow this change (${why.lastError}), and the next one begins at ${new Date(soon.fromMs).toISOString().replace('.000Z', 'Z')}: it is judged by that one. ${listWords(this.d.list!, this.now())}` };
  }

  /** What was let through and has to be said in the log, or undefined. */
  notice(rawTransaction: unknown, look: KernelLook): string | undefined {
    const c = changeOf(rawTransaction);
    if (c === undefined || c.ops.length === 0) return undefined;
    const left = unlisted(this.asked(c, look));
    if (left.verdict === 'room') return `this change of kernel ${c.kernel} on chain ${c.chainId} takes ${left.who.join(' and ')} away, and the release list does not name it. It is let through because the account has no room for the pair that the list names (it has room for four), and a verifier that works stays. The pair has to come next`;
    if (forUpdate(this.asked(c, look)) !== 'elsewhere') return undefined;
    return `the release list names verifiers for the next rules of Accumulate only for another partition than that of ${c.account} on chain ${c.chainId}, so it was not checked whether kernel ${c.kernel} has one after this change`;
  }

  private asked(c: Change, look: KernelLook, list = this.list()): UpdateChange {
    return { chain: this.chainOf(c.chainId, list), partition: partitionOf(list?.routing, c.account), movingTo: null, current: look.now?.verifiers ?? null, ops: c.ops };
  }

  /** Why this change gets no approval, or undefined. `look` is what `look()` gave for the same transaction. */
  refusal(rawTransaction: unknown, look: KernelLook): KernelControlRefusal | undefined {
    const c = changeOf(rawTransaction);
    return c === undefined ? undefined : this.judge(c, look, this.list());
  }

  private judge(c: Change, look: KernelLook, list: KernelReleaseList | undefined): KernelControlRefusal | undefined {
    // Which list was asked: when the console has another one, the two answers differ, and this is the reason.
    const words = list === undefined ? '' : ` This signer goes by the release list ${listWords(this.d.list!, this.now())} (kernel.release_list_file); an approval console that answers otherwise has another one`;
    const refuse = (lastError: KernelControlRefusal['lastError'], why: string): KernelControlRefusal =>
      ({ lastError, reason: `refusing to approve: ${why}.${words}`.replace(/\.\.+/g, '.'), evidence: { chainId: String(c.chainId), kernel: c.kernel, ...(look.now ? { verifiersNow: look.now.verifiers } : {}),
        ...(list === undefined ? {} : { releaseList: { release: list.release ?? null, sha256: sumOf(list) } }) } });
    const chain = this.chainOf(c.chainId, list);
    if (list === undefined || chain === null || chain.verifiers.length === 0) {
      return refuse('kernel_release_list_missing', `this changes the verifiers of kernel ${c.kernel}, and ${list === undefined ? 'this signer has no list of released verifiers' : `the list of released verifiers of this signer names none for chain ${c.chainId}`} (kernel.release_list_file), so it cannot see who would control the account, nor whether it could still pay after the next update of Accumulate`);
    }
    const stranger = c.gives.find((g) => !((g.what === 'verifier' ? chain.verifiers : chain.helpers) ?? [])
      .some((x) => x.address.toLowerCase() === g.address && (g.codeHash === undefined || x.codeHash.toLowerCase() === g.codeHash)));
    if (stranger !== undefined) {
      return refuse(stranger.what === 'verifier' ? 'kernel_verifier_not_released' : 'kernel_helper_not_released',
        `${stranger.what} ${stranger.address}${stranger.codeHash === undefined ? '' : ` with code ${stranger.codeHash}`} is not on this signer's list of released ${stranger.what}s for chain ${c.chainId} (kernel.release_list_file), and ${
          stranger.what === 'verifier' ? `whatever it accepts, kernel ${c.kernel} obeys` : `it could say yes to any signature question in the name of kernel ${c.kernel}`}`);
    }
    const dead = c.gives.filter((g) => g.what === 'verifier').map((g) => deadRow(chain, g.address)).find((r) => r !== undefined);
    const unsigned = (): KernelControlRefusal | undefined => (dead === undefined ? undefined : refuse('kernel_verifier_nobody_signs',
      `nobody signs for verifier ${dead.name} (${dead.address.toLowerCase()}) any more: added to kernel ${c.kernel} it proves nothing, and whoever has its old keys could move what the account holds`));
    if (c.ops.length === 0) return unsigned();
    const verdict = forUpdate(this.asked(c, look, list)), home = partitionOf(list.routing, c.account);
    if (verdict === 'lost') {
      return refuse('kernel_update_coming', `after this change kernel ${c.kernel} has no whole pair of verifiers for the next rules of Accumulate${home === null ? '' : ` on partition ${home}`}, though the release list names one: one for payments and one for changes of control, over one anchor. From KourouPatch1 on the account could not pay, or could never be changed again, and nobody could help it then. Add the pair${home === null ? '' : ` for ${home}`}, both halves in one change, and leave it there. If Accumulate is about to move the account to another partition, this signer is not told of that, and it approves the pair for that partition only once the account is there`);
    }
    if (verdict === 'unknown') {
      return refuse('kernel_update_coming_unknown', `it is not known whether kernel ${c.kernel} still has a verifier for the next rules of Accumulate after this change. ${look.now === undefined
        ? `This signer has no node for chain ${c.chainId} that says which verifiers the account has (relay.evm)` : 'The release list has no routing table that says which partition of Accumulate the account is on (routing)'}`);
    }
    if (dead !== undefined) return unsigned();
    const left = unlisted(this.asked(c, look, list));
    if (left.verdict === 'unknown') {
      return refuse('kernel_verifiers_unknown', left.who.length === 0
        ? `this takes a verifier away from kernel ${c.kernel}, and this signer has no node for chain ${c.chainId} that says which verifiers the account has (relay.evm), so it is not known whether one that works stays`
        : `this takes ${left.who.join(' and ')} away from kernel ${c.kernel}, and nothing that stays reads the same partition of Accumulate. Which partition the account is on is not known, because the release list has no routing table that says so (routing), so ${left.who.length === 1 ? 'this can be its own one' : 'one of these can be its own'}`);
    }
    if (left.verdict === 'goes') {
      return refuse('kernel_verifiers_unknown', `this takes ${left.who.join(' and ')} away from kernel ${c.kernel}, and this signer's release list does not name ${left.who.length === 1 ? 'it' : 'them'} for chain ${c.chainId}, so nobody here can tell whether that is what the account needs after the next update of Accumulate: a pair for it that a list of before does not know, or a stranger's. No whole pair that the list names stays. Take the list that names ${left.who.length === 1 ? 'it' : 'them'}, or, to be rid of a stranger's, add a pair of the list first (where there is no room for one, take away one that the list names, or, of several that it does not name, a single one, in a change of its own), or name it in \`nobodySigns\` of the chain`);
    }
    if (left.verdict === 'alone') {
      return refuse('kernel_verifiers_unknown', `after this change kernel ${c.kernel} has ${left.who.length === 0 ? 'no verifier' : `only ${left.who.join(' and ')}`}, and this signer's release list names none of ${left.who.length === 0 ? 'its own' : 'them'} for chain ${c.chainId} as one that works${home === null ? '' : ` on partition ${home}`}. Whether the account could still pay, or ever be changed again, nobody here can tell`);
    }
    return undefined;
  }
}

/** From the config: its list, and the nodes that the relay reads too. */
export function buildKernelControl(cfg: { kernel: { release_list?: Record<string, unknown> }; relay: { evm: { chain_id: number; rpc_url: string; second_rpc_url?: string }[]; timeout_ms: number } }, logger: Logger): KernelControlCheck {
  const upstream = makeUpstream({ timeoutMs: cfg.relay.timeout_ms, logger });
  const chains = new Map(evmNodes(cfg.relay.evm).map((n) => [BigInt(n.chainId), n]));
  const nodes = async (chainId: bigint): Promise<Rpc | undefined> => {
    const n = chains.get(chainId);
    if (n === undefined) return undefined;
    const url = await nodeOf(n, upstream);
    return rpcOver((body) => upstream(url, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json' }, body }));
  };
  const list = cfg.kernel.release_list === undefined ? undefined : readKernelReleaseList(cfg.kernel.release_list);
  if (list !== undefined) logger.info({ op: 'kernel-release', releaseList: listWords(list, Date.now()) }, 'the release list for changes of who controls a kernel account; the approval console has to say the same one');
  return new KernelControlCheck({ ...(list === undefined ? {} : { list }), nodes });
}
