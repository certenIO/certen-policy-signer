/**
 * VR T-408: a change of who controls a kernel account that would lock it at the next update of Accumulate gets no approval of this signer, under any policy.
 * The rule is binding/kernel-update.ts. It needs two facts that the transaction does not hold: which verifiers are released (`kernel.release_list_file`, the
 * list in the form of the CERTEN SDK and of the approval console), and which the account has now, which the kernel says itself (`verifiers()`, asked at the
 * node of its chain in `relay.evm`). What is not known is refused by name and never guessed. A reject is never withheld for any of this.
 */
import { keccak256 } from './core/calldata-keccak.js';
import { rpcOver, type Rpc } from './binding/evm-execution.js';
import { readKernelIntent } from './binding/kernel-entry.js';
import { kernelPayload } from './binding/kernel-amounts.js';
import { isMidnightChain } from './binding/kernel-midnight.js';
import { partitionOf, routingProblem, strangeMember, type KernelRoutingTable } from './binding/kernel-partition.js';
import { forUpdate, rowsForUpdate, type UpdateChain } from './binding/kernel-update.js';
import type { Logger } from './logger.js';
import { makeUpstream } from './relay.js';
import type { KernelNow } from './types.js';

export interface KernelReleaseList { kernelCreationHash: string; chains: Record<string, UpdateChain>; routing?: KernelRoutingTable }

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const VERIFIER = /^0x(?:[0-9a-f]{40}|[0-9a-f]{64})$/i;
const MEMBERS = ['address', 'codeHash', 'name', 'partition', 'role', 'anchor', 'statementVersion'];

/** The list, or why it is none. A half-read list could let a change through, so a row that is not understood refuses the boot. */
export function readKernelReleaseList(v: unknown): KernelReleaseList {
  const bad = (why: string): never => { throw new Error(`it is not a release list: ${why}`); };
  if (!isObj(v) || typeof v['kernelCreationHash'] !== 'string' || !isObj(v['chains'])) return bad('it needs kernelCreationHash and chains');
  const table = v['routing'] === undefined ? undefined : routingProblem(v['routing']);
  if (table !== undefined) return bad(`its routing: ${table}`);
  for (const [id, chain] of Object.entries(v['chains'])) {
    if (!/^[1-9][0-9]*$/.test(id) || !isObj(chain) || !Array.isArray(chain['verifiers'])) return bad(`chain ${id}`);
    const dead = chain['nobodySigns'];
    if (dead !== undefined && !(Array.isArray(dead) && dead.every((a) => typeof a === 'string' && VERIFIER.test(a)))) return bad(`chain ${id}: its nobodySigns is no list of addresses`);
    for (const [i, x] of (chain['verifiers'] as unknown[]).entries()) {
      const at = `chain ${id}, verifier ${i}`;
      if (!isObj(x) || typeof x['address'] !== 'string' || !VERIFIER.test(x['address']) || typeof x['name'] !== 'string') return bad(at);
      const odd = strangeMember(x, MEMBERS);
      if (odd !== undefined) return bad(`${at}: it has a member ${JSON.stringify(odd)} that this signer does not know (${MEMBERS.join(', ')})`);
      if (x['partition'] !== undefined && !(typeof x['partition'] === 'string' && x['partition'].trim() !== '')) return bad(`${at}: its partition is no name of one`);
      if (x['role'] !== undefined && x['role'] !== 'payments' && x['role'] !== 'control') return bad(`${at}: its role is none this signer knows (payments, control)`);
      if (x['role'] !== undefined && x['partition'] === undefined) return bad(`${at}: it has a role and does not say which partition of Accumulate it reads`);
    }
  }
  return v as unknown as KernelReleaseList;
}

const SELECTOR = '0x' + Buffer.from(keccak256(Buffer.from('verifiers()', 'utf8'))).toString('hex').slice(0, 8);
/** The four places of the kernel. An answer that is not that, or that names nobody, is no answer: a kernel always has a verifier. */
async function readVerifiers(rpc: Rpc, chainId: bigint, kernel: string): Promise<string[]> {
  const id = await rpc('eth_chainId', []);
  if (typeof id !== 'string' || !/^0x[0-9a-f]+$/i.test(id) || BigInt(id) !== chainId) throw new Error(`the node for chain ${chainId} is one of another chain`);
  const raw = await rpc('eth_call', [{ to: kernel, data: SELECTOR }, 'latest']);
  const words = typeof raw === 'string' && /^0x[0-9a-f]{512}$/i.test(raw) ? [0, 1, 2, 3].map((i) => raw.slice(2 + 64 * i, 66 + 64 * i).toLowerCase()) : [];
  const set = words.filter((w) => !/^0+$/.test(w));
  if (set.length === 0 || set.some((w) => !w.startsWith('00'.repeat(12)))) throw new Error(`what ${kernel} answers to verifiers() is not a list of verifiers`);
  return set.map((w) => '0x' + w.slice(24));
}

/** The operations of a CONTROL leg that add or remove a verifier. Undefined: this is no change of verifiers of a kernel on an EVM chain. */
function changeOf(rawTransaction: unknown): { chainId: bigint; kernel: string; account: string; ops: { add: boolean; address: string }[] } | undefined {
  const reading = readKernelIntent(rawTransaction);
  // what cannot be read is refused elsewhere, by its own name
  if (reading === undefined || !reading.ok) return undefined;
  const i = reading.legs.findIndex((l) => l.kind === 'control');
  const leg = reading.legs[i];
  if (leg === undefined || isMidnightChain(leg.chainId)) return undefined;
  const hex = kernelPayload(rawTransaction, i);
  const word = (k: number): string => hex.slice(64 * k, 64 * (k + 1));
  const ops = Array.from({ length: Number(BigInt('0x' + word(2))) }, (_, k) => ({ kind: BigInt('0x' + word(3 + 3 * k)), address: '0x' + word(4 + 3 * k).slice(24).toLowerCase() }))
    .filter((o) => o.kind === 1n || o.kind === 2n).map((o) => ({ add: o.kind === 1n, address: o.address }));
  if (ops.length === 0) return undefined;
  return { chainId: leg.chainId, kernel: leg.kernel, account: (rawTransaction as { header: { principal: string } }).header.principal, ops };
}

/** `now`: absent when it was not needed, or no node of the chain is configured. `unreadable`: there is one, and it did not say. */
export interface KernelLook { now?: KernelNow; unreadable?: string }
export interface KernelControlRefusal { lastError: 'kernel_release_list_missing' | 'kernel_update_coming' | 'kernel_update_coming_unknown'; reason: string; evidence: Record<string, unknown> }

export class KernelControlCheck {
  constructor(private readonly d: { list?: KernelReleaseList; rpcs?: ReadonlyMap<bigint, Rpc> } = {}) {}

  private chainOf(chainId: bigint): UpdateChain | null {
    const chains = this.d.list?.chains ?? {};
    return Object.hasOwn(chains, String(chainId)) ? chains[String(chainId)]! : null;
  }

  /** What the account has now, asked only where the answer decides something. */
  async look(rawTransaction: unknown): Promise<KernelLook> {
    const c = changeOf(rawTransaction);
    if (c === undefined || rowsForUpdate(this.chainOf(c.chainId), []).length === 0) return {};
    const rpc = this.d.rpcs?.get(c.chainId);
    if (rpc === undefined) return {};
    try { return { now: { chainId: String(c.chainId), kernel: c.kernel, verifiers: await readVerifiers(rpc, c.chainId, c.kernel) } }; } catch (e) { return { unreadable: e instanceof Error ? e.message : String(e) }; }
  }

  /** The approval hangs on what the account has now, and the node did not say. Not a verdict: ask again. */
  mustReadAgain(rawTransaction: unknown, look: KernelLook): boolean {
    return look.unreadable !== undefined && this.refusal(rawTransaction, look)?.lastError === 'kernel_update_coming_unknown';
  }

  /** Why this change gets no approval, or undefined. `look` is what `look()` gave for the same transaction. */
  refusal(rawTransaction: unknown, look: KernelLook): KernelControlRefusal | undefined {
    const c = changeOf(rawTransaction);
    if (c === undefined) return undefined;
    const refuse = (lastError: KernelControlRefusal['lastError'], why: string): KernelControlRefusal =>
      ({ lastError, reason: `refusing to approve: ${why}`, evidence: { chainId: String(c.chainId), kernel: c.kernel, ...(look.now ? { verifiersNow: look.now.verifiers } : {}) } });
    if (this.d.list === undefined) {
      return refuse('kernel_release_list_missing', `this changes the verifiers of kernel ${c.kernel}, and this signer has no list of released verifiers (kernel.release_list_file), so it cannot see whether the account could still pay after the next update of Accumulate`);
    }
    const verdict = forUpdate({ chain: this.chainOf(c.chainId), partition: partitionOf(this.d.list.routing, c.account), movingTo: null, current: look.now?.verifiers ?? null, ops: c.ops });
    if (verdict === 'lost') {
      return refuse('kernel_update_coming', `after this change kernel ${c.kernel} has no verifier for the next rules of Accumulate, though the release list names one. From KourouPatch1 on the account could neither pay nor be changed, and nobody could help it then. Add the new pair, and leave it there`);
    }
    if (verdict === 'unknown') {
      return refuse('kernel_update_coming_unknown', `it is not known whether kernel ${c.kernel} still has a verifier for the next rules of Accumulate after this change. ${look.now === undefined
        ? `This signer has no node for chain ${c.chainId} that says which verifiers the account has (relay.evm)` : 'The release list has no routing table that says which partition of Accumulate the account is on (routing)'}`);
    }
    return undefined;
  }
}

/** From the config: its list, and the nodes that the relay reads too. */
export function buildKernelControl(cfg: { kernel: { release_list?: Record<string, unknown> }; relay: { evm: { chain_id: number; rpc_url: string }[]; timeout_ms: number } }, logger: Logger): KernelControlCheck {
  const upstream = makeUpstream({ timeoutMs: cfg.relay.timeout_ms, logger });
  const rpcs = new Map(cfg.relay.evm.map((c): [bigint, Rpc] => [BigInt(c.chain_id), rpcOver((body) => upstream(c.rpc_url, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json' }, body }))]));
  return new KernelControlCheck({ ...(cfg.kernel.release_list === undefined ? {} : { list: readKernelReleaseList(cfg.kernel.release_list) }), rpcs });
}
