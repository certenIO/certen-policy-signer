/**
 * AGT scene-verify-9 (2026-11-21), EVIDENCE-AGT.md section 1: an agent-payment record's `outcome.destinationTx` is the destination-chain
 * transaction that executed the approved operation. The Console never learned it (it wrote ''), so every agent record named no destination.
 *
 * WHAT BINDS IT, EXACTLY. A CertenAccount executes an operation only against an anchored leaf and, in that same transaction, emits
 *   LeafConsumed(bytes32 indexed anchorId, bytes32 indexed leaf, bytes32 operationID)
 * from the account itself, where operationID is the validator's operation id (CertenIntent.OperationID) - the very `operationId` member of the
 * request the seat decided (its request hash binds it; DECISION.md section 2). Verified live: world 2 A-01, Base Sepolia
 * 0x1d83890a...2d93, the payer account 0xde7a...023e emits LeafConsumed with data = the request's operationId 0x66561a77...2e1c.
 * So the destination transaction is the ONE transaction holding a LeafConsumed log, emitted by the request's source account, whose data is the
 * request's operationId - and whose receipt succeeded. Nothing is inferred from amounts or recipients.
 *
 * HOW IT IS FOUND. eth_getLogs on the account and the event topic, in windows of at most `windowBlocks` (Base Sepolia's public endpoints refuse
 * more than 200 blocks per call), from `fromBlock` forward, at most `maxWindows` windows per call; the answer says how far it looked so the
 * caller resumes there. WHERE IT STARTS is never guessed: the caller gives `fromBlock` (where it stopped) or `fromTime` (the approval's relay time:
 * an operation cannot execute before it was approved), and `fromTime` is turned into the last block at or before it by binary search over block
 * timestamps. (A fixed lookback below the head - the first version - started AFTER an execution older than the lookback and stepped past it
 * for good: found live on world 2, 2026-11-21.) Two matching logs are a named refusal (an operation executes once), never a pick. A receipt that is absent or failed
 * is not an execution.
 */

export const LEAF_CONSUMED_TOPIC = '0xf65d46899882fe56bab13370dcd464db22e179625c161992c07d962286f7ea73'; // keccak256("LeafConsumed(bytes32,bytes32,bytes32)")

export type Rpc = (method: string, params: unknown[]) => Promise<unknown>;

export interface ExecutionQuery {
  account: string;
  operationId: string;
  /** first block to look at (where the previous ask stopped) */
  fromBlock?: number;
  /** or: a Unix time at or before the execution (the approval's relay time); the search starts at the last block at or before it */
  fromTime?: number;
}

export type ExecutionAnswer =
  | { found: true; txHash: string; blockNumber: number; scannedFrom: number; scannedTo: number }
  | { found: false; scannedFrom: number; scannedTo: number; head: number }
  | { found: false; refusal: 'execution_ambiguous' | 'execution_receipt_failed'; detail: string };

const ADDR = /^0x[0-9a-fA-F]{40}$/;
const H32 = /^0x[0-9a-fA-F]{64}$/;

export class ExecutionInputError extends Error {}

const hexNum = (v: unknown, what: string): number => {
  if (typeof v !== 'string' || !/^0x[0-9a-fA-F]+$/.test(v)) throw new Error(`${what} is not a hex quantity`);
  const n = Number.parseInt(v, 16);
  if (!Number.isSafeInteger(n)) throw new Error(`${what} is out of range`);
  return n;
};

/** What names the wanted event, once its input is checked: the contract, the topics asked for, and whether a log's data is the one looked for. */
interface Wanted { address: string; topics: string[]; holds: (data: string) => boolean; ambiguous: string }
interface Hit { tx: string; block: number; data: string }

function checkStart(q: { fromBlock?: number; fromTime?: number }): void {
  if (q.fromBlock !== undefined && (!Number.isSafeInteger(q.fromBlock) || q.fromBlock < 0)) throw new ExecutionInputError('fromBlock must be a non-negative integer');
  if (q.fromTime !== undefined && (!Number.isSafeInteger(q.fromTime) || q.fromTime <= 0)) throw new ExecutionInputError('fromTime must be a positive Unix time in seconds');
  if ((q.fromBlock === undefined) === (q.fromTime === undefined)) throw new ExecutionInputError('give exactly one of fromBlock and fromTime');
}

export async function findExecution(rpc: Rpc, q: ExecutionQuery, o: { windowBlocks?: number; maxWindows?: number } = {}): Promise<ExecutionAnswer> {
  if (typeof q.account !== 'string' || !ADDR.test(q.account)) throw new ExecutionInputError('account must be a 0x 20-byte address');
  if (typeof q.operationId !== 'string' || !H32.test(q.operationId)) throw new ExecutionInputError('operationId must be 0x plus 64 hex');
  checkStart(q);
  const op = q.operationId.toLowerCase();
  const r = await search(rpc, q, o, { address: q.account.toLowerCase(), topics: [LEAF_CONSUMED_TOPIC], holds: (data) => data === op, ambiguous: `consumed operation ${op}` });
  if ('data' in r) { const { data: _data, ...answer } = r; return answer; }
  return r;
}

/**
 * VR T-203: the transaction in which a kernel ran a leg. A kernel is no CertenAccount and emits no LeafConsumed; in the transaction that runs a leg it emits, last,
 *   Executed(bytes32 indexed txHash, bytes32 leaf, address indexed verifier)                            for a payment
 *   ControlApplied(bytes32 indexed txHash, bytes32 leaf, address indexed verifier, bytes32 newEpoch)    for a change of control
 * (certen-contracts kernel-spec/src/CertenKernel.sol). `txHash` is the Accumulate transaction, and a kernel runs one only once of each kind. `leaf` is the hash
 * over the chain id, the kernel, the kind, the payload hash, the transaction and the window: it is returned as the chain gives it, and the ASKER compares it
 * with the leaf of what it approved. The search, its limits and its refusals are those of `findExecution`.
 */
export const KERNEL_EXECUTED_TOPIC = '0x9d14a3413b32d7f16e60628888561ddc1272471fe42e513ccbb31509a2f45db5'; // keccak256("Executed(bytes32,bytes32,address)")
export const KERNEL_CONTROL_TOPIC = '0xdfe0d3917027d2451c2da44e6c153f3217d4c2c35c0b9e643922f38650feb908'; // keccak256("ControlApplied(bytes32,bytes32,address,bytes32)")

export interface KernelExecutionQuery {
  kernel: string;
  kind: 'EXECUTE' | 'CONTROL';
  /** the Accumulate transaction hash: 0x plus 64 hex */
  transactionHash: string;
  fromBlock?: number;
  fromTime?: number;
}
export type KernelExecutionAnswer = Exclude<ExecutionAnswer, { found: true }> | (Extract<ExecutionAnswer, { found: true }> & { leaf: string });

export async function findKernelExecution(rpc: Rpc, q: KernelExecutionQuery, o: { windowBlocks?: number; maxWindows?: number } = {}): Promise<KernelExecutionAnswer> {
  if (typeof q.kernel !== 'string' || !ADDR.test(q.kernel)) throw new ExecutionInputError('kernel must be a 0x 20-byte address');
  if (q.kind !== 'EXECUTE' && q.kind !== 'CONTROL') throw new ExecutionInputError('kind must be EXECUTE or CONTROL');
  if (typeof q.transactionHash !== 'string' || !H32.test(q.transactionHash)) throw new ExecutionInputError('transactionHash must be 0x plus 64 hex');
  checkStart(q);
  const tx = q.transactionHash.toLowerCase();
  const words = q.kind === 'EXECUTE' ? 1 : 2;
  const r = await search(rpc, q, o, {
    address: q.kernel.toLowerCase(), topics: [q.kind === 'EXECUTE' ? KERNEL_EXECUTED_TOPIC : KERNEL_CONTROL_TOPIC, tx],
    holds: (data) => { if (data.length !== 2 + 64 * words || !/^0x[0-9a-f]+$/.test(data)) throw new Error('the event of the kernel has another form'); return true; },
    ambiguous: `ran transaction ${tx}`,
  });
  if (!('data' in r)) return r;
  const { data, ...answer } = r;
  return { ...answer, leaf: data.slice(0, 66) };
}

async function search(
  rpc: Rpc, q: { fromBlock?: number; fromTime?: number }, o: { windowBlocks?: number; maxWindows?: number }, w: Wanted,
): Promise<Exclude<ExecutionAnswer, { found: true }> | (Extract<ExecutionAnswer, { found: true }> & { data: string })> {
  const windowBlocks = o.windowBlocks ?? 190;
  const maxWindows = o.maxWindows ?? 10;

  const head = hexNum(await rpc('eth_blockNumber', []), 'eth_blockNumber');
  const from = q.fromBlock ?? (await blockAtOrBefore(rpc, q.fromTime!, head));
  const matches: Hit[] = [];
  let to = from - 1;
  for (let i = 0; i < maxWindows && to < head; i++) {
    const a = to + 1;
    const b = Math.min(head, a + windowBlocks - 1);
    const logs = await rpc('eth_getLogs', [{ address: w.address, topics: w.topics, fromBlock: '0x' + a.toString(16), toBlock: '0x' + b.toString(16) }]);
    if (!Array.isArray(logs)) throw new Error('eth_getLogs returned no list');
    for (const l of logs as Array<Record<string, unknown>>) {
      if (String(l['address'] ?? '').toLowerCase() !== w.address) continue; // a node that ignores the filter is not believed
      const topics = l['topics'];
      if (!Array.isArray(topics) || w.topics.some((t, i) => String(topics[i] ?? '').toLowerCase() !== t)) continue;
      if (l['removed'] === true) continue;
      const data = String(l['data'] ?? '').toLowerCase();
      if (!w.holds(data)) continue;
      matches.push({ tx: String(l['transactionHash']).toLowerCase(), block: hexNum(l['blockNumber'], 'log blockNumber'), data });
    }
    to = b;
  }
  const distinct = [...new Map(matches.map((m) => [m.tx, m])).values()];
  if (distinct.length > 1) return { found: false, refusal: 'execution_ambiguous', detail: `${distinct.length} transactions ${w.ambiguous}: ${distinct.map((m) => m.tx).join(', ')}` };
  if (distinct.length === 0) return { found: false, scannedFrom: from, scannedTo: to, head };
  const hit = distinct[0]!;
  if (!H32.test(hit.tx)) throw new Error('log transactionHash is malformed');
  const receipt = (await rpc('eth_getTransactionReceipt', [hit.tx])) as Record<string, unknown> | null;
  if (!receipt) throw new Error(`no receipt for ${hit.tx}`); // the node knows the log but not the receipt: unreadable, ask again
  if (receipt['status'] !== '0x1') return { found: false, refusal: 'execution_receipt_failed', detail: `${hit.tx} status ${String(receipt['status'])}` };
  return { found: true, txHash: hit.tx, blockNumber: hit.block, scannedFrom: from, scannedTo: to, data: hit.data };
}

const blockTime = async (rpc: Rpc, n: number): Promise<number> => {
  const b = (await rpc('eth_getBlockByNumber', ['0x' + n.toString(16), false])) as Record<string, unknown> | null;
  if (!b) throw new Error(`block ${n} is unreadable`);
  return hexNum(b['timestamp'], `block ${n} timestamp`);
};

/**
 * the last block whose timestamp is at or before `t`: gallop back from the head (doubling the step) to a block at or before `t`, then binary search
 * between it and the last block found after `t`. Only blocks between that point and the head are read (about 2 log2 of the distance), so a node that
 * prunes old history (Base Sepolia public: nothing below 48,000,000 on 2026-11-21) still answers; a block it cannot serve is an error, never a guess.
 */
export async function blockAtOrBefore(rpc: Rpc, t: number, head: number): Promise<number> {
  if ((await blockTime(rpc, head)) <= t) return head;
  let hi = head; // time(hi) > t
  let lo = -1;
  for (let step = 1; ; step *= 2) {
    const cand = Math.max(0, head - step);
    if ((await blockTime(rpc, cand)) <= t) { lo = cand; break; }
    hi = cand;
    if (cand === 0) return 0; // every block is after t
  }
  while (hi - lo > 1) {
    const mid = lo + Math.floor((hi - lo) / 2);
    if ((await blockTime(rpc, mid)) <= t) lo = mid;
    else hi = mid;
  }
  return lo;
}

/**
 * A JSON-RPC caller over the relay's upstream for one chain. AGT world 2 (2026-11-21): the public Base Sepolia endpoint answers a burst with HTTP 429
 * and a body without `result`, which the first version read as "eth_getLogs returned no list". Now: a non-200 status is named, a 429 or 5xx is asked
 * again with backoff (at most `attempts` times), a JSON-RPC error is named by method, and a 200 without `result` is named - never read as an answer.
 */
export function rpcOver(
  post: (body: string) => Promise<{ status: number; body: unknown } | { error: string }>,
  o: { attempts?: number; baseDelayMs?: number; sleep?: (ms: number) => Promise<void> } = {},
): Rpc {
  const attempts = o.attempts ?? 4;
  const base = o.baseDelayMs ?? 400;
  const sleep = o.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  return async (method, params) => {
    for (let i = 1; ; i++) {
      const out = await post(JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }));
      if ('error' in out) throw new Error(`${method}: ${out.error}`);
      if ((out.status === 429 || out.status >= 500) && i < attempts) { await sleep(base * 2 ** (i - 1)); continue; }
      if (out.status !== 200) throw new Error(`${method}: upstream HTTP ${out.status}`);
      const r = out.body as { result?: unknown; error?: unknown } | null;
      if (r && typeof r === 'object' && 'error' in r && r.error) throw new Error(`${method} failed`);
      if (!r || typeof r !== 'object' || !('result' in r)) throw new Error(`${method}: the answer has no result`);
      return r.result;
    }
  };
}
