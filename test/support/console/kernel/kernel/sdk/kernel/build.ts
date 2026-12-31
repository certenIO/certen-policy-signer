/**
 * Kernel intents, version 1: building one (INTENT_WIRE.md sections 1 and 2).
 *
 * `buildKernelIntent` turns calls (payments) or verifier operations (control) into the WriteData a kernel's data account receives: the
 * index, one payload per leg, the DoubleHash entry and the header fields. It never signs and never sends; `writeKernelIntent` (Node entry)
 * does that through the SDK's existing governance write_data path, after `reviewKernelIntent`.
 *
 * What it refuses, before anything else happens:
 * - a URL outside the kernel grammar (K-1.1);
 * - any header field other than the memo and metadata: Expire, HoldUntil, extra Authorities, a hash lock, anything else (D-2);
 * - a leg whose kernel has no code on its chain (it has no epoch, and an undeployed kernel address is never published or funded);
 * - a window that is already over, longer than 7 days, or inverted; and every other index rule;
 * - batches the kernel itself would always revert (empty batch, more than four ops, an op kind it does not know, a self-call it refuses).
 *
 * A leg on a Midnight network names its kernel by the full 32-byte address and carries one `payment`, or a `change` of its attestors. Its
 * kernel is read from the caller's indexer: it must be the released one, and its data account for this kind must be the account written to.
 *
 * Epoch: for each leg the kernel's `epoch()` is read (eth_call, `latest`) through the caller's reader, AFTER every payload is built and
 * immediately before the index is encoded, so the window between the read and the signature is as short as the caller makes it.
 */
import { randomBytes } from '../random.js';
import {
  KERNEL_ERROR_CODES, KERNEL_KIND_CONTROL, KERNEL_KIND_EXECUTE, KERNEL_MAX_OPS, KERNEL_MAX_WINDOW_S, KERNEL_MEMO, KERNEL_ZERO_HASH,
  address20, checkKernelUrl, decodeKernelCalls, decodeKernelControl, encodeKernelCalls, encodeKernelControl, encodeKernelIndex,
  hash32, hex0x, kernelAccountId, kernelEntryHash, kernelFail, kernelKeccak, readKernelIndex, toBytes, uint,
  type Hex, type KernelCall, type KernelIndexLeg, type KernelKind, type KernelOp,
} from './wire.js';
import { keccak256 } from '../execution-proof.js';
import { bytesToHex, utf8 } from '../bytes.js';
import { chainInfo } from '../chains.js';
import { parameterProblem, type ParameterTable } from '../parameters.js';
import { normalizeMidnightAddress } from '../midnight-address.js';
import {
  KERNEL_MIDNIGHT_MAX_SHIELDED, decodeKernelMidnightPayload, encodeKernelMidnightPayload, isKernelMidnightChain, midnightKernelWord, midnightRecordId,
  type KernelMidnightPayload, type KernelMidnightRecord,
} from './midnight.js';
import type { KernelMidnightReader } from './midnight-state.js';
import { claimsMetadata, claimsProblem, readClaims, type KernelClaims } from './claims.js';
import { KERNEL_ORDER_DEFAULT_LEG_S, kernelOrderMetadata, kernelOrderOf, kernelOrderProblem, kernelOrderedEnds, type KernelLegOrder } from './order.js';

/** Default `minGas` when the caller sets none (INTENT_WIRE section 5). */
export const KERNEL_DEFAULT_MIN_GAS = 50_000n;
/** Default `checkReturn` when the caller sets none. */
export const KERNEL_DEFAULT_CHECK_RETURN = true;
/** Default window: notBefore = now - 60 s, notAfter = now + 24 h (INTENT_WIRE section 2). */
export const KERNEL_DEFAULT_NOT_BEFORE_OFFSET_S = 60;
export const KERNEL_DEFAULT_WINDOW_AHEAD_S = 24 * 3600;
/**
 * The window for a change that moves an account to the next pair of adapters: an hour less than the seven days that the verifiers take, for they count from the time of a block, and the clock here can be ahead of it. Many accounts are moved at once, and each needs a proof of its own.
 * `kernelNext` puts it into the change that it gives (`windowSeconds`).
 */
export const KERNEL_RELEASE_WINDOW_AHEAD_S = KERNEL_MAX_WINDOW_S - 3600;
/** `epoch()` selector. */
export const KERNEL_EPOCH_SELECTOR = '0x' + bytesToHex(keccak256(utf8('epoch()')).subarray(0, 4));
const SEL_APPROVE_HASH = '0x' + bytesToHex(keccak256(utf8('approveHash(bytes32,address,uint64)')).subarray(0, 4));
const SEL_REVOKE_HASH = '0x' + bytesToHex(keccak256(utf8('revokeHash(bytes32,address)')).subarray(0, 4));

/** What the builder reads from each chain. Supplied by the caller (its own node); tests use fakes. */
export interface KernelEvmReader {
  /** eth_call at `latest` on `chainId`: the raw return data as 0x-hex. */
  call(chainId: bigint, to: Hex, data: Hex): Promise<Hex>;
  /** eth_getCode at `latest` on `chainId`: 0x-hex, `0x` when the address holds no code. */
  getCode(chainId: bigint, address: Hex): Promise<Hex>;
}

export interface KernelCallInput {
  target: string;
  value?: bigint | number | string;
  data?: Hex | Uint8Array;
  /** Default 50,000 (none for a call to the kernel itself, which the kernel requires to be 0). */
  minGas?: bigint | number | string;
  /** Default true (false for a call to the kernel itself, which the kernel requires). False is refused for a token's transfer or approval. */
  checkReturn?: boolean;
}

export interface KernelOpInput {
  kind: 1 | 2 | 3 | 'add' | 'remove' | 'set_helper';
  addr: string;
  /** Required for add and set helper; ignored (zero) for remove unless given. */
  codeHash?: Hex;
}

export interface KernelMidnightPaymentInput {
  /** The recipient's address as its wallet shows it, or 64 hex digits for an unshielded one. */
  to: string;
  /** `shielded`: `to` is a shielded address, and `token` a shielded token. A contract cannot be paid. */
  toKind?: 'user' | 'shielded';
  /** In the token's base units. */
  amount: bigint | number | string;
  /** The token type, 64 hex digits; NIGHT without one. */
  token?: string;
}

export interface KernelLegInput {
  chainId: bigint | number | string;
  /** The kernel's address: 20 bytes on an EVM chain, 32 on a Midnight network. */
  kernel: string;
  /** A payment batch (kind 1 EXECUTE). Exactly one of calls / ops. */
  calls?: KernelCallInput[];
  /** A verifier change (kind 2 CONTROL). Must be the only leg. */
  ops?: KernelOpInput[];
  /** CONTROL only: the salt (random when absent). */
  salt?: Hex;
  /** A payment from a Midnight kernel, the only one of the leg. */
  payment?: KernelMidnightPaymentInput;
  /** A change of the attestors of a Midnight kernel: at most one record added, up to four changes. Must be the only leg. */
  change?: { add?: KernelMidnightRecord; remove?: Hex[] };
  /** Zero, or the txHash of an earlier payment on the same kernel that must have run first (K-1.4). */
  afterTx?: Hex;
  notBefore?: bigint | number;
  notAfter?: bigint | number;
}

export interface BuildKernelIntentParams {
  /** The kernel's principal data account (payments) or control data account (verifier changes): the WriteData's principal. */
  principalOrControlUrl: string;
  legs: KernelLegInput[];
  /** Needed for a leg on an EVM chain. */
  evm?: KernelEvmReader;
  /** Needed for a leg on a Midnight network. */
  midnight?: KernelMidnightReader;
  /** Default false (half the fee). Either is allowed. */
  writeToState?: boolean;
  /** Header metadata (free, not read by validators). */
  metadata?: Hex;
  /**
   * An order of the legs on several chains (kernel/order.ts): written as the header's metadata, so it takes no `metadata` of its own. A leg that
   * sets no notAfter ends the time of the legs after it before notAfter (`orderLegSeconds`, each 7200 s when absent). CERTEN's relayer keeps it:
   * `serviced`, not enforced.
   */
  order?: KernelLegOrder;
  /**
   * The Grant, subject, mandate and policy that this payment claims (kernel/claims.ts): written as the header's metadata, behind the order when
   * there is one, so it does not go with `metadata`. The kernel does not read them.
   */
  claims?: KernelClaims;
  /** Seconds each leg takes, for the windows of an order. */
  orderLegSeconds?: number[];
  /**
   * Header fields the caller wants on the transaction. Only `principal` (equal to the account), `memo` (equal to CERTEN_KERNEL_V1) and
   * `metadata` are accepted; any other field (expire, holdUntil, authorities, additionalAuthorities, hashLock, ...) is refused (D-2).
   */
  header?: Record<string, unknown>;
  /** Unix seconds; default the local clock. */
  now?: number;
  /** Window for legs that set none. */
  notBefore?: bigint | number;
  notAfter?: bigint | number;
  /** How long from now the window lasts, in seconds, where neither the leg nor `notAfter` says when it ends; default 24 hours, at most `KERNEL_RELEASE_WINDOW_AHEAD_S`. */
  windowSeconds?: number;
}

/** A call as built, with whether the caller set its two safety fields itself (review warns only when it did not). */
export interface KernelIntentCall extends KernelCall {
  explicit?: { minGas: boolean; checkReturn: boolean };
}

export interface KernelIntentLeg extends KernelIndexLeg {
  /** The payload bytes (item i), 0x-hex. */
  payload: Hex;
  calls?: KernelIntentCall[];
  ops?: KernelOp[];
  salt?: Hex;
  /** On a Midnight network: the payload, the kernel's full address in it. `kernel` is then the last 20 bytes of that address. */
  midnight?: KernelMidnightPayload;
}

/** A kernel intent ready for review and signing. bigints are bigints; `kernelIntentToJson` makes a JSON-safe copy. */
export interface KernelIntent {
  /** The WriteData's principal: the kernel's principal or control data account. */
  account: string;
  accountId: Hex;
  kind: 'execute' | 'control';
  header: { principal: string; memo: string; metadata?: Hex; [field: string]: unknown };
  writeToState: boolean;
  /** item 0 */
  index: Hex;
  /** every item of the DoubleHash entry in order: [index, payload 1, …, payload n] */
  items: Hex[];
  entryHash: Hex;
  legs: KernelIntentLeg[];
}

/**
 * Refuse an entry with an item of exactly 64 bytes (kernel section 2 rule 1; ZK light client STATEMENTS 14.1a I-3a): `[x, y]` and the one
 * item `sha256(x) || sha256(y)` have the same entry hash, so such an entry has two readings. No real index or payload is 64 bytes.
 */
export function checkKernelItemLengths(items: (Hex | Uint8Array)[]): void {
  for (const [i, it] of items.entries()) {
    if (toBytes(it, `items[${i}]`, KERNEL_ERROR_CODES.index).length === 64) {
      fail(KERNEL_ERROR_CODES.index, `item ${i} is exactly 64 bytes; no item of a kernel entry may be (kernel section 2 rule 1, I-3a)`, { rule: 'item_64_bytes', item: i });
    }
  }
}

const OP_KINDS: Record<string, 1 | 2 | 3> = { add: 1, remove: 2, set_helper: 3, '1': 1, '2': 2, '3': 3 };
// Every member of a spec (parameters.ts): 1 marks what holds the payment back.
const BUILD: ParameterTable<BuildKernelIntentParams> = {
  principalOrControlUrl: 0, legs: 0, evm: 0, midnight: 0, writeToState: 0, metadata: 0, order: 1, claims: 1, orderLegSeconds: 0, header: 0, now: 0, notBefore: 1, notAfter: 1, windowSeconds: 1,
};
const LEG: ParameterTable<KernelLegInput> = { chainId: 0, kernel: 0, calls: 0, ops: 0, salt: 0, payment: 0, change: 0, afterTx: 1, notBefore: 1, notAfter: 1 };
const CALL: ParameterTable<KernelCallInput> = { target: 0, value: 0, data: 0, minGas: 1, checkReturn: 1 };
const OP: ParameterTable<KernelOpInput> = { kind: 0, addr: 0, codeHash: 0 };
const PAYMENT: ParameterTable<KernelMidnightPaymentInput> = { to: 0, toKind: 0, amount: 0, token: 0 };
/** Refuse a member that the builder does not read: it would be dropped, and the payment signed without what it says. */
function checkSpec(p: BuildKernelIntentParams): void {
  const check = (what: string, given: unknown, table: Readonly<Record<string, 0 | 1 | 2>>) => {
    const why = parameterProblem(what, given, table);
    if (why !== null) fail(KERNEL_ERROR_CODES.build, why, { rule: 'unknown_member' });
  };
  if (Object.hasOwn(p, 'additionalAuthorities')) {
    fail(KERNEL_ERROR_CODES.build, 'a kernel intent that is built here names no further approvers (additionalAuthorities): the way it is written has no place for them. Pay with execute.send or transaction.create, which take them', { rule: 'D-2', fields: ['additionalAuthorities'] });
  }
  check('a kernel intent', p, BUILD);
  for (const [i, leg] of (Array.isArray(p.legs) ? p.legs : []).entries()) {
    check(`legs[${i}]`, leg, LEG);
    for (const [j, c] of (Array.isArray(leg.calls) ? leg.calls : []).entries()) check(`legs[${i}].calls[${j}]`, c, CALL);
    for (const [j, o] of (Array.isArray(leg.ops) ? leg.ops : []).entries()) check(`legs[${i}].ops[${j}]`, o, OP);
    if (leg.payment !== undefined) check(`legs[${i}].payment`, leg.payment, PAYMENT);
    if (leg.change !== undefined) check(`legs[${i}].change`, leg.change, { add: 0, remove: 0 });
  }
}
const ALLOWED_HEADER = new Set(['principal', 'memo', 'metadata']);
const fail = kernelFail;

/** Refuse a header that names any field D-2 forbids (or anything else this builder does not write). */
export function checkKernelHeaderFields(header: Record<string, unknown> | undefined, account: string): void {
  if (header === undefined || header === null) return;
  if (typeof header !== 'object' || Array.isArray(header)) fail(KERNEL_ERROR_CODES.header, 'header must be an object');
  const extra = Object.keys(header).filter((k) => !ALLOWED_HEADER.has(k) && header[k] !== undefined && header[k] !== null);
  if (extra.length) {
    fail(KERNEL_ERROR_CODES.header, `a kernel intent's header carries no ${extra.join(', ')} (D-2: no Expire, HoldUntil, extra Authorities, hash lock or field above 8)`, { rule: 'D-2', fields: extra });
  }
  if (header.principal !== undefined && header.principal !== account) fail(KERNEL_ERROR_CODES.header, 'header.principal must be the kernel data account');
  if (header.memo !== undefined && header.memo !== KERNEL_MEMO) fail(KERNEL_ERROR_CODES.header, `header.memo of a kernel intent is ${KERNEL_MEMO}`);
}

/** Token calls that answer with a bool, or with nothing: a refusal can be an answer of false. ERC-721 shares two of them and answers with nothing. */
const TOKEN_CALLS: ReadonlyMap<string, string> = new Map(
  ['transfer(address,uint256)', 'transferFrom(address,address,uint256)', 'approve(address,uint256)', 'increaseAllowance(address,uint256)', 'decreaseAllowance(address,uint256)',
    'increaseApproval(address,uint256)', 'decreaseApproval(address,uint256)'] // the older names of the two before
    .map((s) => [`0x${bytesToHex(keccak256(utf8(s)).slice(0, 4))}`, s]),
);

function buildCall(c: KernelCallInput, kernel: Hex, where: string): KernelIntentCall {
  if (!c || typeof c !== 'object') fail(KERNEL_ERROR_CODES.build, `${where} must be an object`);
  const target = address20(c.target, `${where}.target`);
  // The kernel would let it through, and what is sent there is gone.
  if (target === ZERO20) fail(KERNEL_ERROR_CODES.build, `${where}.target must not be the zero address: nobody holds it, and what is sent there is lost`, { rule: 'zero_target' });
  const data = hex0x(c.data === undefined ? new Uint8Array(0) : toBytes(c.data, `${where}.data`));
  const value = c.value === undefined ? 0n : uint(c.value, `${where}.value`);
  const explicit = { minGas: c.minGas !== undefined, checkReturn: c.checkReturn !== undefined };
  if (c.checkReturn !== undefined && typeof c.checkReturn !== 'boolean') fail(KERNEL_ERROR_CODES.build, `${where}.checkReturn must be a boolean`);
  if (target === kernel) {
    // CertenKernel._selfCall: approveHash / revokeHash only, no value, no minGas, no checkReturn.
    const minGas = c.minGas === undefined ? 0n : uint(c.minGas, `${where}.minGas`);
    const checkReturn = c.checkReturn ?? false;
    const sel = data.slice(0, 10);
    const len = (data.length - 2) / 2;
    const ok = value === 0n && minGas === 0n && !checkReturn && ((sel === SEL_APPROVE_HASH && len === 100) || (sel === SEL_REVOKE_HASH && len === 68));
    if (!ok) fail(KERNEL_ERROR_CODES.build, `${where}: a call to the kernel itself must be approveHash or revokeHash with no value, minGas 0 and checkReturn false (the kernel reverts anything else)`, { rule: 'self_call' });
    return { target, value, data, minGas, checkReturn, explicit };
  }
  // KERNEL_SPEC 1.5: tools set it for token transfers and approvals. Without it the kernel does not read the answer, and a token that says false leaves
  // the payment spent with nothing moved. Other calls may turn it off: with it, a call that answers with anything but nothing or 1 is undone.
  const token = c.checkReturn === false ? TOKEN_CALLS.get(data.slice(0, 10)) : undefined;
  if (token !== undefined) fail(KERNEL_ERROR_CODES.build, `${where}.checkReturn must not be false for ${token}: a token that refuses with an answer of false would leave the payment spent and nothing moved`, { rule: 'token_check_return' });
  return {
    target, value, data,
    minGas: c.minGas === undefined ? KERNEL_DEFAULT_MIN_GAS : uint(c.minGas, `${where}.minGas`),
    checkReturn: c.checkReturn ?? KERNEL_DEFAULT_CHECK_RETURN,
    explicit,
  };
}

function buildOps(ops: KernelOpInput[], where: string): KernelOp[] {
  if (ops.length > KERNEL_MAX_OPS) fail(KERNEL_ERROR_CODES.build, `${where}: at most ${KERNEL_MAX_OPS} ops (the kernel reverts TooManyOps)`);
  return ops.map((op, i) => {
    const kind = OP_KINDS[String(op?.kind)];
    if (!kind) fail(KERNEL_ERROR_CODES.build, `${where}[${i}].kind must be add (1), remove (2) or set_helper (3)`);
    const addr = address20(op.addr, `${where}[${i}].addr`);
    const codeHash = op.codeHash === undefined ? KERNEL_ZERO_HASH : hash32(op.codeHash, `${where}[${i}].codeHash`);
    if (kind === 1 && (addr === '0x' + '00'.repeat(20) || codeHash === KERNEL_ZERO_HASH)) {
      fail(KERNEL_ERROR_CODES.build, `${where}[${i}]: adding a verifier needs a non-zero address and its code hash`);
    }
    return { kind, addr, codeHash };
  });
}

const ZERO20 = '0x' + '00'.repeat(20);

/** The payload of a leg on a Midnight network. */
function buildMidnight(leg: KernelLegInput, chainId: bigint, where: string): KernelMidnightPayload {
  if (leg.calls !== undefined || leg.ops !== undefined) fail(KERNEL_ERROR_CODES.build, `${where}: a leg on a Midnight network has a payment or a change, not calls or ops`);
  if ((leg.payment === undefined) === (leg.change === undefined)) fail(KERNEL_ERROR_CODES.build, `${where}: give exactly one of payment or change`);
  const address = hash32(leg.kernel, `${where}.kernel`);
  if (leg.change) {
    const remove = (leg.change.remove ?? []).map((id, i) => ({ op: 'remove' as const, id: hash32(id, `${where}.change.remove[${i}]`) }));
    const add = leg.change.add;
    const salt = leg.salt === undefined ? hex0x(randomBytes(32)) : hash32(leg.salt, `${where}.salt`);
    return { address, kind: KERNEL_KIND_CONTROL, salt, ops: [...(add ? [{ op: 'add' as const, id: midnightRecordId(chainId, add) }] : []), ...remove], ...(add ? { added: add } : {}) };
  }
  const p = leg.payment!;
  const shielded = p.toKind === 'shielded';
  if (p.toKind !== undefined && p.toKind !== 'user' && !shielded) fail(KERNEL_ERROR_CODES.build, `${where}.payment.toKind must be user or shielded; a contract cannot be paid by a kernel`);
  const to = normalizeMidnightAddress(p.to, chainInfo(Number(chainId))!.networkId!, shielded ? 'shielded' : 'user');
  if (!to.ok) return fail(KERNEL_ERROR_CODES.build, `${where}.payment.to: ${to.problem}`);
  const token = p.token === undefined ? KERNEL_ZERO_HASH : hash32(p.token, `${where}.payment.token`);
  const amount = uint(p.amount, `${where}.payment.amount`);
  if (shielded && token === KERNEL_ZERO_HASH) fail(KERNEL_ERROR_CODES.build, `${where}.payment.token: a shielded payment names its token; there is no shielded NIGHT`);
  if (shielded && amount > KERNEL_MIDNIGHT_MAX_SHIELDED) fail(KERNEL_ERROR_CODES.build, `${where}.payment.amount is more than one shielded coin can hold (2^64 - 1)`);
  return {
    address, kind: KERNEL_KIND_EXECUTE,
    payment: shielded ? { kind: 'shielded', token, amount, recipient: KERNEL_ZERO_HASH, coinKey: `0x${to.address}`, encKey: `0x${to.encryptionKey!}` }
      : { kind: 'unshielded', token, amount, recipient: `0x${to.address}`, coinKey: KERNEL_ZERO_HASH, encKey: KERNEL_ZERO_HASH },
  };
}

/** The end of a window that nobody named. */
function usualEnd(p: BuildKernelIntentParams, now: number): number {
  const s = p.windowSeconds ?? KERNEL_DEFAULT_WINDOW_AHEAD_S;
  if (!Number.isSafeInteger(s) || s < 1 || s > KERNEL_RELEASE_WINDOW_AHEAD_S) fail(KERNEL_ERROR_CODES.window, `windowSeconds is a whole number of seconds, at most ${KERNEL_RELEASE_WINDOW_AHEAD_S} (an hour less than 7 days), and not ${String(s)}`, { rule: 'window_seconds' });
  return now + s;
}

function windowOf(leg: KernelLegInput, p: BuildKernelIntentParams, now: number, where: string): { notBefore: bigint; notAfter: bigint } {
  const notBefore = uint(leg.notBefore ?? p.notBefore ?? Math.max(0, now - KERNEL_DEFAULT_NOT_BEFORE_OFFSET_S), `${where}.notBefore`, KERNEL_ERROR_CODES.window);
  const notAfter = uint(leg.notAfter ?? p.notAfter ?? usualEnd(p, now), `${where}.notAfter`, KERNEL_ERROR_CODES.window);
  if (notAfter <= BigInt(now)) fail(KERNEL_ERROR_CODES.window, `${where}: the window ended at ${notAfter}, before now (${now})`, { rule: 'window' });
  if (notBefore > notAfter) fail(KERNEL_ERROR_CODES.window, `${where}: notBefore is after notAfter`, { rule: 'window_order' });
  if (notAfter - notBefore > BigInt(KERNEL_MAX_WINDOW_S)) fail(KERNEL_ERROR_CODES.window, `${where}: the window is longer than 7 days`, { rule: 'window_too_long' });
  return { notBefore, notAfter };
}

/** Build a kernel intent. See the file comment for everything it refuses. */
export async function buildKernelIntent(params: BuildKernelIntentParams): Promise<KernelIntent> {
  checkSpec(params);
  let p = params;
  const account = checkKernelUrl(p.principalOrControlUrl);
  checkKernelHeaderFields(p.header, account);
  if (!Array.isArray(p.legs) || p.legs.length === 0) fail(KERNEL_ERROR_CODES.build, 'at least one leg');
  const onMidnight = p.legs.map((leg, i) => isKernelMidnightChain(uint(leg.chainId, `legs[${i}].chainId`)));
  if (onMidnight.includes(false) && (!p.evm || typeof p.evm.call !== 'function' || typeof p.evm.getCode !== 'function')) fail(KERNEL_ERROR_CODES.build, 'evm must provide call and getCode');
  if (onMidnight.includes(true) && typeof p.midnight?.kernel !== 'function') fail(KERNEL_ERROR_CODES.build, 'midnight must provide kernel, to read the kernel of a leg on a Midnight network');
  const now = p.now ?? Math.floor(Date.now() / 1000);
  const writeToState = p.writeToState === true;
  if (p.order !== undefined) {
    if (p.order !== 'stop' && p.order !== 'continue') fail(KERNEL_ERROR_CODES.build, 'order is stop or continue');
    if (p.metadata !== undefined || p.header?.metadata !== undefined) fail(KERNEL_ERROR_CODES.build, 'an order is the header\'s metadata; give no metadata with it');
    const seconds = p.orderLegSeconds ?? p.legs.map(() => KERNEL_ORDER_DEFAULT_LEG_S);
    if (seconds.length !== p.legs.length) fail(KERNEL_ERROR_CODES.build, 'orderLegSeconds names one time for each leg');
    const ends = kernelOrderedEnds(Number(p.notAfter ?? usualEnd(p, now)), now, seconds);
    p = { ...p, metadata: kernelOrderMetadata(p.order), legs: p.legs.map((leg, i) => (leg.notAfter === undefined ? { ...leg, notAfter: ends[i] } : leg)) };
  }
  if (p.claims !== undefined) {
    if (params.metadata !== undefined || p.header?.metadata !== undefined) fail(KERNEL_ERROR_CODES.build, 'claims are the header\'s metadata; give no metadata with them', { rule: 'claims' });
    const problem = claimsProblem(p.claims);
    if (problem !== null) fail(KERNEL_ERROR_CODES.build, problem, { rule: 'claims' });
    try { p = { ...p, metadata: `0x${claimsMetadata(p.claims, p.order)}` }; } catch (e) { fail(KERNEL_ERROR_CODES.build, (e as Error).message, { rule: 'claims' }); }
  }
  const metadata = p.metadata ?? (p.header?.metadata as Hex | undefined);
  const order = kernelOrderOf(metadata);
  const claimed = readClaims(metadata);
  if (claimed.state === 'unreadable') fail(KERNEL_ERROR_CODES.build, claimed.why, { rule: 'claims' });

  // 1. payloads, windows, kinds: everything that needs no chain.
  const drafts = p.legs.map((leg, i) => {
    const where = `legs[${i}]`;
    const chainId = uint(leg.chainId, `${where}.chainId`);
    if (chainId === 0n) fail(KERNEL_ERROR_CODES.build, `${where}.chainId must not be zero`);
    const midnight = onMidnight[i] ? buildMidnight(leg, chainId, where) : undefined;
    if (!midnight && (leg.payment !== undefined || leg.change !== undefined)) fail(KERNEL_ERROR_CODES.build, `${where}: payment and change are for a Midnight network; an EVM chain has calls or ops`);
    const kernel = midnight ? midnightKernelWord(midnight.address) : address20(leg.kernel, `${where}.kernel`);
    if (kernel === ZERO20) fail(KERNEL_ERROR_CODES.build, `${where}.kernel must not be the zero address`);
    if (midnight) {
      const win = windowOf(leg, p, now, where);
      const afterTx = leg.afterTx === undefined ? KERNEL_ZERO_HASH : hash32(leg.afterTx, `${where}.afterTx`);
      if (midnight.kind === KERNEL_KIND_CONTROL && afterTx !== KERNEL_ZERO_HASH) fail(KERNEL_ERROR_CODES.build, `${where}: afterTx links payments; a control leg carries none`);
      return { chainId, kernel, kind: midnight.kind as KernelKind, payload: encodeKernelMidnightPayload(midnight, chainId), midnight, afterTx, ...win };
    }
    if ((leg.calls === undefined) === (leg.ops === undefined)) fail(KERNEL_ERROR_CODES.build, `${where}: give exactly one of calls (a payment) or ops (a verifier change)`);
    const win = windowOf(leg, p, now, where);
    const afterTx = leg.afterTx === undefined ? KERNEL_ZERO_HASH : hash32(leg.afterTx, `${where}.afterTx`);
    if (leg.calls !== undefined) {
      if (!Array.isArray(leg.calls) || leg.calls.length === 0) fail(KERNEL_ERROR_CODES.build, `${where}: an empty batch (the kernel reverts EmptyBatch)`);
      const calls = leg.calls.map((c, j) => buildCall(c, kernel, `${where}.calls[${j}]`));
      const payload = encodeKernelCalls(calls);
      return { chainId, kernel, kind: KERNEL_KIND_EXECUTE as KernelKind, payload, calls, afterTx, ...win };
    }
    if (!Array.isArray(leg.ops)) fail(KERNEL_ERROR_CODES.build, `${where}.ops must be an array`);
    if (afterTx !== KERNEL_ZERO_HASH) fail(KERNEL_ERROR_CODES.build, `${where}: afterTx links payments; a control leg carries none`);
    const ops = buildOps(leg.ops as KernelOpInput[], `${where}.ops`);
    const salt = leg.salt === undefined ? hex0x(randomBytes(32)) : hash32(leg.salt, `${where}.salt`);
    const payload = encodeKernelControl(ops, salt);
    return { chainId, kernel, kind: KERNEL_KIND_CONTROL as KernelKind, payload, ops, salt, afterTx, ...win };
  });

  if (order && drafts.length > 1) {
    const problem = kernelOrderProblem(drafts);
    if (problem) fail(KERNEL_ERROR_CODES.window, `the legs have an order, and ${problem}`, { rule: 'leg_order' });
  }

  // 2. the chains: code, then epoch, immediately before the index.
  const epochs: Hex[] = [];
  for (const [i, d] of drafts.entries()) {
    if ('midnight' in d && d.midnight) {
      const k = await p.midnight!.kernel(d.chainId, d.midnight.address);
      if (!k) return fail(KERNEL_ERROR_CODES.notDeployed, `legs[${i}]: no kernel is deployed at ${d.midnight.address} on chain ${d.chainId}`, { rule: 'kernel_no_code', chainId: String(d.chainId), kernel: d.midnight.address });
      if ((d.kind === KERNEL_KIND_CONTROL ? k.controlHash : k.principalHash) !== kernelAccountId(account)) fail(KERNEL_ERROR_CODES.build, `legs[${i}]: the kernel ${d.midnight.address} does not obey ${account} for this kind of entry`, { rule: 'kernel_account' });
      epochs.push(hash32(k.epoch, 'epoch', KERNEL_ERROR_CODES.epoch));
      continue;
    }
    const evm = p.evm!;
    let code: string;
    try { code = String(await evm.getCode(d.chainId, d.kernel)); } catch (e) {
      return fail(KERNEL_ERROR_CODES.epoch, `legs[${i}]: could not read the code at ${d.kernel} on chain ${d.chainId}: ${e instanceof Error ? e.message : String(e)}`);
    }
    if (!/^0x([0-9a-fA-F]{2})+$/.test(code)) {
      fail(KERNEL_ERROR_CODES.notDeployed, `legs[${i}]: no kernel is deployed at ${d.kernel} on chain ${d.chainId}; it has no epoch, and an undeployed kernel address is never published or funded`, { rule: 'kernel_no_code', chainId: String(d.chainId), kernel: d.kernel });
    }
    let raw: string;
    try { raw = String(await evm.call(d.chainId, d.kernel, KERNEL_EPOCH_SELECTOR)); } catch (e) {
      return fail(KERNEL_ERROR_CODES.epoch, `legs[${i}]: epoch() could not be read on chain ${d.chainId}: ${e instanceof Error ? e.message : String(e)}`);
    }
    if (!/^0x[0-9a-fA-F]{64}$/.test(raw)) fail(KERNEL_ERROR_CODES.epoch, `legs[${i}]: epoch() did not return one 32-byte word`);
    epochs.push(raw.toLowerCase());
  }
  const legs: KernelIntentLeg[] = drafts.map((d, i) => {
    const payloadHash = kernelKeccak(d.payload);
    const leg: KernelIntentLeg = {
      chainId: d.chainId, kernel: d.kernel, kind: d.kind, payloadHash, epoch: epochs[i]!, notBefore: d.notBefore, notAfter: d.notAfter,
      afterTx: d.afterTx, payload: hex0x(d.payload),
    };
    if ('midnight' in d && d.midnight) leg.midnight = d.midnight;
    if ('calls' in d && d.calls) leg.calls = d.calls;
    if ('ops' in d && d.ops) { leg.ops = d.ops; leg.salt = d.salt; }
    return leg;
  });
  const index = encodeKernelIndex(legs);
  const items = [hex0x(index), ...legs.map((g) => g.payload)];
  checkKernelItemLengths(items);
  return {
    account,
    accountId: kernelAccountId(account),
    kind: legs[0]!.kind === KERNEL_KIND_CONTROL ? 'control' : 'execute',
    header: { principal: account, memo: KERNEL_MEMO, ...(metadata ? { metadata: hex0x(toBytes(metadata, 'metadata')) } : {}) },
    writeToState,
    index: hex0x(index),
    items,
    entryHash: kernelEntryHash(items),
    legs,
  };
}

/**
 * Rebuild a KernelIntent from what a signing tool is shown: the account, the entry's items, and the header. Every leg's payload is decoded
 * strictly and must hash to the index's payloadHash; the item count must be 1 + n (D-11). Anything else is refused: a signing tool signs
 * only `[index, payload…]` entries whose payloads it decoded itself (DERIVATION_V1 section 7.3).
 */
export function decodeKernelIntent(a: { account: string; items: (Hex | Uint8Array)[]; header?: Record<string, unknown>; writeToState?: boolean }): KernelIntent {
  const account = checkKernelUrl(a.account);
  if (!Array.isArray(a.items) || a.items.length === 0) fail(KERNEL_ERROR_CODES.index, 'no items');
  const items = a.items.map((it, i) => hex0x(toBytes(it, `items[${i}]`, KERNEL_ERROR_CODES.index)));
  checkKernelItemLengths(items);
  const r = readKernelIndex(items[0]!);
  if (!r.ok) return fail(KERNEL_ERROR_CODES.index, `ill-formed kernel index: ${r.reason}`, { rule: r.rule });
  if (items.length !== 1 + r.legs.length) fail(KERNEL_ERROR_CODES.index, `the entry has ${items.length} items; the index names ${r.legs.length} legs, so it must have ${1 + r.legs.length} (D-11)`, { rule: 'D-11' });
  const legs: KernelIntentLeg[] = r.legs.map((g, i) => {
    const payload = items[i + 1]!;
    if (kernelKeccak(toBytes(payload, 'payload')) !== g.payloadHash) fail(KERNEL_ERROR_CODES.index, `item ${i + 1} does not hash to leg ${i}'s payloadHash (D-11)`, { rule: 'D-11' });
    if (isKernelMidnightChain(g.chainId)) return { ...g, payload, midnight: decodeKernelMidnightPayload(payload, g) };
    if (g.kind === KERNEL_KIND_EXECUTE) return { ...g, payload, calls: decodeKernelCalls(payload) };
    const c = decodeKernelControl(payload);
    return { ...g, payload, ops: c.ops, salt: c.salt };
  });
  const header = { ...(a.header ?? {}), principal: (a.header?.principal as string | undefined) ?? account, memo: (a.header?.memo as string | undefined) ?? '' } as KernelIntent['header'];
  return {
    account, accountId: kernelAccountId(account), kind: legs[0]!.kind === KERNEL_KIND_CONTROL ? 'control' : 'execute',
    header, writeToState: a.writeToState === true, index: items[0]!, items, entryHash: kernelEntryHash(items), legs,
  };
}

/** A JSON-safe copy (bigints as decimal strings). */
export function kernelIntentToJson(intent: KernelIntent): Record<string, unknown> {
  return JSON.parse(JSON.stringify(intent, (_k, v) => (typeof v === 'bigint' ? v.toString() : v))) as Record<string, unknown>;
}

/**
 * Read back a JSON copy. The bytes decide: the intent is rebuilt from `items` by decodeKernelIntent, and only each call's `explicit`
 * marks (what the building tool set by hand, which only quiets a warning) are carried over from the JSON.
 */
export function kernelIntentFromJson(json: unknown): KernelIntent {
  const j = (json ?? {}) as { account?: string; items?: string[]; header?: Record<string, unknown>; writeToState?: boolean; legs?: { calls?: { explicit?: { minGas?: unknown; checkReturn?: unknown } }[] }[] };
  const intent = decodeKernelIntent({ account: String(j.account ?? ''), items: Array.isArray(j.items) ? j.items : [], ...(j.header ? { header: j.header } : {}), writeToState: j.writeToState === true });
  for (const [i, leg] of intent.legs.entries()) {
    for (const [k, call] of (leg.calls ?? []).entries()) {
      const e = j.legs?.[i]?.calls?.[k]?.explicit;
      if (e) (call as KernelIntentCall).explicit = { minGas: e.minGas === true, checkReturn: e.checkReturn === true };
    }
  }
  return intent;
}
