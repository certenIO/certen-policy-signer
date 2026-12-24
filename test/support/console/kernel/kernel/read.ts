/**
 * Is this request about a kernel intent, and if so, which one exactly? (VR C11 WP1, C11-A1.)
 *
 * WHAT THE CONSOLE NEEDS. A kernel intent is only readable from its transaction: `PolicyRequest.transaction`, the transaction's `{ header, body }` as
 * the node returned it for `txHash`. The signer's contract does not declare that member yet (src/contract/signer-types.ts is its byte copy), so it is
 * read here as an unknown member. Until a signer sends it, a request that says it is a kernel intent (its memo, or the order the signer read from the
 * header) is `unreadable` by name and cannot be approved.
 *
 * WHAT IS CHECKED, IN ORDER. The transaction is a doubleHash writeData and carries nothing its hash does not cover; the SDK's decoder (src/kernel/sdk,
 * byte copies) reads every item completely; the principal is the account of the request; and the transaction, hashed again from exactly the bytes that
 * were decoded, IS `txHash`. So everything shown is what a signature on that hash authorises, and other bytes under the same hash are refused.
 *
 * The names are the signer's where it has one (VR C01-A9): `kernel_intent_undecodable` with the rule, `transaction_body_not_shown`,
 * `transaction_hash_mismatch`, `kernel_order_not_understood`, `header_metadata_unreadable`, `leaf_expiry_passed`. Pure; never throws.
 */
import type { PolicyRequest } from '../contract/signer-types.js';
import { isReleased, type KernelReleaseList } from './release.js';
import { decodeKernelIntent, type KernelIntent } from './sdk/kernel/build.js';
import { KERNEL_MIDNIGHT_MAX_SHIELDED } from './sdk/kernel/midnight.js';
import { kernelOrderOf, kernelOrderProblem, type KernelLegOrder } from './sdk/kernel/order.js';
import { KERNEL_INDEX_MAGIC, KERNEL_MEMO, encodeKernelHeader, kernelTxHash, kernelUrlProblem, readKernelIndex } from './sdk/kernel/wire.js';

export type KernelRefusalCode =
  | 'kernel_transaction_not_sent' | 'transaction_body_missing' | 'transaction_body_not_shown' | 'transaction_body_not_canonical' | 'transaction_hash_mismatch'
  | 'transaction_account_mismatch' | 'kernel_intent_undecodable' | 'kernel_order_not_understood' | 'header_metadata_unreadable'
  | 'kernel_payment_never_runs' | 'effects_format' | 'leaf_expiry_passed' | 'release_list_missing' | 'verifier_not_released';

export interface KernelRefusal {
  code: KernelRefusalCode;
  /** for kernel_intent_undecodable: the rule it breaks, by the name the SDK and the signer give it */
  rule?: string;
  detail: string;
}

export type KernelReading =
  | { state: 'none' }
  | ({ state: 'unreadable' } & KernelRefusal)
  | { state: 'read'; txHash: string; intent: KernelIntent; order: KernelLegOrder | null };

const MAGIC_HEX = Buffer.from(KERNEL_INDEX_MAGIC, 'ascii').toString('hex');
/** The declaration of effects (DESIGN section 7) has no frozen format yet: a batch that carries one says something this console cannot read. */
const EFFECTS_HEX = Buffer.from('certen-effects/', 'ascii').toString('hex');

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const isPresent = (v: unknown): boolean => v !== undefined && v !== null && v !== '' && v !== false && !(Array.isArray(v) && v.length === 0);
const no = (code: KernelRefusalCode, detail: string, rule?: string): KernelReading => ({ state: 'unreadable', code, ...(rule === undefined ? {} : { rule }), detail });
const undecodable = (rule: string, detail: string): KernelReading => no('kernel_intent_undecodable', detail, rule);

/** Does any string of the transaction, its header apart, start with the index magic? As the signer looks (kernel-entry.ts); no recursion, so depth is harmless. */
function carriesMagic(tx: unknown): boolean {
  const todo: unknown[] = isObj(tx) ? Object.entries(tx).filter(([k]) => k !== 'header').map(([, v]) => v) : [tx];
  while (todo.length > 0) {
    const v = todo.pop();
    if (typeof v === 'string') { if (v.replace(/^0x/i, '').slice(0, MAGIC_HEX.length).toLowerCase() === MAGIC_HEX) return true; }
    else if (typeof v === 'object' && v !== null) for (const x of Object.values(v)) todo.push(x);
  }
  return false;
}

/** The free hints a request without its transaction gives. A memo proves nothing, so a hint only ever refuses. */
function saysKernel(request: PolicyRequest): boolean {
  if (request.bodyType !== undefined && request.bodyType !== 'writeData') return false;
  const header = request.header as { memo?: unknown; order?: unknown } | undefined;
  return (typeof header?.memo === 'string' && header.memo.startsWith(KERNEL_MEMO)) || isPresent(header?.order);
}

function extraMember(o: Record<string, unknown>, known: readonly string[]): string | undefined {
  return Object.keys(o).find((k) => !known.includes(k) && isPresent(o[k]));
}

function read(request: PolicyRequest): KernelReading {
  const tx = (request as unknown as { transaction?: unknown }).transaction;
  const hinted = saysKernel(request);
  if (tx === undefined) {
    return hinted ? no('kernel_transaction_not_sent', 'the signer says this is a kernel intent and did not send the transaction itself, so what it does cannot be shown') : { state: 'none' };
  }
  if (!isObj(tx) || !isObj(tx['header']) || !isObj(tx['body'])) return no('transaction_body_missing', 'the signer sent no transaction with a header and a body');
  const { header, body } = tx as { header: Record<string, unknown>; body: Record<string, unknown> };
  if (body['type'] === 'remote') return no('transaction_body_not_shown', 'the node returned a hash without the contents of the transaction');
  if (!carriesMagic(tx)) return hinted ? undecodable('magic', 'it is announced as a kernel intent and holds no kernel index') : { state: 'none' };

  if (body['type'] !== 'writeData') return undecodable('body_type', 'a kernel index inside something that is not a writeData');
  if (body['scratch']) return undecodable('body_field', 'a scratch write never reaches a kernel (D-1)');
  const entry = body['entry'];
  if (!isObj(entry) || entry['type'] !== 'doubleHash' || !Array.isArray(entry['data'])) return undecodable('entry_type', 'the entry is not a doubleHash entry');
  if (body['writeToState'] !== undefined && typeof body['writeToState'] !== 'boolean') return no('transaction_body_not_canonical', 'body.writeToState is not a boolean');
  const headerExtra = extraMember(header, ['principal', 'initiator', 'memo', 'metadata']);
  if (headerExtra !== undefined) return undecodable('header_field', `a kernel intent's header carries no ${headerExtra} (D-2)`);
  // the hash covers none of these, so nobody may be shown a body that holds one
  const extra = extraMember(tx, ['header', 'body']) ?? extraMember(body, ['type', 'entry', 'writeToState']) ?? extraMember(entry, ['type', 'data']);
  if (extra !== undefined) return no('transaction_body_not_canonical', `the transaction carries ${extra}, which its hash does not cover`);

  const principal = header['principal'];
  const urlProblem = kernelUrlProblem(principal as string);
  if (urlProblem !== null) return undecodable('principal', `the principal is not a kernel account URL (K-1.1): ${urlProblem}`);
  if (request.account !== principal) return no('transaction_account_mismatch', `the request names the account ${request.account} and the transaction ${String(principal)}`);

  // an empty item is written as "" by the node and read back as null by accumulate.js: zero bytes either way
  const items = entry['data'].map((x) => (x === null ? '' : x)) as string[];
  for (const [i, x] of items.entries()) {
    if (typeof x !== 'string' || !/^(?:0x)?(?:[0-9a-f]{2})*$/i.test(x)) return undecodable('item_hex', `item ${i} is not whole bytes of hex`);
    if (x.replace(/^0x/i, '').length === 128) return undecodable('item_64_bytes', `item ${i} is exactly 64 bytes, so the entry hash has two readings`);
  }
  const index = readKernelIndex(items[0]!);
  if (!index.ok) return undecodable(index.rule, index.reason);
  if (items.length !== 1 + index.legs.length) return undecodable('item_count', `the entry has ${items.length} items for ${index.legs.length} legs (D-11)`);

  const { memo, metadata, initiator } = header;
  if (isPresent(memo) && typeof memo !== 'string') return no('transaction_body_not_canonical', 'header.memo is not text');
  if (isPresent(initiator) && (typeof initiator !== 'string' || !/^(?:0x)?[0-9a-f]{64}$/i.test(initiator))) return no('transaction_body_not_canonical', 'header.initiator is not a hash');
  if (isPresent(metadata) && (typeof metadata !== 'string' || !/^(?:0x)?(?:[0-9a-f]{2})+$/i.test(metadata))) return no('header_metadata_unreadable', 'the header metadata is not hex of whole bytes, so whether it is an order cannot be known');
  const fields = {
    principal: principal as string,
    ...(isPresent(initiator) ? { initiator: initiator as string } : {}),
    ...(isPresent(memo) ? { memo: memo as string } : {}),
    ...(isPresent(metadata) ? { metadata: metadata as string } : {}),
  };

  let intent: KernelIntent;
  try {
    intent = decodeKernelIntent({ account: fields.principal, items, header: fields, writeToState: body['writeToState'] === true });
  } catch (e) {
    // the item count, the 64-byte items and the index are judged above, so what is left is a payload that is not the one the index names (D-11) or does not read
    const rule = (e as { details?: { rule?: string } }).details?.rule === 'D-11' ? 'payload_hash' : 'payload';
    return undecodable(rule, (e as Error).message);
  }

  const want = request.txHash.replace(/^0x/i, '').toLowerCase();
  const got = kernelTxHash(encodeKernelHeader(fields), intent.entryHash, intent.writeToState).slice(2);
  if (got !== want) return no('transaction_hash_mismatch', `the transaction that was sent hashes to ${got}, not to ${want}, which is what would be signed`);

  for (const [i, leg] of intent.legs.entries()) {
    const op = leg.ops?.find((o) => o.kind !== 1 && o.kind !== 2 && o.kind !== 3);
    if (op !== undefined) return undecodable('control_op', `leg ${i}: operation kind ${op.kind} is not one a kernel knows`);
    if (leg.midnight?.kind === 1 && leg.midnight.payment.kind === 'shielded' && leg.midnight.payment.amount > KERNEL_MIDNIGHT_MAX_SHIELDED) {
      return no('kernel_payment_never_runs', `leg ${i} pays ${leg.midnight.payment.amount}, more than one shielded coin can hold`);
    }
    if (leg.calls?.some((c) => c.data.includes(EFFECTS_HEX))) return no('effects_format', `leg ${i} carries a declaration of effects (certen-effects) and this console cannot read one`);
  }

  let order: KernelLegOrder | null;
  try {
    order = kernelOrderOf(fields.metadata);
  } catch (e) {
    return no('kernel_order_not_understood', (e as Error).message);
  }
  const problem = order === null ? null : kernelOrderProblem(intent.legs);
  if (problem !== null) return no('kernel_order_not_understood', `the legs cannot keep their order: ${problem}`);
  return { state: 'read', txHash: want, intent, order };
}

export function readKernelRequest(request: PolicyRequest): KernelReading {
  try {
    return read(request);
  } catch (e) {
    return undecodable('unreadable', e instanceof Error ? e.message : 'unreadable');
  }
}

/**
 * Why this kernel intent must not be approved at `nowMs`, or null. The deadline is the signer's rule (C01-A9, leg-deadline.ts): no approval at or after
 * the earliest `notAfter` of any leg. A change of control is held to the published list of verifiers, and without a list it is refused (kernel-spec
 * INTENT_WIRE section 5): whoever a new verifier obeys can move everything the account holds.
 */
export function kernelRefusal(reading: KernelReading, nowMs: number, release: KernelReleaseList | null): KernelRefusal | null {
  if (reading.state === 'none') return null;
  if (reading.state === 'unreadable') return { code: reading.code, ...(reading.rule === undefined ? {} : { rule: reading.rule }), detail: reading.detail };
  const { legs, kind } = reading.intent;
  const end = legs.map((l) => l.notAfter).reduce((a, b) => (b < a ? b : a));
  if (BigInt(Math.floor(nowMs / 1000)) >= end) return { code: 'leaf_expiry_passed', detail: `the deadline ${end} (Unix seconds) has passed; it can no longer run` };
  if (kind === 'control') {
    if (release === null) return { code: 'release_list_missing', detail: 'this console has no list of released verifiers (SEAT_KERNEL_RELEASE_LIST), so a change of who controls the money cannot be checked' };
    for (const leg of legs) {
      const added = [
        ...(leg.ops ?? []).filter((o) => o.kind === 1).map((o) => ({ address: o.addr, codeHash: o.codeHash })),
        ...(leg.midnight?.kind === 2 ? leg.midnight.ops.filter((o) => o.op === 'add').map((o) => ({ address: o.id })) : []),
      ];
      const bad = added.find((v) => !isReleased(release, leg.chainId, v));
      if (bad !== undefined) return { code: 'verifier_not_released', detail: `${bad.address} is not on the list of released verifiers for chain ${leg.chainId}` };
    }
  }
  return null;
}
