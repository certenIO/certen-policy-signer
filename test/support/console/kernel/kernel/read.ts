/**
 * Is this request about a kernel intent, and if so, which one exactly? And is the content of every other data write the content of its hash?
 * (VR C11 WP1, C11-A1; T-130.)
 *
 * WHAT THE CONSOLE NEEDS. A data write is only readable from its transaction: `PolicyRequest.transaction`, the transaction's `{ header, body }` as
 * the node returned it for `txHash`; or `transactionNotSent`, the signer's reason for not sending it. Both are
 * declared by the copied contract, and read as unknown members all the same: what arrives is JSON, whatever the type says. A data write without its transaction is
 * `unreadable` by name and cannot be approved: it can be a kernel payment, and nobody could be shown that it is.
 *
 * WHAT IS CHECKED, IN ORDER. The transaction is a doubleHash writeData and carries nothing its hash does not cover; the SDK's decoder (src/kernel/sdk,
 * byte copies) reads every item completely; the principal is the account of the request; and the transaction, hashed again from exactly the bytes that
 * were decoded, IS `txHash`. So everything shown is what a signature on that hash authorises, and other bytes under the same hash are refused.
 * A transaction that is not a kernel intent is hashed again too (tx-hash.ts): one that is not `txHash` is refused, whatever it holds.
 *
 * The names are the signer's where it has one (VR C01-A9): `kernel_intent_undecodable` with the rule, `transaction_body_not_shown`,
 * `transaction_hash_mismatch`, `kernel_order_not_understood`, `kernel_claims_not_understood`, `header_metadata_unreadable`, `leaf_expiry_passed`. Pure; never throws.
 */
import { TEXT_REPLACED } from '../review/storable.js';
import { headerApprovers, headerFieldsBytes } from '../contract/binding/kernel-entry.js';
import type { PolicyRequest } from '../contract/signer-types.js';
import { helperRefusal, releaseNow, releaseWords, verifierRefusal, type KernelReleaseList, type VerifierRefusal } from './release.js';
import { decodeKernelIntent, type KernelIntent } from './sdk/kernel/build.js';
import { KERNEL_MIDNIGHT_MAX_SHIELDED } from './sdk/kernel/midnight.js';
import { readClaims, type KernelClaims } from './sdk/kernel/claims.js';
import { kernelOrderOf, kernelOrderProblem, type KernelLegOrder } from './sdk/kernel/order.js';
import { dataWriteHash } from './tx-hash.js';
import { KERNEL_INDEX_MAGIC, KERNEL_MEMO, encodeKernelHeader, kernelTxHash, kernelUrlProblem, readKernelIndex } from './sdk/kernel/wire.js';

export type KernelRefusalCode =
  | 'kernel_transaction_not_sent' | 'transaction_not_sent' | 'text_not_storable' | 'transaction_hash_unverifiable' | 'transaction_type_mismatch' | 'transaction_body_missing' | 'transaction_body_not_shown' | 'transaction_body_not_canonical' | 'transaction_hash_mismatch'
  | 'transaction_account_mismatch' | 'kernel_intent_undecodable' | 'kernel_order_not_understood' | 'kernel_claims_not_understood' | 'header_metadata_unreadable'
  | 'kernel_payment_never_runs' | 'effects_format' | 'leaf_expiry_passed' | 'release_list_missing' | 'helper_not_released' | 'decode_required' | 'kernel_epoch_differs' | VerifierRefusal['code'];

export interface KernelRefusal {
  code: KernelRefusalCode;
  /** for kernel_intent_undecodable: the rule it breaks, by the name the SDK and the signer give it */
  rule?: string;
  detail: string;
}

export interface KernelStateNow { epoch: string; verifiers: readonly string[] }

export type KernelReading =
  | { state: 'none' }
  | ({ state: 'unreadable'; about: 'kernel' | 'data_write'; sent: boolean; oldSigner: boolean } & KernelRefusal)
  | { state: 'read'; txHash: string; intent: KernelIntent; order: KernelLegOrder | null; claims: KernelClaims | null;
    /** the further key books that the header names: each must approve this one payment too (field 7, VR T-362) */
    approvers: readonly string[];
    /** the verifiers the account has now and the epoch it is in, as the signer read them from the kernel itself (`kernelNow`, T-408); null when it did not say, or said it of another account */
    now: KernelStateNow | null };

const MAGIC_HEX = Buffer.from(KERNEL_INDEX_MAGIC, 'ascii').toString('hex');
/** The declaration of effects (DESIGN section 7) has no frozen format yet: a batch that carries one says something this console cannot read. */
const EFFECTS_HEX = Buffer.from('certen-effects/', 'ascii').toString('hex');

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const isPresent = (v: unknown): boolean => v !== undefined && v !== null && v !== '' && v !== false && !(Array.isArray(v) && v.length === 0);
/** `sent`: the request holds a transaction, and it is not the one of the hash. `oldSigner`: it holds none and no reason, about a data write that nothing calls a kernel intent. */
const no = (code: KernelRefusalCode, detail: string, rule?: string): KernelReading => ({ state: 'unreadable', about: 'kernel', sent: false, oldSigner: false, code, ...(rule === undefined ? {} : { rule }), detail });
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

/** What the signer says about a transaction it did not send, as a sentence. A reason is a name; anything else is not repeated. */
function whyNotSent(v: unknown): string {
  const o = isObj(v) ? v : {};
  const size = (k: string): string | undefined => (typeof o[k] === 'number' && Number.isSafeInteger(o[k]) && (o[k] as number) >= 0 ? String(o[k]) : undefined);
  const reason = typeof o['reason'] === 'string' && /^[a-z][a-z0-9_]{0,63}$/.test(o['reason']) ? o['reason'] : undefined;
  const [bytes, limit] = [size('transactionBytes'), size('limitBytes')];
  return `${reason === undefined ? 'the signer gives a reason this console cannot read' : `the signer's reason: ${reason}`}${bytes === undefined ? '' : `; the transaction has ${bytes} bytes`}${limit === undefined ? '' : `; the limit for the whole question is ${limit} bytes`}`;
}

/** A data write that is not a kernel intent: is the transaction that was sent the one of the hash? */
function checkDataWrite(request: PolicyRequest, tx: { header: Record<string, unknown>; body: Record<string, unknown> }): KernelReading {
  const extra = extraMember(tx, ['header', 'body']);
  if (extra !== undefined) return no('transaction_body_not_canonical', `the transaction carries ${extra}, which its hash does not cover`);
  const got = dataWriteHash(tx);
  if (!got.ok) return no(got.code, got.detail, got.rule);
  const want = request.txHash.replace(/^0x/i, '').toLowerCase();
  if (got.hash !== want) return no('transaction_hash_mismatch', `the transaction that was sent hashes to ${got.hash}, not to ${want}, which is what would be signed`);
  if (request.bodyType !== undefined && request.bodyType !== tx.body['type']) return no('transaction_type_mismatch', `the request says ${request.bodyType} and the transaction is a ${String(tx.body['type'])}`);
  if (request.account !== tx.header['principal']) return no('transaction_account_mismatch', `the request names the account ${request.account} and the transaction ${String(tx.header['principal'])}`);
  return { state: 'none' };
}

/** The header as Accumulate encodes it: fields 1 to 4 by the SDK, and after them field 7 once for every further approver (at most 1,024 bytes, so a length has one or two bytes). */
function headerBytes(fields: Parameters<typeof encodeKernelHeader>[0], approvers: readonly string[]): Uint8Array {
  return Buffer.concat([encodeKernelHeader(fields), ...approvers.map((a) => {
    const b = Buffer.from(a, 'utf8');
    return Buffer.concat([Buffer.from(b.length < 0x80 ? [7, b.length] : [7, (b.length & 0x7f) | 0x80, b.length >> 7]), b]);
  })]);
}

/** Said by the signer and not by the transaction, so it is taken only for the very kernel that the change is about, and only when all of it reads as addresses. */
function verifiersNow(request: PolicyRequest, intent: KernelIntent): KernelStateNow | null {
  const said = (request as { kernelNow?: unknown }).kernelNow;
  const [leg] = intent.legs;
  if (intent.kind !== 'control' || leg === undefined || leg.midnight || !isObj(said) || said['chainId'] !== String(leg.chainId) || typeof said['kernel'] !== 'string' || said['kernel'].toLowerCase() !== leg.kernel) return null;
  const v = said['verifiers'], epoch = said['epoch'];
  if (typeof epoch !== 'string' || !/^0x[0-9a-f]{64}$/i.test(epoch)) return null;
  return Array.isArray(v) && v.length > 0 && v.length <= 4 && v.every((a) => typeof a === 'string' && /^0x[0-9a-f]{40}$/i.test(a)) ? { epoch: epoch.toLowerCase(), verifiers: (v as string[]).map((a) => a.toLowerCase()) } : null;
}

function read(request: PolicyRequest): KernelReading {
  const { transaction: tx, transactionNotSent: notSent } = request as { transaction?: unknown; transactionNotSent?: unknown };
  if ((request as unknown as Record<string, unknown>)[TEXT_REPLACED] !== undefined) {
    return { ...no('text_not_storable', 'a text in it holds a character this console cannot keep (NUL, or half of a character), so what is kept is not what was sent'), about: 'data_write' } as KernelReading;
  }
  const hinted = saysKernel(request);
  if (tx === undefined) {
    const why = notSent === undefined ? '' : ` (${whyNotSent(notSent)})`;
    if (hinted) return no('kernel_transaction_not_sent', `the signer says this is a kernel intent and did not send the transaction itself${why}, so what it does cannot be shown`);
    if (notSent === undefined && request.bodyType !== 'writeData' && request.bodyType !== 'writeDataTo') return { state: 'none' };
    const refused = no('transaction_not_sent', `the signer did not send the transaction of this data write${why}, so what it writes cannot be checked, and it can be a payment`);
    return { ...refused, about: 'data_write', oldSigner: notSent === undefined } as KernelReading;
  }
  if (!isObj(tx) || !isObj(tx['header']) || !isObj(tx['body'])) return no('transaction_body_missing', 'the signer sent no transaction with a header and a body');
  const { header, body } = tx as { header: Record<string, unknown>; body: Record<string, unknown> };
  if (body['type'] === 'remote') return no('transaction_body_not_shown', 'the node returned a hash without the contents of the transaction');
  if (!carriesMagic(tx)) {
    if (hinted) return undecodable('magic', 'it is announced as a kernel intent and holds no kernel index');
    const checked = checkDataWrite(request, { ...tx, header, body });
    return checked.state === 'unreadable' ? { ...checked, about: 'data_write' } : checked;
  }

  if (body['type'] !== 'writeData') return undecodable('body_type', 'a kernel index inside something that is not a writeData');
  if (body['scratch']) return undecodable('body_field', 'a scratch write never reaches a kernel (D-1)');
  const entry = body['entry'];
  if (!isObj(entry) || entry['type'] !== 'doubleHash' || !Array.isArray(entry['data'])) return undecodable('entry_type', 'the entry is not a doubleHash entry');
  if (body['writeToState'] !== undefined && typeof body['writeToState'] !== 'boolean') return no('transaction_body_not_canonical', 'body.writeToState is not a boolean');
  const headerExtra = extraMember(header, ['principal', 'initiator', 'memo', 'metadata', 'authorities']);
  if (headerExtra !== undefined) return undecodable('header_field', `a kernel intent's header carries no ${headerExtra} (D-2)`);
  const named = headerApprovers(header);
  if (!named.ok) return undecodable('approvers', named.detail);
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

  // from KourouPatch1 on the network runs no transaction with such a header, and no proof is made for one
  if (headerFieldsBytes({ ...fields, authorities: named.approvers }) === 64) return undecodable('header_64_bytes', 'the header is exactly 64 bytes, and such a transaction never runs');

  let intent: KernelIntent;
  try {
    intent = decodeKernelIntent({ account: fields.principal, items, header: fields, writeToState: body['writeToState'] === true });
  } catch (e) {
    // the item count, the 64-byte items and the index are judged above, so what is left is a payload that is not the one the index names (D-11) or does not read
    const rule = (e as { details?: { rule?: string } }).details?.rule === 'D-11' ? 'payload_hash' : 'payload';
    return undecodable(rule, (e as Error).message);
  }

  const want = request.txHash.replace(/^0x/i, '').toLowerCase();
  const got = kernelTxHash(headerBytes(fields, named.approvers), intent.entryHash, intent.writeToState).slice(2);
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
  // T-340: what a payment says of its Grant and subject. A text that begins so and cannot be read is never "no claims".
  const said = readClaims(fields.metadata);
  if (said.state === 'unreadable') return no('kernel_claims_not_understood', said.why);
  return { state: 'read', txHash: want, intent, order, claims: said.state === 'claims' ? said.claims : null, approvers: named.approvers, now: verifiersNow(request, intent) };
}

export function readKernelRequest(request: PolicyRequest): KernelReading {
  let r: KernelReading;
  try {
    r = read(request);
  } catch (e) {
    r = undecodable('unreadable', e instanceof Error ? e.message : 'unreadable');
  }
  return r.state === 'unreadable' ? { ...r, sent: request.transaction !== undefined } : r;
}

/**
 * Why this kernel intent must not be approved at `nowMs`, or null. The deadline is the signer's rule (C01-A9, leg-deadline.ts): no approval at or after
 * the earliest `notAfter` of any leg. A change of control is held to the published list of verifiers, and without a list it is refused (kernel-spec
 * INTENT_WIRE section 5): whoever a new verifier obeys can move everything the account holds. What the list says of a pair and of a partition is held too (release.ts), and a helper to its `helpers`. `uncheckedDataWrites` is the seat's setting for an old
 * signer (old-signer.ts): it takes away one refusal, the one of a data write that came without its transaction and without a word about it.
 */
export function kernelRefusal(reading: KernelReading, nowMs: number, release: KernelReleaseList | null, uncheckedDataWrites = false): KernelRefusal | null {
  if (reading.state === 'none') return null;
  if (reading.state === 'unreadable' && reading.oldSigner && uncheckedDataWrites) return null;
  if (reading.state === 'unreadable') return { code: reading.code, ...(reading.rule === undefined ? {} : { rule: reading.rule }), detail: reading.detail };
  const { legs, kind } = reading.intent;
  const end = legs.map((l) => l.notAfter).reduce((a, b) => (b < a ? b : a));
  if (BigInt(Math.floor(nowMs / 1000)) >= end) return { code: 'leaf_expiry_passed', detail: `the deadline ${end} (Unix seconds) has passed; it can no longer run` };
  if (kind === 'control') {
    if (release === null) return { code: 'release_list_missing', detail: 'this console has no list of released verifiers (SEAT_KERNEL_RELEASE_LIST), so a change of who controls the money cannot be checked' };
    const list = releaseNow(release, nowMs)!;
    // T-514: when the signer has another list than this console, the two answer differently, and this is the reason
    const named = <T extends KernelRefusal>(r: T): T => ({ ...r, detail: `${r.detail}. This console goes by the release list ${releaseWords(release, nowMs)} (SEAT_KERNEL_RELEASE_LIST); a signer that answers otherwise has another one (kernel.release_list_file)` });
    for (const leg of legs) {
      const ops = [
        ...(leg.ops ?? []).filter((o) => o.kind !== 3).map((o) => (o.kind === 1 ? { op: 'add' as const, address: o.addr, codeHash: o.codeHash } : { op: 'remove' as const, address: o.addr })),
        ...(leg.midnight?.kind === 2 ? leg.midnight.ops.map((o) => ({ op: o.op, address: o.id })) : []),
      ];
      // What the account has now is not what this change will meet: two that are each right alone could lock it one after the other. The signer asks again, and then it is judged.
      if (reading.now !== null && reading.now.epoch !== leg.epoch.toLowerCase()) {
        return { code: 'kernel_epoch_differs', detail: `this change is written for epoch ${leg.epoch} of the account, and the account is in ${reading.now.epoch}: another change comes before it, or has run since it was made. Until the account is in its epoch it cannot run, and nobody can say what it leaves` };
      }
      const bad = verifierRefusal(list, { chainId: leg.chainId, account: reading.intent.header.principal, ops, now: reading.now?.verifiers ?? null });
      if (bad !== null) return named(bad);
      for (const o of (leg.ops ?? []).filter((x) => x.kind === 3)) {
        const helper = helperRefusal(list, leg.chainId, { address: o.addr, codeHash: o.codeHash });
        if (helper !== null) return named(helper);
      }
    }
  }
  return null;
}
