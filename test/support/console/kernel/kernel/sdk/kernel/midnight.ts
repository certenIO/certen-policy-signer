/**
 * Kernel intents, version 1: the payload item of a leg on a Midnight network, and the hashes of the Midnight kernel.
 *
 * A Midnight kernel reads no ABI. Its payload item is whole 32-byte big-endian words (validator `pkg/midnight/kernel_payload.go`):
 *
 *     0 "CERTEN-MN-PAYLOAD" then zero bytes   1 version 1   2 the kernel's full 32-byte address   3 kind (the leg's)
 *     EXECUTE  4 tag (1 unshielded, 2 shielded)  5 token type  6 amount  7 recipient kind, always 0  8 recipient  9 coin key  10 encryption key
 *     CONTROL  4 salt  5 number of operations (0 to 4)  then each operation (1 add, 2 remove) and the record id it names; when the first
 *              one adds, the added attestor record: 8 times x and y of a key, 8 powers, the threshold
 *
 * Exactly that many words. The index names the leg's kernel by 20 bytes: the last 20 of its address. The decoder refuses what the Go
 * decoder refuses and the encoder only writes what the decoder takes; `test/fixtures/kernel/midnight-payloads.json` (made by the Go code)
 * fixes every byte and 14,400 changed payloads. One EXECUTE payload holds one payment.
 */
import { sha256 } from '../sha256.js';
import { concatBytes, utf8 } from '../bytes.js';
import {
  KERNEL_DERIVATION_VERSION, KERNEL_ERROR_CODES, KERNEL_KIND_CONTROL, KERNEL_KIND_EXECUTE, KERNEL_MAX_OPS,
  hash32, hex0x, isZero32, kernelFail, toBytes, uint, word, type Hex, type KernelIndexLeg, type KernelKind,
} from './wire.js';

/** The ids CERTEN reserves for Midnight's networks: mainnet, Preview, Preprod, a local network. */
export const KERNEL_MIDNIGHT_CHAIN_IDS: readonly bigint[] = Object.freeze([6436000n, 6436001n, 6436002n, 6436099n]);
export const isKernelMidnightChain = (chainId: bigint | number): boolean => KERNEL_MIDNIGHT_CHAIN_IDS.includes(BigInt(chainId));
/** The most one shielded coin can hold. The kernel takes a larger amount, and Midnight then refuses the transaction. */
export const KERNEL_MIDNIGHT_MAX_SHIELDED = (1n << 64n) - 1n;

/** Who stands behind the outcome of a Midnight kernel payment. */
export const KERNEL_MIDNIGHT_ATTESTATION = '3 of CERTEN\'s 4 Midnight attestors, one operator';

const MAGIC = (() => { const b = new Uint8Array(32); b.set(utf8('CERTEN-MN-PAYLOAD')); return b; })();
const VERSION = 1n;
const SLOTS = 8;
const RECORD_WORDS = 3 * SLOTS + 1;
/** The order of JubJub's coordinate field, which is the scalar field of BLS12-381. */
const FIELD = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;

export interface KernelMidnightPayment {
  kind: 'unshielded' | 'shielded';
  /** The token type; 32 zero bytes is NIGHT. */
  token: Hex;
  /** In the token's base units. */
  amount: bigint;
  /** The user's unshielded address, its 32 bytes; zero for a shielded payment. */
  recipient: Hex;
  /** A shielded recipient's two keys; zero for an unshielded payment. */
  coinKey: Hex;
  encKey: Hex;
}

/** The attestors a Midnight kernel obeys: eight places, an empty one with the key (0, 1) and no power. */
export interface KernelMidnightRecord {
  keys: { x: bigint; y: bigint }[];
  powers: number[];
  threshold: number;
}

export interface KernelMidnightOp {
  op: 'add' | 'remove';
  /** The id of the attestor record. */
  id: Hex;
}

export type KernelMidnightPayload =
  | { address: Hex; kind: typeof KERNEL_KIND_EXECUTE; payment: KernelMidnightPayment }
  | { address: Hex; kind: typeof KERNEL_KIND_CONTROL; salt: Hex; ops: KernelMidnightOp[]; added?: KernelMidnightRecord };

const bad = (why: string): never => kernelFail(KERNEL_ERROR_CODES.payload, `not the payload of a Midnight kernel: ${why}`);

/** The 20 bytes that name a Midnight kernel in an index and between CERTEN's services. */
export const midnightKernelWord = (address: Hex): Hex => `0x${hash32(address, 'the kernel address').slice(-40)}`;

function checkRecord(r: KernelMidnightRecord): void {
  let total = 0;
  for (let i = 0; i < SLOTS; i++) {
    const { x, y } = r.keys[i]!;
    const xx = (x * x) % FIELD;
    const yy = (y * y) % FIELD;
    // -x^2 + y^2 = 1 - (10240/10241) x^2 y^2. (0, 0) is not on it, so a place with power always has a key.
    if ((10241n * (yy - xx - 1n) + 10240n * xx * yy) % FIELD !== 0n) bad(`key ${i} of the added record is not a point of JubJub`);
    total += r.powers[i]!;
  }
  if (r.threshold === 0) bad('the threshold of the added record is zero');
  if (r.threshold > total) bad('the threshold of the added record is more than its power');
  if (3 * r.threshold < 2 * total) bad('the threshold of the added record is below two thirds of its power');
}

/** Read the payload item of a leg with this kind and kernel word on this network. */
export function decodeKernelMidnightPayload(item: Uint8Array | Hex, leg: { kind: KernelKind; kernel: Hex; chainId: bigint | number }): KernelMidnightPayload {
  const b = toBytes(item, 'payload', KERNEL_ERROR_CODES.payload);
  if (b.length % 32 !== 0 || b.length < 4 * 32) bad(`${b.length} bytes is not a whole number of words, at least 4`);
  const n = b.length / 32;
  const raw = (i: number): Hex => hex0x(b.subarray(32 * i, 32 * i + 32));
  const num = (i: number, below: bigint, what: string): bigint => {
    const v = BigInt(raw(i));
    return v < below ? v : bad(`${what} is out of range`);
  };
  if (raw(0) !== hex0x(MAGIC)) bad('word 0 is not the magic');
  if (num(1, 1n << 64n, 'the version') !== VERSION) bad('it is not version 1');
  const address = raw(2);
  if (midnightKernelWord(address) !== leg.kernel.toLowerCase()) bad('its address does not end in the kernel of the leg');
  const kind = num(3, 256n, 'the kind');
  if (kind !== BigInt(leg.kind)) bad('its kind is not that of the leg');

  if (kind === BigInt(KERNEL_KIND_EXECUTE)) {
    if (n !== 11) bad(`a payment is 11 words, not ${n}`);
    const tag = num(4, 256n, 'the tag');
    const amount = num(6, 1n << 128n, 'the amount');
    const to = num(7, 256n, 'the kind of the recipient');
    if (to === 1n) bad('a contract cannot be paid by a kernel');
    if (to !== 0n) bad('the kind of the recipient is out of range');
    if (amount === 0n) bad('the amount is zero');
    const p = { token: raw(5), amount, recipient: raw(8), coinKey: raw(9), encKey: raw(10) };
    if (tag === 1n) {
      if (!isZero32(p.coinKey) || !isZero32(p.encKey)) bad('an unshielded payment carries no keys');
      return { address, kind: KERNEL_KIND_EXECUTE, payment: { kind: 'unshielded', ...p } };
    }
    if (tag !== 2n) bad('the tag is neither unshielded nor shielded');
    if (isZero32(p.coinKey) || isZero32(p.encKey) || !isZero32(p.recipient)) bad('a shielded payment names a coin key and an encryption key and nothing else');
    return { address, kind: KERNEL_KIND_EXECUTE, payment: { kind: 'shielded', ...p } };
  }
  if (kind !== BigInt(KERNEL_KIND_CONTROL)) bad('the kind is out of range');
  if (n < 6) bad('a change of attestors is at least 6 words');
  const m = Number(num(5, BigInt(KERNEL_MAX_OPS + 1), 'the number of operations'));
  let want = 6 + 2 * m;
  // Before the operations are read: anybody can write a payload that names more of them than it holds.
  if (n < want) bad(`with ${m} operations it is at least ${want} words, not ${n}`);
  const ops: KernelMidnightOp[] = [];
  for (let i = 0; i < m; i++) {
    const op = num(6 + 2 * i, 256n, `operation ${i}`);
    if (op !== 1n && op !== 2n) bad(`operation ${i} neither adds nor removes`);
    if (op === 1n && i !== 0) bad('only the first operation may add');
    const id = raw(7 + 2 * i);
    if (isZero32(id) || ops.some((o) => o.id === id)) bad(`operation ${i} names a zero or repeated id`);
    ops.push({ op: op === 1n ? 'add' : 'remove', id });
  }
  const adds = ops[0]?.op === 'add';
  const base = want;
  if (adds) want += RECORD_WORDS;
  if (n !== want) bad(`this change of attestors is ${want} words, not ${n}`);
  const out: KernelMidnightPayload = { address, kind: KERNEL_KIND_CONTROL, salt: raw(4), ops };
  if (!adds) return out;
  const each = [...Array(SLOTS).keys()];
  const added: KernelMidnightRecord = {
    keys: each.map((i) => ({ x: num(base + 2 * i, FIELD, 'a coordinate of a key'), y: num(base + 2 * i + 1, FIELD, 'a coordinate of a key') })),
    powers: each.map((i) => Number(num(base + 2 * SLOTS + i, 1n << 16n, `power ${i}`))),
    threshold: Number(num(base + 3 * SLOTS, 1n << 32n, 'the threshold')),
  };
  checkRecord(added);
  if (midnightRecordId(leg.chainId, added) !== ops[0]!.id) bad('the added record does not have the id that the operation names');
  return { ...out, added };
}

/** The payload item. Refuses (KERNEL_PAYLOAD_INVALID) anything that the decoder would not read back as the same payload. */
export function encodeKernelMidnightPayload(p: KernelMidnightPayload, chainId: bigint | number): Uint8Array {
  const b32 = (v: Hex, what: string): Uint8Array => toBytes(hash32(v, what, KERNEL_ERROR_CODES.payload), what);
  const n = (v: bigint | number, what: string): Uint8Array => word(uint(v, what, KERNEL_ERROR_CODES.payload));
  const parts = [MAGIC, word(VERSION), b32(p.address, 'address'), n(p.kind, 'kind')];
  if (p.kind === KERNEL_KIND_EXECUTE) {
    const y = p.payment;
    if (y.kind !== 'unshielded' && y.kind !== 'shielded') bad('the tag is neither unshielded nor shielded');
    parts.push(word(y.kind === 'shielded' ? 2n : 1n), b32(y.token, 'token'), n(y.amount, 'amount'), word(0n), b32(y.recipient, 'recipient'), b32(y.coinKey, 'coinKey'), b32(y.encKey, 'encKey'));
  } else {
    if ((p.ops[0]?.op === 'add') !== (p.added !== undefined)) bad('a record is given exactly when the first operation adds it');
    parts.push(b32(p.salt, 'salt'), word(BigInt(p.ops.length)));
    for (const o of p.ops) parts.push(word(o.op === 'add' ? 1n : o.op === 'remove' ? 2n : bad('an operation neither adds nor removes')), b32(o.id, 'id'));
    if (p.added) {
      if (p.added.keys.length !== SLOTS || p.added.powers.length !== SLOTS) bad(`an attestor record has ${SLOTS} places`);
      for (const k of p.added.keys) parts.push(n(k.x, 'x'), n(k.y, 'y'));
      for (const w of p.added.powers) parts.push(n(w, 'power'));
      parts.push(n(p.added.threshold, 'threshold'));
    }
  }
  const out = concatBytes(...parts);
  decodeKernelMidnightPayload(out, { kind: p.kind, kernel: midnightKernelWord(p.address), chainId });
  return out;
}

// ── the kernel's own hashes (SHA-256 over little-endian fields; validator pkg/midnight/kernel.go) ─────────────────────────

function le(v: bigint | number, size: number): Uint8Array {
  const out = new Uint8Array(size);
  let x = BigInt(v);
  for (let i = 0; i < size; i++) { out[i] = Number(x & 0xffn); x >>= 8n; }
  return out;
}
const domain = (s: string): Uint8Array => { const b = new Uint8Array(32); b.set(utf8(s)); return b; };
const raw32 = (h: Hex | Uint8Array): Uint8Array => toBytes(hash32(h, 'hash'), 'hash');

/** The name of an attestor record on a network: what a kernel holds and a change of attestors signs. */
export function midnightRecordId(chainId: bigint | number, r: KernelMidnightRecord): Hex {
  return hex0x(sha256(concatBytes(domain('certen:mn:verifier:v1'), le(chainId, 8), ...r.keys.map((k) => le(k.x, 32)), ...r.keys.map((k) => le(k.y, 32)),
    ...r.powers.map((p) => le(p, 2)), le(r.threshold, 4))));
}

/** What the leaf binds of the payload itself. */
export function midnightPayloadBody(p: KernelMidnightPayload): Hex {
  if (p.kind === KERNEL_KIND_EXECUTE) {
    const y = p.payment;
    return hex0x(sha256(concatBytes(Uint8Array.of(y.kind === 'shielded' ? 2 : 1), raw32(y.token), le(y.amount, 16), new Uint8Array(33), raw32(y.recipient), raw32(y.coinKey), raw32(y.encKey))));
  }
  const ops = [0, 1, 2, 3].map((i) => { const o = p.ops[i]; return o ? concatBytes(Uint8Array.of(o.op === 'add' ? 1 : 2), raw32(o.id)) : new Uint8Array(33); });
  return hex0x(sha256(concatBytes(...ops, raw32(p.salt))));
}

/** The leaf that the attestors sign for this leg, and that the kernel computes again before it pays. */
export function midnightKernelLeaf(leg: KernelIndexLeg, p: KernelMidnightPayload, accountId: Hex | Uint8Array, txHash: Hex | Uint8Array): Hex {
  return hex0x(sha256(concatBytes(
    domain('certen:kernel:mn:v1'), le(KERNEL_DERIVATION_VERSION, 4), le(leg.chainId, 8), raw32(p.address), raw32(accountId), Uint8Array.of(leg.kind), raw32(leg.payloadHash),
    raw32(txHash), raw32(leg.epoch), le(leg.notBefore, 8), le(leg.notAfter, 8), raw32(leg.afterTx), raw32(midnightPayloadBody(p)),
  )));
}

/** The kernel's own name for a transaction it has run: what its `used` map then holds. */
export const midnightUsedKey = (kind: KernelKind, txHash: Hex | Uint8Array): Hex => hex0x(sha256(concatBytes(Uint8Array.of(kind), raw32(txHash))));
