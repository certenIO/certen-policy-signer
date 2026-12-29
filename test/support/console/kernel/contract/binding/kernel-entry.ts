/**
 * Reads a CERTEN kernel intent out of a transaction, for the approve guard (VR C01-A9, VC-081).
 *
 * A kernel intent is one WriteData of a DoubleHash entry: item 0 the INDEX, item i the PAYLOAD of leg i (certen-contracts kernel-spec DERIVATION_V1
 * sections 2 and 4, INTENT_WIRE section 1). The reference decoder is certen-sdk packages/sdk/src/kernel (d724405); the verdicts here are the same for an
 * entry, and stricter where that decoder is not shown something: the body, the entry type and the header.
 *
 * WHAT IS A KERNEL INTENT is decided by the index magic alone, never by a failure to parse as something else and never by the memo (a free hint: the live
 * ones differ). The magic is looked for at the start of EVERY string of the transaction outside its header, at any depth, so a payment inside another body
 * type or a list of transactions is seen. From there it is an intent this file decodes completely, or it is refused by the rule it breaks. Pure.
 */
import { keccak256 } from '../core/calldata-keccak.js';
import { isMidnightChain, readMidnightPayload } from './kernel-midnight.js';

const MAGIC_HEX = Buffer.from('CERTEN-KERNEL-INDEX', 'ascii').toString('hex');
const MAGIC_WORD = MAGIC_HEX.padEnd(64, '0');
const MAX_LEGS = 16;
const MAX_WINDOW_S = 7n * 24n * 3600n;
const ZERO_WORD = '0'.repeat(64);

export interface KernelLeg { chainId: bigint; kernel: string; kind: 'execute' | 'control'; payloadHash: string; notBefore: bigint; notAfter: bigint; epoch: string; afterTx: string }

export type KernelRule =
  | 'body_type' | 'body_field' | 'header_field' | 'approvers' | 'header_64_bytes' | 'principal' | 'entry_type' | 'item_hex' | 'item_64_bytes' | 'item_count' | 'payload_hash' | 'payload'
  | 'control_op' | 'payment_never_runs' | 'length' | 'magic' | 'version' | 'count' | 'chain_id_zero' | 'kernel_zero' | 'kernel_high_bits' | 'kind' | 'not_after_u64' | 'window_order'
  | 'window_too_long' | 'duplicate_pair' | 'control_not_alone';

type Refused = { ok: false; rule: KernelRule; detail: string };
export type KernelReading = { ok: true; legs: KernelLeg[] } | Refused;

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const refuse = (rule: KernelRule, detail: string): Refused => ({ ok: false, rule, detail });

const bare = (s: string): string => (/^0x/i.test(s) ? s.slice(2) : s).toLowerCase();
const startsWithMagic = (s: string): boolean => bare(s.slice(0, MAGIC_HEX.length + 2)).startsWith(MAGIC_HEX);

/** Does any string of the transaction, its header apart, start with the index magic? Iterative: the depth of the JSON cannot exhaust the stack. */
function carriesMagic(rawTransaction: unknown): boolean {
  const todo: unknown[] = isObj(rawTransaction) ? Object.entries(rawTransaction).filter(([k]) => k !== 'header').map(([, v]) => v) : [rawTransaction];
  while (todo.length > 0) {
    const v = todo.pop();
    if (typeof v === 'string') { if (startsWithMagic(v)) return true; }
    else if (typeof v === 'object' && v !== null) for (const x of Object.values(v)) todo.push(x);
  }
  return false;
}

/** Word `i` of a hex string, 64 digits, or '' past the end. */
const wordAt = (hex: string, i: number): string => hex.slice(i * 64, (i + 1) * 64);
const num = (w: string): bigint => BigInt('0x' + w);
const isAddressWord = (w: string): boolean => w.startsWith('0'.repeat(24));

/** The index rules of DERIVATION_V1 section 4 with D-5 and D-6, under the names the SDK gives them. `hex` is whole bytes, lower case, no prefix. */
export function readKernelIndex(hex: string): KernelReading {
  const size = hex.length / 2;
  if (size < 96 + 256) return refuse('length', `the index has ${size} bytes; the shortest has 352`);
  if (wordAt(hex, 0) !== MAGIC_WORD) return refuse('magic', 'word 0 of item 0 is not exactly CERTEN-KERNEL-INDEX');
  if (num(wordAt(hex, 1)) !== 1n) return refuse('version', `index version ${num(wordAt(hex, 1))}, expected 1`);
  const n = num(wordAt(hex, 2));
  if (n === 0n || n > BigInt(MAX_LEGS)) return refuse('count', `the index names ${n} legs, expected 1 to ${MAX_LEGS}`);
  if (size !== 96 + 256 * Number(n)) return refuse('length', `the index has ${size} bytes for ${n} legs`);
  const legs: KernelLeg[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < Number(n); i++) {
    const w = (k: number): string => wordAt(hex, 3 + 8 * i + k);
    const chainId = num(w(0));
    const kind = num(w(2));
    const notBefore = num(w(5));
    const notAfter = num(w(6));
    if (chainId === 0n) return refuse('chain_id_zero', `leg ${i}: chain id 0`);
    if (w(1) === ZERO_WORD) return refuse('kernel_zero', `leg ${i}: the kernel is the zero address`);
    if (!isAddressWord(w(1))) return refuse('kernel_high_bits', `leg ${i}: the kernel word is not an address`);
    if (kind !== 1n && kind !== 2n) return refuse('kind', `leg ${i}: kind ${kind}, expected 1 or 2`);
    if (notAfter >= 1n << 64n) return refuse('not_after_u64', `leg ${i}: notAfter does not fit in 64 bits`);
    if (notBefore > notAfter) return refuse('window_order', `leg ${i}: notBefore is after notAfter`);
    if (notAfter - notBefore > MAX_WINDOW_S) return refuse('window_too_long', `leg ${i}: the window is longer than 7 days`);
    const kernel = '0x' + w(1).slice(24);
    if (seen.has(`${chainId}:${kernel}`)) return refuse('duplicate_pair', `leg ${i}: a second leg for chain ${chainId} and kernel ${kernel}`);
    seen.add(`${chainId}:${kernel}`);
    legs.push({ chainId, kernel, kind: kind === 2n ? 'control' : 'execute', payloadHash: w(3), notBefore, notAfter, epoch: w(4), afterTx: w(7) });
  }
  if (legs.length > 1 && legs.some((g) => g.kind === 'control')) return refuse('control_not_alone', 'a CONTROL leg must be the only leg');
  return { ok: true, legs };
}

/**
 * Is `hex` the one canonical `abi.encode(Call[])` (EXECUTE) or `abi.encode(Op[], bytes32)` (CONTROL)? The canonical layout has no freedom, so it is walked
 * in order: every offset must be the place already reached, every padding byte zero, and nothing may follow. Returns what is wrong, or undefined.
 */
export function kernelPayloadProblem(kind: KernelLeg['kind'], hex: string): string | undefined {
  if (hex.length % 64 !== 0) return 'not whole 32-byte words';
  const words = hex.length / 64;
  const count = (w: string): number => (w === '' || num(w) > BigInt(words) ? -1 : Number(num(w)));
  if (kind === 'control') {
    const n = count(wordAt(hex, 2));
    if (n < 0 || num(wordAt(hex, 0)) !== 0x40n || words !== 3 + 3 * n) return 'not abi.encode(Op[], bytes32)';
    for (let i = 0; i < n; i++) {
      if (num(wordAt(hex, 3 + 3 * i)) > 0xffn) return `op ${i}: kind is not a uint8`;
      if (!isAddressWord(wordAt(hex, 4 + 3 * i))) return `op ${i}: addr is not an address`;
    }
    return undefined;
  }
  const n = count(wordAt(hex, 1));
  if (n < 0 || num(wordAt(hex, 0)) !== 0x20n || words < 2 + n) return 'not abi.encode(Call[])';
  let at = 2 + n; // in words; offsets count from word 2
  for (let i = 0; i < n; i++) {
    if (num(wordAt(hex, 2 + i)) !== BigInt((at - 2) * 32)) return `call ${i}: not at its canonical place`;
    if (at + 6 > words) return `call ${i}: cut short`;
    if (!isAddressWord(wordAt(hex, at))) return `call ${i}: target is not an address`;
    if (num(wordAt(hex, at + 2)) !== 0xa0n) return `call ${i}: data is not at its canonical place`;
    if (num(wordAt(hex, at + 4)) > 1n) return `call ${i}: checkReturn is not a boolean`;
    const size = num(wordAt(hex, at + 5));
    const dataWords = Math.ceil(Number(size) / 32);
    const start = (at + 6) * 64;
    at += 6 + dataWords;
    if (/[^0]/.test(hex.slice(start + Number(size) * 2, at * 64))) return `call ${i}: data padding is not zero`;
  }
  return at === words ? undefined : 'the last call does not end where the payload ends';
}

/** The first operation kind of a canonical CONTROL payload that is not 1 (add a verifier), 2 (remove one) or 3 (set the helper): the kernel reverts on it. */
function unknownOp(hex: string): bigint | undefined {
  const kinds = Array.from({ length: Number(num(wordAt(hex, 2))) }, (_, i) => num(wordAt(hex, 3 + 3 * i)));
  return kinds.find((k) => k < 1n || k > 3n);
}

/** The kernel's URL grammar (K-1.1, CertenKernel._checkUrl): acc:// host with non-empty labels, then one or more segments that are not only dots. */
function isKernelUrl(url: unknown): url is string {
  if (typeof url !== 'string' || url.length < 9 || url.length > 255) return false;
  return /^acc:\/\/[a-z0-9-]+(?:\.[a-z0-9-]+)*(?:\/(?!\.+(?:\/|$))[a-z0-9\-._~$&+=:@]+)+$/.test(url);
}

/** Header fields a kernel intent may carry (D-2, and field 7 by light client STATEMENTS 20.4). Any other one means the transaction has no leaf, so approving it can only mislead. */
const HEADER_FIELDS = new Set(['principal', 'initiator', 'memo', 'metadata', 'authorities']);
const MAX_APPROVERS = 16;
const MAX_APPROVER_BYTES = 1024;
const isPresent = (v: unknown): boolean => v !== undefined && v !== null && v !== '' && !(Array.isArray(v) && v.length === 0);

/** The further approvers a header names (field 7): what they are, or what is wrong with them. The rules of STATEMENTS 20.4; nothing else about an entry is judged there or here. */
export function headerApprovers(header: Record<string, unknown>): { ok: true; approvers: string[] } | { ok: false; detail: string } {
  const v = header['authorities'];
  if (v === undefined || v === null) return { ok: true, approvers: [] };
  if (!Array.isArray(v)) return { ok: false, detail: 'the further approvers are not a list' };
  if (v.length > MAX_APPROVERS) return { ok: false, detail: `${v.length} further approvers, more than ${MAX_APPROVERS}` };
  for (const [i, x] of v.entries()) {
    if (typeof x !== 'string' || !/^acc:\/\//i.test(x)) return { ok: false, detail: `further approver ${i + 1} is no address of Accumulate (acc://)` };
    if (Buffer.byteLength(x, 'utf8') > MAX_APPROVER_BYTES) return { ok: false, detail: `further approver ${i + 1} is longer than ${MAX_APPROVER_BYTES} bytes` };
  }
  return { ok: true, approvers: v as string[] };
}

/** How many bytes Accumulate encodes a header with these fields to: a field number, a length and the value, empty ones left out. */
export function headerFieldsBytes(header: Record<string, unknown>): number {
  const text = (v: unknown): number => (typeof v === 'string' ? Buffer.byteLength(v, 'utf8') : 0);
  const hexBytes = (v: unknown): number => (typeof v === 'string' ? bare(v).length / 2 : 0);
  const field = (n: number): number => (n === 0 ? 0 : 1 + (n < 0x80 ? 1 : n < 0x4000 ? 2 : 3) + n);
  const initiator = typeof header['initiator'] === 'string' && /[1-9a-f]/.test(bare(header['initiator'])) ? 33 : 0;
  const approvers = Array.isArray(header['authorities']) ? header['authorities'] : [];
  return field(text(header['principal'])) + initiator + field(text(header['memo'])) + field(hexBytes(header['metadata'])) + approvers.reduce((n: number, a) => n + field(text(a)), 0);
}

/** The further approvers of a transaction whose kernel intent was read; none for any other. */
export function kernelApprovers(rawTransaction: unknown): string[] {
  const header = isObj(rawTransaction) ? rawTransaction['header'] : undefined;
  const read = isObj(header) ? headerApprovers(header) : undefined;
  return read?.ok ? read.approvers : [];
}

/** The kernel intent of this transaction; a named refusal for anything that carries the magic and is not one; undefined when nothing carries the magic. */
export function readKernelIntent(rawTransaction: unknown): KernelReading | undefined {
  if (!carriesMagic(rawTransaction)) return undefined;
  const body = isObj(rawTransaction) ? rawTransaction['body'] : undefined;
  if (!isObj(body) || body['type'] !== 'writeData') return refuse('body_type', 'a kernel index inside something that is not a writeData');
  if (body['scratch']) return refuse('body_field', 'a scratch write has no leaf (D-1)');
  const entry = body['entry'];
  const data = isObj(entry) ? entry['data'] : undefined;
  if (!isObj(entry) || entry['type'] !== 'doubleHash' || !Array.isArray(data)) return refuse('entry_type', 'the entry is not a doubleHash entry');

  const header = isObj(rawTransaction) && isObj(rawTransaction['header']) ? rawTransaction['header'] : {};
  const extra = Object.keys(header).filter((k) => !HEADER_FIELDS.has(k) && isPresent(header[k]));
  if (extra.length > 0) return refuse('header_field', `a kernel intent's header carries no ${extra.join(', ')} (D-2)`);
  const approvers = headerApprovers(header);
  if (!approvers.ok) return refuse('approvers', approvers.detail);
  if (!isKernelUrl(header['principal'])) return refuse('principal', 'the principal is not a kernel account URL (K-1.1)');
  // from KourouPatch1 on the network runs no transaction with such a header, and no proof is made for one (B-3.9)
  if (headerFieldsBytes(header) === 64) return refuse('header_64_bytes', 'the header is exactly 64 bytes, and such a transaction never runs');

  const items: string[] = [];
  for (const [i, x] of data.entries()) {
    const hex = typeof x === 'string' ? bare(x) : undefined;
    if (hex === undefined || !/^(?:[0-9a-f]{2})*$/.test(hex)) return refuse('item_hex', `item ${i} is not whole bytes of hex`);
    if (hex.length === 128) return refuse('item_64_bytes', `item ${i} is exactly 64 bytes, so the entry hash has two readings`);
    items.push(hex);
  }
  // The magic is somewhere, so when item 0 does not start with it the entry is refused as misplaced, whatever the size of item 0.
  if (!startsWithMagic(items[0]!)) return refuse('magic', 'item 0 is not the index');
  const index = readKernelIndex(items[0]!);
  if (!index.ok) return index;
  if (items.length !== 1 + index.legs.length) return refuse('item_count', `the entry has ${items.length} items for ${index.legs.length} legs (D-11)`);
  for (const [i, leg] of index.legs.entries()) {
    const payload = items[i + 1]!;
    if (Buffer.from(keccak256(Buffer.from(payload, 'hex'))).toString('hex') !== leg.payloadHash) return refuse('payload_hash', `item ${i + 1} is not the payload leg ${i} names (D-11)`);
    if (isMidnightChain(leg.chainId)) {
      const read = readMidnightPayload(payload, leg);
      if (typeof read === 'string') return refuse('payload', `leg ${i}: ${read}`);
      if (read.kind === 'execute' && read.shielded && read.amount >= 1n << 64n) return refuse('payment_never_runs', `leg ${i} pays ${read.amount}, more than one shielded coin can hold`);
      continue;
    }
    const problem = kernelPayloadProblem(leg.kind, payload);
    if (problem !== undefined) return refuse('payload', `leg ${i}: ${problem}`);
    const op = leg.kind === 'control' ? unknownOp(payload) : undefined;
    if (op !== undefined) return refuse('control_op', `leg ${i}: operation kind ${op} is not one a kernel knows`);
  }
  return index;
}
