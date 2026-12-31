/**
 * Kernel intents, version 1: the bytes.
 *
 * A kernel intent is one Accumulate `WriteData` to a kernel's principal data account (payments, kind 1 EXECUTE) or its control data
 * account (verifier changes, kind 2 CONTROL). Its entry is a `DoubleHash` entry: item 0 the INDEX, item `i` the PAYLOAD of leg `i`.
 * Everything in this file is fixed by certen-contracts `kernel-spec/derivation/DERIVATION_V1.md` (sections 2, 4 and 5) and
 * `kernel-spec/launch/INTENT_WIRE.md` section 1; `CertenKernel.sol` is the reference for the payload tuples and the URL grammar.
 * The 45 shared derivation vectors (`test/fixtures/kernel/derivation-vectors.json`) pass byte for byte.
 *
 * No dependencies: keccak-256 is the SDK's own (execution-proof.ts), SHA-256 likewise (sha256.ts), and the two ABI shapes are
 * encoded by hand below because they are the only two this needs. Every decoder is strict: it re-encodes what it read and refuses
 * anything that does not come back byte for byte, so a payload has exactly one accepted spelling, the one Solidity's abi.encode makes.
 */
import { CertenError } from '../errors.js';
import { isBookUrl } from '../header-fields.js';
import { keccak256 } from '../execution-proof.js';
import { sha256 } from '../sha256.js';
import { bytesToHex, concatBytes, hexToBytes, utf8 } from '../bytes.js';

// ── constants ────────────────────────────────────────────────────────────────────────────────────────────

/** Header memo of a kernel intent. A discovery hint only: validators also watch the data accounts of kernels they know. */
export const KERNEL_MEMO = 'CERTEN_KERNEL_V1';
/** The single item of the warm-up entry. Not a kernel index, not 64 bytes, not four items (validators' CERTEN_INTENT recogniser). */
export const KERNEL_WARM_UP_ITEM = 'CERTEN kernel account warm-up';
/** Word 0 of the index: these 19 ASCII bytes, then 13 zero bytes. */
export const KERNEL_INDEX_MAGIC = 'CERTEN-KERNEL-INDEX';
export const KERNEL_INDEX_VERSION = 1;
export const KERNEL_DERIVATION_VERSION = 1;
export const KERNEL_MAX_LEGS = 16;
/** notAfter - notBefore at most this (7 days). */
export const KERNEL_MAX_WINDOW_S = 7 * 24 * 3600;
export const KERNEL_MAX_URL = 255;
export const KERNEL_KIND_EXECUTE = 1;
export const KERNEL_KIND_CONTROL = 2;
export const KERNEL_OP_ADD = 1;
export const KERNEL_OP_REMOVE = 2;
export const KERNEL_OP_SET_HELPER = 3;
/** CertenKernel.MAX_OPS */
export const KERNEL_MAX_OPS = 4;
/** Accumulate's limit on a transaction (header and body, without signatures), DERIVATION_V1 section 2. */
export const ACCUMULATE_MAX_TX_BYTES = 20_480;
/** keccak256("certen:kernel:v1"), the first word of every leaf preimage. */
export const KERNEL_LEAF_TAG = '0x' + bytesToHex(keccak256(utf8('certen:kernel:v1')));
/** The WriteData body bytes with the entry removed: `01 05`, plus `04 01` when WriteToState is set (DERIVATION_V1 D-1). */
export const WRITE_DATA_BODY = '0x0105';
export const WRITE_DATA_BODY_WRITE_TO_STATE = '0x01050401';

export type KernelKind = 1 | 2;
export type Hex = string;

/** One leg as the index names it. Hashes and addresses are 0x-prefixed lowercase hex; integers are bigint. */
export interface KernelIndexLeg {
  chainId: bigint;
  kernel: Hex;
  kind: KernelKind;
  payloadHash: Hex;
  epoch: Hex;
  notBefore: bigint;
  notAfter: bigint;
  afterTx: Hex;
}

/** One call of an EXECUTE payload: `CertenKernel.Call`, in its exact tuple order. */
export interface KernelCall {
  target: Hex;
  value: bigint;
  data: Hex;
  minGas: bigint;
  checkReturn: boolean;
}

/** One operation of a CONTROL payload: `CertenKernel.Op` (1 add verifier, 2 remove verifier, 3 set helper). */
export interface KernelOp {
  kind: 1 | 2 | 3;
  addr: Hex;
  codeHash: Hex;
}

export const KERNEL_ERROR_CODES = {
  index: 'KERNEL_INDEX_INVALID',
  url: 'KERNEL_URL_INVALID',
  payload: 'KERNEL_PAYLOAD_INVALID',
  header: 'KERNEL_HEADER_FORBIDDEN',
  notDeployed: 'KERNEL_NOT_DEPLOYED',
  notGenuine: 'KERNEL_NOT_GENUINE',
  window: 'KERNEL_WINDOW_INVALID',
  epoch: 'KERNEL_EPOCH_UNREADABLE',
  build: 'KERNEL_BUILD_INVALID',
  refused: 'KERNEL_REVIEW_REFUSED',
  signing: 'KERNEL_SIGNING_MISMATCH',
} as const;

export function kernelFail(code: string, message: string, details?: Record<string, unknown>): never {
  throw new CertenError(message, 0, code, details ? { details } : undefined);
}

// ── small byte helpers ───────────────────────────────────────────────────────────────────────────────────

const TWO_256 = 1n << 256n;
const TWO_160 = 1n << 160n;
const U64_MAX = (1n << 64n) - 1n;

export const hex0x = (b: Uint8Array): Hex => '0x' + bytesToHex(b);

/** A 32-byte big-endian word. */
export function word(x: bigint): Uint8Array {
  if (x < 0n || x >= TWO_256) kernelFail(KERNEL_ERROR_CODES.build, `value ${x} does not fit in 256 bits`);
  const out = new Uint8Array(32);
  let v = x;
  for (let i = 31; i >= 0 && v > 0n; i--) { out[i] = Number(v & 0xffn); v >>= 8n; }
  return out;
}

function readWord(b: Uint8Array, off: number): bigint {
  let v = 0n;
  for (let i = 0; i < 32; i++) v = (v << 8n) | BigInt(b[off + i]!);
  return v;
}

/** Bytes from a 0x-hex string or a Uint8Array. */
export function toBytes(v: Hex | Uint8Array, what: string, code: string = KERNEL_ERROR_CODES.build): Uint8Array {
  if (v instanceof Uint8Array) return v;
  if (typeof v !== 'string') kernelFail(code, `${what} must be hex`);
  try { return hexToBytes(v); } catch { return kernelFail(code, `${what} is not hex`); }
}

/** A 32-byte value as 0x-prefixed lowercase hex. */
export function hash32(v: Hex | Uint8Array, what: string, code: string = KERNEL_ERROR_CODES.build): Hex {
  const b = toBytes(v, what, code);
  if (b.length !== 32) kernelFail(code, `${what} must be 32 bytes, got ${b.length}`);
  return hex0x(b);
}

/** A 20-byte address as 0x-prefixed lowercase hex. Case is not judged (no EIP-55 check); the bytes are. */
export function address20(v: string, what: string, code: string = KERNEL_ERROR_CODES.build): Hex {
  if (typeof v !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(v)) kernelFail(code, `${what} must be a 20-byte 0x address`);
  return v.toLowerCase();
}

/** A non-negative integer from bigint, safe number or decimal/0x string. */
export function uint(v: unknown, what: string, code: string = KERNEL_ERROR_CODES.build): bigint {
  if (typeof v === 'bigint') { if (v < 0n) kernelFail(code, `${what} must not be negative`); return v; }
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v) || v < 0) kernelFail(code, `${what} must be a non-negative safe integer`);
    return BigInt(v);
  }
  if (typeof v === 'string' && /^(0x[0-9a-fA-F]+|[0-9]+)$/.test(v)) return BigInt(v);
  return kernelFail(code, `${what} must be a non-negative integer`);
}

const ZERO32: Hex = '0x' + '00'.repeat(32);
export const isZero32 = (h: Hex): boolean => h === ZERO32;
export const KERNEL_ZERO_HASH = ZERO32;

// ── URL grammar (K-1.1; CertenKernel._checkUrl is the reference) ─────────────────────────────────────────────

/**
 * Why `url` is not in the kernel's URL grammar, or null when it is. Mirrors `CertenKernel._checkUrl` byte for byte:
 * `acc://` host ("/" segment)+ ; host = label ("." label)* ; label = [a-z0-9-]+ ; segment = one or more of a-z 0-9 - _ . ~ $ & + = : @,
 * never made only of dots; 9 to 255 bytes. No port, user info, query, fragment, escape, upper case, empty segment or trailing slash.
 */
export function kernelUrlProblem(url: string): string | null {
  if (typeof url !== 'string') return 'not a string';
  const u = utf8(url);
  const n = u.length;
  if (n < 9 || n > KERNEL_MAX_URL) return `length ${n} is outside 9 to ${KERNEL_MAX_URL} bytes`;
  if (url.slice(0, 6) !== 'acc://') return 'does not start with acc://';
  const ch = (c: string) => c.charCodeAt(0);
  let inHost = true;
  let run = 0;
  let dots = 0;
  for (let i = 6; i < n; i++) {
    const c = u[i]!;
    const alnum = (c >= ch('a') && c <= ch('z')) || (c >= ch('0') && c <= ch('9')) || c === ch('-');
    if (inHost) {
      if (c === ch('/')) {
        if (run === 0) return 'empty host label';
        inHost = false;
        run = 0;
      } else if (c === ch('.')) {
        if (run === 0) return 'empty host label';
        run = 0;
      } else {
        if (!alnum) return `byte 0x${c.toString(16).padStart(2, '0')} not allowed in the host`;
        run++;
      }
    } else if (c === ch('/')) {
      if (run === 0 || dots === run) return 'empty or dot-only path segment';
      run = 0;
      dots = 0;
    } else {
      if (!(alnum || '._~$&+=:@'.includes(String.fromCharCode(c)))) return `byte 0x${c.toString(16).padStart(2, '0')} not allowed in the path`;
      if (c === ch('.')) dots++;
      run++;
    }
  }
  if (inHost) return 'no path (a kernel account is a data account under an identity)';
  if (run === 0 || dots === run) return 'empty or dot-only last segment (or a trailing slash)';
  return null;
}

export const isKernelUrl = (url: string): boolean => kernelUrlProblem(url) === null;

export function checkKernelUrl(url: string): string {
  const p = kernelUrlProblem(url);
  if (p !== null) kernelFail(KERNEL_ERROR_CODES.url, `not a kernel account URL (K-1.1): ${p}`, { rule: 'K-1.1' });
  return url;
}

/** Accumulate's account id of a URL in the kernel grammar: sha256 of everything after `acc://` (D-9). */
export function kernelAccountId(url: string): Hex {
  checkKernelUrl(url);
  return hex0x(sha256(utf8(url.slice(6))));
}

// ── the index (DERIVATION_V1 section 4) ──────────────────────────────────────────────────────────────────────

export type KernelIndexRule =
  | 'length' | 'magic' | 'version' | 'count' | 'chain_id_zero' | 'kernel_zero' | 'kernel_high_bits' | 'kind'
  | 'not_after_u64' | 'window_order' | 'window_too_long' | 'duplicate_pair' | 'control_not_alone';

export type KernelIndexReading =
  | { ok: true; legs: KernelIndexLeg[] }
  | { ok: false; rule: KernelIndexRule; reason: string };

const MAGIC_WORD = (() => { const b = new Uint8Array(32); b.set(utf8(KERNEL_INDEX_MAGIC)); return b; })();

/** The index bytes for these legs, without judging them. `encodeKernelIndex` is the checked form. */
function rawIndex(legs: KernelIndexLeg[]): Uint8Array {
  const parts: Uint8Array[] = [MAGIC_WORD, word(BigInt(KERNEL_INDEX_VERSION)), word(BigInt(legs.length))];
  for (const [i, g] of legs.entries()) {
    parts.push(
      word(uint(g.chainId, `legs[${i}].chainId`, KERNEL_ERROR_CODES.index)),
      word(BigInt(address20(g.kernel, `legs[${i}].kernel`, KERNEL_ERROR_CODES.index))),
      word(BigInt(g.kind)),
      toBytes(hash32(g.payloadHash, `legs[${i}].payloadHash`, KERNEL_ERROR_CODES.index), 'payloadHash'),
      toBytes(hash32(g.epoch, `legs[${i}].epoch`, KERNEL_ERROR_CODES.index), 'epoch'),
      word(uint(g.notBefore, `legs[${i}].notBefore`, KERNEL_ERROR_CODES.index)),
      word(uint(g.notAfter, `legs[${i}].notAfter`, KERNEL_ERROR_CODES.index)),
      toBytes(hash32(g.afterTx, `legs[${i}].afterTx`, KERNEL_ERROR_CODES.index), 'afterTx'),
    );
  }
  return concatBytes(...parts);
}

/** Read an index and judge it by every rule of DERIVATION_V1 section 4, D-5 and D-6. Never throws on content. */
export function readKernelIndex(index: Uint8Array | Hex): KernelIndexReading {
  const b = toBytes(index, 'index', KERNEL_ERROR_CODES.index);
  const bad = (rule: KernelIndexRule, reason: string): KernelIndexReading => ({ ok: false, rule, reason });
  if (b.length < 96 + 256) return bad('length', `${b.length} bytes; the shortest index is 352`);
  for (let i = 0; i < 32; i++) if (b[i] !== MAGIC_WORD[i]) return bad('magic', 'word 0 is not CERTEN-KERNEL-INDEX');
  const version = readWord(b, 32);
  if (version !== BigInt(KERNEL_INDEX_VERSION)) return bad('version', `version ${version}, expected 1`);
  const n = readWord(b, 64);
  if (n === 0n || n > BigInt(KERNEL_MAX_LEGS)) return bad('count', `leg count ${n}, expected 1 to ${KERNEL_MAX_LEGS}`);
  const count = Number(n);
  if (b.length !== 96 + 256 * count) return bad('length', `${b.length} bytes for ${count} legs, expected ${96 + 256 * count}`);
  const legs: KernelIndexLeg[] = [];
  const seen = new Set<string>();
  let control = false;
  for (let i = 0; i < count; i++) {
    const o = 96 + 256 * i;
    const chainId = readWord(b, o);
    const kernel = readWord(b, o + 32);
    const kind = readWord(b, o + 64);
    const notBefore = readWord(b, o + 160);
    const notAfter = readWord(b, o + 192);
    if (chainId === 0n) return bad('chain_id_zero', `leg ${i}: chainId is zero`);
    if (kernel === 0n) return bad('kernel_zero', `leg ${i}: kernel is the zero address`);
    if (kernel >= TWO_160) return bad('kernel_high_bits', `leg ${i}: kernel word has bits above the low 20 bytes`);
    if (kind !== 1n && kind !== 2n) return bad('kind', `leg ${i}: kind ${kind}, expected 1 EXECUTE or 2 CONTROL`);
    if (notAfter > U64_MAX) return bad('not_after_u64', `leg ${i}: notAfter does not fit in 64 bits`);
    if (notBefore > notAfter) return bad('window_order', `leg ${i}: notBefore is after notAfter`);
    if (notAfter - notBefore > BigInt(KERNEL_MAX_WINDOW_S)) return bad('window_too_long', `leg ${i}: window longer than 7 days`);
    const kernelHex = '0x' + kernel.toString(16).padStart(40, '0');
    const key = `${chainId}:${kernelHex}`;
    if (seen.has(key)) return bad('duplicate_pair', `leg ${i}: a second leg for chain ${chainId} and kernel ${kernelHex} (D-5)`);
    seen.add(key);
    control = control || kind === 2n;
    legs.push({
      chainId, kernel: kernelHex, kind: Number(kind) as KernelKind,
      payloadHash: hex0x(b.subarray(o + 96, o + 128)), epoch: hex0x(b.subarray(o + 128, o + 160)),
      notBefore, notAfter, afterTx: hex0x(b.subarray(o + 224, o + 256)),
    });
  }
  if (control && count !== 1) return bad('control_not_alone', 'a CONTROL leg must be the only leg (D-6)');
  return { ok: true, legs };
}

/** Parse an index; throws KERNEL_INDEX_INVALID (details.rule) when any rule is broken. */
export function parseKernelIndex(index: Uint8Array | Hex): KernelIndexLeg[] {
  const r = readKernelIndex(index);
  if (!r.ok) kernelFail(KERNEL_ERROR_CODES.index, `ill-formed kernel index: ${r.reason}`, { rule: r.rule });
  return r.legs;
}

/** Encode an index; refuses (KERNEL_INDEX_INVALID) legs that break any index rule, so only a well-formed index is ever produced. */
export function encodeKernelIndex(legs: KernelIndexLeg[]): Uint8Array {
  if (!Array.isArray(legs)) kernelFail(KERNEL_ERROR_CODES.index, 'legs must be an array');
  const out = rawIndex(legs);
  parseKernelIndex(out);
  return out;
}

// ── payloads (abi.encode of CertenKernel.Call[] and (CertenKernel.Op[], bytes32)) ───────────────────────────────

const pad32 = (n: number): number => Math.ceil(n / 32) * 32;

function callTuple(c: KernelCall, i: number): Uint8Array {
  const data = toBytes(c.data, `calls[${i}].data`, KERNEL_ERROR_CODES.payload);
  const padded = new Uint8Array(pad32(data.length));
  padded.set(data);
  return concatBytes(
    word(BigInt(address20(c.target, `calls[${i}].target`, KERNEL_ERROR_CODES.payload))),
    word(uint(c.value, `calls[${i}].value`, KERNEL_ERROR_CODES.payload)),
    word(0xa0n),
    word(uint(c.minGas, `calls[${i}].minGas`, KERNEL_ERROR_CODES.payload)),
    word(c.checkReturn === true ? 1n : 0n),
    word(BigInt(data.length)),
    padded,
  );
}

/** `abi.encode(Call[])`, exactly as Solidity makes it (the EXECUTE payload). */
export function encodeKernelCalls(calls: KernelCall[]): Uint8Array {
  if (!Array.isArray(calls)) kernelFail(KERNEL_ERROR_CODES.payload, 'calls must be an array');
  const tuples = calls.map((c, i) => {
    if (typeof c.checkReturn !== 'boolean') kernelFail(KERNEL_ERROR_CODES.payload, `calls[${i}].checkReturn must be a boolean`);
    return callTuple(c, i);
  });
  const offsets: Uint8Array[] = [];
  let at = 32 * tuples.length;
  for (const t of tuples) { offsets.push(word(BigInt(at))); at += t.length; }
  return concatBytes(word(0x20n), word(BigInt(tuples.length)), ...offsets, ...tuples);
}

/** `abi.encode(Op[], bytes32 salt)`, exactly as Solidity makes it (the CONTROL payload). */
export function encodeKernelControl(ops: KernelOp[], salt: Hex | Uint8Array): Uint8Array {
  if (!Array.isArray(ops)) kernelFail(KERNEL_ERROR_CODES.payload, 'ops must be an array');
  const s = toBytes(hash32(salt, 'salt', KERNEL_ERROR_CODES.payload), 'salt');
  const parts: Uint8Array[] = [word(0x40n), s, word(BigInt(ops.length))];
  for (const [i, op] of ops.entries()) {
    const kind = uint(op.kind, `ops[${i}].kind`, KERNEL_ERROR_CODES.payload);
    if (kind >= 256n) kernelFail(KERNEL_ERROR_CODES.payload, `ops[${i}].kind must fit in uint8`);
    parts.push(word(kind), word(BigInt(address20(op.addr, `ops[${i}].addr`, KERNEL_ERROR_CODES.payload))),
      toBytes(hash32(op.codeHash, `ops[${i}].codeHash`, KERNEL_ERROR_CODES.payload), 'codeHash'));
  }
  return concatBytes(...parts);
}

/** A bounded reader: every read past the end, and every length that does not fit, is a refusal rather than a wrong value. */
class Reader {
  constructor(private b: Uint8Array) {}
  word(off: number): bigint {
    if (!Number.isSafeInteger(off) || off < 0 || off + 32 > this.b.length) kernelFail(KERNEL_ERROR_CODES.payload, 'payload is truncated');
    return readWord(this.b, off);
  }
  small(off: number): number {
    const v = this.word(off);
    if (v > BigInt(this.b.length)) kernelFail(KERNEL_ERROR_CODES.payload, 'payload offset or length points past its end');
    return Number(v);
  }
  slice(off: number, len: number): Uint8Array {
    if (off + len > this.b.length) kernelFail(KERNEL_ERROR_CODES.payload, 'payload is truncated');
    return this.b.subarray(off, off + len);
  }
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** Decode an EXECUTE payload. Strict: it must be the canonical `abi.encode(Call[])` of what it decodes to. */
export function decodeKernelCalls(payload: Uint8Array | Hex): KernelCall[] {
  const b = toBytes(payload, 'payload', KERNEL_ERROR_CODES.payload);
  const r = new Reader(b);
  const base = r.small(0);
  const n = r.small(base);
  const head = base + 32;
  const calls: KernelCall[] = [];
  for (let i = 0; i < n; i++) {
    const t = head + r.small(head + 32 * i);
    const dataAt = t + r.small(t + 64);
    const len = r.small(dataAt);
    const target = r.word(t);
    const check = r.word(t + 128);
    calls.push({
      target: '0x' + (target % TWO_160).toString(16).padStart(40, '0'),
      value: r.word(t + 32),
      data: hex0x(r.slice(dataAt + 32, len)),
      minGas: r.word(t + 96),
      checkReturn: check !== 0n,
    });
  }
  if (!sameBytes(encodeKernelCalls(calls), b)) kernelFail(KERNEL_ERROR_CODES.payload, 'not the canonical abi.encode(Call[]) of its contents');
  return calls;
}

/** Decode a CONTROL payload. Strict, as decodeKernelCalls. */
export function decodeKernelControl(payload: Uint8Array | Hex): { ops: KernelOp[]; salt: Hex } {
  const b = toBytes(payload, 'payload', KERNEL_ERROR_CODES.payload);
  const r = new Reader(b);
  const base = r.small(0);
  const salt = hex0x(r.slice(32, 32));
  const n = r.small(base);
  const ops: KernelOp[] = [];
  for (let i = 0; i < n; i++) {
    const o = base + 32 + 96 * i;
    const kind = r.word(o);
    const addr = r.word(o + 32);
    ops.push({ kind: Number(kind % 256n) as 1 | 2 | 3, addr: '0x' + (addr % TWO_160).toString(16).padStart(40, '0'), codeHash: hex0x(r.slice(o + 64, 32)) });
  }
  if (!sameBytes(encodeKernelControl(ops, salt), b)) kernelFail(KERNEL_ERROR_CODES.payload, 'not the canonical abi.encode(Op[], bytes32) of its contents');
  return { ops, salt };
}

export const kernelKeccak = (b: Uint8Array): Hex => hex0x(keccak256(b));

// ── Accumulate hashing (DERIVATION_V1 section 5; FACTS.md Q1, Q2) ───────────────────────────────────────────────

/** Accumulate's Merkle hash: one leaf is itself; else the largest power of two strictly below the count goes left. No prefixes. */
export function accumulateMerkleHash(hashes: Uint8Array[]): Uint8Array {
  const k = hashes.length;
  if (k === 0) return new Uint8Array(32);
  if (k === 1) return hashes[0]!;
  let p = 1;
  while (p * 2 < k) p *= 2;
  return sha256(concatBytes(accumulateMerkleHash(hashes.slice(0, p)), accumulateMerkleHash(hashes.slice(p))));
}

/** The DoubleHash entry hash from the SHA-256 of each item: sha256(M(h_0 … h_n)). */
export function kernelEntryHashFromItemHashes(hashes: (Uint8Array | Hex)[]): Hex {
  return hex0x(sha256(accumulateMerkleHash(hashes.map((h, i) => toBytes(hash32(h, `itemHashes[${i}]`), 'item hash')))));
}

/** The DoubleHash entry hash of these items. */
export function kernelEntryHash(items: (Uint8Array | Hex)[]): Hex {
  return kernelEntryHashFromItemHashes(items.map((it, i) => sha256(toBytes(it, `items[${i}]`))));
}

function uvarint(n: number): Uint8Array {
  const out: number[] = [];
  let v = n;
  while (v >= 0x80) { out.push((v & 0x7f) | 0x80); v = Math.floor(v / 128); }
  out.push(v);
  return Uint8Array.from(out);
}

/**
 * What keeps a payment with these further approvers in its header (field 7) from being proven (ZK light client STATEMENTS 20.4), or null. They are key books
 * that must sign this one transaction besides the authorities of the account; Accumulate holds it until they have. A name that signers do not write back
 * as it stands (`isBookUrl`) could be proven, and is refused here because nobody could sign it.
 */
export function kernelHeaderAuthoritiesProblem(books: unknown): string | null {
  if (!Array.isArray(books) || books.length < 1 || books.length > 16) return 'the header may name 1 to 16 further authorities';
  for (const b of books) {
    const n = typeof b === 'string' ? utf8(b).length : 0;
    if (n < 7 || n > 1024 || !/^acc:\/\//i.test(b as string)) return `the header names ${JSON.stringify(b)} as a further authority, and that is no acc:// URL of at most 1,024 bytes`;
    if (!isBookUrl(b)) return `the header names ${JSON.stringify(b)} as a further authority, and that is not the URL of a key book as signers write it (acc://firm.acme/book, in lower case, nothing after it): nobody could sign the payment`;
  }
  return null;
}

/**
 * The header fields a kernel intent may carry. Nothing else can be expressed: Expire, HoldUntil and the hash lock (fields 5, 6 and 8) and
 * every field above 8 are forbidden by D-2, and this type has no place for them.
 */
export interface KernelHeaderFields {
  principal: string;
  /** The signer's initiator hash (set at signing). Absent or zero is not encoded. */
  initiator?: Hex;
  memo?: string;
  metadata?: Hex | Uint8Array;
  /** Key books that must approve this one transaction besides the account's authorities (field 7), byte for byte as the transaction has them. */
  authorities?: readonly string[];
}

/** The transaction header as Accumulate encodes it (the bytes hashed into the transaction hash): fields 1 to 4 and 7, zero values omitted. */
export function encodeKernelHeader(h: KernelHeaderFields): Uint8Array {
  const parts: Uint8Array[] = [];
  const principal = utf8(h.principal);
  parts.push(Uint8Array.of(1), uvarint(principal.length), principal);
  if (h.initiator !== undefined && !isZero32(hash32(h.initiator, 'initiator'))) parts.push(Uint8Array.of(2), toBytes(h.initiator, 'initiator'));
  if (h.memo) { const m = utf8(h.memo); parts.push(Uint8Array.of(3), uvarint(m.length), m); }
  if (h.metadata !== undefined) {
    const m = toBytes(h.metadata, 'metadata');
    if (m.length > 0) parts.push(Uint8Array.of(4), uvarint(m.length), m);
  }
  for (const a of h.authorities ?? []) { const m = utf8(a); parts.push(Uint8Array.of(7), uvarint(m.length), m); }
  return concatBytes(...parts);
}

/** txHash = sha256( sha256(header) ‖ sha256( sha256(bodyWithoutEntry) ‖ entryHash ) ), DERIVATION_V1 section 5. */
export function kernelTxHash(header: Uint8Array | Hex, entryHash: Uint8Array | Hex, writeToState = false): Hex {
  const body = hexToBytes(writeToState ? WRITE_DATA_BODY_WRITE_TO_STATE : WRITE_DATA_BODY);
  const bodyHash = sha256(concatBytes(sha256(body), toBytes(hash32(entryHash, 'entryHash'), 'entryHash')));
  return hex0x(sha256(concatBytes(sha256(toBytes(header, 'header')), bodyHash)));
}

// ── the leaf ─────────────────────────────────────────────────────────────────────────────────────────────────

/** keccak256(abi.encode(LEAF_TAG, uint32(1), chainId, kernel, accountId, kind, payloadHash, txHash, epoch, notBefore, notAfter, afterTx)). */
export function kernelLeaf(leg: KernelIndexLeg, accountId: Hex | Uint8Array, txHash: Hex | Uint8Array): Hex {
  return kernelKeccak(concatBytes(
    hexToBytes(KERNEL_LEAF_TAG), word(BigInt(KERNEL_DERIVATION_VERSION)), word(leg.chainId), word(BigInt(address20(leg.kernel, 'kernel'))),
    toBytes(hash32(accountId, 'accountId'), 'accountId'), word(BigInt(leg.kind)), hexToBytes(hash32(leg.payloadHash, 'payloadHash')),
    toBytes(hash32(txHash, 'txHash'), 'txHash'), hexToBytes(hash32(leg.epoch, 'epoch')), word(leg.notBefore), word(leg.notAfter),
    hexToBytes(hash32(leg.afterTx, 'afterTx')),
  ));
}

export type KernelDerivation = { ok: true; leaf: Hex; entryHash: Hex; notAfter: bigint; leg: KernelIndexLeg } | { ok: false; reason: string };

/**
 * DERIVATION_V1 section 5 (the on-chain part, `DerivationV1.derive`): the leaf for one kernel on one chain, from the index, the SHA-256 of
 * each other item, the transaction hash and the principal's account id. No leaf when the index is ill formed, the item count is not n,
 * or no leg names this (chainId, kernel).
 */
export function deriveKernelLeaf(a: { index: Uint8Array | Hex; itemHashes: (Uint8Array | Hex)[]; txHash: Hex | Uint8Array; accountId: Hex | Uint8Array; kernel: Hex; chainId: bigint | number }): KernelDerivation {
  const r = readKernelIndex(a.index);
  if (!r.ok) return { ok: false, reason: `index: ${r.rule}` };
  const chainId = BigInt(a.chainId);
  const kernel = a.kernel.toLowerCase();
  const leg = r.legs.find((g) => g.chainId === chainId && g.kernel === kernel);
  if (!leg) return { ok: false, reason: 'no leg for this chain and kernel' };
  if (a.itemHashes.length !== r.legs.length) return { ok: false, reason: 'item count is not n' };
  const entryHash = kernelEntryHashFromItemHashes([sha256(toBytes(a.index, 'index')), ...a.itemHashes]);
  return { ok: true, leaf: kernelLeaf(leg, a.accountId, a.txHash), entryHash, notAfter: leg.notAfter, leg };
}
