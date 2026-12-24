/**
 * The payload item of a kernel leg on a Midnight network (VR C11, review 1 of the kernel view). A Midnight kernel reads no ABI: its item is whole 32-byte
 * big-endian words, fixed by the validator's pkg/midnight/kernel_payload.go:
 *
 *   0 "CERTEN-MN-PAYLOAD"  1 version 1  2 the kernel's 32-byte address  3 kind (the leg's)
 *   EXECUTE (11 words)  4 tag (1 unshielded, 2 shielded)  5 token  6 amount  7 recipient kind, always 0  8 recipient  9 coin key  10 encryption key
 *   CONTROL  4 salt  5 number of operations (0 to 4), then (1 add | 2 remove, record id) each; when the first adds, its record: 8 x (x, y), 8 powers, threshold
 *
 * Written for the signer; test/kernel-midnight.test.ts holds every verdict against the SDK's decoder. Pure.
 */
import { createHash } from 'node:crypto';

/** The ids CERTEN reserves for Midnight's networks: mainnet, Preview, Preprod, a local network. */
const MIDNIGHT = new Map([[6436000n, 'Midnight'], [6436001n, 'Midnight Preview'], [6436002n, 'Midnight Preprod'], [6436099n, 'a local Midnight network']]);
export const isMidnightChain = (chainId: bigint): boolean => MIDNIGHT.has(chainId);
export const midnightName = (chainId: bigint): string => MIDNIGHT.get(chainId) ?? '';

const MAGIC = Buffer.from('CERTEN-MN-PAYLOAD', 'ascii').toString('hex').padEnd(64, '0');
const ZERO = '0'.repeat(64);
const SLOTS = 8;
const RECORD = 3 * SLOTS + 1;
/** the order of JubJub's coordinate field */
const P = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;

/** All hashes and addresses are 64 hex digits without a prefix. */
export type MidnightPayload =
  | { address: string; kind: 'execute'; shielded: boolean; token: string; amount: bigint; recipient: string; coinKey: string; encKey: string }
  | { address: string; kind: 'control'; salt: string; ops: Array<{ add: boolean; id: string }>; added?: { keys: Array<{ x: bigint; y: bigint }>; powers: number[]; threshold: number } };

const le = (v: bigint, size: number): Buffer => {
  const out = Buffer.alloc(size);
  for (let i = 0, x = v; i < size; i++, x >>= 8n) out[i] = Number(x & 0xffn);
  return out;
};

function recordId(chainId: bigint, keys: Array<{ x: bigint; y: bigint }>, powers: number[], threshold: number): string {
  const domain = Buffer.alloc(32);
  domain.write('certen:mn:verifier:v1', 'ascii');
  return createHash('sha256').update(Buffer.concat([domain, le(chainId, 8), ...keys.map((k) => le(k.x, 32)), ...keys.map((k) => le(k.y, 32)), ...powers.map((p) => le(BigInt(p), 2)), le(BigInt(threshold), 4)])).digest('hex');
}

/** The payload of this leg, or what is wrong with it. `hex` is whole bytes, lower case, no prefix. */
export function readMidnightPayload(hex: string, leg: { chainId: bigint; kernel: string; kind: 'execute' | 'control' }): MidnightPayload | string {
  const n = hex.length / 64;
  if (!Number.isInteger(n) || n < 4) return 'not whole 32-byte words, at least 4';
  const w = (i: number): string => hex.slice(i * 64, (i + 1) * 64);
  const v = (i: number): bigint => BigInt('0x' + w(i));
  if (w(0) !== MAGIC) return 'word 0 is not the magic of a Midnight payload';
  if (v(1) !== 1n) return 'not version 1';
  const address = w(2);
  if ('0x' + address.slice(24) !== leg.kernel) return 'its address does not end in the kernel of the leg';
  if (v(3) !== (leg.kind === 'execute' ? 1n : 2n)) return 'its kind is not that of the leg';

  if (leg.kind === 'execute') {
    if (n !== 11) return `a payment is 11 words, not ${n}`;
    const amount = v(6);
    if (v(7) !== 0n) return 'the recipient is a contract, or its kind is out of range';
    if (amount === 0n || amount >= 1n << 128n) return 'the amount is zero or out of range';
    const [token, recipient, coinKey, encKey] = [w(5), w(8), w(9), w(10)];
    if (v(4) !== 1n && v(4) !== 2n) return 'the tag is neither unshielded nor shielded';
    const shielded = v(4) === 2n;
    if (shielded ? coinKey === ZERO || encKey === ZERO || recipient !== ZERO : coinKey !== ZERO || encKey !== ZERO) return 'its recipient and keys are not those of its kind';
    return { address, kind: 'execute', shielded, token, amount, recipient, coinKey, encKey };
  }

  if (n < 6 || v(5) > 4n) return 'a change of attestors has at least 6 words and at most 4 operations';
  const m = Number(v(5));
  const base = 6 + 2 * m;
  if (n < base) return 'it names more operations than it holds';
  const ops: Array<{ add: boolean; id: string }> = [];
  for (let i = 0; i < m; i++) {
    const [op, id] = [v(6 + 2 * i), w(7 + 2 * i)];
    if (op !== 1n && op !== 2n) return `operation ${i} neither adds nor removes`;
    if (op === 1n && i !== 0) return 'only the first operation may add';
    if (id === ZERO || ops.some((o) => o.id === id)) return `operation ${i} names a zero or repeated id`;
    ops.push({ add: op === 1n, id });
  }
  const adds = ops[0]?.add === true;
  if (n !== base + (adds ? RECORD : 0)) return 'it has more or fewer words than its operations need';
  if (!adds) return { address, kind: 'control', salt: w(4), ops };
  const keys: Array<{ x: bigint; y: bigint }> = [];
  const powers: number[] = [];
  for (let i = 0; i < SLOTS; i++) {
    const [x, y, power] = [v(base + 2 * i), v(base + 2 * i + 1), v(base + 2 * SLOTS + i)];
    if (x >= P || y >= P || power >= 1n << 16n) return `place ${i} of the added record is out of range`;
    const [xx, yy] = [(x * x) % P, (y * y) % P];
    if ((10241n * (yy - xx - 1n) + 10240n * xx * yy) % P !== 0n) return `key ${i} of the added record is not a point of JubJub`;
    keys.push({ x, y });
    powers.push(Number(power));
  }
  const last = v(base + 3 * SLOTS);
  if (last >= 1n << 32n) return 'the threshold of the added record is out of range';
  const threshold = Number(last);
  const total = powers.reduce((a, b) => a + b, 0);
  if (threshold === 0 || threshold > total || 3 * threshold < 2 * total) return 'the threshold of the added record is zero, above its power or below two thirds of it';
  if (recordId(leg.chainId, keys, powers, threshold) !== ops[0]!.id) return 'the added record does not have the id that the operation names';
  return { address, kind: 'control', salt: w(4), ops, added: { keys, powers, threshold } };
}
