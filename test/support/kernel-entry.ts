/**
 * Builds kernel entries for tests, from the wire contract (certen-contracts kernel-spec DERIVATION_V1 section 4, INTENT_WIRE section 1), without using the
 * signer's own reader. test/kernel-entry.test.ts proves it reproduces the real Kermit transaction 0e9c1ab5 byte for byte. FICTIONAL accounts and addresses.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { keccak256 } from '../../src/core/calldata-keccak.js';

export const KERNEL_FIXTURES = join(import.meta.dirname, '..', 'fixtures', 'kernel');
export const K2 = JSON.parse(readFileSync(join(KERNEL_FIXTURES, 'zklc-k2.json'), 'utf8')) as {
  account: string; txHash: string; items: string[]; header: { principal: string; initiator: string; memo: string };
  inputs: { now: number; window: number; chainIds: number[]; kernel: string; target: string; value: number };
};
export const K2_NOT_AFTER = K2.inputs.now + K2.inputs.window;

export const NOW_S = 1_800_000_000;
export const KERNEL_ACCOUNT = 'acc://fic-harbor.acme/kernel';
export const KERNEL_A = '0x' + '1a'.repeat(20);
const RECIPIENT = '0x' + '77'.repeat(20);
export const MAGIC = Buffer.from('CERTEN-KERNEL-INDEX', 'ascii').toString('hex');

export const word = (x: bigint | number): string => BigInt(x).toString(16).padStart(64, '0');
const addr = (a: string): string => a.replace(/^0x/, '').padStart(64, '0');

/** abi.encode(Call[]) of one call without data. */
export const payPayload = (target = RECIPIENT, value: bigint | number = 1n, minGas = 0, checkReturn = false): string =>
  word(0x20) + word(1) + word(0x20) + addr(target) + word(value) + word(0xa0) + word(minGas) + word(checkReturn ? 1 : 0) + word(0);
/** abi.encode(Op[], bytes32): add one verifier. */
export const controlPayload = (): string => word(0x40) + '01'.repeat(32) + word(1) + word(1) + addr('0x' + 'c2'.repeat(20)) + 'd2'.repeat(32);

export interface LegSpec { chainId?: number; kernel?: string; kind?: number; notBefore?: bigint | number; notAfter: bigint | number; payload?: string; payloadHash?: string; epoch?: string; afterTx?: string }

export function kernelItems(legs: LegSpec[]): string[] {
  const payloads = legs.map((g) => g.payload ?? (g.kind === 2 ? controlPayload() : payPayload()));
  const index = MAGIC + '00'.repeat(13) + word(1) + word(legs.length) + legs.map((g, i) => {
    const notAfter = BigInt(g.notAfter);
    const notBefore = g.notBefore === undefined ? (notAfter > 86_400n ? notAfter - 86_400n : 0n) : BigInt(g.notBefore);
    return word(g.chainId ?? 11155111 + i) + addr(g.kernel ?? KERNEL_A) + word(g.kind ?? 1)
      + (g.payloadHash ?? Buffer.from(keccak256(Buffer.from(payloads[i]!, 'hex'))).toString('hex')) + (g.epoch ?? '00'.repeat(32))
      + word(notBefore) + word(notAfter) + (g.afterTx ?? '00'.repeat(32));
  }).join('');
  return [index, ...payloads];
}

export interface RawTx { header: Record<string, unknown>; body: { type: string; [k: string]: unknown } }
export const writeOf = (data: string[], principal = KERNEL_ACCOUNT, header: Record<string, unknown> = {}): RawTx =>
  ({ header: { principal, ...header }, body: { type: 'writeData', entry: { type: 'doubleHash', data } } });
export const kernelTx = (legs: LegSpec[]): RawTx => writeOf(kernelItems(legs));
export const k2Tx = (): RawTx => writeOf(K2.items.map((h) => h.replace(/^0x/, '')), K2.account, { initiator: K2.header.initiator, memo: K2.header.memo });

/** Kernel entries no signer may approve: each carries the magic and is not a kernel intent the kernel's derivation reads. All windows are still open at NOW_S. */
export function undecodable(): Array<[name: string, rule: string, tx: RawTx]> {
  const open = { notAfter: NOW_S + 3600 };
  const good = kernelItems([open]);
  const [index, payload] = good as [string, string];
  const patch = (hex: string, wordAt: number, w: string): string => hex.slice(0, wordAt * 64) + w + hex.slice((wordAt + 1) * 64);
  const tx = writeOf(good);
  const entry = (tx.body as unknown as { entry: { type: string; data: string[] } }).entry;
  const withPayload = (p: string): RawTx => kernelTx([{ ...open, payload: p }]);
  return [
    ['the magic and nothing else', 'length', writeOf([MAGIC])],
    ['a magic word with trailing bytes set', 'magic', writeOf([MAGIC + '01' + index.slice(40), payload])],
    ['version 2', 'version', writeOf([patch(index, 1, word(2)), payload])],
    ['no legs', 'count', writeOf([patch(index, 2, word(0)), payload])],
    ['an index cut short', 'length', writeOf([index.slice(0, -2), payload])],
    ['a trailing byte on the index', 'length', writeOf([index + '00', payload])],
    ['17 legs', 'count', writeOf([patch(index, 2, word(17)), payload])],
    ['chain zero', 'chain_id_zero', kernelTx([{ ...open, chainId: 0 }])],
    ['kernel zero', 'kernel_zero', kernelTx([{ ...open, kernel: '0x' + '00'.repeat(20) }])],
    ['kernel word with high bits', 'kernel_high_bits', writeOf([patch(index, 4, '01' + '1a'.repeat(31)), payload])],
    ['kind 3', 'kind', kernelTx([{ ...open, kind: 3 }])],
    ['notAfter above 64 bits', 'not_after_u64', kernelTx([{ notBefore: 1n << 64n, notAfter: 1n << 64n }])],
    ['window inverted', 'window_order', kernelTx([{ ...open, notBefore: NOW_S + 3601 }])],
    ['window over 7 days', 'window_too_long', kernelTx([{ ...open, notBefore: NOW_S + 3600 - 604_801 }])],
    ['two legs for one kernel', 'duplicate_pair', kernelTx([{ ...open, chainId: 5 }, { ...open, chainId: 5 }])],
    ['CONTROL beside a payment', 'control_not_alone', kernelTx([{ ...open, kind: 2 }, open])],
    ['a missing payload', 'item_count', writeOf([index])],
    ['an extra item', 'item_count', writeOf([index, payload, '7b7d'])],
    ['another payload than the index names', 'payload_hash', writeOf([index, payPayload(RECIPIENT, 10n ** 18n)])],
    ['a payload that is not abi.encode(Call[])', 'payload', withPayload('deadbeef')],
    ['a payload with a trailing word', 'payload', withPayload(payPayload() + word(0))],
    ['a payload whose checkReturn is 2', 'payload', withPayload(patch(payPayload(), 7, word(2)))],
    ['a payload whose target has high bits', 'payload', withPayload(patch(payPayload(), 3, 'ff'.repeat(32)))],
    ['a CONTROL payload that is a payment', 'payload', kernelTx([{ ...open, kind: 2, payload: payPayload() }])],
    ['a CONTROL operation no kernel knows', 'control_op', kernelTx([{ ...open, kind: 2, payload: patch(controlPayload(), 3, word(4)) }])],
    ['an item that is not hex', 'item_hex', writeOf([index, 'zz'])],
    ['an index of odd hex length', 'item_hex', writeOf([index + '0', payload])],
    ['an item of exactly 64 bytes', 'item_64_bytes', writeOf([index, 'ab'.repeat(64)])],
    ['the index in second place', 'magic', writeOf(['7b7d', index, payload])],
    ['an entry that is not DoubleHash', 'entry_type', { header: tx.header, body: { type: 'writeData', entry: { ...entry, type: 'accumulate' } } }],
    ['a factom entry', 'entry_type', { header: tx.header, body: { type: 'writeData', entry: { type: 'factom', accountId: '00'.repeat(32), data: index } } }],
    ['writeDataTo', 'body_type', { header: tx.header, body: { type: 'writeDataTo', recipient: KERNEL_ACCOUNT, entry } }],
    ['a batch of transactions with the payment inside', 'body_type', { header: tx.header, body: { type: 'batch', transactions: [writeOf(['7b7d']), tx] } }],
    ['a scratch write', 'body_field', { header: tx.header, body: { ...tx.body, scratch: true } }],
    ['a principal outside the kernel URL grammar', 'principal', writeOf(good, 'acc://Fic-Harbor.acme/kernel')],
    ['a header that expires', 'header_field', writeOf(good, KERNEL_ACCOUNT, { expire: { atTime: '2027-02-01T00:00:00Z' } })],
    ['a header that holds the transaction', 'header_field', writeOf(good, KERNEL_ACCOUNT, { holdUntil: { minorBlock: 5 } })],
    ['a header with a further approver that is no address of Accumulate', 'approvers', writeOf(good, KERNEL_ACCOUNT, { authorities: ['fic-other.acme/book'] })],
    ['a header with 17 further approvers', 'approvers', writeOf(good, KERNEL_ACCOUNT, { authorities: Array(17).fill('acc://fic-other.acme/book') })],
  ];
}
