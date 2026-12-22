/**
 * VR C01-A9 (VC-081): the kernel entry reader against shared data it did not write. test/fixtures/kernel holds byte copies of certen-sdk d724405
 * packages/sdk/test/fixtures/kernel: the 45 DERIVATION_V1 vectors, Solidity's own abi.encode output, and the real Kermit transaction 0e9c1ab5.
 */
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { intentLegDeadlines } from '../src/binding/leg-deadline.js';
import { kernelPayloadProblem, readKernelIndex, readKernelIntent } from '../src/binding/kernel-entry.js';
import { K2, K2_NOT_AFTER, KERNEL_ACCOUNT, KERNEL_FIXTURES, NOW_S, controlPayload, k2Tx, kernelItems, kernelTx, payPayload, undecodable, word, writeOf } from './support/kernel-entry.js';

const text = (f: string): string => readFileSync(join(KERNEL_FIXTURES, f), 'utf8');
const VECTORS = (JSON.parse(text('derivation-vectors.json')) as { vectors: Array<{ name: string; ok: boolean; index: string }> }).vectors;
const NOT_AFTER = [...text('derivation-vectors.json').matchAll(/"notAfter": (\d+)/g)].map((m) => BigInt(m[1]!));
const ABI = (JSON.parse(text('abi-payloads.json')) as { cases: Array<{ name: string; encoded: string }> }).cases;

describe('the shared kernel fixtures', () => {
  it.each([
    ['abi-payloads.json', 'c0d4852a072e5c189410e8b2020de4ad99d6515abd19c6045c1ceca4f04645cd'],
    ['derivation-vectors.json', '2fabbdadaad2536bd4cf1e455e6f25b181305a086aac272789791e97c34cde56'],
    ['zklc-k2.json', '3bca2cc3a409eba1ed4568c81979e9f3d301da8d0c03df1758a5213544e75bfd'],
  ])('%s is the SDK copy, byte for byte', (f, sha) => {
    expect(createHash('sha256').update(text(f).replace(/\r\n/g, '\n')).digest('hex')).toBe(sha);
  });
  it('the test builder reproduces the real transaction\'s items, so the entries it makes are kernel entries', () => {
    const { inputs } = K2;
    const items = kernelItems(inputs.chainIds.map((chainId) => ({ chainId, kernel: inputs.kernel, notBefore: inputs.now, notAfter: K2_NOT_AFTER, payload: payPayload(inputs.target, inputs.value) })));
    expect(items).toEqual(K2.items.map((h) => h.replace(/^0x/, '').toLowerCase()));
  });
});

/** Which index rule a refused vector breaks (certen-sdk kernel-wire.test.ts RULE_OF); null: the index is well formed and the vector refuses for another reason. */
const RULE_OF: Record<string, string | null> = {
  'refuse-wrong-chain': null, 'refuse-wrong-kernel': null, 'refuse-too-few-item-hashes': null, 'refuse-too-many-item-hashes': null, 'refuse-no-item-hashes': null,
  'refuse-bad-magic': 'magic', 'refuse-version-2': 'version', 'refuse-version-0': 'version', 'refuse-count-zero': 'count',
  'refuse-count-says-2-one-record': 'length', 'refuse-trailing-byte': 'length', 'refuse-short-by-one': 'length', 'refuse-17-legs': 'count',
  'refuse-duplicate-pair': 'duplicate_pair', 'refuse-duplicate-pair-elsewhere': 'duplicate_pair', 'refuse-kind-0': 'kind', 'refuse-kind-3': 'kind',
  'refuse-kind-high-bits': 'kind', 'refuse-kernel-high-bits': 'kernel_high_bits', 'refuse-kernel-zero': 'kernel_zero', 'refuse-chain-zero': 'chain_id_zero',
  'refuse-window-over-7-days': 'window_too_long', 'refuse-notBefore-after-notAfter': 'window_order', 'refuse-notAfter-over-uint64': 'not_after_u64',
  'refuse-control-with-second-leg': 'control_not_alone', 'refuse-two-controls': 'control_not_alone', 'refuse-empty-index': 'length', 'refuse-header-only': 'length',
};

describe('readKernelIndex: the 45 shared vectors', () => {
  it('all 45 are here', () => { expect([VECTORS.length, NOT_AFTER.length, VECTORS.filter((v) => v.ok).length]).toEqual([45, 45, 17]); });
  for (const [i, v] of VECTORS.entries()) {
    it(v.name, () => {
      const r = readKernelIndex(v.index);
      const rule = v.ok ? null : RULE_OF[v.name];
      expect(rule).not.toBeUndefined();
      if (rule !== null) expect(r).toMatchObject({ ok: false, rule });
      else expect(r.ok).toBe(true);
      if (v.ok && r.ok) expect(r.legs.map((g) => g.notAfter)).toContain(NOT_AFTER[i]);
    });
  }
});

describe('kernelPayloadProblem: exactly the canonical abi.encode', () => {
  for (const c of ABI) {
    const kind = c.name.startsWith('control') ? 'control' : 'execute';
    const hex = c.encoded.slice(2);
    it(`${c.name}: accepted as ${kind}, refused as the other kind, one word longer or shorter, and with a stray byte`, () => {
      expect(kernelPayloadProblem(kind, hex)).toBeUndefined();
      expect(kernelPayloadProblem(kind === 'control' ? 'execute' : 'control', hex)).toBeDefined();
      expect(kernelPayloadProblem(kind, hex + word(0))).toBeDefined();
      expect(kernelPayloadProblem(kind, hex.slice(0, -64))).toBeDefined();
      expect(kernelPayloadProblem(kind, hex + '00')).toBe('not whole 32-byte words');
    });
  }
  it('refuses a moved call, dirty padding, a huge count or length, an op kind above a byte, an op address with high bits', () => {
    const at = (hex: string, i: number, w: string): string => hex.slice(0, i * 64) + w + hex.slice((i + 1) * 64);
    const two = ABI.find((c) => c.name === 'execute-two-calls')!.encoded.slice(2);
    const odd = ABI.find((c) => c.name === 'execute-33-byte-data')!.encoded.slice(2);
    const huge = 'ff'.repeat(32);
    for (const hex of [at(two, 2, word(0x60)), odd.slice(0, -2) + '01', at(payPayload(), 0, word(0x40)), at(payPayload(), 1, huge), at(payPayload(), 8, huge), at(payPayload(), 5, word(0xc0)), '', word(0x20)]) {
      expect(kernelPayloadProblem('execute', hex)).toBeDefined();
    }
    for (const hex of [at(controlPayload(), 0, word(0x20)), at(controlPayload(), 2, huge), at(controlPayload(), 3, word(256)), at(controlPayload(), 4, huge), '']) {
      expect(kernelPayloadProblem('control', hex)).toBeDefined();
    }
  });
});

describe('readKernelIntent', () => {
  for (const [name, rule, tx] of undecodable()) {
    it(`refuses ${name} by the rule it breaks (${rule})`, () => { expect(readKernelIntent(tx)).toMatchObject({ ok: false, rule }); });
  }
  it('reads the real Kermit transaction: four payments, one notAfter each; 0x and upper-case hex read the same', () => {
    expect(intentLegDeadlines(k2Tx())).toEqual({ ok: true, deadlines: [K2_NOT_AFTER, K2_NOT_AFTER, K2_NOT_AFTER, K2_NOT_AFTER] });
    expect(readKernelIntent(writeOf(K2.items.map((h) => '0x' + h.slice(2).toUpperCase()), K2.account))).toEqual(readKernelIntent(k2Tx()));
    const r = readKernelIntent(k2Tx());
    expect(r?.ok && r.legs.map((g) => [Number(g.chainId), g.kernel, g.kind])).toEqual(K2.inputs.chainIds.map((c) => [c, K2.inputs.kernel, 'execute']));
  });
  it('reads a CONTROL leg, and accepts the header fields and the WriteToState flag a kernel intent may carry', () => {
    expect(readKernelIntent(kernelTx([{ kind: 2, notAfter: NOW_S }]))).toMatchObject({ ok: true, legs: [{ kind: 'control', notAfter: BigInt(NOW_S) }] });
    const tx = writeOf(kernelItems([{ notAfter: NOW_S }]), KERNEL_ACCOUNT, { initiator: 'ab'.repeat(32), memo: 'any memo', metadata: 'abcd', authorities: [] });
    tx.body['writeToState'] = true;
    expect(readKernelIntent(tx)?.ok).toBe(true);
  });
  it('the magic in the header is not an entry; the header is the only place that is not searched', () => {
    const magic = kernelItems([{ notAfter: NOW_S }])[0]!;
    expect(readKernelIntent({ header: { principal: KERNEL_ACCOUNT, metadata: magic }, body: { type: 'writeData', entry: { type: 'doubleHash', data: ['00'] } } })).toBeUndefined();
    expect(readKernelIntent({ transaction: [kernelTx([{ notAfter: NOW_S }])] })).toMatchObject({ ok: false, rule: 'body_type' });
  });
  it('a payment nested 200,000 levels deep is found, not a stack overflow', () => {
    let v: unknown = kernelItems([{ notAfter: NOW_S }])[0];
    for (let i = 0; i < 200_000; i++) v = [v];
    expect(readKernelIntent({ header: {}, body: { type: 'writeData', entry: v } })).toMatchObject({ ok: false });
  });
  it.each(['acc://a.acme', 'acc://a.acme/', 'acc://a..acme/x', 'acc://a.acme/..', 'acc://a.acme/x//y', 'acc://a.acme/x?y', 'acc://u@a.acme/x', 'https://a.acme/x', `acc://a.acme/${'x'.repeat(250)}`, undefined])('refuses the principal %s', (principal) => {
    expect(readKernelIntent({ header: { principal }, body: kernelTx([{ notAfter: NOW_S }]).body })).toMatchObject({ ok: false, rule: 'principal' });
  });
  it.each(['acc://a.acme/x', 'acc://a-1.sub.acme/x/y.z~$&+=:@', 'acc://a.acme/.x'])('accepts the principal %s', (principal) => {
    expect(readKernelIntent({ header: { principal }, body: kernelTx([{ notAfter: NOW_S }]).body })?.ok).toBe(true);
  });
});
