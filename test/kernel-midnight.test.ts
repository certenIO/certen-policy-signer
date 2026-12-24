/** The signer's own reader of a Midnight payload, held against the SDK's decoder (byte copy, test/support/console/PIN.json) on real and on changed payloads. */
import { describe, expect, it } from 'vitest';
import { kernelPaymentAmounts } from '../src/binding/kernel-amounts.js';
import { kernelDisplay } from '../src/binding/kernel-display.js';
import { readMidnightPayload } from '../src/binding/kernel-midnight.js';
import { decodeKernelMidnightPayload, encodeKernelMidnightPayload, midnightKernelWord, midnightRecordId, type KernelMidnightPayload } from './support/console/kernel/kernel/sdk/kernel/midnight.js';
import { decide } from './support/decision-rig.js';
import { NOW_S, kernelTx } from './support/kernel-entry.js';

const h = (b: string): `0x${string}` => `0x${b.repeat(32)}`;
const CHAIN = 6436001n;
const A = h('b7');
const kernel = midnightKernelWord(A);
const pay = (shielded: boolean, token = h('c2')): KernelMidnightPayload => ({ address: A, kind: 1, payment: { kind: shielded ? 'shielded' : 'unshielded', token, amount: 7n, recipient: h(shielded ? '00' : 'c1'), coinKey: h(shielded ? 'c3' : '00'), encKey: h(shielded ? 'c4' : '00') } });
const added = { keys: Array.from({ length: 8 }, () => ({ x: 0n, y: 1n })), powers: [3, 0, 0, 0, 0, 0, 0, 0], threshold: 2 };
const control = (withRecord: boolean): KernelMidnightPayload => ({ address: A, kind: 2, salt: h('5a'), ops: [...(withRecord ? [{ op: 'add' as const, id: midnightRecordId(CHAIN, added) }] : []), { op: 'remove', id: h('d1') }], ...(withRecord ? { added } : {}) });
const FORMS: Array<[string, KernelMidnightPayload]> = [['unshielded', pay(false)], ['shielded', pay(true)], ['a removal', control(false)], ['an exchange of records', control(true)]];
const hexOf = (p: KernelMidnightPayload): string => Buffer.from(encodeKernelMidnightPayload(p, CHAIN)).toString('hex');
const both = (hex: string, kind: 1 | 2): [boolean, boolean] => {
  let sdk = true;
  try { decodeKernelMidnightPayload(`0x${hex}`, { kind, kernel, chainId: CHAIN }); } catch { sdk = false; }
  return [typeof readMidnightPayload(hex, { chainId: CHAIN, kernel, kind: kind === 1 ? 'execute' : 'control' }) !== 'string', sdk];
};

describe('a Midnight payload', () => {
  it.each(FORMS)('%s: taken as the SDK takes it; every changed word gets the SDK\'s verdict', (_n, p) => {
    const hex = hexOf(p);
    expect(both(hex, p.kind)).toEqual([true, true]);
    expect(both(hex, p.kind === 1 ? 2 : 1)).toEqual([false, false]);
    let taken = 0;
    for (let i = 0; i < hex.length / 64; i++) {
      const old = hex.slice(i * 64, i * 64 + 64);
      for (const w of ['0'.repeat(64), '1'.padStart(64, '0'), '2'.padStart(64, '0'), '3'.padStart(64, '0'), '5'.padStart(64, '0'), 'f'.repeat(64), '1'.padEnd(64, '0'), '1'.padStart(32, '0').padEnd(64, '0'), old.slice(0, 63) + (parseInt(old[63]!, 16) ^ 1).toString(16), '1' + old.slice(1)]) {
        const [mine, sdk] = both(hex.slice(0, i * 64) + w + hex.slice(i * 64 + 64), p.kind);
        expect(mine, `word ${i} = ${w}`).toBe(sdk);
        if (mine) taken++;
      }
      expect(both(hex.slice(0, i * 64), p.kind)).toEqual([false, false]);
    }
    for (const x of [hex + '0'.repeat(64), hex + '00', hex.slice(0, -2)]) expect(both(x, p.kind)).toEqual([false, false]);
    expect(taken).toBeGreaterThan(0);
  });
});

const tx = (p: KernelMidnightPayload) => kernelTx([{ chainId: Number(CHAIN), kernel, kind: p.kind, notAfter: NOW_S + 3600, payload: hexOf(p) }]);
describe('a Midnight leg in the signer', () => {
  it('is approved when the decision says so, and its amount meets the ceiling', async () => {
    for (const [, p] of FORMS) expect((await decide(tx(p))).out.status).toBe('signed');
    expect(kernelPaymentAmounts(tx(pay(true)))).toMatchObject({ kind: 'priced', legs: [{ native: '0', tokens: [{ token: h('c2'), amount: '7' }] }], values: ['0', '7'] });
    expect(kernelPaymentAmounts(tx(pay(false, h('00'))))).toMatchObject({ kind: 'priced', legs: [{ native: '7', tokens: [] }], values: ['7'] });
    expect(kernelPaymentAmounts(tx(control(true)))).toMatchObject({ kind: 'priced', values: [] });
  });
  it('is shown whole', () => {
    const text = (p: KernelMidnightPayload) => JSON.stringify(kernelDisplay(tx(p)));
    for (const v of [A, h('c1'), h('c2'), '7 base units', 'unshielded', 'Midnight Preview']) expect(text(pay(false)), v).toContain(v);
    for (const v of [h('c2'), h('c3'), h('c4'), ', shielded']) expect(text(pay(true)), v).toContain(v);
    for (const v of ['CHANGES WHO CONTROLS', 'ADDS AN ATTESTOR RECORD', midnightRecordId(CHAIN, added), 'REMOVES AN ATTESTOR RECORD', h('d1'), '2 of 3', '3 vote(s), key x 0, y 1', h('5a')]) expect(text(control(true)), v).toContain(v);
  });
});
