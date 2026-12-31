/**
 * VR T-426: whoever an added verifier or helper obeys can move everything the account holds. The console and the SDK hold it to the release list, and so does this signer, under any policy:
 * a seat whose own engine does not look at `unknownTargets` would give the account away. FICTIONAL.
 */
import { describe, expect, it } from 'vitest';
import type { Rpc } from '../src/binding/evm-execution.js';
import { keccak256 } from '../src/core/calldata-keccak.js';
import { KernelControlCheck, readKernelReleaseList } from '../src/kernel-control.js';
import { encodeKernelMidnightPayload, midnightKernelWord, midnightRecordId } from './support/console/kernel/kernel/sdk/kernel/midnight.js';
import { decide } from './support/decision-rig.js';
import { NOW_S, kernelTx, word } from './support/kernel-entry.js';

const h = (b: string): `0x${string}` => `0x${b.repeat(32)}`, a = (b: string): string => '0x' + b.repeat(20);
const CHAIN = 84532, MIDNIGHT = 6436001n, KERNEL_MN = h('b7');
const [A, HELPER, CODE] = [a('c2'), a('e7'), h('d2')];
const record = { keys: Array.from({ length: 8 }, () => ({ x: 0n, y: 1n })), powers: [3, 0, 0, 0, 0, 0, 0, 0], threshold: 2 };
const ID = midnightRecordId(MIDNIGHT, record);
const list = (more: object = {}, attestors: string = ID) => ({ kernelCreationHash: h('aa'), chains: {
  [CHAIN]: { verifiers: [{ address: A.toUpperCase().replace('0X', '0x'), codeHash: CODE, name: 'A' }], helpers: [{ address: HELPER, codeHash: CODE, name: 'H' }], ...more },
  [String(MIDNIGHT)]: { verifiers: [{ address: attestors, codeHash: h('00'), name: 'attestors' }] } } });
const evm = (...ops: [number, string, string][]) => kernelTx([{ chainId: CHAIN, kind: 2, epoch: '00'.repeat(32), notAfter: NOW_S + 3600,
  payload: word(0x40) + '01'.repeat(32) + word(ops.length) + ops.map(([k, x, c]) => word(k) + x.slice(2).padStart(64, '0') + c.slice(2)).join('') }]);
const midnight = (ops: object) => kernelTx([{ chainId: Number(MIDNIGHT), kernel: midnightKernelWord(KERNEL_MN), kind: 2, notAfter: NOW_S + 3600,
  payload: Buffer.from(encodeKernelMidnightPayload({ address: KERNEL_MN, kind: 2, salt: h('5a'), ...ops } as never, MIDNIGHT)).toString('hex') }]);
const EPOCH = '0x' + Buffer.from(keccak256(Buffer.from('epoch()'))).toString('hex').slice(0, 8);
/** `has`: what a node says that the account has. Without one nobody knows it, and then no verifier is taken away (T-546). */
const node = (has: string[]): Rpc => async (method, params) => (method === 'eth_chainId' ? '0x' + CHAIN.toString(16)
  : (params as [{ data: string }])[0].data === EPOCH ? h('00') : '0x' + [0, 1, 2, 3].map((i) => (has[i] ?? '0x').slice(2).padStart(64, '0')).join('') + '00'.repeat(128));
const vote = async (tx: unknown, l: object = list(), decision?: 'deny', has?: string[]) => {
  const r = await decide(tx as never, { kernelControl: new KernelControlCheck({ list: readKernelReleaseList(l), ...(has ? { rpcs: new Map([[BigInt(CHAIN), node(has)]]) } : {}) }), ...(decision ? { decision, options: { submitRejectVote: true } } : {}) });
  return { said: r.out.lastError ?? r.out.status, votes: r.acc.submissions.length, reason: (await r.store.getReceipt(r.txHash))?.reason };
};
const no = (said: string) => ({ said, votes: 0 }), yes = { said: 'signed', votes: 1 };

describe('only what is released gets power over an account', () => {
  it('a verifier: on the list with this code, and nothing else, also behind one that is on it', async () => {
    expect(await vote(evm([1, A, CODE]))).toMatchObject(yes);
    expect(await vote(evm([1, a('99'), CODE]))).toMatchObject(no('kernel_verifier_not_released'));
    expect(await vote(evm([1, A, h('d3')]))).toMatchObject(no('kernel_verifier_not_released'));
    expect(await vote(evm([1, A, CODE], [1, a('99'), CODE]))).toMatchObject(no('kernel_verifier_not_released'));
    expect((await vote(evm([1, a('99'), CODE]))).reason).toMatch(new RegExp(`verifier ${a('99')} with code ${CODE} is not on this signer's list`));
  });
  it('a released helper is no released verifier, nor the other way round', async () => {
    expect(await vote(evm([1, HELPER, CODE]))).toMatchObject(no('kernel_verifier_not_released'));
    expect(await vote(evm([3, A, CODE]))).toMatchObject(no('kernel_helper_not_released'));
  });
  it('a helper: from the list, with this code; without a list, or one that names none, nobody', async () => {
    expect(await vote(evm([3, HELPER, CODE]))).toMatchObject(yes);
    expect(await vote(evm([3, HELPER, h('d3')]))).toMatchObject(no('kernel_helper_not_released'));
    expect(await vote(evm([3, HELPER, CODE]), list({ helpers: undefined }))).toMatchObject(no('kernel_helper_not_released'));
    expect(new KernelControlCheck().refusal(evm([3, HELPER, CODE]), {})?.lastError).toBe('kernel_release_list_missing');
  });
  it('taking power away needs no row, but a word: a strange verifier goes when the list says that it is no use to anybody (T-514), and the helper goes without a list', async () => {
    for (const has of [undefined, [A, a('99')]]) expect(await vote(evm([2, a('99'), h('00')]), list(), undefined, has)).toMatchObject(no('kernel_verifiers_unknown'));
    expect(await vote(evm([2, a('99'), h('00')]), list({ nobodySigns: [a('99')] }), undefined, [A, a('99')])).toMatchObject(yes);
    expect(new KernelControlCheck().refusal(evm([3, a('00'), h('00')]), {})).toBeUndefined();
  });
  it('T-431: nobody signs for the validators\' verifier unless the list says so, nor for one that the list calls dead: it is not added, also beside a good one, and it can go', async () => {
    const V = a('f1'), up = V.toUpperCase().replace('0X', '0x'), rows = [{ address: A, codeHash: CODE, name: 'A' }, { address: V, codeHash: CODE, name: 'V1' }];
    const old = (marks: object, name = 'V1') => list({ verifiers: [rows[0], { ...rows[1], name }], ...marks });
    for (const ops of [[[1, V, CODE]], [[1, A, CODE], [1, V, CODE]], [[1, V, CODE], [2, A, CODE]]] as [number, string, string][][]) expect(await vote(evm(...ops), old({}))).toMatchObject(no('kernel_verifier_nobody_signs'));
    expect((await vote(evm([1, V, CODE]), old({}))).reason).toMatch(new RegExp(`nobody signs for verifier V1 \\(${V}\\) any more`));
    expect(await vote(evm([1, V, CODE]), old({ somebodySigns: [up] }))).toMatchObject(yes);
    expect(await vote(evm([1, V, CODE]), old({ somebodySigns: [V], nobodySigns: [up] }))).toMatchObject(no('kernel_verifier_nobody_signs'));
    expect(await vote(evm([1, V, CODE]), old({}, 'B'))).toMatchObject(yes);
    expect(await vote(evm([1, V, CODE]), old({ nobodySigns: [up] }, 'B'))).toMatchObject(no('kernel_verifier_nobody_signs'));
    expect(await vote(evm([2, V, CODE]), old({}), undefined, [A, V])).toMatchObject(yes);
  });
  it('a record of attestors on Midnight: by its id', async () => {
    const change = midnight({ ops: [{ op: 'add', id: ID }, { op: 'remove', id: h('d1') }], added: record });
    expect(await vote(change)).toMatchObject(yes);
    expect(await vote(change, list({}, h('d1')))).toMatchObject(no('kernel_verifier_not_released'));
  });
  it('a reject is cast all the same', async () => expect((await vote(evm([1, a('99'), CODE]), list(), 'deny')).votes).toBe(1));
  it('a list whose rows say no code, or whose helpers are no list, does not boot', () => {
    expect(() => readKernelReleaseList(list({ verifiers: [{ address: A, name: 'A' }] }))).toThrow(/verifier 0: its codeHash is no hash/);
    for (const row of [{ address: HELPER, name: 'H' }, { address: HELPER, codeHash: CODE }, { address: HELPER, codeHash: CODE, name: 'H', codehash: CODE }])
      expect(() => readKernelReleaseList(list({ helpers: [row] }))).toThrow(/its helpers are no list/);
  });
});
