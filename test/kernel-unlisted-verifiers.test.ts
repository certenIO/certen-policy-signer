/**
 * VR T-514. (1) Of a verifier that the release list does not name nobody here knows whether it is what keeps the account alive. With the list of before the update, a change that takes the pair of
 * version 5 away and leaves version 4 alone was approved, and from the update on the account would be locked for good. (2) The list and the one that follows it stand in one setting and
 * change over by the clock. FICTIONAL.
 */
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import type { Rpc } from '../src/binding/evm-execution.js';
import { keccak256 } from '../src/core/calldata-keccak.js';
import { loadKernelReleaseList } from '../src/config.js';
import { KernelControlCheck, readKernelReleaseList } from '../src/kernel-control.js';
import { decide } from './support/decision-rig.js';
import { NOW_S, kernelTx, word } from './support/kernel-entry.js';

const CHAIN = 84532, FROM = 1_798_826_400, a = (b: string): string => '0x' + b.repeat(20), h = (b: string): string => '0x' + b.repeat(32);
const at: Record<string, string> = { A4: a('a4'), B4: a('b4'), A9: a('a9'), C9: a('c9'), V1: a('f1'), X: a('99') };
const name = (n: string, more: object = {}) => ({ name: n, address: at[n]!, codeHash: h('cc'), partition: 'BVN1', ...more });
const pair = [name('A9', { role: 'payments', anchor: a('e9') }), name('C9', { role: 'control', anchor: a('e9') })];
const routing = { overrides: [{ account: 'acc://bvn-BVN1.acme', partition: 'BVN1' }], routes: [{ partition: 'BVN1' }] };
const listOf = (release: string, verifiers: object[], marks: object = {}) => ({ release, kernelCreationHash: h('aa'), chains: { [CHAIN]: { verifiers, ...marks } }, routing });
const V1 = { name: 'V1', address: at['V1']!, codeHash: h('cc') };
const BEFORE = listOf('testnet-before', [name('A4'), name('B4'), V1], { nobodySigns: [at['V1']] }), NEXT = listOf('testnet-next', [...pair, name('A4'), name('B4'), V1], { nobodySigns: [at['V1']] });
const sum = (l: object): string => createHash('sha256').update(JSON.stringify(l)).digest('hex');
const BOTH = { ...BEFORE, later: [{ validFrom: String(FROM), sha256: sum(NEXT), list: NEXT }] };

const change = (add: string[], remove: string[]) => {
  const ops = [...add.map((n) => [1, at[n]!, h('cc')] as const), ...remove.map((n) => [2, at[n]!, h('00')] as const)];
  return kernelTx([{ chainId: CHAIN, kind: 2, epoch: '00'.repeat(32), notAfter: NOW_S + 3600, payload: word(0x40) + '01'.repeat(32) + word(ops.length) + ops.map(([k, x, c]) => word(k) + x.slice(2).padStart(64, '0') + c.slice(2)).join('') }]);
};
const EPOCH = '0x' + Buffer.from(keccak256(Buffer.from('epoch()'))).toString('hex').slice(0, 8);
const node = (has: string[]): Rpc => async (method, params) => (method === 'eth_chainId' ? '0x' + CHAIN.toString(16)
  : (params as [{ data: string }])[0].data === EPOCH ? h('00') : '0x' + [0, 1, 2, 3].map((i) => (has[i] ? at[has[i]!]!.slice(2) : '').padStart(64, '0')).join('') + '00'.repeat(128));
/** The vote of this signer: which list it has, what the account has (null: no node says it), what is added and taken away, and when. */
async function vote(list: object, has: string[] | null, add: string[], remove: string[], atS = FROM - 1) {
  const kernelControl = new KernelControlCheck({ list: readKernelReleaseList(list), now: () => atS * 1000, ...(has === null ? {} : { rpcs: new Map([[BigInt(CHAIN), node(has)]]) }) });
  const r = await decide(change(add, remove), { kernelControl });
  const receipt = await r.store.getReceipt(r.txHash);
  return { said: r.out.lastError ?? r.out.status, votes: r.acc.submissions.length, reason: receipt?.reason ?? '', evidence: receipt?.policyEvidence as Record<string, unknown> | undefined, log: r.log.join('\n') };
}
const UNKNOWN = { said: 'kernel_verifiers_unknown', votes: 0 }, YES = { said: 'signed', votes: 1 };

describe('with only the list of before the update', () => {
  it('the pair of version 5 is not taken away from under the account, whole or by halves, whether or not a node says what it has', async () => {
    for (const has of [['A4', 'A9', 'C9'], null]) for (const gone of [['A9', 'C9'], ['A9'], ['C9']]) expect(await vote(BEFORE, has, [], gone), String([has, gone])).toMatchObject(UNKNOWN);
    expect(await vote(BEFORE, ['A9', 'C9'], ['A4'], ['A9', 'C9'])).toMatchObject(UNKNOWN); // in one change
    const r = await vote(BEFORE, ['A4', 'A9', 'C9'], [], ['A9', 'C9']);
    expect(r.reason).toContain(at['A9']); expect(r.reason).toContain(at['C9']);
    expect(r.reason).toMatch(/release list does not name them for chain 84532/);
  });
  it('and a verifier that the list does not name is not left alone', async () => {
    expect(await vote(BEFORE, ['A4', 'X'], [], ['A4'])).toMatchObject(UNKNOWN);
    expect(await vote(BEFORE, ['A4', 'A9', 'C9'], [], ['A4'])).toMatchObject(UNKNOWN);
    expect((await vote(BEFORE, ['A4', 'X'], [], ['A4'])).reason).toMatch(new RegExp(`has only ${at['X']}, and this signer's release list names none of them`));
  });
  it('nor one for which nobody signs, nor nothing at all', async () => {
    expect(await vote(BEFORE, ['A4', 'V1'], [], ['A4'])).toMatchObject(UNKNOWN);
    expect(await vote(BEFORE, ['A4'], [], ['A4'])).toMatchObject(UNKNOWN);
  });
  it('what the list knows stays as it was: one of version 4 for another, one of two, the dead one goes', async () => {
    for (const [has, add, gone] of [[['A4'], ['B4'], ['A4']], [['A4', 'B4'], [], ['A4']], [['A4', 'V1'], [], ['V1']], [['A4', 'X'], [], []]] as [string[], string[], string[]][]) expect(await vote(BEFORE, has, add, gone), String([has, add, gone])).toMatchObject(YES);
  });
  it('a stranger\'s goes with a word: when the list says that nobody signs for it, or once a whole pair of the list stays', async () => {
    expect(await vote(BEFORE, ['A4', 'X'], [], ['X'])).toMatchObject(UNKNOWN);
    expect(await vote(listOf('marked', [name('A4')], { nobodySigns: [at['X']] }), ['A4', 'X'], [], ['X'])).toMatchObject(YES);
    expect(await vote(NEXT, ['A9', 'C9', 'X'], [], ['X'])).toMatchObject(YES);
    expect(await vote(NEXT, ['A4', 'X'], [], ['X'])).toMatchObject(UNKNOWN);
  });
  it('when no node says what the account has, a verifier of the list goes, and the log says what was not checked', async () => {
    const r = await vote(BEFORE, null, [], ['A4']);
    expect(r).toMatchObject(YES);
    expect(r.log).toMatch(/not known what it has now \(relay\.evm\), so it was not checked whether one stays that the release list names/);
  });
});

describe('both lists in one setting', () => {
  it('change over in the second of validFrom, with no restart', async () => {
    const kernelNow = { at: FROM - 1 };
    const control = new KernelControlCheck({ list: readKernelReleaseList(BOTH), now: () => kernelNow.at * 1000, rpcs: new Map([[BigInt(CHAIN), node(['A4'])]]) });
    const ask = async () => { const r = await decide(change(['A9', 'C9'], []), { kernelControl: control }); return r.out.lastError ?? r.out.status; };
    expect(await ask()).toBe('kernel_verifier_not_released');
    kernelNow.at = FROM;
    expect(await ask()).toBe('signed');
    expect(await vote(BOTH, ['A4', 'A9', 'C9'], [], ['A4'], FROM - 1)).toMatchObject(UNKNOWN);
    expect(await vote(BOTH, ['A4', 'A9', 'C9'], [], ['A4'], FROM)).toMatchObject(YES);
  });
  it('at no moment is the pair taken away', async () => {
    expect(await vote(BOTH, ['A4', 'A9', 'C9'], [], ['A9', 'C9'], FROM - 1)).toMatchObject(UNKNOWN);
    expect(await vote(BOTH, ['A4', 'A9', 'C9'], [], ['A9', 'C9'], FROM)).toMatchObject({ said: 'kernel_update_coming', votes: 0 });
  });
  it('every refusal names the list that was asked, and the one that follows: a console with another list answers otherwise', async () => {
    const [early, late] = [await vote(BOTH, ['A4'], ['A9', 'C9'], []), await vote(BOTH, ['A4'], ['X'], [], FROM)];
    expect(early.reason).toContain(`testnet-before, sha256 ${sum(BEFORE).slice(0, 12)}; from 2027-01-01T18:00Z on testnet-next, sha256 ${sum(NEXT).slice(0, 12)}`);
    expect(early.reason).toMatch(/an approval console that answers otherwise has another one/);
    expect(early.evidence).toMatchObject({ releaseList: { release: 'testnet-before', sha256: sum(BEFORE) } });
    expect(late.reason).toContain(`testnet-next, sha256 ${sum(NEXT).slice(0, 12)} (`);
    expect(late.evidence).toMatchObject({ releaseList: { release: 'testnet-next', sha256: sum(NEXT) } });
  });
  const later = (over: object, i = 0) => ({ ...BEFORE, later: BOTH.later.map((x, k) => (k === i ? { ...x, ...over } : x)) });
  const other = listOf('other', [name('A4', { Role: 'payments' })]);
  it.each<[string, object, RegExp]>([
    ['a list that somebody changed', later({ list: listOf('testnet-next', [...pair]) }), /has the sha256 [0-9a-f]{64}, and not/], ['no sum', later({ sha256: undefined }), /sha256/],
    ['a time that is a number', later({ validFrom: FROM }), /validFrom/], ['a time in milliseconds', later({ validFrom: `${FROM}000` }), /validFrom/], ['a member nobody knows', later({ validfrom: '1' }), /"validfrom"/],
    ['a list that is none', later({ list: other, sha256: sum(other) }), /later, 0: .*"Role"/], ['a list with one that follows it', later({ list: BOTH, sha256: sum(BEFORE) }), /follow/], ['no list', { ...BEFORE, later: NEXT }, /later is no list/],
    ['two of one time', { ...BEFORE, later: [...BOTH.later, ...BOTH.later] }, /later, 1: its validFrom is not after/],
  ])('refuses the boot, and not on the day: %s', (_n, list, why) => {
    expect(() => readKernelReleaseList(list)).toThrow(why);
    expect(() => loadKernelReleaseList({ kernel: { release_list: list as Record<string, unknown> } }, '.')).toThrow(/kernel\.release_list/);
  });
});
