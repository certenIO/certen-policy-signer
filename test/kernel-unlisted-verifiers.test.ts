/**
 * VR T-514. (1) Of a verifier that the release list does not name nobody here knows whether it is what keeps the account alive. With the list of before the update, a change that takes the pair of
 * version 5 away and leaves version 4 alone was approved, and from the update on the account would be locked for good. (2) The list and the one that follows it stand in one setting and
 * change over by the clock. T-552: an account that has no room for the pair may take one such verifier away. T-546: what the account has is known or the change is refused, a change that the next
 * list allows waits for it when it begins within minutes, and a member of the list that nobody reads refuses the boot. FICTIONAL.
 */
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import type { Rpc } from '../src/binding/evm-execution.js';
import { keccak256 } from '../src/core/calldata-keccak.js';
import { loadKernelReleaseList } from '../src/config.js';
import { unlisted } from '../src/binding/kernel-update.js';
import { KernelControlCheck, readKernelReleaseList } from '../src/kernel-control.js';
import { decide } from './support/decision-rig.js';
import { NOW_S, kernelTx, word } from './support/kernel-entry.js';

const CHAIN = 84532, FROM = 1_798_826_400, a = (b: string): string => '0x' + b.repeat(20), h = (b: string): string => '0x' + b.repeat(32);
const at: Record<string, string> = { A4: a('a4'), B4: a('b4'), A9: a('a9'), C9: a('c9'), V1: a('f1'), X: a('99'), Y: a('98'), D9: a('d9') };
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
  it('when no node says what the account has, no verifier goes, also one of the list: nobody could say what stays (T-546)', async () => {
    const r = await vote(BEFORE, null, [], ['A4']);
    expect(r).toMatchObject(UNKNOWN);
    expect(r.reason).toMatch(/no node for chain 84532 that says which verifiers the account has \(relay\.evm\)/);
    expect(await vote(BEFORE, null, ['B4'], [])).toMatchObject(YES);                                     // nothing goes
    expect(await vote(BEFORE, null, ['B4'], ['A4'])).toMatchObject(YES);                                 // the one that works is the one that comes
  });
  it('nor one that reads another partition than all that stays, when the list does not say where the account is', async () => {
    const { routing: _r, ...bare } = listOf('without routing', [name('A4'), name('B4'), name('D9', { partition: 'BVN2' })]);
    const r = await vote(bare, ['A4', 'D9'], [], ['A4']);
    expect(r).toMatchObject(UNKNOWN);
    expect(r.reason).toContain(at['A4']); expect(r.reason).toMatch(/no routing table.*\(routing\)/);
    expect(await vote(bare, ['A4', 'B4', 'D9'], [], ['A4'])).toMatchObject(YES);
    expect(await vote({ ...bare, routing }, ['A4', 'D9'], [], ['D9'])).toMatchObject(YES);
  });
});

describe('an account that has no room for the pair of the list (T-552)', () => {
  const WITH_D9 = listOf('testnet-next', [...pair, name('A4'), name('B4'), V1, name('D9', { partition: 'BVN2' })], { nobodySigns: [at['V1']] });
  it('may take one away that the list does not name, in a change of its own, and the log says which', async () => {
    for (const [has, gone] of [[['A4', 'X', 'Y'], 'X'], [['A4', 'X', 'Y'], 'Y'], [['A4', 'B4', 'X', 'Y'], 'X']] as [string[], string][]) {
      const r = await vote(NEXT, has, [], [gone]);
      expect(r, `${has} -${gone}`).toMatchObject(YES);
      expect(r.log).toMatch(new RegExp(`takes ${at[gone]} away, and the release list does not name it.*room for four`));
    }
  });
  it.each<[string, object, string[], string[], string[]]>([
    ['with the list of before, which names no pair', BEFORE, ['A4', 'X', 'Y'], [], ['X']], ['when there is room', NEXT, ['A4', 'X'], [], ['X']], ['two at once', NEXT, ['A4', 'X', 'Y'], [], ['X', 'Y']],
    ['the only one, beside one for which nobody signs', NEXT, ['A4', 'V1', 'X'], [], ['X']], ['the only one, beside one of another partition', WITH_D9, ['A4', 'D9', 'X'], [], ['X']],
    ['the only one, beside another of version 4', NEXT, ['A4', 'B4', 'V1', 'X'], [], ['X']], ['when what stays reads another partition', WITH_D9, ['D9', 'X', 'Y'], [], ['X']],
    ['when another comes in its place', NEXT, ['A4', 'X', 'Y'], ['B4'], ['X']], ['when nobody signs for what stays', NEXT, ['V1', 'X', 'Y'], [], ['X']],
    ['when a half of the pair has nobody who signs', { ...NEXT, chains: { [CHAIN]: { verifiers: NEXT.chains[CHAIN]!.verifiers, nobodySigns: [at['V1'], at['C9']] } } }, ['A4', 'X', 'Y'], [], ['X']],
  ])('and not %s', async (_n, list, has, add, gone) => {
    expect((await vote(list, has, add, gone)).votes).toBe(0);
  });
});

/** The rule itself (binding/kernel-update.ts): in a vote the rule about the update to come can answer first, and would hide it. */
describe('the rule says `room` only where nothing else is left', () => {
  const says = (o: { has?: string[] | null; add?: string[]; gone?: string[]; partition?: string | null; moving?: string; chain?: object }): string => unlisted({ chain: (o.chain ?? NEXT.chains[CHAIN]) as never,
    partition: o.partition === undefined ? 'BVN1' : o.partition, movingTo: o.moving ?? null, current: o.has === undefined ? ['A4', 'X', 'Y'].map((n) => at[n]!) : o.has?.map((n) => at[n]!) ?? null,
    ops: [...(o.add ?? []).map((n) => ({ add: true, address: at[n]! })), ...(o.gone ?? ['X']).map((n) => ({ add: false, address: at[n]! }))] }).verdict;
  it('the account is full, one goes, none comes, and one that works stays', () => {
    expect([says({}), says({ partition: 'bvn1' }), says({ partition: 'BVN2', moving: 'BVN1' }), says({ has: ['A4', 'A9', 'X', 'Y'] })]).toEqual(['room', 'room', 'room', 'room']);
  });
  it.each<[string, Parameters<typeof says>[0]]>([
    ['another comes', { add: ['B4'] }], ['nobody signs for what stays', { has: ['V1', 'X', 'Y'] }], ['nobody knows where the account is', { partition: null }], ['the pair is one of another partition', { partition: 'BVN2' }],
    ['the only one that the list does not name goes', { has: ['A4', 'V1', 'X'] }], ['what stays reads another partition', { has: ['D9', 'X', 'Y'], chain: { verifiers: [...pair, name('A4'), name('D9', { partition: 'BVN2' })] } }],
    ['nobody knows what it has', { has: null }], ['two go', { gone: ['X', 'Y'] }], ['there is room', { has: ['A4', 'X'] }],
  ])('not when %s', (_n, o) => expect(says(o)).toBe('goes'));
});

describe('two that the list does not name can be the pair of the account', () => {
  const WITH_D9 = listOf('testnet-next', [...pair, name('A4'), name('B4'), V1, name('D9', { partition: 'BVN2' })], { nobodySigns: [at['V1']] });
  it.each(['V1', 'D9', 'B4'])('so they do not both go, one after the other, with %s beside them; what goes then is that one, and it leaves the room', async (other) => {
    expect(await vote(WITH_D9, ['A4', other, 'X', 'Y'], [], ['X'])).toMatchObject(YES);
    const r = await vote(WITH_D9, ['A4', other, 'Y'], [], ['Y']);
    expect(r).toMatchObject(UNKNOWN);
    expect(r.reason).toMatch(/take away one that the list names/);
    expect(await vote(WITH_D9, ['A4', other, 'Y'], [], [other])).toMatchObject(YES);
    expect(await vote(WITH_D9, ['A4', 'Y'], ['A9', 'C9'], [])).toMatchObject(YES);
  });
});

describe('minutes before the next list begins (T-546)', () => {
  it('a change that the next list allows waits for it: the clock of whoever approved it can be ahead', async () => {
    for (const [has, add, gone] of [[['A4'], ['A9', 'C9'], []], [['A4', 'A9', 'C9'], [], ['A4']], [null, ['A9', 'C9'], []]] as [string[] | null, string[], string[]][]) {
      for (const s of [FROM - 600, FROM - 1]) {
        const r = await vote(BOTH, has, add, gone, s);
        expect(r.said, `${has} +${add} -${gone}`).toMatch(/^kernel_release_list_changes: .*2027-01-01T18:00:00Z/);
        expect(r.votes).toBe(0);
      }
      expect(await vote(BOTH, has, add, gone, FROM)).toMatchObject(YES);
    }
  });
  it('also one that hangs on what the account has, which the list of now had no reason to ask for: that is judged when the next one goes by', async () => {
    expect((await vote(BOTH, ['A4', 'B4', 'X'], ['A9'], [], FROM - 1)).said).toMatch(/^kernel_release_list_changes/);
    expect(await vote(BOTH, ['A4', 'B4', 'X'], ['A9'], [], FROM)).toMatchObject({ said: 'kernel_update_coming', votes: 0 });
  });
  it('one that neither list allows is refused at once, one that this list allows is not held up, and longer before nothing waits', async () => {
    expect(await vote(BOTH, ['A4'], ['X'], [])).toMatchObject({ said: 'kernel_verifier_not_released', votes: 0 });
    expect(await vote(BOTH, ['A4', 'A9', 'C9'], [], ['A9', 'C9'])).toMatchObject(UNKNOWN);
    expect(await vote(BOTH, ['A4', 'B4'], [], ['A4'])).toMatchObject(YES);
    expect(await vote(BOTH, ['A4'], ['A9', 'C9'], [], FROM - 601)).toMatchObject({ said: 'kernel_verifier_not_released', votes: 0 });
  });
});

describe('both lists in one setting', () => {
  it('change over in the second of validFrom, with no restart', async () => {
    const kernelNow = { at: FROM - 3600 };
    const control = new KernelControlCheck({ list: readKernelReleaseList(BOTH), now: () => kernelNow.at * 1000, rpcs: new Map([[BigInt(CHAIN), node(['A4'])]]) });
    const ask = async () => { const r = await decide(change(['A9', 'C9'], []), { kernelControl: control }); return r.out.lastError ?? r.out.status; };
    expect(await ask()).toBe('kernel_verifier_not_released');
    kernelNow.at = FROM - 1;
    expect(await ask()).toMatch(/^kernel_release_list_changes/);
    kernelNow.at = FROM;
    expect(await ask()).toBe('signed');
    expect(await vote(BOTH, ['A4', 'A9', 'C9'], [], ['A4'], FROM - 3600)).toMatchObject(UNKNOWN);
    expect(await vote(BOTH, ['A4', 'A9', 'C9'], [], ['A4'], FROM)).toMatchObject(YES);
  });
  it('at no moment is the pair taken away', async () => {
    expect(await vote(BOTH, ['A4', 'A9', 'C9'], [], ['A9', 'C9'], FROM - 1)).toMatchObject(UNKNOWN);
    expect(await vote(BOTH, ['A4', 'A9', 'C9'], [], ['A9', 'C9'], FROM)).toMatchObject({ said: 'kernel_update_coming', votes: 0 });
  });
  it('every refusal names the list that was asked, and the one that follows: a console with another list answers otherwise', async () => {
    const [early, late] = [await vote(BOTH, ['A4'], ['A9', 'C9'], [], FROM - 3600), await vote(BOTH, ['A4'], ['X'], [], FROM)];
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
    ['a list that follows under a name that nobody reads', { ...BEFORE, Later: BOTH.later }, /"Later"/], ['such a member in one that follows', later({ list: { ...NEXT, Later: [] }, sha256: sum({ ...NEXT, Later: [] }) }), /later, 0: .*"Later"/],
    ['such a member of a chain', listOf('misspelt', [name('A4')], { nobodysigns: [] }), /chain 84532: .*"nobodysigns"/],
    ['two of one time', { ...BEFORE, later: [...BOTH.later, ...BOTH.later] }, /later, 1: its validFrom is not after/],
  ])('refuses the boot, and not on the day: %s', (_n, list, why) => {
    expect(() => readKernelReleaseList(list)).toThrow(why);
    expect(() => loadKernelReleaseList({ kernel: { release_list: list as Record<string, unknown> } }, '.')).toThrow(/kernel\.release_list/);
  });
});
