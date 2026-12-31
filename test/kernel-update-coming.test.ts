/**
 * VR T-408: a change of control that goes back to verifiers of statement version 4 alone runs before Accumulate's update, and from the update on the account can neither pay nor
 * take it back. This signer gives it no approval, under any policy. The cases are one file for the SDK, the console and the signer. The nodes answer on 127.0.0.1. FICTIONAL.
 */
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import pino from 'pino';
import { afterEach, describe, expect, it } from 'vitest';
import { deadRow, forUpdate } from '../src/binding/kernel-update.js';
import { keccak256 } from '../src/core/calldata-keccak.js';
import { KernelControlCheck, buildKernelControl, readKernelReleaseList } from '../src/kernel-control.js';
import { loadKernelReleaseList } from '../src/config.js';
import { MemoryStore } from '../src/store/store.js';
import type { PolicyRequest } from '../src/types.js';
import { decide, wire } from './support/decision-rig.js';
import { kernelScreen } from './support/console/kernel/kernel/gate.js';
import { kernelReleaseFromEnv } from './support/console/kernel/kernel/release.js';
import { encodeKernelMidnightPayload, midnightKernelWord } from './support/console/kernel/kernel/sdk/kernel/midnight.js';
import { KERNEL_A, KERNEL_FIXTURES, NOW_S, kernelTx, word } from './support/kernel-entry.js';

const FILE = readFileSync(join(KERNEL_FIXTURES, 'update-coming.json'));
interface Row { address: string; codeHash: string; name: string; role?: string; anchor?: string; partition?: string }
interface Case { name: string; list: string | null; nobodySigns: string[]; somebodySigns: string[]; partition: string | null; movingTo: string | null; has: string[] | null; add: string[]; remove: string[]; want: string }
const V = JSON.parse(FILE.toString('utf8')) as { chainId: number; stranger: string; lists: Record<string, Row[]>; cases: Case[] };
const row = (n: string): Row => V.lists['all']!.find((r) => r.name === n)!;
const at = (n: string): string => (n === 'stranger' ? V.stranger : row(n).address);
/** One partition of the network takes every account, so the table says where the account of the tests is. */
const routingTo = (p: string) => ({ overrides: [{ account: `acc://bvn-${p}.acme`, partition: p }], routes: [{ partition: p }] });
const listOf = (c: Pick<Case, 'list' | 'partition'> & Partial<Case>) => ({
  kernelCreationHash: '0x' + 'aa'.repeat(32),
  chains: (c.list === null ? { 1: { verifiers: V.lists['all']! } } : { [V.chainId]: { verifiers: V.lists[c.list]!, ...(c.nobodySigns?.length ? { nobodySigns: c.nobodySigns.map(at) } : {}), ...(c.somebodySigns?.length ? { somebodySigns: c.somebodySigns.map(at) } : {}) } }) as Record<string, { verifiers: Row[] }>,
  ...(c.partition ? { routing: routingTo(c.partition.toUpperCase()) } : {}),
});
const change = (c: Pick<Case, 'add' | 'remove'>, epoch = E0) => {
  const ops = [...c.add.map((n) => [1, at(n), row(n).codeHash] as const), ...c.remove.map((n) => [2, at(n), '0x' + '00'.repeat(32)] as const)];
  return kernelTx([{ chainId: V.chainId, kind: 2, epoch, notAfter: NOW_S + 3600, payload: word(0x40) + '01'.repeat(32) + word(ops.length) + ops.map(([k, a, h]) => word(k) + a.slice(2).padStart(64, '0') + h.slice(2)).join('') }]);
};

const [E0, E1] = ['00'.repeat(32), '11'.repeat(32)] as [string, string];
let close: (() => void)[] = [];
afterEach(() => { for (const c of close) c(); close = []; });
const EPOCH = '0x' + Buffer.from(keccak256(Buffer.from('epoch()'))).toString('hex').slice(0, 8);
/** A node with one kernel. `has` null: it does not answer. */
async function node(world: { has: string[] | null; chainId?: number; epoch?: string; asked?: string[] }): Promise<string> {
  const server = http.createServer(async (req, res) => {
    let raw = '';
    for await (const c of req) raw += c;
    const q = JSON.parse(raw) as { id: number; method: string; params: [{ to: string; data: string }] };
    world.asked?.push(q.method);
    if (world.has === null) return void res.writeHead(400, { 'content-type': 'application/json' }).end('{}');
    const result = q.method === 'eth_chainId' ? '0x' + (world.chainId ?? V.chainId).toString(16)
      : q.params[0].data === EPOCH ? '0x' + (world.epoch ?? E0)
      : '0x' + [0, 1, 2, 3].map((i) => (world.has![i] ? at(world.has![i]!).slice(2) : '').padStart(64, '0')).join('') + '00'.repeat(128);
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ jsonrpc: '2.0', id: q.id, result }));
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  close.push(() => server.close());
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}
const check = (list: object | undefined, url?: string): KernelControlCheck =>
  buildKernelControl({ kernel: list ? { release_list: list as Record<string, unknown> } : {}, relay: { evm: url ? [{ chain_id: V.chainId, rpc_url: url }] : [], timeout_ms: 5_000 } }, pino({ level: 'silent' }));

describe('the cases of the SDK, the console and the signer', () => {
  it('are the same bytes', () => expect(createHash('sha256').update(FILE).digest('hex')).toBe('abe5aa22b0a1ef4f5b97bdd52b35e6d3c0310a4767a666c887b8bf136204eef0'));
  it.each(V.cases)('$name: $want', (c) => {
    expect(forUpdate({
      chain: listOf(c).chains[V.chainId] ?? null, partition: c.partition, movingTo: c.movingTo, current: c.has?.map(at) ?? null,
      ops: [...c.add.map((n) => ({ add: true, address: at(n) })), ...c.remove.map((n) => ({ add: false, address: at(n).toUpperCase().replace('0X', '0x') }))],
    })).toBe(c.want);
  });
  // The signer is not told that Accumulate is about to move an account.
  it.each(V.cases.filter((c) => c.movingTo === null))('the vote. $name: $want', async (c) => {
    const r = await decide(change(c), { kernelControl: check(listOf(c), c.has ? await node({ has: c.has }) : undefined) });
    // T-431: the cases ask what is left for the update; a verifier nobody signs for is refused whatever is left
    const dead = c.add.some((n) => c.nobodySigns.includes(n) || (/^V\d*$/.test(n) && !c.somebodySigns.includes(n)));
    // T-514: and whether the list names what is taken away
    const strange = c.want === 'elsewhere' && c.remove.some((n) => !V.lists[c.list!]!.some((x) => x.name === n));
    // T-546: and whether anybody knows what stays
    const blind = c.has === null && c.remove.length > 0 && c.add.length === 0;
    const error = { lost: 'kernel_update_coming', unknown: 'kernel_update_coming_unknown', unlisted: 'kernel_release_list_missing' }[c.want] ?? (dead ? 'kernel_verifier_nobody_signs' : strange || blind ? 'kernel_verifiers_unknown' : undefined);
    expect(r.log.some((l) => l.includes('names verifiers for the next rules of Accumulate only for another partition'))).toBe(c.want === 'elsewhere' && !dead && !strange);
    expect({ votes: r.acc.submissions.length, status: r.out.status, lastError: r.out.lastError }).toEqual(error ? { votes: 0, status: 'rejected', lastError: error } : { votes: 1, status: 'signed', lastError: undefined });
  });
});

describe('the console reads what the signer says of the account', () => {
  it.each(V.cases.filter((c) => c.movingTo === null && c.partition !== null))('$name: $want', async (c) => {
    const list = { ...listOf(c), routing: { overrides: ['BVN1', 'BVN2'].map((p) => ({ account: `acc://bvn-${p}.acme`, partition: p })), routes: [{ partition: c.partition!.toUpperCase() }] } };
    const { request } = await decide(change(c), { kernelControl: check(list, c.has ? await node({ has: c.has }) : undefined), decision: 'pending' });
    const screen = kernelScreen(wire(request), { registry: { schema: 'certen.tokenreg/v1', tokens: [] }, release: kernelReleaseFromEnv({ SEAT_KERNEL_RELEASE_LIST: JSON.stringify(list) }) }, NOW_S * 1000)!;
    // The console has more rules, and one of them can come first.
    if (['kept', 'unprepared', 'elsewhere'].includes(c.want)) expect(screen.refusal?.code ?? 'ok').not.toMatch(/^(update_coming|release_list)/);
    else expect([{ lost: 'update_coming', unknown: 'update_coming_unknown', unlisted: 'release_list_missing' }[c.want], 'control_pair_order', 'control_pair_incomplete', 'verifier_partition']).toContain(screen.refusal?.code);
  });
});

const BACK = V.cases[0]!, ON = V.cases.find((c) => c.name.startsWith('the older pair goes, the newer one stays'))!;
describe('a change that would lock the account', () => {
  it('without a list no change of verifiers is approved, by name; a payment is, and a no is always cast', async () => {
    const none = check(undefined);
    const r = await decide(change(ON), { kernelControl: none });
    expect([r.acc.submissions.length, r.out.lastError]).toEqual([0, 'kernel_release_list_missing']);
    expect((await r.store.getReceipt(r.txHash))!.reason).toMatch(/kernel\.release_list_file/);
    expect((await decide(kernelTx([{ notAfter: NOW_S + 3600 }]), { kernelControl: none })).out.status).toBe('signed');
    const no = await decide(change(BACK), { kernelControl: check(listOf(BACK), await node({ has: BACK.has })), decision: 'deny', options: { submitRejectVote: true } });
    expect(no.acc.submissions.length).toBe(1);
  });

  it('the policy engine is told what the account has now, and the receipt says why', async () => {
    const r = await decide(change(BACK), { kernelControl: check(listOf(BACK), await node({ has: BACK.has })) });
    expect(r.request.kernelNow).toEqual({ chainId: String(V.chainId), kernel: KERNEL_A, epoch: '0x' + E0, verifiers: BACK.has!.map(at) });
    const receipt = (await r.store.getReceipt(r.txHash))!;
    expect(receipt.reason).toMatch(/could not pay, or could never be changed again/);
    expect(receipt.policyEvidence).toMatchObject({ blockedBy: 'kernel_update_coming', verifiersNow: BACK.has!.map(at) });
  });

  it('a node that does not answer is no verdict: nothing is signed, it is asked again, and the question to people does not change', async () => {
    const world: { has: string[] | null } = { has: ON.has }, control = check(listOf(ON), await node(world)), store = new MemoryStore();
    const asked: PolicyRequest[] = [];
    let decision: 'pending' | 'approve' = 'pending';
    const policy = { decide: async (q: PolicyRequest) => { asked.push(structuredClone(q)); return { decision } as never; } };
    const r = await decide(change(ON), { kernelControl: control, store, policy });
    world.has = null; decision = 'approve';
    const out = await r.run();
    expect([out.status, out.lastError?.split(':')[0], r.acc.submissions.length]).toEqual(['awaiting_policy', 'kernel_verifiers_unreadable', 0]);
    expect(asked[1]!.kernelNow).toEqual(asked[0]!.kernelNow);
    world.has = ON.has;
    expect([(await r.run()).status, r.acc.submissions.length]).toEqual(['signed', 1]);
  }, 30_000);

  it('a change that was written for a later state of the account waits: judged now, two that are right alone would lock it together', async () => {
    const list = listOf({ list: 'all', partition: 'BVN1', somebodySigns: ['V1'] }), world: { has: string[]; epoch?: string } = { has: ['V1', 'OLD', 'A', 'C'] };
    const control = check(list, await node(world)), first = { add: [], remove: ['V1'] }, second = { add: [], remove: ['A', 'C'] };
    expect((await decide(change(first), { kernelControl: control })).out.status).toBe('signed');
    const r = await decide(change(second, E1), { kernelControl: control });
    expect([r.out.status, r.out.lastError?.split(':')[0], r.acc.submissions.length]).toEqual(['awaiting_policy', 'kernel_epoch_differs', 0]);
    expect(r.request.kernelNow!.epoch).toBe('0x' + E0);
    // The first has run: now the second is judged, on what it meets.
    world.has = ['OLD', 'A', 'C']; world.epoch = E1;
    const out = await r.run();
    expect([out.status, out.lastError, r.acc.submissions.length]).toEqual(['rejected', 'kernel_update_coming', 0]);
    // And a no does not wait for anything.
    const no = await decide(change(second, 'ee'.repeat(32)), { kernelControl: control, decision: 'deny', options: { submitRejectVote: true } });
    expect(no.acc.submissions.length).toBe(1);
  });

  it('a node that is there and does not answer holds back every yes to such a change, also one that adds a whole pair', async () => {
    const r = await decide(change({ add: ['A', 'C'], remove: [] }), { kernelControl: check(listOf(BACK), await node({ has: null })) });
    expect([r.out.status, r.out.lastError?.split(':')[0]]).toEqual(['awaiting_policy', 'kernel_verifiers_unreadable']);
  }, 30_000);

  it('Midnight: without a list, or with one that does not name the network, no change of attestors is approved; with it one is', async () => {
    const CHAIN = 6436001n, address = '0x' + 'a1'.repeat(32), id = '0x' + 'd1'.repeat(32);
    const p = { address, kind: 2 as const, salt: '0x' + '5a'.repeat(32), ops: [{ op: 'remove' as const, id }] };
    const tx = kernelTx([{ chainId: Number(CHAIN), kernel: midnightKernelWord(address), kind: 2, notAfter: NOW_S + 3600, payload: Buffer.from(encodeKernelMidnightPayload(p, CHAIN)).toString('hex') }]);
    const vote = async (list: object | undefined) => { const r = await decide(tx, { kernelControl: check(list) }); return r.out.lastError ?? r.out.status; };
    const named = { kernelCreationHash: '0x' + 'aa'.repeat(32), chains: { [String(CHAIN)]: { verifiers: [{ address: id, codeHash: '0x' + '00'.repeat(32), name: 'attestors' }] } } };
    expect([await vote(undefined), await vote(listOf(BACK)), await vote(named)]).toEqual(['kernel_release_list_missing', 'kernel_release_list_missing', 'signed']);
  });

  it('the refusal says what this signer is not told: that the account is about to be moved', async () => {
    const c = V.cases.find((x) => x.name === 'the pair of another partition is added')!;
    const r = await decide(change(c), { kernelControl: check(listOf(c), await node({ has: c.has })) });
    expect((await r.store.getReceipt(r.txHash))!.reason).toMatch(/BVN1.*about to move the account to another partition.*this signer is not told/);
  });

  it('an account that is changed while it is read is not judged on a mix of before and after', async () => {
    let n = 0;
    const world = { has: ON.has, get epoch() { return n++ === 0 ? E0 : E1; } };
    const r = await decide(change(ON), { kernelControl: check(listOf(ON), await node(world)) });
    expect([r.out.status, r.out.lastError]).toEqual(['awaiting_policy', expect.stringMatching(/^kernel_verifiers_unreadable.*was changed while it was read/)]);
  });

  it('a node of another chain, or an answer that is no list of verifiers, is an outage', async () => {
    for (const world of [{ has: ON.has, chainId: 1 }, { has: [] }]) {
      const r = await decide(change(ON), { kernelControl: check(listOf(ON), await node(world)) });
      expect([r.out.status, r.out.lastError?.split(':')[0]]).toEqual(['awaiting_policy', 'kernel_verifiers_unreadable']);
    }
  });

  it('the node is asked only where the answer decides something', async () => {
    const asked: string[] = [], url = await node({ has: ['OLD'], asked });
    const before = check(listOf({ list: 'version 4 only', nobodySigns: [], partition: 'BVN1' }), url);
    await decide(change({ add: ['OLD2'], remove: [] }), { kernelControl: before });
    await decide(kernelTx([{ chainId: V.chainId, notAfter: NOW_S + 3600 }]), { kernelControl: check(listOf(BACK), url) });
    expect(asked).toEqual([]);
    // T-514: what is taken away can be the last that works, whichever list this is
    await decide(change({ add: ['OLD2'], remove: ['OLD'] }), { kernelControl: before });
    expect(asked).toContain('eth_call');
  });
});

it('the partition of an account is worked out by the console\'s own rules', () => {
  const lines = (f: string) => readFileSync(join(import.meta.dirname, f), 'utf8').replaceAll('\r\n', '\n').replaceAll('this console', 'this signer').split('\n').filter((l) => !l.startsWith(' * '));
  expect(lines('../src/binding/kernel-partition.ts')).toEqual(lines('support/console/kernel/kernel/partition.ts'));
});

describe('the row of a verifier for which nobody signs, wherever it stands (T-448)', () => {
  const a = '0x' + 'e1'.repeat(20), of = (...names: string[]) => names.map((name) => ({ address: a, codeHash: '0x' + 'cc'.repeat(32), name }));
  it('of two rows with one address the one of the validators is seen, the first or the last', () => {
    for (const names of [['B', 'V1'], ['V1', 'B'], ['B', 'C', 'v']]) {
      expect(deadRow({ verifiers: of(...names) }, a.toUpperCase().replace('0X', '0x'))?.name, names.join()).toMatch(/^v/i);
      expect(deadRow({ verifiers: of(...names), somebodySigns: [a] }, a), names.join()).toBeUndefined();
      expect(deadRow({ verifiers: of(...names), somebodySigns: [a], nobodySigns: [a] }, a), names.join()).toBeDefined();
    }
    expect(deadRow({ verifiers: of('B', 'C') }, a)).toBeUndefined();
    expect(deadRow({ verifiers: of('B'), nobodySigns: [a] }, a)?.name).toBe('B');
  });
});

describe('the list in the config', () => {
  it('a name with a blank at an end, or a sign that nobody sees, refuses the boot: "V1 " is not the name of the validators\' verifier to a program (T-448)', () => {
    const list = (name: string, what = 'verifiers') => ({ kernelCreationHash: '0x' + 'aa'.repeat(32), chains: { 1: { verifiers: [], [what]: [{ address: '0x' + 'e1'.repeat(20), codeHash: '0x' + 'cc'.repeat(32), name }] } } });
    const [NBSP, ZERO_WIDTH] = [0xa0, 0x200b].map((c) => String.fromCodePoint(c));
    for (const what of ['verifiers', 'helpers']) {
      for (const name of ['V1 ', ' V1', 'V1\t', 'V1' + NBSP, 'V1' + ZERO_WIDTH, ' ']) expect(() => readKernelReleaseList(list(name, what)), JSON.stringify([what, name])).toThrow(/name/);
      for (const name of ['V1', 'Adapter v5 A', 'KernelAdapterV5 (BVN1)']) expect(() => readKernelReleaseList(list(name, what)), name).not.toThrow();
      // T-460: a sign that nobody sees, or a blank that is no space, anywhere
      for (const c of [0x09, 0x85, 0xa0, 0xad, 0x034f, 0x115f, 0x17b4, 0x180b, 0x200b, 0x2028, 0x202f, 0x2060, 0x2800, 0x3000, 0x3164, 0xfe0f, 0xfeff, 0xffa0, 0xfff9, 0xe0001, 0xe0100].map((c) => String.fromCodePoint(c))) {
        for (const name of ['V' + c + '1', 'V1' + c, c + 'V1']) expect(() => readKernelReleaseList(list(name, what)), escape(what + name)).toThrow(/name/);
      }
      for (const name of ['V 1', 'Pr' + String.fromCodePoint(0xfc) + 'fer (BVN1)']) expect(() => readKernelReleaseList(list(name, what)), name).not.toThrow();
    }
  });
  const good = listOf(BACK) as unknown as Record<string, unknown>;
  const row0 = (over: object) => ({ ...good, chains: { [V.chainId]: { verifiers: [{ ...V.lists['all']![0]!, ...over }] } } });
  it.each<[string, unknown, RegExp]>([
    ['no object', [], /kernelCreationHash/], ['a misspelt role', row0({ Role: 'payments' }), /"Role"/], ['a role nobody knows', row0({ role: 'pay' }), /role/], ['a role and no partition', row0({ partition: undefined }), /partition/], ['a role and no anchor', row0({ anchor: undefined }), /anchor/],
    ['a cut routing table', { ...good, routing: { routes: [{ length: 1, value: 0, partition: 'BVN1' }] } }, /routing/], ['nobodySigns that is no list', { ...good, chains: { 1: { verifiers: [], nobodySigns: 'V1' } } }, /nobodySigns/], ['somebodySigns that is no list of addresses', { ...good, chains: { 1: { verifiers: [], somebodySigns: ['V1'] } } }, /somebodySigns/],
  ])('refuses the boot: %s', (_n, list, why) => {
    expect(() => readKernelReleaseList(list)).toThrow(why);
    expect(() => loadKernelReleaseList({ kernel: { release_list: list as Record<string, unknown> } }, '.')).toThrow(/kernel\.release_list/);
  });
  it('is read from the file beside the config; one that is not there, and two lists, refuse the boot', () => {
    const cfg: Parameters<typeof loadKernelReleaseList>[0] = { kernel: { release_list_file: 'nothing-here.json' } };
    expect(() => loadKernelReleaseList(cfg, KERNEL_FIXTURES)).toThrow(/cannot read nothing-here\.json/);
    expect(() => loadKernelReleaseList({ kernel: { release_list_file: 'x', release_list: {} } }, '.')).toThrow(/at most one/);
    expect(() => loadKernelReleaseList({ kernel: {} }, '.')).not.toThrow();
  });
});
