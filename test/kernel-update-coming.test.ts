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
import { forUpdate } from '../src/binding/kernel-update.js';
import { KernelControlCheck, buildKernelControl, readKernelReleaseList } from '../src/kernel-control.js';
import { loadKernelReleaseList } from '../src/config.js';
import { MemoryStore } from '../src/store/store.js';
import type { PolicyRequest } from '../src/types.js';
import { decide, wire } from './support/decision-rig.js';
import { kernelScreen } from './support/console/kernel/kernel/gate.js';
import { kernelReleaseFromEnv } from './support/console/kernel/kernel/release.js';
import { KERNEL_A, KERNEL_FIXTURES, NOW_S, kernelTx, word } from './support/kernel-entry.js';

const FILE = readFileSync(join(KERNEL_FIXTURES, 'update-coming.json'));
interface Row { address: string; codeHash: string; name: string; role?: string; anchor?: string; partition?: string }
interface Case { name: string; list: string; nobodySigns: string[]; partition: string | null; movingTo: string | null; has: string[] | null; add: string[]; remove: string[]; want: string }
const V = JSON.parse(FILE.toString('utf8')) as { chainId: number; stranger: string; lists: Record<string, Row[]>; cases: Case[] };
const row = (n: string): Row => V.lists['all']!.find((r) => r.name === n)!;
const at = (n: string): string => (n === 'stranger' ? V.stranger : row(n).address);
/** One partition of the network takes every account, so the table says where the account of the tests is. */
const routingTo = (p: string) => ({ overrides: [{ account: `acc://bvn-${p}.acme`, partition: p }], routes: [{ partition: p }] });
const listOf = (c: Pick<Case, 'list' | 'nobodySigns' | 'partition'>) => ({
  kernelCreationHash: '0x' + 'aa'.repeat(32), chains: { [V.chainId]: { verifiers: V.lists[c.list]!, ...(c.nobodySigns.length ? { nobodySigns: c.nobodySigns.map(at) } : {}) } },
  ...(c.partition ? { routing: routingTo(c.partition.toUpperCase()) } : {}),
});
const change = (c: Pick<Case, 'add' | 'remove'>, chainId = V.chainId) => {
  const ops = [...c.add.map((n) => [1, at(n), row(n).codeHash] as const), ...c.remove.map((n) => [2, at(n), '0x' + '00'.repeat(32)] as const)];
  return kernelTx([{ chainId, kind: 2, notAfter: NOW_S + 3600, payload: word(0x40) + '01'.repeat(32) + word(ops.length) + ops.map(([k, a, h]) => word(k) + a.slice(2).padStart(64, '0') + h.slice(2)).join('') }]);
};

let close: (() => void)[] = [];
afterEach(() => { for (const c of close) c(); close = []; });
/** A node with one kernel. `has` null: it does not answer. */
async function node(world: { has: string[] | null; chainId?: number; asked?: string[] }): Promise<string> {
  const server = http.createServer(async (req, res) => {
    let raw = '';
    for await (const c of req) raw += c;
    const q = JSON.parse(raw) as { id: number; method: string; params: [{ to: string; data: string }] };
    world.asked?.push(q.method);
    if (world.has === null) return void res.writeHead(400, { 'content-type': 'application/json' }).end('{}');
    const result = q.method === 'eth_chainId' ? '0x' + (world.chainId ?? V.chainId).toString(16)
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
  it('are the same bytes', () => expect(createHash('sha256').update(FILE).digest('hex')).toBe('030964bc9593a74667e415c4d4a8133575ebc1ad19defb3c33b41bdb341b8433'));
  it.each(V.cases)('$name: $want', (c) => {
    expect(forUpdate({
      chain: listOf(c).chains[V.chainId]!, partition: c.partition, movingTo: c.movingTo, current: c.has?.map(at) ?? null,
      ops: [...c.add.map((n) => ({ add: true, address: at(n) })), ...c.remove.map((n) => ({ add: false, address: at(n).toUpperCase().replace('0X', '0x') }))],
    })).toBe(c.want);
  });
  // The signer is not told that Accumulate is about to move an account.
  it.each(V.cases.filter((c) => c.movingTo === null))('the vote. $name: $want', async (c) => {
    const r = await decide(change(c), { kernelControl: check(listOf(c), c.has ? await node({ has: c.has }) : undefined) });
    const error = { kept: undefined, unprepared: undefined, lost: 'kernel_update_coming', unknown: 'kernel_update_coming_unknown' }[c.want];
    expect({ votes: r.acc.submissions.length, status: r.out.status, lastError: r.out.lastError }).toEqual(error ? { votes: 0, status: 'rejected', lastError: error } : { votes: 1, status: 'signed', lastError: undefined });
  });
});

describe('the console reads what the signer says of the account', () => {
  it.each(V.cases.filter((c) => c.movingTo === null && c.partition !== null))('$name: $want', async (c) => {
    const list = { ...listOf(c), routing: { overrides: ['BVN1', 'BVN2'].map((p) => ({ account: `acc://bvn-${p}.acme`, partition: p })), routes: [{ partition: c.partition!.toUpperCase() }] } };
    const { request } = await decide(change(c), { kernelControl: check(list, c.has ? await node({ has: c.has }) : undefined), decision: 'pending' });
    const screen = kernelScreen(wire(request), { registry: { schema: 'certen.tokenreg/v1', tokens: [] }, release: kernelReleaseFromEnv({ SEAT_KERNEL_RELEASE_LIST: JSON.stringify(list) }) }, NOW_S * 1000)!;
    // The console has more rules, and one of them can come first.
    if (c.want === 'kept' || c.want === 'unprepared') expect(screen.refusal?.code ?? 'ok').not.toMatch(/^update_coming/);
    else expect([c.want === 'lost' ? 'update_coming' : 'update_coming_unknown', 'control_pair_order']).toContain(screen.refusal?.code);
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
    expect(r.request.kernelNow).toEqual({ chainId: String(V.chainId), kernel: KERNEL_A, verifiers: BACK.has!.map(at) });
    const receipt = (await r.store.getReceipt(r.txHash))!;
    expect(receipt.reason).toMatch(/neither pay nor be changed/);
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

  it('a node of another chain, or an answer that is no list of verifiers, is an outage', async () => {
    for (const world of [{ has: ON.has, chainId: 1 }, { has: [] }]) {
      const r = await decide(change(ON), { kernelControl: check(listOf(ON), await node(world)) });
      expect([r.out.status, r.out.lastError?.split(':')[0]]).toEqual(['awaiting_policy', 'kernel_verifiers_unreadable']);
    }
  });

  it('the node is asked only where the answer decides something', async () => {
    const asked: string[] = [], url = await node({ has: ['OLD'], asked });
    await decide(change({ add: ['OLD2'], remove: ['OLD'] }), { kernelControl: check(listOf({ list: 'version 4 only', nobodySigns: [], partition: 'BVN1' }), url) });
    await decide(kernelTx([{ chainId: V.chainId, notAfter: NOW_S + 3600 }]), { kernelControl: check(listOf(BACK), url) });
    expect(asked).toEqual([]);
  });
});

it('the partition of an account is worked out by the console\'s own rules', () => {
  const lines = (f: string) => readFileSync(join(import.meta.dirname, f), 'utf8').replaceAll('\r\n', '\n').replaceAll('this console', 'this signer').split('\n').filter((l) => !l.startsWith(' * '));
  expect(lines('../src/binding/kernel-partition.ts')).toEqual(lines('support/console/kernel/kernel/partition.ts'));
});

describe('the list in the config', () => {
  const good = listOf(BACK) as unknown as Record<string, unknown>;
  const row0 = (over: object) => ({ ...good, chains: { [V.chainId]: { verifiers: [{ ...V.lists['all']![0]!, ...over }] } } });
  it.each<[string, unknown, RegExp]>([
    ['no object', [], /kernelCreationHash/], ['a misspelt role', row0({ Role: 'payments' }), /"Role"/], ['a role nobody knows', row0({ role: 'pay' }), /role/], ['a role and no partition', row0({ partition: undefined }), /partition/],
    ['a cut routing table', { ...good, routing: { routes: [{ length: 1, value: 0, partition: 'BVN1' }] } }, /routing/], ['nobodySigns that is no list', { ...good, chains: { 1: { verifiers: [], nobodySigns: 'V1' } } }, /nobodySigns/],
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
