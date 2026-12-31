/**
 * VR C11 WP2: a request made by this signer, read by the Console's own kernel reader. The Console's files are byte copies of the commit that is pinned there
 * (test/support/console/PIN.json): its reader, its view and the SDK decoder it pinned. Nothing of the signer's reader takes part in the Console's side.
 */
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { sumOf } from '../src/binding/kernel-release.js';
import { KernelControlCheck, readKernelReleaseList } from '../src/kernel-control.js';
import type { PolicyRequest } from '../src/types.js';
import { judgeKernelApproval, kernelScreen, type KernelContext } from './support/console/kernel/kernel/gate.js';
import { readKernelRequest } from './support/console/kernel/kernel/read.js';
import { kernelReleaseFromEnv } from './support/console/kernel/kernel/release.js';
import { decodeKernelIntent } from './support/console/kernel/kernel/sdk/kernel/build.js';
import { encodeKernelMidnightPayload, midnightKernelWord } from './support/console/kernel/kernel/sdk/kernel/midnight.js';
import { kernelOrderMetadata } from './support/console/kernel/kernel/sdk/kernel/order.js';
import { encodeKernelCalls, encodeKernelControl, encodeKernelIndex, kernelKeccak, type KernelOp } from './support/console/kernel/kernel/sdk/kernel/wire.js';
import { storable } from './support/console/kernel/review/storable.js';
import { decide, wire } from './support/decision-rig.js';
import { K2_NOT_AFTER, KERNEL_ACCOUNT, KERNEL_FIXTURES, NOW_S, k2Tx, kernelTx, undecodable, writeOf, type RawTx } from './support/kernel-entry.js';

const CONSOLE = join(import.meta.dirname, 'support', 'console');
const PIN = JSON.parse(readFileSync(join(CONSOLE, 'PIN.json'), 'utf8')) as Record<'main' | 'kernel' | 'types', { commit: string; files: Record<string, string> }>;
const hex = (b: Uint8Array): string => Buffer.from(b).toString('hex');
const h32 = (b: string): string => '0x' + b.repeat(32);
const a20 = (b: string): string => '0x' + b.repeat(20);

const ADDED: KernelOp = { kind: 1, addr: a20('41'), codeHash: h32('42') };
const REMOVED: KernelOp = { kind: 2, addr: a20('43'), codeHash: h32('44') };
const HELPER: KernelOp = { kind: 3, addr: a20('45'), codeHash: h32('46') };
const CTX: KernelContext = {
  registry: { schema: 'certen.tokenreg/v1', tokens: [] },
  release: { kernelCreationHash: h32('01'), chains: { '11155111': { verifiers: [{ address: ADDED.addr, codeHash: ADDED.codeHash, name: 'V' }], somebodySigns: [ADDED.addr], nobodySigns: [REMOVED.addr], helpers: [{ address: HELPER.addr, codeHash: HELPER.codeHash, name: 'H' }] } } },
};

interface Leg { chainId: bigint; kernel: string; kind: 1 | 2; payload: Uint8Array; notAfter?: bigint }
function tx(legs: Leg[], header: Record<string, unknown> = {}, body: Record<string, unknown> = {}): RawTx {
  const index = legs.map((l) => ({ chainId: l.chainId, kernel: l.kernel, kind: l.kind, payloadHash: kernelKeccak(l.payload), epoch: h32('e7'), notBefore: BigInt(NOW_S - 60), notAfter: l.notAfter ?? BigInt(NOW_S + 3600), afterTx: h32('af') }));
  const t = writeOf([hex(encodeKernelIndex(index as never)), ...legs.map((l) => hex(l.payload))], KERNEL_ACCOUNT, header);
  return { ...t, body: { ...t.body, ...body } };
}
const transfer = '0xa9059cbb' + '30'.repeat(20).padStart(64, '0') + (1_500_000n).toString(16).padStart(64, '0');
const PAY: Leg = { chainId: 11155111n, kernel: a20('10'), kind: 1, payload: encodeKernelCalls([{ target: a20('20'), value: 77n, data: transfer, minGas: 54_321n, checkReturn: true }, { target: a20('31'), value: 88n, data: '0x', minGas: 0n, checkReturn: false }]) };
const PAY2: Leg = { ...PAY, chainId: 84532n, kernel: a20('11'), notAfter: BigInt(NOW_S + 9000) };
const CONTROL: Leg = { chainId: 11155111n, kernel: a20('10'), kind: 2, payload: encodeKernelControl([ADDED, REMOVED, HELPER], h32('5a')) };
const MN = h32('b7');
const MIDNIGHT = (shielded: boolean): Leg => ({
  chainId: 6436001n, kernel: midnightKernelWord(MN), kind: 1,
  payload: encodeKernelMidnightPayload({ address: MN, kind: 1, payment: { kind: shielded ? 'shielded' : 'unshielded', token: h32('c2'), amount: 7n, recipient: h32(shielded ? '00' : 'c1'), coinKey: h32(shielded ? 'c3' : '00'), encKey: h32(shielded ? 'c4' : '00') } }, 6436001n),
});
const MEMO = { memo: 'CERTEN_KERNEL_V1 rent' };

const asked = async (t: RawTx, nowS = NOW_S): Promise<PolicyRequest> => wire((await decide(t, { decision: 'pending', nowS })).request);
/** every row of the view, as one text */
const shown = (r: PolicyRequest, nowS = NOW_S): string => JSON.stringify(kernelScreen(r, CTX, nowS * 1000)!.view);

describe('the Console\'s files are the Console\'s', () => {
  for (const t of ['main', 'kernel'] as const) it.each(Object.entries(PIN[t].files))(`${t}: %s`, (f, sha) => {
    expect(createHash('sha256').update(readFileSync(join(CONSOLE, t, f))).digest('hex')).toBe(sha);
  });
  // The other direction: the Console copies this signer's types (its src/contract/PIN.json). `types` is what that pin held at the commit above, so a change
  // of one of these files is red here until the Console has taken it (there: npm run sync:types) and the copy is pinned again.
  it.each(Object.entries(PIN.types.files))('the Console has %s as it is here', (f, sha) => {
    const own = readFileSync(join(import.meta.dirname, '..', f), 'utf8').replaceAll('\r\n', '\n');
    expect(createHash('sha256').update(own).digest('hex')).toBe(sha);
  });
  it('the types the Console reads a request by are among them', () => {
    expect(Object.keys(PIN.types.files)).toEqual(expect.arrayContaining(['src/types.ts', 'src/binding/leg-order.ts', 'src/binding/request.ts']));
  });
});

const FORMS: Array<[string, RawTx]> = [
  ['a payment, no header but the principal', tx([PAY])],
  ['a payment with a memo', tx([PAY], MEMO)],
  ['a memo that is not ASCII', tx([PAY], { memo: 'loyer é 漢 \n"' })],
  ['an initiator', tx([PAY], { initiator: 'a1'.repeat(32) })],
  ['metadata that is no order', tx([PAY], { metadata: 'abcd' })],
  ['two legs in order', tx([PAY, PAY2], { ...MEMO, initiator: 'a1'.repeat(32), metadata: kernelOrderMetadata('stop').replace(/^0x/, '') })],
  ['two legs, no order', tx([PAY, PAY2])],
  ['kept as state', tx([PAY], MEMO, { writeToState: true })],
  ['a change of control', tx([CONTROL], MEMO)],
  ['Midnight, unshielded', tx([MIDNIGHT(false)], MEMO)],
  ['Midnight, shielded', tx([MIDNIGHT(true)], MEMO)],
  ['further approvers, behind every other field', tx([PAY, PAY2], { ...MEMO, initiator: 'a1'.repeat(32), metadata: kernelOrderMetadata('stop').replace(/^0x/, ''), authorities: ['acc://fic-other.acme/book', `acc://${'b'.repeat(300)}.acme/book`] })],
];

describe('the Console reads what the signer sends', () => {
  it.each(FORMS)('%s: read, the hash computed again is txHash, nothing refuses it', async (_n, t) => {
    const r = await asked(t);
    const reading = readKernelRequest(r);
    expect(reading).toMatchObject({ state: 'read', txHash: r.txHash });
    const screen = kernelScreen(r, CTX, NOW_S * 1000)!;
    expect(screen.refusal).toBeNull();
    expect(judgeKernelApproval(r, screen.digest!, CTX, NOW_S * 1000)).toEqual({ ok: true });
    expect(shown(r)).toContain(r.txHash);
    // the lines of the signing device reach the Console whole, and its own copy of the summary hash agrees
    expect(screen.signerLines).toEqual({ pairs: r.display, summary: 'verified' });
    expect(kernelScreen({ ...r, display: r.display!.slice(0, -1) }, CTX, NOW_S * 1000)!.signerLines!.summary).toBe('summary_hash_mismatch');
  });
  it('the real Kermit transaction 0e9c1ab5', async () => {
    const r = await asked(k2Tx(), K2_NOT_AFTER - 60);
    expect(r.txHash.slice(0, 8)).toBe('0e9c1ab5');
    expect(readKernelRequest(r)).toMatchObject({ state: 'read', txHash: r.txHash });
  });
  it.each((JSON.parse(readFileSync(join(KERNEL_FIXTURES, 'abi-payloads.json'), 'utf8')) as { cases: Array<{ name: string; encoded: string }> }).cases.map((c) => [c.name, c.encoded] as const))('Solidity\'s own encoding: %s', async (name, encoded) => {
    const r = await asked(kernelTx([{ notAfter: NOW_S + 3600, kind: name.startsWith('control') ? 2 : 1, payload: encoded.replace(/^0x/, '') }]));
    expect(readKernelRequest(r)).toMatchObject({ state: 'read', txHash: r.txHash });
  });

  it('every field of a payment is on the screen', async () => {
    const text = shown(await asked(FORMS[5]![1]));
    for (const v of [
      KERNEL_ACCOUNT, 'a1'.repeat(32), 'CERTEN_KERNEL_V1 rent', kernelOrderMetadata('stop').replace(/^0x/, ''), 'EXECUTE (kind 1)', '11155111', '84532', a20('10'), a20('11'), h32('e7'), h32('af'),
      String(NOW_S - 60), String(NOW_S + 3600), String(NOW_S + 9000), kernelKeccak(PAY.payload), a20('20'), a20('31'), a20('30'), '1500000 base units', '(77 base units)', '(88 base units)',
      transfer, '54321', 'a call that answers false undoes this leg', 'a call that answers false counts as done',
    ]) expect(text, v).toContain(v);
  });
  it('the further approvers are named by both, the same ones in the same order (T-362)', async () => {
    const r = await asked(FORMS.at(-1)![1]);
    const named = ['acc://fic-other.acme/book', `acc://${'b'.repeat(300)}.acme/book`];
    expect(readKernelRequest(r)).toMatchObject({ approvers: named });
    for (const n of named) expect(shown(r)).toContain(n);
    const lines = r.display!.filter(([l]) => l.startsWith('Also has to be approved by'));
    expect(lines).toHaveLength(2);
    expect(lines[0]).toEqual(['Also has to be approved by (1 of 2)', named[0]]);
  });
  it('every field of a change of control is on the screen', async () => {
    const text = shown(await asked(FORMS[8]![1]));
    for (const v of ['CONTROL (kind 2)', 'ADDS A VERIFIER', 'REMOVES A VERIFIER', 'SETS THE HELPER', h32('5a'), ...[ADDED, REMOVED, HELPER].flatMap((o) => [o.addr, o.codeHash])]) expect(text, v).toContain(v);
  });
  it('every field of a Midnight payment is on the screen', async () => {
    for (const [i, vs] of [[9, ['c1', 'c2']], [10, ['c2', 'c3', 'c4']]] as const) {
      const text = shown(await asked(FORMS[i]![1]));
      for (const v of [MN, ...vs.map(h32)]) expect(text, v).toContain(v);
    }
  });
  it('no walkable value of the decoded intent differs between the node\'s transaction and the one sent', async () => {
    for (const [, t] of FORMS) {
      const r = await asked(t);
      const of = (x: RawTx) => decodeKernelIntent({ account: KERNEL_ACCOUNT, items: (x.body['entry'] as { data: string[] }).data, header: x.header as never, writeToState: x.body['writeToState'] === true });
      expect(of(r.transaction as unknown as RawTx)).toEqual(of(t));
    }
  });
});

describe('one changed byte on the way', () => {
  const change = (r: PolicyRequest, f: (t: { header: Record<string, string>; body: { entry: { data: string[] } } }) => void): PolicyRequest => { const c = structuredClone(r); f(c.transaction as never); return c; };
  it('of any item: refused', async () => {
    const r = await asked(FORMS[1]![1]);
    expect(readKernelRequest(r).state).toBe('read');
    const { data } = (r.transaction!.body as { entry: { data: string[] } }).entry;
    let n = 0;
    for (const [k, item] of data.entries()) for (let i = 0; i < item.length; i += 2) {
      const flipped = item.slice(0, i) + (parseInt(item.slice(i, i + 2), 16) ^ 1).toString(16).padStart(2, '0') + item.slice(i + 2);
      expect(readKernelRequest(change(r, (t) => { t.body.entry.data[k] = flipped; })).state, `item ${k} byte ${i / 2}`).toBe('unreadable');
      n++;
    }
    expect(n).toBe(data.join('').length / 2);
  });
  it('of the header, or of the write-to-state flag: refused', async () => {
    const r = await asked(FORMS[5]![1]);
    for (const k of ['principal', 'initiator', 'memo', 'metadata']) {
      const at = k === 'principal' ? 8 : 20;
      expect(readKernelRequest(change(r, (t) => { const v = t.header[k]!; t.header[k] = v.slice(0, at) + (v[at] === 'b' ? 'c' : 'b') + v.slice(at + 1); })), k).toMatchObject({ state: 'unreadable' });
      expect(readKernelRequest(change(r, (t) => { delete t.header[k]; })), `${k} gone`).toMatchObject({ state: 'unreadable' });
    }
    expect(readKernelRequest(change(r, (t) => { (t.body as Record<string, unknown>)['writeToState'] = true; }))).toMatchObject({ code: 'transaction_hash_mismatch' });
  });
});

describe('both refuse the same', () => {
  it('no undecodable intent the signer can ask about is read by the Console, and all but one have one rule name', async () => {
    let n = 0;
    const otherName: string[][] = [];
    for (const [name, rule, t] of undecodable()) {
      // four of them (one names a further approver without acc://, which the encoder writes before it) no node can hold under a hash of their own (VR C11 T-10), and one has an item of 64 bytes, a hash with two readings: the signer asks nothing about those
      const { request } = await decide(t, { decision: 'pending' }).catch(() => ({ request: undefined }));
      if (request === undefined) continue;
      const c = readKernelRequest(wire(request)) as { state: string; code: string; rule?: string };
      expect([c.state, c.code], name).toEqual(['unreadable', 'kernel_intent_undecodable']);
      if (c.rule !== rule) otherName.push([name, rule, String(c.rule)]);
      n++;
    }
    expect(n).toBe(undecodable().length - 5);
    // the one rule the two readers name differently: the signer looks for the magic before the size of item 0
    expect(otherName).toEqual([['the index in second place', 'magic', 'length']]);
  });
  it('a payment in another shape with the same hash: one name and one rule on both sides, and the signer asks nobody', async () => {
    const sha = (x: Uint8Array) => createHash('sha256').update(x).digest();
    const pay = tx([PAY], MEMO);
    const leaves = Buffer.concat((pay.body['entry'] as { data: string[] }).data.map((x) => sha(Buffer.from(x, 'hex'))));
    const real = await asked(pay);
    for (const [rule, entry] of [
      ['item_64_bytes', { type: 'doubleHash', data: [hex(leaves)] }],
      ['item_32_bytes', { type: 'accumulate', data: [hex(sha(leaves))] }],
    ] as const) {
      const twin: RawTx = { ...pay, body: { ...pay.body, entry } };
      const d = await decide(twin);
      expect([d.txHash, d.out.lastError, d.asked.length]).toEqual([real.txHash, 'transaction_body_not_canonical', 0]);
      expect(d.log.join('')).toContain(rule);
      const { memo: _memo, ...header } = { ...real.header } as Record<string, unknown>; // what a node that hides the payment would leave out of the hints
      expect(readKernelRequest({ ...real, header, transaction: twin } as unknown as PolicyRequest)).toMatchObject({ state: 'unreadable', about: 'data_write', code: 'transaction_body_not_canonical', rule });
    }
  });
  it('a shielded amount: the largest one coin holds is signed and read, one more is refused by both; an unshielded one has no such limit', async () => {
    const paying = (shielded: boolean, amount: bigint): RawTx => tx([{ ...MIDNIGHT(shielded), payload: encodeKernelMidnightPayload({ address: MN, kind: 1, payment: { kind: shielded ? 'shielded' : 'unshielded', token: h32('c2'), amount, recipient: h32(shielded ? '00' : 'c1'), coinKey: h32(shielded ? 'c3' : '00'), encKey: h32(shielded ? 'c4' : '00') } }, 6436001n) }], MEMO);
    const top = (1n << 64n) - 1n;
    for (const [shielded, amount] of [[true, top], [false, top + 1n]] as const) {
      const r = await decide(paying(shielded, amount));
      expect([r.out.status, readKernelRequest(wire(r.request)).state]).toEqual(['signed', 'read']);
    }
    const r = await decide(paying(true, top + 1n));
    // two names for one refusal: the signer has it as a rule of kernel_intent_undecodable, the Console as a code of its own
    expect([r.out.status, r.out.lastError]).toEqual(['rejected', 'kernel_intent_undecodable']);
    expect((await r.store.getReceipt(r.txHash))!.reason).toContain('payment_never_runs');
    expect(readKernelRequest(wire(r.request))).toMatchObject({ state: 'unreadable', code: 'kernel_payment_never_runs' });
  });
  it('one item that has the hash of a factom entry: one rule on both sides, and the signer asks nobody', async () => {
    const factom = '00' + '1c'.repeat(32) + '0004' + '0002aabb' + 'dd'.repeat(20);
    const item = createHash('sha512').update(Buffer.from(factom, 'hex')).digest('hex') + factom;
    const one = writeOf([item]);
    const t: RawTx = { ...one, body: { ...one.body, entry: { type: 'accumulate', data: [item] } } };
    const d = await decide(t);
    expect([d.out.lastError, d.asked.length]).toEqual(['transaction_body_not_canonical', 0]);
    expect(d.log.join('')).toContain('item_factom_entry');
    const plain = await asked(writeOf(['ab']));
    expect(readKernelRequest({ ...plain, txHash: d.txHash, transaction: t } as unknown as PolicyRequest)).toMatchObject({ state: 'unreadable', code: 'transaction_body_not_canonical', rule: 'item_factom_entry' });
  });
  it('a memo with a NUL: the one request here that the Console refuses and the signer would sign', async () => {
    const t = tx([PAY], { memo: 'rent\u0000' });
    const r = await decide(t);
    expect(r.out.status).toBe('signed');
    expect(readKernelRequest(storable(wire(r.request) as never))).toMatchObject({ state: 'unreadable', code: 'text_not_storable' }); // as its decision service keeps it
  });
  it('a data write that is no kernel intent: the Console hashes it to txHash too, and has nothing against it', async () => {
    for (const t of [
      writeOf(['ab', '', 'cd']), writeOf(['ab'.repeat(32)]), writeOf(['ab'.repeat(63)], KERNEL_ACCOUNT, { authorities: ['acc://fic-other.acme/book'], expire: { atTime: '2027-03-01T00:00:00Z' } }),
      { ...writeOf(['ab']), body: { type: 'writeData', entry: { type: 'accumulate', data: ['ab'.repeat(33)] } } },
      { ...writeOf(['ab']), body: { type: 'writeDataTo', recipient: KERNEL_ACCOUNT, entry: { type: 'factom', accountId: '1c'.repeat(32), extIds: ['aabb'], data: 'dd' } } },
    ]) expect(readKernelRequest(await asked(t)), JSON.stringify(t.body)).toEqual({ state: 'none' });
  });
  it('an unknown operation: the rule has one name', async () => {
    for (const kind of [0, 4, 255]) {
      const t = tx([{ ...CONTROL, payload: encodeKernelControl([{ ...HELPER, kind: kind as never }], h32('5a')) }], MEMO);
      const r = await decide(t);
      expect([r.out.status, r.out.lastError]).toEqual(['rejected', 'kernel_intent_undecodable']);
      expect(readKernelRequest(wire(r.request))).toMatchObject({ rule: 'control_op' });
      expect((await r.store.getReceipt(r.txHash))!.reason).toContain('control_op');
    }
  });
  it('a request whose transaction did not fit is refused by name on the Console when it is announced as a kernel intent', async () => {
    const r = await asked(tx([PAY], { memo: 'CERTEN_KERNEL_V1' + '\u0001'.repeat(9_000) }));
    expect(r.transactionNotSent?.reason).toBe('transaction_too_large');
    expect(readKernelRequest(r)).toMatchObject({ code: 'kernel_transaction_not_sent' });
  });
  it('Midnight: the Console reads it and the signer signs the approval; one changed word and both refuse', async () => {
    for (const i of [9, 10]) expect((await decide(FORMS[i]![1])).out.status).toBe('signed');
    const bad = structuredClone(MIDNIGHT(false));
    bad.payload[32 * 7 + 31] = 1; // a contract as the recipient
    const r = await decide(tx([bad], MEMO));
    expect([r.out.status, r.out.lastError]).toEqual(['rejected', 'kernel_intent_undecodable']);
    expect(readKernelRequest(await asked(tx([bad], MEMO))).state).toBe('unreadable');
  });
});

/** VR T-514: the Console and the signer go by the same list in the same second, and when they have two different ones, each names its own. The addresses are invented. */
describe('the release list and the one that follows it, in both', () => {
  const CHAIN = 84532, FROM = NOW_S + 600, KERNEL = a20('1a'), EPOCH = h32('00');
  const at: Record<string, string> = { A4: a20('a4'), B4: a20('b4'), A9: a20('a9'), C9: a20('c9'), X: a20('99'), Y: a20('98') };
  const row = (n: string, more: object = {}) => ({ name: n, address: at[n]!, codeHash: h32('cc'), partition: 'BVN1', ...more });
  const pair = [row('A9', { role: 'payments', anchor: a20('e9') }), row('C9', { role: 'control', anchor: a20('e9') })];
  const list = (release: string, verifiers: object[]) => ({ release, kernelCreationHash: h32('aa'), chains: { [CHAIN]: { verifiers } }, routing: { overrides: [{ account: 'acc://bvn-BVN1.acme', partition: 'BVN1' }], routes: [{ partition: 'BVN1' }] } });
  const OLD = list('testnet-before', [row('A4'), row('B4')]), NEW = list('testnet-next', [...pair, row('A4'), row('B4')]);
  const BOTH = { ...OLD, later: [{ validFrom: String(FROM), sha256: sumOf(NEW), list: NEW }] };
  const epochCall = Buffer.from(kernelKeccak(Buffer.from('epoch()')).slice(2), 'hex').subarray(0, 4).toString('hex');
  const node = (has: string[]) => async (method: string, params: unknown): Promise<string> => (method === 'eth_chainId' ? '0x' + CHAIN.toString(16)
    : (params as [{ data: string }])[0].data === '0x' + epochCall ? EPOCH : '0x' + [0, 1, 2, 3].map((i) => (has[i] ? at[has[i]!]!.slice(2) : '').padStart(64, '0')).join('') + '00'.repeat(128));
  const change = (add: string[], remove: string[]): RawTx => {
    const ops: KernelOp[] = [...add.map((n) => ({ kind: 1 as const, addr: at[n]!, codeHash: h32('cc') })), ...remove.map((n) => ({ kind: 2 as const, addr: at[n]!, codeHash: h32('00') }))];
    const payload = encodeKernelControl(ops, h32('5a'));
    return writeOf([hex(encodeKernelIndex([{ chainId: BigInt(CHAIN), kernel: KERNEL, kind: 2, payloadHash: kernelKeccak(payload), epoch: EPOCH, notBefore: BigInt(NOW_S - 60), notAfter: BigInt(FROM + 3600), afterTx: h32('af') }] as never)), hex(payload)], KERNEL_ACCOUNT, {});
  };
  /** The two answers about one change at one time: the Console's (its page and its approval) on the request that the signer sends, and the signer's vote after a yes. */
  const both = async (seat: object, signer: object, has: string[] | null, add: string[], remove: string[], atS: number, signerAtS = atS) => {
    const control = () => new KernelControlCheck({ list: readKernelReleaseList(signer), ...(has === null ? {} : { rpcs: new Map([[BigInt(CHAIN), node(has)]]) }), now: () => signerAtS * 1000 });
    const t = change(add, remove);
    const request = wire((await decide(t, { decision: 'pending', kernelControl: control() })).request);
    const ctx: KernelContext = { registry: { schema: 'certen.tokenreg/v1', tokens: [] }, release: kernelReleaseFromEnv({ SEAT_KERNEL_RELEASE_LIST: JSON.stringify(seat) }) };
    const screen = kernelScreen(request, ctx, atS * 1000)!, judged = judgeKernelApproval(request, screen.digest ?? 'x', ctx, atS * 1000);
    expect(judged.ok).toBe(screen.refusal === null);
    const vote = await decide(t, { kernelControl: control() }), receipt = await vote.store.getReceipt(vote.txHash);
    return { console: screen.refusal?.code ?? 'ok', words: screen.refusal?.detail ?? '', signer: (vote.out.lastError ?? vote.out.status).split(':')[0], reason: receipt?.reason ?? '' };
  };
  const SAYS = { verifier_not_released: 'kernel_verifier_not_released', verifiers_unknown: 'kernel_verifiers_unknown', update_coming: 'kernel_update_coming', ok: 'signed' } as Record<string, string>;
  const CHANGES: [string, string[], string[], string[], string, string][] = [
    ['the pair of version 5 is added', ['A4'], ['A9', 'C9'], [], 'verifier_not_released', 'ok'],
    ['the old one goes, the pair stays', ['A4', 'A9', 'C9'], [], ['A4'], 'verifiers_unknown', 'ok'],
    ['the pair goes, the old one stays', ['A4', 'A9', 'C9'], [], ['A9', 'C9'], 'verifiers_unknown', 'update_coming'],
    ['one of two old ones goes, beside the pair', ['A4', 'B4', 'A9', 'C9'], [], ['B4'], 'ok', 'ok'],
    ['a stranger is added', ['A4'], ['X'], [], 'verifier_not_released', 'verifier_not_released'],
    ['one of two strangers goes, and without that the pair has no room (T-552)', ['A4', 'X', 'Y'], [], ['X'], 'verifiers_unknown', 'ok'],
    ['the last stranger goes, beside one of version 4 that is not needed', ['A4', 'B4', 'X'], [], ['X'], 'verifiers_unknown', 'verifiers_unknown'],
    ['a stranger goes, and there is room', ['A4', 'X'], [], ['X'], 'verifiers_unknown', 'verifiers_unknown'],
  ];
  it.each(CHANGES)('%s: one answer in both, before the second and from it on', async (_n, has, add, remove, before, from) => {
    for (const [s, want] of [[FROM - 601, before], [FROM, from]] as const) expect(await both(BOTH, BOTH, has, add, remove, s), String(s)).toMatchObject({ console: want, signer: SAYS[want] });
    // T-546: what is refused now and allowed in a minute is not refused for good
    expect(await both(BOTH, BOTH, has, add, remove, FROM - 1)).toMatchObject({ console: before, signer: before !== 'ok' && from === 'ok' ? 'kernel_release_list_changes' : SAYS[before] });
  });
  it('when no node says what the account has, no verifier goes in either, so nobody approves what the signer then refuses for good (T-546)', async () => {
    for (const s of [FROM - 601, FROM]) expect(await both(BOTH, BOTH, null, [], ['A4'], s), String(s)).toMatchObject({ console: 'verifiers_unknown', signer: 'kernel_verifiers_unknown' });
  });
  it.each(CHANGES)('%s: when the Console\'s clock is a minute ahead, the signer waits for what is right then, and casts its vote in its own minute (T-546)', async (_n, has, add, remove, before, from) => {
    const [ahead, then] = [await both(BOTH, BOTH, has, add, remove, FROM, FROM - 60), await both(BOTH, BOTH, has, add, remove, FROM + 60, FROM)];
    expect([ahead.console, then.console, then.signer]).toEqual([from, from, SAYS[from]]);
    expect(ahead.signer).toBe(before !== 'ok' && from === 'ok' ? 'kernel_release_list_changes' : SAYS[before]);
  });
  it.each(CHANGES)('%s: when one has the new list and the other the old one, nothing gets through that one of them refuses, and the refusal names its list', async (_n, has, add, remove, before, from) => {
    const names = [`testnet-before, sha256 ${sumOf(OLD).slice(0, 12)}`, `testnet-next, sha256 ${sumOf(NEW).slice(0, 12)}`];
    const [first, second] = [await both(OLD, NEW, has, add, remove, FROM), await both(NEW, OLD, has, add, remove, FROM)];
    expect([first.console, first.signer, second.console, second.signer]).toEqual([before, SAYS[from], from, SAYS[before]]);
    if (before !== 'ok') { expect(first.words).toContain(names[0]); expect(second.reason).toContain(names[0]); }
    if (from !== 'ok') { expect(first.reason).toContain(names[1]); expect(second.words).toContain(names[1]); }
  });
});
