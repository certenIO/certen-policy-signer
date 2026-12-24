/**
 * VR C11, after review 4: a kernel payment says whether every payee and call target of every leg is pinned (`decoders.evm_abi`, the source an ordinary
 * payment is asked by), and names those that are not. And a device signature on one is taken only after the policy engine was asked again.
 * No network: mock client, FICTIONAL accounts and addresses.
 */
import { describe, expect, it } from 'vitest';
import pino from 'pino';
import { MockAccumulateClient } from '../src/accumulate/client.js';
import { buildSelectorTable } from '../src/decode/abi.js';
import { Orchestrator } from '../src/orchestrator.js';
import { MockPolicyClient } from '../src/policy/policy.js';
import { Resolver } from '../src/resolver.js';
import { singleKeyring } from '../src/signer/keyring.js';
import { LocalSigner } from '../src/signer/signer.js';
import { MemoryStore } from '../src/store/store.js';
import type { Decision, PolicyRequest } from '../src/types.js';
import { NO_PAUSES } from './support/no-pauses.js';
import { hashOf } from './support/honest-tx.js';
import { KERNEL_A, NOW_S, kernelTx, undecodable, word, writeOf, type LegSpec, type RawTx } from './support/kernel-entry.js';

const PAGE = 'acc://fic-seat.acme/book/1';
const CHAIN = 84532;
const [TOKEN, PAYEE, SHOP, STRANGER] = ['aa', 'bb', 'cc', 'dd'].map((b) => '0x' + b.repeat(20)) as [string, string, string, string];
const VERIFIER = '0x' + 'c2'.repeat(20); // the one controlPayload() adds
const pad = (a: string) => a.slice(2).padStart(64, '0');
const transfer = (to: string) => 'a9059cbb' + pad(to) + word(5);
const approveCall = (to: string) => '095ea7b3' + pad(to) + word(5);
const transferFrom = (from: string, to: string) => '23b872dd' + pad(from) + pad(to) + word(5);

/** abi.encode(Call[]) of calls with data. */
function calls(...list: Array<[target: string, data?: string, value?: number]>): string {
  const bodies = list.map(([target, data = '', value = 0]) =>
    pad(target) + word(value) + word(0xa0) + word(0) + word(0) + word(data.length / 2) + data.padEnd(Math.ceil(data.length / 64) * 64, '0'));
  let at = 32 * list.length;
  const offsets = bodies.map((b) => { const o = word(at); at += b.length / 2; return o; });
  return word(0x20) + word(list.length) + offsets.join('') + bodies.join('');
}
const ABI = [
  { type: 'function', name: 'pay', inputs: [{ name: 'ref', type: 'bytes32' }, { name: 'to', type: 'address' }, { name: 'amount', type: 'uint256' }] },
  { type: 'function', name: 'run', inputs: [{ name: 'data', type: 'bytes' }] },
];
const sel = (sig: string) => [...buildSelectorTable(ABI).values()].find((f) => f.signature === sig)!.selector;
const pay = (to: string) => sel('pay(bytes32,address,uint256)') + '11'.repeat(32) + pad(to) + word(5);
const run = () => sel('run(bytes)') + word(0x20) + word(32) + 'ee'.repeat(32);

const pins = (...a: Array<[string, unknown[]?, number?]>) => a.map(([address, abi = [], chainId = CHAIN]) => ({ chainId, address, name: 'FICTIONAL', table: buildSelectorTable(abi) }));
const leg = (payload: string, more: Partial<LegSpec> = {}): LegSpec => ({ chainId: CHAIN, notAfter: NOW_S + 3600, payload, ...more });

async function asked(tx: RawTx, known: ReturnType<typeof pins> | undefined): Promise<PolicyRequest> {
  const acc = new MockAccumulateClient();
  const txHash = hashOf(tx);
  acc.addPending(txHash, { rawTransaction: tx, body: tx.body, principal: String(tx.header['principal']) });
  let seen: PolicyRequest | undefined;
  const orch = new Orchestrator({
    pauses: NO_PAUSES, accumulate: acc, keyring: singleKeyring(new LocalSigner(new Uint8Array(32).fill(7)), PAGE), store: new MemoryStore(), resolver: new Resolver(acc),
    policy: new MockPolicyClient((r): Decision => { seen = r; return { decision: 'pending', reason: 'FICTIONAL' }; }),
    logger: pino({ level: 'silent' }), now: () => NOW_S * 1000, ...(known ? { pins: known } : {}),
  });
  await orch.handle({ txHash, signerUrl: PAGE });
  return seen!;
}
const said = (r: PolicyRequest) => ({ known: r.targetKnown, unknown: r.unknownTargets?.list.map((u) => `${u.address} ${u.chainId} ${u.leg} ${u.role}`), total: r.unknownTargets?.total });
const known = { known: true, unknown: undefined, total: undefined };
const unknown = (...u: string[]) => ({ known: false, unknown: u, total: u.length });

describe('targetKnown of a kernel payment', () => {
  const cases: Array<[string, LegSpec[], ReturnType<typeof pins>, ReturnType<typeof said>]> = [
    ['a token and its payee, both pinned', [leg(calls([TOKEN, transfer(PAYEE)]))], pins([TOKEN], [PAYEE]), known],
    ['a payee that is not pinned', [leg(calls([TOKEN, transfer(STRANGER)]))], pins([TOKEN], [PAYEE]), unknown(`${STRANGER} 84532 1 payee`)],
    ['a token that is not pinned', [leg(calls([TOKEN, transfer(PAYEE)]))], pins([PAYEE]), unknown(`${TOKEN} 84532 1 target`)],
    ['native currency to a pinned payee', [leg(calls([PAYEE, '', 5]))], pins([PAYEE]), known],
    ['native currency to a stranger', [leg(calls([STRANGER, '', 5]))], pins([PAYEE]), unknown(`${STRANGER} 84532 1 payee`)],
    ['the spender of an approve', [leg(calls([TOKEN, approveCall(STRANGER)]))], pins([TOKEN]), unknown(`${STRANGER} 84532 1 payee`)],
    ['the receiver of a transferFrom, not its source', [leg(calls([TOKEN, transferFrom(SHOP, STRANGER)]))], pins([TOKEN]), unknown(`${STRANGER} 84532 1 payee`)],
    ['the second call of a leg', [leg(calls([TOKEN, transfer(PAYEE)], [STRANGER, '', 1]))], pins([TOKEN], [PAYEE]), unknown(`${STRANGER} 84532 1 payee`)],
    ['the second leg', [leg(calls([TOKEN, transfer(PAYEE)])), leg(calls([STRANGER, '', 1]), { chainId: 421614 })], pins([TOKEN], [PAYEE]), unknown(`${STRANGER} 421614 2 payee`)],
    ['a pin on another network is no pin', [leg(calls([PAYEE, '', 1]), { chainId: 421614 })], pins([PAYEE]), unknown(`${PAYEE} 421614 1 payee`)],
    ['no pins at all', [leg(calls([PAYEE, '', 1]))], [], unknown(`${PAYEE} 84532 1 payee`)],
    ['a pinned contract that names a pinned payee', [leg(calls([SHOP, pay(PAYEE)]))], pins([SHOP, ABI], [PAYEE]), known],
    ['a pinned contract that names a stranger', [leg(calls([SHOP, pay(STRANGER)]))], pins([SHOP, ABI], [PAYEE]), unknown(`${STRANGER} 84532 1 payee`)],
    ['a pinned contract with a call nobody can read: who is paid could not be asked', [leg(calls([SHOP, 'deadbeef']))], pins([SHOP, ABI]), { ...known, known: undefined }],
    ['a pinned contract that is handed bytes to run', [leg(calls([SHOP, run()]))], pins([SHOP, ABI]), { ...known, known: undefined }],
    ['a stranger beside a call nobody can read is still a stranger', [leg(calls([SHOP, 'deadbeef'], [STRANGER, '', 1]))], pins([SHOP, ABI]), unknown(`${STRANGER} 84532 1 payee`)],
    ['a change of control that adds a pinned verifier', [{ chainId: CHAIN, notAfter: NOW_S + 3600, kind: 2 }], pins([VERIFIER]), known],
    ['a change of control that adds a strange verifier', [{ chainId: CHAIN, notAfter: NOW_S + 3600, kind: 2 }], pins([PAYEE]), unknown(`${VERIFIER} 84532 1 verifier`)],
  ];
  it.each(cases)('%s', async (_n, legs, p, want) => { expect(said(await asked(kernelTx(legs), p))).toEqual(want); });

  it('is absent when the signer has no pins to ask', async () => {
    const r = await asked(kernelTx([leg(calls([PAYEE, '', 1]))]), undefined);
    expect('targetKnown' in r || 'unknownTargets' in r).toBe(false);
  });
  it('is absent for a kernel entry that cannot be read', async () => {
    const r = await asked(undecodable()[0]![2], pins([PAYEE]));
    expect('targetKnown' in r || 'unknownTargets' in r).toBe(false);
  });
  it('names the first three and says how many there are', async () => {
    const many = Array.from({ length: 9 }, (_, i): [string, string, number] => ['0x' + String(i + 1).repeat(40), '', 1]);
    const r = await asked(kernelTx([leg(calls(...many, many[0]!))]), pins());
    expect(r.unknownTargets!.list.map((u) => u.address)).toEqual(many.slice(0, 3).map(([a]) => a));
    expect(r.unknownTargets!.total).toBe(9);
  });
  it('an ordinary data write is asked as before', async () => {
    const r = await asked(writeOf([Buffer.from('hello').toString('hex')]), pins([PAYEE]));
    expect('targetKnown' in r || 'unknownTargets' in r).toBe(false);
  });
  it('the kernel account itself, named in a call of a pinned contract, is no stranger', async () => {
    expect(said(await asked(kernelTx([leg(calls([SHOP, pay(KERNEL_A)]))]), pins([SHOP, ABI])))).toEqual(known);
  });
});
