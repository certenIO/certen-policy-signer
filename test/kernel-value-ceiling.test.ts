/**
 * VR C11, T-11 (VR-F19, VC-080): `value_ceiling` reads the amounts of a kernel payment.
 *
 * The rule (src/guard.ts, docs/DEPLOY.md "SR4 value ceiling"): refuse to sign if ANY leg moves more than the ceiling, all or nothing, compared as a big
 * integer; per leg, its native value and its ERC-20 token amounts are each held to the ceiling; an amount that cannot be read is refused, never skipped.
 * For a kernel payment a leg is one (chain, kernel) entry of the index and its payload is a list of calls: per leg the native values of its calls are
 * added up, and so are the token amounts of its transfer, transferFrom and approve calls per token contract. A call whose data is none of these cannot
 * be priced and is refused by name; it is never read as zero. No network: mock node, FICTIONAL accounts; payloads are built here from the ABI, not
 * with the signer's reader.
 */
import { kernelControlOfToday } from './support/kernel-list.js';
import { describe, expect, it } from 'vitest';
import pino from 'pino';
import { MockAccumulateClient } from '../src/accumulate/client.js';
import type { PricedCall } from '../src/binding/kernel-amounts.js';
import { makeValueCeilingGuard } from '../src/guard.js';
import { Orchestrator } from '../src/orchestrator.js';
import { MockPolicyClient } from '../src/policy/policy.js';
import { Resolver } from '../src/resolver.js';
import { singleKeyring } from '../src/signer/keyring.js';
import { LocalSigner } from '../src/signer/signer.js';
import { MemoryStore } from '../src/store/store.js';
import { NO_PAUSES } from './support/no-pauses.js';
import { KERNEL_A, NOW_S, kernelTx, word, type LegSpec, type RawTx } from './support/kernel-entry.js';
import { hashOf } from './support/honest-tx.js';

const PAGE = 'acc://fic-seat.acme/book/1';
const TOKEN = '0x' + '70'.repeat(20);
const TOKEN_B = '0x' + '71'.repeat(20);
const TO = '0x' + '77'.repeat(20);
const FROM = '0x' + '66'.repeat(20);
const addr = (a: string): string => a.replace(/^0x/, '').padStart(64, '0');

interface Call { target?: string; value?: bigint; data?: string; minGas?: number; checkReturn?: boolean }
/** abi.encode(Call[]) for Call(address target, uint256 value, bytes data, uint256 minGas, bool checkReturn). */
function calls(list: Call[]): string {
  const enc = list.map((c) => {
    const data = (c.data ?? '').replace(/^0x/, '');
    const padded = data.padEnd(Math.ceil(data.length / 64) * 64, '0');
    return addr(c.target ?? TO) + word(c.value ?? 0n) + word(0xa0) + word(c.minGas ?? 0) + word(c.checkReturn ? 1 : 0) + word(data.length / 2) + padded;
  });
  let at = list.length * 32;
  const offsets = enc.map((e) => { const o = word(at); at += e.length / 2; return o; });
  return word(0x20) + word(list.length) + offsets.join('') + enc.join('');
}
const transfer = (amount: bigint, to = TO) => 'a9059cbb' + addr(to) + word(amount);
const approveCall = (amount: bigint, spender = TO) => '095ea7b3' + addr(spender) + word(amount);
const transferFrom = (amount: bigint, from = FROM, to = TO) => '23b872dd' + addr(from) + addr(to) + word(amount);

const REF = 'ab'.repeat(32);
const payRef = (amount: bigint) => 'e2233eb8' + addr(TO) + word(amount) + REF;
const mint = (amount: bigint, ref = REF) => '1e458bee' + addr(TO) + word(amount) + ref;
const holder = (status: bigint) => '72370319' + addr(TO) + word(status);

const open = NOW_S + 3600;
const leg = (list: Call[], chainId = 11155111): LegSpec => ({ chainId, notAfter: open, payload: calls(list) });
const pay = (...legs: LegSpec[]): RawTx => kernelTx(legs);

async function vote(tx: RawTx, ceiling: bigint | undefined, pricedCalls?: PricedCall[]) {
  const acc = new MockAccumulateClient();
  const txHash = hashOf(tx);
  acc.addPending(txHash, { rawTransaction: tx, body: tx.body, principal: String(tx.header['principal']) });
  const store = new MemoryStore();
  const orch = new Orchestrator({
    kernelControl: kernelControlOfToday(),
    pauses: NO_PAUSES, accumulate: acc, keyring: singleKeyring(new LocalSigner(new Uint8Array(32).fill(7)), PAGE),
    policy: new MockPolicyClient(() => ({ decision: 'approve', reason: 'FICTIONAL engine approved' })), store, resolver: new Resolver(acc),
    logger: pino({ level: 'silent' }), now: () => NOW_S * 1000, ...(ceiling !== undefined ? { options: { guard: makeValueCeilingGuard(ceiling), ...(pricedCalls ? { pricedCalls } : {}) } } : {}),
  });
  const out = await orch.handle({ txHash, signerUrl: PAGE });
  return { signed: acc.submissions.length, status: out.status, lastError: out.lastError, receipt: (await store.getReceipt(txHash)) as Record<string, any> | undefined };
}
const refused = { signed: 0, status: 'rejected', lastError: 'local_guard_block' };
const unpriced = { signed: 0, status: 'rejected', lastError: 'kernel_call_unpriced' };
const pick = (r: Awaited<ReturnType<typeof vote>>) => ({ signed: r.signed, status: r.status, lastError: r.lastError });

describe('T-11: a kernel payment is held to value_ceiling', () => {
  const cases: Array<[name: string, tx: () => RawTx, ceiling: bigint, over: boolean]> = [
    ['1 wei under a ceiling of 0', () => pay(leg([{ value: 1n }])), 0n, true],
    ['near miss: 1 wei under a ceiling of 1', () => pay(leg([{ value: 1n }])), 1n, false],
    ['near miss: a payment of 0 under a ceiling of 0', () => pay(leg([{ value: 0n }])), 0n, false],
    ['ERC-20 transfer of 11 under 10', () => pay(leg([{ target: TOKEN, data: transfer(11n) }])), 10n, true],
    ['near miss: ERC-20 transfer of 10 under 10', () => pay(leg([{ target: TOKEN, data: transfer(10n) }])), 10n, false],
    ['ERC-20 transferFrom of 11 under 10', () => pay(leg([{ target: TOKEN, data: transferFrom(11n) }])), 10n, true],
    ['near miss: ERC-20 transferFrom of 10 under 10', () => pay(leg([{ target: TOKEN, data: transferFrom(10n) }])), 10n, false],
    ['ERC-20 approve of 11 under 10', () => pay(leg([{ target: TOKEN, data: approveCall(11n) }])), 10n, true],
    ['near miss: ERC-20 approve of 10 under 10', () => pay(leg([{ target: TOKEN, data: approveCall(10n) }])), 10n, false],
    ['transferWithReference of 11 under 10', () => pay(leg([{ target: TOKEN, data: payRef(11n) }])), 10n, true],
    ['near miss: transferWithReference of 10 under 10', () => pay(leg([{ target: TOKEN, data: payRef(10n) }])), 10n, false],
    ['a transfer and a transferWithReference of 6 of one token, under 10', () => pay(leg([{ target: TOKEN, data: transfer(6n) }, { target: TOKEN, data: payRef(6n) }])), 10n, true],
    ['a mint of 11 under 10', () => pay(leg([{ target: TOKEN, data: mint(11n) }])), 10n, true],
    ['near miss: a mint of 10 under 10', () => pay(leg([{ target: TOKEN, data: mint(10n) }])), 10n, false],
    ['near miss: a holder registration moves nothing and passes a ceiling of 0', () => pay(leg([{ target: TOKEN, data: holder(1n) }])), 0n, false],
    ['a token amount of 2^256-1 under 10', () => pay(leg([{ target: TOKEN, data: transfer((1n << 256n) - 1n) }])), 10n, true],
    ['native value beside a small token transfer, 11 under 10', () => pay(leg([{ target: TOKEN, value: 11n, data: transfer(1n) }])), 10n, true],
    ['two native calls of 6 in one leg, under 10', () => pay(leg([{ value: 6n }, { value: 6n, target: FROM }])), 10n, true],
    ['near miss: two native calls of 5 in one leg, under 10', () => pay(leg([{ value: 5n }, { value: 5n, target: FROM }])), 10n, false],
    ['two transfers of 6 of one token in one leg, under 10', () => pay(leg([{ target: TOKEN, data: transfer(6n) }, { target: TOKEN, data: transfer(6n, FROM) }])), 10n, true],
    ['near miss: transfers of 6 of two tokens in one leg, under 10', () => pay(leg([{ target: TOKEN, data: transfer(6n) }, { target: TOKEN_B, data: transfer(6n) }])), 10n, false],
    ['a later leg on another chain moves 11 under 10', () => pay(leg([{ value: 1n }]), leg([{ value: 11n }], 84532)), 10n, true],
    ['a later leg on another chain transfers 11 tokens under 10', () => pay(leg([{ value: 1n }]), leg([{ target: TOKEN, data: transfer(11n) }], 421614)), 10n, true],
    ['near miss: four legs on four chains, 10 each, under 10', () => pay(leg([{ value: 10n }]), leg([{ value: 10n }], 84532), leg([{ target: TOKEN, data: transfer(10n) }], 421614), leg([{ value: 10n }], 2017)), 10n, false],
  ];
  for (const [name, tx, ceiling, over] of cases) {
    it(name, async () => {
      const r = await vote(tx(), ceiling);
      expect(pick(r)).toEqual(over ? refused : { signed: 1, status: 'signed', lastError: undefined });
    });
  }

  it('the refusal names every leg amount the ceiling saw, with its chain', async () => {
    const r = await vote(pay(leg([{ value: 1n }]), leg([{ target: TOKEN, data: transfer(11n) }], 84532)), 10n);
    expect(pick(r)).toEqual(refused);
    expect(r.receipt?.policyEvidence).toMatchObject({
      blockedBy: 'local_guard',
      kernelAmounts: [
        { leg: 0, chainId: '11155111', native: '1', tokens: [] },
        { leg: 1, chainId: '84532', native: '0', tokens: [{ token: TOKEN, amount: '11' }] },
      ],
    });
  });
});

describe('T-11: a kernel call that cannot be priced is refused by name, never read as zero', () => {
  const MAX = (1n << 255n);
  const cases: Array<[name: string, data: string]> = [
    ['an unknown selector', 'deadbeef' + word(1)],
    ['execute(address,uint256,bytes), a call inside a call', 'b61d27f6' + addr(TO) + word(1) + word(96) + word(0)],
    ['a transfer with a byte too many', transfer(1n) + '00'],
    ['a transfer a byte short', transfer(1n).slice(0, -2)],
    ['a transfer whose address word is not an address', 'a9059cbb' + 'ff' + addr(TO).slice(2) + word(1)],
    ['a transferFrom whose second address word is not an address', '23b872dd' + addr(FROM) + 'ff' + addr(TO).slice(2) + word(1)],
    ['three bytes of data', 'a9059c'],
    ['a transferWithReference with a byte too many', payRef(1n) + '00'],
    ['a transferWithReference without its reference', payRef(1n).slice(0, -64)],
    ['a mint without a reference', mint(1n, '00'.repeat(32))],
    ['a holder status that does not exist', holder(4n)],
  ];
  for (const [name, data] of cases) {
    it(`${name}, carrying no native value, under a ceiling of 2^255`, async () => {
      expect(pick(await vote(pay(leg([{ target: TOKEN, data }])), MAX))).toEqual(unpriced);
    });
  }
  it('a transferWithReference that carries native value, or that the account sends to itself', async () => {
    expect(pick(await vote(pay(leg([{ target: TOKEN, value: 1n, data: payRef(1n) }])), MAX))).toEqual(unpriced);
    expect(pick(await vote(pay(leg([{ target: KERNEL_A, data: payRef(1n) }])), MAX))).toEqual(unpriced);
  });
  it('an unpriceable call in a later leg refuses the whole payment', async () => {
    expect(pick(await vote(pay(leg([{ value: 1n }]), leg([{ target: TOKEN, data: 'deadbeef' }], 84532)), MAX))).toEqual(unpriced);
  });
  it('the refusal names the leg, the chain and the call', async () => {
    const r = await vote(pay(leg([{ value: 1n }]), leg([{ value: 0n }, { target: TOKEN, data: 'deadbeef' }], 84532)), MAX);
    expect(r.receipt?.policyEvidence).toMatchObject({ blockedBy: 'kernel_call_unpriced', unpriced: { leg: 1, chainId: '84532', call: 1 } });
  });
  it('near miss: with no ceiling configured, the same payment is judged by the engine alone, as before', async () => {
    expect(pick(await vote(pay(leg([{ target: TOKEN, data: 'deadbeef' }])), undefined))).toEqual({ signed: 1, status: 'signed', lastError: undefined });
  });
  it('near miss: a CONTROL leg moves no value and passes a ceiling of 0', async () => {
    expect(pick(await vote(kernelTx([{ kind: 2, notAfter: open }]), 0n))).toEqual({ signed: 1, status: 'signed', lastError: undefined });
  });
});

/** The operator names what a call of a contract of its own moves (`behavior.priced_calls`); without that the call stays refused by name. */
describe('a call that the operator priced', () => {
  const SHOP = '0x' + '88'.repeat(20);
  const buy = '9c9a1061' + REF;                                               // moves the ether it carries and nothing else
  const claim = (amount: bigint) => '7137fd78' + REF + addr(TO) + word(amount);     // payClaim(bytes32, address, uint256)
  const priced: PricedCall[] = [
    { chainId: '11155111', target: SHOP, selector: '9c9a1061', amountWord: null }, { chainId: '11155111', target: SHOP, selector: '7137fd78', amountWord: 2 },
  ];
  const unpriced = { signed: 0, lastError: 'kernel_call_unpriced' };

  it('is held to the ceiling with its native value, or with the word that carries the amount', async () => {
    expect(await vote(pay(leg([{ target: SHOP, value: 100n, data: buy }])), 100n, priced)).toMatchObject({ signed: 1 });
    expect(await vote(pay(leg([{ target: SHOP, value: 101n, data: buy }])), 100n, priced)).toMatchObject(refused);
    expect(await vote(pay(leg([{ target: SHOP, data: claim(100n) }])), 100n, priced)).toMatchObject({ signed: 1 });
    expect(await vote(pay(leg([{ target: SHOP, data: claim(101n) }])), 100n, priced)).toMatchObject(refused);
    expect(await vote(pay(leg([{ target: SHOP, data: claim(60n) }, { target: SHOP, data: claim(60n) }])), 100n, priced)).toMatchObject(refused);
  });

  it('whose amount stands in two arguments: their sum counts, and one that is not there prices nothing', async () => {
    const split = (a: bigint, b: bigint) => `7137fd78${[a, b].map((x) => x.toString(16).padStart(64, '0')).join('')}`;
    const both: PricedCall[] = [{ chainId: '11155111', target: SHOP, selector: '7137fd78', amountWord: [0, 1] }];
    expect(await vote(pay(leg([{ target: SHOP, data: split(60n, 40n) }])), 100n, both)).toMatchObject({ signed: 1 });
    expect(await vote(pay(leg([{ target: SHOP, data: split(60n, 41n) }])), 100n, both)).toMatchObject(refused);
    expect(await vote(pay(leg([{ target: SHOP, data: split(60n, 40n).slice(0, 72) }])), 100n, both)).toMatchObject(unpriced);
    // no wrap round 2^256
    expect(await vote(pay(leg([{ target: SHOP, data: split((1n << 256n) - 1n, 2n) }])), 100n, both)).toMatchObject(refused);
  });

  it('is priced on that chain, at that contract, with that function and in full length only', async () => {
    for (const bad of [leg([{ target: SHOP, data: buy }], 84532), leg([{ target: TO, data: buy }]), leg([{ target: SHOP, data: '9c9a1062' + REF }]),
      leg([{ target: SHOP, data: claim(1n).slice(0, -64) }]), leg([{ target: SHOP, data: claim(1n) + 'ff' }])]) {
      expect(await vote(pay(bad), 100n, priced)).toMatchObject(unpriced);
    }
    expect(await vote(pay(leg([{ target: SHOP, data: buy }])), 100n)).toMatchObject(unpriced);
  });

  it('never replaces the reading of a token call, nor lets the account call itself', async () => {
    const lie: PricedCall[] = [{ chainId: '11155111', target: TOKEN, selector: 'a9059cbb', amountWord: null }, { chainId: '11155111', target: KERNEL_A, selector: '9c9a1061', amountWord: null }];
    expect(await vote(pay(leg([{ target: TOKEN, data: transfer(101n) }])), 100n, lie)).toMatchObject(refused);
    expect(await vote(pay(leg([{ target: KERNEL_A, data: buy }])), 100n, lie)).toMatchObject(unpriced);
  });
});
