/** VR C11 review 1, D1: what the display says of a kernel intent. */
import { describe, expect, it } from 'vitest';
import { kernelDisplay, visible } from '../src/binding/kernel-display.js';
import { transactionHashOf } from '../src/binding/body-hash.js';
import { showsKernelIntent, tclSummaryV1, withDisplay } from '../src/display.js';
import type { PolicyRequest } from '../src/types.js';
import { encodeKernelCalls, encodeKernelControl, kernelAccountId, kernelEntryHash, kernelKeccak } from './support/console/kernel/kernel/sdk/kernel/wire.js';
import { plainText } from './support/console/kernel/kernel/view.js';
import { tclSummaryV1 as consoleSummary } from './support/console/main/handoff/summary.js';
import { decide } from './support/decision-rig.js';
import { KERNEL_A, NOW_S, kernelTx, undecodable, writeOf } from './support/kernel-entry.js';

const a = (b: string) => '0x' + b.repeat(20);
const h = (b: string) => '0x' + b.repeat(32);
const w = (x: bigint) => x.toString(16).padStart(64, '0');
const pad = (x: string) => x.slice(2).padStart(64, '0');
const call = (target: string, data = '0x', value = 0n, minGas = 0n, checkReturn = false) => ({ target, value, data, minGas, checkReturn });
const pay = (...calls: Array<ReturnType<typeof call>>) => kernelTx([{ notAfter: NOW_S + 3600, epoch: 'e7'.repeat(32), payload: Buffer.from(encodeKernelCalls(calls)).toString('hex') }]);
const rows = (tx: unknown) => Object.fromEntries(kernelDisplay(tx)!);
const long = '0xdeadbeef' + 'ab'.repeat(300);

// gate row 31: what a sender sets beside the payment itself
const plain = pay(call(a('20'), '0x', 3n));
const kept = (header: Record<string, unknown>, body = {}) => ({ header: { ...plain.header, ...header }, body: { ...plain.body, ...body } });

describe('kernelDisplay', () => {
  it('a payment: network, account, window, epoch, the sum, and each call with everything it holds', () => {
    const r = rows(pay(
      call(a('20'), '0xa9059cbb' + pad(a('30')) + w(1_500_000n), 77n, 54_321n, true),
      call(a('21'), '0x095ea7b3' + pad(a('31')) + 'f'.repeat(64)),
      call(a('22'), '0x095ea7b3' + pad(a('32')) + w(9n)),
      call(a('23'), '0x23b872dd' + pad(a('33')) + pad(a('34')) + w(8n)),
      call(a('24'), '0x', 5n),
      call(a('25'), '0x12345678'),
      call(a('26'), long),
      call(KERNEL_A, '0xa9059cbb' + pad(a('30')) + w(1n)),
    ));
    expect(r['Kernel intent']).toBe('payment in 1 leg');
    expect(r['Leg 1 network']).toBe('chain id 11155111');
    expect(r['Leg 1 paid from (kernel)']).toBe(KERNEL_A);
    for (const v of [`(${NOW_S + 3600})`, `(${NOW_S + 3600 - 86_400})`, h('e7')]) expect(r['Leg 1 can run']).toContain(v);
    expect(r['Leg 1 sends in all']).toContain('82 base units');
    const n = (i: number) => r[`Leg 1 call ${i} of 8`]!;
    expect(n(1)).toBe(`transfer 1500000 base units of token ${a('20')} to ${a('30')}; sends 77 base units of the network's own currency; at least 54321 gas; undone when the call answers false`);
    expect(n(2)).toContain(`ALLOWANCE: ${a('31')} may take WITHOUT LIMIT of token ${a('21')}`);
    expect(n(3)).toContain('up to 9 base units');
    expect(n(4)).toContain(`move 8 base units of token ${a('23')} from ${a('33')} to ${a('34')}`);
    expect(n(5)).toBe(`no function, on ${a('24')}; sends 5 base units of the network's own currency`);
    expect(n(6)).toContain(`NOT KNOWN to this signer, on ${a('25')}: data 0x12345678`);
    for (const v of ['304 bytes', long.slice(0, 130), kernelKeccak(Buffer.from(long.slice(2), 'hex'))]) expect(n(7)).toContain(v);
    expect(n(8)).toContain('NOT KNOWN to this signer, on ' + KERNEL_A + ' (THIS ACCOUNT ITSELF)');
  });
  it('a payment with a reference, a mint and a holder registration', () => {
    const ref = 'ab'.repeat(32);
    const r = rows(pay(
      call(a('20'), '0xe2233eb8' + pad(a('30')) + w(7n) + ref), call(a('20'), '0x1e458bee' + pad(a('30')) + w(8n) + ref), call(a('20'), '0x72370319' + pad(a('30')) + w(1n)),
      call(a('20'), '0xe2233eb8' + pad(a('30')) + w(7n) + ref + '00'), call(a('20'), '0x72370319' + pad(a('30')) + w(4n)), call(KERNEL_A, '0xe2233eb8' + pad(a('30')) + w(7n) + ref),
    ));
    const n = (i: number) => r[`Leg 1 call ${i} of 6`]!;
    expect(n(1)).toBe(`transferWithReference: transfer 7 base units of token ${a('20')} to ${a('30')}, reference 0x${ref}; sends 0 base units of the network's own currency`);
    expect(n(2)).toContain(`MINT 8 new base units of token ${a('20')} to ${a('30')}, reference 0x${ref}`);
    expect(n(3)).toContain(`setHolderStatus: set ${a('30')} to 1 (Active) at token ${a('20')}`);
    for (const i of [4, 5, 6]) expect(n(i)).toContain('NOT KNOWN to this signer');
  });
  it('when it can run, word for word, without and with an earlier transaction', () => {
    const line = (afterTx?: string) => rows(kernelTx([{ notBefore: 1_800_000_000, notAfter: 1_800_003_600, epoch: 'e7'.repeat(32), ...(afterTx ? { afterTx } : {}) }]))['Leg 1 can run'];
    const said = `from 2027-01-15T08:00:00Z (1800000000) until 2027-01-15T09:00:00Z (1800003600), in control epoch ${h('e7')}`;
    expect(line()).toBe(said);
    expect(line('a7'.repeat(32))).toBe(`${said}, and only after transaction ${h('a7')} has run from the same account`);
  });
  it('an ERC-20 call with a dirty address or a wrong length is not read as one', () => {
    const r = rows(pay(call(a('20'), '0xa9059cbb' + '01' + pad(a('30')).slice(2) + w(1n)), call(a('20'), '0xa9059cbb' + pad(a('30')) + w(1n) + '00'), call(a('20'), '0x23b872dd' + pad(a('30')) + '01' + pad(a('30')).slice(2) + w(1n))));
    for (const i of [1, 2, 3]) expect(r[`Leg 1 call ${i} of 3`]).toContain('NOT KNOWN');
  });
  it('a change of control: every operation, loudly', () => {
    const ops = [{ kind: 1, addr: a('41'), codeHash: h('42') }, { kind: 2, addr: a('43'), codeHash: h('44') }, { kind: 3, addr: a('45'), codeHash: h('46') }, { kind: 3, addr: a('00'), codeHash: h('00') }];
    const r = rows(kernelTx([{ kind: 2, notAfter: NOW_S + 3600, payload: Buffer.from(encodeKernelControl(ops as never, h('5a') as never)).toString('hex') }]));
    expect(r['Kernel intent']).toContain('THIS CHANGES WHO CONTROLS THE MONEY');
    for (const [i, word] of ['ADDS A VERIFIER', 'REMOVES A VERIFIER', 'SETS THE HELPER', 'REMOVES THE HELPER'].entries()) {
      expect(r[`Leg 1 change ${i + 1} of 4`]).toContain(word);
      expect(r[`Leg 1 change ${i + 1} of 4`]).toContain(ops[i]!.codeHash);
      if (i < 3) expect(r[`Leg 1 change ${i + 1} of 4`]).toContain(ops[i]!.addr);
    }
    expect(r['Leg 1 salt']).toBe(h('5a'));
  });
  const beside = (tx: unknown) => { const known = new Set(kernelDisplay(plain)!.map((p) => JSON.stringify(p))); return kernelDisplay(tx)!.filter((p) => !known.has(JSON.stringify(p))); };
  it('memo, initiator, other metadata and the copy kept as state are shown, and nothing is said where there is none', () => {
    expect(beside(kept({ memo: 'rent for May' }))).toEqual([['Memo (written by the sender)', 'rent for May']]);
    expect(beside(kept({ initiator: 'AB'.repeat(32) }))).toEqual([['Signing began with (initiator)', h('ab')]]);
    expect(beside(kept({ metadata: 'abcd' }))).toEqual([['Header metadata', '0xabcd']]);
    expect(beside(kept({}, { writeToState: true }))).toEqual([["Also kept as the account's state", 'yes']]);
    expect(beside(kept({ memo: '', metadata: '' }, { writeToState: false }))).toEqual([]);
    // an order has its own row, in words
    expect(beside(kept({ metadata: Buffer.from('certen-order/1;on-failure=stop').toString('hex') }))).toEqual([]);
  });
  it('a memo is text: what nobody can see is shown by its code, as the Console does, and a long one by its length, its start and its hash', () => {
    const odd = 'a\nb' + [0x202e, 0x200b, 0x1b, 0xfeff].map((n) => String.fromCodePoint(n)).join('') + '<b>';
    expect(beside(kept({ memo: odd }))[0]![1]).toBe('a[U+000A]b[U+202E][U+200B][U+001B][U+FEFF]<b>');
    expect(beside(kept({ memo: odd }))[0]![1]).toBe(plainText(odd));
    const [one, two] = ['x', 'y'].map((end) => beside(kept({ memo: 'm'.repeat(300) + end }))[0]![1]);
    expect(one).toBe(`301 bytes of text, starting ${'m'.repeat(64)}, keccak256 ${kernelKeccak(Buffer.from('m'.repeat(300) + 'x'))}`);
    expect(two).not.toBe(one);
    expect(beside(kept({ metadata: 'ab'.repeat(300) }))[0]![1]).toBe(`300 bytes, starting 0x${'ab'.repeat(64)}, keccak256 ${kernelKeccak(Buffer.from('ab'.repeat(300), 'hex'))}`);
  });
  it('the signer and the Console call the same characters invisible: every character there is, compared one by one', () => {
    const differ: string[] = [];
    let shownByCode = 0;
    for (let n = 0; n <= 0x10ffff; n++) {
      const c = String.fromCodePoint(n);
      const mine = visible(c);
      if (mine !== c) shownByCode++;
      if (mine !== plainText(c)) differ.push(n.toString(16));
    }
    expect(differ).toEqual([]);
    expect(shownByCode).toBeGreaterThan(4096);
  });
  it('the hashes that follow from it are shown: of each payload, of the entry and of the account, as the SDK computes them for the Console (VR C11-A1)', () => {
    const paid = (target: string) => ({ notAfter: NOW_S + 3600, payload: Buffer.from(encodeKernelCalls([call(target, '0x', 3n)])).toString('hex') });
    const control = { kind: 2, notAfter: NOW_S + 3600, payload: Buffer.from(encodeKernelControl([{ kind: 2, addr: a('43'), codeHash: h('44') }] as never, h('5a') as never)).toString('hex') };
    const seen = new Set<string>();
    for (const legs of [[paid(a('20'))], [paid(a('20')), { ...paid(a('21')), chainId: 84532 }], [paid(a('20')), { ...paid(a('21')), chainId: 84532 }, { ...paid(a('22')), chainId: 421614 }], [control]]) {
      const tx = kernelTx(legs as never) as unknown as { header: { principal: string }; body: { entry: { data: string[] } } };
      const r = rows(tx);
      const items = tx.body.entry.data.map((d) => ('0x' + d.replace(/^0x/, '')) as `0x${string}`);
      legs.forEach((_, i) => expect(r[`Leg ${i + 1} payload hash`]).toBe(kernelKeccak(Buffer.from(items[i + 1]!.slice(2), 'hex'))));
      expect(r['Entry hash']).toBe(kernelEntryHash(items));
      expect(r['Account id']).toBe(kernelAccountId(tx.header.principal));
      seen.add(r['Entry hash']!);
    }
    expect(seen.size).toBe(4);
  });
  it('one that cannot be read says so; another data write has no such pair', () => {
    for (const [, rule, tx] of undecodable()) expect(kernelDisplay(tx)?.[0]?.[1]).toContain(rule);
    expect(kernelDisplay(writeOf(['7b7d']))).toBeUndefined();
  });
});

describe('the question and the summary', () => {
  it('the decision service is sent the pairs, and the Console computes the same summary hash', async () => {
    const tx = kept({ memo: 'rent for May', initiator: 'ab'.repeat(32), metadata: 'abcd' }, { writeToState: true });
    const { request } = await decide(tx, { decision: 'pending' });
    expect(request.display!.slice(-kernelDisplay(tx)!.length)).toEqual(kernelDisplay(tx));
    expect(request.summaryHash).toBe(consoleSummary(request.display!));
    // the fourth hash stands beside the display, computed here from the same bytes (C11-A1)
    const hash = transactionHashOf(tx);
    expect(hash.ok && request.txHash).toBe(hash.ok && hash.hash);
  });
  it('the most calls that an entry holds still fit in the question', async () => {
    const tx = pay(...Array.from({ length: 60 }, (_, i) => call(a('20'), '0xa9059cbb' + pad(a('30')) + w(BigInt(i) + (1n << 255n)), 1n << 200n, 54_321n, true)));
    expect((await decide(tx, { decision: 'pending' })).request.transactionNotSent).toBeUndefined();
  });
  it('showsKernelIntent: only the whole of this intent, with a summary that differs', () => {
    const [one, two] = [pay(call(a('20'), '0x', 3n)), pay(call(a('20'), '0x', 4n))];
    const pr = { requestId: 'r', txHash: 't', account: 'acc://a.acme/k', actionSummary: 's', expiresAt: 'e', bodyType: 'writeData' } as PolicyRequest;
    const [bare, full] = [withDisplay(pr), withDisplay(pr, {}, one)];
    expect([showsKernelIntent(full.display!, one), showsKernelIntent(full.display!, two), showsKernelIntent(bare.display!, one), showsKernelIntent(full.display!.slice(0, -1), one)]).toEqual([true, false, false, false]);
    expect(showsKernelIntent(bare.display!, writeOf(['7b7d']))).toBe(true);
    expect(full.summaryHash).toBe(tclSummaryV1(full.display!));
    expect(full.summaryHash).not.toBe(bare.summaryHash);
  });
});
