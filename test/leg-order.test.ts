/**
 * VR C06-A8: the signer reads the order of a kernel payment from the header's metadata, shows it in words and judges it before an approve.
 *
 * The order is exactly one of two ASCII texts in `header.metadata`. Other metadata that begins with `certen-order` (any case) is refused by name, so is
 * metadata that is not hex of whole bytes (whether it is an order cannot be known), and an order whose legs cannot wait for each other (two legs on one
 * chain, or a leg that does not end after the one before it). Only the approve is refused: a reject can only end the transaction. A transaction without
 * metadata is signed and shown byte for byte as before (golden written by the signer at d948e1d). No network: mock client, FICTIONAL accounts.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { extractTxHeader } from '../src/accumulate/header.js';
import { normalizeTxRecord } from '../src/accumulate/raw-client.js';
import { legOrderRefusal } from '../src/binding/leg-order.js';
import { kernelDisplay } from '../src/binding/kernel-display.js';
import { buildDisplay, tclSummaryV1 } from '../src/display.js';
import { ORDER_TX, approveOnce, orderTxOf, unorderedCases } from './support/order-rig.js';
import { KERNEL_ACCOUNT, KERNEL_FIXTURES, NOW_S, kernelItems, writeOf, type LegSpec, type RawTx } from './support/kernel-entry.js';

const hex = (s: string): string => Buffer.from(s, 'latin1').toString('hex');
const STOP = 'certen-order/1;on-failure=stop';
const GOON = 'certen-order/1;on-failure=continue';
const SERVICED = 'The order is serviced, not enforced: CERTEN proves and sends each leg only when the legs before it are over in a final block, but no chain can see '
  + 'another, so a third party who proves a later leg himself can run it early.';
const TWO: LegSpec[] = [{ chainId: 11155111, notAfter: NOW_S + 3600 }, { chainId: 84532, notAfter: NOW_S + 7200 }];
const ordered = (metadata: unknown, legs: LegSpec[] = TWO): RawTx => writeOf(kernelItems(legs), KERNEL_ACCOUNT, { metadata });

describe('C06-A8: the header carries its metadata and the order in words', () => {
  it('stop: the chains in turn, held back, serviced', () => {
    const { header } = extractTxHeader(ordered(hex(STOP)));
    expect(header).toEqual({
      principal: KERNEL_ACCOUNT, metadata: hex(STOP),
      order: {
        onFailure: 'stop', text: STOP, guarantee: 'serviced',
        words: `the chains run one after the other, in this order: chain 11155111, then chain 84532; if one can never run, those after it are held back and never run. ${SERVICED}`,
      },
    });
  });
  it('continue, with 0x and upper case hex as some clients write bytes', () => {
    const { header } = extractTxHeader(ordered('0x' + hex(GOON).toUpperCase()));
    expect(header.metadata).toBe(hex(GOON));
    expect(header.order?.onFailure).toBe('continue');
    expect(header.order?.words).toContain('chain 11155111, then chain 84532; if one can never run, those after it run all the same. ');
  });
  it('an order on a transaction that is no kernel intent is shown without chains', () => {
    const { header } = extractTxHeader({ header: { principal: 'acc://fic-harbor.acme/data', metadata: hex(STOP) }, body: { type: 'writeData', entry: { type: 'doubleHash', data: ['00'] } } });
    expect(header.order?.words).toBe(`the legs run one after the other, in the order of the index; if one can never run, those after it are held back and never run. ${SERVICED}`);
  });
  it('other metadata is carried as recorded and is no order', () => {
    expect(extractTxHeader(ordered('deadbeef')).header).toEqual({ principal: KERNEL_ACCOUNT, metadata: 'deadbeef' });
    expect(extractTxHeader(ordered(hex('a note of my own'))).header).toEqual({ principal: KERNEL_ACCOUNT, metadata: hex('a note of my own') });
  });
  it('the relay view of a record carries the metadata and the order in words', () => {
    const rec = normalizeTxRecord({ id: `acc://${'ab'.repeat(32)}@fic-harbor.acme/kernel`, message: { transaction: ordered(hex(STOP)) } });
    expect(rec.header).toEqual({ principal: KERNEL_ACCOUNT, authorities: [], metadata: hex(STOP), order: extractTxHeader(ordered(hex(STOP))).header.order });
  });
  it('no metadata: the header and the relay view have exactly their old members', () => {
    expect(extractTxHeader(writeOf(kernelItems(TWO))).header).toEqual({ principal: KERNEL_ACCOUNT });
    expect(extractTxHeader(ordered('')).header).toEqual({ principal: KERNEL_ACCOUNT });
    expect(normalizeTxRecord({ id: `acc://${'ab'.repeat(32)}@x`, message: { transaction: writeOf(kernelItems(TWO)) } }).header).toEqual({ principal: KERNEL_ACCOUNT, authorities: [] });
  });
  it('the display shows the order; without one it is the old display', () => {
    const header = extractTxHeader(ordered(hex(STOP))).header;
    const pr = { requestId: 'r', txHash: 't', signerUrl: 's', account: KERNEL_ACCOUNT, actionSummary: 'a', bodyType: 'writeData', expiresAt: 'x' } as const;
    expect(buildDisplay({ ...pr, header })).toEqual([['Principal', KERNEL_ACCOUNT], ['Body type', 'writeData'], ['Order', header.order!.words]]);
    expect(buildDisplay({ ...pr, header: { principal: KERNEL_ACCOUNT } })).toEqual([['Principal', KERNEL_ACCOUNT], ['Body type', 'writeData']]);
  });
});

describe('C06-A8: the order is judged before an approve', () => {
  const notUnderstood: Array<[string, RawTx]> = [
    ['an unknown version', ordered(hex('certen-order/2;on-failure=stop'))],
    ['the prefix in upper case', ordered(hex(STOP.toUpperCase()))],
    ['the prefix alone', ordered(hex('certen-order'))],
    ['a valid text and a space', ordered(hex(STOP + ' '))],
    ['a valid text and a NUL byte', ordered(hex(STOP) + '00')],
    ['an unknown failure mode', ordered(hex('certen-order/1;on-failure=retry'))],
    ['stop, two legs on one chain, two kernels (one proof there opens both)', ordered(hex(STOP), [{ chainId: 84532, notAfter: NOW_S + 3600 }, { chainId: 84532, kernel: '0x' + '2b'.repeat(20), notAfter: NOW_S + 7200 }])],
    ['continue, a leg that ends with the one before it', ordered(hex(GOON), [{ chainId: 11155111, notAfter: NOW_S + 3600 }, { chainId: 84532, notAfter: NOW_S + 3600 }])],
    ['stop, a leg that ends before the one before it', ordered(hex(STOP), [{ chainId: 11155111, notAfter: NOW_S + 7200 }, { chainId: 84532, notAfter: NOW_S + 3600 }])],
  ];
  const unreadable: Array<[string, RawTx]> = [
    ['metadata that is not hex', ordered(STOP)],
    ['metadata of an odd number of digits', ordered(hex(STOP) + '0')],
    ['a valid text and junk', ordered(hex(STOP) + 'zz')],
    ['metadata that is a number', ordered(7)],
    ['metadata that is a list', ordered([hex(STOP)])],
  ];
  const fine: Array<[string, RawTx]> = [
    ['stop, two legs on two chains in turn', ordered(hex(STOP))],
    ['continue, two legs on two chains in turn', ordered(hex(GOON))],
    ['stop on one leg', ordered(hex(STOP), [{ notAfter: NOW_S + 3600 }])],
    ['other metadata', ordered('deadbeef')],
    ['no metadata', writeOf(kernelItems(TWO))],
  ];

  for (const [name, tx] of notUnderstood) {
    it(`refused, not understood: ${name}`, async () => {
      expect(legOrderRefusal(tx)?.lastError).toBe('kernel_order_not_understood');
      const r = await approveOnce(tx);
      expect({ status: r.status, lastError: r.lastError, votes: r.votes.length }).toEqual({ status: 'rejected', lastError: 'kernel_order_not_understood', votes: 0 });
    });
  }
  // VR C11 T-10: metadata that is not hex of whole bytes is not what a node writes, so the body cannot be shown to be the transaction its hash names:
  // the hash check, which runs straight after the read, refuses it by its own name and the engine is never asked. legOrderRefusal still names it.
  const HASH_CHECK_NAME: Record<string, string> = {
    'metadata that is not hex': 'transaction_body_not_canonical',
    'metadata of an odd number of digits': 'transaction_body_not_canonical',
    'a valid text and junk': 'transaction_body_not_canonical',
    'metadata that is a number': 'transaction_hash_unverifiable',
    'metadata that is a list': 'transaction_body_not_canonical',
  };
  // VF-26: what a payment claims stands in the same field
  const CLAIMS = `certen-claims/1;{"policyHash":"0x${'c0'.repeat(32)}"}`;
  for (const [name, text] of [['claims and a space', `${CLAIMS} `], ['claims of version 2', CLAIMS.replace('/1', '/2')], ['claims in upper case', CLAIMS.toUpperCase()], ['no claim', 'certen-claims/1;{}']] as const) {
    it(`refused, claims that cannot be read: ${name}`, async () => {
      const r = await approveOnce(ordered(hex(text)));
      expect({ status: r.status, lastError: r.lastError, votes: r.votes.length }).toEqual({ status: 'rejected', lastError: 'kernel_claims_not_understood', votes: 0 });
    });
  }
  for (const [word, order] of [['stop', STOP], ['continue', GOON]] as const) {
    it(`approved, an order with claims behind it: both are read and shown (${word})`, async () => {
      const both = ordered(hex(`${order};${CLAIMS}`));
      expect(extractTxHeader(both).header.order).toEqual(extractTxHeader(ordered(hex(order))).header.order);
      const shown = kernelDisplay(both)!;
      for (const pair of [...kernelDisplay(ordered(hex(order)))!, ...kernelDisplay(ordered(hex(CLAIMS)))!.filter((p) => p[0].startsWith('Claims'))]) expect(shown).toContainEqual(pair);
      expect(await approveOnce(both)).toMatchObject({ status: 'signed' });
    });
  }
  for (const [name, text] of [['a space after the claims', `${STOP};${CLAIMS} `], ['no semicolon', `${STOP}${CLAIMS}`], ['nothing behind it', `${STOP};`], ['the claims first', `${CLAIMS};${STOP}`],
    ['claims of version 2', `${STOP};${CLAIMS.replace('/1', '/2')}`], ['two orders', `${STOP};${GOON};${CLAIMS}`], ['a note behind it', `${STOP};a note`]] as const) {
    it(`refused, an order and claims that are not that one text: ${name}`, async () => {
      const r = await approveOnce(ordered(hex(text)));
      expect({ status: r.status, votes: r.votes.length }).toEqual({ status: 'rejected', votes: 0 });
      expect(r.lastError).toMatch(/^kernel_(order|claims)_not_understood$/);
    });
  }
  it('an order whose legs cannot keep it is refused with claims behind it as well', async () => {
    expect(legOrderRefusal(ordered(hex(`${STOP};${CLAIMS}`), [{ chainId: 84532, notAfter: NOW_S + 3600 }, { chainId: 11155111, notAfter: NOW_S + 3600 }]))?.lastError).toBe('kernel_order_not_understood');
  });
  it('claims that can be read are approved, and shown in words to who decides', async () => {
    expect(await approveOnce(ordered(hex(CLAIMS)))).toMatchObject({ status: 'signed' });
    expect(kernelDisplay(ordered(hex(CLAIMS)))).toContainEqual(['Claims (of the sender; the account does not check them)', `Claims that the policy 0x${'c0'.repeat(32)} was evaluated before it was made. Nobody compares it.`]);
    expect(kernelDisplay(ordered(hex(`${CLAIMS} `)))!.map((p) => p[0])).toContain('Header metadata');
  });
  for (const [name, tx] of unreadable) {
    it(`refused, unreadable: ${name}`, async () => {
      expect(legOrderRefusal(tx)?.lastError).toBe('header_metadata_unreadable');
      const r = await approveOnce(tx);
      expect({ status: r.status, lastError: r.lastError, votes: r.votes.length, asked: r.asked.length }).toEqual({ status: 'discovered', lastError: HASH_CHECK_NAME[name], votes: 0, asked: 0 }); // open, not a verdict
    });
  }
  for (const [name, tx] of fine) {
    it(`approved: ${name}`, async () => {
      expect(legOrderRefusal(tx)).toBeUndefined();
      const r = await approveOnce(tx);
      expect({ status: r.status, votes: r.votes.length }).toEqual({ status: 'signed', votes: 1 });
    });
  }
  it('the refusal names the problem', () => {
    expect(legOrderRefusal(ordered(hex('certen-order/2')))?.reason).toMatch(/certen-order\/2.*begins with certen-order but is neither/);
    expect(legOrderRefusal(ordered(hex(STOP), [{ chainId: 84532, notAfter: NOW_S + 3600 }, { chainId: 84532, kernel: '0x' + '2b'.repeat(20), notAfter: NOW_S + 7200 }]))?.reason).toMatch(/legs 0 and 1 are both on chain 84532/);
  });
  it('a reject is never refused: a deny of a not-understood order is cast as a reject vote', async () => {
    const r = await approveOnce(ordered(hex('certen-order/2')), NOW_S, 'deny', true);
    expect({ status: r.status, votes: r.votes.length }).toEqual({ status: 'rejected', votes: 1 });
    expect(JSON.stringify(r.votes[0])).toContain('"vote":"reject"');
  });
  it('the engine is shown the order before it decides', async () => {
    const r = await approveOnce(ordered(hex(STOP)));
    const asked = r.asked[0] as { header: Record<string, unknown>; display: [string, string][] };
    expect(asked.header['order']).toEqual(extractTxHeader(ordered(hex(STOP))).header.order);
    expect(asked.display.find(([l]) => l === 'Order')?.[1]).toContain('held back and never run');
  });
});

describe('C06-A8: without metadata, byte for byte as before', () => {
  const golden = JSON.parse(readFileSync(join(KERNEL_FIXTURES, 'order-none-approved.json'), 'utf8')) as { base: string; cases: Record<string, unknown> };
  it('the golden was written by the base signer and covers every case', () => {
    expect(golden.base).toBe('d948e1d');
    expect(Object.keys(golden.cases)).toEqual(unorderedCases().map(([n]) => n));
  });
  // VR C11 T-10: the golden was written by asking the node for ORDER_TX, which none of these bodies hashes to. Asked the same way, the hash check refuses
  // it straight after the read (transaction_hash_mismatch): no engine question, no vote. Asked honestly (by the body's own hash), the vote envelope and
  // the request are the golden's byte for byte, once the hash and the signature it changes are put back. The empty metadata member is not what a node
  // writes (the encoder drops it), so even asked honestly it is refused by name (transaction_body_not_canonical), with nothing asked.
  const scrub = (v: unknown, hash: string): unknown =>
    JSON.parse(JSON.stringify(v).split(hash).join(ORDER_TX), (k, x) => (k === 'signature' && typeof x === 'string' ? '(signature)' : x));
  for (const [name, tx, nowS] of unorderedCases()) {
    it(`${name}, asked under the golden's hash: refused by the hash check, nothing asked, no vote`, async () => {
      const out = await approveOnce(tx, nowS, 'approve', false, ORDER_TX);
      expect({ status: out.status, lastError: out.lastError, votes: out.votes, asked: out.asked }).toEqual({ status: 'discovered', lastError: 'transaction_hash_mismatch', votes: [], asked: [] });
    });
    it(`${name}, asked honestly: the same vote envelope, policy request, display and summary hash`, async () => {
      const g = golden.cases[name] as { asked: unknown };
      const hash = orderTxOf(tx);
      const out = await approveOnce(tx, nowS);
      if (name === 'a kernel intent with an empty metadata member') {
        expect({ status: out.status, lastError: out.lastError, votes: out.votes, asked: out.asked }).toEqual({ status: 'discovered', lastError: 'transaction_body_not_canonical', votes: [], asked: [] });
        expect(hash).not.toBe(ORDER_TX);
      } else {
        // VR C11 WP2: the request also carries the transaction itself, exactly; everything else is the golden's, byte for byte
        const [{ transaction, ...rest }] = out.asked as [Record<string, unknown>];
        expect([out.asked.length, transaction]).toEqual([1, tx]);
        // review 1, D1: the pairs of a kernel intent stand after the golden's own, and the summary hash covers both. Without them it is the golden's
        const shown = rest['display'] as [string, string][];
        const added = kernelDisplay(tx) ?? [];
        const before = shown.slice(0, shown.length - added.length);
        expect([shown.slice(before.length), rest['summaryHash']]).toEqual([added, tclSummaryV1(shown)]);
        const asBefore = { ...rest, display: before, summaryHash: tclSummaryV1(before) };
        expect(JSON.stringify(scrub({ ...out, asked: [asBefore] }, hash))).toBe(JSON.stringify(scrub(g, ORDER_TX)));
      }
    });
  }
});
