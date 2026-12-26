/**
 * VR C11 WP2 follow-up: one transaction hash, two entries. The hash of a data entry is a Merkle root over the items without marks for leaves and nodes, and
 * it does not cover the entry's type. So a node can show a kernel payment in another shape, under the payment's own hash, with nothing of the payment left
 * to see. Every shape is built here from a real entry, shown to have the same hash, and refused by name before anybody is asked. FICTIONAL accounts.
 */
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import pino from 'pino';
import { MockAccumulateClient } from '../src/accumulate/client.js';
import { core, encoding } from '../src/accumulate/sdk.js';
import { bodyHashRefusal } from '../src/binding/body-hash.js';
import { withDecisionTransaction } from '../src/binding/decision-transaction.js';
import { singleKeyring } from '../src/signer/keyring.js';
import { LocalSigner } from '../src/signer/signer.js';
import type { PolicyRequest } from '../src/types.js';
import { DirectVoteBackend, type VotableTx } from '../src/vote/backend.js';
import { GatewayVoteBackend, type GatewayClient } from '../src/vote/adapters/certen-gateway.js';
import { decide, RIG_PAGE } from './support/decision-rig.js';
import { hashOf } from './support/honest-tx.js';
import { KERNEL_ACCOUNT, NOW_S, k2Tx, K2, kernelItems, kernelTx, writeOf, type RawTx } from './support/kernel-entry.js';

const sha = (...hex: string[]): string => { const h = createHash('sha256'); for (const x of hex) h.update(Buffer.from(x, 'hex')); return h.digest('hex'); };
const OPEN = { notAfter: NOW_S + 3600 };
/** Two items as the one 64-byte item that has the hash of the node above them. */
const pair = (a: string, b: string): string => sha(a) + sha(b);
/** The Merkle root of the items, computed here and not by the encoder. */
const root = (items: string[]): string => {
  let row = items.map((x) => sha(x));
  while (row.length > 1) row = Array.from({ length: Math.ceil(row.length / 2) }, (_, i) => (row[2 * i + 1] === undefined ? row[2 * i]! : sha(row[2 * i]! + row[2 * i + 1]!)));
  return row[0]!;
};
/** All items as the one 64-byte item that has the hash of their root: the two hashes the root is made of. */
const all = (items: string[]): string => {
  const left = 2 ** Math.ceil(Math.log2(items.length)) / 2;
  return root(items.slice(0, left)) + root(items.slice(left));
};
const withEntry = (tx: RawTx, entry: Record<string, unknown>): RawTx => ({ ...tx, body: { ...tx.body, entry } });
const dbl = (tx: RawTx, data: string[]): RawTx => withEntry(tx, { type: 'doubleHash', data });
const acc = (tx: RawTx, data: string[]): RawTx => withEntry(tx, { type: 'accumulate', data });
const itemsOf = (tx: RawTx): string[] => (tx.body['entry'] as { data: string[] }).data;

/** A factom entry's bytes, as the protocol writes them (version, account, length of the external ids, external ids, data). */
const factomBytes = (accountId: string, extIds: string[], data: string): string => {
  const two = (n: number) => n.toString(16).padStart(4, '0');
  const ext = extIds.map((x) => two(x.length / 2) + x).join('');
  return '00' + accountId + two(ext.length / 2) + ext + data;
};
const factomItem = (bytes: string): string => createHash('sha512').update(Buffer.from(bytes, 'hex')).digest('hex') + bytes;

const pay1 = kernelTx([OPEN]);                                    // 2 items
const pay2 = kernelTx([OPEN, OPEN]);                              // 3 items
const pay3 = kernelTx([OPEN, OPEN, OPEN]);                        // 4 items
const [a, b] = itemsOf(pay1) as [string, string];
const [p, q, r] = itemsOf(pay2) as [string, string, string];
const [w, x, y, z] = itemsOf(pay3) as [string, string, string, string];
const control = kernelTx([{ ...OPEN, kind: 2 }]);
const flagged: RawTx = { ...pay1, body: { ...pay1.body, writeToState: true } };
const to: RawTx = { header: { principal: 'acc://fic-harbor.acme/data' }, body: { type: 'writeDataTo', recipient: KERNEL_ACCOUNT, entry: pay1.body['entry'] } };
const plainAcc = acc(pay1, ['aa', 'bb', 'cc']);
const FACTOM = { type: 'factom', accountId: '1c'.repeat(32), extIds: ['aabb', 'cc'], data: 'dd'.repeat(20) };

/** what it is, the transaction that is meant, the other shape under the same hash, the rule */
const TWINS: Array<[string, RawTx, RawTx, string]> = [
  ['a payment as one item of 64 bytes', pay1, dbl(pay1, [pair(a, b)]), 'item_64_bytes'],
  ['the real Kermit payment 0e9c1ab5 as one item of 64 bytes', k2Tx(), dbl(k2Tx(), [all(itemsOf(k2Tx()))]), 'item_64_bytes'],
  ['a payment as one 32-byte item of an accumulate entry', pay1, acc(pay1, [root([a, b])]), 'item_32_bytes'],
  ['the real Kermit payment 0e9c1ab5 as one 32-byte item', k2Tx(), acc(k2Tx(), [root(itemsOf(k2Tx()))]), 'item_32_bytes'],
  ['two legs: the index and the first payload folded', pay2, dbl(pay2, [pair(p, q), r]), 'item_64_bytes'],
  ['two legs: everything folded', pay2, dbl(pay2, [all([p, q, r])]), 'item_64_bytes'],
  ['two legs as one 32-byte item', pay2, acc(pay2, [root([p, q, r])]), 'item_32_bytes'],
  ['three legs: the index still shown, the last two payloads folded', pay3, dbl(pay3, [w, x, pair(y, z)]), 'item_64_bytes'],
  ['three legs: folded twice, side by side', pay3, dbl(pay3, [pair(w, x), pair(y, z)]), 'item_64_bytes'],
  ['three legs: a fold of folds', pay3, dbl(pay3, [pair(pair(w, x), pair(y, z))]), 'item_64_bytes'],
  ['a change of control as one item of 64 bytes', control, dbl(control, [all(itemsOf(control))]), 'item_64_bytes'],
  ['a payment kept as state', flagged, acc(flagged, [root([a, b])]), 'item_32_bytes'],
  ['a writeDataTo, folded', to, dbl(to, [pair(a, b)]), 'item_64_bytes'],
  ['a writeDataTo as one 32-byte item', to, acc(to, [root([a, b])]), 'item_32_bytes'],
  ['one item written doubleHash, as one 32-byte item', dbl(pay1, ['ab']), acc(pay1, [sha('ab')]), 'item_32_bytes'],
  ['an accumulate entry of two items, folded', acc(pay1, [a, b]), acc(pay1, [pair(a, b)]), 'item_64_bytes'],
  ['an accumulate entry of three items, partly folded', plainAcc, acc(pay1, [pair('aa', 'bb'), 'cc']), 'item_64_bytes'],
  ['a factom entry as one item of an accumulate entry', withEntry(pay1, FACTOM), acc(pay1, [factomItem(factomBytes(FACTOM.accountId, FACTOM.extIds, FACTOM.data))]), 'item_factom_entry'],
  ['a factom entry without external ids', withEntry(pay1, { type: 'factom', accountId: '1c'.repeat(32), data: 'dd' }), acc(pay1, [factomItem(factomBytes('1c'.repeat(32), [], 'dd'))]), 'item_factom_entry'],
];

describe('one hash, two entries: the other shape is refused by name', () => {
  it.each(TWINS)('%s: the same hash, so nothing but the shape tells them apart', (_n, meant, twin) => {
    expect(hashOf(twin)).toBe(hashOf(meant));
    expect(twin).not.toEqual(meant);
  });
  it.each(TWINS)('%s: refused, the rule named', (_n, meant, twin, rule) => {
    const refused = bodyHashRefusal(hashOf(meant), twin);
    expect(refused).toMatchObject({ lastError: 'transaction_body_not_canonical', evidence: { rule } });
    expect(refused!.reason).toContain(rule);
    expect(refused!.evidence['at']).toMatch(/^\/body\/entry\/data\/\d+$/);
  });
  it.each(TWINS)('%s: what was meant is accepted', (_n, meant) => {
    expect(bodyHashRefusal(hashOf(meant), meant)).toBeUndefined();
  });
  it.each(TWINS)('%s: nobody is asked, nothing is stored or signed, the request stays open', async (_n, _m, twin) => {
    const d = await decide(twin);
    expect({ asked: d.asked.length, votes: d.acc.submissions.length, status: d.out.status, lastError: d.out.lastError, stored: await d.store.getPolicyRequest(d.txHash) })
      .toEqual({ asked: 0, votes: 0, status: 'discovered', lastError: 'transaction_body_not_canonical', stored: undefined });
  });
  it.each(TWINS)('%s: neither vote backend votes, approve or reject', async (_n, _m, twin) => {
    const node = new MockAccumulateClient();
    let calls = 0;
    const gw = { requestSigningData: async () => { calls++; throw new Error('asked'); }, submitSignature: async () => { calls++; throw new Error('asked'); } } as unknown as GatewayClient;
    const keys = singleKeyring(new LocalSigner(new Uint8Array(32).fill(7)), RIG_PAGE);
    const silent = pino({ level: 'silent' });
    const votable: VotableTx = { txHash: hashOf(twin), signerUrl: RIG_PAGE, signerVersion: 1, rawTransaction: twin, lastUsedOn: 0, account: KERNEL_ACCOUNT };
    for (const backend of [new DirectVoteBackend(node, keys, silent), new GatewayVoteBackend(gw, keys, silent)]) for (const vote of ['approve', 'reject'] as const) {
      expect(await backend.cast(votable, vote)).toEqual({ ok: false, error: 'transaction_body_not_canonical', cast: 'none' });
    }
    expect({ calls, submitted: node.submissions.length }).toEqual({ calls: 0, submitted: 0 });
  });
  it.each(TWINS)('%s: it is not sent as the transaction of a question', (_n, meant, twin) => {
    const asked = withDecisionTransaction({ txHash: hashOf(meant), bodyType: String(twin.body.type) } as unknown as PolicyRequest, twin);
    expect(asked).not.toHaveProperty('transaction');
    expect(asked.transactionNotSent).toEqual({ reason: 'transaction_body_not_canonical' });
  });
});

describe('every fold there is', () => {
  // Every way to cut the Merkle tree of 1 to 9 items: a node is either opened or shown as one 64-byte item. Only the cut that opens every node is accepted.
  type Node = { leaf: string } | { l: Node; r: Node };
  const h = (n: Node): string => ('leaf' in n ? sha(n.leaf) : sha(h(n.l) + h(n.r)));
  const treeOf = (items: string[]): Node => {
    let row: Node[] = items.map((leaf) => ({ leaf }));
    while (row.length > 1) row = Array.from({ length: Math.ceil(row.length / 2) }, (_, i) => (row[2 * i + 1] === undefined ? row[2 * i]! : { l: row[2 * i]!, r: row[2 * i + 1]! }));
    return row[0]!;
  };
  const cuts = (n: Node): string[][] => ('leaf' in n ? [[n.leaf]] : [[h(n.l) + h(n.r)], ...cuts(n.l).flatMap((l) => cuts(n.r).map((s) => [...l, ...s]))]);
  it.each(['doubleHash', 'accumulate'] as const)('%s: each cut with the hash of the whole is refused, but the whole', (type) => {
    let same = 0;
    for (let n = 1; n <= 9; n++) {
      const items = Array.from({ length: n }, (_, i) => (i + 1).toString(16).padStart(2, '0').repeat(i + 1));
      const whole = withEntry(pay1, { type, data: items });
      const want = hashOf(whole);
      expect(bodyHashRefusal(want, whole)).toBeUndefined();
      for (const data of cuts(treeOf(items))) {
        const t = withEntry(pay1, { type, data });
        if (data.join() === items.join() || hashOf(t) !== want) continue; // a cut of another tree shape has another hash
        same++;
        expect(bodyHashRefusal(want, t)?.evidence['rule'], data.join()).toBe('item_64_bytes');
      }
    }
    expect(same).toBe(31); // of all the cuts, those whose own tree has the hash of the whole
  });
});

describe('an entry the signer has no form for has no hash here', () => {
  const zero = '00'.repeat(32);
  const none: Array<[string, Record<string, unknown> | undefined]> = [
    ['no entry (the protocol hashes it as 32 zero bytes)', undefined],
    ['an accumulate entry of no items (the same 32 zero bytes)', { type: 'accumulate', data: [] }],
    ['a doubleHash entry of no items', { type: 'doubleHash', data: [] }],
    ['an entry of an unknown type', { type: 'unknown', data: [a, b] }],
    ['a proxy entry', { type: 'proxy', data: [a, b] }],
    ['an entry inside an entry', { type: 'doubleHash', data: [{ type: 'doubleHash', data: [a, b] }] }],
    ['an entry type written another way', { type: 'DoubleHash', data: [a, b] }],
    ['an entry type written as its number', { type: 3, data: [a, b] }],
    ['no entry type', { data: [a, b] }],
  ];
  it.each(none)('%s: refused by name', (_n, entry) => {
    const t = withEntry(pay1, entry as Record<string, unknown>);
    if (entry === undefined) delete t.body['entry'];
    let own = hashOf(pay1);
    try { own = hashOf(t); } catch { /* it has no hash */ }
    expect(['transaction_hash_unverifiable', 'transaction_body_not_canonical']).toContain(bodyHashRefusal(own, t)?.lastError);
  });
  it('a factom entry without data has no hash here, and the one item that has its hash on the network is refused', () => {
    const shown = withEntry(pay1, { type: 'factom', accountId: '1c'.repeat(32) });
    const item = acc(pay1, [factomItem(factomBytes('1c'.repeat(32), [], ''))]);
    expect(bodyHashRefusal(hashOf(item), shown)?.lastError).toBe('transaction_hash_unverifiable');
    expect(bodyHashRefusal(hashOf(item), item)?.evidence['rule']).toBe('item_factom_entry');
  });
  it('the hash of an entry of no items, as one 32-byte item: refused', () => {
    const t = acc(pay1, [zero]);
    expect(bodyHashRefusal(hashOf(t), t)?.evidence['rule']).toBe('item_32_bytes');
  });
});

describe('a body of 64 bytes', () => {
  // A data write's body hash is itself a node of two hashes, so any body that encodes to 64 bytes could stand for one. The network runs none (msg_transaction.go: "body is 64 bytes long").
  const send = (n: number): RawTx => ({ header: { principal: 'acc://fic-payer.acme/tokens' }, body: { type: 'sendTokens', to: [{ url: `acc://fic-${'p'.repeat(n)}.acme/tokens`, amount: '1' }] } });
  const size = (t: RawTx): number => encoding.encode(new core.Transaction(t).body).length;
  const at = (bytes: number): RawTx => { for (let n = 1; n < 60; n++) if (size(send(n)) === bytes) return send(n); throw new Error('no such size'); };
  it('is refused by name', async () => {
    const t = at(64);
    expect(bodyHashRefusal(hashOf(t), t)).toMatchObject({ lastError: 'transaction_body_not_canonical', evidence: { rule: 'body_64_bytes', at: '/body' } });
    const d = await decide(t);
    expect([d.asked.length, d.acc.submissions.length]).toEqual([0, 0]);
  });
  it.each([63, 65])('near miss: %i bytes is signed', async (bytes) => {
    const d = await decide(at(bytes));
    expect([d.out.status, d.acc.submissions.length]).toEqual(['signed', 1]);
  });
  it('near miss: a data write whose body encodes to 64 bytes is hashed in two parts, and signed', async () => {
    const t = [...Array(60).keys()].map((n) => writeOf(['ab'.repeat(n + 1)])).find((c) => size(c) === 64)!;
    expect(size(t)).toBe(64);
    expect((await decide(t)).out.status).toBe('signed');
  });
});

describe('near misses are signed as before', () => {
  const lone = 'ab'.repeat(200);
  it.each<[string, RawTx]>([
    ['an item of 63 bytes', writeOf(['ab'.repeat(63)])],
    ['an item of 65 bytes', writeOf(['ab'.repeat(65)])],
    ['a doubleHash entry of one 32-byte item', writeOf(['ab'.repeat(32)])],
    ['an accumulate entry of one 31-byte item', acc(pay1, ['ab'.repeat(31)])],
    ['an accumulate entry of one 33-byte item', acc(pay1, ['ab'.repeat(33)])],
    ['an accumulate entry of two 32-byte items', acc(pay1, ['ab'.repeat(32), 'cd'.repeat(32)])],
    ['an accumulate entry of one empty item', acc(pay1, [''])],
    ['an accumulate entry of one long item', acc(pay1, [lone])],
    ['a doubleHash entry that holds a factom entry\'s bytes: no factom entry has its hash', writeOf([factomItem(factomBytes('1c'.repeat(32), [], 'dd'))])],
    ['a factom entry', withEntry(pay1, FACTOM)],
    ['a factom entry whose data is 64 bytes', withEntry(pay1, { ...FACTOM, data: 'dd'.repeat(64) })],
  ])('%s', async (_n, t) => {
    const d = await decide(t);
    expect([d.out.status, d.asked.length, d.acc.submissions.length]).toEqual(['signed', 1, 1]);
  });
  it('kernel payments of 1 to 16 legs', () => {
    for (let n = 1; n <= 16; n++) {
      const t = writeOf(kernelItems(Array.from({ length: n }, (_, i) => ({ ...OPEN, chainId: i + 1 }))));
      expect(bodyHashRefusal(hashOf(t), t), String(n)).toBeUndefined();
    }
    expect(bodyHashRefusal(K2.txHash, k2Tx())).toBeUndefined();
  });
});
