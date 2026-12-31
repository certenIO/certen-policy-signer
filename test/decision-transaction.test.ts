/**
 * VR C11 WP2: a decision about a data write carries the transaction itself, whole, hashed by this signer, or says by name why it does not.
 */
import { afterEach, describe, expect, it } from 'vitest';
import { readFileSync, mkdtempSync, rmSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import pino from 'pino';
import { DECISION_REQUEST_MAX_BYTES, withDecisionTransaction } from '../src/binding/decision-transaction.js';
import { readKernelIntent } from '../src/binding/kernel-entry.js';
import { withDisplay } from '../src/display.js';
import { createRelayClientsHandler } from '../src/relay-clients.js';
import { FileStore } from '../src/store/store.js';
import type { PolicyRequest } from '../src/types.js';
import { closeServers, decide, listenOn, wire } from './support/decision-rig.js';
import { kernelControlOfToday } from './support/kernel-list.js';
import { hashOf } from './support/honest-tx.js';
import { K2_NOT_AFTER, KERNEL_ACCOUNT, NOW_S, k2Tx, kernelItems, kernelTx, word, writeOf, type RawTx } from './support/kernel-entry.js';

afterEach(closeServers);
const OPEN = { notAfter: NOW_S + 3600 };
const plain = (data: string[] = ['7b7d'], header: Record<string, unknown> = {}): RawTx => writeOf(data, 'acc://fic-harbor.acme/data', header);
const bytes = (v: unknown): number => Buffer.byteLength(JSON.stringify(v), 'utf8');
const F168 = JSON.parse(readFileSync(join(import.meta.dirname, 'fixtures', 'ewa-f168-80e3bb92.tx.json'), 'utf8')) as Record<string, unknown>;

/** Every body and header form of a data write that the signer asks about. */
const WRITES: Array<[string, RawTx]> = [
  ['a kernel payment', kernelTx([OPEN])],
  ['a kernel payment of 16 legs', kernelTx(Array.from({ length: 16 }, (_, i) => ({ ...OPEN, chainId: i + 1 })))],
  ['a change of control', kernelTx([{ ...OPEN, kind: 2 }])],
  ['a kernel payment kept as state', { ...kernelTx([OPEN]), body: { ...kernelTx([OPEN]).body, writeToState: true } }],
  ['a kernel payment with initiator, memo and metadata', writeOf(kernelItems([OPEN]), KERNEL_ACCOUNT, { initiator: 'a1'.repeat(32), memo: 'line 1\nline 2 é 漢 "', metadata: 'abcd' })],
  ['a plain data write', plain()],
  ['a plain data write of the accumulate entry type', { header: { principal: 'acc://fic-harbor.acme/data' }, body: { type: 'writeData', entry: { type: 'accumulate', data: ['ab', 'cd'] } } }],
  ['a plain data write with an empty item', plain(['ab', '', 'cd'])],
  ['a scratch write', { header: { principal: 'acc://fic-harbor.acme/data' }, body: { type: 'writeData', entry: { type: 'doubleHash', data: ['ab'] }, scratch: true } }],
  ['a write with authorities and an expiry', plain(['ab'], { authorities: ['acc://fic-other.acme/book'], expire: { atTime: '2027-03-01T00:00:00Z' } })],
  ['writeDataTo', { header: { principal: 'acc://fic-harbor.acme/data' }, body: { type: 'writeDataTo', recipient: 'acc://fic-other.acme/data', entry: { type: 'doubleHash', data: ['ab'] } } }],
];

describe('the transaction is in the question', () => {
  it.each(WRITES)('%s', async (_n, tx) => {
    const r = await decide(tx, { decision: 'pending' });
    expect(r.request).not.toHaveProperty('transactionNotSent');
    expect(Object.keys(r.request.transaction!)).toEqual(['header', 'body']);
    expect(r.request.transaction).toEqual(tx);
    // what a service gets over the wire is still the transaction that the hash names
    expect(hashOf(wire(r.request).transaction)).toBe(r.request.txHash);
  });
  it('the real Kermit transactions 0e9c1ab5 and 80e3bb92, under their recorded hashes', async () => {
    const k2 = await decide(k2Tx(), { nowS: K2_NOT_AFTER - 60, decision: 'pending' });
    expect([k2.request.txHash.slice(0, 8), k2.request.transaction]).toEqual(['0e9c1ab5', k2Tx()]);
    const raw = (F168['transaction'] ?? F168['rawTransaction'] ?? F168) as RawTx;
    const old = await decide({ header: raw.header, body: raw.body }, { decision: 'pending' });
    expect([old.request.txHash.slice(0, 8), old.request.transaction]).toEqual(['80e3bb92', { header: raw.header, body: raw.body }]);
  });
  it('another kind of transaction carries neither member', async () => {
    const r = await decide({ header: { principal: 'acc://fic-harbor.acme/tokens' }, body: { type: 'sendTokens', to: [{ url: 'acc://fic-other.acme/tokens', amount: '1' }] } }, { decision: 'pending' });
    expect(r.request).not.toHaveProperty('transaction');
    expect(r.request).not.toHaveProperty('transactionNotSent');
  });
  it('it is a copy: a policy adapter that writes to it does not touch what is signed', async () => {
    const tx = kernelTx([OPEN]);
    const policy = { decide: async (q: PolicyRequest) => { (q.transaction!.body as { type: string }).type = 'burnTokens'; return { decision: 'approve' as const }; } };
    const r = await decide(tx, { policy });
    expect([r.out.status, tx.body.type]).toEqual(['signed', 'writeData']);
  });
});

describe('only a transaction this signer hashed is sent', () => {
  const ask = (raw: unknown, txHash = hashOf(plain())): PolicyRequest =>
    withDecisionTransaction({ requestId: 'r', txHash, account: 'a', actionSummary: 's', bodyType: 'writeData', expiresAt: 'e' }, raw);
  it.each<[string, unknown, string]>([
    ['another body', plain(['7b7e']), 'transaction_hash_mismatch'],
    ['another memo', plain(undefined, { memo: 'x' }), 'transaction_hash_mismatch'],
    ['a field the hash does not cover', { ...plain(), body: { ...plain().body, note: 'x' } }, 'transaction_body_not_canonical'],
    ['a member beside header and body', { ...plain(), status: 'delivered' }, 'transaction_body_not_canonical'],
    ['a remote body', { header: plain().header, body: { type: 'remote', hash: hashOf(plain()) } }, 'transaction_body_not_shown'],
    ['a body no encoder knows', { header: plain().header, body: { type: 'batch' } }, 'transaction_hash_unverifiable'],
    ['nothing', undefined, 'transaction_body_missing'],
    ['a value JSON cannot write', { ...plain(), big: 1n }, 'transaction_hash_unverifiable'],
  ])('%s', (_n, raw, reason) => {
    const q = ask(raw);
    expect(q).not.toHaveProperty('transaction');
    expect(q.transactionNotSent).toEqual({ reason });
    expect(ask(plain()).transaction).toEqual(plain());
  });
  it('through the orchestrator: when what was resolved is not the transaction, the request says so and holds none of it', async () => {
    const other = plain(['abcdef0123']);
    const r = await decide(plain(), { decision: 'pending', tamper: (x) => (x.kind === 'resolved' ? { ...x, tx: { ...x.tx, rawTransaction: other } } : x) });
    expect(r.request.transactionNotSent).toEqual({ reason: 'transaction_hash_mismatch' });
    expect(JSON.stringify(r.request)).not.toContain('abcdef0123');
  });
});

describe('the size limit', () => {
  const base = { requestId: 'r', account: 'a', actionSummary: 's', bodyType: 'writeData', expiresAt: 'e' };
  const at = (n: number) => { const tx = plain(['ab'], { memo: 'm'.repeat(n) }); return { tx, q: withDecisionTransaction({ ...base, txHash: hashOf(tx) }, tx) }; };
  it('the whole request, transaction included, is at most the limit; one byte more and the transaction is left out by name', () => {
    const n = DECISION_REQUEST_MAX_BYTES - bytes(at(1).q) + 1;
    expect(bytes(at(n).q)).toBe(DECISION_REQUEST_MAX_BYTES);
    expect(at(n).q.transaction).toEqual(at(n).tx);
    const over = at(n + 1);
    expect(over.q).not.toHaveProperty('transaction');
    expect(over.q.transactionNotSent).toEqual({ reason: 'transaction_too_large', transactionBytes: bytes(over.tx), limitBytes: DECISION_REQUEST_MAX_BYTES });
  });
  it('the other members count, and bytes are counted, not characters', () => {
    const tx = plain(['ab'], { memo: 'é'.repeat(16_000) });
    const q = { ...base, txHash: hashOf(tx) };
    expect(withDecisionTransaction(q, tx).transaction).toEqual(tx);
    expect(withDecisionTransaction({ ...q, actionSummary: 'é'.repeat(17_000) }, tx).transactionNotSent?.reason).toBe('transaction_too_large');
  });
  it('the largest entry Accumulate takes (20,480 bytes) fits', async () => {
    const r = await decide(plain(['ab'.repeat(10_240), 'cd'.repeat(10_100)]), { decision: 'pending' });
    expect(r.request.transactionNotSent).toBeUndefined();
  });

  /** A memo of control characters: 6 bytes of JSON each, twice in the request. */
  const huge = (legs: RawTx): RawTx => ({ ...legs, header: { ...legs.header, memo: '\u0001'.repeat(9_000) } });
  it('a kernel intent whose transaction did not fit is not approved, by name; it can be rejected', async () => {
    for (const kind of [1, 2]) {
      const tx = huge(kernelTx([{ ...OPEN, kind }]));
      expect(readKernelIntent(tx)).toMatchObject({ ok: true });
      const r = await decide(tx);
      expect(r.request.transactionNotSent?.reason).toBe('transaction_too_large');
      expect([r.out.status, r.out.lastError, r.acc.submissions.length]).toEqual(['rejected', 'kernel_transaction_not_sent', 0]);
      expect((await r.store.getReceipt(r.txHash))!.policyEvidence).toMatchObject({ blockedBy: 'kernel_transaction_not_sent', notSent: 'transaction_too_large' });
      const no = await decide(tx, { decision: 'deny', options: { submitRejectVote: true } });
      expect([no.out.status, no.acc.submissions.length]).toEqual(['rejected', 1]);
    }
  });
  it('near miss: any other data write of that size is decided as before, and a kernel intent that fits is approved', async () => {
    const r = await decide(huge(plain()));
    expect([r.request.transactionNotSent?.reason, r.out.status]).toEqual(['transaction_too_large', 'signed']);
    expect((await decide(kernelTx([OPEN]))).out.status).toBe('signed');
  });
});

describe('where the request goes', () => {
  it('stored and relayed whole, after a restart too', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'wp2-'));
    try {
      const path = join(dir, 'state.json');
      const r = await decide(WRITES[4]![1], { decision: 'pending', store: new FileStore(path) });
      const again = new FileStore(path);
      const handler = createRelayClientsHandler({
        reservedKeys: [], query: async () => ({}), evm: [], pages: () => [], logger: pino({ level: 'silent' }), getPolicyRequest: (h) => again.getPolicyRequest(h),
        clients: [{ name: 'console', key: 'console-client-key-0123456789', scopes: ['pending'] }],
      });
      const base = await listenOn(http.createServer((q, s) => { void handler(q, s, new URL(q.url ?? '/', 'http://localhost')); }));
      const got = await (await fetch(`${base}/relay/pending/${r.txHash}`, { headers: { 'x-relay-client': 'console', 'x-api-key': 'console-client-key-0123456789' } })).json();
      expect(got).toEqual(wire(r.request));
      expect(hashOf((got as PolicyRequest).transaction)).toBe(r.txHash);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
  it('in no hash: the display and its hash do not depend on the member; a kernel intent is in the display by its own pairs', async () => {
    const tx = kernelTx([OPEN]);
    const r = await decide(tx, { decision: 'pending' });
    const { transaction: _t, display, summaryHash, ...rest } = r.request;
    expect(withDisplay(rest, {}, tx)).toMatchObject({ display, summaryHash });
    expect(withDisplay(r.request, {}, tx)).toMatchObject({ display, summaryHash });
  });
  it('the same on every poll and for every page, but for the members that always change', async () => {
    for (const tx of [kernelTx([OPEN]), { ...plain(), header: { ...plain().header, memo: '\u0001'.repeat(9_000) } }]) {
      const strip = ({ requestId: _r, expiresAt: _e, signerUrl: _s, ...x }: PolicyRequest) => x;
      const a = await decide(tx, { decision: 'pending' });
      await a.run();
      const b = await decide(tx, { decision: 'pending', page: 'acc://fic-another-seat-with-a-longer-name.acme/book/1' });
      expect(strip(a.asked[1]!)).toEqual(strip(a.request));
      expect(strip(b.request)).toEqual(strip(a.request));
    }
  });
  it.each(['approve', 'deny', 'pending'] as const)('in no log line, receipt or row (%s)', async (decision) => {
    const mark = 'fe'.repeat(20);
    const tx = plain([mark, 'ab']);
    const r = await decide(tx, { decision, options: { submitRejectVote: true } });
    expect(JSON.stringify(r.request)).toContain(mark);
    expect(r.log.length).toBeGreaterThan(1);
    expect(r.log.join('')).not.toContain(mark);
    expect(JSON.stringify([r.out, await r.store.getReceipts(r.txHash)])).not.toContain(mark);
  });
  it('in no log line when the policy engine fails', async () => {
    const mark = 'fe'.repeat(20);
    const r = await decide(plain([mark]), { policy: { decide: async () => { throw new Error('policy engine HTTP 500'); } } });
    expect(r.log.join('')).toContain('policy decision failed');
    expect(r.log.join('')).not.toContain(mark);
  });
});

describe('an operation of a change of control that no kernel knows', () => {
  const control = (kinds: number[]): RawTx => kernelTx([{ ...OPEN, kind: 2, payload: word(0x40) + '01'.repeat(32) + word(kinds.length) + kinds.map((k) => word(k) + 'c2'.repeat(20).padStart(64, '0') + 'd2'.repeat(32)).join('') }]);
  it.each([[[0]], [[4]], [[5]], [[255]], [[1, 4]], [[4, 1]], [[1, 2, 3, 0]]])('%j is refused by name', async (kinds) => {
    expect(readKernelIntent(control(kinds))).toMatchObject({ ok: false, rule: 'control_op' });
    const r = await decide(control(kinds));
    expect([r.out.status, r.out.lastError, r.acc.submissions.length]).toEqual(['rejected', 'kernel_intent_undecodable', 0]);
  });
  it.each([[[1]], [[2]], [[3]], [[1, 2, 3]], [[]]])('near miss: %j is approved', async (kinds) => {
    // what the account has is known, and one that works stays when the other goes (T-546)
    expect((await decide(control(kinds), { kernelControl: kernelControlOfToday(['0x' + 'c2'.repeat(20), '0x' + '41'.repeat(20)]) })).out.status).toBe('signed');
  });
  it('256 is still not a uint8', () => { expect(readKernelIntent(control([256]))).toMatchObject({ ok: false, rule: 'payload' }); });
});
