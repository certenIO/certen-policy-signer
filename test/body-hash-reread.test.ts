/**
 * VR C11, T-10: a read whose transaction does not hash to the one asked for is not a verdict.
 *
 * Nothing is signed and nothing reaches the engine, the notifier, binding or the receipt store (test/body-hash-first.test.ts). The request also stays
 * open: its status and any hold are kept, the next read waits out a backoff (30 s, doubling to 15 min), repeated failures are counted and, from the
 * third, alarmed by name, and a later read that hashes proceeds as normal. Only a real final state ends it. FICTIONAL accounts, no network.
 */
import { describe, expect, it } from 'vitest';
import pino from 'pino';
import { Writable } from 'node:stream';
import { intentBody, PRINCIPAL } from './support/binding-fixtures.js';
import { NOW_S, rig, txOf } from './support/binding-rig.js';
import type { NotifyPayload } from '../src/notify.js';
import type { Decision } from '../src/types.js';
import { metrics } from '../src/metrics.js';
import { MockAccumulateClient } from '../src/accumulate/client.js';
import { Resolver } from '../src/resolver.js';
import { DecoderRegistry } from '../src/decode/registry.js';
import type { SummaryDecoder } from '../src/decode/types.js';

const BODY = intentBody();
const ACCOUNT = `${PRINCIPAL}/tokens`;
const DEADLINE = '2027-02-01T12:00:00Z';
/** The transaction asked for: BODY with an on-chain deadline. Body A (the other answer) is BODY without it, which hashes to something else. */
const H = txOf(BODY, ACCOUNT, DEADLINE);
const TRUE_RAW = { header: { principal: ACCOUNT, expire: { atTime: DEADLINE } }, body: BODY };

function world(reply: () => Decision, o: { humanOnly?: boolean } = {}) {
  let t = NOW_S;
  const heard: NotifyPayload[] = [];
  const lines: Array<Record<string, unknown>> = [];
  const logger = pino({ level: 'warn' }, new Writable({ write(c, _e, cb) { lines.push(JSON.parse(String(c))); cb(); } }));
  // no binding on this seat, so the truth can be signed without a decision record for H
  const r = rig({ body: BODY, tx: H, reply, rules: null, clock: () => t, logger, notifier: { emit: (p) => heard.push(p) }, ...(o.humanOnly ? { humanOnly: true } : {}) });
  return {
    r, heard, lines,
    after: (s: number) => { t += s; },
    tell: { truth: () => r.acc.addPending(H, { body: BODY, principal: ACCOUNT, rawTransaction: TRUE_RAW }), other: () => r.acc.addPending(H, { body: BODY, principal: ACCOUNT }) },
  };
}
const approve = (): Decision => ({ decision: 'approve', reason: 'FICTIONAL approved' });

describe('T-10: a read that does not hash leaves the request open', () => {
  it('body A, then the transaction: signed once, after the backoff, and the failure is cleared', async () => {
    const w = world(approve);
    const first = await w.r.handle();
    expect({ status: first.status, lastError: first.lastError, count: first.unprovenReads?.count, asked: w.r.policy.calls.length, heard: w.heard.length })
      .toEqual({ status: 'discovered', lastError: 'transaction_hash_mismatch', count: 1, asked: 0, heard: 0 });
    w.tell.truth();
    // within the backoff: not read again
    expect((await w.r.handle()).unprovenReads?.count).toBe(1);
    expect(w.r.acc.submissions).toHaveLength(0);
    w.after(31);
    const signed = await w.r.handle();
    expect({ status: signed.status, lastError: signed.lastError, unproven: signed.unprovenReads, votes: w.r.acc.submissions.length, asked: w.r.policy.calls.length })
      .toEqual({ status: 'signed', lastError: undefined, unproven: undefined, votes: 1, asked: 1 });
    w.after(3600);
    await w.r.handle();
    expect(w.r.acc.submissions).toHaveLength(1);
  });

  it('body A again and again: open, counted, backed off, alarmed by name from the third, never final', async () => {
    const w = world(approve);
    const waits: number[] = [];
    const firsts = new Set<number>();
    const counted = () => Number(/signer_unproven_reads_total (\d+)/.exec(metrics.render())?.[1] ?? 0);
    const before = counted();
    for (let i = 1; i <= 7; i++) {
      const row = await w.r.handle();
      firsts.add(row.unprovenReads!.firstAt);
      expect({ status: row.status, count: row.unprovenReads?.count, lastError: row.lastError }).toEqual({ status: 'discovered', count: i, lastError: 'transaction_hash_mismatch' });
      waits.push((row.unprovenReads!.nextReadAt - row.unprovenReads!.lastAt) / 1000);
      w.after(waits[waits.length - 1]! + 1);
    }
    expect(waits).toEqual([30, 60, 120, 240, 480, 900, 900]);
    expect({ firstAt: [...firsts], counted: counted() - before }).toEqual({ firstAt: [NOW_S * 1000], counted: 7 });
    expect(w.lines.filter((l) => l['alarm'] === 'transaction_hash_mismatch').map((l) => l['count'])).toEqual([3, 4, 5, 6, 7]);
    expect(w.lines.filter((l) => l['alarm'] === 'transaction_hash_mismatch').every((l) => l['level'] === 50)).toBe(true);
    expect({ asked: w.r.policy.calls.length, heard: w.heard.length, votes: w.r.acc.submissions.length, receipt: await w.r.store.getReceipt(H) })
      .toEqual({ asked: 0, heard: 0, votes: 0, receipt: undefined });
    // and the transaction is still signed once a read hashes
    w.tell.truth();
    expect((await w.r.handle()).status).toBe('signed');
  });

  it('a held request keeps its hold through body A, and the hold goes on once a read hashes', async () => {
    let answer: Decision = { decision: 'pending', reason: 'FICTIONAL review' } as Decision;
    const w = world(() => answer);
    w.tell.truth();
    const heldRow = await w.r.handle();
    expect(heldRow.status).toBe('awaiting_policy');
    expect(heldRow.pending).toBeDefined();
    w.tell.other();
    w.after(60);
    const lied = await w.r.handle();
    expect({ status: lied.status, pending: lied.pending, pendingFinal: lied.pendingFinal, lastError: lied.lastError })
      .toEqual({ status: 'awaiting_policy', pending: heldRow.pending, pendingFinal: undefined, lastError: 'transaction_hash_mismatch' });
    w.tell.truth();
    answer = approve();
    w.after(31);
    expect((await w.r.handle()).status).toBe('signed');
  });

  it('a human-only request awaiting a person stays awaiting through body A', async () => {
    const w = world(approve, { humanOnly: true });
    w.tell.truth();
    const key = (await w.r.handle());
    expect(key.status).toBe('awaiting_human');
    w.tell.other();
    w.after(60);
    const lied = await w.r.handle();
    expect({ status: lied.status, lastError: lied.lastError }).toEqual({ status: 'awaiting_human', lastError: 'transaction_hash_mismatch' });
    expect(await w.r.store.getReceipt(H)).toBeUndefined();
  });

  // A final chain status ends the request whatever the body hash, as not_found always has (on the node's word): never signed, never judged.
  for (const [name, mark, chainStatus] of [
    ['executed', { executed: true }, 'executed'],
    ['expired', { expired: true }, 'expired'],
    ['rejected by another authority', { failed: true, status: 'rejected' }, 'rejected'],
    ['failed', { failed: true, status: 'failed' }, 'failed'],
  ] as const) {
    it(`final (${name}) with a body that does not hash: ends final, not judged, nothing asked, notified, stored or signed`, async () => {
      const w = world(() => ({ decision: 'deny', reason: 'FICTIONAL deny' }));
      w.r.acc.addPending(H, { body: BODY, principal: ACCOUNT, ...mark });
      const row = await w.r.handle();
      expect({ status: row.status, lastError: row.lastError, finalUnjudged: { ...row.finalUnjudged, at: 0 }, unproven: row.unprovenReads })
        .toEqual({ status: 'final', lastError: 'transaction_hash_mismatch', finalUnjudged: { chainStatus, bodyHashed: false, rule: 'transaction_hash_mismatch', at: 0 }, unproven: undefined });
      expect({ asked: w.r.policy.calls.length, heard: w.heard.length, votes: w.r.acc.submissions.length, receipt: await w.r.store.getReceipt(H), request: await w.r.store.getPolicyRequest(H), nonces: w.r.nonces.list() })
        .toEqual({ asked: 0, heard: 0, votes: 0, receipt: undefined, request: undefined, nonces: [] });
      // ended: a later poll does nothing, whatever the node says
      w.tell.truth();
      w.after(3600);
      expect((await w.r.handle()).status).toBe('final');
      expect(w.r.policy.calls.length).toBe(0);
    });
  }
  it('near miss: final with a body that hashes is judged once (DAX-F213), never signed', async () => {
    const w = world(() => ({ decision: 'deny', reason: 'FICTIONAL deny' }));
    w.r.acc.addPending(H, { body: BODY, principal: ACCOUNT, rawTransaction: TRUE_RAW, failed: true, status: 'rejected' });
    const judged = await w.r.handle();
    expect({ status: judged.status, asked: w.r.policy.calls.length, votes: w.r.acc.submissions.length, finalUnjudged: judged.finalUnjudged }).toEqual({ status: 'final', asked: 1, votes: 0, finalUnjudged: undefined });
  });
  it('a held request on a transaction that turns final with a body that does not hash: the hold is finalised, nothing judged', async () => {
    const w = world(() => ({ decision: 'pending', reason: 'FICTIONAL review' }) as Decision);
    w.tell.truth();
    expect((await w.r.handle()).pending).toBeDefined();
    w.r.acc.addPending(H, { body: BODY, principal: ACCOUNT, executed: true });
    w.after(60);
    const row = await w.r.handle();
    expect({ status: row.status, pending: row.pending, outcome: row.pendingFinal?.outcome, asked: w.r.policy.calls.length }).toEqual({ status: 'final', pending: undefined, outcome: 'gone:executed', asked: 1 });
  });
  it('not_found ends the request as before (expired), with nothing asked', async () => {
    const w = world(approve);
    w.r.acc.pending.delete(H);
    const row = await w.r.handle();
    expect({ status: row.status, asked: w.r.policy.calls.length, unproven: row.unprovenReads }).toEqual({ status: 'expired', asked: 0, unproven: undefined });
  });
});

describe('T-10: no decoder reads a body before its hash is checked', () => {
  it('the resolver returns the failed read without running any decoder (operator decoder modules included); a read that hashes is decoded', async () => {
    const seen: string[] = [];
    const spy = { name: 'fictional-operator-module', decode: (b: { type: string }) => { seen.push(b.type); return undefined; } } as unknown as SummaryDecoder;
    const acc = new MockAccumulateClient();
    const resolver = new Resolver(acc, new DecoderRegistry([spy]));
    acc.addPending(H, { body: BODY, principal: ACCOUNT });
    const r = await resolver.resolve({ txHash: H, signerUrl: 'acc://fic-seat.acme/book/1', principal: ACCOUNT });
    expect({ kind: r.kind, rule: r.kind === 'unproven' ? r.refusal.lastError : undefined, decoded: seen }).toEqual({ kind: 'unproven', rule: 'transaction_hash_mismatch', decoded: [] });
    // the transaction hashes; its separate `body` member says something else, and is not what is decoded
    acc.addPending(H, { body: { type: 'sendTokens', to: [{ url: 'acc://fic-payee-a.acme/tokens', amount: '1' }] }, principal: ACCOUNT, rawTransaction: TRUE_RAW });
    const ok = await resolver.resolve({ txHash: H, signerUrl: 'acc://fic-seat.acme/book/1', principal: ACCOUNT });
    expect({ kind: ok.kind, bodyType: ok.kind === 'resolved' ? ok.tx.bodyType : undefined }).toEqual({ kind: 'resolved', bodyType: 'writeData' });
    expect(seen).toEqual(['writeData']);
  });
});
