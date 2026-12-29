/**
 * T-437 (DE-118, DE-119): a seat casts its reject vote on what a stranger parks on an account, when its decision service has denied that very transaction. Such a transaction is no payment, so no
 * decision could name it before. Nothing else is signed for it: never an approval, and nothing on a refusal without a record. FICTIONAL parties only.
 */
import { describe, expect, it } from 'vitest';
import { rejectHash } from '../src/core/decision-binding.js';
import { DECISION_RECORD_MEMBER } from '../src/binding/verify.js';
import type { Decision } from '../src/types.js';
import { H, intentBody, leg } from './support/binding-fixtures.js';
import { NOW_S, approveFor, rig, txOf, type Body } from './support/binding-rig.js';

const PARKED = { type: 'writeData', entry: { type: 'doubleHash', data: [Buffer.from('a stranger was here (FICTIONAL)').toString('hex')] } } as unknown as Body;
const SENT = { type: 'sendTokens', to: [{ url: 'acc://stranger.acme/tokens', amount: '100' }] } as unknown as Body;
const TWO_LEGS = intentBody({ legs: [leg(), leg()] });
const voteOf = (s: unknown) => (s as { signatures: Array<{ vote?: string; signer?: string }> }).signatures[0]!;
/** The denial of a whole transaction, as the Console issues it. */
const denial = (body: Body, over: Record<string, unknown> = {}, reply: Record<string, unknown> = {}) => (): Decision => {
  const d = approveFor(PAYMENT, { requestHash: rejectHash('0x' + txOf(body)), ...over } as never, (over['decision'] as 'approve' | 'deny' | undefined) ?? 'deny')();
  return { ...d, ...reply } as Decision;
};
const PAYMENT = intentBody();

describe('a transaction that is no payment, and that the decision service has denied', () => {
  it.each<[string, Body]>([['a data entry', PARKED], ['a token payment out of the account', SENT], ['an intent of two legs', TWO_LEGS]])('%s: one reject vote, bound and spent once', async (_what, body) => {
    const r = rig({ body, submitRejectVote: true, reply: denial(body) });
    expect((await r.handle())).toMatchObject({ status: 'rejected' });
    expect(r.acc.submissions).toHaveLength(1);
    expect(voteOf(r.acc.submissions[0])).toMatchObject({ vote: 'reject' });
    expect(r.nonces.list()).toEqual([H('nonce-fixed')]);
    expect(await r.store.getReceipt(r.tx)).toMatchObject({ decision: 'deny', vote: 'reject', binding: { requestHash: rejectHash('0x' + r.tx) } });
    const again = rig({ dir: r.dir, body, submitRejectVote: true, reply: denial(body) });
    expect((await again.handle()).lastError).toBe('binding: decision_replayed');
    expect(again.acc.submissions).toHaveLength(0);
  });

  it('a seat that does not cast rejects casts none here either', async () => {
    const r = rig({ body: PARKED, submitRejectVote: false, reply: denial(PARKED) });
    expect((await r.handle()).status).toBe('rejected');
    expect(r.acc.submissions).toHaveLength(0);
  });
});

describe('nothing else is signed for it', () => {
  it.each<[string, () => Decision, string]>([
    ['an approval', denial(PARKED, { decision: 'approve' }), 'binding: presented_malformed'],
    ['an approval with the record of a denial', denial(PARKED, {}, { decision: 'approve' }), 'binding: presented_malformed'],
    ['a denial with the record of an approval', denial(PARKED, { decision: 'approve' }, { decision: 'deny' }), 'binding: decision_malformed'],
    ['a denial without a record', () => ({ decision: 'deny', reason: 'not ours' }), 'binding: presented_malformed'],
    ['the denial of another transaction', denial(SENT), 'binding: presented_malformed'],
    ['the denial of a payment', approveFor(PAYMENT, {}, 'deny'), 'binding: presented_malformed'],
    ['another policy', denial(PARKED, { policyHash: H('another') }), 'binding: policy_hash_mismatch'],
    ['another seat', denial(PARKED, { seat: 'seat:another' }), 'binding: seat_mismatch'],
    ['somebody who may not decide', denial(PARKED, { approver: 'key:' + 'ee'.repeat(32) }), 'binding: approver_not_authorized'],
    ['a Grant', denial(PARKED, { grantHash: H('a grant') }), 'binding: grant_hash_mismatch'],
    ['a denial that is over', denial(PARKED, { issuedAt: NOW_S - 600, expiresAt: NOW_S }), 'binding: decision_expired'],
  ])('%s', async (_what, reply, why) => {
    const r = rig({ body: PARKED, submitRejectVote: true, reply });
    expect((await r.handle()).lastError).toBe(why);
    expect(r.acc.submissions).toHaveLength(0);
    expect(r.nonces.list()).toEqual([]);
  });

  it('a payment is never refused by its transaction alone: its denial names the payment', async () => {
    const r = rig({ body: PAYMENT, submitRejectVote: true, reply: denial(PAYMENT) });
    expect((await r.handle()).lastError).toBe('binding: request_mismatch');
    expect(r.acc.submissions).toHaveLength(0);
  });

  it('a seat with no pinned policy, or a paused one, signs nothing', async () => {
    const unpinned = rig({ body: PARKED, submitRejectVote: true, pinned: false, reply: denial(PARKED) });
    expect((await unpinned.handle()).lastError).toBe('binding: policy_pin_missing');
    const paused = rig({ body: PARKED, submitRejectVote: true, reply: denial(PARKED), pauseGate: { check: () => ({ ok: false, reason: 'paused' }) } as never });
    expect((await paused.handle()).lastError).toBe('paused');
    expect([...unpinned.acc.submissions, ...paused.acc.submissions]).toEqual([]);
  });
});
