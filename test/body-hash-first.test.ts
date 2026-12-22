/**
 * VR C11, T-10: the body hash is checked straight after the read, before anything else reads the body.
 *
 * The node is asked for transaction H and returns another body. Whatever the seat's setup, the result is one named refusal and nothing else: the policy
 * engine is not asked, the notifier hears nothing, binding reserves no decision nonce, no receipt (and no refusal receipt) is written, and no request
 * is stored for a person to see. The same setup with an honest node is served as before (the near miss). FICTIONAL accounts, no network.
 */
import { describe, expect, it } from 'vitest';
import { intentBody } from './support/binding-fixtures.js';
import { approveFor, rig, txOf, type RigOpts } from './support/binding-rig.js';
import type { NotifyPayload } from '../src/notify.js';

const BODY = intentBody();
/** Another transaction: the same body with an on-chain deadline, under its own hash. The node returns BODY when asked for it. */
const OTHER = txOf(BODY, undefined, '2027-02-01T12:00:00Z');

const SETUPS: Record<string, Pick<RigOpts, 'reply' | 'submitRejectVote' | 'humanOnly'>> = {
  'engine approves (bound decision)': { reply: approveFor(BODY) },
  'engine approves, human-only seat': { reply: approveFor(BODY), humanOnly: true },
  'engine denies, no reject vote': { reply: approveFor(BODY, {}, 'deny') },
  'engine denies, reject vote submitted': { reply: approveFor(BODY, {}, 'deny'), submitRejectVote: true },
  'engine holds (pending)': { reply: () => ({ decision: 'pending', reason: 'FICTIONAL review' }) as never },
};

function run(setup: Pick<RigOpts, 'reply' | 'submitRejectVote' | 'humanOnly'>, tx?: string) {
  const heard: NotifyPayload[] = [];
  const r = rig({ body: BODY, ...setup, ...(tx ? { tx } : {}), notifier: { emit: (p) => heard.push(p) } });
  return { r, heard };
}

describe('T-10: a body that is not the transaction gets one named refusal and nothing else', () => {
  for (const [name, setup] of Object.entries(SETUPS)) {
    it(`${name}: no engine, no notification, no nonce, no receipt, no stored request`, async () => {
      const { r, heard } = run(setup, OTHER);
      const journalBefore = r.journal.entries().map((e) => e.kind); // the rig's own setup (the pin)
      const row = await r.handle();
      expect({ status: row.status, lastError: row.lastError, actionSummary: row.actionSummary, decision: row.decision })
        .toEqual({ status: 'discovered', lastError: 'transaction_hash_mismatch', actionSummary: undefined, decision: undefined });
      expect({
        asked: r.policy.calls.length, heard: heard.map((h) => h.event), nonces: r.nonces.list(), journal: r.journal.entries().map((e) => e.kind),
        receipt: await r.store.getReceipt(OTHER), request: await r.store.getPolicyRequest(OTHER), submitted: r.acc.submissions.length,
      }).toEqual({ asked: 0, heard: [], nonces: [], journal: journalBefore, receipt: undefined, request: undefined, submitted: 0 });
      // a second poll changes nothing: still no engine, no notification
      await r.handle();
      expect({ asked: r.policy.calls.length, heard: heard.length }).toEqual({ asked: 0, heard: 0 });
    });
    it(`near miss: ${name}: an honest node: the engine is asked and the discovery is notified`, async () => {
      const { r, heard } = run(setup);
      const row = await r.handle();
      expect(row.lastError).not.toBe('transaction_hash_mismatch');
      expect(r.policy.calls.length).toBe(1);
      expect(heard.map((h) => h.event)).toContain('pending.discovered');
      expect(await r.store.getPolicyRequest(r.tx)).toBeDefined();
    });
  }
  it('near miss: an honest bound approve reserves its nonce and is signed', async () => {
    const { r } = run(SETUPS['engine approves (bound decision)']!);
    const row = await r.handle();
    expect(row.status).toBe('signed');
    expect(r.nonces.list()).toHaveLength(1);
  });
});
