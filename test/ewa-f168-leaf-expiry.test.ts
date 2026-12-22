/**
 * EWA-F168. A seat must never cast an APPROVE vote on a CERTEN intent whose declared leg deadline has passed. Live 2026-11-29: the registry-ops seat voted
 * accept at 16:14:37Z on the real transaction 80e3bb92 (intent e2f5eb52, leg deadline_timestamp 1795919860 = 02:37:40Z, intent window end 03:12:40Z); the
 * transaction EXECUTED on Accumulate and the validator refused the leg (gateway validator_refused). The header carries no expire, so the 0031 header-deadline
 * guard never fired, and the leg deadline was read only into the binding member leafExpiry (DE-87), never against the clock.
 *
 * The rule raised here: after the earliest declared leg deadline the signer refuses an approve BY NAME (`leaf_expiry_passed`), casts nothing, and records the
 * engine's decision with the deadline it was refused against. A REJECT vote stays possible: Accumulate still accepts signatures on the transaction (it has no
 * header deadline), and a reject can only end it; this is how a stale intent is cleared by its authority's seat (EWA-F165, pending-rejection/v1). An unreadable
 * leg deadline refuses the approve by name (`leg_deadline_unreadable`), never read as "no deadline". Fixtures are the REAL public Kermit transactions
 * (FICTIONAL lab parties).
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it, expect } from 'vitest';
import pino from 'pino';
import { Orchestrator } from '../src/orchestrator.js';
import { MockAccumulateClient } from '../src/accumulate/client.js';
import { MemoryStore } from '../src/store/store.js';
import { Resolver } from '../src/resolver.js';
import { LocalSigner } from '../src/signer/signer.js';
import { singleKeyring } from '../src/signer/keyring.js';
import type { PolicyClient } from '../src/policy/policy.js';
import type { Decision, PolicyRequest } from '../src/types.js';
import { NO_PAUSES } from './support/no-pauses.js';
import { intentLegDeadlines } from '../src/binding/leg-deadline.js';
import { hashOf as honestHash } from './support/honest-tx.js';

const silent = pino({ level: 'silent' });
type Fix = { txid: string; transaction: { header: Record<string, unknown>; body: { type: string; entry: { type: string; data: string[] } } } };
const load = (f: string): Fix => JSON.parse(readFileSync(join(import.meta.dirname, 'fixtures', f), 'utf8')) as Fix;
const REG = load('ewa-f168-80e3bb92.tx.json');
const MINT = load('ewa-f132-mint-445d2081.tx.json');
const hashOf = (f: Fix): string => /^acc:\/\/([0-9a-f]{64})@/.exec(f.txid)![1]!;
const REG_LEG_DEADLINE = 1_795_919_860; // 2026-11-29T02:37:40Z
const MINT_LEG_DEADLINE = 1_795_952_887; // 2026-11-29T11:48:07Z
const AT_VOTE = Date.parse('2026-11-29T16:14:37Z');

function rig(f: Fix, page: string, decide: (r: PolicyRequest) => Decision, t: number) {
  const acc = new MockAccumulateClient();
  const tx = hashOf(f);
  acc.addPending(tx, { rawTransaction: f.transaction, body: f.transaction.body, principal: String(f.transaction.header['principal']) });
  const seen: PolicyRequest[] = [];
  const policy = { decide: async (r: PolicyRequest) => { seen.push(r); return decide(r); } } as unknown as PolicyClient;
  const store = new MemoryStore();
  const orchestrator = new Orchestrator({
    pauses: NO_PAUSES, accumulate: acc, keyring: singleKeyring(new LocalSigner(new Uint8Array(32).fill(7)), page), policy, store,
    resolver: new Resolver(acc), logger: silent, options: { submitRejectVote: true }, now: () => t,
  });
  return { acc, seen, store, tx, run: () => orchestrator.handle({ txHash: tx, signerUrl: page }) };
}
const approve = (): Decision => ({ decision: 'approve', reason: 'FICTIONAL rule approve-declared-holder-registration' });
const deny = (): Decision => ({ decision: 'deny', reason: 'FICTIONAL rule reject-declared-rejection' });

describe('EWA-F168: the declared leg deadlines of a CERTEN intent', () => {
  it('reads the real transactions\' leg deadlines exactly, and nothing for a body that is not a CERTEN intent', () => {
    expect(intentLegDeadlines(REG.transaction)).toEqual({ ok: true, deadlines: [REG_LEG_DEADLINE] });
    expect(intentLegDeadlines(MINT.transaction)).toEqual({ ok: true, deadlines: [MINT_LEG_DEADLINE] });
    expect(intentLegDeadlines({ header: {}, body: { type: 'writeData', entry: { type: 'doubleHash', data: ['7b7d'] } } })).toEqual({ ok: true, deadlines: [] });
    expect(intentLegDeadlines({ header: {}, body: { type: 'updateKeyPage', operation: [] } })).toEqual({ ok: true, deadlines: [] });
  });
  it('refuses a CERTEN intent whose leg deadline is present but not a non-negative integer (never read as "no deadline")', () => {
    const data = [...REG.transaction.body.entry.data];
    const legs = JSON.parse(Buffer.from(data[1]!, 'hex').toString('utf8'));
    legs.legs[0].deadline_timestamp = 'soon';
    data[1] = Buffer.from(JSON.stringify(legs), 'utf8').toString('hex');
    expect(intentLegDeadlines({ header: REG.transaction.header, body: { ...REG.transaction.body, entry: { ...REG.transaction.body.entry, data } } })).toMatchObject({ ok: false, reason: 'leg_deadline_unreadable' });
  });
});

describe('EWA-F168: no approve vote after the leg deadline (the real 80e3bb92 at the minute it was approved live)', () => {
  it('the engine approves 13.6 h after the leg deadline: refused by name, NOTHING submitted, the decision and the deadline recorded', async () => {
    const r = rig(REG, 'acc://fdb-compliance-tcl98.acme/book/2', approve, AT_VOTE);
    const out = await r.run();
    expect(r.acc.submissions).toHaveLength(0);
    expect(out.status).toBe('expired');
    expect(out.lastError).toBe('leaf_expiry_passed');
    const receipt = await r.store.getReceipt(r.tx);
    expect(receipt?.vote).toBeUndefined();
    expect(receipt?.decision).toBe('approve');
    expect(receipt?.policyEvidence).toMatchObject({ blockedBy: 'leaf_expiry_passed', legDeadline: '2026-11-29T02:37:40.000Z' });
    expect(receipt?.reason).toMatch(/declared leg deadline 2026-11-29T02:37:40.000Z has passed/);
  });

  it('one second before the leg deadline the same approve is signed (the rule is the deadline, not the intent)', async () => {
    const r = rig(REG, 'acc://fdb-compliance-tcl98.acme/book/2', approve, (REG_LEG_DEADLINE - 1) * 1000);
    const out = await r.run();
    expect(out.status).toBe('signed');
    expect(r.acc.submissions).toHaveLength(1);
  });

  it('AT the leg deadline the approve is refused (the validator allows execution only before it)', async () => {
    const r = rig(REG, 'acc://fdb-compliance-tcl98.acme/book/2', approve, REG_LEG_DEADLINE * 1000);
    const out = await r.run();
    expect(r.acc.submissions).toHaveLength(0);
    expect(out.lastError).toBe('leaf_expiry_passed');
  });

  it('a DENY after the leg deadline still casts its reject vote: the real mint attempt 1 (809cf774) is cleared by the seat it is declared to (EWA-F165)', async () => {
    const r = rig(MINT, 'acc://fdb-compliance-tcl98.acme/book/2', deny, Date.parse('2026-11-29T17:00:00Z'));
    const out = await r.run();
    expect(out.status).toBe('rejected');
    expect(r.acc.submissions).toHaveLength(1);
    expect((await r.store.getReceipt(r.tx))?.vote).toBe('reject');
  });

  it('an approve on an intent with an unreadable leg deadline is refused by name', async () => {
    const data = [...REG.transaction.body.entry.data];
    const legs = JSON.parse(Buffer.from(data[1]!, 'hex').toString('utf8'));
    legs.legs[0].deadline_timestamp = -5;
    data[1] = Buffer.from(JSON.stringify(legs), 'utf8').toString('hex');
    const changed = { ...REG.transaction, body: { ...REG.transaction.body, entry: { ...REG.transaction.body.entry, data } } };
    // another transaction, so an honest node holds it under its own hash (VR C11 T-10)
    const bad: Fix = { ...REG, txid: `acc://${honestHash(changed)}@fdb-compliance-tcl98.acme`, transaction: changed };
    const r = rig(bad, 'acc://fdb-compliance-tcl98.acme/book/2', approve, (REG_LEG_DEADLINE - 3600) * 1000);
    const out = await r.run();
    expect(r.acc.submissions).toHaveLength(0);
    expect(out.lastError).toBe('leg_deadline_unreadable');
  });
});
