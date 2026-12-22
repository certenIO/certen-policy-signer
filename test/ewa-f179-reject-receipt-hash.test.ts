/**
 * EWA-F179: a SUBMITTED reject vote's receipt names the exact signature it cast (signatureHash = the signature metadata hash the backend returned), with
 * submittedAt and accumulateResult, exactly as an approve receipt does. Before, the deny path wrote vote + signedBy but no signatureHash, so an auditor
 * (tcl verify --strict) could never tell the seat's own reject from a script reject with the same key: on the FICTIONAL lab 41 bound seat rejects were
 * recorded as script votes, and the bank-compliance seat's reject of 809cf774 read as a custody violation.
 */
import { describe, it, expect } from 'vitest';
import pino from 'pino';
import { MockAccumulateClient } from '../src/accumulate/client.js';
import { MockPolicyClient } from '../src/policy/policy.js';
import { MemoryStore } from '../src/store/store.js';
import { Resolver } from '../src/resolver.js';
import { LocalSigner } from '../src/signer/signer.js';
import { singleKeyring } from '../src/signer/keyring.js';
import { Orchestrator } from '../src/orchestrator.js';
import { NO_PAUSES } from './support/no-pauses.js';
import { hashOf } from './support/honest-tx.js';

const silent = pino({ level: 'silent' });
/** The node is honest: the transaction is held under the hash of its body (VR C11 T-10). */
const TX = hashOf({ header: { principal: 'acc://alice.acme/tokens' }, body: { type: 'sendTokens', to: [{ url: 'acc://alice.acme/tokens', amount: '5' }] } });
const SIGNER = 'acc://demo-org.acme/book/1';

function pipeline(decision: 'deny' | 'approve', submitRejectVote: boolean) {
  const acc = new MockAccumulateClient();
  acc.addPending(TX, { body: { type: 'sendTokens', to: [{ url: 'acc://alice.acme/tokens', amount: '5' }] }, principal: 'acc://alice.acme/tokens' });
  const store = new MemoryStore();
  const orch = new Orchestrator({ pauses: NO_PAUSES,
    accumulate: acc, keyring: singleKeyring(new LocalSigner(new Uint8Array(32).fill(7))),
    policy: new MockPolicyClient({ decision, reason: 'fixture' }),
    store, resolver: new Resolver(acc), logger: silent,
    options: { submitRejectVote },
  });
  return { acc, store, orch };
}

describe('EWA-F179: the receipt of a submitted reject names its signature', () => {
  it('a reject that landed: signatureHash (64 hex), submittedAt and accumulateResult ok, as on an approve receipt', async () => {
    const { store, orch, acc } = pipeline('deny', true);
    const r = await orch.handle({ txHash: TX, signerUrl: SIGNER });
    expect(r.status).toBe('rejected');
    expect(acc.submissions).toHaveLength(1);
    const rc = (await store.getReceipt(TX))!;
    expect(rc.vote).toBe('reject');
    expect(rc.signedBy?.page).toBe(SIGNER);
    expect(rc.signatureHash).toMatch(/^[0-9a-f]{64}$/);
    expect(typeof rc.submittedAt).toBe('number');
    expect(rc.accumulateResult).toBe('ok');
  });
  it('the reject and the approve receipts carry the same fields for their submitted signature', async () => {
    const deny = pipeline('deny', true); await deny.orch.handle({ txHash: TX, signerUrl: SIGNER });
    const ok = pipeline('approve', true); await ok.orch.handle({ txHash: TX, signerUrl: SIGNER });
    const a = (await ok.store.getReceipt(TX))!; const d = (await deny.store.getReceipt(TX))!;
    for (const f of ['signatureHash', 'submittedAt', 'accumulateResult', 'signedBy'] as const) {
      expect(a[f], `approve ${f}`).toBeDefined();
      expect(d[f], `reject ${f}`).toBeDefined();
    }
  });
  it('ADVERSARIAL a deny that WITHHOLDS its reject (submitRejectVote false) names no signature: no vote, no signatureHash, nothing submitted', async () => {
    const { store, orch, acc } = pipeline('deny', false);
    await orch.handle({ txHash: TX, signerUrl: SIGNER });
    const rc = (await store.getReceipt(TX))!;
    expect(acc.submissions).toHaveLength(0);
    expect(rc.vote).toBeUndefined();
    expect(rc.signatureHash).toBeUndefined();
    expect(rc.submittedAt).toBeUndefined();
  });
});
