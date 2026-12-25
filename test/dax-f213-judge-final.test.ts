/**
 * DAX-F213 (rehearsal 5b, 2026-11-25): every seat judges EVERY transaction its book is an authority for, including one another authority
 * made final before this seat could vote, and records that decision through the normal decision layer. A vote that cannot be submitted is
 * recorded as such, by name (`voteNotSubmitted`: the transaction was final, rejected by <authority> / executed), never as `expired` or silence.
 * A seat never records an approval as if it counted, and never submits to a final transaction.
 *
 * Discovery: Accumulate records each signature request on the AUTHORITY's signature chain (accumulate v1.4.x
 * internal/core/execute/v2/block/msg_signature_request.go:136-142 -> internal/database/signatures.go:87-99), whatever the transaction's state,
 * and the chain is append-only, so the entry outlives the transaction being final. The poller reads that chain forward from a persisted cursor.
 */
import type { AuthorityVotes, AccumulateClient } from '../src/accumulate/client.js';
import { describe, it, expect } from 'vitest';
import pino from 'pino';
import { MockAccumulateClient, type TxSignatures } from '../src/accumulate/client.js';
import { RawAccumulateClient } from '../src/accumulate/raw-client.js';
import { MockPolicyClient } from '../src/policy/policy.js';
import { MemoryStore } from '../src/store/store.js';
import { Resolver } from '../src/resolver.js';
import { LocalSigner } from '../src/signer/signer.js';
import { singleKeyring } from '../src/signer/keyring.js';
import { Orchestrator } from '../src/orchestrator.js';
import { Poller, openRequestsOf } from '../src/poller.js';
import { NO_PAUSES } from './support/no-pauses.js';
import { addHonest, hashOf } from './support/honest-tx.js';

const silent = pino({ level: 'silent' });
/** The transaction the test put on the node: an honest node holds it under the hash of its body (VR C11 T-10), so each addHonest sets it. */
let TX = 'ab'.repeat(32);
const SEAT_PAGE = 'acc://fdb-risk.acme/book/1';
const SEAT_BOOK = 'acc://fdb-risk.acme/book';
const PAYER_BOOK = 'acc://harbor-mfg.acme/book';
const PRINCIPAL = 'acc://harbor-mfg.acme/data';
const PAID = { type: 'sendTokens', to: [{ url: 'acc://orchid.acme/tokens', amount: '850000' }] };
/** A second transaction (the same payment, another memo), under its own hash. */
const TX2 = hashOf({ header: { principal: PRINCIPAL, memo: 'FICTIONAL second' }, body: PAID });
const MISMATCH = 'declaration_mismatch: the leg pays a beneficiary no declared instruction carries';

/** The vote of the book of `page` on the principal's record, after the decision. */
const bookVoteOf = (page: string, vote: 'accept' | 'reject' | 'abstain') => ({ origin: page, authority: page.replace(/\/\d+$/, ''), delegators: [] as string[], vote, historical: true });

/** A mock chain that also answers who signed (the payer's book rejected it, threshold 1). */
class Chain extends MockAccumulateClient {
  sigs = new Map<string, TxSignatures>();
  /** The votes of the books on the record, as the node states them. */
  votes = new Map<string, AuthorityVotes['votes']>();
  async getAuthoritySignatures(txHash: string): Promise<AuthorityVotes> { return { delivered: false, votes: this.votes.get(txHash) ?? [] }; }
  /** book -> signature-chain entries (signatureRequest only; the index is the position) */
  sigChain = new Map<string, Array<{ txHash: string; principal: string }>>();
  async getTxSignatures(txHash: string): Promise<TxSignatures> {
    return this.sigs.get(txHash) ?? { status: '', delivered: false, signatures: [] };
  }
  async listSignatureRequests(book: string, since?: number) {
    const all = this.sigChain.get(book) ?? [];
    if (since === undefined) return { next: all.length, requests: [] };
    return { next: all.length, requests: all.slice(since).map((r, i) => ({ index: since + i, ...r })) };
  }
}

/** The payment, made final by the payer's reject, held under the hash of its body (VR C11 T-10): TX2, or else the first one, which becomes TX. */
function rejectedByPayer(acc: Chain, which?: string) {
  const held = which ? acc.pending.get(which) : undefined;
  const header = { principal: PRINCIPAL, ...(which === TX2 ? { memo: 'FICTIONAL second' } : {}) };
  // a transaction the node already holds is the one made final; otherwise the payment is put there
  const tx = held ? which! : hashOf({ header, body: PAID });
  if (which !== TX2) TX = tx;
  acc.addPending(tx, held ? { ...held, failed: true, status: 'rejected' } as never : { body: PAID, principal: PRINCIPAL, rawTransaction: { header, body: PAID }, failed: true, status: 'rejected' } as never);
  acc.votes.set(tx, [bookVoteOf(`${PAYER_BOOK}/2`, 'reject')]);
  acc.sigs.set(tx, {
    status: 'rejected', delivered: false,
    signatures: [
      { type: 'ed25519', publicKeyHash: '11'.repeat(32), delegators: [], hops: [], signer: `${PAYER_BOOK}/2`, vote: 'approve' },
      { type: 'ed25519', publicKeyHash: '22'.repeat(32), delegators: [], hops: [], signer: `${PAYER_BOOK}/2`, vote: 'reject' },
    ],
  });
}

function rig(policy: MockPolicyClient, opts: { submitRejectVote?: boolean } = { submitRejectVote: true }) {
  const acc = new Chain();
  const store = new MemoryStore();
  const orch = new Orchestrator({
    pauses: NO_PAUSES, accumulate: acc, keyring: singleKeyring(new LocalSigner(new Uint8Array(32).fill(9))),
    policy, store, resolver: new Resolver(acc), logger: silent, options: opts,
  });
  return { acc, store, orch, policy };
}

describe('DAX-F213: a seat judges a transaction another authority made final before it could vote', () => {
  it('judges it, records deny with its reason, and records the vote as NOT submitted because the payer book rejected it', async () => {
    const { acc, store, orch, policy } = rig(new MockPolicyClient({ decision: 'deny', reason: MISMATCH }));
    rejectedByPayer(acc);
    const r = await orch.handle({ txHash: TX, signerUrl: SEAT_PAGE, principal: PRINCIPAL });
    expect(policy.calls.length).toBe(1);                       // judged, through the normal decision layer
    expect(r.status).toBe('final');                             // not `expired`
    expect(r.decision).toBe('deny');
    expect(acc.submissions.length).toBe(0);                     // never submits to a final transaction
    const rc = await store.getReceipt(TX);
    expect(rc).toMatchObject({ decision: 'deny', reason: MISMATCH, voteNotSubmitted: { reason: 'transaction_final', chainStatus: 'rejected', finalBy: [PAYER_BOOK] } });
    expect(rc?.vote).toBeUndefined();
    expect(rc?.signatureHash).toBeUndefined();
    // the policy request the decision was asked on is the normal one
    expect(policy.calls[0]!.txHash).toBe(TX);
  });

  it('names the books whose own votes made it final: a reject of a person whose book had already accepted is not one', async () => {
    for (const vote of ['reject', 'abstain'] as const) {
      const { acc, store, orch } = rig(new MockPolicyClient({ decision: 'deny', reason: MISMATCH }));
      rejectedByPayer(acc);
      const v = (authority: string, x: 'accept' | 'reject' | 'abstain', delegators: string[] = []) => ({ origin: `${authority}/1`, authority, delegators, vote: x, historical: true });
      (acc as unknown as AccumulateClient).getAuthoritySignatures = async () => ({ delivered: false, votes: [v(PAYER_BOOK, 'accept'), v('acc://fict-third.acme/book', vote), v('acc://fict-below.acme/book', 'reject', [SEAT_PAGE])] });
      await orch.handle({ txHash: TX, signerUrl: SEAT_PAGE, principal: PRINCIPAL });
      expect((await store.getReceipt(TX))?.voteNotSubmitted?.finalBy).toEqual(['acc://fict-third.acme/book']);
    }
  });

  it('an approval of an executed transaction is recorded as an approval whose vote was not submitted, never as signed', async () => {
    const { acc, store, orch } = rig(new MockPolicyClient({ decision: 'approve', reason: 'within limits' }));
    TX = addHonest(acc, { body: { type: 'sendTokens', to: [{ url: 'acc://orchid.acme/tokens', amount: '5' }] }, principal: PRINCIPAL, executed: true });
    const r = await orch.handle({ txHash: TX, signerUrl: SEAT_PAGE, principal: PRINCIPAL });
    expect(r.status).toBe('final');
    expect(acc.submissions.length).toBe(0);
    const rc = await store.getReceipt(TX);
    expect(rc).toMatchObject({ decision: 'approve', voteNotSubmitted: { chainStatus: 'executed', finalBy: [] } });
    expect(rc?.vote).toBeUndefined();
    expect(rc?.accumulateResult).toBeUndefined();
  });

  it('a held decision on a transaction that then ends rejected is closed as final with its hold, without asking the engine again', async () => {
    const { acc, store, orch, policy } = rig(new MockPolicyClient({ decision: 'pending', reason: 'awaiting a person' }));
    TX = addHonest(acc, { body: { type: 'sendTokens', to: [{ url: 'acc://orchid.acme/tokens', amount: '5' }] }, principal: PRINCIPAL });
    expect((await orch.handle({ txHash: TX, signerUrl: SEAT_PAGE, principal: PRINCIPAL })).status).toBe('awaiting_policy');
    rejectedByPayer(acc, TX);
    const r = await orch.handle({ txHash: TX, signerUrl: SEAT_PAGE, principal: PRINCIPAL });
    expect(policy.calls.length).toBe(1);
    expect(r.status).toBe('final');
    expect(r.pendingFinal?.reason).toBe('awaiting a person');
    const rc = await store.getReceipt(TX);
    expect(rc).toMatchObject({ reason: 'awaiting a person', voteNotSubmitted: { chainStatus: 'rejected', finalBy: [PAYER_BOOK] } });
    expect(rc?.decision).toBeUndefined();
  });

  it('a decided seat whose reject vote could not be submitted before the transaction became final records the decision and the vote not submitted', async () => {
    const { acc, store, orch, policy } = rig(new MockPolicyClient({ decision: 'deny', reason: MISMATCH }));
    TX = addHonest(acc, { body: { type: 'sendTokens', to: [{ url: 'acc://orchid.acme/tokens', amount: '5' }] }, principal: PRINCIPAL });
    acc.submitQueue = [{ ok: false, code: 'error', error: 'transaction has been rejected' }];
    expect((await orch.handle({ txHash: TX, signerUrl: SEAT_PAGE, principal: PRINCIPAL })).status).toBe('error');
    rejectedByPayer(acc, TX);
    const r = await orch.handle({ txHash: TX, signerUrl: SEAT_PAGE, principal: PRINCIPAL });
    expect(policy.calls.length).toBe(1);                       // the decision stands; not asked again
    expect(r.status).toBe('final');
    expect(acc.submissions.length).toBe(1);                     // the one failed attempt, nothing after final
    expect(await store.getReceipt(TX)).toMatchObject({ decision: 'deny', reason: MISMATCH, voteNotSubmitted: { chainStatus: 'rejected', finalBy: [PAYER_BOOK] } });
  });

  it('once judged, later polls are an idempotent skip', async () => {
    const { acc, orch, policy } = rig(new MockPolicyClient({ decision: 'deny', reason: MISMATCH }));
    rejectedByPayer(acc);
    await orch.handle({ txHash: TX, signerUrl: SEAT_PAGE, principal: PRINCIPAL });
    await orch.handle({ txHash: TX, signerUrl: SEAT_PAGE, principal: PRINCIPAL });
    expect(policy.calls.length).toBe(1);
  });

  it('a transaction the chain has no record of is still not judged (nothing to read)', async () => {
    const { orch, policy } = rig(new MockPolicyClient({ decision: 'deny' }));
    const r = await orch.handle({ txHash: TX2, signerUrl: SEAT_PAGE });
    expect(r.status).toBe('expired');
    expect(policy.calls.length).toBe(0);
  });
});

describe('DAX-F213: discovery from the book\'s signature-request history, from a persisted cursor', () => {
  const tick = (p: Poller) => (p as unknown as { tick(): Promise<void> }).tick();
  const poller = (r: ReturnType<typeof rig>) => new Poller(r.acc, r.orch, SEAT_PAGE, 1000, silent, Date.now, undefined, SEAT_BOOK, undefined,
    { cursors: r.store, revisit: openRequestsOf(r.store) });

  it('first sighting of a book starts at its head (history is not judged), then judges a request that arrives already final', async () => {
    const r = rig(new MockPolicyClient({ decision: 'deny', reason: MISMATCH }));
    rejectedByPayer(r.acc, TX2);
    r.acc.sigChain.set(SEAT_BOOK, [{ txHash: TX2, principal: PRINCIPAL }]); // history before this signer first ran
    const p = poller(r);
    await tick(p);
    expect(r.policy.calls.length).toBe(0);
    expect(await r.store.getCursor(`signature-requests:${SEAT_BOOK}`)).toBe(1);

    // the D-05 shape: the request is recorded on our book, and the payer's book rejected the transaction before we polled
    rejectedByPayer(r.acc, TX);
    r.acc.sigChain.get(SEAT_BOOK)!.push({ txHash: TX, principal: PRINCIPAL });
    await tick(p);
    expect(r.policy.calls.length).toBe(1);
    expect((await r.store.get(TX))?.status).toBe('final');
    expect(await r.store.getReceipt(TX)).toMatchObject({ decision: 'deny', reason: MISMATCH, voteNotSubmitted: { finalBy: [PAYER_BOOK] } });
    expect(await r.store.getCursor(`signature-requests:${SEAT_BOOK}`)).toBe(2);
    expect(r.acc.submissions.length).toBe(0);

    await tick(p);
    expect(r.policy.calls.length).toBe(1);
  });

  it('a request whose transaction cannot be read yet is revisited from the store until it is judged', async () => {
    const r = rig(new MockPolicyClient({ decision: 'deny', reason: MISMATCH }));
    const p = poller(r);
    await tick(p); // cursor at head (0)
    rejectedByPayer(r.acc, TX);
    r.acc.sigChain.set(SEAT_BOOK, [{ txHash: TX, principal: PRINCIPAL }]);
    r.acc.unavailable = true;
    await tick(p);
    expect((await r.store.get(TX))?.status).not.toBe('final');
    r.acc.unavailable = false;
    await tick(p);
    expect((await r.store.get(TX))?.status).toBe('final');
    expect(r.policy.calls.length).toBe(1);
  });

  it('the cursor survives a restart (FileStore)', async () => {
    const { mkdtempSync, rmSync } = await import('node:fs');
    const { tmpdir } = await import('node:os');
    const { join } = await import('node:path');
    const { FileStore } = await import('../src/store/store.js');
    const dir = mkdtempSync(join(tmpdir(), 'f213-'));
    try {
      const a = new FileStore(join(dir, 's.json'));
      await a.setCursor('signature-requests:acc://x.acme/book', 7);
      expect(await new FileStore(join(dir, 's.json')).getCursor('signature-requests:acc://x.acme/book')).toBe(7);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});

describe('DAX-F213: RawAccumulateClient.listSignatureRequests reads the book\'s signature chain forward', () => {
  const entry = (index: number, type: string, txID?: string) => ({ recordType: 'chainEntry', name: 'signature', index, value: { recordType: 'message', message: { type, ...(txID ? { txID, authority: SEAT_BOOK } : {}) } } });

  it('with no cursor answers only the head; with a cursor returns each signatureRequest with its index, hash and principal', async () => {
    const c = new RawAccumulateClient('http://127.0.0.1:1', silent);
    const calls: unknown[] = [];
    (c as unknown as { query: (s: string, q: unknown) => Promise<unknown> }).query = async (_s, q) => {
      calls.push(q);
      const range = (q as { range: { start?: number; count: number; fromEnd?: boolean } }).range;
      if (range.fromEnd) return { recordType: 'range', total: 5, records: [entry(4, 'signature')] };
      const all = [entry(3, 'signatureRequest', `acc://${TX}@harbor-mfg.acme/data`), entry(4, 'signature')];
      return { recordType: 'range', start: range.start, total: 5, records: all.filter((e) => e.index >= (range.start ?? 0)) };
    };
    expect(await c.listSignatureRequests(SEAT_BOOK)).toEqual({ next: 5, requests: [] });
    expect(await c.listSignatureRequests(SEAT_BOOK, 3)).toEqual({ next: 5, requests: [{ index: 3, txHash: TX, principal: 'acc://harbor-mfg.acme/data' }] });
    expect((calls[1] as { name: string }).name).toBe('signature');
  });

  it('throws when the chain cannot be read, so the cursor is not advanced over unread entries', async () => {
    const c = new RawAccumulateClient('http://127.0.0.1:1', silent);
    (c as unknown as { query: () => Promise<unknown> }).query = async () => { throw new Error('ECONNREFUSED'); };
    await expect(c.listSignatureRequests(SEAT_BOOK, 0)).rejects.toThrow(/ECONNREFUSED/);
  });
});

describe('DAX-F213 (lead QA): a human-only seat awaiting a person when the transaction goes final', () => {
  const H_PAGE = 'acc://summit-inspection.acme/book/1';
  const PEOPLE = ['b1', 'b2'].map((x) => x.repeat(32));
  const page = { version: 2, threshold: 1, rejectThreshold: 0, keyHashes: PEOPLE, entries: PEOPLE.map((keyHash) => ({ keyHash, delegate: null })) };
  const sig = (keyHash: string, vote: 'approve' | 'reject', signer: string) => ({ type: 'ecdsaSha256', publicKeyHash: keyHash, delegators: [] as string[], hops: [] as string[], signer, vote });

  async function humanRig(o: { decision: 'approve' | 'deny'; chain?: 'readable' | 'unreadable' } = { decision: 'approve' }) {
    const { humanRecordId } = await import('../src/store/store.js');
    const acc = new Chain();
    TX = addHonest(acc, { body: { type: 'sendTokens', to: [{ url: 'acc://orchid.acme/tokens', amount: '5' }] }, principal: PRINCIPAL });
    const store = new MemoryStore();
    const policy = new MockPolicyClient({ decision: o.decision, reason: 'FICTIONAL inspection rule' });
    const pageReadable = { ok: o.chain !== 'unreadable' };
    const orch = new Orchestrator({
      pauses: NO_PAUSES, accumulate: acc, keyring: singleKeyring(new LocalSigner(new Uint8Array(32).fill(3)), H_PAGE),
      policy, store, resolver: new Resolver(acc), logger: silent, humanOnlyPages: [H_PAGE],
      readPage: async () => { if (!pageReadable.ok) throw new Error('FICTIONAL node down'); return page; },
      options: { submitRejectVote: true },
    });
    const go = () => orch.handle({ txHash: TX, signerUrl: H_PAGE, principal: PRINCIPAL });
    expect((await go()).status).toBe('awaiting_human');
    return { acc, store, policy, go, pageReadable, HID: humanRecordId(TX, H_PAGE) };
  }

  it('rejected by another authority before the person signed: ends `final` with the decision kept and the vote not submitted (was `expired`)', async () => {
    const s = await humanRig({ decision: 'approve' });
    s.acc.pending.get(TX)!.failed = true; s.acc.pending.get(TX)!.status = 'rejected';
    s.acc.sigs.set(TX, { status: 'rejected', delivered: false, signatures: [sig('22'.repeat(32), 'reject', `${PAYER_BOOK}/2`)] });
    s.acc.votes.set(TX, [bookVoteOf(`${PAYER_BOOK}/2`, 'reject')]);
    const r = await s.go();
    expect(r.status).toBe('final');
    expect(s.policy.calls.length).toBe(1); // DAX-F100: never re-asked
    const rc = await s.store.getReceipt(s.HID);
    expect(rc).toMatchObject({ decision: 'approve', reason: 'FICTIONAL inspection rule', voteNotSubmitted: { reason: 'transaction_final', chainStatus: 'rejected', finalBy: [PAYER_BOOK] } });
    expect(rc?.vote).toBeUndefined();
    expect(rc?.signedBy).toBeUndefined();
    expect(s.acc.submissions.length).toBe(0);
  });

  it('the votes of the books cannot be read: nothing is labelled, whatever the signatures add up to; read again next poll', async () => {
    const s = await humanRig({ decision: 'approve' });
    s.acc.pending.get(TX)!.executed = true;
    s.acc.sigs.set(TX, { status: 'delivered', delivered: true, signatures: [sig(PEOPLE[0]!, 'approve', H_PAGE)] });
    const read = s.acc.getAuthoritySignatures.bind(s.acc);
    s.acc.getAuthoritySignatures = async () => ({ delivered: false, votes: [], unavailable: 'FICTIONAL node down' });
    expect(await s.go()).toMatchObject({ status: 'awaiting_human', lastError: expect.stringContaining('final_unconfirmed') });
    s.acc.getAuthoritySignatures = read;
    // executed without a vote of this page: the signature that is there did not make one
    expect((await s.go()).status).toBe('final');
    expect((await s.store.getReceipt(s.HID))?.vote).toBeUndefined();
  });

  it('executed without the person signing: ends `final` (chainStatus executed), never `signed`', async () => {
    const s = await humanRig({ decision: 'approve' });
    s.acc.pending.get(TX)!.executed = true;
    s.acc.sigs.set(TX, { status: 'delivered', delivered: true, signatures: [] });
    const r = await s.go();
    expect(r.status).toBe('final');
    expect(await s.store.getReceipt(s.HID)).toMatchObject({ decision: 'approve', voteNotSubmitted: { chainStatus: 'executed', finalBy: [] } });
  });

  it('the person’s own signature landed on the chain: signed / rejected as read from the chain, with the people’s vote', async () => {
    const s = await humanRig({ decision: 'approve' });
    s.acc.pending.get(TX)!.executed = true;
    s.acc.sigs.set(TX, { status: 'delivered', delivered: true, signatures: [sig(PEOPLE[0]!, 'approve', H_PAGE)] });
    s.acc.votes.set(TX, [bookVoteOf(H_PAGE, 'accept')]);
    expect((await s.go()).status).toBe('signed');
    const rc = await s.store.getReceipt(s.HID);
    expect(rc).toMatchObject({ vote: 'approve', signedBy: { page: H_PAGE, publicKeyHash: PEOPLE[0] } });
    expect(rc?.voteNotSubmitted).toBeUndefined();

    const d = await humanRig({ decision: 'deny' });
    d.acc.pending.get(TX)!.failed = true; d.acc.pending.get(TX)!.status = 'rejected';
    d.acc.sigs.set(TX, { status: 'rejected', delivered: false, signatures: [sig(PEOPLE[1]!, 'reject', H_PAGE)] });
    d.acc.votes.set(TX, [bookVoteOf(H_PAGE, 'reject')]);
    expect((await d.go()).status).toBe('rejected');
  });

  it('when the chain cannot tell whether the person signed, nothing is labelled: still awaiting_human, then judged once the chain reads', async () => {
    const s = await humanRig({ decision: 'approve', chain: 'unreadable' });
    s.acc.pending.get(TX)!.failed = true; s.acc.pending.get(TX)!.status = 'rejected';
    s.acc.sigs.set(TX, { status: 'rejected', delivered: false, signatures: [sig('22'.repeat(32), 'reject', `${PAYER_BOOK}/2`)] });
    const r = await s.go();
    expect(r.status).toBe('awaiting_human');
    expect(r.lastError).toMatch(/final_unconfirmed/);
    s.pageReadable.ok = true;
    expect((await s.go()).status).toBe('final');
    expect(s.policy.calls.length).toBe(1);
  });
});
