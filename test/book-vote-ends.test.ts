/**
 * VR C11 (review 2): a request ends only on the vote that the network records for the page's own book, never on a count of the signatures. The signer of a
 * vote chooses its timestamp and a page can change between two votes, so a count can come to an approval that never was. `NodeVotes` plays the executor in
 * the true order of arrival. All names and keys are FICTIONAL, except in the recorded answer of Kermit.
 */
import { readFileSync } from 'node:fs';
import { pino } from 'pino';
import { describe, expect, it, vi } from 'vitest';
import type { AuthorityVotes, ChainSignature, TxSignatures } from '../src/accumulate/client.js';
import { RawAccumulateClient } from '../src/accumulate/raw-client.js';
import { advanceAwaitingHuman, advancePersonalPath, bookVote, officerLandedHandler, type LandedOfficerSignature } from '../src/officer/landed.js';
import type { PageState } from '../src/ops/rotate.js';
import { MemoryStore, humanRecordId } from '../src/store/store.js';
import { NodeVotes } from './support/node-votes.js';

const TX = 'ab'.repeat(32);
const [BOOK, D_BOOK] = ['acc://fict-p.acme/book', 'acc://fict-d.acme/book'];
const [P, P2, SEAT, D1] = [`${BOOK}/1`, `${BOOK}/2`, `${BOOK}/3`, `${D_BOOK}/1`];
const DATA = 'acc://fict-p.acme/data';
const [A, B, C, E] = ['a1', 'b2', 'c3', 'e5'].map((x) => x.repeat(32)) as [string, string, string, string];
const page = (threshold: number, keys: string[], delegates: string[] = [], version = 1): PageState => ({
  version, threshold, keyHashes: keys, entries: [...keys.map((keyHash) => ({ keyHash, delegate: null })), ...delegates.map((delegate) => ({ keyHash: null, delegate }))],
});
const by = (publicKeyHash: string, vote: 'approve' | 'reject', path: string[], timestamp?: number, signerVersion = 1): ChainSignature =>
  ({ type: 'ed25519', publicKeyHash, signer: path[0]!, hops: path.slice(1), delegators: path.slice(1).reverse(), vote, signerVersion, ...(timestamp ? { timestamp } : {}) });

/** A node: signatures come in one after another, pages change in between, and its record lists the signatures page by page. */
class World {
  sigs: ChainSignature[] = [];
  store = new MemoryStore();
  key = humanRecordId(TX, P);
  node: NodeVotes;
  read: (tx: string, account: string) => Promise<AuthorityVotes>;
  constructor(public pages: Record<string, PageState>) {
    this.node = new NodeVotes(async (p) => this.page(p));
    this.read = () => this.node.read();
  }
  page(p: string) { const st = this.pages[p]; if (!st) throw new Error(`FICTIONAL no page ${p}`); return st; }
  async take(...arrived: ChainSignature[]) { for (const s of arrived) { this.sigs.push(s); await this.node.arrive(s); } }
  record = async (): Promise<TxSignatures> => ({ status: 'pending', delivered: false, signatures: [P, P2, D1].flatMap((p) => this.sigs.filter((s) => s.signer === p)) });
  get deps() { return { store: this.store, readPage: async (p: string) => this.page(p), getTxSignatures: this.record, getAuthoritySignatures: this.read }; }
  async waiting() {
    await this.store.create({ recordId: this.key, txHash: TX, signerUrl: P, account: DATA, status: 'awaiting_human', attempts: 0, createdAt: 1, updatedAt: 1 } as never);
    await this.store.create({ txHash: TX, signerUrl: SEAT, account: DATA, status: 'awaiting_policy', attempts: 0, createdAt: 1, updatedAt: 1 } as never);
    return this;
  }
  landed: LandedOfficerSignature = { txHash: TX, authority: P, page: P, delegators: [], keyHash: A, vote: 'approve', submittedAt: 7, submissions: [] };
  /** The human-only seat's request and the keyed seat's, both judged now. */
  async judge() {
    const human = (await advanceAwaitingHuman(this.deps, TX, P))!;
    const [keyed] = await advancePersonalPath(this.deps, this.landed);
    return { human, keyed: keyed!, receipts: [await this.store.getReceipt(this.key), await this.store.getReceipt(TX)] };
  }
  async expectOpen(why: RegExp) {
    const { human, keyed, receipts } = await this.judge();
    expect([human.status, keyed.status, receipts]).toEqual(['awaiting_human', 'awaiting_policy', [undefined, undefined]]);
    for (const r of [human, keyed]) { expect(r.lastError).toMatch(why); expect(r.humanSignatures).toBeUndefined(); }
  }
}

describe('a count of signatures ends nothing that the network has not ended', () => {
  it.each([['lower', 150, /^vote_not_on_chain: .*add up to approve.*no vote of/], ['equal', 200, /^votes_not_known: .*same timestamp/], ['missing', undefined, /^votes_not_known: .*no timestamp/]] as const)(
    'a delegate approves, then rejects, then a key approves with a %s timestamp: two are needed, one stands', async (_n, at, why) => {
      const w = await new World({ [P]: page(2, [A, B], [D_BOOK]), [D1]: page(1, [C]) }).waiting();
      await w.take(by(C, 'approve', [D1, P], 100), by(C, 'reject', [D1, P], 200));
      await w.take(by(A, 'approve', [P], at));
      // on the chain: one approve and one reject of three entries, and two are needed
      expect((await w.node.read()).votes.filter((v) => !v.delegators.length)).toEqual([]);
      await w.expectOpen(why);
    });

  it('two approvals under a version of the page that needed three; the new version needs two: the network counts nothing until the next signature', async () => {
    const w = await new World({ [P]: page(3, [A, B, C]) }).waiting();
    await w.take(by(A, 'approve', [P], 1), by(B, 'approve', [P], 2));
    w.pages[P] = page(2, [A, B, C], [], 2);
    await w.expectOpen(/^votes_not_known: .*version 1, now 2/);
    await w.take(by(C, 'approve', [P], 3, 2)); // replaces both
    await w.expectOpen(/^votes_not_known/);
    await w.take(by(A, 'approve', [P], 4, 2)); // two under the new version: the network records the vote, and the requests end by it
    const { human, keyed, receipts } = await w.judge();
    expect([human.status, keyed.status]).toEqual(['signed', 'signed']);
    for (const r of receipts) {
      expect(r).toMatchObject({ vote: 'approve', policyEvidence: { humanSignaturesNotKnown: expect.stringContaining('now 2') } });
      expect([r?.signedBy, r?.humanSignatures]).toEqual([undefined, undefined]); // who made the vote is not known from here, and nobody is named
    }
    expect(receipts[1]?.submittedAt).toBeUndefined();
  });

  it('a vote of a key under the old version and one of a delegate under the new one are not added up', async () => {
    const w = await new World({ [P]: page(2, [A], [D_BOOK]), [D1]: page(1, [C]) }).waiting();
    await w.take(by(A, 'approve', [P], 1));
    w.pages[P] = page(2, [A], [D_BOOK], 2);
    await w.take(by(C, 'approve', [D1, P], 2));
    expect((await w.node.read()).votes.filter((v) => !v.delegators.length)).toEqual([]);
    await w.expectOpen(/^votes_not_known/);
  });

  it('a page whose delegate voted before the page changed shows no version of its own; the network\'s word still decides', async () => {
    const w = await new World({ [P]: page(2, [A], [D_BOOK]), [D1]: page(1, [C]) }).waiting();
    await w.take(by(C, 'approve', [D1, P], 2));
    w.pages[P] = page(1, [A], [D_BOOK], 2);
    await w.expectOpen(/^vote_not_on_chain/);
  });
});

describe('what the record must hold', () => {
  const one = async (vote: 'approve' | 'reject' = 'approve') => { const w = await new World({ [P]: page(1, [A, B]), [P2]: page(1, [E]) }).waiting(); await w.take(by(A, vote, [P], 1)); return w; };

  it('the book\'s own vote ends both requests, accept as signed and reject as rejected, with the signer named', async () => {
    for (const [vote, status] of [['approve', 'signed'], ['reject', 'rejected']] as const) {
      const w = await one(vote);
      const { human, keyed, receipts } = await w.judge();
      expect([human.status, keyed.status]).toEqual([status, status]);
      for (const r of receipts) expect(r).toMatchObject({ vote, signedBy: { page: P, publicKeyHash: A }, humanSignatures: [{ vote }] });
    }
  });

  it('an abstention of the book is not an approval', async () => {
    const w = await new World({ [P]: page(2, [A, B]) }).waiting();
    await w.take(by(A, 'approve', [P], 1), by(B, 'reject', [P], 2));
    const { human, keyed } = await w.judge();
    expect([human.status, keyed.status]).toEqual(['awaiting_human', 'awaiting_policy']);
  });

  it('it is marked historical after the decision, and it is still the vote', async () => {
    const w = await one();
    w.read = async () => ({ delivered: true, votes: (await w.node.read()).votes.map((v) => ({ ...v, historical: true })) });
    expect((await w.judge()).human.status).toBe('signed');
  });

  it('not a vote of another book, not one sent on to another page, not one that another page of the book made', async () => {
    const real = { origin: P, authority: BOOK, delegators: [] as string[], vote: 'accept' as const, historical: false };
    for (const other of [{ ...real, authority: D_BOOK }, { ...real, delegators: ['acc://fict-other.acme/book/1'] }, { ...real, origin: P2 }]) {
      const w = await one();
      w.read = async () => ({ delivered: false, votes: [other] });
      await w.expectOpen(/^vote_not_on_chain/);
    }
  });

  it('votes that cannot be read end nothing: node down, no reader, a record with two votes of one book', async () => {
    const real = { origin: P, authority: BOOK, delegators: [] as string[], vote: 'accept' as const, historical: false };
    const reads: Array<World['read'] | undefined> = [
      async () => ({ delivered: false, votes: [real], unavailable: 'FICTIONAL node down' }),
      async () => { throw new Error('FICTIONAL socket'); },
      undefined,
      async () => ({ delivered: false, votes: [real, { ...real, vote: 'reject' as const }] }),
    ];
    for (const read of reads) {
      const w = await one();
      w.read = read as World['read'];
      await w.expectOpen(/^book_vote_unreadable: /);
    }
  });

  it('the network has the vote and the signatures read here do not make it: the request ends by the vote, and nobody is named for it', async () => {
    const real = { origin: P, authority: BOOK, delegators: [] as string[], vote: 'accept' as const, historical: false };
    for (const sigs of [[], [by(A, 'reject', [P], 1)], [by(E, 'approve', [P], 1)]]) {
      const w = await new World({ [P]: page(1, [A, B]) }).waiting();
      w.sigs = sigs;
      w.read = async () => ({ delivered: false, votes: [real] });
      const { human, keyed, receipts } = await w.judge();
      expect([human.status, keyed.status, human.humanSignatures, keyed.humanSignatures]).toEqual(['signed', 'signed', undefined, undefined]);
      for (const r of receipts) {
        expect([r?.vote, r?.signedBy, r?.humanSignatures]).toEqual(['approve', undefined, undefined]);
        expect(r?.policyEvidence?.humanSignaturesNotKnown).toContain('do not add up to');
      }
    }
  });

  it('names that were shown go when it is not known any more who has signed', async () => {
    const w = await new World({ [P]: page(2, [A, B, C]) }).waiting();
    await w.take(by(A, 'approve', [P], 1));
    expect((await w.judge()).human.humanSignatures).toHaveLength(1);
    w.pages[P] = page(2, [A, B, C], [], 2);
    await w.expectOpen(/^votes_not_known/);
  });

  it('who has signed so far is still shown while the network has no vote, and the note goes when all is known again', async () => {
    const w = await new World({ [P]: page(2, [A, B, C]) }).waiting();
    await w.take(by(A, 'approve', [P], 1));
    const good = w.read;
    w.read = async () => ({ delivered: false, votes: [], unavailable: 'FICTIONAL node down' });
    expect((await w.judge()).human).toMatchObject({ lastError: 'book_vote_unreadable: FICTIONAL node down', humanSignatures: [{ publicKeyHash: A }] });
    w.read = good;
    const { human } = await w.judge();
    expect([human.lastError, human.humanSignatures?.length]).toEqual([undefined, 1]);
    const write = vi.spyOn(w.store, 'update');
    await w.judge();
    expect(write).not.toHaveBeenCalled();
  });
});

describe('the vote of the book comes a little after the signature', () => {
  it('a keyed seat\'s request is read again until the vote is there; the officer\'s answer does not wait', async () => {
    const w = await new World({ [P]: page(1, [A]) }).waiting();
    await w.take(by(A, 'approve', [P], 1));
    let hidden = 3;
    w.read = async () => (hidden-- > 0 ? { delivered: false, votes: [] } : w.node.read());
    await officerLandedHandler(w.deps, { step: () => 5 })(w.landed);
    expect((await w.store.get(TX))?.status).toBe('awaiting_policy');
    await vi.waitFor(async () => expect((await w.store.get(TX))?.status).toBe('signed'));
  });
  it('it gives up by name and leaves the request open', async () => {
    const w = await new World({ [P]: page(1, [A]) }).waiting();
    await w.take(by(A, 'approve', [P], 1));
    w.read = async () => ({ delivered: false, votes: [] });
    const error = vi.fn();
    await officerLandedHandler({ ...w.deps, logger: { info() {}, warn() {}, error } as never }, { forMs: 30, step: () => 5 })(w.landed);
    await vi.waitFor(() => expect(error).toHaveBeenCalledWith(expect.anything(), expect.stringContaining('no vote')));
    expect((await w.store.get(TX))?.status).toBe('awaiting_policy');
  });
});

describe('answers of a node', () => {
  const client = (answer: unknown) => { const c = new RawAccumulateClient('http://127.0.0.1:1/v3', pino({ level: 'silent' })); c.query = (async () => answer) as never; return c; };

  it('Kermit, 80e3bb92: the book\'s vote on the principal\'s record ends the request; without it the same signatures end nothing', async () => {
    const { result } = JSON.parse(readFileSync(new URL('./fixtures/kermit-80e3bb92-one-key-three-votes.json', import.meta.url), 'utf8'));
    const [tx, principal, pg] = ['80e3bb9252f297d157b16936fb1b3731b1d09dfdb26bbfd8a1f0d2e53d231209', 'acc://fdb-registry-tcl98.acme/data', 'acc://fdb-compliance-tcl98.acme/book/2'];
    const c = client(result);
    const read = (h: string, a: string) => c.getAuthoritySignatures(h, a);
    expect(await bookVote(read, tx, principal, pg)).toEqual({ vote: 'approve', origin: pg });
    expect(await bookVote(read, tx, principal, 'acc://fdb-registry-tcl98.acme/book/1')).toMatchObject({ vote: 'approve' });
    expect(await bookVote(read, tx, principal, 'acc://fdb-legal-tcl98.acme/book/1')).toEqual({});
    const key = (await c.getTxSignatures(tx, principal)).signatures.find((x) => x.signer === pg)!.publicKeyHash;
    const without = async (h: string, a: string) => { const r = await read(h, a); return { ...r, votes: r.votes.filter((v) => v.delegators.length) }; };
    for (const [votes, status] of [[without, 'awaiting_human'], [read, 'signed']] as const) {
      const store = new MemoryStore();
      const id = humanRecordId(tx, pg);
      await store.create({ recordId: id, txHash: tx, signerUrl: pg, account: principal, status: 'awaiting_human', attempts: 0, createdAt: 1, updatedAt: 1 } as never);
      const r = await advanceAwaitingHuman({ store, readPage: async () => page(1, [key], [], 2), getTxSignatures: (h, a) => c.getTxSignatures(h, a), getAuthoritySignatures: votes }, tx, pg);
      expect(r?.status).toBe(status);
      if (status === 'signed') expect(await store.getReceipt(id)).toMatchObject({ vote: 'approve', signedBy: { page: pg, publicKeyHash: key } });
    }
  });

  it('a suggestion of the initiator, by name or by code, and a vote that cannot be read are no approvals', async () => {
    const answer = (vote?: unknown) => ({ status: 'pending', signatures: [{ message: { type: 'signature', signature: { type: 'ed25519', publicKey: 'aa'.repeat(32), signer: P, signerVersion: 1, timestamp: 5, ...(vote === undefined ? {} : { vote }) } } }] });
    const read = async (vote?: unknown) => (await client(answer(vote)).getTxSignatures(TX, DATA)).signatures.map((s) => s.vote);
    for (const vote of ['suggest', 3, 'FICTIONAL', 9]) expect(await read(vote)).toEqual([]);
    for (const [vote, as] of [[undefined, 'approve'], ['accept', 'approve'], [0, 'approve'], ['reject', 'reject'], [1, 'reject'], ['abstain', 'abstain'], [2, 'abstain']] as const) expect(await read(vote)).toEqual([as]);
  });
});
