/**
 * VR C11 (T-181): the votes of a page, counted from the history of a transaction as Accumulate counts them: a later vote of a seat replaces the earlier one,
 * until the page has voted. Rules: accumulate-core v1.4.6.11-40, internal/core/execute/v2/block. All names and keys are FICTIONAL.
 */
import { describe, expect, it } from 'vitest';
import type { ChainSignature, TxSignatures } from '../src/accumulate/client.js';
import { tallyPage } from '../src/officer/landed.js';
import type { PageState } from '../src/ops/rotate.js';

const [P, B1, B2, OTHER] = ['acc://fict-p.acme/book/1', 'acc://fict-b.acme/book/1', 'acc://fict-b.acme/book/2', 'acc://fict-other.acme/book/1'];
const [A, B, C, D] = ['a1', 'b2', 'c3', 'd4'].map((x) => x.repeat(32)) as [string, string, string, string];
const page = (threshold: number, keys: string[], delegates: string[] = [], more: Partial<PageState> = {}): PageState => ({
  version: 1, threshold, keyHashes: keys, entries: [...keys.map((keyHash) => ({ keyHash, delegate: null })), ...delegates.map((delegate) => ({ keyHash: null, delegate }))], ...more,
});
let clock = 0;
const by = (publicKeyHash: string, vote: ChainSignature['vote'] = 'approve', path: string[] = [P], more: Partial<ChainSignature> = {}): ChainSignature =>
  ({ type: 'ed25519', publicKeyHash, signer: path[0]!, hops: path.slice(1), delegators: path.slice(1).reverse(), vote, timestamp: ++clock, signerVersion: 1, ...more });
const set = (signatures: ChainSignature[]): TxSignatures => ({ status: 'pending', delivered: false, signatures });
const tally = async (st: PageState, signatures: ChainSignature[], under: Record<string, PageState> = {}, unread: string[] = []) => {
  const t = await tallyPage(set(signatures), P, st, async (p) => { if (!under[p]) throw new Error(`FICTIONAL no page ${p}`); return under[p]!; }, unread);
  return { cast: t.cast, votes: t.counted.map((x) => `${x.seat.slice(0, 6)} ${x.vote}`), approvals: t.approvals.length, ...(t.unclear ? { unclear: t.unclear } : {}) };
};

describe('which votes stand on a page', () => {
  const three = page(2, [A, B, C]);
  it('a later vote of a key replaces the earlier one, either way', async () => {
    expect(await tally(three, [by(A), by(A, 'reject'), by(B)])).toEqual({ cast: undefined, votes: ['key:a1 reject', 'key:b2 approve'], approvals: 1 });
    expect(await tally(three, [by(A, 'reject'), by(A), by(B)])).toEqual({ cast: 'approve', votes: ['key:a1 approve', 'key:b2 approve'], approvals: 2 });
    expect(await tally(three, [by(A), by(A)])).toEqual({ cast: undefined, votes: ['key:a1 approve'], approvals: 1 });
    expect(await tally(three, [by(A), by(A, 'abstain'), by(B)])).toEqual({ cast: undefined, votes: ['key:b2 approve'], approvals: 1 });
  });
  it('once the page has voted, a later vote changes nothing', async () => {
    expect(await tally(three, [by(A), by(B), by(A, 'reject'), by(C, 'reject')])).toEqual({ cast: 'approve', votes: ['key:a1 approve', 'key:b2 approve'], approvals: 2 });
    expect((await tally(three, [by(A, 'reject'), by(B, 'reject'), by(A), by(B)])).cast).toBe('reject');
    // nobody can reach two of two any more: the page has abstained, and the change of mind after it does not count
    expect(await tally(page(2, [A, B]), [by(A), by(B, 'reject'), by(B)])).toEqual({ cast: 'abstain', votes: ['key:a1 approve', 'key:b2 reject'], approvals: 1 });
  });
  const notKnown = (why: string) => ({ cast: undefined, votes: [], approvals: 0, unclear: expect.stringContaining(why) });
  it('a page that changed since it was signed on: which votes stand is not known, and nothing is guessed', async () => {
    const v2 = { ...three, version: 2 };
    expect(await tally(v2, [by(A), by(B, 'approve', [P], { signerVersion: 2 })])).toEqual(notKnown('version 1, now 2'));
    expect(await tally(v2, [by(A)])).toEqual(notKnown('version 1, now 2'));
    // two of a page that needed three; the new version needs two, and the network has counted nothing
    expect(await tally(v2, [by(A), by(B)])).toEqual(notKnown('has changed'));
    // a key's vote under the old version of the page, and its delegate's after it
    expect(await tally({ ...page(2, [A], ['acc://fict-b.acme/book']), version: 2 }, [by(A), by(B, 'approve', [B1, P])], { [B1]: page(1, [B]) })).toEqual(notKnown('has changed'));
    // a delegate page that changed
    expect(await tally(page(2, [A], ['acc://fict-b.acme/book']), [by(A), by(B, 'approve', [B1, P])], { [B1]: { ...page(1, [B]), version: 3 } })).toEqual(notKnown('version 1, now 3'));
    expect(await tally(v2, [by(A, 'approve', [P], { signerVersion: 2 })])).toEqual({ cast: undefined, votes: ['key:a1 approve'], approvals: 1 });
  });
  it('votes on several pages whose timestamps are missing, equal or out of order: not known; on one page the record has the order', async () => {
    const st = page(2, [A], ['acc://fict-b.acme/book']);
    const under = { [B1]: page(1, [B]) };
    const at = (timestamp?: number) => ({ timestamp });
    const d = [by(B, 'approve', [B1, P], at(100)), by(B, 'reject', [B1, P], at(200))];
    expect(await tally(st, [by(A, 'approve', [P], at(undefined)), ...d], under)).toEqual(notKnown('no timestamp'));
    expect(await tally(st, [by(A, 'approve', [P], at(200)), ...d], under)).toEqual(notKnown('same timestamp'));
    expect(await tally(st, [by(A, 'approve', [P], at(300)), ...[...d].reverse()], under)).toEqual(notKnown('out of order'));
    expect(await tally(st, [by(A, 'approve', [P], at(300)), ...d], under)).toEqual({ cast: 'abstain', votes: ['key:a1 approve', 'delega reject'], approvals: 1 });
    expect((await tally(three, [by(A, 'reject', [P], at(undefined)), by(A, 'approve', [P], at(undefined)), by(B, 'approve', [P], at(5))])).cast).toBe('approve');
  });
  it('when a page has voted, what the other pages of its book held is gone too', async () => {
    const st = page(2, [A], ['acc://fict-b.acme/book']);
    const under = { [B1]: page(2, [B, C]), [B2]: page(1, [D]) };
    // one of two on page 1, then page 2 votes for the book, then the other one of two on page 1: page 1 holds one vote, not two
    expect((await tally(st, [by(B, 'approve', [B1, P]), by(D, 'reject', [B2, P]), by(C, 'approve', [B1, P])], under)).votes).toEqual(['delega reject']);
    expect((await tally(st, [by(B, 'approve', [B1, P]), by(D, 'reject', [B2, P]), by(C, 'approve', [B1, P]), by(B, 'approve', [B1, P])], under)).votes).toEqual(['delega approve']);
  });
  it('the response threshold holds a vote back', async () => {
    expect((await tally({ ...three, responseThreshold: 3 }, [by(A), by(B)])).cast).toBeUndefined();
    expect((await tally({ ...three, responseThreshold: 3 }, [by(A), by(B), by(C, 'reject')])).cast).toBe('approve');
  });
  it('a delegate book that votes again replaces its own vote; its members\' replaced votes do not make up its threshold', async () => {
    const st = page(2, [A], ['acc://fict-b.acme/book']);
    const one = { [B1]: page(1, [B]) };
    expect(await tally(st, [by(B, 'approve', [B1, P]), by(B, 'reject', [B1, P]), by(A)], one)).toEqual({ cast: 'abstain', votes: ['delega reject', 'key:a1 approve'], approvals: 1 });
    expect((await tally(st, [by(B, 'reject', [B1, P]), by(B, 'approve', [B1, P]), by(A)], one)).cast).toBe('approve');
    const two = { [B1]: page(2, [B, C]) };
    expect(await tally(st, [by(A), by(B, 'approve', [B1, P]), by(B, 'approve', [B1, P])], two)).toEqual({ cast: undefined, votes: ['key:a1 approve'], approvals: 2 });
    expect(await tally(st, [by(A), by(B, 'approve', [B1, P]), by(C, 'approve', [B1, P])], two)).toEqual({ cast: 'approve', votes: ['key:a1 approve', 'delega approve'], approvals: 3 });
  });
  it('votes on different pages are taken by their timestamps, votes on one page in the order of the record', async () => {
    const st = page(2, [A], ['acc://fict-b.acme/book']);
    const under = { [B1]: page(1, [B]), [B2]: page(1, [C]) };
    const yes = by(C, 'approve', [B2, P]);
    const no = by(B, 'reject', [B1, P]);
    // the record lists page 1 before page 2; the reject came last, and the book's last vote stands
    expect((await tally(st, [no, yes, by(A)], under)).votes).toContain('delega reject');
    const [first, second] = [by(A), by(A, 'reject')];
    expect((await tally(page(2, [A, B, C]), [{ ...first, timestamp: 9e9 }, second])).votes).toEqual(['key:a1 reject']);
  });
  it('a vote that the page gave for another route clears what it held for this one', async () => {
    const st = page(2, [A, B, C]);
    const away = (k: string) => by(k, 'approve', [P, OTHER]);
    expect((await tally(st, [by(A), away(A), by(B)])).cast).toBe('approve');
    expect(await tally(st, [by(A), away(A), away(B), by(B)])).toEqual({ cast: undefined, votes: ['key:b2 approve'], approvals: 1 });
  });
  it('a key that is not on the page, and a page that cannot be read, count nothing', async () => {
    const unread: string[] = [];
    expect((await tally(page(1, [A]), [by(D)])).cast).toBeUndefined();
    expect((await tally(page(1, [A], ['acc://fict-b.acme/book']), [by(B, 'approve', [B1, P])], {}, unread)).cast).toBeUndefined();
    expect(unread.join()).toContain('no page');
  });
});
