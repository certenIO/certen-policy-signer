/**
 * G-69: a human-only seat's request ends when ITS PAGE has signed -- as the chain counts it.
 *
 * A human-only seat (`wallet.human_scopes`) records the engine's decision as `awaiting_human` and casts
 * nothing: its page holds no key. People sign through officer intake. The request is NOT over when one
 * person's signature lands (review #2): a page with an accept threshold of 2 needs two. So this reads the
 * transaction's signature set from the chain and the page from the chain, and counts DISTINCT seats of that
 * page by vote:
 *
 *   - a direct signature whose signer is the page and whose key hash is an entry on it counts that key's seat;
 *   - a delegate seat (a book that is a delegate entry on the page) counts ONLY when that book has itself
 *     voted as Accumulate counts it: one of its pages reached its own threshold for that vote on the
 *     signatures that came through the page to it (security review 2026-10-02: one signature on a 2-of-3
 *     delegate page used to count the whole delegate seat). The delegate pages are read from the chain
 *     and counted the same way, recursively (a delegate of a delegate), to a depth of MAX_DELEGATION_DEPTH.
 *     A delegate page that cannot be read, or a path deeper than that, does not count (fail closed: the
 *     request stays `awaiting_human`). A later vote of a seat replaces its earlier one until the page has
 *     voted (`tallyPage`).
 *
 * Approvals reaching the page's accept threshold end the request `signed`; rejections reaching its reject
 * threshold (0 means the accept threshold, as the executor reads it) end it `rejected`. Until then the
 * request stays `awaiting_human` with every counted signature kept on it (`humanSignatures`), so the
 * partial signers are on the record.
 *
 * It is driven from two places, so a late landing is never lost (review #3): officer intake calls it when a
 * signature it submitted lands, and the orchestrator calls it on every poll of an `awaiting_human` request.
 * Either way the chain is the only input; when the chain or the page cannot be read nothing changes.
 *
 * A VOTE THAT CONTRADICTS THE ONE OWED (review #6). The receipt says which vote the policy decision needed
 * (`policyEvidence.awaitingHumanSignature.vote`). If the people's signatures end the request the other way,
 * that is what happened on chain and the status says so (`signed` for approvals, `rejected` for
 * rejections) -- but it is NOT recorded as fulfilling the decision: the request and the receipt carry
 * `humanOverride: { owed, cast }`, `lastError` names it, and it is logged at warn level.
 */
import { humanRecordId, type Store } from '../store/store.js';
import type { Logger } from '../logger.js';
import type { PageState } from '../ops/rotate.js';
import type { ChainSignature, TxSignatures } from '../accumulate/client.js';
import type { HumanSignature, SigningRequest } from '../types.js';
import { finaliseHold } from '../store/pending-hold.js';

const norm = (u: string) => u.toLowerCase().replace(/\/+$/, '');
const bookOf = (page: string) => norm(page).replace(/\/\d+$/, '');

export interface HumanTallyDeps {
  store: Store;
  /** The chain's signature set for a transaction. Absent => nothing can be counted, nothing changes. */
  getTxSignatures?: (txHash: string, principal: string) => Promise<TxSignatures>;
  /** The page as the chain has it (entries, thresholds). Absent or failing => nothing changes. */
  readPage?: (page: string) => Promise<PageState>;
  logger?: Logger;
  now?: () => number;
}

/** How deep a delegation chain is followed below the human page. Deeper paths never count (fail closed). */
export const MAX_DELEGATION_DEPTH = 5;

type CountedVote = 'approve' | 'reject';
type ReadPage = (page: string) => Promise<PageState>;

type Vote = CountedVote | 'abstain';
const voteOf = (s: ChainSignature): Vote => s.vote ?? 'approve';

/** Where signature `s` was made and the pages it was sent on through, inner page first. Undefined when the record names no page. */
const pathOf = (s: ChainSignature): string[] | undefined => (s.signer ? [s.signer, ...[...s.delegators].reverse()].map(norm) : undefined);

/** One seat's vote in a page's active set, with the signature that stands for it and every signature that it rests on (several for a delegate book). */
interface Active { vote: Vote; sig: ChainSignature; from: ChainSignature[] }
/** The active signature sets of a page: one for each delegation route that its votes are for ('' = the page's own vote). */
interface ActiveSets { version?: number; routes: Map<string, Map<string, Active>> }

export interface Tally {
  /** One record per seat: what the page decided on, or what is active on it now. */
  counted: HumanSignature[];
  /** The page's vote, once it has one. */
  cast?: Vote;
  /** The approvals that stand: each is active on a page, or the vote of a page or a delegate book rests on it. */
  approvals: ChainSignature[];
  /** The signatures that the page's vote rests on, once it has one. */
  decisive: ChainSignature[];
}

/** The signatures in the order the network took them: exactly so on one page (its history is a chain), and by their timestamps between pages. */
function inOrder(sigs: ChainSignature[]): ChainSignature[] {
  const pages = new Map<string, Array<{ s: ChainSignature; at: number; i: number }>>();
  sigs.forEach((s, i) => {
    const q = pages.get(norm(s.signer ?? '')) ?? [];
    q.push({ s, at: Math.max(s.timestamp ?? 0, q.at(-1)?.at ?? 0), i });
    pages.set(norm(s.signer ?? ''), q);
  });
  return [...pages.values()].flat().sort((a, b) => a.at - b.at || a.i - b.i).map((x) => x.s);
}

/** The vote of a page on one active set, as the executor reads it (v2 transaction.go, signerWillVoteOn). */
function decided(st: PageState, set: Map<string, Active>): Vote | undefined {
  const n = (v: Vote) => [...set.values()].filter((x) => x.vote === v).length;
  const reject = st.rejectThreshold || st.threshold;
  if (set.size < (st.responseThreshold ?? 0)) return undefined;
  if (n('approve') >= st.threshold) return 'approve';
  if (n('reject') >= reject) return 'reject';
  const open = st.entries.length - set.size;
  return n('approve') + open < st.threshold && n('reject') + open < reject ? 'abstain' : undefined;
}

/**
 * The vote of `page` on the signatures in `sigs`, counted as Accumulate's executor counts them (accumulate-core v1.4.6.11-40, internal/core/execute/v2/block).
 * The record of a transaction lists EVERY signature ever taken, so it is replayed, not added up:
 *
 *   - a page holds one active vote for a seat and route; a later one replaces it (sig_common.go addSignature), and one made under a newer version of the page
 *     replaces the whole set;
 *   - when a page reaches a threshold its book has voted and its active sets are cleared (maybeSendAuthoritySignature). The book's own vote stands: a later one
 *     is refused, "has already voted" (sig_authority.go processDirect). Seen on Kermit, 80e3bb92: approve, then reject, on a page of one: the approve stood;
 *   - a delegate book's vote is a seat's vote on the next page, so a later vote of that book replaces it there (processDelegated).
 *
 * What cannot be followed does not count, and `unread` says why: a page that cannot be read, a path that is too deep or goes round. Not seen here: a vote by
 * ANOTHER page of the same book on the same transaction, and a delegate's vote under the version of its delegator (the record does not state it): such a vote
 * is taken as given before the next newer one, so it does not count.
 */
export async function tallyPage(sigs: TxSignatures, page: string, st: PageState, readPage?: ReadPage, unread: string[] = []): Promise<Tally> {
  const human = norm(page);
  // the pages under `page`, and every signature made on or sent through one of them, for whatever route: it can clear a set
  const pages = new Set([human]);
  let mine: ChainSignature[] = [];
  for (let before = 0; before !== pages.size;) {
    before = pages.size;
    mine = sigs.signatures.filter((s) => {
      const path = pathOf(s) ?? [];
      const last = path.reduce((at, p, i) => (pages.has(p) ? i : at), -1);
      const under = path.indexOf(human);
      if (last < 0) return false;
      if (under > MAX_DELEGATION_DEPTH) { note(unread, `${bookOf(path[0]!)}: delegation deeper than ${MAX_DELEGATION_DEPTH}`); return false; }
      if (new Set(path).size !== path.length) { note(unread, `${path[0]}: delegation cycle`); return false; }
      for (const p of path.slice(0, last + 1)) pages.add(p);
      return true;
    });
  }

  const states = new Map<string, PageState | null>([[human, st]]);
  const stateOf = async (pg: string): Promise<PageState | null> => {
    if (!states.has(pg)) {
      if (!readPage) { note(unread, `${bookOf(pg)}: no page reader`); states.set(pg, null); }
      else states.set(pg, await readPage(pg).catch((e: unknown) => { note(unread, `${pg}: ${(e as Error).message}`); return null; }));
    }
    return states.get(pg)!;
  };

  const active = new Map<string, ActiveSets>();
  let end: { set: Map<string, Active>; cast: Vote } | undefined;
  for (const s of inOrder(mine)) {
    const path = pathOf(s)!;
    let seat = `key:${s.publicKeyHash.toLowerCase()}`;
    let sig = s;
    let vote = voteOf(s);
    let from = [s];
    for (let i = 0; i < path.length && pages.has(path[i]!) && !end; i++) {
      const at = path[i]!;
      const state = await stateOf(at);
      if (!state) break;
      const onPage = i === 0 ? state.keyHashes.some((h) => `key:${h.toLowerCase()}` === seat) : state.entries.some((e) => e.delegate && `delegate:${norm(e.delegate)}` === seat);
      if (!onPage) break;
      const sets: ActiveSets = active.get(at) ?? { routes: new Map() };
      active.set(at, sets);
      if (i === 0 && s.signerVersion !== undefined) {
        if (sets.version === undefined || s.signerVersion > sets.version) {
          if (sets.version !== undefined) sets.routes.clear();
          sets.version = s.signerVersion;
        }
      }
      const route = path.slice(i + 1).join(' ');
      const set = sets.routes.get(route) ?? new Map<string, Active>();
      sets.routes.set(route, set);
      set.set(seat, { vote, sig, from });
      const cast = decided(state, set);
      if (!cast) break;
      if (at === human && route === '') { end = { set, cast }; break; }
      for (const [pg, x] of active) if (bookOf(pg) === bookOf(at)) x.routes.clear();
      // the book's vote goes on to the next page as one seat there, shown by the first signature that made it
      seat = `delegate:${bookOf(at)}`;
      const made = [...set.values()].filter((x) => x.vote === cast);
      sig = made[0]?.sig ?? s;
      from = made.flatMap((x) => x.from);
      vote = cast;
    }
  }

  // votes under an older version of a page are replaced by the next signature on it, whoever gives it
  for (const [pg, x] of active) if (x.version !== undefined && x.version < (states.get(pg)?.version ?? 0)) x.routes.clear();
  const own = end?.set ?? active.get(human)?.routes.get('') ?? new Map<string, Active>();
  if (end) active.delete(human);
  const votes = [...own.values(), ...[...active.values()].flatMap((x) => [...x.routes.values()].flatMap((r) => [...r.values()]))];
  const at = (s: ChainSignature) => sigs.signatures.indexOf(s);
  const counted = [...own]
    .flatMap(([seat, { vote, sig }]) => (vote === 'abstain' ? [] : [{ seat, vote, sig }]))
    .sort((a, b) => at(a.sig) - at(b.sig))
    .map(({ seat, vote, sig }): HumanSignature => ({ seat, publicKeyHash: sig.publicKeyHash.toLowerCase(), type: sig.type, delegators: [...sig.delegators], vote }));
  return { counted, approvals: [...new Set(votes.filter((x) => x.vote === 'approve').flatMap((x) => x.from))], decisive: end ? [...end.set.values()].filter((x) => x.vote === end!.cast).flatMap((x) => x.from) : [], ...(end ? { cast: end.cast } : {}) };
}
const note = (unread: string[], why: string): void => { if (!unread.includes(why)) unread.push(why); };

/** The votes in `sigs` that count for `page`, one per seat (`tallyPage`). */
export async function countedSignatures(sigs: TxSignatures, page: string, st: PageState, readPage?: ReadPage, unread: string[] = []): Promise<HumanSignature[]> {
  return (await tallyPage(sigs, page, st, readPage, unread)).counted;
}

/**
 * Read the chain and advance the `awaiting_human` request for (`txHash`, `page`): record the signatures that
 * count, and end it when a threshold is met. Returns the (possibly unchanged) request, or undefined.
 */
export async function advanceAwaitingHuman(d: HumanTallyDeps, txHash: string, page: string): Promise<SigningRequest | undefined> {
  const key = humanRecordId(txHash, page);
  const req = await d.store.get(key);
  if (!req || req.status !== 'awaiting_human') return req;
  if (!d.getTxSignatures || !d.readPage) return req;
  const sigs = await d.getTxSignatures(txHash, req.account || page).catch(() => undefined);
  if (!sigs || sigs.unavailable) return req;
  let st: PageState;
  try { st = await d.readPage(page); } catch { return req; }

  const unread: string[] = [];
  const { counted, cast: vote } = await tallyPage(sigs, page, st, d.readPage, unread);
  if (unread.length) d.logger?.warn({ tx: txHash, page, unread }, 'human-only seat: some delegate seats could not be counted from the chain; they do not count');
  const approvals = counted.filter((s) => s.vote === 'approve');
  const rejections = counted.filter((s) => s.vote === 'reject');
  const accept = st.threshold;
  const reject = st.rejectThreshold || st.threshold;
  const cast = vote === 'abstain' ? undefined : vote;

  if (!cast) {
    if (JSON.stringify(counted) === JSON.stringify(req.humanSignatures ?? [])) return req;
    d.logger?.info({ tx: txHash, page, approvals: approvals.length, rejections: rejections.length, accept, reject }, 'human-only seat: signatures counted; threshold not yet met');
    return d.store.update(key, { humanSignatures: counted });
  }

  const receipt = await d.store.getReceipt(key);
  const owed = (receipt?.policyEvidence?.awaitingHumanSignature as { vote?: unknown } | undefined)?.vote;
  const override: { owed: 'approve' | 'reject'; cast: 'approve' | 'reject' } | undefined =
    (owed === 'approve' || owed === 'reject') && owed !== cast ? { owed, cast } : undefined;
  const decisive = cast === 'approve' ? approvals : rejections;
  const first = decisive[0]!;
  await d.store.saveReceipt({
    ...(receipt ?? { txHash, recordId: key }),
    vote: cast,
    submittedAt: (d.now ?? Date.now)(),
    signedBy: { page, signatureType: first.type, publicKeyHash: first.publicKeyHash, delegators: first.delegators },
    humanSignatures: counted,
    ...(override ? { humanOverride: override } : {}),
  });
  if (override) {
    d.logger?.warn({ tx: txHash, page, owed: override.owed, cast: override.cast }, 'human-only seat: the people signed the OPPOSITE of the vote the policy decision owed; recorded as an override');
  } else {
    d.logger?.info({ tx: txHash, page, cast, signatures: decisive.length }, 'human-only seat: the page\'s threshold is met on chain; request ended');
  }
  return d.store.update(key, {
    status: cast === 'approve' ? 'signed' : 'rejected',
    humanSignatures: counted,
    ...(override ? { humanOverride: override, lastError: `human_override: owed ${override.owed}, cast ${override.cast}` } : { lastError: undefined }),
  });
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* AGT-F130: a KEYED seat's request held on the personal path ends when the people's authority has signed on chain.    */
/* ------------------------------------------------------------------------------------------------------------------ */

/**
 * One officer signature THIS signer's intake submitted to the network: who, how, and WHEN it was sent. Persisted per
 * prepare (intake state kind `submission`), so the time survives a restart between two officers' signatures.
 * `delegators` are in hop order (outermost last), as the intake prepared them.
 */
export interface IntakeSubmission {
  prepareId: string;
  txHash: string;
  keyHash: string;
  page: string;
  delegators: string[];
  vote: 'approve' | 'reject';
  /** ms since the epoch: the moment the intake sent the signature to the network. */
  submittedAt: number;
  /** VR C11: the timestamp the signature was made with, by which the chain's record of it is found. A submission that an older signer recorded has none. */
  timestamp?: number;
  /** VR C11: the digest of the display it was given on. A submission that an older signer recorded has none. */
  summaryHash?: string;
}

/** What officer intake reports when a signature it submitted on a TRANSACTION ref has landed. */
export interface LandedOfficerSignature {
  txHash: string;
  /** The page whose seat the signature satisfies: the outermost delegator, else the signing page. */
  authority: string;
  page: string;
  delegators: string[];
  keyHash: string;
  vote: 'approve' | 'reject';
  /** When this intake sent THIS signature to the network. */
  submittedAt: number;
  /** Every signature this intake has submitted on the transaction (this one included), from its persisted state. */
  submissions: IntakeSubmission[];
}

export interface PersonalPathDeps extends HumanTallyDeps {
  /** How long to wait for a policy poll to release the request's lock (default 60 s); past it the miss is logged as an error. */
  lockWaitMs?: number;
  lockPollMs?: number;
}

/** A keyed seat's request that has not been decided: the policy engine is still being asked (or was never answered). */
const UNDECIDED: ReadonlyArray<SigningRequest['status']> = ['discovered', 'awaiting_policy'];

const sameSet = (a: string[], b: string[]) =>
  JSON.stringify(a.map((x) => x.toLowerCase()).sort()) === JSON.stringify(b.map((x) => x.toLowerCase()).sort());

/** Is `x` a submission of this very vote: the same key, page, path and vote? */
const sameVote = (x: IntakeSubmission, s: ChainSignature): boolean =>
  x.keyHash.toLowerCase() === s.publicKeyHash.toLowerCase() && x.vote === voteOf(s) && !!s.signer && norm(x.page) === norm(s.signer) && sameSet(x.delegators, s.delegators);

/**
 * The intake submissions that can have put chain signature `s` on the transaction. One key can give the same vote twice, so its timestamp decides; only for a
 * submission of an older signer, which kept none, are there several candidates.
 */
export const submissionsOf = (s: ChainSignature, subs: IntakeSubmission[]): IntakeSubmission[] => {
  const same = subs.filter((x) => sameVote(x, s));
  const exact = same.filter((x) => x.timestamp !== undefined && x.timestamp === s.timestamp);
  return exact.length ? exact : same.filter((x) => x.timestamp === undefined);
};

/** Does chain signature `s` reach `authority` (made on it directly, or delegated through it as the outermost delegator)? */
const reaches = (s: ChainSignature, authority: string) =>
  s.delegators.length ? norm(s.delegators[0]!) === norm(authority) : !!s.signer && norm(s.signer) === norm(authority);

/**
 * When did THIS intake send the signature that completed `authority`'s vote? The latest of the signatures that the vote rests on (`Tally.decisive`).
 *
 * Every signature reaching the authority with that vote must be one this intake submitted, and be told apart from its key's others; otherwise the order in
 * which they arrived is not known here and `undefined` is returned (the receipt then states no relay time rather than a wrong one).
 */
function completingSubmission(sigs: TxSignatures, authority: string, vote: CountedVote, restsOn: ChainSignature[], subs: IntakeSubmission[]): IntakeSubmission | undefined {
  const relevant = sigs.signatures.filter((s) => reaches(s, authority) && voteOf(s) === vote);
  if (relevant.some((s) => submissionsOf(s, subs).length !== 1)) return undefined;
  return restsOn.map((s) => submissionsOf(s, subs)[0]!).sort((a, b) => a.submittedAt - b.submittedAt).at(-1);
}

async function withLock<T>(d: PersonalPathDeps, key: string, fn: () => Promise<T>): Promise<T | 'locked'> {
  const wait = d.lockWaitMs ?? 60_000;
  const step = d.lockPollMs ?? 50;
  const until = Date.now() + wait;
  while (!d.store.tryLock(key)) {
    if (Date.now() >= until) return 'locked';
    await new Promise((res) => setTimeout(res, step));
  }
  try { return await fn(); } finally { d.store.unlock(key); }
}

/**
 * AGT-F130. A KEYED seat (its page holds the policy key) whose decision service answered `pending` because the payment
 * is approved by people signing with their OWN keys through officer intake (the personal path): the seat casts no
 * machine vote, and its request sat `awaiting_policy` for ever once the people's signatures executed the transaction,
 * with no receipt -- so nothing could say the signer relayed the people's act, or when.
 *
 * Called when a signature THIS intake submitted on a transaction ref lands. For each undecided keyed request on that
 * transaction whose page belongs to the same key book as the authority the people signed for (the book's authority is
 * satisfied by any one of its pages reaching its threshold), the chain is read -- the signature set and the authority's
 * page -- and counted exactly as `advanceAwaitingHuman` counts:
 *
 *   - threshold not met: the counted signatures are kept on the request (`humanSignatures`); it stays open, because
 *     partial signatures are not a decision;
 *   - accept threshold met: the request ends `signed`; reject threshold met: it ends `rejected`. The receipt states the
 *     PEOPLE's act, relayed by this signer: `vote` (the cast vote), `submittedAt` (when this intake sent the signature
 *     that completed the threshold -- never the moment the landing was noticed), `signedBy` (a decisive signature: the
 *     page its key sits on, its type, key hash and delegation path), `humanSignatures`, and
 *     `policyEvidence.personalSignature: { page, vote, ... }` so nobody reads it as a machine vote. Existing receipt
 *     fields are kept. No machine signature is ever cast.
 *   - a vote opposite to the one a prior receipt says was owed (the human-only marker, or the engine's own `decision`)
 *     is recorded as an override, exactly as `advanceAwaitingHuman` records one.
 *
 * The request's lock is taken (waiting for a policy poll of it to finish), so a poll in flight cannot write
 * `awaiting_policy` back over the ended request.
 */
export async function advancePersonalPath(d: PersonalPathDeps, r: LandedOfficerSignature): Promise<SigningRequest[]> {
  if (!d.getTxSignatures || !d.readPage) return [];
  const authorityBook = bookOf(r.authority);
  const candidates = (await d.store.listForTx(r.txHash)).filter((q) =>
    q.recordId === undefined && UNDECIDED.includes(q.status) && bookOf(q.signerUrl) === authorityBook);
  const out: SigningRequest[] = [];
  for (const cand of candidates) {
    const key = cand.workKey ?? cand.txHash;
    const res = await withLock(d, key, () => advanceOne(d, r, key));
    if (res === 'locked') {
      d.logger?.error({ tx: r.txHash, key, authority: r.authority }, 'personal path: the request stayed locked by a policy poll; the landed signature could not be recorded on it now');
      continue;
    }
    if (res) out.push(res);
  }
  return out;
}

async function advanceOne(d: PersonalPathDeps, r: LandedOfficerSignature, key: string): Promise<SigningRequest | undefined> {
  const req = await d.store.get(key);
  if (!req || !UNDECIDED.includes(req.status)) return req;
  const sigs = await d.getTxSignatures!(r.txHash, req.account || r.authority).catch(() => undefined);
  if (!sigs || sigs.unavailable) {
    d.logger?.warn({ tx: r.txHash, authority: r.authority }, 'personal path: the signature set could not be read; nothing recorded');
    return req;
  }
  let st: PageState;
  try { st = await d.readPage!(r.authority); } catch (e) {
    d.logger?.warn({ tx: r.txHash, authority: r.authority, err: (e as Error).message }, 'personal path: the authority page could not be read; nothing recorded');
    return req;
  }
  const pageCache = new Map<string, Promise<PageState>>();
  const readPage: ReadPage = (pg) => { const k = norm(pg); if (!pageCache.has(k)) pageCache.set(k, d.readPage!(pg)); return pageCache.get(k)!; };

  const unread: string[] = [];
  const { counted, cast: vote, decisive: restsOn } = await tallyPage(sigs, r.authority, st, readPage, unread);
  if (unread.length) d.logger?.warn({ tx: r.txHash, authority: r.authority, unread }, 'personal path: some delegate seats could not be counted from the chain; they do not count');
  const approvals = counted.filter((s) => s.vote === 'approve');
  const rejections = counted.filter((s) => s.vote === 'reject');
  const accept = st.threshold;
  const reject = st.rejectThreshold || st.threshold;
  const cast = vote === 'abstain' ? undefined : vote;

  if (!cast) {
    if (JSON.stringify(counted) === JSON.stringify(req.humanSignatures ?? [])) return req;
    d.logger?.info({ tx: r.txHash, authority: r.authority, approvals: approvals.length, rejections: rejections.length, accept, reject }, "personal path: signatures counted; the authority's threshold is not yet met");
    return d.store.update(key, { humanSignatures: counted });
  }

  const receipt = await d.store.getReceipt(key);
  const marker = (receipt?.policyEvidence?.awaitingHumanSignature as { vote?: unknown } | undefined)?.vote;
  const owed: CountedVote | undefined = marker === 'approve' || marker === 'reject'
    ? marker
    : receipt?.decision === 'approve' ? 'approve' : receipt?.decision === 'deny' ? 'reject' : undefined;
  const override = owed && owed !== cast ? { owed, cast } : undefined;
  const decisive = cast === 'approve' ? approvals : rejections;
  const first = decisive[0]!;
  // The page a decisive signature's key sits on (the signature's own signer), so `signedBy` can be compared with a page entry.
  const firstSig = sigs.signatures.find((s) => s.publicKeyHash.toLowerCase() === first.publicKeyHash && voteOf(s) === first.vote && sameSet(s.delegators, first.delegators));
  const completing = completingSubmission(sigs, r.authority, cast, restsOn, r.submissions);
  if (!completing) {
    d.logger?.warn({ tx: r.txHash, authority: r.authority, cast }, 'personal path: the threshold is met but not every signature that met it was submitted by this intake; the receipt records no relay time');
  }
  const t = (d.now ?? Date.now)();
  await d.store.saveReceipt({
    ...(receipt ?? { txHash: r.txHash, ...(req.workKey ? { workKey: req.workKey } : {}) }),
    ...(req.operationId && !receipt?.operationId ? { operationId: req.operationId } : {}),
    vote: cast,
    ...(completing ? { submittedAt: completing.submittedAt } : {}),
    signedBy: { page: firstSig?.signer ?? r.authority, signatureType: first.type, publicKeyHash: first.publicKeyHash, delegators: first.delegators },
    humanSignatures: counted,
    policyEvidence: {
      ...(receipt?.policyEvidence ?? {}),
      personalSignature: { page: r.authority, vote: cast, relayedBy: completing ? 'this-signer' : 'not-determined', ...(completing ? { completingKeyHash: completing.keyHash } : {}) },
    },
    ...(override ? { humanOverride: override } : {}),
  });
  if (override) {
    d.logger?.warn({ tx: r.txHash, authority: r.authority, owed: override.owed, cast: override.cast }, 'personal path: the people signed the OPPOSITE of the vote owed; recorded as an override');
  } else {
    d.logger?.info({ tx: r.txHash, authority: r.authority, cast, signatures: decisive.length, submittedAt: completing?.submittedAt }, "personal path: the people's authority met its threshold on chain; the seat's request ended with their act (no machine vote)");
  }
  return d.store.update(key, {
    status: cast === 'approve' ? 'signed' : 'rejected',
    humanSignatures: counted,
    ...finaliseHold(req, `personal:${cast}`, t),
    ...(override ? { humanOverride: override, lastError: `human_override: owed ${override.owed}, cast ${override.cast}` } : { lastError: undefined }),
  });
}

/**
 * The officer intake's `onLanded` hook, for the intake-only process AND the full signer (both build their intake with
 * `buildOfficerIntake`): a human-only seat's `awaiting_human` request (G-69) and a keyed seat's request held on the
 * personal path (AGT-F130) are each advanced from the chain.
 */
export function officerLandedHandler(d: PersonalPathDeps): (r: LandedOfficerSignature) => Promise<void> {
  return async (r) => {
    await advanceAwaitingHuman(d, r.txHash, r.authority);
    await advancePersonalPath(d, r);
  };
}
