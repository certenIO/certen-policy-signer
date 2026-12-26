/**
 * G-69: a human-only seat's request ends when ITS PAGE has voted -- as the chain states it.
 *
 * A human-only seat (`wallet.human_scopes`) records the engine's decision as `awaiting_human` and casts
 * nothing: its page holds no key. People sign through officer intake. The request is NOT over when one
 * person's signature lands (review #2): a page with an accept threshold of 2 needs two.
 *
 * WHAT ENDS IT (VR C11): only the vote of the page's own book on the principal's record (`getAuthoritySignatures`), which the network
 * writes when the page reaches a threshold. An accept ends the request `signed`, a reject `rejected`. No count made here ends anything:
 * the signer of a vote chooses its timestamp, and a page can change between two votes, so a count can say "approved" when the network
 * does not. When the votes of the books cannot be read, nothing ends (`book_vote_unreadable`).
 *
 * WHAT IS COUNTED HERE is only for showing who has signed so far, and for asking an officer again. It reads the transaction's signature
 * set and the page from the chain, and counts DISTINCT seats of that page by vote:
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
 * Until the book has voted the request stays `awaiting_human` with every counted signature kept on it (`humanSignatures`), so the
 * partial signers are on the record. When the order of the votes or the page they were made for is not certain, or the count and the
 * network disagree, no signers are named and `lastError` says so (`votes_not_known`, `vote_not_on_chain`); a request that the network
 * has ended is still ended, with a receipt that names no signer.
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
import type { AuthorityVotes, ChainSignature, TxSignatures } from '../accumulate/client.js';
import type { HumanSignature, SigningRequest } from '../types.js';
import { finaliseHold } from '../store/pending-hold.js';

const norm = (u: string) => u.toLowerCase().replace(/\/+$/, '');
const bookOf = (page: string) => norm(page).replace(/\/\d+$/, '');

export interface HumanTallyDeps {
  store: Store;
  /** The chain's signature set for a transaction. Absent => nothing can be counted, nothing changes. */
  getTxSignatures?: (txHash: string, principal: string) => Promise<TxSignatures>;
  /** The votes of the books on the principal's record. Absent or failing => no request ends. */
  getAuthoritySignatures?: ReadVotes;
  /** The page as the chain has it (entries, thresholds). Absent or failing => nothing changes. */
  readPage?: (page: string) => Promise<PageState>;
  logger?: Logger;
  now?: () => number;
}

/** How deep a delegation chain is followed below the human page. Deeper paths never count (fail closed). */
export const MAX_DELEGATION_DEPTH = 5;

type CountedVote = 'approve' | 'reject';
type ReadPage = (page: string) => Promise<PageState>;
type ReadVotes = (txHash: string, account: string) => Promise<AuthorityVotes>;

type Vote = CountedVote | 'abstain';
const voteOf = (s: ChainSignature): Vote => s.vote ?? 'approve';

/** Where signature `s` was made and the pages it was sent on through, inner page first. Undefined when the record names no page. */
const pathOf = (s: ChainSignature): string[] | undefined => (s.signer ? [s.signer, ...[...s.delegators].reverse()].map(norm) : undefined);

/** One seat's vote in a page's active set, with the signature that stands for it and every signature that it rests on (several for a delegate book). */
interface Active { vote: Vote; sig: ChainSignature; from: ChainSignature[] }
/** The active signature sets of a page: one for each delegation route that its votes are for ('' = the page's own vote). */
type ActiveSets = Map<string, Map<string, Active>>;

export interface Tally {
  /** One record per seat: what the page decided on, or what is active on it now. */
  counted: HumanSignature[];
  /** The vote that the count comes to. It is not the page's vote: only the network says that (`pageStanding`). */
  cast?: Vote;
  /** Set when the record does not say which votes stand. Then nothing is counted: no names, no vote, no approvals. */
  unclear?: string;
  /** The approvals that stand: each is active on a page, or the vote of a page or a delegate book rests on it. */
  approvals: ChainSignature[];
  /** The signatures that `cast` rests on. */
  decisive: ChainSignature[];
}

/**
 * Why the order of these signatures, or the page they were made for, is not certain. The record keeps the order on one page (its history is a chain); between
 * pages there are only the timestamps, which the signers choose. A vote under another version of a page was judged by thresholds and entries not read here.
 */
function uncertain(sigs: ChainSignature[], states: Map<string, PageState | null>): string | undefined {
  for (const s of sigs) {
    const now = states.get(norm(s.signer!))?.version;
    if (s.signerVersion !== undefined && now !== undefined && s.signerVersion !== now) return `${s.signer} has changed since it was signed on (version ${s.signerVersion}, now ${now})`;
  }
  const last = new Map<string, number>();
  const at = new Map<number, string>();
  if (new Set(sigs.map((s) => norm(s.signer!))).size < 2) return undefined;
  for (const s of sigs) {
    const pg = norm(s.signer!);
    if (!s.timestamp) return `a signature on ${s.signer} has no timestamp`;
    if (s.timestamp < (last.get(pg) ?? 0)) return `the timestamps on ${s.signer} are out of order`;
    if ((at.get(s.timestamp) ?? pg) !== pg) return `signatures on ${s.signer} and ${at.get(s.timestamp)} have the same timestamp`;
    last.set(pg, s.timestamp);
    at.set(s.timestamp, pg);
  }
  return undefined;
}

/** The signatures in the order the network took them, as far as `uncertain` finds nothing: by the record on one page, by their timestamps between pages. */
function inOrder(sigs: ChainSignature[]): ChainSignature[] {
  if (new Set(sigs.map((s) => norm(s.signer ?? ''))).size < 2) return sigs;
  return sigs.map((s, i) => ({ s, i })).sort((a, b) => a.s.timestamp! - b.s.timestamp! || a.i - b.i).map((x) => x.s);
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
 *   - a page holds one active vote for a seat and route; a later one replaces it (sig_common.go addSignature);
 *   - when a page reaches a threshold its book has voted and its active sets are cleared (maybeSendAuthoritySignature). The book's own vote stands: a later one
 *     is refused, "has already voted" (sig_authority.go processDirect). Seen on Kermit, 80e3bb92: approve, then reject, on a page of one: the approve stood;
 *   - a delegate book's vote is a seat's vote on the next page, so a later vote of that book replaces it there (processDelegated).
 *
 * What cannot be followed does not count, and `unread` says why: a page that cannot be read, a path that is too deep or goes round. Where the record does not
 * say which votes stand, nothing is counted and `unclear` says why (`uncertain`). This is still only a reading: a wrong clock in good order, a vote by ANOTHER
 * page of the same book, and a delegate's vote given before its delegator's page changed are not seen here. So it never ends a request (`pageStanding`).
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

  for (const s of mine) await stateOf(norm(s.signer!));
  const unclear = uncertain(mine, states);
  if (unclear) return { counted: [], approvals: [], decisive: [], unclear };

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
      const sets: ActiveSets = active.get(at) ?? new Map();
      active.set(at, sets);
      const route = path.slice(i + 1).join(' ');
      const set = sets.get(route) ?? new Map<string, Active>();
      sets.set(route, set);
      set.set(seat, { vote, sig, from });
      const cast = decided(state, set);
      if (!cast) break;
      if (at === human && route === '') { end = { set, cast }; break; }
      for (const [pg, x] of active) if (bookOf(pg) === bookOf(at)) x.clear();
      // the book's vote goes on to the next page as one seat there, shown by the first signature that made it
      seat = `delegate:${bookOf(at)}`;
      const made = [...set.values()].filter((x) => x.vote === cast);
      sig = made[0]?.sig ?? s;
      from = made.flatMap((x) => x.from);
      vote = cast;
    }
  }

  const own = end?.set ?? active.get(human)?.get('') ?? new Map<string, Active>();
  if (end) active.delete(human);
  const votes = [...own.values(), ...[...active.values()].flatMap((x) => [...x.values()].flatMap((r) => [...r.values()]))];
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

/** The states of a request whose signers or whose vote cannot be told, as `lastError` names them. */
const VOTE_UNREADABLE = 'book_vote_unreadable';
const VOTES_NOT_KNOWN = 'votes_not_known';
const VOTE_NOT_ON_CHAIN = 'vote_not_on_chain';
const UNTOLD = [VOTE_UNREADABLE, VOTES_NOT_KNOWN, VOTE_NOT_ON_CHAIN];
const untold = (lastError: string | undefined): boolean => UNTOLD.some((p) => lastError?.startsWith(`${p}: `));

/**
 * The vote of `page`'s own book on the transaction, as the principal's record states it. A direct vote carries no delegators; one with delegators is a seat's
 * vote on another page. `origin` is the page that reached its threshold. `historical` says nothing here: after a decision the node marks every vote so.
 */
export async function bookVote(read: ReadVotes | undefined, txHash: string, principal: string, page: string): Promise<{ vote?: Vote; origin?: string } | { unreadable: string }> {
  if (!read) return { unreadable: 'this signer has no reader for the votes of the books' };
  const rec = await read(txHash, principal).catch((e: unknown): AuthorityVotes => ({ delivered: false, votes: [], unavailable: (e as Error).message }));
  if (rec.unavailable) return { unreadable: rec.unavailable };
  const own = rec.votes.filter((v) => v.delegators.length === 0 && norm(v.authority) === bookOf(page));
  if (own.length === 0) return {};
  // a book votes once on a transaction; a record that says otherwise is not judged
  if (new Set(own.map((v) => `${v.vote} ${norm(v.origin)}`)).size > 1) return { unreadable: `the record states more than one vote of ${bookOf(page)}` };
  return { vote: own[0]!.vote === 'accept' ? 'approve' : own[0]!.vote, origin: own[0]!.origin };
}

interface Standing {
  /** The vote the network has recorded for the page's book, reached on this page. The only thing that ends a request. */
  vote?: Vote;
  /** Who has signed, when that can be told. */
  counted?: HumanSignature[];
  /** The signatures that the vote rests on, when that can be told. */
  restsOn: ChainSignature[];
  /** Why the signers or the vote cannot be told. */
  why?: string;
}

/** What stands on `page`: the network's word for its vote, and the count for who signed, but only where the two agree. */
async function pageStanding(d: HumanTallyDeps, txHash: string, principal: string, page: string, sigs: TxSignatures, st: PageState, unread: string[]): Promise<Standing> {
  const t = await tallyPage(sigs, page, st, d.readPage, unread);
  const b = await bookVote(d.getAuthoritySignatures, txHash, principal, page);
  if ('unreadable' in b) return { restsOn: [], why: `${VOTE_UNREADABLE}: ${b.unreadable}`, ...(t.unclear || t.cast ? {} : { counted: t.counted }) };
  const vote = b.origin && norm(b.origin) === norm(page) ? b.vote : undefined;
  if (t.unclear) return { restsOn: [], why: `${VOTES_NOT_KNOWN}: ${t.unclear}`, ...(vote ? { vote } : {}) };
  if (vote && t.cast !== vote) return { vote, restsOn: [], why: `${VOTES_NOT_KNOWN}: the network records the vote ${vote} of ${bookOf(page)}, which the signatures read here do not add up to` };
  if (t.cast && !vote) return { restsOn: [], why: `${VOTE_NOT_ON_CHAIN}: the signatures add up to ${t.cast}, and the network records ${b.origin ? `the vote of ${b.origin} instead` : `no vote of ${bookOf(page)}`}` };
  return { counted: t.counted, restsOn: t.decisive, ...(vote ? { vote } : {}) };
}

/** What an open request keeps of a page that has not voted: who signed, or why that cannot be told. Undefined when it says so already. */
function openPatch(req: SigningRequest, s: Standing): Partial<SigningRequest> | undefined {
  const lastError = s.why ?? (untold(req.lastError) ? undefined : req.lastError);
  if (JSON.stringify(s.counted ?? []) === JSON.stringify(req.humanSignatures ?? []) && lastError === req.lastError) return undefined;
  return { humanSignatures: s.counted, lastError };
}

/**
 * Read the chain and advance the `awaiting_human` request for (`txHash`, `page`): record the signatures that
 * count, and end it when the network records the vote of the page's book. Returns the (possibly unchanged) request, or undefined.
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
  const standing = await pageStanding(d, txHash, req.account || page, page, sigs, st, unread);
  const { counted, vote } = standing;
  if (unread.length) d.logger?.warn({ tx: txHash, page, unread }, 'human-only seat: some delegate seats could not be counted from the chain; they do not count');
  const cast = vote === 'abstain' ? undefined : vote;

  if (!cast) {
    const patch = openPatch(req, standing);
    if (!patch) return req;
    d.logger?.info({ tx: txHash, page, signatures: counted?.length, accept: st.threshold, reject: st.rejectThreshold || st.threshold, why: standing.why }, 'human-only seat: signatures read; the network records no vote of this page yet');
    return d.store.update(key, patch);
  }

  const receipt = await d.store.getReceipt(key);
  const owed = (receipt?.policyEvidence?.awaitingHumanSignature as { vote?: unknown } | undefined)?.vote;
  const override: { owed: 'approve' | 'reject'; cast: 'approve' | 'reject' } | undefined =
    (owed === 'approve' || owed === 'reject') && owed !== cast ? { owed, cast } : undefined;
  const first = counted?.find((s) => s.vote === cast);
  await d.store.saveReceipt({
    ...(receipt ?? { txHash, recordId: key }),
    vote: cast,
    submittedAt: (d.now ?? Date.now)(),
    ...(first ? { signedBy: { page, signatureType: first.type, publicKeyHash: first.publicKeyHash, delegators: first.delegators } } : {}),
    ...(counted ? { humanSignatures: counted } : { policyEvidence: { ...(receipt?.policyEvidence ?? {}), humanSignaturesNotKnown: standing.why } }),
    ...(override ? { humanOverride: override } : {}),
  });
  if (override) {
    d.logger?.warn({ tx: txHash, page, owed: override.owed, cast: override.cast }, 'human-only seat: the people signed the OPPOSITE of the vote the policy decision owed; recorded as an override');
  } else {
    d.logger?.info({ tx: txHash, page, cast, signatures: counted?.length, why: standing.why }, 'human-only seat: the network records the vote of this page; request ended');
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
 * The intake submissions that can have put chain signature `s` on the transaction. One key can give the same vote twice, so its timestamp decides; only where
 * one of the two has none (a submission of an older signer, or a record that states none) are there several candidates.
 */
export const submissionsOf = (s: ChainSignature, subs: IntakeSubmission[]): IntakeSubmission[] => {
  const same = subs.filter((x) => sameVote(x, s));
  const exact = same.filter((x) => x.timestamp !== undefined && x.timestamp === s.timestamp);
  return exact.length ? exact : same.filter((x) => x.timestamp === undefined || s.timestamp === undefined);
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
  if (restsOn.length === 0 || relevant.some((s) => submissionsOf(s, subs).length !== 1)) return undefined;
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
 * satisfied by any one of its pages reaching its threshold), the chain is read and judged exactly as in
 * `advanceAwaitingHuman`: the vote of the authority's book on the principal's record ends the request, no count does.
 *
 *   - no vote there: the counted signatures are kept on the request (`humanSignatures`); it stays open, because
 *     partial signatures are not a decision;
 *   - it accepted: the request ends `signed`; it rejected: it ends `rejected`. The receipt states the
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

/**
 * The same for the poll that finds the transaction final before the landing's own reading saw the vote (or after a restart, which ends that reading). The
 * caller holds the request's lock. `read`: the row, ended when the people's page voted; `none`: no vote of this seat's people is on the record; `unreadable`:
 * the chain could not be read, so nothing is known and nothing may be recorded.
 *
 * The network names the page that gave the vote of the seat's book. It is the people's when this intake sent a signature for it, or when the configuration
 * names it as a page of people (`peoplesPages`) and it is not the seat's own page. Any other page can hold the key of another machine: `none`.
 */
export async function endByPeoplesVote(d: PersonalPathDeps, peoplesPages: readonly string[], req: SigningRequest, key: string, txHash: string, principal: string): Promise<{ read: SigningRequest } | { none: true } | { unreadable: string }> {
  const b = await bookVote(d.getAuthoritySignatures, txHash, principal, req.signerUrl);
  if ('unreadable' in b) return { unreadable: b.unreadable };
  if (!b.origin || !b.vote || b.vote === 'abstain') return { none: true };
  const submissions = await sentByIntake(d.store, txHash);
  const [origin, own] = [norm(b.origin), norm(req.signerUrl)];
  const sentHere = submissions.some((s) => norm(s.delegators.at(-1) ?? s.page) === origin);
  if (!sentHere && (origin === own || !peoplesPages.some((p) => norm(p) === origin))) return { none: true };
  if (!d.getTxSignatures || !d.readPage) return { unreadable: 'no chain or page reader is configured' };
  const row = await advanceOne(d, { txHash, authority: b.origin, submissions }, key);
  return row && !UNDECIDED.includes(row.status) ? { read: row } : { unreadable: row && untold(row.lastError) ? row.lastError! : 'the signatures or the page could not be read' };
}

/** The signatures that this signer's intake sent on a transaction, from its persisted state. */
export async function sentByIntake(store: Store, txHash: string): Promise<IntakeSubmission[]> {
  return ((await store.listIntakeRecords('submission')) as unknown as IntakeSubmission[]).filter((s) => s.txHash === txHash);
}

async function advanceOne(d: PersonalPathDeps, r: Pick<LandedOfficerSignature, 'txHash' | 'authority' | 'submissions'>, key: string): Promise<SigningRequest | undefined> {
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
  const standing = await pageStanding({ ...d, readPage }, r.txHash, req.account || r.authority, r.authority, sigs, st, unread);
  const { counted, vote } = standing;
  if (unread.length) d.logger?.warn({ tx: r.txHash, authority: r.authority, unread }, 'personal path: some delegate seats could not be counted from the chain; they do not count');
  const cast = vote === 'abstain' ? undefined : vote;

  if (!cast) {
    const patch = openPatch(req, standing);
    if (!patch) return req;
    d.logger?.info({ tx: r.txHash, authority: r.authority, signatures: counted?.length, accept: st.threshold, reject: st.rejectThreshold || st.threshold, why: standing.why }, 'personal path: signatures read; the network records no vote of the authority yet');
    return d.store.update(key, patch);
  }

  const receipt = await d.store.getReceipt(key);
  const marker = (receipt?.policyEvidence?.awaitingHumanSignature as { vote?: unknown } | undefined)?.vote;
  const owed: CountedVote | undefined = marker === 'approve' || marker === 'reject'
    ? marker
    : receipt?.decision === 'approve' ? 'approve' : receipt?.decision === 'deny' ? 'reject' : undefined;
  const override = owed && owed !== cast ? { owed, cast } : undefined;
  const first = counted?.find((s) => s.vote === cast);
  // The page a decisive signature's key sits on (the signature's own signer), so `signedBy` can be compared with a page entry.
  const firstSig = first && sigs.signatures.find((s) => s.publicKeyHash.toLowerCase() === first.publicKeyHash && voteOf(s) === first.vote && sameSet(s.delegators, first.delegators));
  const completing = completingSubmission(sigs, r.authority, cast, standing.restsOn, r.submissions);
  if (!completing) {
    d.logger?.warn({ tx: r.txHash, authority: r.authority, cast }, 'personal path: the authority has voted, but not every signature that made its vote is known to be one that this intake submitted; the receipt records no relay time');
  }
  const t = (d.now ?? Date.now)();
  await d.store.saveReceipt({
    ...(receipt ?? { txHash: r.txHash, ...(req.workKey ? { workKey: req.workKey } : {}) }),
    ...(req.operationId && !receipt?.operationId ? { operationId: req.operationId } : {}),
    vote: cast,
    ...(completing ? { submittedAt: completing.submittedAt } : {}),
    ...(first ? { signedBy: { page: firstSig?.signer ?? r.authority, signatureType: first.type, publicKeyHash: first.publicKeyHash, delegators: first.delegators } } : {}),
    ...(counted ? { humanSignatures: counted } : {}),
    policyEvidence: {
      ...(receipt?.policyEvidence ?? {}),
      ...(counted ? {} : { humanSignaturesNotKnown: standing.why }),
      personalSignature: { page: r.authority, vote: cast, relayedBy: completing ? 'this-signer' : 'not-determined', ...(completing ? { completingKeyHash: completing.keyHash } : {}) },
    },
    ...(override ? { humanOverride: override } : {}),
  });
  if (override) {
    d.logger?.warn({ tx: r.txHash, authority: r.authority, owed: override.owed, cast: override.cast }, 'personal path: the people signed the OPPOSITE of the vote owed; recorded as an override');
  } else {
    d.logger?.info({ tx: r.txHash, authority: r.authority, cast, signatures: counted?.length, submittedAt: completing?.submittedAt }, "personal path: the network records the vote of the people's authority; the seat's request ended with their act (no machine vote)");
  }
  return d.store.update(key, {
    status: cast === 'approve' ? 'signed' : 'rejected',
    humanSignatures: counted,
    ...finaliseHold(req, `personal:${cast}`, t),
    ...(override ? { humanOverride: override, lastError: `human_override: owed ${override.owed}, cast ${override.cast}` } : { lastError: undefined }),
  });
}

/** How long, and how often, the vote of the people's book is looked for after their signature landed. */
const FOLLOW_FOR_MS = 10 * 60_000;
const followStep = (tries: number) => (tries < 15 ? 1_000 : 5_000);

/**
 * The officer intake's `onLanded` hook, for the intake-only process AND the full signer (both build their intake with
 * `buildOfficerIntake`): a human-only seat's `awaiting_human` request (G-69) and a keyed seat's request held on the
 * personal path (AGT-F130) are each advanced from the chain.
 *
 * The network writes the vote of a book a little after the signature that completed it. A human-only seat is polled, so its next poll sees the vote. A keyed
 * seat's request is read again from here for a while; the officer's answer does not wait for it. When the transaction is final first, or this process is
 * restarted, the poll ends the request by the same vote (`endByPeoplesVote`).
 */
export function officerLandedHandler(d: PersonalPathDeps, follow: { forMs?: number; step?: (tries: number) => number } = {}): (r: LandedOfficerSignature) => Promise<void> {
  const waits = (rows: SigningRequest[]) => rows.some((q) => UNDECIDED.includes(q.status) && untold(q.lastError));
  const again = async (r: LandedOfficerSignature) => {
    const until = Date.now() + (follow.forMs ?? FOLLOW_FOR_MS);
    for (let tries = 0; Date.now() < until; tries++) {
      await new Promise((res) => { setTimeout(res, (follow.step ?? followStep)(tries)).unref(); });
      if (!waits(await advancePersonalPath(d, r))) return;
    }
    d.logger?.error({ tx: r.txHash, authority: r.authority }, "personal path: the network recorded no vote of the people's authority while it was looked for; the request stays open");
  };
  return async (r) => {
    await advanceAwaitingHuman(d, r.txHash, r.authority);
    if (waits(await advancePersonalPath(d, r))) {
      void again(r).catch((e: unknown) => d.logger?.error({ tx: r.txHash, authority: r.authority, err: (e as Error).message }, "personal path: looking for the vote of the people's authority failed; the request stays open"));
    }
  };
}
