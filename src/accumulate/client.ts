/** Accumulate client interface + an in-memory mock for tests. */
import { ExtractedHeader, extractTxHeader } from './header.js';
import { txReadState } from './tx-status.js';

export interface PendingTxResult {
  found: boolean;
  /**
   * We could not ASK — the node was unreachable, timed out, or answered with something that is not a
   * definitive "no such record". Deliberately distinct from `found: false`, which is the chain telling
   * us the transaction is gone. Collapsing the two marks a live pending tx `expired`, and `expired` is
   * terminal, so a single flaky query would retire a transaction the signer still owes a vote on.
   */
  unavailable?: boolean;
  rawTransaction?: unknown;
  body?: { type: string; [k: string]: unknown };
  principal?: string;
  /**
   * The transaction header as recorded (`message.transaction.header`), read by `extractTxHeader`.
   * Optional so a client that predates it stays valid; the resolver derives it from `rawTransaction`
   * when a client does not supply it.
   */
  header?: ExtractedHeader;
  executed?: boolean;
  expired?: boolean;
  /** The network recorded the transaction as FAILED (a final, non-success status). */
  failed?: boolean;
  /** DAX-F213: the status as the network reported it (`pending`, `delivered`, `rejected`, …), when it said. */
  status?: string;
  /** VR C11: the node reported a status that is not in Accumulate's status list (src/accumulate/tx-status.ts). Not final; never voted on. */
  statusUnknown?: string;
}

/**
 * DAX-F213: one `signatureRequest` recorded on a book's signature chain. Accumulate records the request on the AUTHORITY it asks
 * (accumulate v1.4.x internal/core/execute/v2/block/msg_signature_request.go:136-142, `RecordHistory` ->
 * internal/database/signatures.go:87-99, which appends to the account's `signature` chain), whatever the transaction's state and also
 * under Baikonur where no Pending() entry is written for a non-principal authority (:88-94). The chain is append-only, so the entry is
 * still there after the transaction is final: this is the complete record of every transaction the book was asked to sign.
 */
export interface SignatureRequestEntry {
  /** The entry's index on the book's signature chain. */
  index: number;
  txHash: string;
  /** The transaction's principal (`acc://<hash>@<principal>`), where it is read. */
  principal: string;
}

export interface SignerInfo {
  version: number;
  lastUsedOn: number; // micros
  creditBalance?: number;
}

export interface SubmitResult {
  ok: boolean;
  /**
   * The submit FAILED TO GET AN ANSWER (timeout, dropped connection, a proxy's 5xx) rather than being refused
   * by the node. Whether the network accepted the envelope is unknown, so a caller must read the chain
   * (submit-outcome.ts) before it calls this a refusal -- and must never record it as one.
   */
  uncertain?: boolean;
  code?: 'badSignerVersion' | 'insufficientCredits' | 'alreadySigned' | 'expired' | 'error';
  error?: string;
  result?: unknown;
}

/**
 * One signature the chain records against a transaction. Runbook F Phase F4, T32.
 *
 * FACTS, AND NO VERDICT — every field is something the network said. Nothing here is an opinion about
 * whose signature it is; see `TxSignatures` for why that matters.
 */
export interface ChainSignature {
  /** `ed25519`, `ecdsaSha256`, `rsaSha256` … as the protocol names it. */
  type: string;
  /**
   * `sha256(publicKey)` — the same value a key page holds as its entry, so the two can be compared.
   *
   * Computed HERE, in the signer, because this is the component allowed to know how a key page entry
   * is derived. The approval console must never compute one: `scripts/check-no-chain-code.mjs` refuses
   * a `sha256` in its authority module precisely because hashing a key to compare it with a page is a
   * two-line change nobody would think of as adopting chain code, and it is.
   */
  publicKeyHash: string;
  /**
   * The authorities a delegated signature passed through, OUTERMOST FIRST, the order a reader meets them
   * unwrapping the wire form. Empty when direct.
   *
   * Kept in this order because the admin tx view and the console (`GET /v1/admin/tx-signatures`) already
   * read it this way. Anything that SIGNS must use `hops` instead: `buildPreimage` wraps its first
   * element innermost, so feeding it this list nests a two-hop signature backwards, and the network
   * refuses it ("not a delegate of", `block/sig_authority.go:159`) or counts it toward nothing.
   */
  delegators: string[];
  /**
   * The same path in HOP ORDER: first hop (the innermost wrapper, the page the key's own page delegates
   * to) first. This is the network's order — `Delegator` after `unwrapDelegated` reverses the nesting
   * (accumulate-core `block/sig_user.go:158-184`) — and the order `buildPreimage` takes. Always
   * `delegators` reversed; a one-element path reads the same in both, which is why single-hop never
   * showed the difference.
   */
  hops: string[];
  /** The key page the signature was made on, when the record names one. */
  signer?: string;
  /** The vote the signature casts, as the record says (absent there = accept = `approve`). */
  vote?: 'approve' | 'reject' | 'abstain';
  /** The timestamp and the page version the signature was made with. Every signature of a key has a later timestamp than the one before. */
  timestamp?: number;
  signerVersion?: number;
}

/**
 * What the chain says about a transaction, and who signed it.
 *
 * ── WHAT THIS ESTABLISHES, AND WHAT IT CANNOT ────────────────────────────────────────────────────
 *
 * It can say: this transaction is delivered or still pending, N signatures satisfied it, and each was
 * of this algorithm, made by the key with this hash, through these delegators.
 *
 * It CANNOT say whose key that was. A key page entry is `sha256(publicKey)` for every key type alike,
 * so nothing on the chain distinguishes an employee's certificate from a piece of software. Binding a
 * key hash to a person is a claim the ROSTER makes — two people proposed it and agreed it — and a
 * reader has to be told which half is which. The signer reports the chain half and stops there.
 *
 * That asymmetry is the whole of T32: the console could already say *the organisation signed in her
 * name*, because our own signer produced that signature and knew which of its keys it used. It could
 * not say *she signed*, because her certificate signs on chain and nothing read it back. This is the
 * reading. The attribution stays a declaration, and stays labelled as one.
 */
export interface TxSignatures {
  /** As the network reports it: `delivered`, `pending`, … Empty when it did not say. */
  status: string;
  /** True only when the network positively said so. Absent evidence is not evidence of absence. */
  delivered: boolean;
  signatures: ChainSignature[];
  /**
   * Set when the transaction could not be read at all.
   *
   * Distinct from an empty `signatures`, for the same reason `PendingTxResult.unavailable` is distinct
   * from `found: false`: a caller must never read "we could not ask" as "nobody signed".
   */
  unavailable?: string;
}

/**
 * One AUTHORITY signature recorded on a transaction at some account's partition. Wrapper runbook, change 2.
 *
 * When a key page reaches its threshold through a delegation, the network sends the page's BOOK onward
 * as an authority signature to `Delegator[0]`, the next page up (`block/sig_authority.go:151-200`). It is
 * recorded on that next page only AFTER the network checked that the book really is a delegate there
 * (`:157-160`, before `addSignature`). So unlike a key signature — recorded with whatever delegators it
 * claims, and only on its signer's own partition — one of these on a wrapper page is proof that a human's
 * book passed through that wrapper, read on the wrapper's partition.
 */
export interface AuthorityVote {
  /** The page whose threshold was met, e.g. Alice's `acc://p.acme/book/1`. */
  origin: string;
  /** That page's book, e.g. `acc://p.acme/book`. */
  authority: string;
  /** The path as recorded, HOP ORDER: `delegators[0]` is the page it was recorded on. */
  delegators: string[];
  /** `suggest` and unreadable votes are dropped by the reader, never reported as one of these. */
  vote: 'accept' | 'reject' | 'abstain';
  /**
   * The node marks a signature historical when it no longer counts (e.g. the page's version moved). A
   * historical vote neither justifies ours nor proves we already voted.
   */
  historical: boolean;
}

export interface AuthorityVotes {
  delivered: boolean;
  votes: AuthorityVote[];
  /** Set when the record could not be read. Never to be read as "nobody voted". */
  unavailable?: string;
}

export interface AccumulateClient {
  getPendingTx(txHash: string, signerUrl: string): Promise<PendingTxResult>;
  getSignerInfo(signerUrl: string): Promise<SignerInfo>;
  /** Phase 1/2 discovery: txs in the signer page's on-chain Pending() index (principal/delegated authorities). */
  listPendingForSigner(signerUrl: string): Promise<string[]>;
  /**
   * Any account's pending list (v3 `pending` query), keeping each transaction's principal — the part of
   * `acc://<hash>@<principal>` that says where the transaction can be read. Wrapper runbook, change 1:
   * discovery reads each wrapper BOOK's list, which is where a delegated vote waits.
   *
   * THROWS when the list cannot be read, unlike `listPendingForSigner`: a caller counting failures per
   * wrapper must be able to tell "nothing pending" from "could not ask".
   */
  listPendingForAccount(url: string): Promise<Array<{ txHash: string; principal: string }>>;
  /**
   * Phase 3 discovery: scan a key BOOK's signature chain for `signatureRequest` messages and
   * return the hashes of still-pending produced txs. Catches txs where this book is an ADDITIONAL
   * (transaction-header) authority — which under Baikonur are NOT written to any Pending() index.
   */
  listPendingViaSignatureChain(bookUrl: string): Promise<string[]>;
  /**
   * DAX-F213: the book's signature-request history read FORWARD from chain index `since`, every request whatever its transaction's state.
   * `next` is the index to resume from. With `since` undefined it reads no entries and answers only the head (`next` = the chain length),
   * which is where a book never read before starts. THROWS when the chain cannot be read, so a caller never moves its cursor past
   * entries it did not see. Optional: a client without it keeps the pending-only discovery.
   */
  listSignatureRequests?(bookUrl: string, since?: number): Promise<{ next: number; requests: SignatureRequestEntry[] }>;
  submit(envelope: unknown): Promise<SubmitResult>;
  /**
   * What the chain says about a transaction and the signatures on it. T32.
   *
   * Optional on the interface so a client that predates it — and the mock below, when a test does not
   * care — is still a valid `AccumulateClient`. A caller must handle its absence.
   */
  getTxSignatures?(txHash: string, principal: string): Promise<TxSignatures>;
  /**
   * The authority signatures on a transaction as recorded at `account`'s partition (`acc://<hash>@<account>`).
   * Wrapper mode reads this at each wrapper book. Optional for the same reason as `getTxSignatures`.
   */
  getAuthoritySignatures?(txHash: string, account: string): Promise<AuthorityVotes>;
}

/* ------------------------------------------------------------------ */
/* Mock client — deterministic, for unit/integration tests.            */
/* ------------------------------------------------------------------ */

export interface MockPending {
  /** VR C11: a status not in Accumulate's list, as the raw client reports it. */
  statusUnknown?: string;
  rawTransaction?: unknown;
  body: { type: string; [k: string]: unknown };
  principal: string;
  executed?: boolean;
  expired?: boolean;
  failed?: boolean;
  status?: string;
}

export class MockAccumulateClient implements AccumulateClient {
  pending = new Map<string, MockPending>();
  signer: SignerInfo = { version: 1, lastUsedOn: 0, creditBalance: 100 };
  submissions: unknown[] = [];
  /** queue of submit results; when empty defaults to ok. */
  submitQueue: SubmitResult[] = [];
  /** When true, getPendingTx reports that the node could not be queried (not that the tx is gone). */
  unavailable = false;

  addPending(txHash: string, p: MockPending) { this.pending.set(txHash, p); }

  async getPendingTx(txHash: string): Promise<PendingTxResult> {
    if (this.unavailable) return { found: false, unavailable: true };
    const p = this.pending.get(txHash);
    if (!p) return { found: false };
    const rawTransaction = p.rawTransaction ?? { header: { principal: p.principal }, body: p.body };
    return {
      found: true,
      rawTransaction,
      body: p.body,
      principal: p.principal,
      header: extractTxHeader(rawTransaction, p.principal),
      executed: p.executed,
      expired: p.expired,
      ...(p.failed ? { failed: true } : {}),
      ...(p.status ? { status: p.status } : {}),
      ...(p.statusUnknown !== undefined ? { statusUnknown: p.statusUnknown } : {}),
    };
  }
  async getSignerInfo(): Promise<SignerInfo> { return { ...this.signer }; }
  async listPendingForSigner(_signerUrl?: string): Promise<string[]> {
    return [...this.pending.entries()].filter(([, p]) => ['pending', 'status_unknown'].includes(txReadState({ found: true, ...p }))).map(([h]) => h);
  }
  /** Every live pending tx, with its principal: the mock does not model per-account lists. */
  async listPendingForAccount(_url?: string): Promise<Array<{ txHash: string; principal: string }>> {
    return [...this.pending.entries()].filter(([, p]) => ['pending', 'status_unknown'].includes(txReadState({ found: true, ...p }))).map(([txHash, p]) => ({ txHash, principal: p.principal }));
  }
  /** Mock has no signature chain; discovery is exercised via listPendingForSigner. */
  async listPendingViaSignatureChain(): Promise<string[]> { return []; }
  async submit(envelope: unknown): Promise<SubmitResult> {
    this.submissions.push(envelope);
    const next = this.submitQueue.shift();
    if (next) {
      // On a version bump, advance the mock signer so a retry succeeds.
      if (next.code === 'badSignerVersion') this.signer.version += 1;
      return next;
    }
    return { ok: true, result: { status: 'delivered' } };
  }
}
