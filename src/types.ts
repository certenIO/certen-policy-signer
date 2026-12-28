/** Shared domain types for the signing wallet. */
import type { HeaderOrder } from './binding/leg-order.js';

export type Vote = 'approve' | 'reject' | 'abstain';

export const VOTE_CODE: Record<Vote, number> = { approve: 0, reject: 1, abstain: 2 };

/** A pointer to a pending transaction that may need our signature. Advisory only. */
export interface PendingRef {
  txHash: string;      // hex, 64 chars
  signerUrl: string;   // acc://<org>.acme/book/1
  /**
   * The transaction's principal, when the discoverer knows it. Wrapper runbook, change 2.
   *
   * A pending txID is `acc://<hash>@<principal>`, and the transaction is read at that address. Without
   * it the resolver asks for `<hash>@<signerUrl>`, which in the wrapper model is Trust Stamp's page — an
   * account the transaction never touches, possibly on another partition.
   */
  principal?: string;
  /**
   * Wrapper mode only: the delegation path to sign through, HOP ORDER (first hop first). Set by the
   * orchestrator from `resolveWrapperPaths`, never by a trigger — a push or poll names a transaction,
   * and the path is always re-derived from the signatures on chain. `[]` is a direct vote on our page.
   */
  delegators?: string[];
  /**
   * Wrapper mode, a ROUTING HINT only: the wrapper book the transaction was found pending on. It says
   * where to read the votes, nothing more — every path is still derived from the authority signatures
   * recorded there, and a wrong hint simply finds none. Absent, every enrolled wrapper book is read.
   */
  wrapperBook?: string;
  /** Wrapper mode: what this work is. Set by the orchestrator only (see `AttachmentKind`). */
  kind?: AttachmentKind;
}

/**
 * What a wrapper-mode vote is for (wrapper runbook, change 6):
 *   wrapper_create  adding Trust Stamp as a delegate on a new wrapper page. We vote DIRECTLY on our page,
 *                   as a new owner of that page (`chain/update_key_page.go:65-73`): the delegate entry that
 *                   would let us vote through the wrapper does not exist until this executes.
 *   seat_attach     an org page adding the wrapper as a delegate. Through `[wrapper page]`.
 *   vote            an ordinary transaction an enrolled person approved through their wrapper.
 */
export type AttachmentKind = 'wrapper_create' | 'seat_attach' | 'vote';

/**
 * WHO A TRANSACTION IS ABOUT — the end user whose policy decision gates it.
 *
 * `subject` is not `initiator` and not `account`. The initiator is whoever asked for the transaction;
 * `account` is the on-chain principal it acts on; the subject is the person it is *about*. They coincide
 * when a user submits their own gated transaction and diverge whenever an organisation acts on a user's
 * behalf — which is the case this field exists for.
 *
 * ── IT IS AN ASSERTION, NOT A PROOF ───────────────────────────────────────────────────────────────
 *
 * The subject is an assertion by whoever wrote the intent, not a proof by the user it names. Nothing on
 * chain binds it: Accumulate verified only that the submitter could sign for the transaction's principal,
 * and the subject is not the principal. An engine that acts on `subject.adi` is therefore trusting the
 * intent producer to name the right person; a compromised producer can name any enrolled identity it
 * likes and ask the engine to re-authenticate the wrong human. The subject is an input to a decision,
 * never an authorization.
 *
 * The one field on a request that CANNOT be forged is `account`, the on-chain principal. So pin it:
 * accept a subject claim only when `account` is an account belonging to a customer you already have a
 * relationship with. That is one line of engine config and it is the difference between trusting anyone
 * who can reach your endpoint and trusting claims written under an account you agreed to trust.
 *
 * Absent means absent. Old intents, third-party producers and non-intent payloads carry no subject, and
 * the signer never invents one. An engine that REQUIRES a subject and does not get one must return
 * `{"decision":"deny"}` — throwing merely withholds, and leaves the transaction alive until it expires.
 */
export interface IntentSubject {
  /** The Accumulate ADI — `acc://alice.acme`. The identity, and what enrollment bound. Key on THIS. */
  adi: string;
  /**
   * A hint, never the identity. A book can live under an ADI without governing it, and an ADI can be
   * governed by several, so a stored book URL is one authority among N.
   *
   * What makes it stale is authority-set membership, not keys: `UpdateAccountAuth` can remove a book
   * from the set or disable it in place without any of its keys changing. Key rotation does the
   * reverse — `UpdateKeyPage`/`UpdateKey` change entries on a PAGE and leave the book URL untouched.
   * Read the ADI's authority set at verification time; that is the part that moves.
   */
  keyBook?: string;
  /** The producer's own opaque reference for this person, when it sent one. */
  id?: string;
  /** Who is making the claim — the identity that wrote the intent. */
  assertedBy?: string;
}

/** Human-readable + structured description of what the tx does, for the policy engine. */
export interface ActionSummary {
  action: string;                 // "Transfer 5,000 ACME" / "Contract call ping(bytes32)"
  chain?: string;
  target?: string;
  value?: string;                 // representative amount (leg 0) — display / back-compat
  values?: string[];              // ALL gate-relevant amounts (one per intent leg); all-or-nothing gate
  /**
   * Legs that move value but whose amount could NOT be read.
   *
   * `values` holds only amounts a decoder could actually parse, so a leg it could not price simply is not
   * in the list — and a gate that walks `values` would pass it without ever looking at it. Counting those
   * legs here is what lets both the local ceiling and your policy engine tell "every amount is under the
   * limit" apart from "every amount I could read is under the limit". Absent or 0 means all legs priced.
   */
  unpricedLegs?: number;
  /**
   * The decoded calldata. A CERTEN intent carries one `LegCall` per contract-call leg (Phase 6.1); a plain
   * data write may still state a free-text description, which is passed through as a string.
   */
  calldataDecoded?: string | LegCall[];
  /** Assets moved or referenced by legs whose target is pinned with an `asset` (Phase 6.1). */
  assets?: LegAsset[];
  /** True when any leg's call target equals the leg's `from` (a V7 account calling itself). */
  selfCall?: boolean;
  /** True only when every contract-call leg's (chainId, target) is pinned in `decoders.evm_abi`. */
  targetKnown?: boolean;
  /** WHO the transaction is about, when the payload named someone. See `IntentSubject`. */
  subject?: IntentSubject;
  /** WHAT AUTHORITY the call grants, when it grants one. See `IntentGrant`. */
  grant?: IntentGrant;
  raw?: Record<string, unknown>;  // fallback / extra fields
}

/**
 * One contract-call leg's calldata, decoded. Phase 6 seat contract §1.
 *
 * `abi` names the pinned ABI (e.g. `FDBUSD`); it is empty when the target is not pinned and the selector
 * was read generically (ERC-20) or not at all. `function` is empty when the calldata could not be decoded.
 * Integers are decimal strings; bytes32 and addresses are lowercase 0x hex.
 */
export interface LegCall {
  legIndex: number;
  chainId?: number;
  target: string;
  abi: string;
  function: string;
  signature: string;
  args: Record<string, string>;
}

/** An asset a decoded leg moves or references, from the pinned ABI entry's `asset`. */
export interface LegAsset {
  legIndex: number;
  chain: string;
  chainId?: number;
  token: string;
  symbol: string;
  decimals: number;
}

/** Typed operations of a governance body (`updateKeyPage` / `updateAccountAuth`). Phase 6.2. */
export interface GovernanceFact {
  kind: 'updateKeyPage' | 'updateAccountAuth';
  principal: string;
  operations: Array<{ type: string; [k: string]: unknown }>;
}

/**
 * DAX-F188: the answer to `POST /relay/governance/proposal/withdraw` { proposalId, by, note } (scope governance + x-governance-key).
 * 200 only when the officer-intake proposal is `withdrawn` (now, or `already` by an earlier withdrawal, whose who/when/why are
 * echoed unchanged). A proposal a signature was already sent for answers 409 `{ error: 'proposal already <status>', status }`
 * with status `submitting | submitted | landed`, and an unknown or expired one 404 `{ error: 'proposal not found or expired' }`.
 */
export interface ProposalWithdrawal {
  /** `proposal:<uuid>`, the ref the officer link names */
  proposalId: string;
  status: 'withdrawn';
  withdrawnBy: string;
  /** ISO 8601 */
  withdrawnAt: string;
  note: string;
  /** open prepares for the proposal dropped by this call (0 when `already`) */
  droppedPrepares: number;
  already: boolean;
}

/** DAX-F188: the proposal states a withdrawal refuses by name (a signature was sent: it may be, or is, on chain). */
export const PROPOSAL_WITHDRAW_REFUSED = ['submitting', 'submitted', 'landed'] as const;

/**
 * A firm's acceptance (decision 0028 / 0038 §4): a WriteData on `acc://…/acceptances` whose single data
 * element is exactly the canonical JSON `{"amount":N,"category":S,"firm":S,"instructionHash":64hex}`.
 */
export interface AcceptanceFact {
  instructionHash: string;
  category: string;
  amount: number;
  firm: string;
}

/**
 * What a call GRANTS, as opposed to what it moves.
 *
 * ── WHY THIS EXISTS, WHICH IS THE WHOLE POINT ────────────────────────────────────────────────────
 *
 * Every other number on this contract answers "how much moves". An ERC-20 `approve` moves **nothing**
 * and hands somebody standing authority to move a balance later, without asking again. So a gate
 * reading `values[]` sees `0`, and a policy rule meaning "small enough to approve automatically"
 * matches an UNLIMITED spending approval. That is not hypothetical: it was found in this product's own
 * demo data by an unbriefed reviewer in under four minutes.
 *
 * The risk of such a call is not in its amount, and nothing on the wire carried the fact that could
 * bound it.
 *
 * ── WHY FIELDS RATHER THAN THE DECODED TEXT ──────────────────────────────────────────────────────
 *
 * `calldataDecoded` already reads `approve(spender = 0x…, amount = …)`, and an engine could parse it.
 * It must not. That string is prose assembled for a human, and letting a gate read it would let
 * whoever submits a transaction choose the wording that governs them. A decision rests on fields a
 * decoder took out of the bytes, never on a label the payload supplied.
 */
export interface IntentGrant {
  /** Who may spend, as an address string. Absent when the call names nobody. */
  spender?: string;
  /**
   * The allowance in the token's BASE UNITS, as a decimal string — the same form as `values[]`.
   *
   * Deliberately unscaled: scaling needs the token's decimals, and a decoder that guessed them would
   * be inventing the number a control is measured against. An engine that cannot scale can still act
   * on the case that matters most, because an unlimited approval is `2^256 − 1` whatever the decimals.
   */
  allowance?: string;
  /**
   * What is being granted, when the payload named it.
   *
   * Both fields are PASSED THROUGH from the payload, never inferred. `decimals` is present only when
   * the intent stated it and stated it sanely, because a guessed precision is a wrong bound rather
   * than a missing one — an engine that cannot scale should refuse to match rather than assume, which
   * is what the approval console's `maxAllowance` does. The case that matters most needs neither
   * field: an unlimited approval is 2^256 − 1 at every precision.
   */
  asset?: { symbol?: string; decimals?: number };
}

/**
 * THE PENDING TRANSACTION'S OWN HEADER, as Accumulate recorded it. Runbook Phase 2 task 2.5 (F23).
 *
 * Read from the transaction record the node returns (`message.transaction.header`) for EVERY body type
 * — a CERTEN intent, a plain WriteData acceptance transaction (decision 0028), a token send — by the
 * resolver, not by any payload decoder. Nothing here comes from the payload a producer wrote.
 *
 * ── WHAT `authorities` IS, AND WHAT IT IS NOT ────────────────────────────────────────────────────
 *
 * `authorities` is exactly the list of additional authorities Accumulate will enforce on this
 * transaction, on top of the principal account's own authorities. The SUBMITTER composes it. So it
 * says who Accumulate will wait for, never who SHOULD have been listed: a submitter that leaves a
 * required party out produces a transaction that Accumulate completes without that party. A seat whose
 * rules require a party for a class of payment must therefore check this list and deny when the party
 * is missing (runbook decision A2). See `checkRequiredParties` in examples/policy-engine.mjs.
 *
 * ── TWO DIFFERENT EXPIRIES ───────────────────────────────────────────────────────────────────────
 *
 * `header.expiresAt` is the transaction's ON-CHAIN deadline (`header.expire.atTime`). After it no
 * signature can complete the transaction, and this signer refuses to sign it at all (decision 0031).
 * `PolicyRequest.expiresAt` is unrelated: it is how long one decision REQUEST is valid (policy TTL).
 */
export interface TransactionHeaderInfo {
  /** The account the transaction acts on (`header.principal`). Always present. */
  principal: string;
  /**
   * Additional authorities named in the header (`header.authorities`), exactly as recorded. Absent when
   * the header names none. The submitter composed this list — see above.
   */
  authorities?: string[];
  /** The on-chain deadline (`header.expire.atTime`) as ISO-8601 UTC. Absent when the header sets none. */
  expiresAt?: string;
  /** The header memo, when set. Submitter-written free text: display only, never a basis for a decision. */
  memo?: string;
  /**
   * The header metadata (`header.metadata`), when set: lowercase hex without 0x, as recorded. Submitter-written bytes; only the order they may
   * declare is read (VR C06-A8, see `order`). Absent when the header sets none.
   */
  metadata?: string;
  /** The order the metadata declares for the legs of a payment on several chains, in words. Absent when it declares none. */
  order?: HeaderOrder;
}

/** Fully resolved pending transaction, ready to sign. */
export interface ResolvedTx {
  txHash: string;
  account: string;                // principal
  signerUrl: string;
  signerVersion: number;
  bodyType: string;
  operationId?: string;
  summary: ActionSummary;
  /** Typed governance operations, when the body is `updateKeyPage` / `updateAccountAuth`. */
  governance?: GovernanceFact;
  /** The acceptance content, when the body is a canonical acceptance WriteData. */
  acceptance?: AcceptanceFact;
  /** The transaction header as recorded on chain. See `TransactionHeaderInfo`. */
  header: TransactionHeaderInfo;
  /**
   * Set when the header HAS an expiry that could not be read. Internal only (never sent to an engine):
   * a deadline this process cannot read is a deadline it cannot prove has not passed, so the
   * orchestrator refuses to sign rather than treat it as "no deadline".
   */
  headerExpiryUnreadable?: string;
  rawTransaction: unknown;        // opaque tx object to re-submit in the envelope
  lastUsedOn: number;             // micros, for timestamp derivation
  /** The store key this work runs under (internal). Absent means `txHash`. */
  workKey?: string;
  /** Wrapper mode: the delegation path this vote travels, hop order (internal; see `PendingRef`). */
  delegators?: string[];
}

/** Somebody a kernel intent calls or pays, or puts into the kernel, whom `decoders.evm_abi` does not pin on that chain. `leg` counts from 1. */
export interface UnknownTarget { address: string; chainId: string; leg: number; role: 'target' | 'payee' | 'verifier' }

/** The verifiers a kernel account has, and its epoch, which every change of them moves on. `chainId` in decimal digits; addresses `0x`, 40 lower-case hex digits; `epoch` `0x`, 64. */
export interface KernelNow { chainId: string; kernel: string; epoch: string; verifiers: string[] }

/** Request sent to the org's policy engine. */
export interface PolicyRequest {
  requestId: string;
  txHash: string;
  operationId?: string;
  /**
   * WHO this transaction is about, when the payload named someone. May be absent — see `IntentSubject`
   * for what it is worth and for what to do when it is not there.
   */
  subject?: IntentSubject;
  /**
   * WHICH KEY PAGE IS ASKING. Runbook F Phase F5.
   *
   * The page, not the book: a book is the authority and a page is the seat, and a wallet holding a
   * treasury seat and a risk seat holds two pages. Answering "the book" would merge exactly the two
   * questions this field exists to separate.
   *
   * Without it, one policy endpoint serving a multi-page signer cannot tell a treasury seat's question
   * from a risk seat's -- it sees two identical requests about one transaction and answers the same
   * thing twice. A deployment can work around that today by giving each scope its own `policy.url`,
   * which is a legitimate shape rather than a hack, and this is the tidy version.
   *
   * Optional on the wire so an engine that predates it is unaffected, and so a wallet that has not
   * been upgraded does not become unanswerable.
   */
  signerUrl?: string;
  account: string;
  chain?: string;
  actionSummary: string;
  target?: string;
  value?: string;                 // representative amount (leg 0)
  values?: string[];              // ALL leg amounts — policy engine gates all-or-nothing across these
  /** Value-moving legs whose amount could not be read; if > 0, `values` is INCOMPLETE. Deny unless you
   *  have another way to bound them — the signer's own ceiling refuses to sign in this case. */
  unpricedLegs?: number;
  /** Per contract-call leg for a CERTEN intent (`LegCall[]`); a stated string for a plain data write. */
  calldataDecoded?: string | LegCall[];
  /** Accumulate body type of the transaction (`writeData`, `updateKeyPage`, `updateAccountAuth`, …). */
  bodyType?: string;
  /**
   * Wrapper mode only (wrapper runbook, change 2): WHICH enrolled wrapper this vote is for, and the path
   * it travels in hop order (`path[0] === page`). One transaction can need Trust Stamp on several
   * wrappers at once — Alice's and Bob's — and each is its own request with its own answer, because each
   * stands for a different person's live check. Absent outside wrapper mode.
   */
  wrapper?: { page: string; path: string[] };
  /** Wrapper mode only: what this vote is for. See `AttachmentKind`. */
  attachmentKind?: AttachmentKind;
  /** `sha256:` + hex of the canonical JSON of this signer's effective config, secrets removed. */
  configVersion?: string;
  /** Assets moved or referenced by decoded legs. See `LegAsset`. */
  assets?: LegAsset[];
  /** True when any leg's target equals its `from` (the V7 calling itself). */
  selfCall?: boolean;
  /** True only when every contract-call leg's (chainId, target) is pinned. Of a kernel intent: every payee and every call target (src/binding/kernel-targets.ts). */
  targetKnown?: boolean;
  /** Of a kernel intent with `targetKnown: false`: the first of those that are not pinned, and how many there are. */
  unknownTargets?: { list: UnknownTarget[]; total: number };
  /** Typed operations for governance bodies. See `GovernanceFact`. */
  governance?: GovernanceFact;
  /** Present for a canonical acceptance WriteData. See `AcceptanceFact`. */
  acceptance?: AcceptanceFact;
  /**
   * WHAT AUTHORITY this call grants, when it grants one. See `IntentGrant`.
   *
   * Gate on this as well as on `values[]`, and understand why both are needed: `values[]` bounds what
   * MOVES, and an `approve` moves nothing while handing over the right to move a balance later. A rule
   * set that only bounds amounts will auto-approve an unlimited spending authority and read as though
   * it did something careful.
   *
   * Absent means the call grants nothing nameable — the ordinary case for a transfer. It does NOT mean
   * "grants nothing": a call this decoder could not read has no grant field either, which is why
   * `calldataDecoded` being present with no `grant` is worth a rule of its own.
   */
  grant?: IntentGrant;
  /**
   * The pending transaction's own header, read from Accumulate: principal, the additional authorities
   * Accumulate will enforce, the on-chain deadline, and the memo. See `TransactionHeaderInfo`.
   *
   * Optional on the wire so an engine or wallet that predates it is unaffected; this signer populates it
   * on every request it sends. An engine enforcing a required-party rule (A2) must treat an ABSENT
   * `header` as "cannot verify the parties" and deny, never as "no parties required".
   */
  header?: TransactionHeaderInfo;
  /**
   * What a human is shown for this item: ordered `[label, value]` pairs built from this signer's decoders
   * (Phase 7 contract §2). The transaction hash and the vote are NOT part of it.
   */
  display?: [string, string][];
  /** `tcl-summary/v1` hash of `display`, lowercase hex. A signing client refuses when its link carries a different one. */
  summaryHash?: string;
  /**
   * The exact request this signer will bind a decision to (DAX-4S): the ten members of the core's request hash plus `legCount`, and
   * `grantRef` when the intent names a Grant. Present when the scope REQUIRES binding and the transaction can be read as an intent
   * (a several-leg intent is present too, with `legCount` above 1, so the decision service refuses it by name); a decision service
   * with no chain access builds the same hash from it. The producer's declared ids are never in it: `validatorOperationId` is
   * recomputed from the four blobs of the pending transaction (DE-64).
   */
  binding?: PolicyBinding;
  /**
   * What actually executes (DAX-4S round 5, DAX7C-F1): the single call the leg runs, so a decision service can DECODE it instead of reading
   * the signer's prose (sign what you see). A SIBLING of `binding`, never a member of it (the Console's parser refuses unknown members of
   * `binding`). Present exactly when `binding` is present AND the intent has one leg that maps to the ten request members; omitted, never
   * `null`, otherwise. The signer AUTHENTICATES it before sending: the core's single-call commitment recomputed over it equals
   * `binding.executionCommitment`, else the intent is refused `presented_malformed` (execution_commitment_mismatch) and nothing is sent.
   */
  execution?: PolicyExecution;
  /**
   * The transaction itself (`writeData` and `writeDataTo` only), exactly as the node returned it for `txHash`: `{ header, body }`, nothing else. The signer has
   * hashed this very copy and got `txHash`; hash it again before you rely on it. It is what a kernel payment can be read from (VR C11 WP2). In no hash of
   * this contract (`summaryHash`, `binding`).
   */
  transaction?: { header: Record<string, unknown>; body: Record<string, unknown> };
  /**
   * Only with a change of the verifiers of a kernel account, and only when this signer's list of released verifiers names one for the next rules of Accumulate
   * on that chain: which verifiers the account has now, and in which epoch it is, as the kernel itself said at this signer's node (VR T-408). Not part of the
   * transaction, and in no hash. A change whose leg names another epoch is written for another state of the account: these are not the verifiers that it will meet.
   * Absent when no node of the chain is configured or it did not say.
   */
  kernelNow?: KernelNow;
  /** Present exactly when a `writeData` or `writeDataTo` goes without `transaction`, and says why. The signer approves no kernel intent sent this way. */
  transactionNotSent?: TransactionNotSent;
  /**
   * How long THIS DECISION REQUEST is valid (policy TTL, default 15 min) — NOT the tx's on-chain
   * deadline. The on-chain deadline is `header.expiresAt`.
   */
  expiresAt: string;              // ISO
}

/** Why a request has no `transaction`: it could not be shown to be the one `txHash` names (the names of src/binding/body-hash.ts), or it does not fit. */
export interface TransactionNotSent {
  reason: 'transaction_body_missing' | 'transaction_body_not_shown' | 'transaction_hash_unverifiable' | 'transaction_hash_mismatch' | 'transaction_body_not_canonical' | 'transaction_too_large';
  /** `transaction_too_large` only: the size of the transaction as JSON, and the limit, which is on the whole request */
  transactionBytes?: number;
  limitBytes?: number;
}

/**
 * The execution of ONE call, exactly as the core's decoder takes it (calldata.ts `DecodeExecution`): the members the single-call commitment
 * keccak(chainid, target, value, keccak(calldata)) is computed over, plus the calling account.
 */
export interface PolicyExecution {
  /** the same value as `binding.chainId` */
  chainId: number;
  /** the calling account, 0x + 40 lower-case hex (`binding.source`) */
  source: string;
  /** the called address, 0x + 40 lower-case hex (`binding.target` of the request hash) */
  target: string;
  /** the native value sent with the call, in wei, a decimal STRING */
  value: string;
  /** exactly the bytes the leg executes: `0x` and lower-case hex (`0x` alone for a native transfer) */
  calldata: string;
}

/** The request of DECISION.md section 2, as the signer binds it (see `PolicyRequest.binding`). */
export interface PolicyBinding {
  chainId: number;
  /**
   * holder.status: a token's setHolderStatus at a holder-registry token (beneficiary the holder, amount the status code; DAX-F176, DE-114).
   * token.mint: a token's mint(address,uint256,bytes32) at an issuance token (beneficiary the holder, amount the minted base units; the ledger reference is in
   * the execution's calldata, bound by the commitment; EWA-F132, DE-117).
   */
  kind: 'erc20.transfer' | 'erc20.approve' | 'native.transfer' | 'raw' | 'holder.status' | 'token.mint';
  source: string;
  target: string;
  beneficiary: string;
  /** `native` or a 0x + 40 hex token address */
  asset: string;
  /** decimal text */
  amount: string;
  executionCommitment: string;
  /** the validator's operation id, recomputed from the transaction's four blobs (never the intent_id UUID, never the blob-3 intent_hash) */
  validatorOperationId: string;
  txHash: string;
  /**
   * How many legs the intent has, derived from the transaction (DE-76) and ALWAYS sent. The request hash binds ONE action, so a decision
   * service refuses anything but 1 by name (`multi_leg_unsupported`) instead of the signer leaving the binding out.
   */
  legCount: number;
  /**
   * The producer's CLAIM of the Grant (blob 0 `grantRef` of the intent), sent only when the intent carries one. The Grant head is read
   * from Accumulate and compared with it; this is never trusted.
   */
  grantRef?: { grantId: string; version: number; grantHash: string };
  /**
   * An UPPER BOUND of the on-chain leaf expiry, Unix seconds (DE-87): the smaller of the leg's declared deadline (`deadline_timestamp`) and the floor of
   * the transaction header deadline plus the seat's settlement horizon (at least the validator's one hour, DE-88). The signer votes before the
   * validator commits, so it cannot read the leaf's real `notAfter`; the bound is never below it for a one-leg transaction, so a ledger that holds until
   * the bound errs towards a longer hold. OMITTED (never `null`) when neither deadline exists or the intent has several legs.
   */
  leafExpiry?: number;
}

/**
 * Decision returned by the policy engine.
 *
 * `pending` means "I have not decided yet" — the engine is waiting on something out-of-band (a human
 * approval, a step-up auth challenge, a review queue). The signer withholds: it signs NOTHING, leaves the
 * transaction pending on chain, and asks again on the next poll.
 *
 * It exists as its own value because the alternatives are both wrong. Answering `deny` to mean "not yet"
 * casts a real reject vote that kills a transaction the engine might have approved a minute later. Stalling
 * the HTTP response until a human answers ties up the request until it times out, and a timeout is
 * indistinguishable from an outage. `pending` says "ask me again" without spending a signature.
 *
 * An engine using `pending` MUST key its own state on `txHash`, which is stable across polls, and not on
 * `requestId`, which the signer regenerates every time — otherwise it re-opens a new challenge on each poll.
 */
export interface Decision {
  decision: 'approve' | 'deny' | 'pending';
  reason?: string;
  evidence?: Record<string, unknown>;
  assertion?: string;            // optional signed JWS
  /**
   * The certen.decision/v1 record (DECISION.md section 3), carried in the reply body beside `decision`, `reason` and `evidence`,
   * which keep their meaning so an older signer is unaffected. A scope that configures `binding` REQUIRES it: the signer checks it
   * against the transaction it is about to sign before any signature (src/binding/verify.ts). The shape is the core's
   * (`DecisionRecord`); it is carried untyped here because it is verified, not trusted.
   */
  record?: unknown;
}

/** Every status a request can hold. Exported as a value so the HTTP layer can validate a caller's filter
 *  against it rather than keeping a second copy that drifts. */
export const REQUEST_STATUSES = [
  'discovered',
  'awaiting_policy',
  // G-69: a human-only scope (no key on its page) has the engine's decision, and the signature it needs
  // must come from a person through officer intake. Not terminal: it ends when that signature lands, or
  // when the transaction executes or expires.
  'awaiting_human',
  'approved',
  'denied',
  'signing',
  'signed',
  'rejected',
  'expired',
  // DAX-F213: the transaction was already final on chain before this seat's vote. The seat judged it (its decision is on the receipt,
  // with `voteNotSubmitted`); NO vote was submitted. Terminal.
  'final',
  'error',
] as const;

export type RequestStatus = (typeof REQUEST_STATUSES)[number];

export interface SigningRequest {
  /**
   * The store key: `txHash`, or `txHash:<16 hex>` for a vote on one delegation path (see `workKey` in
   * src/delegation/path.ts). Absent on records written before paths existed, which are keyed by txHash.
   */
  workKey?: string;
  txHash: string;
  /**
   * The record key, when it is not the tx hash: a human-only seat's `humanRecordId(txHash, page)` (review #1).
   * Absent for a keyed seat, whose record is keyed by the tx hash as it always was. A row has a `workKey` (a wrapper path) or a
   * `recordId` (a human-only seat), never both: the two modes cannot be configured together (config refuses it), and the store
   * files a row under `workKey ?? recordId ?? txHash` (`keyOf`).
   */
  recordId?: string;
  /** Wrapper mode: the path this vote travels, hop order, and the principal the tx was read at. */
  delegators?: string[];
  principal?: string;
  /** Wrapper mode: what the vote was for, and — for enrolment — whether the registry has caught up with the chain. */
  kind?: AttachmentKind;
  settled?: 'executed' | 'failed' | 'refused';
  settleAttempts?: number;
  operationId?: string;
  account?: string;
  signerUrl: string;
  signerVersion?: number;
  actionSummary?: string;
  policyRequestId?: string;
  status: RequestStatus;
  decision?: 'approve' | 'deny';
  /** DAX-F213: the engine's reason for `decision`, kept on the row so a decision whose vote never landed can still be recorded with it. */
  decisionReason?: string;
  assertionRef?: string;
  timestampMicros?: number;
  attempts: number;
  lastError?: string;
  createdAt: number;
  updatedAt: number;
  /**
   * G-64: WHY the seat is holding, while it is. Present only while the decision service's latest answer is
   * `pending`; cleared (and kept as `pendingFinal`) once the request is decided. See src/store/pending-hold.ts.
   */
  pending?: PendingHold;
  /** G-64: the last hold, as it stood when it ended, with when and how. History, never a current state. */
  pendingFinal?: FinalisedHold;
  /** G-69: the signatures from a human-only seat's page that the chain counts, one per seat (partial signers kept). */
  humanSignatures?: HumanSignature[];
  /** VR C11: each time the stored display was made again for the same transaction, oldest first. An approval given before is asked for again. */
  displayChanges?: DisplayChange[];
  /** G-69: the people ended the request with the OPPOSITE of the vote the policy decision owed. */
  humanOverride?: { owed: 'approve' | 'reject'; cast: 'approve' | 'reject' };
  /**
   * VR C11 T-10: reads whose transaction did not hash to this one, since the last read that did. Never a final state: the request stays open and
   * is read again no earlier than `nextReadAt` (ms), with a backoff that grows with `count`. Cleared by a read that hashes.
   */
  unprovenReads?: { count: number; rule: string; firstAt: number; lastAt: number; nextReadAt: number };
  /** VR C11 T-10: the request ended because the transaction is final, but its body did not hash to it, so it was not judged. */
  finalUnjudged?: { chainStatus: string; bodyHashed: false; rule: string; at: number };
}

/** VR C11: the stored display of a request was replaced by the one this version makes of the same transaction. */
export interface DisplayChange {
  /** ms since the epoch */
  at: number;
  /** the `summaryHash` before; null when the stored request had none */
  from: string | null;
  to: string;
  reason: string;
  /** the key hashes whose approvals the chain counted at that moment: each is asked for again */
  approvedBefore: string[];
}

/** One seat's signature on a human-only seat's page, as read from the chain. */
export interface HumanSignature {
  /** `key:<hash>` for a key entry, `delegate:<book>` for a delegate seat. */
  seat: string;
  publicKeyHash: string;
  type: string;
  delegators: string[];
  vote: 'approve' | 'reject' | 'abstain';
}

/** The version stamps a decision service returned with a hold (A6). Each only when it was returned. */
export interface HoldVersions {
  ruleSetVersion?: string;
  providerConfigVersion?: string;
  signerConfigVersion?: string;
}

/** One distinct hold reason (reason text + versions), with when it was first and last given and how often. */
export interface HoldReason {
  reason: string;
  versions: HoldVersions;
  firstSeenAt: string;   // ISO
  lastSeenAt: string;    // ISO
  count: number;
}

/** The current hold on a request: the latest reason and versions, and the distinct reasons before it. */
export interface PendingHold {
  /** The decision service's latest stated reason (policy text, sanitised and length-capped). */
  reason: string;
  versions: HoldVersions;
  /** When this hold began (the first `pending` answer since the request was last not held). ISO. */
  since: string;
  /** When the decision service last answered `pending`. ISO. */
  lastEvaluatedAt: string;
  /** How many `pending` answers this hold has had. */
  evaluations: number;
  /** Distinct reasons, oldest first, bounded (HOLD_HISTORY_MAX). The last entry is the current reason. */
  history: HoldReason[];
}

/** A hold that ended: `outcome` is the engine's decision (`approve` / `deny`) or why the request went away. */
export interface FinalisedHold extends PendingHold {
  endedAt: string;       // ISO
  outcome: string;
}

/** DAX-F213: why a decided seat submitted no vote (the receipt's `voteNotSubmitted`). */
export interface VoteNotSubmitted {
  reason: 'transaction_final';
  chainStatus: 'executed' | 'rejected' | 'failed' | 'expired';
  finalBy: string[];
  observedAt: number;
}

export interface Receipt {
  /** Stamped by the store on append: store-wide, contiguous from 1. A receipt is never replaced or removed (DAX-4S, DE-48). */
  seq?: number;
  /** Stamped by the store on append (ms since the epoch). */
  recordedAt?: number;
  /** EWA-F175: set only by `store-repair` on a row a pre-sequence binary wrote unsequenced: who wrote it and where it stood in the evidence copy */
  repairedFrom?: { unsequenced: true; filePosition: number; writer: string };
  txHash: string;
  /** The record key of the request this receipt belongs to, when it is not the tx hash (see SigningRequest). */
  recordId?: string;
  /** Matches the request's `workKey`. Two votes on one tx (two wrapper paths) are two receipts. */
  workKey?: string;
  operationId?: string;
  decision?: 'approve' | 'deny';
  /**
   * The subject's ADI at decision time. The receipts ARE the audit trail, and an auditor reading one a
   * year later is asking whose re-authentication approved this signature. Absent when the intent named
   * nobody.
   */
  subject?: string;
  vote?: Vote;
  /** The policy engine's stated reason. Persisted: the audit trail must say WHY, not just what. */
  reason?: string;
  /**
   * DAX-F213: the seat judged a transaction that was already final on chain (another authority rejected it, or it executed, failed or
   * expired) before this seat could vote. `decision` and `reason` are what the seat decided; NO vote was submitted (no `vote`, no
   * `signatureHash`). `finalBy`: the authorities (key-book URLs) whose reject votes are on the transaction, [] when executed/expired or not
   * determined. `observedAt`: ms since the epoch.
   */
  voteNotSubmitted?: VoteNotSubmitted;
  signatureHash?: string;        // hash of the submitted signature (audit; not the sig itself)
  submittedAt?: number;
  accumulateResult?: string;
  policyEvidence?: Record<string, unknown>;
  /** The signer-config version the decision was taken under (`sha256:…`). Decision A6. */
  configVersion?: string;
  /** G-69: the counted signatures of a human-only seat's page, when it ended. */
  humanSignatures?: HumanSignature[];
  /** G-69: the people signed the opposite of the vote owed (see SigningRequest.humanOverride). */
  humanOverride?: { owed: 'approve' | 'reject'; cast: 'approve' | 'reject' };
  /**
   * What a bound decision (certen.decision/v1) was, when the scope requires binding (DAX-4S): the hash of the record, the request
   * it was about, the nonce it spent, the Grant and the policy hash it carried (recorded whether or not the seat pins a policy; a
   * seat that pins none did not compare it), the seat and the approver identity. Absent on a legacy, unbound decision.
   */
  binding?: {
    decisionHash: string;
    requestHash: string;
    nonce: string;
    grantHash: string | null;
    policyHash: string;
    policyPinned: boolean;
    seat: string;
    approver: string;
  };
  /**
   * What actually satisfied the vote. Runbook F Phase F4.
   *
   * Which key page the signature was made on, with which algorithm, and the hash of the key -- the
   * three facts any honest answer to "did a PERSON approve this, or did the organisation approve it in
   * their name" rests on. For a delegated vote `page` is the INNER signer, whose key it was, and
   * `delegators` names the seats it satisfied.
   *
   * Facts and no verdict, deliberately. A classification computed at signing time would be this
   * process's opinion, frozen, and impossible to check against the chain afterwards; these can be
   * compared to the key page entry they claim to be. Absent on a vote that was never accepted, and on
   * every receipt written before this field existed.
   */
  signedBy?: {
    page: string;
    signatureType: string;
    publicKeyHash: string;
    delegators: string[];
    /**
     * Whose behalf the key was held on, when the deployment declared that it is somebody's.
     *
     * Present means THE ORGANISATION SIGNED IN A PERSON'S NAME. That is legitimate for rotating an
     * expired certificate and for retiring a leaver, and it is never legitimate on an approval -- so
     * it is the one thing on this record that is worth alarming on rather than merely displaying.
     *
     * Absent is the ordinary case and says nothing about a person either way. It does NOT mean a
     * person signed: nothing on a key page distinguishes a certificate from a software key, so no
     * record can establish that from the chain alone.
     */
    onBehalfOf?: string;
  };
}
