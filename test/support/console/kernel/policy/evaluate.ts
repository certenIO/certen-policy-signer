/**
 * The evaluator. Runbook B, Phase 1.
 *
 *   evaluate(ruleSet: RuleSet, req: PolicyRequest): Evaluation      // pure, no I/O
 *
 * PURE AND SYNCHRONOUS. No network, no clock, no database, no filesystem, no randomness. That is what
 * makes Simulate trivial in Phase 2 — replaying a stored `PolicyRequest` against a stored rule set
 * reproduces the decision exactly, because there is nothing else the decision could have depended on —
 * and it is what makes the conformance table in `test/policy-conformance.test.ts` mean anything.
 *
 * It is enforced rather than intended: `scripts/check-policy-purity.mjs` fails the build on any value
 * import into `src/policy/` outside a two-name allowlist, and on any use of the clock, randomness,
 * `process` or `fetch`. Run it with `npm run lint:policy-purity`; `test/policy-purity.test.ts` runs it
 * too, and proves it REJECTS by running it against a deliberately impure file. A pure evaluator that
 * quietly acquires a database call is the failure that makes Simulate wrong without making it error.
 *
 * ── The shape of the thing ────────────────────────────────────────────────────────────────────────
 *
 * Three steps, and each is somebody else's file:
 *
 *   1. FACTS   — turn a `PolicyRequest` into the handful of values a predicate can look at. This file.
 *   2. MATCH   — which rules' `when` hold. This file, and nothing here knows about ordering.
 *   3. WINNER  — which of those decides. `./precedence.ts`, which knows nothing about predicates.
 *
 * Keeping 2 and 3 apart is what let the precedence order be tested in Phase 0 before this file
 * existed, and it is what stops Simulate and the evaluator from growing two subtly different opinions
 * about which rule fired.
 *
 * ── `reason` is testimony ─────────────────────────────────────────────────────────────────────────
 *
 * The Shared Contract: `reason` moves verbatim, end to end, into the signer's receipt, and an auditor
 * reads it. So it is a sentence that says WHY, naming the actual amounts and the actual limit — not a
 * rule id. "Rule R2 (Large value needs two humans): amount 250000 is at or above the 10000 threshold."
 * and not "R2". Every reason also names the rule set that produced it, so a receipt is self-describing
 * even if the structured `evidence` beside it is ever lost.
 */
import type { AcceptanceFact, LegCall, PolicyRequest } from '../contract/signer-types.js';
import { parseAmount } from './amount.js';
import { HOLDER_STATUS_NAMES } from './context.js';
import type { AcceptanceEvidence, DeclaredInstruction, HolderStatusFact, PolicyContext, ProviderFact } from './context.js';
import { canonicalize } from './jcs.js';
import { isoToEpochMs } from './iso-time.js';
import { isUnpricedOverride, selectByPrecedence, type PrecedenceDecision, type PrecedenceOutcome, type RuleTraceEntry } from './precedence.js';
import { PREDICATE_NAMES, type ApprovalRequirement, type PredicateName, type Rule, type RuleSet } from './rule-set.js';
import { bindRegistrations, registrationCallsOf, type RegistrationCalls } from './registration.js';
import { bindIssuances, issuanceCallsOf, type IssuanceCalls } from './issuance.js';
import { bindTransactionDeclaration } from './transaction-declared.js';
import { asDecoded, BANK_PAYEE, bankPayee, kernelNeedsPerson, networkId, type KernelCallFact, type KernelFact, type KernelMove } from './kernel-fact.js';

/** Exactly the interface Runbook B Phase 1 specifies. Nothing added. */
export interface Evaluation {
  /** `pending` only from Phase 6's indeterminate stage (a fact the rule needs could not be established). */
  decision: PrecedenceDecision;
  /** A rule id, or `__default__` / `__unpriced__`. */
  ruleId: string;
  /** A human sentence. Becomes `Decision.reason`, and is persisted verbatim into the receipt. */
  reason: string;
  approvals?: { count: number; roles: string[]; excludeInitiator: boolean };
  /** Invariant 6. Runbook C cannot answer "under what rule" without it. */
  ruleSetVersion: string;
}

/**
 * Everything the evaluator worked out, for callers that need more than the decision.
 *
 * Phase 2's Simulate needs the trace — which rules were evaluated, which matched, which were shadowed
 * — and the per-predicate clauses that explain each. Rather than widening `Evaluation` beyond what the
 * runbook specifies, that detail is returned by `evaluateDetailed` and `evaluate` is the thin wrapper.
 */
export interface EvaluationDetail {
  evaluation: Evaluation;
  outcome: PrecedenceOutcome;
  trace: readonly RuleTraceEntry[];
  /** Per rule, in file order: why each predicate did or did not hold. */
  explanations: readonly RuleExplanation[];
  facts: Facts;
  /** VR C11 (review 3). The item of several that decided: `outcome`, `trace` and `explanations` are about it alone. */
  decidedBy?: string;
}

export interface RuleExplanation {
  ruleId: string;
  matched: boolean;
  /** Phase 6. No predicate was false and at least one was unknown (or a requiresParty is pending). */
  indeterminate: boolean;
  /** VR C11. Whether it fires cannot be told from a kernel payment, now or later, so people decide (see `cannotTell`); `indeterminate` is then true. */
  held?: boolean;
  /** VR C11 (review 3). It asks for people and matched because of a question that a kernel payment leaves open. Such a match does not end the search. */
  open?: boolean;
  predicates: readonly PredicateOutcome[];
}

export interface PredicateOutcome {
  predicate: PredicateName | 'requiresParty';
  matched: boolean;
  /** Phase 6. The fact this predicate reads could not be established; `matched` is then false. */
  unknown?: boolean;
  /** VR C11. Unknown for good, not for want of an answer that may still come: people decide. */
  held?: boolean;
  /** VR C11 (review 3). See `RuleExplanation.open`. */
  open?: boolean;
  /** A clause fit to drop into a sentence: "the network is ethereum-sepolia". */
  clause: string;
}

/* ══════════════════════════════════════════════════════════════════════════════════════════════════
 *  Step 1 — the facts
 * ══════════════════════════════════════════════════════════════════════════════════════════════════ */

/**
 * The legs of a transaction: every gate-relevant amount, in the order the signer sent them.
 *
 * `values` when it is present and non-empty; otherwise `[value]`; otherwise none. `value` is leg 0 and
 * exists for back-compatibility only — the Shared Contract is explicit that it is "not optional, value
 * is leg 0 for back-compat only", and gating on it alone silently under-gates a multi-leg intent. That
 * is the specific defect this whole design exists to prevent, and `test/policy-conformance.test.ts`
 * asserts it directly with a four-leg intent whose first leg is under the limit and whose fourth is
 * over it.
 */
export interface Legs {
  readonly amounts: readonly string[];
  /** Parsed values, same length and order as `amounts`. `null` where the amount could not be read. */
  readonly parsed: readonly (bigint | null)[];
  readonly source: 'values' | 'value' | 'none';
  /** True if ANY amount could not be read. An amount you cannot parse is not an amount under a limit. */
  readonly anyUnreadable: boolean;
  /**
   * G-67. How a clause names each amount, when it is not simply "leg n": the declared amount a Tier B
   * anchor leg authorizes (see `gateLegs`). Absent, or null at an index, means the amount is an on-chain
   * value and is named as before.
   */
  readonly labels?: readonly (string | null)[];
}

/**
 * An allowance at or above this is not a quantity. Runbook E, Phase E2.
 *
 * -- WHY THERE IS A THRESHOLD AT ALL RATHER THAN AN EQUALITY --------------------------------------
 *
 * The canonical infinite approval is 2^256 - 1, and it is not the only one on the wire: wallets send
 * 2^255 - 1 and 2^255 as well, and a contract can be approved for any absurd figure somebody typed.
 * An equality check against one idiom would leave the others being compared as though they were
 * amounts -- which is precisely the arithmetic-over-a-sentinel this predicate refuses to do.
 *
 * -- AND WHY 2^192 -------------------------------------------------------------------------------
 *
 * 2^192 is about 6.3 x 10^57. For an eighteen-decimal token that is 6.3 x 10^39 whole units -- some
 * twenty-eight orders of magnitude beyond the total supply of every ERC-20 in existence combined, and
 * beyond any supply a chain could represent without the same overflow this number is a symptom of. No
 * allowance anybody intends reaches it; every "unlimited" idiom is above it.
 *
 * The line is deliberately far from both edges. Nearer the top and 2^255 - 1 reads as a quantity;
 * nearer the bottom and a real allowance on a token with a very large supply could be called
 * unlimited, which would refuse a bound somebody legitimately wrote. Being wrong in the second
 * direction is safe -- it refuses rather than approves -- and being wrong in the first is not.
 */
export const UNLIMITED_AT_OR_ABOVE = 2n ** 192n;

/** The largest `decimals` an asset may claim. The same bound `assetsOf` applies on the screens. */
const MAX_GRANT_DECIMALS = 36;

/**
 * The field this runbook is asking the signer's decoder for. NOT in the shared contract.
 *
 * `src/contract/signer-types.ts` is synced from the signer and is not ours to edit -- invariant E-7 --
 * so the proposal is named here, where the code that would consume it lives, rather than cast away at
 * a call site. TypeScript still refuses every other unknown field, and a reader can see exactly which
 * one is a proposal. docs/TODO.md T18 is the ask.
 */
export interface GrantedCall {
  /** Who the allowance is granted TO. Shown to a person; never part of the comparison. */
  readonly spender?: string;
  /** How much, in base units, as a decimal string. `2^256 - 1` means unlimited. */
  readonly allowance?: string;
  /** What the allowance is IN. Without it the allowance cannot be scaled, and the predicate refuses. */
  readonly asset?: { readonly symbol?: string; readonly decimals?: number };
}

/**
 * What a contract call GRANTS, as four distinguishable states.
 *
 * Four, because collapsing any two of them loses something a decision turns on. "Nobody said what
 * this grants" and "somebody said a number and not what it is in" are different facts about the same
 * transaction, and only the second means a rule author's limit was written and could not be applied.
 * "Unlimited" is not a number and must never be one; "unreadable" is not a zero.
 */
export type Grant =
  /** No grant on the request. Every transaction the signer sends today. */
  | { readonly kind: 'none' }
  /** An allowance that is a quantity, with the asset it is in when the grant states one. */
  | {
      readonly kind: 'bounded';
      readonly allowance: bigint;
      /** Null when the grant states an allowance and not what it is in. The predicate then refuses. */
      readonly decimals: number | null;
      readonly symbol: string | null;
      readonly spender: string | null;
    }
  /** At or above `UNLIMITED_AT_OR_ABOVE`. The absence of a limit, not a large one. */
  | { readonly kind: 'unlimited'; readonly symbol: string | null; readonly spender: string | null }
  /** Present and not a base-unit integer. Not a zero, and not absent. */
  | { readonly kind: 'unreadable'; readonly raw: string; readonly spender: string | null };

/**
 * What a call grants, read defensively off the request. Absent by default.
 *
 * Until the decoder sends `grant`, every request produces `{ kind: 'none' }` and every rule set
 * behaves exactly as it does today -- which is what makes adding this predicate safe to ship before
 * the contract change lands.
 *
 * -- READ, NEVER INFERRED ------------------------------------------------------------------------
 *
 * Nothing here parses `calldataDecoded`. That string is prose a decoder wrote for a human and whoever
 * submits the transaction influences it; a predicate reading it would let a counterparty choose the
 * label that governs their own transaction. The same line `calldata` draws between presence and
 * meaning, drawn again one field over. See the note on the predicate in rule-set.ts.
 */
export function grantOf(req: unknown): Grant {
  if (typeof req !== 'object' || req === null) return { kind: 'none' };
  const raw = (req as { grant?: unknown }).grant;
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return { kind: 'none' };

  const g = raw as { spender?: unknown; allowance?: unknown; asset?: unknown };
  const spender = typeof g.spender === 'string' && g.spender.trim() !== '' ? g.spender.trim() : null;

  let symbol: string | null = null;
  let decimals: number | null = null;
  if (typeof g.asset === 'object' && g.asset !== null && !Array.isArray(g.asset)) {
    const a = g.asset as { symbol?: unknown; decimals?: unknown };
    if (typeof a.symbol === 'string' && a.symbol.trim() !== '') symbol = a.symbol.trim();
    if (
      typeof a.decimals === 'number' && Number.isInteger(a.decimals) &&
      a.decimals >= 0 && a.decimals <= MAX_GRANT_DECIMALS
    ) {
      decimals = a.decimals;
    }
  }

  // A grant naming no allowance grants nothing this language can bound. It is not the same fact as an
  // absent field, but it is the same answer to every question asked below, and a fifth state nobody
  // could act on differently would be a distinction with no decision attached.
  if (g.allowance === undefined || g.allowance === null) return { kind: 'none' };
  if (typeof g.allowance !== 'string') return { kind: 'unreadable', raw: String(g.allowance), spender };

  const value = parseAmount(g.allowance);
  if (value === null) return { kind: 'unreadable', raw: g.allowance, spender };
  if (value >= UNLIMITED_AT_OR_ABOVE) return { kind: 'unlimited', symbol, spender };
  return { kind: 'bounded', allowance: value, decimals, symbol, spender };
}

/**
 * A base-unit integer as whole units, for a sentence a person reads. No rounding, ever.
 *
 * Here rather than in `amount.ts` because that file's subject is the authored form of an amount --
 * one answer to "what is a valid amount" and one place that turns one into a number. This is the
 * inverse, and it exists for one reason: a clause saying "5 USDC" is one a risk officer can check,
 * and "5000000" is one they have to scale in their head against an asset the sentence has not named.
 *
 * Not in `src/web/amounts.ts` either, which already formats amounts for the screens -- the purity
 * lint forbids this directory importing from there, and rightly: a decision must depend on nothing
 * outside (RuleSet, PolicyRequest).
 */
function wholeUnits(value: bigint, decimals: number): string {
  if (decimals === 0) return value.toString();
  const scale = 10n ** BigInt(decimals);
  const whole = value / scale;
  const fraction = (value % scale).toString().padStart(decimals, '0').replace(/0+$/, '');
  return fraction === '' ? whole.toString() : `${whole}.${fraction}`;
}

/** Everything a predicate is allowed to look at. Deliberately small. */
export interface Facts {
  /** `PolicyRequest.chain`. The predicate is called `network`; the wire field is called `chain`. */
  readonly network: string | undefined;
  readonly target: string | undefined;
  readonly account: string;
  /**
   * ON THE WIRE (EWA-F129, docs/TODO.md T8 done): the signer sends `PolicyRequest.bodyType` -- certen-policy-signer src/orchestrator.ts (the PolicyRequest it builds: `bodyType: tx.bodyType`, Phase 6 seat contract section 1, since 66215fe 2026-09-14) -- and
   * its officer intake serves the body type a proposal BUILDS (updateKeyPage, or updateAccountAuth for an account-authority proposal).
   * Read here, never inferred; a request without it (an older signer) leaves this `undefined`, and a `bodyType` predicate then does not match.
   */
  readonly bodyType: string | undefined;
  readonly legs: Legs;
  /** `unpricedLegs` verbatim and untrusted; `isUnpricedOverride` decides what it means. */
  readonly unpricedLegs: unknown;
  /**
   * Whether the request carries calldata at all. NOT what the calldata says.
   *
   * A boolean derived from one question — is the field there and non-empty — so nothing here
   * depends on prose a counterparty can influence. See the note on the `calldata` predicate in
   * rule-set.ts for why the line between presence and meaning is load-bearing.
   */
  readonly hasCalldata: boolean;
  /**
   * What the call GRANTS, when the request says so. Runbook E Phase E2.
   *
   * `{ kind: 'none' }` for every request the signer sends today, which is why adding the predicate
   * that reads it changes no existing rule set's behaviour: a fact nothing states cannot move a
   * decision.
   */
  readonly grant: Grant;
  /* -- Phase 6 -- */
  /** Structured decoded legs, when the signer sent them. */
  readonly decodedLegs: readonly LegCall[];
  /** `chainId:target` (lowercase) per decoded leg; empty when there are none. */
  readonly legTargets: readonly string[];
  readonly selfCall: boolean | undefined;
  readonly targetKnown: boolean | undefined;
  /** VR C11: whom the signer does not know, of a kernel intent */
  readonly unknownTargets: PolicyRequest['unknownTargets'];
  /** `header.expiresAt`; undefined when the header is absent or names no deadline. */
  readonly headerExpiresAt: string | undefined;
  /** `header.authorities`; undefined when the request carries no header at all. */
  readonly headerAuthorities: readonly string[] | undefined;
  readonly acceptance: AcceptanceFact | undefined;
  /* -- Phase 9 (G-52) -- */
  /** The request's decoded `setHolderStatus` calls, or why it is not a pure set of them. Never from prose. */
  readonly registrationCalls: RegistrationCalls;
  /** EWA-3. The request's decoded `mint` calls, or why it is not a pure set of them. Never from prose. */
  readonly issuanceCalls: IssuanceCalls;
  /** EWA-3 (EWA-F103 a, EWA-F116). What `transactionDeclared` binds: the request's hash, principal, body type and typed operations. */
  readonly transaction: Pick<PolicyRequest, 'txHash' | 'account' | 'bodyType' | 'governance'>;
  /* -- Phase 11 (G-67) -- */
  /**
   * How the request's citing legs (Tier A paymentRefs, Tier B anchors) and acceptance bind to the
   * declarations in the context. Computed ONCE here so `declared`, `requiresParty` and the gated amounts
   * can never disagree about it. `unknown` when no context was supplied.
   */
  readonly declarationBinding: DeclarationBinding;
  /** The on-chain values exactly as `legsOf` reads them; `legs` adds each anchored instruction's declared amount. */
  readonly onChainLegs: Legs;
  /** VR C11. What the service read in the transaction itself; undefined when it did not look. */
  readonly kernel: KernelFact | undefined;
  /** VR C11 (review 3). The one item of a kernel payment these facts are about. Absent for every other transaction, and before the payment is taken apart. */
  readonly item?: KernelItem;
  /** VR C11 (review 4, F3): the answer one way of judging assumes, where the calls cannot be read (`assumptions`) */
  registrationDeclared?: boolean;
  issuanceDeclared?: boolean;
}

export function decodedLegsOf(req: PolicyRequest): LegCall[] {
  const raw = req.calldataDecoded;
  if (!Array.isArray(raw)) return [];
  return raw.filter(
    (l): l is LegCall =>
      // A leg without a chainId is kept: its `?:target` is on no allowlist, which is the strict reading.
      typeof l === 'object' && l !== null && typeof (l as LegCall).target === 'string',
  );
}

/** The arguments this evaluator or the payee facts read by name. */
const READ_ARGS: readonly string[] = ['to', 'amount', 'value', 'paymentRef', 'instructionHash'];

/**
 * The arguments of a leg that share a name which is read here. The signer sends inputs with one name as `name#position`, each with its value, and none of them
 * as `name`: so no rule takes one for the other. Nor may it take them for "names no payee", hence this.
 */
export function repeatedArgsOf(leg: LegCall): string[] {
  return Object.keys(leg.args && typeof leg.args === 'object' ? leg.args : {}).filter((k) => /#\d+$/.test(k) && READ_ARGS.includes(k.replace(/#\d+$/, '')));
}

/* ── Declaration binding (Phase 6, security review finding 1; Tier B, G-67) ───────────────────────── */

const PAYMENT_REF_RE = /^(?:0x)?([0-9a-fA-F]{64})$/;

/**
 * The pinned decode identity of a Tier B authorization anchor. G-67.
 *
 * Tier B (bank wire, released by the bank's hub) binds a payment instruction with ONE zero-value
 * contract-call leg from the payer's V7 account to `AuthorizationAnchor.anchor(bytes32 instructionHash)`.
 * Every seat signer pins that contract in its evm-abi decoder under this name, so a leg the signer decoded
 * against the pin arrives as `{ abi: 'AuthorizationAnchor', function: 'anchor', args: { instructionHash } }`.
 *
 * The citation is keyed on the pinned identity (abi + function), NEVER on the argument name: the abi name
 * is assigned by the signer from its pin table (chainId + address), so only a call to the pinned anchor
 * contract carries it, while any contract can name an argument `instructionHash`. The same reasoning the
 * registration predicate applies to `FDBUSD.setHolderStatus` (`./registration.ts`).
 */
export const AUTHORIZATION_ANCHOR_ABI = 'AuthorizationAnchor';
export const AUTHORIZATION_ANCHOR_FUNCTION = 'anchor';

/** Is this decoded leg a call to the pinned AuthorizationAnchor's `anchor(bytes32)`? */
export function isAnchorLeg(leg: LegCall): boolean {
  return leg.abi === AUTHORIZATION_ANCHOR_ABI && leg.function === AUTHORIZATION_ANCHOR_FUNCTION;
}

/**
 * Which settlement tier a declared instruction is, read off its payee and nothing else.
 *
 *   A     the payee is a V7 account (`payee.v7`, no bank account): paid on chain by FDBUSD
 *         `transferWithReference(to, amount, paymentRef = instructionHash)`.
 *   B     the payee is a bank account (`payee.bankAccountRef`, no V7 address): released by the bank's hub,
 *         bound on chain by an AuthorizationAnchor leg citing the instruction hash.
 *   null  neither or both. `validateInstruction` refuses both at the door; a stored row that is still
 *         ambiguous binds to nothing.
 */
export type InstructionTier = 'A' | 'B';

export function instructionTier(decl: DeclaredInstruction | undefined): InstructionTier | null {
  const p = decl?.instruction?.payee;
  if (typeof p !== 'object' || p === null) return null;
  const hasV7 = p.v7 !== undefined;
  const hasBank = p.bankAccountRef !== undefined;
  if (hasV7 && !hasBank) return typeof p.v7 === 'string' && p.v7 !== '' ? 'A' : null;
  if (hasBank && !hasV7) return typeof p.bankAccountRef === 'string' && p.bankAccountRef.trim() !== '' ? 'B' : null;
  return null;
}

/**
 * The instruction hash one decoded leg cites — `args.paymentRef` (Tier A) or, on a pinned anchor leg only,
 * `args.instructionHash` (Tier B) — as lowercase hex without 0x, or undefined. Used by the declaration
 * store to gather candidates; `bindDeclarations` decides whether the citation actually binds.
 */
export function citedHashOf(leg: LegCall): string | undefined {
  const args: Record<string, unknown> = leg.args && typeof leg.args === 'object' ? leg.args : {};
  const raw = isAnchorLeg(leg) ? args['instructionHash'] : args['paymentRef'];
  const m = typeof raw === 'string' ? PAYMENT_REF_RE.exec(raw) : null;
  return m ? m[1]!.toLowerCase() : undefined;
}

/**
 * What the binding needs to know about the request's on-chain values: `legsOf(req)` and `unpricedLegs`.
 * Read only when an anchor leg cites a declared Tier B instruction, which must be shown to move no value.
 */
export interface OnChainValues {
  readonly legs: Legs;
  readonly unpricedLegs: unknown;
}

/**
 * How the request's legs bind to the instruction declarations the service gathered.
 *
 *   unknown   declarations were not consulted (no context): every rule needing one is indeterminate.
 *   none      nothing declared to this seat is cited by the request.
 *   bound     every leg that cites a paymentRef pays exactly the payee and amount its declaration names,
 *             and every AuthorizationAnchor leg cites a declared Tier B instruction and moves no value.
 *   mismatch  `declaration_mismatch`: a leg cites a declared instruction but pays a different payee or
 *             amount, cites one twice, cites an undeclared ref beside a declared one, moves value with
 *             no paymentRef beside a declared leg, cites an instruction of the other tier, or the request
 *             moves value beside an anchor leg. `declared` is false and requiresParty denies.
 *
 * A declaration is a statement about ONE payment. Matching a request on "some paymentRef in it is
 * declared" let a leg cite a small declared equipment instruction while transferring a larger amount to a
 * different payee, skipping requiresParty and passing the auto-approve limit. So each leg is bound to its
 * own declaration here, in the pure evaluator, where no gathering path can forget to do it. Amounts are
 * compared as FDBUSD minor units (2 decimals): `args.amount` must equal `String(instruction.amount)`.
 *
 * Replay of the same paymentRef in a LATER transaction is not checked here and needs no replay table:
 * FDBUSD enforces single-use payment references on chain, so a second transfer citing a consumed
 * reference reverts. Two legs of ONE request citing the same ref are refused below, fail closed.
 *
 * ── TIER B (G-67) ─────────────────────────────────────────────────────────────────────────────────
 *
 * An anchor leg moves nothing on chain, so there is no payee or amount on the leg to compare. What binds
 * it, as strictly as a Tier A leg is bound, is:
 *   * the pinned decode identity (`isAnchorLeg`), never an argument name;
 *   * `args.instructionHash` is 32 bytes of hex and is the ONLY argument (the pinned decode of
 *     `anchor(bytes32)` has exactly one);
 *   * the declaration exists for THIS seat (the store reads it under row-level security) and is a Tier B
 *     instruction. A V7-payee instruction anchored instead of paid would let a Tier A payment skip its
 *     on-chain payee/amount binding, and a bank-account instruction cited by a paymentRef has no V7 payee a
 *     transfer could be bound to: both are `mismatch`;
 *   * the request moves no value beyond what bound Tier A legs account for: every amount in `values` that
 *     is not one bound transferWithReference leg's amount must be zero, and `unpricedLegs` must be absent.
 *     (This accounting applies to EVERY request with a bound leg, Tier A included: a stray native value
 *     beside a declared transfer is a mismatch too.)
 *     `values` is a flat list (a leg contributes 0, 1 or 2 entries), so it cannot be indexed by leg; read
 *     as a multiset it also catches a native-value leg with no calldata, which never appears in
 *     `calldataDecoded` at all and so could otherwise ride beside an anchor unnoticed;
 *   * cited at most once, with the same undeclared/unreferenced rules as Tier A.
 * What a Tier B payment PAYS is the declared amount, and `factsOf` puts it beside the on-chain values so
 * `maxValue`/`minValue` gate it on what it pays rather than on the anchor leg's zero.
 */
export type DeclarationBinding =
  | { status: 'unknown'; clause: string }
  | { status: 'none'; clause: string }
  | { status: 'bound'; declarations: DeclaredInstruction[]; clause: string }
  | { status: 'mismatch'; clause: string };

const normHash = (h: string): string => h.replace(/^0x/i, '').toLowerCase();

export function bindDeclarations(
  legs: readonly LegCall[],
  acceptanceInstructionHash: string | undefined,
  context: PolicyContext | undefined,
  values?: OnChainValues,
): DeclarationBinding {
  if (context === undefined || context.declaration === undefined) {
    return { status: 'unknown', clause: 'instruction declarations were not consulted' };
  }
  const pool = new Map<string, DeclaredInstruction>();
  for (const d of [...(context.declaration ? [context.declaration] : []), ...(context.declarations ?? [])]) {
    if (typeof d?.instructionHash === 'string') pool.set(normHash(d.instructionHash), d);
  }
  const none: DeclarationBinding = { status: 'none', clause: 'no instruction declared to this seat matches this transaction' };

  const bound: DeclaredInstruction[] = [];
  const problems: string[] = [];
  const undeclared: string[] = [];
  const unreferenced: string[] = [];
  const cited = new Set<string>();
  /** Tier A legs that bound, with the amount each transfers: the only value allowed beside an anchor. */
  const tierAAmounts: { where: string; amount: string }[] = [];
  let anchored = 0;
  legs.forEach((leg, i) => {
    const args: Record<string, unknown> = leg.args && typeof leg.args === 'object' ? leg.args : {};
    const where = `leg ${typeof leg.legIndex === 'number' ? leg.legIndex : i}`;

    if (isAnchorLeg(leg)) {
      // Tier B. Bound by the pinned identity, the declared tier and zero value; see the note on the type.
      const rawHash = args['instructionHash'];
      const m = typeof rawHash === 'string' ? PAYMENT_REF_RE.exec(rawHash) : null;
      if (!m) { problems.push(`${where} anchors an instructionHash that is not 32 bytes of hex`); return; }
      const extra = Object.keys(args).filter((k) => k !== 'instructionHash');
      if (extra.length > 0) { problems.push(`${where} anchors with unexpected arguments (${extra.join(', ')})`); return; }
      const hash = m[1]!.toLowerCase();
      const short = `${hash.slice(0, 12)}…`;
      const decl = pool.get(hash);
      if (!decl) { undeclared.push(`${where} anchors undeclared instruction ${short}`); return; }
      if (cited.has(hash)) { problems.push(`${where} cites instruction ${short} a second time`); return; }
      cited.add(hash);
      if (instructionTier(decl) !== 'B') {
        problems.push(`${where} anchors instruction ${short}, which is not a bank-account (Tier B) instruction`);
        return;
      }
      anchored += 1;
      bound.push(decl);
      return;
    }

    const repeated = repeatedArgsOf(leg);
    if (repeated.length > 0) { problems.push(`${where} has arguments that share a name (${repeated.join(', ')})`); return; }

    const rawRef = args['paymentRef'];
    if (rawRef === undefined) {
      if (args['amount'] !== undefined || args['value'] !== undefined) unreferenced.push(where);
      return;
    }
    const m = typeof rawRef === 'string' ? PAYMENT_REF_RE.exec(rawRef) : null;
    if (!m) { problems.push(`${where} carries a paymentRef that is not 32 bytes of hex`); return; }
    const ref = m[1]!.toLowerCase();
    const short = `${ref.slice(0, 12)}…`;
    const decl = pool.get(ref);
    if (!decl) { undeclared.push(`${where} cites undeclared instruction ${short}`); return; }
    if (cited.has(ref)) { problems.push(`${where} cites instruction ${short} a second time`); return; }
    cited.add(ref);
    if (instructionTier(decl) === 'B') {
      // A bank-account instruction has no V7 payee a transfer could be bound to: the bank's hub releases it.
      problems.push(`${where} pays instruction ${short} by token transfer, but it is a bank-account (Tier B) instruction`);
      return;
    }
    const payee = decl.instruction?.payee?.v7;
    const to = args['to'];
    const amount = args['amount'];
    const declaredAmount = decl.instruction?.amount;
    let ok = true;
    if (instructionTier(decl) !== 'A' || typeof payee !== 'string' || typeof to !== 'string' || to.toLowerCase() !== payee.toLowerCase()) {
      problems.push(`${where} pays ${typeof to === 'string' ? to.toLowerCase() : 'no payee'} but instruction ${short} declares payee ${typeof payee === 'string' ? payee.toLowerCase() : 'with no V7 address'}`);
      ok = false;
    }
    if (typeof amount !== 'string' || typeof declaredAmount !== 'number' || amount !== String(declaredAmount)) {
      problems.push(`${where} transfers ${typeof amount === 'string' ? amount : 'no amount'} but instruction ${short} declares ${String(declaredAmount)}`);
      ok = false;
    }
    if (ok) {
      bound.push(decl);
      tierAAmounts.push({ where, amount: amount as string });
    }
  });

  // Every request with a bound leg, Tier A as much as Tier B: what moves must be exactly what the bound legs
  // declare. A native-value leg with no calldata never appears in calldataDecoded, so only `values` shows it.
  if (anchored > 0 || tierAAmounts.length > 0) problems.push(...boundValueProblems(values, tierAAmounts, anchored > 0));

  const referenced = cited.size + undeclared.length + problems.length > 0;
  if (!referenced) {
    // No leg cites a paymentRef: a firm-seat acceptance may still name a declared instruction. It vouches
    // for no value-moving leg, so one beside it is a mismatch rather than a declared payment.
    const acc = typeof acceptanceInstructionHash === 'string' ? pool.get(normHash(acceptanceInstructionHash)) : undefined;
    if (!acc) return none;
    if (unreferenced.length > 0) {
      return { status: 'mismatch', clause: `declaration_mismatch: ${unreferenced.join(', ')} moves value with no paymentRef` };
    }
    return { status: 'bound', declarations: [acc], clause: `instruction ${normHash(acc.instructionHash).slice(0, 12)}… was declared to this seat` };
  }
  // Every cited ref is undeclared (and nothing else is wrong): plainly undeclared, as before.
  if (cited.size === 0 && problems.length === 0) return none;
  const all = [...problems, ...undeclared, ...unreferenced.map((w) => `${w} moves value with no paymentRef`)];
  if (all.length > 0) return { status: 'mismatch', clause: `declaration_mismatch: ${all.join('; ')}` };
  const first = `instruction ${normHash(bound[0]!.instructionHash).slice(0, 12)}…`;
  return {
    status: 'bound',
    declarations: bound,
    clause: bound.length === 1
      ? anchored === 1
        ? `${first} was declared to this seat as a bank-account payment, and its anchor leg moves no value`
        : `${first} was declared to this seat and matches its leg`
      : anchored > 0
        ? `${bound.length} declared instructions each match their leg (${anchored} anchored as bank-account payments, moving no value)`
        : `${bound.length} declared instructions each match their leg's payee and amount`,
  };
}

/**
 * Why the request's on-chain values are not exactly what its bound legs declare; empty when they are.
 *
 * Every entry of `values` must be one bound Tier A leg's declared amount (each used once) or 0, and
 * `unpricedLegs` must be absent. That is what makes an anchor leg move nothing, and it is equally what stops
 * a stray native value — a leg with no calldata, which never reaches `calldataDecoded` — riding beside a
 * declared transferWithReference. Fail closed: values that are absent, unreadable or incomplete prove nothing.
 */
function boundValueProblems(
  values: OnChainValues | undefined,
  tierA: readonly { where: string; amount: string }[],
  anchored: boolean,
): string[] {
  const why = anchored
    ? 'so the anchor leg cannot be shown to move no value'
    : 'so the request cannot be shown to move only what its declarations name';
  if (values === undefined || values.legs.source === 'none') return [`the request states no per-leg values, ${why}`];
  if (values.legs.anyUnreadable) return [`a value on the request could not be read, ${why}`];
  if (isUnpricedOverride(values.unpricedLegs)) return [`the request moves value the signer could not price, ${why}`];
  const remaining = values.legs.parsed.filter((v): v is bigint => v !== null);
  const out: string[] = [];
  for (const a of tierA) {
    const want = parseAmount(a.amount);
    const at = want === null ? -1 : remaining.findIndex((v) => v === want);
    if (at === -1) { out.push(`${a.where}'s transfer of ${a.amount} is not among the request's values, ${why}`); continue; }
    remaining.splice(at, 1);
  }
  const moving = remaining.filter((v) => v !== 0n);
  if (moving.length > 0) {
    out.push(`the request moves value ${moving.map(String).join(', ')} that no declared leg accounts for${anchored ? ', and an anchor leg must move no value' : ''}`);
  }
  return out;
}

/**
 * The amounts a predicate gates on: the request's on-chain values, plus — for every anchor leg — the
 * amount the instruction it anchors PAYS. G-67.
 *
 * An anchor leg moves 0 on chain while authorizing the full declared amount off chain, so gating a Tier B
 * payment on `values` alone would let `maxValue` auto-approve a wire of any size. When the binding holds,
 * the declared amount joins the list; when it does not (unknown, none, mismatch), the anchor's amount is
 * UNREADABLE — `maxValue` then cannot match, exactly as for any amount nobody can read. A request with no
 * anchor leg is returned unchanged, so every Tier A and non-payment request gates exactly as before.
 *
 * CURRENCY (security review 2026-10-02). Rule limits are in `RULE_CURRENCY` minor units (FDBUSD: US cents).
 * A declared instruction in any other currency (or none) is not an amount in those units: GBP 5,000,000 minor
 * units is not 5,000,000 US cents, and comparing it as one auto-approved it under `maxValue: 5000000`. Such an
 * amount is UNREADABLE — no amount rule can match on it — and its label says why.
 */
/** The currency every rule-set amount (`maxValue`, `minValue`) is written in: FDBUSD minor units, US cents. */
export const RULE_CURRENCY = 'USD';

export function gateLegs(onChain: Legs, decoded: readonly LegCall[], binding: DeclarationBinding): Legs {
  const anchors = decoded.filter(isAnchorLeg);
  if (anchors.length === 0) return onChain;
  const amounts = [...onChain.amounts];
  const parsed = [...onChain.parsed];
  const labels: (string | null)[] = onChain.labels ? [...onChain.labels] : onChain.amounts.map(() => null);
  for (const leg of anchors) {
    const hash = citedHashOf(leg);
    const where = `leg ${leg.legIndex}`;
    const decl = binding.status === 'bound' && hash !== undefined
      ? binding.declarations.find((d) => normHash(d.instructionHash) === hash)
      : undefined;
    const declared = decl?.instruction?.amount;
    const currency = decl?.instruction?.currency;
    if (decl !== undefined && currency !== RULE_CURRENCY) {
      amounts.push(`declared amount of the instruction ${where} anchors`);
      parsed.push(null);
      labels.push(typeof currency === 'string' && currency !== ''
        ? `the declared amount of the bank-account instruction ${where} anchors, in ${currency} (rule amounts are ${RULE_CURRENCY} minor units, so it cannot be compared with them)`
        : `the declared amount of the bank-account instruction ${where} anchors, whose instruction names no currency (rule amounts are ${RULE_CURRENCY} minor units)`);
    } else if (decl !== undefined && typeof declared === 'number' && Number.isSafeInteger(declared) && declared > 0) {
      amounts.push(String(declared));
      parsed.push(BigInt(declared));
      labels.push(`the declared amount ${declared} of the bank-account instruction ${where} anchors`);
    } else {
      amounts.push(`declared amount of the instruction ${where} anchors`);
      parsed.push(null);
      labels.push(`the amount the instruction ${where} anchors would pay (no declaration binds it)`);
    }
  }
  return { amounts, parsed, labels, source: onChain.source, anyUnreadable: parsed.some((p) => p === null) };
}

/** Whether the request carries calldata at all, in either wire form. Presence only. */
export function hasCalldataOf(req: PolicyRequest): boolean {
  const raw = req.calldataDecoded;
  if (typeof raw === 'string') return raw.trim() !== '';
  return Array.isArray(raw) && raw.length > 0;
}

function acceptanceOf(req: PolicyRequest): AcceptanceFact | undefined {
  const a = req.acceptance;
  if (typeof a !== 'object' || a === null) return undefined;
  if (typeof a.instructionHash !== 'string' || typeof a.category !== 'string' || typeof a.firm !== 'string' || typeof a.amount !== 'number') {
    return undefined;
  }
  return a;
}

export function legsOf(req: PolicyRequest): Legs {
  const values = req.values;
  const amounts: readonly string[] =
    values !== undefined && values.length > 0
      ? [...values]
      : req.value !== undefined
        ? [req.value]
        : [];
  const source: Legs['source'] =
    values !== undefined && values.length > 0 ? 'values' : req.value !== undefined ? 'value' : 'none';

  const parsed = amounts.map((a) => parseAmount(a));
  return { amounts, parsed, source, anyUnreadable: parsed.some((p) => p === null) };
}

/**
 * VR C11 (review 3). One item of a kernel payment: one thing that one call moves, on one leg. Everything about it is a single value. Its
 * amount is the sum of its asset over the whole payment, so a payment that is split does not get under a limit; where that differs from what the call moves
 * by itself, the item is judged a second time with its own amount, so it is never judged milder than it would be alone.
 */
export interface KernelItem {
  readonly name: string;
  readonly calldata: boolean;
  readonly self: boolean;
  readonly move: KernelMove;
  /** What the payment moves of this asset. `unread`: a part of it cannot be told, so `total` is only the least it is. */
  readonly sum: { readonly total: bigint; readonly unread: boolean; readonly calls: number };
}

export function factsOf(req: PolicyRequest, context?: PolicyContext): Facts {
  const decodedLegs = decodedLegsOf(req);
  const onChainLegs = legsOf(req);
  const acceptance = acceptanceOf(req);
  // VR C11 (T-336): what is declared is held against the calls this console reads in a kernel payment; of every other request against what the signer decoded
  const read = asDecoded(req, context?.kernel);
  const declarationBinding = bindDeclarations(decodedLegsOf(read), acceptanceOf(read)?.instructionHash, context, { legs: legsOf(read), unpricedLegs: read.unpricedLegs });
  return {
    network: req.chain,
    target: req.target,
    account: req.account,
    // Never inferred from `actionSummary` or `calldataDecoded`. Guessing the body type from a sentence
    // written for a human is exactly the workaround Runbook B's "the fix is a decoder, not a rule"
    // exists to forbid, and it would fail silently in the permissive direction.
    // Phase 6: the signer now puts the decoder's body type on the wire, so this reads it -- and still
    // never infers one from prose.
    bodyType: typeof req.bodyType === 'string' && req.bodyType !== '' ? req.bodyType : undefined,
    // Presence only.
    hasCalldata: hasCalldataOf(req),
    // G-67: a Tier B anchor leg gates on the amount its instruction pays, not on the anchor's zero.
    legs: gateLegs(onChainLegs, decodedLegs, declarationBinding),
    onChainLegs,
    unpricedLegs: req.unpricedLegs,
    // A field, never an inference. `grantOf` says so at length, and this is the one line that could
    // quietly stop being true.
    grant: grantOf(req),
    decodedLegs,
    legTargets: decodedLegs.map((l) => `${typeof l.chainId === 'number' ? l.chainId : '?'}:${l.target.trim().toLowerCase()}`),
    selfCall: typeof req.selfCall === 'boolean' ? req.selfCall : undefined,
    targetKnown: typeof req.targetKnown === 'boolean' ? req.targetKnown : undefined,
    unknownTargets: req.unknownTargets,
    headerExpiresAt: typeof req.header?.expiresAt === 'string' ? req.header.expiresAt : undefined,
    // For a kernel payment only what this console read in the transaction, which its hash covers: `request.header` beside it is the signer's word. A name with a
    // letter outside ASCII is none of a firm's, whatever it becomes in lower case.
    headerAuthorities: context?.kernel?.status === 'payment' || context?.kernel?.status === 'control'
      ? (context.kernel.approvers ?? []).filter((a) => /^[\x21-\x7e]+$/.test(a))
      : req.header
        ? (Array.isArray(req.header.authorities) ? req.header.authorities.filter((a) => typeof a === 'string') : [])
        : undefined,
    acceptance,
    registrationCalls: registrationCallsOf(read),
    issuanceCalls: issuanceCallsOf(read),
    transaction: { txHash: req.txHash, account: req.account, bodyType: req.bodyType, ...(req.governance ? { governance: req.governance } : {}) },
    declarationBinding,
    kernel: context?.kernel,
  };
}

/* ══════════════════════════════════════════════════════════════════════════════════════════════════
 *  Step 2 — matching
 * ══════════════════════════════════════════════════════════════════════════════════════════════════ */

/**
 * Case-insensitive, whitespace-trimmed, exact equality. No prefixes, no wildcards, no patterns.
 *
 * Case-insensitive because an EIP-55 checksummed address and its lowercase form are the same
 * counterparty, and a risk officer should not have to know which one a decoder emitted. Exact because
 * the moment a list entry can match a prefix, `0xdead` on an allowlist admits every address beginning
 * `0xdead`, and nobody reading the file would see it.
 */
function same(a: string | undefined, b: string | undefined): boolean {
  if (a === undefined || b === undefined) return false;
  return a.trim().toLowerCase() === b.trim().toLowerCase();
}

function listHas(ruleSet: RuleSet, listName: string, value: string | undefined): boolean {
  if (value === undefined) return false;
  const entries = ruleSet.lists[listName];
  // A list that does not resolve cannot happen: the schema refuses a dangling reference at parse time,
  // precisely because the safe readings here contradict each other — `targetIn` should match nothing
  // and `targetNotIn` should match everything. Treated as empty for total-function reasons only.
  if (entries === undefined) return false;
  return entries.some((entry) => same(entry, value));
}

/**
 * One amount, named for a clause: "amount 250000 (leg 4 of 4)" for an on-chain value, or the label
 * `gateLegs` gave a Tier B anchor's declared amount. Legs are numbered from 1; see the note at maxValue.
 */
function amountName(legs: Legs, i: number): string {
  const label = legs.labels?.[i];
  if (label) return label;
  return `amount ${legs.amounts[i]}${legs.amounts.length > 1 ? ` (leg ${i + 1} of ${legs.amounts.length})` : ''}`;
}

/** An amount that could not be read, named for a clause. */
function unreadableName(legs: Legs, i: number): string {
  return legs.labels?.[i] ?? `the amount ${JSON.stringify(legs.amounts[i])}`;
}

/** How many amounts, said in words that read in a sentence. */
function amountsPhrase(n: number): string {
  return n === 1 ? 'the amount' : `all ${n} amounts`;
}

/**
 * VR C11 (review 3). A question that a kernel payment leaves open, now and for good, read the strict way: an approving rule is not met, a rule that asks for
 * people is, and a rule that refuses is held for people.
 */
function openQuestion(predicate: PredicateName, rule: Rule, why: string): PredicateOutcome {
  if (rule.then === 'approve') return { predicate, matched: false, clause: why };
  if (rule.then === 'require_approval') return { predicate, matched: true, open: true, clause: `${why}, so it counts as a match` };
  return { predicate, matched: false, unknown: true, held: true, clause: why };
}

/** Several statements about the same item, by this console and by the signer: an approval needs all of them, one is enough to refuse. */
function everyWord(predicate: PredicateName, rule: Rule, words: ReadonlyArray<{ readonly name: string; readonly met: boolean }>): PredicateOutcome {
  const no = words.find((w) => !w.met);
  const yes = words.find((w) => w.met);
  if (yes === undefined || (no !== undefined && rule.then === 'approve')) return { predicate, matched: false, clause: `${no!.name} does not meet ${predicate}` };
  return { predicate, matched: true, ...(no !== undefined && rule.then === 'require_approval' ? { open: true } : {}), clause: `${yes.name} meets ${predicate}` };
}

/** What an item of a kernel payment answers, or null where the general evaluation reads the item's facts as those of any transaction. */
function evaluateItemPredicate(predicate: PredicateName, rule: Rule, ruleSet: RuleSet, facts: Facts, item: KernelItem): PredicateOutcome | null {
  const when = rule.when;
  switch (predicate) {
    case 'targetIn':
    case 'targetNotIn':
      return everyWord(predicate, rule, facts.legTargets.map((t) => ({ name: `the call target ${t}`, met: predicate === 'targetIn' ? listHas(ruleSet, when.targetIn!, t) : !listHas(ruleSet, when.targetNotIn!, t) })));
    case 'selfCall':
      return everyWord(predicate, rule, [
        { name: item.self ? 'a call to the account itself' : 'a call to another address', met: item.self === when.selfCall },
        // the signer says that a call goes to the account, and this console sees none
        ...(facts.selfCall === true && !item.self ? [{ name: 'the call to the account itself that the signer names', met: when.selfCall === true }] : []),
      ]);
    case 'maxValue':
    case 'minValue': {
      const limit = parseAmount(predicate === 'maxValue' ? when.maxValue! : when.minValue!)!;
      const reaches = (n: bigint): boolean => (predicate === 'maxValue' ? n > limit : n >= limit);
      const { total, unread, calls } = item.sum;
      const moved = `${calls === 1 ? 'the amount' : 'the total'} ${total} of ${item.move.asset}${calls === 1 ? '' : ` over ${calls} calls`}`;
      const stated = facts.legs.parsed.findIndex((p) => p !== null && reaches(p));
      const over = reaches(total) ? moved : stated !== -1 ? amountName(facts.legs, stated) : null;
      if (over !== null) return { predicate, matched: predicate === 'minValue', clause: `${over} ${predicate === 'maxValue' ? `exceeds the ${limit} limit` : `is at or above the ${limit} threshold`}` };
      if (unread) return openQuestion(predicate, rule, `what the payment moves of ${item.move.asset} could not be read, so it cannot be held against ${limit}`);
      if (facts.legs.anyUnreadable) return openQuestion(predicate, rule, `${unreadableName(facts.legs, facts.legs.parsed.indexOf(null))} could not be read, so it cannot be held against ${limit}`);
      return { predicate, matched: predicate === 'maxValue', clause: `${moved} is ${predicate === 'maxValue' ? `at or under the ${limit} limit` : `below the ${limit} threshold`}` };
    }
    default:
      return null;
  }
}

/**
 * Evaluate one predicate, and say why in a clause fit to drop into a sentence.
 *
 * The clause is generated whether or not the predicate matched, because Phase 2's Simulate shows the
 * rules that did NOT match above the one that fired, and "why not" is the interesting half.
 */
function evaluatePredicate(
  predicate: PredicateName,
  rule: Rule,
  ruleSet: RuleSet,
  facts: Facts,
  context: PolicyContext | undefined,
): PredicateOutcome {
  const when = rule.when;
  const ofItem = facts.item === undefined ? null : evaluateItemPredicate(predicate, rule, ruleSet, facts, facts.item);
  if (ofItem !== null) return ofItem;

  switch (predicate) {
    case 'network': {
      const wanted = when.network!;
      const k = facts.kernel;
      if (k?.status === 'payment' || k?.status === 'control') {
        // the network of the leg, not a name the request gives
        const id = networkId(wanted);
        if (id === undefined) return unknownOutcome(predicate, `this console does not know the network ${wanted}, so whether the leg runs there cannot be told`);
        return { predicate, matched: k.networks.includes(id), clause: `the leg runs on ${k.networks.join(', ')}` };
      }
      const matched = same(facts.network, wanted);
      const clause = facts.network === undefined
        ? `the transaction names no network, so it is not ${wanted}`
        : matched
          ? `the network is ${facts.network}`
          : `the network is ${facts.network}, not ${wanted}`;
      return { predicate, matched, clause };
    }

    case 'maxValue': {
      const limit = parseAmount(when.maxValue!)!;
      const { amounts, parsed, anyUnreadable } = facts.legs;

      // No amounts at all, or one we could not read: the predicate does NOT match. A vacuous "every
      // leg is under the limit" over an empty list would otherwise be true, and an unreadable amount
      // is not an amount under the limit. Both fall through to a stricter rule or to the default.
      if (amounts.length === 0) {
        return { predicate, matched: false, clause: `no amount could be read, so nothing can be shown to be at or under ${when.maxValue}` };
      }
      if (anyUnreadable) {
        const bad = parsed.findIndex((p) => p === null);
        return { predicate, matched: false, clause: `${unreadableName(facts.legs, bad)} could not be read, so nothing can be shown to be at or under ${when.maxValue}` };
      }

      // EVERY leg. All-or-nothing, invariant 4.
      const over = parsed.findIndex((p) => p! > limit);
      if (over === -1) {
        return { predicate, matched: true, clause: `${amountsPhrase(amounts.length)} ${amounts.length === 1 ? `${amounts[0]} is` : 'are'} at or under the ${when.maxValue} limit` };
      }
      return {
        predicate,
        matched: false,
        // Legs are numbered from 1, because that is how Runbook A's Review screen numbers them and a
        // reason saying "leg 3" beside a table whose third row is labelled 4 is a person checking the
        // wrong amount. The array index is an implementation detail; the label is testimony.
        clause: `${amountName(facts.legs, over)} exceeds the ${when.maxValue} limit`,
      };
    }

    case 'minValue': {
      const threshold = parseAmount(when.minValue!)!;
      const { amounts, parsed, anyUnreadable } = facts.legs;

      if (amounts.length === 0) {
        return { predicate, matched: false, clause: `no amount could be read, so none can be shown to reach ${when.minValue}` };
      }
      if (anyUnreadable) {
        // UNKNOWN, not "below the threshold" (security review 2026-10-02). `minValue` is a TRIGGER: reading an
        // amount nobody can read as not reaching it let a rule such as "a large payment to a new payee needs
        // an officer" fall through to a later approve. An amount that could be above the threshold leaves the
        // rule indeterminate, so the seat holds (`pending`) and says which amount it could not read.
        const bad = parsed.findIndex((p) => p === null);
        return { predicate, matched: false, unknown: true, clause: `${unreadableName(facts.legs, bad)} could not be read, so whether it reaches ${when.minValue} cannot be established` };
      }

      // ANY leg. The mirror image of maxValue: `maxValue` is a permission that every leg must earn,
      // `minValue` is a trigger that one leg is enough to pull.
      const reaching = parsed.findIndex((p) => p! >= threshold);
      if (reaching !== -1) {
        return {
          predicate,
          matched: true,
          clause: `${amountName(facts.legs, reaching)} is at or above the ${when.minValue} threshold`,
        };
      }
      return { predicate, matched: false, clause: `no amount reaches the ${when.minValue} threshold` };
    }

    case 'maxAllowance': {
      // WHOLE UNITS, scaled by the grant's own asset. `maxValue` compares base units and therefore
      // means something different for every asset it meets; writing this one the same way would
      // reproduce that bug on the number that decides whether an unbounded authority is granted.
      const limit = parseAmount(when.maxAllowance!)!;
      const g = facts.grant;

      switch (g.kind) {
        case 'none':
          // Not a zero and not a small allowance: nothing said anything. A permission that cannot be
          // established is not granted, exactly as an unreadable amount is not an amount under a
          // limit.
          return {
            predicate,
            matched: false,
            clause: `the transaction states no allowance, so none can be shown to be at or under ${when.maxAllowance}`,
          };

        case 'unreadable':
          return {
            predicate,
            matched: false,
            clause: `the allowance ${JSON.stringify(g.raw)} could not be read, so nothing can be shown to be at or under ${when.maxAllowance}`,
          };

        case 'unlimited':
          // No arithmetic. An allowance at 2^256 - 1 is the absence of a limit, and comparing a
          // sentinel against a threshold is a category error whatever the threshold is. The clause
          // carries no figure, because a 78-digit number on a screen is what this phase exists to
          // stop being the thing a person reads.
          return {
            predicate,
            matched: false,
            clause: `the allowance is unlimited${g.symbol === null ? '' : ` (${g.symbol})`} — not a large amount but the absence of a limit, so no limit can contain it`,
          };

        case 'bounded': {
          if (g.decimals === null) {
            // THE REFUSAL THIS PREDICATE EXISTS TO MAKE. The allowance is known; what it is IN is
            // not. Comparing the bare figure against the limit would be the T16 defect, one level
            // up, on the decision that grants an authority. E-6: unknown takes the stricter path.
            return {
              predicate,
              matched: false,
              clause:
                `an allowance of ${g.allowance} was stated but not what asset it is in, so it cannot be compared ` +
                `with the ${when.maxAllowance} limit — the same figure is a different amount in every asset`,
            };
          }

          const scaledLimit = limit * 10n ** BigInt(g.decimals);
          const shown = `${wholeUnits(g.allowance, g.decimals)}${g.symbol === null ? '' : ` ${g.symbol}`}`;
          if (g.allowance <= scaledLimit) {
            return { predicate, matched: true, clause: `the allowance of ${shown} is at or under the ${when.maxAllowance} limit` };
          }
          return { predicate, matched: false, clause: `the allowance of ${shown} exceeds the ${when.maxAllowance} limit` };
        }
      }
    }

    case 'targetIn': {
      const list = when.targetIn!;
      if (facts.legTargets.length > 0) {
        // Phase 6: EVERY decoded leg's `chainId:target` must be on the list.
        const off = facts.legTargets.find((t) => !listHas(ruleSet, list, t));
        return off === undefined
          ? { predicate, matched: true, clause: `every call target is on ${list}` }
          : { predicate, matched: false, clause: `the call target ${off} is not on ${list}` };
      }
      const matched = listHas(ruleSet, list, facts.target);
      const clause = facts.target === undefined
        ? `the transaction names no counterparty, so it is not on ${list}`
        : `the counterparty ${facts.target} is ${matched ? '' : 'not '}on ${list}`;
      return { predicate, matched, clause };
    }

    case 'targetNotIn': {
      const list = when.targetNotIn!;
      if (facts.legTargets.length > 0) {
        // Phase 6: ANY decoded leg off the list is enough (A7: a non-allowlisted target is denied).
        const off = facts.legTargets.find((t) => !listHas(ruleSet, list, t));
        return off === undefined
          ? { predicate, matched: false, clause: `every call target is on ${list}` }
          : { predicate, matched: true, clause: `the call target ${off} is not on ${list}` };
      }
      // Absent target MATCHES. An unnamed counterparty is not on your allowlist, and reading it as
      // "not applicable" would let a transaction with no readable counterparty skip the rule whose
      // whole job is to catch unknown ones.
      const matched = !listHas(ruleSet, list, facts.target);
      const clause = facts.target === undefined
        ? `the transaction names no counterparty, so it is not on ${list}`
        : `the counterparty ${facts.target} is ${matched ? 'not ' : ''}on ${list}`;
      return { predicate, matched, clause };
    }

    case 'accountIn': {
      const list = when.accountIn!;
      const matched = listHas(ruleSet, list, facts.account);
      return { predicate, matched, clause: `the account ${facts.account} is ${matched ? '' : 'not '}on ${list}` };
    }

    case 'calldata': {
      const wanted = when.calldata!;
      const matched = (wanted === 'present') === facts.hasCalldata;
      const clause = facts.hasCalldata
        ? 'the transaction carries calldata, so its amounts do not bound what it can do'
        : 'the transaction carries no calldata';
      return { predicate, matched, clause };
    }

    case 'bodyType': {
      const wanted = when.bodyType!;
      const matched = same(facts.bodyType, wanted);
      const clause = facts.bodyType === undefined
        ? `the decision request does not carry a transaction body type, so it cannot be shown to be ${wanted}`
        : matched
          ? `the transaction body type is ${facts.bodyType}`
          : `the transaction body type is ${facts.bodyType}, not ${wanted}`;
      return { predicate, matched, clause };
    }

    default:
      return evaluatePhase6Predicate(predicate, rule, ruleSet, facts, context);
  }
}

const unknownOutcome = (predicate: PredicateName, clause: string): PredicateOutcome => ({ predicate, matched: false, unknown: true, clause });

const assumedOutcome = (predicate: PredicateName, matched: boolean): PredicateOutcome => ({ predicate, matched, clause: `the calls were sent as a description only, and ${predicate} was judged both ways` });

/** One answer of a provider under one rule. */
function judgeProvider(p: NonNullable<Rule['when']['provider']>, fact: ProviderFact): PredicateOutcome {
  const predicate = 'provider' as const;
  if (fact.status !== 'ok') return unknownOutcome(predicate, `provider ${p.name} gave no answer (${fact.detail})`);
  const value = fact.facts[p.field];
  if (p.eq !== undefined) {
    if (value === undefined || value === null || typeof value === 'object') {
      return unknownOutcome(predicate, `provider ${p.name} did not report ${p.field}`);
    }
    const matched = typeof p.eq === 'string' && typeof value === 'string' ? p.eq.toLowerCase() === value.toLowerCase() : p.eq === value;
    return { predicate, matched, clause: `provider ${p.name} reports ${p.field} = ${JSON.stringify(value)}` };
  }
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    return unknownOutcome(predicate, `provider ${p.name} did not report a number for ${p.field}`);
  }
  if (p.gte !== undefined) {
    return { predicate, matched: value >= p.gte, clause: `provider ${p.name} reports ${p.field} ${value}, ${value >= p.gte ? 'at or above' : 'below'} ${p.gte}` };
  }
  const lte = p.lte!;
  return { predicate, matched: value <= lte, clause: `provider ${p.name} reports ${p.field} ${value}, ${value <= lte ? 'at or below' : 'above'} ${lte}` };
}

/** Phase 6 predicates (contract §3). Every fact that could not be established is UNKNOWN, never false. */
function evaluatePhase6Predicate(
  predicate: PredicateName,
  rule: Rule,
  ruleSet: RuleSet,
  facts: Facts,
  context: PolicyContext | undefined,
): PredicateOutcome {
  const when = rule.when;
  switch (predicate) {
    case 'selfCall': {
      if (facts.selfCall === undefined) return unknownOutcome(predicate, 'the decision request does not say whether the call targets its own account');
      return {
        predicate,
        matched: facts.selfCall === when.selfCall,
        clause: facts.selfCall ? 'the call targets the calling account itself' : 'the call does not target the calling account',
      };
    }
    case 'targetKnown': {
      if (facts.targetKnown === undefined) return unknownOutcome(predicate, 'the decision request does not say whether every call target is pinned');
      return {
        predicate,
        matched: facts.targetKnown === when.targetKnown,
        clause: facts.targetKnown ? 'every call target is pinned in the signer decoder' : strangersOf(facts) ?? 'a call target is not pinned in the signer decoder',
      };
    }
    case 'expiresWithin': {
      const within = when.expiresWithin!;
      const k = facts.kernel;
      if (k?.status === 'payment' || k?.status === 'control') {
        // the deadline of the leg; a kernel intent has none in its header (D-2)
        if (context?.nowMs === undefined) return unknownOutcome(predicate, 'the current time was not supplied to the evaluator');
        const left = k.deadlines.map(BigInt).reduce((a, b) => (b < a ? b : a)) - BigInt(Math.floor(context.nowMs / 1000));
        return { predicate, matched: left <= BigInt(within), clause: `the deadline of the leg is ${left}s away` };
      }
      if (facts.headerExpiresAt === undefined) {
        return { predicate, matched: false, clause: 'the transaction header names no on-chain deadline' };
      }
      const at = isoToEpochMs(facts.headerExpiresAt);
      if (at === null) return unknownOutcome(predicate, `the on-chain deadline ${JSON.stringify(facts.headerExpiresAt)} could not be read`);
      if (context?.nowMs === undefined) return unknownOutcome(predicate, 'the current time was not supplied to the evaluator');
      const left = Math.floor((at - context.nowMs) / 1000);
      const matched = left <= within;
      return {
        predicate,
        matched,
        clause: matched ? `the on-chain deadline is ${left}s away, within ${within}s` : `the on-chain deadline is ${left}s away, beyond ${within}s`,
      };
    }
    case 'declared': {
      const b = facts.declarationBinding;
      if (b.status === 'unknown') return unknownOutcome(predicate, b.clause);
      return { predicate, matched: (b.status === 'bound') === when.declared, clause: b.clause };
    }
    case 'acceptance': {
      const present = facts.acceptance !== undefined;
      return {
        predicate,
        matched: (when.acceptance === 'present') === present,
        clause: present ? 'the transaction carries an acceptance' : 'the transaction carries no acceptance',
      };
    }
    case 'acceptanceFirmNotIn': {
      const list = when.acceptanceFirmNotIn!;
      if (facts.acceptance === undefined) {
        return { predicate, matched: true, clause: `the transaction carries no acceptance, so no firm on ${list} accepted` };
      }
      const firm = facts.acceptance.firm.trim().toLowerCase();
      const on = listHas(ruleSet, list, firm);
      return { predicate, matched: !on, clause: `the accepting firm ${firm} is ${on ? '' : 'not '}on ${list}` };
    }
    case 'provider': {
      const p = when.provider!;
      const fact = context?.providers?.[p.name];
      if (fact === undefined) return unknownOutcome(predicate, `provider ${p.name} was not consulted`);
      return judgeProvider(p, fact);
    }
    case 'payeeHolderStatus': {
      const w = when.payeeHolderStatus!;
      const fact = context?.payeeHolderStatus;
      if (fact === undefined) return unknownOutcome(predicate, 'the payee holder status was not consulted');
      if (fact.status === 'error' || fact.status === 'none-kept') return unknownOutcome(predicate, `the payee holder status could not be read (${fact.detail})`);
      if (fact.status === 'not-applicable') {
        // Neither eq nor notEq holds: a holder-status rule is about FDBUSD holders (Tier A). A bound Tier B
        // anchor pays a bank account, which has no holder status; its payee is checked by the rules that
        // read the declared instruction (sanctions, risk, newPayee, requiresParty), never by this one.
        const bank = facts.declarationBinding.status === 'bound' && facts.decodedLegs.some(isAnchorLeg);
        return { predicate, matched: false, clause: bank ? 'the transaction pays a bank account, which has no token holder status' : 'the transaction pays no token holder' };
      }
      const same = (x: string) => x.toLowerCase() === fact.value.toLowerCase();
      const matched = w.eq !== undefined ? same(w.eq) : !same(w.notEq!);
      return { predicate, matched, clause: `the payee holder status is ${fact.value}` };
    }
    case 'newPayee': {
      const v = context?.newPayee;
      if (v === undefined) return unknownOutcome(predicate, 'payee history was not consulted');
      if (v === null) return { predicate, matched: false, clause: 'the transaction names no payee' };
      return { predicate, matched: v === when.newPayee, clause: v ? 'this seat has never approved this payee' : 'this seat has approved this payee before' };
    }
    case 'registrationDeclared': {
      // Phase 9 (G-52). Three-valued: calls known only as prose, or declarations not read, are UNKNOWN.
      if (facts.registrationDeclared !== undefined) return assumedOutcome(predicate, facts.registrationDeclared === when.registrationDeclared);
      const b = bindRegistrations(facts.registrationCalls, context?.registrations);
      if (b.status === 'unknown') return unknownOutcome(predicate, b.clause);
      return { predicate, matched: (b.status === 'bound') === when.registrationDeclared, clause: b.clause };
    }
    case 'issuanceDeclared': {
      // EWA-3. Three-valued: calls known only as prose, declarations or the reference record not read, are UNKNOWN.
      if (facts.issuanceDeclared !== undefined) return assumedOutcome(predicate, facts.issuanceDeclared === when.issuanceDeclared);
      const b = bindIssuances(facts.issuanceCalls, context?.issuances);
      if (b.status === 'unknown') return unknownOutcome(predicate, b.clause);
      return { predicate, matched: (b.status === 'bound') === when.issuanceDeclared, clause: b.clause };
    }
    case 'kernel': {
      const k = facts.kernel;
      if (k === undefined) return unknownOutcome(predicate, 'whether this is a kernel intent was not looked up');
      if (k.status === 'unchecked') return unknownOutcome(predicate, 'the signer did not send the transaction, so whether it is a kernel intent is not known');
      const is = k.status === 'payment' ? 'a payment of a kernel account' : k.status === 'control' ? 'a change of who controls a kernel account' : k.status === 'refused' ? `not readable as a kernel intent (${k.code})` : 'not a kernel intent';
      return { predicate, matched: k.status === when.kernel, clause: `the transaction is ${is}` };
    }
    case 'furtherApprovers': {
      const k = facts.kernel;
      if (k === undefined || k.status === 'unchecked') return unknownOutcome(predicate, 'nobody read the transaction, so whether others must approve it too is not known');
      if (k.status !== 'payment' && k.status !== 'control') return { predicate, matched: false, clause: 'the transaction is no kernel intent that can be read' };
      const n = (k.approvers ?? []).length;
      return { predicate, matched: (n > 0) === when.furtherApprovers, clause: n === 0 ? 'the transaction names no further approver' : `the transaction names ${n} further approver${n === 1 ? '' : 's'}` };
    }
    case 'transactionDeclared': {
      // EWA-3 (EWA-F103 a, EWA-F116). Three-valued: declarations not read, or a body type / typed operations the request does not carry, are UNKNOWN.
      const b = bindTransactionDeclaration(when.transactionDeclared!, facts.transaction as PolicyRequest, context?.transactions);
      if (b.status === 'unknown') return unknownOutcome(predicate, b.clause);
      return { predicate, matched: b.status === 'bound', clause: b.clause };
    }
    default:
      throw new Error(`evaluatePredicate: unhandled predicate ${predicate}`);
  }
}

/** Votes that count as an acceptance signature. */
const ACCEPT_VOTES = new Set(['approve', 'accept', 'accepted']);

/**
 * The required-party rule (A2, interim decision 0028). One outcome: `matched` means "the party is
 * missing, fire deny"; `unknown` means "pending"; neither means "does not fire".
 */
function evaluateRequiresParty(rule: Rule, ruleSet: RuleSet, facts: Facts, context: PolicyContext | undefined): PredicateOutcome {
  const predicate = 'requiresParty' as const;
  const binding = facts.declarationBinding;
  if (binding.status === 'unknown') return { predicate, matched: false, unknown: true, clause: binding.clause };
  if (binding.status === 'none') return { predicate, matched: false, clause: 'no declared instruction matches this transaction' };
  // A leg that cites a declaration it does not match: the category and amount the check would run on are
  // not the payment's, so the required party cannot be judged. Fail closed: fire (deny).
  if (binding.status === 'mismatch') return { predicate, matched: true, clause: binding.clause };

  // Every matched leg's declaration is checked; any one missing its party fires, else any one pending
  // is pending, else the rule does not fire.
  const outcomes = binding.declarations.map((decl) => requiresPartyFor(rule, ruleSet, facts, context!, decl));
  return outcomes.find((o) => o.matched)
    ?? outcomes.find((o) => o.unknown === true)
    ?? (outcomes.length === 1 ? outcomes[0]! : { predicate, matched: false, clause: joinClauses(outcomes.map((o) => o.clause)) });
}

/** The declared acceptance's evidence for one declaration. */
function evidenceFor(context: PolicyContext, txId: string): AcceptanceEvidence | undefined {
  const byTx = context.acceptanceEvidenceByTx?.[txId];
  if (byTx !== undefined) return byTx;
  return context.declaration?.acceptanceTxId === txId ? context.acceptanceEvidence : undefined;
}

function requiresPartyFor(rule: Rule, ruleSet: RuleSet, facts: Facts, context: PolicyContext, decl: DeclaredInstruction): PredicateOutcome {
  const rp = rule.requiresParty!;
  const predicate = 'requiresParty' as const;
  const pending = (clause: string): PredicateOutcome => ({ predicate, matched: false, unknown: true, clause });
  const notFire = (clause: string): PredicateOutcome => ({ predicate, matched: false, clause });
  const missing = (clause: string): PredicateOutcome => ({ predicate, matched: true, clause });

  const { category, amount } = decl.instruction;
  if (category !== rp.category || !(typeof amount === 'number' && amount > rp.amountGt)) {
    return notFire(`the declared instruction is ${String(category)} for ${String(amount)}, not ${rp.category} above ${rp.amountGt}`);
  }

  const approved = (ruleSet.lists[rp.approvedBooks] ?? []).map((b) => b.trim().toLowerCase());
  const inApproved = (x: string): boolean => approved.includes(x.trim().toLowerCase());

  const onHeader = (facts.headerAuthorities ?? []).filter(inApproved);
  if (onHeader.length > 0) return notFire(`the header lists approved firm ${onHeader[0]!.toLowerCase()} as an authority`);

  if (decl.acceptanceTxId === undefined) {
    return missing(`the ${rp.category} payment of ${amount} requires a firm on ${rp.approvedBooks}, and neither the header nor a declared acceptance names one`);
  }
  const ev = evidenceFor(context, decl.acceptanceTxId);
  if (ev === undefined) return pending('the declared acceptance was not looked up');
  if (ev.status === 'error') return pending(`the declared acceptance could not be read (${ev.detail})`);
  if (ev.status === 'not-found') return pending(`the declared acceptance ${decl.acceptanceTxId} is not visible yet`);

  const txStatus = ev.txStatus.toLowerCase();
  if (txStatus === 'pending') return pending(`the declared acceptance ${decl.acceptanceTxId} is still pending`);
  if (txStatus !== 'delivered') return missing(`the declared acceptance ${decl.acceptanceTxId} is ${ev.txStatus}, not delivered`);

  const firms = ev.headerAuthorities.map((a) => a.trim().toLowerCase()).filter(inApproved);
  if (firms.length === 0) return missing('the delivered acceptance names no approved firm among its header authorities');
  const signed = firms.find((f) =>
    ev.signatures.some((sig) => typeof sig.book === 'string' && sig.book.trim().toLowerCase() === f && ACCEPT_VOTES.has(String(sig.vote ?? '').toLowerCase())),
  );
  if (signed === undefined) return missing('no approved firm listed on the acceptance has signed it');
  if (ev.content === undefined) return pending('the acceptance content could not be read from the signer relay');

  // The acceptance names the firm by its key book, or by the ADI that book lives under.
  const firmOfContent = ev.content.firm.trim().toLowerCase();
  const firmIsSigner = firmOfContent === signed || signed.startsWith(`${firmOfContent}/`);
  if (!firmIsSigner) return missing(`the acceptance names firm ${firmOfContent}, not the signing approved firm ${signed}`);
  const expected = canonicalize({ amount, category, firm: firmOfContent, instructionHash: decl.instructionHash.toLowerCase() });
  const observed = canonicalize({
    amount: ev.content.amount,
    category: ev.content.category,
    firm: firmOfContent,
    instructionHash: ev.content.instructionHash.replace(/^0x/i, '').toLowerCase(),
  });
  if (expected !== observed) return missing('the acceptance content does not match the declared instruction');
  return notFire(`approved firm ${signed} accepted this instruction in ${decl.acceptanceTxId}`);
}

/** What a rule asks about the payees and the networks of a payment. */
const PAYEE_PREDICATES: readonly string[] = ['network', 'provider', 'payeeHolderStatus', 'newPayee'];
const PAYEE_ADDRESS = /^0x[0-9a-f]{40}$/;

/**
 * VR C11 (review 1, D2). What a kernel intent itself leaves open for this predicate, however well every source answers: a payee nobody can read, a payment
 * that has no holder status, a network name this console does not know. Null when nothing is open. An answer that is only missing now (a provider that is out,
 * a seat that gathers no facts) is not one: it stays unknown, as for every other payment.
 */
function cannotTell(predicate: string, rule: Rule, facts: Facts): string | null {
  if (predicate === 'network') {
    // a change of control pays nobody, so only its networks are asked about
    const k = facts.kernel?.status;
    return (k !== 'payment' && k !== 'control') || networkId(rule.when.network!) !== undefined ? null : `this console does not know the network ${rule.when.network}`;
  }
  const m = facts.item?.move;
  if (m === undefined || !PAYEE_PREDICATES.includes(predicate)) return null;
  return m.to === null ? `who gets what a call to ${m.asset} moves cannot be read`
    : m.to.startsWith(BANK_PAYEE) ? null
    : !PAYEE_ADDRESS.test(m.to) ? `the payee ${m.to} is not an address that can be looked up`
      : predicate === 'payeeHolderStatus' && m.asset.endsWith(':native') ? `${m.to} is paid in the network's own currency, which has no holder status` : null;
}

/**
 * A question about the payee or the amount of a call that names two of them. Which one is meant cannot be told, so the strictest answer stands: an approving
 * rule is not met, every other one is. One that asks for people does not hide a stricter one (`open`).
 */
function repeatedArgument(predicate: PredicateName, rule: Rule, facts: Facts): PredicateOutcome | null {
  if (predicate !== 'provider' && predicate !== 'payeeHolderStatus' && predicate !== 'newPayee') return null;
  const names = facts.decodedLegs.flatMap(repeatedArgsOf);
  if (names.length === 0) return null;
  const why = `a call has arguments that share a name (${names.join(', ')}), so which one ${predicate} asks about cannot be told`;
  if (rule.then === 'approve') return { predicate, matched: false, clause: why };
  return { predicate, matched: true, ...(rule.then === 'require_approval' ? { open: true } : {}), clause: `${why}, and it counts as a match` };
}

function explainRule(rule: Rule, ruleSet: RuleSet, facts: Facts, context: PolicyContext | undefined): RuleExplanation {
  if (rule.requiresParty !== undefined) {
    const b = facts.declarationBinding;
    // VR C11 (review 1). A kernel payment is no declared instruction, so whether a firm must take part cannot be told: people decide, it is not passed over
    const outcome: PredicateOutcome = facts.kernel?.status === 'payment' && (b.status === 'none' || b.status === 'unknown')
      ? { predicate: 'requiresParty', matched: false, unknown: true, held: true, clause: `whether a firm must take part cannot be told for a kernel payment (${b.status === 'none' ? 'no declared instruction matches it' : b.clause})` }
      : evaluateRequiresParty(rule, ruleSet, facts, context);
    return { ruleId: rule.id, matched: outcome.matched, indeterminate: outcome.unknown === true, ...(outcome.held ? { held: true } : {}), predicates: [outcome] };
  }
  // Evaluated in the order the predicates are declared, not the order they were typed, so two rules
  // saying the same thing produce the same sentence.
  const predicates = PREDICATE_NAMES.filter((name) => rule.when[name] !== undefined).map((name) => {
    const gap = cannotTell(name, rule, facts);
    return gap === null ? repeatedArgument(name, rule, facts) ?? evaluatePredicate(name, rule, ruleSet, facts, context) : openQuestion(name, rule, gap);
  });
  // ANDed, three-valued: any false -> no match; else any unknown -> indeterminate; else match.
  const anyFalse = predicates.some((p) => !p.matched && !p.unknown);
  const anyUnknown = predicates.some((p) => p.unknown === true);
  // held only when nothing else is unknown: an answer that may still come is waited for first
  const held = !anyFalse && anyUnknown && predicates.every((p) => p.unknown !== true || p.held === true);
  const open = !anyFalse && !anyUnknown && predicates.some((p) => p.open);
  return { ruleId: rule.id, matched: !anyFalse && !anyUnknown, indeterminate: !anyFalse && anyUnknown, ...(held ? { held } : {}), ...(open ? { open } : {}), predicates };
}

/* ══════════════════════════════════════════════════════════════════════════════════════════════════
 *  Step 3 — the sentence
 * ══════════════════════════════════════════════════════════════════════════════════════════════════ */

/** "a, b and c" — a list a person reads, not a list a machine emits. */
function joinClauses(clauses: readonly string[]): string {
  if (clauses.length === 0) return '';
  if (clauses.length === 1) return clauses[0]!;
  return `${clauses.slice(0, -1).join(', ')} and ${clauses[clauses.length - 1]}`;
}

const NUMBER_WORDS = ['no', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine', 'ten'];
function countWord(n: number): string {
  return n >= 0 && n < NUMBER_WORDS.length ? NUMBER_WORDS[n]! : String(n);
}

function approvalsSentence(approvals: Rule['approvals']): string {
  if (!approvals) return 'A human decision is required.';
  const who = approvals.roles.length === 1 ? approvals.roles[0]! : approvals.roles.join(' or ');
  const count = `${countWord(approvals.count)} approval${approvals.count === 1 ? '' : 's'}`;
  const initiator = approvals.excludeInitiator ? '; the initiator may not approve' : '';
  return `${count.charAt(0).toUpperCase()}${count.slice(1)} from ${who} ${approvals.count === 1 ? 'is' : 'are'} required${initiator}.`;
}

function unpricedCount(unpricedLegs: unknown): string {
  return typeof unpricedLegs === 'number' && Number.isInteger(unpricedLegs) && unpricedLegs > 0
    ? `${unpricedLegs} leg${unpricedLegs === 1 ? '' : 's'} move${unpricedLegs === 1 ? 's' : ''} value with no readable amount`
    : 'the count of unpriced legs could not be read, which is treated as though there were some';
}

function reasonFor(
  outcome: PrecedenceOutcome,
  ruleSet: RuleSet,
  facts: Facts,
  explanations: readonly RuleExplanation[],
): string {
  const underRuleSet = `Decided under rule set ${ruleSet.version}.`;

  switch (outcome.stage) {
    case 'unpriced-override': {
      const verb = outcome.decision === 'deny'
        ? 'the transaction is denied'
        : 'a human decision is required';
      return (
        `This transaction moves value the system could not price: ${unpricedCount(facts.unpricedLegs)}, ` +
        `so the list of amounts is incomplete and no limit can be checked against it. ` +
        `Every rule is overridden and ${verb}. ${underRuleSet}`
      );
    }

    case 'indeterminate': {
      const rule = outcome.rule!;
      const explanation = explanations.find((e) => e.ruleId === rule.id)!;
      const why = joinClauses(explanation.predicates.filter((p) => p.unknown).map((p) => p.clause));
      if (outcome.decision === 'require_approval') return `Rule ${rule.id} (${rule.description}) cannot be judged for this payment: ${why}. A human decision is required. ${underRuleSet}`;
      return `Rule ${rule.id} (${rule.description}) could not be evaluated: ${why}. No decision until it can be. ${underRuleSet}`;
    }

    case 'rule-match': {
      const rule = outcome.rule!;
      const explanation = explanations.find((e) => e.ruleId === rule.id)!;
      const why = joinClauses(explanation.predicates.map((p) => p.clause));
      const head = `Rule ${rule.id} (${rule.description}): ${why}.`;

      if (rule.then === 'approve') return `${head} Approved automatically. ${underRuleSet}`;
      if (rule.then === 'deny') return `${head} Denied automatically. ${underRuleSet}`;
      return `${head} ${approvalsSentence(rule.approvals)} ${underRuleSet}`;
    }

    case 'default': {
      const considered = `${countWord(ruleSet.rules.length)} rule${ruleSet.rules.length === 1 ? '' : 's'}`;
      const head = `No rule matched this transaction — ${considered} ${ruleSet.rules.length === 1 ? 'was' : 'were'} considered.`;
      return outcome.decision === 'deny'
        ? `${head} The rule set's default is to deny. ${underRuleSet}`
        : `${head} The rule set's default is to require a human decision.${ruleSet.defaultApprovals ? ` ${approvalsSentence(ruleSet.defaultApprovals)}` : ''} ${underRuleSet}`;
    }
  }
}

/* ══════════════════════════════════════════════════════════════════════════════════════════════════
 *  The entry points
 * ══════════════════════════════════════════════════════════════════════════════════════════════════ */

/** Whom the signer does not know, by name; null when it did not name them. */
function strangersOf(facts: Facts): string | null {
  const u = facts.unknownTargets;
  if (u === undefined || u.list.length === 0) return null;
  const more = Math.max(0, u.total - u.list.length);
  const names = [...u.list.map((x) => `${x.address} on network ${x.chainId} (${x.role}, leg ${x.leg})`), ...(more > 0 ? [`${more} more`] : [])];
  return `${names.length === 1 ? names[0] : `${names.slice(0, -1).join(', ')} and ${names.at(-1)}`} ${names.length === 1 ? 'is' : 'are'} not known to the signer`;
}

/** What two rules that both ask for people ask for together: the higher count, every role either names, and no initiator when one keeps him out. */
function together(a: ApprovalRequirement | undefined, b: ApprovalRequirement | undefined): ApprovalRequirement | undefined {
  if (a === undefined || b === undefined) return a ?? b;
  const named = new Set(a.roles.map((r) => r.toLowerCase()));
  return { count: Math.max(a.count, b.count), roles: [...a.roles, ...b.roles.filter((r) => !named.has(r.toLowerCase()))], excludeInitiator: a.excludeInitiator || b.excludeInitiator };
}

/** Of what `together` gives: does it ask for nothing more? */
const sameAsk = (a: ApprovalRequirement | undefined, b: ApprovalRequirement | undefined): boolean =>
  a?.count === b?.count && a?.roles.length === b?.roles.length && a?.excludeInitiator === b?.excludeInitiator;

/**
 * VR C11. Rules that send an item of a kernel payment to people without ending the search (`floor`, in file order): one that asks for people or would refuse
 * and whose question the payment leaves open, one that asks for a firm, and one that approves but may not approve this. The rest is judged as if they did not
 * match: a rule above them that decided stands, a rule below them that refuses stands, an answer that is still to come is waited for, and what every one of
 * them asks for is asked for together. An approval below them never stands.
 */
function holdForPeople(ruleSet: RuleSet, rest: PrecedenceOutcome, floor: ReadonlyMap<string, 'held' | 'matched'>): PrecedenceOutcome {
  if (rest.stage === 'unpriced-override') return rest;
  const decidedAt = rest.rule === null ? ruleSet.rules.length : ruleSet.rules.findIndex((r) => r.id === rest.ruleId);
  const above = ruleSet.rules.slice(0, decidedAt).filter((r) => floor.has(r.id));
  const rule = above[0];
  if (rule === undefined || rest.decision === 'pending' || (rest.stage === 'rule-match' && rest.decision === 'deny')) return rest;
  const at = ruleSet.rules.indexOf(rule);
  const held = floor.get(rule.id) === 'held';
  const approvals = above.map((r) => r.approvals).reduce(together, rest.approvals);
  return {
    stage: held ? 'indeterminate' : 'rule-match', ruleId: rule.id, decision: 'require_approval', rule,
    ...(approvals ? { approvals } : {}),
    trace: Object.freeze(rest.trace.map((t): RuleTraceEntry => (t.index === at ? { ...t, matched: !held, status: held ? 'indeterminate' : 'fired' }
      : t.index > at ? { ...t, status: t.matched ? 'shadowed' : 'not-reached' } : t))),
  };
}

/** VR C11 (review 4, F3). One way to answer what the request cannot say about a kernel intent. */
interface Assumed { readonly facts: Partial<Facts>; readonly providers?: Record<string, ProviderFact>; readonly payeeHolderStatus?: HolderStatusFact }
interface Assumptions { readonly ways: readonly Assumed[]; readonly open: readonly string[] }

/**
 * VR C11 (review 4, F3). Questions of this rule set that nobody will ever answer for this kernel intent, and every way to answer them: it is judged each
 * way and the strictest outcome stands, so it neither waits for good nor is waved through. An answer that can still come is not one of these.
 */
function assumptions(ruleSet: RuleSet, facts: Facts, context: PolicyContext | undefined): Assumptions {
  const none = { ways: [{ facts: {} }], open: [] };
  if (facts.kernel?.status !== 'payment' && facts.kernel?.status !== 'control') return none;
  const asks = (p: PredicateName): boolean => ruleSet.rules.some((r) => r.when?.[p] !== undefined);
  const open: Array<{ what: string; ways: Assumed[] }> = [];
  const either = (what: string, of: (answer: boolean) => Partial<Facts>): void => { open.push({ what, ways: [{ facts: of(true) }, { facts: of(false) }] }); };
  if (facts.targetKnown === undefined && asks('targetKnown')) either('whether every call target is known to the signer (targetKnown)', (targetKnown) => ({ targetKnown }));
  // of a payment this console sees every call itself
  if (facts.selfCall === undefined && facts.kernel.status === 'control' && asks('selfCall')) either('whether it calls its own account (selfCall)', (selfCall) => ({ selfCall }));
  if (facts.registrationCalls.kind === 'undecoded' && asks('registrationDeclared')) either('whether it is a declared holder registration (registrationDeclared)', (registrationDeclared) => ({ registrationDeclared }));
  if (facts.issuanceCalls.kind === 'undecoded' && asks('issuanceDeclared')) either('whether it is a declared mint (issuanceDeclared)', (issuanceDeclared) => ({ issuanceDeclared }));
  // an inspection is looked up by the invoice of a declared instruction; null: looked, and there is none
  if (context?.declaration === null && ruleSet.rules.some((r) => r.when?.provider?.name === 'inspection-status')) {
    open.push({ what: 'which invoice to look up (inspection-status)', ways: ['accepted', 'rejected'].map((status) => ({ facts: {}, providers: { 'inspection-status': { status: 'ok', facts: { status } } } })) });
  }
  if (open.length === 0) return none;
  return {
    open: open.map((o) => o.what),
    ways: open.reduce<Assumed[]>((all, o) => all.flatMap((a) => o.ways.map((w) => ({ facts: { ...a.facts, ...w.facts }, providers: { ...a.providers, ...w.providers } }))), [{ facts: {} }]),
  };
}

/** The same of one item: a token that keeps no holder status will never give one, so its payee is judged with every status there is. */
const NO_STATUS_KEPT = 'the holder status of a payee at a token that has none (payeeHolderStatus)';
function statusesOf(ruleSet: RuleSet, item: Judged): readonly Assumed[] {
  if (item.context?.payeeHolderStatus?.status !== 'none-kept') return [{ facts: {} }];
  const named = ruleSet.rules.flatMap((r) => { const w = r.when?.payeeHolderStatus; return w ? [w.eq ?? w.notEq!] : []; });
  return named.length === 0 ? [{ facts: {} }] : [...new Set([...HOLDER_STATUS_NAMES, ...named])].map((value) => ({ facts: {}, payeeHolderStatus: { status: 'ok', value } }));
}

/** VR C11 (review 3). What is judged on its own: the facts of one item, and the answers about it alone. */
interface Judged { readonly name: string; readonly facts: Facts; readonly context: PolicyContext | undefined }

/**
 * A kernel payment, move by move. Everything else is itself: a change of control has one leg. What cannot be told apart is one item, so the work is bounded by the size of a transaction, which the reader has checked.
 */
function itemsOf(facts: Facts, context: PolicyContext | undefined): Judged[] {
  const k = facts.kernel;
  if (k?.status !== 'payment') return [{ name: '', facts, context }];
  // a leg nothing was read in moves something nobody can tell
  const declared = declaredCalls(facts, context, k.calls);
  const calls = k.networks.flatMap((n, leg) => {
    const own = declared.filter((c) => c.leg === leg);
    return own.length > 0 ? own : [{ leg, target: `${n}:?`, calldata: true, self: false, moves: [{ asset: `${n}:?`, amount: null, to: null }] }];
  });
  const sums = new Map<string, { total: bigint; unread: boolean; calls: number }>();
  for (const { asset, amount } of calls.flatMap((c) => c.moves)) {
    const n = amount === null ? null : parseAmount(amount);
    const s = sums.get(asset) ?? { total: 0n, unread: false, calls: 0 };
    sums.set(asset, { total: s.total + (n ?? 0n), unread: s.unread || n === null, calls: s.calls + 1 });
  }
  const unread = calls.flatMap((c) => c.moves).filter((m) => m.amount === null || parseAmount(m.amount) === null).length;
  const signerSeesSelf = facts.selfCall === true && !calls.some((c) => c.self);
  const targets = new Set(calls.map((c) => c.target));
  const strangers = facts.legTargets.filter((t) => !targets.has(t)); // a target only the signer names is a word about every item
  const items = new Map<string, Judged>();
  for (const [i, c] of calls.entries()) for (const m of c.moves) for (const share of [false, true]) {
    // what one call does is one thing: when a part of it cannot be told, the currency sent with it has no price either
    const dark = c.moves.some((x) => x.amount === null || parseAmount(x.amount) === null);
    const whole = sums.get(m.asset)!;
    const all = { ...whole, unread: whole.unread || dark };
    const own = m.amount === null ? null : parseAmount(m.amount);
    const sum = share ? { total: own ?? 0n, unread: own === null, calls: 1 } : all;
    if (share && sum.total === all.total && sum.unread === all.unread) continue;
    const key = JSON.stringify([c.leg, c.target, c.calldata, c.self, m.asset, m.to, String(sum.total), sum.unread]);
    if (items.has(key)) continue;
    const to = m.to ?? '';
    const name = `call ${i + 1} of ${calls.length} (leg ${c.leg + 1}, to ${c.target}${m.to === null ? '' : `, payee ${m.to}`})`;
    const providers: Record<string, ProviderFact> = {};
    for (const [p, whole] of Object.entries(context?.providers ?? {})) {
      const same = p === 'inspection-status' || whole.status !== 'ok' ? whole : undefined; // an answer about all payees says nothing about this one
      const answer = context?.payees?.providers?.[p]?.[to] ?? same;
      if (answer !== undefined) providers[p] = answer;
    }
    const { payeeHolderStatus: _s, newPayee: _n, ...rest } = context ?? {};
    const status = context?.payees?.holderStatusOf?.[`${m.asset}:${to}`];
    const isNew = context?.payees?.isNew?.[to];
    // a registration pays nobody (T-336): its holder is looked up like a payee, but it has no status yet and no history to ask for
    const paysNobody = facts.registrationCalls.kind === 'calls';
    items.set(key, {
      name,
      facts: {
        ...facts, kernel: { ...k, networks: [k.networks[c.leg]!], deadlines: [k.deadlines[c.leg]!], calls: [{ ...c, moves: [m] }] },
        hasCalldata: c.calldata, legTargets: [c.target, ...strangers], selfCall: signerSeesSelf,
        // VR C11: a move whose amount cannot be read is value nobody priced, as an unpriced leg of the signer is
        unpricedLegs: sum.unread && !isUnpricedOverride(facts.unpricedLegs) ? unread : facts.unpricedLegs,
        item: { name, calldata: c.calldata, self: c.self, move: m, sum },
      },
      context: { ...rest, providers, ...(paysNobody ? { payeeHolderStatus: { status: 'not-applicable' as const }, newPayee: null } : { ...(to.startsWith(BANK_PAYEE) ? { payeeHolderStatus: { status: 'not-applicable' as const } } : status ? { payeeHolderStatus: status } : {}), ...(isNew === undefined ? {} : { newPayee: isNew }) }) },
    });
  }
  return [...items.values()];
}

/**
 * VR C11 (T-336). The size of a call that has none by itself, when ALL of the payment was declared to this seat as exactly that: a registration moves nothing, a
 * mint moves what is minted, a bank payment what its instruction pays, to the bank account it names. Without such a declaration it stays unknown.
 */
function declaredCalls(facts: Facts, context: PolicyContext | undefined, calls: readonly KernelCallFact[]): readonly KernelCallFact[] {
  const decoded = facts.kernel?.status === 'payment' ? facts.kernel.decoded?.calls : undefined;
  if (!decoded) return calls;
  const registered = bindRegistrations(facts.registrationCalls, context?.registrations).status === 'bound';
  const minted = facts.issuanceCalls.kind === 'calls' && bindIssuances(facts.issuanceCalls, context?.issuances).status === 'bound' ? facts.issuanceCalls.calls : [];
  const binding = facts.declarationBinding;
  return calls.map((c, i) => {
    const said = decoded.find((d) => d.legIndex === i);
    if (said === undefined) return c;
    const sized = (move: KernelMove): KernelMove => {
      if (move.amount !== null) return move;
      if (registered) return { ...move, amount: '0' };
      const mint = minted.find((m) => m.legIndex === i);
      if (mint !== undefined) return { ...move, amount: mint.amountMinor };
      const hash = isAnchorLeg(said) && binding.status === 'bound' ? citedHashOf(said) : undefined;
      const instruction = binding.status === 'bound' ? binding.declarations.find((d) => normHash(d.instructionHash) === hash)?.instruction : undefined;
      if (instruction === undefined) return move;
      const { amount, currency } = instruction;
      // a limit of a rule is in the rule currency, so an amount in another one stays unknown (see gateLegs)
      const known = currency === RULE_CURRENCY && typeof amount === 'number' && Number.isSafeInteger(amount) && amount > 0;
      return { asset: `${BANK_PAYEE}${currency ?? '?'}`, amount: known ? String(amount) : null, to: bankPayee(instruction.payee) };
    };
    return { ...c, moves: c.moves.map(sized) };
  });
}

/** From the weakest to the strictest. An answer that is waited for can still become a refusal, so it stands before people. */
const STRICTNESS: readonly PrecedenceDecision[] = ['approve', 'require_approval', 'pending', 'deny'];

/**
 * VR C11 (review 3). Each item is judged as a transaction that is that item alone, and the strictest answer stands: a refusal, the default one too; else an
 * answer that is waited for; else people, as many and of every role as any item asks for; and an approval only when every item gets one. So nothing that is
 * added to a payment makes its verdict weaker, and the order of the items does not matter.
 */
export function evaluateDetailed(ruleSet: RuleSet, req: PolicyRequest, context?: PolicyContext): EvaluationDetail {
  const facts = factsOf(req, context);
  const { ways, open } = assumptions(ruleSet, facts, context);
  const judged = itemsOf(facts, context).map((i) => ({ i, statuses: statusesOf(ruleSet, i) }));
  const each = judged.flatMap(({ i, statuses }) => ways.flatMap((w) => statuses.map((s) => ({
    name: i.name, detail: evaluateOne(ruleSet, req, { ...i.facts, ...w.facts }, w.providers || s.payeeHolderStatus
      ? { ...i.context, ...(w.providers ? { providers: { ...i.context?.providers, ...w.providers } } : {}), ...(s.payeeHolderStatus ? { payeeHolderStatus: s.payeeHolderStatus } : {}) } : i.context),
  }))));
  const unsaid = [...open, ...(judged.some((j) => j.statuses.length > 1) ? [NO_STATUS_KEPT] : [])];
  const assumed = unsaid.length === 0 ? ''
    : ` The request does not say ${joinClauses(unsaid)}. ${open.length === 1 && unsaid.length === 1 ? 'Both' : 'All'} answers were judged, and the stricter outcome stands.`;
  if (each.length === 1) return { ...each[0]!.detail, facts };

  const at = (d: EvaluationDetail): number => { const i = ruleSet.rules.findIndex((r) => r.id === d.evaluation.ruleId); return i !== -1 ? i : ruleSet.rules.length + (d.outcome.stage === 'default' ? 1 : 0); };
  const { name, detail } = each.reduce((a, b) => {
    const [x, y] = [a.detail, b.detail];
    const more = STRICTNESS.indexOf(y.evaluation.decision) - STRICTNESS.indexOf(x.evaluation.decision)
      || (y.evaluation.approvals?.count ?? 0) - (x.evaluation.approvals?.count ?? 0) || at(x) - at(y);
    return more > 0 ? b : a;
  });
  const { approvals: own, ...said } = detail.evaluation;
  const items = new Set(each.map((e) => e.name)).size;
  const by = (items > 1 || assumed === '' ? ` This is the strictest answer of ${items} items that were judged one by one: ${name}.` : '') + assumed;
  if (said.decision !== 'require_approval') return { ...detail, evaluation: { ...said, reason: said.reason + by }, facts, decidedBy: name };
  const people = each.filter((e) => e.detail.evaluation.decision === 'require_approval').map((e) => e.detail.evaluation.approvals);
  const approvals = people.reduce<ApprovalRequirement | undefined>(together, undefined);
  const raised = approvals !== undefined && (approvals.count !== own?.count || approvals.roles.length !== own.roles.length)
    ? ` All items together: ${approvals.count} approval${approvals.count === 1 ? '' : 's'}, naming ${approvals.roles.join(' and ')}.` : '';
  const outcome: PrecedenceOutcome = approvals === undefined ? detail.outcome : { ...detail.outcome, approvals };
  return {
    ...detail, outcome, facts, decidedBy: name,
    evaluation: {
      ...said, reason: said.reason + by + raised,
      ...(approvals ? { approvals: { count: approvals.count, roles: [...approvals.roles], excludeInitiator: approvals.excludeInitiator } } : {}),
    },
  };
}

/**
 * VR C11 (review 3). No rule hides a matching rule that names kernel payments, wherever it stands: beside the answer in the order of the rules (`first`), each
 * of them is heard, and the strictest answer stands. One that refuses refuses. One that cannot be judged now is waited for, with a price and without one,
 * unless it could only ask for what is asked for already. What each of the others asks people for is asked for together.
 */
function withKernelRules(ruleSet: RuleSet, explanations: readonly RuleExplanation[], first: PrecedenceOutcome): PrecedenceOutcome {
  if (first.decision === 'deny') return first;
  const named = ruleSet.rules.flatMap((rule, index) => (rule.when?.kernel !== undefined && rule.then !== 'approve' ? [{ rule, index, e: explanations[index]! }] : []));
  const by = ({ rule, index, e }: (typeof named)[number], decision: PrecedenceDecision, approvals?: ApprovalRequirement): PrecedenceOutcome => ({
    stage: e.matched ? 'rule-match' : 'indeterminate', ruleId: rule.id, decision, rule, ...(approvals ? { approvals } : {}),
    trace: Object.freeze(first.trace.map((t): RuleTraceEntry => (t.index === index ? { ...t, matched: e.matched, status: e.matched ? 'fired' : 'indeterminate' }
      : t.status === 'fired' ? { ...t, status: 'shadowed' } : t))),
  });
  const refusal = named.find(({ rule, e }) => rule.then === 'deny' && e.matched);
  if (refusal !== undefined) return by(refusal, 'deny');
  if (first.decision === 'pending') return first;

  const heard = named.filter(({ e }) => e.matched || e.held === true);
  const approvals = heard.map(({ rule }) => rule.approvals).reduce(together, first.approvals);
  const people = first.decision === 'require_approval' || heard.length > 0;
  const waits = named.find(({ rule, e }) => {
    if (!e.indeterminate || e.held === true) return false;
    return rule.then === 'deny' || !people || !sameAsk(together(approvals, rule.approvals), approvals);
  });
  if (waits !== undefined) return by(waits, 'pending');
  if (first.decision === 'require_approval') return sameAsk(approvals, first.approvals) ? first : { ...first, ...(approvals ? { approvals } : {}) };
  if (heard.length === 0) return first;
  return by(heard.reduce((a, b) => ((b.rule.approvals?.count ?? 0) > (a.rule.approvals?.count ?? 0) ? b : a)), 'require_approval', approvals);
}

function evaluateOne(ruleSet: RuleSet, req: PolicyRequest, facts: Facts, context: PolicyContext | undefined): EvaluationDetail {
  // Every rule is explained, including those below the winner. The evaluator could short-circuit at
  // the first match; it does not, because the cost is a handful of string comparisons and the benefit
  // is that Simulate gets the full picture from the same call that made the decision, rather than from
  // a second code path that might disagree with it.
  const explanations = ruleSet.rules.map((rule) => explainRule(rule, ruleSet, facts, context));
  const kernel = facts.kernel?.status === 'payment' || facts.kernel?.status === 'control';
  const mayNotApprove = (rule: Rule): string | null => (rule.then === 'approve' ? kernelNeedsPerson(facts.kernel, rule.when, facts.legs.amounts.length, req) : null);
  const floor = new Map<string, 'held' | 'matched'>();
  for (const [i, rule] of ruleSet.rules.entries()) {
    const e = explanations[i]!;
    if (e.held) floor.set(rule.id, 'held');
    else if (e.matched && (e.open || (kernel && mayNotApprove(rule) !== null))) floor.set(rule.id, 'matched');
  }
  const matchedRuleIds = explanations.filter((e) => e.matched && !floor.has(e.ruleId)).map((e) => e.ruleId);
  const indeterminateRuleIds = explanations.filter((e) => e.indeterminate && !floor.has(e.ruleId)).map((e) => e.ruleId);
  const select = (unpricedLegs: unknown): PrecedenceOutcome =>
    holdForPeople(ruleSet, selectByPrecedence({ ruleSet, unpricedLegs, matchedRuleIds, indeterminateRuleIds }), floor);

  const first = select(facts.unpricedLegs);
  // VR C11 (review 1, D2). A kernel payment with a call nobody can price: a rule that refuses it, or that asks for its own people, is not lost under the
  // override, nor is one that waits for its answer (review 4, F2). An approving rule still is, and an override that denies stays a denial.
  const overridden = first.stage === 'unpriced-override' && facts.kernel?.status === 'payment';
  const priced = overridden ? select(undefined) : first;
  const stands = priced.stage !== 'default' && (priced.decision === 'deny' || (first.decision === 'require_approval'
    && (priced.decision === 'pending' || (priced.decision === 'require_approval' && priced.rule?.then !== 'approve'))));
  const found = stands ? priced : first;
  // Under the override people decide although a rule could not be judged, so what that rule asks for is asked for too, down to the first rule that decides.
  let chosen: PrecedenceOutcome = found;
  if (overridden && found === first && found.decision === 'require_approval') {
    const end = ruleSet.rules.findIndex((r, i) => explanations[i]!.matched && !floor.has(r.id) && r.then !== 'approve');
    const approvals = ruleSet.rules.slice(0, end === -1 ? undefined : end + 1)
      .filter((r, i) => r.then !== 'deny' && r.then !== 'approve' && (explanations[i]!.matched || explanations[i]!.indeterminate))
      .map((r) => r.approvals).reduce(together, undefined);
    if (approvals !== undefined) chosen = { ...found, approvals };
  }
  // VR C11 (T-131). The rule stands as the one that matched, but its approve is not one for this transaction: a person decides, and the reason says why.
  const mayNot = chosen.rule === null || chosen.decision === 'pending' ? null : mayNotApprove(chosen.rule);
  const outcome = kernel ? withKernelRules(ruleSet, explanations, mayNot === null ? chosen : { ...chosen, decision: 'require_approval' }) : mayNot === null ? chosen : { ...chosen, decision: 'require_approval' as const };
  const person = outcome.ruleId === chosen.ruleId ? mayNot : null;
  const asked = outcome.approvals !== undefined && outcome.approvals !== outcome.rule?.approvals ? ` ${approvalsSentence(outcome.approvals)}` : '';
  // People decide under the override, and they are told which question about the payees has no answer.
  const unanswered = overridden && outcome.stage === 'unpriced-override'
    ? explanations.filter((e) => e.indeterminate).flatMap((e) => e.predicates.filter((p) => p.unknown && PAYEE_PREDICATES.includes(p.predicate)).map((p) => ` Rule ${e.ruleId} could not be evaluated: ${p.clause}.`)).join('')
    : '';

  const evaluation: Evaluation = {
    decision: outcome.decision,
    ruleId: outcome.ruleId,
    reason: person === null
      ? reasonFor(outcome, ruleSet, facts, explanations) + unanswered + (kernel && outcome.stage !== 'default' ? asked : '')
      : `Rule ${outcome.ruleId} (${outcome.rule!.description}) approves by itself, but not here: ${person}. A human decision is required. Decided under rule set ${ruleSet.version}.${asked}`,
    ...(outcome.approvals
      ? {
          approvals: {
            count: outcome.approvals.count,
            roles: [...outcome.approvals.roles],
            excludeInitiator: outcome.approvals.excludeInitiator,
          },
        }
      : {}),
    ruleSetVersion: ruleSet.version,
  };

  return { evaluation, outcome, trace: outcome.trace, explanations, facts };
}

/** Runbook B Phase 1's signature, exactly. Pure, synchronous, total. */
export function evaluate(ruleSet: RuleSet, req: PolicyRequest, context?: PolicyContext): Evaluation {
  return evaluateDetailed(ruleSet, req, context).evaluation;
}
