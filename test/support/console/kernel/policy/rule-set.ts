/**
 * The rule-set schema. Runbook B, Phase 0.
 *
 * THE SCHEMA IS THE VALIDATOR, not a document about one. Everything a rule set is allowed to say is
 * said here in zod, once, and there is no second place — no hand-written checker, no "we also verify
 * X in the loader" — that could drift from it. `parseRuleSet` is the only way to obtain a `RuleSet`,
 * so a rule set that reached the evaluator is a rule set this file admitted.
 *
 * ── What a rule set looks like ────────────────────────────────────────────────────────────────────
 *
 *   version: 1
 *   rules:
 *     - id: R1
 *       description: "Routine settlement inside limits"
 *       when: { network: ethereum, maxValue: "10000", targetIn: counterparty-allowlist }
 *       then: approve
 *
 *     - id: R2
 *       description: "Large value needs two humans"
 *       when: { minValue: "10000" }
 *       then: require_approval
 *       approvals: { count: 2, roles: [risk-officer], excludeInitiator: true }
 *
 *   default: require_approval          # MUST be deny or require_approval
 *
 *   lists:
 *     counterparty-allowlist: ["0xabc…", "0xdef…"]
 *
 * The full semantics — what each predicate compares against, and in what order rules are considered —
 * are in docs/POLICY-SCHEMA.md. That page and this file are meant to be read together; the precedence
 * order itself lives in `./precedence.ts` so that it, too, exists in exactly one place.
 *
 * ── What this schema REFUSES, and why the refusal is here ─────────────────────────────────────────
 *
 * There are no operators. No arithmetic, no nested AND/OR, no template expressions, no user-supplied
 * code. A `when` is a flat set of at most seven named predicates, ANDed, and that is the whole
 * language. Every request to add "just one more operator" arrives attached to a real customer and
 * sounds reasonable, and each one moves this toward an expression language. An expression language in
 * a compliance product becomes an unreviewable liability: it cannot be diffed meaningfully, it cannot
 * be explained to an auditor, and it eventually executes something nobody intended. The escape hatch
 * for a customer who needs real logic already exists and is untouched — replace the signer's one
 * function, or point `policy.adapter_module` at your own approvals API. So the refusal belongs in the
 * schema, where it is mechanical, rather than in a code review, where it is a matter of somebody's
 * resolve at the time.
 *
 * ── Two rejections that are not obviously about safety, and are ───────────────────────────────────
 *
 * A rule whose `when` is empty is refused. It would match every transaction, which makes it a default
 * written in the wrong place — and `then: approve` on it is `default: approve` wearing a disguise,
 * with none of the review that the real `default:` key attracts. Defaults are stated in `default:`.
 *
 * A list with no entries is refused. `targetIn: <empty>` matches nothing and `targetNotIn: <empty>`
 * matches everything, so an empty list quietly turns a rule into one of two extremes. Both extremes
 * are fail-closed, so neither is a security hole — but both are almost always a half-finished edit,
 * and Phase 3 shows this file to a second approver who should not have to notice it.
 */
import { load as loadYaml, YAMLException } from 'js-yaml';
import { z } from 'zod';
import { describeAmountProblem, parseAmount } from './amount.js';
import { KERNEL_RULE_KINDS, type KernelRuleKind } from './kernel-fact.js';
import { TRANSACTION_DECLARATION_KINDS, type TransactionDeclarationKind } from './transaction-declared.js';

/* ══════════════════════════════════════════════════════════════════════════════════════════════════
 *  The vocabulary
 * ══════════════════════════════════════════════════════════════════════════════════════════════════ */

/**
 * Every predicate there is. Seven in the runbook; nine now, and each addition had to be argued.
 *
 * Exported as a value because the error message for an unknown predicate lists them, the schema
 * builds itself from the same names, and docs/POLICY-SCHEMA.md is checked against this array by test.
 * Three copies of a list of nine strings is how the tenth one gets added by accident.
 */
export const PREDICATE_NAMES = [
  'network',
  'minValue',
  'maxValue',
  'maxAllowance',
  'targetIn',
  'targetNotIn',
  'accountIn',
  'bodyType',
  'calldata',
  // Phase 6 (contract §3). Each reads a fact the signer decoded or the seat's service gathered; none
  // reads prose. Facts the service could not establish make the predicate UNKNOWN, and a rule with an
  // unknown predicate yields `pending` — never approve, never deny.
  'selfCall',
  'targetKnown',
  'expiresWithin',
  'declared',
  'acceptance',
  'acceptanceFirmNotIn',
  'provider',
  'payeeHolderStatus',
  'newPayee',
  // Phase 9 (G-52). Reads the signer's pinned-ABI decode of `setHolderStatus` calls and this seat's
  // holder-registration declarations; a request whose calls arrive only as prose is UNKNOWN.
  'registrationDeclared',
  // EWA-3. Reads the signer's pinned-ABI decode of `mint` calls, this seat's issuance/v1 declarations and
  // the token's referenceUsed record; a request whose calls arrive only as prose is UNKNOWN.
  'issuanceDeclared',
  // EWA-3 (EWA-F103 a, EWA-F116). This seat's transaction declaration for exactly the request's transaction hash:
  // an account creation, an authority change or a pending rejection, declared before the seat first saw it.
  'transactionDeclared',
  // VR C11 (T-131). What this console read in the transaction itself: a payment of a kernel account, or a change of who controls one.
  // An `approve` rule covers a kernel payment only when it names it here.
  'kernel',
  // VR T-362. Whether the header of that kernel intent names further key books that must approve this one payment.
  // An `approve` rule covers such a payment only when it says `furtherApprovers: true`.
  'furtherApprovers',
] as const;

export type PredicateName = (typeof PREDICATE_NAMES)[number];

/** The three verbs. `require_approval` is the seam to Runbook A; there is no fourth. */
export const DECISIONS = ['approve', 'deny', 'require_approval'] as const;
export type RuleDecision = (typeof DECISIONS)[number];

/**
 * What a rule set may fall back to when nothing matched, and what an unpriced transaction may be
 * forced to. `approve` is deliberately absent from both.
 */
export const SAFE_DECISIONS = ['deny', 'require_approval'] as const;
export type SafeDecision = (typeof SAFE_DECISIONS)[number];

/**
 * Rule ids the evaluator uses for outcomes that did not come from a rule. A rule may not claim one:
 * `Evaluation.ruleId` would then be ambiguous, and Runbook C's report reads that field to say which
 * rule decided. Both begin with an underscore, which `RULE_ID_PATTERN` forbids — this array is the
 * explanation and the test's reference, not a second gate.
 */
export const RESERVED_RULE_IDS = ['__unpriced__', '__default__'] as const;

/**
 * Rule ids: short, stable, and safe to render anywhere. A rule id is quoted into the `reason`
 * sentence an auditor reads and stored in the receipt, so it stays inside a conservative character
 * set rather than carrying whatever a YAML string can hold.
 */
export const RULE_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

/** List names: referenced from a `when`, so the same conservative shape as a rule id. */
export const LIST_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

/**
 * A rule's `description` is required, and must be a sentence rather than a word.
 *
 * The runbook's own example carries one on every rule, and Phase 1 quotes it into the `reason` that
 * is persisted verbatim into the receipt. A rule that cannot say in the author's own words what it is
 * for is a rule nobody can defend in an audit — and "R2" is exactly the reason text the Shared
 * Contract forbids.
 */
export const MIN_DESCRIPTION_LENGTH = 8;

/* ══════════════════════════════════════════════════════════════════════════════════════════════════
 *  The parsed shape
 * ══════════════════════════════════════════════════════════════════════════════════════════════════ */

/** How many approvals a `require_approval` rule demands, and from whom. */
export interface ApprovalRequirement {
  readonly count: number;
  readonly roles: readonly string[];
  readonly excludeInitiator: boolean;
}

/** The flat, ANDed predicate set. Every field optional; at least one present. */
export interface When {
  readonly network?: string;
  readonly minValue?: string;
  readonly maxValue?: string;
  /**
   * The largest allowance this rule will approve, IN WHOLE UNITS of the granted asset.
   *
   * Not base units, unlike `minValue` and `maxValue`, and the difference is deliberate — see the note
   * on the schema field below and docs/POLICY-SCHEMA.md.
   */
  readonly maxAllowance?: string;
  readonly targetIn?: string;
  readonly targetNotIn?: string;
  readonly accountIn?: string;
  readonly bodyType?: string;
  /** VR C11. `payment`: the transaction is a payment of a kernel account; `control`: it changes who controls one. */
  readonly kernel?: KernelRuleKind;
  /** VR T-362. Whether a kernel intent names further key books that must approve it too. No kernel intent matches neither value. */
  readonly furtherApprovers?: boolean;
  readonly calldata?: 'present' | 'absent';
  /** Phase 6. `PolicyRequest.selfCall`. Absent on the wire → unknown. */
  readonly selfCall?: boolean;
  /** Phase 6. `PolicyRequest.targetKnown`. Absent on the wire → unknown. */
  readonly targetKnown?: boolean;
  /** Phase 6. Seconds: matches when `header.expiresAt` is at most this far away (or already past). */
  readonly expiresWithin?: number;
  /** Phase 6. Whether a stored instruction declaration for this seat matches the request. */
  readonly declared?: boolean;
  /** Phase 6. Whether the request carries the signer's `acceptance` fact. */
  readonly acceptance?: 'present' | 'absent';
  /** Phase 6. Matches when `acceptance.firm` (lowercased) is NOT in the named list (absent acceptance → matches). */
  readonly acceptanceFirmNotIn?: string;
  /** Phase 6. A field of a bound provider's answer, compared with exactly one of eq / gte / lte. */
  readonly provider?: ProviderPredicate;
  /** Phase 6. FDBUSD `holderStatus(payee)` via the signer relay, compared with eq or notEq. */
  readonly payeeHolderStatus?: { readonly eq?: string; readonly notEq?: string };
  /** Phase 6. Whether the payee has never been approved before by this seat. */
  readonly newPayee?: boolean;
  /**
   * Phase 9 (G-52). Whether every decoded call is a `setHolderStatus(address,uint8)` that this seat's
   * current holder-registration declaration vouches for. See `./registration.ts`.
   */
  readonly registrationDeclared?: boolean;
  /**
   * EWA-3. Whether every decoded call is a `mint(address,uint256,bytes32)` that this seat's issuance/v1
   * declaration names exactly (holder, amount, reference) under a reference the token has not used. See `./issuance.ts`.
   */
  readonly issuanceDeclared?: boolean;
  /**
   * EWA-3 (EWA-F103 a, EWA-F116). Whether this seat holds a declaration of that kind for exactly this transaction
   * hash, on its principal, of the body type the kind names. See `./transaction-declared.ts`.
   */
  readonly transactionDeclared?: TransactionDeclarationKind;
}

export interface ProviderPredicate {
  readonly name: string;
  readonly field: string;
  readonly eq?: string | number | boolean;
  readonly gte?: number;
  readonly lte?: number;
}

/** Phase 6 (A2). The required-party rule. See docs/POLICY-SCHEMA.md#requiresparty. */
export interface RequiresParty {
  readonly category: string;
  /** Minor units, compared with the declared instruction's `amount` (strictly greater). */
  readonly amountGt: number;
  /** Name of a list of approved firm key BOOK urls. */
  readonly approvedBooks: string;
}

export interface Rule {
  readonly id: string;
  readonly description: string;
  /** Empty (frozen `{}`) on a `requiresParty` rule, which has no `when`. */
  readonly when: When;
  /** `deny` on a `requiresParty` rule: what it does when the required party is missing. */
  readonly then: RuleDecision;
  /** Present only on a `require_approval` rule; the schema refuses it on the other two. */
  readonly approvals?: ApprovalRequirement;
  /** Phase 6. Present instead of `when`/`then`. */
  readonly requiresParty?: RequiresParty;
}

/**
 * A validated rule set.
 *
 * NOTE THE TWO VERSIONS, which are different things and are both called "version" by their
 * respective specifications:
 *
 *   formatVersion   the `version: 1` key IN the document — which revision of THIS SCHEMA the file is
 *                   written against. Pinned to 1. A file claiming 2 is refused rather than read
 *                   optimistically, because an old evaluator quietly misreading a newer format is a
 *                   wrong decision that looks like a right one.
 *
 *   version         the identity of this rule set — `rule_set.version` in Phase 3's table, e.g.
 *                   "2026-08-20.3". It is stamped onto every `Evaluation` and is how Runbook C
 *                   answers "under what rule was this decided". It is supplied by the CALLER, not by
 *                   the document, because the document does not know which row it is.
 *
 * `version` being a required argument to `parseRuleSet` is deliberate and structural: there is no way
 * to hold a `RuleSet` that has no version, so there is no way for Phase 1 to forget to stamp one.
 * Invariant 6 has no second chance — a decision recorded without the rule-set version leaves a hole in
 * the audit record that cannot be backfilled — so it is enforced by the type, not by remembering.
 */
export interface RuleSet {
  readonly formatVersion: 1;
  readonly version: string;
  readonly rules: readonly Rule[];
  readonly default: SafeDecision;
  /** Phase 6. From the object form `default: { require_approval: { count, roles } }`. */
  readonly defaultApprovals?: ApprovalRequirement;
  readonly lists: Readonly<Record<string, readonly string[]>>;
  /**
   * What `unpricedLegs > 0` forces. `require_approval` unless the author says `deny`.
   *
   * This is NOT an opt-out and the schema gives it no third value: `approve` is unrepresentable. The
   * runbook says the override "forces require_approval or deny", so the choice between those two is
   * the author's — an institution that wants an unpriceable transaction to die immediately rather
   * than reach a queue can say so, and neither answer signs anything.
   */
  readonly onUnpricedLegs: SafeDecision;
}

/** One thing wrong with a rule set, located. */
export interface RuleSetProblem {
  /** Where, in the document's own terms: `rules[1].when.maxValue`, `lists.allowlist[2]`, `default`. */
  readonly path: string;
  readonly message: string;
}

export type RuleSetParse =
  | { readonly ok: true; readonly ruleSet: RuleSet }
  | { readonly ok: false; readonly problems: readonly RuleSetProblem[] };

/** Render problems for a log line or a CLI. The editor in Phase 3 wants the structured form instead. */
export function formatProblems(problems: readonly RuleSetProblem[]): string[] {
  return problems.map((p) => (p.path ? `${p.path}: ${p.message}` : p.message));
}

/* ══════════════════════════════════════════════════════════════════════════════════════════════════
 *  The zod schema
 * ══════════════════════════════════════════════════════════════════════════════════════════════════ */

const PREDICATE_LIST = PREDICATE_NAMES.join(', ');

/**
 * An amount as authored: a quoted decimal string, compared as a big integer.
 *
 * `z.string()` first, so an unquoted YAML number reports "must be a decimal string in quotes" rather
 * than zod's "Expected string, received number". That distinction is the whole point of the field:
 * YAML parses `maxValue: 10000000000000000000` into a float64 and loses the last three digits before
 * this schema ever sees it, so the quotes are load-bearing and the message has to say so.
 */
const amountSchema = z.preprocess(
  // Phase 6: the seat contract writes limits unquoted (`maxValue: 5000000`). A YAML integer that is a
  // SAFE integer arrived exactly, so it is carried as its decimal string. Anything else numeric — a
  // float, or an integer past 2^53 − 1 that YAML has already rounded — is still refused below.
  (v) => (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? String(v) : v),
  z
  .string({
    required_error: 'is required',
    invalid_type_error: 'must be a decimal string in quotes, not a number — an unquoted YAML number is parsed as a float and loses precision at base-unit scale',
  })
  .superRefine((value, ctx) => {
    const problem = describeAmountProblem(value);
    if (problem) ctx.addIssue({ code: z.ZodIssueCode.custom, message: problem });
  }),
);

const listRefSchema = z
  .string({
    required_error: 'is required',
    invalid_type_error: 'must be the name of a list defined under `lists:`',
  })
  .regex(LIST_NAME_PATTERN, {
    message: 'must be the name of a list defined under `lists:` — letters, digits, dot, dash or underscore, starting with a letter or digit',
  });

const PROVIDER_NAME_PATTERN = /^[a-z0-9][a-z0-9-]{0,63}$/;
const providerPredicateSchema = z
  .object({
    name: z.string().regex(PROVIDER_NAME_PATTERN, 'must be a provider name, e.g. risk-score'),
    field: z.string().regex(/^[A-Za-z0-9_]{1,64}$/, 'must be a top-level field name of the provider answer'),
    eq: z.union([z.string(), z.number(), z.boolean()]).optional(),
    gte: z.number().finite().optional(),
    lte: z.number().finite().optional(),
  })
  .strict()
  .refine((v) => [v.eq, v.gte, v.lte].filter((x) => x !== undefined).length === 1, {
    message: 'must carry exactly one comparison: eq, gte or lte',
  });

const whenSchema = z
  .object({
    /**
     * Compared against `PolicyRequest.chain`. The predicate is called `network` because that is the
     * word a risk officer writing a limit uses; the wire field is called `chain` because that is what
     * the signer emits. The mapping is stated once, here and in docs/POLICY-SCHEMA.md, rather than
     * renaming either side.
     */
    network: z.string({ invalid_type_error: 'must be a network name, e.g. ethereum-sepolia' }).min(1, 'must not be empty').optional(),
    minValue: amountSchema.optional(),
    maxValue: amountSchema.optional(),
    /**
     * The largest allowance this rule will approve — in WHOLE UNITS of whatever the grant is in.
     *
     * ── WHAT IT BOUNDS THAT NO OTHER PREDICATE CAN ──────────────────────────────────────────
     *
     * `calldata` routes a contract call to a person and cannot tell an allowance of one token from
     * an allowance of everything, because it reads presence and never meaning. This reads a FIELD —
     * the spender, the allowance and the asset the allowance is in — so a rule set can finally say
     * "approve small allowances, escalate unlimited ones" without any rule ever parsing a decoded
     * string. E-3 is untouched: presence, never meaning, and now a number beside it.
     *
     * ── WHOLE UNITS, AND THAT IS NOT AN INCONSISTENCY ───────────────────────────────────────
     *
     * `maxValue: "10000"` compares against a bare base-unit integer, so it means a quarter of a
     * dollar in a six-decimal stablecoin and two and a half thousand ringgit in a two-decimal one.
     * The person writing the rule has no way to know what they authorised, which is the defect
     * docs/TODO.md T16 exists to fix and Runbook E was written for.
     *
     * Writing a second amount predicate the same way would reproduce that bug one level up, on the
     * number that decides whether an unbounded authority is granted automatically. So this one is
     * scaled: `maxAllowance: "10000"` is ten thousand of the asset, whatever its decimals are, and
     * it means the same thing for every asset it meets.
     *
     * ── AND IT REFUSES TO GUESS ─────────────────────────────────────────────────────────────
     *
     * When the allowance is known and the asset is not, the predicate does NOT match — it does not
     * fall back to comparing base units, because that is exactly the comparison that means something
     * different for every asset. Invariant E-6: unknown yields the stricter path. The trace says so
     * in a sentence, because the alternative is a rule author believing their limit was applied.
     *
     * ── UNLIMITED IS NOT A NUMBER THIS CAN BOUND ────────────────────────────────────────────
     *
     * An allowance at 2^256 − 1 is not a quantity, it is the absence of a limit. No `maxAllowance`
     * matches it — not even one written as 2^256 − 1 — because a comparison against a sentinel is
     * arithmetic over something that is not an amount. It falls through to whatever the rule set
     * says about calls it cannot bound, which is where the escalation belongs.
     */
    maxAllowance: amountSchema.optional(),
    targetIn: listRefSchema.optional(),
    targetNotIn: listRefSchema.optional(),
    accountIn: listRefSchema.optional(),
    /**
     * Compared against the transaction's Accumulate body type.
     *
     * KNOWN GAP, carried into Phase 1 and recorded in docs/TODO.md: the signer holds `bodyType` on
     * `ResolvedTx` but does not put it on the `PolicyRequest` it sends, so today there is nothing on
     * the wire for this predicate to compare against and a rule using it can never fire. It is in the
     * schema because the runbook names it as one of the seven; making it useful is a one-line decoder
     * change in the signer, which — per Runbook B's own rule — is a conversation, not a workaround.
     */
    bodyType: z.string({ invalid_type_error: 'must be a transaction body type, e.g. sendTokens' }).min(1, 'must not be empty').optional(),
    /**
     * Whether the transaction carries calldata at all: `present` or `absent`.
     *
     * ── THE PREDICATE THAT BOUNDS WHAT A VALUE THRESHOLD CANNOT ─────────────────────────────
     *
     * Every other gate in this language is about the amount that moves. A contract call is a
     * transaction whose risk need not be in its amount at all: an ERC-20 `approve` of the maximum
     * uint256 moves ZERO and hands somebody the right to move everything, later, without asking
     * again. Walk that through a rule set gated on `maxValue` and it is auto-approved as small.
     *
     * So a rule set can now say the thing a bank asks for first — every contract call is seen by a
     * person — which until this predicate existed could not be written at all. The demo cited such
     * a rule in an evidence document before it could be expressed; an unbriefed auditor found the
     * discrepancy in under four minutes.
     *
     * ── PRESENCE, NEVER MEANING. THE DISTINCTION IS THE WHOLE DESIGN ────────────────────────
     *
     * `bodyType` above is deliberately never inferred from `calldataDecoded`, because guessing what
     * a transaction IS from a sentence written for a human is the workaround Runbook B forbids.
     * This predicate does not do that and must never be extended to. It reads one fact — is there
     * calldata — and nothing about what the calldata says. The string is attacker-influenceable
     * prose from a decoder; its PRESENCE is a property of the request.
     *
     * That is also why the answer is not "which function" or "how much allowance": the moment this
     * predicate parses the string, a counterparty chooses the label on their own transaction.
     */
    calldata: z.enum(['present', 'absent'], {
      invalid_type_error: 'must be `present` or `absent`',
      required_error: 'must be `present` or `absent`',
    }).optional(),
    /* ── Phase 6 (contract §3) ───────────────────────────────────────────────────────────────── */
    selfCall: z.boolean({ invalid_type_error: 'must be true or false' }).optional(),
    targetKnown: z.boolean({ invalid_type_error: 'must be true or false' }).optional(),
    expiresWithin: z
      .number({ invalid_type_error: 'must be a whole number of seconds' })
      .int('must be a whole number of seconds')
      .min(1, 'must be at least 1 second')
      .optional(),
    declared: z.boolean({ invalid_type_error: 'must be true or false' }).optional(),
    acceptance: z.enum(['present', 'absent'], { invalid_type_error: 'must be `present` or `absent`' }).optional(),
    acceptanceFirmNotIn: listRefSchema.optional(),
    provider: providerPredicateSchema.optional(),
    payeeHolderStatus: z
      .object({
        eq: z.string().min(1).optional(),
        notEq: z.string().min(1).optional(),
      })
      .strict()
      .refine((v) => (v.eq === undefined) !== (v.notEq === undefined), { message: 'must carry exactly one of eq or notEq' })
      .optional(),
    newPayee: z.boolean({ invalid_type_error: 'must be true or false' }).optional(),
    /* ── Phase 9 (G-52) ──────────────────────────────────────────────────────────────────────── */
    registrationDeclared: z.boolean({ invalid_type_error: 'must be true or false' }).optional(),
    /* ── EWA-3 ───────────────────────────────────────────────────────────────────────────────── */
    issuanceDeclared: z.boolean({ invalid_type_error: 'must be true or false' }).optional(),
    kernel: z.enum(KERNEL_RULE_KINDS, { errorMap: () => ({ message: `must be one of ${KERNEL_RULE_KINDS.join(', ')}` }) }).optional(),
    furtherApprovers: z.boolean({ invalid_type_error: 'must be true or false' }).optional(),
    transactionDeclared: z.enum(TRANSACTION_DECLARATION_KINDS, { errorMap: () => ({ message: `must be one of ${TRANSACTION_DECLARATION_KINDS.join(', ')}` }) }).optional(),
  })
  .strict()
  .superRefine((when, ctx) => {
    const present = PREDICATE_NAMES.filter((name) => when[name] !== undefined);

    // An empty `when` matches everything, which makes it a default in the wrong place. See the file
    // header: `when: {}` with `then: approve` is `default: approve` by another spelling.
    if (present.length === 0) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: `must name at least one predicate (${PREDICATE_LIST}); a rule with no predicates matches every transaction, which is what \`default:\` is for`,
      });
      return;
    }

    // An unsatisfiable rule is dead policy. `minValue` asks whether SOME leg reaches m; `maxValue`
    // asks whether EVERY leg stays at or under M. With m > M the first demands a leg above M and the
    // second forbids one, so the rule can never fire — and a rule that never fires in a compliance
    // file reads, to everyone but the evaluator, as a control that is running.
    const min = when.minValue === undefined ? null : parseAmount(when.minValue);
    const max = when.maxValue === undefined ? null : parseAmount(when.maxValue);
    if (min !== null && max !== null && min > max) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['minValue'],
        message: `minValue ${when.minValue} is above maxValue ${when.maxValue}, so this rule can never match`,
      });
    }

    // Same list on both sides is "in the list and not in the list" — never true. Two DIFFERENT lists
    // is a legitimate thing to say (on the approved list and not on the sanctions list), so only the
    // identical case is refused.
    if (when.targetIn !== undefined && when.targetIn === when.targetNotIn) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['targetNotIn'],
        message: `targetIn and targetNotIn both name "${when.targetIn}", so this rule can never match`,
      });
    }
  });

const approvalsSchema = z
  .object({
    count: z
      .number({ required_error: 'is required', invalid_type_error: 'must be a whole number' })
      .int('must be a whole number')
      .min(1, 'must be at least 1'),
    roles: z
      .array(z.string({ invalid_type_error: 'must be a role name' }).min(1, 'must not be empty'), {
        required_error: 'is required',
        invalid_type_error: 'must be a list of role names',
      })
      .min(1, 'must name at least one role')
      .superRefine((roles, ctx) => {
        const seen = new Set<string>();
        roles.forEach((role, i) => {
          const key = role.toLowerCase();
          if (seen.has(key)) {
            ctx.addIssue({ code: z.ZodIssueCode.custom, path: [i], message: `duplicate role "${role}"` });
          }
          seen.add(key);
        });
      }),
    /**
     * Defaults to true. Separation of duties is the safe side of this switch, so leaving the key out
     * gets you the control rather than losing it — an omission should never be the permissive answer.
     */
    excludeInitiator: z.boolean({ invalid_type_error: 'must be true or false' }).default(true),
  })
  .strict();

const ruleSchema = z
  .object({
    id: z
      .string({ required_error: 'is required', invalid_type_error: 'must be a string' })
      .regex(RULE_ID_PATTERN, {
        message: 'must be 1–64 characters of letters, digits, dot, dash or underscore, starting with a letter or digit (ids beginning with "_" are reserved for __unpriced__ and __default__)',
      }),
    description: z
      .string({ required_error: 'is required — every rule says in the author\'s own words what it is for, because that sentence is what an auditor reads', invalid_type_error: 'must be a string' })
      .trim()
      .min(MIN_DESCRIPTION_LENGTH, `must be at least ${MIN_DESCRIPTION_LENGTH} characters — a sentence, not a label`),
    when: whenSchema.optional(),
    then: z.unknown().superRefine((value, ctx) => {
      if (value === undefined) return; // required-ness depends on requiresParty; checked on the rule
      const schema = typeof value === 'object' && value !== null && !Array.isArray(value)
        ? REQUIRE_APPROVAL_OBJECT
        : z.string({ invalid_type_error: `must be one of ${DECISIONS.join(', ')}` }).superRefine((v, c) => {
            if (!(DECISIONS as readonly string[]).includes(v)) {
              c.addIssue({ code: z.ZodIssueCode.custom, message: `must be one of ${DECISIONS.join(', ')} — there is no fourth verb` });
            }
          });
      const r = schema.safeParse(value);
      if (!r.success) for (const issue of r.error.issues) ctx.addIssue({ ...issue, path: issue.path } as z.IssueData);
    }),
    approvals: approvalsSchema.optional(),
    requiresParty: z
      .object({
        category: z.string().min(1, 'must not be empty'),
        amountGt: z.number({ invalid_type_error: 'must be a whole number of minor units' }).int().min(0),
        approvedBooks: listRefSchema,
      })
      .strict()
      .optional(),
  })
  .strict()
  .superRefine((rule, ctx) => {
    if (rule.requiresParty !== undefined) {
      if (rule.when !== undefined || rule.then !== undefined || rule.approvals !== undefined) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['requiresParty'],
          message: 'a requiresParty rule carries no when, then or approvals: it denies when the required party is missing and yields pending while an acceptance is pending',
        });
      }
      return;
    }
    if (rule.when === undefined) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['when'], message: 'is required' });
    }
    if (rule.then === undefined) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['then'], message: 'is required' });
      return;
    }
    if (typeof rule.then === 'object' && rule.approvals !== undefined) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['approvals'],
        message: 'approvals are already given in `then: { require_approval: … }`; say it once',
      });
    }
    // VR C11 (T-131). Whoever controls a kernel account can move all it holds, so no rule approves a change of that: refused here rather than ignored.
    if (rule.when?.kernel === 'control' && String(rule.then) === 'approve') {
      ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['then'], message: 'a change of who controls a kernel account is never approved by a rule; use deny or require_approval' });
    }
    // Approvals on an `approve` or `deny` rule would be silently ignored, and an author who wrote
    // "count: 2" and saw it accepted would reasonably believe two people were being required.
    if (rule.approvals !== undefined && typeof rule.then === 'string' && rule.then !== 'require_approval') {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['approvals'],
        message: `only a \`require_approval\` rule can require approvals; this rule is \`then: ${rule.then}\``,
      });
    }
  });

/**
 * `default:`, and the one rejection the runbook singles out.
 *
 * A schema that permits `default: approve` will eventually see it used at 2am — as a temporary
 * unblock during an incident, by somebody who means to put it back. Fail-closed is the property the
 * product is sold on, and the only version of it that survives an incident is the one that is
 * unrepresentable rather than discouraged. So this is a rejection, not a warning.
 */
const DEFAULT_APPROVE_MESSAGE =
  'a rule set may not default to `approve`. The default is what fires when NO rule matched — a transaction nobody wrote a rule about — and auto-approving that is fail-open. Use `require_approval` to send it to a human, or `deny` to refuse it. If a class of transaction should be auto-approved, write a rule that says which.';

const defaultStringSchema = z
  .string({
    required_error: 'a rule set must state an explicit `default:` — `deny` or `require_approval`. Leaving it out would make the fallback implicit, and the fallback is the branch that decides everything nobody thought about.',
    invalid_type_error: 'must be `deny` or `require_approval`',
  })
  .superRefine((value, ctx) => {
    if (value === 'approve') {
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: DEFAULT_APPROVE_MESSAGE });
    } else if (!(SAFE_DECISIONS as readonly string[]).includes(value)) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'must be `deny` or `require_approval`' });
    }
  });

/**
 * Phase 6: a verb, or the object form `{ require_approval: { count, roles } }`. Validated by whichever
 * schema the value's SHAPE selects, so the string form keeps every message it had (a union would bury
 * `DEFAULT_APPROVE_MESSAGE` under "invalid input").
 */
const REQUIRE_APPROVAL_OBJECT = z.object({ require_approval: approvalsSchema }).strict();
function verbOrRequireApproval(verb: z.ZodTypeAny, required: string) {
  return z.unknown().superRefine((value, ctx) => {
    if (value === undefined) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: required });
      return;
    }
    const schema = typeof value === 'object' && value !== null && !Array.isArray(value) ? REQUIRE_APPROVAL_OBJECT : verb;
    const r = schema.safeParse(value);
    if (!r.success) for (const issue of r.error.issues) ctx.addIssue({ ...issue, path: issue.path } as z.IssueData);
  });
}

const defaultDecisionSchema = verbOrRequireApproval(
  defaultStringSchema,
  'a rule set must state an explicit `default:` — `deny` or `require_approval`. Leaving it out would make the fallback implicit, and the fallback is the branch that decides everything nobody thought about.',
);

const onUnpricedLegsSchema = z
  .string({ invalid_type_error: 'must be `deny` or `require_approval`' })
  .superRefine((value, ctx) => {
    if (value === 'approve') {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: 'a transaction with unpriced legs may never be auto-approved. `values` is INCOMPLETE when `unpricedLegs > 0`, so every amount the system can read being under a limit says nothing about the leg it could not read. Choose `require_approval` or `deny`.',
      });
    } else if (!(SAFE_DECISIONS as readonly string[]).includes(value)) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'must be `deny` or `require_approval`' });
    }
  })
  .default('require_approval');

const listSchema = z
  .array(z.string({ invalid_type_error: 'must be a string — quote addresses and account URLs' }).trim().min(1, 'must not be empty'), {
    invalid_type_error: 'must be a list of entries',
  })
  .min(1, 'must have at least one entry; an empty list makes `targetIn` match nothing and `targetNotIn` match everything, which is almost always a half-finished edit')
  .superRefine((entries, ctx) => {
    // Case-folded, because comparison at evaluation time is case-insensitive: an EIP-55 checksummed
    // address and its lowercase form are the same counterparty, and listing both is a duplicate that
    // looks like two entries in a diff.
    const seen = new Map<string, number>();
    entries.forEach((entry, i) => {
      const key = entry.toLowerCase();
      const first = seen.get(key);
      if (first !== undefined) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: [i],
          message: `duplicate of entry ${first} ("${entries[first]}"); entries are compared case-insensitively`,
        });
      } else {
        seen.set(key, i);
      }
    });
  });

/**
 * The message for a format version this evaluator does not understand.
 *
 * Reading a `version: 2` file with a `version: 1` evaluator would mean interpreting fields whose
 * meaning has changed, which produces a wrong decision that looks like a right one. Refusing means the
 * previously active version stays in force — invariant 7 — which is the answer that withholds.
 */
const FORMAT_VERSION_MESSAGE =
  'this evaluator reads format `version: 1` only. A file claiming another version is refused rather than read optimistically: an evaluator quietly misreading a newer format produces a wrong decision that looks like a right one.';

const ruleSetDocumentSchema = z
  .object({
    version: z.literal(1, {
      required_error: 'a rule set must declare `version: 1`',
      invalid_type_error: FORMAT_VERSION_MESSAGE,
    }),
    rules: z
      .array(ruleSchema, { required_error: 'is required', invalid_type_error: 'must be a list of rules' })
      .min(1, 'a rule set must have at least one rule; a file with only a default is a switch, not a policy'),
    default: defaultDecisionSchema,
    lists: z.record(z.string().regex(LIST_NAME_PATTERN, 'is not a valid list name — letters, digits, dot, dash or underscore, starting with a letter or digit'), listSchema).default({}),
    onUnpricedLegs: onUnpricedLegsSchema,
  })
  .strict()
  .superRefine((doc, ctx) => {
    // ── Duplicate rule ids ────────────────────────────────────────────────────────────────────────
    // Two rules with one id makes `Evaluation.ruleId` ambiguous, and that field is what Runbook C's
    // report and Phase 2's Simulate both use to say WHICH rule decided. First-match-wins would make
    // the second copy dead code that still reads as a live control.
    const firstSeen = new Map<string, number>();
    doc.rules.forEach((rule, i) => {
      const previous = firstSeen.get(rule.id);
      if (previous !== undefined) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['rules', i, 'id'],
          message: `duplicate rule id "${rule.id}" — already used by rules[${previous}]. Rule ids identify a decision in the audit record and must be unique.`,
        });
      } else {
        firstSeen.set(rule.id, i);
      }
    });

    // ── List references that do not resolve ───────────────────────────────────────────────────────
    // A dangling reference is the failure that matters most in this file. Left to the evaluator it
    // would be a missing list at decision time, and the safe interpretations are contradictory:
    // `targetIn: <missing>` should match nothing while `targetNotIn: <missing>` should match
    // everything. Refusing at parse time means the previously active version stays in force instead
    // (invariant 7), which is the only answer that is right in both directions.
    const defined = new Set(Object.keys(doc.lists));
    const REFERENCING = ['targetIn', 'targetNotIn', 'accountIn', 'acceptanceFirmNotIn'] as const satisfies readonly PredicateName[];
    doc.rules.forEach((rule, i) => {
      const rp = rule.requiresParty;
      if (rp !== undefined && !defined.has(rp.approvedBooks)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['rules', i, 'requiresParty', 'approvedBooks'],
          message: `references list "${rp.approvedBooks}", which is not defined under \`lists:\`.`,
        });
      }
      for (const predicate of REFERENCING) {
        const name = rule.when?.[predicate];
        if (name !== undefined && !defined.has(name)) {
          const known = defined.size ? `Defined lists: ${[...defined].sort().join(', ')}.` : 'No lists are defined.';
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: ['rules', i, 'when', predicate],
            message: `references list "${name}", which is not defined under \`lists:\`. ${known}`,
          });
        }
      }
    });
  });

/* ══════════════════════════════════════════════════════════════════════════════════════════════════
 *  Parsing
 * ══════════════════════════════════════════════════════════════════════════════════════════════════ */

/**
 * Constraints on the rule-set IDENTITY — `rule_set.version`, the primary key in Phase 3's table.
 *
 * It is rendered into audit records and quoted in reports, so it stays printable and compact. It is
 * NOT validated for monotonicity here: whether "2026-08-20.3" follows "2026-08-20.2" is the store's
 * business, and this function is pure.
 */
export const VERSION_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/;

export interface ParseOptions {
  /**
   * The identity of this rule set — `rule_set.version`. Stamped onto every `Evaluation`, which is how
   * Runbook C answers "under what rule was this decided". Required: see the note on `RuleSet`.
   */
  version: string;
}

/**
 * Validate an already-parsed rule-set document.
 *
 * Takes `unknown` rather than a YAML string so the schema is independent of the serialisation: the
 * YAML file, the `parsed jsonb` column Phase 3 stores, and a payload pasted into Simulate are all the
 * same object by the time they arrive here, and all three get exactly the same validation.
 */
export function parseRuleSet(document: unknown, opts: ParseOptions): RuleSetParse {
  const versionProblem = describeVersionProblem(opts.version);
  if (versionProblem) return { ok: false, problems: [{ path: 'version', message: versionProblem }] };

  const result = ruleSetDocumentSchema.safeParse(document, { errorMap: ruleSetErrorMap });
  if (!result.success) {
    return { ok: false, problems: toProblems(result.error) };
  }

  const doc = result.data;
  return {
    ok: true,
    ruleSet: Object.freeze({
      formatVersion: 1,
      version: opts.version,
      rules: Object.freeze(doc.rules.map(freezeRule)),
      ...normalizeDefault(doc.default),
      lists: Object.freeze(
        Object.fromEntries(Object.entries(doc.lists).map(([name, entries]) => [name, Object.freeze([...entries])])),
      ),
      onUnpricedLegs: doc.onUnpricedLegs as SafeDecision,
    }),
  };
}

/**
 * Validate a rule set as it is actually authored: YAML text.
 *
 * The YAML layer is deliberately thin and deliberately NOT permissive. js-yaml's default schema is
 * used as-is, which means `maxValue: 10000` arrives here as a NUMBER and is rejected by the amount
 * schema with a message telling the author to quote it. Coercing it to a string instead would be
 * friendlier and wrong: YAML parses a base-unit amount into a float64 and silently loses the low
 * digits before this function is ever called, so by the time we could coerce, the number is already
 * not the number that was written.
 */
export function parseRuleSetYaml(yaml: string, opts: ParseOptions): RuleSetParse {
  let document: unknown;
  try {
    // js-yaml v4's `load` refuses custom types and function tags by default; there is no unsafe
    // schema in play here. Duplicate mapping keys throw rather than silently taking the last one.
    document = loadYaml(yaml);
  } catch (err) {
    const message =
      err instanceof YAMLException
        ? `the file is not valid YAML: ${err.reason}${err.mark ? ` (line ${err.mark.line + 1}, column ${err.mark.column + 1})` : ''}`
        : `the file is not valid YAML: ${err instanceof Error ? err.message : String(err)}`;
    return { ok: false, problems: [{ path: '', message }] };
  }

  if (document === undefined || document === null) {
    return { ok: false, problems: [{ path: '', message: 'the rule set is empty' }] };
  }

  return parseRuleSet(document, opts);
}

type ParsedApprovals = z.infer<typeof approvalsSchema>;

function freezeApprovals(a: ParsedApprovals): ApprovalRequirement {
  // `excludeInitiator` defaults to true; the shape-selected schemas validate without transforming, so
  // the default is applied here rather than trusted to have been.
  return Object.freeze({
    count: a.count,
    roles: Object.freeze([...a.roles]),
    excludeInitiator: a.excludeInitiator ?? true,
  });
}

function normalizeDefault(raw: unknown): { default: SafeDecision; defaultApprovals?: ApprovalRequirement } {
  if (typeof raw === 'object' && raw !== null) {
    const parsed = REQUIRE_APPROVAL_OBJECT.parse(raw);
    return { default: 'require_approval', defaultApprovals: freezeApprovals(parsed.require_approval) };
  }
  return { default: raw as SafeDecision };
}

function freezeRule(rule: z.infer<typeof ruleSchema>): Rule {
  if (rule.requiresParty !== undefined) {
    return Object.freeze({
      id: rule.id,
      description: rule.description,
      when: Object.freeze({}),
      then: 'deny',
      requiresParty: Object.freeze({ ...rule.requiresParty }),
    });
  }
  let then: RuleDecision;
  let approvals: ParsedApprovals | undefined = rule.approvals;
  if (typeof rule.then === 'object' && rule.then !== null) {
    then = 'require_approval';
    approvals = REQUIRE_APPROVAL_OBJECT.parse(rule.then).require_approval;
  } else {
    then = rule.then as RuleDecision;
  }
  const frozen: Rule = {
    id: rule.id,
    description: rule.description,
    when: Object.freeze({ ...(rule.when ?? {}) }) as When,
    then,
    ...(approvals ? { approvals: freezeApprovals(approvals) } : {}),
  };
  return Object.freeze(frozen);
}

function describeVersionProblem(version: unknown): string | null {
  if (typeof version !== 'string' || version === '') {
    return 'a rule set must be given a version before it can be used. Every decision is stamped with it — without one, Runbook C cannot answer "under what rule was this decided", and that gap cannot be backfilled later.';
  }
  if (!VERSION_PATTERN.test(version)) {
    return 'must be 1–64 characters of letters, digits, dot, dash, colon or underscore, starting with a letter or digit';
  }
  return null;
}

/* ══════════════════════════════════════════════════════════════════════════════════════════════════
 *  Turning zod issues into sentences a rule author can act on
 * ══════════════════════════════════════════════════════════════════════════════════════════════════ */

/**
 * Rewrite the two zod defaults whose wording would be unhelpful in a rule file.
 *
 * Everything else already carries a message written at the point of definition. An unrecognized key
 * is worth intercepting because the wording depends on WHERE it appeared: inside a `when` it is an
 * unknown predicate and the fix is to delete it or take the code path, whereas at the top level it is
 * a misspelled section name.
 */
const ruleSetErrorMap: z.ZodErrorMap = (issue, ctx) => {
  // `z.literal` reports a wrong value as `invalid_literal`, which ignores `invalid_type_error`. The
  // only literal in this schema is the format version, and its wording is the part that matters.
  if (issue.code === z.ZodIssueCode.invalid_literal && issue.path.length === 1 && issue.path[0] === 'version') {
    return { message: FORMAT_VERSION_MESSAGE };
  }

  if (issue.code === z.ZodIssueCode.unrecognized_keys) {
    const keys = issue.keys.map((k) => `"${k}"`).join(', ');
    const inWhen = issue.path[issue.path.length - 1] === 'when';
    if (inWhen) {
      return {
        message: `unknown predicate ${keys}. The supported predicates are ${PREDICATE_LIST}, and there are no others — no arithmetic, no nested boolean trees, no expressions. A customer who needs real logic replaces the signer's policy function or points policy.adapter_module at their own approvals API.`,
      };
    }
    return { message: `unknown field ${keys}` };
  }
  return { message: ctx.defaultError };
};

function toProblems(error: z.ZodError): RuleSetProblem[] {
  // De-duplicated, because a `.strict()` object and a `.superRefine()` on the same node can both
  // report the same key, and a rule author reading the same sentence twice starts skimming.
  const seen = new Set<string>();
  const problems: RuleSetProblem[] = [];
  for (const issue of error.issues) {
    const path = renderPath(issue.path);
    const key = `${path} ${issue.message}`;
    if (seen.has(key)) continue;
    seen.add(key);
    problems.push({ path, message: issue.message });
  }
  return problems;
}

/** `['rules', 1, 'when', 'maxValue']` → `rules[1].when.maxValue`, as the author wrote it. */
function renderPath(path: readonly (string | number)[]): string {
  let out = '';
  for (const segment of path) {
    if (typeof segment === 'number') out += `[${segment}]`;
    else out += out === '' ? segment : `.${segment}`;
  }
  return out;
}
