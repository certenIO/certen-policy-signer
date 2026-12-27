/**
 * The precedence order, as code rather than as prose. Runbook B, Phase 0.
 *
 * Three stages, and nothing else decides anything:
 *
 *   1. THE UNPRICED OVERRIDE.  `unpricedLegs > 0` forces `require_approval` or `deny`, overriding
 *      every rule including one that matched. A rule set cannot opt out of it — it can only choose
 *      which of the two safe answers it gets (`onUnpricedLegs`), and `approve` is unrepresentable.
 *
 *   2. RULES, IN FILE ORDER, FIRST MATCH WINS.  The order rules are written in IS the policy. A rule
 *      lower in the file never overrides one above it, so an author reads the file top to bottom and
 *      that is the order it is applied in.
 *
 *   3. THE EXPLICIT DEFAULT.  Nothing matched. `deny` or `require_approval`; never `approve`.
 *
 * WHY THIS FILE HAS NO PREDICATES IN IT. Precedence and matching are separable, and separating them
 * is what lets the ordering be tested before an evaluator exists — the runbook asks for exactly that
 * ("precedence order documented in one page and covered by tests BEFORE any evaluator exists"). The
 * caller says which rules matched; this file says which of them wins and why. In Phase 1 the
 * evaluator supplies `matchedRuleIds` from the predicate layer and consumes the outcome, rather than
 * re-implementing the ordering alongside it — so there is one precedence order in the codebase, not
 * one in the evaluator and one in Simulate that agree until they do not.
 *
 * PURE. No I/O, no clock, no randomness. Phase 1's lint rule covers this directory for that reason.
 */
import type { ApprovalRequirement, Rule, RuleDecision, RuleSet } from './rule-set.js';

/** The stages, in the order they are applied. Exported so the doc and the tests read one source. */
export const PRECEDENCE_STAGES = [
  {
    stage: 'unpriced-override',
    ruleId: '__unpriced__',
    summary: 'unpricedLegs > 0 forces require_approval or deny, overriding every rule',
  },
  {
    stage: 'rule-match',
    ruleId: '(the rule)',
    summary: 'rules in file order, first match wins',
  },
  {
    stage: 'indeterminate',
    ruleId: '(the rule)',
    summary: 'Phase 6: a rule above any match could not be evaluated (provider down, acceptance pending, fact unknown) — pending, never approve or deny',
  },
  {
    stage: 'default',
    ruleId: '__default__',
    summary: 'the explicit default — deny or require_approval, never approve',
  },
] as const;

export type PrecedenceStage = (typeof PRECEDENCE_STAGES)[number]['stage'];

/**
 * What happened to one rule, in file order. This is what Phase 2's Simulate renders so a risk officer
 * SEES the ordering rather than trusting it.
 *
 *   fired         this rule decided
 *   not-matched   evaluated, above the winner, did not match
 *   shadowed      would have matched, but a rule above it fired first — its decision was not used
 *   not-reached   below the winner, or below the unpriced override; first-match-wins means the
 *                 evaluator never consults it
 */
export type RuleTraceStatus = 'fired' | 'not-matched' | 'shadowed' | 'not-reached' | 'indeterminate';

/** What the precedence order can produce. `pending` only from the Phase 6 `indeterminate` stage. */
export type PrecedenceDecision = RuleDecision | 'pending';

export interface RuleTraceEntry {
  /** Position in the file, 0-based. The whole point of the trace is that this order is the policy. */
  readonly index: number;
  readonly ruleId: string;
  /** Whether the caller's predicate layer said this rule's `when` matched. */
  readonly matched: boolean;
  readonly status: RuleTraceStatus;
}

export interface PrecedenceOutcome {
  readonly stage: PrecedenceStage;
  /** The winning rule's id, or `__unpriced__` / `__default__`. Goes straight into `Evaluation.ruleId`. */
  readonly ruleId: string;
  readonly decision: PrecedenceDecision;
  /** The rule that fired, or `null` for the override and the default. */
  readonly rule: Rule | null;
  /** Present only when a `require_approval` rule that carried an `approvals:` block fired. */
  readonly approvals?: ApprovalRequirement;
  readonly trace: readonly RuleTraceEntry[];
}

export interface PrecedenceInput {
  readonly ruleSet: RuleSet;
  /**
   * `PolicyRequest.unpricedLegs`, verbatim and untrusted. Anything that is not exactly a non-negative
   * integer is treated as an override — see `isUnpricedOverride`.
   */
  readonly unpricedLegs: unknown;
  /** Ids of the rules whose `when` matched. Order is irrelevant; file order is taken from the rule set. */
  readonly matchedRuleIds: readonly string[];
  /**
   * Phase 6. Rules that could be neither matched nor ruled out. Walking in file order, reaching one of
   * these before any match means the outcome depends on a fact nobody has, so the answer is `pending`.
   */
  readonly indeterminateRuleIds?: readonly string[];
}

/**
 * Does `unpricedLegs` force the override?
 *
 * `> 0` is the contract. The rest of this function is about what to do with a value that is not a
 * count at all — `NaN`, `-1`, `1.5`, `"2"`, `null`. Written as the obvious `n > 0`, every one of
 * those is FALSE and the transaction sails past the override into the ordinary rules, where it can be
 * auto-approved on a `values` list the field was telling us is incomplete. That is the fail-open
 * direction, so a malformed count is treated as "there are unpriced legs" instead.
 *
 * `undefined` and `null` are the exception, and they are not malformed: the field is optional and the
 * signer omits it when every leg was priced. Absent means zero, which is what the type says.
 */
export function isUnpricedOverride(unpricedLegs: unknown): boolean {
  if (unpricedLegs === undefined || unpricedLegs === null) return false;
  if (typeof unpricedLegs !== 'number' || !Number.isInteger(unpricedLegs) || unpricedLegs < 0) return true;
  return unpricedLegs > 0;
}

/**
 * Apply the precedence order.
 *
 * Throws if `matchedRuleIds` names a rule the rule set does not contain. That is a programming error
 * in the caller — the predicate layer and the rule list come from the same `RuleSet` — and silently
 * ignoring it would mean a rule that "matched" but never fired, with nothing to show for it.
 */
export function selectByPrecedence(input: PrecedenceInput): PrecedenceOutcome {
  const { ruleSet, matchedRuleIds } = input;

  const known = new Set(ruleSet.rules.map((r) => r.id));
  const indeterminate = new Set(input.indeterminateRuleIds ?? []);
  for (const id of [...matchedRuleIds, ...indeterminate]) {
    if (!known.has(id)) {
      throw new Error(`selectByPrecedence: matchedRuleIds names "${id}", which is not a rule in rule set ${ruleSet.version}`);
    }
  }
  const matched = new Set(matchedRuleIds);

  // ── Stage 1 ─────────────────────────────────────────────────────────────────────────────────────
  // Ahead of the rules, not alongside them. A matching `then: approve` rule loses to this, which is
  // the entire point: "every amount I could read is under the limit" is not "every amount is under
  // the limit", and no rule set is allowed to say otherwise.
  if (isUnpricedOverride(input.unpricedLegs)) {
    return {
      stage: 'unpriced-override',
      ruleId: '__unpriced__',
      decision: ruleSet.onUnpricedLegs,
      rule: null,
      trace: Object.freeze(
        ruleSet.rules.map((rule, index) => ({
          index,
          ruleId: rule.id,
          matched: matched.has(rule.id),
          status: 'not-reached' as const,
        })),
      ),
    };
  }

  // ── Stage 2 ─────────────────────────────────────────────────────────────────────────────────────
  const winnerIndex = ruleSet.rules.findIndex((rule) => matched.has(rule.id) || indeterminate.has(rule.id));

  const trace = Object.freeze(
    ruleSet.rules.map((rule, index): RuleTraceEntry => {
      const didMatch = matched.has(rule.id);
      let status: RuleTraceStatus;
      // winnerIndex === -1 means nothing matched at all, so every rule was evaluated and none did.
      if (winnerIndex === -1) status = 'not-matched';
      else if (index === winnerIndex) status = 'fired';
      else if (index < winnerIndex) status = 'not-matched';
      else status = didMatch ? 'shadowed' : 'not-reached';
      return { index, ruleId: rule.id, matched: didMatch, status };
    }),
  );

  if (winnerIndex !== -1 && !matched.has(ruleSet.rules[winnerIndex]!.id)) {
    // EWA-F124: first match is a function of the unknowns. When the first MATCHED rule is a deny and every rule still undecided above it is
    // a deny too, every way those unknowns resolve gives deny: the decision is that deny, not a guess. Anything else stays pending.
    const matchIndex = ruleSet.rules.findIndex((rule) => matched.has(rule.id));
    const sameOnEveryBranch = matchIndex > winnerIndex
      && ruleSet.rules[matchIndex]!.then === 'deny'
      && ruleSet.rules.slice(0, matchIndex).every((rule) => !indeterminate.has(rule.id) || rule.then === 'deny');
    if (sameOnEveryBranch) {
      const rule = ruleSet.rules[matchIndex]!;
      return {
        stage: 'rule-match',
        ruleId: rule.id,
        decision: 'deny',
        rule,
        trace: Object.freeze(ruleSet.rules.map((r, index): RuleTraceEntry => ({
          index, ruleId: r.id, matched: matched.has(r.id),
          status: index === matchIndex ? 'fired' : index < matchIndex ? (indeterminate.has(r.id) ? 'indeterminate' : 'not-matched') : matched.has(r.id) ? 'shadowed' : 'not-reached',
        }))),
      };
    }
    const rule = ruleSet.rules[winnerIndex]!;
    return {
      stage: 'indeterminate',
      ruleId: rule.id,
      decision: 'pending',
      rule,
      trace: Object.freeze(trace.map((t) => (t.index === winnerIndex ? { ...t, status: 'indeterminate' as const } : t))),
    };
  }

  if (winnerIndex !== -1) {
    const rule = ruleSet.rules[winnerIndex]!;
    return {
      stage: 'rule-match',
      ruleId: rule.id,
      decision: rule.then,
      rule,
      ...(rule.approvals ? { approvals: rule.approvals } : {}),
      trace,
    };
  }

  // ── Stage 3 ─────────────────────────────────────────────────────────────────────────────────────
  return {
    stage: 'default',
    ruleId: '__default__',
    decision: ruleSet.default,
    rule: null,
    ...(ruleSet.defaultApprovals ? { approvals: ruleSet.defaultApprovals } : {}),
    trace,
  };
}
