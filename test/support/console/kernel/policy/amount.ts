/**
 * Amounts, as decimal strings compared as big integers. Never floats.
 *
 * This file exists so there is exactly one answer to "what is a valid amount" and exactly one place
 * that turns one into a number, shared by the schema (which validates what a rule author wrote) and —
 * from Phase 1 — the evaluator (which compares it against what the signer sent).
 *
 * WHY NOT `Number`. Amounts arrive at base-unit scale. `Number` is a float64 with 53 bits of integer
 * precision, so 9007199254740993 wei parses to 9007199254740992, and two amounts that differ can
 * compare equal. The direction of that error is not always safe: an amount one unit over a limit can
 * round to exactly the limit and pass a gate it should have failed. `BigInt` has no such range, and
 * the runbook is explicit — "amounts as decimal strings, compared as big integers, never floats".
 *
 * WHY THE PATTERN IS STRICTER THAN `BigInt()` ACCEPTS. `BigInt` would happily take "0x1f", "1_000",
 * a leading "+" and surrounding whitespace. In a rule file those are all far likelier to be a typo
 * than an intention, and a typo that PARSES is the dangerous kind: `maxValue: "0x10000"` is 65536, not
 * 10000, and it silently raises the auto-approve limit by a factor of six. So the authored form is
 * pinned to plain, canonical, unsigned decimal:
 *
 *   accepted   "0"  "1"  "10000"  "115792089237316195423570985008687907853269984665640564039457584007913129639935"
 *   rejected   "0x10"  "1_000"  "1e5"  "+1"  "-1"  "10000.5"  " 10000"  "10,000"  "007"  ""
 *
 * Leading zeros are rejected for a smaller but real reason: it makes the written form canonical, so a
 * diff between two rule-set versions cannot show a change that is not one. Runbook B Phase 3 puts that
 * diff in front of a second approver, and a no-op line in it costs their attention for nothing.
 */

/**
 * The authored form of an amount: unsigned, canonical, base-10.
 *
 * Anchored at both ends, so a partial match cannot slip through. `(0|[1-9][0-9]*)` is what forbids
 * both the empty string and a leading zero.
 */
export const AMOUNT_PATTERN = /^(0|[1-9][0-9]*)$/;

/**
 * The longest amount a rule may state, in digits.
 *
 * `2^256 - 1` is 78 digits, and it is the largest amount any supported chain can express — the
 * `contract-call-calldata` fixture in this repo carries exactly that value. 80 leaves headroom for a
 * larger word size without ever being reached by a real limit, while still catching the class of typo
 * where a key is held down. It is a guard against nonsense, not a protocol limit.
 */
export const AMOUNT_MAX_DIGITS = 80;

/** Why a string is not a usable amount. Ordered most-specific first by `describeAmountProblem`. */
export type AmountProblem = 'empty' | 'not-a-decimal-integer' | 'leading-zero' | 'too-long';

/**
 * Parse an authored amount, or return `null`.
 *
 * `null` rather than a throw or a `0` default: every caller has to decide what an unreadable amount
 * means, and in this codebase the answer is always "treat it as a failure, never as zero". A `0`
 * default would make an unparseable `maxValue` into the strictest possible limit (safe) but an
 * unparseable *leg amount* into the smallest possible value (not safe) — so the type refuses to
 * choose for the caller. See the reference engine's `checkAmountCeiling`, which takes the same line:
 * "treat an unparseable amount as a FAILURE rather than skipping it".
 */
export function parseAmount(raw: unknown): bigint | null {
  if (typeof raw !== 'string') return null;
  if (raw.length > AMOUNT_MAX_DIGITS) return null;
  if (!AMOUNT_PATTERN.test(raw)) return null;
  // The pattern has already proved every character is a digit, so this cannot throw.
  return BigInt(raw);
}

/** Whether a string is an amount in the authored form. */
export function isAmount(raw: unknown): raw is string {
  return parseAmount(raw) !== null;
}

/**
 * Say what is wrong with a string that is not an amount, in words a rule author can act on.
 *
 * Returns `null` when the string IS a valid amount. The distinctions are worth drawing because they
 * fail differently: "10,000" is a formatting habit, "0x10" is a different number entirely, and "007"
 * is neither wrong nor allowed here.
 */
export function describeAmountProblem(raw: unknown): string | null {
  if (typeof raw !== 'string') return 'must be a decimal string in quotes, not a number';
  if (raw === '') return 'must not be empty';
  if (raw.length > AMOUNT_MAX_DIGITS) {
    return `must be at most ${AMOUNT_MAX_DIGITS} digits (got ${raw.length}); that is larger than any amount a supported chain can express`;
  }
  if (/^0[0-9]/.test(raw)) return `must not have a leading zero — write ${raw.replace(/^0+/, '') || '0'}`;
  if (!AMOUNT_PATTERN.test(raw)) {
    return 'must be an unsigned decimal integer in base units — no sign, decimal point, exponent, separator, hex prefix or whitespace';
  }
  return null;
}
