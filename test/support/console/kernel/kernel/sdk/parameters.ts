import { CertenError } from './errors.js';

/**
 * One rule for what a call that signs or pays is given: nothing is dropped without a word. A payment without its further approver, its deadline, its
 * order or its Grant is another payment than was meant, and neither the gateway nor the summary can tell. So
 * - a name that the call does not have is refused, with the one that was probably meant (a name without a value only when it is nearly one of a limit);
 * - a LIMIT that is there without a value (undefined, null, empty text) is refused. An empty list is an answer: none.
 * A table names all parameters of a call; 1 marks a limit: what holds the payment back, or asks before it. 2 is one that the signers
 * do not sign (an idempotency key, a question before signing): undefined is the usual way to hand on that there is none, and only null or an empty text is refused.
 */
export type ParameterTable<T> = Readonly<Record<keyof T & string, 0 | 1 | 2>>;

export const CLAIM_NAMES = ['subject', 'grantRef', 'mandateRef', 'policyHash', 'exceptionRequested'] as const;

/** Other words for a limit. The names of the API, of Accumulate and of people. */
const WORDS: readonly (readonly [RegExp, string])[] = [
  [/^grant/, 'grantRef'], [/^mandate/, 'mandateRef'], [/^exception/, 'exceptionRequested'], [/^subject/, 'subject'], [/^policyh/, 'policyHash'], [/^claim/, 'grantRef'],
  [/^(additional|further|extra|header|co|required|more)?(authorit|approver|approval)|^(further|extra|co|required|more)signer|^additional|^further/, 'additionalAuthorities'],
  [/^expir|^deadline|^validuntil|^notafter/, 'expiresAt'], [/^idempot/, 'idempotencyKey'], [/^(before|on|confirm)sign/, 'beforeSign'],
  [/^after|^dependson|^prior/, 'afterTx'], [/^notafter|^expir|^deadline|^validuntil/, 'notAfter'], [/^notbefore|^validfrom/, 'notBefore'],
  [/^order|^rollback|^executionm/, 'rollbackPolicy'], [/^order|^rollback|^executionm/, 'order'], [/^expected?e/, 'expectedEvents'], [/^expected?s/, 'expectedState'],
  [/^checkret/, 'checkReturn'], [/^mingas/, 'minGas'], [/^vote|^decision/, 'vote'],
];

/** One letter more, less, other, or two that changed places: 1 each. */
function lettersApart(a: string, b: string): number {
  const d = Array.from({ length: a.length + 1 }, (_, i) => Array.from({ length: b.length + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0)));
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const swapped = i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1] ? d[i - 2]![j - 2]! + 1 : Infinity;
      d[i]![j] = Math.min(d[i - 1]![j]! + 1, d[i]![j - 1]! + 1, d[i - 1]![j - 1]! + (a[i - 1] === b[j - 1] ? 0 : 1), swapped);
    }
  }
  return d[a.length]![b.length]!;
}

const plain = (x: string): string => x.toLowerCase().replace(/[^a-z]/g, '');

/** The parameter that a name was probably meant to be: a limit first. */
function meant(name: string, table: Readonly<Record<string, 0 | 1 | 2>>): string | undefined {
  const x = plain(name), names = Object.keys(table);
  const near = (list: string[]) => list.filter((k) => lettersApart(x, plain(k)) <= (k.length < 8 ? 1 : 2)).sort((a, b) => lettersApart(x, plain(a)) - lettersApart(x, plain(b)))[0];
  const limits = names.filter((k) => table[k]! > 0);
  return near(limits) ?? WORDS.find(([w, k]) => w.test(x) && limits.includes(k))?.[1] ?? near(names);
}

const empty = (v: unknown): boolean => v === undefined || v === null || v === '';

/** Why these parameters are not taken, or null. `what` says what is called, e.g. `a payment`. `lost`: whether a limit without a value counts; in what was sent already it is not there. */
export function parameterProblem(what: string, given: unknown, table: Readonly<Record<string, 0 | 1 | 2>>, lost = true): string | null {
  if (given === null || typeof given !== 'object' || Array.isArray(given)) return `${what} takes an object`;
  for (const [k, v] of Object.entries(given)) {
    if (Object.hasOwn(table, k)) {
      if (lost && table[k]! > 0 && empty(v) && !(table[k] === 2 && v === undefined)) return `${k} is there and ${v === '' ? 'empty' : String(v)}: leave it out for ${what} without it, or give it its value`;
      continue;
    }
    const is = meant(k, table);
    if (empty(v) && (!lost || is === undefined || table[is] === 0)) continue;
    const claim = (CLAIM_NAMES as readonly string[]).includes(is ?? '');
    return `${JSON.stringify(k)} is no parameter of ${what}.${is === undefined ? ` It takes ${Object.keys(table).join(', ')}` : ` Is ${is} meant?`}${claim ? ` The claims are ${CLAIM_NAMES.join(', ')}` : ''}`;
  }
  return null;
}

/** Refuse them before anything is asked for or signed. */
export function checkParameters(what: string, given: unknown, table: Readonly<Record<string, 0 | 1 | 2>>): void {
  const why = parameterProblem(what, given, table);
  if (why !== null) throw new CertenError(`certen: ${why}. Nothing was asked for or signed.`, 0, 'INVALID_ARGUMENT');
}

/** Those of `names` that were given, to hand on: a parameter that is not there stays not there. */
export function givenOf<T extends object, K extends keyof T>(p: T, names: readonly K[]): Pick<T, K> {
  return Object.fromEntries(names.filter((k) => p[k] !== undefined).map((k) => [k, p[k]])) as Pick<T, K>;
}

/** What every payment takes besides what it pays: handed on from one call to the next as it was given. */
export const PAYMENT_LIMITS = [...CLAIM_NAMES, 'additionalAuthorities', 'expiresAt', 'idempotencyKey', 'beforeSign'] as const;

const all = <K extends string>(names: readonly K[], v: 0 | 1) => Object.fromEntries(names.map((k) => [k, v])) as Record<K, 0 | 1>;
export const LIMITS_TABLE = { ...all(PAYMENT_LIMITS, 1), idempotencyKey: 2, beforeSign: 2 } as const;

// The members of an intent, as the gateway reads them for a payment from a kernel account. It refuses others too; this holds where one did not.
const INTENT = {
  id: 0, adiUrl: 0, account: 0, legs: 0, initiatedBy: 0, timestamp: 0, executionMode: 1, rollbackPolicy: 1, rollback_policy: 1, proofClass: 0, additionalAuthorities: 1, expiresAt: 1, description: 0,
  grantRef: 1, mandateRef: 1, policyHash: 1, exceptionRequested: 1,
} as const;
const LEG = {
  legId: 0, role: 0, chain: 0, chainId: 0, fromAddress: 0, from: 0, toAddress: 0, to: 0, amount: 0, tokenSymbol: 0, tokenAddress: 0, tokenDecimals: 0, targetKind: 0, asset: 0,
  sequenceOrder: 0, sequence_order: 0, dependsOnLegs: 1, depends_on_legs: 1, contractCall: 0, contract_call: 0, afterTx: 1, priority: 0, maxRetries: 0, max_retries: 0,
} as const;
const CALL = { target: 0, value: 0, functionSignature: 0, args: 0, expectedEvents: 1, expectedState: 1 } as const;

/** Why this intent of a kernel payment is not taken as it is written, or null: all of it, down to the calls. */
export function kernelIntentProblem(intent: unknown, lost = true): string | null {
  const own = parameterProblem('a payment (in intent)', intent, INTENT, lost);
  if (own !== null) return own;
  const legs = (intent as { legs?: unknown }).legs;
  for (const [i, leg] of (Array.isArray(legs) ? legs : []).entries()) {
    const why = parameterProblem(`a leg (intent.legs[${i}])`, leg, LEG, lost);
    if (why !== null) return why;
    for (const key of ['contractCall', 'contract_call']) {
      const call = (leg as Record<string, unknown>)[key];
      if (call === undefined || call === null) continue;
      const wrong = parameterProblem(`a call (intent.legs[${i}].${key})`, call, CALL, lost);
      if (wrong !== null) return wrong;
    }
  }
  return null;
}
