/**
 * RFC 8785 JSON Canonicalization Scheme, for JSON values. Phase 6 (instruction declarations).
 *
 * `instructionHash = sha256(canonicalize(instruction))`. The hash is computed OUTSIDE this directory
 * (hashing is I/O-free but `node:crypto` is not on the purity allowlist); this file only produces the
 * canonical text, and the evaluator compares canonical texts of acceptance content.
 *
 * The rules, and where each one bites:
 *   - object members sorted by their names as arrays of UTF-16 code units (NOT by code point, NOT by
 *     locale). JavaScript's default string comparison already compares UTF-16 code units, so a plain
 *     `<` comparison is exactly the RFC ordering — `localeCompare` would be wrong.
 *   - numbers serialized the ECMAScript way (`Number.prototype.toString`), which is what RFC 8785 §3.2.2.3
 *     specifies; -0 becomes 0; NaN and ±Infinity are not JSON and are refused.
 *   - strings serialized as JSON.stringify does (RFC 8785 §3.2.2.2 matches ECMAScript's escaping:
 *     \b \t \n \f \r \" \\ and \u00XX for other controls, lowercase hex, everything else literal).
 *     Lone surrogates are refused: they have no UTF-8 encoding, so no hash of them is well defined.
 *   - no insignificant whitespace; arrays keep their order.
 *
 * Only plain JSON values are accepted (null, boolean, finite number, string, array, plain object).
 * Anything else — undefined, a function, a bigint, a Date, a class instance — throws rather than being
 * silently dropped the way JSON.stringify drops undefined members: a declaration whose canonical form
 * silently lost a field would hash to a different instruction than the one the declarer meant.
 */

export class CanonicalizationError extends Error {
  override name = 'CanonicalizationError';
}

const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

function serializeString(s: string): string {
  if (LONE_SURROGATE.test(s)) throw new CanonicalizationError('string contains a lone surrogate');
  return JSON.stringify(s);
}

function serializeNumber(n: number): string {
  if (!Number.isFinite(n)) throw new CanonicalizationError(`${String(n)} is not a JSON number`);
  // Object.is(-0) → "0"; String(n) is ECMAScript Number::toString, which is RFC 8785's number form.
  return Object.is(n, -0) ? '0' : String(n);
}

export function canonicalize(value: unknown): string {
  if (value === null) return 'null';
  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';
    case 'number':
      return serializeNumber(value);
    case 'string':
      return serializeString(value);
    case 'object': {
      if (Array.isArray(value)) return `[${value.map((v) => canonicalize(v)).join(',')}]`;
      const proto = Object.getPrototypeOf(value) as unknown;
      if (proto !== Object.prototype && proto !== null) {
        throw new CanonicalizationError('only plain objects are JSON objects');
      }
      const keys = Object.keys(value as Record<string, unknown>);
      // UTF-16 code unit order: the default comparison of JavaScript strings.
      keys.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      const members = keys.map((k) => {
        const v = (value as Record<string, unknown>)[k];
        return `${serializeString(k)}:${canonicalize(v)}`;
      });
      return `{${members.join(',')}}`;
    }
    default:
      throw new CanonicalizationError(`${typeof value} is not a JSON value`);
  }
}
