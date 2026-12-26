/**
 * Validate that what arrived is actually a PolicyRequest.
 *
 * The checks mirror the contract exactly — the fields `PolicyRequest` declares REQUIRED are required
 * here, and nothing else is. That symmetry is the point: this file must not become a place where the
 * console develops its own opinion about the shape of a decision request. Runbook A is explicit that
 * inventing a field not in `PolicyRequest` is forbidden, and quietly requiring one would be the same
 * mistake with a smaller blast radius.
 *
 * WHY A MALFORMED REQUEST DOES NOT ENTER THE QUEUE. It would be tempting to park anything that arrives
 * and let a human sort it out. But a review item is a screen someone approves, and a screen built from a
 * payload we could not read is a screen that does not describe the transaction. The signer's own
 * decoders never emit one — the terminal `fallback` decoder guarantees every transaction is described —
 * so a request that fails these checks means something is wrong upstream, not that a human is needed.
 * The caller answers `pending`, which withholds the signature and leaves the transaction alive on chain
 * while somebody looks into it.
 */
import type { PolicyRequest } from '../contract/signer-types.js';
import { phase6Problems } from '../policy/request-shape.js';
import { isDisplay, SUMMARY_HASH } from '../handoff/summary.js';

export { phase6Problems };

export type ParseResult =
  | { ok: true; request: PolicyRequest }
  | { ok: false; problems: string[] };

/** Required by `PolicyRequest`, in the order the interface declares them. */
const REQUIRED_STRINGS = ['requestId', 'txHash', 'account', 'actionSummary', 'expiresAt'] as const;

/** Optional in `PolicyRequest`, but must be a string when present. */
const OPTIONAL_STRINGS = ['operationId', 'chain', 'target', 'value'] as const;

export function parsePolicyRequest(parsed: unknown): ParseResult {
  const problems: string[] = [];

  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { ok: false, problems: ['body is not a JSON object'] };
  }
  const o = parsed as Record<string, unknown>;

  for (const field of REQUIRED_STRINGS) {
    const v = o[field];
    if (typeof v !== 'string' || v === '') problems.push(`${field} must be a non-empty string`);
  }

  for (const field of OPTIONAL_STRINGS) {
    if (o[field] !== undefined && typeof o[field] !== 'string') problems.push(`${field} must be a string when present`);
  }

  // `values` is the gate-relevant list — every amount, one per leg. Every entry must be a string,
  // because that is how amounts are carried: at wei scale a JSON number silently loses precision, and an
  // amount that rounds is an amount that can pass a limit it should have failed.
  problems.push(...phase6Problems(o));

  // Phase 7 (contract §2). Optional; when present they must have the contract's shape. Whether the hash
  // describes the display is checked where a hand-off link would carry it (src/handoff/summary.ts).
  if (o['display'] !== undefined && !isDisplay(o['display'])) {
    problems.push('display must be an array of [label, value] string pairs when present');
  }
  if (o['summaryHash'] !== undefined && (typeof o['summaryHash'] !== 'string' || !SUMMARY_HASH.test(o['summaryHash']))) {
    problems.push('summaryHash must be 64 lowercase hex when present');
  }

  if (o['values'] !== undefined) {
    if (!Array.isArray(o['values'])) problems.push('values must be an array when present');
    else if (!o['values'].every((v) => typeof v === 'string')) problems.push('every entry in values must be a string');
  }

  // `unpricedLegs > 0` means `values` is INCOMPLETE. It has to be a real non-negative integer, because
  // the whole point of the field is to be compared against zero — a NaN or a string here would make
  // `unpricedLegs > 0` false and wave through a transaction whose amounts could not all be read.
  if (o['unpricedLegs'] !== undefined) {
    const n = o['unpricedLegs'];
    if (typeof n !== 'number' || !Number.isInteger(n) || n < 0) {
      problems.push('unpricedLegs must be a non-negative integer when present');
    }
  }

  if (typeof o['expiresAt'] === 'string' && Number.isNaN(Date.parse(o['expiresAt']))) {
    // Not fatal to the queue — expiresAt is the decision-request TTL and nothing here keys on it
    // (invariant 3: the sweep uses last_polled_at). It is still a malformed contract field and worth
    // saying so rather than storing a date nobody can parse.
    problems.push('expiresAt is not a parseable ISO timestamp');
  }

  if (problems.length) return { ok: false, problems };
  return { ok: true, request: parsed as PolicyRequest };
}

/* ══════════════════════════════════════════════════════════════════════════════════════════════════
 *  Declarations. Runbook E, Phase E1.
 * ══════════════════════════════════════════════════════════════════════════════════════════════════ */

/**
 * What somebody is telling the console about a transaction the signer already sent it.
 *
 * Deliberately tiny, and deliberately in this file rather than in the store: the same reasoning that
 * keeps `parsePolicyRequest` here applies twice over to a body that arrives from a customer's own
 * integration. Everything below the transport works on a value that has already been checked, and the
 * checking happens once, in the file whose entire subject is "is this actually the shape it claims".
 *
 * `declaredBy` is NOT in this shape, and that is the important omission. The MAC establishes that the
 * holder of the console's shared secret sent the body; who that party IS comes from the deployment's
 * own configuration, never from a name inside a body it also wrote. See DECISIONS.md#declaration-door.
 */
export interface Declaration {
  txHash: string;
  /** Who submitted it. Absent when the declaration is only about denomination. */
  initiatedBy?: string;
  /**
   * What each leg is denominated in, positionally with `values[]`.
   *
   * Absent when the declaration is only about the initiator. An EMPTY array is refused rather than
   * treated as absent: "I am telling you the assets, and there are none" is not a statement anybody
   * means to make, and accepting it would store a declaration that denominates nothing.
   */
  assets?: Array<{ symbol: string; decimals: number }>;
}

export type DeclarationParseResult =
  | { ok: true; declaration: Declaration }
  | { ok: false; problems: string[] };

/**
 * The same bounds `assetsOf` applies in `src/web/amounts.ts`, applied at the door instead of at the
 * screen — because a declared asset is stored, and a stored value that no screen will ever render is
 * a row somebody has to explain later. A negative or absurd `decimals` scales a figure into nonsense.
 */
const MAX_DECIMALS = 36;

export function parseDeclaration(parsed: unknown): DeclarationParseResult {
  const problems: string[] = [];

  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { ok: false, problems: ['body is not a JSON object'] };
  }
  const o = parsed as Record<string, unknown>;

  const txHash = o['txHash'];
  if (typeof txHash !== 'string' || txHash.trim() === '') problems.push('txHash must be a non-empty string');

  if (o['initiatedBy'] !== undefined) {
    const v = o['initiatedBy'];
    if (typeof v !== 'string' || v.trim() === '') problems.push('initiatedBy must be a non-empty string when present');
  }

  if (o['assets'] !== undefined) {
    const raw = o['assets'];
    if (!Array.isArray(raw)) problems.push('assets must be an array when present');
    else if (raw.length === 0) problems.push('assets must not be empty — omit it to declare nothing about denomination');
    else {
      raw.forEach((entry, i) => {
        if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
          problems.push(`assets[${i}] must be an object with symbol and decimals`);
          return;
        }
        const { symbol, decimals } = entry as { symbol?: unknown; decimals?: unknown };
        if (typeof symbol !== 'string' || symbol.trim() === '') problems.push(`assets[${i}].symbol must be a non-empty string`);
        if (typeof decimals !== 'number' || !Number.isInteger(decimals) || decimals < 0 || decimals > MAX_DECIMALS) {
          problems.push(`assets[${i}].decimals must be an integer between 0 and ${MAX_DECIMALS}`);
        }
      });
    }
  }

  // A declaration that declares nothing is not a declaration. Accepting it would write a row saying
  // that somebody told us something, and leave no way to say what.
  if (o['initiatedBy'] === undefined && o['assets'] === undefined) {
    problems.push('a declaration must carry initiatedBy, assets, or both');
  }

  if (problems.length) return { ok: false, problems };

  const declaration: Declaration = { txHash: (txHash as string).trim() };
  if (o['initiatedBy'] !== undefined) declaration.initiatedBy = (o['initiatedBy'] as string).trim();
  if (o['assets'] !== undefined) {
    declaration.assets = (o['assets'] as Array<{ symbol: string; decimals: number }>).map((a) => ({
      symbol: a.symbol.trim(),
      decimals: a.decimals,
    }));
  }
  return { ok: true, declaration };
}
