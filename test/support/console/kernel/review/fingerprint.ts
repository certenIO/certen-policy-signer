/**
 * "Has the payload changed under this tx_hash?"
 *
 * Runbook A: "if the request payload changes for an existing tx_hash, mark the old row superseded and
 * open a fresh one. Silently overwriting means a human approved a screen that no longer matches the
 * bytes."
 *
 * ── THE TWO EXCLUSIONS ARE THE WHOLE PROBLEM ────────────────────────────────────────────────────────
 *
 * A fingerprint over the PolicyRequest as received would change on EVERY SINGLE POLL, because two of its
 * fields are designed to:
 *
 *   requestId   regenerated per poll (invariant 1). The signer's own source says so.
 *   expiresAt   refreshed per poll (invariant 3) — it is the TTL of THIS decision request, ~15 minutes,
 *               NOT the transaction's on-chain deadline.
 *
 * Include either and the console supersedes the item every 20 seconds: an endless chain of revisions,
 * each discarding the approvals collected against the last, so a human's decision is thrown away
 * moments after they make it and the transaction can never be approved. That failure is quiet — the
 * queue looks busy, the signer keeps withholding, and nothing errors.
 *
 * So this is not a serialisation helper. It is where invariants 1 and 3 are enforced, and the exclusion
 * list is a security boundary. Adding a per-poll field to PolicyRequest without adding it here would
 * reintroduce the bug; `VOLATILE_FIELDS` is exported so a test can assert the list is complete against
 * the real corpus rather than against my memory of it.
 *
 * ── AND THE CONVERSE ────────────────────────────────────────────────────────────────────────────────
 *
 * Everything else is INCLUDED, including fields we do not yet render. If the signer starts sending a
 * field we ignore, and its value changes, that is still a change to what the transaction does and the
 * item must be superseded. Fingerprinting only the fields the UI happens to show would mean a payload
 * could change in a way the console cannot see and would not react to — which is the same defect as
 * rendering `value` instead of `values`, one layer down.
 */
import { createHash } from 'node:crypto';
import type { PolicyRequest } from '../contract/signer-types.js';
import { holdsKernelIndex } from '../policy/kernel-fact.js';

/**
 * Fields the signer changes on every poll by design. Excluded from the fingerprint.
 *
 * Exported so `test/fingerprint.test.ts` can prove — against the generated corpus, polled repeatedly
 * through the real signer's behaviour — that these are exactly the fields that vary and no others.
 */
export const VOLATILE_FIELDS = ['requestId', 'expiresAt'] as const;

/**
 * Fields that identify WHO IS ASKING rather than WHAT IS ASKED. Also excluded, for a different reason.
 *
 * Runbook F Phase F5 put `signerUrl` on the request: which key page wants an answer. It does not vary
 * per poll -- one poller sends the same value forever -- so it is not volatile in the sense above, and
 * the test that proves every VOLATILE field changes between two polls would rightly refuse it.
 *
 * It varies between ASKERS. A wallet holding a treasury seat and a risk seat polls the same
 * transaction twice with two different values, and fingerprinting it would make those two questions
 * two payloads for one key: the item would supersede on every alternating poll, discarding the
 * approvals collected against the last revision each time, forever, while the queue looked busy and
 * nothing errored. That is the failure the exclusions above exist to prevent, reached from a new
 * direction.
 *
 * Nothing is lost by excluding it, which is what makes this safe rather than convenient: the page is
 * recorded on `review_authority`, one row per authority that asked, where it means something the
 * fingerprint could never express. The transaction is one thing; the questions about it are several.
 */
export const ASKER_FIELDS = ['signerUrl'] as const;

/**
 * Canonical JSON: object keys sorted at every depth, arrays left in order.
 *
 * Key order carries no meaning in JSON but changes the bytes, and `JSON.stringify` preserves insertion
 * order. Two identical requests serialised by different code paths — or by a future signer version that
 * builds the object in a different order — would otherwise fingerprint differently and supersede a live
 * review item for no reason at all.
 *
 * Array order is deliberately NOT normalised. `values` is one amount per leg and the legs are ordered;
 * sorting them would make ["500","250000"] and ["250000","500"] the same transaction, and they are not.
 */
export function canonicalize(value: unknown): string {
  return JSON.stringify(sortDeep(value));
}

function sortDeep(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortDeep);
  if (value === null || typeof value !== 'object') return value;
  const src = value as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(src).sort()) {
    const v = src[key];
    // `undefined` is dropped by JSON.stringify anyway. Dropping it explicitly means an absent key and a
    // key set to undefined produce the same fingerprint, which is the same transaction either way.
    if (v === undefined) continue;
    out[key] = sortDeep(v);
  }
  return out;
}

/** The request as it is compared: everything the signer sent, minus the fields that change per poll. */
export function stableProjection(request: PolicyRequest): Record<string, unknown> {
  const out: Record<string, unknown> = { ...(request as unknown as Record<string, unknown>) };
  for (const field of VOLATILE_FIELDS) delete out[field];
  for (const field of ASKER_FIELDS) delete out[field];
  return out;
}

/**
 * VR C11 (review 1, D3). The version of what the screens show of a kernel intent. It is in the fingerprint of every request that holds one, so an item whose
 * votes were given on another screen ("Unrecognized data write", before this console read kernel intents) becomes a new revision at the next poll, and those
 * votes are archived and never counted. Raise it when an approval given on the old screen must not stand for the new one.
 */
export const KERNEL_VIEW_VERSION = 1;

/** SHA-256, hex, of the canonicalised stable projection. */
export function fingerprint(request: PolicyRequest): string {
  return createHash('sha256').update(canonicalize(stableProjection(request)) + (holdsKernelIndex(request) ? `#kernel-view:${KERNEL_VIEW_VERSION}` : '')).digest('hex');
}
