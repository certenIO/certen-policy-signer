/**
 * `tcl-summary/v1` — the summary hash of what a human is shown. Phase 7 contract §2.
 *
 *   summaryHash = sha256( "tcl-summary/v1\n" + for each pair: dec(len(label)) ":" label "=" dec(len(value)) ":" value "\n" )
 *
 * `len` is the UTF-8 byte length, `dec` base-10 ASCII, order is display order. The transaction hash and
 * the vote are NOT inside the hash. Vectors: test/fixtures/phase7-summary-vectors.json (owned by
 * transaction-controls; copied verbatim).
 *
 * Pure: no I/O, no clock. The Console never builds a display itself — the party's own signer does, from
 * its decoders — it only recomputes the hash to refuse a request whose `summaryHash` does not describe
 * its `display` (fail closed) before a hand-off link carries that hash to a person's device.
 */
import { createHash } from 'node:crypto';

export type DisplayPair = readonly [string, string];
export type Display = readonly DisplayPair[];

export const SUMMARY_SCHEME = 'tcl-summary/v1';
export const SUMMARY_HASH = /^[0-9a-f]{64}$/;

export function tclSummaryV1(display: Display): string {
  const h = createHash('sha256');
  h.update(`${SUMMARY_SCHEME}\n`, 'utf8');
  for (const [label, value] of display) {
    h.update(`${Buffer.byteLength(label, 'utf8')}:`, 'utf8');
    h.update(label, 'utf8');
    h.update(`=${Buffer.byteLength(value, 'utf8')}:`, 'utf8');
    h.update(value, 'utf8');
    h.update('\n', 'utf8');
  }
  return h.digest('hex');
}

/** A display is an array of exactly-two-string arrays. Nothing else is accepted. */
export function isDisplay(v: unknown): v is Display {
  return Array.isArray(v) && v.every((p) => Array.isArray(p) && p.length === 2 && typeof p[0] === 'string' && typeof p[1] === 'string');
}

/**
 * The summary hash a hand-off may carry for this request, or why none may.
 *
 * Refused when the request has no `summaryHash`, when it is not lowercase 64-hex, when there is no
 * `display` to check it against, or when it does not equal `tclSummaryV1(display)`. A link built from an
 * unverifiable hash would send a person to sign something the Console never saw described.
 */
export function verifiedSummaryHash(request: { display?: unknown; summaryHash?: unknown }):
  | { ok: true; summaryHash: string }
  | { ok: false; refusal: 'no_summary_hash' | 'summary_hash_malformed' | 'no_display' | 'summary_hash_mismatch' } {
  const s = request.summaryHash;
  if (s === undefined || s === null || s === '') return { ok: false, refusal: 'no_summary_hash' };
  if (typeof s !== 'string' || !SUMMARY_HASH.test(s)) return { ok: false, refusal: 'summary_hash_malformed' };
  if (!isDisplay(request.display)) return { ok: false, refusal: 'no_display' };
  if (tclSummaryV1(request.display) !== s) return { ok: false, refusal: 'summary_hash_mismatch' };
  return { ok: true, summaryHash: s };
}
