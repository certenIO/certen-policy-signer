/**
 * The signed channel, both directions.
 *
 * The signer signs the request it sends us AND verifies the MAC on the reply we send back. Both halves
 * are mandatory: an unsigned reply is rejected, and a rejected reply is a policy failure, which means the
 * signer withholds — forever, silently, on every transaction. There is no error state that surfaces this
 * as "your MAC is wrong"; it surfaces as nothing ever being signed. So this file is small on purpose and
 * every rule in it is a rule the signer enforces, not a preference.
 *
 * THE SCHEME
 *
 *   mac        = HMAC-SHA256(secret, "<timestamp>.<rawBody>")     hex, LOWERCASE
 *   header     = "t=<timestamp>,v1=<mac>"                         in x-signer-signature
 *   timestamp  = milliseconds since epoch, as a decimal string    also in x-signer-timestamp
 *
 * FOUR DETAILS THAT ARE NOT NEGOTIABLE, each of which fails silently if got wrong:
 *
 *  1. rawBody is the EXACT bytes on the wire — not a re-serialization of a parse of them. The signer
 *     deliberately keeps the response body as raw text (transformResponse: [(d) => d]) and MACs that,
 *     because an engine emitting Python's {"decision": "approve"} spacing, or pretty-printed JSON,
 *     would otherwise fail the MAC forever. The corollary for US is: sign the string, then write that
 *     same string. Never sign an object and serialize it again on the way out.
 *
 *  2. The hex is LOWERCASE. The signer parses the header with /t=(\d+),v1=([a-f0-9]+)/, and that
 *     character class has no A-F in it. Node's .digest('hex') is lowercase; nothing here may
 *     upper-case it.
 *
 *     What uppercase actually does is worth stating precisely, because it is NOT what you would guess
 *     and it was measured rather than assumed (test/mac.test.ts, test/mac-conformance.test.ts). The
 *     regex is UNANCHORED and [a-f0-9] still contains 0-9, so the outcome depends on the first
 *     character of the MAC:
 *
 *       first char is a LETTER (6/16)  -> "v1=A3..." never matches; the signer reports
 *                                         "missing response auth" — an error naming a header that is
 *                                         plainly present.
 *       first char is a DIGIT  (10/16) -> "v1=4A..." matches, capturing just the leading digits: a
 *                                         TRUNCATED MAC. The length check fails and the signer reports
 *                                         "bad response auth" — an error naming a secret mismatch that
 *                                         does not exist.
 *
 *     So the same misconfiguration reports two different causes, neither of them the real one, and
 *     which one you get is effectively random per response. It is always REJECTED — the fail-closed
 *     property is not in doubt — but no operator is going to reason their way from either message back
 *     to letter case. Phase 5 alerts on MAC failures; this is why the reason code alone is not a
 *     diagnosis.
 *
 *  3. The timestamp that goes into the MAC is the one INSIDE the signature header (t=), not the
 *     separate x-signer-timestamp header. The signer reads t= and MACs with it. x-signer-timestamp is
 *     carried for parity with what the signer sends, and — worth being precise about — it is NOT covered
 *     by the MAC, so cross-checking it against t= would buy nothing an attacker could not also edit.
 *     We send it, we do not trust it.
 *
 *  4. Comparison is constant-time. A plain !== returns after the first differing byte, which leaks the
 *     expected MAC's prefix through response timing — one byte at a time, until it does not have to be
 *     guessed at all.
 *
 * WHAT THIS FILE DOES NOT DO: throw. verifySignature returns a result, never an exception, because a
 * thrown error is a thing a caller can accidentally catch and carry on from. A value that must be
 * inspected cannot be ignored by forgetting a try/catch. See the VerifyResult note.
 */
import { createHmac, timingSafeEqual } from 'node:crypto';

/** Header the signer sends its signature in, and reads ours from. Its default; also our default. */
export const SIGNATURE_HEADER = 'x-signer-signature';

/** Companion timestamp header. Sent for parity; NOT covered by the MAC — see detail 3 above. */
export const TIMESTAMP_HEADER = 'x-signer-timestamp';

/**
 * The pre-rename header name. The signer still ACCEPTS it on a response (never sends it), so an engine
 * written against the previous release keeps working. We accept it on inbound requests for the same
 * reason and never emit it.
 */
export const LEGACY_SIGNATURE_HEADER = 'x-certen-signature';

/** The signer's own default replay window (maxSkewSeconds), and the reference engine's. */
export const DEFAULT_MAX_SKEW_SECONDS = 300;

/**
 * The signer's parser, character for character.
 *
 * Unanchored, exactly as the signer's is. That is a deliberate match rather than an oversight: our job is
 * to accept precisely what the signer emits and no more, and a stricter regex here would reject a header
 * the signer considers well-formed — which would present as the console rejecting every request from a
 * correctly configured signer. [a-f0-9] (not [a-fA-F0-9]) is what makes detail 2 above load-bearing,
 * and being unanchored is what makes detail 2's outcome depend on the MAC's first character.
 */
const SIGNATURE_PATTERN = /t=(\d+),v1=([a-f0-9]+)/;

/** Compute the MAC over "<timestamp>.<rawBody>". Lowercase hex, always. */
export function computeMac(secret: string, timestamp: string, rawBody: string): string {
  return createHmac('sha256', secret).update(`${timestamp}.${rawBody}`).digest('hex');
}

/** Render the signature header value: "t=<ms>,v1=<hex>". */
export function formatSignatureHeader(timestamp: string, mac: string): string {
  return `t=${timestamp},v1=${mac}`;
}

export interface SignedHeaders {
  [header: string]: string;
}

/**
 * Sign a body we are about to send.
 *
 * Takes the raw string and returns headers for it. It deliberately does NOT accept an object and
 * serialize on your behalf: that API shape is what makes it easy to sign one serialization and send
 * another, which is the failure in detail 1. Give it the exact string you will write to the socket.
 */
export function signBody(secret: string, rawBody: string, nowMs: number = Date.now()): SignedHeaders {
  const timestamp = String(nowMs);
  const mac = computeMac(secret, timestamp, rawBody);
  return {
    [SIGNATURE_HEADER]: formatSignatureHeader(timestamp, mac),
    [TIMESTAMP_HEADER]: timestamp,
  };
}

/**
 * Why a result union and not a boolean or a throw.
 *
 * A boolean loses the reason, and the reason is the whole of the operational story: "mismatch" means a
 * secret mismatch or an attacker, "stale" means clock skew between two hosts, "absent" means auth is not
 * switched on at the other end. Phase 5 alerts on MAC failures; it cannot alert usefully on `false`.
 *
 * A throw would let a caller's stray try/catch turn a failed verification into a shrug. Every field here
 * has to be looked at to be used.
 */
export type VerifyResult =
  | { ok: true; timestampMs: number; skewSeconds: number }
  | { ok: false; reason: VerifyFailure; detail: string };

export type VerifyFailure =
  /** No signature header at all — the caller is unauthenticated, or its auth is switched off. */
  | 'absent'
  /** Present but not t=<digits>,v1=<lowercase hex>. Uppercase hex lands here, not in 'mismatch'. */
  | 'malformed'
  /** Well-formed and correctly signed in shape, but outside the replay window. */
  | 'stale'
  /** Well-formed, in-window, and the MAC does not match. A wrong secret, or a tampered body. */
  | 'mismatch';

export interface VerifyOptions {
  secret: string;
  /** The raw request body EXACTLY as received. Not a parse, not a re-encode. */
  rawBody: string;
  /** Header value; may be undefined or an array (node lower-cases header names for us). */
  signatureHeader: string | string[] | undefined;
  nowMs?: number;
  maxSkewSeconds?: number;
}

/**
 * Verify an inbound signature. Never throws.
 *
 * Order matters and mirrors the signer: parse, then freshness, then MAC. Checking freshness before the
 * MAC means a replayed-but-correctly-signed body is reported as 'stale' rather than 'mismatch', which is
 * the more accurate operational signal — and it costs an attacker nothing either way, since neither
 * branch reveals anything about the secret.
 */
export function verifySignature(opts: VerifyOptions): VerifyResult {
  const { secret, rawBody } = opts;
  const nowMs = opts.nowMs ?? Date.now();
  const maxSkewSeconds = opts.maxSkewSeconds ?? DEFAULT_MAX_SKEW_SECONDS;

  const header = Array.isArray(opts.signatureHeader) ? opts.signatureHeader[0] : opts.signatureHeader;
  if (header == null || header === '') {
    return { ok: false, reason: 'absent', detail: 'no signature header on the request' };
  }

  const m = SIGNATURE_PATTERN.exec(header);
  if (!m || m[1] === undefined || m[2] === undefined) {
    return {
      ok: false,
      reason: 'malformed',
      detail: 'signature header is not t=<ms>,v1=<lowercase hex> (uppercase hex fails here)',
    };
  }
  const timestamp = m[1];
  const presented = m[2];

  const timestampMs = Number(timestamp);
  const skewSeconds = Math.abs(nowMs - timestampMs) / 1000;
  if (!Number.isFinite(skewSeconds) || skewSeconds > maxSkewSeconds) {
    return {
      ok: false,
      reason: 'stale',
      detail: `timestamp is ${skewSeconds.toFixed(1)}s from now, outside the ${maxSkewSeconds}s window (clock skew or replay)`,
    };
  }

  const expected = computeMac(secret, timestamp, rawBody);
  if (!macEqual(expected, presented)) {
    return { ok: false, reason: 'mismatch', detail: 'MAC does not match the body as received' };
  }

  return { ok: true, timestampMs, skewSeconds };
}

/**
 * Read the signature off a node request's headers, preferring the configured name and falling back to
 * the legacy one — the same precedence the signer applies to our responses.
 */
export function readSignatureHeader(
  headers: Record<string, string | string[] | undefined>,
  signatureHeader: string = SIGNATURE_HEADER,
): { value: string | string[] | undefined; legacy: boolean } {
  const primary = headers[signatureHeader.toLowerCase()];
  if (primary != null && primary !== '') return { value: primary, legacy: false };
  const legacy = headers[LEGACY_SIGNATURE_HEADER];
  if (legacy != null && legacy !== '') return { value: legacy, legacy: true };
  return { value: undefined, legacy: false };
}

/**
 * Constant-time compare of two hex strings. Length is compared first — timingSafeEqual throws on a
 * length mismatch, and a throw here would be the one place this module could surprise a caller.
 */
function macEqual(a: string, b: string): boolean {
  const x = Buffer.from(a, 'utf8');
  const y = Buffer.from(b, 'utf8');
  return x.length === y.length && timingSafeEqual(x, y);
}
