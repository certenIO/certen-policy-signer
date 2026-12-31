import type { IntentStatusClass } from './intent-states.js';
import { RETRYABLE_ERROR_CODES, VENDORED_ERROR_CODES } from './error-codes.js';
import { askFirst, sentInWords, SPEAKS_OF_AN_EARLIER_ONE, type SentWrite } from './send-state.js';

export interface CertenErrorOptions {
  requestId?: string;
  details?: unknown;
  body?: unknown;
  outcomeUnknown?: boolean;
  idempotencyKey?: string;
  sent?: readonly SentWrite[];
}

/**
 * Error taxonomy. `CertenError.code` mirrors the gateway's response.code
 * field; callers can switch on it for typed retries / user-visible
 * messages.
 */
export class CertenError extends Error {
  public readonly status: number;
  public readonly code: string;
  public readonly requestId?: string;
  public readonly details?: unknown;
  /**
   * The gateway's parsed response body, when it sent one.
   *
   * Kept because some refusals carry the FIX and not just the diagnosis: a 402
   * arrives with a live payment target, and discarding the body left the caller
   * holding a message string. Undefined when the body was not JSON (an edge 502,
   * an HTML error page) and when there was no response at all.
   */
  public readonly body?: unknown;
  /**
   * A signature or a write may have left before this error, and the error does not say what became of it: the request itself was that write, or it was a
   * later one of the same call. Making it again could do it twice: `guidance` says how to find out, and `sent` by which id. The rule is in `send-state.ts`.
   */
  public readonly outcomeUnknown: boolean;
  /** The writes that have left, or may have, before this error, in their order. */
  public readonly sent?: readonly SentWrite[];
  private again?: string;
  private stopped?: string;
  /** With `outcomeUnknown`: the Idempotency-Key that write carried, where the gateway answers a repeat with the same key for the first one. */
  public readonly idempotencyKey?: string;

  constructor(
    message: string,
    status: number,
    code: string,
    opts: CertenErrorOptions = {},
  ) {
    super(message);
    this.name = 'CertenError';
    this.status = status;
    this.code = code;
    this.requestId = opts.requestId;
    this.details = opts.details;
    this.body = opts.body;
    this.outcomeUnknown = opts.outcomeUnknown ?? false;
    this.idempotencyKey = opts.idempotencyKey;
    this.sent = opts.sent;
  }

  /** The call that this error ended had sent these before it. What could be asked for again on its own no longer can: it would make them again. */
  followsSending(sent: readonly SentWrite[], again?: string): this {
    if (sent.length === 0 && !this.outcomeUnknown) return this;
    const all = [...sent, ...(this.sent ?? []).filter((w) => !sent.some((s) => s.request === w.request && s.id === w.id))];
    return Object.assign(this, { sent: all, outcomeUnknown: this.outcomeUnknown || canSucceedLater(this.status, this.code), again: this.again ?? again });
  }

  /** The refusal is about a request that an earlier call, or somebody else, may have signed: this one did nothing, and that one can be on its way. */
  speaksOfAnEarlier(write: SentWrite): this { return Object.assign(this, { sent: [write, ...(this.sent ?? [])], outcomeUnknown: true }); }

  /** The call of several writes that this error ended: what goes on, which are out and which are left. It is all of `guidance` then: the general words, not to send it anew, read like a contradiction beside a call that may be repeated. */
  stoppedAt(words: string): this { return Object.assign(this, { stopped: words }); }

  /**
   * True when sending this same request again can succeed, and cannot do a write twice.
   *
   * For a code of the gateway's catalogue the gateway itself says it (`RETRYABLE_ERROR_CODES`), and the HTTP status does not: `WRITE_NOT_SEEN` is a 504
   * and `PLAN_QUOTA_EXCEEDED` a 429 that no repeat clears, `IDEMPOTENCY_KEY_IN_FLIGHT` is a 409 for which the SAME key is right. A write whose outcome
   * is not known is never retryable (`outcomeUnknown`). Only for what is left does the status decide.
   */
  get isRetryable(): boolean {
    return !this.outcomeUnknown && canSucceedLater(this.status, this.code);
  }

  /** What to do instead of sending the request again, when that is not obvious. */
  get guidance(): string | undefined {
    if (this.stopped) return this.stopped;
    const by = sentInWords(this.sent ?? []);
    if (this.code === 'WRITE_NOT_SEEN') {
      return `Sign the same request again, by the same id${by ? ` (${by})` : ''}: its transaction and hash stay the same, so it cannot run twice. Never create a new request for it: that `
        + 'is another transaction, and could be a second payment. The status, by that id or by the transaction\'s hash, says how far it is. If the answer is '
        + `${SPEAKS_OF_AN_EARLIER_ONE}, read the transaction by its hash first.`;
    }
    if (this.code === SPEAKS_OF_AN_EARLIER_ONE) {
      return `An earlier signature of this may have been sent${by ? ` (${by})` : ''}. First read the transaction by its hash, or ask for the status by that id. Make a new request only `
        + 'when that transaction was never signed, or is not on Accumulate and its window (expires_at), when it has one, has passed: before that, a new one can run beside it.';
    }
    if (!this.outcomeUnknown) {
      return this.code === 'DRIP_UNAVAILABLE' ? 'Nothing was sent. Try later with a new Idempotency-Key (the same one is refused), or fund the account from a faucet.' : undefined;
    }
    if (this.again) return `This may have been sent${by ? ` (${by})` : ''}. ${this.again}`;
    return askFirst(this.sent ?? [], this.idempotencyKey);
  }

  /** True for client-side input mistakes. Never auto-retry these. */
  get isClientError(): boolean {
    return this.status >= 400 && this.status < 500 && this.status !== 408 && this.status !== 429;
  }

  /** Convenience: standard error subclasses surface by status. */
  static fromAxios(
    message: string,
    status: number,
    code: string,
    opts?: CertenErrorOptions,
  ): CertenError {
    if (status === 401 || status === 403) return new CertenAuthError(message, status, code, opts);
    if (status === 429) return new CertenRateLimitError(message, status, code, opts);
    // Before the generic 4xx branch: a payment problem is not a malformed request,
    // and a host product needs to tell those apart to know whether to show a
    // "top up" prompt or a validation message.
    if (status === 402) return new CertenPaymentRequiredError(message, status, code, opts);
    // By code, not status: the refusal has one remedy whatever status a gateway sends it with.
    if (code === HEADER_AUTHORITY_NOT_EXECUTABLE) {
      return new CertenHeaderAuthorityNotExecutableError(message, status, code, opts);
    }
    if (status >= 500) return new CertenServerError(message, status, code, opts);
    if (status >= 400) return new CertenBadRequestError(message, status, code, opts);
    return new CertenError(message, status, code, opts);
  }
}

/** The gateway's word for its own codes; the status for any other. A refused or missing connection (NETWORK_ERROR) can come back. */
export function canSucceedLater(status: number, code: string): boolean {
  if (VENDORED_ERROR_CODES.includes(code)) return RETRYABLE_ERROR_CODES.includes(code);
  return code === 'NETWORK_ERROR' || (status >= 500 && status < 600) || status === 429 || status === 408;
}

export class CertenAuthError extends CertenError {}
export class CertenRateLimitError extends CertenError {
  /** Reset window in seconds when the gateway sent Retry-After. */
  get retryAfterSec(): number | undefined {
    const v = (this.details as { retryAfter?: number } | undefined)?.retryAfter;
    return typeof v === 'number' ? v : undefined;
  }
}
export class CertenBadRequestError extends CertenError {}
export class CertenServerError extends CertenError {}

export const HEADER_AUTHORITY_NOT_EXECUTABLE = 'HEADER_AUTHORITY_NOT_EXECUTABLE';

/**
 * The gateway refused `additional_authorities` on an intent. HTTP 422.
 *
 * The gateway's operator has opted out of header authorities (`INTENT_HEADER_AUTHORITIES=reject`).
 * It refuses the field by name rather than dropping a co-signer the caller asked for. A payment from a
 * kernel account refuses the field too where the gateway's proofs do not read it yet (`KERNEL_AUTHORITIES_ON_ACCOUNT`).
 *
 * The remedy is not a retry. Make the party that must co-sign an authority on the account that pays
 * (`<adi>/kernel`, via `governance` `add_authority`): every payment then waits for its signature.
 */
export class CertenHeaderAuthorityNotExecutableError extends CertenBadRequestError {
  /** What to do instead, in one paragraph. */
  get guidance(): string {
    return 'This gateway has turned off header authorities (INTENT_HEADER_AUTHORITIES=reject). '
      + 'Remove additional_authorities and put the party that must co-sign on the account\'s authorities instead: governance '
      + 'add_authority on the account that pays (<adi>/kernel). Every payment from it then waits for that signature. A payment from a '
      + 'kernel account takes additional_authorities only where the gateway has turned them on for it.';
  }
}

/**
 * An intent reached a failed state while `execute.wait()` was polling it.
 *
 * `reasonCode` says why (`expired`, `expectation_unmet`, `target_reverted`, …). Status 0: no HTTP
 * request failed — the gateway answered, and its answer was that the intent failed.
 */
export class CertenIntentFailedError extends CertenError {
  constructor(
    message: string,
    public readonly intentId: string,
    public readonly reasonCode: string | null,
    public readonly transaction: unknown,
  ) {
    super(message, 0, 'INTENT_FAILED', { body: transaction });
  }
}

/**
 * `execute.wait()` ran out of time before the intent reached the state it was waiting for.
 *
 * Deliberately neither success nor failure: the intent may still complete, and nothing here says otherwise. `lastStatus` and
 * `lastClass` are what the last poll saw (`executed` means the action ran and the proof is still being produced; `unknown` means
 * the gateway sent a status this client does not recognise), and `transaction` is that last response. Status 0: no HTTP request
 * failed.
 */
export class CertenWaitTimeoutError extends CertenError {
  constructor(
    message: string,
    public readonly intentId: string,
    public readonly timeoutMs: number,
    /** What the last poll saw, or null when no poll completed. */
    public readonly lastStatus: string | null,
    public readonly lastClass: IntentStatusClass | null,
    public readonly transaction: unknown,
  ) {
    super(message, 0, 'WAIT_TIMEOUT', { details: { intentId, timeoutMs, lastStatus, lastClass }, body: transaction });
    this.name = 'CertenWaitTimeoutError';
  }
}

/**
 * `execute.proof()` has nothing to fetch for this intent. Status 0: the gateway answered, and the answer is that no proof exists.
 *
 * `reason` says which kind of nothing it is, because the remedies differ:
 *   `proof_pending`                  the action executed and the proof bundle is still being produced - ask again later.
 *   `execution_proof_unavailable`    the action executed and its proof can never be produced - there is nothing to wait for.
 *   `not_assigned`                   the intent has neither a `proof_id` nor an Accumulate transaction hash (yet).
 */
export class CertenProofNotAvailableError extends CertenError {
  constructor(
    message: string,
    public readonly intentId: string,
    public readonly reason: 'proof_pending' | 'execution_proof_unavailable' | 'not_assigned',
    public readonly transaction: unknown,
  ) {
    super(message, 0, 'PROOF_NOT_ASSIGNED', { details: { intentId, reason }, body: transaction });
    this.name = 'CertenProofNotAvailableError';
  }
}

/**
 * The client refused to send a request to a url outside its own gateway's origin, before anything was sent.
 *
 * Raised for a url a response told the client to follow (`submit_url`), for any request url that resolves to another origin or
 * carries credentials, and for a redirect to another host. `details.url` is the url that was refused, `details.baseUrl` the
 * origin the client is bound to and `details.source` where the url came from. Status 0, not retryable: repeating it would send
 * the same url, and the safe answer is to distrust whatever produced it.
 */
export class CertenForeignOriginError extends CertenError {
  constructor(
    message: string,
    public readonly url: string,
    public readonly baseUrl: string,
    public readonly source: string,
  ) {
    super(message, 0, 'FOREIGN_ORIGIN_URL', { details: { url, baseUrl, source } });
    this.name = 'CertenForeignOriginError';
  }
}

/**
 * Why a received webhook was not accepted. Each is a distinct fix for the receiver, which is why they are not one
 * "invalid signature":
 *
 *   missing-signature            no `X-Certen-Signature` header reached the verifier (a proxy dropped it, or the wrong header was read).
 *   malformed-signature          the header is present but is not `t=<unix>,v1=<64 hex>`.
 *   unsupported-version          the header is well formed but carries no `v1` — only a version this SDK does not know.
 *   signature-mismatch           no `v1` matches HMAC-SHA256(secret, t + "." + body). Forged, altered, the wrong secret, or the body
 *                                was not the raw bytes. `hint` says which of the last two it looks like.
 *   timestamp-outside-tolerance  the signature IS authentic, but `t` is further from now than the tolerance. A replay, or a skewed clock.
 *   invalid-payload              the signature held, but the body is not JSON (the gateway never sends this).
 */
export type WebhookSignatureFailure =
  | 'missing-signature'
  | 'malformed-signature'
  | 'unsupported-version'
  | 'signature-mismatch'
  | 'timestamp-outside-tolerance'
  | 'invalid-payload';

/**
 * A webhook was not accepted. Thrown by `constructWebhookEvent`; `verifyWebhookSignature` reports the same reasons as data.
 *
 * Status 400 because that is what the receiver should answer: a delivery that fails verification is not retried into success, and
 * the gateway retries any non-2xx, so answering 400 and answering 500 cost the same. Never retryable.
 *
 * `reason` is safe to log. Nothing here carries the secret or the signature.
 */
export class CertenWebhookSignatureError extends CertenError {
  constructor(
    message: string,
    public readonly reason: WebhookSignatureFailure,
    public readonly hint?: string,
  ) {
    super(hint ? `${message} ${hint}` : message, 400, 'WEBHOOK_SIGNATURE_INVALID', { details: { reason, ...(hint ? { hint } : {}) } });
    this.name = 'CertenWebhookSignatureError';
  }
}

/** A live way to settle a 402, minted by the gateway with the refusal. */
export interface PaymentResolution {
  /** Reference the deposit is matched by. */
  payment_intent: string;
  chain: string;
  to_address: string;
  /** Send EXACTLY this. Attribution matches the amount, so a different one will not credit. */
  amount_usd: string;
  expires_at: string;
  /** True when an already-open payment covered the shortfall and was reused. */
  reused_existing: boolean;
  portal_url: string;
  cli_command: string;
  note: string;
}

/**
 * The account cannot pay for this work. HTTP 402.
 *
 * Distinct from `CertenBadRequestError` because nothing is wrong with the request
 * — it is priced, valid, and would succeed once funded. A host product needs that
 * distinction to decide between showing a top-up prompt and showing a validation
 * error.
 *
 * Two codes arrive here and they need different remedies:
 *
 *   PAYMENT_REQUIRED     the balance does not cover this request. Add funds.
 *   COMMITMENT_EXCEEDED  the balance would cover this request alone, but pending
 *                        intents have already claimed it. Add funds OR wait for
 *                        those to settle or expire — see `pendingIntents`.
 *
 * Never retried automatically, and never should be: the outcome cannot change
 * until money moves, so a retry loop is just load.
 *
 * `resolution` is null when the gateway could not mint a target (no chain
 * configured for deposits, for instance). The refusal is still valid; there is
 * simply no one-step fix to offer, so fall back to `portalUrl` on your own UI.
 */
export class CertenPaymentRequiredError extends CertenError {
  private get payload(): Record<string, unknown> {
    return (typeof this.body === 'object' && this.body !== null)
      ? this.body as Record<string, unknown>
      : {};
  }

  private nested(key: string): Record<string, unknown> {
    const v = this.payload[key];
    return (typeof v === 'object' && v !== null) ? v as Record<string, unknown> : {};
  }

  private str(obj: Record<string, unknown>, key: string): string | undefined {
    const v = obj[key];
    return typeof v === 'string' ? v : undefined;
  }

  /** True when pending commitments, not the raw balance, caused the refusal. */
  get isCommitmentExceeded(): boolean {
    return this.code === 'COMMITMENT_EXCEEDED';
  }

  /** How much more is needed, as a fixed-6dp decimal string. */
  get shortfallUsd(): string | undefined {
    return this.str(this.nested('balance'), 'shortfall_usd')
      ?? this.str(this.nested('commitments'), 'shortfall_usd');
  }

  get spendableUsd(): string | undefined {
    return this.str(this.nested('balance'), 'spendable_usd');
  }

  /** Non-terminal intents that have already claimed balance. Commitment case only. */
  get pendingIntents(): number | undefined {
    const v = this.nested('commitments').pending_intents;
    return typeof v === 'number' ? v : undefined;
  }

  /** Re-send the request with this to reuse the price you were quoted. */
  get quoteId(): string | undefined {
    return this.str(this.nested('quote'), 'id');
  }

  /** After this, the quoted price is gone and the work must be re-quoted. */
  get quoteExpiresAt(): string | undefined {
    return this.str(this.nested('quote'), 'expires_at')
      ?? this.str(this.payload, 'quote_expires_at');
  }

  /** The payment target, or null when the gateway could not offer one. */
  get resolution(): PaymentResolution | null {
    const r = this.payload.resolve;
    if (typeof r !== 'object' || r === null) return null;
    const o = r as Record<string, unknown>;
    return typeof o.payment_intent === 'string' ? (r as PaymentResolution) : null;
  }

  /** Deep link for your own UI to send the customer to. */
  get portalUrl(): string | undefined {
    return this.resolution?.portal_url;
  }

  /** The exact command that settles this from a terminal. */
  get cliCommand(): string | undefined {
    return this.resolution?.cli_command;
  }

  /**
   * One line fit to show a person, whichever code arrived.
   *
   * Provided so every host product does not re-derive the same sentence, and get
   * the commitment case wrong by telling the customer to add funds when waiting
   * would also work.
   */
  get summary(): string {
    const short = this.shortfallUsd;
    if (this.isCommitmentExceeded) {
      const n = this.pendingIntents;
      return `Pending work has already claimed this balance${n ? ` (${n} intent${n === 1 ? '' : 's'})` : ''}`
        + `${short ? `, leaving ${short} USD short` : ''}. Add funds, or wait for it to settle.`;
    }
    return short
      ? `Not enough funds: ${short} USD short of this request.`
      : 'Not enough funds for this request.';
  }
}
