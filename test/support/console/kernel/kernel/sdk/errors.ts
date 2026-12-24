import type { IntentStatusClass } from './intent-states.js';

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

  constructor(
    message: string,
    status: number,
    code: string,
    opts: { requestId?: string; details?: unknown; body?: unknown } = {},
  ) {
    super(message);
    this.name = 'CertenError';
    this.status = status;
    this.code = code;
    this.requestId = opts.requestId;
    this.details = opts.details;
    this.body = opts.body;
  }

  /**
   * True when repeating this identical request can eventually succeed on its own.
   *
   * Status alone gets two cases wrong, and both are decided by the CODE:
   *
   * - `IDEMPOTENCY_KEY_IN_FLIGHT` is a 409, which status-wise reads as "do not retry" — but the
   *   whole point of that code is that an identical request is already running, and retrying the
   *   SAME key is precisely the correct response. Treating it as terminal fails a request that
   *   would have succeeded a moment later.
   * - `PLAN_QUOTA_EXCEEDED` is a 429, which reads as "back off and retry" — but it is a quota for
   *   the billing period, not a per-second rate. No amount of backing off clears it, so retrying
   *   only burns the attempts a genuinely transient failure would need.
   */
  get isRetryable(): boolean {
    if (this.code === 'NETWORK_ERROR') return true;
    // Code beats status, in both directions.
    if (this.code === 'IDEMPOTENCY_KEY_IN_FLIGHT') return true;
    if (this.code === 'PLAN_QUOTA_EXCEEDED') return false;
    // A feature the operator has not switched on does not switch on by retrying, whatever the 503 says.
    if (this.code === 'CREDIT_TOPUP_DISABLED' || this.code === 'DRIP_DISABLED') return false;
    if (this.status >= 500 && this.status < 600) return true;
    if (this.status === 429) return true;
    if (this.status === 408) return true;
    return false;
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
    opts?: { requestId?: string; details?: unknown; body?: unknown },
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
 * CERTEN's validators do count a header authority's signature and prove it (proof v2 role
 * `header-authority`), so on a gateway running `allow` the intent executes once every named book has
 * signed; this one refuses the field by name rather than dropping a co-signer the caller asked for.
 *
 * The remedy is not a retry. Ask the gateway's operator to allow header authorities, or make the party
 * that must co-sign an authority on the ACCOUNT (a key book on the account's authority set, e.g. via
 * `governance` `add_authority`); or, for a per-payment participant, have it accept in a separate
 * transaction first.
 */
export class CertenHeaderAuthorityNotExecutableError extends CertenBadRequestError {
  /** What to do instead, in one paragraph. */
  get guidance(): string {
    return 'This gateway has turned off header authorities (INTENT_HEADER_AUTHORITIES=reject). '
      + 'Ask its operator to set INTENT_HEADER_AUTHORITIES=allow, or remove additional_authorities and put '
      + 'the party that must co-sign on the account\'s authorities instead (governance add_authority on the '
      + 'account), or have it accept in a separate transaction before this intent is opened.';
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
