/**
 * What a transaction's recorded status means for a vote (VR C11).
 *
 * Source: Accumulate's own status list, gitlab.com/accumulatenetwork/accumulate v1.4.2 (the version the validator's go.mod pins),
 * pkg/errors/status.yml (codes and descriptions) and pkg/errors/enums_gen.go (the JSON names, read case-insensitively). Accumulate sets a
 * message record's status from the transaction's own status (internal/api/v3/load.go), and its `Status.Delivered()` is true for every code of
 * 300 or more (pkg/errors/errors.go:22). The signer is stricter about the codes that are routing or transport retries: those are not final.
 *
 *   final_success   201 delivered
 *   final_rejected  406 rejected
 *   final_expired   407 expired
 *   final_failure   400 badRequest, 401 unauthenticated, 402 insufficientCredits, 403 unauthorized, 404 notFound, 405 notAllowed,
 *                   409 conflict, 411 badSignerVersion, 412 badTimestamp, 413 badUrlLength, 414 incompleteChain, 415 insufficientBalance,
 *                   500 internalError, 501 unknownError, 502 encodingError, 503 fatalError, 505 wrongType, 508 invalidRecord
 *   not_final       200 ok, 202 pending, 203 remote, 301 wrongPartition (routing), 504 notReady, 506 noPeer, 507 peerMisbehaved,
 *                   509 streamAborted (transport: ask again)
 *   unknown         any other code or name: not final, never voted on, alarmed by name (`transaction_status_unknown`)
 *
 * Pure: no clock, no network.
 */
export type TxStatusClass = 'final_success' | 'final_rejected' | 'final_expired' | 'final_failure' | 'not_final' | 'unknown';

/** Accumulate v1.4.2 `errors.Status`: JSON name, code, and what it means here. */
export const ACCUMULATE_STATUSES: ReadonlyArray<readonly [name: string, code: number, cls: Exclude<TxStatusClass, 'unknown'>]> = [
  ['ok', 200, 'not_final'],
  ['delivered', 201, 'final_success'],
  ['pending', 202, 'not_final'],
  ['remote', 203, 'not_final'],
  ['wrongPartition', 301, 'not_final'],
  ['badRequest', 400, 'final_failure'],
  ['unauthenticated', 401, 'final_failure'],
  ['insufficientCredits', 402, 'final_failure'],
  ['unauthorized', 403, 'final_failure'],
  ['notFound', 404, 'final_failure'],
  ['notAllowed', 405, 'final_failure'],
  ['rejected', 406, 'final_rejected'],
  ['expired', 407, 'final_expired'],
  ['conflict', 409, 'final_failure'],
  ['badSignerVersion', 411, 'final_failure'],
  ['badTimestamp', 412, 'final_failure'],
  ['badUrlLength', 413, 'final_failure'],
  ['incompleteChain', 414, 'final_failure'],
  ['insufficientBalance', 415, 'final_failure'],
  ['internalError', 500, 'final_failure'],
  ['unknownError', 501, 'final_failure'],
  ['encodingError', 502, 'final_failure'],
  ['fatalError', 503, 'final_failure'],
  ['notReady', 504, 'not_final'],
  ['wrongType', 505, 'final_failure'],
  ['noPeer', 506, 'not_final'],
  ['peerMisbehaved', 507, 'not_final'],
  ['invalidRecord', 508, 'final_failure'],
  ['streamAborted', 509, 'not_final'],
];

const BY_CODE = new Map(ACCUMULATE_STATUSES.map(([n, c, k]) => [c, { name: n, code: c, cls: k }]));
const BY_NAME = new Map(ACCUMULATE_STATUSES.map(([n, c, k]) => [n.toLowerCase(), { name: n, code: c, cls: k }]));

export interface TxStatus { cls: TxStatusClass; name: string; code: number | null }

/**
 * Classify a record's status. The number (`statusNo`) decides when it is given; the name only when it is not. A record that gives neither is
 * `not_final` with an empty name (a pending read, as before). Anything else not in the list is `unknown`.
 */
export function classifyTxStatus(status: unknown, statusNo: unknown): TxStatus {
  const no = typeof statusNo === 'number' ? statusNo : typeof statusNo === 'string' && /^\d+$/.test(statusNo) ? Number(statusNo) : undefined;
  if (no !== undefined && no !== 0) {
    const k = BY_CODE.get(no);
    return k ? { cls: k.cls, name: k.name, code: k.code } : { cls: 'unknown', name: String(status ?? ''), code: no };
  }
  const name = status === undefined || status === null ? '' : String(status);
  if (name === '') return { cls: 'not_final', name: '', code: null };
  const k = BY_NAME.get(name.toLowerCase());
  return k ? { cls: k.cls, name: k.name, code: k.code } : { cls: 'unknown', name, code: null };
}

/**
 * What one `getPendingTx` read says, for every caller that acts on it (resolver, officer intake, enrolment settlement, the pending listings).
 * The raw client sets the flags from `classifyTxStatus`; this is the single reading of those flags. `status_unknown` is never signed and is
 * alarmed; `executed`, `expired` and `failed` are final and end unsigned; `unavailable` is asked again; only `pending` may take a vote.
 */
export type TxReadState = 'unavailable' | 'not_found' | 'status_unknown' | 'executed' | 'expired' | 'failed' | 'pending';

export function txReadState(p: { found: boolean; unavailable?: boolean; statusUnknown?: string; executed?: boolean; expired?: boolean; failed?: boolean }): TxReadState {
  if (p.unavailable) return 'unavailable';
  if (!p.found) return 'not_found';
  if (p.statusUnknown !== undefined) return 'status_unknown';
  if (p.executed) return 'executed';
  if (p.expired) return 'expired';
  if (p.failed) return 'failed';
  return 'pending';
}
