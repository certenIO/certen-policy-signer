/**
 * VR C11 WP2: the question about a data write carries the transaction itself (`PolicyRequest.transaction`), so a decision service can read every field of a
 * kernel payment from the bytes that the signed hash covers, and compute that hash again.
 *
 * Sent only when this signer has hashed the exact copy it sends and the hash is `txHash` (body-hash.ts: nothing outside the hash is in it). Otherwise the
 * member is absent and `transactionNotSent` says why, by name. It is added after the display was made and is in no hash: not in `summaryHash`, not in `binding`.
 *
 * The size limit is on the whole request, because that is what a service limits: the Console refuses a body over 64 KiB (its src/service/transport.ts,
 * maxBodyBytes), and a refused request is a decision never made. An entry has at most 20,480 bytes (Accumulate protocol, TransactionSizeMax), about 41 KB of
 * hex. A kernel intent whose transaction was not sent is never approved (`unshownKernelRefusal`): nobody can have been shown what it does. Pure.
 */
import type { PolicyRequest, TransactionNotSent } from '../types.js';
import { bodyHashRefusal } from './body-hash.js';
import { readKernelIntent } from './kernel-entry.js';

/** The most bytes of JSON a request may have with its transaction in it. */
export const DECISION_REQUEST_MAX_BYTES = 64 * 1024;

const bytesOf = (v: unknown): number => Buffer.byteLength(JSON.stringify(v), 'utf8');

/** `pr` with the transaction of a data write, or with the reason it is not there. Every other body type is returned as it is. */
export function withDecisionTransaction(pr: PolicyRequest, rawTransaction: unknown): PolicyRequest {
  if (pr.bodyType !== 'writeData' && pr.bodyType !== 'writeDataTo') return pr;
  const notSent = (why: TransactionNotSent): PolicyRequest => ({ ...pr, transactionNotSent: why });
  let copy: unknown;
  // What JSON makes of it is what is sent, so that is what is hashed.
  try { copy = rawTransaction === undefined ? undefined : JSON.parse(JSON.stringify(rawTransaction)); } catch { return notSent({ reason: 'transaction_hash_unverifiable' }); }
  const refused = bodyHashRefusal(pr.txHash, copy);
  if (refused) return notSent({ reason: refused.lastError });
  const sent: PolicyRequest = { ...pr, transaction: copy as NonNullable<PolicyRequest['transaction']> };
  // Only sizes that are the same on every poll and for every page: a member that varies would make each poll a new revision of the item on the Console.
  if (bytesOf(sent) > DECISION_REQUEST_MAX_BYTES) return notSent({ reason: 'transaction_too_large', transactionBytes: bytesOf(copy), limitBytes: DECISION_REQUEST_MAX_BYTES });
  return sent;
}

/** Why an approve of this request must be refused because it is a kernel intent and the transaction was not in the question; undefined otherwise. */
export function unshownKernelRefusal(pr: PolicyRequest, rawTransaction: unknown): { lastError: 'kernel_transaction_not_sent'; reason: string; evidence: Record<string, unknown> } | undefined {
  if (pr.transactionNotSent === undefined || readKernelIntent(rawTransaction) === undefined) return undefined;
  const { reason, ...sizes } = pr.transactionNotSent;
  return {
    lastError: 'kernel_transaction_not_sent',
    reason: `refusing to approve: this is a kernel intent and the transaction could not be shown to whoever decided (${reason})`,
    evidence: { notSent: reason, ...sizes },
  };
}
