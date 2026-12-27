import { NOTHING_DONE_ERROR_CODES } from './error-codes.js';
import { neverSent, retrySafetyOf } from './retry-safety.js';

/**
 * The one rule for what may be said about a failure around a write.
 *
 * - `nothing_left`: nothing that changes anything has left this process, or the gateway refused it. The request may be made again.
 * - `may_have_left`: a signature or a write may have gone out. From then on no failure is retryable and none may say that nothing was submitted,
 *   whatever its code or status, and also when it is a later read that failed. It says that it may have been sent, by which id, and that the status is
 *   to be asked for first.
 *
 * It is judged by what left and what came back, never by a list of codes that is kept here. Two answers are read: the 5xx of which the
 * gateway's own catalogue says that nothing was done, and the refusal that itself speaks of an earlier send (`SPEAKS_OF_AN_EARLIER_ONE`). The SDK's client and its longer calls, the CLI and the MCP server all
 * take it from here.
 */
export type SendState = 'nothing_left' | 'may_have_left';

/** A write that has left, or may have, and what it can be asked for by. */
export interface SentWrite {
  /** The request, such as `POST /v1/transaction/{id}/signature` with the id in it. */
  request: string;
  /** What the id is one of. */
  kind?: 'intent' | 'governance' | 'sign' | 'identity' | 'record';
  id?: string;
  /** The Accumulate transaction, when it is known. */
  transaction?: string;
}

/**
 * Requests that only prepare: they give a text to sign, a price, or a token for this process. Nothing anyone would do twice comes of them. What the
 * specification calls idempotent, and an answer that still asks for a signature, are known from themselves and are not listed here.
 */
const PREPARES = /^POST \/v1\/(quote|signup\/challenge|kernel-accounts\/challenge|portal\/device)$/;

const pathOf = (url: string): string => url.slice(Math.max(0, url.indexOf('/v1/'))).split(/[?#]/)[0]!;
const nameOf = (method: string, url: string): string => `${method.toUpperCase()} ${pathOf(url)}`;

/** Whether this request, made twice, leaves what it leaves when it is made once. */
export function changesNothingFurther(method: string, url: string): boolean {
  return !/^(POST|PATCH)$/i.test(method) || retrySafetyOf(method, url) === 'idempotent' || PREPARES.test(nameOf(method, url));
}

/**
 * The gateway's refusal of a prepared request that was used already or is too old: an earlier signature of it may still have arrived. This request did
 * nothing, and yet another one, prepared anew, can run beside the first.
 */
export const SPEAKS_OF_AN_EARLIER_ONE = 'PREPARED_REQUEST_GONE';

/**
 * The state after this failure of this one request. A 4xx is a refusal, and 408 is not one: it says that time ran out. A 5xx says that something went
 * wrong, and not before or after what, unless the catalogue says it of the code (`nothing_done`). No answer at all leaves it open unless no connection was made.
 */
export function stateAfterFailure(method: string, url: string, status: number, transportCode: string | undefined, code?: string): SendState {
  if (changesNothingFurther(method, url)) return 'nothing_left';
  if (status === 0) return neverSent(transportCode) ? 'nothing_left' : 'may_have_left';
  if (code === SPEAKS_OF_AN_EARLIER_ONE) return 'may_have_left';
  if (status >= 500 && code !== undefined && NOTHING_DONE_ERROR_CODES.includes(code)) return 'nothing_left';
  return status >= 400 && status < 500 && status !== 408 ? 'nothing_left' : 'may_have_left';
}

const KINDS: Record<string, SentWrite['kind']> = { transaction: 'intent', governance: 'governance', sign: 'sign', identity: 'identity' };
const HASH = /[0-9a-f]{64}/i;

/** What this request can be asked for by: from its answer, else from its path. */
export function sentWrite(method: string, url: string, answer?: unknown): SentWrite {
  const a = (answer !== null && typeof answer === 'object' ? answer : {}) as Record<string, unknown>;
  const [, , of = '', inPath] = pathOf(url).split('/');
  const kind = KINDS[of] ?? 'record';
  const own = { intent: a.intent_id, governance: a.governance_op_id, sign: a.sign_request_id, identity: a.id, record: a.id }[kind];
  const id = typeof own === 'string' && own !== '' ? own : kind !== 'record' && inPath ? decodeURIComponent(inPath) : undefined;
  const transaction = HASH.exec(String(a.tx_hash ?? a.accum_tx_hash ?? ''))?.[0]?.toLowerCase();
  return { request: nameOf(method, url), kind, ...(id ? { id } : {}), ...(transaction ? { transaction } : {}) };
}

/** What has left with this answer: nothing when the request only prepares, or when what it opened still waits for a signature. */
export function leftWith(method: string, url: string, answer: unknown): SentWrite | undefined {
  if (changesNothingFurther(method, url)) return undefined;
  const a = answer as { signing_data?: unknown; status?: unknown } | null | undefined;
  return a?.signing_data || a?.status === 'signing_required' ? undefined : sentWrite(method, url, answer);
}

/** The write in words, for "ask by". The last one that has a name says most. */
export function sentInWords(sent: readonly SentWrite[]): string | undefined {
  const w = [...sent].reverse().find((x) => x.id || x.transaction);
  if (!w) return undefined;
  const what = { intent: 'intent ', governance: 'governance operation ', sign: 'sign request ', identity: 'identity ', record: '' }[w.kind ?? 'record'];
  return [w.id ? `${what}${w.id}` : '', w.transaction ? `transaction ${w.transaction}` : ''].filter(Boolean).join(', ');
}

/** A governance operation that was signed, by its id and by the transaction the gateway named (a hash or a TxID). */
export function governanceSent(id: string, tx: string | undefined): SentWrite {
  return sentWrite('POST', '/v1/governance', { governance_op_id: id, tx_hash: tx });
}

type Listener = (write: SentWrite) => void;
const listeners = new Set<Listener>();
/**
 * Told of every write of this process that has left or may have. For a program in which one run is one thing, as in the CLI and in one tool call of the
 * MCP server: what it says at the end rests on everything that it did. Returns the function that ends it.
 */
export function onWriteLeft(listener: Listener): () => void {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}
export function writeLeft(write: SentWrite): void { for (const l of listeners) l(write); }

/** What to say of a failure after which something may have left, to a person or to a program. */
export function askFirst(sent: readonly SentWrite[], idempotencyKey?: string): string {
  return 'This may have been sent, and nobody said what became of it, so do not send it as a new request. Ask for its status first, by '
    + `${sentInWords(sent) ?? 'its id or by the transaction\'s hash'}${idempotencyKey ? `, or send exactly the same request with the same Idempotency-Key (${idempotencyKey}): the gateway then answers for the first one` : ', or in the list of what it makes'}.`;
}

/** What an error can be told about the writes before it (CertenError). */
interface Told { followsSending(sent: readonly SentWrite[], again?: string): unknown }
const canBeTold = (e: unknown): e is Told => typeof (e as Partial<Told> | null)?.followsSending === 'function';

/** Notes a write that a call of several requests has sent. */
export type Left = (write: SentWrite) => void;
/**
 * A call of several requests. It notes what has left; an error that ends the call after that is judged as the write itself would be. `again`: what to do
 * when the same call goes on from where it stopped.
 */
export async function asOneWrite<T>(call: (left: Left) => Promise<T>, again?: string): Promise<T> {
  const sent: SentWrite[] = [];
  try { return await call((w) => { sent.push(w); }); } catch (e) {
    if (canBeTold(e)) e.followsSending(sent, again);
    throw e;
  }
}
