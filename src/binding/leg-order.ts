/**
 * VR C06-A8: the order the signers give the legs of a kernel payment on several chains.
 *
 * It is the metadata of the transaction's header, exactly one of two ASCII texts, alone or before what the payment claims (claims.ts), so it is part of what is signed and of the transaction hash. Each leg
 * waits until every leg before it is over in a final block: it ran, or its window closed, or its kernel moved to another epoch. With `stop`, the legs
 * after one that can never run are held back and never run; with `continue`, they run all the same. CERTEN's relayer keeps the order: it is
 * `serviced`, never `enforced`, because no chain can see another.
 *
 * The signer shows the order in words (`TransactionHeaderInfo.order`, the display's `Order` pair) and refuses to APPROVE, by name:
 * - `kernel_order_not_understood`: metadata that begins with `certen-order` (any case) and is neither text, which no relayer runs; or an order on a kernel
 *   intent whose legs cannot wait for each other (two legs on one chain, where one proof opens both; a leg that does not end after the one before it);
 * - `header_metadata_unreadable`: metadata that is not hex of whole bytes, so whether it is an order cannot be known.
 * - `kernel_claims_not_understood` (VF-26): metadata that begins like the claims of a payment (claims.ts) and cannot be read as such.
 * A reject is never refused here: it can only end the transaction. Other metadata is no order and changes nothing. The same texts and rules as the SDK's
 * kernel/order.ts and the relayer's leg_order.py. Pure.
 */
import { orderBesideClaims, readClaims } from './claims.js';
import { readKernelIntent } from './kernel-entry.js';

export type LegOrder = 'stop' | 'continue';

export const LEG_ORDER_TEXT: Readonly<Record<LegOrder, string>> = {
  stop: 'certen-order/1;on-failure=stop',
  continue: 'certen-order/1;on-failure=continue',
};

export const LEG_ORDER_SENTENCE = 'The order is serviced, not enforced: CERTEN proves and sends each leg only when the legs before it are over in a final '
  + 'block, but no chain can see another, so a third party who proves a later leg himself can run it early.';

/** The order a header declares, as shown to whoever decides. */
export interface HeaderOrder {
  onFailure: LegOrder;
  /** the text of the order in the header's metadata, one of `LEG_ORDER_TEXT`; the claims of the payment may stand behind it */
  text: string;
  guarantee: 'serviced';
  /** the order in words: the chains in turn, what happens when one cannot run, and that it is serviced */
  words: string;
}

const PREFIX = 'certen-order';

export type MetadataReading =
  | { ok: true; metadata?: string; order?: LegOrder }
  | { ok: false; lastError: 'kernel_order_not_understood' | 'header_metadata_unreadable'; detail: string };

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/**
 * The header's metadata as recorded (lowercase hex, no 0x) and the order it declares. Absent, null and empty metadata are no metadata. v3 JSON writes
 * bytes as hex; anything else is unreadable.
 */
export function readHeaderMetadata(rawTransaction: unknown): MetadataReading {
  const header = isObj(rawTransaction) && isObj(rawTransaction['header']) ? rawTransaction['header'] : {};
  const v = header['metadata'];
  if (v === undefined || v === null || v === '') return { ok: true };
  if (typeof v !== 'string' || !/^(?:0x)?(?:[0-9a-fA-F]{2})+$/.test(v)) {
    return { ok: false, lastError: 'header_metadata_unreadable', detail: `header.metadata is not hex of whole bytes: ${JSON.stringify(v).slice(0, 80)}` };
  }
  const metadata = v.replace(/^0x/, '').toLowerCase();
  const text = Buffer.from(metadata, 'hex').toString('latin1');
  for (const o of ['stop', 'continue'] as const) if (text === LEG_ORDER_TEXT[o]) return { ok: true, metadata, order: o };
  const beside = orderBesideClaims(metadata);
  if (beside) return { ok: true, metadata, order: beside };
  if (text.slice(0, PREFIX.length).toLowerCase() === PREFIX) {
    return {
      ok: false, lastError: 'kernel_order_not_understood',
      detail: `the metadata ${JSON.stringify(text.slice(0, 80))} begins with certen-order but is neither ${LEG_ORDER_TEXT.stop} nor ${LEG_ORDER_TEXT.continue}, alone or before claims that can be read; no relayer runs it`,
    };
  }
  return { ok: true, metadata };
}

/** The order in words. `chainIds` in index order when the transaction is a kernel intent that reads, else none. */
export function describeLegOrder(o: LegOrder, chainIds?: Array<bigint | number>): string {
  const turn = chainIds && chainIds.length > 0
    ? `the chains run one after the other, in this order: ${chainIds.map((c) => `chain ${c}`).join(', then ')}; `
    : 'the legs run one after the other, in the order of the index; ';
  return turn + (o === 'stop' ? 'if one can never run, those after it are held back and never run. ' : 'if one can never run, those after it run all the same. ')
    + LEG_ORDER_SENTENCE;
}

/** The order of this transaction as shown, or undefined when it declares none (or one that is refused: that is shown by the refusal). */
export function headerOrderOf(rawTransaction: unknown): HeaderOrder | undefined {
  const m = readHeaderMetadata(rawTransaction);
  if (!m.ok || !m.order) return undefined;
  const kernel = readKernelIntent(rawTransaction);
  const chains = kernel?.ok ? kernel.legs.map((l) => l.chainId) : undefined;
  return { onFailure: m.order, text: LEG_ORDER_TEXT[m.order], guarantee: 'serviced', words: describeLegOrder(m.order, chains) };
}

/** Why the legs of a kernel intent in an order cannot keep it, or undefined. */
function orderProblem(legs: Array<{ chainId: bigint; notAfter: bigint }>): string | undefined {
  const seen = new Map<string, number>();
  for (const [i, l] of legs.entries()) {
    const c = String(l.chainId);
    if (seen.has(c)) return `legs ${seen.get(c)} and ${i} are both on chain ${c}; one proof there opens both, so one cannot wait for the other`;
    seen.set(c, i);
    if (i > 0 && l.notAfter <= legs[i - 1]!.notAfter) {
      return `leg ${i} ends at ${l.notAfter}, not after leg ${i - 1} (${legs[i - 1]!.notAfter}); in an order each leg ends after the one before it`;
    }
  }
  return undefined;
}

/**
 * Why an APPROVE of this transaction must be refused on account of its order, or undefined. A kernel intent that does not read is left to the leg
 * deadline guard, which refuses it by name (`kernel_intent_undecodable`).
 */
export function legOrderRefusal(rawTransaction: unknown): { lastError: string; reason: string; evidence?: Record<string, unknown> } | undefined {
  const m = readHeaderMetadata(rawTransaction);
  if (!m.ok) {
    const what = m.lastError === 'header_metadata_unreadable' ? 'the header metadata cannot be read, so whether it declares an order cannot be known' : 'the order is not understood';
    return { lastError: m.lastError, reason: `refusing to approve: ${what} (${m.detail})` };
  }
  const claims = readClaims(m.metadata);
  if (claims.state === 'unreadable') return { lastError: 'kernel_claims_not_understood', reason: `refusing to approve: what the payment claims cannot be read (${claims.why})` };
  if (!m.order) return undefined;
  const kernel = readKernelIntent(rawTransaction);
  if (!kernel?.ok) return undefined;
  const problem = orderProblem(kernel.legs);
  if (problem === undefined) return undefined;
  return {
    lastError: 'kernel_order_not_understood',
    reason: `refusing to approve: the legs cannot keep the order ${LEG_ORDER_TEXT[m.order]} (${problem})`,
    evidence: { order: LEG_ORDER_TEXT[m.order] },
  };
}
