/**
 * Resolve a PendingRef into a fully-populated ResolvedTx, decoding what the transaction actually does.
 *
 * The decoding itself lives in src/decode/ as an ordered registry of decoders — see decode/types.ts for
 * why, and docs/INTEGRATION.md §1 for how to add one for your own payload format.
 */
import { AccumulateClient } from './accumulate/client.js';
import { ActionSummary, PendingRef, ResolvedTx } from './types.js';
import { DecoderRegistry, buildRegistry } from './decode/registry.js';
import { TxBody } from './decode/types.js';
import { extractTxHeader } from './accumulate/header.js';
import { extractAcceptance, extractGovernance } from './decode/facts.js';
import { bodyHashRefusal, type BodyHashRefusal } from './binding/body-hash.js';

export type ResolveResult =
  | { kind: 'resolved'; tx: ResolvedTx }
  /** We could not read the transaction. NOT a statement about whether it still exists — retry. */
  | { kind: 'unavailable'; error: string }
  /**
   * The transaction will never take another vote. DAX-F213: when the chain still holds it (every final state but `not_found`), `tx` is the
   * transaction read exactly as a pending one is, and `chainStatus` its final status, so the seat can still JUDGE it and record that judgement
   * (its vote is then recorded as not submitted). `not_found` carries neither: there is nothing to read.
   */
  | {
    kind: 'gone'; reason: 'not_found' | 'executed' | 'expired' | 'failed'; tx?: ResolvedTx; chainStatus?: 'executed' | 'rejected' | 'failed' | 'expired';
    /** VR C11 T-10: a final transaction whose body does not hash to it: it ends the request, but it is never decoded or judged (no `tx`). */
    unproven?: BodyHashRefusal;
  }
  /**
   * VR C11 T-10: the node answered, but the transaction it returned does not hash to the one asked for (or cannot be shown to). Nothing about the
   * transaction is known from this read: not a verdict and not a final state. Read again later.
   */
  | { kind: 'unproven'; refusal: BodyHashRefusal };

export class Resolver {
  private readonly decoders: DecoderRegistry;

  /** `decoders` defaults to the built-in chain, which is what tests and single-format deployments want. */
  constructor(private readonly acc: AccumulateClient, decoders?: DecoderRegistry) {
    this.decoders = decoders ?? defaultRegistry();
  }

  async resolve(ref: PendingRef): Promise<ResolveResult> {
    // Read the transaction where it lives. A discoverer that knows the principal (every pending-list hit
    // does: the txID is `<hash>@<principal>`) says so; otherwise the signer page, as it always was. In the
    // wrapper model the signer page is Trust Stamp's, which the transaction never touches.
    const pend = await this.acc.getPendingTx(ref.txHash, ref.principal ?? ref.signerUrl);
    if (pend.unavailable) return { kind: 'unavailable', error: 'the node could not be queried' };
    // VR C11: a status not in Accumulate's status list is not final, and nothing is judged or voted on while it stands: ask again next poll.
    if (pend.statusUnknown !== undefined) return { kind: 'unavailable', error: `transaction_status_unknown: ${pend.statusUnknown}` };
    if (!pend.found) return { kind: 'gone', reason: 'not_found' };
    // DAX-F100: a transaction whose chain status is final-failed (an authority rejected it, or it ran and failed) will never take another
    // vote. Left "resolved" it was handed to the engine again on every poll for the life of the signer (a held request: one round trip each).
    // DAX-F213: it is still READ, so the seat judges it once (the orchestrator never votes on it).
    const reason = pend.executed ? 'executed' : pend.expired ? 'expired' : pend.failed ? 'failed' : undefined;
    const chainStatus = reason === 'failed' ? (/reject/i.test(pend.status ?? '') ? 'rejected' : 'failed') : reason;
    // VR C11 T-10: before any decoder (operator-loaded decoder modules included) or anything else reads the body, the transaction returned must
    // hash to the one asked for. A pending one that fails is only that: no decode, read again later. A final one still ends the request (like
    // not_found, on the node's word), but it is not decoded or judged: it carries the refusal and no transaction.
    const unproven = bodyHashRefusal(ref.txHash, pend.rawTransaction);
    if (unproven) return reason ? { kind: 'gone', reason, chainStatus: chainStatus!, unproven } : { kind: 'unproven', refusal: unproven };
    const tx = await this.read(ref, pend);
    if (reason) return { kind: 'gone', reason, tx, chainStatus: chainStatus! };
    return { kind: 'resolved', tx };
  }

  private async read(ref: PendingRef, pend: Awaited<ReturnType<AccumulateClient['getPendingTx']>>): Promise<ResolvedTx> {
    const info = await this.acc.getSignerInfo(ref.signerUrl);
    // the body of the transaction whose hash was checked, never a separate member of the answer
    const raw = pend.rawTransaction as { body?: unknown } | undefined;
    const body = ((raw && typeof raw === 'object' && raw.body && typeof raw.body === 'object' ? raw.body : undefined) ?? pend.body ?? { type: 'unknown' }) as TxBody;
    const { summary, operationId } = this.decoders.decode(body, { principal: pend.principal ?? '' });
    // The header is read for EVERY transaction, independent of which decoder claimed the body: an
    // acceptance WriteData (decision 0028) needs `authorities` exactly as much as an intent does.
    const { header, expiryUnreadable } = pend.header ?? extractTxHeader(pend.rawTransaction, pend.principal ?? '');
    // Body facts (Phase 6.1/6.2), read for every body whatever decoder claimed it — like the header.
    const governance = extractGovernance(body, pend.principal ?? '');
    const acceptance = extractAcceptance(body, pend.principal ?? '');

    return {
        txHash: ref.txHash,
        account: pend.principal ?? '',
        signerUrl: ref.signerUrl,
        signerVersion: info.version,
        bodyType: body.type,
        operationId,
        summary,
        ...(governance ? { governance } : {}),
        ...(acceptance ? { acceptance } : {}),
        header,
        ...(expiryUnreadable ? { headerExpiryUnreadable: expiryUnreadable } : {}),
        rawTransaction: pend.rawTransaction,
        lastUsedOn: info.lastUsedOn,
        ...(ref.delegators ? { delegators: ref.delegators } : {}),
    };
  }
}

let _default: DecoderRegistry | undefined;
/** The built-in decoder chain, built once. */
function defaultRegistry(): DecoderRegistry {
  return (_default ??= buildRegistry(undefined));
}

/**
 * Decode a transaction body with the built-in decoder chain.
 *
 * A convenience over the default registry, for tests and for tools that want a summary without a client.
 * A configured daemon uses its own registry (built in index.ts) so that decoders loaded from
 * `resolver.decoder_modules` are included — this function only ever sees the built-ins.
 */
export function decodeSummary(
  body: { type: string; [k: string]: unknown },
  principal: string,
): { summary: ActionSummary; operationId?: string } {
  const { summary, operationId } = defaultRegistry().decode(body as TxBody, { principal });
  return { summary, operationId };
}

// Re-exported so existing importers of `src/resolver.js` keep working.
export { decodeCertenIntent, type CertenIntent } from './decode/decoders/certen-intent.js';
export type { SummaryDecoder, DecodedAction, DecodeContext, TxBody } from './decode/types.js';
