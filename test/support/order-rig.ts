/**
 * VR C06-A8: one approve of a pending kernel intent through the real orchestrator, with a fixed clock and fixed keys, so what leaves the signer (the vote
 * envelope) and what the engine is asked (the policy request, its display and summary hash) can be compared byte for byte. No network: mock client,
 * FICTIONAL accounts.
 */
import pino from 'pino';
import { MockAccumulateClient } from '../../src/accumulate/client.js';
import { Orchestrator } from '../../src/orchestrator.js';
import { MockPolicyClient } from '../../src/policy/policy.js';
import { Resolver } from '../../src/resolver.js';
import { singleKeyring } from '../../src/signer/keyring.js';
import { LocalSigner } from '../../src/signer/signer.js';
import { MemoryStore } from '../../src/store/store.js';
import type { Decision } from '../../src/types.js';
import { NO_PAUSES } from './no-pauses.js';
import { hashOf } from './honest-tx.js';
import { NOW_S, k2Tx, kernelTx, writeOf, kernelItems, K2_NOT_AFTER, type RawTx } from './kernel-entry.js';

export const ORDER_PAGE = 'acc://fic-seat.acme/book/1';
/** The hash the golden was written under (d948e1d), which none of its bodies hash to. A test asks for it only to show that such a node gets no vote. */
export const ORDER_TX = 'c9'.repeat(32);

/** `asked` is each policy request without its `requestId`, a fresh random UUID per request. */
export interface Approved { status: string; lastError?: string; votes: unknown[]; asked: unknown[] }

/** The hash an honest node gives `tx`; a body no encoder can hash is asked for under ORDER_TX. */
export function orderTxOf(tx: RawTx): string {
  try { return hashOf(tx); } catch { return ORDER_TX; }
}

/** Run one pending transaction through the orchestrator under an engine that answers `decision`. The node holds `tx` under `txHash` (honest by default). */
export async function approveOnce(tx: RawTx, nowS = NOW_S, decision: Decision['decision'] = 'approve', submitRejectVote = false, txHash = orderTxOf(tx)): Promise<Approved> {
  const acc = new MockAccumulateClient();
  acc.addPending(txHash, { rawTransaction: tx, body: tx.body, principal: String(tx.header['principal'] ?? '') });
  const policy = new MockPolicyClient((): Decision => ({ decision, reason: 'FICTIONAL engine' }));
  const orch = new Orchestrator({
    pauses: NO_PAUSES, accumulate: acc, keyring: singleKeyring(new LocalSigner(new Uint8Array(32).fill(7)), ORDER_PAGE), policy, store: new MemoryStore(),
    resolver: new Resolver(acc), logger: pino({ level: 'silent' }), now: () => nowS * 1000, ...(submitRejectVote ? { options: { submitRejectVote: true } } : {}),
  });
  const out = await orch.handle({ txHash, signerUrl: ORDER_PAGE });
  return { status: out.status, ...(out.lastError ? { lastError: out.lastError } : {}), votes: JSON.parse(JSON.stringify(acc.submissions)), asked: JSON.parse(JSON.stringify(policy.calls.map(({ requestId: _random, ...rest }) => rest))) };
}

/** Transactions without header metadata, approved before the order existed: the golden test/fixtures/kernel/order-none-approved.json holds what they gave. */
export function unorderedCases(): Array<[name: string, tx: RawTx, nowS: number]> {
  return [
    ['one kernel leg', kernelTx([{ notAfter: NOW_S + 3600 }]), NOW_S],
    ['two kernel legs on two chains', kernelTx([{ chainId: 11155111, notAfter: NOW_S + 3600 }, { chainId: 84532, notAfter: NOW_S + 7200 }]), NOW_S],
    ['the real Kermit transaction 0e9c1ab5 (initiator and memo)', k2Tx(), K2_NOT_AFTER - 60],
    ['a kernel intent with an empty metadata member', writeOf(kernelItems([{ notAfter: NOW_S + 3600 }]), undefined, { metadata: '' }), NOW_S],
  ];
}
