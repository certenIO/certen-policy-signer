/**
 * VR T-217: the request that a seat binds for a payment from a kernel account, from the transaction it is about to sign. The bytes are read here
 * (kernel-entry.ts, kernel-amounts.ts, kernel-midnight.ts); what they bind is kernel-actions.ts, the file that the decision service holds too. Pure.
 */
import type { ResolvedTx } from '../types.js';
import { kernelBindingOf, type KernelBinding, type KernelLegBytes } from './kernel-actions.js';
import { kernelCalls, kernelPayload } from './kernel-amounts.js';
import { readKernelIntent } from './kernel-entry.js';
import { isMidnightChain, readMidnightPayload } from './kernel-midnight.js';
import type { BuildResult } from './request.js';

export type KernelRequest = { ok: true; binding: Extract<KernelBinding, { ok: true }>; principal: string } | { ok: false; detail: string };

/** Undefined: nothing in the transaction carries the kernel index. */
export function kernelRequestOf(tx: Pick<ResolvedTx, 'txHash' | 'rawTransaction'>): KernelRequest | undefined {
  const reading = readKernelIntent(tx.rawTransaction);
  if (reading === undefined) return undefined;
  if (!reading.ok) return { ok: false, detail: `kernel_intent_undecodable ${reading.rule}` };
  const legs: KernelLegBytes[] = [];
  for (const [i, leg] of reading.legs.entries()) {
    const base = { chainId: leg.chainId, kernel: leg.kernel, kind: leg.kind, payloadHash: '0x' + leg.payloadHash, notAfter: leg.notAfter };
    const payload = kernelPayload(tx.rawTransaction, i);
    if (leg.kind === 'control') legs.push({ ...base, calls: [] });
    else if (isMidnightChain(leg.chainId)) {
      const p = readMidnightPayload(payload, leg);
      if (typeof p === 'string' || p.kind !== 'execute') return { ok: false, detail: 'kernel_intent_undecodable payload' };
      legs.push({ ...base, calls: [], midnight: { shielded: p.shielded, token: p.token, amount: p.amount, to: p.shielded ? p.coinKey : p.recipient } });
    } else legs.push({ ...base, calls: [...kernelCalls(payload)].map((c) => ({ target: c.target, value: c.value, data: '0x' + c.data })) });
  }
  const binding = kernelBindingOf(tx.txHash, legs);
  const principal = (tx.rawTransaction as { header: { principal: string } }).header.principal;
  return binding.ok ? { ok: true, binding, principal } : { ok: false, detail: binding.detail };
}

/** The same as `buildPresentedRequest` gives for any other transaction. A call nobody can value is not bound at a seat that takes no raw call. */
export function kernelPresented(k: KernelRequest, allowRaw: boolean): BuildResult {
  if (!k.ok) return k;
  const b = k.binding;
  const unknown = b.control || allowRaw ? undefined : b.actions.find((a) => a.unvalued !== undefined);
  if (unknown !== undefined) return { ok: false, reason: 'binding_absent', detail: `leg ${unknown.leg + 1}, call ${unknown.call + 1}: ${unknown.unvalued}` };
  return { ok: true, value: { request: b.request, legCount: 1, grantRef: null, grantRefHash: null, assertedSubject: null, principal: k.principal, operationId: String(b.request['operationId']), execution: null, leafExpiry: b.leafExpiry } };
}
