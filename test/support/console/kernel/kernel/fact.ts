/**
 * What a rule set and the approval count need to know about a request that is, or may be, a kernel intent (VR C11, T-131). Pure.
 *
 * AMOUNTS. Two things have an amount here: the network's own currency sent with a call, on a network this console knows, and a plain
 * `transfer(address,uint256)` of a token on the seat's token list. Everything else has none: an allowance, an unknown function, an unknown token, a call
 * to the account itself, a shielded or unnamed Midnight token. Such a call is of unknown size, and unknown is never small.
 */
import { readCalldata } from '../core/calldata.js';
import { findToken, type TokenRegistry } from '../core/calldata-registry.js';
import type { KernelCallFact, KernelFact } from '../policy/kernel-fact.js';
import type { KernelReading, KernelRefusal } from './read.js';
import { chainInfo } from './sdk/chains.js';
import type { KernelIntentLeg } from './sdk/kernel/build.js';
import { KERNEL_ZERO_HASH, type KernelCall } from './sdk/kernel/wire.js';

function callFact(leg: KernelIntentLeg, call: KernelCall, registry: TokenRegistry): KernelCallFact {
  const amounts: (string | null)[] = call.value > 0n ? [chainInfo(String(leg.chainId)) ? String(call.value) : null] : [];
  if (call.target === leg.kernel) amounts.push(null);
  else if (call.data !== '0x') {
    const r = readCalldata(call.data);
    const known = leg.chainId <= BigInt(Number.MAX_SAFE_INTEGER) && findToken(registry, Number(leg.chainId), call.target) !== null;
    amounts.push(known && r.ok && r.shape === 'erc20' && r.kind === 'erc20.transfer' ? r.amount : null);
  }
  return { target: `${leg.chainId}:${call.target}`, calldata: call.data !== '0x', amounts: amounts.length === 0 ? ['0'] : amounts };
}

function legFacts(leg: KernelIntentLeg, registry: TokenRegistry): KernelCallFact[] {
  if (leg.midnight?.kind === 1) {
    const p = leg.midnight.payment;
    const night = p.kind === 'unshielded' && p.token === KERNEL_ZERO_HASH && chainInfo(String(leg.chainId)) !== undefined;
    return [{ target: `${leg.chainId}:${p.kind === 'shielded' ? p.coinKey : p.recipient}`, calldata: false, amounts: [night ? String(p.amount) : null] }];
  }
  return (leg.calls ?? []).map((c) => callFact(leg, c, registry));
}

/** `refusal` is what kernelRefusal answered for this reading now: with it, nothing about the request may be approved. */
export function kernelFactOf(reading: KernelReading, refusal: KernelRefusal | null, registry: TokenRegistry): KernelFact {
  if (refusal !== null) return { status: 'refused', code: refusal.code, detail: refusal.detail };
  if (reading.state === 'none') return { status: 'none' };
  if (reading.state === 'unreadable') return { status: 'unchecked' };
  if (reading.intent.kind === 'control') return { status: 'control' };
  return { status: 'payment', calls: reading.intent.legs.flatMap((l) => legFacts(l, registry)) };
}
