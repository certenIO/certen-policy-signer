/**
 * What a rule set and the approval count need to know about a request that is, or may be, a kernel intent (VR C11, T-131). Pure.
 *
 * AMOUNTS. Three things have an amount here: the network's own currency sent with a call, on a network this console knows, a plain
 * `transfer(address,uint256)` of a token on the seat's token list, and a `transferWithReference` of a token that the list names as one that has it.
 * Everything else has none: a mint, a holder registration, an allowance, an unknown function, an unknown token, a call
 * to the account itself, a shielded or unnamed Midnight token. Such a call is of unknown size, and unknown is never small. A mint, a registration and a bank
 * payment get their size in the evaluator, when all of the payment was declared to the seat as exactly that (T-336).
 */
import { readCalldata } from '../core/calldata.js';
import { findToken, type TokenRegistry } from '../core/calldata-registry.js';
import type { KernelCallFact, KernelFact, KernelMove } from '../policy/kernel-fact.js';
import { decodedOf } from './decoded.js';
import { plainText } from './plain-text.js';
import { isFlaggedCall, tokenCallOf } from './token-call.js';
import type { KernelReading, KernelRefusal } from './read.js';
import { chainInfo } from './sdk/chains.js';
import type { KernelIntentLeg } from './sdk/kernel/build.js';
import { KERNEL_ZERO_HASH, type KernelCall } from './sdk/kernel/wire.js';

function callFact(leg: KernelIntentLeg, at: number, call: KernelCall, registry: TokenRegistry): KernelCallFact {
  const native = `${leg.chainId}:native`;
  const asset = `${leg.chainId}:${call.target}`;
  const moves: KernelMove[] = call.value > 0n ? [{ asset: native, amount: chainInfo(String(leg.chainId)) ? String(call.value) : null, to: call.target }] : [];
  if (call.target === leg.kernel) moves.push({ asset, amount: null, to: null });
  else if (isFlaggedCall(call.data)) {
    const d = tokenCallOf(leg, call, registry);
    moves.push({ asset, amount: d.listed && d.read.kind === 'erc20.transfer' ? d.read.amount : null, to: d.read?.beneficiary ?? null });
  } else if (call.data !== '0x') {
    const r = readCalldata(call.data);
    const known = leg.chainId <= BigInt(Number.MAX_SAFE_INTEGER) && findToken(registry, Number(leg.chainId), call.target) !== null;
    const transfer = r.ok && r.shape === 'erc20' && r.kind === 'erc20.transfer' ? r : null;
    moves.push({ asset, amount: known && transfer !== null ? transfer.amount : null, to: transfer === null ? null : transfer.address.toLowerCase() });
  }
  return { leg: at, target: `${leg.chainId}:${call.target}`, calldata: call.data !== '0x', self: call.target === leg.kernel, moves: moves.length === 0 ? [{ asset: native, amount: '0', to: call.target }] : moves };
}

function legFacts(leg: KernelIntentLeg, at: number, registry: TokenRegistry): KernelCallFact[] {
  if (leg.midnight?.kind === 1) {
    const p = leg.midnight.payment;
    const night = p.kind === 'unshielded' && p.token === KERNEL_ZERO_HASH && chainInfo(String(leg.chainId)) !== undefined;
    const to = p.kind === 'shielded' ? p.coinKey : p.recipient;
    return [{ leg: at, target: `${leg.chainId}:${to}`, calldata: false, self: false, moves: [{ asset: `${leg.chainId}:${night ? 'native' : p.token}`, amount: night ? String(p.amount) : null, to }] }];
  }
  return (leg.calls ?? []).map((c) => callFact(leg, at, c, registry));
}

/** `refusal` is what kernelRefusal answered for this reading now: with it, nothing about the request may be approved. */
export function kernelFactOf(reading: KernelReading, refusal: KernelRefusal | null, registry: TokenRegistry, anchors: ReadonlySet<string> = new Set()): KernelFact {
  if (refusal !== null) return { status: 'refused', code: refusal.code, detail: refusal.detail };
  if (reading.state === 'none') return { status: 'none' };
  if (reading.state === 'unreadable') return { status: 'unchecked' };
  const { legs, kind } = reading.intent;
  const approvers = reading.approvers.map(plainText);
  const networks = legs.map((l) => String(l.chainId));
  const deadlines = legs.map((l) => String(l.notAfter));
  if (kind === 'control') return { status: 'control', networks, deadlines, approvers };
  return { status: 'payment', networks, deadlines, approvers, calls: legs.flatMap((l, i) => legFacts(l, i, registry)), decoded: decodedOf(legs, registry, anchors) };
}
