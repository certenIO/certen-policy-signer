/**
 * One of the three calls of a token that need a word of the seat's token list (transferWithReference, mint, setHolderStatus), read by the core's decoder with
 * that list. `listed`: the list names the called contract as a token that has this call, so what the call does is known. Otherwise `read` is what the bytes say
 * by their structure, when they are such a call at all; whether the contract means it so is not known. Pure.
 */
import { isFlaggedCall, readFlaggedCall, type FlaggedCall } from '../binding/kernel-actions.js';
import { decode } from '../core/calldata.js';
import type { TokenRegistry } from '../core/calldata-registry.js';
import type { KernelIntentLeg } from './sdk/kernel/build.js';
import type { KernelCall } from './sdk/kernel/wire.js';

export { isFlaggedCall };
export type TokenCall =
  | { listed: true; read: Extract<FlaggedCall, { ok: true }> }
  | { listed: false; reason: string; read: Extract<FlaggedCall, { ok: true }> | null };

/** `call` is one of the three (`isFlaggedCall`). */
export function tokenCallOf(leg: Pick<KernelIntentLeg, 'chainId' | 'kernel'>, call: KernelCall, registry: TokenRegistry): TokenCall {
  if (leg.chainId > BigInt(Number.MAX_SAFE_INTEGER)) return { listed: false, reason: 'its network is a number that no token list can name', read: null };
  const chainId = Number(leg.chainId);
  const read = readFlaggedCall(chainId, leg.kernel, call);
  if (!read.ok) return { listed: false, reason: read.detail, read: null };
  const d = decode({ chainId, source: leg.kernel, target: call.target, value: call.value.toString(), calldata: call.data }, registry, { allowRaw: false });
  return d.status === 'decoded' ? { listed: true, read } : { listed: false, reason: d.reason, read };
}
