/**
 * The calls of a kernel payment as this console reads them from the transaction itself, in the form the rules about declared payments, registrations and mints
 * read (VR C11, T-336). The signer decodes no call of a kernel payment, so those rules never met one. What a contract is comes from the seat's own lists (the
 * token list, the bank-payment anchors) and what the call says from its bytes, which the transaction hash covers. Pure.
 */
import { readFlaggedCall } from '../binding/kernel-actions.js';
import type { LegCall } from '../contract/signer-types.js';
import { readCalldata, SELECTOR_MINT, SELECTOR_SET_HOLDER_STATUS, SELECTOR_TRANSFER_WITH_REFERENCE } from '../core/calldata.js';
import { findToken, type TokenRegistry } from '../core/calldata-registry.js';
import { AUTHORIZATION_ANCHOR_ABI, AUTHORIZATION_ANCHOR_FUNCTION } from '../policy/evaluate.js';
import type { KernelDecoded } from '../policy/kernel-fact.js';
import { MINT_FUNCTION, MINT_SIGNATURE } from '../policy/issuance.js';
import { SET_HOLDER_STATUS_FUNCTION, SET_HOLDER_STATUS_SIGNATURE } from '../policy/registration.js';
import { ANCHOR_SELECTOR } from './anchors.js';
import type { KernelIntentLeg } from './sdk/kernel/build.js';
import type { KernelCall } from './sdk/kernel/wire.js';
import { isFlaggedCall, tokenCallOf } from './token-call.js';

type Read = Pick<LegCall, 'abi' | 'function' | 'signature' | 'args'> & { amount: string };

/** What the seat's lists and the bytes say of one call with calldata, or null. */
function read(leg: KernelIntentLeg, call: KernelCall, registry: TokenRegistry, anchors: ReadonlySet<string>): Read | null {
  if (call.target === leg.kernel) return null;
  const data = call.data.slice(2);
  const word = (i: number): string => data.slice(8 + 64 * i, 72 + 64 * i);
  if (anchors.has(`${leg.chainId}:${call.target}`)) {
    return data.length === 72 && data.startsWith(ANCHOR_SELECTOR)
      ? { abi: AUTHORIZATION_ANCHOR_ABI, function: AUTHORIZATION_ANCHOR_FUNCTION, signature: 'anchor(bytes32)', args: { instructionHash: `0x${word(0)}` }, amount: '0' } : null;
  }
  const token = findToken(registry, Number(leg.chainId), call.target);
  if (token === null) return null;
  if (isFlaggedCall(call.data)) {
    // both the list (this token has the call) and the strict reading of its bytes have to agree
    if (!tokenCallOf(leg, call, registry).listed) return null;
    const f = readFlaggedCall(Number(leg.chainId), leg.kernel, call);
    if (!f.ok) return null;
    const abi = token.symbol;
    switch (data.slice(0, 8)) {
      case SELECTOR_TRANSFER_WITH_REFERENCE:
        return { abi, function: 'transferWithReference', signature: 'transferWithReference(address,uint256,bytes32)', args: { to: f.beneficiary, amount: f.amount, paymentRef: `0x${word(2)}` }, amount: f.amount };
      case SELECTOR_MINT:
        return { abi, function: MINT_FUNCTION, signature: MINT_SIGNATURE, args: { to: f.beneficiary, amount: f.amount, ledgerRef: `0x${word(2)}` }, amount: f.amount };
      case SELECTOR_SET_HOLDER_STATUS:
        return { abi, function: SET_HOLDER_STATUS_FUNCTION, signature: SET_HOLDER_STATUS_SIGNATURE, args: { holder: f.beneficiary, status: String(BigInt(`0x${word(1)}`)) }, amount: '0' };
      default:
        return null;
    }
  }
  const r = readCalldata(call.data);
  return r.ok && r.shape === 'erc20' && r.kind === 'erc20.transfer'
    ? { abi: token.symbol, function: 'transfer', signature: 'transfer(address,uint256)', args: { to: r.address.toLowerCase(), amount: r.amount }, amount: r.amount } : null;
}

/** `legIndex` of a call is its place among all calls of the payment, as in `KernelFact.calls`. */
export function decodedOf(legs: readonly KernelIntentLeg[], registry: TokenRegistry, anchors: ReadonlySet<string>): KernelDecoded {
  const calls: LegCall[] = [];
  const values: string[] = [];
  let unread = 0;
  let at = 0;
  for (const leg of legs) {
    if (leg.calls === undefined || leg.chainId > BigInt(Number.MAX_SAFE_INTEGER)) { unread += 1; at += leg.calls?.length ?? 1; continue; }
    for (const call of leg.calls) {
      const legIndex = at++;
      if (call.value > 0n || call.data === '0x') values.push(String(call.value));
      if (call.data === '0x') continue;
      const r = read(leg, call, registry, anchors);
      if (r === null) { unread += 1; continue; }
      const { amount, ...said } = r;
      calls.push({ legIndex, chainId: Number(leg.chainId), target: call.target, ...said });
      values.push(amount);
    }
  }
  return { calls: unread > 0 ? null : calls, values, unread };
}
