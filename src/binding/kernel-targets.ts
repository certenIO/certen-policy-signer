/**
 * Does this signer know everybody a kernel intent calls and pays (VR C11, after review 4)?
 *
 * The question of `targetKnown`, asked of the source an ordinary payment is asked by: the pins of `decoders.evm_abi`, by chain id and address. A kernel
 * payment says in its bytes whom it calls and pays, so both are asked, over every call of every leg:
 *   target    the contract a call with data goes to;
 *   payee     who gets the currency of a call without data, the receiver or spender of a `transfer`, `transferFrom` or `approve`, and every address
 *             that another call names in the ABI of its pin (a contract that is paid through is not the one who is paid);
 *   verifier  the contract a change of control puts into the kernel: a verifier it adds, the helper it sets.
 * One that is not pinned makes the answer false, and it is named. Otherwise, when one could not be asked, there is no answer: a call that its pin cannot
 * read or that hands on bytes, and everything on Midnight, whose accounts no pin can name. The kernel account itself is no payee. Pure.
 */
import { decodeCalldata, type AbiFunction } from '../decode/abi.js';
import type { UnknownTarget } from '../types.js';
import { kernelCalls, kernelPayload } from './kernel-amounts.js';
import { readKernelIntent } from './kernel-entry.js';
import { isMidnightChain } from './kernel-midnight.js';

export interface TargetPin { chainId: number; address: string; table: ReadonlyMap<string, AbiFunction> }
export interface KernelTargets { targetKnown?: boolean; unknownTargets?: { list: UnknownTarget[]; total: number } }

/** How many strangers are named. A request has a size limit, and an entry that does not fit is refused by name. */
const NAMED = 3;
const TOKEN_CALLS: Record<string, { words: number; who: number }> = { a9059cbb: { words: 2, who: 0 }, '095ea7b3': { words: 2, who: 0 }, '23b872dd': { words: 3, who: 1 } };
const addressIn = (w: string): string | undefined => (/^0{24}[0-9a-f]{40}$/.test(w) ? '0x' + w.slice(24) : undefined);

/** The receiver of plain token calldata (hex, no prefix), or undefined when it is not that. */
function tokenPayee(data: string): string | undefined {
  const shape = TOKEN_CALLS[data.slice(0, 8)];
  if (shape === undefined || data.length !== 8 + shape.words * 64) return undefined;
  return addressIn(data.slice(8 + shape.who * 64, 72 + shape.who * 64));
}

/** Undefined when the transaction is no kernel intent; without `targetKnown` when it cannot be told. */
export function kernelTargets(rawTransaction: unknown, pins: readonly TargetPin[] | undefined): KernelTargets | undefined {
  const reading = readKernelIntent(rawTransaction);
  if (reading === undefined) return undefined;
  if (!reading.ok || pins === undefined) return {};
  const pinned = new Map(pins.map((p) => [`${p.chainId}:${p.address.toLowerCase()}`, p]));
  const strangers = new Map<string, UnknownTarget>();
  let unasked = false;
  for (const [i, leg] of reading.legs.entries()) {
    if (isMidnightChain(leg.chainId)) { unasked = true; continue; }
    const chainId = leg.chainId.toString();
    const ask = (address: string, role: UnknownTarget['role']): TargetPin | undefined => {
      const pin = pinned.get(`${chainId}:${address}`);
      if (pin === undefined && !(role === 'payee' && address === leg.kernel) && !strangers.has(`${chainId}:${address}`)) strangers.set(`${chainId}:${address}`, { address, chainId, leg: i + 1, role });
      return pin;
    };
    const payload = kernelPayload(rawTransaction, i);
    if (leg.kind === 'control') {
      const word = (k: number): string => payload.slice(k * 64, (k + 1) * 64);
      for (let op = 0; op < Number(BigInt('0x' + word(2))); op++) {
        const address = '0x' + word(4 + 3 * op).slice(24);
        // kind 2 takes a verifier out; the zero address as helper is none
        if (BigInt('0x' + word(3 + 3 * op)) !== 2n && !/^0x0+$/.test(address)) ask(address, 'verifier');
      }
      continue;
    }
    for (const call of kernelCalls(payload)) {
      if (call.data === '') { ask(call.target, 'payee'); continue; }
      const pin = ask(call.target, 'target');
      const payee = tokenPayee(call.data);
      if (payee !== undefined) { ask(payee, 'payee'); continue; }
      if (pin === undefined) continue;
      const read = decodeCalldata(pin.table as Map<string, AbiFunction>, call.data);
      if (read === undefined || read.fn.inputs.some((p) => p.type === 'bytes')) unasked = true;
      for (const p of read?.fn.inputs ?? []) if (p.type === 'address') ask(read!.args[p.name]!.toLowerCase(), 'payee');
    }
  }
  if (strangers.size > 0) return { targetKnown: false, unknownTargets: { list: [...strangers.values()].slice(0, NAMED), total: strangers.size } };
  return unasked ? {} : { targetKnown: true };
}
