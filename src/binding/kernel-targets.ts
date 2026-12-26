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
 * read, a parameter that has room for an address and of which the pin does not say what it is (review 5, G1), and everything on Midnight, whose accounts no pin can name. The kernel account itself is no payee. Pure.
 */
import { decodeCalldata, type AbiFunction, type ParamRole } from '../decode/abi.js';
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

/**
 * What the name of a parameter says it is. Only the last word counts (`minAmountOut` is an amount, `feeTaker` is not), and only for a type that such a thing
 * has: `bytes32 amount` and `bytes id` say nothing, and neither does `ownerId`, where a receiver stands beside something else. A name that is not here says nothing.
 */
const RECIPIENT = new Set('to recipient receiver payee beneficiary spender account owner holder wallet address addr destination dst target delegate operator'.split(' '));
const LAST_WORD: Array<[ParamRole, RegExp, Set<string>]> = [
  ['amount', /^u?int/, new Set('amount amounts value wad wei assets shares quantity qty fee price'.split(' '))],
  ['time', /^u?int/, new Set('time timestamp deadline expiry expiration expires'.split(' '))],
  ['id', /^(u?int|bytes\d|string)/, new Set('id uuid nonce ref reference salt'.split(' '))],
];
const AROUND = new Set(['min', 'max', 'in', 'out', 'desired']);
function roleByName(name: string, type: string): ParamRole | undefined {
  const words = name.replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/([A-Z])([A-Z][a-z])/g, '$1 $2').toLowerCase().split(/[^a-z]+/).filter((w) => w !== '');
  if (words.some((w) => RECIPIENT.has(w))) return RECIPIENT.has(words.at(-1)!) ? 'recipient' : undefined;
  while (AROUND.has(words.at(-1) ?? '')) words.pop();
  return LAST_WORD.find(([, types, last]) => types.test(type) && last.has(words.at(-1) ?? ''))?.[0];
}

/** Has a value of this type room for an address? */
const roomy = (type: string): boolean => {
  const [, kind, size] = /^(u?int|bytes|string|bool|address)(\d*)$/.exec(type) ?? [];
  if (kind === 'bool') return false;
  return kind === 'bytes' ? size === '' || Number(size) >= 20 : !/^u?int$/.test(kind ?? '') || Number(size) >= 160;
};

/** The address that a decoded value of any type holds, when it holds exactly one: a number or 32 bytes with nothing above it, 20 bytes, or its text. */
function addressOf(value: string, type: string): string | undefined {
  if (type === 'bytes32') return addressIn(value.slice(2));
  const hex = /^u?int/.test(type) ? (value.startsWith('-') ? '' : '0x' + BigInt(value).toString(16).padStart(40, '0')) : value.toLowerCase();
  return /^0x[0-9a-f]{40}$/.test(hex) ? hex : undefined;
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
      if (read === undefined) { unasked = true; continue; }
      for (const [k, p] of read.fn.inputs.entries()) {
        if (!roomy(p.type)) continue;
        const role = p.type === 'address' ? 'recipient' : (p.role ?? roleByName(p.name, p.type));
        const address = role === 'recipient' ? addressOf(read.values[k]!, p.type) : undefined;
        if (address !== undefined) ask(address, 'payee');
        else if (role === undefined || role === 'recipient') unasked = true;
      }
    }
  }
  if (strangers.size > 0) return { targetKnown: false, unknownTargets: { list: [...strangers.values()].slice(0, NAMED), total: strangers.size } };
  return unasked ? {} : { targetKnown: true };
}
