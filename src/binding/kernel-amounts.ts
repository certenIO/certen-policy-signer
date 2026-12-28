/**
 * The amounts a kernel payment moves, for the value ceiling (VR C11, T-11, VC-080).
 *
 * `value_ceiling` (src/guard.ts) refuses to sign when ANY leg moves more than the ceiling, compared as a big integer; per leg the native value and the
 * ERC-20 token amount are each held to it, and an amount that cannot be read is refused, never skipped. A kernel intent is read by
 * src/binding/kernel-entry.ts; its EXECUTE leg i has payload item i+1, the canonical `abi.encode(Call[])` of
 * `Call(address target, uint256 value, bytes data, uint256 minGas, bool checkReturn)` (kernel-spec DERIVATION_V1 section 4). So, per leg:
 *   - native: the sum of the `value` of its calls;
 *   - tokens: per token contract (the call's target), the sum of the amounts of its `transfer(to, amount)`, `transferFrom(from, to, amount)` and
 *     `approve(spender, amount)` calls, read strictly (exact length, address words with 12 zero bytes, nothing after);
 * the amount of a transferWithReference and of a mint counts there too, and a setHolderStatus is a registration that moves nothing (0); the three are read by
 * kernel-actions.ts, as the binding reads them;
 * and each of those sums is one amount the ceiling sees. A call of a contract of the operator's own is priced as `behavior.priced_calls` says (PricedCall);
 * it cannot say how one of the calls above is read. A call with any other data cannot be priced: the whole payment is `unpriced`, by name, with
 * the leg, its chain and the call. It is never read as zero. A CONTROL leg changes the kernel's verifiers and moves no value: it has no amounts.
 * A Midnight leg pays one amount: NIGHT (token type zero, unshielded) is its native value, any other token its one token amount. Pure.
 */
import { isFlaggedCall, readFlaggedCall } from './kernel-actions.js';
import { readKernelIntent } from './kernel-entry.js';
import { isMidnightChain, readMidnightPayload } from './kernel-midnight.js';

export interface KernelLegAmounts {
  leg: number;
  chainId: string;
  kernel: string;
  kind: 'execute' | 'control';
  /** the native value of the leg, in wei, decimal */
  native: string;
  /** token amounts of the leg per token contract, decimal base units, in the order first seen */
  tokens: Array<{ token: string; amount: string }>;
}

export type KernelAmounts =
  /** nothing in the transaction carries the kernel index magic */
  | { kind: 'not_kernel' }
  /** it carries the magic and is not a kernel intent: refused elsewhere by name (kernel_intent_undecodable); no amount is read from it */
  | { kind: 'undecodable'; rule: string }
  | { kind: 'priced'; legs: KernelLegAmounts[]; values: string[] }
  | { kind: 'unpriced'; leg: number; chainId: string; call: number; target: string; reason: string };

/**
 * What the operator says that one function of one contract on one chain moves (`behavior.priced_calls`): the word of its arguments, from 0, that carries
 * the amount (several: their sum), or null when it moves only the native value that it carries. A dynamic argument has its offset in the word, so it carries no amount.
 */
export interface PricedCall { chainId: string; target: string; selector: string; amountWord: number | readonly number[] | null }

const SELECTOR_TRANSFER = 'a9059cbb';
const SELECTOR_APPROVE = '095ea7b3';
const SELECTOR_TRANSFER_FROM = '23b872dd';
const ZERO_PAD = '0'.repeat(24);

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const wordAt = (hex: string, i: number): string => hex.slice(i * 64, (i + 1) * 64);
const num = (w: string): bigint => BigInt('0x' + w);

type TokenAmount = { ok: true; amount: bigint } | { ok: false; reason: string };

/** The amount of a call with data, as the ceiling counts it. */
function callAmount(leg: { chainId: bigint; kernel: string }, call: { target: string; value: bigint; data: string }, priced: readonly PricedCall[]): TokenAmount {
  if (!isFlaggedCall('0x' + call.data)) {
    const read = tokenAmount(call.data);
    const known = !read.ok && read.reason.startsWith('selector_unknown') && call.target !== leg.kernel
      ? priced.find((p) => p.chainId === leg.chainId.toString() && p.target === call.target && p.selector === call.data.slice(0, 8)) : undefined;
    if (!known) return read;
    const args = call.data.slice(8);
    if (args.length % 64 !== 0) return { ok: false, reason: 'calldata_trailing_bytes' };
    if (known.amountWord === null) return { ok: true, amount: 0n };
    const words = [known.amountWord].flat();
    if (args.length < (Math.max(...words) + 1) * 64) return { ok: false, reason: 'calldata_too_short' };
    return { ok: true, amount: words.reduce((sum, w) => sum + num(wordAt(args, w)), 0n) };
  }
  if (call.target === leg.kernel) return { ok: false, reason: 'the account calls itself' };
  const f = readFlaggedCall(Number(leg.chainId), leg.kernel, { ...call, data: '0x' + call.data });
  if (!f.ok) return { ok: false, reason: f.detail };
  return { ok: true, amount: f.kind === 'holder.status' ? 0n : BigInt(f.amount) };
}

/** The token amount of ERC-20 calldata (hex, no prefix), or why it is not one of the three calls. */
function tokenAmount(data: string): TokenAmount {
  const selector = data.slice(0, 8);
  const args = data.slice(8);
  const shape = selector === SELECTOR_TRANSFER || selector === SELECTOR_APPROVE ? 2 : selector === SELECTOR_TRANSFER_FROM ? 3 : 0;
  if (data.length < 8) return { ok: false, reason: 'calldata_selector_missing' };
  if (shape === 0) return { ok: false, reason: `selector_unknown 0x${selector}` };
  if (args.length < shape * 64) return { ok: false, reason: 'calldata_too_short' };
  if (args.length > shape * 64) return { ok: false, reason: 'calldata_trailing_bytes' };
  for (let a = 0; a < shape - 1; a++) if (!wordAt(args, a).startsWith(ZERO_PAD)) return { ok: false, reason: 'address_pad_dirty' };
  return { ok: true, amount: num(wordAt(args, shape - 1)) };
}

/** The payload of leg `i` of a transaction that `readKernelIntent` accepted: whole bytes of lower-case hex, no prefix. */
export function kernelPayload(rawTransaction: unknown, i: number): string {
  const body = isObj(rawTransaction) ? rawTransaction['body'] : undefined;
  const entry = isObj(body) ? body['entry'] : undefined;
  const data = isObj(entry) && Array.isArray(entry['data']) ? (entry['data'] as string[]) : [];
  return String(data[i + 1] ?? '').replace(/^0x/i, '').toLowerCase();
}

/** The calls of the payload of an EXECUTE leg on an EVM chain that `readKernelIntent` accepted. */
export function* kernelCalls(payload: string): Generator<{ target: string; value: bigint; data: string }> {
  const n = Number(num(wordAt(payload, 1)));
  let at = 2 + n;
  for (let c = 0; c < n; c++) {
    const size = Number(num(wordAt(payload, at + 5)));
    yield { target: '0x' + wordAt(payload, at).slice(24), value: num(wordAt(payload, at + 1)), data: payload.slice((at + 6) * 64, (at + 6) * 64 + size * 2) };
    at += 6 + Math.ceil(size / 32);
  }
}

/** The amounts of the kernel payment in `rawTransaction`. Call it on the transaction whose hash is signed (src/binding/body-hash.ts). */
export function kernelPaymentAmounts(rawTransaction: unknown, priced: readonly PricedCall[] = []): KernelAmounts {
  const reading = readKernelIntent(rawTransaction);
  if (reading === undefined) return { kind: 'not_kernel' };
  if (!reading.ok) return { kind: 'undecodable', rule: reading.rule };
  // readKernelIntent accepted the entry, so every item is whole bytes of hex and every EXECUTE payload is the canonical encoding of its calls.
  const legs: KernelLegAmounts[] = [];
  const values: string[] = [];
  for (const [i, leg] of reading.legs.entries()) {
    const chainId = leg.chainId.toString();
    const out: KernelLegAmounts = { leg: i, chainId, kernel: leg.kernel, kind: leg.kind, native: '0', tokens: [] };
    legs.push(out);
    if (leg.kind === 'control') continue;
    const payload = kernelPayload(rawTransaction, i);
    if (isMidnightChain(leg.chainId)) {
      const p = readMidnightPayload(payload, leg);
      if (typeof p === 'string' || p.kind !== 'execute') return { kind: 'undecodable', rule: 'payload' };
      if (/^0+$/.test(p.token) && !p.shielded) out.native = p.amount.toString();
      else out.tokens = [{ token: '0x' + p.token, amount: p.amount.toString() }];
      values.push(out.native, ...out.tokens.map((t) => t.amount));
      continue;
    }
    let native = 0n;
    const tokens = new Map<string, bigint>();
    for (const [c, { target, value, data }] of [...kernelCalls(payload)].entries()) {
      native += value;
      if (data === '') continue;
      const t = callAmount(leg, { target, value, data }, priced);
      if (!t.ok) return { kind: 'unpriced', leg: i, chainId, call: c, target, reason: t.reason };
      tokens.set(target, (tokens.get(target) ?? 0n) + t.amount);
    }
    out.native = native.toString();
    out.tokens = [...tokens].map(([token, amount]) => ({ token, amount: amount.toString() }));
    values.push(out.native, ...out.tokens.map((t) => t.amount));
  }
  return { kind: 'priced', legs, values };
}
