/**
 * The order the signers give the legs of a kernel payment on several chains (C06-A8).
 *
 * It is the metadata of the transaction's header, exactly one of two texts, alone or before what the payment claims (claims.ts), so it is part of what is
 * signed and of the transaction hash, and of nothing else that is proven. Each leg waits until every leg before it is over in a final block: it ran, or its window closed, or its kernel moved
 * to another epoch. With `stop`, the legs after one that can never run are held back and never run; with `continue`, they run all the same.
 *
 * CERTEN's relayer keeps the order: it is `serviced`, never `enforced`. No chain can see another, so whoever proves a later leg himself can run it
 * early. Metadata that begins with `certen-order` and is neither text is refused, and no relayer runs such a payment.
 */
import { orderBesideClaims } from './claims.js';
import { KERNEL_ERROR_CODES, kernelFail } from './wire.js';

export type KernelLegOrder = 'stop' | 'continue';

export const KERNEL_ORDER_TEXT: Readonly<Record<KernelLegOrder, string>> = {
  stop: 'certen-order/1;on-failure=stop',
  continue: 'certen-order/1;on-failure=continue',
};

export const KERNEL_ORDER_GUARANTEE = 'serviced';

export const KERNEL_ORDER_SENTENCE = 'The order is serviced, not enforced: CERTEN proves and sends each leg only when the legs before it are over in a final '
  + 'block, but no chain can see another, so a third party who proves a later leg himself can run it early.';

/** The time one leg takes when nothing better is known: a proof, up to two new headers, the call and its final block. */
export const KERNEL_ORDER_DEFAULT_LEG_S = 7200;

const PREFIX = 'certen-order';

const hexOf = (s: string): `0x${string}` => `0x${Array.from(new TextEncoder().encode(s), (b) => b.toString(16).padStart(2, '0')).join('')}`;

/** The metadata of the header for an order, 0x-hex. */
export const kernelOrderMetadata = (o: KernelLegOrder): `0x${string}` => hexOf(KERNEL_ORDER_TEXT[o]);

/**
 * The order in the header's metadata (hex, with or without 0x): `stop`, `continue`, or null for none (no metadata, or other metadata). The claims of the
 * payment may follow it. Refused
 * (`KERNEL_ORDER_NOT_UNDERSTOOD`) when it begins with certen-order, in any case, and is neither text.
 */
export function kernelOrderOf(metadata: string | null | undefined): KernelLegOrder | null {
  if (!metadata) return null;
  const hex = metadata.replace(/^0x/i, '').toLowerCase();
  if (!/^([0-9a-f]{2})*$/.test(hex)) kernelFail(KERNEL_ERROR_CODES.header, 'the metadata of the header is not hex of whole bytes');
  for (const o of ['stop', 'continue'] as const) if (`0x${hex}` === kernelOrderMetadata(o)) return o;
  const beside = orderBesideClaims(hex);
  if (beside) return beside;
  const head = String.fromCharCode(...(hex.slice(0, 2 * PREFIX.length).match(/../g) ?? []).map((b) => parseInt(b, 16)));
  if (head.toLowerCase() === PREFIX) {
    const text = String.fromCharCode(...(hex.slice(0, 160).match(/../g) ?? []).map((b) => parseInt(b, 16)));
    kernelFail(KERNEL_ORDER_NOT_UNDERSTOOD, `the metadata ${JSON.stringify(text)} begins with certen-order but is neither ${KERNEL_ORDER_TEXT.stop} nor `
      + `${KERNEL_ORDER_TEXT.continue}, alone or before claims that can be read; no relayer runs it`, { rule: 'leg_order' });
  }
  return null;
}

export const KERNEL_ORDER_NOT_UNDERSTOOD = 'KERNEL_ORDER_NOT_UNDERSTOOD';

/**
 * The end of each leg's window, when the legs have an order. A leg is over for those after it when its window closed; with one end for all, a leg
 * that does not run would let the next go only when the next one's window had closed too. So leg k ends the time of the legs after it before
 * `notAfter`. Refused when the window from `now` is shorter than the time of all the legs, with the end that would be enough.
 */
export function kernelOrderedEnds(notAfter: number, now: number, legSeconds: number[]): number[] {
  const need = legSeconds.reduce((a, b) => a + b, 0);
  if (!legSeconds.every((s) => Number.isInteger(s) && s > 0)) kernelFail(KERNEL_ERROR_CODES.window, 'the time of each leg is a whole number of seconds above 0');
  if (notAfter - now < need) {
    kernelFail(KERNEL_ERROR_CODES.window, `${legSeconds.length} legs one after the other take about ${Math.ceil(need / 60)} minutes; the window ends sooner. `
      + `A window to ${new Date((now + need) * 1000).toISOString()} or later would be enough`, { rule: 'order_window', enough: now + need });
  }
  return legSeconds.map((_, k) => notAfter - legSeconds.slice(k + 1).reduce((a, b) => a + b, 0));
}

/** The order in words, for a person who signs: the chains in turn, what happens when one cannot run, and that it is serviced. */
export function describeKernelOrder(o: KernelLegOrder, chains: string[]): string {
  return `the chains run one after the other, in this order: ${chains.join(', then ')}; `
    + (o === 'stop' ? 'if one can never run, those after it are held back and never run. ' : 'if one can never run, those after it run all the same. ')
    + KERNEL_ORDER_SENTENCE;
}

/**
 * Why the windows of legs in an order do not fit it, or null. Each leg must end before the one after it; else a later leg could expire waiting for
 * an earlier one, and with `continue` nothing would go on when a leg failed. Two legs on one chain cannot wait for each other: one proof opens both.
 */
export function kernelOrderProblem(legs: { chainId: bigint | number; notAfter: bigint | number }[]): string | null {
  const seen = new Map<string, number>();
  for (const [i, l] of legs.entries()) {
    const c = String(l.chainId);
    if (seen.has(c)) return `legs ${seen.get(c)} and ${i} are both on chain ${c}; one proof there opens both, so one cannot wait for the other`;
    seen.set(c, i);
    if (i > 0 && BigInt(l.notAfter) <= BigInt(legs[i - 1]!.notAfter)) {
      return `leg ${i} ends at ${l.notAfter}, not after leg ${i - 1} (${legs[i - 1]!.notAfter}); in an order each leg ends after the one before it`;
    }
  }
  return null;
}
