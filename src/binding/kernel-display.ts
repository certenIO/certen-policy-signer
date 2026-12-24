/**
 * What a kernel intent does, as pairs of the signer's display (VR C11, review 1, D1). A person who signs through the officer intake sees the display and
 * nothing else, and `summaryHash` commits to it, so a kernel payment that is shown as "Body type: writeData" must not be signed.
 *
 * Built from the bytes the signed hash covers, by this signer's own reader (kernel-entry.ts); no name or number a sender wrote is taken over. One pair per
 * call, because the whole request has a size limit (decision-transaction.ts). Call data that is not one of the three ERC-20 calls is shown in full up to
 * SHOWN_BYTES, and above that by its length, its start and its keccak256. Amounts are base units: this signer knows no kernel token's decimals. Pure.
 */
import { keccak256 } from '../core/calldata-keccak.js';
import type { DisplayPair } from '../display.js';
import { readKernelIntent, type KernelLeg } from './kernel-entry.js';
import { isMidnightChain, midnightName, readMidnightPayload } from './kernel-midnight.js';

const SHOWN_BYTES = 256;
const ZERO = '0'.repeat(64);
const UNLIMITED = 'f'.repeat(64);

const wordAt = (hex: string, i: number): string => hex.slice(i * 64, (i + 1) * 64);
const num = (w: string): bigint => BigInt('0x' + w);
const time = (s: bigint): string => (s < 253_402_300_800n ? `${new Date(Number(s) * 1000).toISOString().replace('.000Z', 'Z')} (${s})` : `${s} (Unix seconds)`);

type Label = (v: string) => string;

function callText(leg: KernelLeg, target: string, data: string, label: Label): string {
  const on = target === leg.kernel ? `${target} (THIS ACCOUNT ITSELF)` : label(target);
  if (data === '') return `no function, on ${on}`;
  const args = data.slice(8);
  const word = (i: number): string => wordAt(args, i);
  const address = (i: number): boolean => word(i).startsWith('0'.repeat(24));
  const at = (i: number): string => label('0x' + word(i).slice(24));
  const selector = data.slice(0, 8);
  if (target !== leg.kernel && address(0)) {
    if (selector === 'a9059cbb' && args.length === 128) return `transfer ${num(word(1))} base units of token ${on} to ${at(0)}`;
    if (selector === '095ea7b3' && args.length === 128) return `ALLOWANCE: ${at(0)} may take ${word(1) === UNLIMITED ? 'WITHOUT LIMIT' : `up to ${num(word(1))} base units`} of token ${on} later, without asking again`;
    if (selector === '23b872dd' && args.length === 192 && address(1)) return `transferFrom: move ${num(word(2))} base units of token ${on} from ${at(0)} to ${at(1)}`;
  }
  const bytes = data.length / 2;
  const shown = bytes <= SHOWN_BYTES ? `0x${data}` : `${bytes} bytes, starting 0x${data.slice(0, 128)}, keccak256 0x${Buffer.from(keccak256(Buffer.from(data, 'hex'))).toString('hex')}`;
  return `NOT KNOWN to this signer, on ${on}: data ${shown}`;
}

function evmPairs(leg: KernelLeg, name: string, hex: string, label: Label): DisplayPair[] {
  const out: DisplayPair[] = [];
  if (leg.kind === 'control') {
    const n = Number(num(wordAt(hex, 2)));
    for (let i = 0; i < n; i++) {
      const [kind, word, code] = [num(wordAt(hex, 3 + 3 * i)), wordAt(hex, 4 + 3 * i), wordAt(hex, 5 + 3 * i)];
      const none = kind === 3n && word === ZERO;
      const what = kind === 1n ? 'ADDS A VERIFIER: whatever this contract accepts, the account obeys' : kind === 2n ? 'REMOVES A VERIFIER' : none ? 'REMOVES THE HELPER' : 'SETS THE HELPER, which answers other contracts in the account\'s name';
      out.push([`${name} change ${i + 1} of ${n}`, `${what}. ${none ? '' : `Contract ${label('0x' + word.slice(24))}, `}code hash 0x${code}`]);
    }
    out.push([`${name} salt`, `0x${wordAt(hex, 1)}`]);
    return out;
  }
  const n = Number(num(wordAt(hex, 1)));
  let at = 2 + n;
  let native = 0n;
  const rows: DisplayPair[] = [];
  for (let i = 0; i < n; i++) {
    const target = '0x' + wordAt(hex, at).slice(24);
    const [value, minGas, check, size] = [num(wordAt(hex, at + 1)), num(wordAt(hex, at + 3)), num(wordAt(hex, at + 4)), Number(num(wordAt(hex, at + 5)))];
    const data = hex.slice((at + 6) * 64, (at + 6) * 64 + size * 2);
    at += 6 + Math.ceil(size / 32);
    native += value;
    rows.push([`${name} call ${i + 1} of ${n}`, `${callText(leg, target, data, label)}; sends ${value} base units of the network's own currency${minGas === 0n ? '' : `; at least ${minGas} gas`}${check === 1n ? '; undone when the call answers false' : ''}`]);
  }
  out.push([`${name} sends in all`, `${native} base units of the network's own currency, beside the tokens named in its calls`]);
  return [...out, ...rows];
}

function midnightPairs(leg: KernelLeg, name: string, hex: string, label: Label): DisplayPair[] {
  const p = readMidnightPayload(hex, leg);
  if (typeof p === 'string') throw new Error(p);
  const out: DisplayPair[] = [[`${name} kernel address`, `0x${p.address}`]];
  if (p.kind === 'execute') {
    out.push([`${name} pays`, `${p.amount} base units of ${p.token === ZERO && !p.shielded ? 'NIGHT' : `token 0x${p.token}`}, ${p.shielded ? 'shielded' : 'unshielded'}`]);
    out.push([`${name} to`, p.shielded ? `coin key 0x${p.coinKey}, encryption key 0x${p.encKey}` : label(`0x${p.recipient}`)]);
    return out;
  }
  p.ops.forEach((o, i) => out.push([`${name} change ${i + 1} of ${p.ops.length}`, `${o.add ? 'ADDS AN ATTESTOR RECORD: who holds enough of its keys can move everything the account holds' : 'REMOVES AN ATTESTOR RECORD'}. Record 0x${o.id}`]));
  if (p.added) {
    const { keys, powers, threshold } = p.added;
    out.push([`${name} votes needed`, `${threshold} of ${powers.reduce((a, b) => a + b, 0)}`]);
    keys.forEach((k, i) => { if (powers[i] !== 0) out.push([`${name} attestor place ${i + 1}`, `${powers[i]} vote(s), key x ${k.x}, y ${k.y}`]); });
  }
  out.push([`${name} salt`, `0x${p.salt}`]);
  return out;
}

/** The pairs of the kernel intent in `rawTransaction`; undefined when nothing in it is one. One that cannot be read is said to be so (it is never approved). */
export function kernelDisplay(rawTransaction: unknown, label: Label = (v) => v): DisplayPair[] | undefined {
  const reading = readKernelIntent(rawTransaction);
  if (reading === undefined) return undefined;
  if (!reading.ok) return [['KERNEL INTENT THAT CANNOT BE READ', `${reading.rule}: ${reading.detail}`]];
  const { legs } = reading;
  const data = (rawTransaction as { body: { entry: { data: string[] } } }).body.entry.data;
  const control = legs.some((l) => l.kind === 'control');
  const out: DisplayPair[] = [['Kernel intent', control ? 'THIS CHANGES WHO CONTROLS THE MONEY. Every payment signed before and not yet run stops being valid' : `payment in ${legs.length} leg${legs.length === 1 ? '' : 's'}`]];
  for (const [i, leg] of legs.entries()) {
    const name = `Leg ${i + 1}`;
    const midnight = isMidnightChain(leg.chainId);
    out.push([`${name} network`, midnight ? `${midnightName(leg.chainId)} (chain id ${leg.chainId})` : `chain id ${leg.chainId}`]);
    out.push([`${name} ${leg.kind === 'control' ? 'account changed (kernel)' : 'paid from (kernel)'}`, label(leg.kernel)]);
    out.push([`${name} can run`, `from ${time(leg.notBefore)} until ${time(leg.notAfter)}, in control epoch 0x${leg.epoch}${leg.afterTx === ZERO ? '' : `, and only after transaction 0x${leg.afterTx} has run from the same account`}`]);
    const hex = String(data[i + 1]).replace(/^0x/i, '').toLowerCase();
    out.push(...(midnight ? midnightPairs : evmPairs)(leg, name, hex, label));
  }
  return out;
}
