/**
 * What a kernel intent does, as pairs of the signer's display (VR C11, review 1, D1). A person who signs through the officer intake sees the display and
 * nothing else, and `summaryHash` commits to it, so a kernel payment that is shown as "Body type: writeData" must not be signed.
 *
 * Built from the bytes the signed hash covers, by this signer's own reader (kernel-entry.ts); no name or number a sender wrote is taken over. One pair per
 * call, because the whole request has a size limit (decision-transaction.ts). Call data that is none of the ERC-20 calls or the token calls below is shown in full up to
 * SHOWN_BYTES, and above that by its length, its start and its keccak256. Amounts are base units: this signer knows no kernel token's decimals. Pure.
 */
import { createHash } from 'node:crypto';
import { keccak256 } from '../core/calldata-keccak.js';
import type { DisplayPair } from '../display.js';
import { claimsWords, readClaims } from './claims.js';
import { SELECTOR_MINT, SELECTOR_SET_HOLDER_STATUS, HOLDER_STATUS_NAMES } from '../core/calldata.js';
import { isFlaggedCall, readFlaggedCall } from './kernel-actions.js';
import { kernelApprovers, readKernelIntent, type KernelLeg } from './kernel-entry.js';
import { readHeaderMetadata } from './leg-order.js';
import { isMidnightChain, midnightName, readMidnightPayload } from './kernel-midnight.js';

const SHOWN_BYTES = 256;
const ZERO = '0'.repeat(64);
const UNLIMITED = 'f'.repeat(64);

const wordAt = (hex: string, i: number): string => hex.slice(i * 64, (i + 1) * 64);
const num = (w: string): bigint => BigInt('0x' + w);
const time = (s: bigint): string => (s < 253_402_300_800n ? `${new Date(Number(s) * 1000).toISOString().replace('.000Z', 'Z')} (${s})` : `${s} (Unix seconds)`);

const sha256 = (...parts: Buffer[]): Buffer => { const x = createHash('sha256'); for (const p of parts) x.update(p); return x.digest(); };
/** Accumulate's Merkle root of these hashes. */
function rootOf(hashes: Buffer[]): Buffer {
  if (hashes.length === 1) return hashes[0]!;
  let left = 1;
  while (left * 2 < hashes.length) left *= 2;
  return sha256(rootOf(hashes.slice(0, left)), rootOf(hashes.slice(left)));
}

type Label = (v: string) => string;

const hashOf = (b: Buffer): string => `keccak256 0x${Buffer.from(keccak256(b)).toString('hex')}`;
/** Bytes (hex without 0x): whole, or above SHOWN_BYTES their length, start and hash. */
const bytesText = (hex: string): string => (hex.length / 2 <= SHOWN_BYTES ? `0x${hex}` : `${hex.length / 2} bytes, starting 0x${hex.slice(0, 128)}, ${hashOf(Buffer.from(hex, 'hex'))}`);

/** Control characters, marks that turn the direction of text, and ones nobody can see: the same list as the Console's src/kernel/view.ts. */
const UNSEEN: ReadonlyArray<readonly [number, number]> = [
  [0x00, 0x1f], [0x7f, 0x9f], [0xad, 0xad], [0x61c, 0x61c], [0x180e, 0x180e], [0x200b, 0x200f], [0x2028, 0x202e], [0x2060, 0x206f], [0xfe00, 0xfe0f], [0xfeff, 0xfeff], [0xfff9, 0xfffb], [0xe0000, 0xe0fff],
];
export const visible = (s: string): string => [...s].map((c) => {
  const n = c.codePointAt(0)!;
  return UNSEEN.some(([a, b]) => n >= a && n <= b) ? `[U+${n.toString(16).toUpperCase().padStart(4, '0')}]` : c;
}).join('');
/** What a sender wrote, with every such character as its code; bounded like bytes. */
function senderText(s: string): string {
  const b = Buffer.from(s, 'utf8');
  return b.length <= SHOWN_BYTES ? visible(s) : `${b.length} bytes of text, starting ${visible([...s].slice(0, 64).join(''))}, ${hashOf(b)}`;
}

/**
 * What a sender sets beside the legs (gate row 31). It pays nobody, but the signature covers it, so it is shown where there is any: the labels are the
 * Console's. An order between the legs is metadata too and has its own pair (`Order`, src/display.ts).
 * What a payment claims (VF-26: Grant, subject, mandate, policy) is said in words.
 */
function besidePairs(rawTransaction: unknown): DisplayPair[] {
  const { header = {}, body } = rawTransaction as { header?: Record<string, unknown>; body: Record<string, unknown> };
  const given = (v: unknown): boolean => v !== undefined && v !== null && v !== '';
  const text = (v: unknown): string => (typeof v === 'string' ? v : JSON.stringify(v));
  const hex = (v: unknown): string => { const h = text(v).replace(/^0x/i, '').toLowerCase(); return /^(?:[0-9a-f]{2})+$/.test(h) ? bytesText(h) : `not readable as bytes: ${senderText(text(v))}`; };
  const out: DisplayPair[] = [];
  // the further key books that this one payment waits for, beside those of the account itself
  const approvers = kernelApprovers(rawTransaction);
  for (const [i, a] of approvers.entries()) out.push([`Also has to be approved by${approvers.length === 1 ? '' : ` (${i + 1} of ${approvers.length})`}`, senderText(a)]);
  if (given(header['memo'])) out.push(['Memo (written by the sender)', senderText(text(header['memo']))]);
  if (given(header['initiator'])) out.push(['Signing began with (initiator)', hex(header['initiator'])]);
  const read = readHeaderMetadata(rawTransaction);
  const claims = readClaims(read.ok ? read.metadata : undefined);
  if (claims.state === 'claims') {
    out.push(['Claims (of the sender; the account does not check them)', claimsWords(claims.claims).join(' ')]);
    const { grant, subject, mandate, policyHash, exception } = claims.claims;
    // Only verifyBinding compares them. The same words at every seat: a stored display is held to a fresh one (showsKernelIntent) in places that know no seat.
    if (grant) out.push([`The Grant${subject ? ' and the subject' : ''} of these claims`, 'compared only at a seat with bound decisions; at any other seat nobody compared them']);
    const not = [...(subject?.keyBook ? ['the key book of the subject'] : []), ...(subject?.id ? ['the reference of the subject'] : []), ...(mandate ? ['the mandate'] : []), ...(policyHash ? ['the policy hash'] : []), ...(exception ? ['whether the exception was ever signed'] : [])];
    if (not.length > 0) out.push(['Not compared with anything by this signer', not.join(', ')]);
  }
  else if (given(header['metadata']) && !(read.ok && read.order)) out.push(['Header metadata', hex(header['metadata'])]);
  if (body['writeToState']) out.push(['Also kept as the account\'s state', 'yes']);
  return out;
}

function callText(leg: KernelLeg, target: string, value: bigint, data: string, label: Label): string {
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
  if (target !== leg.kernel && isFlaggedCall('0x' + data)) {
    // the names say what the function is called; that the contract is a token which means it so, no signer knows (the Console asks its token list)
    const f = readFlaggedCall(Number(leg.chainId), leg.kernel, { target, value, data: '0x' + data });
    if (f.ok && selector === SELECTOR_SET_HOLDER_STATUS) return `setHolderStatus: set ${label(f.beneficiary)} to ${f.amount} (${HOLDER_STATUS_NAMES[Number(f.amount)]}) at token ${on}`;
    if (f.ok && selector === SELECTOR_MINT) return `MINT ${f.amount} new base units of token ${on} to ${label(f.beneficiary)}, reference 0x${word(2)}`;
    if (f.ok) return `transferWithReference: transfer ${f.amount} base units of token ${on} to ${label(f.beneficiary)}, reference 0x${word(2)}`;
  }
  return `NOT KNOWN to this signer, on ${on}: data ${bytesText(data)}`;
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
    rows.push([`${name} call ${i + 1} of ${n}`, `${callText(leg, target, value, data, label)}; sends ${value} base units of the network's own currency${minGas === 0n ? '' : `; at least ${minGas} gas`}${check === 1n ? '; undone when the call answers false' : ''}`]);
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
    keys.forEach((k, i) => { out.push([`${name} attestor place ${i + 1}`, powers[i] === 0 ? 'empty: no votes' : `${powers[i]} vote(s), key x ${k.x}, y ${k.y}`]); });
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
    out.push([`${name} payload hash`, `0x${leg.payloadHash}`]);
  }
  // What is computed from the rows above, so that it can be compared with other tools and with the chain. The hash of the transaction is not a pair: it
  // stands beside every display as `txHash` (src/display.ts), and the signature binds it.
  const { principal } = (rawTransaction as { header: { principal: string } }).header;
  const items = data.map((d) => sha256(Buffer.from(String(d).replace(/^0x/i, ''), 'hex')));
  out.push(['Account id', `0x${sha256(Buffer.from(principal.slice('acc://'.length), 'utf8')).toString('hex')}`]);
  out.push(['Entry hash', `0x${sha256(rootOf(items)).toString('hex')}`]);
  return [...out, ...besidePairs(rawTransaction)];
}
