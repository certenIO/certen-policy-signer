/**
 * Midnight addresses: what a recipient on a Midnight network is, and the one spelling CERTEN signs.
 *
 * Midnight is not an EVM chain. Every address CERTEN handles there is 32 bytes:
 *
 * - a **user** (an unshielded wallet) is shown by wallets in Bech32m (BIP-350) with the human-readable part
 *   `mn_addr_<networkId>` (`mn_addr` alone on mainnet), e.g. `mn_addr_preview1...`. The same 32 bytes may be written as 64 hex digits.
 * - a **contract** (an ADI's CERTEN account, or any other contract) is 64 hex digits; it has no Bech32m form.
 * - a **shielded** recipient (a user's shielded wallet, paid by a version 2 account's executeShielded) is two 32-byte keys: the coin public key
 *   that owns the coin and the encryption public key the payment is encrypted to. Wallets show them as one Bech32m address with the
 *   human-readable part `mn_shield-addr_<networkId>` (`mn_shield-addr` on mainnet) over the 64 bytes coin key ‖ encryption key
 *   (wallet-sdk-address-format ShieldedAddress); only that form carries both, so it is the only form accepted for one.
 *
 * CERTEN signs 64 lower-case hex digits without `0x` (the validators read exactly that: independant_validator pkg/midnight), so every form
 * accepted here is normalised to it; a shielded recipient's signed target is its coin key, its encryption key signed beside it. A Bech32m address for ANOTHER network is refused by name, never re-read for this one: the same 32 bytes
 * on a different network is a different place, and moving value there because the prefix was overlooked would be the client deciding where
 * money goes. A bad checksum, a payload that is not 32 bytes, mixed case and stray characters are refused as well.
 */

const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32M_CONST = 0x2bc830a3;
const GENERATOR = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

function polymod(values: readonly number[]): number {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = (((chk & 0x1ffffff) << 5) ^ v) >>> 0;
    for (let i = 0; i < 5; i += 1) if ((top >>> i) & 1) chk = (chk ^ GENERATOR[i]!) >>> 0;
  }
  return chk;
}

function hrpExpand(hrp: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < hrp.length; i += 1) out.push(hrp.charCodeAt(i) >> 5);
  out.push(0);
  for (let i = 0; i < hrp.length; i += 1) out.push(hrp.charCodeAt(i) & 31);
  return out;
}

/** Thrown for a string that is not valid Bech32m; `message` names what is wrong. */
export class Bech32mError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'Bech32mError';
  }
}

/**
 * Decode a Bech32m (BIP-350) string into its human-readable part (lower case) and its 8-bit payload.
 *
 * No overall length limit is applied: Midnight's addresses may exceed BIP-173's 90 characters. Everything else BIP-350 requires is checked:
 * one case throughout, characters 33..126, a separator with at least six checksum characters after it, the Bech32m constant, and padding
 * of fewer than five zero bits.
 */
export function bech32mDecode(value: string): { hrp: string; data: Uint8Array } {
  if (typeof value !== 'string') throw new Bech32mError('not a string');
  for (let i = 0; i < value.length; i += 1) {
    const c = value.charCodeAt(i);
    if (c < 33 || c > 126) throw new Bech32mError('a character outside the printable ASCII range');
  }
  if (value.toLowerCase() !== value && value.toUpperCase() !== value) throw new Bech32mError('mixed upper and lower case');
  const s = value.toLowerCase();
  const sep = s.lastIndexOf('1');
  if (sep < 1 || sep + 7 > s.length) throw new Bech32mError('no separator, or fewer than six checksum characters');
  const hrp = s.slice(0, sep);
  const words: number[] = [];
  for (const ch of s.slice(sep + 1)) {
    const v = CHARSET.indexOf(ch);
    if (v < 0) throw new Bech32mError(`the character ${JSON.stringify(ch)} is not in the Bech32 alphabet`);
    words.push(v);
  }
  if (polymod([...hrpExpand(hrp), ...words]) !== BECH32M_CONST) throw new Bech32mError('the checksum does not hold (a character was mistyped or the address is Bech32, not Bech32m)');
  const payload = words.slice(0, -6);
  let acc = 0;
  let bits = 0;
  const out: number[] = [];
  for (const w of payload) {
    acc = ((acc << 5) | w) & 0xfff;
    bits += 5;
    while (bits >= 8) {
      bits -= 8;
      out.push((acc >> bits) & 0xff);
    }
  }
  if (bits >= 5 || (acc & ((1 << bits) - 1)) !== 0) throw new Bech32mError('the padding is not fewer than five zero bits');
  return { hrp, data: Uint8Array.from(out) };
}

/** Encode bytes as Bech32m (BIP-350) under a lower-case human-readable part. */
export function bech32mEncode(hrp: string, data: Uint8Array): string {
  if (hrp.length === 0 || hrp !== hrp.toLowerCase() || [...hrp].some((c) => c.charCodeAt(0) < 33 || c.charCodeAt(0) > 126)) {
    throw new Bech32mError('the human-readable part must be non-empty printable lower-case ASCII');
  }
  const words: number[] = [];
  let acc = 0;
  let bits = 0;
  for (const b of data) {
    acc = ((acc << 8) | b) & 0xfff;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      words.push((acc >> bits) & 31);
    }
  }
  if (bits > 0) words.push((acc << (5 - bits)) & 31);
  const mod = polymod([...hrpExpand(hrp), ...words, 0, 0, 0, 0, 0, 0]) ^ BECH32M_CONST;
  const checksum = Array.from({ length: 6 }, (_, i) => (mod >>> (5 * (5 - i))) & 31);
  return `${hrp}1${[...words, ...checksum].map((w) => CHARSET[w]).join('')}`;
}

/** The Bech32m human-readable part of an unshielded address on a Midnight network: `mn_addr` on mainnet, `mn_addr_<networkId>` elsewhere. */
export function midnightAddressHrp(networkId: string): string {
  return networkId === 'mainnet' ? 'mn_addr' : `mn_addr_${networkId}`;
}

const HEX32 = /^(?:0x)?[0-9a-fA-F]{64}$/;

const toHex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

/** The Bech32m human-readable part of a shielded address on a Midnight network: `mn_shield-addr` on mainnet, `mn_shield-addr_<networkId>` elsewhere. */
export function midnightShieldedAddressHrp(networkId: string): string {
  return networkId === 'mainnet' ? 'mn_shield-addr' : `mn_shield-addr_${networkId}`;
}

/** The kind of a Midnight recipient, as a leg's `targetKind` names it. */
export type MidnightTargetKind = 'user' | 'contract' | 'shielded';

/** `address` is the 64 lower-case hex digits signed as the leg's target: a shielded recipient's coin key, whose encryption key is `encryptionKey`. */
export type MidnightAddressResult =
  | { ok: true; address: string; encryptionKey?: string }
  | { ok: false; problem: string };

/** An unshielded address as its 32 bytes (64 lower-case hex) and the network its prefix names (`mainnet` for `mn_addr`). */
export function parseMidnightUnshieldedAddress(value: string): { address: string; networkId: string } {
  const { hrp, data } = bech32mDecode(value);
  let networkId: string;
  if (hrp === 'mn_addr') networkId = 'mainnet';
  else if (hrp.startsWith('mn_addr_') && hrp.length > 'mn_addr_'.length) networkId = hrp.slice('mn_addr_'.length);
  else throw new Bech32mError(`the prefix "${hrp}" is not an unshielded Midnight address (mn_addr...)`);
  if (data.length !== 32) throw new Bech32mError(`the payload is ${data.length} bytes, not the 32 of an unshielded address`);
  return { address: toHex(data), networkId };
}

/**
 * A shielded address (`mn_shield-addr_<networkId>1...`, `mn_shield-addr1...` on mainnet) as its coin public key and encryption public key (64
 * lower-case hex each) and the network its prefix names (`mainnet` for `mn_shield-addr`), as independant_validator pkg/midnight ParseShieldedAddress
 * reads it: the payload is exactly 64 bytes, coin key then encryption key, and neither is zero.
 */
export function parseMidnightShieldedAddress(value: string): { coinKey: string; encryptionKey: string; networkId: string } {
  const { hrp, data } = bech32mDecode(value);
  let networkId: string;
  if (hrp === 'mn_shield-addr') networkId = 'mainnet';
  else if (hrp.startsWith('mn_shield-addr_') && hrp.length > 'mn_shield-addr_'.length) networkId = hrp.slice('mn_shield-addr_'.length);
  else throw new Bech32mError(`the prefix "${hrp}" is not a shielded Midnight address (mn_shield-addr...)`);
  if (data.length !== 64) throw new Bech32mError(`the payload is ${data.length} bytes, not the 64 of a shielded address (coin key and encryption key)`);
  const coin = data.slice(0, 32);
  const enc = data.slice(32);
  if (coin.every((b) => b === 0) || enc.every((b) => b === 0)) throw new Bech32mError('a shielded address needs a coin key and an encryption key, and one of them is zero');
  return { coinKey: toHex(coin), encryptionKey: toHex(enc), networkId };
}

/** The Bech32m shielded address (`mn_shield-addr...`) of a coin public key and an encryption public key, each 64 hex digits, on the Midnight network `networkId`. */
export function midnightShieldedAddress(coinKeyHex: string, encryptionKeyHex: string, networkId: string): string {
  const bytes = (h: string, what: string): Uint8Array => {
    if (!HEX32.test(h)) throw new Bech32mError(`the ${what} ${JSON.stringify(h)} is not 64 hex characters`);
    const b = Uint8Array.from(h.replace(/^0x/, '').match(/../g)!.map((x) => parseInt(x, 16)));
    if (b.every((x) => x === 0)) throw new Bech32mError(`the ${what} is zero`);
    return b;
  };
  const payload = new Uint8Array(64);
  payload.set(bytes(coinKeyHex, 'coin key'));
  payload.set(bytes(encryptionKeyHex, 'encryption key'), 32);
  return bech32mEncode(midnightShieldedAddressHrp(networkId), payload);
}

/**
 * A recipient on the Midnight network `networkId`, as the 64 lower-case hex digits CERTEN signs, or why it is refused.
 *
 * A `user` recipient may be its Bech32m wallet address (`mn_addr_<networkId>1...`, `mn_addr1...` on mainnet) or 64 hex digits (`0x` and
 * either case accepted). A `contract` recipient is 64 hex digits only: a contract has no Bech32m address, so a wallet address given for one
 * is refused rather than read as a contract. A `shielded` recipient is its Bech32m shielded address only (`mn_shield-addr_<networkId>1...`): 64 hex
 * digits cannot carry both of its keys. It is answered as its coin key (`address`) and its encryption key (`encryptionKey`).
 */
export function normalizeMidnightAddress(value: unknown, networkId: string, kind: MidnightTargetKind = 'user'): MidnightAddressResult {
  if (typeof value !== 'string') return { ok: false, problem: `a value of type ${typeof value} is not a Midnight address` };
  const v = value.trim();
  if (kind === 'shielded') return normalizeShielded(value, v, networkId);
  if (HEX32.test(v)) return { ok: true, address: v.replace(/^0x/, '').toLowerCase() };
  if (kind === 'contract') {
    return { ok: false, problem: `${JSON.stringify(value)} is not a Midnight contract address. Expected 64 hex characters (32 bytes).` };
  }
  if (!/^mn_addr/i.test(v)) {
    return {
      ok: false,
      problem: `${JSON.stringify(value)} is not a Midnight address. Expected a wallet address (${midnightAddressHrp(networkId)}1...) or 64 hex characters (32 bytes).`,
    };
  }
  let parsed: { address: string; networkId: string };
  try {
    parsed = parseMidnightUnshieldedAddress(v);
  } catch (e) {
    return { ok: false, problem: `${JSON.stringify(value)} is not a valid Midnight address: ${(e as Error).message}.` };
  }
  if (parsed.networkId !== networkId) {
    return {
      ok: false,
      problem: `${JSON.stringify(value)} is an address on Midnight ${parsed.networkId}, not on ${networkId} (its prefix would be ${midnightAddressHrp(networkId)}). `
        + 'The same bytes on another network are another account, so it is not re-read for this one.',
    };
  }
  return { ok: true, address: parsed.address };
}

function normalizeShielded(value: string, v: string, networkId: string): MidnightAddressResult {
  if (!/^mn_shield-addr/i.test(v)) {
    return {
      ok: false,
      problem: `${JSON.stringify(value)} is not a Midnight shielded address. Expected ${midnightShieldedAddressHrp(networkId)}1...: a shielded recipient is a coin key and an encryption key, which only its shielded address carries together.`,
    };
  }
  let parsed: { coinKey: string; encryptionKey: string; networkId: string };
  try {
    parsed = parseMidnightShieldedAddress(v);
  } catch (e) {
    return { ok: false, problem: `${JSON.stringify(value)} is not a valid Midnight shielded address: ${(e as Error).message}.` };
  }
  if (parsed.networkId !== networkId) {
    return {
      ok: false,
      problem: `${JSON.stringify(value)} is a shielded address on Midnight ${parsed.networkId}, not on ${networkId} (its prefix would be ${midnightShieldedAddressHrp(networkId)}). `
        + 'The same keys on another network are another account, so it is not re-read for this one.',
    };
  }
  return { ok: true, address: parsed.coinKey, encryptionKey: parsed.encryptionKey };
}

/** The Bech32m wallet form (`mn_addr...`) of a user address given as 64 hex digits, on the Midnight network `networkId`. */
export function midnightUnshieldedAddress(hex: string, networkId: string): string {
  if (!HEX32.test(hex)) throw new Bech32mError(`${JSON.stringify(hex)} is not 64 hex characters`);
  const body = hex.replace(/^0x/, '').toLowerCase();
  const bytes = Uint8Array.from(body.match(/../g)!.map((b) => parseInt(b, 16)));
  return bech32mEncode(midnightAddressHrp(networkId), bytes);
}

/**
 * Why a Midnight transfer to a contract (targetKind "contract") is refused before signing: a Midnight contract receives
 * unshielded tokens only through its own circuit in the same transaction, which an account transfer does not make, so the
 * ledger rejects it ("claimed_unshielded_spends is not a subset of real_unshielded_spends") and the validators refuse it at
 * admission. Only "user" recipients are buildable; the kind stays in the commitment (byte 0x01 for a user).
 */
// Word for word the pre-sign verifier's (@certen.io/proof-verify), pinned equal by test/midnight-chains.test.ts. It is not imported from
// there: this module is part of the browser entry, which proof-verify (node:crypto) is not.
export const MIDNIGHT_CONTRACT_RECIPIENT_REASON =
  'pays a contract: a Midnight contract receives unshielded tokens only through its own circuit in the same transaction, which an account transfer does not make; pay a user address';
