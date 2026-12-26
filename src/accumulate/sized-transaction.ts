/**
 * A transaction that we originate, never with a header of exactly 64 bytes. From KourouPatch1 on Accumulate refuses such a header, as it could be taken for an
 * inner node of a Merkle tree; principal and initiator alone are that long for every URL of 29 characters. Such a header gets a memo, which is signed like the
 * rest. Every other header is principal and initiator, as before. The bridge does the same (accumulate-api-bridge src/sized-transaction.ts).
 */
import { core, encode } from './sdk.js';

export const SIZE_MEMO = 'CERTEN';

export function sizedTransaction(header: { principal: string; initiator: Uint8Array }, body: unknown): any {
  const made = new core.Transaction({ header, body });
  return encode(made.header).length === 64 ? new core.Transaction({ header: { ...header, memo: SIZE_MEMO }, body }) : made;
}
