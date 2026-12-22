/**
 * An honest node, for tests: a transaction and the hash Accumulate gives it, so a mock node is asked for a body by the body's own hash (VR C11, T-10).
 * The hash is accumulate.js's; test/body-hash-signing-paths.test.ts anchors it to two real Kermit transactions (0e9c1ab5, 80e3bb92) whose recorded hashes it
 * reproduces. FICTIONAL accounts.
 */
import { core } from '../../src/accumulate/sdk.js';

export interface HonestTx { txHash: string; rawTransaction: { header: Record<string, unknown>; body: { type: string; [k: string]: unknown } } }

/** The hash of `rawTransaction`, 64 lower-case hex digits. */
export const hashOf = (rawTransaction: unknown): string => Buffer.from(new core.Transaction(rawTransaction).hash()).toString('hex');

/** `body` at `principal` (with any further header fields), and its hash. */
export function honest(body: { type: string; [k: string]: unknown }, principal: string, header: Record<string, unknown> = {}): HonestTx {
  const rawTransaction = { header: { principal, ...header }, body };
  return { txHash: hashOf(rawTransaction), rawTransaction };
}

/** A raw transaction and its hash. */
export const honestRaw = (rawTransaction: HonestTx['rawTransaction']): HonestTx => ({ txHash: hashOf(rawTransaction), rawTransaction });

/**
 * Put a pending transaction on a mock node the way an honest node holds it, under the hash of its transaction (the `rawTransaction` given, or the
 * header `{ principal }` with `body`), and return that hash. A body no encoder can hash cannot be held by an honest node: it is put under `fallback`
 * and returned, so the signer meets it and refuses it by name.
 */
export function addHonest<P extends { body: unknown; principal: string; rawTransaction?: unknown }>(acc: { addPending(txHash: string, p: P): void }, p: P, fallback = 'f0'.repeat(32)): string {
  let txHash = fallback;
  try { txHash = hashOf(p.rawTransaction ?? { header: { principal: p.principal }, body: p.body }); } catch { /* unencodable: held under the fallback */ }
  acc.addPending(txHash, p);
  return txHash;
}
