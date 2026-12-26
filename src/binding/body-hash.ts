/**
 * The transaction a node shows is the transaction that is signed (VR C11, T-10).
 *
 * A vote signs a transaction HASH. Everything the signer judges (the summary the policy engine reads, the header deadline, the kernel legs, the
 * value ceiling, the key-page guard) is read from the BODY the node returned for that hash. Before every signature the body is encoded the way
 * Accumulate encodes it and hashed, and the hash must be the one that is signed.
 *
 * Equal hashes are not quite enough: the encoder keeps only the fields it knows and drops the rest without a word, so a body with an extra field
 * hashes like the body without it while a reader could still see the extra field. The body is therefore also required to be exactly what the
 * encoder reproduces from it (field for field, the node's own JSON form): nothing outside the hash may reach a reader. The 91 recorded Kermit
 * transactions of the light-client corpus and every recorded transaction in test/fixtures meet both.
 *
 * Refusals, by name:
 *   transaction_body_missing       the node gave no transaction object to hash
 *   transaction_body_not_shown     the node gave a remote body: a hash without the transaction (the name src/binding/leg-deadline.ts gives it)
 *   transaction_hash_unverifiable  the body cannot be encoded (a body type or field the encoder does not know): its hash cannot be computed
 *   transaction_hash_mismatch      the body hashes to something other than the hash to be signed
 *   transaction_body_not_canonical the body carries something the hash does not cover, or carries it in another form; or its hash is also the hash of
 *                                  another transaction, whose contents it does not show (`rule`, see TWO READINGS)
 *
 * TWO READINGS OF ONE HASH. A data write is hashed as H(H(body without its entry) | entry hash), and an entry hash is a Merkle root over H(item) with
 * nothing to tell a leaf from a node; the entry's type is not in it. So a node can show a payment in a shape that says nothing of it, under the
 * payment's own hash. These shapes are refused, whatever they hold, because the shape alone cannot say which of the two transactions would run:
 *   item_64_bytes      an item of 64 bytes is also the node above two other items (at any depth: a node is always H of 64 bytes)
 *   item_32_bytes      the only item of an `accumulate` entry, of 32 bytes, is also the root of a `doubleHash` entry, H(root)
 *   item_factom_entry  the only item of an `accumulate` entry, SHA-512(x) | x, is also the factom entry x
 *   body_64_bytes      a body that encodes to 64 bytes is also the body hash of a data write (the network runs no such body)
 * There is no other pair: two entries of one hash differ first where one has an item and the other a node, a root or a factom entry. The shape that
 * does show its contents is accepted: its other reading is one of these four, which no kernel reads and this signer never signs.
 * Pure: no clock, no network.
 */
import { createHash } from 'node:crypto';
import { core, encoding } from '../accumulate/sdk.js';

export type BodyHashRule = 'transaction_body_missing' | 'transaction_body_not_shown' | 'transaction_hash_unverifiable' | 'transaction_hash_mismatch' | 'transaction_body_not_canonical';
export interface BodyHashRefusal { lastError: BodyHashRule; reason: string; evidence: Record<string, unknown> }

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const hex = (b: Uint8Array): string => Buffer.from(b).toString('hex');

/** RFC 3339 in seconds, as the node writes a time (Accumulate encodes a time in whole seconds). */
const nodeTime = (d: Date): string => d.toISOString().replace(/\.\d{3}Z$/, 'Z');

/** The node's JSON form of what the encoder holds: a Date in the node's time form, everything else as JSON writes it. */
function nodeForm(v: unknown): unknown {
  if (v instanceof Date) return Number.isNaN(v.getTime()) ? null : nodeTime(v);
  if (Array.isArray(v)) return v.map(nodeForm);
  if (isObj(v)) return Object.fromEntries(Object.entries(v).filter(([, x]) => x !== undefined).map(([k, x]) => [k, nodeForm(x)]));
  return v;
}

/**
 * Where the shown body and the encoder's copy differ, as a path, or undefined when they are the same. The one equivalence allowed: an empty item
 * of a list, which the network's Go marshaler writes as "" and accumulate.js reads back as undefined (or null); all are zero bytes to the encoder
 * (test/body-hash.test.ts holds Go-encoded vectors). Iterative, so the depth of the JSON cannot exhaust the stack.
 */
function firstDifference(shown: unknown, encoded: unknown): string | undefined {
  const todo: Array<[unknown, unknown, string, boolean]> = [[shown, encoded, '', false]];
  while (todo.length > 0) {
    const [a, b, at, inList] = todo.pop()!;
    const empty = (x: unknown) => x === '' || x === null || x === undefined;
    if (inList && empty(a) && empty(b)) continue;
    if (Array.isArray(a) || Array.isArray(b)) {
      if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return at || '/';
      a.forEach((x, i) => todo.push([x, b[i], `${at}/${i}`, true]));
      continue;
    }
    if (isObj(a) || isObj(b)) {
      if (!isObj(a) || !isObj(b)) return at || '/';
      const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
      for (const k of keys) {
        if (!(k in a) || !(k in b)) return `${at}/${k}`;
        todo.push([a[k], b[k], `${at}/${k}`, false]);
      }
      continue;
    }
    if (a !== b) return at || '/';
  }
  return undefined;
}

/** A hash as 64 lower-case hex digits, or undefined. */
const normalHash = (h: unknown): string | undefined => {
  if (typeof h !== 'string') return undefined;
  const s = h.replace(/^0x/i, '').toLowerCase();
  return /^[0-9a-f]{64}$/.test(s) ? s : undefined;
};

const DATA_WRITES = ['writeData', 'writeDataTo', 'syntheticWriteData', 'systemWriteData'];
export type TwoReadingsRule = 'item_64_bytes' | 'item_32_bytes' | 'item_factom_entry' | 'body_64_bytes';

/** Why this body's hash is also the hash of another body, or undefined (TWO READINGS, above). `body` is the encoder's copy, what was hashed. */
function twoReadings(body: Record<string, unknown>, bodyBytes: number): { rule: TwoReadingsRule; at: string; detail: string } | undefined {
  if (!DATA_WRITES.includes(body['type'] as string)) {
    return bodyBytes === 64 ? { rule: 'body_64_bytes', at: '/body', detail: 'the body encodes to exactly 64 bytes, so the same hash can stand for a data write' } : undefined;
  }
  const entry = body['entry'] as { type: string; data: unknown };
  if (!Array.isArray(entry.data)) return undefined; // a factom entry: one shape, and its hash is of more than 64 bytes
  const items = entry.data.map((x) => (typeof x === 'string' ? x : '')); // an empty item is undefined in the encoder's copy
  const at64 = items.findIndex((x) => x.length === 128);
  if (at64 >= 0) return { rule: 'item_64_bytes', at: `/body/entry/data/${at64}`, detail: `item ${at64} is exactly 64 bytes, so the same hash can stand for other items, a payment included` };
  if (entry.type !== 'accumulate' || items.length !== 1) return undefined;
  const only = Buffer.from(items[0]!, 'hex');
  if (only.length === 32) return { rule: 'item_32_bytes', at: '/body/entry/data/0', detail: 'the only item is exactly 32 bytes, so the same hash can stand for another entry, a payment included' };
  if (only.length > 64 && createHash('sha512').update(only.subarray(64)).digest().equals(only.subarray(0, 64))) {
    return { rule: 'item_factom_entry', at: '/body/entry/data/0', detail: 'the only item is the hash preimage of a factom entry, so the same hash stands for that entry' };
  }
  return undefined;
}

/** The hash Accumulate gives this transaction, or a refusal saying why it cannot be computed. */
export function transactionHashOf(rawTransaction: unknown): { ok: true; hash: string; encoded: { body: Record<string, unknown> }; bodyBytes: number } | { ok: false; rule: 'transaction_body_missing' | 'transaction_body_not_shown' | 'transaction_hash_unverifiable'; detail: string } {
  if (!isObj(rawTransaction) || !isObj(rawTransaction['header']) || !isObj(rawTransaction['body'])) {
    return { ok: false, rule: 'transaction_body_missing', detail: 'the node gave no transaction with a header and a body' };
  }
  // A remote body is a hash without its contents: there is nothing to judge, and nothing to hash.
  if (rawTransaction['body']['type'] === 'remote') return { ok: false, rule: 'transaction_body_not_shown', detail: 'the node returned a remote body, a hash without its contents' };
  try {
    const tx = new core.Transaction(rawTransaction);
    return { ok: true, hash: hex(tx.hash()), encoded: nodeForm(tx.asObject()) as { body: Record<string, unknown> }, bodyBytes: encoding.encode(tx.body).length };
  } catch (e) {
    return { ok: false, rule: 'transaction_hash_unverifiable', detail: (e as Error).message.slice(0, 200) };
  }
}

/** Undefined when `rawTransaction` is exactly the transaction `txHash` names; otherwise the named refusal. Call it before every signature. */
export function bodyHashRefusal(txHash: string, rawTransaction: unknown): BodyHashRefusal | undefined {
  const want = normalHash(txHash);
  const got = transactionHashOf(rawTransaction);
  if (!got.ok) {
    return { lastError: got.rule, reason: `refusing to sign: ${got.detail}, so it cannot be shown to be transaction ${txHash}`, evidence: { txHash } };
  }
  if (want === undefined || got.hash !== want) {
    return {
      lastError: 'transaction_hash_mismatch',
      reason: `refusing to sign: the body the node returned hashes to ${got.hash}, not to the transaction to be signed ${txHash}`,
      evidence: { txHash, bodyHash: got.hash },
    };
  }
  const at = firstDifference(rawTransaction, got.encoded);
  if (at !== undefined) {
    return {
      lastError: 'transaction_body_not_canonical',
      reason: `refusing to sign: the body the node returned differs at ${at.slice(0, 200)} from what its hash covers`,
      evidence: { txHash, at: at.slice(0, 200) },
    };
  }
  const two = twoReadings(got.encoded.body, got.bodyBytes);
  if (two !== undefined) {
    return {
      lastError: 'transaction_body_not_canonical',
      reason: `refusing to sign: ${two.detail} (${two.rule})`,
      evidence: { txHash, at: two.at, rule: two.rule },
    };
  }
  return undefined;
}
