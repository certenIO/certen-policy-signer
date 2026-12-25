/**
 * The hash Accumulate gives a data write, computed from the `{ header, body }` a signer sent (VR C11, T-130).
 *
 * WHY. A signature is on a transaction HASH. A request that carries a transaction which does not hash to `txHash` shows something that would not be
 * signed, so nothing in it may be believed. The kernel reader hashes a kernel intent itself (read.ts); this is the same check for every other data write.
 *
 * The encoding is Accumulate's own (Go: protocol/types_gen.go, protocol/transaction_hash.go, pkg/types/encoding/writer.go: field number, then the value,
 * empty fields left out), and is held to vectors made by that code and to transactions of the Kermit testnet (test/fixtures/kernel/data-write-hashes.json,
 * scripts/data-write-hashes). Not to accumulate.js: its 0.12 writes a time without its sign, so vectors made with it had the hash of no transaction with a deadline. A member this file does not know, or a value in another form than the
 * node writes, has no hash here: it is refused, because the hash would not cover what a reader sees.
 *
 * TWO READINGS OF ONE HASH. The hash of an entry is a Merkle root without marks for leaves and nodes, and it does not cover the entry's type. So one
 * item of 64 bytes can stand for two other items, and an `accumulate` entry of one 32-byte item can stand for a whole `doubleHash` entry, a kernel
 * payment included. Such an entry is refused: its hash does not say which of the two it is.
 */
import { createHash } from 'node:crypto';
import { accumulateMerkleHash } from './sdk/kernel/wire.js';

export type DataWriteHash =
  | { ok: true; hash: string }
  | { ok: false; code: 'transaction_hash_unverifiable' | 'transaction_body_not_canonical'; rule?: string; detail: string };

class Unhashable extends Error {
  constructor(readonly code: 'transaction_hash_unverifiable' | 'transaction_body_not_canonical', detail: string, readonly rule?: string) { super(detail); }
}
const unknown = (detail: string): never => { throw new Unhashable('transaction_hash_unverifiable', detail); };
const notCanonical = (detail: string, rule?: string): never => { throw new Unhashable('transaction_body_not_canonical', detail, rule); };

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);
const absent = (v: unknown): boolean => v === undefined || v === null;
const sha256 = (...parts: Uint8Array[]): Buffer => { const h = createHash('sha256'); for (const p of parts) h.update(p); return h.digest(); };

function uvarint(n: number): Buffer {
  const out: number[] = [];
  let v = n;
  while (v >= 0x80) { out.push((v % 128) | 0x80); v = Math.floor(v / 128); }
  out.push(v);
  return Buffer.from(out);
}

/** Accumulate's signed number (writer.go writeInt, binary.PutVarint): zigzag. A time is the only one in a data write. */
const varint = (n: number): Buffer => uvarint(n >= 0 ? 2 * n : -2 * n - 1);
/** An object inside another one (WriteValue). One that wrote no field is a single marker byte (writer.go Reset, EmptyObject). */
function nested(field: number, fields: Uint8Array): Buffer[] {
  const b = fields.length === 0 ? Buffer.from([0x80]) : Buffer.from(fields);
  return [Buffer.from([field]), uvarint(b.length), b];
}

function only(o: Obj, known: readonly string[], where: string): void {
  const extra = Object.keys(o).find((k) => !known.includes(k) && !absent(o[k]));
  if (extra !== undefined) unknown(`${where} carries ${JSON.stringify(extra.slice(0, 60))}, which this console cannot hash`);
}
function text(v: unknown, where: string): Buffer {
  if (typeof v !== 'string') return notCanonical(`${where} is not text`);
  const b = Buffer.from(v, 'utf8');
  return b.toString('utf8') === v ? b : notCanonical(`${where} is not well-formed text`);
}
function bytes(v: unknown, where: string): Buffer {
  if (absent(v)) return Buffer.alloc(0);
  if (typeof v !== 'string' || !/^(?:[0-9a-f]{2})*$/i.test(v)) return notCanonical(`${where} is not whole bytes of hex`);
  return Buffer.from(v, 'hex');
}
function list(v: unknown, where: string): unknown[] {
  if (absent(v)) return [];
  return Array.isArray(v) ? v : notCanonical(`${where} is not a list`);
}
const counted = (field: number, b: Uint8Array): Buffer[] => (b.length === 0 ? [] : [Buffer.from([field]), uvarint(b.length), Buffer.from(b)]);

function flag(field: number, v: unknown, where: string): Buffer[] {
  if (absent(v) || v === false) return [];
  return v === true ? [Buffer.from([field, 1])] : notCanonical(`${where} is not a boolean`);
}
function hash32(v: unknown, where: string): Buffer {
  const b = bytes(v, where);
  return b.length === 0 || b.length === 32 ? b : notCanonical(`${where} is not a hash`);
}

function header(h: Obj): Buffer {
  only(h, ['principal', 'initiator', 'memo', 'metadata', 'expire', 'holdUntil', 'authorities'], 'the header');
  const parts: Buffer[] = [];
  const principal = text(h['principal'], 'header.principal');
  if (principal.length === 0) notCanonical('header.principal is empty');
  parts.push(...counted(1, principal));
  const initiator = hash32(h['initiator'], 'header.initiator');
  if (initiator.some((x) => x !== 0)) parts.push(Buffer.from([2]), initiator);
  if (!absent(h['memo'])) parts.push(...counted(3, text(h['memo'], 'header.memo')));
  parts.push(...counted(4, bytes(h['metadata'], 'header.metadata')));
  if (!absent(h['expire'])) {
    const e = isObj(h['expire']) ? h['expire'] : notCanonical('header.expire is not an object');
    only(e, ['atTime'], 'header.expire');
    const at = e['atTime'];
    let inner = Buffer.alloc(0);
    if (!absent(at)) {
      const ms = typeof at === 'string' && /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.000)?Z$/.test(at) ? Date.parse(at) : Number.NaN;
      if (Number.isNaN(ms) || new Date(ms).toISOString().slice(0, 19) !== (at as string).slice(0, 19)) notCanonical('header.expire.atTime is not a time in whole seconds');
      inner = Buffer.concat([Buffer.from([1]), varint(ms / 1000)]);
    }
    parts.push(...nested(5, inner));
  }
  if (!absent(h['holdUntil'])) {
    const u = isObj(h['holdUntil']) ? h['holdUntil'] : notCanonical('header.holdUntil is not an object');
    only(u, ['minorBlock'], 'header.holdUntil');
    const n = u['minorBlock'] ?? 0;
    if (typeof n !== 'number' || !Number.isSafeInteger(n) || n < 0) notCanonical('header.holdUntil.minorBlock is not a block number');
    const inner = n === 0 ? Buffer.alloc(0) : Buffer.concat([Buffer.from([1]), uvarint(n as number)]);
    parts.push(...nested(6, inner));
  }
  for (const [i, a] of list(h['authorities'], 'header.authorities').entries()) {
    const b = text(a, `header.authorities[${i}]`);
    if (b.length === 0) notCanonical(`header.authorities[${i}] is empty`);
    parts.push(...counted(7, b));
  }
  return Buffer.concat(parts);
}

function entryHash(entry: unknown): Buffer {
  if (!isObj(entry)) return notCanonical('the body has no entry');
  const type = entry['type'];
  if (type === 'factom') {
    only(entry, ['type', 'accountId', 'data', 'extIds'], 'the entry');
    const two = (n: number): Buffer => (n > 0xffff ? notCanonical('an entry field is too long') : Buffer.from([n >> 8, n & 0xff]));
    const ext = Buffer.concat(list(entry['extIds'], 'entry.extIds').flatMap((x, i) => { const b = bytes(x, `entry.extIds[${i}]`); return [two(b.length), b]; }));
    const account = hash32(entry['accountId'], 'entry.accountId');
    if (!account.some((x) => x !== 0)) notCanonical('entry.accountId names no account, and Accumulate cannot write such an entry');
    const data = Buffer.concat([Buffer.from([0]), account, two(ext.length), ext, bytes(entry['data'], 'entry.data')]);
    return sha256(createHash('sha512').update(data).digest(), data);
  }
  if (type !== 'doubleHash' && type !== 'accumulate') return unknown(`the entry is of type ${JSON.stringify(String(type).slice(0, 60))}, which this console cannot hash`);
  only(entry, ['type', 'data'], 'the entry');
  const items = list(entry['data'], 'entry.data').map((x, i) => bytes(x, `entry.data[${i}]`));
  if (items.length === 0) return notCanonical('the entry has no items');
  for (const [i, item] of items.entries()) {
    if (item.length === 64) notCanonical(`item ${i} is exactly 64 bytes, so the same hash can stand for other items, a payment included`, 'item_64_bytes');
  }
  if (type === 'accumulate' && items.length === 1 && items[0]!.length === 32) notCanonical('the only item is exactly 32 bytes, so the same hash can stand for another entry, a payment included', 'item_32_bytes');
  if (type === 'accumulate' && items.length === 1 && items[0]!.length > 64 && createHash('sha512').update(items[0]!.subarray(64)).digest().equals(items[0]!.subarray(0, 64))) {
    notCanonical('the only item is the hash preimage of a factom entry, so the same hash stands for that entry', 'item_factom_entry');
  }
  const root = accumulateMerkleHash(items.map((x) => sha256(x)));
  return type === 'doubleHash' ? sha256(root) : Buffer.from(root);
}

/** The hash of a writeData or a writeDataTo, 64 lower-case hex digits; or why it has none here. Never throws. */
export function dataWriteHash(tx: { header: Obj; body: Obj }): DataWriteHash {
  try {
    const { header: h, body } = tx;
    let start: Buffer[];
    if (body['type'] === 'writeData') {
      only(body, ['type', 'entry', 'scratch', 'writeToState'], 'the body');
      start = [Buffer.from([1, 5]), ...flag(3, body['scratch'], 'body.scratch'), ...flag(4, body['writeToState'], 'body.writeToState')];
    } else if (body['type'] === 'writeDataTo') {
      only(body, ['type', 'entry', 'recipient'], 'the body');
      start = [Buffer.from([1, 6]), ...counted(2, text(body['recipient'], 'body.recipient'))];
    } else return { ok: false, code: 'transaction_hash_unverifiable', detail: `the transaction is a ${JSON.stringify(String(body['type']).slice(0, 60))}, not a data write, and this console hashes no other kind` };
    return { ok: true, hash: sha256(sha256(header(h)), sha256(sha256(...start), entryHash(body['entry']))).toString('hex') };
  } catch (e) {
    if (e instanceof Unhashable) return { ok: false, code: e.code, ...(e.rule === undefined ? {} : { rule: e.rule }), detail: e.message };
    return { ok: false, code: 'transaction_hash_unverifiable', detail: 'the transaction cannot be read' };
  }
}
