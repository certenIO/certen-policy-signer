/**
 * VR C11, T-10 (VR-F18): the pure check. The body the node returned is encoded as Accumulate encodes it and hashed; the hash must be the transaction that
 * is signed, and nothing outside the hash may be in the body. Two real Kermit transactions (0e9c1ab5, 80e3bb92) anchor the hash. No network.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { bodyHashRefusal } from '../src/binding/body-hash.js';
import { K2, k2Tx, type RawTx } from './support/kernel-entry.js';
import { hashOf } from './support/honest-tx.js';

const F168 = JSON.parse(readFileSync(join(import.meta.dirname, 'fixtures', 'ewa-f168-80e3bb92.tx.json'), 'utf8')) as { txid: string; transaction: RawTx };
const F168_HASH = /([0-9a-f]{64})@/.exec(F168.txid)![1]!;

describe('T-10: the hash of the shown body is the hash that is signed (pure check)', () => {
  it('two real Kermit transactions hash to their recorded ids (near miss: accepted, with or without 0x, any case)', () => {
    expect(hashOf(k2Tx())).toBe(K2.txHash.replace(/^0x/, ''));
    expect(bodyHashRefusal(K2.txHash, k2Tx())).toBeUndefined();
    expect(bodyHashRefusal(K2.txHash.toUpperCase().replace(/^0X/, '0x'), k2Tx())).toBeUndefined();
    expect(bodyHashRefusal(F168_HASH, F168.transaction)).toBeUndefined();
  });
  it('another body under the hash is transaction_hash_mismatch', () => {
    expect(bodyHashRefusal(F168_HASH, k2Tx())?.lastError).toBe('transaction_hash_mismatch');
    const oneByte = k2Tx();
    const data = (oneByte.body as unknown as { entry: { data: string[] } }).entry.data;
    data[1] = data[1]!.slice(0, -2) + (data[1]!.endsWith('00') ? '01' : '00');
    expect(bodyHashRefusal(K2.txHash, oneByte)?.lastError).toBe('transaction_hash_mismatch');
    const otherPrincipal = { ...k2Tx(), header: { ...k2Tx().header, principal: 'acc://fic-harbor.acme/kernel' } };
    expect(bodyHashRefusal(K2.txHash, otherPrincipal)?.lastError).toBe('transaction_hash_mismatch');
    expect(bodyHashRefusal('not a hash', k2Tx())?.lastError).toBe('transaction_hash_mismatch');
  });
  it('a body that cannot be encoded is transaction_hash_unverifiable; no body is transaction_body_missing', () => {
    expect(bodyHashRefusal(K2.txHash, { header: { principal: K2.account }, body: { type: 'fooBar', x: 1 } })?.lastError).toBe('transaction_hash_unverifiable');
    expect(bodyHashRefusal(K2.txHash, { header: { principal: K2.account }, body: { type: 'WriteData' } })?.lastError).toBe('transaction_hash_unverifiable');
    expect(bodyHashRefusal(K2.txHash, undefined)?.lastError).toBe('transaction_body_missing');
    expect(bodyHashRefusal(K2.txHash, { header: { principal: K2.account }, body: { type: 'remote', hash: K2.txHash.slice(2) } })?.lastError).toBe('transaction_body_not_shown');
    expect(bodyHashRefusal(K2.txHash, { body: k2Tx().body })?.lastError).toBe('transaction_body_missing');
    expect(bodyHashRefusal(K2.txHash, { header: k2Tx().header })?.lastError).toBe('transaction_body_missing');
  });
  it('a field the hash does not cover is transaction_body_not_canonical, wherever it is', () => {
    const t = k2Tx();
    for (const extra of [
      { ...t, extra: { data: ['00'] } },
      { ...t, body: { ...t.body, extra: 'x' } },
      { ...t, body: { ...t.body, entry: { ...(t.body['entry'] as object), more: ['aa'] } } },
      { ...t, header: { ...t.header, note: 'x' } },
      { ...t, body: { ...t.body, entry: { ...(t.body['entry'] as { data: string[] }), data: (t.body['entry'] as { data: string[] }).data.map((d) => d.toUpperCase()) } } },
    ]) expect(bodyHashRefusal(K2.txHash, extra)?.lastError).toBe('transaction_body_not_canonical');
  });
});


// Written by the Go marshaler of accumulate v1.4.2 (protocol.Transaction: json.Marshal and GetHash), the encoder the network runs:
// writeData entries with empty items, which Accumulate accepts. Each pair is the recorded hash and the JSON a node returns.
const GO_EMPTY_ITEMS: Array<[string, unknown]> = [
  ['1a3aedae0703507fd9c13ea2bf645a03310c4b893bd37d57ac4206267b985b0c', { header: { principal: 'acc://fictional-writer.acme/data' }, body: { type: 'writeData', entry: { type: 'doubleHash', data: ['00', ''] } } }],
  ['c404ebc1e9a2321a4079ccf175df8b7edf1e49f457d1591d7d9da9118e7a2b11', { header: { principal: 'acc://fictional-writer.acme/data' }, body: { type: 'writeData', entry: { type: 'doubleHash', data: ['', 'abcd'] } } }],
  ['35909bac687c6bcd1dea6b60a4a730f055885ed2e171c779eadc5978dde60cd5', { header: { principal: 'acc://fictional-writer.acme/data' }, body: { type: 'writeData', entry: { type: 'doubleHash', data: ['01', '', '02'] } } }],
];

describe('T-10: a data entry with empty items, as the network encodes it, is accepted', () => {
  for (const [hash, raw] of GO_EMPTY_ITEMS) {
    it(`Go vector ${hash.slice(0, 8)}: accepted under its recorded hash`, () => {
      expect(bodyHashRefusal(hash, raw)).toBeUndefined();
    });
  }
  it('near miss: the same body with the empty item dropped is another transaction', () => {
    const [hash] = GO_EMPTY_ITEMS[0]!;
    const dropped = { header: { principal: 'acc://fictional-writer.acme/data' }, body: { type: 'writeData', entry: { type: 'doubleHash', data: ['00'] } } };
    expect(bodyHashRefusal(hash, dropped)?.lastError).toBe('transaction_hash_mismatch');
  });
});
