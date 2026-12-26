import { execFileSync } from 'node:child_process';
import { describe, expect, it } from 'vitest';
import { encode } from '../src/accumulate/sdk.js';
import { sizedTransaction } from '../src/accumulate/sized-transaction.js';

const initiator = new Uint8Array(32).fill(7);
const page = (length: number): string => 'acc://vr-sized.acme/'.padEnd(length - 2, 'k') + '/1';
const made = (length: number) => sizedTransaction({ principal: page(length), initiator }, { type: 'updateKeyPage', operation: [{ type: 'setThreshold', threshold: 2 }] });

describe('a transaction of our own never has a header of 64 bytes (KourouPatch1 refuses it)', () => {
  it('a page of 29 characters gets a memo, every other one stays as it was', () => {
    for (let n = 24; n <= 80; n++) {
      const tx = made(n);
      expect(page(n).length).toBe(n);
      expect([encode(tx.header).length, tx.header.memo], `${n} characters`).toEqual(n === 29 ? [72, 'CERTEN'] : [n + 35, undefined]);
      // what is submitted is what was hashed
      const sent = tx.asObject();
      expect(sent.header.memo).toBe(tx.header.memo);
    }
  });
  it('the memo is part of the hash that is signed', () => {
    const bare = made(29);
    const other = sizedTransaction({ principal: page(29), initiator }, { type: 'updateKeyPage', operation: [{ type: 'setThreshold', threshold: 2 }] });
    expect(Buffer.from(bare.hash()).toString('hex')).toBe(Buffer.from(other.hash()).toString('hex'));
    other.header.memo = undefined;
    expect(encode(other.header).length).toBe(64);
  });
  it('nothing in the signer makes a transaction past it', () => {
    const hits = execFileSync('git', ['grep', '-l', '-E', 'new core\\.Transaction\\(', '--', 'src'], { encoding: 'utf8' }).trim().split('\n').sort();
    // body-hash.ts reads a transaction that someone else made
    expect(hits).toEqual(['src/accumulate/sized-transaction.ts', 'src/binding/body-hash.ts']);
  });
});
