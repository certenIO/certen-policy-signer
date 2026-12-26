/**
 * The hash of a transaction with a deadline. accumulate.js 0.12 writes a time without its sign (docs/upstream/accumulate-js-time-encode-bug.md), so a test that
 * takes its hashes from the library agrees with itself whether the library is repaired or not. Here the hashes are the network's: two transactions that were
 * delivered on the Kermit testnet. The Console's copy is held to the same two.
 */
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { dataWriteHash } from './support/console/kernel/kernel/tx-hash.js';
import { ROOT, notRepaired } from './support/accumulate-repaired.js';
import { hashOf } from './support/honest-tx.js';

type Tx = { header: { expire: { atTime: string } } & Record<string, unknown>; body: { type: string } & Record<string, unknown> };
const REAL = JSON.parse(readFileSync(new URL('./fixtures/kermit-deadline-transactions.json', import.meta.url), 'utf8')) as { transactions: Array<{ hash: string; transaction: Tx }> };

describe('the hash of a transaction with a deadline is the network\'s', () => {
  it.each(REAL.transactions.map((t) => [t.hash, t.transaction] as const))('%s', (hash, tx) => {
    expect(tx.header.expire.atTime).toMatch(/^2026-11-30T/);
    expect(hashOf(tx)).toBe(hash);
    expect(dataWriteHash(tx)).toEqual({ ok: true, hash });
    const { expire: _expire, ...header } = tx.header;
    expect(hashOf({ ...tx, header })).not.toBe(hash);
  });
  it('there are two of them', () => { expect(REAL.transactions).toHaveLength(2); });
});

describe('a library that is not repaired stops the tests', () => {
  const LIB = ['node_modules', 'accumulate.js', 'lib', 'encoding'];
  const as = (change: (src: string) => string | null): { said: string | null; repair: () => void; done: () => void } => {
    const dir = mkdtempSync(join(tmpdir(), 'accumulate-js-'));
    mkdirSync(join(dir, ...LIB), { recursive: true });
    const file = change(readFileSync(join(ROOT, ...LIB, 'encodable.js'), 'utf8'));
    if (file !== null) writeFileSync(join(dir, ...LIB, 'encodable.js'), file);
    return { said: notRepaired(dir), repair: () => { spawnSync(process.execPath, [join(ROOT, 'scripts', 'fix-accumulate-encoding.mjs')], { cwd: dir }); expect(notRepaired(dir)).toBeNull(); }, done: () => rmSync(dir, { recursive: true, force: true }) };
  };
  const published = (src: string): string => { const out = src.replace(/return intMarshalBinary\(Math\.floor\(value\.getTime\(\) \/ 1000\)\);[^\r\n]*/, 'return uintMarshalBinary(value.getTime() / 1000);'); expect(out).not.toBe(src); return out; };
  it('as published: said by name, with what to run; and that repairs it', () => {
    const r = as(published);
    try { expect(r.said).toMatch(/NOT REPAIRED.*Run: node scripts\/fix-accumulate-encoding\.mjs/); r.repair(); } finally { r.done(); }
  });
  it('gone, or in a form that nobody knows: said too', () => {
    for (const change of [() => null, (s: string) => s.replace('intMarshalBinary(Math.floor', 'otherMarshal(Math.floor')]) { const r = as(change); try { expect(r.said).toContain('NOT REPAIRED'); } finally { r.done(); } }
  });
  it('the near miss: the one these tests run on is repaired', () => { expect(notRepaired()).toBeNull(); });
});
