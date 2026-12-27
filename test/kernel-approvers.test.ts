/**
 * VR T-362: header field 7, `authorities`: further key books that must approve this one payment (light client STATEMENTS 20.4). It is read, held to its rules and
 * shown. The first transaction here is a real one of a local Accumulate network, as the node returned it.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { bodyHashRefusal } from '../src/binding/body-hash.js';
import { kernelDisplay } from '../src/binding/kernel-display.js';
import { headerFieldsBytes, kernelApprovers, readKernelIntent } from '../src/binding/kernel-entry.js';
import { decide, wire } from './support/decision-rig.js';
import { KERNEL_ACCOUNT, KERNEL_FIXTURES, NOW_S, kernelItems, writeOf } from './support/kernel-entry.js';

const REAL = JSON.parse(readFileSync(join(KERNEL_FIXTURES, 'further-approver.json'), 'utf8')) as { txHash: string; transaction: { header: Record<string, unknown>; body: Record<string, unknown> } };
const ITEMS = kernelItems([{ notAfter: NOW_S + 3600 }]);
const naming = (authorities: unknown, header: Record<string, unknown> = {}) => writeOf(ITEMS, KERNEL_ACCOUNT, { ...header, authorities });
const LABEL = 'Also has to be approved by';
const said = (tx: unknown) => kernelDisplay(tx)!.filter(([l]) => l.startsWith(LABEL));
const rule = (tx: unknown) => { const r = readKernelIntent(tx)!; return r.ok ? 'read' : r.rule; };
const long = (bytes: number) => 'acc://' + 'a'.repeat(bytes - 6);

describe('further approvers of a kernel payment', () => {
  it('a payment of a real network: read, bound by its hash, shown', () => {
    expect(bodyHashRefusal(REAL.txHash, REAL.transaction)).toBeUndefined();
    expect(kernelApprovers(REAL.transaction)).toEqual(['acc://zklc-other.acme/book']);
    expect(rule(REAL.transaction)).toBe('read');
    expect(said(REAL.transaction)).toEqual([[LABEL, 'acc://zklc-other.acme/book']]);
    const other = { ...REAL.transaction, header: { ...REAL.transaction.header, authorities: ['acc://zklc-third.acme/book'] } };
    expect(bodyHashRefusal(REAL.txHash, other)?.lastError).toBe('transaction_hash_mismatch');
    const { authorities: _a, ...without } = REAL.transaction.header;
    expect(bodyHashRefusal(REAL.txHash, { ...REAL.transaction, header: without })?.lastError).toBe('transaction_hash_mismatch');
  });
  it('none is named: nothing is said', () => {
    for (const none of [undefined, null, []]) { expect(rule(naming(none))).toBe('read'); expect(kernelApprovers(naming(none))).toEqual([]); expect(said(naming(none))).toEqual([]); }
  });
  it('1 to 16 entries, acc:// in any case, 6 to 1024 bytes, each on a line of its own', () => {
    const sixteen = Array.from({ length: 16 }, (_, i) => `acc://book${i}.acme/book`);
    expect(said(naming(sixteen))).toEqual(sixteen.map((a, i) => [`${LABEL} (${i + 1} of 16)`, a]));
    for (const ok of [['acc://'], ['ACC://Fic-Other.acme/book'], [long(1024)], ['acc://a.acme/book', 'acc://a.acme/book']]) expect(rule(naming(ok)), JSON.stringify(ok).slice(0, 60)).toBe('read');
  });
  it.each<[string, unknown]>([
    ['17 entries', Array.from({ length: 17 }, (_, i) => `acc://b${i}.acme/book`)], ['no acc://', ['fic-other.acme/book']], ['5 bytes', ['acc:/']], ['1025 bytes', [long(1025)]],
    ['1025 bytes in fewer characters', ['acc://' + String.fromCodePoint(0xe9).repeat(510)]], ['an empty entry', ['']], ['an empty entry behind a good one', ['acc://a.acme/book', '']], ['no text', [7]], ['null', [null]], ['no list', 'acc://a.acme/book'],
  ])('%s: refused by name', (_n, authorities) => { expect(rule(naming(authorities))).toBe('approvers'); });
  it('a header of exactly 64 bytes never runs, whichever fields make it so', () => {
    const at64 = (header: Record<string, unknown>) => {
      const memo = 'm'.repeat(64 - headerFieldsBytes({ principal: KERNEL_ACCOUNT, ...header, memo: 'x' }) + 1);
      return writeOf(ITEMS, KERNEL_ACCOUNT, { ...header, memo });
    };
    for (const h of [{}, { authorities: ['acc://a.acme/book'] }]) {
      expect(rule(at64(h))).toBe('header_64_bytes');
      expect(rule({ ...at64(h), header: { ...at64(h).header, memo: `${at64(h).header['memo'] as string}m` } })).toBe('read');
    }
  });
  it('what nobody can see in a name is shown as its code', () => {
    expect(said(naming([`acc://a.acme/${String.fromCodePoint(0x202e)}koob`]))).toEqual([[LABEL, 'acc://a.acme/[U+202E]koob']]);
  });
  it('the policy engine is asked, with the names in the header and in the display', async () => {
    const { request } = await decide(naming(['acc://fic-other.acme/book']), { decision: 'pending', nowS: NOW_S });
    const r = wire(request);
    expect(r.header?.authorities).toEqual(['acc://fic-other.acme/book']);
    expect(r.transaction?.header['authorities']).toEqual(['acc://fic-other.acme/book']);
    expect(r.display).toContainEqual([LABEL, 'acc://fic-other.acme/book']);
  });
});
