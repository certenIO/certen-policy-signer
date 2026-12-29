/**
 * T-429: a Grant issued by officers who reach the grantor's page through their own key book. The shared cases (a byte copy of transaction-controls
 * packages/core/fixtures/grant-delegation.v1.json, pinned here) run on this repository's copy of the core, and such a Grant is read like any other.
 */
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { verifyGrantEnvelope } from '../src/core/envelope.js';
import { readGrantLineage, type AccumulateReader } from '../src/core/reader.js';

const bytes = readFileSync(fileURLToPath(new URL('./fixtures/grant-delegation.v1.json', import.meta.url)));
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const file = JSON.parse(bytes.toString('utf8')) as any;
const grant = file.cases[0].input.grant;

/** the online facts of the grantor's Grant account; every read of a key page is recorded */
function chain(elements: string[]): { reader: AccumulateReader; pagesAsked: string[] } {
  const pagesAsked: string[] = [];
  const reader: AccumulateReader = {
    dataEntries: async () => [{ txId: 'acc://t1@x', time: 1_800_000_000, elements: elements.map((e) => new Uint8Array(Buffer.from(e, 'hex'))) }],
    authorities: async (a) => (a === grant.subject.adi ? [`${a}/book`, grant.grantor.keyBook] : [grant.grantor.keyBook]),
    accountHistory: async () => ({ types: ['createDataAccount', 'writeData'], incomplete: false }),
    keyBookPages: async (b) => { pagesAsked.push(b); return null; },
  };
  return { reader, pagesAsked };
}
const read = (reader: AccumulateReader) => readGrantLineage(reader, { grantorAdi: grant.grantor.adi, grantorBook: grant.grantor.keyBook, grantId: grant.grantId, now: 1_800_000_100, subjectAdi: grant.subject.adi });

describe('a Grant envelope that shows delegation (T-429)', () => {
  it('is judged by the shared cases, the same bytes as in transaction-controls', () => {
    expect(createHash('sha256').update(bytes).digest('hex')).toBe('60cdd7ec6e4b1ca036ee72f650a75739c1dd0813c80e2de81d4d6e186d719000');
    expect(file.cases).toHaveLength(40);
    for (const c of file.cases) expect(verifyGrantEnvelope(c.input), `${c.id} ${c.title}`).toMatchObject(c.expect);
  });

  it('a page\'s response threshold counts, and a delegate is the same book in capitals: the shared cases of T-449, the same bytes too', () => {
    const pages = readFileSync(fileURLToPath(new URL('./fixtures/grant-pages.v1.json', import.meta.url)));
    expect(createHash('sha256').update(pages).digest('hex')).toBe('455c4db7988b7a0b9e94a4d21d32f4ec1a2636cc873986a0f0cfb877b57e511d');
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const { cases } = JSON.parse(pages.toString('utf8')) as any;
    expect(cases).toHaveLength(17);
    for (const c of cases) expect(verifyGrantEnvelope(c.input), `${c.id} ${c.title}`).toMatchObject(c.expect);
  });

  it('the Grant that two delegated officers issued is read, and no key page is asked for', async () => {
    const { reader, pagesAsked } = chain(file.entry.elements);
    expect(await read(reader)).toMatchObject({ ok: true, evidence: 'chain_enforced' });
    expect(pagesAsked).toEqual([]);
  });

  it('a member nobody knows still makes the account undecodable, never skipped', async () => {
    const envelope = JSON.parse(Buffer.from(file.entry.elements[1], 'hex').toString('utf8'));
    envelope.signatures[0].delegator = envelope.signatures[0].delegators[0];
    expect(await read(chain([file.entry.elements[0], Buffer.from(JSON.stringify(envelope), 'utf8').toString('hex')]).reader)).toMatchObject({ ok: false, reason: 'account_entry_undecodable' });
  });
});
