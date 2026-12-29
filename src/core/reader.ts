/**
 * The pluggable Accumulate reader and the ONLINE readers built on it (GRANT.md section 4a). The library never talks to a
 * network: the caller injects an AccumulateReader (the Kermit API v3 client in the lab, an in-memory fake in tests) and
 * these functions turn what it returns into the named verdicts of the core. A reader that fails, or returns nothing, is
 * never an allow: the verdict is one of the named refusals, all of which deny.
 *
 * WHAT A READER MUST PROVIDE (the interface the gateway, the signer and the Console copy):
 *   dataEntries(account)    the data entries of a data account in chain order, each with its chain time (`time`);
 *   authorities(account)    the authority key books of an account or ADI NOW (null when unreadable);
 *   accountHistory(account) the transaction types of the account's own main chain FROM ITS CREATION, in order, with an
 *                           `incomplete` signal when the chain could not be read back that far (null when unreadable);
 *   keyBookPages(book)      OPTIONAL and ADVISORY ONLY: the key pages of a book now, used for the head envelope advisory.
 * No online verdict reads a key page as of a past time and none requires a key page at all (GR-59).
 *
 * OFFLINE EVIDENCE ONLY, never to be called by an online reader or gateway path: verifyEnvelope, verifyGrantEnvelope,
 * verifyRegistrationEnvelope, verifyRegistrationAccepted, resolveSubjectSigned, resolveSubject (rows with envelope
 * verdicts), snapshotFor and verifyGrantEnvelopeViaReader (they read or need key pages). They decide the envelope
 * signatures against a snapshot that travels with an evidence pack (GR-60) and keep the sr-31..52 behaviour as documented
 * fixtures of the rejected two-role model.
 */
import { isAccUrl, isUnderAdi, validateGrant } from './grant-profile.js';
import { bookOfPage, decodeEntry, validateEnvelope, verifyGrantEnvelope, type ChainSnapshot, type EnvelopeSignature, type EnvelopeVerdict, type PageSnapshot } from './envelope.js';
import { SAFE_AFTER } from './account.js';
import { readLineageOnline, type LineageOnlineEntry, type LineageOnlineResult } from './lineage-online.js';
import { resolveSubjectOnline, type ResolveSubjectOnlineResult } from './registry-online.js';

/**
 * AGT-5 (finding AGT-F46/F50): a subject's OWN books are the authorities of its ADI that are books OF that ADI. An enrolled agent's ADI also carries its
 * principal's book as a required authority (AGENT-IDENTITY.md section 3, the overseer); that book is the principal's, so taking it as a subject book
 * refused every agent Grant (signed by that book) and every registry owned by it (account_authority_includes_subject). Null (unreadable) stays null.
 * T-449: names are compared as Accumulate compares them, without capitals: a book of the subject spelt with one was no subject book.
 */
export function ownBooks(authorities: string[] | null, subjectAdi: string): string[] | null {
  return authorities === null ? null : authorities.map((b) => b.toLowerCase()).filter((b) => isUnderAdi(b, subjectAdi));
}

/** `version`, `responseThreshold` and `entries` (each key, delegate book, or both in one entry) are what a delegated envelope is counted by (T-429); a reader that does not give them can answer nothing about delegates */
export interface KeyPageInfo { url: string; keyHashes: string[]; threshold: number; version?: number; responseThreshold?: number; entries?: { keyHash?: string; delegate?: string }[] }

/**
 * T-429: the books whose pages a snapshot must hold for these signatures: none when no signature is a delegate's (the snapshot is then the one of before). Only the
 * books on the paths are read: a delegate that nobody signs through is not asked for.
 */
export function booksOfDelegation(signatures: readonly Pick<EnvelopeSignature, 'page' | 'delegators'>[]): string[] {
  const books = new Set<string>();
  for (const s of signatures) if (s.delegators !== undefined) for (const url of [s.page, ...s.delegators]) { const b = bookOfPage(url); if (b !== null) books.add(b); }
  return [...books].sort();
}

/** one page of a snapshot. `whole`: with version, response threshold and entries, exactly as the reader gave them (absent stays absent, and a delegated count refuses it by name) */
export function pageSnapshot(book: string, p: KeyPageInfo, whole: boolean): PageSnapshot {
  return {
    book, keyHashes: [...p.keyHashes], threshold: p.threshold,
    ...(whole && p.version !== undefined ? { version: p.version } : {}),
    // T-449: a page that sets one asks for it whoever signs. 0 asks for nothing, and a snapshot for direct signers stays the one of before without it
    ...(p.responseThreshold !== undefined && (whole || p.responseThreshold !== 0) ? { responseThreshold: p.responseThreshold } : {}),
    ...(whole && p.entries !== undefined ? { entries: p.entries.map((e) => ({ ...(e.keyHash === undefined ? {} : { keyHash: e.keyHash }), ...(e.delegate === undefined ? {} : { delegate: e.delegate }) })) } : {}),
  };
}
/** a page past the first can stand emptied, its thresholds 0 (update_key_page.go RemoveKey): nobody signs on it, and a snapshot leaves it out */
const emptied = (p: KeyPageInfo): boolean => p.threshold === 0 && p.keyHashes.length === 0 && p.entries !== undefined && p.entries.length === 0;

export interface DataEntry {
  /** the Accumulate transaction id of the WriteData that carried the entry (a record, never an input to a hash) */
  txId: string;
  /** chain time of the entry, Unix seconds (the execution time); REQUIRED for the registry and acceptance accounts. On Accumulate v3 it is the time of the minor block
   *  that executed the entry (block-time.ts), and the entries are the account's main-chain WriteData transactions (main-chain-entry.ts), NOT the data-chain query,
   *  which dates two entries with identical bytes by the later one */
  time?: number;
  elements: Uint8Array[];
}
/** the account's own main chain from its creation: transaction types in order; `incomplete` when the creation was not reached OR the account has more records than the reader's configured bound
 *  (GRANT.md 4c item 7, PARTIAL: a longer account is account_history_incomplete, never truncated; readMainChain, readLineageChain and resolveSubjectChain take that bound as `maxRecords`) */
export interface AccountHistory { types: string[]; incomplete: boolean }

export interface AccumulateReader {
  dataEntries(account: string): Promise<DataEntry[] | null>;
  authorities(account: string): Promise<string[] | null>;
  accountHistory(account: string): Promise<AccountHistory | null>;
  /** OPTIONAL, ADVISORY ONLY (the head envelope check); never a gate */
  keyBookPages?(book: string): Promise<KeyPageInfo[] | null>;
}

export const GRANTS_ACCOUNT = 'certen-grants';
export const SUBJECTS_ACCOUNT = 'certen-subjects';
export const ACCEPTANCES_ACCOUNT = 'certen-acceptances';

async function guarded<T>(f: () => Promise<T | null | undefined>): Promise<T | null> {
  try {
    const v = await f();
    return v === undefined ? null : v;
  } catch {
    return null;
  }
}

interface AccountFactsRead {
  authorities: string[] | null;
  history: Array<{ type: string }> | null;
  incomplete: boolean;
  entries: DataEntry[] | null;
}
async function readAccount(reader: AccumulateReader, account: string): Promise<AccountFactsRead> {
  const authorities = await guarded(() => reader.authorities(account));
  const h = await guarded(() => reader.accountHistory(account));
  const entries = await guarded(() => reader.dataEntries(account));
  return { authorities, history: h === null ? null : h.types.map((type) => ({ type })), incomplete: h === null ? false : h.incomplete, entries };
}

/** the books the head's envelope of this Grant goes through; none when it carries no delegate (the online verdict reads none of them) */
function headDelegationBooks(entries: DataEntry[] | null, grantId: string): string[] {
  for (const e of [...(entries ?? [])].reverse()) {
    const d = decodeEntry({ account: 'grants', elements: e.elements });
    if (d.ok && d.account === 'grants' && d.grant.grantId === grantId) return booksOfDelegation(d.envelope.signatures);
  }
  return [];
}

export type ReadLineageResult =
  | Exclude<LineageOnlineResult, { ok: true }>
  | (Omit<Extract<LineageOnlineResult, { ok: true }>, 'entries'> & { entries: Array<LineageOnlineEntry & { txId: string }> });

/**
 * The ONLINE read of a Grant lineage (GR-22, GR-24, GR-44, GR-58 to GR-61): the authority facts of
 * `<grantor>/certen-grants`, canonical entries, the owner match and the prior-hash chain. It reads no key page unless
 * `advisory` is asked for AND the reader offers keyBookPages, and then only to fill the advisory `headEnvelopeCurrent`.
 * `grantorBook` is the key book that must own the account.
 */
export async function readGrantLineage(
  reader: AccumulateReader,
  a: { grantorAdi: string; grantorBook: string; grantId: string; now: number; subjectAdi?: string; safeAfter?: readonly string[]; advisory?: boolean },
): Promise<ReadLineageResult> {
  const account = a.grantorAdi + '/' + GRANTS_ACCOUNT;
  const facts = await readAccount(reader, account);
  const subjectBooks = a.subjectAdi === undefined ? [] : ownBooks(await guarded(() => reader.authorities(a.subjectAdi!)), a.subjectAdi);
  if (subjectBooks === null) return { ok: false, reason: 'account_authority_unreadable', detail: 'subject books' };
  let chain: ChainSnapshot | undefined;
  if (a.advisory === true && reader.keyBookPages !== undefined && facts.authorities !== null) {
    const pages = await guarded(() => reader.keyBookPages!(a.grantorBook));
    if (pages !== null) {
      chain = { pages: {}, dataAccountAuthorities: facts.authorities, keyHashConvention: 'accumulate' };
      const books = headDelegationBooks(facts.entries, a.grantId);
      for (const p of pages) if (books.length === 0 || !emptied(p)) chain.pages[p.url] = pageSnapshot(a.grantorBook, p, books.length > 0);
      // a book that cannot be read stays out, and the advisory says delegation_snapshot_missing: never "it has no such officer"
      for (const book of books.length === 0 ? [] : new Set([...books, ...subjectBooks])) {
        if (book === a.grantorBook) continue;
        for (const p of (await guarded(() => reader.keyBookPages!(book))) ?? []) if (!emptied(p)) chain.pages[p.url] = pageSnapshot(book, p, true);
      }
    }
  }
  const r = readLineageOnline({
    account: { ownerBook: a.grantorBook, authorities: facts.authorities, history: facts.history, incomplete: facts.incomplete, safeAfter: a.safeAfter ?? SAFE_AFTER },
    entries: facts.entries === null ? null : facts.entries.map((e) => ({ elements: e.elements, ...(e.time === undefined ? {} : { entryTime: e.time }) })),
    now: a.now,
    grantId: a.grantId,
    subjectBooks,
    ...(chain === undefined ? {} : { chain }),
  });
  if (!r.ok) return r;
  return { ...r, entries: r.entries.map((e) => ({ ...e, txId: facts.entries![e.index]!.txId })) };
}

/**
 * The ONLINE resolution of a Grant's subject (GR-54 to GR-57, GR-62). The registry read is ONLY
 * `<grant.grantor.adi>/certen-subjects`; the consent is `<subject>/certen-acceptances`. Reads no key page.
 */
export async function readSubjectRegistry(
  reader: AccumulateReader,
  a: { grant: unknown; asserted: { adi: string; assertedBy: string }; expectType: string; safeAfter?: readonly string[] },
): Promise<ResolveSubjectOnlineResult> {
  const g = validateGrant(a.grant);
  const grantorBook = g.ok ? g.grant.grantor.keyBook : '';
  const grantorAdi = g.ok ? g.grant.grantor.adi : '';
  const subject = a.asserted.adi;
  if (!g.ok || !isAccUrl(subject)) return resolveSubjectOnline({ grant: a.grant, asserted: a.asserted, expectType: a.expectType, registries: {}, subjectBooks: [] });
  const subjectBooks = ownBooks(await guarded(() => reader.authorities(subject)), subject);
  const registry = await readAccount(reader, grantorAdi + '/' + SUBJECTS_ACCOUNT);
  const acceptance = await readAccount(reader, subject + '/' + ACCEPTANCES_ACCOUNT);
  const toEntries = (e: DataEntry[] | null) => (e === null ? null : e.map((x) => ({ elements: x.elements, ...(x.time === undefined ? {} : { entryTime: x.time }) })));
  const acceptanceAbsent = acceptance.authorities === null && acceptance.history === null && acceptance.entries === null;
  return resolveSubjectOnline({
    grant: a.grant,
    asserted: a.asserted,
    expectType: a.expectType,
    registries: registry.entries === null ? { [grantorAdi]: null } : { [grantorAdi]: { account: { ownerBook: grantorBook, authorities: registry.authorities, history: registry.history, incomplete: registry.incomplete }, entries: toEntries(registry.entries) } },
    acceptances: acceptanceAbsent ? null : { account: { ownerBook: (acceptance.authorities ?? [])[0] ?? null, authorities: acceptance.authorities, history: acceptance.history, incomplete: acceptance.incomplete }, entries: toEntries(acceptance.entries) ?? [] },
    subjectBooks: subjectBooks ?? null,
    safeAfter: a.safeAfter ?? SAFE_AFTER,
  });
}

// ---- OFFLINE / ADVISORY helpers: they read key pages; an online path never calls them -------------------------------

type Snapshot = { ok: true; chain: ChainSnapshot; subjectBooks: string[] } | { ok: false; reason: 'authority_unreadable'; detail: string };

/** OFFLINE or ADVISORY: reads the key pages NOW for the pack check or the head advisory. Never an online gate. */
export async function snapshotFor(reader: AccumulateReader, a: { dataAccount: string; ownerBook: string; subjectAdi: string; /** T-429: the signatures (made, or still to be made) the snapshot is for; with a delegate among them the pages carry their entries and the books on the paths are read too */ signatures?: readonly Pick<EnvelopeSignature, 'page' | 'delegators'>[] }): Promise<Snapshot> {
  const delegation = booksOfDelegation(a.signatures ?? []);
  const whole = delegation.length > 0;
  const unreadable = (detail: string): Snapshot => ({ ok: false, reason: 'authority_unreadable', detail });
  if (reader.keyBookPages === undefined) return unreadable('reader offers no key pages');
  const auths = await guarded(() => reader.authorities(a.dataAccount));
  if (auths === null) return unreadable('authorities ' + a.dataAccount);
  const subj = ownBooks(await guarded(() => reader.authorities(a.subjectAdi)), a.subjectAdi);
  if (subj === null) return unreadable('authorities ' + a.subjectAdi);
  const pages: ChainSnapshot['pages'] = {};
  for (const book of new Set([a.ownerBook, ...subj, ...delegation])) {
    const b = await guarded(() => reader.keyBookPages!(book));
    if (b === null) return unreadable('keyBookPages ' + book);
    for (const p of b) {
      if (whole && emptied(p)) continue;
      if (whole && (p.entries === undefined || p.version === undefined || p.responseThreshold === undefined)) return unreadable('entries of ' + p.url);
      pages[p.url] = pageSnapshot(book, p, whole);
    }
  }
  // the pages come from a real Accumulate key page, so the key hashes are over the stored key bytes (GR-42)
  return { ok: true, chain: { pages, dataAccountAuthorities: [...auths], keyHashConvention: 'accumulate' }, subjectBooks: [...subj] };
}

/** OFFLINE or ADVISORY: verifies a Grant envelope against the key pages NOW. The online reader reports this only as `headEnvelopeCurrent`. */
export async function verifyGrantEnvelopeViaReader(reader: AccumulateReader, grant: unknown, envelope: unknown): Promise<EnvelopeVerdict> {
  const g = validateGrant(grant);
  if (!g.ok) return { ok: false, reason: 'grant_malformed', detail: g.reason };
  const ev = validateEnvelope(envelope);
  const snap = await snapshotFor(reader, { dataAccount: g.grant.grantor.adi + '/' + GRANTS_ACCOUNT, ownerBook: g.grant.grantor.keyBook, subjectAdi: g.grant.subject.adi, signatures: ev.ok ? ev.envelope.signatures : [] });
  if (!snap.ok) return snap;
  return verifyGrantEnvelope({ grant: g.grant, envelope, chain: snap.chain, subjectBooks: snap.subjectBooks });
}
