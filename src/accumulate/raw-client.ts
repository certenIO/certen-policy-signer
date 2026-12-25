/**
 * RawAccumulateClient — Accumulate v3 via raw JSON-RPC (axios), bypassing the SDK's
 * typed client (whose internal circular deps are fragile under bundlers). Version-independent.
 * Signing still uses accumulate.js encoding (see signing.ts); only transport is raw here.
 */
import { classifyTxStatus, txReadState } from './tx-status.js';
import axios, { AxiosInstance } from 'axios';
import { createHash } from 'node:crypto';
import { AccumulateClient, AuthorityVote, AuthorityVotes, ChainSignature, PendingTxResult, SignatureRequestEntry, SignerInfo, SubmitResult, TxSignatures } from './client.js';
import { Logger } from '../logger.js';
import { extractTxHeader } from './header.js';
import type { HeaderOrder } from '../binding/leg-order.js';
import { toHopOrder } from './signing.js';
import { core as sdkCore, encode as sdkEncode, sha256 as sdkSha256 } from './sdk.js';

/**
 * Every signature message in a v3 transaction record, however deeply the node nests them.
 *
 * The shape is `signatures.records[].signatures.records[].message.signature`, and each level is a
 * paginated record set that may or may not be expanded — so this walks rather than indexes. A reader
 * that assumed one fixed depth would return nothing the first time the node nested differently, and
 * "no signatures" is precisely the answer that must never be produced by accident.
 */
function collectSignatureMessages(node: unknown, out: Record<string, unknown>[], depth = 0): void {
  if (!node || typeof node !== 'object' || depth > 8) return;

  // An array may BE the node, not only a value under a known key — `signatures` is sometimes the list
  // itself rather than `{ records: [...] }`. Walking only the named keys missed that entirely and
  // returned no signatures at all, which is the one wrong answer this function must never give.
  if (Array.isArray(node)) {
    for (const c of node) collectSignatureMessages(c, out, depth + 1);
    return;
  }

  const n = node as Record<string, unknown>;

  const message = n['message'] as Record<string, unknown> | undefined;
  if (message && typeof message === 'object' && message['signature']) out.push(message);

  for (const key of ['records', 'signatures', 'value', 'message']) {
    const child = n[key];
    if (Array.isArray(child)) for (const c of child) collectSignatureMessages(c, out, depth + 1);
    else if (child && typeof child === 'object') collectSignatureMessages(child, out, depth + 1);
  }
}

/**
 * Like `collectSignatureMessages`, but keeps each message's record-level `historical` flag — the node's
 * statement that the signature no longer counts.
 */
function collectSignatureRecords(node: unknown, out: Array<{ message: Record<string, unknown>; historical: boolean }>, depth = 0): void {
  if (!node || typeof node !== 'object' || depth > 8) return;
  if (Array.isArray(node)) {
    for (const c of node) collectSignatureRecords(c, out, depth + 1);
    return;
  }
  const n = node as Record<string, unknown>;
  const message = n['message'] as Record<string, unknown> | undefined;
  if (message && typeof message === 'object' && message['signature']) out.push({ message, historical: n['historical'] === true });
  for (const key of ['records', 'signatures', 'value']) {
    const child = n[key];
    if (child && typeof child === 'object') collectSignatureRecords(child, out, depth + 1);
  }
}

/**
 * Unwrap a delegated signature to the key that actually signed, recording the authorities on the way.
 *
 * A delegated signature nests — `{ type: 'delegated', delegator, signature: { … } }`, possibly several
 * deep. The public key is at the bottom; the delegators are the path taken to reach it. Both matter:
 * the key hash is what a page entry holds, and the delegators are what ties a signature to a seat the
 * roster recorded.
 *
 * The list comes back OUTERMOST FIRST, the order it is met walking in. That is the reverse of the
 * network's hop order; `toHopOrder` converts, and anything that signs must use the converted form.
 */
export function unwrapDelegation(sig: Record<string, unknown>): { inner: Record<string, unknown>; delegators: string[] } {
  const delegators: string[] = [];
  let inner = sig;
  for (let i = 0; i < 8; i++) {
    const delegator = inner['delegator'];
    if (typeof delegator === 'string' && delegator) delegators.push(delegator);
    const nested = inner['signature'];
    if (nested && typeof nested === 'object') inner = nested as Record<string, unknown>;
    else break;
  }
  return { inner, delegators };
}

export class RawAccumulateClient implements AccumulateClient {
  private http: AxiosInstance;
  /**
   * `timeoutMs` bounds every call (default 15 s, unchanged). `opts.submitTimeoutMs` bounds `submit` alone
   * (`wallet.submit_timeout_ms`; default: the same 15 s). A submit that times out is reported as
   * `uncertain`, never as a refusal.
   */
  constructor(private readonly endpoint: string, private readonly logger: Logger, timeoutMs = 15_000, private readonly opts: { submitTimeoutMs?: number } = {}) {
    this.http = axios.create({ baseURL: endpoint, timeout: timeoutMs, headers: { 'content-type': 'application/json' } });
  }

  private async rpc<T = any>(method: string, params: unknown, timeoutMs?: number): Promise<T> {
    const res = await this.http.post('', { jsonrpc: '2.0', id: 1, method, params }, timeoutMs ? { timeout: timeoutMs } : undefined);
    if (res.data?.error) {
      const e = res.data.error;
      const err = new Error(typeof e === 'string' ? e : e.message ?? JSON.stringify(e));
      (err as any).rpc = e;
      throw err;
    }
    return res.data?.result as T;
  }

  async query<T = any>(scope: string, query?: unknown): Promise<T> {
    return this.rpc<T>('query', { scope, query: query ?? { queryType: 'default' } });
  }

  async getPendingTx(txHash: string, signerUrl: string): Promise<PendingTxResult> {
    const hash = txHash.replace(/^0x/, '');
    const signer = signerUrl.replace(/^acc:\/\//, '');
    try {
      const rec: any = await this.query(`acc://${hash}@${signer}`);
      // v3 message record: { recordType:'message'|'txID', message:{ transaction }, status?, sequence? }
      const message = rec?.message ?? rec?.value?.message ?? rec;
      const rawTransaction = message?.transaction ?? rec?.transaction;
      const body = rawTransaction?.body;
      if (!rawTransaction || !body) return { found: false };
      // VR C11: the record's status, classified by Accumulate's own status list (src/accumulate/tx-status.ts): the number decides, the name only
      // when no number is given. A final failure (rejected, insufficient balance, unauthorized, ...) will never take another vote: the resolver
      // retires the request on it (DAX-F100), the signature-chain listing drops it, and enrolment settlement stops waiting on it. A routing or
      // transport code is not final. A status not in the list is not final either, is never voted on, and is alarmed by name.
      const cls = classifyTxStatus(rec?.status, rec?.statusNo);
      const status: string = cls.name || (rec?.status ?? '').toString();
      const executed = cls.cls === 'final_success';
      const expired = cls.cls === 'final_expired';
      const failed = cls.cls === 'final_failure' || cls.cls === 'final_rejected';
      if (cls.cls === 'unknown') {
        this.logger.error({ tx: hash, alarm: 'transaction_status_unknown', status: rec?.status, statusNo: rec?.statusNo }, 'getPendingTx: the node reported a status not in the Accumulate status list; not voting on it');
      }
      const principal = rawTransaction?.header?.principal ?? '';
      return {
        found: true,
        rawTransaction,
        body: { type: String(body.type ?? 'unknown'), ...body },
        principal: String(principal),
        // The header as Accumulate recorded it — principal, additional authorities, on-chain deadline,
        // memo — for every body type, not only CERTEN intents (decision 0028). Task 2.5.
        header: extractTxHeader(rawTransaction, String(principal)),
        executed,
        expired,
        ...(failed ? { failed } : {}),
        ...(status ? { status } : {}),
        ...(cls.cls === 'unknown' ? { statusUnknown: `${String(rec?.status ?? '')}${cls.code !== null ? ` (${cls.code})` : ''}` } : {}),
      };
    } catch (e) {
      // "The chain has no such record" and "we could not reach the chain" are different answers, and the
      // caller turns the first one into a TERMINAL status. Returning `found: false` for a timeout or a
      // 502 therefore retired live transactions on one bad query — silently, since this was logged at
      // debug. Only a definitive answer from the node counts as gone; everything else is retryable.
      const msg = (e as Error).message ?? String(e);
      if (isDefinitiveNotFound(msg)) {
        this.logger.debug({ tx: hash, err: msg }, 'getPendingTx: the chain reports no such record');
        return { found: false };
      }
      this.logger.warn({ tx: hash, err: msg }, 'getPendingTx: could not query the node — will retry');
      return { found: false, unavailable: true };
    }
  }

  /**
   * What the chain says about a transaction and the signatures on it. T32.
   *
   * The console cannot ask this itself — invariant F-1 keeps chain work in the signer — and until now
   * nothing asked it at all. So the record could say *the organisation signed in her name*, because our
   * own signer made that signature and knew which key it used, and could not say *she signed*, because
   * her certificate signs on chain and nobody read it back. Somebody was eventually going to read the
   * absence of an alarm as proof that she had.
   *
   * `publicKeyHash` is `sha256(publicKey)`, which is what a key page entry holds — so a caller can
   * compare a signature against a page, or against a seat the roster recorded. It is computed here
   * rather than passed raw because the console is forbidden from computing it, and a key hash it cannot
   * derive is one it cannot be tempted to derive.
   */
  async getTxSignatures(txHash: string, principal: string): Promise<TxSignatures> {
    const hash = txHash.replace(/^0x/, '');
    const scope = `acc://${hash}@${principal.replace(/^acc:\/\//, '')}`;

    let rec: any;
    try {
      rec = await this.query(scope);
    } catch (e) {
      const msg = (e as Error).message ?? String(e);
      // "No such record" is an answer; anything else is a failure to ask. A caller must never read the
      // second as "nobody signed" — the same distinction `getPendingTx` draws, for the same reason.
      this.logger.debug({ tx: hash, err: msg }, 'getTxSignatures: could not read the transaction');
      return { status: '', delivered: false, signatures: [], unavailable: msg };
    }

    const status = String(rec?.status ?? '');
    const messages: Record<string, unknown>[] = [];
    collectSignatureMessages(rec?.signatures ?? rec, messages);

    const signatures: ChainSignature[] = [];
    for (const message of messages) {
      const raw = message['signature'];
      if (!raw || typeof raw !== 'object') continue;
      const { inner, delegators } = unwrapDelegation(raw as Record<string, unknown>);

      const publicKey = inner['publicKey'];
      // No public key means an authority or a system signature rather than somebody signing. Counting
      // one would inflate "how many people signed this", which is the number a reader trusts most.
      if (typeof publicKey !== 'string' || publicKey === '') continue;

      const signerUrl = inner['signer'];
      // Accept (0) marshals as absent; reject and abstain by name (or code, from an older encoding).
      const rawVote = inner['vote'];
      const vote = rawVote === 'reject' || rawVote === 1 ? 'reject' : rawVote === 'abstain' || rawVote === 2 ? 'abstain' : 'approve';
      signatures.push({
        vote,
        type: String(inner['type'] ?? 'unknown'),
        publicKeyHash: createHash('sha256').update(Buffer.from(publicKey, 'hex')).digest('hex'),
        delegators,
        hops: toHopOrder(delegators),
        ...(typeof signerUrl === 'string' && signerUrl ? { signer: signerUrl } : {}),
        ...(Number(inner['timestamp']) > 0 ? { timestamp: Number(inner['timestamp']) } : {}),
        ...(Number(inner['signerVersion']) > 0 ? { signerVersion: Number(inner['signerVersion']) } : {}),
      });
    }

    return { status, delivered: classifyTxStatus(rec?.status, rec?.statusNo).cls === 'final_success', signatures };
  }

  /**
   * The authority signatures recorded on a transaction at `account`'s partition. Wrapper runbook, change 2.
   *
   * Asked at `acc://<hash>@<account>` because that routes to the account's partition, and a partition
   * lists only the signers whose signatures it executed (`internal/api/v3/load.go:184`,
   * `internal/database/signatures.go:112-117`). Reading at the principal would miss every signer on
   * another BVN — a wrapper on a different partition from the org would simply never be seen.
   *
   * A vote that cannot be read is DROPPED, never defaulted (`readVote`): an unreadable vote treated as an
   * accept is the one wrong answer that would make us co-sign something a person refused.
   */
  async getAuthoritySignatures(txHash: string, account: string): Promise<AuthorityVotes> {
    const hash = txHash.replace(/^0x/, '');
    let rec: any;
    try {
      rec = await this.query(`acc://${hash}@${account.replace(/^acc:\/\//, '')}`);
    } catch (e) {
      const msg = (e as Error).message ?? String(e);
      this.logger.debug({ tx: hash, account, err: msg }, 'getAuthoritySignatures: could not read the transaction');
      return { delivered: false, votes: [], unavailable: msg };
    }
    const status = String(rec?.status ?? '');
    const records: Array<{ message: Record<string, unknown>; historical: boolean }> = [];
    collectSignatureRecords(rec?.signatures ?? [], records);
    const votes: AuthorityVote[] = [];
    const seen = new Set<string>();
    for (const { message, historical } of records) {
      const s = message['signature'] as Record<string, unknown> | undefined;
      if (!s || s['type'] !== 'authority') continue;
      const origin = s['origin'];
      const authority = s['authority'];
      if (typeof origin !== 'string' || !origin || typeof authority !== 'string' || !authority) continue;
      const delegators = Array.isArray(s['delegator']) ? (s['delegator'] as unknown[]) : [];
      if (!delegators.every((d) => typeof d === 'string' && d)) continue;   // a malformed path is no path
      // `suggest` and anything unrecognised read as undefined and are dropped: neither is an approval.
      const vote = readVote(s['vote']);
      if (!vote) continue;
      const v: AuthorityVote = { origin, authority, delegators: delegators as string[], vote, historical };
      const k = JSON.stringify(v);
      if (seen.has(k)) continue;
      seen.add(k);
      votes.push(v);
    }
    return { delivered: classifyTxStatus(rec?.status, rec?.statusNo).cls === 'final_success', votes };
  }

  async getSignerInfo(signerUrl: string): Promise<SignerInfo> {
    const rec: any = await this.query(signerUrl);
    const acct = rec?.account ?? rec?.value?.account ?? rec;
    const version = Number(acct?.version ?? 1);
    let lastUsedOn = 0;
    for (const k of acct?.keys ?? []) {
      const lu = Number(k?.lastUsedOn ?? 0);
      if (lu > lastUsedOn) lastUsedOn = lu;
    }
    return { version, lastUsedOn, creditBalance: Number(acct?.creditBalance ?? 0) };
  }

  async listPendingForSigner(signerUrl: string): Promise<string[]> {
    try {
      return (await this.listPendingForAccount(signerUrl)).map((p) => p.txHash);
    } catch (e) {
      this.logger.warn({ signer: signerUrl, err: (e as Error).message }, 'listPendingForSigner failed');
      return [];
    }
  }

  /**
   * The same `pending` query, keeping the principal. The txID is `acc://<hash>@<principal>`; this used to
   * be split and the principal thrown away, and in the wrapper model the principal is the only place the
   * transaction can be read. Throws when the list cannot be read (see the interface).
   */
  async listPendingForAccount(url: string): Promise<Array<{ txHash: string; principal: string }>> {
    const res: any = await this.query(url, { queryType: 'pending', range: { expand: true } });
    const records: any[] = res?.records ?? res?.value ?? [];
    return records
      .map((r: any) => splitTxId(String(r?.id ?? r?.value?.id ?? r?.txID ?? '')))
      .filter((p) => p.hash)
      .map((p) => ({ txHash: p.hash, principal: p.principal ? `acc://${p.principal}` : '' }));
  }

  /**
   * Discover txs where we are an additional (header) authority, by walking the book's signature chain.
   *
   * The chain is paged from the newest entry backwards. A single fixed window is not safe: if more than
   * one page of signature entries lands between two polls, an older *still-pending* intent falls outside
   * the window and would never be discovered — the wallet would just never vote on it. So we page back
   * until a whole page yields no new signature requests, bounded by `maxEntries` to keep a poll cycle
   * cheap. Hitting that bound is logged, never silent.
   */
  async listPendingViaSignatureChain(bookUrl: string, maxEntries = 500, pageSize = 50): Promise<string[]> {
    const txIds = new Set<string>();
    try {
      for (let offset = 0; offset < maxEntries; offset += pageSize) {
        const res: any = await this.query(bookUrl, {
          queryType: 'chain',
          name: 'signature',
          range: { start: offset, count: pageSize, fromEnd: true, expand: true },
        });
        const records: any[] = res?.records ?? [];
        const before = txIds.size;
        for (const id of extractSignatureRequestTxIds(records)) txIds.add(id);
        // End of chain, or a full page that told us nothing new: stop walking back.
        if (records.length < pageSize) break;
        if (txIds.size === before) break;
        if (offset + pageSize >= maxEntries) {
          this.logger.warn({ book: bookUrl, maxEntries },
            'signature-chain walk hit its bound; older pending txs may not be visible this cycle');
        }
      }
    } catch (e) {
      this.logger.warn({ book: bookUrl, err: (e as Error).message }, 'listPendingViaSignatureChain failed');
      return [];
    }
    // A signatureRequest can reference a tx that has since executed, expired or ended rejected/failed — confirm each is still pending.
    const out: string[] = [];
    for (const id of txIds) {
      const { hash, principal } = splitTxId(id);
      if (!hash) continue;
      const p = await this.getPendingTx(hash, principal || bookUrl).catch(() => ({ found: false } as PendingTxResult));
      // An unknown status stays listed so the resolver reads it again, alarms, and never votes (VR C11); a final one is dropped.
      const st = txReadState(p);
      if (st === 'pending' || st === 'status_unknown') out.push(hash);
    }
    return [...new Set(out)];
  }

  /**
   * DAX-F213: the book's signature-request history, forward from `since` (see the interface). Bounded per call (`maxEntries`); `next` says
   * where the caller resumes, so a long backlog is read over several cycles rather than skipped. Throws on any failure to read.
   */
  async listSignatureRequests(bookUrl: string, since?: number, maxEntries = 500, pageSize = 50): Promise<{ next: number; requests: SignatureRequestEntry[] }> {
    if (since === undefined) {
      const head: any = await this.query(bookUrl, { queryType: 'chain', name: 'signature', range: { count: 1, fromEnd: true } });
      const total = Number(head?.total ?? 0);
      if (!Number.isSafeInteger(total) || total < 0) throw new Error(`signature chain of ${bookUrl}: unreadable length ${String(head?.total)}`);
      return { next: total, requests: [] };
    }
    const requests: SignatureRequestEntry[] = [];
    let next = since;
    while (next - since < maxEntries) {
      const res: any = await this.query(bookUrl, { queryType: 'chain', name: 'signature', range: { start: next, count: pageSize, expand: true } });
      const records: any[] = res?.records ?? [];
      records.forEach((rec, i) => {
        const index = typeof rec?.index === 'number' ? rec.index : next + i;
        // The request's own TxID (messaging.SignatureRequest.TxID) names the transaction; the produced records are read only when it is absent.
        const own = (rec?.value ?? rec)?.message;
        const ids = own?.type === 'signatureRequest' && own?.txID ? [String(own.txID)] : extractSignatureRequestTxIds([rec]);
        for (const id of ids) {
          const { hash, principal } = splitTxId(id);
          if (/^[0-9a-f]{64}$/.test(hash) && !requests.some((r) => r.txHash === hash && r.index === index)) requests.push({ index, txHash: hash, principal: principal ? `acc://${principal}` : '' });
        }
      });
      const total = Number(res?.total);
      next += records.length;
      if (records.length < pageSize || (Number.isSafeInteger(total) && next >= total)) break;
    }
    return { next, requests };
  }

  async submit(envelope: unknown): Promise<SubmitResult> {
    try {
      const res: any = await this.rpc('submit', { envelope }, this.opts.submitTimeoutMs);
      const arr = Array.isArray(res) ? res : [res];
      for (const s of arr) {
        const ok = s?.success ?? s?.status?.delivered ?? true;
        const errMsg: string = String(s?.status?.error?.message ?? s?.message ?? s?.error?.message ?? '');
        if (s?.success === false || (errMsg && !/^\s*$/.test(errMsg))) {
          return { ok: false, code: classify(errMsg), error: errMsg || 'submit rejected' };
        }
        if (!ok && errMsg) return { ok: false, code: classify(errMsg), error: errMsg };
      }
      return { ok: true, result: res };
    } catch (e) {
      const msg = (e as Error).message ?? String(e);
      // A JSON-RPC error is the node ANSWERING (a refusal). Anything else -- a timeout, a reset connection,
      // an HTTP error from something in between -- is no answer at all: the outcome is unknown.
      const answered = Boolean((e as { rpc?: unknown }).rpc);
      return { ok: false, code: classify(msg), error: msg, ...(answered ? {} : { uncertain: true }) };
    }
  }
}

/**
 * Extract produced transaction IDs from `signatureRequest` records on a book's signature chain.
 * Faithful to certen-pending-service scanSignatureChains: keep `value.message.type==='signatureRequest'`,
 * read `value.produced.records[].value|id` (and fall back to `value.message.txID`). Pure — unit-tested
 * against the live Kermit record shape.
 */
export function extractSignatureRequestTxIds(records: any[]): string[] {
  const out = new Set<string>();
  for (const rec of records ?? []) {
    const value = rec?.value ?? rec;
    const message = value?.message ?? {};
    if (String(message?.type ?? '') !== 'signatureRequest') continue;
    const produced: any[] = value?.produced?.records ?? [];
    for (const p of produced) {
      const id = String(p?.value ?? p?.id ?? '');
      if (id) out.add(id);
    }
    if (message?.txID) out.add(String(message.txID));
  }
  return [...out];
}

/** One signature on a transaction, as the relay reports it. FACTS read off the record, nothing inferred. */
export interface RelaySignature {
  /** The key page (keyed signature) or originating page (authority signature). */
  signer: string;
  /** The book that page belongs to — the authority a header names. */
  book: string;
  type: string;
  vote: 'accept' | 'reject' | 'abstain';
  /** sha256(publicKey), which is what a key page entry holds. Absent for authority signatures. */
  keyHash?: string;
  delegators: string[];
  timestamp?: number | string;
  /** DAX-F177 (b): the signer version the signature names (keyed signatures). */
  signerVersion?: number;
  /** DAX-F177 (b): true exactly for the signature whose OUTERMOST metadata hash is the transaction's header.initiator (the initiating signature). */
  initiator?: true;
}

/**
 * DAX-F177 (b): SHA-256 of the encoded signature METADATA, the hash Accumulate records as `header.initiator` for the initiating signature: the signature as recorded
 * (a delegated wrapper and its delegators included) with the innermost signature bytes and transaction hash left out, encoded as the protocol encodes it.
 */
export function signatureMetadataHash(sig: Record<string, unknown>): string {
  const md: any = JSON.parse(JSON.stringify(sig));
  let s = md;
  for (let i = 0; i < 8 && s?.type === 'delegated'; i++) s = s.signature;
  if (s && typeof s === 'object') { delete s.signature; delete s.transactionHash; }
  return Buffer.from(sdkSha256(sdkEncode(sdkCore.Signature.fromObject(md)))).toString('hex');
}

/** DAX-F177 (b): one signature as the relay serves it: the members it always served, plus `signerVersion` and `initiator` when they are known. */
export function relaySignatureView(s: RelaySignature): { signer: string; book: string; vote: string; keyHash?: string; delegators: string[]; signerVersion?: number; initiator?: true } {
  return {
    signer: s.signer, book: s.book, vote: s.vote, ...(s.keyHash ? { keyHash: s.keyHash } : {}), delegators: s.delegators,
    ...(s.signerVersion !== undefined ? { signerVersion: s.signerVersion } : {}), ...(s.initiator ? { initiator: true as const } : {}),
  };
}

export interface RelayTxRecord {
  txid: string;
  hash: string;
  status: string;
  statusNo: number | null;
  principal: string;
  header: {
    principal: string; authorities: string[]; expireAtTime?: string | number; memo?: string; /** DAX-F177 (b): the initiating signature's metadata hash, hex */ initiator?: string;
    /** VR C06-A8: the header metadata as recorded (lowercase hex) and the order it declares, in words */ metadata?: string; order?: HeaderOrder;
  };
  body: unknown;
  signatures: RelaySignature[];
}

/** The book a page URL belongs to: `acc://org.acme/book/1` → `acc://org.acme/book`. */
function bookOfPage(page: string): string {
  const i = page.lastIndexOf('/');
  return i > 'acc://'.length ? page.slice(0, i) : page;
}

/**
 * v3 JSON omits the vote when it is the zero value (accept). Anything present and unrecognised is NOT
 * mapped to accept — an unreadable vote reported as an approval is the one wrong answer that matters —
 * so the signature is dropped by the caller instead.
 */
function readVote(v: unknown): RelaySignature['vote'] | undefined {
  if (v === undefined || v === null || v === 'accept' || v === 0) return 'accept';
  if (v === 'reject' || v === 1) return 'reject';
  if (v === 'abstain' || v === 2) return 'abstain';
  return undefined;
}

/**
 * Normalize a v3 transaction message record for the read-only relay (runbook Phase 5.3, decision P2).
 *
 * Uses the same signature walk and delegation unwrap as `getTxSignatures`, so the two can never disagree
 * about which signatures a record holds. Keyed signatures carry a key hash; authority signatures (the
 * network's record that a book's page reached its threshold) carry the originating page and authority
 * book and no key hash. Signatures that name no signer (system/partition signatures) are omitted.
 * The header is passed through as recorded — `expireAtTime` is not reinterpreted here.
 */
export function normalizeTxRecord(rec: any): RelayTxRecord {
  const message = rec?.message ?? rec?.value?.message ?? {};
  const tx = message?.transaction ?? rec?.transaction ?? {};
  const h = tx?.header && typeof tx.header === 'object' ? tx.header : {};
  const principal = typeof h.principal === 'string' ? h.principal : '';
  const txid = String(rec?.id ?? message?.id ?? '');
  const hash = (/^(?:acc:\/\/)?([0-9a-fA-F]{64})@/.exec(txid)?.[1] ?? '').toLowerCase();

  const header: RelayTxRecord['header'] = {
    principal,
    authorities: Array.isArray(h.authorities) ? h.authorities.filter((a: unknown): a is string => typeof a === 'string' && a !== '') : [],
  };
  const atTime = h.expire && typeof h.expire === 'object' ? h.expire.atTime : undefined;
  if (typeof atTime === 'string' || typeof atTime === 'number') header.expireAtTime = atTime;
  if (typeof h.memo === 'string' && h.memo !== '') header.memo = h.memo;
  if (typeof h.initiator === 'string' && /^[0-9a-fA-F]{64}$/.test(h.initiator)) header.initiator = h.initiator.toLowerCase();
  // VR C06-A8: read exactly as extractTxHeader reads them, so the relay and the signer show one order
  const shown = extractTxHeader(tx, principal).header;
  if (shown.metadata) header.metadata = shown.metadata;
  if (shown.order) header.order = shown.order;

  const messages: Record<string, unknown>[] = [];
  collectSignatureMessages(rec?.signatures ?? [], messages);

  const seen = new Set<string>();
  const signatures: RelaySignature[] = [];
  for (const m of messages) {
    const raw = m['signature'];
    if (!raw || typeof raw !== 'object') continue;
    const { inner, delegators } = unwrapDelegation(raw as Record<string, unknown>);
    const type = String(inner['type'] ?? 'unknown');
    const vote = readVote(inner['vote']);
    if (!vote) continue;

    let entry: RelaySignature | undefined;
    const publicKey = inner['publicKey'];
    if (typeof publicKey === 'string' && publicKey !== '' && typeof inner['signer'] === 'string' && inner['signer']) {
      const signer = inner['signer'] as string;
      entry = {
        signer, book: bookOfPage(signer), type, vote,
        keyHash: createHash('sha256').update(Buffer.from(publicKey, 'hex')).digest('hex'),
        delegators,
      };
    } else if (typeof inner['origin'] === 'string' && inner['origin'] && typeof inner['authority'] === 'string' && inner['authority']) {
      // Authority signature: `delegator` is a list of the delegation path here, not a nested wrapper.
      const path = Array.isArray(inner['delegator']) ? (inner['delegator'] as unknown[]).filter((d): d is string => typeof d === 'string') : [];
      entry = { signer: inner['origin'] as string, book: inner['authority'] as string, type, vote, delegators: [...delegators, ...path] };
    }
    if (!entry) continue;
    const ts = inner['timestamp'];
    if (typeof ts === 'number' || (typeof ts === 'string' && ts !== '')) entry.timestamp = ts;
    // DAX-F177 (b): the signer version a keyed signature names, and whether it is THE initiating signature (its outermost metadata hash is header.initiator)
    if (entry.keyHash && Number.isSafeInteger(Number(inner['signerVersion']))) entry.signerVersion = Number(inner['signerVersion']);
    if (entry.keyHash && header.initiator) {
      let mdHash: string | null = null;
      try { mdHash = signatureMetadataHash(raw as Record<string, unknown>); } catch { mdHash = null; }
      if (mdHash === header.initiator) entry.initiator = true;
    }

    // The same signature can appear under the signer's set and the principal's set; report it once.
    // A book that votes the same way again after another vote is a second signature (its cause is another one): the entry then stands where the later one is,
    // so a reader who takes the last vote of a book takes the right one.
    const key = JSON.stringify(entry);
    const one = `${String(inner['cause'] ?? '')} ${key}`;
    if (seen.has(one)) continue;
    seen.add(one);
    const earlier = signatures.findIndex((x) => JSON.stringify(x) === key);
    if (earlier >= 0) signatures.splice(earlier, 1);
    signatures.push(entry);
  }

  const statusNo = Number(rec?.statusNo);
  return {
    txid, hash, status: String(rec?.status ?? ''), statusNo: Number.isFinite(statusNo) && rec?.statusNo !== undefined ? statusNo : null,
    principal, header, body: tx?.body ?? null, signatures,
  };
}

/** Split an Accumulate txID `acc://<hash>@<principal>` into its hash and principal parts. */
export function splitTxId(txId: string): { hash: string; principal: string } {
  const clean = String(txId ?? '').replace(/^acc:\/\//, '');
  const [hash, principal] = clean.split('@');
  return { hash: (hash ?? '').toLowerCase(), principal: principal ?? '' };
}

/**
 * Does this query error mean "the chain has no such record", as opposed to "we could not ask"?
 *
 * Deliberately a whitelist: anything unrecognised — a timeout, ECONNREFUSED, a 502 from a load balancer,
 * an HTML error page — is treated as UNKNOWN and retried, because the cost of being wrong in that
 * direction is one more query, while the other direction abandons a transaction permanently.
 */
export function isDefinitiveNotFound(msg: string): boolean {
  return /not\s*found|does not exist|no such|unknown (record|transaction|url)/i.test(msg);
}

function classify(msg: string): SubmitResult['code'] {
  if (/signer version|bad.*version/i.test(msg)) return 'badSignerVersion';
  if (/credit/i.test(msg)) return 'insufficientCredits';
  if (/already|duplicate/i.test(msg)) return 'alreadySigned';
  if (/expired/i.test(msg)) return 'expired';
  return 'error';
}
