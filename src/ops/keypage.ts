/**
 * Governance operations on the org's OWN key page — typed, never blind.
 *
 * This exists to kill a capability we used to expose: an endpoint that signed an arbitrary caller-supplied
 * 32-byte hash with the org's key. That is blind signing. However well it is credentialed, the wallet has no
 * idea what it just authorised — the "hash" could be any transaction at all, including a token transfer out
 * of the org's accounts. A signer must never sign bytes it did not construct.
 *
 * So the caller states its INTENT (rotate this key; add that key; set the threshold) and the wallet:
 *   1. builds the transaction itself, from that intent,
 *   2. forces the principal to be its OWN key page (never a caller-supplied URL),
 *   3. signs what it built, and
 *   4. confirms the result by reading the key page back.
 *
 * The worst a compromised governance credential can now do is reorganise the org's own key page — which is
 * bad, and is why the credential is separate and audited — but it can no longer make the org's key sign
 * anything else in the universe.
 */
import { RawAccumulateClient } from '../accumulate/raw-client.js';
import { EdSigner } from '../signer/signer.js';
import { Logger } from '../logger.js';
import { hexToBytes } from '../accumulate/signing.js';
import { confirmPage, readPage, rotateKey, signAndSubmit, PageState, RotateMode, SubmitOutcomeUnknownError } from './rotate.js';
import { createHash } from 'node:crypto';
import { KeyPageGuardError, KeyPageRefusal, operationsFromKeyPageOps, simPageFrom, validateKeyPageChange } from './keypage-guard.js';

export type KeyPageOp =
  | { op: 'rotate-key'; newKeyHash: string; mode?: RotateMode }
  | { op: 'add-key'; keyHash: string }
  | { op: 'remove-key'; keyHash: string }
  | { op: 'set-threshold'; threshold: number }
  // DAX-F178: the page's REJECT threshold (Accumulate setRejectThreshold). Unset, a page rejects at its accept threshold; a page whose accept threshold counts a
  // machine initiation key that never refuses (the large payer: machine + two officers) states it, so the officers alone can still refuse.
  | { op: 'set-reject-threshold'; threshold: number }
  // A SEAT on this page, held by somebody else's key book. Runbook F Phase F3: a roster names an
  // employee's own book as a delegate, so revoking authority removes one entry and retires no
  // identity, and the two things that change at different rates -- who holds a role, and what the
  // role may do -- stop sharing an object.
  | { op: 'add-delegate'; delegate: string }
  | { op: 'remove-delegate'; delegate: string };

export interface KeyPageDeps {
  accumulate: RawAccumulateClient;
  signer: EdSigner;
  logger: Logger;
  /** OUR key page. The principal is always this — it is not accepted from the caller. */
  page: string;
  /** After a submit that got no answer, how long to read the chain for our own signature (default 30 s). */
  submitOutcomeTimeoutMs?: number;
}

export interface KeyPageResult {
  ok: boolean;
  op: string;
  submitted: string[];
  before: PageState;
  after: PageState;
  /**
   * Submitted, and the network is holding it until somebody else signs.
   *
   * `add-delegate` produces this, and so does any operation on a page whose threshold is above one (the
   * page holds the transaction until further signatures arrive, e.g. an officer's via officer intake).
   * For `add-delegate` it is the normal outcome rather than a degraded one:
   * `update_key_page.go` `TransactionIsReady` requires that all new delegates sign the transaction
   * that adds them, so the seat does not exist until the employee's own key has agreed to hold it.
   * That is invariant F-5, enforced by the protocol.
   *
   * `ok: true` with `awaitingConsent: true` means the proposal was made. It does NOT mean anybody
   * holds a seat, and a caller that renders the two the same way has quietly reported an enrolment
   * that has not happened.
   */
  awaitingConsent?: boolean;
  error?: string;
  /** G-65: set when the key-page guard refused the change (nothing was submitted). */
  refusal?: KeyPageRefusal;
}

const HEX32 = /^[0-9a-f]{64}$/;

/**
 * A delegate must be a key BOOK.
 *
 * `verifyIsNotPage` in update_key_page.go refuses a page, so this is caught locally rather than by
 * spending a transaction to be told. A page URL is a book URL with a trailing index -- that is the
 * only difference between `acc://bank.acme/alice/book` and `acc://bank.acme/alice/book/1`, and one of
 * them is a seat while the other is an error.
 */
function delegateBook(u: string): string {
  const v = String(u ?? '').trim();
  if (!/^acc:\/\/[^/]+\/.+/i.test(v)) {
    throw new Error(`delegate must be an acc:// key book URL, got ${JSON.stringify(u)}`);
  }
  if (/\/\d+$/.test(v)) {
    throw new Error(`delegate ${v} is a key page — a delegate must be a key book, not a page (drop the trailing index)`);
  }
  return v;
}

/** acc:// URLs are not case-sensitive, and a seat spelled differently is not a second seat. */
const sameUrl = (a: string, b: string): boolean => a.toLowerCase().replace(/\/+$/, '') === b.toLowerCase().replace(/\/+$/, '');

/** Validate + execute one governance operation against our own key page. */
export async function applyKeyPageOp(d: KeyPageDeps, req: KeyPageOp, timeoutMs = 90_000): Promise<KeyPageResult> {
  const { accumulate, signer, logger, page } = d;
  // Read at decision time. An unreadable page is a refusal with its own reason (G-65, fail closed): the
  // guard below can only vouch for a change measured against what the page says NOW.
  let before: PageState;
  try {
    before = await readPage(accumulate, page);
  } catch (e) {
    throw new KeyPageGuardError({ reason: 'page_unreadable', page, message: `${page} could not be read (${(e as Error).message}); refusing rather than assuming its state` });
  }

  // G-65: refuse any change that would leave the page unsatisfiable. Runs after each operation's own
  // checks (which keep their specific messages) and before anything is signed.
  const enforce = async (op: KeyPageOp) => {
    const ours = op.op === 'rotate-key' ? createHash('sha256').update(await signer.publicKey()).digest('hex') : undefined;
    const v = validateKeyPageChange(simPageFrom(before), operationsFromKeyPageOps([op], ours));
    if (!v.ok) throw new KeyPageGuardError({ ...v.refusal, page });
  };

  const hash = (h: string, what: string) => {
    const v = String(h ?? '').toLowerCase().replace(/^0x/, '');
    if (!HEX32.test(v)) throw new Error(`${what} must be 64 hex chars (sha256 of an ed25519 public key)`);
    return v;
  };

  // Hashes the network ACCEPTED, kept even when confirmation later fails: a submitted transaction that is
  // still pending (awaiting another signature) must not vanish from the result.
  const submitted: string[] = [];
  const submit = async (body: unknown, label: string) => {
    let tx: string;
    try {
      tx = await signAndSubmit({ accumulate, signer, logger, ...(d.submitOutcomeTimeoutMs ? { submitOutcomeTimeoutMs: d.submitOutcomeTimeoutMs } : {}) }, page, body, label);
    } catch (e) {
      // A submit with no answer may still be on chain: keep its hash with what was submitted, so the
      // caller records it (and a co-signer can find it) instead of forgetting a live transaction.
      if (e instanceof SubmitOutcomeUnknownError && e.outcome === 'unknown') submitted.push(e.txHash);
      throw e;
    }
    submitted.push(tx);
    return tx;
  };
  // A page needing more than one signature holds our transaction until somebody else signs (Phase 7: an
  // officer, through officer intake). Waiting on the page would only time out, so say so instead.
  const awaiting = (op: string, tx: string): KeyPageResult => {
    logger.info({ page, op, tx, threshold: before.threshold }, 'governance transaction submitted; the page needs further signatures');
    return { ok: true, op, submitted: [tx], before, after: before, awaitingConsent: true };
  };

  try {
    switch (req.op) {
      case 'rotate-key': {
        await enforce({ op: 'rotate-key', newKeyHash: hash(req.newKeyHash, 'newKeyHash') });
        // Delegates to the rotation path, which confirms on-chain and refuses unsafe states.
        const r = await rotateKey({ accumulate, signer, logger }, {
          page, newKeyHash: hash(req.newKeyHash, 'newKeyHash'), mode: req.mode ?? 'updateKey', confirmTimeoutMs: timeoutMs,
        });
        return { ok: r.ok, op: req.op, submitted: r.submitted, before: r.before, after: r.after, error: r.error };
      }

      case 'add-key': {
        const kh = hash(req.keyHash, 'keyHash');
        if (before.keyHashes.includes(kh)) throw new Error(`key ${kh} is already on ${page}`);
        await enforce({ op: 'add-key', keyHash: kh });
        const tx = await submit({
          type: 'updateKeyPage', operation: [{ type: 'add', entry: { keyHash: hexToBytes(kh) } }],
        }, 'updateKeyPage/add');
        if (before.threshold > 1) return awaiting(req.op, tx);
        const after = await confirmPage(accumulate, page, { present: [kh], minVersion: before.version + 1 }, logger, timeoutMs);
        return { ok: true, op: req.op, submitted: [tx], before, after };
      }

      case 'remove-key': {
        const kh = hash(req.keyHash, 'keyHash');
        if (!before.keyHashes.includes(kh)) throw new Error(`key ${kh} is not on ${page}`);
        // Refuse to strip the page of its last key: that would make the org permanently unable to sign.
        if (before.keyHashes.length <= 1) throw new Error('refusing to remove the only key on the page — the org would lose its authority irrecoverably');
        await enforce({ op: 'remove-key', keyHash: kh });
        const tx = await submit({
          type: 'updateKeyPage', operation: [{ type: 'remove', entry: { keyHash: hexToBytes(kh) } }],
        }, 'updateKeyPage/remove');
        if (before.threshold > 1) return awaiting(req.op, tx);
        const after = await confirmPage(accumulate, page, { absent: [kh], minVersion: before.version + 1 }, logger, timeoutMs);
        return { ok: true, op: req.op, submitted: [tx], before, after };
      }

      case 'set-threshold': {
        const t = Number(req.threshold);
        if (!Number.isInteger(t) || t < 1) throw new Error('threshold must be a positive integer');
        if (t > before.keyHashes.length) throw new Error(`threshold ${t} exceeds the ${before.keyHashes.length} key(s) on the page — it could never be met`);
        await enforce({ op: 'set-threshold', threshold: t });
        const tx = await submit({
          type: 'updateKeyPage', operation: [{ type: 'setThreshold', threshold: t }],
        }, 'updateKeyPage/setThreshold');
        if (before.threshold > 1) return awaiting(req.op, tx);
        const after = await confirmPage(accumulate, page, { minVersion: before.version + 1 }, logger, timeoutMs);
        return { ok: true, op: req.op, submitted: [tx], before, after };
      }

      case 'set-reject-threshold': {
        const t = Number(req.threshold);
        if (!Number.isInteger(t) || t < 1) throw new Error('reject threshold must be a positive integer');
        if (t > before.entries.length) throw new Error(`reject threshold ${t} exceeds the ${before.entries.length} entr(ies) on the page — it could never be met`);
        await enforce({ op: 'set-reject-threshold', threshold: t });
        const tx = await submit({
          type: 'updateKeyPage', operation: [{ type: 'setRejectThreshold', threshold: t }],
        }, 'updateKeyPage/setRejectThreshold');
        if (before.threshold > 1) return awaiting(req.op, tx);
        const after = await confirmPage(accumulate, page, { minVersion: before.version + 1 }, logger, timeoutMs);
        return { ok: true, op: req.op, submitted: [tx], before, after };
      }

      case 'add-delegate': {
        const book = delegateBook(req.delegate);
        if (before.entries.some((e) => e.delegate && sameUrl(e.delegate, book))) {
          throw new Error(`${book} already holds a seat on ${page}`);
        }
        await enforce({ op: 'add-delegate', delegate: book });
        const tx = await submit({
          type: 'updateKeyPage', operation: [{ type: 'add', entry: { delegate: book } }],
        }, 'updateKeyPage/add-delegate');

        // NOT confirmed, and deliberately not waited for. The protocol holds this transaction until the
        // new delegate signs it too, so polling the page would block for the full timeout and then
        // report a timeout -- a working control, described as a fault, with an obvious and wrong fix.
        // One read, so the answer is what the page says rather than what we assume.
        const after = await readPage(accumulate, page).catch(() => before);
        const seated = after.entries.some((e) => e.delegate && sameUrl(e.delegate, book));
        logger.info({ page, delegate: book, seated }, seated ? 'delegate seat added' : "delegate seat proposed — awaiting the delegate's own signature");
        return { ok: true, op: req.op, submitted: [tx], before, after, ...(seated ? {} : { awaitingConsent: true }) };
      }

      case 'remove-delegate': {
        const book = delegateBook(req.delegate);
        if (!before.entries.some((e) => e.delegate && sameUrl(e.delegate, book))) {
          throw new Error(`${book} is not on ${page}`);
        }
        // The same protection remove-key has: a page with no entries authorises nothing, forever.
        if (before.entries.length <= 1) throw new Error('refusing to remove the only entry on the page — the role would become permanently unexercisable');
        await enforce({ op: 'remove-delegate', delegate: book });
        const tx = await submit({
          type: 'updateKeyPage', operation: [{ type: 'remove', entry: { delegate: book } }],
        }, 'updateKeyPage/remove-delegate');
        if (before.threshold > 1) return awaiting(req.op, tx);
        // Removal confirms, unlike the proposal: nobody else is being asked for anything, so the page
        // moves on the next block and a caller may rely on the result.
        const after = await confirmPage(accumulate, page, { delegatesAbsent: [book], minVersion: before.version + 1 }, logger, timeoutMs);
        return { ok: true, op: req.op, submitted: [tx], before, after };
      }

      default:
        throw new Error(`unknown governance operation: ${JSON.stringify((req as { op?: unknown }).op)}`);
    }
  } catch (e) {
    const error = (e as Error).message;
    const refusal = e instanceof KeyPageGuardError ? e.refusal : undefined;
    logger.error({ op: (req as { op?: string }).op, err: error, page, ...(refusal ? { refusal: refusal.reason } : {}) }, 'governance operation FAILED');
    return {
      ok: false, op: String((req as { op?: string }).op), submitted, before, after: await readPage(accumulate, page).catch(() => before), error,
      ...(refusal ? { refusal } : {}),
    };
  }
}

/* ------------------------------------------------------------------------------------------------------------------------------- */
/* EWA SP-07 (P1): the ACCOUNT-authority change a party's own people sign through its governance (officer intake, never a key here) */
/* ------------------------------------------------------------------------------------------------------------------------------- */

/**
 * An `updateAccountAuth` operation on an account the signing book governs. Only removeAuthority is proposable: it is the change SP-07 exercises (a
 * customer removing the bank's mandatory authority from its own payment account, which Accumulate leaves pending until the removed authority itself
 * signs). Typed and never blind, as every operation here: the signer builds the body from this intent and nothing else.
 */
export type AccountAuthOp = { op: 'remove-authority'; authority: string };

/** One entry of an account's authority set as the chain records it (`account.authorities[]`). */
export interface AccountAuthority { url: string; disabled: boolean }

export type AccountAuthRefusalReason =
  | 'account_unreadable'
  | 'account_not_governed_by_signing_book'
  | 'authority_not_on_account'
  | 'removes_signing_authority'
  | 'removes_last_authority'
  | 'authority_not_a_book'
  | 'duplicate_authority';

export interface AccountAuthRefusal { reason: AccountAuthRefusalReason; message: string; account: string; authority?: string }

/** The authority set of any account (a data account, a token account, a key book), read now. Throws when it cannot be read. */
export async function readAuthorities(acc: Pick<RawAccumulateClient, 'query'>, url: string): Promise<AccountAuthority[]> {
  const rec: any = await acc.query(url);
  const a = rec?.account ?? rec?.data ?? rec;
  if (!a || typeof a !== 'object' || !Array.isArray(a.authorities)) throw new Error(`${url} records no authority set`);
  return (a.authorities as any[]).map((x) => ({ url: String(x?.url ?? ''), disabled: x?.disabled === true })).filter((x) => x.url !== '');
}

/** The `updateAccountAuth` body these operations build into: exactly the operations, in order (the same wire shape decode/facts.ts reads back). */
export function accountAuthBody(ops: readonly AccountAuthOp[]): { type: 'updateAccountAuth'; operations: Array<{ type: 'removeAuthority'; authority: string }> } {
  return { type: 'updateAccountAuth', operations: ops.map((o) => ({ type: 'removeAuthority' as const, authority: o.authority })) };
}

/**
 * Would the signing book's people be making a change the account admits, and one that keeps the account governable?
 *   - the signing book is an authority of the account (it is that party's OWN account: never another party's);
 *   - every removed authority is a key BOOK on the account now, named once;
 *   - the signing book never removes itself (the party would lose its own account), and the account keeps at least one authority.
 * It does NOT refuse removing another party's mandatory authority: that is exactly what SP-07 attempts, and the chain, not this signer, is what refuses it.
 */
export function checkAccountAuthChange(account: string, authorities: readonly AccountAuthority[], signingBook: string, ops: readonly AccountAuthOp[]):
  { ok: true } | { ok: false; refusal: AccountAuthRefusal } {
  const has = (u: string) => authorities.some((a) => sameUrl(a.url, u));
  const no = (reason: AccountAuthRefusalReason, message: string, authority?: string) => ({ ok: false as const, refusal: { reason, message, account, ...(authority ? { authority } : {}) } });
  if (!has(signingBook)) return no('account_not_governed_by_signing_book', `${signingBook} is not an authority of ${account}: a party changes the authority set of its own account only`);
  const seen: string[] = [];
  for (const o of ops) {
    if (!/^acc:\/\/[^/]+\/.+/i.test(o.authority) || /\/\d+\/?$/.test(o.authority)) return no('authority_not_a_book', `${o.authority} is not a key book URL`, o.authority);
    if (seen.some((s) => sameUrl(s, o.authority))) return no('duplicate_authority', `${o.authority} is named twice`, o.authority);
    seen.push(o.authority);
    if (!has(o.authority)) return no('authority_not_on_account', `${o.authority} is not an authority of ${account}`, o.authority);
    if (sameUrl(o.authority, signingBook)) return no('removes_signing_authority', `${signingBook} would remove itself from ${account}`, o.authority);
  }
  if (authorities.filter((a) => !seen.some((s) => sameUrl(s, a.url))).length < 1) return no('removes_last_authority', `${account} would be left with no authority`);
  return { ok: true };
}

/* ------------------------------------------------------------------------------------------------------------------------------- */
/* EWA SP-08 (O1): a CROSS-PARTY attempt, an addKey on another party's page signed by this party's officer                        */
/* ------------------------------------------------------------------------------------------------------------------------------- */

/** The prefix every FICTIONAL key label carries (a printable text, never a key encoding: no DER SEQUENCE byte, no point prefix 02/03/04). */
export const FICTIONAL_KEY_PREFIX = 'FICTIONAL ';
/** Byte lengths of every raw public key encoding a key page entry could hash (ed25519, secp256k1 / P-256 compressed and uncompressed and raw, BLS, ed448). */
const KEY_ENCODING_LENGTHS = new Set([32, 33, 48, 57, 64, 65, 96, 97]);

/**
 * Is `keyHash` the hash of a FICTIONAL label, so that NO key can ever sign with it? A key page entry is sha256(public key). The label is printable
 * text that starts with `FICTIONAL ` and has no public-key length, so it is no key encoding; the entry is its sha256, so a key that hashed to it would be a
 * sha256 collision. A cross-party addKey therefore installs nothing anybody holds even if a chain ever accepted it. Returns the reason, or undefined.
 */
export function fictionalKeyRefusal(keyHash: string, label: unknown): string | undefined {
  if (typeof label !== 'string' || !label.startsWith(FICTIONAL_KEY_PREFIX)) return `the key label must be a text starting "${FICTIONAL_KEY_PREFIX}"`;
  if (!/^[\x20-\x7e]{12,200}$/.test(label)) return 'the key label must be 12..200 printable ASCII characters';
  const bytes = Buffer.from(label, 'utf8');
  if (KEY_ENCODING_LENGTHS.has(bytes.length)) return `the key label is ${bytes.length} bytes, the length of a public key encoding`;
  if (createHash('sha256').update(bytes).digest('hex') !== String(keyHash).toLowerCase()) return 'the key hash is not the sha256 of the FICTIONAL label';
  return undefined;
}
