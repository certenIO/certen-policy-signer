/**
 * Key rotation for the Accumulate key page. See docs/OPERATIONS.md for when to use which mode.
 *
 * Rotation is signed by the key being replaced, so it works for BOTH key postures: a local seed or a
 * Vault-held key (we only ever need `EdSigner.sign`, never the private key itself).
 *
 * Three modes. They differ in a way that MATTERS FOR COMPROMISE, not just in convenience — the page
 * version is the network's key-state guard, and until the network turns on KourouPatch1 only the
 * UpdateKeyPage path advances it. From that patch on EVERY mode advances it: votes that a pending
 * transaction already has on the page are void and must be given again. Nothing here tells which of the
 * two rules the network has, so choose the mode as if it were the old one, and expect waiting votes to be lost:
 *
 *   'updateKey'       ONE transaction (`UpdateKey{newKeyHash}`), atomic. Replaces the key hash in place
 *                     and, before KourouPatch1, does NOT change the page version: signatures already
 *                     made at the current version remain valid. From the patch on the version advances and
 *                     they do not. Right for routine/scheduled rotation. WRONG for a compromised key.
 *
 *   'update'          ONE `UpdateKeyPage{[{update, oldEntry, newEntry}]}` transaction. Atomic, AND it
 *                     bumps the page version, which resets the page's nonces and invalidates signatures
 *                     made at the old version. THIS is the mode for a suspected key compromise.
 *
 *   'add-then-remove' TWO UpdateKeyPage transactions: add the new key, then remove the old one (version
 *                     bumps twice). The page briefly holds BOTH keys, which is what makes it
 *                     zero-downtime: bring the wallet up on the new key while the old one still works,
 *                     confirm it is signing, and only then remove the old key. Do NOT use this for a
 *                     compromised key — it leaves the attacker's key valid during the window.
 *
 * Every mode CONFIRMS on-chain: it polls the key page until its listed key hashes actually reflect the
 * change (and the page version has advanced). A submitted transaction is not a rotated key — Accumulate
 * executes asynchronously, and a rotation you did not confirm is a rotation you cannot rely on.
 */
import { createHash } from 'node:crypto';
import { RawAccumulateClient } from '../accumulate/raw-client.js';
import { EdSigner } from '../signer/signer.js';
import {
  buildPreimage, buildSigMetaHash, buildSignatureObject, buildSubmitEnvelope, bytesToHex, computeTimestamp, hexToBytes,
} from '../accumulate/signing.js';
import { Logger } from '../logger.js';
import { sizedTransaction } from '../accumulate/sized-transaction.js';
import { KeyPageGuardError, simPageFrom, validateKeyPageChange } from './keypage-guard.js';
import { awaitOwnSignature } from '../accumulate/submit-outcome.js';

export type RotateMode = 'updateKey' | 'update' | 'add-then-remove';

export interface RotateDeps {
  accumulate: RawAccumulateClient;
  signer: EdSigner;          // the CURRENT key (the one on the page today)
  logger: Logger;
  now?: () => number;
  /** After a submit that got no answer, how long to read the chain for our own signature (default 30 s). */
  submitOutcomeTimeoutMs?: number;
  submitOutcomePollMs?: number;
}

/**
 * A governance submit that got NO ANSWER and whose signature the chain does not (yet) show. Not a refusal:
 * `txHash` is the transaction that may still be on chain, so a caller keeps it with what it submitted.
 */
export class SubmitOutcomeUnknownError extends Error {
  constructor(readonly txHash: string, readonly outcome: 'absent' | 'unknown', label: string, cause: string) {
    super(outcome === 'unknown'
      ? `${label}: submit got no answer (${cause}) and the chain cannot be read; transaction ${txHash} may be on chain — outcome UNKNOWN, not refused`
      : `${label}: submit got no answer (${cause}) and transaction ${txHash} does not show our signature on chain`);
    this.name = 'SubmitOutcomeUnknownError';
  }
}

export interface RotateOptions {
  page: string;              // acc://org.acme/book/1
  newKeyHash: string;        // sha256(new public key), 64 hex
  mode?: RotateMode;         // default 'updateKey'
  confirmTimeoutMs?: number; // default 120s
  pollIntervalMs?: number;   // default 3s
}

/**
 * One seat on a key page. A seat is either a key hash or a delegation to another key BOOK, and it may
 * carry both, so these are two independent fields rather than a discriminated union.
 *
 * The delegate is the seat an employee's own book occupies under Runbook F 0.4, which is why it is
 * kept rather than dropped: a reader collecting only publicKeyHash reports a roster page as having
 * fewer seats than it has, and a threshold of 2 over an apparent single entry reads as a
 * misconfiguration rather than as a roster.
 */
export interface PageEntry {
  keyHash: string | null;
  delegate: string | null;
}

export interface PageState {
  version: number;
  /**
   * How many acceptances the page requires.
   *
   * NOT the raw acceptThreshold off the wire. That field is omitempty in the protocol struct, so a page
   * requiring one signature does not carry it at all, and protocol/authority.go GetSignatureThreshold
   * reads a zero as ONE. Passing the raw value through would put "threshold 0" in front of somebody --
   * a page that needs nobody, which no page is.
   */
  threshold: number;
  /**
   * The raw reject and response thresholds (0 or absent = not set). Optional so a page state built before
   * these were read still type-checks; the key-page guard (keypage-guard.ts, G-65) reads an absent one as 0.
   */
  rejectThreshold?: number;
  responseThreshold?: number;
  /** The key hashes alone, lower-cased. What the rotation and governance paths compare against. */
  keyHashes: string[];
  /** Every seat, in page order, including the delegations that have no key hash of their own. */
  entries: PageEntry[];
}

export interface RotateResult {
  ok: boolean;
  mode: RotateMode;
  oldKeyHash: string;
  newKeyHash: string;
  submitted: string[];       // tx hashes
  before: PageState;
  after: PageState;
  error?: string;
}

/**
 * Read what the key page actually says: its version, its threshold, and every seat on it. This is the
 * source of truth -- for rotation, for governance, and (through GET /v1/admin/page) for the approval
 * console, which renders this instead of the number in its own deployment config.
 */
export async function readPage(acc: RawAccumulateClient, page: string): Promise<PageState> {
  const rec: any = await acc.query(page);
  return pageStateOf(rec?.account ?? rec?.data ?? rec);
}

/** A key page account record (as the v3 query returns it) as a `PageState`. Split out so the wrapper check reads pages the same way. */
export function pageStateOf(account: any): PageState {
  const entries: PageEntry[] = (account?.keys ?? []).map((k: any) => ({
    keyHash: k?.publicKeyHash ? String(k.publicKeyHash).toLowerCase() : null,
    delegate: k?.delegate ? String(k.delegate) : null,
  }));
  return {
    version: Number(account?.version ?? 0),
    // See PageState.threshold: absent or zero MEANS one, and only the protocol says so.
    threshold: Number(account?.acceptThreshold ?? 0) || 1,
    rejectThreshold: Number(account?.rejectThreshold ?? 0) || 0,
    responseThreshold: Number(account?.responseThreshold ?? 0) || 0,
    keyHashes: entries.map((e) => e.keyHash).filter((h): h is string => Boolean(h)),
    entries,
  };
}

/**
 * Sign an arbitrary transaction with our EdSigner as the INITIATOR.
 *
 * Unlike a vote (where the transaction already exists and someone else initiated it), a transaction we
 * originate must carry `header.initiator` — the hash of our signature metadata — or the network rejects
 * it with "missing initiator". That forces the ordering below: metadata hash first, then the header, then
 * the transaction hash, then the thing we actually sign.
 */
export async function signAndSubmit(d: RotateDeps, page: string, body: unknown, label: string): Promise<string> {
  const { accumulate, signer, logger } = d;
  const now = d.now ?? Date.now;
  const info = await accumulate.getSignerInfo(page);

  const params = {
    publicKey: await signer.publicKey(),
    signerUrl: page,
    signerVersion: info.version,
    timestamp: computeTimestamp(info.lastUsedOn, now() * 1000),
    vote: 'approve' as const,   // Accept(0): marshals as absent, the initiator's normal form
    // The key's OWN declared type, not the default. This is the only place any governance transaction
    // is signed -- every op in keypage.ts and every mode in rotateKey funnels through here -- so it is
    // also the only place that had to change to let a certificate govern a page. It used to inherit
    // `ed25519` from buildPreimage, which was true of every caller until Runbook F Phase F2 put a
    // Vault P-256 key on a page and asked it to raise its own threshold. That failed CLOSED, which is
    // the right direction, and it failed OPAQUELY: metadata naming the wrong algorithm is refused with
    // an error about the signature, so it reads as a key that is not on the page. docs/TODO.md T27.
    signatureType: signer.signatureType,
  };
  const initiator = buildSigMetaHash(params);
  const tx = sizedTransaction({ principal: page, initiator }, body);
  const txHash = tx.hash();

  const pre = buildPreimage(txHash, params);   // recomputes the identical sigMdHash == initiator
  const txHashHex = bytesToHex(txHash);
  const sig = buildSignatureObject(pre, await signer.sign(pre.dataForSignature, { txHash: txHashHex, principal: page, page }), txHashHex);
  const res = await accumulate.submit(buildSubmitEnvelope(tx.asObject(), sig));
  if (!res.ok && res.uncertain) {
    // No answer is not a refusal: read the chain for this signature before deciding.
    const outcome = await awaitOwnSignature({
      getTxSignatures: accumulate.getTxSignatures?.bind(accumulate),
      txHash: txHashHex, principal: page, keyHash: createHash('sha256').update(params.publicKey).digest('hex'), delegators: [], vote: params.vote,
      timeoutMs: d.submitOutcomeTimeoutMs ?? 30_000, ...(d.submitOutcomePollMs ? { pollMs: d.submitOutcomePollMs } : {}),
    });
    if (outcome !== 'landed') throw new SubmitOutcomeUnknownError(txHashHex, outcome, label, res.error ?? 'no answer');
    logger.warn({ tx: txHashHex, op: label, err: res.error }, 'submit got no answer, but the signature is on chain: submitted');
  } else if (!res.ok) {
    throw new Error(`${label} rejected by the network: ${res.error ?? res.code}`);
  }
  logger.info({ tx: bytesToHex(txHash), op: label }, 'rotation transaction submitted');
  return bytesToHex(txHash);
}

/**
 * Poll the key page until it reflects the rotation. Returns the confirmed page state.
 * `expectPresent` / `expectAbsent` are key hashes that MUST / MUST NOT be listed for the rotation to count.
 */
export async function confirmPage(
  acc: RawAccumulateClient,
  page: string,
  expect: { present?: string[]; absent?: string[]; delegatesAbsent?: string[]; minVersion?: number },
  logger: Logger,
  timeoutMs = 120_000,
  pollMs = 3_000,
): Promise<PageState> {
  const deadline = (Date.now?.() ?? 0) + timeoutMs;
  // The not-yet-read sentinel, and every field says so: version 0 and threshold 0 are values no live
  // page has. It never escapes as a state -- the loop either replaces it with a real read or throws,
  // and the throw quotes only the version and the keys.
  let last: PageState = { version: 0, threshold: 0, keyHashes: [], entries: [] };
  for (;;) {
    last = await readPage(acc, page).catch(() => last);
    const has = (h: string) => last.keyHashes.includes(h.toLowerCase());
    // A delegate seat carries no key hash, so it is checked against the entries rather than the hashes.
    // acc:// URLs are not case-sensitive, so the comparison must not be either.
    const hasDelegate = (u: string) => last.entries.some((e) => (e.delegate ?? '').toLowerCase() === u.toLowerCase());
    const presentOk = (expect.present ?? []).every(has);
    const absentOk = (expect.absent ?? []).every((h) => !has(h)) && (expect.delegatesAbsent ?? []).every((u) => !hasDelegate(u));
    const versionOk = expect.minVersion === undefined || last.version >= expect.minVersion;
    if (presentOk && absentOk && versionOk) {
      logger.info({ page, version: last.version, keys: last.keyHashes.length }, 'rotation confirmed on-chain');
      return last;
    }
    if (Date.now() > deadline) {
      throw new Error(
        `rotation NOT confirmed within ${timeoutMs}ms — page ${page} still shows version=${last.version} ` +
        `keys=[${last.keyHashes.join(',')}]. The key may not have rotated; do not decommission the old key.`,
      );
    }
    await new Promise((r) => setTimeout(r, pollMs));
  }
}

export async function rotateKey(d: RotateDeps, o: RotateOptions): Promise<RotateResult> {
  const mode = o.mode ?? 'updateKey';
  const newKeyHash = o.newKeyHash.toLowerCase().replace(/^0x/, '');
  if (!/^[0-9a-f]{64}$/.test(newKeyHash)) throw new Error('newKeyHash must be 64 hex chars (sha256 of the new public key)');

  const { accumulate, logger } = d;
  const oldKeyHash = createHash('sha256').update(await d.signer.publicKey()).digest('hex');

  const before = await readPage(accumulate, o.page);
  logger.info({ page: o.page, mode, oldKeyHash, newKeyHash, version: before.version }, 'starting key rotation');

  if (!before.keyHashes.includes(oldKeyHash)) {
    throw new Error(`refusing to rotate: our current key (${oldKeyHash}) is not on ${o.page} — we cannot sign this rotation`);
  }
  if (before.keyHashes.includes(newKeyHash)) {
    throw new Error(`refusing to rotate: the new key (${newKeyHash}) is ALREADY on ${o.page}`);
  }
  // G-65, against the page as it was just read: a rotation replaces one entry with another, so it cannot
  // change the count -- but the guard is the one place that says so, and it also refuses a page that is
  // already unsatisfiable rather than signing on it.
  const guard = validateKeyPageChange(simPageFrom(before), [{ type: 'update', oldKeyHash, newKeyHash }]);
  if (!guard.ok) throw new KeyPageGuardError({ ...guard.refusal, page: o.page });

  const submitted: string[] = [];
  const timeout = o.confirmTimeoutMs ?? 120_000;
  const poll = o.pollIntervalMs ?? 3_000;
  let after: PageState;

  try {
    // Confirmation asserts on the page's LISTED KEY HASHES — that is what authority means — plus the
    // version, but ONLY where the protocol actually bumps it. The two executors differ deliberately:
    //
    //   UpdateKey     (internal/core/execute/v2/chain/update_key.go)
    //                 Before KourouPatch1: "do not change the page version", so signatures made at the old
    //                 version stay valid. From it on: `page.Version += 1`. Nonces are never reset.
    //   UpdateKeyPage (update_key_page.go -> didUpdateKeyPage) — `page.Version += 1` and
    //                 "We're changing the height of the key page, so reset all the nonces".
    //
    // Requiring a version bump after UpdateKey would report a *successful* rotation as a failure and tell
    // the operator to keep trusting a key that no longer has authority — the worst lie this tool could tell.
    if (mode === 'updateKey') {
      // Atomic: the key that signs this transaction is the key that gets replaced. The version stays, or advances by one from KourouPatch1 on.
      submitted.push(await signAndSubmit(d, o.page, { type: 'updateKey', newKeyHash: hexToBytes(newKeyHash) }, 'updateKey'));
      after = await confirmPage(accumulate, o.page, { present: [newKeyHash], absent: [oldKeyHash] }, logger, timeout, poll);
      if (after.version === before.version + 1) {
        logger.warn({ before: before.version, after: after.version }, 'the rotation advanced the page version (KourouPatch1): votes this page gave to transactions that still wait are void and must be given again');
      } else if (after.version !== before.version) {
        logger.warn({ before: before.version, after: after.version }, 'the page version moved by more than this rotation: another change of the page took place as well');
      }
    } else if (mode === 'update') {
      // UpdateKeyPage: the version MUST advance (didUpdateKeyPage), which also resets the page's nonces
      // and invalidates signatures made at the old version. Assert it — a rotation that did not bump the
      // version did not do what this mode promises.
      submitted.push(await signAndSubmit(d, o.page, {
        type: 'updateKeyPage',
        operation: [{ type: 'update', oldEntry: { keyHash: hexToBytes(oldKeyHash) }, newEntry: { keyHash: hexToBytes(newKeyHash) } }],
      }, 'updateKeyPage/update'));
      after = await confirmPage(accumulate, o.page,
        { present: [newKeyHash], absent: [oldKeyHash], minVersion: before.version + 1 }, logger, timeout, poll);
    } else {
      // Zero-downtime: ADD the new key and confirm it is live BEFORE removing the old one. If the add
      // does not confirm, we stop — never remove a key while it is still the only one that works.
      submitted.push(await signAndSubmit(d, o.page, {
        type: 'updateKeyPage',
        operation: [{ type: 'add', entry: { keyHash: hexToBytes(newKeyHash) } }],
      }, 'updateKeyPage/add'));
      const withBoth = await confirmPage(accumulate, o.page,
        { present: [oldKeyHash, newKeyHash], minVersion: before.version + 1 }, logger, timeout, poll);
      logger.info({ keys: withBoth.keyHashes.length }, 'new key is live alongside the old one — switch the wallet over now, then remove the old key');

      submitted.push(await signAndSubmit(d, o.page, {
        type: 'updateKeyPage',
        operation: [{ type: 'remove', entry: { keyHash: hexToBytes(oldKeyHash) } }],
      }, 'updateKeyPage/remove'));
      after = await confirmPage(accumulate, o.page,
        { present: [newKeyHash], absent: [oldKeyHash], minVersion: withBoth.version + 1 }, logger, timeout, poll);
    }
  } catch (e) {
    const err = (e as Error).message;
    logger.error({ err, page: o.page }, 'key rotation FAILED — verify the page state before touching the old key');
    return { ok: false, mode, oldKeyHash, newKeyHash, submitted, before, after: await readPage(accumulate, o.page).catch(() => before), error: err };
  }

  return { ok: true, mode, oldKeyHash, newKeyHash, submitted, before, after };
}
