/**
 * Officer signature intake. FICTIONAL Business Transaction Controls lab, Phase 7.
 * Contract: transaction-controls docs/interfaces/phase7-personal-signing-contract.md §4.
 *
 * No human key is ever in this process (§1, P3). A person's own device signs; this signer (P2) is the only
 * component that reads the chain and submits:
 *
 *   GET  /relay/officer/pending/:ref          officer-authenticated view of a tx or a proposal
 *   POST /relay/officer-signature/prepare     officer-authenticated; returns the exact sigMdHash + txHash to sign
 *   POST /relay/officer-signature             self-authenticating: {prepareId, signature}; verify, submit, poll
 *   (POST /relay/governance/proposal lives in relay-clients.ts and calls `propose` here)
 *
 * Fail closed throughout: a prepare record is single use and bound to key, ref, vote, page, delegators, signer
 * version and timestamp; the intake re-reads every page, recomputes every hash and verifies the signature
 * before anything is submitted. Any doubt is a refusal, and a refused signature is never submitted.
 */
import type http from 'node:http';
import { randomUUID } from 'node:crypto';
import { sizedTransaction } from '../accumulate/sized-transaction.js';
import {
  buildDelegatedSignatureObject, buildPreimage, buildSigMetaHash, buildSignatureObject, buildSubmitEnvelope,
  bytesToHex, computeTimestamp, concatBytes, hexToBytes, PreimageParams,
} from '../accumulate/signing.js';
import type { AuthorityVotes, ChainSignature, PendingTxResult, SignerInfo, SubmitResult, TxSignatures } from '../accumulate/client.js';
import type { AccountAuthOp, AccountAuthority, AccountAuthRefusal, KeyPageOp } from '../ops/keypage.js';
import { accountAuthBody, checkAccountAuthChange, fictionalKeyRefusal } from '../ops/keypage.js';
import type { PageState } from '../ops/rotate.js';
import type { PolicyRequest, ProposalWithdrawal } from '../types.js';
import type { Logger } from '../logger.js';
import type { Store } from '../store/store.js';
import { bookVote, submissionsOf, tallyPage, type IntakeSubmission, type LandedOfficerSignature } from './landed.js';
import { ACC_URL, DOT_SEGMENT, readCapped, send } from '../relay.js';
import { buildDisplay, buildProposalDisplay, proposalOperations, tclSummaryV1, showsKernelIntent, withDisplay, DisplayPair } from '../display.js';
import { extractAcceptance, extractGovernance } from '../decode/facts.js';
import type { ActionSummary } from '../types.js';
import { checkKeyPageChange, KeyPageRefusal, operationsFromKeyPageOps } from '../ops/keypage-guard.js';
// EWA-F110: the officer intake is the governed path (a two-admin Console ceremony, then the page's people with their own certificates): the one place a page
// past the first may be emptied, as the chain allows (keypage-guard.ts checkKeyPageChange opts)
const GOVERNED = { emptiedLowerPage: 'governed' } as const;
import { awaitOwnSignature, type SubmitOutcome } from '../accumulate/submit-outcome.js';
import { txReadState } from '../accumulate/tx-status.js';
import { createOfficerAuthenticator, OFFICER_AUTH_FAILED } from './auth.js';
import { hexBytes, parseOfficerKey, toCanonicalDer, verifyOfficerTxSignature } from './crypto.js';
import { legDeadlineRefusal } from '../binding/leg-deadline.js';
import { legOrderRefusal } from '../binding/leg-order.js';
import { bodyHashRefusal } from '../binding/body-hash.js';
import { KernelControlCheck } from '../kernel-control.js';
import { unshownKernelRefusal, withDecisionTransaction } from '../binding/decision-transaction.js';

export const PREPARE_TTL_MS = 10 * 60_000;
export const PROPOSAL_TTL_MS = 24 * 60 * 60_000;
export const SIGNATURE_INVALID = 'signature_invalid';
/**
 * AGT-F130: how long the record of a signature this intake SENT is kept (its relay time): well past the network's default
 * pending window, so it outlives the landings it is asked about; older records are dropped on restore and on sweep.
 */
export const SUBMISSION_RETENTION_MS = 30 * 24 * 60 * 60_000;
const MAX_DELEGATORS = 4;
const MAX_OPEN_PREPARES = 1000;
const MAX_OPEN_PROPOSALS = 1000;

export interface IntakeChain {
  getPendingTx(txHash: string, principal: string): Promise<PendingTxResult>;
  getSignerInfo(page: string): Promise<SignerInfo>;
  getTxSignatures?(txHash: string, principal: string): Promise<TxSignatures>;
  getAuthoritySignatures?(txHash: string, account: string): Promise<AuthorityVotes>;
  submit(envelope: unknown): Promise<SubmitResult>;
}

/** VR C11: may a device signature approve this kernel payment now? `retry`: nothing was refused, the answer can still come. */
export type KernelJudgement = { ok: true } | { ok: false; retry: boolean; error: string; reason: string };
export type KernelJudge = (txHash: string, authority: string, rawTransaction: unknown) => Promise<KernelJudgement>;

export interface OfficerIntakeDeps {
  humanPages: string[];
  chain: IntakeChain;
  readPage: (page: string) => Promise<PageState>;
  /** The stored PolicyRequest for a tx hash (the Console was asked about it). */
  getPolicyRequest: (txHash: string) => Promise<PolicyRequest | undefined>;
  /** VR C11: when the stored display of a transaction was made again (`SigningRequest.displayChanges`), in ms. Absent => it never is (no poll runs). */
  /** VR C11: make the stored display of a transaction again, as the poll does (Orchestrator.refreshStoredDisplay). Absent => no engine and no poll here. */
  refreshDisplay?(txHash: string): Promise<void>;
  displayChangedAt?: (txHash: string) => Promise<number[]>;
  /**
   * Store a request for a transaction this signer submitted that still awaits signatures (a proposal on a page
   * with threshold > 1), so further officers can sign it by tx ref. Absent => not recorded.
   */
  saveAwaiting?: (pr: PolicyRequest) => Promise<void>;
  /** Decode a body for a tx this signer never stored (intake-only). Absent => such refs are 404. */
  decode?: (body: { type: string; [k: string]: unknown }, principal: string) => { summary: ActionSummary; operationId?: string };
  labels?: Record<string, string>;
  /**
   * VR C11: asks the policy engine about a kernel payment again, right before a device signature that approves it is submitted (Orchestrator.judgeKernelAgain).
   * Absent only in the intake-only process, which has no policy engine: nobody judged the payment there in the first place.
   */
  judgeKernel?: KernelJudge;
  /** VR T-408: holds a change of a kernel account's verifiers to the release list. Absent: there is no list, and none is approved here. */
  kernelControl?: KernelControlCheck;
  landedTimeoutMs: number;
  /**
   * G-69: told when a person's signature on a TRANSACTION ref has landed on chain, so the request a
   * human-only seat recorded as `awaiting_human` can end. `authority` is the page whose seat the
   * signature satisfies (the outermost delegator, else the signing page). Best-effort: a failure is
   * logged and never changes the answer, because the signature is already on chain.
   *
   * AGT-F130: it also carries when THIS intake sent the signature (`submittedAt`) and every signature it has sent on the
   * transaction (`submissions`, persisted per prepare), so a keyed seat held on the personal path can end with a receipt
   * that states the time the threshold-completing signature was relayed.
   */
  onLanded?: (r: LandedOfficerSignature) => Promise<void>;
  /**
   * EWA SP-07 / SP-08: the authority set of an account or a key book, read now (ops/keypage.ts readAuthorities). An account-authority proposal and a
   * cross-party proposal are judged against it at propose, at prepare and at intake. Absent => both kinds are refused (fail closed).
   */
  readAuthorities?: (url: string) => Promise<AccountAuthority[]>;
  pollIntervalMs?: number;
  /** G-39: persistence for open prepares and proposals. Absent => in memory only (a restart drops them). */
  state?: IntakeState;
  now?: () => number;
  logger: Logger;
}

/**
 * EWA: what a proposal changes, beyond a page of the book whose people sign it (absent = that, the Phase 7 ceremony).
 *   account-authority (SP-07 P1): an updateAccountAuth on an ACCOUNT the signing book governs; the party's own people sign it on `signingPage`.
 *   cross-party (SP-08 O1): an updateKeyPage addKey of a FICTIONAL key on ANOTHER party's page, signed by this party's officer on `signingPage`. An
 *     explicitly adversarial kind: it exists to exercise the chain's refusal, so it refuses anything but one addKey of a key nobody can sign with, on a
 *     page whose book neither contains the signing page, nor is served by this signer, nor counts the signing book among its authorities.
 */
export type ProposalScope =
  | { kind: 'account-authority'; signingPage: string; authorityOps: AccountAuthOp[] }
  | { kind: 'cross-party'; signingPage: string; fictionalLabel: string };

export interface Proposal {
  id: string;
  /** The transaction's PRINCIPAL: the key page changed, or (account-authority) the account. */
  page: string;
  /** EWA: absent for a change to a page of the signing book (Phase 7). */
  scope?: 'account-authority' | 'cross-party';
  /** EWA: the page whose people sign an account-authority or cross-party proposal (a human page this signer serves). */
  signingPage?: string;
  /** EWA SP-07: the account-authority operations (`operations` is then empty). */
  authorityOps?: AccountAuthOp[];
  /** EWA SP-08: the FICTIONAL label whose sha256 is the one key the cross-party addKey offers. */
  fictionalLabel?: string;
  operations: KeyPageOp[];
  proposer: string;
  display: DisplayPair[];
  summaryHash: string;
  createdAt: number;
  expiresAt: number;
  /**
   * `submitting`: one intake holds it between its checks and its submit; nothing else may prepare or submit it.
   * `withdrawn` (DAX-F188): taken back by its governance seat while still `proposed` (no signature sent); it is never prepared again.
   */
  status: 'proposed' | 'submitting' | 'submitted' | 'landed' | 'withdrawn';
  txHash?: string;
  /**
   * G-39: the transaction hash being submitted while `submitting`. Recorded (and persisted) BEFORE the submit,
   * so a submit that errors, or a restart in the middle of one, is settled by reading the chain for this hash
   * rather than by assuming the proposal is still open.
   */
  pendingTxHash?: string;
  /**
   * The page (and delegators) whose signature initiated the submit, recorded with the claim. A reconcile
   * that finds the transaction on chain needs it to record the awaiting request co-signers sign by (review #4).
   */
  submittedVia?: { page: string; delegators: string[] };
  /** DAX-F188: who withdrew it, when (epoch ms) and why; present exactly when `status` is `withdrawn`. */
  withdrawnBy?: string;
  withdrawnAt?: number;
  withdrawNote?: string;
}

/** G-39: where open prepares and proposals are kept so they survive a restart (the signer's Store). */
export type IntakeState = Pick<Store, 'saveIntakeRecord' | 'deleteIntakeRecord' | 'listIntakeRecords'>;

interface PrepareRecord {
  prepareId: string;
  kind: 'transaction' | 'proposal';
  ref: string;
  keyHash: string;
  /** the officer key's type (AGT-F42): P-256 personal credentials sign ecdsaSha256, ed25519 keys sign ed25519 */
  keyType: 'ecdsaSha256' | 'ed25519';
  /** the bytes the signature's publicKey carries and whose sha256 is the page entry (P-256: SPKI DER; ed25519: the raw 32 bytes) */
  spki: Uint8Array;
  page: string;
  delegators: string[];
  vote: 'approve' | 'reject';
  signerVersion: number;
  timestamp: number;
  principal: string;
  txHash: string;
  sigMdHash: string;
  proposalId?: string;
  display: DisplayPair[];
  summaryHash: string;
  expiresAt: number;
}

export type OfficerIntakeHandler = (req: http.IncomingMessage, res: http.ServerResponse, url: URL) => Promise<void>;

export interface OfficerIntake {
  handle: OfficerIntakeHandler;
  /** POST /relay/governance/proposal (authenticated by relay-clients.ts). */
  propose(page: string, operations: KeyPageOp[], proposer: string, scope?: ProposalScope): Promise<{ status: number; body: unknown }>;
  /**
   * DAX-F188: POST /relay/governance/proposal/withdraw (authenticated by relay-clients.ts). A `proposed` proposal becomes
   * `withdrawn` and its open prepares are dropped; one a signature was sent for is refused by name (409).
   */
  withdraw(proposalId: string, by: string, note: string): Promise<{ status: number; body: unknown }>;
  /** For tests and diagnostics. */
  proposals(): Proposal[];
  /**
   * G-39: load persisted prepares and proposals (dropping expired ones) and settle any proposal a restart
   * caught mid-submit against the chain. Call once, before serving.
   */
  restore(): Promise<void>;
}

export const OFFICER_PATHS = (path: string): boolean =>
  path.startsWith('/relay/officer/') || path === '/relay/officer-signature' || path === '/relay/officer-signature/prepare';

const HEX64 = /^[0-9a-f]{64}$/;
const PROPOSAL_REF = /^proposal:([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/;
const sameUrl = (a: string, b: string) => a.toLowerCase().replace(/\/+$/, '') === b.toLowerCase().replace(/\/+$/, '');
const accUrlOk = (u: unknown): u is string => typeof u === 'string' && u.length <= 256 && ACC_URL.test(u) && !DOT_SEGMENT.test(u.slice(6));
const isPageUrl = (u: string) => /\/\d+\/?$/.test(u);
const bookOf = (page: string) => page.replace(/\/+$/, '').replace(/\/\d+$/, '');
/** EWA-F129: the body type a proposal builds (never assumed): an account-authority proposal is an updateAccountAuth, every other an updateKeyPage. */
const bodyTypeOf = (p: Pick<Proposal, 'scope'>): 'updateKeyPage' | 'updateAccountAuth' => (p.scope === 'account-authority' ? 'updateAccountAuth' : 'updateKeyPage');
/** A refusal of any proposal kind: the key-page guard's, the account-authority guard's, or the cross-party kind's own. */
export type ProposalRefusal = KeyPageRefusal | AccountAuthRefusal | { reason: string; message: string; page?: string; account?: string };

export function createOfficerIntake(d: OfficerIntakeDeps): OfficerIntake {
  const now = d.now ?? Date.now;
  const pollMs = d.pollIntervalMs ?? 2_000;
  const authenticate = createOfficerAuthenticator({ humanPages: d.humanPages, readPage: d.readPage, now, logger: d.logger });
  const prepares = new Map<string, PrepareRecord>();
  const proposals = new Map<string, Proposal>();
  const isHumanPage = (u: string) => d.humanPages.some((h) => sameUrl(h, u));

  /** Proposals an intake in THIS process is between claim and submit on; a reconcile never touches them. */
  const inFlight = new Set<string>();

  // ── G-39 persistence. A prepare holds no secret (a public key, hashes, a display); its public key is stored
  // as hex. Every write is awaited by the route that makes it, and a failed write refuses the operation. ──
  const prepareToRecord = (r: PrepareRecord): Record<string, unknown> => ({ ...r, spki: bytesToHex(r.spki) });
  function prepareFromRecord(o: Record<string, unknown>): PrepareRecord | undefined {
    const spki = typeof o.spki === 'string' && /^[0-9a-f]+$/i.test(o.spki) ? hexToBytes(o.spki) : undefined;
    if (!spki || typeof o.prepareId !== 'string' || typeof o.expiresAt !== 'number') return undefined;
    // A record persisted before AGT-F42 carries no keyType: the intake then accepted P-256 keys ONLY, so it is ecdsaSha256. Any other
    // value is unreadable and the record is dropped.
    const keyType = o.keyType === undefined ? 'ecdsaSha256' : o.keyType;
    if (keyType !== 'ecdsaSha256' && keyType !== 'ed25519') return undefined;
    return { ...(o as unknown as PrepareRecord), keyType, spki };
  }
  const savePrepare = (r: PrepareRecord) => d.state?.saveIntakeRecord('prepare', r.prepareId, prepareToRecord(r)) ?? Promise.resolve();
  const dropPrepare = (id: string) => d.state?.deleteIntakeRecord('prepare', id) ?? Promise.resolve();
  const saveProposal = (p: Proposal) => d.state?.saveIntakeRecord('proposal', p.id, { ...p } as unknown as Record<string, unknown>) ?? Promise.resolve();
  const dropProposal = (id: string) => d.state?.deleteIntakeRecord('proposal', id) ?? Promise.resolve();
  const logDrop = (kind: string, id: string) => (e: unknown) => d.logger.error({ kind, id, err: (e as Error).message }, 'officer intake: could not drop an expired record from the store');

  // AGT-F130: every signature this intake SENT on a transaction ref, with when, keyed by its prepare (persisted when a store is given).
  const submissions = new Map<string, IntakeSubmission>();
  const submissionFromRecord = (o: Record<string, unknown>): IntakeSubmission | undefined =>
    typeof o.prepareId === 'string' && typeof o.txHash === 'string' && typeof o.keyHash === 'string' && typeof o.page === 'string'
      && Array.isArray(o.delegators) && o.delegators.every((x) => typeof x === 'string') && (o.vote === 'approve' || o.vote === 'reject')
      && typeof o.submittedAt === 'number' && Number.isFinite(o.submittedAt)
      ? (o as unknown as IntakeSubmission) : undefined;
  const dropSubmission = (id: string) => d.state?.deleteIntakeRecord('submission', id) ?? Promise.resolve();
  const submissionsFor = (txHash: string) => [...submissions.values()].filter((s) => s.txHash === txHash).map((s) => ({ ...s, delegators: [...s.delegators] }));

  function sweep() {
    const t = now();
    for (const [k, s] of submissions) if (s.submittedAt + SUBMISSION_RETENTION_MS <= t) { submissions.delete(k); dropSubmission(k).catch(logDrop('submission', k)); }
    // Expired is refused whether or not the store has caught up: the map entry goes now, the record after.
    for (const [k, r] of prepares) if (r.expiresAt <= t) { prepares.delete(k); dropPrepare(k).catch(logDrop('prepare', k)); }
    for (const [k, p] of proposals) {
      if (p.expiresAt > t || inFlight.has(k)) continue;
      // Review #7: a proposal left `submitting` may be on chain. Settle it against the chain first (which also
      // records its awaiting request); it is dropped by a later sweep only once its fate is known.
      if (p.status === 'submitting') { reconcile(p).catch((e) => d.logger.error({ proposalId: k, err: (e as Error).message }, 'officer intake: could not settle an expired submitting proposal')); continue; }
      proposals.delete(k); dropProposal(k).catch(logDrop('proposal', k));
    }
  }

  /** Is the transaction on chain (pending or executed)? `unknown` when the chain could not be read. */
  async function onChain(txHash: string, principal: string): Promise<'present' | 'absent' | 'unknown'> {
    const p = await d.chain.getPendingTx(txHash, principal).catch(() => ({ found: false, unavailable: true } as PendingTxResult));
    if (p.unavailable) return 'unknown';
    return p.found ? 'present' : 'absent';
  }

  /**
   * G-39: settle a proposal left `submitting` (a restart mid-submit, or an earlier unreadable chain). On chain
   * => `submitted` with its txHash; definitively absent => `proposed` again; unreadable => left `submitting`
   * (nothing may prepare or submit it) and asked again next time. Never `proposed` while it might be on chain.
   */
  async function reconcile(p: Proposal): Promise<void> {
    if (p.status !== 'submitting' || inFlight.has(p.id)) return;
    const seen = p.pendingTxHash ? await onChain(p.pendingTxHash, p.page) : 'absent';
    if (seen === 'unknown') return;
    if (seen === 'present') { p.status = 'submitted'; p.txHash = p.pendingTxHash; }
    else { p.status = 'proposed'; delete p.pendingTxHash; delete p.submittedVia; }
    d.logger.warn({ proposalId: p.id, status: p.status, txHash: p.txHash }, 'officer intake: proposal left mid-submit settled against the chain');
    await saveProposal(p);
    // Review #4: exactly as the normal submit path does, so a co-signer on a threshold > 1 page finds it by tx ref.
    if (p.status === 'submitted' && p.txHash) {
      if (p.submittedVia) await recordProposalAwaiting(p, { txHash: p.txHash, ...p.submittedVia });
      else d.logger.error({ proposalId: p.id, txHash: p.txHash }, 'officer intake: settled proposal has no recorded signing page; co-signers cannot be routed to it');
    }
  }

  async function restore(): Promise<void> {
    if (!d.state) return;
    const t = now();
    for (const o of await d.state.listIntakeRecords('prepare')) {
      const r = prepareFromRecord(o);
      if (!r || r.expiresAt <= t) { await dropPrepare(String(o.prepareId)); continue; }
      prepares.set(r.prepareId, r);
    }
    for (const o of await d.state.listIntakeRecords('proposal')) {
      const p = o as unknown as Proposal;
      if (typeof p.id !== 'string' || typeof p.expiresAt !== 'number') { await dropProposal(String(o.id)); continue; }
      proposals.set(p.id, p);
      await reconcile(p);
      // Expired: dropped -- unless it is still `submitting` with an unknown fate (review #7), which is kept.
      if (p.expiresAt <= t && p.status !== 'submitting') { proposals.delete(p.id); await dropProposal(p.id); }
    }
    for (const o of await d.state.listIntakeRecords('submission')) {
      const s = submissionFromRecord(o);
      if (!s || s.submittedAt + SUBMISSION_RETENTION_MS <= t) { await dropSubmission(String(o.prepareId)); continue; }
      submissions.set(s.prepareId, s);
    }
    d.logger.info({ prepares: prepares.size, proposals: proposals.size, submissions: submissions.size }, 'officer intake: open prepares and proposals restored');
  }

  /** Parse `ref` into a tx hash or a live proposal. */
  function parseRef(ref: unknown): { kind: 'transaction'; hash: string } | { kind: 'proposal'; proposal?: Proposal } | undefined {
    if (typeof ref !== 'string') return undefined;
    const r = ref.toLowerCase();
    if (HEX64.test(r)) return { kind: 'transaction', hash: r };
    const m = PROPOSAL_REF.exec(r);
    if (m) return { kind: 'proposal', proposal: proposals.get(m[1]) };
    return undefined;
  }

  /**
   * The stored PolicyRequest of a tx, as a view. The orchestrator stores one only after the body it read was checked against the hash
   * (VR C11 T-10), so it shows the transaction the hash names.
   */
  async function storedView(hash: string, principal: string | undefined): Promise<PolicyRequest | undefined | null> {
    const stored = await d.getPolicyRequest(hash);
    if (!stored) return null;
    if (principal && !sameUrl(principal, stored.account)) return undefined;
    return stored.display && stored.summaryHash ? stored : withDisplay(stored, { labels: d.labels });
  }

  /** The body of a node's answer, taken from the transaction whose hash is checked (never from a separate member of the answer). */
  function bodyOf(p: PendingTxResult): { type: string; [k: string]: unknown } | undefined {
    const raw = p.rawTransaction as { body?: unknown } | undefined;
    const body = raw && typeof raw === 'object' ? raw.body : undefined;
    return body && typeof body === 'object' && typeof (body as { type?: unknown }).type === 'string' ? body as { type: string; [k: string]: unknown } : undefined;
  }

  /** VR T-408: why this change of a kernel account's verifiers gets no approval here, or undefined. */
  const kernelControl = d.kernelControl ?? new KernelControlCheck();
  async function lockedKernel(rawTransaction: unknown): Promise<{ status: number; error: string; reason: string } | undefined> {
    const look = await kernelControl.look(rawTransaction);
    const wait = kernelControl.wait(rawTransaction, look);
    if (wait) return { status: 503, error: wait.error, reason: `${wait.reason}. ${wait.error === 'kernel_epoch_differs' ? 'If the other change is still under way, try again when it has run; if it has run, this one can never be approved, and a new one has to be made' : wait.error === 'kernel_release_list_changes' ? 'Try again then' : 'Try again in a minute'}` };
    const refused = kernelControl.refusal(rawTransaction, look);
    const notice = refused ? undefined : kernelControl.notice(rawTransaction, look);
    if (notice) d.logger.warn({ audit: 'officer_kernel_notice' }, notice);
    return refused && { status: 409, error: refused.lastError, reason: refused.reason };
  }

  /**
   * The view of a tx: the stored PolicyRequest, or (intake-only, principal given) a decode of ONE read of the node, made only when that read's
   * transaction hashes to `hash` (VR C11 T-10): what a person is shown is the transaction they would sign. `refusal` names a read that does not.
   */
  async function txView(hash: string, principal: string | undefined, read?: PendingTxResult): Promise<PolicyRequest | { refusal: NonNullable<ReturnType<typeof bodyHashRefusal>> } | undefined> {
    const stored = await storedView(hash, principal);
    if (stored !== null) return stored;
    if (!principal || !d.decode) return undefined;
    const p = read ?? await d.chain.getPendingTx(hash, principal);
    if (!p.found || !p.rawTransaction) return undefined;
    const acct = p.principal || principal;
    if (!sameUrl(acct, principal)) return undefined;
    const unproven = bodyHashRefusal(hash, p.rawTransaction);
    if (unproven) return { refusal: unproven };
    const body = bodyOf(p);
    if (!body) return undefined;
    const { summary, operationId } = d.decode(body, acct);
    const governance = extractGovernance(body, acct);
    const acceptance = extractAcceptance(body, acct);
    return withDecisionTransaction(withDisplay({
      requestId: randomUUID(), txHash: hash, ...(operationId ? { operationId } : {}), account: acct,
      chain: summary.chain, actionSummary: summary.action, target: summary.target, value: summary.value, values: summary.values,
      unpricedLegs: summary.unpricedLegs, calldataDecoded: summary.calldataDecoded, bodyType: body.type,
      ...(summary.assets ? { assets: summary.assets } : {}),
      ...(governance ? { governance } : {}), ...(acceptance ? { acceptance } : {}),
      ...(p.header?.header ? { header: p.header.header } : {}),
      expiresAt: new Date(now()).toISOString(),
    }, { labels: d.labels }, p.rawTransaction), p.rawTransaction);
  }

  /**
   * VR C11: why this approve must wait because what is shown for the payment changed. An approval that an officer gave through this intake on another
   * display than `summaryHash`, for this or another authority of the payment, would count together with this one. That officer approves again first; the
   * chain keeps one vote for a key, so theirs still counts once. Judged by what stands on the chain, never by what was only sent: a later vote that was lost
   * replaces nothing, and an old approval that was lost holds nobody. Whether a book has voted is the network's word (`bookVote`), never the count's; where
   * the count (`tallyPage`) cannot say whether an old approval stands, nothing is guessed: `earlier_approval_not_known`.
   */
  async function oldApprovals(r: Pick<PrepareRecord, 'txHash' | 'principal' | 'keyHash' | 'page' | 'delegators' | 'summaryHash'>): Promise<{ status: number; body: Record<string, unknown> } | undefined> {
    const sent = submissionsFor(r.txHash).filter((s) => s.vote === 'approve');
    const changedAt = (await d.displayChangedAt?.(r.txHash)) ?? [];
    const isOld = (s: IntakeSubmission) => (s.summaryHash === undefined ? changedAt.some((at) => at >= s.submittedAt) : s.summaryHash !== r.summaryHash);
    const authorities = new Map(sent.filter(isOld).map((s) => { const a = s.delegators.at(-1) ?? s.page; return [a.toLowerCase().replace(/\/+$/, ''), a]; }));
    if (authorities.size === 0) return undefined;
    const unreadable = { status: 503, body: { error: 'signatures_unreadable', reason: 'what is shown for this payment has changed, and whether an earlier approval counts cannot be read now; try again in a minute' } };
    const chain = await d.chain.getTxSignatures?.(r.txHash, r.principal).catch(() => undefined);
    if (!chain || chain.unavailable) return unreadable;
    const again: ChainSignature[] = [];
    const asked = d.chain.getAuthoritySignatures?.bind(d.chain);
    for (const page of authorities.values()) {
      const there = chain.signatures.filter((c) => (c.vote ?? 'approve') === 'approve' && sameUrl(c.delegators[0] ?? c.signer ?? '', page) && submissionsOf(c, sent).some(isOld));
      if (there.length === 0) continue;
      const book = await bookVote(asked, r.txHash, r.principal, page);
      const unread: string[] = [];
      const st = await d.readPage(page).catch(() => undefined);
      const tally = st && await tallyPage(chain, page, st, d.readPage, unread);
      if (!tally || unread.length || 'unreadable' in book) {
        d.logger.warn({ tx: r.txHash, authority: page, unread, ...book }, 'officer intake: whether an earlier approval counts cannot be read');
        return unreadable;
      }
      const old = tally.approvals.filter((c) => submissionsOf(c, sent).some(isOld));
      const known = !tally.unclear && tally.cast === book.vote;
      if (book.vote && book.vote !== 'approve') continue; // the network has the book's refusal: no approval of it can count
      if (book.vote && !sameUrl(book.origin ?? '', page)) continue; // another page of the book gave the vote: it does not rest on an approval of this one
      // the network takes one vote of a book on a transaction: once it is given, nobody can approve again
      if (book.vote && (old.length || !known)) return { status: 409, body: { error: 'earlier_approval_final', reason: `what is shown for this payment has changed since ${page} approved it, and that vote is final on the network; this payment has to be refused and sent again` } };
      if (!known) {
        d.logger.warn({ tx: r.txHash, authority: page, unclear: tally.unclear, count: tally.cast }, 'officer intake: whether an earlier approval still counts is not known');
        return { status: 409, body: { error: 'earlier_approval_not_known', reason: `what is shown for this payment has changed since ${page} was first asked, and it is not known whether an approval given before still counts; try again in a minute, and if this stays, the payment has to be refused and sent again` } };
      }
      again.push(...old);
    }
    const own = (c: ChainSignature) => c.publicKeyHash.toLowerCase() === r.keyHash.toLowerCase() && sameUrl(c.signer ?? '', r.page)
      && [...c.delegators].reverse().join(' ').toLowerCase() === r.delegators.join(' ').toLowerCase();
    if (again.length === 0 || again.some(own)) return undefined;
    return { status: 409, body: { error: 'approval_asked_again', reason: 'what is shown for this payment has changed since it was first approved; whoever approved it before must look at it and approve again first', approveAgain: [...new Set(again.map((c) => c.publicKeyHash.toLowerCase()))] } };
  }

  /**
   * VR C11: the stored view, made again first when it does not show all of the kernel intent that the node holds (an older signer stored it). The poll does
   * this for a request that waits; a seat that has voted is polled no more, so it is done here, when an officer looks.
   */
  async function currentView(hash: string, principal: string | undefined, live: PendingTxResult): Promise<PolicyRequest | undefined | null> {
    const stored = await storedView(hash, principal);
    if (!stored?.display || !d.refreshDisplay || !live.rawTransaction || bodyHashRefusal(hash, live.rawTransaction) || showsKernelIntent(stored.display, live.rawTransaction, { labels: d.labels })) return stored;
    await d.refreshDisplay(hash).catch((e) => d.logger.error({ tx: hash, err: (e as Error).message }, 'officer intake: the stored display could not be made again'));
    return storedView(hash, principal);
  }

  async function txStatus(hash: string, principal: string): Promise<string> {
    return statusOf(await d.chain.getPendingTx(hash, principal).catch(() => ({ found: false, unavailable: true } as PendingTxResult)));
  }
  // VR C11: one reading of a status (src/accumulate/tx-status.ts). Only `pending` may be prepared or signed; a final status (executed, expired,
  // failed) ends unsigned; a status not in Accumulate's list is never signed and is alarmed by name.
  function statusOf(p: PendingTxResult): string {
    const st = txReadState(p);
    if (st === 'status_unknown') d.logger.error({ alarm: 'transaction_status_unknown', status: p.statusUnknown }, 'officer intake: the node reported a status not in the Accumulate status list; not signing');
    return st === 'unavailable' ? 'unknown' : st;
  }

  /**
   * Live authority checks (fresh reads, no cache): the key sits on `page`; each delegator lists the previous
   * book as a delegate (delegators[0] wraps the key signature, as buildSigMetaHash wraps them); the outermost
   * signing page is a human page this signer serves. Returns the reason on refusal.
   */
  async function checkAuthority(keyHash: string, page: string, delegators: string[]): Promise<string | undefined> {
    try {
      const st = await d.readPage(page);
      if (!st.keyHashes.map((h) => h.toLowerCase()).includes(keyHash)) return 'key_not_on_page';
      let prevBook = bookOf(page);
      for (const del of delegators) {
        const ds = await d.readPage(del);
        if (!ds.entries.some((e) => e.delegate && sameUrl(e.delegate, prevBook))) return 'delegation_not_on_page';
        prevBook = bookOf(del);
      }
    } catch (e) {
      d.logger.warn({ page, err: (e as Error).message }, 'officer intake: page unreadable');
      return 'page_unreadable';
    }
    const outermost = delegators.length ? delegators[delegators.length - 1] : page;
    if (!isHumanPage(outermost)) return 'not_a_human_page';
    return undefined;
  }

  /**
   * G-65: would approving this change brick the page it changes? Read the page NOW (never a cached copy);
   * an unreadable page is a refusal (`page_unreadable`), never an assumption.
   *
   * Only an APPROVE can carry a change towards execution, so only an approve is checked. A reject vote on a
   * change that would brick the page is exactly what a human should be able to cast, and refusing it would
   * protect nothing.
   */
  async function proposalRefusal(p: Proposal): Promise<ProposalRefusal | undefined> {
    if (p.scope === 'account-authority') return accountAuthRefusal(p.page, p.signingPage!, p.authorityOps ?? []);
    if (p.scope === 'cross-party') {
      const cross = await crossPartyRefusal(p.page, p.signingPage!, p.operations, p.fictionalLabel);
      if (cross) return cross;
    }
    const v = await checkKeyPageChange(d.readPage, p.page, operationsFromKeyPageOps(p.operations), GOVERNED);
    return v.ok ? undefined : v.refusal;
  }

  /** EWA SP-07: the account-authority change measured against the account's authority set as it reads NOW (fail closed on an unreadable account). */
  async function accountAuthRefusal(account: string, signingPage: string, ops: AccountAuthOp[]): Promise<ProposalRefusal | undefined> {
    if (!d.readAuthorities) return { reason: 'authorities_unreadable', message: 'this signer reads no authority sets; an account-authority proposal is refused', account };
    let auths: AccountAuthority[];
    try { auths = await d.readAuthorities(account); }
    catch (e) { return { reason: 'account_unreadable', message: `${account} could not be read (${(e as Error).message}); refusing rather than assuming its authority set`, account }; }
    const v = checkAccountAuthChange(account, auths, bookOf(signingPage), ops);
    return v.ok ? undefined : v.refusal;
  }

  /**
   * EWA SP-08: the cross-party kind's own refusals, every one before the chain is ever asked: exactly one addKey; its key the sha256 of a FICTIONAL label
   * (nobody can sign with it); the target page in ANOTHER book than the signing page, a book this signer serves no human page of, and one whose authority
   * set (read now) does not hold the signing book. So the only thing this kind can produce is an attempt the chain must refuse.
   */
  async function crossPartyRefusal(target: string, signingPage: string, ops: KeyPageOp[], label: string | undefined): Promise<ProposalRefusal | undefined> {
    const no = (reason: string, message: string): ProposalRefusal => ({ reason, message, page: target });
    if (ops.length !== 1 || ops[0]!.op !== 'add-key') return no('cross_party_add_key_only', 'a cross-party proposal is exactly one add-key');
    const fictional = fictionalKeyRefusal((ops[0] as { keyHash: string }).keyHash, label);
    if (fictional) return no('cross_party_key_not_fictional', fictional);
    if (!isPageUrl(target)) return no('cross_party_target_not_a_page', `${target} is not a key page`);
    if (sameUrl(bookOf(target), bookOf(signingPage))) return no('cross_party_same_book', `${target} is in the book of the signing page ${signingPage}: that is a change to its own book, not a cross-party attempt`);
    if (d.humanPages.some((h) => sameUrl(bookOf(h), bookOf(target)))) return no('cross_party_target_served', `${target} is in a book whose human page this signer serves`);
    if (!d.readAuthorities) return no('authorities_unreadable', 'this signer reads no authority sets; a cross-party proposal is refused');
    let auths: AccountAuthority[];
    try { auths = await d.readAuthorities(bookOf(target)); }
    catch (e) { return no('authorities_unreadable', `${bookOf(target)} could not be read (${(e as Error).message}); refusing rather than assuming its authority set`); }
    if (auths.some((a) => sameUrl(a.url, bookOf(signingPage)))) return no('cross_party_signer_has_authority', `${bookOf(signingPage)} is an authority of ${bookOf(target)}: this would be a real change, not an attempt`);
    return undefined;
  }
  async function bodyRefusal(body: { type: string; [k: string]: unknown } | undefined, principal: string): Promise<KeyPageRefusal | undefined> {
    if (!body) {
      return { reason: 'unrecognized_operation', page: principal, message: 'the transaction body could not be read, so whether it changes a key page cannot be shown' };
    }
    if (body.type !== 'updateKeyPage') return undefined;
    const g = extractGovernance(body, principal);
    const v = await checkKeyPageChange(d.readPage, principal, g?.operations ?? [{ type: 'unknown', unrecognized: true }], GOVERNED);
    return v.ok ? undefined : v.refusal;
  }
  const refusalStatus = (r: { reason: string }) => (['page_unreadable', 'account_unreadable', 'authorities_unreadable'].includes(r.reason) ? 503 : 400);

  function sigParams(r: Pick<PrepareRecord, 'keyType' | 'spki' | 'page' | 'signerVersion' | 'timestamp' | 'vote' | 'delegators'>): PreimageParams {
    return {
      publicKey: r.spki, signatureType: r.keyType, signerUrl: r.page, signerVersion: r.signerVersion,
      timestamp: r.timestamp, vote: r.vote, ...(r.delegators.length ? { delegators: r.delegators } : {}),
    };
  }

  function proposalTx(p: Proposal, initiator: Uint8Array) {
    if (p.scope === 'account-authority') return sizedTransaction({ principal: p.page, initiator }, accountAuthBody(p.authorityOps ?? []));
    const operation = proposalOperations(p.operations).map((o) => {
      const entry = o.entry as Record<string, string> | undefined;
      if (entry?.keyHash) return { ...o, entry: { keyHash: hexToBytes(entry.keyHash) } };
      return o;
    });
    return sizedTransaction({ principal: p.page, initiator }, { type: 'updateKeyPage', operation });
  }

  async function readJson(req: http.IncomingMessage): Promise<Record<string, unknown> | undefined> {
    const raw = await readCapped(req, 16 * 1024);
    if (raw === null) return undefined;
    try {
      const b = JSON.parse(raw);
      return b && typeof b === 'object' && !Array.isArray(b) ? b : undefined;
    } catch { return undefined; }
  }

  async function pendingRoute(req: http.IncomingMessage, res: http.ServerResponse, url: URL, refRaw: string) {
    if (req.method !== 'GET') return send(res, 405, { error: 'method not allowed' });
    const officer = await authenticate(req);
    if (!officer) return send(res, 401, { error: OFFICER_AUTH_FAILED });
    sweep();
    const ref = parseRef(decodeURIComponent(refRaw));
    if (!ref) return send(res, 400, { error: 'ref must be a 64-hex transaction hash or proposal:<id>' });
    if (ref.kind === 'proposal') {
      const p = ref.proposal;
      if (!p) return send(res, 404, { error: 'not found' });
      return send(res, 200, {
        // EWA-F129 / SP-07: the body type the proposal BUILDS (an account-authority proposal is an updateAccountAuth), and the page whose people sign it
        ref: `proposal:${p.id}`, kind: 'proposal', principal: p.page, page: p.signingPage ?? p.page, bodyType: bodyTypeOf(p),
        display: p.display, summaryHash: p.summaryHash, expiresAt: new Date(p.expiresAt).toISOString(), status: p.status,
        ...(p.txHash ? { txHash: p.txHash } : {}),
      });
    }
    const principal = url.searchParams.get('principal') ?? undefined;
    if (principal !== undefined && !accUrlOk(principal)) return send(res, 400, { error: 'principal must be an acc:// account URL' });
    const kept = await storedView(ref.hash, principal);
    const live = kept ? await d.chain.getPendingTx(ref.hash, kept.account).catch(() => ({ found: false, unavailable: true } as PendingTxResult)) : undefined;
    if (live) await currentView(ref.hash, principal, live);
    const pr = await txView(ref.hash, principal);
    if (!pr) return send(res, 404, { error: 'not found' });
    if ('refusal' in pr) return send(res, 409, { error: pr.refusal.lastError, reason: pr.refusal.reason, ...pr.refusal.evidence });
    return send(res, 200, {
      ref: ref.hash, kind: 'transaction', principal: pr.account, bodyType: pr.bodyType ?? 'unknown',
      display: pr.display, summaryHash: pr.summaryHash,
      ...(pr.transaction ? { transaction: pr.transaction } : {}), ...(pr.transactionNotSent ? { transactionNotSent: pr.transactionNotSent } : {}),
      ...(pr.header?.expiresAt ? { expiresAt: pr.header.expiresAt } : {}),
      status: live ? statusOf(live) : await txStatus(ref.hash, pr.account),
    });
  }

  async function prepareRoute(req: http.IncomingMessage, res: http.ServerResponse) {
    if (req.method !== 'POST') return send(res, 405, { error: 'method not allowed' });
    const officer = await authenticate(req);
    if (!officer) return send(res, 401, { error: OFFICER_AUTH_FAILED });
    sweep();
    const b = await readJson(req);
    if (!b) return send(res, 400, { error: 'body must be a JSON object (≤ 16 KiB)' });
    const ref = parseRef(b.ref);
    if (!ref) return send(res, 400, { error: 'ref must be a 64-hex transaction hash or proposal:<id>' });
    if (!accUrlOk(b.page) || !isPageUrl(b.page)) return send(res, 400, { error: 'page must be an acc:// key page URL' });
    const page = b.page.replace(/\/+$/, '');
    const delegatorsRaw = b.delegators ?? [];
    if (!Array.isArray(delegatorsRaw) || delegatorsRaw.length > MAX_DELEGATORS || !delegatorsRaw.every((x) => accUrlOk(x) && isPageUrl(x))) {
      return send(res, 400, { error: `delegators must be an array of at most ${MAX_DELEGATORS} acc:// key page URLs` });
    }
    const delegators = (delegatorsRaw as string[]).map((x) => x.replace(/\/+$/, ''));
    if (b.vote !== 'approve' && b.vote !== 'reject') return send(res, 400, { error: "vote must be 'approve' or 'reject'" });
    const vote: 'approve' | 'reject' = b.vote;
    if (b.principal !== undefined && !accUrlOk(b.principal)) return send(res, 400, { error: 'principal must be an acc:// account URL' });
    if (prepares.size >= MAX_OPEN_PREPARES) return send(res, 429, { error: 'too many open prepares' });

    const keyHash = officer.key.keyHash;
    const refusal = await checkAuthority(keyHash, page, delegators);
    if (refusal) {
      d.logger.warn({ audit: 'officer_prepare_refused', keyHash, page, delegators, reason: refusal }, 'officer prepare refused');
      return send(res, 403, { error: refusal });
    }

    let info: SignerInfo;
    try { info = await d.chain.getSignerInfo(page); }
    catch { return send(res, 503, { error: 'signer page unreadable' }); }
    const timestamp = computeTimestamp(info.lastUsedOn, now() * 1000);
    const base = { keyType: officer.key.type, spki: officer.key.spki, page, signerVersion: info.version, timestamp, vote, delegators };
    const sigMdHash = buildSigMetaHash(sigParams(base));

    let kind: PrepareRecord['kind'], refStr: string, principal: string, txHash: string, display: DisplayPair[], summaryHash: string, proposalId: string | undefined;
    if (ref.kind === 'proposal') {
      const p = ref.proposal;
      if (!p) return send(res, 404, { error: 'not found' });
      await reconcile(p);   // G-39: a proposal left mid-submit is settled against the chain first
      if (p.status !== 'proposed') return send(res, 409, { error: `proposal already ${p.status}` });
      if (vote !== 'approve') return send(res, 400, { error: 'a proposal is initiated by an approve signature; to reject it, do not sign' });
      // The initiator signs through a page of the book that governs the proposal's page.
      const outermost = delegators.length ? delegators[delegators.length - 1] : page;
      if (p.scope === 'cross-party') {
        // SP-08: the officer named by the proposal signs on its own page, directly: no delegation, no other page of its book
        if (delegators.length || !sameUrl(page, p.signingPage!)) return send(res, 403, { error: 'a cross-party proposal is signed on its signing page only, without delegators' });
      } else if (!sameUrl(bookOf(outermost), bookOf(p.signingPage ?? p.page))) return send(res, 403, { error: 'signing page is not in the book that governs the proposal page' });
      // G-65: the page may have changed since the proposal was made; measure it again now.
      const brick = await proposalRefusal(p);
      if (brick) {
        d.logger.warn({ audit: 'officer_prepare_refused', keyHash, page, ref: `proposal:${p.id}`, refusal: brick }, 'officer prepare refused: the proposal would brick the page');
        return send(res, refusalStatus(brick), { error: brick.reason, refusal: brick });
      }
      const tx = proposalTx(p, sigMdHash);
      kind = 'proposal'; refStr = `proposal:${p.id}`; principal = p.page; proposalId = p.id;
      txHash = bytesToHex(tx.hash()); display = p.display; summaryHash = p.summaryHash;
    } else {
      const asked = b.principal as string | undefined;
      let stored = await storedView(ref.hash, asked);
      if (stored === undefined || (stored === null && (!asked || !d.decode))) return send(res, 404, { error: 'not found' });
      const account = stored ? stored.account : asked!;
      // ONE chain read for the status, the body every check judges, the hash check and (with no stored request) what the officer is shown
      // (review #9; VR C11 T-10): a body read separately from the one checked is not the transaction signed.
      const live = await d.chain.getPendingTx(ref.hash, account).catch(() => ({ found: false, unavailable: true } as PendingTxResult));
      if (!stored && !live.found && !live.unavailable) return send(res, 404, { error: 'not found' });
      const st = statusOf(live);
      if (st !== 'pending') return send(res, 409, { error: `transaction is ${st}` });
      if (stored) stored = (await currentView(ref.hash, asked, live)) ?? stored;
      if (vote === 'approve') {
        // EWA-F168: no approve on a CERTEN intent at or after its earliest declared leg deadline (read from the transaction the chain holds)
        // VR C06-A8: and no approve on an order this signer does not understand (read from the same transaction)
        const held = live.rawTransaction ?? { header: { principal: live.principal || account } };
        const late = legDeadlineRefusal(held, now()) ?? legOrderRefusal(held);
        if (late) {
          d.logger.warn({ audit: 'officer_prepare_refused', keyHash, page, ref: ref.hash, refusal: late }, `officer prepare refused: ${late.lastError}`);
          return send(res, 409, { error: late.lastError, reason: late.reason, ...(late.evidence ?? {}) });
        }
        // G-65: decode the body the chain holds (not a stored summary) and refuse an approve that would brick the page.
        const brick = await bodyRefusal(bodyOf(live), live.principal || account);
        if (brick) {
          d.logger.warn({ audit: 'officer_prepare_refused', keyHash, page, ref: ref.hash, refusal: brick }, 'officer prepare refused: the transaction would brick the key page');
          return send(res, refusalStatus(brick), { error: brick.reason, refusal: brick });
        }
      }
      // VR C11 T-10: the officer is handed this hash to sign only when the body the node holds for it is that transaction, approve or reject.
      // (Read after the approve checks, so a refusal the body itself earns keeps its own name.)
      const unproven = bodyHashRefusal(ref.hash, live.rawTransaction);
      if (unproven) {
        d.logger.warn({ audit: 'officer_prepare_refused', keyHash, page, ref: ref.hash, refusal: unproven.lastError }, `officer prepare refused: ${unproven.lastError}`);
        return send(res, 409, { error: unproven.lastError, reason: unproven.reason, ...unproven.evidence });
      }
      // with no stored request, the officer is shown exactly the read just checked
      const pr = stored ?? await txView(ref.hash, asked, live);
      if (!pr || 'refusal' in pr || !pr.display || !pr.summaryHash) return send(res, 404, { error: 'not found' });
      // VR C11 WP2: judged on the read just checked, so a request stored before the transaction was sent is held to it too
      const unshown = vote === 'approve' ? unshownKernelRefusal(withDecisionTransaction(pr, live.rawTransaction), live.rawTransaction) : undefined;
      if (unshown) {
        d.logger.warn({ audit: 'officer_prepare_refused', keyHash, page, ref: ref.hash, refusal: unshown }, `officer prepare refused: ${unshown.lastError}`);
        return send(res, 409, { error: unshown.lastError, reason: unshown.reason, ...unshown.evidence });
      }
      // VR C11 D1: the officer signs what `display` says and nothing else, so a kernel intent is approved only when all of it is in there. A request
      // that an older signer stored is refused by name until the next poll makes its display again (Orchestrator.refreshDisplay).
      if (vote === 'approve' && !showsKernelIntent(pr.display, live.rawTransaction, { labels: d.labels })) {
        d.logger.warn({ audit: 'officer_prepare_refused', keyHash, page, ref: ref.hash, refusal: 'kernel_display_incomplete' }, 'officer prepare refused: the stored display does not show the kernel intent');
        return send(res, 409, { error: 'kernel_display_incomplete', reason: 'refusing to approve: this is a kernel intent and the request that was shown does not say what it does; load it again in a minute' });
      }
      const locked = vote === 'approve' ? await lockedKernel(live.rawTransaction) : undefined;
      if (locked) {
        d.logger.warn({ audit: 'officer_prepare_refused', keyHash, page, ref: ref.hash, refusal: locked.error }, `officer prepare refused: ${locked.error}`);
        return send(res, locked.status, { error: locked.error, reason: locked.reason });
      }
      kind = 'transaction'; refStr = ref.hash; principal = pr.account; txHash = ref.hash; display = pr.display; summaryHash = pr.summaryHash;
      const wait = vote === 'approve' ? await oldApprovals({ txHash, principal, keyHash, page, delegators, summaryHash }) : undefined;
      if (wait) {
        d.logger.warn({ audit: 'officer_prepare_refused', keyHash, page, ref: ref.hash, refusal: wait.body.error, approveAgain: wait.body.approveAgain }, `officer prepare refused: ${wait.body.error}`);
        return send(res, wait.status, wait.body);
      }
    }

    const rec: PrepareRecord = {
      prepareId: randomUUID(), kind, ref: refStr, keyHash, ...base, principal, txHash, sigMdHash: bytesToHex(sigMdHash),
      ...(proposalId ? { proposalId } : {}), display, summaryHash, expiresAt: now() + PREPARE_TTL_MS,
    };
    prepares.set(rec.prepareId, rec);
    // G-39: persisted before it is handed out, so a restart cannot lose (or resurrect) it. A failed write is a refusal.
    try { await savePrepare(rec); }
    catch (e) {
      prepares.delete(rec.prepareId);
      d.logger.error({ prepareId: rec.prepareId, err: (e as Error).message }, 'officer intake: prepare could not be recorded');
      return send(res, 503, { error: 'prepare could not be recorded; try again' });
    }
    d.logger.info({ audit: 'officer_prepare', prepareId: rec.prepareId, ref: refStr, keyHash, page, delegators, vote, txHash }, 'officer signature prepared');
    return send(res, 200, {
      prepareId: rec.prepareId, txHash, sigMdHash: rec.sigMdHash, signerVersion: rec.signerVersion, timestamp: rec.timestamp,
      principal, display, summaryHash, expiresAt: new Date(rec.expiresAt).toISOString(),
    });
  }

  async function intakeRoute(req: http.IncomingMessage, res: http.ServerResponse) {
    if (req.method !== 'POST') return send(res, 405, { error: 'method not allowed' });
    sweep();
    const b = await readJson(req);
    if (!b) return send(res, 400, { error: 'body must be a JSON object (≤ 16 KiB)' });
    if (typeof b.prepareId !== 'string') return send(res, 400, { error: 'prepareId required' });
    const rec = prepares.get(b.prepareId);
    if (!rec) return send(res, 404, { error: 'prepare not found or expired' });
    // Single use, whatever the outcome below: a refused attempt must prepare again. The map entry goes now
    // (synchronously, so a concurrent intake cannot use it), and the persisted record before anything else:
    // if it cannot be removed, nothing is verified or submitted, so a restart can never make it usable again.
    prepares.delete(rec.prepareId);
    if (rec.expiresAt <= now()) {
      // Review #8: expired is gone from the store too, not only from memory.
      await dropPrepare(rec.prepareId).catch(logDrop('prepare', rec.prepareId));
      return send(res, 404, { error: 'prepare not found or expired' });
    }
    try { await dropPrepare(rec.prepareId); }
    catch (e) {
      d.logger.error({ prepareId: rec.prepareId, err: (e as Error).message }, 'officer intake: could not record the prepare as used; nothing submitted');
      return send(res, 503, { error: 'prepare state could not be recorded; nothing submitted' });
    }

    const reject = (reason: string) => {
      d.logger.warn({ audit: 'officer_signature_rejected', prepareId: rec.prepareId, ref: rec.ref, keyHash: rec.keyHash, reason }, 'officer signature REJECTED; nothing submitted');
      return send(res, 400, { error: SIGNATURE_INVALID });
    };

    // Echoed fields, when a client sends them, must be exactly what was prepared.
    const echo: Array<[string, unknown, (v: unknown) => boolean]> = [
      ['ref', b.ref, (v) => typeof v === 'string' && v.toLowerCase() === rec.ref],
      ['vote', b.vote, (v) => v === rec.vote],
      ['timestamp', b.timestamp, (v) => v === rec.timestamp || v === String(rec.timestamp)],
      ['signerVersion', b.signerVersion, (v) => v === rec.signerVersion],
      ['txHash', b.txHash, (v) => typeof v === 'string' && v.toLowerCase() === rec.txHash],
      ['sigMdHash', b.sigMdHash, (v) => typeof v === 'string' && v.toLowerCase() === rec.sigMdHash],
      ['keyHash', b.keyHash, (v) => typeof v === 'string' && v.toLowerCase() === rec.keyHash],
      ['publicKey', b.publicKey, (v) => typeof v === 'string' && v.toLowerCase() === bytesToHex(rec.spki)],
      ['page', b.page, (v) => typeof v === 'string' && sameUrl(v, rec.page)],
      ['principal', b.principal, (v) => typeof v === 'string' && sameUrl(v, rec.principal)],
      ['summaryHash', b.summaryHash, (v) => v === rec.summaryHash],
      ['delegators', b.delegators, (v) => Array.isArray(v) && v.length === rec.delegators.length && v.every((x, i) => typeof x === 'string' && sameUrl(x, rec.delegators[i]))],
    ];
    for (const [name, v, ok] of echo) if (v !== undefined && !ok(v)) return reject(`tampered_${name}`);

    const sigBytes = hexBytes(b.signature, 128);
    if (!sigBytes) return reject('signature_not_hex');
    // P-256: canonical DER or 64-byte r‖s; ed25519: exactly 64 bytes. The encoding is judged with the verification (step 4).
    if (rec.keyType === 'ed25519' ? sigBytes.length !== 64 : !toCanonicalDer(sigBytes)) return reject('signature_encoding');
    const der = sigBytes;

    // A proposal is claimed SYNCHRONOUSLY, before the first await below, so two concurrent intakes for the same
    // proposal cannot both pass the open check and each submit a different updateKeyPage transaction.
    let proposal: Proposal | undefined;
    if (rec.kind === 'proposal') {
      proposal = rec.proposalId ? proposals.get(rec.proposalId) : undefined;
      if (!proposal || proposal.status !== 'proposed') return reject('proposal_not_open');
      proposal.status = 'submitting';
      proposal.pendingTxHash = rec.txHash;
      proposal.submittedVia = { page: rec.page, delegators: [...rec.delegators] };
      inFlight.add(proposal.id);
    }
    let submitted = false;
    let uncertain = false;
    try {
      if (proposal) {
        // G-39: the claim (and the hash about to be submitted) is on disk before the submit.
        try { await saveProposal(proposal); }
        catch (e) {
          d.logger.error({ proposalId: proposal.id, err: (e as Error).message }, 'officer intake: proposal claim could not be recorded; nothing submitted');
          return send(res, 503, { error: 'proposal state could not be recorded; nothing submitted' });
        }
      }
      return await intakeClaimed(res, rec, der, proposal, reject, () => { submitted = true; }, () => { uncertain = true; });
    } finally {
      if (proposal) {
        inFlight.delete(proposal.id);
        // A refusal, or a submit the chain shows did NOT land, gives the proposal back. A submit whose fate
        // could not be read leaves it submitting, to be settled against the chain (reconcile) -- never
        // proposed while it might be on chain.
        if (!submitted && !uncertain && proposal.status === 'submitting') {
          proposal.status = 'proposed';
          delete proposal.pendingTxHash;
        }
        await saveProposal(proposal).catch((e) => d.logger.error({ proposalId: proposal!.id, err: (e as Error).message }, 'officer intake: could not record the proposal state'));
      }
    }
  }

  async function intakeClaimed(
    res: http.ServerResponse, rec: PrepareRecord, der: Uint8Array, proposal: Proposal | undefined,
    reject: (reason: string) => void, markSubmitted: () => void, markUncertain: () => void = () => {},
  ) {
    // 2–3. Live authority, fresh reads.
    const refusal = await checkAuthority(rec.keyHash, rec.page, rec.delegators);
    if (refusal) return reject(refusal);

    // 4. Recompute sigMdHash from the bound fields, and the tx hash for a proposal, then verify.
    const key = parseOfficerKey(rec.spki);
    if (!key || key.type !== rec.keyType || key.keyHash !== rec.keyHash) return reject('key_mismatch');
    const params = sigParams(rec);
    const sigMd = buildSigMetaHash(params);
    if (bytesToHex(sigMd) !== rec.sigMdHash) return reject('sigmd_mismatch');
    let proposalTransaction: any;
    if (proposal) {
      if (tclSummaryV1(proposal.display) !== rec.summaryHash) return reject('summary_mismatch');
      proposalTransaction = proposalTx(proposal, sigMd);
      if (bytesToHex(proposalTransaction.hash()) !== rec.txHash) return reject('tx_hash_mismatch');
    }
    const txHashBytes = hexToBytes(rec.txHash);
    const verified = verifyOfficerTxSignature(key, sigMd, txHashBytes, der);
    if (!verified) return reject('bad_signature');

    // 5. A transaction ref must still be pending at its principal.
    let rawTransaction: unknown;
    let pendingBody: { type: string; [k: string]: unknown } | undefined;
    let pendingPrincipal: string | undefined;
    if (rec.kind === 'transaction') {
      const p = await d.chain.getPendingTx(rec.txHash, rec.principal);
      const st = txReadState(p);
      if (st === 'unavailable') return send(res, 503, { error: 'transaction state unreadable; nothing submitted' });
      if (st === 'status_unknown') {
        d.logger.error({ audit: 'officer_signature_status_unknown', alarm: 'transaction_status_unknown', status: p.statusUnknown, ref: rec.ref, keyHash: rec.keyHash }, 'officer signature not submitted: the node reported a status not in the Accumulate status list');
        return send(res, 503, { error: `transaction_status_unknown: ${p.statusUnknown}; nothing submitted` });
      }
      if (st !== 'pending' || !p.rawTransaction) {
        d.logger.warn({ audit: 'officer_signature_not_pending', ref: rec.ref, keyHash: rec.keyHash }, 'officer signature not submitted: transaction no longer pending');
        return send(res, 409, { error: 'transaction is no longer pending; nothing submitted' });
      }
      rawTransaction = p.rawTransaction;
      pendingBody = bodyOf(p);
      pendingPrincipal = p.principal;
    } else {
      rawTransaction = proposalTransaction.asObject();
    }

    // 5b. G-65, at the last moment and against a fresh read: an approve must not carry a change that would
    // brick the key page it changes. Nothing is submitted on a refusal.
    if (rec.vote === 'approve' && rec.kind === 'transaction') {
      // EWA-F168, at the last moment and against the fresh read: the leg deadline may have passed since the prepare. Nothing is submitted on a refusal.
      const late = legDeadlineRefusal(rawTransaction, now());
      if (late) {
        d.logger.warn({ audit: 'officer_signature_refused', prepareId: rec.prepareId, ref: rec.ref, keyHash: rec.keyHash, refusal: late }, 'officer signature REFUSED: the intent leg deadline has passed; nothing submitted');
        return send(res, 409, { error: late.lastError, reason: late.reason, ...(late.evidence ?? {}) });
      }
    }
    if (rec.vote === 'approve') {
      const brick = proposal
        ? await proposalRefusal(proposal)
        : await bodyRefusal(pendingBody, pendingPrincipal || rec.principal);
      if (brick) {
        d.logger.warn({ audit: 'officer_signature_refused', prepareId: rec.prepareId, ref: rec.ref, keyHash: rec.keyHash, refusal: brick }, 'officer signature REFUSED: the change would brick the key page; nothing submitted');
        return send(res, refusalStatus(brick), { error: brick.reason, refusal: brick });
      }
    }

    // 5c. VR C11 T-10, against the fresh read: the body every check above judged must be the transaction the officer signed. Nothing is submitted
    // otherwise. (A proposal's transaction is built here from its record, so its hash is its own.)
    if (rec.kind === 'transaction') {
      const unproven = bodyHashRefusal(rec.txHash, rawTransaction);
      if (unproven) {
        d.logger.warn({ audit: 'officer_signature_refused', prepareId: rec.prepareId, ref: rec.ref, keyHash: rec.keyHash, refusal: unproven.lastError }, `officer signature REFUSED: ${unproven.lastError}; nothing submitted`);
        return send(res, 409, { error: unproven.lastError, reason: unproven.reason, ...unproven.evidence });
      }
    }

    // 5c2. VR C11: the officer approved what the prepare showed. When the request shows something else by now, or that was not the whole kernel intent, or
    // an approval given on an earlier display would count with this one, nothing is submitted.
    if (rec.kind === 'transaction' && rec.vote === 'approve') {
      const stored = await storedView(rec.txHash, rec.principal);
      const wait = (stored && stored.summaryHash !== rec.summaryHash) || !showsKernelIntent(rec.display, rawTransaction, { labels: d.labels })
        ? { status: 409, body: { error: 'display_changed', reason: 'what is shown for this payment has changed since it was opened; load it again and approve what it says now' } as Record<string, unknown> }
        : await oldApprovals(rec);
      if (wait) {
        d.logger.warn({ audit: 'officer_signature_refused', prepareId: rec.prepareId, ref: rec.ref, keyHash: rec.keyHash, refusal: wait.body.error, approveAgain: wait.body.approveAgain }, `officer signature REFUSED: ${wait.body.error}; nothing submitted`);
        return send(res, wait.status, wait.body);
      }
    }

    // 5c. VR T-408: read again, because the account may have changed since the approval was prepared.
    const locked = rec.kind === 'transaction' && rec.vote === 'approve' ? await lockedKernel(rawTransaction) : undefined;
    if (locked) {
      d.logger.warn({ audit: 'officer_signature_refused', prepareId: rec.prepareId, ref: rec.ref, keyHash: rec.keyHash, refusal: locked.error }, `officer signature REFUSED: ${locked.error}`);
      return send(res, locked.status, { error: locked.error, reason: locked.reason });
    }

    // 5d. VR C11: the rules are asked again, with the facts of this moment. A person's hand-off may be hours old, and a hit may have come since. A refusal
    // takes back every approval that is prepared for this payment.
    if (rec.kind === 'transaction' && rec.vote === 'approve' && d.judgeKernel) {
      const judged = await d.judgeKernel(rec.txHash, rec.delegators.length ? rec.delegators[rec.delegators.length - 1]! : rec.page, rawTransaction);
      if (!judged.ok) {
        const open = judged.retry ? [] : [...prepares.values()].filter((r) => r.kind === 'transaction' && r.txHash === rec.txHash && r.vote === 'approve');
        for (const r of open) prepares.delete(r.prepareId);
        for (const r of open) await dropPrepare(r.prepareId).catch(logDrop('prepare', r.prepareId));
        d.logger.warn({ audit: 'officer_signature_refused', prepareId: rec.prepareId, ref: rec.ref, keyHash: rec.keyHash, refusal: judged.error, detail: judged.reason, droppedPrepares: open.length }, `officer signature REFUSED: ${judged.error}; nothing submitted`);
        return send(res, judged.retry ? 503 : 409, { error: judged.error, reason: judged.reason });
      }
    }

    // 6. Submit.
    const pre = buildPreimage(txHashBytes, params);
    const sigObj = rec.delegators.length ? buildDelegatedSignatureObject(pre, verified, rec.txHash) : buildSignatureObject(pre, verified, rec.txHash);
    let sub: SubmitResult;
    // AGT-F130: the moment this intake sends the signature to the network -- the relay time a receipt states.
    const sentAt = now();
    try {
      sub = await d.chain.submit(buildSubmitEnvelope(rawTransaction, sigObj));
    } catch (e) {
      // A submit that threw got no answer from the node: its outcome is unknown, not refused.
      sub = { ok: false, error: (e as Error).message, uncertain: true };
    }
    if (!sub.ok && !sub.uncertain) {
      // The node ANSWERED with a refusal (security review 2026-10-02): that is the outcome, whatever else the
      // transaction carries -- an earlier signature by this officer is not this one. No chain read.
      d.logger.warn({ audit: 'officer_signature_submit_failed', ref: rec.ref, keyHash: rec.keyHash, vote: rec.vote, code: sub.code, err: sub.error, onChain: 'not-read' }, 'officer signature refused by the network');
      return send(res, 502, { error: 'submit_rejected', code: sub.code ?? 'error' });
    }
    if (!sub.ok) {
      // No answer is not proof the network refused it (SP-10: a 15 s timeout on a signature that landed and
      // a payment that was delivered). For a transaction ref AND a proposal, the chain decides: is THIS
      // key's signature (through these delegators, with this vote) in the transaction's signature set?
      const seen = await submitFate(rec, proposal);
      if (seen === 'unknown') {
        markUncertain();
        d.logger.warn({ audit: 'officer_signature_submit_outcome_unknown', ref: rec.ref, txHash: rec.txHash, keyHash: rec.keyHash, code: sub.code, err: sub.error, onChain: 'unknown' }, 'officer signature submit got an error and the chain cannot be read: outcome UNKNOWN (not refused)');
        return send(res, 502, { error: 'submit_outcome_unknown', code: sub.code ?? 'error', onChain: 'unknown' });
      }
      if (seen === 'absent') {
        d.logger.warn({ audit: 'officer_signature_submit_failed', ref: rec.ref, keyHash: rec.keyHash, code: sub.code, err: sub.error, onChain: 'absent' }, 'officer signature refused by the network (not on chain)');
        return send(res, 502, { error: 'submit_rejected', code: sub.code ?? 'error', onChain: 'absent' });
      }
      d.logger.warn({ audit: 'officer_signature_submit_error_but_on_chain', ref: rec.ref, txHash: rec.txHash, keyHash: rec.keyHash, err: sub.error }, 'submit reported an error, but this signature is on chain; treating it as submitted');
    }
    markSubmitted();
    if (rec.kind === 'transaction') {
      // AGT-F130: kept per prepare, and persisted, so the time survives a restart before the threshold is met. A failed write is
      // logged and does not change the answer: the signature is already on the network.
      const s: IntakeSubmission = { prepareId: rec.prepareId, txHash: rec.txHash, keyHash: rec.keyHash, page: rec.page, delegators: [...rec.delegators], vote: rec.vote, submittedAt: sentAt, timestamp: rec.timestamp, summaryHash: rec.summaryHash };
      submissions.set(s.prepareId, s);
      await (d.state?.saveIntakeRecord('submission', s.prepareId, { ...s }) ?? Promise.resolve())
        .catch((e) => d.logger.error({ prepareId: s.prepareId, txHash: s.txHash, err: (e as Error).message }, 'officer intake: could not persist the submission time; it is kept in memory only'));
    }
    if (proposal) {
      proposal.status = 'submitted'; proposal.txHash = rec.txHash; delete proposal.pendingTxHash;
      await saveProposal(proposal).catch((e) => d.logger.error({ proposalId: proposal.id, err: (e as Error).message }, 'officer intake: could not record the submitted proposal'));
      await recordProposalAwaiting(proposal, rec);
    }
    d.logger.warn({ audit: 'officer_signature_submitted', ref: rec.ref, txHash: rec.txHash, keyHash: rec.keyHash, page: rec.page, delegators: rec.delegators, vote: rec.vote }, 'OFFICER SIGNATURE SUBMITTED');

    // 7. Poll until this key's signature is recorded.
    const status = await pollLanded(rec);
    if (proposal && status === 'landed') {
      proposal.status = 'landed';
      await saveProposal(proposal).catch((e) => d.logger.error({ proposalId: proposal.id, err: (e as Error).message }, 'officer intake: could not record the landed proposal'));
    }
    if (!proposal && status === 'landed' && d.onLanded) {
      const authority = rec.delegators.length ? rec.delegators[rec.delegators.length - 1]! : rec.page;
      await d.onLanded({ txHash: rec.txHash, authority, page: rec.page, delegators: rec.delegators, keyHash: rec.keyHash, vote: rec.vote, submittedAt: sentAt, submissions: submissionsFor(rec.txHash) })
        .catch((e) => d.logger.error({ tx: rec.txHash, err: (e as Error).message }, 'could not record the landed officer signature on the request'));
    }
    return send(res, 200, { txHash: rec.txHash, status, page: rec.page, keyHash: rec.keyHash });
  }

  /**
   * A proposal on a page needing more than one signature does not execute on the initiator's signature. Record
   * it by tx hash with the proposal's own display and summaryHash (so a link carrying that hash stays valid),
   * so the next officer signs it as a transaction ref.
   */
  async function recordProposalAwaiting(p: Proposal, rec: { txHash: string; page: string; delegators: string[] }): Promise<void> {
    const txHash = rec.txHash;
    if (!d.saveAwaiting) return;
    try {
      // The threshold that governs execution is the SIGNING authority's: the outermost delegator, else the page that signed.
      const signingPage = rec.delegators.length ? rec.delegators[rec.delegators.length - 1] : rec.page;
      const st = await d.readPage(signingPage);
      if (st.threshold <= 1) return;
      const operations = p.scope === 'account-authority'
        ? accountAuthBody(p.authorityOps ?? []).operations.map((o) => ({ ...o }))
        : proposalOperations(p.operations).map((o) => ({
          type: String(o.type), ...((o.entry ?? {}) as Record<string, string>), ...(o.threshold !== undefined ? { threshold: o.threshold } : {}),
        }));
      const bodyType = bodyTypeOf(p);
      await d.saveAwaiting({
        requestId: `proposal:${p.id}`, txHash, signerUrl: p.signingPage ?? p.page, account: p.page,
        actionSummary: `${bodyType} on ${p.page} (proposal ${p.id}, awaiting further signatures)`,
        bodyType, governance: { kind: bodyType, principal: p.page, operations },
        header: { principal: p.page }, display: p.display, summaryHash: p.summaryHash,
        expiresAt: new Date(p.expiresAt).toISOString(),
      });
      d.logger.info({ proposalId: p.id, txHash, page: p.page, signingPage, threshold: st.threshold }, 'proposal transaction awaits further signatures; recorded for officer intake');
    } catch (e) {
      d.logger.error({ proposalId: p.id, txHash, err: (e as Error).message }, 'could not record proposal transaction awaiting signatures');
    }
  }

  /** Is THIS prepare's signature in the transaction's signature set? Polls up to `landed_timeout_ms`. */
  function ownSignature(rec: PrepareRecord): Promise<SubmitOutcome> {
    return awaitOwnSignature({
      ...(d.chain.getTxSignatures ? { getTxSignatures: d.chain.getTxSignatures.bind(d.chain) } : {}),
      txHash: rec.txHash, principal: rec.principal, keyHash: rec.keyHash, delegators: rec.delegators, vote: rec.vote, timestamp: rec.timestamp,
      timeoutMs: d.landedTimeoutMs, pollMs, now,
    });
  }

  /**
   * After a submit error: did the signature land? Decided from the signature set; a chain client that cannot
   * read signature sets falls back, for a proposal only, to whether its transaction exists.
   */
  async function submitFate(rec: PrepareRecord, proposal: Proposal | undefined): Promise<SubmitOutcome> {
    if (d.chain.getTxSignatures) return ownSignature(rec);
    if (proposal) {
      const s = await onChain(rec.txHash, proposal.page);
      return s === 'present' ? 'landed' : s;
    }
    return 'unknown';
  }

  async function pollLanded(rec: PrepareRecord): Promise<'landed' | 'submitted'> {
    if (!d.chain.getTxSignatures) return 'submitted';
    return (await ownSignature(rec)) === 'landed' ? 'landed' : 'submitted';
  }

  async function propose(page: string, operations: KeyPageOp[], proposer: string, scope?: ProposalScope): Promise<{ status: number; body: unknown }> {
    sweep();
    if (scope) return proposeScoped(page, operations, proposer, scope);
    if (!isPageUrl(page)) return { status: 400, body: { error: 'page must be an acc:// key page URL' } };
    if (!d.humanPages.some((h) => sameUrl(bookOf(h), bookOf(page)))) {
      return { status: 403, body: { error: 'forbidden: page is not in a book whose human page this signer serves' } };
    }
    if (proposals.size >= MAX_OPEN_PROPOSALS) return { status: 429, body: { error: 'too many open proposals' } };
    // Simulate the operations against the page as it reads now (G-65, keypage-guard.ts): refuse what the
    // network would, and anything that would leave the page unsatisfiable. The same check runs again at
    // prepare and at intake, because the page can change in the 24 hours a proposal stays open.
    for (const o of operations) {
      if (o.op === 'add-delegate' && isPageUrl(o.delegate)) return { status: 400, body: { error: 'a delegate must be a key book, not a page' } };
      if (o.op === 'rotate-key') return { status: 400, body: { error: 'operation cannot be proposed' } };
    }
    const check = await checkKeyPageChange(d.readPage, page, operationsFromKeyPageOps(operations), GOVERNED);
    if (!check.ok) {
      d.logger.warn({ audit: 'governance_proposal_refused', page, operations, proposer, refusal: check.refusal }, 'GOVERNANCE PROPOSAL REFUSED: the change would brick the page, or the page is unreadable');
      return { status: refusalStatus(check.refusal), body: { error: check.refusal.message, reason: check.refusal.reason, refusal: check.refusal } };
    }

    const display = buildProposalDisplay(page, operations, { labels: d.labels });
    const p: Proposal = {
      id: randomUUID(), page, operations, proposer, display, summaryHash: tclSummaryV1(display),
      createdAt: now(), expiresAt: now() + PROPOSAL_TTL_MS, status: 'proposed',
    };
    proposals.set(p.id, p);
    try { await saveProposal(p); }
    catch (e) {
      proposals.delete(p.id);
      d.logger.error({ proposalId: p.id, err: (e as Error).message }, 'officer intake: proposal could not be recorded');
      return { status: 503, body: { error: 'proposal could not be recorded; try again' } };
    }
    d.logger.warn({ audit: 'governance_proposal', proposalId: p.id, page, operations, proposer }, 'GOVERNANCE PROPOSAL CREATED (nothing signed or submitted)');
    return { status: 200, body: { proposalId: `proposal:${p.id}`, display, summaryHash: p.summaryHash } };
  }

  /**
   * EWA SP-07 / SP-08: an account-authority or a cross-party proposal. `page` is the PRINCIPAL (the account; the other party's page); the signing page
   * is a human page this signer serves. Judged by the same refusals the prepare and the intake apply again, against fresh reads. Nothing is signed.
   */
  async function proposeScoped(page: string, operations: KeyPageOp[], proposer: string, scope: ProposalScope): Promise<{ status: number; body: unknown }> {
    if (!accUrlOk(scope.signingPage) || !isPageUrl(scope.signingPage)) return { status: 400, body: { error: 'signingPage must be an acc:// key page URL' } };
    if (!isHumanPage(scope.signingPage)) return { status: 403, body: { error: 'forbidden: the signing page is not a human page this signer serves' } };
    if (proposals.size >= MAX_OPEN_PROPOSALS) return { status: 429, body: { error: 'too many open proposals' } };
    let refusal: ProposalRefusal | undefined;
    let display: DisplayPair[];
    if (scope.kind === 'account-authority') {
      if (operations.length) return { status: 400, body: { error: 'an account-authority proposal carries account-authority operations only' } };
      if (isPageUrl(page)) return { status: 400, body: { error: 'account must be an account URL, not a key page' } };
      if (!scope.authorityOps.length || scope.authorityOps.length > 10) return { status: 400, body: { error: 'an account-authority proposal carries 1..10 operations' } };
      refusal = await accountAuthRefusal(page, scope.signingPage, scope.authorityOps);
      display = accountAuthDisplay(page, scope.authorityOps);
    } else {
      refusal = await crossPartyRefusal(page, scope.signingPage, operations, scope.fictionalLabel);
      if (!refusal) {
        const v = await checkKeyPageChange(d.readPage, page, operationsFromKeyPageOps(operations), GOVERNED);
        if (!v.ok) refusal = v.refusal;
      }
      display = buildProposalDisplay(page, operations, { labels: d.labels });
    }
    if (refusal) {
      d.logger.warn({ audit: 'governance_proposal_refused', scope: scope.kind, page, signingPage: scope.signingPage, proposer, refusal }, `GOVERNANCE PROPOSAL REFUSED (${scope.kind})`);
      return { status: refusalStatus(refusal), body: { error: refusal.message, reason: refusal.reason, refusal } };
    }
    const p: Proposal = {
      id: randomUUID(), page, scope: scope.kind, signingPage: scope.signingPage.replace(/\/+$/, ''),
      operations: scope.kind === 'cross-party' ? operations : [],
      ...(scope.kind === 'account-authority' ? { authorityOps: scope.authorityOps } : { fictionalLabel: scope.fictionalLabel }),
      proposer, display, summaryHash: tclSummaryV1(display), createdAt: now(), expiresAt: now() + PROPOSAL_TTL_MS, status: 'proposed',
    };
    proposals.set(p.id, p);
    try { await saveProposal(p); }
    catch (e) {
      proposals.delete(p.id);
      d.logger.error({ proposalId: p.id, err: (e as Error).message }, 'officer intake: proposal could not be recorded');
      return { status: 503, body: { error: 'proposal could not be recorded; try again' } };
    }
    d.logger.warn({ audit: 'governance_proposal', scope: scope.kind, proposalId: p.id, page, signingPage: p.signingPage, operations, authorityOps: p.authorityOps, proposer }, `GOVERNANCE PROPOSAL CREATED (${scope.kind}; nothing signed or submitted)`);
    return { status: 200, body: { proposalId: `proposal:${p.id}`, display, summaryHash: p.summaryHash } };
  }

  /** SP-07: the display of an account-authority proposal, identical to what the chain record decodes to (decode/facts.ts + display.ts buildDisplay). */
  function accountAuthDisplay(account: string, ops: AccountAuthOp[]): DisplayPair[] {
    const body = accountAuthBody(ops);
    return buildDisplay({ requestId: '', txHash: '', account, actionSummary: '', expiresAt: '', bodyType: body.type, governance: extractGovernance(body, account)! }, { labels: d.labels });
  }

  /**
   * DAX-F188: withdraw a proposal no signature has been sent for. Claimed SYNCHRONOUSLY (as the intake claims `submitting`), so a
   * concurrent intake either took it first (and this refuses by name) or finds it withdrawn and submits nothing. A proposal left
   * `submitting` is settled against the chain first; one that may be on chain is never withdrawn.
   */
  async function withdraw(proposalId: string, by: string, note: string): Promise<{ status: number; body: unknown }> {
    sweep();
    const m = /^(?:proposal:)?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/.exec(proposalId.toLowerCase());
    const p = m ? proposals.get(m[1]) : undefined;
    if (!p) return { status: 404, body: { error: 'proposal not found or expired' } };
    await reconcile(p);
    const answer = (already: boolean, droppedPrepares: number): { status: number; body: ProposalWithdrawal } => ({
      status: 200,
      body: {
        proposalId: `proposal:${p.id}`, status: 'withdrawn', withdrawnBy: p.withdrawnBy!, withdrawnAt: new Date(p.withdrawnAt!).toISOString(),
        note: p.withdrawNote!, droppedPrepares, already,
      },
    });
    if (p.status === 'withdrawn') return answer(true, 0);
    if (p.status !== 'proposed' || inFlight.has(p.id)) {
      d.logger.warn({ audit: 'governance_proposal_withdraw_refused', proposalId: p.id, page: p.page, status: p.status, by }, 'GOVERNANCE PROPOSAL WITHDRAWAL REFUSED: a signature was already sent for it');
      return { status: 409, body: { error: `proposal already ${p.status}`, status: p.status } };
    }
    // the claim, before any await
    p.status = 'withdrawn'; p.withdrawnBy = by; p.withdrawnAt = now(); p.withdrawNote = note;
    const open = [...prepares.values()].filter((r) => r.kind === 'proposal' && r.proposalId === p.id);
    for (const r of open) prepares.delete(r.prepareId);
    try { await saveProposal(p); }
    catch (e) {
      // not recorded: give it back exactly as it was, open prepares included
      p.status = 'proposed'; delete p.withdrawnBy; delete p.withdrawnAt; delete p.withdrawNote;
      for (const r of open) prepares.set(r.prepareId, r);
      d.logger.error({ proposalId: p.id, err: (e as Error).message }, 'officer intake: the withdrawal could not be recorded; the proposal stays proposed');
      return { status: 503, body: { error: 'withdrawal could not be recorded; try again' } };
    }
    for (const r of open) await dropPrepare(r.prepareId).catch(logDrop('prepare', r.prepareId));
    d.logger.warn({ audit: 'governance_proposal_withdrawn', proposalId: p.id, page: p.page, by, note, droppedPrepares: open.length }, 'GOVERNANCE PROPOSAL WITHDRAWN (no signature was sent; it can no longer be prepared)');
    return answer(false, open.length);
  }

  const handle: OfficerIntakeHandler = async (req, res, url) => {
    const path = url.pathname;
    const m = /^\/relay\/officer\/pending\/([^/]+)$/.exec(path);
    if (m) return pendingRoute(req, res, url, m[1]);
    if (path === '/relay/officer-signature/prepare') return prepareRoute(req, res);
    if (path === '/relay/officer-signature') return intakeRoute(req, res);
    return send(res, 404, { error: 'not found' });
  };

  return { handle, propose, withdraw, proposals: () => [...proposals.values()], restore };
}
