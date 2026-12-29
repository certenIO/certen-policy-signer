/**
 * The signer's check of a decision record (certen.decision/v1) BEFORE any signature: the glue between the policy reply, the
 * transaction about to be signed, the world and the core's `bindDecision` (DECISION.md section 4, DE-01 to DE-09, DE-54, DE-61).
 *
 * What it does, in order:
 *   0. the PIN GATE (DE-93): a seat whose policy pin is missing, or stale (its loaded rule-set hash is not its pin), decides nothing: the refusal
 *      (`policy_pin_missing`, `policy_hash_mismatch` with cause `pin_stale`, the core name) comes before anything of the decision is read, a deny included;
 *   1. builds the request FROM THE TRANSACTION (src/binding/request.ts): a transaction that cannot be bound is refused
 *      `presented_malformed` with the reason in `detail`;
 *   2. reads the reply's `record` member: an absent record (a legacy reply) on a seat that requires binding is
 *      `decision_malformed` (detail `record_absent`); a reply whose `decision` member disagrees with the record is
 *      `decision_malformed` (detail `verb_mismatch`);
 *   3. when the transaction names a Grant, reads the head and the resolved subject from the world in ONE evaluation (before the
 *      lock: network reads never hold the journal); the counters and the age of the facts go into the consumed entry;
 *   4. calls the core inside the nonce store's exclusive step; an accepted decision has its nonce consumed (durable) before this
 *      function returns, which is before any signature. A refusal changes nothing: no consumption, no vote, no cancel.
 * A failure to read the world or to write the journal is a refusal, never an allow.
 */
import { readClaims } from './claims.js';
import { bindDecision, bindReject, rejectHash, type BindingState } from '../core/decision-binding.js';
import { HASH_RE } from '../core/bytes.js';
import { isHash } from '../core/decision-identity.js';
import { hashRequest } from '../core/hashes.js';
import { JournalError } from './journal.js';
import { DecisionRetryHeld, NonceStore } from './nonces.js';
import type { PinGate } from './pin-store.js';
import type { RefusalReceipts } from './refusals.js';
import { buildPresentedRequest, presentOptionsOf } from './request.js';
import { kernelPresented, kernelRequestOf } from './kernel-request.js';
import type { ResolvedTx } from '../types.js';
import type { BindingWorld, ResolvedSubject } from './world.js';
import type { KernelGrantChoice } from './kernel-actions.js';
import type { EvaluationStats } from './read-cache.js';

/** the ADI of an acc:// account URL (lower case), or null */
const adiOfUrl = (u: string): string | null => { const m = /^acc:\/\/([^/]+)/i.exec(u.trim()); return m ? `acc://${m[1]!.toLowerCase()}` : null; };

/** the member of the policy reply that carries the certen.decision/v1 record (INTERFACE-1 of DESIGN.md) */
export const DECISION_RECORD_MEMBER = 'record';

export interface BindingRules {
  /** the seat id of this scope */
  seat: string;
  /** identities (key or ADI) this seat authorises to decide */
  authorizedApprovers: string[];
  /** the cap on expiresAt - issuedAt, in seconds */
  maxWindowSeconds: number;
  /** the rule-set hash this seat LOADED (its configured `binding.policy_hash`); the pin step pins exactly this hash and the gate compares the pin with it (DE-93, DE-94) */
  policyHash: string;
  requireGrant: boolean;
  /** the seat setting allowRaw (DE-91): a call no typed kind describes is bound as raw only when this is the boolean true; absent means false */
  allowRaw?: boolean;
  /** the seat settlement horizon in seconds for the leaf expiry bound (DE-88): at least the validator's one hour, which is the default */
  settlementHorizonSeconds?: number;
  /** whose Grants this seat takes, and the key book that must own the grantor's accounts (both or neither) */
  grantorAdi?: string;
  grantorBook?: string;
}

export interface BindingRuntime {
  nonces: NonceStore;
  /** the persisted pin of every bound seat: the gate that comes before anything of a decision is read (DE-93) */
  pins: PinGate;
  /** where a refusal is recorded as a `binding.refused` entry (DE-97) */
  refusals: RefusalReceipts;
  /** absent: a transaction that names a Grant cannot be verified and is refused `grant_unverified` */
  world?: BindingWorld;
  nowSeconds: () => number;
}

export interface BoundDecision {
  ok: true;
  verb: 'approve' | 'deny';
  requestHash: string;
  decisionHash: string;
  nonce: string;
  grantHash: string | null;
  policyHash: string;
  /** always true: a seat with no pin decides nothing (DE-93); the field stays so a receipt says so */
  policyPinned: boolean;
  approver: string;
  seat: string;
  /** the subject the world resolved, or null when no Grant was in play */
  subject: ResolvedSubject | null;
  /** what the evaluation of the world cost and how old its facts were; null when no Grant was in play */
  facts: EvaluationStats | null;
}
/**
 * A refusal carries what a receipt can say about it (DE-97): the hash of the request the signer built from the transaction (the empty string when
 * the request could not be read as ONE request), the nonce of the decision it refused (the empty string when none could be read) and the transaction.
 */
export interface RefusalFacts { requestHash: string; nonce: string; txHash: string }
export type BindingOutcome = BoundDecision | ({ ok: false; reason: string; detail?: string; cause?: string } & RefusalFacts);

const refuse = (facts: RefusalFacts, reason: string, detail?: string, cause?: string): BindingOutcome => ({ ok: false, reason, ...(detail === undefined ? {} : { detail }), ...(cause === undefined ? {} : { cause }), ...facts });
const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** The Grant that the payment names, when it is one of this grantor: it tells Grants apart that hold the payment equally. Whether the claim is true is compared afterwards. */
function claimedGrantId(rawTransaction: unknown, grantorAdi: string): string | null {
  const read = readClaims(isObj(rawTransaction) && isObj(rawTransaction['header']) ? rawTransaction['header']['metadata'] : undefined);
  return read.state === 'claims' && read.claims.grant?.grantor === grantorAdi.toLowerCase() ? read.claims.grant.grantId : null;
}

/** How what the payment claims differs from the Grant that holds its account, or undefined. Claims that cannot be read differ. */
function claimsDiffer(rawTransaction: unknown, found: Extract<KernelGrantChoice, { ok: true }>, grantorAdi: string | undefined): string | undefined {
  const metadata = isObj(rawTransaction) && isObj(rawTransaction['header']) ? rawTransaction['header']['metadata'] : undefined;
  const read = readClaims(metadata);
  if (read.state === 'none') return undefined;
  if (read.state === 'unreadable') return `claims_unreadable ${read.why}`;
  const { grant, subject } = read.claims;
  if (grant !== undefined) {
    const f = found.grantRef;
    if (f === null || grant.grantor !== grantorAdi?.toLowerCase() || grant.grantId !== f.grantId || grant.version !== f.version || grant.grantHash !== f.grantHash) {
      return `claimed_grant_differs the payment names ${grant.grantId} version ${grant.version} of ${grant.grantor}; ${f === null ? 'no Grant of this seat holds its account' : `its account is held by ${f.grantId} version ${f.version}`}`;
    }
  }
  if (subject !== undefined && subject.adi !== found.subject) return `claimed_subject_differs the payment names ${subject.adi}, the Grant ${found.subject ?? 'nobody'}`;
  return undefined;
}

export async function verifyBinding(a: {
  reply: Record<string, unknown>;
  tx: Pick<ResolvedTx, 'txHash' | 'rawTransaction' | 'summary'>;
  rules: BindingRules;
  runtime: BindingRuntime;
  /**
   * Called after the world is read and BEFORE the nonce is consumed, with the resolved subject (or null): a reason it returns
   * stops the check without consuming anything. The pause gate uses it, so a decision is never spent while the seat or the
   * subject is paused and is still valid after a resume.
   */
  gate?: (subject: ResolvedSubject | null) => string | undefined;
}): Promise<BindingOutcome> {
  const { reply, tx, rules, runtime } = a;
  const now = runtime.nowSeconds();

  // 1. the request, from the transaction about to be signed (built first so that a refusal, the pin gate's included, can name it: building reads
  //    nothing of the decision)
  // VR T-217: a payment from a kernel account is bound from its own entry (kernel-request.ts)
  const kernel = kernelRequestOf(tx);
  const built = kernel === undefined ? buildPresentedRequest(tx, presentOptionsOf(rules)) : kernelPresented(kernel, rules.allowRaw === true);
  const control = kernel?.ok === true && kernel.binding.control;
  const rec = reply[DECISION_RECORD_MEMBER];
  const txHash = '0x' + tx.txHash.replace(/^0x/, '').toLowerCase();
  const requestHash = built.ok && built.value.legCount === 1 ? hashRequest(built.value.request) : '';
  // a nonce without the request it was presented for names nothing: it is carried only beside a request hash
  const nonce = requestHash !== '' && isObj(rec) && typeof rec['nonce'] === 'string' && isHash(rec['nonce']) ? rec['nonce'] : '';
  const rfacts: RefusalFacts = { requestHash, nonce, txHash: HASH_RE.test(txHash) ? txHash : '' };

  // 0. the pin gate (DE-93): before anything of the step is read
  const pin = runtime.pins.gate(rules.seat);
  if (!pin.ok) return refuse(rfacts, pin.reason, undefined, pin.cause);
  // T-437 (DE-118, DE-119): the denial of a transaction that is no payment this seat can bind, for example what a stranger parks on an account. This signer has just found that for itself;
  // a payment goes on below, and so does everything that is not a denial of exactly this transaction.
  if ((!built.ok || built.value.legCount !== 1) && rfacts.txHash !== '' && reply['decision'] === 'deny' && isObj(rec) && rec['requestHash'] === rejectHash(rfacts.txHash)) {
    return rejectWhole({ rec, rules, runtime, now, pinned: pin.pin, gate: a.gate, facts: { requestHash: rec['requestHash'], nonce: isHash(rec['nonce']) ? rec['nonce'] : '', txHash: rfacts.txHash } });
  }
  if (!built.ok) return refuse(rfacts, built.reason ?? 'presented_malformed', built.detail);
  const { request, principal } = built.value;
  let { grantRef, grantRefHash, assertedSubject } = built.value;
  // AGT-5 (finding AGT-F58, the signer's twin of the Console's AGT-F53): an intent that names NO subject, from an account of an ADI other than the
  // configured grantor (an agent paying from its own key-less account), is claimed for that payer ADI: the transaction principal, which Accumulate
  // authenticated. The claim is still resolved ONLY through the grantor's registry and the subject's acceptance (the world), and the core still
  // refuses a resolved subject that is not the Grant head's. An intent that names a subject keeps its own claim; one from the grantor's own
  // account that names none has none (subject_unproven, as before).
  const payerAdi = principal === null ? null : adiOfUrl(principal);
  // DAX-F126: a seat with no configured grantor takes the PAYER's Grants (the Console's default, engine.ts grantorAdi = payerAdi)
  const grantorAdi = rules.grantorAdi ?? payerAdi ?? undefined;
  const grantorBook = rules.grantorAdi === undefined ? null : rules.grantorBook ?? null;
  // VR T-217: its entry names no Grant and no subject: the Grant that names its account holds it, chosen as the decision service chooses it. A refusal to sign
  // needs no Grant; an approval of a payment whose Grant is not known is not signed.
  if (kernel?.ok && !control) {
    let choice: KernelGrantChoice | undefined;
    try {
      if (grantorAdi !== undefined && (rules.grantorAdi === undefined || grantorBook !== null)) choice = await runtime.world?.kernelGrant?.({ grantorAdi, grantorBook, actions: kernel.binding.actions, claimed: claimedGrantId(tx.rawTransaction, grantorAdi) });
    } catch (e) {
      choice = { ok: false, reason: 'kernel_grants_unreadable', detail: (e as Error).message };
    }
    if (choice?.ok) {
      grantRef = choice.grantRef;
      grantRefHash = choice.grantRef?.grantHash ?? null;
      // VF-26: the payment may say itself which Grant and which subject it is for. The seat does not take that word, and does not sign beside it either:
      // an approval of a payment that names another Grant or subject than the one found here would confirm a false claim.
      const differs = reply['decision'] === 'deny' ? undefined : claimsDiffer(tx.rawTransaction, choice, grantorAdi);
      if (differs !== undefined) return refuse(rfacts, 'grant_unverified', differs);
      if (choice.subject !== null && payerAdi !== null && payerAdi === grantorAdi?.toLowerCase()) assertedSubject = { adi: choice.subject, assertedBy: payerAdi };
    } else if (reply['decision'] !== 'deny') return refuse(rfacts, 'grant_unverified', choice === undefined ? 'no_world_configured' : `${choice.reason} ${choice.detail}`);
  }
  const claim = assertedSubject ?? (payerAdi !== null && grantorAdi !== undefined && payerAdi !== grantorAdi.toLowerCase() ? { adi: payerAdi, assertedBy: payerAdi } : null);
  // DE-76: a legCount other than 1 is refused by the core (multi_leg_unsupported) after the presented transaction is read, so a
  // multi-leg intent never reaches the world: the refusal is the first thing it gets

  // 2. the record
  // (a multi-leg intent is refused by the core BEFORE it reads the decision, DE-76: the record is not looked at for it)
  if (built.value.legCount === 1) {
    if (rec === undefined || rec === null) return refuse(rfacts, 'decision_malformed', 'record_absent');
    if (isObj(rec) && typeof rec['decision'] === 'string' && rec['decision'] !== reply['decision']) return refuse(rfacts, 'decision_malformed', 'verb_mismatch');
  }

  // 3. the world, only when the transaction names a Grant (a seat without a Grant requirement and a transaction without one
  //    need no head and no subject: DE-61); the core compares the claim with the head, never the other way round
  let head: { hash: string; subject: ResolvedSubject; grant: unknown } | null = null;
  let facts: EvaluationStats | null = null;
  let headDetail: string | undefined;
  let subject: ResolvedSubject | null = null;
  let subjectDetail: string | undefined;
  if (grantRef !== null) {
    if (runtime.world === undefined || grantorAdi === undefined || (rules.grantorAdi !== undefined && grantorBook === null)) {
      headDetail = grantorAdi === undefined ? 'no_grantor_resolved' : rules.grantorAdi !== undefined && grantorBook === null ? 'no_grantor_configured' : 'no_world_configured';
    } else {
      try {
        const w = await runtime.world.establish({ grantorAdi, grantorBook, grantId: grantRef.grantId, asserted: claim });
        facts = w.stats ?? null;
        if (w.head.ok) head = w.head.value;
        else headDetail = w.head.detail;
        if (head !== null) {
          if (w.subject === null) subjectDetail = 'no_asserted_subject';
          else if (w.subject.ok) subject = w.subject.value;
          else subjectDetail = w.subject.detail;
        }
      } catch (e) {
        headDetail = `world_error:${(e as Error).message}`;
      }
    }
  }

  // VF-26: the type that the payment gives its subject has to be the one in the Grant that was just read; without a head the core refuses below
  const said = kernel?.ok && !control && reply['decision'] !== 'deny' ? readClaims((tx.rawTransaction as { header?: { metadata?: unknown } }).header?.metadata) : null;
  if (said?.state === 'claims' && said.claims.subject && head !== null && said.claims.subject.type !== head.subject.type) {
    return refuse(rfacts, 'grant_unverified', `claimed_subject_differs the payment calls ${said.claims.subject.adi} ${said.claims.subject.type}, the Grant ${head.subject.type}`);
  }

  const base: Omit<BindingState, 'consumed'> = {
    // VR T-217: no Grant can name a change of who controls the account (DE-114), and it is no call that nobody understands: people read it and decide it
    requireGrant: rules.requireGrant && !control,
    grantHeadHash: head === null ? null : head.hash,
    grantHeadSubject: head === null ? null : { ...head.subject },
    expectedPolicyHash: pin.pin,
    allowRaw: rules.allowRaw === true || control,
    authorizedApprovers: [...rules.authorizedApprovers],
    maxWindowSeconds: rules.maxWindowSeconds,
  };
  const presented = { request, legCount: built.value.legCount, grantRefHash, seat: rules.seat, subject: subject === null ? null : { ...subject } };

  const stop = a.gate?.(subject);
  if (stop !== undefined) return refuse(rfacts, stop);

  // 4. the core, with the nonce consumed (durable) inside the same exclusive step
  return consuming(runtime, rfacts, (consumed) => {
    const r = bindDecision({ state: { ...base, consumed }, now, decision: rec, presented });
    if (!r.ok) {
      const detail = r.detail ?? (r.reason === 'grant_unverified' ? headDetail : r.reason === 'subject_unproven' ? subjectDetail : undefined);
      return { result: refuse(rfacts, r.reason, detail) };
    }
    return {
      result: {
        ok: true, verb: r.verb, requestHash: r.requestHash, decisionHash: r.decisionHash, nonce: r.nonce, grantHash: r.grantHash,
        policyHash: r.policyHash, policyPinned: r.policyPinned, approver: r.approver, seat: r.seat, subject, facts,
      },
      consume: { requestHash: r.requestHash, nonce: r.nonce, ...(facts === null ? {} : { extra: { facts: factsRecord(facts) } }) },
    };
  });
}

/** The only thing that can come of it is a bound denial, so the only signature is a reject vote. No Grant and no subject are read: neither is a reason not to refuse (DE-115). */
async function rejectWhole(a: { rec: Record<string, unknown>; rules: BindingRules; runtime: BindingRuntime; now: number; pinned: string; gate: ((subject: null) => string | undefined) | undefined; facts: RefusalFacts }): Promise<BindingOutcome> {
  const { rec, rules, runtime, facts } = a;
  if (rec['decision'] !== 'deny') return refuse(facts, 'decision_malformed', 'verb_mismatch');
  const stop = a.gate?.(null);
  if (stop !== undefined) return refuse(facts, stop);
  const state: Omit<BindingState, 'consumed'> = {
    requireGrant: rules.requireGrant, grantHeadHash: null, grantHeadSubject: null, expectedPolicyHash: a.pinned, authorizedApprovers: [...rules.authorizedApprovers], maxWindowSeconds: rules.maxWindowSeconds,
  };
  return consuming(runtime, facts, (consumed) => {
    const r = bindReject({ state: { ...state, consumed }, now: a.now, decision: rec, presented: { txHash: facts.txHash, seat: rules.seat } });
    if (!r.ok) return { result: refuse(facts, r.reason, r.detail) };
    return {
      result: { ok: true, verb: 'deny', requestHash: r.requestHash, decisionHash: r.decisionHash, nonce: r.nonce, grantHash: null, policyHash: r.policyHash, policyPinned: r.policyPinned, approver: r.approver, seat: r.seat, subject: null, facts: null },
      consume: { requestHash: r.requestHash, nonce: r.nonce },
    };
  });
}

/** One exclusive step of the nonce store: what it cannot write, or does not take again yet, is a refusal by name. */
async function consuming(runtime: BindingRuntime, facts: RefusalFacts, decide: Parameters<typeof runtime.nonces.consumeWith<BindingOutcome>>[0]): Promise<BindingOutcome> {
  try {
    return await runtime.nonces.consumeWith<BindingOutcome>(decide);
  } catch (e) {
    // DAX-F191b: a released decision presented inside its wait: nothing consumed, nothing written; the caller withholds and says so
    if (e instanceof DecisionRetryHeld) return refuse(facts, 'decision_retry_held', `attempt ${e.attempt} retry_after ${e.retryAfter}`);
    if (e instanceof JournalError) return refuse(facts, e.reason === 'decision_replayed' ? 'decision_replayed' : 'decision_not_recorded', e.reason === 'decision_replayed' ? undefined : `${e.reason}${e.detail ? ' ' + e.detail : ''}`);
    throw e;
  }
}

/** The age and cost of the facts a decision was bound on, as the journal records them (integers only): the bound a reader can state. */
export function factsRecord(f: EvaluationStats): Record<string, number> {
  return { queries: f.queries, hits: f.cacheHits, misses: f.cacheMisses, maxFactAgeMs: Math.round(f.maxFactAgeMs), ttlMs: f.ttlMs };
}
