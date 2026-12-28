/**
 * The `issuanceDeclared` predicate's facts and binding. EWA-3 (FICTIONAL tcl98 lab).
 *
 * PURE. No I/O: the seat's issuance declarations and the token's `referenceUsed` answers are gathered by
 * `src/service/facts.ts` and handed in through `PolicyContext.issuances`, exactly as registrations are.
 *
 * ── DECODED FACTS, NEVER PROSE ────────────────────────────────────────────────────────────────────
 *
 * Everything is read from the STRUCTURED `calldataDecoded`: one `LegCall` per contract-call leg, decoded by
 * the signer against the ABI pinned for that leg's (chainId, target). A request that carries only the prose
 * form makes this predicate UNKNOWN, never true and never quietly false.
 *
 * ── WHAT "DECLARED" MEANS ─────────────────────────────────────────────────────────────────────────
 *
 * True only when the request has at least one decoded call, EVERY decoded call is the token's
 * `mint(address,uint256,bytes32)` on a pinned target, and for every call:
 *   - this seat holds an `issuance/v1` for the same (chainId, token, issuanceRef = ledgerRef);
 *   - that declaration names exactly the call's holder (`to`) and exactly the call's amount;
 *   - the token reports the reference as NOT yet used (a declared issuance is spent once);
 * and the request's priced values are exactly the mint amounts (no native value, nothing unpriced).
 * Whether the holder is a REGISTERED holder is a separate fact the rule set combines with this one
 * (`payeeHolderStatus: { eq: Active }` reads the token's holderStatus(to) through the relay).
 *
 * ── THE BOUND MINT (EWA-F132, DECISION.md DE-117) ────────────────────────────────────────────────
 *
 * A request that carries the signer's `binding` is decided only as the BOUND call: the gatherer
 * (`src/binding/mint.ts`, the core's own wire parser and decoder) authenticates the execution against the
 * binding's commitment and reads the bound mint (kind `token.mint`, the holder, the amount, and the ledger
 * reference recomputed from the authenticated calldata), and hands it in as `IssuanceFact.bound`. The
 * predicate is then true only when there is exactly ONE decoded mint and the bound mint names exactly its
 * chain, token, holder, amount and reference; a binding of another kind (raw included), an execution
 * that does not authenticate, or any member that differs is false BY NAME; a bound mint that was not read
 * is unknown (pending), never true. A request without a binding is decided from the decoded calls as
 * before (a seat that requires binding never issues a decision for it: the engine pends it,
 * `binding_absent`).
 */
import type { LegCall, PolicyRequest } from '../contract/signer-types.js';
import { parseAmount } from './amount.js';

export const MINT_FUNCTION = 'mint';
export const MINT_SIGNATURE = 'mint(address,uint256,bytes32)';

/** One stored declaration, as the evaluator sees it. Lowercase; amount a canonical decimal string. */
export interface DeclaredIssuance {
  issuanceHash: string;
  issuanceRef: string;
  chainId: number;
  token: string;
  holder: string;
  amountMinor: string;
  declaredBy: string;
}

/**
 * What the service found. `ok` carries this seat's declaration for each reference the calls name (a
 * reference with no declaration is absent) and, per reference (lowercase), whether the token already
 * recorded it. `error` means a lookup failed: the predicate is unknown (pending). Absent: not consulted.
 */
export type IssuanceFact =
  | { status: 'ok'; declarations: readonly DeclaredIssuance[]; referenceUsed: Readonly<Record<string, boolean>>; bound?: BoundMint }
  | { status: 'error'; detail: string };

/**
 * What the signer's binding of the request says, read by the gatherer with the core (EWA-F132, DE-117):
 *   none     the request carries no binding;
 *   mint     the binding is the request kind token.mint, its execution authenticates against the commitment, and the core decoder reads the
 *            authenticated calldata as exactly the bound holder and amount; `issuanceRef` is the ledger reference recomputed from those bytes;
 *   refused  the binding is of another kind, its execution does not authenticate, or the bytes say another mint than the binding (clause names it);
 *   unread   the binding is there but what it binds could not be read (no execution was sent): unknown.
 * Lowercase; amount a canonical decimal string.
 */
export type BoundMint =
  | { status: 'none' }
  | { status: 'mint'; chainId: number; token: string; holder: string; amountMinor: string; issuanceRef: string; source: string }
  | { status: 'refused'; clause: string }
  | { status: 'unread'; clause: string };

/** One decoded mint call. */
export interface IssuanceCall {
  legIndex: number;
  chainId: number;
  token: string;
  holder: string;
  amountMinor: string;
  issuanceRef: string;
}

export type IssuanceCalls =
  | { kind: 'none'; clause: string }
  | { kind: 'undecoded'; clause: string }
  | { kind: 'other'; clause: string }
  /** `bindingPresent`: the request carries the signer's binding, so it is decided only as the bound call (EWA-F132) */
  | { kind: 'calls'; calls: IssuanceCall[]; bindingPresent: boolean };

const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const AMOUNT_RE = /^(0|[1-9][0-9]{0,77})$/;
const REF_RE = /^0x[0-9a-fA-F]{64}$/;

function plain(x: unknown): x is Record<string, unknown> {
  return typeof x === 'object' && x !== null && !Array.isArray(x);
}

/** The request's decoded calls, if and only if every one is a well-formed mint on a pinned target. */
export function issuanceCallsOf(req: PolicyRequest): IssuanceCalls {
  const raw: unknown = req.calldataDecoded;
  if (typeof raw === 'string') {
    return raw.trim() === ''
      ? { kind: 'none', clause: 'the transaction carries no decoded call' }
      : { kind: 'undecoded', clause: 'the calldata was not decoded against a pinned ABI (only a description was sent), so the calls cannot be read' };
  }
  if (raw === undefined || raw === null) return { kind: 'none', clause: 'the transaction carries no decoded call' };
  if (!Array.isArray(raw)) return { kind: 'other', clause: 'the decoded calldata is not a list of calls' };
  if (raw.length === 0) return { kind: 'none', clause: 'the transaction carries no decoded call' };

  const calls: IssuanceCall[] = [];
  const seen = new Set<number>();
  for (let i = 0; i < raw.length; i++) {
    const l: unknown = raw[i];
    const where = plain(l) && typeof l['legIndex'] === 'number' ? `leg ${l['legIndex']}` : `call ${i}`;
    if (!plain(l) || typeof l['target'] !== 'string' || !Number.isSafeInteger(l['legIndex']) || (l['legIndex'] as number) < 0 || !plain(l['args'])) {
      return { kind: 'other', clause: `${where} is not a readable decoded call` };
    }
    const leg = l as unknown as LegCall;
    if (seen.has(leg.legIndex)) return { kind: 'other', clause: `${where} appears twice among the decoded calls` };
    seen.add(leg.legIndex);
    if (leg.function !== MINT_FUNCTION || leg.signature !== MINT_SIGNATURE) {
      const fn = typeof leg.function === 'string' && leg.function !== '' ? leg.function : 'an undecoded function';
      return { kind: 'other', clause: `${where} calls ${fn}, not ${MINT_SIGNATURE}` };
    }
    if (typeof leg.abi !== 'string' || leg.abi.trim() === '') return { kind: 'other', clause: `${where} was not decoded against a pinned ABI` };
    if (typeof leg.chainId !== 'number' || !Number.isSafeInteger(leg.chainId) || leg.chainId < 1) return { kind: 'other', clause: `${where} names no chain id` };
    if (!ADDRESS_RE.test(leg.target)) return { kind: 'other', clause: `${where} has a call target that is not an address` };
    const argKeys = Object.keys(leg.args);
    const to = leg.args['to'];
    const amount = leg.args['amount'];
    const ref = leg.args['ledgerRef'];
    if (argKeys.length !== 3 || typeof to !== 'string' || !ADDRESS_RE.test(to) || typeof amount !== 'string' || !AMOUNT_RE.test(amount) || typeof ref !== 'string' || !REF_RE.test(ref)) {
      return { kind: 'other', clause: `${where} does not carry exactly a holder address, an amount and a bytes32 ledger reference` };
    }
    calls.push({ legIndex: leg.legIndex, chainId: leg.chainId, token: leg.target.toLowerCase(), holder: to.toLowerCase(), amountMinor: amount, issuanceRef: ref.toLowerCase() });
  }

  // The request's priced values must be exactly the mint amounts: no native value rides along, and no leg
  // the signer could not price.
  const unpriced = req.unpricedLegs;
  if (unpriced !== undefined && unpriced !== 0) return { kind: 'other', clause: 'the transaction moves value the signer could not price' };
  const amounts = req.values !== undefined && req.values.length > 0 ? req.values : req.value !== undefined ? [req.value] : [];
  const expected = calls.map((c) => BigInt(c.amountMinor)).filter((v) => v !== 0n).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const priced: bigint[] = [];
  for (const a of amounts) {
    const v = parseAmount(a);
    if (v === null) return { kind: 'other', clause: `the transaction carries a value that is not an amount (${JSON.stringify(a)})` };
    if (v !== 0n) priced.push(v);
  }
  priced.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  if (priced.length !== expected.length || priced.some((v, i) => v !== expected[i])) {
    return { kind: 'other', clause: `the transaction moves ${priced.map(String).join(', ') || 'nothing'}, not exactly the minted ${expected.map(String).join(', ') || 'nothing'}` };
  }
  return { kind: 'calls', calls, bindingPresent: req.binding !== undefined };
}

/**
 * The bound mint against the decoded calls (EWA-F132, DE-117): null when they agree (or the request carries no binding), else the binding
 * outcome that names why not. Exactly one decoded mint, and every member of the bound call equal to it.
 */
function boundMismatch(calls: Extract<IssuanceCalls, { kind: 'calls' }>, bound: BoundMint | undefined): IssuanceBinding | null {
  if (!calls.bindingPresent) return null;
  if (bound === undefined) return { status: 'unknown', clause: 'the bound request of the mint was not read, so the declared issuance cannot be tied to the exact call' };
  if (bound.status === 'none') return { status: 'unknown', clause: 'the request carries a binding the gatherer did not see, so the declared issuance cannot be tied to the exact call' };
  if (bound.status === 'unread') return { status: 'unknown', clause: bound.clause };
  if (bound.status === 'refused') return { status: 'unbound', clause: bound.clause };
  if (calls.calls.length !== 1) return { status: 'unbound', clause: `the transaction mints in ${calls.calls.length} legs, but a mint is bound and decided one leg at a time` };
  const c = calls.calls[0]!;
  const differs = (member: string, bound: string, decoded: string): IssuanceBinding => ({ status: 'unbound', clause: `the bound mint names ${member} ${bound}, but the decoded call names ${decoded}` });
  if (bound.chainId !== c.chainId) return differs('chain', String(bound.chainId), String(c.chainId));
  if (bound.token !== c.token) return differs('token', bound.token, c.token);
  if (bound.holder !== c.holder) return differs('holder', bound.holder, c.holder);
  if (BigInt(bound.amountMinor) !== BigInt(c.amountMinor)) return differs('amount', bound.amountMinor, c.amountMinor);
  if (bound.issuanceRef !== c.issuanceRef) return differs('ledger reference', bound.issuanceRef, c.issuanceRef);
  return null;
}

export type IssuanceBinding =
  | { status: 'unknown'; clause: string }
  | { status: 'unbound'; clause: string }
  | { status: 'bound'; clause: string; matches: Array<{ legIndex: number; declaration: DeclaredIssuance }> };

const short = (h: string): string => `${h.slice(0, 12)}…`;

/** Bind every decoded mint call to this seat's declaration for its reference, and refuse a used reference. */
export function bindIssuances(calls: IssuanceCalls, fact: IssuanceFact | undefined): IssuanceBinding {
  if (calls.kind === 'undecoded') return { status: 'unknown', clause: calls.clause };
  if (calls.kind === 'none' || calls.kind === 'other') return { status: 'unbound', clause: calls.clause };
  if (fact === undefined) return { status: 'unknown', clause: 'issuance declarations were not consulted' };
  if (fact.status === 'error') return { status: 'unknown', clause: `issuance declarations or the token's reference record could not be read (${fact.detail})` };
  // EWA-F132: a bound request is decided only as the bound call
  const mismatch = boundMismatch(calls, fact.bound);
  if (mismatch !== null) return mismatch;

  const refs = new Set<string>();
  const matches: Array<{ legIndex: number; declaration: DeclaredIssuance }> = [];
  for (const c of calls.calls) {
    if (refs.has(c.issuanceRef)) return { status: 'unbound', clause: `leg ${c.legIndex} mints under ${short(c.issuanceRef)} a second time in one transaction` };
    refs.add(c.issuanceRef);
    const d = fact.declarations.find((x) => x.chainId === c.chainId && x.token.toLowerCase() === c.token && x.issuanceRef.toLowerCase() === c.issuanceRef);
    if (!d) return { status: 'unbound', clause: `leg ${c.legIndex} mints ${c.amountMinor} to ${c.holder} under ${short(c.issuanceRef)} on ${c.chainId}:${c.token}, and no issuance with that reference is declared to this seat` };
    if (d.holder.toLowerCase() !== c.holder) return { status: 'unbound', clause: `leg ${c.legIndex} mints to ${c.holder}, but this seat's issuance ${short(d.issuanceRef)} (${short(d.issuanceHash)}) declares holder ${d.holder}` };
    if (BigInt(d.amountMinor) !== BigInt(c.amountMinor)) return { status: 'unbound', clause: `leg ${c.legIndex} mints ${c.amountMinor}, but this seat's issuance ${short(d.issuanceRef)} (${short(d.issuanceHash)}) declares ${d.amountMinor}` };
    const used = fact.referenceUsed[c.issuanceRef];
    if (used === undefined) return { status: 'unknown', clause: `whether the token already used reference ${short(c.issuanceRef)} was not read` };
    if (used) return { status: 'unbound', clause: `leg ${c.legIndex}: the token already recorded issuance reference ${short(c.issuanceRef)}; a declared issuance is spent once` };
    matches.push({ legIndex: c.legIndex, declaration: d });
  }
  return {
    status: 'bound',
    matches,
    clause: matches.length === 1
      ? `the mint was declared to this seat as issuance ${short(matches[0]!.declaration.issuanceRef)} by ${matches[0]!.declaration.declaredBy}, for exactly this holder and amount, and the reference is unused`
      : `all ${matches.length} mints match this seat's issuance declarations exactly, and their references are unused`,
  };
}
