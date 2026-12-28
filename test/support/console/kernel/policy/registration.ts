/**
 * The `registrationDeclared` predicate's facts and binding. Phase 9, gap G-52 (FICTIONAL tcl1 lab).
 *
 * PURE. No I/O: the seat's declarations are gathered by `src/service/facts.ts` and handed in through
 * `PolicyContext.registrations`, exactly as instruction declarations are.
 *
 * ── DECODED FACTS, NEVER PROSE ────────────────────────────────────────────────────────────────────
 *
 * Everything here is read from `PolicyRequest.calldataDecoded` in its STRUCTURED form: one `LegCall` per
 * contract-call leg, produced by the signer's decoder from the ABI pinned for that leg's (chainId,
 * target). The function name, the signature and the `args` are what the pinned ABI says the calldata
 * bytes mean; the submitter chooses the bytes, not the label. The STRING form of `calldataDecoded` is a
 * sentence written for a human (and the thing `calldata` and `bodyType` refuse to read), so a request
 * that carries only the string makes this predicate UNKNOWN — never true, and never quietly false.
 *
 * ── WHAT "DECLARED" MEANS ─────────────────────────────────────────────────────────────────────────
 *
 * True only when the request has at least one decoded call, EVERY decoded call is FDBUSD-style
 * `setHolderStatus(address,uint8)` on a pinned target, the request moves no value, and for every call the
 * seat's CURRENT declaration for that (chainId, token, holder) names the same status. "Current" is the
 * most recently declared registration for that holder on that token: a newer declaration supersedes an
 * older one, so an old `Active` declaration cannot be replayed after the holder was declared `Suspended`.
 */
import type { LegCall, PolicyRequest } from '../contract/signer-types.js';
import { parseAmount } from './amount.js';

/** The statuses a registration may declare. `None` is FDBUSD's unregistered state and is never declared. */
export const REGISTRATION_STATUSES = ['Active', 'Suspended', 'Closed'] as const;
export type RegistrationStatus = (typeof REGISTRATION_STATUSES)[number];

/** FDBUSD `enum HolderStatus { None, Active, Suspended, Closed }`, as the uint8 the decoder emits in decimal. */
export const HOLDER_STATUS_BY_CODE: Readonly<Record<string, 'None' | RegistrationStatus>> = {
  '0': 'None', '1': 'Active', '2': 'Suspended', '3': 'Closed',
};

export const SET_HOLDER_STATUS_FUNCTION = 'setHolderStatus';
export const SET_HOLDER_STATUS_SIGNATURE = 'setHolderStatus(address,uint8)';

/** One stored declaration, as the evaluator sees it. Addresses are lowercase. */
export interface DeclaredRegistration {
  registrationHash: string;
  registrationRef: string;
  chainId: number;
  token: string;
  holder: string;
  status: RegistrationStatus;
  declaredBy: string;
}

/**
 * What the service found. `ok` carries the CURRENT declaration for each (chainId, token, holder) the
 * request's calls name (at most one each); a key with no declaration is simply absent. `error` means the
 * lookup failed, which makes the predicate unknown (pending). Absent from the context: not consulted.
 */
export type RegistrationFact =
  | { status: 'ok'; declarations: readonly DeclaredRegistration[] }
  | { status: 'error'; detail: string };

/** One decoded `setHolderStatus` call. */
export interface RegistrationCall {
  legIndex: number;
  chainId: number;
  /** The call target, lowercase: the token contract. */
  token: string;
  holder: string;
  status: 'None' | RegistrationStatus;
}

export type RegistrationCalls =
  /** No decoded call at all (no calldata): nothing is a declared registration. */
  | { kind: 'none'; clause: string }
  /** Calldata present only as prose (the string form): the calls cannot be read, so unknown. */
  | { kind: 'undecoded'; clause: string }
  /** At least one call, or the request as a whole, is not a pure set of setHolderStatus calls. */
  | { kind: 'other'; clause: string }
  | { kind: 'calls'; calls: RegistrationCall[] };

const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const UINT_RE = /^[0-9]{1,3}$/;

function plain(x: unknown): x is Record<string, unknown> {
  return typeof x === 'object' && x !== null && !Array.isArray(x);
}

/**
 * The request's decoded calls, if and only if every one is a well-formed setHolderStatus on a pinned
 * target and the request moves no value.
 *
 * Counted against the RAW array, not `decodedLegsOf` (which drops entries it cannot read): the signer
 * emits one LegCall per leg that carries calldata, so an entry that is not a readable LegCall is a leg
 * with calldata this predicate cannot vouch for, and the counts no longer agree. That is `other`.
 */
export function registrationCallsOf(req: PolicyRequest): RegistrationCalls {
  const raw: unknown = req.calldataDecoded;
  if (typeof raw === 'string') {
    return raw.trim() === ''
      ? { kind: 'none', clause: 'the transaction carries no decoded call' }
      : { kind: 'undecoded', clause: 'the calldata was not decoded against a pinned ABI (only a description was sent), so the calls cannot be read' };
  }
  if (raw === undefined || raw === null) return { kind: 'none', clause: 'the transaction carries no decoded call' };
  if (!Array.isArray(raw)) return { kind: 'other', clause: 'the decoded calldata is not a list of calls' };
  if (raw.length === 0) return { kind: 'none', clause: 'the transaction carries no decoded call' };

  const calls: RegistrationCall[] = [];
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
    if (leg.function !== SET_HOLDER_STATUS_FUNCTION || leg.signature !== SET_HOLDER_STATUS_SIGNATURE) {
      const fn = typeof leg.function === 'string' && leg.function !== '' ? leg.function : 'an undecoded function';
      return { kind: 'other', clause: `${where} calls ${fn}, not ${SET_HOLDER_STATUS_SIGNATURE}` };
    }
    if (typeof leg.abi !== 'string' || leg.abi.trim() === '') {
      return { kind: 'other', clause: `${where} was not decoded against a pinned ABI` };
    }
    if (typeof leg.chainId !== 'number' || !Number.isSafeInteger(leg.chainId) || leg.chainId < 1) {
      return { kind: 'other', clause: `${where} names no chain id` };
    }
    if (!ADDRESS_RE.test(leg.target)) return { kind: 'other', clause: `${where} has a call target that is not an address` };
    const argKeys = Object.keys(leg.args);
    const holder = leg.args['holder'];
    const code = leg.args['status'];
    if (argKeys.length !== 2 || typeof holder !== 'string' || !ADDRESS_RE.test(holder) || typeof code !== 'string' || !UINT_RE.test(code)) {
      return { kind: 'other', clause: `${where} does not carry exactly a holder address and a status` };
    }
    const status = HOLDER_STATUS_BY_CODE[String(Number(code))];
    if (status === undefined || String(Number(code)) !== code) {
      return { kind: 'other', clause: `${where} sets holder status ${JSON.stringify(code)}, which is not a FDBUSD HolderStatus` };
    }
    calls.push({ legIndex: leg.legIndex, chainId: leg.chainId, token: leg.target.toLowerCase(), holder: holder.toLowerCase(), status });
  }

  // A holder-status change moves nothing. Any leg that moves value — a priced amount above zero, or a
  // leg the signer could not price — is not a registration, whatever its calls say.
  const unpriced = req.unpricedLegs;
  if (unpriced !== undefined && unpriced !== 0) return { kind: 'other', clause: 'the transaction moves value the signer could not price' };
  const amounts = req.values !== undefined && req.values.length > 0 ? req.values : req.value !== undefined ? [req.value] : [];
  for (const a of amounts) {
    const v = parseAmount(a);
    if (v === null || v !== 0n) return { kind: 'other', clause: `the transaction moves value (${JSON.stringify(a)}), which a holder registration does not` };
  }
  return { kind: 'calls', calls };
}

export type RegistrationBinding =
  | { status: 'unknown'; clause: string }
  | { status: 'unbound'; clause: string }
  | { status: 'bound'; clause: string; matches: Array<{ legIndex: number; declaration: DeclaredRegistration }> };

const short = (h: string): string => `${h.slice(0, 12)}…`;

/** Bind every decoded call to this seat's current declaration for its (chainId, token, holder). */
export function bindRegistrations(calls: RegistrationCalls, fact: RegistrationFact | undefined): RegistrationBinding {
  if (calls.kind === 'undecoded') return { status: 'unknown', clause: calls.clause };
  if (calls.kind === 'none' || calls.kind === 'other') return { status: 'unbound', clause: calls.clause };
  if (fact === undefined) return { status: 'unknown', clause: 'holder registration declarations were not consulted' };
  if (fact.status === 'error') return { status: 'unknown', clause: `holder registration declarations could not be read (${fact.detail})` };

  const matches: Array<{ legIndex: number; declaration: DeclaredRegistration }> = [];
  for (const c of calls.calls) {
    const d = fact.declarations.find(
      (x) => x.chainId === c.chainId && x.token.toLowerCase() === c.token && x.holder.toLowerCase() === c.holder,
    );
    if (!d) {
      return { status: 'unbound', clause: `leg ${c.legIndex} sets ${c.holder} to ${c.status} on ${c.chainId}:${c.token}, and no registration for that holder is declared to this seat` };
    }
    if (d.status !== c.status) {
      return {
        status: 'unbound',
        clause: `leg ${c.legIndex} sets ${c.holder} to ${c.status}, but this seat's current registration ${d.registrationRef} (${short(d.registrationHash)}) declares ${d.status}`,
      };
    }
    matches.push({ legIndex: c.legIndex, declaration: d });
  }
  return {
    status: 'bound',
    matches,
    clause: matches.length === 1
      ? `the holder status change was declared to this seat as registration ${matches[0]!.declaration.registrationRef} by ${matches[0]!.declaration.declaredBy}`
      : `all ${matches.length} holder status changes match this seat's current registration declarations`,
  };
}
