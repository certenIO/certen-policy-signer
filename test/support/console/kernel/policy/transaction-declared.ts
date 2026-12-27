/**
 * The `transactionDeclared: <kind>` predicate's facts and binding. EWA-3 (EWA-F103 (a), EWA-F116, EWA-F120; FICTIONAL).
 *
 * PURE. No I/O: this seat's declaration for the request's transaction hash is gathered by `src/service/facts.ts` and
 * handed in through `PolicyContext.transactions`, exactly as registrations and issuances are.
 *
 * TRUE only when this seat holds a declaration for EXACTLY the request's transaction hash, of the kind the rule names,
 * on the request's principal, and:
 *   - account-creation/v1: the request is a `createDataAccount` (the hash binds the account and its authorities);
 *   - authority-change/v1: the request is an `updateAccountAuth` and the signer's typed operations of that principal are
 *     exactly the declared operations, in order (the hash binds them too; the typed operations are read so the evidence
 *     says what was co-signed, and a body the signer could not type never passes);
 *   - pending-rejection/v1: any body: the declaration is that this pending transaction be REJECTED by this seat.
 * UNKNOWN when the declarations were not consulted or could not be read, or the request does not say what the rule needs
 * (its body type; for an authority change, its typed operations). Never true on an unknown.
 */
import type { PolicyRequest } from '../contract/signer-types.js';
import type { AuthorityOperation } from '../declare/transaction.js';

/** The three declared kinds (EWA-3). Defined here, in the pure evaluator, and re-exported by src/declare/transaction.ts. */
export const TRANSACTION_DECLARATION_KINDS = ['account-creation/v1', 'authority-change/v1', 'pending-rejection/v1'] as const;
export type TransactionDeclarationKind = (typeof TRANSACTION_DECLARATION_KINDS)[number];

/** One stored declaration, as the evaluator sees it. Lowercase. */
export interface DeclaredTransaction {
  declarationHash: string;
  schema: TransactionDeclarationKind;
  txHash: string;
  principal: string;
  account?: string;
  authorities?: string[];
  operations?: AuthorityOperation[];
  declaredBy: string;
}

/** What the service found for the request's transaction hash: the declaration, or null. `error`: unknown (pending). */
export type TransactionDeclarationFact =
  | { status: 'ok'; declaration: DeclaredTransaction | null }
  | { status: 'error'; detail: string };

export type TransactionDeclarationBinding =
  | { status: 'unknown'; clause: string }
  | { status: 'unbound'; clause: string }
  | { status: 'bound'; clause: string; declaration: DeclaredTransaction };

const BODY_TYPE: Record<TransactionDeclarationKind, string | null> = {
  'account-creation/v1': 'createDataAccount',
  'authority-change/v1': 'updateAccountAuth',
  'pending-rejection/v1': null,
};

const lc = (u: unknown): string => String(u ?? '').trim().toLowerCase().replace(/[/]+$/, '');
const short = (h: string): string => `${h.slice(0, 12)}…`;

export function bindTransactionDeclaration(kind: TransactionDeclarationKind, req: PolicyRequest, fact: TransactionDeclarationFact | undefined): TransactionDeclarationBinding {
  if (fact === undefined) return { status: 'unknown', clause: 'transaction declarations were not consulted' };
  if (fact.status === 'error') return { status: 'unknown', clause: `transaction declarations could not be read (${fact.detail})` };
  const d = fact.declaration;
  const tx = lc(req.txHash);
  if (d === null || lc(d.txHash) !== tx) return { status: 'unbound', clause: `no transaction is declared to this seat as ${short(tx)}` };
  if (d.schema !== kind) return { status: 'unbound', clause: `transaction ${short(tx)} is declared to this seat as a ${d.schema} (${short(d.declarationHash)}), not a ${kind}` };
  if (lc(d.principal) !== lc(req.account)) return { status: 'unbound', clause: `transaction ${short(tx)} is declared on ${d.principal}, but its principal is ${req.account}` };
  const want = BODY_TYPE[kind];
  if (want !== null) {
    if (typeof req.bodyType !== 'string' || req.bodyType === '') return { status: 'unknown', clause: 'the decision request does not say the transaction body type' };
    if (req.bodyType !== want) return { status: 'unbound', clause: `transaction ${short(tx)} is a ${req.bodyType}, not the ${want} a ${kind} declares` };
  }
  if (kind === 'authority-change/v1') {
    const g = req.governance;
    if (g === undefined) return { status: 'unknown', clause: 'the decision request carries no typed operations for the updateAccountAuth' };
    if (g.kind !== 'updateAccountAuth' || lc(g.principal) !== lc(d.principal)) return { status: 'unbound', clause: `the typed operations are a ${g.kind} of ${g.principal}, not an updateAccountAuth of ${d.principal}` };
    const got = g.operations.map((o) => ({ type: String(o.type), authority: lc(o['authority']) }));
    const declared = (d.operations ?? []).map((o) => ({ type: o.type, authority: lc(o.authority) }));
    if (JSON.stringify(got) !== JSON.stringify(declared)) {
      return { status: 'unbound', clause: `the transaction's operations ${JSON.stringify(got)} are not exactly the declared ${JSON.stringify(declared)}` };
    }
  }
  const what = kind === 'account-creation/v1'
    ? `a createDataAccount of ${d.account ?? '?'} with authorities ${(d.authorities ?? []).join(', ')}`
    : kind === 'authority-change/v1'
      ? `an updateAccountAuth of ${d.principal}: ${(d.operations ?? []).map((o) => `${o.type} ${o.authority}`).join(', ')}`
      : `a pending transaction on ${d.principal} to be rejected`;
  return { status: 'bound', declaration: d, clause: `transaction ${short(tx)} was declared to this seat as a ${kind} by ${d.declaredBy} (${short(d.declarationHash)}): ${what}` };
}
