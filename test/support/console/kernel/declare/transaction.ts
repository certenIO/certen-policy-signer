/**
 * Transaction declarations. EWA-3 (EWA-F103 (a), EWA-F116, EWA-F120; FICTIONAL tcl98 lab).
 *
 * A party's back office declares to one seat's decision service that ONE Accumulate transaction, named by its
 * transaction id, is meant, and as what:
 *
 *   account-creation/v1  { schema, txid, principal, account, authorities }  a createDataAccount of `account` under
 *                        `principal` with exactly that authority set (the bank books co-sign every new account under a
 *                        payer's root, decision 0029);
 *   authority-change/v1  { schema, txid, principal, operations }  an updateAccountAuth of `principal` with exactly those
 *                        operations, in order (the bank books co-sign the addition of their authority to an account);
 *   pending-rejection/v1 { schema, txid, principal }  a pending transaction this seat's authority is to REJECT (a parked
 *                        stranger write, a payment left pending): the seat votes reject only on exactly a declared one.
 *
 * The `transactionDeclared: <kind>` predicate then holds only for the request whose transaction hash IS the declared
 * one, on the declared principal, of the body type the kind names (for an authority change, with exactly the signer's
 * typed operations). The transaction hash covers the whole body, so a declaration binds the body exactly: the account,
 * the authorities and the operations cannot differ from what the declarer read and declared.
 *
 * The same shape of control as payment instructions, holder registrations and issuances: whoever opens the transaction
 * is not the party that declares what is meant, and a seat decides by rule only what was declared to it BEFORE it first
 * saw the transaction (once a transaction is in a person's queue, the queue decides, src/service/decision-service.ts).
 *
 * NORMALISED BEFORE HASHING: URLs lowercased without a trailing slash, the hash lowercased, authorities sorted (a set),
 * operations kept in order (the chain applies them in order). Validation is STRUCTURAL: unknown fields refused, every
 * field present and well formed.
 */
import { createHash } from 'node:crypto';
import { canonicalize } from '../policy/jcs.js';

import { TRANSACTION_DECLARATION_KINDS, type TransactionDeclarationKind } from '../policy/transaction-declared.js';
export { TRANSACTION_DECLARATION_KINDS, type TransactionDeclarationKind };

export interface AuthorityOperation {
  type: 'addAuthority' | 'removeAuthority';
  authority: string;
}

export interface TransactionDeclaration {
  schema: TransactionDeclarationKind;
  /** The transaction hash: 64 lowercase hex, no prefix. */
  txHash: string;
  principal: string;
  /** account-creation/v1 */
  account?: string;
  /** account-creation/v1: the authority set, sorted */
  authorities?: string[];
  /** authority-change/v1: the operations, in order */
  operations?: AuthorityOperation[];
}

const FIELDS: Record<TransactionDeclarationKind, readonly string[]> = {
  'account-creation/v1': ['schema', 'txid', 'principal', 'account', 'authorities'],
  'authority-change/v1': ['schema', 'txid', 'principal', 'operations'],
  'pending-rejection/v1': ['schema', 'txid', 'principal'],
};

const ACC_URL_RE = /^acc:[/][/][a-z0-9][a-z0-9.-]*(?:[/][a-z0-9._-]+)*$/;
const TXID_RE = /^acc:[/][/]([0-9a-fA-F]{64})@(.+)$/;

function plain(x: unknown): x is Record<string, unknown> {
  return typeof x === 'object' && x !== null && !Array.isArray(x) && Object.getPrototypeOf(x) === Object.prototype;
}

/** An acc:// URL, lowercased, without trailing slashes; null when it is not one. */
export function normaliseAccUrl(u: unknown): string | null {
  if (typeof u !== 'string') return null;
  const n = u.trim().toLowerCase().replace(/[/]+$/, '');
  return ACC_URL_RE.test(n) ? n : null;
}

function isKind(s: unknown): s is TransactionDeclarationKind {
  return typeof s === 'string' && (TRANSACTION_DECLARATION_KINDS as readonly string[]).includes(s);
}

/** Validate and normalise. The returned value is what is hashed and stored. */
export function parseTransactionDeclaration(body: unknown): { ok: true; value: TransactionDeclaration } | { ok: false; problems: string[] } {
  if (!plain(body)) return { ok: false, problems: ['body must be a JSON object'] };
  const schema = body['schema'];
  if (!isKind(schema)) return { ok: false, problems: [`schema must be one of ${TRANSACTION_DECLARATION_KINDS.join(', ')}`] };
  const problems: string[] = [];
  for (const k of Object.keys(body)) if (!FIELDS[schema].includes(k)) problems.push(`${k} is not a field of ${schema}`);

  const principal = normaliseAccUrl(body['principal']);
  if (principal === null) problems.push('principal must be an acc:// URL');
  let txHash: string | null = null;
  const m = typeof body['txid'] === 'string' ? TXID_RE.exec(body['txid'].trim()) : null;
  if (!m) problems.push('txid must be an Accumulate transaction id acc://<64 hex>@<principal>');
  else {
    txHash = m[1]!.toLowerCase();
    const named = normaliseAccUrl(`acc://${m[2]}`);
    if (principal !== null && named !== principal) problems.push(`txid ${String(body['txid'])} names the principal ${named ?? m[2]}, not ${principal}`);
  }

  const value: TransactionDeclaration = { schema, txHash: txHash ?? '', principal: principal ?? '' };
  if (schema === 'account-creation/v1') {
    const account = normaliseAccUrl(body['account']);
    if (account === null) problems.push('account must be an acc:// URL');
    else if (principal !== null && !account.startsWith(`${principal}/`)) problems.push(`account must be under the principal ${principal}: ${account} is not`);
    const raw = body['authorities'];
    if (!Array.isArray(raw) || raw.length === 0) problems.push('authorities must be a non-empty list of acc:// key book URLs');
    else {
      const seen = new Set<string>();
      raw.forEach((a, i) => {
        const n = normaliseAccUrl(a);
        if (n === null) problems.push(`authorities.${i} must be an acc:// URL`);
        else if (seen.has(n)) problems.push(`authorities names ${n} twice`);
        else seen.add(n);
      });
      value.authorities = [...seen].sort();
    }
    if (account !== null) value.account = account;
  } else if (schema === 'authority-change/v1') {
    const raw = body['operations'];
    if (!Array.isArray(raw) || raw.length === 0) problems.push('operations must be a non-empty list of { type, authority }');
    else {
      const ops: AuthorityOperation[] = [];
      raw.forEach((o, i) => {
        if (!plain(o)) { problems.push(`operations.${i} must be an object { type, authority }`); return; }
        for (const k of Object.keys(o)) if (k !== 'type' && k !== 'authority') problems.push(`operations.${i}.${k} is not a field`);
        const type = o['type'];
        if (type !== 'addAuthority' && type !== 'removeAuthority') problems.push(`operations.${i}.type must be addAuthority or removeAuthority`);
        const authority = normaliseAccUrl(o['authority']);
        if (authority === null) problems.push(`operations.${i}.authority must be an acc:// URL`);
        if ((type === 'addAuthority' || type === 'removeAuthority') && authority !== null) ops.push({ type, authority });
      });
      value.operations = ops;
    }
  }
  if (problems.length) return { ok: false, problems };
  return { ok: true, value };
}

/** sha256(JCS(declaration)) as lowercase hex, no prefix. Hash a NORMALISED declaration. */
export function transactionDeclarationHash(d: TransactionDeclaration): string {
  return createHash('sha256').update(canonicalize(d), 'utf8').digest('hex');
}
