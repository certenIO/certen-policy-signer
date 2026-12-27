/**
 * Instruction declarations. Phase 6 task 6.6, contract §3 "Instruction declarations".
 *
 * A party declares a `payment-instruction/v1` to one seat's decision service. The service stores it
 * under `instructionHash = sha256(RFC 8785 JCS(instruction))` for its seat. A PolicyRequest picks the
 * declaration up when a decoded leg's `args.paymentRef` (Tier A), the `args.instructionHash` of a leg
 * decoded against the pinned `AuthorizationAnchor.anchor(bytes32)` (Tier B, G-67), or
 * `acceptance.instructionHash` (the firm's acceptance) equals a declared hash.
 *
 * Validation here is STRUCTURAL and mirrors transaction-controls packages/instruction (the owner of the
 * schema): unknown fields refused, every required field present, amount a positive safe integer. A
 * declaration that fails it is refused (400) and nothing is stored — a half-understood instruction is
 * not a fact any rule may rest on.
 */
import { createHash } from 'node:crypto';
import { canonicalize } from '../policy/jcs.js';
import { isCurrencyCode } from './currencies.js';

export const INSTRUCTION_SCHEMA_ID = 'payment-instruction/v1';

export interface PaymentInstruction {
  schema: typeof INSTRUCTION_SCHEMA_ID;
  payer: string;
  payee: { adi: string; v7: string } | { adi: string; bankAccountRef: string };
  amount: number;
  currency: string;
  invoiceRef: string;
  poRef: string;
  category: string;
  dueDate: string;
  nonce: string;
}

const ADI_URL_RE = /^acc:\/\/[a-z0-9][a-z0-9.-]*\.acme(\/[A-Za-z0-9._-]+)*$/;
const EVM_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const ISO_DATE_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;
const CURRENCY_RE = /^[A-Z]{3}$/;
const TOP_KEYS = ['schema', 'payer', 'payee', 'amount', 'currency', 'invoiceRef', 'poRef', 'category', 'dueDate', 'nonce'];
/** `acc://<64 hex>@<customer adi host>/acceptances` */
export const ACCEPTANCE_TXID_RE = /^acc:\/\/([0-9a-fA-F]{64})@([a-z0-9][a-z0-9.-]*\.acme)\/acceptances$/;

function plain(x: unknown): x is Record<string, unknown> {
  return typeof x === 'object' && x !== null && !Array.isArray(x) && Object.getPrototypeOf(x) === Object.prototype;
}

function text(errors: string[], path: string, v: unknown, max: number, re?: RegExp): void {
  if (typeof v !== 'string' || v.length === 0) errors.push(`${path} must be a non-empty string`);
  else if (v.length > max) errors.push(`${path} must be at most ${max} characters`);
  else if (re && !re.test(v)) errors.push(`${path} is not well formed`);
}

export function validateInstruction(x: unknown): { ok: true; value: PaymentInstruction } | { ok: false; errors: string[] } {
  const errors: string[] = [];
  if (!plain(x)) return { ok: false, errors: ['instruction must be a JSON object'] };
  for (const k of Object.keys(x)) if (!TOP_KEYS.includes(k)) errors.push(`instruction.${k} is not a field of ${INSTRUCTION_SCHEMA_ID}`);
  if (x['schema'] !== INSTRUCTION_SCHEMA_ID) errors.push(`instruction.schema must be "${INSTRUCTION_SCHEMA_ID}"`);
  text(errors, 'instruction.payer', x['payer'], 256, ADI_URL_RE);
  const payee = x['payee'];
  if (!plain(payee)) errors.push('instruction.payee must be an object');
  else {
    for (const k of Object.keys(payee)) if (!['adi', 'v7', 'bankAccountRef'].includes(k)) errors.push(`instruction.payee.${k} is not a field`);
    text(errors, 'instruction.payee.adi', payee['adi'], 256, ADI_URL_RE);
    const hasV7 = payee['v7'] !== undefined;
    const hasBank = payee['bankAccountRef'] !== undefined;
    if (hasV7 === hasBank) errors.push('instruction.payee must carry exactly one of v7 or bankAccountRef');
    if (hasV7) text(errors, 'instruction.payee.v7', payee['v7'], 42, EVM_ADDRESS_RE);
    if (hasBank) text(errors, 'instruction.payee.bankAccountRef', payee['bankAccountRef'], 128);
  }
  const amount = x['amount'];
  if (typeof amount !== 'number' || !Number.isSafeInteger(amount) || amount < 1) {
    errors.push('instruction.amount must be a positive safe integer (minor units)');
  }
  text(errors, 'instruction.currency', x['currency'], 3, CURRENCY_RE);
  // The shape is three capitals; the VALUE must be a code payment-instruction/v1 accepts (src/declare/currencies.ts).
  if (typeof x['currency'] === 'string' && CURRENCY_RE.test(x['currency']) && !isCurrencyCode(x['currency'])) {
    errors.push(`instruction.currency ${JSON.stringify(x['currency'])} is not an ISO 4217 code ${INSTRUCTION_SCHEMA_ID} accepts`);
  }
  text(errors, 'instruction.invoiceRef', x['invoiceRef'], 128);
  text(errors, 'instruction.poRef', x['poRef'], 128);
  text(errors, 'instruction.category', x['category'], 64);
  text(errors, 'instruction.dueDate', x['dueDate'], 10, ISO_DATE_RE);
  text(errors, 'instruction.nonce', x['nonce'], 128);
  if (errors.length) return { ok: false, errors };
  return { ok: true, value: x as unknown as PaymentInstruction };
}

/** sha256(JCS(instruction)) as lowercase hex, no prefix. */
export function instructionHash(instruction: unknown): string {
  return createHash('sha256').update(canonicalize(instruction), 'utf8').digest('hex');
}

export interface InstructionDeclarationBody {
  instruction: PaymentInstruction;
  acceptanceTxId?: string;
}

export function parseInstructionDeclaration(
  body: unknown,
): { ok: true; value: InstructionDeclarationBody } | { ok: false; problems: string[] } {
  if (!plain(body)) return { ok: false, problems: ['body must be a JSON object'] };
  const problems: string[] = [];
  for (const k of Object.keys(body)) if (k !== 'instruction' && k !== 'acceptanceTxId') problems.push(`${k} is not a field`);
  const v = validateInstruction(body['instruction']);
  if (!v.ok) problems.push(...v.errors);
  const acc = body['acceptanceTxId'];
  if (acc !== undefined && (typeof acc !== 'string' || !ACCEPTANCE_TXID_RE.test(acc))) {
    problems.push('acceptanceTxId must be acc://<64 hex>@<customer>.acme/acceptances');
  }
  if (problems.length || !v.ok) return { ok: false, problems };
  return { ok: true, value: { instruction: v.value, ...(typeof acc === 'string' ? { acceptanceTxId: acc } : {}) } };
}
