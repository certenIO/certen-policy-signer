/**
 * What a seat's decision service gathered BEFORE evaluating. Phase 6.
 *
 * The evaluator stays pure: every fact that needs I/O — the clock, a stored declaration, a provider's
 * answer, the signer relay's view of an acceptance transaction, "has this seat approved this payee
 * before" — is fetched by `src/service/facts.ts` and handed in here as data. Replaying a decision
 * means replaying (request, rule set, context), which is why the context is stamped on the decision row.
 *
 * ABSENT MEANS UNKNOWN. `evaluate(ruleSet, request)` with no context (Simulate, the escape-hatch
 * `decide()`) makes every predicate that needs a gathered fact UNKNOWN, and a rule with an unknown
 * predicate yields `pending`. It never quietly reads as "false".
 */
import type { AcceptanceFact } from '../contract/signer-types.js';
import type { RegistrationFact } from './registration.js';
import type { IssuanceFact } from './issuance.js';
import type { TransactionDeclarationFact } from './transaction-declared.js';
import type { KernelFact } from './kernel-fact.js';

export interface DeclaredInstruction {
  instructionHash: string;
  instruction: {
    amount: number;
    category: string;
    currency?: string;
    invoiceRef?: string;
    payer?: string;
    payee?: { adi?: string; v7?: string; bankAccountRef?: string };
    [k: string]: unknown;
  };
  acceptanceTxId?: string;
}

/** A provider's answer, or why there is none. Anything but `ok` makes a referencing rule `pending`. */
export type ProviderFact =
  | { status: 'ok'; facts: Record<string, unknown> }
  | { status: 'error'; detail: string }
  | { status: 'unbound'; detail: string };

/** The signer relay's view of a declared acceptance transaction. */
export type AcceptanceEvidence =
  | {
      status: 'ok';
      /** delivered | pending | anything else the relay reports */
      txStatus: string;
      headerAuthorities: string[];
      signatures: Array<{ signer?: string; book?: string; vote?: string }>;
      /** The acceptance content the signer decoded from the tx body, when available. */
      content?: AcceptanceFact;
    }
  | { status: 'not-found'; detail: string }
  | { status: 'error'; detail: string };

/** The holder statuses a token keeps, by their number on chain. */
export const HOLDER_STATUS_NAMES = ['None', 'Active', 'Suspended', 'Closed'] as const;

export type HolderStatusFact =
  | { status: 'ok'; value: string }
  | { status: 'not-applicable' }
  /** VR C11: a token of a kernel payment answered that it has no such status. Nobody will ever know one, so it is judged as every status (`evaluate.ts`). */
  | { status: 'none-kept'; detail: string }
  | { status: 'error'; detail: string };

export interface PolicyContext {
  /** Milliseconds since the epoch, read by the service. Required for `expiresWithin`. */
  nowMs?: number;
  /** `null` = looked, nothing declared matches. `undefined` = not looked (unknown). */
  declaration?: DeclaredInstruction | null;
  /**
   * Every declaration to this seat whose hash the request cites (legs' paymentRefs, pinned
   * AuthorizationAnchor legs' instructionHash, the acceptance's instructionHash), `declaration` included. The evaluator binds each leg to its own declaration
   * (`bindDeclarations`): a leg whose payee or amount differs makes `declared` false. Absent means
   * `[declaration]`.
   */
  declarations?: readonly DeclaredInstruction[];
  /** Present when `declaration.acceptanceTxId` was looked up. */
  acceptanceEvidence?: AcceptanceEvidence;
  /** Per acceptanceTxId, for every matched declaration that names one (multi-leg requests). */
  acceptanceEvidenceByTx?: Readonly<Record<string, AcceptanceEvidence>>;
  providers?: Readonly<Record<string, ProviderFact>>;
  payeeHolderStatus?: HolderStatusFact;
  /** `null` = the request names no payee. `undefined` = not looked (unknown). */
  newPayee?: boolean | null;
  /**
   * VR C11 (review 3). The answers payee by payee, because every item of a kernel payment is judged on its own: by address, whether this seat has paid it
   * before and each provider's answer about it; by `chainId:token:address`, its holder status. Only payees that can be read are here.
   * Absent for every other payment.
   */
  payees?: {
    readonly holderStatusOf?: Readonly<Record<string, HolderStatusFact>>;
    readonly isNew?: Readonly<Record<string, boolean>>;
    readonly providers?: Readonly<Record<string, Readonly<Record<string, ProviderFact>>>>;
  };
  /**
   * Phase 9 (G-52). This seat's CURRENT holder-registration declaration for each (chainId, token, holder)
   * the request's decoded `setHolderStatus` calls name. `undefined` = not consulted (unknown); an `error`
   * fact (a failed database read) is also unknown. See `./registration.ts`.
   */
  registrations?: RegistrationFact;
  /**
   * EWA-3. This seat's issuance/v1 declaration for each (chainId, token, issuanceRef) the request's decoded
   * `mint` calls name, and whether the token already recorded each reference. `undefined` = not consulted
   * (unknown); an `error` fact is also unknown. See `./issuance.ts`.
   */
  issuances?: IssuanceFact;
  /**
   * EWA-3 (EWA-F103 a, EWA-F116). This seat's transaction declaration for the request's transaction hash (or null).
   * `undefined` = not consulted (unknown); an `error` fact is also unknown. See `./transaction-declared.ts`.
   */
  transactions?: TransactionDeclarationFact;
  /** VR C11 (T-131). What the service read in the transaction itself. `undefined` = not looked (unknown). See `./kernel-fact.ts`. */
  kernel?: KernelFact;
}
