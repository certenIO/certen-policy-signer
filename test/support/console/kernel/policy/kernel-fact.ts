/**
 * What the service read in the transaction of a request, for the rule set (VR C11, T-131). The reading itself is in src/kernel; this directory may not
 * import it, so the fact arrives in the context, like every other gathered fact. Absent means nobody looked: the `kernel` predicate is then unknown.
 */
import type { LegCall, PolicyRequest } from '../contract/signer-types.js';

/** One thing a call moves. */
export interface KernelMove {
  /** `chainId:native`, or `chainId:token`: amounts of one asset are added up over the whole payment */
  readonly asset: string;
  /** base units; null: it cannot be told */
  readonly amount: string | null;
  /** who gets it, lower case; null: it cannot be told */
  readonly to: string | null;
}
export interface KernelCallFact {
  /** which leg it is on: the index into `networks` and `deadlines` */
  readonly leg: number;
  /** `chainId:address` of what is called, lower case */
  readonly target: string;
  readonly calldata: boolean;
  /** the call goes to the account itself */
  readonly self: boolean;
  readonly moves: readonly KernelMove[];
}

/**
 * VR C11 (T-336). The calls of the payment in the form the rules about declared payments, registrations and mints read, taken from the transaction by the
 * seat's own lists (src/kernel/decoded.ts). `calls` is null when one of them is no call that the lists know: then nothing is said about the others either.
 */
export interface KernelDecoded {
  /** `legIndex`: the place of the call in `calls` of the fact */
  readonly calls: readonly LegCall[] | null;
  /** one amount for each thing that is moved, `0` for a call that moves nothing */
  readonly values: readonly string[];
  readonly unread: number;
}

/**
 * The request as those rules read it: for a kernel payment with what this console read in the transaction, in the place of everything the signer says about its
 * calls; every other request unchanged. The transaction hash covers what was read, so it needs no binding to vouch for it, and an acceptance is not one of its calls.
 */
export function asDecoded(req: PolicyRequest, kernel: KernelFact | undefined): PolicyRequest {
  if (kernel?.status !== 'payment' || kernel.decoded === undefined) return req;
  const { calls, values, unread } = kernel.decoded;
  const { calldataDecoded: _c, values: _vs, value: _v, unpricedLegs: _u, binding: _b, acceptance: _a, ...rest } = req;
  return {
    ...rest, values: [...values], ...(unread > 0 ? { unpricedLegs: unread } : {}),
    calldataDecoded: calls === null ? 'a call that no list of this seat knows' : [...calls],
  };
}

/** How the payee of a declared bank payment is named among the payees: it has no address. */
export const BANK_PAYEE = 'bank:';
export const bankPayee = (payee: { adi?: string; bankAccountRef?: string } | undefined): string => BANK_PAYEE + JSON.stringify([payee?.adi ?? '', payee?.bankAccountRef ?? '']);

export type KernelFact =
  /** not a kernel intent; when it is a data write, its content is the content of the hash */
  | { readonly status: 'none' }
  /** it must not be approved now, by anyone */
  | { readonly status: 'refused'; readonly code: string; readonly detail: string }
  /** a data write of an old signer, taken by the seat's setting: whether it is a kernel intent is not known */
  | { readonly status: 'unchecked' }
  /** `approvers`: the further key books that its header names; each must approve it too (VR T-362). Safe to show. */
  | { readonly status: 'control'; readonly networks: readonly string[]; readonly deadlines: readonly string[]; readonly approvers?: readonly string[] }
  /** `networks` and `deadlines`: the chain id, and the end of the window in Unix seconds, of every leg. */
  | { readonly status: 'payment'; readonly networks: readonly string[]; readonly deadlines: readonly string[]; readonly approvers?: readonly string[]; readonly calls: readonly KernelCallFact[]; readonly decoded?: KernelDecoded };

/** The networks a rule can name, by the names of the chain list (src/kernel/sdk/chains.ts; a test holds the two equal) and `sepolia`, to their chain ids. */
export const NETWORK_IDS: Readonly<Record<string, string>> = {
  'ethereum-sepolia': '11155111', sepolia: '11155111', 'base-sepolia': '84532', 'arbitrum-sepolia': '421614', 'telcoin-adiri': '2017', 'optimism-sepolia': '11155420',
  'polygon-amoy': '80002', 'midnight-preprod': '6436002', 'midnight-preview': '6436001', 'midnight-mainnet': '6436000', 'midnight-local': '6436099',
};
/** The chain id a name in a rule stands for; undefined when this console does not know the name. */
export function networkId(name: string): string | undefined {
  const n = name.trim().toLowerCase();
  return /^[1-9][0-9]*$/.test(n) ? n : Object.hasOwn(NETWORK_IDS, n) ? NETWORK_IDS[n] : undefined;
}

/** What `when: { kernel: … }` can name. */
export const KERNEL_RULE_KINDS = ['payment', 'control'] as const;
export type KernelRuleKind = (typeof KERNEL_RULE_KINDS)[number];

/** The index every kernel intent starts with, `CERTEN-KERNEL-INDEX` in hex, at the start of a string anywhere in the transaction that was sent. */
const INDEX = /"(?:0x)?43455254454e2d4b45524e454c2d494e444558/i;
/** For a caller that gathered nothing (Simulate, `decide()`): does the request hold a kernel index? Only ever a reason to ask a person. */
export const holdsKernelIndex = (request: object): boolean => INDEX.test(JSON.stringify((request as { transaction?: unknown }).transaction) ?? '');

/** Why an `approve` of the rule set does not stand for this request, or null. A rule approves a kernel payment only when it names kernel payments, and one that others must approve too only when it says so. */
export function kernelNeedsPerson(fact: KernelFact | undefined, named: { readonly kernel?: KernelRuleKind; readonly furtherApprovers?: boolean } | undefined, amounts: number, request: object): string | null {
  switch (fact?.status) {
    case undefined:
      return holdsKernelIndex(request) ? 'it holds a kernel intent and nobody read it for the rule set' : null;
    case 'none':
      return null;
    case 'refused':
      return `this transaction cannot be approved (${fact.code})`;
    case 'control':
      return 'it changes who controls a kernel account, and only a person approves that';
    case 'payment':
      if (named?.kernel !== 'payment') return 'it is a kernel payment and the rule does not name kernel payments (kernel: payment)';
      return (fact.approvers ?? []).length === 0 || named.furtherApprovers === true ? null
        : `it also has to be approved by ${fact.approvers![0]!.slice(0, 200)}${fact.approvers!.length === 1 ? '' : ` and ${fact.approvers!.length - 1} more`}, and the rule does not name such payments (furtherApprovers: true)`;
    case 'unchecked':
      return amounts > 0 ? null : 'the signer did not send the transaction and no amount could be read, so what it does is not known';
  }
}
