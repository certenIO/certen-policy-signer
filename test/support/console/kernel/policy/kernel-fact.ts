/**
 * What the service read in the transaction of a request, for the rule set (VR C11, T-131). The reading itself is in src/kernel; this directory may not
 * import it, so the fact arrives in the context, like every other gathered fact. Absent means nobody looked: the `kernel` predicate is then unknown.
 */
export interface KernelCallFact {
  /** `chainId:address` of what is called, lower case */
  readonly target: string;
  readonly calldata: boolean;
  /** what this call moves, in base units; null: it cannot be told */
  readonly amounts: readonly (string | null)[];
}

export type KernelFact =
  /** not a kernel intent; when it is a data write, its content is the content of the hash */
  | { readonly status: 'none' }
  /** it must not be approved now, by anyone */
  | { readonly status: 'refused'; readonly code: string; readonly detail: string }
  /** a data write of an old signer, taken by the seat's setting: whether it is a kernel intent is not known */
  | { readonly status: 'unchecked' }
  | { readonly status: 'control' }
  | { readonly status: 'payment'; readonly calls: readonly KernelCallFact[] };

/** What `when: { kernel: … }` can name. */
export const KERNEL_RULE_KINDS = ['payment', 'control'] as const;
export type KernelRuleKind = (typeof KERNEL_RULE_KINDS)[number];

/** The index every kernel intent starts with, `CERTEN-KERNEL-INDEX` in hex, at the start of a string anywhere in the transaction that was sent. */
const INDEX = /"(?:0x)?43455254454e2d4b45524e454c2d494e444558/i;
/** For a caller that gathered nothing (Simulate, `decide()`): does the request hold a kernel index? Only ever a reason to ask a person. */
export const holdsKernelIndex = (request: object): boolean => INDEX.test(JSON.stringify((request as { transaction?: unknown }).transaction) ?? '');

/** Why an `approve` of the rule set does not stand for this request, or null. A rule approves a kernel payment only when it names kernel payments. */
export function kernelNeedsPerson(fact: KernelFact | undefined, named: KernelRuleKind | undefined, amounts: number, request: object): string | null {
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
      return named === 'payment' ? null : 'it is a kernel payment and the rule does not name kernel payments (kernel: payment)';
    case 'unchecked':
      return amounts > 0 ? null : 'the signer did not send the transaction and no amount could be read, so what it does is not known';
  }
}
