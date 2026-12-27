/**
 * Where an intent can be, and what each place means.
 *
 * ONE table, used by `execute.wait()`, the CLI and the MCP server, so they cannot disagree about which statuses end a wait. Before
 * this there were three copies of `['completed', 'delivered', 'proven']`, and none of them knew the two states the execution
 * outcome model added:
 *
 * - `executed`: the action EXECUTED on its chain and its proof bundle is pending. Not a failure, and not terminal: CERTEN produces
 *   the bundle automatically and the intent then reads `completed`. The fee is held meanwhile.
 * - `completed_unproven`: the action executed and its proof can NEVER be produced (declared by an operator with the evidence).
 *   Terminal. Billed gas only, fee waived. It is never "completed": nothing can be verified for it.
 *
 * A payment from a kernel account ends at `executed` when no record on Accumulate will come for it: the gateway then gives it a `completed_at`, and
 * nothing more happens. That is read off the whole answer (`intentOutcome`), since the status alone does not tell it.
 *
 * `expired` is terminal too, and a failure: the intent will never execute. `wait()` used to poll through it to its timeout.
 *
 * The statuses are the gateway's own (`chk_intent_status`, api-gateway migration 053) and the spec's description of the field.
 * `delivered` and `error` are older spellings this client has always treated as terminal; they stay in the table so a gateway that
 * still sends them is not misread. A status that is not in the table is `unknown` and is never treated as terminal.
 */

/** What a status means for a caller waiting on the intent. */
export type IntentStatusClass =
  /** Opened or in progress; nothing has executed. Keep waiting. */
  | 'in_flight'
  /** Executed on its chain; the proof bundle is pending. Not a failure. Keep waiting for `completed`, unless `intentOutcome` says that it is terminal. */
  | 'executed'
  /** Executed and proven. Terminal. */
  | 'terminal_success'
  /** Executed and its proof can never be produced. Terminal; gas-only billing. */
  | 'terminal_gas_only'
  /** Will never execute. Terminal. */
  | 'terminal_failure'
  /** A status this client does not know. Not terminal: more waiting cannot make it worse, and calling it done could. */
  | 'unknown';

export const INTENT_STATUS_CLASS = {
  created: 'in_flight',
  signing_required: 'in_flight',
  submitted: 'in_flight',
  processing: 'in_flight',
  anchoring: 'in_flight',
  executed: 'executed',
  completed: 'terminal_success',
  proven: 'terminal_success',
  delivered: 'terminal_success',
  completed_unproven: 'terminal_gas_only',
  failed: 'terminal_failure',
  expired: 'terminal_failure',
  error: 'terminal_failure',
} as const satisfies Record<string, Exclude<IntentStatusClass, 'unknown'>>;

export type KnownIntentStatus = keyof typeof INTENT_STATUS_CLASS;

/** The reason the gateway gives a `completed_unproven` intent: the proof can never be produced. */
export const EXECUTION_PROOF_UNAVAILABLE = 'execution_proof_unavailable';

export function classifyIntentStatus(status: unknown): IntentStatusClass {
  return typeof status === 'string' && Object.prototype.hasOwnProperty.call(INTENT_STATUS_CLASS, status)
    ? INTENT_STATUS_CLASS[status as KnownIntentStatus]
    : 'unknown';
}

/** Does this status end a wait (success, gas-only, or failure)? `executed` and `unknown` do not. */
export function isTerminalIntentStatus(status: unknown): boolean {
  const c = classifyIntentStatus(status);
  return c === 'terminal_success' || c === 'terminal_gas_only' || c === 'terminal_failure';
}

/** What the gateway's answer says of a payment beside its status. */
export interface IntentReading {
  status?: unknown;
  reason_code?: unknown;
  execution_mode?: unknown;
  completed_at?: unknown;
  partial?: unknown;
  legs?: unknown;
  evidence_url?: unknown;
}

/** A payment from a kernel account that ran and that the gateway has closed without a record on Accumulate: no further state will come. */
export const kernelClosed = (tx: IntentReading): boolean => tx.execution_mode === 'kernel' && tx.status === 'executed' && Boolean(tx.completed_at);

/**
 * The legs of a payment from a kernel account that ran without all that was declared of them: an event or a storage slot is not there (`not_there`), or it cannot be shown
 * (`not_shown`): with `reason`, a storage slot will never be read, and why. A slot that the gateway still asks for is not listed. By the gateway's word. Empty for any other intent.
 */
export function kernelEffectsOpen(tx: IntentReading | null | undefined): { leg_index: number; state: 'not_there' | 'not_shown'; reason?: string }[] {
  if (tx?.execution_mode !== 'kernel' || !Array.isArray(tx.legs)) return [];
  return (tx.legs as { leg_index?: unknown; effects?: unknown; expected_state?: unknown }[]).flatMap((l): ReturnType<typeof kernelEffectsOpen> => {
    const slots = slotsOf(l);
    if (l.effects === 'unmet' || slots.some((s) => s.result === 'not_met')) return [{ leg_index: Number(l.leg_index), state: 'not_there' }];
    const lost = slots.find((s) => s.result === 'not_read' && s.reason);
    if (l.effects !== 'unprovable' && !lost) return [];
    return [{ leg_index: Number(l.leg_index), state: 'not_shown', ...(lost ? { reason: String(lost.reason) } : {}) }];
  });
}

const slotsOf = (l: { expected_state?: unknown }): { result?: unknown; reason?: unknown }[] => (Array.isArray(l.expected_state) ? l.expected_state.filter((s) => s !== null && typeof s === 'object') : []);
const SLOT_LOST: Record<string, string> = {
  state_gone: 'a storage slot was not read, and no node has the state of that block any more',
  not_proven_in_time: 'a storage slot could not be proven in the time that nodes keep the state of a block',
};

/**
 * How a payment from a kernel account ended, and whether its evidence is there yet, in a sentence or two. null for any other intent, and while it has not ended.
 * It is what the gateway says, and nothing was checked: `verifyPaymentEvidence` checks.
 */
export function describeKernelEnd(tx: IntentReading | null | undefined): string | null {
  if (tx?.execution_mode !== 'kernel' || !intentOutcome(tx).terminal) return null;
  const legs = (Array.isArray(tx.legs) ? tx.legs : []) as { leg_index?: unknown; outcome?: unknown; evidence_sha256?: unknown; expected_state?: unknown }[];
  const named = (l: typeof legs): string => `leg${l.length === 1 ? '' : 's'} ${l.map((x) => String(x.leg_index)).join(', ')}`;
  const idle = legs.filter((l) => l.outcome === 'not_executed');
  const end = intentOutcome(tx).outcome === 'failed' ? 'No part of the payment ran.'
    : tx.partial === true ? `Only a part of the payment ran${idle.length > 0 ? `: ${named(idle)} did not` : ''}.`
      : 'The payment ran.';
  const closed = kernelClosed(tx) ? ' The gateway has closed it: no record on Accumulate will come.' : '';
  const shown = tx.evidence_url ? legs.filter((l) => typeof l.evidence_sha256 === 'string' && l.evidence_sha256 !== '') : [];
  const missing = legs.filter((l) => !shown.includes(l));
  const evidence = tx.evidence_url === undefined ? 'The gateway does not say whether its evidence is there yet.'
    : shown.length === 0 ? 'Its evidence is not there yet.'
      : missing.length === 0 ? 'Its evidence is there.'
        : `Its evidence is there for ${named(shown)}, and not yet for ${named(missing)}.`;
  const open = kernelEffectsOpen(tx);
  const why = (reason: string | undefined): string => (reason === undefined ? '' : `: ${Object.hasOwn(SLOT_LOST, reason) ? SLOT_LOST[reason] : `a storage slot will not be read (${reason})`}`);
  const effects = open.map((l) => ` But leg ${l.leg_index} ran, and what was declared of it ${l.state === 'not_there' ? 'is NOT there: an event is missing or a storage slot holds another value' : `cannot be shown${why(l.reason)}`}.`).join('')
    + legs.filter((l) => slotsOf(l).some((s) => s.result === 'not_read' && !s.reason) && !open.some((o) => o.leg_index === Number(l.leg_index)))
      .map((l) => ` What leg ${String(l.leg_index)} left in a storage slot is not proven yet.`).join('');
  return `${end}${effects}${closed} ${evidence}`;
}

/** What happened to the action itself, which is what a caller usually wants to branch on. */
export type IntentOutcomeName =
  | 'completed'
  | 'completed_unproven'
  | 'executed'
  | 'failed'
  /** Nothing has executed yet. */
  | 'pending'
  | 'unknown';

export interface IntentOutcome {
  /** The gateway's status, verbatim. */
  status: string;
  class: IntentStatusClass;
  terminal: boolean;
  outcome: IntentOutcomeName;
  /**
   * Why, as a stable value. For `completed_unproven` this is always `execution_proof_unavailable`; for a failure it is the gateway's
   * `reason_code`; otherwise null.
   */
  reason: string | null;
  /** Only there, and true, for a payment from a kernel account of which one leg ran and another did not: it is no success as a whole. */
  partial?: true;
}

/** Read the named outcome off a transaction response. Never invents a state: an unrecognised status is `unknown`. */
export function intentOutcome(tx: IntentReading | null | undefined): IntentOutcome {
  const status = typeof tx?.status === 'string' ? tx.status : '';
  const cls = classifyIntentStatus(status);
  const reasonCode = typeof tx?.reason_code === 'string' && tx.reason_code ? tx.reason_code : null;
  const part = tx?.execution_mode === 'kernel' && tx.partial === true ? { partial: true as const } : {};
  switch (cls) {
    case 'terminal_success':
      return { status, class: cls, terminal: true, outcome: 'completed', reason: null, ...part };
    case 'terminal_gas_only':
      return { status, class: cls, terminal: true, outcome: 'completed_unproven', reason: reasonCode ?? EXECUTION_PROOF_UNAVAILABLE };
    case 'executed':
      return { status, class: cls, terminal: kernelClosed(tx!), outcome: 'executed', reason: null, ...part };
    case 'terminal_failure':
      return { status, class: cls, terminal: true, outcome: 'failed', reason: reasonCode };
    case 'in_flight':
      return { status, class: cls, terminal: false, outcome: 'pending', reason: null };
    default:
      return { status, class: cls, terminal: false, outcome: 'unknown', reason: null };
  }
}
