/**
 * What the screens show for a kernel intent, and the one judgement of an approval of one (VR C11 WP1, C11-A1, C01-A9).
 *
 * The review and confirmation screens carry the digest of the view they showed. The write path (ReviewStore.recordVote, on the locked row) reads the
 * request again, builds the view again and compares: an approval that carries no digest was given without the screen, and one that carries another
 * digest was given for something else. The view holds the transaction hash, and that hash was recomputed from the bytes the view was read from.
 * A denial is never judged here.
 */
import type { PolicyRequest } from '../contract/signer-types.js';
import { isFlaggedCall } from '../binding/kernel-actions.js';
import type { TokenRegistry } from '../core/calldata-registry.js';
import { tokenCallOf } from './token-call.js';
import { kernelRefusal, readKernelRequest, type KernelReading, type KernelRefusal } from './read.js';
import { releaseNow, type KernelReleaseList } from './release.js';
import { kernelDigest, kernelView, plainText, type KernelView } from './view.js';
import { isDisplay, verifiedSummaryHash } from '../handoff/summary.js';

export interface KernelContext {
  /** this seat's signer is too old to send the transaction of a data write, and the deployment takes approvals of one all the same (old-signer.ts) */
  uncheckedDataWrites?: boolean;
  /** the seat's token list: names and decimals of tokens */
  registry: TokenRegistry;
  /** the seat's bank-payment anchors, `chainId:address` (anchors.ts) */
  anchors?: ReadonlySet<string>;
  /** the instructions declared to this seat that the request anchors, by their hash: what a bank payment pays (ReviewStore.kernelInstructions) */
  instructions?: ReadonlyMap<string, unknown>;
  /** the seat approves only calls that it understands (SEAT_DECODED_REVIEW=required without SEAT_ALLOW_RAW): see `unlistedCall` */
  understoodOnly?: boolean;
  /** the released verifiers, with the lists that follow; null when the seat has no list */
  release: KernelReleaseList | null;
}

export interface KernelScreen {
  /** what the card is about: a kernel intent, or a data write whose content was not, or could not be, checked */
  about: 'kernel' | 'data_write';
  /** the request holds a transaction that is not the one of the hash: nothing said about it may be shown as what would happen */
  contradicted: boolean;
  /** what was read; null when nothing may be shown, because it could not be read */
  view: KernelView | null;
  /** why this cannot be approved now; null when it can */
  refusal: KernelRefusal | null;
  /** what an approval from this screen carries; null when nothing can be approved */
  digest: string | null;
  /** the lines the signer sends to the officer's device, with whether its summary hash is the hash of them; null when it sent none */
  signerLines: { pairs: ReadonlyArray<readonly [string, string]>; summary: 'verified' | string } | null;
}

function signerLines(request: PolicyRequest): KernelScreen['signerLines'] {
  if (!isDisplay(request.display) || request.display.length === 0) return null;
  const v = verifiedSummaryHash(request);
  return { pairs: request.display.map(([l, x]) => [plainText(l), plainText(x)] as const), summary: v.ok ? 'verified' : v.refusal };
}

/**
 * A transferWithReference, a mint or a setHolderStatus is bound by its structure alone (kernel-actions.ts): that the contract is a token which means it so is
 * the statement of this seat's token list, as on the old path (DE-107, DE-114, DE-117). At a seat that approves only what it understands, a call of the three
 * that the list does not vouch for is held by the old name.
 */
function unlistedCall(reading: KernelReading, ctx: KernelContext): KernelRefusal | null {
  if (ctx.understoodOnly !== true || reading.state !== 'read') return null;
  for (const [i, leg] of reading.intent.legs.entries()) {
    for (const [k, call] of (leg.calls ?? []).entries()) {
      if (call.target === leg.kernel || !isFlaggedCall(call.data)) continue;
      const d = tokenCallOf(leg, call, ctx.registry);
      if (!d.listed) return { code: 'decode_required', detail: `leg ${i + 1}, call ${k + 1}: this seat's token list does not say that ${call.target} is a token with this call (${d.reason})` };
    }
  }
  return null;
}

/** Why this must not be approved now, or null: what can be told from the intent, then what this seat's token list has to say. */
export const kernelRefusalAt = (reading: KernelReading, ctx: KernelContext, nowMs: number): KernelRefusal | null =>
  kernelRefusal(reading, nowMs, ctx.release, ctx.uncheckedDataWrites) ?? unlistedCall(reading, ctx);

/** The screen of a kernel intent, or of a data write whose content is not known to be the content of its hash; undefined for every other request. */
export function kernelScreen(request: PolicyRequest, ctx: KernelContext, nowMs: number): KernelScreen | undefined {
  const reading = readKernelRequest(request);
  if (reading.state === 'none') return undefined;
  const refusal = kernelRefusalAt(reading, ctx, nowMs);
  const view = reading.state === 'read' ? kernelView(reading, ctx.registry, releaseNow(ctx.release, nowMs), { anchors: ctx.anchors ?? new Set(), instructions: ctx.instructions ?? new Map() }) : null;
  const unread = reading.state === 'unreadable' ? reading : null;
  return { about: unread?.about ?? 'kernel', contradicted: unread?.sent === true, view, refusal, digest: view === null || refusal !== null ? null : kernelDigest(view), signerLines: signerLines(request) };
}

export type KernelApprovalVerdict = { ok: true } | { ok: false; code: string; message: string };

/** May this approval, given on a screen that posted `digest`, be recorded? */
export function judgeKernelApproval(request: PolicyRequest, digest: string | undefined, ctx: KernelContext, nowMs: number): KernelApprovalVerdict {
  const screen = kernelScreen(request, ctx, nowMs);
  if (screen === undefined) return { ok: true };
  if (screen.refusal !== null) return { ok: false, code: screen.refusal.code, message: `This ${screen.about === 'kernel' ? 'kernel intent' : 'data write'} cannot be approved: ${refusalText(screen.refusal)}` };
  // only an old signer's data write gets here with nothing read: the seat's setting takes it, and the page says that it was not checked
  if (screen.view === null) return { ok: true };
  if (digest === undefined || digest === '') {
    return { ok: false, code: 'kernel_display_incomplete', message: 'This approval does not say what was shown. Approve a kernel intent from its review screen.' };
  }
  if (digest !== screen.digest) {
    return { ok: false, code: 'kernel_display_changed', message: 'What was shown is not what would be approved now. Reload the page and read the transaction again.' };
  }
  return { ok: true };
}

export const refusalText = (r: KernelRefusal): string => `${r.code}${r.rule === undefined ? '' : ` (${r.rule})`}: ${r.detail}`;
