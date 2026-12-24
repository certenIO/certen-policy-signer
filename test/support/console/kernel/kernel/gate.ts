/**
 * What the screens show for a kernel intent, and the one judgement of an approval of one (VR C11 WP1, C11-A1, C01-A9).
 *
 * The review and confirmation screens carry the digest of the view they showed. The write path (ReviewStore.recordVote, on the locked row) reads the
 * request again, builds the view again and compares: an approval that carries no digest was given without the screen, and one that carries another
 * digest was given for something else. The view holds the transaction hash, and that hash was recomputed from the bytes the view was read from.
 * A denial is never judged here.
 */
import type { PolicyRequest } from '../contract/signer-types.js';
import type { TokenRegistry } from '../core/calldata-registry.js';
import { kernelRefusal, readKernelRequest, type KernelRefusal } from './read.js';
import type { KernelReleaseList } from './release.js';
import { kernelDigest, kernelView, type KernelView } from './view.js';

export interface KernelContext {
  /** the seat's token list: names and decimals of tokens */
  registry: TokenRegistry;
  /** the released verifiers; null when the seat has no list */
  release: KernelReleaseList | null;
}

export interface KernelScreen {
  /** what was read; null when nothing may be shown, because it could not be read */
  view: KernelView | null;
  /** why this cannot be approved now; null when it can */
  refusal: KernelRefusal | null;
  /** what an approval from this screen carries; null when nothing can be approved */
  digest: string | null;
}

/** The screen of a request that is about a kernel intent; undefined for every other request. */
export function kernelScreen(request: PolicyRequest, ctx: KernelContext, nowMs: number): KernelScreen | undefined {
  const reading = readKernelRequest(request);
  if (reading.state === 'none') return undefined;
  const refusal = kernelRefusal(reading, nowMs, ctx.release);
  const view = reading.state === 'read' ? kernelView(reading, ctx.registry) : null;
  return { view, refusal, digest: view === null || refusal !== null ? null : kernelDigest(view) };
}

export type KernelApprovalVerdict = { ok: true } | { ok: false; code: string; message: string };

/** May this approval, given on a screen that posted `digest`, be recorded? */
export function judgeKernelApproval(request: PolicyRequest, digest: string | undefined, ctx: KernelContext, nowMs: number): KernelApprovalVerdict {
  const screen = kernelScreen(request, ctx, nowMs);
  if (screen === undefined) return { ok: true };
  if (screen.refusal !== null) return { ok: false, code: screen.refusal.code, message: `This kernel intent cannot be approved: ${refusalText(screen.refusal)}` };
  if (digest === undefined || digest === '') {
    return { ok: false, code: 'kernel_display_incomplete', message: 'This approval does not say what was shown. Approve a kernel intent from its review screen.' };
  }
  if (digest !== screen.digest) {
    return { ok: false, code: 'kernel_display_changed', message: 'What was shown is not what would be approved now. Reload the page and read the transaction again.' };
  }
  return { ok: true };
}

export const refusalText = (r: KernelRefusal): string => `${r.code}${r.rule === undefined ? '' : ` (${r.rule})`}: ${r.detail}`;
