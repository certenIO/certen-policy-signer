/**
 * A request as the database can keep it (VR C11, review 1 L2). PostgreSQL JSON refuses a NUL character and half a surrogate pair, so a memo with one made
 * every poll an error: nobody ever saw the transaction, and nobody could deny it. Such characters are replaced and the request is marked. The reader refuses
 * a marked request by name (`text_not_storable`): what is kept is no longer what was sent, so a person can deny it and nobody can approve it.
 */
import type { PolicyRequest } from '../contract/signer-types.js';

export const TEXT_REPLACED = 'textNotStorable';
const NUL = String.fromCharCode(0);
const REPLACEMENT = String.fromCodePoint(0xfffd);
const clean = (s: string): string => [...s].map((c) => { const n = c.codePointAt(0)!; return c === NUL || (n >= 0xd800 && n <= 0xdfff) ? REPLACEMENT : c; }).join('');

/** The same object when everything in it can be kept. */
export function storable(request: PolicyRequest): PolicyRequest {
  let changed = false;
  const text = (s: string): string => { const c = clean(s); if (c !== s) changed = true; return c; };
  const walk = (v: unknown): unknown => {
    if (typeof v === 'string') return text(v);
    if (Array.isArray(v)) return v.map(walk);
    if (v !== null && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [text(k), walk(x)]));
    return v;
  };
  const out = walk(request) as Record<string, unknown>;
  return changed ? ({ ...out, [TEXT_REPLACED]: true } as unknown as PolicyRequest) : request;
}
