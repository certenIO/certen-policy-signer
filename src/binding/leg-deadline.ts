/**
 * EWA-F168: the declared leg deadlines of a CERTEN intent, read for the approve guard of the orchestrator (no approve vote at or after the earliest one).
 *
 * A transaction that is not a CERTEN intent (any other body, or a writeData whose first entry is not a `CERTEN_INTENT` object) declares no leg deadline:
 * `{ ok: true, deadlines: [] }`. A CERTEN intent whose cross-chain blob cannot be read, or one of whose legs carries a `deadline_timestamp` that is present
 * but not a non-negative safe integer (Unix seconds), is refused BY NAME (`leg_deadline_unreadable`), never read as "no deadline". A deadline of 0 (or an
 * absent one) is "not declared", exactly as the leaf expiry bound reads it (DE-87, src/core/leaf-expiry.ts). Pure.
 */
export type LegDeadlines = { ok: true; deadlines: number[] } | { ok: false; reason: 'leg_deadline_unreadable'; detail: string };

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

function blobJson(el: unknown): unknown {
  if (typeof el !== 'string' || !/^(0x)?([0-9a-fA-F]{2})*$/.test(el)) return undefined;
  try { return JSON.parse(Buffer.from(el.replace(/^0x/, ''), 'hex').toString('utf8')) as unknown; } catch { return undefined; }
}

export function intentLegDeadlines(rawTransaction: unknown): LegDeadlines {
  const body = isObj(rawTransaction) && isObj(rawTransaction['body']) ? rawTransaction['body'] : undefined;
  if (body === undefined || body['type'] !== 'writeData') return { ok: true, deadlines: [] };
  const entry = body['entry'];
  const data = isObj(entry) ? entry['data'] : undefined;
  if (!Array.isArray(data) || data.length === 0) return { ok: true, deadlines: [] };
  const blob0 = blobJson(data[0]);
  if (!isObj(blob0) || blob0['kind'] !== 'CERTEN_INTENT') return { ok: true, deadlines: [] };
  const crossChain = data.length > 1 ? blobJson(data[1]) : undefined;
  if (!isObj(crossChain) || !Array.isArray(crossChain['legs'])) return { ok: false, reason: 'leg_deadline_unreadable', detail: 'the CERTEN intent carries no readable legs' };
  const deadlines: number[] = [];
  for (const [i, leg] of (crossChain['legs'] as unknown[]).entries()) {
    if (!isObj(leg)) return { ok: false, reason: 'leg_deadline_unreadable', detail: `leg ${i} is not an object` };
    const d = leg['deadline_timestamp'];
    if (d === undefined || d === null) continue;
    if (typeof d !== 'number' || !Number.isSafeInteger(d) || d < 0) return { ok: false, reason: 'leg_deadline_unreadable', detail: `leg ${i} deadline_timestamp ${JSON.stringify(d)}` };
    if (d > 0) deadlines.push(d);
  }
  return { ok: true, deadlines };
}

/**
 * EWA-F168: the refusal of an APPROVE at time `nowMs` (the orchestrator's machine vote and officer intake's person vote judge it the same way): `leaf_expiry_passed`
 * at or after the earliest declared leg deadline (the validator executes a leg only before it), `leg_deadline_unreadable` for an intent whose deadline cannot be
 * read, undefined otherwise (no declared deadline, or all ahead). A reject is never refused here: it can only end the transaction.
 */
export function legDeadlineRefusal(rawTransaction: unknown, nowMs: number): { lastError: string; reason: string; evidence?: Record<string, unknown> } | undefined {
  const legs = intentLegDeadlines(rawTransaction);
  if (!legs.ok) return { lastError: legs.reason, reason: `refusing to approve: the intent's leg deadline cannot be read (${legs.detail})` };
  if (legs.deadlines.length === 0) return undefined;
  const earliest = Math.min(...legs.deadlines);
  if (nowMs < earliest * 1000) return undefined;
  const at = new Date(earliest * 1000).toISOString();
  return { lastError: 'leaf_expiry_passed', reason: `refusing to approve: the intent's declared leg deadline ${at} has passed (now ${new Date(nowMs).toISOString()}); its leg can no longer execute`, evidence: { legDeadline: at } };
}
