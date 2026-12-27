/**
 * The bank-payment anchors of a seat (VR C11, T-336): `SEAT_AUTHORIZATION_ANCHORS`, `chainId:address` of every AuthorizationAnchor contract, comma separated.
 *
 * A bank payment (Tier B) is bound by a call of `anchor(bytes32 instructionHash)`, which moves nothing by itself. The signer names that contract from its own
 * pins, and it decodes no call of a kernel payment, so here the seat names it. Any other contract with a function of that name is a call nobody can value.
 */
export const ANCHOR_SELECTOR = 'eecdf927';

/** The instruction hash of a call that is exactly `anchor(bytes32)`, lower case without 0x; else null. */
export const anchoredHash = (data: string): string | null => (/^0xeecdf927[0-9a-f]{64}$/i.test(data) ? data.slice(10).toLowerCase() : null);

/** Every instruction hash the calls of these legs anchor. */
export const anchoredHashes = (legs: ReadonlyArray<{ calls?: ReadonlyArray<{ data: string }> }>): string[] =>
  [...new Set(legs.flatMap((l) => (l.calls ?? []).map((c) => anchoredHash(c.data))).filter((h): h is string => h !== null))];

export class AuthorizationAnchorsError extends Error {
  override name = 'AuthorizationAnchorsError';
}

/** The anchors, lower case; empty when the seat has none. Anything that is not such a list refuses to start. */
export function authorizationAnchorsFromEnv(env: Record<string, string | undefined>): ReadonlySet<string> {
  const text = (env['SEAT_AUTHORIZATION_ANCHORS'] ?? '').trim();
  if (text === '') return new Set();
  return new Set(text.split(',').map((x) => {
    const one = x.trim();
    if (!/^[1-9][0-9]{0,15}:0x[0-9a-fA-F]{40}$/.test(one)) throw new AuthorizationAnchorsError(`SEAT_AUTHORIZATION_ANCHORS: ${JSON.stringify(one)} is not chainId:address`);
    return one.toLowerCase();
  }));
}
