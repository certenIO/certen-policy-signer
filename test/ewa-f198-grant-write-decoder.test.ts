/**
 * EWA-F198: a Grant supersede (a WriteData of one canonical Grant entry on <grantor>/certen-grants) was "Unrecognized data write" to every
 * seat signer, so no fact said it carries no contract call: a bound seat's rule `deny-self-call` (A7) could not be evaluated and the engine
 * decided nothing (live: the Corrin ewa3 remap c323e033, officer intake 404). The certen-grant decoder claims such a write ONLY when the
 * whole entry is a valid canonical Grant entry (core decodeEntry: exactly two canonical elements, the envelope bound to the Grant's hash)
 * whose grantor is the ADI of the account written; it states the provable facts (no contract call: selfCall false, targetKnown true) and
 * names the Grant. Anything else still falls to write-data as unrecognized. Every party is FICTIONAL.
 */
import { describe, expect, it } from 'vitest';
import { buildRegistry, DEFAULT_DECODER_ORDER } from '../src/decode/registry.js';
import { certenGrantDecoder } from '../src/decode/decoders/certen-grant.js';
import { hashGrant } from '../src/core/hashes.js';
import { S_GRANTS, grantElements, sceneGrant } from './support/grant-scene.js';

const hex = (els: Uint8Array[]): string[] => els.map((e) => Buffer.from(e).toString('hex'));
const body = (data: unknown) => ({ type: 'writeData', entry: { type: 'doubleHash', data } });

describe('EWA-F198: the certen-grant decoder', () => {
  const g = sceneGrant();
  const data = hex(grantElements(g));

  it('is a built-in decoder that runs before write-data in the default order', () => {
    expect(DEFAULT_DECODER_ORDER).toContain('certen-grant');
    expect(DEFAULT_DECODER_ORDER.indexOf('certen-grant')).toBeLessThan(DEFAULT_DECODER_ORDER.indexOf('write-data'));
  });

  it('claims a canonical Grant entry on the grantor\'s certen-grants: no contract call, the Grant named by id, version and hash', () => {
    const out = buildRegistry(undefined).decode(body(data), { principal: S_GRANTS });
    expect(out.decodedBy).toBe('certen-grant');
    expect(out.summary.selfCall).toBe(false);
    expect(out.summary.targetKnown).toBe(true);
    expect(out.summary.action).toBe(`Grant ${g.grantId} version ${g.version} (${hashGrant(g)}) recorded on ${S_GRANTS}`);
    expect(out.summary.calldataDecoded).toBeUndefined();
  });

  it('declines (write-data then reports it unrecognized) another account, another grantor, a tampered or extra element, and non-hex data', () => {
    const decline = (b: unknown, principal: string) => certenGrantDecoder.decode(b as never, { principal });
    expect(decline(body(data), 'acc://fic-grantor.acme/other-data')).toBeUndefined();
    expect(decline(body(data), 'acc://someone-else.acme/certen-grants')).toBeUndefined();
    const tampered = [data[0]!.replace(/2c/, '2c20'), data[1]!];
    expect(decline(body(tampered), S_GRANTS)).toBeUndefined();
    expect(decline(body([...data, data[1]!]), S_GRANTS)).toBeUndefined();
    expect(decline(body(['zz', data[1]!]), S_GRANTS)).toBeUndefined();
    expect(decline({ type: 'sendTokens' }, S_GRANTS)).toBeUndefined();
    // through the default chain, the declined write is still described honestly
    const out = buildRegistry(undefined).decode(body(tampered), { principal: S_GRANTS });
    expect(out.decodedBy).toBe('write-data');
    expect(out.summary.action).toBe(`Unrecognized data write on ${S_GRANTS}`);
    expect(out.summary.selfCall).toBeUndefined();
  });
});
