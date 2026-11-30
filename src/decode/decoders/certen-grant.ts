/**
 * Built-in decoder: a CERTEN Grant entry written on a grantor's `certen-grants` data account (EWA-F198).
 *
 * A Grant supersede is a WriteData of ONE data entry: element 0 the UTF-8 canonical Grant, element 1 the UTF-8 canonical envelope
 * bound to that Grant's hash (core envelope.ts decodeEntry, GR-07/GR-43). Before this decoder it was "Unrecognized data write" to
 * every seat signer, so no fact said it carries no contract call: a bound seat's `deny-self-call` (A7) could not be evaluated and
 * the engine decided nothing (live: the Corrin ewa3 remap, EWA-F198).
 *
 * The claim is narrow and never a guess. It claims a write only when ALL of these hold:
 *   - the body is a writeData whose entry data is exactly the two hex elements of one entry;
 *   - the account written is `<adi>/certen-grants`;
 *   - the core decodes the entry as a canonical Grant entry (every refusal of decodeEntry declines the claim);
 *   - the Grant validates and its grantor is the ADI of the account written.
 * Then it states the facts that are provable from the body: a Grant entry is data, it carries no contract call (selfCall false,
 * targetKnown true), and it names the Grant by id, version and hash. Anything else declines, so write-data still describes it as
 * unrecognized and the rules stay indeterminate.
 */
import { DecodeContext, DecodedAction, SummaryDecoder, TxBody } from '../types.js';
import { decodeEntry } from '../../core/envelope.js';
import { validateGrant } from '../../core/grant-profile.js';
import { hashGrant } from '../../core/hashes.js';

const HEX = /^(?:[0-9a-f]{2})*$/i;
const GRANTS_ACCOUNT = /^(acc:\/\/[^/\s]+)\/certen-grants$/i;

export const certenGrantDecoder: SummaryDecoder = {
  name: 'certen-grant',

  decode(body: TxBody, ctx: DecodeContext): DecodedAction | undefined {
    if (body.type !== 'writeData') return undefined;
    const account = GRANTS_ACCOUNT.exec(ctx.principal ?? '');
    if (!account) return undefined;
    const data = (body.entry as { data?: unknown } | undefined)?.data;
    if (!Array.isArray(data) || data.length !== 2 || !data.every((x) => typeof x === 'string' && HEX.test(x))) return undefined;
    const elements = (data as string[]).map((h) => Uint8Array.from(Buffer.from(h, 'hex')));
    const d = decodeEntry({ account: 'grants', elements });
    if (!d.ok || d.account !== 'grants') return undefined;
    const g = validateGrant(d.grant);
    if (!g.ok) return undefined;
    if (g.grant.grantor.adi.toLowerCase() !== account[1]!.toLowerCase()) return undefined;
    const hash = hashGrant(g.grant);
    return {
      summary: {
        action: `Grant ${g.grant.grantId} version ${g.grant.version} (${hash}) recorded on ${ctx.principal}`,
        // a Grant entry is a data record: provably no contract call is made by this body
        selfCall: false,
        targetKnown: true,
        raw: { certenGrant: { grantId: g.grant.grantId, version: g.grant.version, hash, subject: g.grant.subject.adi, grantor: g.grant.grantor.adi } },
      },
    };
  },
};
