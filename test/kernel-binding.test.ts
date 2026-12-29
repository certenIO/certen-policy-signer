/**
 * VR T-217: a seat that signs only bound decisions binds a payment from a kernel account from the bytes of its own entry, and names the Grant that holds the
 * account itself. The vectors and src/binding/kernel-actions.ts are held by the approval console too, byte for byte. Every party is FICTIONAL.
 */
import { onlineFacts } from '../src/binding/read-cache.js';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { kernelDisplay } from '../src/binding/kernel-display.js';
import { CLAIMS_PREFIX, claimsMetadata, type KernelClaims } from '../src/binding/claims.js';
import { chooseKernelGrant, type KernelAction } from '../src/binding/kernel-actions.js';
import { kernelRequestOf } from '../src/binding/kernel-request.js';
import { relayAccountRoute } from '../src/binding/relay-routes.js';
import type { Grant } from '../src/core/grant-profile.js';
import { hashGrant } from '../src/core/hashes.js';
import { intentBody } from './support/binding-fixtures.js';
import { NOW_S, approveFor, rig, txOf, type Body } from './support/binding-rig.js';
import { S_BOOK, S_GRANTOR, S_GRANTS, S_NOW, grantElements, grantScene, sceneGrant } from './support/grant-scene.js';

const at = (...p: string[]) => join(import.meta.dirname, '..', ...p);
const sha = (f: string) => createHash('sha256').update(readFileSync(f)).digest('hex');
interface Vector { name: string; txHash: string; transaction: { header: { principal: string }; body: Body }; binding: { control: boolean; requestHash: string; request: Record<string, unknown>; leafExpiry: number; actions: KernelAction[] } }
const VECTORS = JSON.parse(readFileSync(at('test', 'fixtures', 'kernel-binding', 'vectors.json'), 'utf8')) as Vector[];
const vector = (name: string): Vector => VECTORS.find((v) => v.name === name)!;

describe('both sides make the same binding from the same bytes', () => {
  it('the file and the vectors are the ones the console holds', () => {
    expect(sha(at('src', 'binding', 'kernel-actions.ts'))).toBe('2173cf94413d02270b5d3c5469e338697550e45f698a9a5302b43da6584c59be');
    expect(sha(at('test', 'fixtures', 'kernel-binding', 'vectors.json'))).toBe('c743f6a2a4527ac33849b7b29d53ea70e3f70d08e99e2f489c65a4445c86e8d2');
  });
  it.each(VECTORS)('$name', (v) => {
    const k = kernelRequestOf({ txHash: v.txHash, rawTransaction: v.transaction });
    if (!k?.ok) throw new Error(JSON.stringify(k));
    const { control, requestHash, request, leafExpiry, actions } = k.binding;
    expect({ control, requestHash, request, leafExpiry, actions }).toEqual(v.binding);
  });
  it('any other data write is none of its business', () => {
    expect(kernelRequestOf({ txHash: 'ab'.repeat(32), rawTransaction: { header: { principal: 'acc://a.acme/x' }, body: { type: 'writeData', entry: { type: 'doubleHash', data: ['00'] } } } })).toBeUndefined();
  });
});

const ACCOUNT = `${S_GRANTOR}/kernel`;
const [first] = vector('transfer').binding.actions;
const KERNEL = String(first!.request['source']);
const PAYEE = String(first!.request['beneficiary']);
const TOKEN = String(first!.request['asset']);
const asset = { chainId: 84532, token: TOKEN };
const kernelGrant = (over: Partial<Grant> = {}): Grant => sceneGrant({
  grantId: 'fic-kernel-pay',
  scope: { actions: ['erc20.transfer', 'erc20.approve'], accounts: [{ chainId: 84532, address: KERNEL }], beneficiaries: [{ chainId: 84532, address: PAYEE }], assets: [asset] },
  limits: [{ asset, perTransaction: '1000', cumulative: { amount: '5000', periodSeconds: 86400 }, count: { max: 3, periodSeconds: 86400 } }],
  approvals: [{ asset, tiers: [{ upTo: null, required: [{ book: `${S_GRANTOR}/treasury`, threshold: 1 }] }] }],
  ...over,
} as Partial<Grant>);
function scene(...grants: Grant[]) {
  const s = grantScene();
  for (const g of grants) s.node.write(S_GRANTS, grantElements(g));
  return s;
}
const choose = (s: ReturnType<typeof grantScene>, name = 'transfer', now = S_NOW) => chooseKernelGrant(onlineFacts(s.cache.evaluation()), { grantorAdi: S_GRANTOR, grantorBook: S_BOOK, now, actions: vector(name).binding.actions });
const ref = (g: Grant) => ({ grantId: g.grantId, version: g.version, grantHash: hashGrant(g) });

describe('which Grant holds a kernel payment', () => {
  it('the one whose scope names the account; a Grant of another account says nothing', async () => {
    const g = kernelGrant();
    expect(await choose(scene(g))).toEqual({ ok: true, grantRef: ref(g), subject: g.subject.adi });
    expect(await choose(scene())).toEqual({ ok: true, grantRef: null, subject: null });
  });
  it('of two that name the account, the one that allows the payment; both: refused, whatever the limits say', async () => {
    const g = kernelGrant();
    const other = kernelGrant({ grantId: 'fic-other', scope: { ...g.scope, beneficiaries: [{ chainId: 84532, address: '0x' + '99'.repeat(20) }] } });
    expect(await choose(scene(g, other))).toMatchObject({ grantRef: ref(g) });
    const wide = kernelGrant({ grantId: 'fic-wide', limits: [{ ...g.limits[0]!, perTransaction: '5000' }] } as Partial<Grant>);
    expect(await choose(scene(g, wide))).toMatchObject({ ok: false, reason: 'kernel_grant_ambiguous' });
  });
  it('of several that fit equally, the one that the payment names itself; a name that is none of them picks nothing', async () => {
    const g = kernelGrant();
    const wide = kernelGrant({ grantId: 'fic-wide' });
    const other = kernelGrant({ grantId: 'fic-other', scope: { ...g.scope, beneficiaries: [{ chainId: 84532, address: '0x' + '99'.repeat(20) }] } });
    const naming = (claimed: string | null, ...grants: Grant[]) => chooseKernelGrant(onlineFacts(scene(...grants).cache.evaluation()), { grantorAdi: S_GRANTOR, grantorBook: S_BOOK, now: S_NOW, actions: vector('transfer').binding.actions, claimed });
    expect(await naming('fic-wide', g, wide)).toMatchObject({ ok: true, grantRef: ref(wide) });
    expect(await naming(g.grantId, g, wide)).toMatchObject({ ok: true, grantRef: ref(g) });
    for (const claimed of [null, 'fic-nobody', 'fic-other']) expect(await naming(claimed, g, wide, other)).toMatchObject({ ok: false, reason: 'kernel_grant_ambiguous' });
    // the name moves nothing where one Grant alone fits
    expect(await naming('fic-other', g, other)).toMatchObject({ grantRef: ref(g) });
  });
  it('one that allows a part of the payment holds all of it; an account whose Grant has ended is still held by it', async () => {
    const g = kernelGrant({ scope: { ...kernelGrant().scope, actions: ['erc20.transfer'] } });
    expect(await choose(scene(g), 'transferFrom and approve')).toMatchObject({ grantRef: ref(g) });
    const ended = kernelGrant({ grantId: 'fic-a-ended', validity: { notBefore: 1_800_000_000, notAfter: 1_800_000_100 } });
    expect(await choose(scene(ended, g), 'transferFrom and approve')).toMatchObject({ grantRef: ref(g) });
    expect(await choose(scene(g), 'transfer', g.validity.notAfter + 1)).toMatchObject({ grantRef: ref(g) });
  });
  it('no Grants account is no Grant only when the node says that there is none', async () => {
    const s = scene();
    const none = { ...onlineFacts(s.cache.evaluation()), authorities: async () => null };
    const ask = (absent?: () => Promise<boolean | null>) => chooseKernelGrant({ ...none, ...(absent ? { absent } : {}) }, { grantorAdi: S_GRANTOR, now: S_NOW, actions: vector('transfer').binding.actions });
    expect(await ask(async () => true)).toEqual({ ok: true, grantRef: null, subject: null });
    for (const a of [undefined, async () => null, async () => false, async () => { throw new Error('down'); }]) expect(await ask(a)).toMatchObject({ ok: false, reason: 'kernel_grants_unreadable' });
  });
  it('an entry that is no Grant, in the account that holds the Grants, is refused', async () => {
    for (const s of [scene(kernelGrant()), scene()]) {
      s.node.write(S_GRANTS, [new Uint8Array([1])]);
      expect(await choose(s)).toMatchObject({ ok: false, reason: 'kernel_grants_unreadable' });
    }
  });
  it('the relay tells an account that is not there from one it cannot read', async () => {
    const s = scene();
    const ask = (account: string) => relayAccountRoute(s.cache.evaluation(), 'authorities', account);
    expect(await ask('acc://nobody.acme/certen-grants')).toMatchObject({ status: 200, body: { authorities: [], absent: true } });
    expect((await ask(S_GRANTS)).body).toEqual({ authorities: [S_BOOK] });
    expect(await ask('acc://nobody.acme/tokens')).toMatchObject({ status: 502, body: { error: 'unreadable' } });
    s.node.down.add('acc://down.acme/certen-grants');
    expect((await ask('acc://down.acme/certen-grants')).status).not.toBe(200);
  });
});

describe('what the seat signs', () => {
  const rules = { requireGrant: true, grantorAdi: S_GRANTOR, grantorBook: S_BOOK };
  type RigRules = Parameters<typeof rig>[0]['rules'];
  /** the seat with one decision of the console about vector `name`: what became of it */
  async function decided(name: string, o: { hash?: string; grantHash?: string | null; verb?: 'approve' | 'deny'; grants?: Grant[]; rules?: RigRules; world?: ReturnType<typeof grantScene>['world'] | null; metadata?: string } = {}) {
    const { body } = vector(name).transaction;
    const tx = txOf(body, ACCOUNT, undefined, o.metadata);
    const k = kernelRequestOf({ txHash: tx, rawTransaction: { header: { principal: ACCOUNT }, body } });
    if (!k?.ok) throw new Error('vector');
    const world = o.world === undefined ? scene(...(o.grants ?? [kernelGrant()])).world : o.world;
    const reply = approveFor(intentBody(), { requestHash: o.hash ?? k.binding.requestHash, grantHash: o.grantHash === undefined ? hashGrant(kernelGrant()) : o.grantHash }, o.verb ?? 'approve');
    const r = rig({ body, principal: ACCOUNT, ...(o.metadata ? { metadata: o.metadata } : {}), rules: { ...rules, ...o.rules }, ...(world ? { world } : {}), reply });
    const out = await r.handle();
    return `${out.status} ${out.lastError ?? ''}`.trim();
  }

  it('an approval of the payment it read, under the Grant that holds the account', async () => {
    expect(await decided('transfer')).toBe('signed');
    expect(await decided('transferFrom and approve')).toBe('signed');
  });
  describe('VF-26: a payment that says itself which Grant and which subject it is for', () => {
    const g = kernelGrant();
    const true_: KernelClaims = { grant: { ...ref(g), grantor: S_GRANTOR }, subject: { adi: g.subject.adi, type: g.subject.type } };
    const claim = (c: KernelClaims) => ({ metadata: claimsMetadata(c) });
    it('the claims are read by the file that the SDK, the gateway and the bridge have', () => {
      expect(sha(at('src', 'binding', 'claims.ts'))).toBe('f1954b90a9e12853495b756c7e2e571fe1e671bb32962879fab62626c06a4a16');
    });
    it('is approved when they are the ones that the seat finds itself, or when it says nothing of them', async () => {
      expect(await decided('transfer', claim(true_))).toBe('signed');
      expect(await decided('transfer', claim({ policyHash: '0x' + 'c0'.repeat(32) }))).toBe('signed');
    });
    it.each<[string, KernelClaims, string]>([
      ['another version', { grant: { ...true_.grant!, version: 2 } }, 'grant_unverified'], ['another hash', { grant: { ...true_.grant!, grantHash: '0x' + '0a'.repeat(32) } }, 'grant_unverified'],
      ['another grantor', { grant: { ...true_.grant!, grantor: 'acc://stranger.acme' } }, 'grant_unverified'], ['another subject', { ...true_, subject: { ...true_.subject!, adi: 'acc://stranger.acme' } }, 'grant_unverified'],
      ['another type of the subject', { ...true_, subject: { ...true_.subject!, type: true_.subject!.type === 'agent' ? 'merchant' : 'agent' } }, 'grant_unverified'],
    ])('no approval beside a false claim: %s; a refusal is still taken', async (_n, c, want) => {
      expect(await decided('transfer', claim(c))).toContain(want);
      expect(await decided('transfer', { ...claim(c), verb: 'deny' })).toBe(await decided('transfer', { verb: 'deny' }));
    });
    it('no approval of a claimed Grant at a seat that finds none for the account', async () => {
      const none = { grants: [], grantHash: null, rules: { requireGrant: false } };
      expect(await decided('transfer', none)).toBe('signed');
      expect(await decided('transfer', { ...none, ...claim(true_) })).toContain('grant_unverified');
    });
    it('the reference and the key book of the subject are said not to be compared', async () => {
      const c = { ...true_, subject: { ...true_.subject!, keyBook: `${true_.subject!.adi}/book`, id: 'approved by harbor treasury' } };
      expect(await decided('transfer', claim(c))).toBe('signed');
      const { body } = vector('transfer').transaction;
      const shown = kernelDisplay({ header: { principal: ACCOUNT, ...claim(c) }, body })!;
      expect(shown).toContainEqual(['Not compared with anything by this signer', 'the key book of the subject, the reference of the subject']);
      const plain = kernelDisplay({ header: { principal: ACCOUNT, ...claim(true_) }, body })!;
      expect(plain.map((p) => p[0])).not.toContain('Not compared with anything by this signer');
      // A seat without bound decisions compares nothing at all, and nobody is to think that it did.
      const only = 'compared only at a seat with bound decisions; at any other seat nobody compared them';
      expect(plain).toContainEqual(['The Grant and the subject of these claims', only]);
      expect(kernelDisplay({ header: { principal: ACCOUNT, ...claim({ grant: true_.grant!, exception: true }) }, body })).toEqual(expect.arrayContaining([
        ['The Grant of these claims', only], ['Not compared with anything by this signer', 'whether the exception was ever signed']]));
    });
    it('of two Grants that allow it, the claimed one is approved, and only that one; the claim of another grantor names none of them', async () => {
      const two = { grants: [g, kernelGrant({ grantId: 'fic-wide' })] };
      expect(await decided('transfer', two)).toContain('grant_unverified');
      expect(await decided('transfer', { ...two, ...claim(true_) })).toBe('signed');
      expect(await decided('transfer', { ...two, ...claim({ grant: { ...ref(two.grants[1]!), grantor: S_GRANTOR } }) })).toContain('binding: grant_');
      expect(await decided('transfer', { ...two, ...claim({ grant: { ...true_.grant!, grantor: 'acc://stranger.acme' } }) })).toContain('grant_unverified');
      expect(await decided('transfer', { ...two, ...claim({ grant: { ...true_.grant!, version: 7 } }) })).toContain('grant_unverified');
    });
    it('no approval of claims that cannot be read', async () => {
      expect(await decided('transfer', { metadata: Buffer.from(`${CLAIMS_PREFIX}{}`).toString('hex') })).toBe('awaiting_policy binding: grant_unverified');
    });
  });
  it('no approval of another payment, of one action of several, or under another Grant', async () => {
    expect(await decided('transfer', { hash: vector('native value').binding.requestHash })).toContain('request_mismatch');
    expect(await decided('transferFrom and approve', { hash: vector('transferFrom and approve').binding.actions[0]!.requestHash })).toContain('request_mismatch');
    expect(await decided('transfer', { grantHash: hashGrant(sceneGrant()) })).toContain('binding: grant_');
    expect(await decided('transfer', { grantHash: null })).toContain('binding: grant_');
  });
  it('no approval when the Grant cannot be told, or none holds the account of a seat that needs one', async () => {
    expect(await decided('transfer', { grants: [kernelGrant(), kernelGrant({ grantId: 'fic-wide' })] })).toContain('grant_unverified');
    expect(await decided('transfer', { grants: [], grantHash: null })).toContain('grant_');
    expect(await decided('transfer', { world: null })).toContain('grant_unverified');
  });
  it('no approval of a call that nobody can value; at a seat that takes raw calls it is one like any other', async () => {
    expect(await decided('a call nobody can value')).toContain('binding_absent');
    expect(await decided('a call nobody can value', { rules: { allowRaw: true, requireGrant: false }, grants: [], grantHash: null })).toBe('signed');
  });
  it('an approval of a change of control names no Grant, also at a seat that needs one', async () => {
    expect(await decided('change of control', { grantHash: null })).toBe('signed');
    expect(await decided('change of control')).toContain('binding: grant_');
  });
  it('what the clock says is the clock of the entry', () => {
    expect(vector('transfer').binding.leafExpiry).toBeGreaterThan(NOW_S);
  });
});
