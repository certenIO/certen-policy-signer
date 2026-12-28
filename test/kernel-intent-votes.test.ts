/**
 * VR C01-A9 (VC-081): the signer refuses undecodable and late kernel intents under every policy. Uses only modules that exist in the build before the fix, so the
 * same file runs against it and shows the votes it casts. No network: mock client, FICTIONAL accounts; the `k2` entry is the real public Kermit transaction 0e9c1ab5.
 */
import { kernelControlOfToday } from './support/kernel-list.js';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import pino from 'pino';
import { MockAccumulateClient } from '../src/accumulate/client.js';
import { makeValueCeilingGuard } from '../src/guard.js';
import { Orchestrator, type OrchestratorOptions } from '../src/orchestrator.js';
import { MockPolicyClient } from '../src/policy/policy.js';
import { Resolver } from '../src/resolver.js';
import { singleKeyring, type Keyring } from '../src/signer/keyring.js';
import { LocalSigner } from '../src/signer/signer.js';
import { MemoryStore } from '../src/store/store.js';
import type { Decision } from '../src/types.js';
import type { VoteBackend } from '../src/vote/backend.js';
import { rig as boundRig } from './support/binding-rig.js';
import { NO_PAUSES } from './support/no-pauses.js';
import { hashOf } from './support/honest-tx.js';
import { K2_NOT_AFTER, MAGIC, NOW_S, k2Tx, kernelItems, kernelTx, undecodable, writeOf, type RawTx } from './support/kernel-entry.js';

const PAGE = 'acc://fic-seat.acme/book/1';
/** The node is honest: it is asked for a body by the body's own hash (VR C11 T-10). */
const TX = 'c9'.repeat(32);
const key = (b: number) => new LocalSigner(new Uint8Array(32).fill(b));

interface Policy {
  reply: () => Decision;
  options?: OrchestratorOptions;
  guard?: ReturnType<typeof makeValueCeilingGuard>;
  humanOnly?: boolean;
  delegators?: string[];
  keyring?: Keyring;
}
const approve = (evidence?: Record<string, unknown>) => (): Decision => ({ decision: 'approve', reason: 'FICTIONAL engine approved', ...(evidence ? { evidence } : {}) });
const named = (): Keyring => {
  const scope = { page: PAGE, book: 'acc://fic-seat.acme/book', signer: key(7), keys: { alice: key(8), bob: key(9) } as Record<string, LocalSigner> };
  return { forPage: (_p, ref) => { if (ref === undefined) return scope.signer; const k = scope.keys[ref]; if (!k) throw new Error('no key'); return k; }, scopeFor: () => scope, scopes: () => [scope], healthy: async () => true };
};

/** Every way an approve decision can become an approval in this signer. */
const APPROVING: Record<string, Policy> = {
  'engine approves': { reply: approve() },
  'engine approves, reject votes submitted': { reply: approve(), options: { submitRejectVote: true } },
  'engine approves, value ceiling of 1 wei': { reply: approve(), guard: makeValueCeilingGuard(1n) },
  'engine approves, signature data required and given': { reply: approve({ signatureData: 'ab'.repeat(32) }), options: { requireSignatureData: true } },
  'engine approves, naming two approvers': { reply: approve({ approverKeyRefs: ['alice', 'bob'] }), keyring: named() },
  'engine approves, delegated seat': { reply: approve(), delegators: ['acc://fic-org.acme/book/1', 'acc://fic-top.acme/book/1'] },
  'engine approves, human-only seat': { reply: approve(), humanOnly: true },
};

function rig(tx: RawTx, p: Policy, nowS = NOW_S, votes?: VoteBackend, clock: () => number = () => nowS * 1000) {
  const acc = new MockAccumulateClient();
  // A body no encoder can hash cannot be held by an honest node; it is asked for under a hash of its own.
  let txHash = TX;
  try { txHash = hashOf(tx); } catch { /* unencodable: kept under TX */ }
  acc.addPending(txHash, { rawTransaction: tx, body: tx.body, principal: String(tx.header['principal'] ?? '') });
  const store = new MemoryStore();
  const orch = new Orchestrator({
    kernelControl: kernelControlOfToday(),
    pauses: NO_PAUSES, accumulate: acc, keyring: p.keyring ?? singleKeyring(key(7), PAGE), policy: new MockPolicyClient(p.reply), store, resolver: new Resolver(acc),
    logger: pino({ level: 'silent' }), now: clock, ...(p.humanOnly ? { humanOnlyPages: [PAGE] } : {}),
    ...(votes ? { votes } : {}),
    // The guard is an orchestrator option (`options.guard`).
    ...(p.options || p.guard ? { options: { ...(p.options ?? {}), ...(p.guard ? { guard: p.guard } : {}) } } : {}),
  });
  return { acc, store, txHash, run: () => orch.handle({ txHash, signerUrl: PAGE, ...(p.delegators ? { delegators: p.delegators } : {}) }) };
}
/** No signature left the signer, and none is asked of a person. */
async function expectRefused(tx: RawTx, p: Policy, lastError: string, status: string, nowS = NOW_S) {
  const r = rig(tx, p, nowS);
  const out = await r.run();
  expect({ votesCast: r.acc.submissions.length, status: out.status, lastError: out.lastError }).toEqual({ votesCast: 0, status, lastError });
}

/**
 * VR C11 T-10: the body hash is checked straight after the read, before anything else reads the body. These bodies cannot be shown to be the
 * transaction the hash names (the encoder reads 'zz' and an odd digit as other bytes, and knows no `batch` body), so they get the hash check's name
 * and no other verdict. Every other undecodable intent is a transaction under its own hash and keeps kernel_intent_undecodable.
 */
const HASH_CHECK_NAME: Record<string, string> = {
  'an item that is not hex': 'transaction_body_not_canonical',
  'an index of odd hex length': 'transaction_body_not_canonical',
  'an item of exactly 64 bytes': 'transaction_body_not_canonical', // its hash is also the hash of other items
  'a batch of transactions with the payment inside': 'transaction_hash_unverifiable',
  'a header with a further approver that is no address of Accumulate': 'transaction_body_not_canonical', // the encoder writes acc:// before it
};

describe('C01-A9: an undecodable kernel intent is never approved', () => {
  for (const [pn, p] of Object.entries(APPROVING)) {
    describe(pn, () => {
      for (const [name, , tx] of undecodable()) {
        // VR C11 T-10: a read whose transaction does not hash is not a verdict: the request stays open (`discovered`), nothing signed, read again later
        it(name, () => expectRefused(tx, p, HASH_CHECK_NAME[name] ?? 'kernel_intent_undecodable', HASH_CHECK_NAME[name] ? 'discovered' : 'rejected'));
      }
      it('a transaction whose body the node does not show (remote)', () =>
        expectRefused({ header: { principal: 'acc://fic-harbor.acme/kernel' }, body: { type: 'remote', hash: TX } }, p, 'transaction_body_not_shown', 'discovered'));
    });
  }
});

describe('C01-A9: a late kernel intent is never approved', () => {
  for (const [pn, p] of Object.entries(APPROVING)) {
    describe(pn, () => {
      const late = (name: string, tx: RawTx, nowS = NOW_S) => it(name, () => expectRefused(tx, p, 'leaf_expiry_passed', 'expired', nowS));
      late('one second after notAfter', kernelTx([{ notAfter: NOW_S - 1 }]));
      late('at notAfter', kernelTx([{ notAfter: NOW_S }]));
      late('the real Kermit transaction 0e9c1ab5, at its notAfter', k2Tx(), K2_NOT_AFTER);
      late('several legs, only the second one late (the earliest notAfter counts)', kernelTx([{ notAfter: NOW_S + 9000 }, { notAfter: NOW_S - 5 }, { notAfter: NOW_S + 9000 }]));
      late('a CONTROL entry', kernelTx([{ kind: 2, notAfter: NOW_S - 1 }]));
      late('a window that ended at second 0 (a kernel notAfter of 0 is a deadline, not "none")', kernelTx([{ notBefore: 0, notAfter: 0 }]));

      const open = p.humanOnly ? { votesCast: 0, status: 'awaiting_human' } : { votesCast: pn.includes('two approvers') ? 2 : 1, status: 'signed' };
      const near = (name: string, tx: RawTx, nowS = NOW_S) => it(`near miss, accepted: ${name}`, async () => {
        const r = rig(tx, p, nowS);
        const out = await r.run();
        expect({ votesCast: r.acc.submissions.length, status: out.status }).toEqual(open);
      });
      near('one second before notAfter', kernelTx([{ notAfter: NOW_S + 1 }]));
      near('the real Kermit transaction one second before its notAfter', k2Tx(), K2_NOT_AFTER - 1);
      near('a CONTROL entry in its window', kernelTx([{ kind: 2, notAfter: NOW_S + 1 }]));
      near('notAfter at the top of 64 bits', kernelTx([{ notBefore: (1n << 64n) - 10n, notAfter: (1n << 64n) - 1n }]));
    });
  }

  it('the window closes between two named approvers: the second key signs nothing', async () => {
    let t = (NOW_S - 1) * 1000;
    const cast: string[] = [];
    const votes = { cast: async (_tx: unknown, _v: unknown, o?: { keyRef?: string }) => { cast.push(String(o?.keyRef)); t = NOW_S * 1000; return { ok: true, signatureHash: '00', timestamp: 1 }; } } as unknown as VoteBackend;
    const r = rig(kernelTx([{ notAfter: NOW_S }]), APPROVING['engine approves, naming two approvers']!, NOW_S, votes, () => t);
    await r.run();
    expect(cast).toEqual(['alice']);
  });
});

describe('C01-A9: the decisions that are not an approval', () => {
  const bad = undecodable()[0]![2];
  const late = kernelTx([{ notAfter: NOW_S - 1 }]);
  for (const [name, tx] of [['undecodable', bad], ['late', late]] as const) {
    it(`${name}, engine denies, reject votes off: nothing is signed`, async () => {
      const r = rig(tx, { reply: () => ({ decision: 'deny', reason: 'no' }) });
      expect((await r.run()).status).toBe('rejected');
      expect(r.acc.submissions).toHaveLength(0);
    });
    it(`${name}, engine denies, reject votes on: the reject vote is still cast (it can only end the transaction)`, async () => {
      const r = rig(tx, { reply: () => ({ decision: 'deny', reason: 'no' }), options: { submitRejectVote: true } });
      expect((await r.run()).status).toBe('rejected');
      expect((await r.store.getReceipt(r.txHash))?.vote).toBe('reject');
      expect(r.acc.submissions).toHaveLength(1);
    });
    it(`${name}, engine pending or failing: nothing is signed`, async () => {
      for (const reply of [(): Decision => ({ decision: 'pending' }), (): Decision => { throw new Error('down'); }]) {
        const r = rig(tx, { reply });
        expect((await r.run()).status).toBe('awaiting_policy');
        expect(r.acc.submissions).toHaveLength(0);
      }
    });
    it(`${name}, seat that requires binding: nothing is signed`, async () => {
      const r = boundRig({ body: tx.body as never, reply: approve(), principal: String(tx.header['principal']) });
      await r.handle();
      expect(r.acc.submissions).toHaveLength(0);
    });
  }
  it('the receipt names the refusal, the leg window and the engine decision', async () => {
    const r = rig(late, APPROVING['engine approves']!);
    await r.run();
    const receipt = await r.store.getReceipt(r.txHash);
    expect(receipt).toMatchObject({ decision: 'approve', policyEvidence: { blockedBy: 'leaf_expiry_passed', legDeadline: new Date((NOW_S - 1) * 1000).toISOString() } });
    expect(receipt?.vote).toBeUndefined();
  });
});

describe('ordinary writes keep their behaviour: the magic decides, not a failure to parse', () => {
  const hex = (s: string) => Buffer.from(s, 'utf8').toString('hex');
  const intent = (JSON.parse(readFileSync(join(import.meta.dirname, 'fixtures', 'ewa-f168-80e3bb92.tx.json'), 'utf8')) as { transaction: RawTx }).transaction;
  const cases: Array<[string, RawTx, number?]> = [
    ['plain text', writeOf([hex('hello')])],
    ['bytes that are no text', writeOf(['00ff00ff'])],
    ['one item of 63 bytes', writeOf(['ab'.repeat(63)])],
    ['one item of 65 bytes', writeOf(['ab'.repeat(65)])],
    ['text that mentions the magic, not at its start', writeOf([hex('see CERTEN-KERNEL-INDEX')])],
    ['the kernel memo without the magic', writeOf([hex('note')], undefined, { memo: 'CERTEN_KERNEL_V1' })],
    ['all but the last byte of the magic', writeOf([MAGIC.slice(0, -2)])],
    ['a kernel payload without its index', writeOf([kernelItems([{ notAfter: NOW_S }])[1]!])],
    ['a CERTEN_INTENT before its deadline', intent, 1_795_919_859],
    ['a key page update', { header: { principal: 'acc://fic.acme/book/9' }, body: { type: 'updateAccountAuth', operations: [] } }],
  ];
  for (const [name, tx, nowS] of cases) {
    it(`${name}: an approval is signed as before`, async () => {
      const r = rig(tx, APPROVING['engine approves']!, nowS ?? NOW_S);
      expect((await r.run()).status).toBe('signed');
      expect(r.acc.submissions).toHaveLength(1);
    });
  }
  // VR C11 T-10: none of these three can be shown to be the transaction the signature names: the encoder reads 'zz' as
  // zero bytes (so the body shown is not the body hashed), cannot encode an entry with no items, and does not know the body type. Each is refused
  // by name, under every approving policy, with nothing signed.
  const unprovable: Array<[string, RawTx, string]> = [
    ['an item that is not hex', writeOf(['zz']), 'transaction_body_not_canonical'],
    ['an empty entry', writeOf([]), 'transaction_hash_unverifiable'],
    ['one item of 64 bytes: its hash is also the hash of two other items', writeOf(['ab'.repeat(64)]), 'transaction_body_not_canonical'],
    ['an unknown body type', { header: { principal: 'acc://fic.acme/x' }, body: { type: 'somethingNew' } }, 'transaction_hash_unverifiable'],
  ];
  for (const [name, tx, error] of unprovable) {
    for (const [policy, p] of Object.entries(APPROVING)) {
      it(`${name}, ${policy}: refused by name (${error}), nothing signed`, async () => {
        let ask = 'c9'.repeat(32);
        try { ask = hashOf(tx); } catch { /* unencodable */ }
        const r = rig(tx, p);
        const out = await r.run();
        expect({ ask: r.txHash, votesCast: r.acc.submissions.length, status: out.status, lastError: out.lastError }).toEqual({ ask, votesCast: 0, status: 'discovered', lastError: error }); // open, not a verdict (VR C11 T-10)
      });
    }
  }
});
