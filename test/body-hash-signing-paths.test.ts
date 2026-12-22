/**
 * VR C11, T-10 (VR-F18): before every signature the body the node returned is hashed, and the hash must be the transaction that is signed.
 *
 * A node answers the query for transaction H (the one the signature names) with another body B: the signer would judge B and sign H. Each signing
 * path is tried with such a node, for a kernel payment and for ordinary transactions, and each must refuse by name with nothing signed; the same path with
 * an honest node signs (the near miss). No network: mock node and fake gateway, FICTIONAL accounts. Two real Kermit transactions anchor the hash.
 */
import { describe, expect, it } from 'vitest';
import pino from 'pino';
import { MockAccumulateClient } from '../src/accumulate/client.js';
import { Orchestrator, type OrchestratorOptions } from '../src/orchestrator.js';
import { MockPolicyClient } from '../src/policy/policy.js';
import { Resolver } from '../src/resolver.js';
import { singleKeyring, type Keyring } from '../src/signer/keyring.js';
import { LocalSigner } from '../src/signer/signer.js';
import { MemoryStore } from '../src/store/store.js';
import type { Decision } from '../src/types.js';
import { DirectVoteBackend, type VotableTx, type VoteBackend } from '../src/vote/backend.js';
import { GatewayVoteBackend, type GatewayClient, type SigningData } from '../src/vote/adapters/certen-gateway.js';
import { buildPreimage, bytesToHex, hexToBytes } from '../src/accumulate/signing.js';
import { NO_PAUSES } from './support/no-pauses.js';
import { NOW_S, kernelTx, payPayload, type RawTx } from './support/kernel-entry.js';
import { hashOf, honest } from './support/honest-tx.js';

const PAGE = 'acc://fic-seat.acme/book/1';
const TOKENS = 'acc://fic-payer.acme/tokens';
const key = (b: number) => new LocalSigner(new Uint8Array(32).fill(b));
const silent = pino({ level: 'silent' });

/** What the node is asked for (the transaction that would be signed) and the harmless body a node shows instead. */
interface Lie { name: string; signed: RawTx; shown: RawTx }
const open = NOW_S + 3600;
const LIES: Lie[] = [
  {
    name: 'kernel payment (shows 1 wei to a friend, signs 1 ether to another address)',
    signed: kernelTx([{ notAfter: open, payload: payPayload('0x' + 'ee'.repeat(20), 10n ** 18n) }]),
    shown: kernelTx([{ notAfter: open, payload: payPayload('0x' + '77'.repeat(20), 1n) }]),
  },
  {
    name: 'ordinary token send (shows 1, signs 1,000,000)',
    signed: honest({ type: 'sendTokens', to: [{ url: 'acc://fic-thief.acme/tokens', amount: '1000000' }] }, TOKENS).rawTransaction,
    shown: honest({ type: 'sendTokens', to: [{ url: 'acc://fic-friend.acme/tokens', amount: '1' }] }, TOKENS).rawTransaction,
  },
  {
    name: 'ordinary key page change (shows a data write, signs a new key)',
    signed: honest({ type: 'updateKeyPage', operation: [{ type: 'add', entry: { keyHash: 'ab'.repeat(32) } }] }, 'acc://fic-payer.acme/book/1').rawTransaction,
    shown: honest({ type: 'writeData', entry: { type: 'doubleHash', data: ['00'] } }, 'acc://fic-payer.acme/data').rawTransaction,
  },
];

// ---- the signing paths -------------------------------------------------------------------------------------------------------------------------

const approve = (evidence?: Record<string, unknown>) => (): Decision => ({ decision: 'approve', reason: 'FICTIONAL engine approved', ...(evidence ? { evidence } : {}) });
const deny = (): Decision => ({ decision: 'deny', reason: 'FICTIONAL engine denied' });
const named = (): Keyring => {
  const scope = { page: PAGE, book: 'acc://fic-seat.acme/book', signer: key(7), keys: { alice: key(8), bob: key(9) } as Record<string, LocalSigner> };
  return { forPage: (_p, ref) => { if (ref === undefined) return scope.signer; const k = scope.keys[ref]; if (!k) throw new Error('no key'); return k; }, scopeFor: () => scope, scopes: () => [scope], healthy: async () => true };
};

/** A gateway that answers exactly as the real one does for an honest request, and records what it was asked. */
function fakeGateway() {
  const asked: string[] = [];
  const submitted: string[] = [];
  const gw = {
    async requestSigningData(txHash: string, vote: 'approve' | 'reject', publicKey: Uint8Array): Promise<SigningData> {
      asked.push(txHash);
      const pre = buildPreimage(hexToBytes(txHash), { publicKey, signatureType: 'ed25519', signerUrl: PAGE, signerVersion: 1, timestamp: 1_700_000_000_000_000, vote });
      return { signRequestId: 'sr-1', dataForSignature: bytesToHex(pre.dataForSignature), transactionHash: txHash, signerUrl: PAGE, signerVersion: 1, timestamp: 1_700_000_000_000_000, submitUrl: '/x' };
    },
    async submitSignature(sd: SigningData) { submitted.push(sd.transactionHash); return { ok: true, status: 'submitted' }; },
  };
  return { gw: gw as unknown as GatewayClient, asked, submitted };
}

interface Path {
  reply: () => Decision;
  options?: OrchestratorOptions;
  keyring?: () => Keyring;
  delegators?: string[];
  humanOnly?: boolean;
  gateway?: boolean;
  /** status of the honest near miss */
  honestStatus: string;
}
const PATHS: Record<string, Path> = {
  'approve, the organisation key signs': { reply: approve(), honestStatus: 'signed' },
  'approve, two named approvers sign': { reply: approve({ approverKeyRefs: ['alice', 'bob'] }), keyring: named, honestStatus: 'signed' },
  'approve, a delegated seat signs': { reply: approve(), delegators: ['acc://fic-org.acme/book/1'], honestStatus: 'signed' },
  'deny, a reject vote is signed': { reply: deny, options: { submitRejectVote: true }, honestStatus: 'rejected' },
  'approve, through the gateway backend': { reply: approve(), gateway: true, honestStatus: 'signed' },
  'approve, a human-only seat asks a person': { reply: approve(), humanOnly: true, honestStatus: 'awaiting_human' },
  'deny, a human-only seat asks a person to reject': { reply: deny, options: { submitRejectVote: true }, humanOnly: true, honestStatus: 'awaiting_human' },
};

function rig(askFor: string, shown: RawTx, p: Path) {
  const acc = new MockAccumulateClient();
  acc.addPending(askFor, { rawTransaction: shown, body: shown.body, principal: String(shown.header['principal']) });
  const store = new MemoryStore();
  const gw = fakeGateway();
  const keyring = p.keyring ? p.keyring() : singleKeyring(key(7), PAGE);
  const votes: VoteBackend | undefined = p.gateway ? new GatewayVoteBackend(gw.gw, keyring, silent) : undefined;
  const orch = new Orchestrator({
    pauses: NO_PAUSES, accumulate: acc, keyring, policy: new MockPolicyClient(p.reply), store, resolver: new Resolver(acc),
    logger: silent, now: () => NOW_S * 1000, ...(p.humanOnly ? { humanOnlyPages: [PAGE] } : {}), ...(votes ? { votes } : {}), ...(p.options ? { options: p.options } : {}),
  });
  return { acc, gw, run: () => orch.handle({ txHash: askFor, signerUrl: PAGE, ...(p.delegators ? { delegators: p.delegators } : {}) }) };
}

describe('T-10: a node that shows another body gets no signature on any signing path', () => {
  for (const lie of LIES) {
    for (const [path, p] of Object.entries(PATHS)) {
      it(`${lie.name}; ${path}: refused by name, nothing signed`, async () => {
        const r = rig(hashOf(lie.signed), lie.shown, p);
        const out = await r.run();
        expect({ submitted: r.acc.submissions.length + r.gw.submitted.length, askedGateway: r.gw.asked.length, status: out.status, lastError: out.lastError })
          .toEqual({ submitted: 0, askedGateway: 0, status: 'rejected', lastError: 'transaction_hash_mismatch' });
      });
      it(`near miss: ${lie.name}; ${path}: an honest node is served as before`, async () => {
        const r = rig(hashOf(lie.shown), lie.shown, p);
        const out = await r.run();
        expect(out.status).toBe(p.honestStatus);
      });
    }
  }
  it('a body with a field outside the hash is refused by name; the same body without it is signed', async () => {
    const t = LIES[1]!.shown;
    const r = rig(hashOf(t), { ...t, body: { ...t.body, memo2: 'x' } }, PATHS['approve, the organisation key signs']!);
    const out = await r.run();
    expect({ n: r.acc.submissions.length, status: out.status, lastError: out.lastError }).toEqual({ n: 0, status: 'rejected', lastError: 'transaction_body_not_canonical' });
  });
});

describe('T-10: each vote backend checks the body itself, whoever calls it', () => {
  const votable = (askFor: string, shown: RawTx): VotableTx => ({ txHash: askFor, signerUrl: PAGE, signerVersion: 1, rawTransaction: shown, lastUsedOn: 0, account: String(shown.header['principal']) });
  for (const lie of LIES) {
    it(`direct backend, ${lie.name}: no signature is made, approve or reject`, async () => {
      const acc = new MockAccumulateClient();
      const signs: number[] = [];
      const k = key(7);
      const counting = Object.assign(Object.create(Object.getPrototypeOf(k)), k, { sign: async (...a: Parameters<LocalSigner['sign']>) => { signs.push(1); return k.sign(...a); } });
      const b = new DirectVoteBackend(acc, singleKeyring(counting, PAGE), silent);
      for (const vote of ['approve', 'reject'] as const) {
        expect(await b.cast(votable(hashOf(lie.signed), lie.shown), vote)).toEqual({ ok: false, error: 'transaction_hash_mismatch', cast: 'none' });
      }
      expect({ signs: signs.length, submitted: acc.submissions.length }).toEqual({ signs: 0, submitted: 0 });
      expect((await b.cast(votable(hashOf(lie.shown), lie.shown), 'approve')).ok).toBe(true);
      expect(acc.submissions.length).toBe(1);
    });
    it(`gateway backend, ${lie.name}: the gateway is not even asked`, async () => {
      const g = fakeGateway();
      const b = new GatewayVoteBackend(g.gw, singleKeyring(key(7), PAGE), silent);
      expect(await b.cast(votable(hashOf(lie.signed), lie.shown), 'approve')).toEqual({ ok: false, error: 'transaction_hash_mismatch', cast: 'none' });
      expect({ asked: g.asked.length, submitted: g.submitted.length }).toEqual({ asked: 0, submitted: 0 });
      expect((await b.cast(votable(hashOf(lie.shown), lie.shown), 'approve')).ok).toBe(true);
      expect(g.submitted).toEqual([hashOf(lie.shown)]);
    });
  }
});
