/**
 * T29 — the approver's own key casts their vote.
 *
 * Before this, one key signed every transaction on a page however many people approved: the record
 * said "the organisation signed", and which person approved lived only in the console's database.
 * Now the decision can name the approver and THAT key signs, so the signature on chain is theirs.
 *
 * The load-bearing property is the REFUSAL. If the decision names an approver this process holds no
 * key for, it must fail the vote — not sign with the organisation's key. Silently substituting would
 * produce exactly the record T29 exists to stop: a person's approval attributed to a key they never
 * touched, and no way to tell afterwards.
 */
import { describe, it, expect, vi } from 'vitest';
import pino from 'pino';
import { MapKeyring, bookOf, SigningScope } from '../src/signer/keyring.js';
import { LocalSigner } from '../src/signer/signer.js';
import { DirectVoteBackend } from '../src/vote/backend.js';
import { approverKeyRef, approverKeyRefs } from '../src/orchestrator.js';
import { honest } from './support/honest-tx.js';

const silent = pino({ level: 'silent' });
const PAGE = 'acc://bank.acme/roles/treasury/1';

const ORG = new LocalSigner(new Uint8Array(32).fill(1));
const ALICE = new LocalSigner(new Uint8Array(32).fill(2));
const BOB = new LocalSigner(new Uint8Array(32).fill(3));

function keyring(): MapKeyring {
  const scope: SigningScope = {
    page: PAGE, book: bookOf(PAGE), signer: ORG,
    keys: { 'alice@bank.example': ALICE, 'bob@bank.example': BOB },
  };
  return new MapKeyring([scope]);
}

/**
 * An Accumulate client that accepts everything, so the test observes WHICH key signed rather than
 * whether the network liked it. Typed as itself so the envelope can be read back off the spy; the
 * cast happens only where it is handed to the backend.
 */
function acceptingClient() {
  return { submit: vi.fn(async () => ({ ok: true, code: 'ok' })) };
}
type Accepting = ReturnType<typeof acceptingClient>;
const asClient = (c: Accepting) => c as unknown as ConstructorParameters<typeof DirectVoteBackend>[0];

/** An honest node's transaction: the hash the vote signs is the hash of the body (VR C11 T-10). */
const HTX = honest({ type: 'sendTokens', to: [{ url: 'acc://x.acme/tokens', amount: '1' }] }, PAGE);
const tx = {
  txHash: HTX.txHash,
  signerUrl: PAGE,
  signerVersion: 1,
  rawTransaction: HTX.rawTransaction,
  lastUsedOn: 0,
  account: 'acc://bank.acme/tokens',
};

/** The public key the vote was actually signed with, read back off the submitted envelope. */
async function signedWith(client: Accepting): Promise<string> {
  const call = client.submit.mock.calls[0] as unknown as [{ signatures: { publicKey: string }[] }];
  return call[0].signatures[0]!.publicKey;
}

const hex = async (s: LocalSigner) => Buffer.from(await s.publicKey()).toString('hex');

describe('whose key casts the vote', () => {
  it('signs as the organisation when nobody is named — the behaviour every deployment had', async () => {
    const client = acceptingClient();
    const backend = new DirectVoteBackend(asClient(client), keyring(), silent);
    const res = await backend.cast(tx, 'approve');
    expect(res.ok).toBe(true);
    expect(await signedWith(client)).toBe(await hex(ORG));
  });

  it("signs with the APPROVER's key when the decision names them", async () => {
    const client = acceptingClient();
    const backend = new DirectVoteBackend(asClient(client), keyring(), silent);
    const res = await backend.cast(tx, 'approve', { keyRef: 'alice@bank.example' });
    expect(res.ok).toBe(true);
    expect(await signedWith(client)).toBe(await hex(ALICE));
    // And the attribution names the key that actually signed, not the scope's.
    expect(res.signedBy?.publicKeyHash).toBeDefined();
  });

  it('distinguishes two approvers on the same page', async () => {
    const a = acceptingClient();
    const b = acceptingClient();
    await new DirectVoteBackend(asClient(a), keyring(), silent).cast(tx, 'approve', { keyRef: 'alice@bank.example' });
    await new DirectVoteBackend(asClient(b), keyring(), silent).cast(tx, 'approve', { keyRef: 'bob@bank.example' });
    expect(await signedWith(a)).not.toBe(await signedWith(b));
  });

  it('REFUSES an approver it holds no key for, and does not fall back to the organisation', async () => {
    const client = acceptingClient();
    const backend = new DirectVoteBackend(asClient(client), keyring(), silent);
    await expect(backend.cast(tx, 'approve', { keyRef: 'mallory@bank.example' }))
      .rejects.toThrow(/no key "mallory@bank.example" configured/);
    // Nothing was submitted. A refusal that still signed would be worse than no feature at all.
    expect(client.submit).not.toHaveBeenCalled();
  });
});

describe('reading EVERY approver off the decision (T29-d)', () => {
  it('takes the list when the console sends one', () => {
    expect(approverKeyRefs({ approverKeyRefs: ['alice@bank.example', 'bob@bank.example'] }))
      .toEqual(['alice@bank.example', 'bob@bank.example']);
  });

  it('falls back to the single ref, so a console predating T29-d still signs', () => {
    expect(approverKeyRefs({ approverKeyRef: 'alice@bank.example' })).toEqual(['alice@bank.example']);
  });

  it('collapses duplicates — two votes with one key is one signature and a wasted round trip', () => {
    expect(approverKeyRefs({ approverKeyRefs: ['alice@bank.example', 'alice@bank.example'] }))
      .toEqual(['alice@bank.example']);
  });

  it('skips malformed entries rather than failing the whole vote', () => {
    expect(approverKeyRefs({ approverKeyRefs: ['alice@bank.example', 42, '', '  ', null, 'x'.repeat(257)] }))
      .toEqual(['alice@bank.example']);
  });

  it('is empty when nobody is named, so the organisation signs once as itself', () => {
    expect(approverKeyRefs(undefined)).toEqual([]);
    expect(approverKeyRefs({})).toEqual([]);
    expect(approverKeyRefs({ approverKeyRefs: [] })).toEqual([]);
    expect(approverKeyRefs({ approverKeyRefs: 'not-a-list' })).toEqual([]);
  });
});

describe('reading the approver off the decision', () => {
  it('takes a well-formed ref', () => {
    expect(approverKeyRef({ approverKeyRef: 'alice@bank.example' })).toBe('alice@bank.example');
    expect(approverKeyRef({ approverKeyRef: '  alice@bank.example  ' })).toBe('alice@bank.example');
  });

  it('treats anything malformed as absent, so the organisation signs as itself', () => {
    // Absent is safe: it is the pre-T29 behaviour. What must never happen is a garbled value
    // resolving to a DIFFERENT valid ref, and returning undefined cannot.
    expect(approverKeyRef(undefined)).toBeUndefined();
    expect(approverKeyRef({})).toBeUndefined();
    expect(approverKeyRef({ approverKeyRef: '' })).toBeUndefined();
    expect(approverKeyRef({ approverKeyRef: '   ' })).toBeUndefined();
    expect(approverKeyRef({ approverKeyRef: 42 })).toBeUndefined();
    expect(approverKeyRef({ approverKeyRef: null })).toBeUndefined();
    expect(approverKeyRef({ approverKeyRef: ['alice'] })).toBeUndefined();
    expect(approverKeyRef({ approverKeyRef: 'x'.repeat(257) })).toBeUndefined();
  });

  it('ignores other evidence the engine sends', () => {
    expect(approverKeyRef({ rule: 'under-10k', approverKeyRef: 'alice@bank.example' })).toBe('alice@bank.example');
    expect(approverKeyRef({ rule: 'under-10k' })).toBeUndefined();
  });
});
