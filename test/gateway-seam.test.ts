/**
 * Contract tests for the api-gateway external-signing seam (the optional vendor adapter).
 *
 * The fake gateway below enforces the REAL gateway's semantics, taken from its source:
 *   - X-API-Key (ck_live_…) required, 401 otherwise
 *   - POST /v1/sign returns 201 with signing_data.data_for_signature + submit_url
 *   - the VOTE is fixed at /v1/sign time (it is folded into the preimage; approve != reject)
 *   - the caller's public_key selects the preimage — omit it and you get bytes for the wrong key
 *   - a sign request is SINGLE-USE: replaying it 404s, and a failed submit consumes it too
 *
 * The point of these tests is that our client cannot quietly violate any of those and still look fine.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import http from 'node:http';
import { createHash, randomUUID } from 'node:crypto';
import nacl from 'tweetnacl';
import { GatewayClient, GatewayVoteBackend } from '../src/vote/adapters/certen-gateway.js';
import { LocalSigner } from '../src/signer/signer.js';
import { singleKeyring, MapKeyring, bookOf } from '../src/signer/keyring.js';
import { logger } from '../src/logger.js';
import { VotableTx } from '../src/vote/backend.js';
import { buildPreimage, bytesToHex, hexToBytes } from '../src/accumulate/signing.js';
import { honest } from './support/honest-tx.js';

const silent = logger.child({ level: 'silent' });
const API_KEY = 'ck_live_test_key';
const IDENTITY = 'acc://org.acme';
/** An honest node's transaction: the hash a vote signs is the hash of the body (VR C11 T-10). */
const HTX = honest({ type: 'writeData', entry: { type: 'doubleHash', data: ['00'] } }, 'acc://alice.acme/data');
const TX = HTX.txHash;
const SIGNER = new LocalSigner(new Uint8Array(32).fill(4));

const tx: VotableTx = { txHash: TX, signerUrl: 'acc://org.acme/book/1', signerVersion: 1, rawTransaction: HTX.rawTransaction, lastUsedOn: 0, account: 'acc://alice.acme/data' };

/** Server-side state, so tests can assert what the gateway actually saw. */
let signCalls: any[] = [];
let submitCalls: any[] = [];
let requests = new Map<string, { consumed: boolean; vote: string; publicKey: string }>();
let failNextSubmits = 0;         // simulate a stale key-page version -> 502
let pendingList: string[] = [];
let server: http.Server;
let port = 0;

/**
 * The digest the REAL gateway hands back: the Accumulate signing preimage for (tx, key, page, version,
 * timestamp, vote) -- distinct per tx, vote and key. G-47: the signer rebuilds exactly this and refuses
 * anything else, so the fake computes it the same way the gateway does.
 */
const FAKE_VERSION = 1;
const FAKE_TIMESTAMP = 1700000000000000;
const preimageFor = (txHash: string, vote: string, pk: string, signerUrl = 'acc://org.acme/book/1') =>
  bytesToHex(buildPreimage(hexToBytes(txHash), {
    publicKey: hexToBytes(pk), signatureType: 'ed25519', signerUrl, signerVersion: FAKE_VERSION, timestamp: FAKE_TIMESTAMP, vote: vote as 'approve' | 'reject',
  }).dataForSignature);

beforeAll(async () => {
  server = http.createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : {};
    const send = (code: number, obj: unknown) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(obj)); };
    const url = new URL(req.url!, 'http://x');

    if (req.headers['x-api-key'] !== API_KEY) return send(401, { error: 'Authentication required' });

    if (req.method === 'GET' && url.pathname === '/v1/pending') {
      return send(200, { actions: pendingList.map((h) => ({ id: randomUUID(), tx_hash: h })), pagination: { limit: 500, offset: 0, total: pendingList.length } });
    }

    if (req.method === 'POST' && url.pathname === '/v1/sign') {
      signCalls.push(body);
      if (body.type !== 'pending_tx' || !body.target_id) return send(400, { error: 'type/target_id required' });
      const id = randomUUID();
      const pk = String(body.public_key ?? 'IDENTITY_DEFAULT_KEY');
      requests.set(id, { consumed: false, vote: String(body.vote ?? 'approve'), publicKey: pk });
      return send(201, {
        sign_request_id: id,
        status: 'signing_required',
        signing_data: {
          data_for_signature: preimageFor(String(body.target_id), String(body.vote ?? 'approve'), pk, body.signer_url ?? 'acc://org.acme/book/1'),
          transaction_hash: String(body.target_id),
          signer_url: body.signer_url ?? 'acc://org.acme/book/1',
          signer_version: FAKE_VERSION,
          timestamp: FAKE_TIMESTAMP,
        },
        submit_url: `/v1/sign/${id}/signature`,
      });
    }

    const m = /^\/v1\/sign\/([0-9a-f-]{36})\/signature$/.exec(url.pathname);
    if (req.method === 'POST' && m) {
      const row = requests.get(m[1]);
      if (!row || row.consumed) return send(404, { error: 'sign request not found or already used' });
      row.consumed = true;                       // single-use, pass OR fail
      submitCalls.push({ id: m[1], ...body });
      if (!/^[a-f0-9]{128}$/.test(body.signature ?? '')) return send(400, { error: 'signature must be 128 hex' });
      if (failNextSubmits > 0) { failNextSubmits--; return send(502, { error: 'Failed to submit signature' }); }
      return send(200, { status: 'signed', tx_hash: TX, signature_count: 1, is_ready: true, awaiting_authorities: [] });
    }
    send(404, { error: 'not found' });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  port = (server.address() as any).port;
});
afterAll(() => server.close());
beforeEach(() => { signCalls = []; submitCalls = []; requests = new Map(); failNextSubmits = 0; pendingList = []; });

const client = (key = API_KEY) => new GatewayClient({ url: `http://127.0.0.1:${port}`, apiKey: key, identity: IDENTITY }, silent);
const backend = (key = API_KEY) => new GatewayVoteBackend(client(key), singleKeyring(SIGNER), silent);

describe('gateway seam: casting a vote', () => {
  it('approves: asks by tx hash, signs the bytes it is given, hands back a valid signature', async () => {
    const r = await backend().cast(tx, 'approve');
    expect(r.ok).toBe(true);

    expect(signCalls).toHaveLength(1);
    expect(signCalls[0]).toMatchObject({ type: 'pending_tx', target_id: TX, identity: IDENTITY, vote: 'approve' });

    // The signature must verify against OUR key over the exact digest the gateway asked for.
    const pub = await SIGNER.publicKey();
    const digest = preimageFor(TX, 'approve', Buffer.from(pub).toString('hex'));
    const sig = Buffer.from(submitCalls[0].signature, 'hex');
    expect(nacl.sign.detached.verify(Buffer.from(digest, 'hex'), sig, pub)).toBe(true);
    expect(submitCalls[0].public_key).toBe(Buffer.from(pub).toString('hex'));
  });

  it('declares our public key — otherwise the gateway computes the preimage for the WRONG key', async () => {
    await backend().cast(tx, 'approve');
    const pub = Buffer.from(await SIGNER.publicKey()).toString('hex');
    expect(signCalls[0].public_key).toBe(pub);   // not left to the identity's default binding
  });

  it('sends the vote at /v1/sign time: reject is a DIFFERENT preimage, not a flag on the same one', async () => {
    await backend().cast(tx, 'reject');
    expect(signCalls[0].vote).toBe('reject');

    const pub = await SIGNER.publicKey();
    const approveDigest = preimageFor(TX, 'approve', Buffer.from(pub).toString('hex'));
    const rejectDigest = preimageFor(TX, 'reject', Buffer.from(pub).toString('hex'));
    expect(rejectDigest).not.toBe(approveDigest);
    // we signed the REJECT bytes
    expect(nacl.sign.detached.verify(Buffer.from(rejectDigest, 'hex'), Buffer.from(submitCalls[0].signature, 'hex'), pub)).toBe(true);
  });

  it('recovers from a stale-version 502 by getting FRESH signing data (the old request is spent)', async () => {
    failNextSubmits = 1;
    const r = await backend().cast(tx, 'approve');
    expect(r.ok).toBe(true);
    expect(signCalls).toHaveLength(2);                        // asked again rather than replaying
    expect(submitCalls[0].id).not.toBe(submitCalls[1].id);    // a NEW sign request, not the consumed one
  });

  it('gives up (without signing anything else) when the gateway keeps failing', async () => {
    failNextSubmits = 99;
    const r = await backend().cast(tx, 'approve');
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/502|exhausted/);
  });

  it('REFUSES to sign when the gateway hands back a different transaction than we decided on', async () => {
    // A gateway that returns signing data for another tx must not get a signature out of us.
    const evil = new GatewayVoteBackend(
      { requestSigningData: async () => ({
          signRequestId: 'x', dataForSignature: 'ff'.repeat(32), transactionHash: 'cd'.repeat(32),  // <- not ours
          signerUrl: '', signerVersion: 1, timestamp: 0, submitUrl: '/v1/sign/x/signature',
        }),
        submitSignature: async () => ({ ok: true }),
      } as any,
      singleKeyring(SIGNER), silent,
    );
    const r = await evil.cast(tx, 'approve');
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/mismatch/i);
  });

  it('fails closed on a bad API key rather than pretending to have voted', async () => {
    const r = await backend('ck_live_wrong').cast(tx, 'approve');
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/401/);
  });
});

/**
 * Runbook F24 regression: GATEWAY mode ignored the approver ref and always signed with the page's own
 * key, so a vote the decision attributed to a named approver was cast by the organisation's key. It
 * must resolve the named key exactly as DIRECT mode does, and refuse an unknown ref with no fallback.
 */
describe('gateway seam: whose key casts the vote (F24)', () => {
  const PAGE = 'acc://org.acme/book/1';
  const ORG = new LocalSigner(new Uint8Array(32).fill(11));
  const ALICE = new LocalSigner(new Uint8Array(32).fill(12));
  const rosterKeyring = () => new MapKeyring([{
    page: PAGE, book: bookOf(PAGE), signer: ORG, keys: { 'alice@org.example': ALICE },
  }]);
  const hex = async (k: LocalSigner) => Buffer.from(await k.publicKey()).toString('hex');

  it('with a keyRef, declares and signs with the NAMED key, not the organisation key', async () => {
    const b = new GatewayVoteBackend(client(), rosterKeyring(), silent);
    const r = await b.cast(tx, 'approve', { keyRef: 'alice@org.example' });
    expect(r.ok).toBe(true);

    const alice = await hex(ALICE);
    expect(signCalls[0].public_key).toBe(alice);          // the preimage is computed for HER key
    expect(submitCalls[0].public_key).toBe(alice);
    expect(submitCalls[0].public_key).not.toBe(await hex(ORG));
    const digest = preimageFor(TX, 'approve', alice);
    expect(nacl.sign.detached.verify(Buffer.from(digest, 'hex'), Buffer.from(submitCalls[0].signature, 'hex'), await ALICE.publicKey())).toBe(true);
    // The attribution names the key that signed and the page it signed on.
    expect(r.signedBy?.publicKeyHash).toBe(createHash('sha256').update(await ALICE.publicKey()).digest('hex'));
    expect(r.signedBy?.page).toBe(PAGE);
  });

  it('without a keyRef, the organisation key signs — unchanged behaviour', async () => {
    const b = new GatewayVoteBackend(client(), rosterKeyring(), silent);
    const r = await b.cast(tx, 'approve');
    expect(r.ok).toBe(true);
    expect(signCalls[0].public_key).toBe(await hex(ORG));
  });

  it('an UNKNOWN keyRef refuses: nothing is requested, nothing is signed, no fallback to the org key', async () => {
    const b = new GatewayVoteBackend(client(), rosterKeyring(), silent);
    await expect(b.cast(tx, 'approve', { keyRef: 'mallory@org.example' })).rejects.toThrow(/no key "mallory@org.example"/);
    expect(signCalls).toHaveLength(0);
    expect(submitCalls).toHaveLength(0);
  });
});

describe('gateway seam: discovery is a supplement, not a replacement', () => {
  it('reads tx hashes out of the gateway pending list', async () => {
    pendingList = [TX, 'cd'.repeat(32)];
    expect(await client().listPending()).toEqual([TX, 'cd'.repeat(32)]);
  });

  it('returns nothing (rather than throwing) when the gateway is unreachable, so on-chain discovery still runs', async () => {
    const dead = new GatewayClient({ url: 'http://127.0.0.1:1', apiKey: API_KEY, identity: IDENTITY, timeoutMs: 300 }, silent);
    await expect(dead.listPending()).resolves.toEqual([]);
  });
});

/**
 * G-47: a malicious gateway cannot obtain a signature over anything but the preimage the signer builds for
 * the transaction it resolved, its own key and page, and the vote it decided.
 */
describe('gateway seam: the signer never signs the gateway’s bytes on trust (G-47)', () => {
  const PAGE = 'acc://org.acme/book/1';
  async function evil(edit: (sd: Record<string, unknown>) => void) {
    const pk = Buffer.from(await SIGNER.publicKey()).toString('hex');
    const signed: string[] = [];
    let submitted = 0;
    const gw = {
      requestSigningData: async (txHash: string, vote: string) => {
        const sd: Record<string, unknown> = {
          signRequestId: 'x', dataForSignature: preimageFor(txHash, vote, pk), transactionHash: txHash,
          signerUrl: PAGE, signerVersion: FAKE_VERSION, timestamp: FAKE_TIMESTAMP, submitUrl: '/v1/sign/x/signature',
        };
        edit(sd);
        return sd;
      },
      submitSignature: async (_sd: unknown, sig: Uint8Array) => { submitted++; signed.push(Buffer.from(sig).toString('hex')); return { ok: true }; },
    };
    const r = await new GatewayVoteBackend(gw as any, singleKeyring(SIGNER), silent).cast(tx, 'approve');
    return { r, submitted, signed, pk };
  }

  it('a correct preimage is signed: exactly the bytes the signer built itself', async () => {
    const { r, signed, pk } = await evil(() => {});
    expect(r.ok).toBe(true);
    expect(nacl.sign.detached.verify(hexToBytes(preimageFor(TX, 'approve', pk)), hexToBytes(signed[0]!), await SIGNER.publicKey())).toBe(true);
    expect(r.signatureHash).toBe(preimageFor(TX, 'approve', pk));
  });

  it('a different preimage (another transaction’s, or the other vote’s) is refused; nothing is signed', async () => {
    const pk = Buffer.from(await SIGNER.publicKey()).toString('hex');
    for (const bytes of [preimageFor('cd'.repeat(32), 'approve', pk), preimageFor(TX, 'reject', pk), 'ff'.repeat(32)]) {
      const { r, submitted } = await evil((sd) => { sd.dataForSignature = bytes; });
      expect(r).toMatchObject({ ok: false, error: 'gateway signing data preimage mismatch' });
      expect(submitted).toBe(0);
    }
  });

  it('an empty or absent transaction hash is refused (it no longer skips the check)', async () => {
    for (const v of ['', undefined]) {
      const { r, submitted } = await evil((sd) => { sd.transactionHash = v === undefined ? '' : v; });
      expect(r).toMatchObject({ ok: false, error: 'gateway signing data transaction mismatch' });
      expect(submitted).toBe(0);
    }
  });

  it('a different transaction hash is refused, even with a preimage built for it', async () => {
    const pk = Buffer.from(await SIGNER.publicKey()).toString('hex');
    const { r, submitted } = await evil((sd) => { sd.transactionHash = 'cd'.repeat(32); sd.dataForSignature = preimageFor('cd'.repeat(32), 'approve', pk); });
    expect(r).toMatchObject({ ok: false, error: 'gateway signing data transaction mismatch' });
    expect(submitted).toBe(0);
  });

  it('a different or missing signer page, or unusable version/timestamp, is refused', async () => {
    const pk = Buffer.from(await SIGNER.publicKey()).toString('hex');
    const cases: Array<[(sd: Record<string, unknown>) => void, RegExp]> = [
      [(sd) => { sd.signerUrl = 'acc://other.acme/book/1'; sd.dataForSignature = preimageFor(TX, 'approve', pk, 'acc://other.acme/book/1'); }, /signer mismatch/],
      [(sd) => { sd.signerUrl = ''; }, /signer mismatch/],
      [(sd) => { sd.signerVersion = 0; }, /metadata invalid/],
      [(sd) => { sd.timestamp = 0; }, /metadata invalid/],
    ];
    for (const [edit, err] of cases) {
      const { r, submitted } = await evil(edit);
      expect(r.ok).toBe(false);
      expect(r.error).toMatch(err);
      expect(submitted).toBe(0);
    }
  });

  it('the client reads an absent transaction_hash as empty, not as the hash it asked for', async () => {
    const srv = http.createServer((_req, res) => {
      res.writeHead(201, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ sign_request_id: 'x', signing_data: { data_for_signature: 'aa'.repeat(32), signer_url: PAGE, signer_version: 1, timestamp: 1 }, submit_url: '/v1/sign/x/signature' }));
    });
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
    try {
      const c = new GatewayClient({ url: `http://127.0.0.1:${(srv.address() as any).port}`, apiKey: API_KEY, identity: IDENTITY }, silent);
      expect((await c.requestSigningData(TX, 'approve', await SIGNER.publicKey())).transactionHash).toBe('');
    } finally { srv.close(); }
  });
});

describe('gateway seam: a submit with no answer is not a refusal (SP-10)', () => {
  it('a thrown gateway submit is reported as an unknown outcome', async () => {
    const pk = Buffer.from(await SIGNER.publicKey()).toString('hex');
    const gw = {
      requestSigningData: async (txHash: string, vote: string) => ({
        signRequestId: 'x', dataForSignature: preimageFor(txHash, vote, pk), transactionHash: txHash,
        signerUrl: 'acc://org.acme/book/1', signerVersion: FAKE_VERSION, timestamp: FAKE_TIMESTAMP, submitUrl: '/v1/sign/x/signature',
      }),
      submitSignature: async () => { throw new Error('timeout of 20000ms exceeded'); },
    };
    const r = await new GatewayVoteBackend(gw as any, singleKeyring(SIGNER), silent).cast(tx, 'approve');
    expect(r).toMatchObject({ ok: false, error: expect.stringMatching(/outcome unknown/) });
  });
});
