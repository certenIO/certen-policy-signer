/**
 * Phase 7 personal signing: display + tcl-summary/v1, officer authentication, officer intake, proposals,
 * delegate consent, intake-only boot. FICTIONAL Business Transaction Controls lab.
 *
 * Every key here is generated inside the test by WebCrypto as NON-EXTRACTABLE and lives only in memory; no key
 * material is committed. Every party, page and credential string is FICTIONAL.
 */
import { keccak256 } from '../src/core/calldata-keccak.js';
import { KernelControlCheck, readKernelReleaseList } from '../src/kernel-control.js';
import { kernelControlOfToday } from './support/kernel-list.js';
import { nodeVotes } from './support/node-votes.js';
import { MAGIC, kernelTx, payPayload, writeOf } from './support/kernel-entry.js';
import { hashOf } from './support/honest-tx.js';
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import http from 'node:http';
import { createHash, verify as nodeVerify, createPublicKey, webcrypto } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import pino from 'pino';
import { p256 } from '@noble/curves/nist.js';
import { tclSummaryV1, buildDisplay, buildProposalDisplay, awaitingGovernanceRequest, withDisplay } from '../src/display.js';
import { createOfficerIntake, OfficerIntake, IntakeChain, PREPARE_TTL_MS, PROPOSAL_TTL_MS } from '../src/officer/intake.js';
import { officerAuthMessage } from '../src/officer/auth.js';
import { createRelayClientsHandler } from '../src/relay-clients.js';
import { createServer } from '../src/server.js';
import { MemoryStore, FileStore, humanRecordId } from '../src/store/store.js';
import { buildSigMetaHash, concatBytes, bytesToHex, hexToBytes } from '../src/accumulate/signing.js';
import { core } from '../src/accumulate/sdk.js';
import { loadConfig, isIntakeOnly } from '../src/config.js';
import { startIntakeOnly } from '../src/intake-only.js';
import type { PageState } from '../src/ops/rotate.js';
import type { KeyPageResult } from '../src/ops/keypage.js';
import type { Decision, PolicyRequest } from '../src/types.js';
import { advanceAwaitingHuman } from '../src/officer/landed.js';
import { Orchestrator } from '../src/orchestrator.js';
import { Resolver } from '../src/resolver.js';
import { MockPolicyClient } from '../src/policy/policy.js';
import { noKeyKeyring } from '../src/signer/keyring.js';
import type { AccumulateClient } from '../src/accumulate/client.js';
import { memoryPauseStore } from '../src/binding/pause-store.js';
import { NO_PAUSES } from './support/no-pauses.js';
import { DecoderRegistry } from '../src/decode/registry.js';
import { sendTokensDecoder } from '../src/decode/decoders/send-tokens.js';
import type { TxBody } from '../src/decode/types.js';
import { kernelDisplay } from '../src/binding/kernel-display.js';

const silent = pino({ level: 'silent' });
const subtle = webcrypto.subtle;
const VECTORS = JSON.parse(readFileSync(new URL('./fixtures/phase7-summary-vectors.json', import.meta.url), 'utf8'));

/* ------------------------------------------------------------------ */
/* §2 display and tcl-summary/v1                                       */
/* ------------------------------------------------------------------ */

describe('tcl-summary/v1', () => {
  for (const v of VECTORS.vectors) {
    it(`matches vector ${v.name}`, () => {
      expect(tclSummaryV1(v.display)).toBe(v.summaryHash);
    });
  }
  it('refuses a malformed pair', () => {
    expect(() => tclSummaryV1([['a'] as unknown as [string, string]])).toThrow();
  });
});

describe('display', () => {
  const REF = '0x' + '89873a08'.repeat(8);
  it('payment: Principal, Body type, then Payer, Payee, Amount with symbol, Instruction hash, Chain, Target', () => {
    const pr: PolicyRequest = {
      requestId: 'r', txHash: 'aa'.repeat(32), account: 'acc://harbor-mfg-tcl1.acme/data', actionSummary: 'x', expiresAt: 'z', bodyType: 'writeData',
      calldataDecoded: [{ legIndex: 0, chainId: 84532, target: '0x2d9e724de974a81e97ee553b3482cafa6d5fe46b', abi: 'FDBUSD', function: 'transferWithReference', signature: 's', args: { to: '0xe66e6f40f1d7a1c06abace493f38c03800ac565a', amount: '300000', paymentRef: REF } }],
      assets: [{ legIndex: 0, chain: 'base-sepolia', chainId: 84532, token: '0x2d9e724de974a81e97ee553b3482cafa6d5fe46b', symbol: 'FDBUSD', decimals: 2 }],
    };
    const d = buildDisplay(pr, { labels: { 'acc://harbor-mfg-tcl1.acme': 'Harbor Manufacturing (FICTIONAL)' } });
    expect(d).toEqual([
      ['Principal', 'acc://harbor-mfg-tcl1.acme/data'],
      ['Body type', 'writeData'],
      ['Payer', 'Harbor Manufacturing (FICTIONAL) (acc://harbor-mfg-tcl1.acme)'],
      ['Payee', '0xe66e6f40f1d7a1c06abace493f38c03800ac565a'],
      ['Amount', '3,000.00 FDBUSD'],
      ['Instruction hash', REF],
      ['Chain', 'base-sepolia'],
      ['Target', '0x2d9e724de974a81e97ee553b3482cafa6d5fe46b FDBUSD.transferWithReference'],
    ]);
    const w = withDisplay(pr);
    expect(w.summaryHash).toBe(tclSummaryV1(w.display!));
  });

  it('acceptance and governance pairs', () => {
    const acc = buildDisplay({ requestId: 'r', txHash: 'x', account: 'acc://c.acme/acceptances', actionSummary: '', expiresAt: '', bodyType: 'writeData', acceptance: { firm: 'acc://northfield-tcl1.acme/book', instructionHash: 'ef'.repeat(32), amount: 4250000, category: 'equipment' } });
    expect(acc.slice(2)).toEqual([['Firm', 'acc://northfield-tcl1.acme/book'], ['Instruction hash', 'ef'.repeat(32)], ['Amount', '4250000'], ['Category', 'equipment']]);
    const gov = buildProposalDisplay('acc://harbor-mfg-tcl1.acme/book/1', [{ op: 'remove-key', keyHash: 'bb'.repeat(32) }, { op: 'set-threshold', threshold: 1 }]);
    expect(gov).toEqual([
      ['Principal', 'acc://harbor-mfg-tcl1.acme/book/1'], ['Body type', 'updateKeyPage'], ['Page', 'acc://harbor-mfg-tcl1.acme/book/1'],
      ['Operation', 'remove'], ['Key hash', 'bb'.repeat(32)], ['Operation', 'setThreshold'], ['Threshold', '1'],
    ]);
  });
});

/* ------------------------------------------------------------------ */
/* fake Accumulate + officers                                          */
/* ------------------------------------------------------------------ */

const HARBOR_P1 = 'acc://harbor-mfg-tcl1.acme/book/1';
const HARBOR_P2 = 'acc://harbor-mfg-tcl1.acme/book/2';
const TREASURY_P1 = 'acc://fdb-treasury-tcl1.acme/book/1';
const ISSUANCE_P1 = 'acc://fdb-issuance-tcl1.acme/book/1';
const BOARD_P1 = 'acc://fdb-board-tcl1.acme/book/1';
const PRINCIPAL = 'acc://harbor-mfg-tcl1.acme/data';
const DEFAULT_BODY = { type: 'writeData', entry: { type: 'doubleHash', data: ['00'] } };
/** The transaction each test starts with, under the hash of its body as an honest node holds it (VR C11 T-10). */
const DEFAULT_TX = hashOf({ header: { principal: PRINCIPAL }, body: DEFAULT_BODY });
/** The transaction the test put on the node: DEFAULT_TX, or the one putTx put there last. */
let TX = DEFAULT_TX;
/** The add-delegate change the governance route submits for consent, under its own hash. */
const CONSENT_TX = hashOf({ header: { principal: ISSUANCE_P1 }, body: { type: 'updateKeyPage', operation: [{ type: 'add', entry: { delegate: 'acc://fdb-treasury-tcl1.acme/book' } }] } });

interface Officer { priv: webcrypto.CryptoKey; spki: Uint8Array; keyHash: string }
async function newOfficer(): Promise<Officer> {
  const kp = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
  const spki = new Uint8Array(await subtle.exportKey('spki', kp.publicKey));
  return { priv: kp.privateKey, spki, keyHash: createHash('sha256').update(spki).digest('hex') };
}
/** WebCrypto: hashes once, returns 64-byte r‖s. */
async function signRaw(o: Officer, msg: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, o.priv, msg));
}
const toDer = (raw: Uint8Array) => p256.Signature.fromBytes(raw, 'compact').toBytes('der');
async function authHeader(o: Officer, method: string, path: string, ts = Date.now(), signer: Officer = o): Promise<string> {
  const sig = await signRaw(signer, officerAuthMessage(method, path, String(ts)));
  return `v1 key=${bytesToHex(o.spki)},ts=${ts},sig=${bytesToHex(toDer(sig))}`;
}

type Entry = { publicKeyHash?: string; delegate?: string };
class FakeChain implements IntakeChain {
  pages = new Map<string, { version: number; threshold: number; keys: Entry[] }>();
  pending = new Map<string, { principal: string; body: any; executed?: boolean; header?: Record<string, unknown> }>();
  /** A client whose separate `body` member differs from the transaction it returns (VR C11 T-10: only the checked transaction is read). */
  bodyMember = new Map<string, unknown>();
  submitted: any[] = [];
  sigs = new Map<string, Array<{ type: string; publicKeyHash: string; delegators: string[]; hops: string[]; signer?: string; vote?: 'approve' | 'reject' | 'abstain'; timestamp?: number; signerVersion?: number }>>();
  land = true;
  readPage = async (page: string): Promise<PageState> => {
    const p = this.pages.get(page.toLowerCase());
    if (!p) throw new Error('not found');
    const entries = p.keys.map((k) => ({ keyHash: k.publicKeyHash ?? null, delegate: k.delegate ?? null }));
    return { version: p.version, threshold: p.threshold, keyHashes: entries.map((e) => e.keyHash).filter((h): h is string => !!h), entries };
  };
  async getPendingTx(hash: string, principal: string) {
    const t = this.pending.get(hash);
    if (!t || t.principal.toLowerCase() !== principal.toLowerCase()) return { found: false };
    return { found: true, principal: t.principal, body: this.bodyMember.get(hash) ?? t.body, rawTransaction: { header: { principal: t.principal, ...(t.header ?? {}) }, body: t.body }, executed: t.executed };
  }
  async getSignerInfo(page: string) { return { version: this.pages.get(page.toLowerCase())?.version ?? 1, lastUsedOn: 0 }; }
  async getTxSignatures(hash: string) { return { status: 'pending', delivered: false, signatures: this.sigs.get(hash) ?? [] }; }
  async getAuthoritySignatures(hash: string) { return nodeVotes(this.sigs.get(hash) ?? [], this.readPage); }
  async submit(envelope: any) {
    this.submitted.push(envelope);
    let s = envelope.signatures[0];
    // Read the way RawAccumulateClient does: `delegators` outermost first, `hops` in hop order.
    const delegators: string[] = [];
    // Outermost first, as the chain reader (raw-client unwrapDelegation) reports them.
    while (s.type === 'delegated') { delegators.push(String(s.delegator)); s = s.signature; }
    const hops = [...delegators].reverse();
    const hash = String(s.transactionHash);
    // A newly originated transaction (a proposal) becomes pending at its principal.
    const t0 = envelope.transaction?.[0];
    // ... with its whole header, as a node returns it (VR C11 T-10: the body read back must hash to the transaction).
    // (as JSON, the way a node returns it: the submitted envelope may hold encoder objects such as URLs)
    if (t0?.header?.initiator && !this.pending.has(hash)) { const { principal: _p, ...header } = JSON.parse(JSON.stringify(t0.header)); this.pending.set(hash, { principal: String(t0.header.principal), body: JSON.parse(JSON.stringify(t0.body)), header }); }
    if (this.land) {
      const list = this.sigs.get(hash) ?? [];
      list.push({ type: s.type, publicKeyHash: createHash('sha256').update(Buffer.from(s.publicKey, 'hex')).digest('hex'), delegators, hops, signer: String(s.signer), timestamp: Number(s.timestamp), signerVersion: Number(s.signerVersion), vote: s.vote === 'reject' || s.vote === 1 ? 'reject' : 'approve' });
      this.sigs.set(hash, list);
    }
    return { ok: true };
  }
}

/**
 * Put `body` (with any further header fields) on the node at PRINCIPAL under its own hash, give the console a request for it, and make it TX
 * (VR C11 T-10: an honest node holds a transaction under the hash of its body, so another body is another transaction).
 */
async function putTx(body: { type: string; [k: string]: unknown }, header: Record<string, unknown> = {}): Promise<string> {
  // a transaction no encoder can hash cannot be held by an honest node: it is put under a hash of its own, and refused by name when signed
  try { TX = hashOf({ header: { principal: PRINCIPAL, ...header }, body }); } catch { TX = 'f1'.repeat(32); }
  chain.pending.set(TX, { principal: PRINCIPAL, body, header });
  await store.savePolicyRequest(withDisplay({ requestId: `r-${TX.slice(0, 8)}`, txHash: TX, account: PRINCIPAL, actionSummary: 'FICTIONAL payment', expiresAt: '2026-09-20T00:00:00Z', bodyType: body.type }, {}, { header: { principal: PRINCIPAL }, body }));
  return TX;
}

function listen(s: http.Server): Promise<number> {
  return new Promise((r) => s.listen(0, '127.0.0.1', () => r((s.address() as { port: number }).port)));
}
function call(port: number, method: string, path: string, headers: Record<string, string> = {}, body?: unknown) {
  return new Promise<{ status: number; json: any }>((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port, method, path, headers: { 'content-type': 'application/json', ...headers } }, (res) => {
      let t = ''; res.on('data', (c) => (t += c)); res.on('end', () => resolve({ status: res.statusCode!, json: t ? JSON.parse(t) : null }));
    });
    r.on('error', reject);
    if (body !== undefined) r.write(typeof body === 'string' ? body : JSON.stringify(body));
    r.end();
  });
}

/** The S6 formula, verified with Node's own ECDSA (independent of the code under test's verifier). */
function s6Verifies(sigObj: any, delegators: string[] = []): boolean {
  const sigMd = buildSigMetaHash({
    publicKey: hexToBytes(sigObj.publicKey), signatureType: 'ecdsaSha256', signerUrl: String(sigObj.signer),
    signerVersion: Number(sigObj.signerVersion), timestamp: Number(sigObj.timestamp), vote: sigObj.vote === 'reject' || sigObj.vote === 1 ? 'reject' : 'approve',
    ...(delegators.length ? { delegators } : {}),
  });
  const key = createPublicKey({ key: Buffer.from(sigObj.publicKey, 'hex'), format: 'der', type: 'spki' });
  return nodeVerify('sha256', concatBytes(sigMd, hexToBytes(String(sigObj.transactionHash))), { key, dsaEncoding: 'der' }, Buffer.from(String(sigObj.signature), 'hex'));
}

const GOV_KEY = 'governance-test-key-000000';
const CONSOLE_KEY = 'harbor-console-test-key-00';
const C = { 'x-relay-client': 'harbor-console', 'x-api-key': CONSOLE_KEY };

let chain: FakeChain;
let store: MemoryStore;
let intake: OfficerIntake;
let server: http.Server;
let port = 0;
let alice: Officer, bob: Officer, tess: Officer, mallory: Officer;
const awaitingOps: KeyPageResult[] = [];

beforeAll(async () => {
  [alice, bob, tess, mallory] = await Promise.all([newOfficer(), newOfficer(), newOfficer(), newOfficer()]);
});

beforeEach(async () => {
  server?.close();
  chain = new FakeChain();
  chain.pages.set(HARBOR_P1.toLowerCase(), { version: 3, threshold: 1, keys: [{ publicKeyHash: alice.keyHash }, { publicKeyHash: bob.keyHash }, { publicKeyHash: 'bb'.repeat(32) }] });
  chain.pages.set(HARBOR_P2.toLowerCase(), { version: 1, threshold: 1, keys: [{ publicKeyHash: 'cc'.repeat(32) }] });
  chain.pages.set(TREASURY_P1.toLowerCase(), { version: 2, threshold: 1, keys: [{ publicKeyHash: tess.keyHash }] });
  chain.pages.set(ISSUANCE_P1.toLowerCase(), { version: 5, threshold: 1, keys: [{ publicKeyHash: 'dd'.repeat(32) }, { delegate: 'acc://fdb-treasury-tcl1.acme/book' }] });
  chain.pages.set(BOARD_P1.toLowerCase(), { version: 7, threshold: 2, keys: [{ publicKeyHash: alice.keyHash }, { publicKeyHash: bob.keyHash }, { publicKeyHash: 'bb'.repeat(32) }] });
  TX = DEFAULT_TX;
  chain.pending.set(TX, { principal: PRINCIPAL, body: DEFAULT_BODY });
  store = new MemoryStore();
  await store.savePolicyRequest(withDisplay({ requestId: 'r1', txHash: TX, account: PRINCIPAL, actionSummary: 'FICTIONAL payment', expiresAt: '2026-09-20T00:00:00Z', bodyType: 'writeData' }));
  intake = createOfficerIntake({
    kernelControl: kernelControlOfToday(),
    humanPages: [HARBOR_P1, TREASURY_P1, ISSUANCE_P1, BOARD_P1], chain, readPage: chain.readPage,
    getPolicyRequest: (h) => store.getPolicyRequest(h), saveAwaiting: (pr) => store.savePolicyRequest(pr), landedTimeoutMs: 150, pollIntervalMs: 10, logger: silent,
    onLanded: async (r) => { await advanceAwaitingHuman({ store, getTxSignatures: (h, p) => chain.getTxSignatures(h), getAuthoritySignatures: (h) => chain.getAuthoritySignatures(h), readPage: chain.readPage }, r.txHash, r.authority); },
  });
  awaitingOps.length = 0;
  const relayClients = createRelayClientsHandler({
    clients: [{ name: 'harbor-console', key: CONSOLE_KEY, scopes: ['pending', 'tx', 'governance'] }], reservedKeys: [GOV_KEY],
    query: async () => { throw new Error('not found'); }, evm: [], getPolicyRequest: (h) => store.getPolicyRequest(h),
    governanceKey: GOV_KEY, pages: () => [ISSUANCE_P1], readPage: chain.readPage,
    applyKeyPageOp: async (op) => {
      const st = await chain.readPage(ISSUANCE_P1);
      const r: KeyPageResult = { ok: true, op: op.op, submitted: [CONSENT_TX], before: st, after: st, awaitingConsent: true };
      awaitingOps.push(r);
      return r;
    },
    recordAwaiting: async ({ txHash, page, op }) => store.savePolicyRequest(awaitingGovernanceRequest(txHash, page, op)),
    propose: intake.propose, withdrawProposal: intake.withdraw, logger: silent,
  });
  server = createServer({ relayClients, officerIntake: intake.handle, orchestrator: {} as any, store, keyring: {} as any, accumulate: {} as any, pause: memoryPauseStore(), logger: silent });
  port = await listen(server);
});
afterAll(() => server?.close());

/* ------------------------------------------------------------------ */
/* §3 officer auth                                                     */
/* ------------------------------------------------------------------ */

describe('officer authentication', () => {
  const path = `/relay/officer/pending/${TX}`;
  it('accepts a fresh signature by a key on a human page', async () => {
    const r = await call(port, 'GET', path, { 'x-officer-auth': await authHeader(alice, 'GET', path) });
    expect(r.status).toBe(200);
    expect(r.json).toMatchObject({ ref: TX, kind: 'transaction', principal: PRINCIPAL, bodyType: 'writeData', status: 'pending' });
    expect(r.json.summaryHash).toBe(tclSummaryV1(r.json.display));
  });

  it('rejects stale ts, wrong key, key not on a page, bad signature, wrong path, and a missing header — all 401 officer_auth_failed', async () => {
    const cases: Array<Record<string, string>> = [
      {},
      { 'x-officer-auth': await authHeader(alice, 'GET', path, Date.now() - 121_000) },
      { 'x-officer-auth': await authHeader(alice, 'GET', path, Date.now() + 121_000) },
      { 'x-officer-auth': await authHeader(alice, 'GET', path, Date.now(), bob) },            // header names alice, bob signed
      { 'x-officer-auth': await authHeader(mallory, 'GET', path) },                            // valid, but not on any human page
      { 'x-officer-auth': (await authHeader(alice, 'GET', path)).replace(/([0-9a-f])$/, (c) => (c === '0' ? '1' : '0')) },   // last signature nibble flipped
      { 'x-officer-auth': await authHeader(alice, 'GET', `/relay/officer/pending/${'ab'.repeat(32)}`) },
      { 'x-officer-auth': await authHeader(alice, 'POST', path) },
      { 'x-officer-auth': 'v1 key=zz,ts=1,sig=00' },
    ];
    for (const h of cases) {
      const r = await call(port, 'GET', path, h);
      expect(r).toEqual({ status: 401, json: { error: 'officer_auth_failed' } });
    }
  });

  it('accepts a raw 64-byte r‖s header signature', async () => {
    const ts = Date.now();
    const raw = await signRaw(bob, officerAuthMessage('GET', path, String(ts)));
    const r = await call(port, 'GET', path, { 'x-officer-auth': `v1 key=${bytesToHex(bob.spki)},ts=${ts},sig=${bytesToHex(raw)}` });
    expect(r.status).toBe(200);
  });
});

/* ------------------------------------------------------------------ */
/* §4 prepare → signature                                              */
/* ------------------------------------------------------------------ */

async function prepare(o: Officer, body: Record<string, unknown>) {
  const p = '/relay/officer-signature/prepare';
  return call(port, 'POST', p, { 'x-officer-auth': await authHeader(o, 'POST', p) }, body);
}
async function signPrepared(o: Officer, prep: any, format: 'raw' | 'der' = 'der') {
  const raw = await signRaw(o, concatBytes(hexToBytes(prep.sigMdHash), hexToBytes(prep.txHash)));
  return bytesToHex(format === 'der' ? toDer(raw) : raw);
}

describe('officer intake: transaction ref', () => {
  it('prepare → signature: submits one ecdsaSha256 signature that verifies with the S6 formula, then reports landed', async () => {
    const prep = await prepare(alice, { ref: TX, page: HARBOR_P1, vote: 'approve' });
    expect(prep.status).toBe(200);
    expect(prep.json).toMatchObject({ txHash: TX, signerVersion: 3, principal: PRINCIPAL });
    expect(prep.json.summaryHash).toBe(tclSummaryV1(prep.json.display));
    const r = await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: prep.json.prepareId, signature: await signPrepared(alice, prep.json, 'raw') });
    expect(r).toEqual({ status: 200, json: { txHash: TX, status: 'landed', page: HARBOR_P1, keyHash: alice.keyHash } });
    expect(chain.submitted).toHaveLength(1);
    const sig = chain.submitted[0].signatures[0];
    expect(sig).toMatchObject({ type: 'ecdsaSha256', signer: HARBOR_P1, signerVersion: 3, transactionHash: TX, publicKey: bytesToHex(alice.spki) });
    expect(sig.signature.startsWith('30')).toBe(true);
    expect(s6Verifies(sig)).toBe(true);
    // Single use.
    const again = await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: prep.json.prepareId, signature: await signPrepared(alice, prep.json) });
    expect(again.status).toBe(404);
    expect(chain.submitted).toHaveLength(1);
  });

  it('reports submitted when the signature does not show up before the timeout', async () => {
    chain.land = false;
    const prep = await prepare(bob, { ref: TX, page: HARBOR_P1, vote: 'reject' });
    const r = await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: prep.json.prepareId, signature: await signPrepared(bob, prep.json) });
    expect(r.json).toMatchObject({ status: 'submitted', keyHash: bob.keyHash });
    expect(chain.submitted[0].signatures[0].vote).toBe('reject');
    expect(s6Verifies(chain.submitted[0].signatures[0])).toBe(true);
  });

  it('delegated: key on treasury/book/1, delegator issuance/book/1 — wraps the signature and verifies over the delegated sigMdHash', async () => {
    const prep = await prepare(tess, { ref: TX, page: TREASURY_P1, delegators: [ISSUANCE_P1], vote: 'approve' });
    expect(prep.status).toBe(200);
    const r = await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: prep.json.prepareId, signature: await signPrepared(tess, prep.json) });
    expect(r.json).toEqual({ txHash: TX, status: 'landed', page: TREASURY_P1, keyHash: tess.keyHash });
    const outer = chain.submitted[0].signatures[0];
    expect(outer.type).toBe('delegated');
    expect(String(outer.delegator)).toBe(ISSUANCE_P1);
    const inner = { ...outer.signature, publicKey: outer.signature.publicKey, signature: outer.signature.signature, transactionHash: outer.signature.transactionHash };
    expect(s6Verifies(inner, [ISSUANCE_P1])).toBe(true);
    expect(s6Verifies(inner)).toBe(false);   // the undelegated sigMdHash is a different message
  });

  it('refuses a delegation the pages do not carry, and a key not on the page', async () => {
    expect((await prepare(tess, { ref: TX, page: TREASURY_P1, delegators: [HARBOR_P1], vote: 'approve' })).json).toEqual({ error: 'delegation_not_on_page' });
    expect((await prepare(alice, { ref: TX, page: TREASURY_P1, vote: 'approve' })).json).toEqual({ error: 'key_not_on_page' });
    expect(chain.submitted).toHaveLength(0);
  });

  it('refuses a transaction that is no longer pending, at prepare and at intake', async () => {
    const prep = await prepare(alice, { ref: TX, page: HARBOR_P1, vote: 'approve' });
    chain.pending.get(TX)!.executed = true;
    const r = await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: prep.json.prepareId, signature: await signPrepared(alice, prep.json) });
    expect(r.status).toBe(409);
    expect((await prepare(alice, { ref: TX, page: HARBOR_P1, vote: 'approve' })).status).toBe(409);
    expect(chain.submitted).toHaveLength(0);
  });

  describe('each tampered field is rejected with 400 signature_invalid and nothing is submitted', () => {
    const tampers: Array<[string, (prep: any) => Promise<Record<string, unknown>>]> = [
      ['signature', async (prep) => {
        const der = hexToBytes(await signPrepared(alice, prep));
        der[der.length - 1] ^= 0x01;
        return { signature: bytesToHex(der) };
      }],
      ['timestamp (signed over another timestamp)', async (prep) => {
        const sigMd = buildSigMetaHash({ publicKey: alice.spki, signatureType: 'ecdsaSha256', signerUrl: HARBOR_P1, signerVersion: prep.signerVersion, timestamp: prep.timestamp + 1, vote: 'approve' });
        return { signature: bytesToHex(toDer(await signRaw(alice, concatBytes(sigMd, hexToBytes(prep.txHash))))) };
      }],
      ['timestamp (echoed)', async (prep) => ({ signature: await signPrepared(alice, prep), timestamp: prep.timestamp + 1 })],
      ['vote (signed as reject)', async (prep) => {
        const sigMd = buildSigMetaHash({ publicKey: alice.spki, signatureType: 'ecdsaSha256', signerUrl: HARBOR_P1, signerVersion: prep.signerVersion, timestamp: prep.timestamp, vote: 'reject' });
        return { signature: bytesToHex(toDer(await signRaw(alice, concatBytes(sigMd, hexToBytes(prep.txHash))))) };
      }],
      ['vote (echoed)', async (prep) => ({ signature: await signPrepared(alice, prep), vote: 'reject' })],
      ['ref (signed another tx)', async (prep) => ({ signature: bytesToHex(toDer(await signRaw(alice, concatBytes(hexToBytes(prep.sigMdHash), hexToBytes('ab'.repeat(32)))))) })],
      ['ref (echoed)', async (prep) => ({ signature: await signPrepared(alice, prep), ref: 'ab'.repeat(32) })],
      ['key (another officer on the same page signed)', async (prep) => ({ signature: await signPrepared(bob, prep) })],
      ['key (echoed)', async (prep) => ({ signature: await signPrepared(alice, prep), keyHash: bob.keyHash })],
      ['signature (not DER, not r‖s)', async () => ({ signature: '3006020101020101ff' })],
    ];
    for (const [name, make] of tampers) {
      it(name, async () => {
        const prep = await prepare(alice, { ref: TX, page: HARBOR_P1, vote: 'approve' });
        expect(prep.status).toBe(200);
        const body = { prepareId: prep.json.prepareId, ...(await make(prep.json)) };
        const r = await call(port, 'POST', '/relay/officer-signature', {}, body);
        expect(r).toEqual({ status: 400, json: { error: 'signature_invalid' } });
        expect(chain.submitted).toHaveLength(0);
      });
    }

    it('key removed from the page between prepare and intake', async () => {
      const prep = await prepare(alice, { ref: TX, page: HARBOR_P1, vote: 'approve' });
      chain.pages.get(HARBOR_P1.toLowerCase())!.keys = [{ publicKeyHash: bob.keyHash }];
      const r = await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: prep.json.prepareId, signature: await signPrepared(alice, prep.json) });
      expect(r).toEqual({ status: 400, json: { error: 'signature_invalid' } });
      expect(chain.submitted).toHaveLength(0);
    });
  });
});

/* ------------------------------------------------------------------ */
/* §4 proposals                                                        */
/* ------------------------------------------------------------------ */

describe('governance proposal origination', () => {
  const propose = (body: unknown, h: Record<string, string> = { ...C, 'x-governance-key': GOV_KEY }) => call(port, 'POST', '/relay/governance/proposal', h, body);
  const OPS = [{ type: 'remove-key', keyHash: 'bb'.repeat(32) }];

  it('needs the governance scope, the governance key, and a page in a served book; validates ops against the live page', async () => {
    expect((await propose({ page: HARBOR_P1, operations: OPS, proposer: 'ada' }, C)).status).toBe(401);
    expect((await propose({ page: 'acc://other-tcl1.acme/book/1', operations: OPS, proposer: 'ada' })).status).toBe(403);
    expect((await propose({ page: HARBOR_P1, operations: [{ type: 'remove-key', keyHash: 'ee'.repeat(32) }], proposer: 'ada' })).status).toBe(400);
    expect((await propose({ page: HARBOR_P1, operations: OPS })).status).toBe(400);
    expect(intake.proposals()).toHaveLength(0);
  });

  it('creates a proposal; prepare sets header.initiator = sigMdHash; intake submits {transaction, signature} whose hash recomputes', async () => {
    const created = await propose({ page: HARBOR_P2, operations: [{ type: 'remove-key', keyHash: 'cc'.repeat(32) }, { type: 'add-key', keyHash: 'ee'.repeat(32) }], proposer: 'ada (FICTIONAL)' });
    expect(created.status).toBe(200);
    expect(created.json.proposalId).toMatch(/^proposal:[0-9a-f-]{36}$/);
    expect(created.json.summaryHash).toBe(tclSummaryV1(created.json.display));
    expect(chain.submitted).toHaveLength(0);   // nothing signed or submitted

    const view = await call(port, 'GET', `/relay/officer/pending/${created.json.proposalId}`, { 'x-officer-auth': await authHeader(alice, 'GET', `/relay/officer/pending/${created.json.proposalId}`) });
    expect(view.json).toMatchObject({ kind: 'proposal', principal: HARBOR_P2, page: HARBOR_P2, bodyType: 'updateKeyPage', status: 'proposed', summaryHash: created.json.summaryHash });

    // Page 1 humans initiate a change to page 2 of the same book.
    const prep = await prepare(alice, { ref: created.json.proposalId, page: HARBOR_P1, vote: 'approve' });
    expect(prep.status).toBe(200);
    expect(prep.json.principal).toBe(HARBOR_P2);
    const r = await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: prep.json.prepareId, signature: await signPrepared(alice, prep.json) });
    expect(r.json).toEqual({ txHash: prep.json.txHash, status: 'landed', page: HARBOR_P1, keyHash: alice.keyHash });

    const env = chain.submitted[0];
    expect(env.transaction).toHaveLength(1);
    const txObj = env.transaction[0];
    expect(String(txObj.header.initiator).toLowerCase()).toBe(prep.json.sigMdHash);
    expect(bytesToHex(new core.Transaction(txObj).hash())).toBe(prep.json.txHash);
    expect(txObj.body.type).toBe('updateKeyPage');
    const sig = env.signatures[0];
    expect(bytesToHex(buildSigMetaHash({ publicKey: alice.spki, signatureType: 'ecdsaSha256', signerUrl: HARBOR_P1, signerVersion: 3, timestamp: prep.json.timestamp, vote: 'approve' }))).toBe(prep.json.sigMdHash);
    expect(s6Verifies(sig)).toBe(true);
    expect(intake.proposals()[0]).toMatchObject({ status: 'landed', txHash: prep.json.txHash });
    // A landed proposal cannot be prepared again.
    expect((await prepare(bob, { ref: created.json.proposalId, page: HARBOR_P1, vote: 'approve' })).status).toBe(409);
  });

  it('refuses a proposal signed through a page of another book, or as a reject', async () => {
    const created = await propose({ page: HARBOR_P1, operations: OPS, proposer: 'ada' });
    expect((await prepare(tess, { ref: created.json.proposalId, page: TREASURY_P1, vote: 'approve' })).status).toBe(403);
    expect((await prepare(alice, { ref: created.json.proposalId, page: HARBOR_P1, vote: 'reject' })).status).toBe(400);
  });

  it('a tampered proposal intake submits nothing', async () => {
    const created = await propose({ page: HARBOR_P1, operations: OPS, proposer: 'ada' });
    const prep = await prepare(alice, { ref: created.json.proposalId, page: HARBOR_P1, vote: 'approve' });
    const r = await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: prep.json.prepareId, signature: await signPrepared(alice, prep.json), ref: TX });
    expect(r).toEqual({ status: 400, json: { error: 'signature_invalid' } });
    expect(chain.submitted).toHaveLength(0);
  });
});

/* ------------------------------------------------------------------ */
/* delegate consent through officer intake                             */
/* ------------------------------------------------------------------ */

describe('consent path: a governance tx awaiting a delegate signature', () => {
  it('POST /relay/governance add-delegate is recorded; the delegate-page human views, prepares and signs it as a transaction ref', async () => {
    // Before the seat is added it is not on the page. (The shared fixture seats it for the delegated-signing
    // tests; adding a seat the page already holds is a duplicate entry the network, and G-65, refuse.)
    chain.pages.get(ISSUANCE_P1.toLowerCase())!.keys = [{ publicKeyHash: 'dd'.repeat(32) }];
    const g = await call(port, 'POST', '/relay/governance', { ...C, 'x-governance-key': GOV_KEY }, { page: ISSUANCE_P1, operations: [{ type: 'add-delegate', delegate: 'acc://fdb-treasury-tcl1.acme/book' }] });
    expect(g.json).toMatchObject({ status: 'awaiting_consent' });
    const hash = CONSENT_TX;
    chain.pending.set(hash, { principal: ISSUANCE_P1, body: { type: 'updateKeyPage', operation: [{ type: 'add', entry: { delegate: 'acc://fdb-treasury-tcl1.acme/book' } }] } });

    const path = `/relay/officer/pending/${hash}`;
    const view = await call(port, 'GET', path, { 'x-officer-auth': await authHeader(tess, 'GET', path) });
    expect(view.status).toBe(200);
    expect(view.json).toMatchObject({ ref: hash, kind: 'transaction', principal: ISSUANCE_P1, bodyType: 'updateKeyPage', status: 'pending' });
    expect(view.json.display).toEqual([
      ['Principal', ISSUANCE_P1], ['Body type', 'updateKeyPage'], ['Page', ISSUANCE_P1], ['Operation', 'add'], ['Delegate', 'acc://fdb-treasury-tcl1.acme/book'],
    ]);
    expect(view.json.summaryHash).toBe(tclSummaryV1(view.json.display));

    const prep = await prepare(tess, { ref: hash, page: TREASURY_P1, vote: 'approve' });
    expect(prep.status).toBe(200);
    expect(prep.json.summaryHash).toBe(view.json.summaryHash);
    const r = await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: prep.json.prepareId, signature: await signPrepared(tess, prep.json) });
    expect(r.json).toEqual({ txHash: hash, status: 'landed', page: TREASURY_P1, keyHash: tess.keyHash });
    const sig = chain.submitted[0].signatures[0];
    expect(sig).toMatchObject({ type: 'ecdsaSha256', signer: TREASURY_P1, transactionHash: hash });
    expect(s6Verifies(sig)).toBe(true);
  });
});

/* ------------------------------------------------------------------ */
/* §4 config: intake-only                                              */
/* ------------------------------------------------------------------ */

describe('intake-only config', () => {
  const dir = mkdtempSync(join(tmpdir(), 'p7-intake-'));
  const yaml = (intake: string) => `
wallet:
  org_id: "harbor-mfg-tcl1 (FICTIONAL)"
  accumulate_endpoints: ["http://127.0.0.1:1/v3"]
admin:
  relay_clients:
    - { name: "harbor-console", key: "env:P7_TEST_RELAY_KEY", scopes: [pending, tx] }
${intake}
health:
  bind: "127.0.0.1:0"
`;
  const write = (name: string, text: string) => { const p = join(dir, name); writeFileSync(p, text); return p; };

  it('boots with officer_intake + relay_clients only: no keys, no poller, no policy engine; serves relay and officer routes', async () => {
    process.env.P7_TEST_RELAY_KEY = 'harbor-console-relay-key-test';
    try {
      const cfg = loadConfig(write('ok.yaml', yaml(`officer_intake:\n  enabled: true\n  human_pages: ["${HARBOR_P1}"]\n  landed_timeout_ms: 1000`)));
      expect(isIntakeOnly(cfg)).toBe(true);
      expect(cfg.policy).toBeUndefined();
      const proc = await startIntakeOnly(cfg, silent, { listen: false });
      const p = await listen(proc.server);
      try {
        expect((await call(p, 'GET', '/healthz')).status).toBe(200);
        expect((await call(p, 'GET', `/relay/officer/pending/${TX}`)).json).toEqual({ error: 'officer_auth_failed' });
        expect((await call(p, 'GET', `/relay/pending/${TX}`, { 'x-relay-client': 'harbor-console', 'x-api-key': 'harbor-console-relay-key-test' })).status).toBe(404);
        expect((await call(p, 'GET', '/v1/admin/pubkey')).status).toBe(403);
      } finally { proc.server.close(); }
    } finally { delete process.env.P7_TEST_RELAY_KEY; }
  });

  it('refuses an empty human_pages, a non-page URL, and a signing mode without a policy block', () => {
    process.env.P7_TEST_RELAY_KEY = 'harbor-console-relay-key-test';
    try {
      expect(() => loadConfig(write('e.yaml', yaml('officer_intake:\n  enabled: true\n  human_pages: []')))).toThrow(/non-empty/);
      expect(() => loadConfig(write('b.yaml', yaml('officer_intake:\n  enabled: true\n  human_pages: ["acc://harbor-mfg-tcl1.acme/book"]')))).toThrow(/key page URL/);
      expect(() => loadConfig(write('n.yaml', yaml('officer_intake:\n  enabled: false')))).toThrow(/policy is required/);
      expect(() => loadConfig(write('t.yaml', yaml('officer_intake:\n  enabled: true\n  human_pages: ["acc://x.acme/book/1"]\n  typo: 1')))).toThrow();
    } finally { delete process.env.P7_TEST_RELAY_KEY; }
  });
});

describe('keypage: a page needing more than one signature', () => {
  it('returns awaitingConsent with the submitted hash instead of waiting for a confirmation that cannot come', async () => {
    const { applyKeyPageOp } = await import('../src/ops/keypage.js');
    const submitted: unknown[] = [];
    const acc = {
      query: async () => ({ account: { version: 4, acceptThreshold: 2, keys: [{ publicKeyHash: 'aa'.repeat(32) }, { publicKeyHash: 'bb'.repeat(32) }] } }),
      getSignerInfo: async () => ({ version: 4, lastUsedOn: 0 }),
      submit: async (env: unknown) => { submitted.push(env); return { ok: true }; },
    } as any;
    // A stub key: the fake network does not verify, and no key material is needed to build the transaction.
    const signer = { signatureType: 'ed25519', publicKey: async () => new Uint8Array(32), sign: async () => new Uint8Array(64) } as any;
    const r = await applyKeyPageOp({ accumulate: acc, signer, logger: silent, page: 'acc://fdb-issuance-tcl1.acme/book/1' }, { op: 'remove-key', keyHash: 'bb'.repeat(32) }, 60_000);
    expect(r).toMatchObject({ ok: true, awaitingConsent: true });
    expect(r.submitted).toHaveLength(1);
    expect(r.submitted[0]).toMatch(/^[0-9a-f]{64}$/);
    expect(submitted).toHaveLength(1);
  });
});

describe('proposal on a threshold-2 page: further officers sign by tx ref', () => {
  it('A initiates (submitted, recorded with the proposal summaryHash); B signs by tx ref; A signing again still verifies', async () => {
    const created = await call(port, 'POST', '/relay/governance/proposal', { ...C, 'x-governance-key': GOV_KEY },
      { page: BOARD_P1, operations: [{ type: 'remove-key', keyHash: 'bb'.repeat(32) }], proposer: 'board secretary (FICTIONAL)' });
    expect(created.status).toBe(200);

    const prepA = await prepare(alice, { ref: created.json.proposalId, page: BOARD_P1, vote: 'approve' });
    expect(prepA.status).toBe(200);
    const rA = await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: prepA.json.prepareId, signature: await signPrepared(alice, prepA.json) });
    expect(rA.status).toBe(200);
    expect(['landed', 'submitted']).toContain(rA.json.status);
    const txHash = prepA.json.txHash;
    expect(chain.submitted[0].transaction[0].header.initiator).toBeDefined();

    const stored = await store.getPolicyRequest(txHash);
    expect(stored).toMatchObject({ account: BOARD_P1, bodyType: 'updateKeyPage', summaryHash: created.json.summaryHash, display: created.json.display });

    const path = `/relay/officer/pending/${txHash}`;
    const view = await call(port, 'GET', path, { 'x-officer-auth': await authHeader(bob, 'GET', path) });
    expect(view.json).toMatchObject({ ref: txHash, kind: 'transaction', principal: BOARD_P1, bodyType: 'updateKeyPage', status: 'pending', summaryHash: created.json.summaryHash });

    const prepB = await prepare(bob, { ref: txHash, page: BOARD_P1, vote: 'approve' });
    expect(prepB.status).toBe(200);
    expect(prepB.json.summaryHash).toBe(created.json.summaryHash);
    const rB = await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: prepB.json.prepareId, signature: await signPrepared(bob, prepB.json) });
    expect(rB.json).toEqual({ txHash, status: 'landed', page: BOARD_P1, keyHash: bob.keyHash });
    const envB = chain.submitted[1];
    expect(envB.transaction).toHaveLength(1);
    expect(envB.signatures).toHaveLength(1);
    expect(envB.signatures[0]).toMatchObject({ type: 'ecdsaSha256', signer: BOARD_P1, transactionHash: txHash, publicKey: bytesToHex(bob.spki) });
    expect(s6Verifies(envB.signatures[0])).toBe(true);

    // Double-signing is the network's concern: A may sign again by tx ref and it still verifies.
    const prepA2 = await prepare(alice, { ref: txHash, page: BOARD_P1, vote: 'approve' });
    expect(prepA2.status).toBe(200);
    const rA2 = await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: prepA2.json.prepareId, signature: await signPrepared(alice, prepA2.json) });
    expect(rA2.status).toBe(200);
    expect(rA2.json).toMatchObject({ txHash, page: BOARD_P1, keyHash: alice.keyHash });
    expect(s6Verifies(chain.submitted[2].signatures[0])).toBe(true);
  });

  it('a threshold-1 page proposal is not recorded as awaiting', async () => {
    const created = await call(port, 'POST', '/relay/governance/proposal', { ...C, 'x-governance-key': GOV_KEY },
      { page: HARBOR_P1, operations: [{ type: 'remove-key', keyHash: 'bb'.repeat(32) }], proposer: 'ada' });
    const prep = await prepare(alice, { ref: created.json.proposalId, page: HARBOR_P1, vote: 'approve' });
    await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: prep.json.prepareId, signature: await signPrepared(alice, prep.json) });
    expect(await store.getPolicyRequest(prep.json.txHash)).toBeUndefined();
  });
});

describe('proposal intake: claim and signing-page threshold', () => {
  const propose = (page: string) => call(port, 'POST', '/relay/governance/proposal', { ...C, 'x-governance-key': GOV_KEY },
    { page, operations: [{ type: 'add-key', keyHash: 'e1'.repeat(32) }], proposer: 'ada (FICTIONAL)' });

  it('two concurrent intakes for one proposal produce exactly one submit; prepare is refused while it is submitting', async () => {
    const created = await propose(HARBOR_P2);
    const pa = await prepare(alice, { ref: created.json.proposalId, page: HARBOR_P1, vote: 'approve' });
    const pb = await prepare(bob, { ref: created.json.proposalId, page: HARBOR_P1, vote: 'approve' });
    expect([pa.status, pb.status]).toEqual([200, 200]);
    const sa = await signPrepared(alice, pa.json);
    const sb = await signPrepared(bob, pb.json);
    // Hold the first submit open so the second intake runs its checks meanwhile.
    let release!: () => void;
    const gate = new Promise<void>((r) => { release = r; });
    const realSubmit = chain.submit.bind(chain);
    chain.submit = async (env: any) => { await gate; return realSubmit(env); };
    const first = call(port, 'POST', '/relay/officer-signature', {}, { prepareId: pa.json.prepareId, signature: sa });
    const second = call(port, 'POST', '/relay/officer-signature', {}, { prepareId: pb.json.prepareId, signature: sb });
    for (let i = 0; i < 100 && intake.proposals()[0]?.status !== 'submitting'; i++) await new Promise((r) => setTimeout(r, 5));
    expect(intake.proposals()[0].status).toBe('submitting');
    const during = await prepare(alice, { ref: created.json.proposalId, page: HARBOR_P1, vote: 'approve' });
    expect(during.status).toBe(409);
    const r2 = await second;
    release();
    const r1 = await first;
    expect([r1.status, r2.status].sort()).toEqual([200, 400]);
    expect(chain.submitted).toHaveLength(1);
    expect(intake.proposals()[0].status).toBe('landed');
  });

  it('a refused intake gives the proposal back', async () => {
    const created = await propose(HARBOR_P2);
    const pa = await prepare(alice, { ref: created.json.proposalId, page: HARBOR_P1, vote: 'approve' });
    const bad = await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: pa.json.prepareId, signature: await signPrepared(bob, pa.json) });
    expect(bad.status).toBe(400);
    expect(intake.proposals()[0].status).toBe('proposed');
    expect(chain.submitted).toHaveLength(0);
    expect((await prepare(alice, { ref: created.json.proposalId, page: HARBOR_P1, vote: 'approve' })).status).toBe(200);
  });

  it('records by the SIGNING page threshold: signing page 2, proposal page 1 → recorded; the reverse → not', async () => {
    chain.pages.get(HARBOR_P1.toLowerCase())!.threshold = 2;   // signing page
    chain.pages.get(HARBOR_P2.toLowerCase())!.threshold = 1;   // proposal page
    const c1 = await propose(HARBOR_P2);
    const p1 = await prepare(alice, { ref: c1.json.proposalId, page: HARBOR_P1, vote: 'approve' });
    await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: p1.json.prepareId, signature: await signPrepared(alice, p1.json) });
    expect(await store.getPolicyRequest(p1.json.txHash)).toMatchObject({ account: HARBOR_P2, summaryHash: c1.json.summaryHash });

    chain.pages.get(HARBOR_P1.toLowerCase())!.threshold = 1;
    chain.pages.get(HARBOR_P2.toLowerCase())!.keys.push({ publicKeyHash: 'e2'.repeat(32) });
    chain.pages.get(HARBOR_P2.toLowerCase())!.threshold = 2;
    const c2 = await call(port, 'POST', '/relay/governance/proposal', { ...C, 'x-governance-key': GOV_KEY },
      { page: HARBOR_P2, operations: [{ type: 'add-key', keyHash: 'e3'.repeat(32) }], proposer: 'ada (FICTIONAL)' });
    const p2 = await prepare(bob, { ref: c2.json.proposalId, page: HARBOR_P1, vote: 'approve' });
    await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: p2.json.prepareId, signature: await signPrepared(bob, p2.json) });
    expect(await store.getPolicyRequest(p2.json.txHash)).toBeUndefined();
  });

  it('delegated: reads the outermost delegator threshold', async () => {
    const ISSUANCE_P2 = 'acc://fdb-issuance-tcl1.acme/book/2';
    chain.pages.set(ISSUANCE_P2.toLowerCase(), { version: 1, threshold: 1, keys: [{ publicKeyHash: 'f1'.repeat(32) }] });
    chain.pages.get(ISSUANCE_P1.toLowerCase())!.threshold = 2;
    const c = await propose(ISSUANCE_P2);
    expect(c.status).toBe(200);
    const p = await prepare(tess, { ref: c.json.proposalId, page: TREASURY_P1, delegators: [ISSUANCE_P1], vote: 'approve' });
    expect(p.status).toBe(200);
    const r = await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: p.json.prepareId, signature: await signPrepared(tess, p.json) });
    expect(r.status).toBe(200);
    expect(await store.getPolicyRequest(p.json.txHash)).toMatchObject({ account: ISSUANCE_P2, summaryHash: c.json.summaryHash });
  });
});

/* ------------------------------------------------------------------ */
/* G-65: refuse a key-page change that would brick the page            */
/* ------------------------------------------------------------------ */

describe('G-65: proposals and officer signatures never carry a change that would brick a page', () => {
  const H = { ...C, 'x-governance-key': GOV_KEY };
  const propose = (page: string, operations: unknown[]) => call(port, 'POST', '/relay/governance/proposal', H, { page, operations, proposer: 'ada (FICTIONAL)' });
  let GOV_TX = 'ab12'.repeat(16); // set by pendingGovernance: the change under its own hash (VR C11 T-10)
  /** A pending updateKeyPage on HARBOR_P2 (one key, threshold one), viewable by officers. */
  async function pendingGovernance(operation: unknown[], principal = HARBOR_P2) {
    GOV_TX = hashOf({ header: { principal }, body: { type: 'updateKeyPage', operation } });
    chain.pending.set(GOV_TX, { principal, body: { type: 'updateKeyPage', operation } });
    await store.savePolicyRequest(withDisplay({
      requestId: 'g1', txHash: GOV_TX, account: principal, actionSummary: 'FICTIONAL key-page change', expiresAt: '2026-12-31T00:00:00Z', bodyType: 'updateKeyPage',
    }));
  }

  it('a proposal that would brick the page is refused with the structured reason; an unreadable page is 503', async () => {
    const r = await propose(HARBOR_P2, [{ type: 'set-threshold', threshold: 2 }]);
    expect(r.status).toBe(400);
    expect(r.json).toMatchObject({ reason: 'threshold_exceeds_entries', refusal: { reason: 'threshold_exceeds_entries', threshold: 2, entries: 1, page: HARBOR_P2 } });
    // EWA-F110: page 1 can never be emptied (Accumulate update_key_page.go 248-250): its only key is refused with no_entries, as before
    const p1 = await propose(TREASURY_P1, [{ type: 'remove-key', keyHash: tess.keyHash }]);
    expect(p1.status).toBe(400);
    expect(p1.json).toMatchObject({ reason: 'no_entries', refusal: { reason: 'no_entries', entries: 0, page: TREASURY_P1 } });
    const unreadable = await propose('acc://harbor-mfg-tcl1.acme/book/3', [{ type: 'add-key', keyHash: 'ee'.repeat(32) }]);
    expect(unreadable.status).toBe(503);
    expect(unreadable.json).toMatchObject({ reason: 'page_unreadable' });
    expect(intake.proposals()).toHaveLength(0);
  });

  it('EWA-F110: a governed proposal may empty a page PAST THE FIRST (the chain allows it, and an emptied page never votes); page 1 still may not', async () => {
    const r = await propose(HARBOR_P2, [{ type: 'remove-key', keyHash: 'cc'.repeat(32) }]);
    expect(r.status).toBe(200);
    expect(intake.proposals()).toHaveLength(1);
    // the same proposal on page 1's only key is refused; a threshold the emptied page could not meet is refused
    expect((await propose(TREASURY_P1, [{ type: 'remove-key', keyHash: tess.keyHash }])).json).toMatchObject({ reason: 'no_entries' });
    expect((await propose(HARBOR_P2, [{ type: 'remove-key', keyHash: 'cc'.repeat(32) }, { type: 'set-threshold', threshold: 1 }])).json).toMatchObject({ reason: 'threshold_exceeds_entries' });
    expect(intake.proposals()).toHaveLength(1);
  });

  it('a proposal is measured again at prepare: a page that changed since is refused', async () => {
    const created = await propose(HARBOR_P2, [{ type: 'add-key', keyHash: 'ee'.repeat(32) }, { type: 'set-threshold', threshold: 2 }]);
    expect(created.status).toBe(200);
    chain.pages.get(HARBOR_P2.toLowerCase())!.keys.push({ publicKeyHash: 'ee'.repeat(32) });   // somebody else added it meanwhile
    const prep = await prepare(alice, { ref: created.json.proposalId, page: HARBOR_P1, vote: 'approve' });
    expect(prep.status).toBe(400);
    expect(prep.json).toMatchObject({ error: 'duplicate_entry', refusal: { reason: 'duplicate_entry', page: HARBOR_P2 } });
  });

  it('a proposal is measured again at intake, right before submit: refused, nothing submitted, proposal reopened', async () => {
    const created = await propose(HARBOR_P2, [{ type: 'add-key', keyHash: 'ee'.repeat(32) }, { type: 'set-threshold', threshold: 2 }]);
    const prep = await prepare(alice, { ref: created.json.proposalId, page: HARBOR_P1, vote: 'approve' });
    expect(prep.status).toBe(200);
    chain.pages.get(HARBOR_P2.toLowerCase())!.keys = [];   // the page lost its key meanwhile
    const r = await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: prep.json.prepareId, signature: await signPrepared(alice, prep.json) });
    expect(r.status).toBe(400);
    expect(r.json).toMatchObject({ error: 'threshold_exceeds_entries', refusal: { threshold: 2, entries: 1 } });
    expect(chain.submitted).toHaveLength(0);
    expect(intake.proposals()[0].status).toBe('proposed');
  });

  it('an approve on a pending updateKeyPage that would brick the page is refused at prepare; a reject is allowed', async () => {
    await pendingGovernance([{ type: 'setThreshold', threshold: 3 }]);
    const prep = await prepare(alice, { ref: GOV_TX, page: HARBOR_P1, vote: 'approve' });
    expect(prep.status).toBe(400);
    expect(prep.json).toMatchObject({ error: 'threshold_exceeds_entries', refusal: { threshold: 3, entries: 1, page: HARBOR_P2 } });

    // Rejecting a bricking change is exactly what a human should be able to do.
    const rej = await prepare(alice, { ref: GOV_TX, page: HARBOR_P1, vote: 'reject' });
    expect(rej.status).toBe(200);
    const r = await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: rej.json.prepareId, signature: await signPrepared(alice, rej.json) });
    expect(r.status).toBe(200);
    expect(chain.submitted).toHaveLength(1);
    expect(chain.submitted[0].signatures[0].vote).toBe('reject');
  });

  it('an approve is measured again at intake against the chain body and a fresh page read', async () => {
    await pendingGovernance([{ type: 'add', entry: { keyHash: 'ee'.repeat(32) } }]);
    const prep = await prepare(alice, { ref: GOV_TX, page: HARBOR_P1, vote: 'approve' });
    expect(prep.status).toBe(200);
    chain.pages.get(HARBOR_P2.toLowerCase())!.keys.push({ publicKeyHash: 'ee'.repeat(32) });
    const r = await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: prep.json.prepareId, signature: await signPrepared(alice, prep.json) });
    expect(r.status).toBe(400);
    expect(r.json).toMatchObject({ error: 'duplicate_entry' });
    expect(chain.submitted).toHaveLength(0);
  });

  it('a stored request is not prepared for another principal than its own', async () => {
    await pendingGovernance([{ type: 'add', entry: { keyHash: 'ee'.repeat(32) } }]);
    const prep = await prepare(alice, { ref: GOV_TX, page: HARBOR_P1, vote: 'approve', principal: 'acc://harbor-mfg-tcl1.acme/book/3' });
    expect({ status: prep.status, error: prep.json.error }).toEqual({ status: 404, error: 'not found' });
  });

  it('the brick check at prepare reads the checked transaction, not a separate body member', async () => {
    await pendingGovernance([{ type: 'setThreshold', threshold: 3 }]);
    chain.bodyMember.set(GOV_TX, { type: 'writeData', entry: { type: 'doubleHash', data: ['00'] } });
    const prep = await prepare(alice, { ref: GOV_TX, page: HARBOR_P1, vote: 'approve' });
    expect({ status: prep.status, error: prep.json.error }).toEqual({ status: 400, error: 'threshold_exceeds_entries' });
  });

  it('the brick check at intake reads the checked transaction, not a separate body member', async () => {
    await pendingGovernance([{ type: 'add', entry: { keyHash: 'ee'.repeat(32) } }]);
    const prep = await prepare(alice, { ref: GOV_TX, page: HARBOR_P1, vote: 'approve' });
    expect(prep.status).toBe(200);
    chain.pages.get(HARBOR_P2.toLowerCase())!.keys.push({ publicKeyHash: 'ee'.repeat(32) });
    chain.bodyMember.set(GOV_TX, { type: 'writeData', entry: { type: 'doubleHash', data: ['00'] } });
    const r = await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: prep.json.prepareId, signature: await signPrepared(alice, prep.json) });
    expect({ status: r.status, error: r.json.error }).toEqual({ status: 400, error: 'duplicate_entry' });
    expect(chain.submitted).toHaveLength(0);
  });

  it('an approve on a change to a page that cannot be read is refused 503 page_unreadable', async () => {
    const P3 = 'acc://harbor-mfg-tcl1.acme/book/3';
    await pendingGovernance([{ type: 'add', entry: { keyHash: 'ee'.repeat(32) } }], P3);
    const prep = await prepare(alice, { ref: GOV_TX, page: HARBOR_P1, vote: 'approve', principal: P3 });
    expect(prep.status).toBe(503);
    expect(prep.json).toMatchObject({ error: 'page_unreadable' });
    expect(chain.submitted).toHaveLength(0);
  });

  it('a valid change is still signed and submitted', async () => {
    await pendingGovernance([{ type: 'add', entry: { keyHash: 'ee'.repeat(32) } }, { type: 'setThreshold', threshold: 2 }]);
    const prep = await prepare(alice, { ref: GOV_TX, page: HARBOR_P1, vote: 'approve' });
    expect(prep.status).toBe(200);
    const r = await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: prep.json.prepareId, signature: await signPrepared(alice, prep.json) });
    expect(r.status).toBe(200);
    expect(chain.submitted).toHaveLength(1);
  });
});

/* ------------------------------------------------------------------ */
/* G-69: a human-only seat, signed by its people through officer intake */
/* ------------------------------------------------------------------ */

describe('G-69: officer intake on a request stored by a human-only seat', () => {
  let HTX = '7e'.repeat(32); // set by decide: the transaction under its own hash (VR C11 T-10)
  /** The orchestrator's view of the fake chain: it asks by signer page, the fake answers by principal. */
  const orchChain = (): AccumulateClient => ({
    getPendingTx: async (h: string) => { const t = chain.pending.get(h); return t ? chain.getPendingTx(h, t.principal) : { found: false }; },
    getSignerInfo: (page: string) => chain.getSignerInfo(page),
    listPendingForSigner: async () => [],
    listPendingViaSignatureChain: async () => [],
    submit: (env: unknown) => chain.submit(env),
  }) as unknown as AccumulateClient;
  /** HARBOR_P1 as a HUMAN-ONLY seat: no key anywhere in this process. */
  async function decide(decision: 'approve' | 'deny', body: unknown = { type: 'writeData', entry: { type: 'doubleHash', data: ['00'] } }, principal = PRINCIPAL) {
    HTX = hashOf({ header: { principal }, body });
    chain.pending.set(HTX, { principal, body });
    const acc = orchChain();
    const o = new Orchestrator({ pauses: NO_PAUSES,
      accumulate: acc, keyring: noKeyKeyring('human-only signer'), policy: new MockPolicyClient({ decision, reason: 'FICTIONAL seat rule' }),
      store, resolver: new Resolver(acc), logger: silent, humanOnlyPages: [HARBOR_P1], readPage: chain.readPage, options: { submitRejectVote: true },
    });
    return o.handle({ txHash: HTX, signerUrl: HARBOR_P1 });
  }

  it('approve: awaiting_human; the person prepares and signs the stored request; the landing ends it as signed', async () => {
    expect((await decide('approve')).status).toBe('awaiting_human');
    expect(chain.submitted).toHaveLength(0);
    const stored = await store.getPolicyRequest(HTX);
    const prep = await prepare(alice, { ref: HTX, page: HARBOR_P1, vote: 'approve' });
    expect(prep.status).toBe(200);
    expect(prep.json).toMatchObject({ txHash: HTX, principal: PRINCIPAL, summaryHash: stored!.summaryHash });
    const r = await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: prep.json.prepareId, signature: await signPrepared(alice, prep.json) });
    expect(r.json).toMatchObject({ txHash: HTX, status: 'landed', page: HARBOR_P1, keyHash: alice.keyHash });
    expect(chain.submitted).toHaveLength(1);   // the person's signature, and nothing from this signer
    expect(chain.submitted[0].signatures[0]).toMatchObject({ type: 'ecdsaSha256', signer: HARBOR_P1 });
    expect((await store.get(humanRecordId(HTX, HARBOR_P1)))?.status).toBe('signed');
    expect(await store.getReceipt(humanRecordId(HTX, HARBOR_P1))).toMatchObject({ decision: 'approve', vote: 'approve', signedBy: { page: HARBOR_P1, publicKeyHash: alice.keyHash } });
  });

  it('deny: the person casts the reject; the landing ends it as rejected', async () => {
    expect((await decide('deny')).status).toBe('awaiting_human');
    const prep = await prepare(bob, { ref: HTX, page: HARBOR_P1, vote: 'reject' });
    expect(prep.status).toBe(200);
    await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: prep.json.prepareId, signature: await signPrepared(bob, prep.json) });
    expect(chain.submitted[0].signatures[0].vote).toBe('reject');
    expect((await store.get(humanRecordId(HTX, HARBOR_P1)))?.status).toBe('rejected');
  });

  it('a signature that does not land leaves the request awaiting_human', async () => {
    chain.land = false;
    await decide('approve');
    const prep = await prepare(alice, { ref: HTX, page: HARBOR_P1, vote: 'approve' });
    const r = await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: prep.json.prepareId, signature: await signPrepared(alice, prep.json) });
    expect(r.json.status).toBe('submitted');
    expect((await store.get(humanRecordId(HTX, HARBOR_P1)))?.status).toBe('awaiting_human');
  });

  it('G-65 on this path: an approved key-page change that has since become a brick is refused at the prepare of the person', async () => {
    const body = { type: 'updateKeyPage', operation: [{ type: 'add', entry: { keyHash: 'e9'.repeat(32) } }] };
    expect((await decide('approve', body, HARBOR_P2)).status).toBe('awaiting_human');
    chain.pages.get(HARBOR_P2.toLowerCase())!.keys.push({ publicKeyHash: 'e9'.repeat(32) });   // added meanwhile
    const prep = await prepare(alice, { ref: HTX, page: HARBOR_P1, vote: 'approve' });
    expect(prep.status).toBe(400);
    expect(prep.json).toMatchObject({ error: 'duplicate_entry' });
    expect(chain.submitted).toHaveLength(0);
    expect((await store.get(humanRecordId(HTX, HARBOR_P1)))?.status).toBe('awaiting_human');
  });
});

/* ------------------------------------------------------------------ */
/* G-39: prepares and proposals survive a restart                      */
/* ------------------------------------------------------------------ */

describe('G-39: open prepares and proposals are persisted and restored', () => {
  const PREP = '/relay/officer-signature/prepare';
  let open: http.Server[] = [];
  afterEach(() => { for (const s of open) s.close(); open = []; });

  /** One signer process: a FileStore at `path`, an intake restored from it, and its own listener. */
  async function boot(path: string, o: { now?: () => number; chainOverride?: Partial<IntakeChain> } = {}) {
    const st = new FileStore(path);
    const c: IntakeChain = Object.assign(Object.create(Object.getPrototypeOf(chain)), chain, o.chainOverride ?? {});
    const it = createOfficerIntake({
      humanPages: [HARBOR_P1, TREASURY_P1, ISSUANCE_P1, BOARD_P1], chain: c, readPage: chain.readPage,
      getPolicyRequest: (h) => store.getPolicyRequest(h), saveAwaiting: (pr) => store.savePolicyRequest(pr), landedTimeoutMs: 150, pollIntervalMs: 10, logger: silent,
      state: st, ...(o.now ? { now: o.now } : {}),
    });
    await it.restore();
    const srv = createServer({ officerIntake: it.handle, orchestrator: {} as any, store: st, keyring: {} as any, accumulate: {} as any, pause: memoryPauseStore(), logger: silent });
    open.push(srv);
    return { intake: it, store: st, port: await listen(srv) };
  }
  const prep = async (p: number, o: Officer, body: Record<string, unknown>) => call(p, 'POST', PREP, { 'x-officer-auth': await authHeader(o, 'POST', PREP) }, body);
  const sign = async (p: number, o: Officer, pr: any) => call(p, 'POST', '/relay/officer-signature', {}, { prepareId: pr.prepareId, signature: await signPrepared(o, pr) });
  const dir = () => join(mkdtempSync(join(tmpdir(), 'g39-')), 'state.json');

  it('a proposal survives a restart and can still be prepared, signed and submitted', async () => {
    const path = dir();
    const a = await boot(path);
    const c = await a.intake.propose(HARBOR_P2, [{ op: 'add-key', keyHash: 'e1'.repeat(32) }], 'ada (FICTIONAL)');
    expect(c.status).toBe(200);
    const id = (c.body as { proposalId: string }).proposalId;

    const b = await boot(path);   // restart
    expect(b.intake.proposals().map((x) => [`proposal:${x.id}`, x.status])).toEqual([[id, 'proposed']]);
    const pr = await prep(b.port, alice, { ref: id, page: HARBOR_P1, vote: 'approve' });
    expect(pr.status).toBe(200);
    expect((await sign(b.port, alice, pr.json)).json).toMatchObject({ status: 'landed' });
    expect(chain.submitted).toHaveLength(1);
    // The landed state is persisted too.
    expect((await boot(path)).intake.proposals()[0]).toMatchObject({ status: 'landed', txHash: pr.json.txHash });
  });

  it('a prepare survives a restart and is single use across restarts', async () => {
    const path = dir();
    const a = await boot(path);
    const pr = await prep(a.port, alice, { ref: TX, page: HARBOR_P1, vote: 'approve' });
    expect(pr.status).toBe(200);

    const b = await boot(path);   // restart before the signature arrives
    expect((await sign(b.port, alice, pr.json)).status).toBe(200);
    expect(chain.submitted).toHaveLength(1);

    const c2 = await boot(path);  // restart after it was used: still used
    expect((await sign(c2.port, alice, pr.json)).status).toBe(404);
    expect(chain.submitted).toHaveLength(1);
  });

  it('an expired prepare is refused after a restart, and dropped from the store', async () => {
    const path = dir();
    let t = Date.now();
    const a = await boot(path, { now: () => t });
    const pr = await prep(a.port, alice, { ref: TX, page: HARBOR_P1, vote: 'approve' });
    expect(pr.status).toBe(200);
    t += PREPARE_TTL_MS + 1;
    const b = await boot(path, { now: () => t });
    expect((await sign(b.port, alice, pr.json)).status).toBe(404);
    expect(chain.submitted).toHaveLength(0);
    expect(await b.store.listIntakeRecords('prepare')).toEqual([]);
  });

  it('a submit that throws after the network accepted the proposal leaves it submitted/landed, never proposed', async () => {
    const path = dir();
    const a = await boot(path, { chainOverride: { submit: async (env: unknown) => { await chain.submit(env); throw new Error('FICTIONAL socket hang up'); } } });
    const c = await a.intake.propose(HARBOR_P2, [{ op: 'add-key', keyHash: 'e2'.repeat(32) }], 'ada (FICTIONAL)');
    const id = (c.body as { proposalId: string }).proposalId;
    const pr = await prep(a.port, alice, { ref: id, page: HARBOR_P1, vote: 'approve' });
    const r = await sign(a.port, alice, pr.json);
    expect(r.status).toBe(200);
    expect(r.json.status).toBe('landed');
    expect(a.intake.proposals()[0]).toMatchObject({ status: 'landed', txHash: pr.json.txHash });
    expect((await boot(path)).intake.proposals()[0]!.status).toBe('landed');
  });

  it('a submit that throws and did NOT reach the chain gives the proposal back', async () => {
    const path = dir();
    const a = await boot(path, { chainOverride: { submit: async () => { throw new Error('FICTIONAL connection refused'); } } });
    const c = await a.intake.propose(HARBOR_P2, [{ op: 'add-key', keyHash: 'e3'.repeat(32) }], 'ada (FICTIONAL)');
    const pr = await prep(a.port, alice, { ref: (c.body as { proposalId: string }).proposalId, page: HARBOR_P1, vote: 'approve' });
    expect((await sign(a.port, alice, pr.json)).status).toBe(502);
    expect(a.intake.proposals()[0]!.status).toBe('proposed');
    expect((await boot(path)).intake.proposals()[0]!.status).toBe('proposed');
  });

  it('a submit whose fate cannot be read stays submitting, and a restart settles it against the chain', async () => {
    const path = dir();
    let accepted: unknown;
    const a = await boot(path, {
      chainOverride: {
        submit: async (env: unknown) => { accepted = env; throw new Error('FICTIONAL timeout'); },
        getPendingTx: async () => ({ found: false, unavailable: true }),
        getTxSignatures: async () => ({ status: '', delivered: false, signatures: [], unavailable: 'FICTIONAL node down' }),
      },
    });
    const c = await a.intake.propose(HARBOR_P2, [{ op: 'add-key', keyHash: 'e4'.repeat(32) }], 'ada (FICTIONAL)');
    const id = (c.body as { proposalId: string }).proposalId;
    const pr = await prep(a.port, alice, { ref: id, page: HARBOR_P1, vote: 'approve' });
    const r = await sign(a.port, alice, pr.json);
    expect(r.status).toBe(502);
    expect(r.json.onChain).toBe('unknown');
    expect(a.intake.proposals()[0]).toMatchObject({ status: 'submitting', pendingTxHash: pr.json.txHash });
    // Nothing may prepare it while its fate is unknown.
    expect((await prep(a.port, bob, { ref: id, page: HARBOR_P1, vote: 'approve' })).status).toBe(409);

    // The network had in fact accepted it.
    await chain.submit(accepted);
    const b = await boot(path);
    expect(b.intake.proposals()[0]).toMatchObject({ status: 'submitted', txHash: pr.json.txHash });
  });

  it('nothing secret is persisted: a prepare holds a public key, hashes and a display', async () => {
    const path = dir();
    const a = await boot(path);
    const pr = await prep(a.port, alice, { ref: TX, page: HARBOR_P1, vote: 'approve' });
    const recs = await a.store.listIntakeRecords('prepare');
    expect(recs).toHaveLength(1);
    expect(Object.keys(recs[0]!).sort()).toEqual([
      'delegators', 'display', 'expiresAt', 'keyHash', 'keyType', 'kind', 'page', 'prepareId', 'principal', 'ref', 'sigMdHash',
      'signerVersion', 'spki', 'summaryHash', 'timestamp', 'txHash', 'vote',
    ]);
    expect(recs[0]!.spki).toBe(bytesToHex(alice.spki));   // the PUBLIC key
    expect(recs[0]!.keyType).toBe('ecdsaSha256');         // AGT-F42: the key's type, public
    expect(readFileSync(path, 'utf8')).not.toContain('"signature"');
    expect(pr.status).toBe(200);
  });

  /** A chain whose submit is accepted by the network but answers with an error, and whose reads fail. */
  const lostSubmit = (accepted: { env?: unknown }): Partial<IntakeChain> => ({
    submit: async (env: unknown) => { accepted.env = env; throw new Error('FICTIONAL timeout'); },
    getPendingTx: async () => ({ found: false, unavailable: true }),
    getTxSignatures: async () => ({ status: '', delivered: false, signatures: [], unavailable: 'FICTIONAL node down' }),
  });

  it('review #4: a proposal settled to submitted by a restart gets its awaiting record, so a co-signer can sign it', async () => {
    const path = dir();
    const accepted: { env?: unknown } = {};
    const a = await boot(path, { chainOverride: lostSubmit(accepted) });
    const c = await a.intake.propose(BOARD_P1, [{ op: 'add-key', keyHash: 'e5'.repeat(32) }], 'ada (FICTIONAL)');
    const id = (c.body as { proposalId: string }).proposalId;
    const pr = await prep(a.port, alice, { ref: id, page: BOARD_P1, vote: 'approve' });
    expect((await sign(a.port, alice, pr.json)).status).toBe(502);
    expect(await store.getPolicyRequest(pr.json.txHash)).toBeUndefined();

    await chain.submit(accepted.env);   // it had reached the network
    const b = await boot(path);
    expect(b.intake.proposals()[0]).toMatchObject({ status: 'submitted', txHash: pr.json.txHash });
    expect(await store.getPolicyRequest(pr.json.txHash)).toMatchObject({ requestId: id, account: BOARD_P1, bodyType: 'updateKeyPage' });
    // bob, the co-signer, can now prepare it by transaction ref.
    expect((await prep(b.port, bob, { ref: pr.json.txHash, page: BOARD_P1, vote: 'approve' })).status).toBe(200);
  });

  it('review #7: sweep never drops an expired proposal whose submit fate is unknown; it settles it first', async () => {
    const path = dir();
    let t = Date.now();
    const accepted: { env?: unknown } = {};
    let readable = false;
    const a = await boot(path, {
      now: () => t,
      chainOverride: {
        submit: async (env: unknown) => { accepted.env = env; throw new Error('FICTIONAL timeout'); },
        getPendingTx: async (h: string, pp: string) => (readable ? chain.getPendingTx(h, pp) : { found: false, unavailable: true }),
        getTxSignatures: async (h: string) => (readable ? chain.getTxSignatures(h) : { status: '', delivered: false, signatures: [], unavailable: 'FICTIONAL node down' }),
      },
    });
    const c = await a.intake.propose(HARBOR_P2, [{ op: 'add-key', keyHash: 'e6'.repeat(32) }], 'ada (FICTIONAL)');
    const pr = await prep(a.port, alice, { ref: (c.body as { proposalId: string }).proposalId, page: HARBOR_P1, vote: 'approve' });
    expect((await sign(a.port, alice, pr.json)).status).toBe(502);
    await chain.submit(accepted.env);

    t += PROPOSAL_TTL_MS + 1;   // expired, fate still unreadable
    await call(a.port, 'POST', '/relay/officer-signature', {}, { prepareId: 'none' });   // the (unauthenticated) intake route sweeps first
    expect(a.intake.proposals()).toHaveLength(1);
    expect(a.intake.proposals()[0]!.status).toBe('submitting');
    expect(await a.store.listIntakeRecords('proposal')).toHaveLength(1);

    readable = true;                    // the chain answers: it is on chain
    await call(a.port, 'POST', '/relay/officer-signature', {}, { prepareId: 'none' });
    await vi.waitFor(() => expect(a.intake.proposals()[0]?.status).toBe('submitted'));
    await call(a.port, 'POST', '/relay/officer-signature', {}, { prepareId: 'none' });   // now its fate is known: dropped
    expect(a.intake.proposals()).toHaveLength(0);
  });

  it('review #8: a prepare found expired at submit is dropped from the store', async () => {
    const path = dir();
    const T = Date.now();
    let jump = false;
    let n = 0;
    // sweep() sees T (not expired); the expiry check right after sees T + TTL (expired).
    const a = await boot(path, { now: () => (jump && ++n > 1 ? T + PREPARE_TTL_MS + 1 : T) });
    const pr = await prep(a.port, alice, { ref: TX, page: HARBOR_P1, vote: 'approve' });
    expect(await a.store.listIntakeRecords('prepare')).toHaveLength(1);
    jump = true;
    expect((await sign(a.port, alice, pr.json)).status).toBe(404);
    expect(await a.store.listIntakeRecords('prepare')).toEqual([]);
    expect(chain.submitted).toHaveLength(0);
  });

  it('review #9: prepare reads the transaction once; a flaky second read cannot turn a valid approve into a 503', async () => {
    let reads = 0;
    const a = await boot(dir(), {
      chainOverride: {
        getPendingTx: async (h: string, pp: string) => (++reads === 1 ? chain.getPendingTx(h, pp) : { found: false, unavailable: true }),
      },
    });
    const pr = await prep(a.port, alice, { ref: TX, page: HARBOR_P1, vote: 'approve' });
    expect(pr.status).toBe(200);
    expect(reads).toBe(1);
  });

  // VR C11 review 6: the officer path reads a status the one way the rest of the signer does (src/accumulate/tx-status.ts).
  const turned: Array<[string, Record<string, unknown>, number]> = [
    ['a status not in the Accumulate list (999)', { statusUnknown: 'weird (999)' }, 503],
    ['a final failure (415 insufficientBalance)', { failed: true, status: 'insufficientBalance' }, 409],
    ['a final rejection (406 rejected)', { failed: true, status: 'rejected' }, 409],
  ];
  for (const [what, flags, submitStatus] of turned) {
    it(`prepare refuses ${what}: 409, nothing to sign`, async () => {
      const a = await boot(dir(), { chainOverride: { getPendingTx: async (h: string, pp: string) => ({ ...(await chain.getPendingTx(h, pp)), ...flags }) } });
      const pr = await prep(a.port, alice, { ref: TX, page: HARBOR_P1, vote: 'approve' });
      expect(pr.status).toBe(409);
      expect(chain.submitted).toHaveLength(0);
    });
    it(`submit refuses ${what} read after prepare: ${submitStatus}, nothing submitted (the review 6 probe)`, async () => {
      let turn = false;
      const a = await boot(dir(), { chainOverride: { getPendingTx: async (h: string, pp: string) => ({ ...(await chain.getPendingTx(h, pp)), ...(turn ? flags : {}) }) } });
      const pr = await prep(a.port, alice, { ref: TX, page: HARBOR_P1, vote: 'approve' });
      expect(pr.status).toBe(200);
      turn = true;
      expect((await sign(a.port, alice, pr.json)).status).toBe(submitStatus);
      expect(chain.submitted).toHaveLength(0);
    });
  }
  it('the transaction view reports a final failure and an unknown status by name, not as pending', async () => {
    let flags: Record<string, unknown> = { failed: true, status: 'insufficientBalance' };
    const a = await boot(dir(), { chainOverride: { getPendingTx: async (h: string, pp: string) => ({ ...(await chain.getPendingTx(h, pp)), ...flags }) } });
    const pr1 = await prep(a.port, alice, { ref: TX, page: HARBOR_P1, vote: 'approve' });
    expect(pr1.json).toMatchObject({ error: 'transaction is failed' });
    flags = { statusUnknown: 'weird (999)' };
    const pr2 = await prep(a.port, alice, { ref: TX, page: HARBOR_P1, vote: 'approve' });
    expect(pr2.json).toMatchObject({ error: 'transaction is status_unknown' });
  });
});

describe('G-69 review #2: a human-only page with an accept threshold of 2 needs two people', () => {
  // its own transaction (the memo makes it another than TX), under its own hash (VR C11 T-10)
  const BTX = hashOf({ header: { principal: PRINCIPAL, memo: 'FICTIONAL board' }, body: { type: 'writeData', entry: { type: 'doubleHash', data: ['00'] } } });
  it('alice landing leaves it awaiting_human with her on the record; bob landing ends it as signed', async () => {
    chain.pending.set(BTX, { principal: PRINCIPAL, body: { type: 'writeData', entry: { type: 'doubleHash', data: ['00'] } }, header: { memo: 'FICTIONAL board' } });
    const acc = {
      getPendingTx: async (h: string) => { const t = chain.pending.get(h); return t ? chain.getPendingTx(h, t.principal) : { found: false }; },
      getSignerInfo: (page: string) => chain.getSignerInfo(page),
      getTxSignatures: (h: string) => chain.getTxSignatures(h),
      listPendingForSigner: async () => [], listPendingViaSignatureChain: async () => [], submit: (env: unknown) => chain.submit(env),
    } as unknown as AccumulateClient;
    const o = new Orchestrator({ pauses: NO_PAUSES,
      accumulate: acc, keyring: noKeyKeyring('human-only signer'), policy: new MockPolicyClient({ decision: 'approve' }),
      store, resolver: new Resolver(acc), logger: silent, humanOnlyPages: [BOARD_P1], readPage: chain.readPage,
    });
    const KEY = humanRecordId(BTX, BOARD_P1);
    expect((await o.handle({ txHash: BTX, signerUrl: BOARD_P1 })).status).toBe('awaiting_human');

    const p1 = await prepare(alice, { ref: BTX, page: BOARD_P1, vote: 'approve' });
    expect((await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: p1.json.prepareId, signature: await signPrepared(alice, p1.json) })).json.status).toBe('landed');
    expect(await store.get(KEY)).toMatchObject({ status: 'awaiting_human', humanSignatures: [{ seat: `key:${alice.keyHash}`, vote: 'approve' }] });

    const p2 = await prepare(bob, { ref: BTX, page: BOARD_P1, vote: 'approve' });
    await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: p2.json.prepareId, signature: await signPrepared(bob, p2.json) });
    const done = await store.get(KEY);
    expect(done?.status).toBe('signed');
    expect(done?.humanSignatures?.map((s) => s.publicKeyHash).sort()).toEqual([alice.keyHash, bob.keyHash].sort());
  });
});

/* ------------------------------------------------------------------ */
/* SP-10: a submit error is decided from the chain, never assumed       */
/* ------------------------------------------------------------------ */

describe('a submit error is decided from the chain, for a transaction ref and for a proposal', () => {
  const PREP = '/relay/officer-signature/prepare';
  let open: http.Server[] = [];
  afterEach(() => { for (const s of open) s.close(); open = []; });

  /** An intake whose submit THROWS (a 15 s timeout), after the network did or did not accept the envelope. */
  async function boot(o: { accepts: boolean; readable: boolean; dropOnSubmit?: boolean; refuses?: boolean; reads?: number }) {
    const c: IntakeChain = Object.assign(Object.create(Object.getPrototypeOf(chain)), chain, {
      submit: async (env: unknown) => {
        // A definite refusal: the node ANSWERS (a JSON-RPC error), so the call resolves, not throws.
        if (o.refuses) return { ok: false, code: 'error', error: 'FICTIONAL: the node refused the envelope' };
        if (o.accepts) await chain.submit(env); if (o.dropOnSubmit) o.readable = false; throw new Error('timeout of 15000ms exceeded');
      },
      getTxSignatures: async (h: string) => { o.reads = (o.reads ?? 0) + 1; return o.readable ? chain.getTxSignatures(h) : { status: '', delivered: false, signatures: [], unavailable: 'FICTIONAL node down' }; },
      getPendingTx: async (h: string, pp: string) => (o.readable ? chain.getPendingTx(h, pp) : { found: false, unavailable: true }),
    });
    const landed: unknown[] = [];
    const it = createOfficerIntake({
      humanPages: [HARBOR_P1, TREASURY_P1, ISSUANCE_P1, BOARD_P1], chain: c, readPage: chain.readPage,
      getPolicyRequest: (h) => store.getPolicyRequest(h), landedTimeoutMs: 150, pollIntervalMs: 10, logger: silent,
      onLanded: async (r) => { landed.push(r); },
    });
    const srv = createServer({ officerIntake: it.handle, orchestrator: {} as any, store, keyring: {} as any, accumulate: {} as any, pause: memoryPauseStore(), logger: silent });
    open.push(srv);
    return { intake: it, port: await listen(srv), landed, chainState: o };
  }
  const prep = async (p: number, o: Officer, body: Record<string, unknown>) => call(p, 'POST', PREP, { 'x-officer-auth': await authHeader(o, 'POST', PREP) }, body);
  const sign = async (p: number, o: Officer, pr: any) => call(p, 'POST', '/relay/officer-signature', {}, { prepareId: pr.prepareId, signature: await signPrepared(o, pr) });

  async function ref(kind: 'tx' | 'proposal', b: Awaited<ReturnType<typeof boot>>) {
    if (kind === 'tx') return TX;
    const c = await b.intake.propose(HARBOR_P2, [{ op: 'add-key', keyHash: 'e7'.repeat(32) }], 'ada (FICTIONAL)');
    return (c.body as { proposalId: string }).proposalId;
  }

  for (const kind of ['tx', 'proposal'] as const) {
    it(`${kind}: submit throws but the signature is on chain -> 200 landed; onLanded runs; the prepare stays used`, async () => {
      const b = await boot({ accepts: true, readable: true });
      const pr = await prep(b.port, alice, { ref: await ref(kind, b), page: HARBOR_P1, vote: 'approve' });
      const r = await sign(b.port, alice, pr.json);
      expect(r).toEqual({ status: 200, json: { txHash: pr.json.txHash, status: 'landed', page: HARBOR_P1, keyHash: alice.keyHash } });
      if (kind === 'tx') expect(b.landed).toHaveLength(1);
      else expect(b.intake.proposals()[0]).toMatchObject({ status: 'landed', txHash: pr.json.txHash });
      expect((await sign(b.port, alice, pr.json)).status).toBe(404);
    });

    it(`${kind}: submit throws and the signature is absent -> 502 submit_rejected`, async () => {
      const b = await boot({ accepts: false, readable: true });
      const pr = await prep(b.port, alice, { ref: await ref(kind, b), page: HARBOR_P1, vote: 'approve' });
      const r = await sign(b.port, alice, pr.json);
      expect(r.status).toBe(502);
      expect(r.json).toMatchObject({ error: 'submit_rejected', onChain: 'absent' });
      expect(b.landed).toHaveLength(0);
      if (kind === 'proposal') expect(b.intake.proposals()[0]!.status).toBe('proposed');
    });

    it(`${kind}: submit throws and the chain is unreadable -> 502 onChain unknown (not refused)`, async () => {
      // The node goes away while the submit is in flight: its answer, and the chain, are both unreadable.
      const b = await boot({ accepts: true, readable: true, dropOnSubmit: true });
      const pr = await prep(b.port, alice, { ref: await ref(kind, b), page: HARBOR_P1, vote: 'approve' });
      expect(pr.status).toBe(200);
      const r = await sign(b.port, alice, pr.json);
      expect(r.status).toBe(502);
      expect(r.json).toMatchObject({ error: 'submit_outcome_unknown', onChain: 'unknown' });
      if (kind === 'proposal') expect(b.intake.proposals()[0]!.status).toBe('submitting');
    });
  }

  it('security review 2026-10-02: an earlier REJECT by the officer on chain is never reported as a refused APPROVE landing', async () => {
    const b = await boot({ accepts: true, readable: true });
    const rj = await prep(b.port, alice, { ref: TX, page: HARBOR_P1, vote: 'reject' });
    expect(rj.status).toBe(200);
    expect((await sign(b.port, alice, rj.json)).json).toMatchObject({ status: 'landed' });

    // (a) The node ANSWERS with a refusal: refused, from the answer alone -- the chain is not read.
    b.chainState.refuses = true;
    const ap = await prep(b.port, alice, { ref: TX, page: HARBOR_P1, vote: 'approve' });
    expect(ap.status).toBe(200);
    const before = b.chainState.reads ?? 0;
    const r = await sign(b.port, alice, ap.json);
    expect(r.status).toBe(502);
    expect(r.json).toMatchObject({ error: 'submit_rejected', code: 'error' });
    expect(b.chainState.reads ?? 0).toBe(before);

    // (b) No answer, and the approve did not land: the reject already there is not it -- absent, not landed.
    b.chainState.refuses = false;
    b.chainState.accepts = false;
    const ap2 = await prep(b.port, alice, { ref: TX, page: HARBOR_P1, vote: 'approve' });
    const r2 = await sign(b.port, alice, ap2.json);
    expect(r2.status).toBe(502);
    expect(r2.json).toMatchObject({ error: 'submit_rejected', onChain: 'absent' });
  });
});

// ── AGT-F42: an officer with an ed25519 key (the key type the validators settle; ecdsaSha256 is refused, G-42). The key is generated in
// memory by node:crypto, never written; every party is FICTIONAL. ──
describe('AGT-F42: ed25519 officer keys', () => {
  interface EdOfficer { priv: import('node:crypto').KeyObject; raw: Uint8Array; spki: Uint8Array; keyHash: string }
  const newEd = async (): Promise<EdOfficer> => {
    const { generateKeyPairSync } = await import('node:crypto');
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const spki = new Uint8Array(publicKey.export({ format: 'der', type: 'spki' }));
    const raw = new Uint8Array(Buffer.from((publicKey.export({ format: 'jwk' }) as { x: string }).x, 'base64url'));
    return { priv: privateKey, raw, spki, keyHash: createHash('sha256').update(raw).digest('hex') };
  };
  const edSign = async (o: EdOfficer, msg: Uint8Array) => { const { sign } = await import('node:crypto'); return new Uint8Array(sign(null, msg, o.priv)); };
  const edHeader = async (o: EdOfficer, method: string, path: string, form: 'raw' | 'spki' = 'raw', ts = Date.now(), signer: EdOfficer = o) =>
    `v1 key=${bytesToHex(form === 'raw' ? o.raw : o.spki)},ts=${ts},sig=${bytesToHex(await edSign(signer, officerAuthMessage(method, path, String(ts))))}`;
  const edPrepare = async (o: EdOfficer, body: Record<string, unknown>) => {
    const p = '/relay/officer-signature/prepare';
    return call(port, 'POST', p, { 'x-officer-auth': await edHeader(o, 'POST', p) }, body);
  };
  const sha = (b: Uint8Array) => new Uint8Array(createHash('sha256').update(b).digest());
  /** Accumulate's ed25519 rule, independently: ed25519.Verify(raw key, sha256(sigMdHash || txHash), sig) over the sigMdHash rebuilt from the object. */
  const accEdVerifies = (sigObj: any, delegators: string[] = []) => {
    const sigMd = buildSigMetaHash({
      publicKey: hexToBytes(sigObj.publicKey), signatureType: 'ed25519', signerUrl: String(sigObj.signer), signerVersion: Number(sigObj.signerVersion),
      timestamp: Number(sigObj.timestamp), vote: sigObj.vote === 'reject' || sigObj.vote === 1 ? 'reject' : 'approve', ...(delegators.length ? { delegators } : {}),
    });
    const key = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(sigObj.publicKey, 'hex').toString('base64url') }, format: 'jwk' });
    return nodeVerify(null, sha(concatBytes(sigMd, hexToBytes(String(sigObj.transactionHash)))), key, Buffer.from(String(sigObj.signature), 'hex'));
  };
  let eve: EdOfficer, edMallory: EdOfficer;
  beforeAll(async () => { [eve, edMallory] = await Promise.all([newEd(), newEd()]); });
  beforeEach(() => {
    chain.pages.get(HARBOR_P1.toLowerCase())!.keys.push({ publicKeyHash: eve.keyHash });
    chain.pages.get(TREASURY_P1.toLowerCase())!.keys.push({ publicKeyHash: eve.keyHash });
  });
  const path = `/relay/officer/pending/${TX}`;
  const preimageOf = (prep: any) => sha(concatBytes(hexToBytes(prep.sigMdHash), hexToBytes(prep.txHash)));

  it('authenticates an ed25519 officer by the raw key or its RFC 8410 SPKI; the page entry is sha256(raw key)', async () => {
    for (const form of ['raw', 'spki'] as const) {
      const r = await call(port, 'GET', path, { 'x-officer-auth': await edHeader(eve, 'GET', path, form) });
      expect(r.status, form).toBe(200);
    }
  });

  it('refuses an ed25519 header signed by another key, a key not on any human page, a stale one, or one over another path', async () => {
    const cases = [
      await edHeader(eve, 'GET', path, 'raw', Date.now(), edMallory),
      await edHeader(edMallory, 'GET', path),
      await edHeader(eve, 'GET', path, 'raw', Date.now() - 10 * 60_000),
      await edHeader(eve, 'GET', `/relay/officer/pending/${'ab'.repeat(32)}`),
    ];
    for (const h of cases) {
      const r = await call(port, 'GET', path, { 'x-officer-auth': h });
      expect(r).toEqual({ status: 401, json: { error: 'officer_auth_failed' } });
    }
  });

  it('prepare then signature: submits ONE ed25519 signature (raw public key) that verifies by the Accumulate rule, then reports landed', async () => {
    const prep = await edPrepare(eve, { ref: TX, page: HARBOR_P1, vote: 'approve' });
    expect(prep.status).toBe(200);
    const sig = await edSign(eve, preimageOf(prep.json));
    const r = await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: prep.json.prepareId, signature: bytesToHex(sig) });
    expect(r).toEqual({ status: 200, json: { txHash: TX, status: 'landed', page: HARBOR_P1, keyHash: eve.keyHash } });
    expect(chain.submitted).toHaveLength(1);
    const s = chain.submitted[0].signatures[0];
    expect(s).toMatchObject({ type: 'ed25519', signer: HARBOR_P1, signerVersion: 3, transactionHash: TX, publicKey: bytesToHex(eve.raw), signature: bytesToHex(sig) });
    expect(accEdVerifies(s)).toBe(true);
  });

  it('refuses, and submits nothing for: a signature over the unhashed preimage, a DER-shaped signature, a short one, another key', async () => {
    const prepFor = async () => (await edPrepare(eve, { ref: TX, page: HARBOR_P1, vote: 'approve' })).json;
    const p1 = await prepFor();
    const unhashed = await edSign(eve, concatBytes(hexToBytes(p1.sigMdHash), hexToBytes(p1.txHash)));
    expect((await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: p1.prepareId, signature: bytesToHex(unhashed) })).status).not.toBe(200);
    const p2 = await prepFor();
    expect((await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: p2.prepareId, signature: '3044' + 'ab'.repeat(68) })).status).not.toBe(200);
    const p3 = await prepFor();
    expect((await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: p3.prepareId, signature: 'ab'.repeat(63) })).status).not.toBe(200);
    const p4 = await prepFor();
    const other = await edSign(edMallory, preimageOf(p4));
    expect((await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: p4.prepareId, signature: bytesToHex(other) })).status).not.toBe(200);
    expect(chain.submitted).toHaveLength(0);
  });

  it('delegated: an ed25519 key on treasury/book/1 for issuance/book/1 is wrapped and verifies over the delegated sigMdHash only', async () => {
    const prep = await edPrepare(eve, { ref: TX, page: TREASURY_P1, delegators: [ISSUANCE_P1], vote: 'approve' });
    expect(prep.status).toBe(200);
    const sig = await edSign(eve, preimageOf(prep.json));
    const r = await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: prep.json.prepareId, signature: bytesToHex(sig) });
    expect(r.json).toEqual({ txHash: TX, status: 'landed', page: TREASURY_P1, keyHash: eve.keyHash });
    const outer = chain.submitted[0].signatures[0];
    expect(outer.type).toBe('delegated');
    expect(outer.signature.type).toBe('ed25519');
    expect(accEdVerifies(outer.signature, [ISSUANCE_P1])).toBe(true);
    expect(accEdVerifies(outer.signature)).toBe(false);
  });
});

/* ------------------------------------------------------------------ */
/* DAX-F188: an issued but unsigned proposal can be withdrawn          */
/* ------------------------------------------------------------------ */

describe('DAX-F188: withdrawing a governance proposal that no signature has landed on', () => {
  const GOV = { ...C, 'x-governance-key': GOV_KEY };
  const WITHDRAW = '/relay/governance/proposal/withdraw';
  const propose = async () => (await call(port, 'POST', '/relay/governance/proposal', GOV, { page: HARBOR_P1, operations: [{ type: 'remove-key', keyHash: 'bb'.repeat(32) }], proposer: 'ada (FICTIONAL)' })).json.proposalId as string;
  const withdraw = (body: unknown, h: Record<string, string> = GOV) => call(port, 'POST', WITHDRAW, h, body);
  const NOTE = 'FICTIONAL: the first officer was refused; proposal 10 carries the change';

  it('needs the governance scope and the governance key; validates the body; an unknown proposal is 404', async () => {
    const id = await propose();
    expect((await withdraw({ proposalId: id, by: 'ines (FICTIONAL)', note: NOTE }, C)).status).toBe(401);
    expect((await withdraw({ proposalId: id, by: 'ines (FICTIONAL)', note: NOTE }, { 'x-relay-client': 'harbor-console', 'x-api-key': 'wrong', 'x-governance-key': GOV_KEY })).status).toBe(401);
    expect((await withdraw({ proposalId: 'nope', by: 'ines', note: NOTE })).status).toBe(400);
    expect((await withdraw({ proposalId: id, note: NOTE })).status).toBe(400);
    expect((await withdraw({ proposalId: id, by: 'ines' })).status).toBe(400);
    expect((await withdraw({ proposalId: id, by: 'ines', note: 'short' })).status).toBe(400);
    const unknown = await withdraw({ proposalId: 'proposal:00000000-0000-4000-8000-000000000000', by: 'ines', note: NOTE });
    expect(unknown).toEqual({ status: 404, json: { error: 'proposal not found or expired' } });
    expect(intake.proposals().map((p) => p.status)).toEqual(['proposed']);
  });

  it('a proposed proposal becomes withdrawn; its open prepares are dropped; a later prepare is 409 proposal already withdrawn; nothing is submitted', async () => {
    const id = await propose();
    const open = await prepare(alice, { ref: id, page: HARBOR_P1, vote: 'approve' });
    expect(open.status).toBe(200);

    const w = await withdraw({ proposalId: id, by: 'ines (FICTIONAL)', note: NOTE });
    expect(w.status).toBe(200);
    expect(w.json).toMatchObject({ proposalId: id, status: 'withdrawn', withdrawnBy: 'ines (FICTIONAL)', note: NOTE, droppedPrepares: 1, already: false });
    expect(Number.isNaN(Date.parse(w.json.withdrawnAt))).toBe(false);
    expect(intake.proposals()[0]).toMatchObject({ status: 'withdrawn', withdrawnBy: 'ines (FICTIONAL)', withdrawNote: NOTE });

    // the prepare handed out before the withdrawal is gone: its signature finds nothing to submit
    const late = await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: open.json.prepareId, signature: await signPrepared(alice, open.json) });
    expect(late).toEqual({ status: 404, json: { error: 'prepare not found or expired' } });
    // a new prepare is refused by name
    expect(await prepare(bob, { ref: id, page: HARBOR_P1, vote: 'approve' })).toEqual({ status: 409, json: { error: 'proposal already withdrawn' } });
    expect(chain.submitted).toHaveLength(0);
    // the officer view shows it
    const path = `/relay/officer/pending/${id}`;
    expect((await call(port, 'GET', path, { 'x-officer-auth': await authHeader(alice, 'GET', path) })).json).toMatchObject({ status: 'withdrawn' });

    // a repeat answers the same withdrawal, marked already, and changes nothing
    const again = await withdraw({ proposalId: id, by: 'someone else', note: 'FICTIONAL second withdrawal attempt' });
    expect(again.status).toBe(200);
    expect(again.json).toMatchObject({ proposalId: id, status: 'withdrawn', withdrawnBy: 'ines (FICTIONAL)', note: NOTE, already: true, droppedPrepares: 0 });
  });

  it('a proposal whose signature landed, or was submitted, refuses the withdrawal by name and stays as it is', async () => {
    const landedId = await propose();
    const p1 = await prepare(alice, { ref: landedId, page: HARBOR_P1, vote: 'approve' });
    expect((await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: p1.json.prepareId, signature: await signPrepared(alice, p1.json) })).json.status).toBe('landed');
    expect(await withdraw({ proposalId: landedId, by: 'ines', note: NOTE })).toEqual({ status: 409, json: { error: 'proposal already landed', status: 'landed' } });

    chain.land = false;
    const subId = await propose();
    const p2 = await prepare(alice, { ref: subId, page: HARBOR_P1, vote: 'approve' });
    expect((await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: p2.json.prepareId, signature: await signPrepared(alice, p2.json) })).json.status).toBe('submitted');
    expect(await withdraw({ proposalId: subId, by: 'ines', note: NOTE })).toEqual({ status: 409, json: { error: 'proposal already submitted', status: 'submitted' } });
    expect(intake.proposals().map((p) => p.status).sort()).toEqual(['landed', 'submitted']);
  });

  it('writes an audit log line naming the proposal, who and why', async () => {
    const lines: any[] = [];
    const logger = pino({ level: 'info' }, { write: (s: string) => { lines.push(JSON.parse(s)); } });
    const it2 = createOfficerIntake({ humanPages: [HARBOR_P1], chain, readPage: chain.readPage, getPolicyRequest: (h) => store.getPolicyRequest(h), landedTimeoutMs: 150, pollIntervalMs: 10, logger });
    const c = await it2.propose(HARBOR_P1, [{ op: 'remove-key', keyHash: 'bb'.repeat(32) }], 'ada (FICTIONAL)');
    const id = (c.body as { proposalId: string }).proposalId;
    expect((await it2.withdraw(id, 'ines (FICTIONAL)', NOTE)).status).toBe(200);
    const audit = lines.find((l) => l.audit === 'governance_proposal_withdrawn');
    expect(audit).toMatchObject({ proposalId: id.replace(/^proposal:/, ''), page: HARBOR_P1, by: 'ines (FICTIONAL)', note: NOTE, droppedPrepares: 0 });
    expect((await it2.withdraw(id.replace(/^proposal:/, ''), 'x', NOTE)).status).toBe(200);   // the bare id is accepted too
  });

  it('the withdrawal is persisted: after a restart the proposal is still withdrawn and cannot be prepared', async () => {
    const path = join(mkdtempSync(join(tmpdir(), 'f188-')), 'state.json');
    const boot = async () => {
      const st = new FileStore(path);
      const it2 = createOfficerIntake({ humanPages: [HARBOR_P1], chain, readPage: chain.readPage, getPolicyRequest: (h) => store.getPolicyRequest(h), landedTimeoutMs: 150, pollIntervalMs: 10, logger: silent, state: st });
      await it2.restore();
      return it2;
    };
    const a = await boot();
    const id = ((await a.propose(HARBOR_P1, [{ op: 'remove-key', keyHash: 'bb'.repeat(32) }], 'ada (FICTIONAL)')).body as { proposalId: string }).proposalId;
    expect((await a.withdraw(id, 'ines (FICTIONAL)', NOTE)).status).toBe(200);
    const b = await boot();
    expect(b.proposals()).toHaveLength(1);
    expect(b.proposals()[0]).toMatchObject({ status: 'withdrawn', withdrawnBy: 'ines (FICTIONAL)', withdrawNote: NOTE });
    expect((await b.withdraw(id, 'x', NOTE)).body).toMatchObject({ already: true });
  });

  it('a proposal left submitting with an unreadable chain refuses the withdrawal by name (it may be on chain)', async () => {
    const path = join(mkdtempSync(join(tmpdir(), 'f188s-')), 'state.json');
    const st = new FileStore(path);
    const it1 = createOfficerIntake({ humanPages: [HARBOR_P1], chain, readPage: chain.readPage, getPolicyRequest: (h) => store.getPolicyRequest(h), landedTimeoutMs: 150, pollIntervalMs: 10, logger: silent, state: st });
    const id = ((await it1.propose(HARBOR_P1, [{ op: 'remove-key', keyHash: 'bb'.repeat(32) }], 'ada (FICTIONAL)')).body as { proposalId: string }).proposalId;
    const rec = (await st.listIntakeRecords('proposal'))[0]!;
    await st.saveIntakeRecord('proposal', String(rec.id), { ...rec, status: 'submitting', pendingTxHash: 'ab'.repeat(32), submittedVia: { page: HARBOR_P1, delegators: [] } });
    const unreadable: IntakeChain = { getPendingTx: async () => ({ found: false, unavailable: true }), getSignerInfo: chain.getSignerInfo.bind(chain), submit: chain.submit.bind(chain) };
    const it2 = createOfficerIntake({ humanPages: [HARBOR_P1], chain: unreadable, readPage: chain.readPage, getPolicyRequest: (h) => store.getPolicyRequest(h), landedTimeoutMs: 150, pollIntervalMs: 10, logger: silent, state: new FileStore(path) });
    await it2.restore();
    expect(await it2.withdraw(id, 'ines', NOTE)).toEqual({ status: 409, body: { error: 'proposal already submitting', status: 'submitting' } });
    expect(it2.proposals()[0]!.status).toBe('submitting');
  });
});

/* ------------------------------------------------------------------ */
/* EWA-F168: an officer approve after the intent's leg deadline        */
/* ------------------------------------------------------------------ */

describe('EWA-F168: officer intake never submits an APPROVE on a CERTEN intent whose declared leg deadline has passed (a person\'s vote is a vote)', () => {
  // the REAL body of 80e3bb92 (intent e2f5eb52, leg deadline 2026-11-29T02:37:40Z), executed live on a late accept; FICTIONAL lab parties
  const REAL = JSON.parse(readFileSync(join(import.meta.dirname, 'fixtures', 'ewa-f168-80e3bb92.tx.json'), 'utf8')) as { transaction: { body: any } };
  const withDeadline = (d: number) => {
    const body = JSON.parse(JSON.stringify(REAL.transaction.body));
    const legs = JSON.parse(Buffer.from(body.entry.data[1], 'hex').toString('utf8'));
    legs.legs[0].deadline_timestamp = d;
    body.entry.data[1] = Buffer.from(JSON.stringify(legs), 'utf8').toString('hex');
    return body;
  };
  it('prepare of an approve on the real expired intent is refused by name; a reject is still prepared and submitted (it can only end the transaction)', async () => {
    await putTx(REAL.transaction.body);
    const a = await prepare(alice, { ref: TX, page: HARBOR_P1, vote: 'approve' });
    expect(a.status).toBe(409);
    expect(a.json).toMatchObject({ error: 'leaf_expiry_passed' });
    const r = await prepare(bob, { ref: TX, page: HARBOR_P1, vote: 'reject' });
    expect(r.status).toBe(200);
    const s = await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: r.json.prepareId, signature: await signPrepared(bob, r.json) });
    expect(s.status).toBe(200);
    expect(chain.submitted).toHaveLength(1);
    expect(chain.submitted[0].signatures[0].vote).toBe('reject');
  });
  it('an approve prepared before the deadline is refused at intake once the deadline has passed: nothing submitted', async () => {
    const soon = Math.floor(Date.now() / 1000) + 2;
    await putTx(withDeadline(soon));
    const prep = await prepare(alice, { ref: TX, page: HARBOR_P1, vote: 'approve' });
    expect(prep.status).toBe(200);
    await new Promise((res) => setTimeout(res, 2600));
    const r = await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: prep.json.prepareId, signature: await signPrepared(alice, prep.json) });
    expect(r.status).toBe(409);
    expect(r.json).toMatchObject({ error: 'leaf_expiry_passed' });
    expect(chain.submitted).toHaveLength(0);
  }, 15_000);
  it('an approve on an intent whose leg deadline is still ahead goes through as before', async () => {
    await putTx(withDeadline(Math.floor(Date.now() / 1000) + 3600));
    const prep = await prepare(alice, { ref: TX, page: HARBOR_P1, vote: 'approve' });
    expect(prep.status).toBe(200);
    const r = await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: prep.json.prepareId, signature: await signPrepared(alice, prep.json) });
    expect(r.json).toMatchObject({ status: 'landed' });
    expect(chain.submitted).toHaveLength(1);
  });
});

/* ------------------------------------------------------------------ */
/* VR C01-A9: an officer approve on a late or undecodable kernel intent */
/* ------------------------------------------------------------------ */

describe('C01-A9: officer intake never submits an APPROVE on a late or undecodable kernel intent', () => {
  const nowS = () => Math.floor(Date.now() / 1000);
  const put = (tx: { body: any }) => putTx(tx.body);
  const intake = async (prep: { json: any }) => call(port, 'POST', '/relay/officer-signature', {}, { prepareId: prep.json.prepareId, signature: await signPrepared(alice, prep.json) });

  for (const [name, error, tx] of [
    ['late payment', 'leaf_expiry_passed', () => kernelTx([{ notAfter: nowS() - 1 }])],
    ['late CONTROL', 'leaf_expiry_passed', () => kernelTx([{ kind: 2, notAfter: nowS() - 1 }])],
    ['undecodable', 'kernel_intent_undecodable', () => writeOf([MAGIC])],
  ] as const) {
    it(`${name}: the approve is not prepared; a reject is prepared and submitted`, async () => {
      await put(tx());
      const a = await prepare(alice, { ref: TX, page: HARBOR_P1, vote: 'approve' });
      expect({ status: a.status, error: a.json.error }).toEqual({ status: 409, error });
      const r = await prepare(alice, { ref: TX, page: HARBOR_P1, vote: 'reject' });
      expect((await intake(r)).status).toBe(200);
      expect(chain.submitted.map((s: any) => s.signatures[0].vote)).toEqual(['reject']);
    });
  }
  // By the time the signature comes back, a kernel intent can only have grown late: the same transaction, a later clock. (Another body under the
  // hash is another transaction: the hash check refuses it, as the last test here and the T-10 block show.)
  for (const [name, legs] of [
    ['late payment', (end: number) => [{ notAfter: end }]],
    ['late CONTROL', (end: number) => [{ kind: 2, notAfter: end }]],
  ] as const) {
    it(`${name} by the time the signature comes back: nothing is submitted`, async () => {
      await put(kernelTx(legs(nowS() + 2)));
      const prep = await prepare(alice, { ref: TX, page: HARBOR_P1, vote: 'approve' });
      expect(prep.status).toBe(200);
      await new Promise((res) => setTimeout(res, 2600));
      const r = await intake(prep);
      expect({ status: r.status, error: r.json.error }).toEqual({ status: 409, error: 'leaf_expiry_passed' });
      expect(chain.submitted).toHaveLength(0);
    }, 15_000);
  }
  it('T-408: a change of control that would lock the account by the time the signature comes back: nothing is submitted', async () => {
    await put(kernelTx([{ kind: 2, notAfter: nowS() + 3600 }]));
    const prep = await prepare(alice, { ref: TX, page: HARBOR_P1, vote: 'approve' });
    expect(prep.status).toBe(200);
    const later = vi.spyOn(KernelControlCheck.prototype, 'refusal').mockReturnValue({ lastError: 'kernel_update_coming', reason: 'the account changed meanwhile', evidence: {} });
    try {
      const r = await intake(prep);
      expect({ status: r.status, error: r.json.error }).toEqual({ status: 409, error: 'kernel_update_coming' });
      expect(chain.submitted).toHaveLength(0);
    } finally { later.mockRestore(); }
    const again = await prepare(alice, { ref: TX, page: HARBOR_P1, vote: 'approve' });
    expect((await intake(again)).json).toMatchObject({ status: 'landed' });
  });
  it('undecodable by the time the signature comes back (another body under the hash): nothing is submitted', async () => {
    await put(kernelTx([{ notAfter: nowS() + 3600 }]));
    const prep = await prepare(alice, { ref: TX, page: HARBOR_P1, vote: 'approve' });
    expect(prep.status).toBe(200);
    chain.pending.set(TX, { principal: PRINCIPAL, body: writeOf([MAGIC]).body });
    const r = await intake(prep);
    // the body's own refusal is read first; the hash check after it would refuse the same body (transaction_hash_mismatch)
    expect({ status: r.status, error: r.json.error }).toEqual({ status: 409, error: 'kernel_intent_undecodable' });
    expect(chain.submitted).toHaveLength(0);
  });
  it('near miss: a kernel intent in its window goes through', async () => {
    await put(kernelTx([{ notAfter: nowS() + 3600 }]));
    const prep = await prepare(alice, { ref: TX, page: HARBOR_P1, vote: 'approve' });
    expect((await intake(prep)).json).toMatchObject({ status: 'landed' });
    expect(chain.submitted).toHaveLength(1);
  });
});

/* ------------------------------------------------------------------ */
/* VR C06-A8: an officer approve on a kernel payment whose order is not understood */
/* ------------------------------------------------------------------ */

describe('C06-A8: officer intake never submits an APPROVE on an order it does not understand', () => {
  const nowS = () => Math.floor(Date.now() / 1000);
  const hex = (s: string) => Buffer.from(s, 'latin1').toString('hex');
  const legs = () => [{ chainId: 11155111, notAfter: nowS() + 3600 }, { chainId: 84532, notAfter: nowS() + 7200 }];
  const put = (metadata: unknown, l = legs()) => putTx(kernelTx(l).body, { metadata });
  const intake = async (prep: { json: any }) => call(port, 'POST', '/relay/officer-signature', {}, { prepareId: prep.json.prepareId, signature: await signPrepared(alice, prep.json) });

  for (const [name, error, metadata, l] of [
    ['an unknown order text', 'kernel_order_not_understood', hex('certen-order/2;on-failure=stop'), undefined],
    ['an order with two legs on one chain', 'kernel_order_not_understood', hex('certen-order/1;on-failure=stop'), () => [{ chainId: 84532, notAfter: nowS() + 3600 }, { chainId: 84532, kernel: '0x' + '2b'.repeat(20), notAfter: nowS() + 7200 }]],
  ] as const) {
    it(`${name}: the approve is not prepared; a reject is prepared and submitted`, async () => {
      await put(metadata, l ? l() : legs());
      const a = await prepare(alice, { ref: TX, page: HARBOR_P1, vote: 'approve' });
      expect({ status: a.status, error: a.json.error }).toEqual({ status: 409, error });
      const r = await prepare(alice, { ref: TX, page: HARBOR_P1, vote: 'reject' });
      expect((await intake(r)).status).toBe(200);
      expect(chain.submitted.map((s: any) => s.signatures[0].vote)).toEqual(['reject']);
    });
  }
  // Metadata that is not hex is not what any node returns: the encoder reads it as other bytes, so no hash can be shown to cover it: neither
  // vote is prepared on it (VR C11 T-10).
  it('metadata that is not hex: the approve is not prepared, and nor is a reject (its hash is unverifiable)', async () => {
    await put('certen-order/1;on-failure=stop');
    const a = await prepare(alice, { ref: TX, page: HARBOR_P1, vote: 'approve' });
    expect({ status: a.status, error: a.json.error }).toEqual({ status: 409, error: 'header_metadata_unreadable' });
    const r = await prepare(alice, { ref: TX, page: HARBOR_P1, vote: 'reject' });
    expect({ status: r.status, error: r.json.error, at: r.json.at }).toEqual({ status: 409, error: 'transaction_body_not_canonical', at: '/header/metadata' });
    expect(chain.submitted).toHaveLength(0);
  });
  it('an order it understands goes through', async () => {
    await put(hex('certen-order/1;on-failure=continue'));
    const prep = await prepare(alice, { ref: TX, page: HARBOR_P1, vote: 'approve' });
    expect((await intake(prep)).json).toMatchObject({ status: 'landed' });
    expect(chain.submitted).toHaveLength(1);
  });
});

/* ------------------------------------------------------------------ */
/* VR C11 T-10: officer intake never hands out or submits a signature on a body that is not the transaction */
/* ------------------------------------------------------------------ */

describe('T-10: officer intake checks the body hash before the officer signs and before it submits', () => {
  const nowS = () => Math.floor(Date.now() / 1000);
  const at = (body: { type: string; [k: string]: unknown }) => ({ header: { principal: PRINCIPAL }, body });
  const otherBodies = () => [
    {
      name: 'kernel payment',
      signed: at(kernelTx([{ notAfter: nowS() + 3600, payload: payPayload('0x' + 'ee'.repeat(20), 10n ** 18n) }]).body),
      shown: at(kernelTx([{ notAfter: nowS() + 3600, payload: payPayload('0x' + '77'.repeat(20), 1n) }]).body),
    },
    {
      name: 'ordinary token send',
      signed: at({ type: 'sendTokens', to: [{ url: 'acc://fic-payee-b.acme/tokens', amount: '1000000' }] }),
      shown: at({ type: 'sendTokens', to: [{ url: 'acc://fic-payee-a.acme/tokens', amount: '1' }] }),
    },
  ];
  /** The node holds `body` under `hash`, and the console has a request for `hash`. */
  const put = async (hash: string, body: { type: string; [k: string]: unknown }) => {
    chain.pending.set(hash, { principal: PRINCIPAL, body });
    await store.savePolicyRequest(withDisplay({ requestId: `r-${hash.slice(0, 8)}`, txHash: hash, account: PRINCIPAL, actionSummary: 'FICTIONAL payment', expiresAt: '2026-09-20T00:00:00Z', bodyType: body.type }, {}, { header: { principal: PRINCIPAL }, body }));
  };
  const intakeOf = async (prep: { json: any }) => call(port, 'POST', '/relay/officer-signature', {}, { prepareId: prep.json.prepareId, signature: await signPrepared(alice, prep.json) });

  for (const c of otherBodies()) {
    it(`${c.name}: a node showing another body gets neither an approve nor a reject prepared`, async () => {
      const h = hashOf(c.signed);
      await put(h, c.shown.body);
      for (const vote of ['approve', 'reject']) {
        const r = await prepare(alice, { ref: h, page: HARBOR_P1, vote });
        expect({ vote, status: r.status, error: r.json.error }).toEqual({ vote, status: 409, error: 'transaction_hash_mismatch' });
      }
      expect(chain.submitted).toHaveLength(0);
    });
    it(`${c.name}: a node that shows another body after the prepare gets nothing submitted`, async () => {
      const h = hashOf(c.signed);
      await put(h, c.signed.body);
      const prep = await prepare(alice, { ref: h, page: HARBOR_P1, vote: 'approve' });
      expect(prep.status).toBe(200);
      chain.pending.set(h, { principal: PRINCIPAL, body: c.shown.body });
      const r = await intakeOf(prep);
      expect({ status: r.status, error: r.json.error }).toEqual({ status: 409, error: 'transaction_hash_mismatch' });
      expect(chain.submitted).toHaveLength(0);
    });
    it(`${c.name}: a node that shows another body after a REJECT prepare gets nothing submitted`, async () => {
      const h = hashOf(c.signed);
      await put(h, c.signed.body);
      const prep = await prepare(alice, { ref: h, page: HARBOR_P1, vote: 'reject' });
      expect(prep.status).toBe(200);
      chain.pending.set(h, { principal: PRINCIPAL, body: c.shown.body });
      const r = await intakeOf(prep);
      expect({ status: r.status, error: r.json.error }).toEqual({ status: 409, error: 'transaction_hash_mismatch' });
      expect(chain.submitted).toHaveLength(0);
    });
    it(`near miss: ${c.name}: an honest node is served as before`, async () => {
      const h = hashOf(c.shown);
      await put(h, c.shown.body);
      const prep = await prepare(alice, { ref: h, page: HARBOR_P1, vote: 'approve' });
      expect(prep.status).toBe(200);
      expect((await intakeOf(prep)).json).toMatchObject({ status: 'landed' });
      expect(chain.submitted).toHaveLength(1);
    });
  }
});

describe('T-10: with no stored request, what the officer is shown is the one read that is checked and signed', () => {
  const sent = { type: 'sendTokens', to: [{ url: 'acc://fic-payee-b.acme/tokens', amount: '1000000' }] };
  const shown = { type: 'sendTokens', to: [{ url: 'acc://fic-payee-a.acme/tokens', amount: '1' }] };
  const H = hashOf({ header: { principal: PRINCIPAL }, body: sent });
  let srv: http.Server | undefined;
  afterEach(() => { srv?.close(); srv = undefined; });

  /** An intake-only signer (no stored request; it decodes what it reads) whose node shows `shown` on the reads numbered in `shownOn` (from 1). */
  async function boot(shownOn: number[]) {
    chain.pending.set(H, { principal: PRINCIPAL, body: sent });
    let n = 0;
    const getPendingTx = async (hash: string, principal: string) => {
      const real = await chain.getPendingTx(hash, principal);
      return shownOn.includes(++n) && real.found ? { ...real, body: shown, rawTransaction: { header: { principal: PRINCIPAL }, body: shown } } : real;
    };
    const c: IntakeChain = Object.assign(Object.create(Object.getPrototypeOf(chain)), chain, { getPendingTx });
    // the decoders the intake-only signer runs (src/intake-only.ts)
    const registry = new DecoderRegistry([sendTokensDecoder]);
    const decode = (body: { type: string; [k: string]: unknown }, principal: string) => registry.decode(body as TxBody, { principal });
    const it = createOfficerIntake({
      humanPages: [HARBOR_P1], chain: c, readPage: chain.readPage, getPolicyRequest: async () => undefined, decode,
      landedTimeoutMs: 150, pollIntervalMs: 10, logger: silent,
    });
    srv = createServer({ officerIntake: it.handle, orchestrator: {} as any, store, keyring: {} as any, accumulate: {} as any, pause: memoryPauseStore(), logger: silent });
    return listen(srv);
  }
  const PREP = '/relay/officer-signature/prepare';
  const prep = async (p: number, vote: string) => call(p, 'POST', PREP, { 'x-officer-auth': await authHeader(alice, 'POST', PREP) }, { ref: H, page: HARBOR_P1, vote, principal: PRINCIPAL });

  it('the first read returns body A, later reads body B (the transaction): no prepare, nothing submitted', async () => {
    const p = await boot([1]);
    const r = await prep(p, 'approve');
    expect({ status: r.status, error: r.json.error }).toEqual({ status: 409, error: 'transaction_hash_mismatch' });
    expect(chain.submitted).toHaveLength(0);
  });
  it('the view refuses body A by name; a prepare on a later read shows body B', async () => {
    const p = await boot([1]);
    const path = `/relay/officer/pending/${H}?principal=${encodeURIComponent(PRINCIPAL)}`;
    const view = await call(p, 'GET', path, { 'x-officer-auth': await authHeader(alice, 'GET', path) });
    expect({ status: view.status, error: view.json.error }).toEqual({ status: 409, error: 'transaction_hash_mismatch' });
    const r = await prep(p, 'approve');
    expect(r.status).toBe(200);
    expect(JSON.stringify(r.json.display)).toContain('fic-payee-b');
    expect(JSON.stringify(r.json.display)).not.toContain('fic-payee-a');
  });
  it('the read after the checked one shows another body: the officer is shown the checked read, which is what lands', async () => {
    const p = await boot([2]);
    const r = await prep(p, 'approve');
    expect(r.status).toBe(200);
    expect(JSON.stringify(r.json.display)).toContain('fic-payee-b');
    expect(JSON.stringify(r.json.display)).not.toContain('fic-payee-a');
  });
  it('what the officer is shown is read from the checked transaction, not a separate body member', async () => {
    const p = await boot([]);
    chain.bodyMember.set(H, shown);
    const r = await prep(p, 'approve');
    expect(r.status).toBe(200);
    expect(JSON.stringify(r.json.display)).toContain('fic-payee-b');
    expect(JSON.stringify(r.json.display)).not.toContain('fic-payee-a');
  });
  it('near miss: an honest node: the officer is shown the transaction, signs it, and it lands', async () => {
    const p = await boot([]);
    const r = await prep(p, 'approve');
    expect(r.status).toBe(200);
    expect(JSON.stringify(r.json.display)).toContain('1000000');
    const s2 = await call(p, 'POST', '/relay/officer-signature', {}, { prepareId: r.json.prepareId, signature: await signPrepared(alice, r.json) });
    expect(s2.json).toMatchObject({ status: 'landed' });
    expect(chain.submitted).toHaveLength(1);
  });
});

describe('VR C11 WP2: the officer view holds the transaction of a data write, and no kernel intent is approved whose transaction could not be sent', () => {
  let srv: http.Server | undefined;
  afterEach(() => { srv?.close(); srv = undefined; });
  const open = { notAfter: Math.floor(Date.now() / 1000) + 3600 };
  const body = kernelTx([open]).body;
  const PREP = '/relay/officer-signature/prepare';
  const huge = { memo: String.fromCharCode(1).repeat(11_000) };
  const put = (b: { type: string; [k: string]: unknown }, header: Record<string, unknown> = {}) => {
    const tx = { header: { principal: PRINCIPAL, ...header }, body: b };
    chain.pending.set(hashOf(tx), { principal: PRINCIPAL, body: b, header });
    return { tx, hash: hashOf(tx) };
  };
  /** what a signer without a policy engine runs: it decodes what it reads */
  async function boot(stored: PolicyRequest | undefined, kernelControl?: KernelControlCheck) {
    const registry = new DecoderRegistry([sendTokensDecoder]);
    const it = createOfficerIntake({
      ...(kernelControl ? { kernelControl } : {}),
      humanPages: [HARBOR_P1], chain, readPage: chain.readPage, getPolicyRequest: async () => stored, decode: (b, principal) => registry.decode(b as TxBody, { principal }),
      landedTimeoutMs: 150, pollIntervalMs: 10, logger: silent,
    });
    srv = createServer({ officerIntake: it.handle, orchestrator: {} as any, store, keyring: {} as any, accumulate: {} as any, pause: memoryPauseStore(), logger: silent });
    const p = await listen(srv);
    return {
      view: async (hash: string) => { const path = `/relay/officer/pending/${hash}?principal=${encodeURIComponent(PRINCIPAL)}`; return call(p, 'GET', path, { 'x-officer-auth': await authHeader(alice, 'GET', path) }); },
      prep: async (hash: string, vote: string) => call(p, 'POST', PREP, { 'x-officer-auth': await authHeader(alice, 'POST', PREP) }, { ref: hash, page: HARBOR_P1, vote, principal: PRINCIPAL }),
    };
  }
  const row = (hash: string, more: Partial<PolicyRequest> = {}): PolicyRequest => withDisplay({ requestId: 'r', txHash: hash, account: PRINCIPAL, actionSummary: 's', expiresAt: '2026-09-20T00:00:00Z', bodyType: 'writeData', ...more });

  it('read from the node: whole, and it hashes to the ref', async () => {
    const { tx, hash } = put(body, { memo: 'CERTEN_KERNEL_V1' });
    const v = await (await boot(undefined)).view(hash);
    expect([v.status, v.json.transaction]).toEqual([200, tx]);
    expect(hashOf(v.json.transaction)).toBe(hash);
  });
  it('from the stored request: whole', async () => {
    const { tx, hash } = put(body);
    expect((await (await boot(row(hash, { transaction: tx }))).view(hash)).json.transaction).toEqual(tx);
  });
  it('one that is too large is named, and a kernel approve is refused by name, with or without a stored request; a reject is prepared', async () => {
    const { hash } = put(body, huge);
    for (const stored of [undefined, row(hash)]) {
      const o = await boot(stored);
      if (!stored) expect((await o.view(hash)).json).toMatchObject({ transactionNotSent: { reason: 'transaction_too_large' } });
      const r = await o.prep(hash, 'approve');
      expect({ status: r.status, error: r.json.error, notSent: r.json.notSent }).toEqual({ status: 409, error: 'kernel_transaction_not_sent', notSent: 'transaction_too_large' });
      expect((await o.prep(hash, 'reject')).status).toBe(200);
      srv!.close();
    }
  });
  it('D1: a stored request that does not show the kernel intent is not approved, payment or change of control; a reject is prepared', async () => {
    for (const b of [body, kernelTx([{ ...open, kind: 2 }]).body]) {
      const { tx, hash } = put(b);
      const o = await boot(row(hash, { transaction: tx }));
      const r = await o.prep(hash, 'approve');
      expect([r.status, r.json.error]).toEqual([409, 'kernel_display_incomplete']);
      expect((await o.prep(hash, 'reject')).status).toBe(200);
      srv!.close();
    }
  });
  it('T-408: a change of control that would lock the account at the next update is not prepared for an approval, by name; a reject is', async () => {
    const [old, pays, controls, kernel] = ['d4', 'a1', 'c1', '1a'].map((n) => '0x' + n.repeat(20)) as [string, string, string, string];
    const row5 = (address: string, role: string) => ({ address, codeHash: '0x' + '01'.repeat(32), name: role, role, anchor: '0x' + 'e1'.repeat(20), partition: 'BVN1' });
    const list = readKernelReleaseList({ kernelCreationHash: '0x' + 'aa'.repeat(32), chains: { 11155111: { verifiers: [row5(pays, 'payments'), row5(controls, 'control'), { address: old, codeHash: '0x' + '02'.repeat(32), name: 'A4', partition: 'BVN1' }] } } });
    const w = (x: number | string): string => (typeof x === 'number' ? x.toString(16) : x.slice(2)).padStart(64, '0');
    const back = kernelTx([{ ...open, kernel, kind: 2, payload: w(0x40) + '01'.repeat(32) + w(2) + [pays, controls].map((a) => w(2) + w(a) + w(0)).join('') }]).body;
    let has: string[] | null = [old, pays, controls];
    let epoch = '0x' + '00'.repeat(32);
    const rpc = async (method: string, params: unknown) => { if (has === null) throw new Error('no answer'); if (method === 'eth_call' && (params as [{ data: string }])[0].data === '0x' + Buffer.from(keccak256(Buffer.from('epoch()'))).toString('hex').slice(0, 8)) return epoch; return method === 'eth_chainId' ? '0xaa36a7' : '0x' + [0, 1, 2, 3].map((i) => w(has![i] ?? 0)).join('') + '00'.repeat(128); };
    const { hash } = put(back);
    for (const [rpcs, world, want] of [
      [new Map([[11155111n, rpc]]), has, [409, 'kernel_update_coming']], [undefined, has, [409, 'kernel_update_coming_unknown']], [new Map([[11155111n, rpc]]), null, [503, 'kernel_verifiers_unreadable']],
      [new Map([[11155111n, rpc]]), [pays, controls, pays.replace('a1', 'a2'), old], [409, 'kernel_update_coming']],
    ] as const) {
      has = world as string[] | null;
      const o = await boot(undefined, new KernelControlCheck({ list, ...(rpcs ? { rpcs } : {}) }));
      const r = await o.prep(hash, 'approve');
      expect([r.status, r.json.error]).toEqual(want);
      expect((await o.prep(hash, 'reject')).status).toBe(200);
      srv!.close();
    }
    has = [old, pays, controls]; epoch = '0x' + '11'.repeat(32);
    const ahead = await boot(undefined, new KernelControlCheck({ list, rpcs: new Map([[11155111n, rpc]]) }));
    expect((await ahead.prep(hash, 'approve')).json.reason).toMatch(/if it has run, this one can never be approved, and a new one has to be made$/);
    expect([(await ahead.prep(hash, 'approve')).json.error, (await ahead.prep(hash, 'reject')).status]).toEqual(['kernel_epoch_differs', 200]);
    srv!.close();
    const o = await boot(undefined);
    expect((await o.prep(hash, 'approve')).json.error).toBe('kernel_release_list_missing');
    srv!.close();
    expect((await (await boot(undefined, kernelControlOfToday())).prep(hash, 'approve')).status).toBe(200);
  });
  it('near miss: a kernel intent that fits, and another data write of that size, are prepared', async () => {
    const o = await boot(undefined);
    const { tx, hash } = put(body);
    const r = await o.prep(hash, 'approve');
    expect(r.status).toBe(200);
    expect(r.json.display.slice(-kernelDisplay(tx)!.length)).toEqual(kernelDisplay(tx));
    expect((await o.prep(put({ type: 'writeData', entry: { type: 'doubleHash', data: ['7b7d'] } }, huge).hash, 'approve')).status).toBe(200);
  });
});

/* VR C11 WP2 follow-up: a kernel payment shown in another shape that has the payment's own hash */
describe('officer intake never signs an entry that could be another one with the same hash', () => {
  const sha = (x: Uint8Array) => createHash('sha256').update(x).digest();
  const real = () => kernelTx([{ notAfter: Math.floor(Date.now() / 1000) + 3600 }]).body as unknown as { type: string; entry: { type: string; data: string[] } };
  const shapes: Array<[string, string, (leaves: Buffer) => { type: string; data: string[] }]> = [
    ['one item of 64 bytes', 'item_64_bytes', (leaves) => ({ type: 'doubleHash', data: [leaves.toString('hex')] })],
    ['one 32-byte item of an accumulate entry', 'item_32_bytes', (leaves) => ({ type: 'accumulate', data: [sha(leaves).toString('hex')] })],
  ];
  for (const [name, rule, shape] of shapes) {
    it(`${name}: neither vote is prepared, and a node that shows it after the prepare gets nothing submitted`, async () => {
      const body = real();
      const twin = { ...body, entry: shape(Buffer.concat(body.entry.data.map((x) => sha(Buffer.from(x, 'hex'))))) };
      const h = await putTx(twin);
      expect(h).toBe(hashOf({ header: { principal: PRINCIPAL }, body }));
      for (const vote of ['approve', 'reject']) {
        const r = await prepare(alice, { ref: h, page: HARBOR_P1, vote });
        expect({ vote, status: r.status, error: r.json.error, rule: r.json.rule }).toEqual({ vote, status: 409, error: 'transaction_body_not_canonical', rule });
      }
      await putTx(body);
      const prep = await prepare(alice, { ref: h, page: HARBOR_P1, vote: 'approve' });
      expect(prep.status).toBe(200);
      chain.pending.set(h, { principal: PRINCIPAL, body: twin });
      const r = await call(port, 'POST', '/relay/officer-signature', {}, { prepareId: prep.json.prepareId, signature: await signPrepared(alice, prep.json) });
      expect({ status: r.status, error: r.json.error }).toEqual({ status: 409, error: 'transaction_body_not_canonical' });
      expect(chain.submitted).toHaveLength(0);
    });
  }
});

/* ------------------------------------------------------------------ */
/* VR C11: a device signature on a kernel payment is taken only after the policy engine was asked again */
/* ------------------------------------------------------------------ */

describe('VR C11: a kernel payment is judged again when its device signature comes in', () => {
  const nowS = () => Math.floor(Date.now() / 1000);
  let asked: PolicyRequest[];
  let port2: number, server2: http.Server;
  let reply: () => Decision;
  const waiting = (deviceSignature?: unknown): Decision => ({ decision: 'pending', reason: 'awaiting_personal_signature', evidence: { reasonCode: 'awaiting_personal_signature', ...(deviceSignature ? { deviceSignature } : {}) } });
  const accepted = () => waiting({ accepted: true });

  beforeEach(async () => {
    asked = []; reply = accepted;
    const policy = new MockPolicyClient((r) => { asked.push(r); return reply(); });
    const orch = new Orchestrator({ pauses: NO_PAUSES, accumulate: {} as never, keyring: noKeyKeyring('FICTIONAL: no key here'), policy, store, resolver: {} as never, logger: silent, humanOnlyPages: [TREASURY_P1] });
    const judged = createOfficerIntake({
      humanPages: [HARBOR_P1, TREASURY_P1], chain, readPage: chain.readPage, getPolicyRequest: (h) => store.getPolicyRequest(h), landedTimeoutMs: 150, pollIntervalMs: 10, logger: silent,
      decode: () => ({ summary: { action: 'FICTIONAL', raw: {} } }), judgeKernel: (h, authority, raw) => orch.judgeKernelAgain(h, authority, raw),
    });
    server2 = createServer({ officerIntake: judged.handle, orchestrator: {} as any, store, keyring: {} as any, accumulate: {} as any, pause: memoryPauseStore(), logger: silent });
    port2 = await listen(server2);
  });
  afterEach(() => { server2.close(); });
  const path = '/relay/officer-signature/prepare';
  const prep = async (o: Officer, vote = 'approve', page = HARBOR_P1) => call(port2, 'POST', path, { 'x-officer-auth': await authHeader(o, 'POST', path) }, { ref: TX, page, vote, principal: PRINCIPAL });
  const send = async (o: Officer, p: { json: any }) => call(port2, 'POST', '/relay/officer-signature', {}, { prepareId: p.json.prepareId, signature: await signPrepared(o, p.json) });
  const put = () => putTx(kernelTx([{ notAfter: nowS() + 3600 }]).body);

  it('a refusal of the rules at that moment: nothing is submitted, by name, and every approval prepared for it is dropped', async () => {
    await put();
    const [a, b, no] = [await prep(alice), await prep(bob), await prep(bob, 'reject')];
    reply = () => ({ decision: 'deny', reason: 'Rule hit (FICTIONAL): the payee is on the list.' });
    const r = await send(alice, a);
    expect({ status: r.status, error: r.json.error, reason: r.json.reason }).toEqual({ status: 409, error: 'policy_refuses', reason: 'Rule hit (FICTIONAL): the payee is on the list.' });
    reply = accepted;
    expect((await send(bob, b)).status).toBe(404);
    expect(chain.submitted).toHaveLength(0);
    expect((await send(bob, no)).status).toBe(200); // a reject stays
  });
  for (const [name, answer, status, error] of [
    ['a rule waits for its answer', () => waiting({ accepted: false, code: 'rule_waits', reason: 'the provider does not answer' }), 503, 'rule_waits'],
    ['the hand-off was withdrawn', () => waiting({ accepted: false, code: 'handoff_withdrawn', reason: 'refused before' }), 409, 'handoff_withdrawn'],
    ['the engine does not say that a device may sign', () => waiting(), 503, 'policy_not_decided'],
    ['the engine cannot be reached', () => { throw new Error('down'); }, 503, 'policy_unreachable'],
  ] as const) {
    it(`${name}: nothing is submitted, ${error}`, async () => {
      await put();
      const p = await prep(alice);
      reply = answer as () => Decision;
      const r = await send(alice, p);
      expect({ status: r.status, error: r.json.error }).toEqual({ status, error });
      expect(chain.submitted).toHaveLength(0);
    });
  }
  it('near miss: the rules let it through, and they were asked at the signature with a question of its own', async () => {
    await put();
    const p = await prep(alice);
    expect(asked).toHaveLength(0);
    expect((await send(alice, p)).json).toMatchObject({ status: 'landed' });
    const stored = (await store.getPolicyRequest(TX))!;
    expect(asked).toHaveLength(1);
    expect(asked[0]).toMatchObject({ txHash: TX, account: PRINCIPAL });
    expect(asked[0]!.requestId).not.toBe(stored.requestId);
    expect(Date.parse(asked[0]!.expiresAt)).toBeGreaterThan(Date.now());
  });
  it('an engine that approves lets it through', async () => {
    await put();
    reply = () => ({ decision: 'approve', reason: 'ok' });
    expect((await send(alice, await prep(alice))).status).toBe(200);
  });
  it('a kernel payment nobody asked the engine about yet is not signed', async () => {
    await put();
    store.getPolicyRequest = async () => undefined;
    const p = await prep(alice);
    expect(p.status).toBe(200);
    expect((await send(alice, p)).json.error).toBe('kernel_payment_not_judged');
    expect(chain.submitted).toHaveLength(0);
  });
  it('a reject is never held back', async () => {
    await put();
    reply = () => { throw new Error('down'); };
    expect((await send(alice, await prep(alice, 'reject'))).status).toBe(200);
    expect(asked).toHaveLength(0);
  });
  it('an ordinary transaction is not asked about again', async () => {
    reply = () => ({ decision: 'deny', reason: 'no' });
    expect((await send(alice, await prep(alice))).status).toBe(200);
    expect(asked).toHaveLength(0);
  });
  it('a human-only seat is asked in the name of its own page', async () => {
    await put();
    const pr = (await store.getPolicyRequest(TX))!;
    await store.savePolicyRequest({ ...pr, signerUrl: HARBOR_P1 });
    await store.savePolicyRequest({ ...pr, signerUrl: TREASURY_P1 }, humanRecordId(TX, TREASURY_P1));
    expect((await send(tess, await prep(tess, 'approve', TREASURY_P1))).status).toBe(200);
    expect(asked.map((r) => r.signerUrl)).toEqual([TREASURY_P1]);
  });
});
