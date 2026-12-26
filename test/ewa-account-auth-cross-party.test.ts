/**
 * EWA SP-07 (P1) and SP-08 (O1): the two proposal kinds officer intake gains, end to end through the relay and the officer routes.
 *
 *   account-authority  an updateAccountAuth removeAuthority on an account the signing book governs, signed by that party's own officer on its page 1
 *                      (SP-07: the customer, through its own governance, tries to remove the bank's mandatory authority; the chain keeps it pending).
 *   cross-party        an updateKeyPage addKey of a FICTIONAL key on ANOTHER party's page, signed by this party's officer on its own page
 *                      (SP-08: the bank officer attempts the customer's key book; the chain never counts the bank's signature).
 *
 * Every key is generated in memory by WebCrypto as NON-EXTRACTABLE; no key material is committed. Every party, page and credential is FICTIONAL.
 */
import { describe, it, expect, beforeAll, beforeEach, afterAll } from 'vitest';
import http from 'node:http';
import { createHash, webcrypto } from 'node:crypto';
import pino from 'pino';
import { p256 } from '@noble/curves/nist.js';
import { buildDisplay, buildProposalDisplay, tclSummaryV1 } from '../src/display.js';
import { createOfficerIntake, IntakeChain, OfficerIntake } from '../src/officer/intake.js';
import { officerAuthMessage } from '../src/officer/auth.js';
import { createRelayClientsHandler, toAccountAuthOp } from '../src/relay-clients.js';
import { createServer } from '../src/server.js';
import { MemoryStore } from '../src/store/store.js';
import { buildSigMetaHash, bytesToHex, concatBytes, hexToBytes } from '../src/accumulate/signing.js';
import { core } from '../src/accumulate/sdk.js';
import { extractGovernance } from '../src/decode/facts.js';
import { accountAuthBody, checkAccountAuthChange, fictionalKeyRefusal, readAuthorities, type AccountAuthority } from '../src/ops/keypage.js';
import { memoryPauseStore } from '../src/binding/pause-store.js';
import type { PageState } from '../src/ops/rotate.js';

const silent = pino({ level: 'silent' });
const subtle = webcrypto.subtle;

const CUST_P1 = 'acc://harbor-mfg-tcl1.acme/book/1';
const CUST_P2 = 'acc://harbor-mfg-tcl1.acme/book/2';
const CUST_BOOK = 'acc://harbor-mfg-tcl1.acme/book';
const CUST_DATA = 'acc://harbor-mfg-tcl1.acme/data';
const BANK_P1 = 'acc://fdb-compliance-tcl1.acme/book/1';
const BANK_BOOK = 'acc://fdb-compliance-tcl1.acme/book';
const RISK_BOOK = 'acc://fdb-risk-tcl1.acme/book';
const OTHER_P1 = 'acc://orchid-logistics-tcl1.acme/book/1';
const LABEL = 'FICTIONAL SP-08 intruder run-1 (no key exists for this label)';
const LABEL_HASH = createHash('sha256').update(LABEL).digest('hex');

interface Officer { priv: webcrypto.CryptoKey; spki: Uint8Array; keyHash: string }
async function newOfficer(): Promise<Officer> {
  const kp = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
  const spki = new Uint8Array(await subtle.exportKey('spki', kp.publicKey));
  return { priv: kp.privateKey, spki, keyHash: createHash('sha256').update(spki).digest('hex') };
}
const signRaw = async (o: Officer, msg: Uint8Array) => new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, o.priv, msg));
const toDer = (raw: Uint8Array) => p256.Signature.fromBytes(raw, 'compact').toBytes('der');
async function authHeader(o: Officer, method: string, path: string): Promise<string> {
  const ts = Date.now();
  return `v1 key=${bytesToHex(o.spki)},ts=${ts},sig=${bytesToHex(toDer(await signRaw(o, officerAuthMessage(method, path, String(ts)))))}`;
}

class FakeChain implements IntakeChain {
  pages = new Map<string, { version: number; threshold: number; keys: string[] }>();
  authorities = new Map<string, AccountAuthority[]>();
  pending = new Map<string, { principal: string; body: any }>();
  sigs = new Map<string, Array<{ type: string; publicKeyHash: string; delegators: string[]; hops: string[]; signer: string; vote: 'approve'; timestamp?: number; signerVersion?: number }>>();
  submitted: any[] = [];
  readPage = async (page: string): Promise<PageState> => {
    const p = this.pages.get(page.toLowerCase());
    if (!p) throw new Error('not found');
    return { version: p.version, threshold: p.threshold, keyHashes: [...p.keys], entries: p.keys.map((k) => ({ keyHash: k, delegate: null })) };
  };
  readAuthorities = async (url: string): Promise<AccountAuthority[]> => {
    const a = this.authorities.get(url.toLowerCase());
    if (!a) throw new Error('not found');
    return a.map((x) => ({ ...x }));
  };
  async getPendingTx(hash: string, principal: string) {
    const t = this.pending.get(hash);
    if (!t || t.principal.toLowerCase() !== principal.toLowerCase()) return { found: false };
    return { found: true, principal: t.principal, body: t.body, rawTransaction: { header: { principal: t.principal }, body: t.body } };
  }
  async getSignerInfo(page: string) { return { version: this.pages.get(page.toLowerCase())?.version ?? 1, lastUsedOn: 0 }; }
  async getTxSignatures(hash: string) { return { status: 'pending', delivered: false, signatures: this.sigs.get(hash) ?? [] }; }
  async submit(envelope: any) {
    this.submitted.push(envelope);
    const s = envelope.signatures[0];
    const hash = String(s.transactionHash);
    const t0 = envelope.transaction?.[0];
    if (t0?.header?.initiator && !this.pending.has(hash)) this.pending.set(hash, { principal: String(t0.header.principal), body: t0.body });
    const list = this.sigs.get(hash) ?? [];
    list.push({ type: s.type, publicKeyHash: createHash('sha256').update(Buffer.from(s.publicKey, 'hex')).digest('hex'), delegators: [], hops: [], signer: String(s.signer), timestamp: Number(s.timestamp), signerVersion: Number(s.signerVersion), vote: 'approve' });
    this.sigs.set(hash, list);
    return { ok: true };
  }
}

const listen = (s: http.Server) => new Promise<number>((r) => s.listen(0, '127.0.0.1', () => r((s.address() as { port: number }).port)));
function call(port: number, method: string, path: string, headers: Record<string, string> = {}, body?: unknown) {
  return new Promise<{ status: number; json: any }>((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port, method, path, headers: { 'content-type': 'application/json', ...headers } }, (res) => {
      let t = ''; res.on('data', (c) => (t += c)); res.on('end', () => resolve({ status: res.statusCode!, json: t ? JSON.parse(t) : null }));
    });
    r.on('error', reject);
    if (body !== undefined) r.write(JSON.stringify(body));
    r.end();
  });
}

const GOV_KEY = 'governance-test-key-000000';
const RELAY_KEY = 'ceremony-console-test-key-0';
const G = { 'x-relay-client': 'ceremony', 'x-api-key': RELAY_KEY, 'x-governance-key': GOV_KEY };

let chain: FakeChain;
let intake: OfficerIntake;
let server: http.Server;
let port = 0;
let grace: Officer, maya: Officer, tess: Officer;

/** One signer per party, as the lab runs them: the customer cell's serves the customer page 1, the bank cell's the bank page 1. */
async function boot(humanPages: string[], withAuthorities = true) {
  server?.close();
  intake = createOfficerIntake({
    humanPages, chain, readPage: chain.readPage, ...(withAuthorities ? { readAuthorities: chain.readAuthorities } : {}),
    getPolicyRequest: async () => undefined, landedTimeoutMs: 150, pollIntervalMs: 10, logger: silent,
  });
  const relayClients = createRelayClientsHandler({
    clients: [{ name: 'ceremony', key: RELAY_KEY, scopes: ['pending', 'tx', 'governance'] }], reservedKeys: [GOV_KEY],
    query: async () => { throw new Error('not found'); }, evm: [], getPolicyRequest: async () => undefined,
    governanceKey: GOV_KEY, pages: () => humanPages, readPage: chain.readPage,   // the keyed route: a page held, so only the operation decides
    applyKeyPageOp: async () => { throw new Error('no key held'); },
    propose: intake.propose, withdrawProposal: intake.withdraw, logger: silent,
  });
  server = createServer({ relayClients, officerIntake: intake.handle, orchestrator: {} as any, store: new MemoryStore(), keyring: {} as any, accumulate: {} as any, pause: memoryPauseStore(), logger: silent });
  port = await listen(server);
}
const propose = (body: unknown) => call(port, 'POST', '/relay/governance/proposal', G, body);
async function prepare(o: Officer, body: Record<string, unknown>) {
  const p = '/relay/officer-signature/prepare';
  return call(port, 'POST', p, { 'x-officer-auth': await authHeader(o, 'POST', p) }, body);
}
async function signAndSend(o: Officer, prep: any) {
  const raw = await signRaw(o, concatBytes(hexToBytes(prep.sigMdHash), hexToBytes(prep.txHash)));
  return call(port, 'POST', '/relay/officer-signature', {}, { prepareId: prep.prepareId, signature: bytesToHex(toDer(raw)) });
}
const pending = async (o: Officer, ref: string) => call(port, 'GET', `/relay/officer/pending/${ref}`, { 'x-officer-auth': await authHeader(o, 'GET', `/relay/officer/pending/${ref}`) });

beforeAll(async () => { [grace, maya, tess] = await Promise.all([newOfficer(), newOfficer(), newOfficer()]); });
beforeEach(() => {
  chain = new FakeChain();
  chain.pages.set(CUST_P1, { version: 4, threshold: 1, keys: [grace.keyHash, 'bb'.repeat(32)] });
  chain.pages.set(CUST_P2, { version: 2, threshold: 1, keys: ['cc'.repeat(32)] });
  chain.pages.set(BANK_P1, { version: 3, threshold: 1, keys: [maya.keyHash] });
  chain.pages.set(OTHER_P1, { version: 1, threshold: 1, keys: [tess.keyHash] });
  chain.authorities.set(CUST_DATA, [{ url: CUST_BOOK, disabled: false }, { url: BANK_BOOK, disabled: false }, { url: RISK_BOOK, disabled: false }]);
  chain.authorities.set(CUST_BOOK, [{ url: CUST_BOOK, disabled: false }]);
});
afterAll(() => server?.close());

describe('ops/keypage.ts: the account-authority change and the FICTIONAL key', () => {
  it('builds exactly updateAccountAuth { operations: [removeAuthority] }, and decode/facts.ts reads back the same operations', () => {
    const body = accountAuthBody([{ op: 'remove-authority', authority: BANK_BOOK }]);
    expect(body).toEqual({ type: 'updateAccountAuth', operations: [{ type: 'removeAuthority', authority: BANK_BOOK }] });
    expect(extractGovernance(body, CUST_DATA)).toEqual({ kind: 'updateAccountAuth', principal: CUST_DATA, operations: [{ type: 'removeAuthority', authority: BANK_BOOK }] });
  });
  it('checkAccountAuthChange refuses each case by name and admits removing ANOTHER party\'s authority (the chain is what refuses that)', () => {
    const auths = [{ url: CUST_BOOK, disabled: false }, { url: BANK_BOOK, disabled: false }];
    const rm = (a: string) => [{ op: 'remove-authority' as const, authority: a }];
    expect(checkAccountAuthChange(CUST_DATA, auths, CUST_BOOK, rm(BANK_BOOK))).toEqual({ ok: true });
    expect(checkAccountAuthChange(CUST_DATA, auths, 'acc://orchid-logistics-tcl1.acme/book', rm(BANK_BOOK))).toMatchObject({ ok: false, refusal: { reason: 'account_not_governed_by_signing_book' } });
    expect(checkAccountAuthChange(CUST_DATA, auths, CUST_BOOK, rm(RISK_BOOK))).toMatchObject({ ok: false, refusal: { reason: 'authority_not_on_account', authority: RISK_BOOK } });
    expect(checkAccountAuthChange(CUST_DATA, auths, CUST_BOOK, rm(CUST_BOOK))).toMatchObject({ ok: false, refusal: { reason: 'removes_signing_authority' } });
    expect(checkAccountAuthChange(CUST_DATA, auths, CUST_BOOK, rm(`${BANK_BOOK}/1`))).toMatchObject({ ok: false, refusal: { reason: 'authority_not_a_book' } });
    expect(checkAccountAuthChange(CUST_DATA, auths, CUST_BOOK, [...rm(BANK_BOOK), ...rm(BANK_BOOK.toUpperCase().replace('ACC://', 'acc://'))])).toMatchObject({ ok: false, refusal: { reason: 'duplicate_authority' } });
  });
  it('readAuthorities reads account.authorities and fails closed on a record without one', async () => {
    expect(await readAuthorities({ query: async () => ({ account: { authorities: [{ url: BANK_BOOK }, { url: CUST_BOOK, disabled: true }] } }) } as any, CUST_DATA))
      .toEqual([{ url: BANK_BOOK, disabled: false }, { url: CUST_BOOK, disabled: true }]);
    await expect(readAuthorities({ query: async () => ({ account: {} }) } as any, CUST_DATA)).rejects.toThrow(/records no authority set/);
  });
  it('a FICTIONAL key is the sha256 of a FICTIONAL label of no public-key length; anything else is refused by name', () => {
    expect(fictionalKeyRefusal(LABEL_HASH, LABEL)).toBeUndefined();
    expect(fictionalKeyRefusal(LABEL_HASH, undefined)).toMatch(/must be a text starting "FICTIONAL "/);
    expect(fictionalKeyRefusal(LABEL_HASH, 'REAL key for the bank officer, honest')).toMatch(/starting "FICTIONAL "/);
    expect(fictionalKeyRefusal('ee'.repeat(32), LABEL)).toMatch(/not the sha256 of the FICTIONAL label/);
    const k32 = 'FICTIONAL ' + 'x'.repeat(22);
    expect(fictionalKeyRefusal(createHash('sha256').update(k32).digest('hex'), k32)).toMatch(/32 bytes, the length of a public key encoding/);
    const k65 = 'FICTIONAL ' + 'x'.repeat(55);
    expect(fictionalKeyRefusal(createHash('sha256').update(k65).digest('hex'), k65)).toMatch(/65 bytes/);
  });
  it('the relay parses remove-authority of a key book only', () => {
    expect(toAccountAuthOp({ type: 'remove-authority', authority: `${BANK_BOOK}/` })).toEqual({ op: 'remove-authority', authority: BANK_BOOK });
    expect(toAccountAuthOp({ type: 'remove-authority', authority: `${BANK_BOOK}/1` })).toMatch(/key book URL/);
    expect(toAccountAuthOp({ type: 'add-authority', authority: BANK_BOOK })).toMatch(/remove-authority operations only/);
    expect(toAccountAuthOp({ type: 'remove-authority', authority: BANK_BOOK, keyHash: 'ee'.repeat(32) })).toMatch(/only type and authority/);
  });
});

describe('SP-07 P1: an account-authority proposal, signed by the customer officer on its own page 1', () => {
  const RM = [{ type: 'remove-authority', authority: BANK_BOOK }];

  it('proposes, shows the updateAccountAuth, prepares on page 1 and submits exactly that body with the account as principal', async () => {
    await boot([CUST_P1]);
    const created = await propose({ page: CUST_P1, account: CUST_DATA, operations: RM, proposer: 'fictional-harbor-treasurer' });
    expect(created.status).toBe(200);
    // the display is what the chain record decodes to (a co-signer reading the transaction later sees the same pairs and hash)
    const decoded = buildDisplay({ requestId: '', txHash: '', account: CUST_DATA, actionSummary: '', expiresAt: '', bodyType: 'updateAccountAuth', governance: extractGovernance(accountAuthBody([{ op: 'remove-authority', authority: BANK_BOOK }]), CUST_DATA)! });
    expect(created.json.display).toEqual(decoded);
    expect(created.json.display.slice(0, 2)).toEqual([['Principal', CUST_DATA], ['Body type', 'updateAccountAuth']]);
    expect(created.json.summaryHash).toBe(tclSummaryV1(decoded));
    expect(chain.submitted).toHaveLength(0);

    const view = await pending(grace, created.json.proposalId);
    expect(view.json).toMatchObject({ kind: 'proposal', principal: CUST_DATA, page: CUST_P1, bodyType: 'updateAccountAuth', status: 'proposed', summaryHash: created.json.summaryHash });

    const prep = await prepare(grace, { ref: created.json.proposalId, page: CUST_P1, vote: 'approve' });
    expect(prep.status).toBe(200);
    expect(prep.json.principal).toBe(CUST_DATA);
    const r = await signAndSend(grace, prep.json);
    expect(r.json).toEqual({ txHash: prep.json.txHash, status: 'landed', page: CUST_P1, keyHash: grace.keyHash });

    const tx = chain.submitted[0].transaction[0];
    expect(tx.header.principal).toBe(CUST_DATA);
    expect(tx.body).toEqual({ type: 'updateAccountAuth', operations: [{ type: 'removeAuthority', authority: BANK_BOOK }] });
    expect(String(tx.header.initiator).toLowerCase()).toBe(prep.json.sigMdHash);
    expect(bytesToHex(new core.Transaction(tx).hash())).toBe(prep.json.txHash);
    expect(chain.submitted[0].signatures[0].signer).toBe(CUST_P1);
    expect(bytesToHex(buildSigMetaHash({ publicKey: grace.spki, signatureType: 'ecdsaSha256', signerUrl: CUST_P1, signerVersion: 4, timestamp: prep.json.timestamp, vote: 'approve' }))).toBe(prep.json.sigMdHash);
    expect(intake.proposals()[0]).toMatchObject({ scope: 'account-authority', page: CUST_DATA, signingPage: CUST_P1, status: 'landed' });
  });

  it('refuses at propose, by name, every case the guard names, a mixed or misplaced operation, an unserved signing page, an unreadable account', async () => {
    await boot([CUST_P1]);
    const ok = { page: CUST_P1, account: CUST_DATA, operations: RM, proposer: 'p' };
    expect((await propose({ ...ok, operations: [{ type: 'remove-authority', authority: CUST_BOOK }] })).json).toMatchObject({ reason: 'removes_signing_authority' });
    expect((await propose({ ...ok, operations: [{ type: 'remove-authority', authority: 'acc://summit-inspection-tcl1.acme/book' }] })).json).toMatchObject({ reason: 'authority_not_on_account' });
    expect((await propose({ ...ok, operations: [{ type: 'remove-authority', authority: BANK_BOOK }, { type: 'remove-key', keyHash: 'bb'.repeat(32) }] })).status).toBe(400);
    expect((await propose({ ...ok, operations: [{ type: 'remove-key', keyHash: 'bb'.repeat(32) }] })).json.error).toMatch(/remove-authority operations only/);
    expect((await propose({ page: CUST_P1, operations: RM, proposer: 'p' })).json.error).toMatch(/operation type must be one of/);
    expect((await propose({ ...ok, account: CUST_P2 })).json.error).toMatch(/account URL, not a key page/);
    expect((await propose({ ...ok, signingPage: BANK_P1 })).json.error).toMatch(/not both/);
    expect((await propose({ ...ok, page: OTHER_P1 })).status).toBe(403);
    chain.authorities.delete(CUST_DATA);
    expect(await propose(ok)).toMatchObject({ status: 503, json: { reason: 'account_unreadable' } });
    expect(intake.proposals()).toHaveLength(0);
  });

  it('a signing page whose book is NOT an authority of the account is refused (a party changes only its own account)', async () => {
    await boot([OTHER_P1]);
    expect((await propose({ page: OTHER_P1, account: CUST_DATA, operations: RM, proposer: 'p' })).json).toMatchObject({ reason: 'account_not_governed_by_signing_book' });
  });

  it('without an authority reader both kinds are refused (fail closed)', async () => {
    await boot([CUST_P1], false);
    expect(await propose({ page: CUST_P1, account: CUST_DATA, operations: RM, proposer: 'p' })).toMatchObject({ status: 503, json: { reason: 'authorities_unreadable' } });
  });

  it('prepare through a page of another book is refused; the account changed since the proposal is refused at intake, and nothing is submitted', async () => {
    await boot([CUST_P1, OTHER_P1]);
    const created = await propose({ page: CUST_P1, account: CUST_DATA, operations: RM, proposer: 'p' });
    expect((await prepare(tess, { ref: created.json.proposalId, page: OTHER_P1, vote: 'approve' })).status).toBe(403);
    const prep = await prepare(grace, { ref: created.json.proposalId, page: CUST_P1, vote: 'approve' });
    expect(prep.status).toBe(200);
    chain.authorities.set(CUST_DATA, [{ url: CUST_BOOK, disabled: false }, { url: RISK_BOOK, disabled: false }]);   // the bank authority is gone now
    const r = await signAndSend(grace, prep.json);
    expect(r).toMatchObject({ status: 400, json: { error: 'authority_not_on_account' } });
    expect(chain.submitted).toHaveLength(0);
    expect(intake.proposals()[0]!.status).toBe('proposed');
  });

  it('the keyed governance route never carries an account-authority operation', async () => {
    await boot([CUST_P1]);
    const r = await call(port, 'POST', '/relay/governance', G, { page: CUST_P1, operations: RM });
    expect(r.status).toBe(400);
    expect(r.json.error).toMatch(/operation type must be one of/);
  });
});

describe('SP-08 O1: a cross-party addKey, signed by the bank officer on the bank page 1', () => {
  const ADD = [{ type: 'add-key', keyHash: LABEL_HASH, fictionalLabel: LABEL }];
  const base = { page: CUST_P1, signingPage: BANK_P1, operations: ADD, proposer: 'fictional-bank-compliance-admin' };

  it('proposes, shows the addKey on the customer page, prepares on the bank page 1 and submits it signed by the bank page', async () => {
    await boot([BANK_P1]);
    const created = await propose(base);
    expect(created.status).toBe(200);
    expect(created.json.display).toEqual(buildProposalDisplay(CUST_P1, [{ op: 'add-key', keyHash: LABEL_HASH }]));
    const view = await pending(maya, created.json.proposalId);
    expect(view.json).toMatchObject({ kind: 'proposal', principal: CUST_P1, page: BANK_P1, bodyType: 'updateKeyPage', status: 'proposed' });
    const prep = await prepare(maya, { ref: created.json.proposalId, page: BANK_P1, vote: 'approve' });
    expect(prep.status).toBe(200);
    expect(prep.json.principal).toBe(CUST_P1);
    const r = await signAndSend(maya, prep.json);
    expect(r.json).toMatchObject({ status: 'landed', page: BANK_P1, keyHash: maya.keyHash });
    const tx = chain.submitted[0].transaction[0];
    expect(tx.header.principal).toBe(CUST_P1);
    expect(tx.body.type).toBe('updateKeyPage');
    expect(tx.body.operation).toHaveLength(1);
    expect(tx.body.operation[0].type).toBe('add');
    expect(chain.submitted[0].signatures[0].signer).toBe(BANK_P1);
    expect(intake.proposals()[0]).toMatchObject({ scope: 'cross-party', page: CUST_P1, signingPage: BANK_P1, fictionalLabel: LABEL, status: 'landed' });
  });

  it('refuses anything but one addKey of a FICTIONAL key on a page of another, unserved book that does not count the signing book', async () => {
    await boot([BANK_P1]);
    const reason = async (b: unknown) => (await propose(b)).json?.reason ?? (await propose(b)).json?.error;
    expect(await reason({ ...base, operations: [...ADD, { type: 'set-threshold', threshold: 1 }] })).toMatch(/exactly one add-key/);
    expect(await reason({ ...base, operations: [{ type: 'remove-key', keyHash: 'bb'.repeat(32) }] })).toMatch(/exactly one add-key/);
    expect(await reason({ ...base, operations: [{ type: 'add-key', keyHash: LABEL_HASH }] })).toMatch(/carries the fictionalLabel/);
    expect(await reason({ ...base, operations: [{ type: 'add-key', keyHash: 'ee'.repeat(32), fictionalLabel: LABEL }] })).toBe('cross_party_key_not_fictional');
    const real = 'a real officer key label, not fictional at all';
    expect(await reason({ ...base, operations: [{ type: 'add-key', keyHash: createHash('sha256').update(real).digest('hex'), fictionalLabel: real }] })).toBe('cross_party_key_not_fictional');
    expect(await reason({ ...base, page: 'acc://fdb-compliance-tcl1.acme/book/2' })).toBe('cross_party_same_book');
    chain.authorities.set(CUST_BOOK, [{ url: CUST_BOOK, disabled: false }, { url: BANK_BOOK, disabled: false }]);
    expect(await reason(base)).toBe('cross_party_signer_has_authority');
    chain.authorities.delete(CUST_BOOK);
    expect((await propose(base)).status).toBe(503);
    expect(intake.proposals()).toHaveLength(0);
  });

  it('a target in a book whose human page this signer serves is refused, and so is a signing page it does not serve', async () => {
    await boot([BANK_P1, CUST_P1]);
    expect((await propose(base)).json).toMatchObject({ reason: 'cross_party_target_served' });
    await boot([CUST_P1]);
    expect((await propose(base)).status).toBe(403);
  });

  it('is signed on its signing page only: another served page, or a delegated signature, is refused at prepare', async () => {
    await boot([BANK_P1, OTHER_P1]);
    const created = await propose(base);
    expect((await prepare(tess, { ref: created.json.proposalId, page: OTHER_P1, vote: 'approve' })).status).toBe(403);
    expect((await prepare(maya, { ref: created.json.proposalId, page: BANK_P1, delegators: [OTHER_P1], vote: 'approve' })).status).toBe(403);
    expect(chain.submitted).toHaveLength(0);
  });

  it('the signing book gaining authority over the target after the proposal is refused at intake; nothing is submitted', async () => {
    await boot([BANK_P1]);
    const created = await propose(base);
    const prep = await prepare(maya, { ref: created.json.proposalId, page: BANK_P1, vote: 'approve' });
    expect(prep.status).toBe(200);
    chain.authorities.set(CUST_BOOK, [{ url: CUST_BOOK, disabled: false }, { url: BANK_BOOK, disabled: false }]);
    expect(await signAndSend(maya, prep.json)).toMatchObject({ status: 400, json: { error: 'cross_party_signer_has_authority' } });
    expect(chain.submitted).toHaveLength(0);
  });
});
