/**
 * Phase 6.3 (configVersion) and 6.4 (decision-service relay on the admin API). FICTIONAL lab.
 *
 * Every credential below is a throwaway test string, not a secret; every party is FICTIONAL.
 */
import { describe, it, expect, beforeAll, afterAll, afterEach } from 'vitest';
import { createHash } from 'node:crypto';
import { EventEmitter } from 'node:events';
import http from 'node:http';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import pino from 'pino';
import { loadConfig, computeConfigVersion, pricedCallsOf } from '../src/config.js';
import { createRelayClientsHandler, EVIDENCE_LIST_MAX_BYTES, RelayClientsDeps, SEAT_EVIDENCE_FILE_MAX_BYTES } from '../src/relay-clients.js';
import { makeEvidenceFiles } from '../src/relay.js';
import { KERNEL_EXECUTED_TOPIC, LEAF_CONSUMED_TOPIC } from '../src/binding/evm-execution.js';
import { createServer } from '../src/server.js';
import type { KeyPageOp, KeyPageResult } from '../src/ops/keypage.js';
import { KeyPageGuardError } from '../src/ops/keypage-guard.js';
import type { PolicyRequest } from '../src/types.js';
import { memoryPauseStore } from '../src/binding/pause-store.js';

const silent = pino({ level: 'silent' });
const dir = mkdtempSync(join(tmpdir(), 'p6-config-'));

const baseYaml = (extra = '') => `
wallet:
  org_id: "fictional-bank-tcl1"
  accumulate_endpoints: ["http://127.0.0.1:1/v3"]
  signer_url: "acc://fictional-bank-tcl1.acme/book/2"
signer:
  provider: "local"
  local:
    seed_hex: "env:P6_TEST_SEED"
policy:
  url: "http://127.0.0.1:9099/decision"
  auth: "hmac"
  hmac_secret: "env:P6_TEST_HMAC"
admin:
  api_key: "env:P6_TEST_ADMIN"
  relay_clients:
    - { name: "compliance-decision", key: "env:P6_TEST_RELAY_COMPLIANCE", scopes: [proof, tx, pending] }
decoders:
  evm_abi:
    - { chain_id: 84532, address: "0x2d9e724dE974A81E97ee553B3482cAFA6d5Fe46b", name: FDBUSD, abi_file: "abi/FDBUSD.json", asset: { symbol: FDBUSD, decimals: 2 } }
  labels: { "0xe66e6f40f1d7a1c06abace493f38c03800ac565a": "Delta Equipment (FICTIONAL)" }
${extra}`;

function write(name: string, text: string) {
  const p = join(dir, name);
  writeFileSync(p, text);
  return p;
}

const ENV = { P6_TEST_SEED: '11'.repeat(32), P6_TEST_HMAC: 'hmac-test-value-aaaaaaaa', P6_TEST_ADMIN: 'admin-test-value-aaaaaaa', P6_TEST_RELAY_COMPLIANCE: 'relay-client-test-value-a' };
const saved: Record<string, string | undefined> = {};

beforeAll(() => {
  for (const [k, v] of Object.entries(ENV)) { saved[k] = process.env[k]; process.env[k] = v; }
  mkdirSync(join(dir, 'abi'), { recursive: true });
  write('abi/FDBUSD.json', JSON.stringify([{ type: 'function', name: 'transferWithReference', inputs: [{ name: 'to', type: 'address' }, { name: 'amount', type: 'uint256' }, { name: 'paymentRef', type: 'bytes32' }] }]));
});
afterAll(() => { for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; } });

describe('the nodes of a decision service, with the hub relay off (VR C11)', () => {
  const relay = (rpc: string) => baseYaml(`relay:\n  enabled: false\n  evm: [{ chain_id: 84532, rpc_url: "${rpc}" }]\n`);
  it('an env: address is resolved, not sent out as its name', () => {
    process.env.P6_TEST_RPC = 'http://127.0.0.1:9/key';
    try { expect(loadConfig(write('rpc.yaml', relay('env:P6_TEST_RPC'))).relay.evm[0]!.rpc_url).toBe('http://127.0.0.1:9/key'); } finally { delete process.env.P6_TEST_RPC; }
  });
  it('one that is not set refuses the boot', () => {
    expect(() => loadConfig(write('rpc2.yaml', relay('env:P6_TEST_RPC_UNSET')))).toThrow(/relay.evm chain_id 84532: rpc_url/);
  });
});

describe('configVersion (6.3)', () => {
  it('is sha256: + 64 hex, stable across loads, and inlines the ABI file', () => {
    const a = loadConfig(write('a.yaml', baseYaml()));
    const b = loadConfig(write('b.yaml', baseYaml()));
    expect(a.configVersion).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(a.configVersion).toBe(b.configVersion);
    expect(a.decoders.evm_abi[0].abi).toHaveLength(1);
  });

  it('changes when a non-secret field changes', () => {
    const a = loadConfig(write('c.yaml', baseYaml()));
    const b = loadConfig(write('d.yaml', baseYaml().replace('http://127.0.0.1:9099/decision', 'http://127.0.0.1:9100/decision')));
    expect(b.configVersion).not.toBe(a.configVersion);
    const c = loadConfig(write('e.yaml', baseYaml().replace('decimals: 2', 'decimals: 6')));
    expect(c.configVersion).not.toBe(a.configVersion);
  });

  it('does not change when only a secret changes (env value, env ref name, or literal secret)', () => {
    const a = loadConfig(write('f.yaml', baseYaml()));
    process.env.P6_TEST_HMAC = 'a-different-hmac-value-bbbb';
    try {
      expect(loadConfig(write('g.yaml', baseYaml())).configVersion).toBe(a.configVersion);
    } finally { process.env.P6_TEST_HMAC = ENV.P6_TEST_HMAC; }
    process.env.P6_TEST_HMAC_2 = 'another-hmac-value-cccccc';
    try {
      expect(loadConfig(write('h.yaml', baseYaml().replace('env:P6_TEST_HMAC', 'env:P6_TEST_HMAC_2'))).configVersion).toBe(a.configVersion);
    } finally { delete process.env.P6_TEST_HMAC_2; }
    expect(loadConfig(write('i.yaml', baseYaml().replace('"env:P6_TEST_HMAC"', '"literal-hmac-value-dddddd"'))).configVersion).toBe(a.configVersion);
  });

  it('never hashes a secret value', () => {
    expect(computeConfigVersion({ policy: { hmac_secret: 'x' } })).toBe(computeConfigVersion({ policy: {} }));
    expect(computeConfigVersion({ relay: { evm: [{ chain_id: 1, rpc_url: 'https://k.example/abc' }] } }))
      .toBe(computeConfigVersion({ relay: { evm: [{ chain_id: 1 }] } }));
  });

  it('refuses a relay client key that is short, missing, or reuses the admin key', () => {
    process.env.P6_TEST_RELAY_COMPLIANCE = 'short';
    try { expect(() => loadConfig(write('j.yaml', baseYaml()))).toThrow(/at least 16/); }
    finally { process.env.P6_TEST_RELAY_COMPLIANCE = ENV.P6_TEST_RELAY_COMPLIANCE; }
    process.env.P6_TEST_RELAY_COMPLIANCE = ENV.P6_TEST_ADMIN;
    try { expect(() => loadConfig(write('k.yaml', baseYaml()))).toThrow(/its own secret/); }
    finally { process.env.P6_TEST_RELAY_COMPLIANCE = ENV.P6_TEST_RELAY_COMPLIANCE; }
    expect(() => loadConfig(write('l.yaml', baseYaml().replace('env:P6_TEST_RELAY_COMPLIANCE', 'env:P6_TEST_UNSET_X')))).toThrow(/resolved to nothing/);
    expect(() => loadConfig(write('m.yaml', baseYaml().replace('scopes: [proof, tx, pending]', 'scopes: [everything]')))).toThrow();
  });
});

/* ------------------------------------------------------------------ */
/* 6.4 relay clients                                                   */
/* ------------------------------------------------------------------ */

const TX_RECORD = JSON.parse(readFileSync(new URL('./fixtures/relay-v3-tx-record.json', import.meta.url), 'utf8'));
const HASH = 'c0ffee00'.repeat(8);
const TX_PRINCIPAL = 'acc://fictional-supplier-payments.acme/data';
const UUIDV = '0b9f7f6e-3c1a-4c2b-9a8e-1d2c3b4a5f60';
const OURS = 'acc://fictional-bank-tcl1.acme/book/2';
const COMPLIANCE_KEY = 'compliance-client-test-key';
const TREASURY_KEY = 'treasury-client-test-key-0';
const GOV_KEY = 'governance-test-key-000000';
const GW_KEY = 'gateway-test-key-00000000';

function listen(s: http.Server): Promise<number> {
  return new Promise((r) => s.listen(0, '127.0.0.1', () => r((s.address() as { port: number }).port)));
}
function call(port: number, method: string, path: string, headers: Record<string, string> = {}, body?: string) {
  return new Promise<{ status: number; json: any }>((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port, method, path, headers }, (res) => {
      let t = ''; res.on('data', (c) => (t += c)); res.on('end', () => resolve({ status: res.statusCode!, json: t ? JSON.parse(t) : null }));
    });
    r.on('error', reject);
    if (body !== undefined) r.write(body);
    r.end();
  });
}

const EXEC_ACCOUNT = '0x' + 'de'.repeat(20);
const EXEC_OP = '0x' + '66'.repeat(32);
const EXEC_TX = '0x' + '1d'.repeat(32);
const upstreamCalls: string[] = [];
const gw = http.createServer((req, res) => {
  upstreamCalls.push(`gw ${req.url}`);
  if (req.headers['x-api-key'] !== GW_KEY) { res.writeHead(401); return res.end('{}'); }
  if (gwSays) { res.writeHead(gwSays.status, { 'content-type': 'application/json' }); return res.end(gwSays.body); }
  gwHeaders = req.headers;
  res.writeHead(200, { 'content-type': 'application/json' });
  res.end(JSON.stringify({ path: req.url }));
});
/** VR C11: what the gateway answers instead, and the headers it was sent last. */
let gwSays: { status: number; body: string } | undefined;
let gwHeaders: http.IncomingHttpHeaders = {};
let rpcError: Record<string, unknown> | undefined;
/** VR C11, G2: what the node answers by method, or `method tag`; null is a JSON-RPC error. */
let rpcSays: Record<string, unknown> | undefined;
const rpc = http.createServer((req, res) => {
  let t = ''; req.on('data', (c) => (t += c)); req.on('end', () => {
    upstreamCalls.push(`rpc ${t}`);
    res.writeHead(200, { 'content-type': 'application/json' });
    if (rpcError) return res.end(JSON.stringify({ jsonrpc: '2.0', id: 1, error: rpcError }));
    if (rpcSays) {
      const q = JSON.parse(t) as { method: string; params: unknown[] };
      const said = rpcSays[`${q.method} ${String(q.params[1])}`] ?? rpcSays[q.method] ?? null;
      return res.end(JSON.stringify({ jsonrpc: '2.0', id: 1, ...(said === null ? { error: { code: -32000, message: 'header not found' } } : { result: said }) }));
    }
    // AGT scene-verify-9: the execution route's three methods; every other method (eth_call) keeps the fixed answer
    const m = (() => { try { return JSON.parse(t).method; } catch { return ''; } })();
    const result = m === 'eth_blockNumber' ? '0x5dc'
      : m === 'eth_getLogs' ? [{ address: EXEC_ACCOUNT, topics: [LEAF_CONSUMED_TOPIC], data: EXEC_OP, transactionHash: EXEC_TX, blockNumber: '0x4b0' }]
      : m === 'eth_getTransactionReceipt' ? { status: '0x1' }
      : '0x' + '0'.repeat(63) + '1';
    res.end(JSON.stringify({ jsonrpc: '2.0', id: 1, result }));
  });
});


const govCalls: Array<{ op: KeyPageOp; page: string }> = [];
let pageReadFails = false;
/** Replaces the applyKeyPageOp fake for one test (G-65: a per-operation refusal from inside it). */
let applyOverride: ((op: KeyPageOp) => Promise<KeyPageResult>) | undefined;
let port = 0;
let server: http.Server;
const PENDING: PolicyRequest = { requestId: 'r1', txHash: HASH, account: 'acc://fictional-customer-tcl1.acme/intents', actionSummary: 'FICTIONAL', expiresAt: '2026-09-14T00:00:00Z', bodyType: 'writeData' };

beforeAll(async () => {
  const gwPort = await listen(gw);
  const rpcPort = await listen(rpc);
  const deps: RelayClientsDeps = {
    clients: [
      { name: 'compliance-decision', key: COMPLIANCE_KEY, scopes: ['proof', 'tx', 'pending'] },
      { name: 'treasury-decision', key: TREASURY_KEY, scopes: ['governance'] },
    ],
    reservedKeys: ['admin-test-key-0000000', GOV_KEY],
    query: async (scope) => {
      upstreamCalls.push(`acc ${scope}`);
      if (scope.startsWith(`acc://${HASH}@`)) return TX_RECORD;
      if (scope.startsWith(`acc://${ACC_HASH}@`)) return ACCEPTANCE_RECORD;
      throw new Error('not found');
    },
    gateway: { url: `http://127.0.0.1:${gwPort}`, apiKey: GW_KEY },
    evm: [{ chainId: 84532, rpcUrl: `http://127.0.0.1:${rpcPort}` }],
    getPolicyRequest: async (h) => (h === HASH ? PENDING : undefined),
    governanceKey: GOV_KEY,
    pages: () => [OURS],
    // G-65: the page as the chain reads it (one key, threshold one). Mutable so a test can change it.
    readPage: async () => {
      if (pageReadFails) throw new Error('FICTIONAL node unreachable');
      return { version: 1, threshold: 1, keyHashes: ['aa'.repeat(32)], entries: [{ keyHash: 'aa'.repeat(32), delegate: null }] };
    },
    applyKeyPageOp: async (op, page): Promise<KeyPageResult> => {
      govCalls.push({ op, page });
      if (applyOverride) return applyOverride(op);
      const st = { version: 1, threshold: 1, keyHashes: [], entries: [] } as unknown as KeyPageResult['before'];
      return { ok: true, op: op.op, submitted: [`acc://${'cc'.repeat(32)}@fictional-bank-tcl1.acme/book/2`], before: st, after: st };
    },
    logger: silent,
  };
  server = createServer({
    relayClients: createRelayClientsHandler(deps), adminApiKey: 'admin-test-key-0000000',
    orchestrator: {} as any, store: {} as any, keyring: {} as any, accumulate: {} as any, pause: memoryPauseStore(), logger: silent,
  });
  port = await listen(server);
});
afterAll(() => { server?.close(); gw.close(); rpc.close(); });
afterEach(() => { upstreamCalls.length = 0; govCalls.length = 0; pageReadFails = false; applyOverride = undefined; });

const C = { 'x-relay-client': 'compliance-decision', 'x-api-key': COMPLIANCE_KEY };
const T = { 'x-relay-client': 'treasury-decision', 'x-api-key': TREASURY_KEY };

describe('relay clients: auth and scopes', () => {
  it('401 for unknown client, wrong key, missing headers, or another client\'s key — nothing upstream', async () => {
    for (const h of [{}, { 'x-relay-client': 'nobody', 'x-api-key': COMPLIANCE_KEY }, { 'x-relay-client': 'compliance-decision', 'x-api-key': TREASURY_KEY },
      { 'x-relay-client': 'compliance-decision' }, { 'x-api-key': COMPLIANCE_KEY }, { 'x-relay-client': 'compliance-decision', 'x-api-key': 'admin-test-key-0000000' }]) {
      expect((await call(port, 'GET', `/relay/proof/tx/${HASH}`, h as Record<string, string>)).status).toBe(401);
    }
    expect(upstreamCalls).toEqual([]);
  });

  it('403 when the client lacks the scope', async () => {
    expect((await call(port, 'GET', `/relay/proof/tx/${HASH}`, T)).status).toBe(403);
    expect((await call(port, 'GET', `/relay/pending/${HASH}`, T)).status).toBe(403);
    expect((await call(port, 'POST', '/relay/governance', { ...C, 'x-governance-key': GOV_KEY }, '{}')).status).toBe(403);
    expect(upstreamCalls).toEqual([]);
  });

  it('refuses a client key that is short or equals a reserved credential', () => {
    const base = { reservedKeys: [GOV_KEY], query: async () => ({}), evm: [], getPolicyRequest: async () => undefined, pages: () => [], logger: silent };
    expect(() => createRelayClientsHandler({ ...base, clients: [{ name: 'a', key: 'short', scopes: ['tx'] }] })).toThrow(/16/);
    expect(() => createRelayClientsHandler({ ...base, clients: [{ name: 'a', key: GOV_KEY, scopes: ['tx'] }] })).toThrow(/must not equal/);
  });

  it('the admin key does not open /relay, and a relay client key does not open admin routes', async () => {
    expect((await call(port, 'GET', `/relay/pending/${HASH}`, { 'x-api-key': 'admin-test-key-0000000' })).status).toBe(401);
    expect((await call(port, 'GET', '/v1/config/version', { 'x-api-key': COMPLIANCE_KEY })).status).toBe(401);
  });
});

const ACC_HASH = 'cd'.repeat(32);
const ACC_PRINCIPAL = 'acc://fictional-corporate.acme/acceptances';
const ACC_CONTENT = '{"amount":4250000,"category":"equipment","firm":"acc://fictional-firm.acme/book","instructionHash":"' + 'ef'.repeat(32) + '"}';
const ACCEPTANCE_RECORD = {
  recordType: 'message', id: `acc://${ACC_HASH}@fictional-corporate.acme/acceptances`, status: 'delivered', statusNo: 201,
  message: { type: 'transaction', transaction: { header: { principal: ACC_PRINCIPAL, authorities: ['acc://fictional-firm.acme/book'] }, body: { type: 'writeData', entry: { type: 'doubleHash', data: [Buffer.from(ACC_CONTENT, 'utf8').toString('hex')] } } } },
  signatures: { records: [] },
};

describe('relay clients: acceptance from the chain record', () => {
  it('signatures route decodes the acceptance fact from the transaction body (FICTIONAL)', async () => {
    const r = await call(port, 'GET', `/relay/tx/${ACC_HASH}/signatures?principal=${encodeURIComponent(ACC_PRINCIPAL)}`, C);
    expect(r.status).toBe(200);
    expect(r.json.acceptance).toEqual({ amount: 4250000, category: 'equipment', firm: 'acc://fictional-firm.acme/book', instructionHash: 'ef'.repeat(32) });
    const plain = await call(port, 'GET', `/relay/tx/${HASH}/signatures?principal=${encodeURIComponent(TX_PRINCIPAL)}`, C);
    expect(plain.json.acceptance).toBeUndefined();
  });
});

describe('relay clients: routes', () => {
  it('proxies proof and receipt reads to the exact gateway paths, never returning the gateway key', async () => {
    const p = await call(port, 'GET', `/relay/proof/tx/${HASH.toUpperCase()}`, C);
    expect(p).toMatchObject({ status: 200, json: { path: `/v1/proof/tx/${HASH}` } });
    expect((await call(port, 'GET', `/relay/proof/${UUIDV}/bundle`, C)).json).toEqual({ path: `/v1/proof/${UUIDV}/bundle` });
    expect((await call(port, 'GET', `/relay/tx/${HASH}/receipt`, C)).json).toEqual({ path: `/v1/proof/tx/${HASH}/receipt` });
    expect(JSON.stringify(p.json)).not.toContain(GW_KEY);
  });

  // VR T-203: where a kernel payment stands, and the one small evidence file (the entry of the Midnight attestors)
  describe('GET /relay/transaction/:id and /relay/transaction/:id/evidence/:sha256', () => {
    const SHA = 'ab'.repeat(32);
    const paths = [`/transaction/${UUIDV}`, `/transaction/${UUIDV}/evidence/${SHA}`];
    afterEach(() => { gwSays = undefined; });
    it('ask the exact gateway path with this signer\'s own key, and pass its answer on', async () => {
      for (const p of paths) expect(await call(port, 'GET', `/relay${p.replace(UUIDV, UUIDV.toUpperCase())}?org=other`, C)).toEqual({ status: 200, json: { path: `/v1${p}` } });
      gwSays = { status: 404, body: '{"code":"KERNEL_EVIDENCE_NOT_FOUND"}' };
      for (const p of paths) expect(await call(port, 'GET', `/relay${p}`, C)).toEqual({ status: 404, json: { code: 'KERNEL_EVIDENCE_NOT_FOUND' } });
    });
    it('need the client scope proof and GET', async () => {
      for (const p of paths) {
        expect((await call(port, 'GET', `/relay${p}`, T)).status).toBe(403);
        for (const m of ['POST', 'PUT', 'DELETE']) expect((await call(port, m, `/relay${p}`, C)).status).toBe(405);
      }
      expect(upstreamCalls).toEqual([]);
    });
    it('a bad id or a bad hash is asked of nobody, and an answer over the limit is dropped', async () => {
      for (const p of ['/transaction/nope', `/transaction/nope/evidence/${SHA}`, `/transaction/${UUIDV}/evidence/${SHA.toUpperCase()}`, `/transaction/${UUIDV}/evidence/${SHA}0`, `/transaction/${UUIDV}/evidence/..`]) {
        expect((await call(port, 'GET', `/relay${p}`, C)).status, p).toBeGreaterThanOrEqual(400);
      }
      expect(upstreamCalls).toEqual([]);
      gwSays = { status: 200, body: JSON.stringify({ x: 'a'.repeat(EVIDENCE_LIST_MAX_BYTES) }) };
      for (const p of paths) expect((await call(port, 'GET', `/relay${p}`, C)).status).toBe(502);
    });
    it('canonical JSON leaves the relay as the bytes that its hash names', async () => {
      const file = '{"core":{"outcome":{"kind":1,"network":"6436001"}},"format":"certen-exec-result/1","module":"mn","signatures":[]}';
      gwSays = { status: 200, body: file };
      const r = await fetch(`http://127.0.0.1:${port}/relay${paths[1]}`, { headers: C });
      expect(await r.text()).toBe(file);
    });
  });

  // VR T-393: the file that proves an EVM leg, for the Console's evidence bundle
  describe('GET /relay/transaction/:id/evidence/:sha256/file', () => {
    const body = JSON.stringify({ format: 'x', pad: 'a'.repeat(EVIDENCE_LIST_MAX_BYTES) }) + '\n';
    const sha = createHash('sha256').update(body).digest('hex');
    const at = `/relay/transaction/${UUIDV}/evidence/${sha}/file`;
    afterEach(() => { gwSays = undefined; });
    it('sends the bytes that hash to the name, larger than the limit of the list, and nothing else', async () => {
      gwSays = { status: 200, body };
      const two = await Promise.all([1, 2].map(() => fetch(`http://127.0.0.1:${port}${at}`, { headers: C })));
      for (const r of two) expect([r.status, r.headers.get('content-type'), await r.text()]).toEqual([200, 'application/octet-stream', body]);
      expect(gwHeaders['x-api-key']).toBe(GW_KEY);
      gwSays = { status: 200, body: `${body} ` };
      expect((await call(port, 'GET', at, C)).status).toBe(502);
      gwSays = { status: 404, body: '{"code":"KERNEL_EVIDENCE_NOT_FOUND"}' };
      expect((await call(port, 'GET', at, C)).status).toBe(404);
    });
    it('needs the client scope proof and GET, and asks nobody for a bad name', async () => {
      expect((await call(port, 'GET', at, T)).status).toBe(403);
      expect((await call(port, 'POST', at, C)).status).toBe(405);
      for (const p of [at.replace(sha, sha.toUpperCase()), at.replace(sha, 'abc'), at.replace(UUIDV, 'nope')]) expect((await call(port, 'GET', p, C)).status, p).toBe(400);
      expect(upstreamCalls).toEqual([]);
    });
  });

  describe('one evidence file at a time (makeEvidenceFiles)', () => {
    const big = Buffer.alloc(25 * 1024 * 1024, 7);
    const sha = createHash('sha256').update(big).digest('hex');
    /** `hang`: the gateway never answers. Counts how often it was asked. */
    async function serve(ms: { gateway: number; reader: number; wait: number }, hang = false, maxFile?: number) {
      const asked: number[] = [];
      const fetchImpl = (async (_u: string, init: RequestInit) => {
        asked.push(Date.now());
        if (hang) return new Promise((_, no) => init.signal!.addEventListener('abort', () => no(new DOMException('late', 'TimeoutError'))));
        return new Response(new Uint8Array(big), { status: 200 });
      }) as unknown as typeof fetch;
      const relay = makeEvidenceFiles({ fetchImpl, logger: silent, gateway: { url: 'http://gw', apiKey: 'k' }, evidenceMs: ms, ...(maxFile ? { maxFile } : {}) });
      const s = http.createServer((_q, res) => { void relay(res, UUIDV, sha); });
      await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
      const url = `http://127.0.0.1:${(s.address() as { port: number }).port}`;
      return { asked, url, relay, close: () => { s.closeAllConnections(); s.close(); } };
    }
    /** An answer whose bytes leave only when the reader takes them (`take`); a socket of this computer may swallow them all at once. */
    class Answer extends EventEmitter {
      status = 0; destroyed = false; ended = false;
      writeHead(s: number) { this.status = s; return this; }
      end() { this.ended = true; return this; }
      take() { this.emit('close'); }
      destroy() { this.destroyed = true; this.emit('close'); return this; }
    }
    const ask = (x: Awaited<ReturnType<typeof serve>>) => { const res = new Answer(); return { res, done: x.relay(res as unknown as http.ServerResponse, UUIDV, sha) }; };
    const until = async (ok: () => boolean) => { for (let i = 0; i < 400 && !ok(); i++) await new Promise((r) => setTimeout(r, 10)); expect(ok()).toBe(true); };

    it('the next file is asked for only when the last byte of this one has left', async () => {
      const x = await serve({ gateway: 5_000, reader: 30_000, wait: 30_000 });
      const [one, two] = [ask(x), ask(x)];
      await until(() => one.res.ended);
      await new Promise((r) => setTimeout(r, 150));
      expect([x.asked.length, two.res.status]).toEqual([1, 0]);
      one.res.take();
      await until(() => two.res.ended);
      two.res.take();
      await Promise.all([one.done, two.done]);
      expect([one.res.status, two.res.status, x.asked.length]).toEqual([200, 200, 2]);
      x.close();
    });
    it('a reader that takes nothing is given up; who waited too long has 503, and nothing is loaded for them', async () => {
      const x = await serve({ gateway: 5_000, reader: 700, wait: 150 });
      const [one, two] = [ask(x), ask(x)];
      await until(() => two.res.status !== 0);
      expect([two.res.status, one.res.destroyed]).toEqual([503, false]);
      await Promise.all([one.done, two.done]);
      expect([one.res.destroyed, x.asked.length]).toEqual([true, 1]);
      x.close();
    });
    it('a gateway that hangs is given up, and the next one is asked', async () => {
      const x = await serve({ gateway: 300, reader: 1_000, wait: 5_000 }, true);
      const t = Date.now();
      expect((await Promise.all([1, 2].map(() => fetch(x.url)))).map((r) => r.status)).toEqual([502, 502]);
      expect(x.asked).toHaveLength(2);
      expect(Date.now() - t).toBeLessThan(4_000);
      x.close();
    });
    it('a file over the limit of a seat is refused', async () => {
      const x = await serve({ gateway: 5_000, reader: 1_000, wait: 1_000 }, false, SEAT_EVIDENCE_FILE_MAX_BYTES);
      expect(await (await fetch(x.url)).json()).toEqual({ error: 'upstream response too large' });
      x.close();
    });
  });

  describe('GET /relay/transaction/:id/evidence', () => {
    const at = `/relay/transaction/${UUIDV}/evidence`;
    afterEach(() => { gwSays = undefined; });
    it('asks the exact gateway path with this signer\'s own key; no query, header or name of the caller goes on', async () => {
      const r = await call(port, 'GET', `${at.replace(UUIDV, UUIDV.toUpperCase())}?org=other&path=/v1/keys`, { ...C, 'x-org-id': 'other', authorization: 'Bearer x' });
      expect(r).toEqual({ status: 200, json: { path: `/v1/transaction/${UUIDV}/evidence` } });
      expect(gwHeaders['x-api-key']).toBe(GW_KEY);
      for (const h of ['x-org-id', 'authorization', 'x-relay-client']) expect(gwHeaders[h]).toBeUndefined();
    });
    it('needs the client scope proof and GET', async () => {
      expect((await call(port, 'GET', at, T)).status).toBe(403);
      expect((await call(port, 'GET', at, { ...C, 'x-api-key': TREASURY_KEY })).status).toBe(401);
      for (const m of ['POST', 'PUT', 'DELETE', 'HEAD']) expect((await call(port, m, at, C)).status).toBe(405);
      expect(upstreamCalls).toEqual([]);
    });
    it('a bad id, or a longer path, is asked of nobody', async () => {
      for (const id of ['not-a-uuid', `${UUIDV}0`, `${UUIDV}%2F..%2Fkeys`, '..', `${UUIDV}%3Fx`]) expect((await call(port, 'GET', `/relay/transaction/${id}/evidence`, C)).status, id).toBeGreaterThanOrEqual(400);
      expect((await call(port, 'GET', `${at}/${'ab'.repeat(32)}/x`, C)).status).toBe(404);
      expect((await call(port, 'GET', `/relay/transaction/${UUIDV}/custody`, C)).status).toBe(404);
      expect(upstreamCalls).toEqual([]);
    });
    it('a payment of another organisation is the gateway\'s 404, and a key without the scope its 403', async () => {
      for (const [status, code] of [[404, 'KERNEL_EVIDENCE_NOT_FOUND'], [403, 'FORBIDDEN']] as const) {
        gwSays = { status, body: JSON.stringify({ code }) };
        expect(await call(port, 'GET', at, C)).toEqual({ status, json: { code } });
      }
    });
    it('an answer over the limit is dropped; one of exactly the limit is passed on', async () => {
      const sized = (n: number) => JSON.stringify({ x: 'a'.repeat(n - 8) });
      expect(sized(100)).toHaveLength(100);
      gwSays = { status: 200, body: sized(EVIDENCE_LIST_MAX_BYTES + 1) };
      expect(await call(port, 'GET', at, C)).toEqual({ status: 502, json: { error: 'upstream response too large' } });
      gwSays = { status: 200, body: sized(EVIDENCE_LIST_MAX_BYTES) };
      expect((await call(port, 'GET', at, C)).status).toBe(200);
    });
    it('a gateway that is down, too slow, or not there: 502 and 503, by name', async () => {
      const serve = async (gateway: RelayClientsDeps['gateway'], timeoutMs?: number) => {
        const h = createRelayClientsHandler({ clients: [{ name: 'compliance-decision', key: COMPLIANCE_KEY, scopes: ['proof'] }], reservedKeys: [], query: async () => { throw new Error('no'); }, evm: [], getPolicyRequest: async () => undefined, pages: () => [], logger: silent, ...(gateway ? { gateway } : {}), ...(timeoutMs ? { timeoutMs } : {}) } as RelayClientsDeps);
        const s = createServer({ relayClients: h, orchestrator: {} as any, store: {} as any, keyring: {} as any, accumulate: {} as any, pause: memoryPauseStore(), logger: silent });
        try { return await call(await listen(s), 'GET', at, C); } finally { s.close(); }
      };
      const slow = http.createServer((_q, res) => { res.writeHead(200, { 'content-type': 'application/json' }); res.write('{"x":'); }); // never ends
      const slowPort = await listen(slow);
      expect(await serve({ url: 'http://127.0.0.1:1', apiKey: GW_KEY })).toEqual({ status: 502, json: { error: 'upstream unreachable' } });
      expect(await serve({ url: `http://127.0.0.1:${slowPort}`, apiKey: GW_KEY }, 200)).toEqual({ status: 502, json: { error: 'upstream unreachable' } });
      expect(await serve(undefined)).toEqual({ status: 503, json: { error: 'relay gateway not configured' } });
      slow.closeAllConnections(); slow.close();
    });
  });

  it('validates params: hash, uuid, principal', async () => {
    expect((await call(port, 'GET', '/relay/proof/tx/abc', C)).status).toBe(400);
    expect((await call(port, 'GET', `/relay/proof/tx/${HASH}..`, C)).status).toBe(400);
    expect((await call(port, 'GET', '/relay/proof/not-a-uuid/bundle', C)).status).toBe(400);
    expect((await call(port, 'GET', `/relay/tx/${HASH}/signatures`, C)).status).toBe(400);
    expect((await call(port, 'GET', `/relay/tx/${HASH}/signatures?principal=${encodeURIComponent('acc://x.acme/../y')}`, C)).status).toBe(400);
    expect((await call(port, 'GET', `/relay/tx/${HASH}/signatures?principal=${encodeURIComponent('https://x.example')}`, C)).status).toBe(400);
    expect((await call(port, 'GET', '/relay/pending/zz', C)).status).toBe(400);
    expect(upstreamCalls).toEqual([]);
  });

  it('signatures: txid, status, header, bodyType and signer/book/vote/keyHash/delegators', async () => {
    const r = await call(port, 'GET', `/relay/tx/${HASH}/signatures?principal=${encodeURIComponent(TX_PRINCIPAL)}`, C);
    expect(r.status).toBe(200);
    expect(r.json).toMatchObject({ txid: TX_RECORD.id, status: 'pending', bodyType: 'writeData', header: { principal: TX_PRINCIPAL, authorities: ['acc://fictional-bank.acme/book', 'acc://fictional-corporate.acme/book'] } });
    expect(r.json.signatures).toEqual([
      // DAX-F177 (b): the signer version each keyed signature names travels with it
      { signer: 'acc://fictional-corporate.acme/book/1', book: 'acc://fictional-corporate.acme/book', vote: 'accept', keyHash: expect.stringMatching(/^[0-9a-f]{64}$/), delegators: [], signerVersion: expect.any(Number) },
      { signer: 'acc://fictional-approver-ada.acme/book/1', book: 'acc://fictional-approver-ada.acme/book', vote: 'reject', keyHash: expect.stringMatching(/^[0-9a-f]{64}$/), delegators: ['acc://fictional-corporate.acme/book/1'], signerVersion: expect.any(Number) },
      { signer: 'acc://fictional-bank.acme/book/1', book: 'acc://fictional-bank.acme/book', vote: 'abstain', delegators: [] },
    ]);
    expect(upstreamCalls).toEqual([`acc acc://${HASH}@fictional-supplier-payments.acme/data`]);
  });

  it('pending: the stored PolicyRequest, or 404', async () => {
    expect(await call(port, 'GET', `/relay/pending/${HASH}`, C)).toEqual({ status: 200, json: PENDING });
    expect((await call(port, 'GET', `/relay/pending/${'b2'.repeat(32)}`, C)).status).toBe(404);
  });

  // VR C11: a contract that reverts has answered; a node that fails has not. Told apart by the JSON-RPC error, never by its text.
  it.each([
    ['code 3', { code: 3, message: 'x' }, true],
    ['another code with revert data', { code: -32000, message: 'x', data: '0x08c379a0' }, true],
    ['empty revert data', { code: -32015, message: 'x', data: '0x' }, true],
    ['a failure whose text speaks of a revert', { code: -32000, message: 'execution reverted' }, false],
    ['a failure with other data', { code: -32005, message: 'limit', data: { see: 'https://x.example' } }, false],
  ])('evm call: %s', async (_n, error, reverted) => {
    rpcError = error;
    try {
      const r = await call(port, 'POST', '/relay/evm/84532/call', C, JSON.stringify({ to: '0x2d9e724dE974A81E97ee553B3482cAFA6d5Fe46b', data: '0x12345678' }));
      expect(r).toEqual({ status: 502, json: { error: 'eth_call failed', code: error.code, ...(reverted ? { reverted: true } : {}) } });
    } finally { rpcError = undefined; }
  });

  // VR C11, G2: an empty answer says "no such function" only of a contract, so the same node says at one block whether there is one
  const HEAD = { number: '0x5dc', timestamp: '0x676a0000' };
  const at = (code: boolean) => ({ at: { block: 1500, time: 0x676a0000, code } });
  it.each<[string, Record<string, unknown>, unknown]>([
    ['a contract', { 'eth_call': '0x', eth_getBlockByNumber: HEAD, 'eth_getCode 0x5dc': '0x6080' }, { result: '0x', ...at(true) }],
    ['no contract at that block', { 'eth_call': '0x', eth_getBlockByNumber: HEAD, 'eth_getCode 0x5dc': '0x' }, { result: '0x', ...at(false) }],
    ['an answer at the block after all', { 'eth_call latest': '0x', 'eth_call 0x5dc': '0x01', eth_getBlockByNumber: HEAD, 'eth_getCode 0x5dc': '0x6080' }, { result: '0x' }],
    ['a node that does not have the block it named', { 'eth_call latest': '0x', eth_getBlockByNumber: HEAD, 'eth_getCode 0x5dc': '0x6080' }, { result: '0x' }],
    ['a node that gives no code', { 'eth_call': '0x', eth_getBlockByNumber: HEAD }, { result: '0x' }],
    ['a node that gives no block', { 'eth_call': '0x', 'eth_getCode': '0x6080' }, { result: '0x' }],
  ])('evm call, an empty answer: %s', async (_n, says, json) => {
    rpcSays = says;
    try { expect(await call(port, 'POST', '/relay/evm/84532/call', C, JSON.stringify({ to: '0x2d9e724dE974A81E97ee553B3482cAFA6d5Fe46b', data: '0x12345678' }))).toEqual({ status: 200, json }); }
    finally { rpcSays = undefined; }
  });

  it('evm call: eth_call only, validated, unknown chain 404', async () => {
    const to = '0x2d9e724dE974A81E97ee553B3482cAFA6d5Fe46b';
    const r = await call(port, 'POST', '/relay/evm/84532/call', C, JSON.stringify({ to, data: '0x12345678' }));
    expect(r).toEqual({ status: 200, json: { result: '0x' + '0'.repeat(63) + '1' } });
    expect(JSON.parse(upstreamCalls[0].slice(4))).toMatchObject({ method: 'eth_call', params: [{ to, data: '0x12345678' }, 'latest'] });
    expect((await call(port, 'POST', '/relay/evm/1/call', C, JSON.stringify({ to, data: '0x' }))).status).toBe(404);
    expect((await call(port, 'POST', '/relay/evm/84532/call', C, JSON.stringify({ to: 'nope', data: '0x' }))).status).toBe(400);
    expect((await call(port, 'POST', '/relay/evm/84532/call', C, JSON.stringify({ to, data: '0x123' }))).status).toBe(400);
    expect((await call(port, 'GET', '/relay/evm/84532/call', C)).status).toBe(405);
  });

  it('evm execution of a kernel: the one Executed transaction, with its leaf; the two forms are not mixed (VR T-203)', async () => {
    const q = { kernel: EXEC_ACCOUNT, kind: 'EXECUTE', transactionHash: EXEC_OP, fromBlock: 1200 };
    const ask = (o: object, h = C) => call(port, 'POST', '/relay/evm/84532/execution', h, JSON.stringify(o));
    rpcSays = { eth_blockNumber: '0x4b1', eth_getLogs: [{ address: EXEC_ACCOUNT, topics: [KERNEL_EXECUTED_TOPIC, EXEC_OP, '0x' + '00'.repeat(32)], data: '0x' + '1e'.repeat(32), transactionHash: EXEC_TX, blockNumber: '0x4b0' }], eth_getTransactionReceipt: { status: '0x1' } };
    try {
      expect(await ask(q)).toEqual({ status: 200, json: { found: true, txHash: EXEC_TX, blockNumber: 1200, scannedFrom: 1200, scannedTo: 1201, leaf: '0x' + '1e'.repeat(32) } });
      upstreamCalls.length = 0;
      for (const bad of [{ ...q, account: EXEC_ACCOUNT }, { ...q, operationId: EXEC_OP }, { ...q, kind: undefined }, { account: EXEC_ACCOUNT, operationId: EXEC_OP, kind: 'EXECUTE', fromBlock: 1 }, { ...q, fromTime: 1 }]) expect((await ask(bad)).status).toBe(400);
      expect((await ask(q, T)).status).toBe(403);
      expect(upstreamCalls).toEqual([]);
    } finally { rpcSays = undefined; }
  });

  it('evm execution: the one LeafConsumed transaction of the operation on the account (scope tx), validated, unknown chain 404', async () => {
    const body = JSON.stringify({ account: EXEC_ACCOUNT, operationId: EXEC_OP, fromBlock: 1100 });
    const r = await call(port, 'POST', '/relay/evm/84532/execution', C, body);
    expect(r).toEqual({ status: 200, json: { found: true, txHash: EXEC_TX, blockNumber: 1200, scannedFrom: 1100, scannedTo: 1500 } });
    const sent = upstreamCalls.map((x) => JSON.parse(x.slice(4)));
    expect(sent.map((x) => x.method)).toEqual(['eth_blockNumber', 'eth_getLogs', 'eth_getLogs', 'eth_getLogs', 'eth_getTransactionReceipt']);
    expect(sent[1].params[0]).toEqual({ address: EXEC_ACCOUNT, topics: [LEAF_CONSUMED_TOPIC], fromBlock: '0x44c', toBlock: '0x509' });
    expect((await call(port, 'POST', '/relay/evm/1/execution', C, body)).status).toBe(404);
    expect((await call(port, 'POST', '/relay/evm/84532/execution', C, JSON.stringify({ account: 'nope', operationId: EXEC_OP, fromBlock: 1 }))).status).toBe(400);
    expect((await call(port, 'POST', '/relay/evm/84532/execution', C, JSON.stringify({ account: EXEC_ACCOUNT, operationId: EXEC_OP }))).status).toBe(400); // no start: never guessed
    expect((await call(port, 'POST', '/relay/evm/84532/execution', C, JSON.stringify({ account: EXEC_ACCOUNT, operationId: '0x12', fromBlock: 1 }))).status).toBe(400);
    expect((await call(port, 'POST', '/relay/evm/84532/execution', C, '[]')).status).toBe(400);
    expect((await call(port, 'GET', '/relay/evm/84532/execution', C)).status).toBe(405);
    // the governance client holds no tx scope
    expect((await call(port, 'POST', '/relay/evm/84532/execution', T, body)).status).toBe(403);
  });
});

describe('relay clients: governance', () => {
  const body = (o: unknown) => JSON.stringify(o);
  const ops = [{ type: 'add-key', keyHash: 'dd'.repeat(32) }, { type: 'set-threshold', threshold: 2 }];

  it('requires the governance key as well as the scope', async () => {
    expect((await call(port, 'POST', '/relay/governance', T, body({ page: OURS, operations: ops }))).status).toBe(401);
    expect((await call(port, 'POST', '/relay/governance', { ...T, 'x-governance-key': 'wrong-governance-key-00' }, body({ page: OURS, operations: ops }))).status).toBe(401);
    expect(govCalls).toEqual([]);
  });

  it('refuses a page this signer does not hold', async () => {
    const r = await call(port, 'POST', '/relay/governance', { ...T, 'x-governance-key': GOV_KEY }, body({ page: 'acc://fictional-firm-tcl1.acme/book/1', operations: ops }));
    expect(r.status).toBe(403);
    expect(govCalls).toEqual([]);
  });

  it('validates operations and refuses unknown types (no rotate-key, no blind ops)', async () => {
    const H = { ...T, 'x-governance-key': GOV_KEY };
    for (const operations of [[], [{ type: 'rotate-key', newKeyHash: 'dd'.repeat(32) }], [{ type: 'add-key', keyHash: 'xyz' }], [{ type: 'set-threshold', threshold: 0 }], [{ type: 'add-delegate', delegate: 'https://x' }], 'nope']) {
      expect((await call(port, 'POST', '/relay/governance', H, body({ page: OURS, operations }))).status).toBe(400);
    }
    expect((await call(port, 'POST', '/relay/governance', H, body({ page: 'not-a-url', operations: ops }))).status).toBe(400);
    expect(govCalls).toEqual([]);
  });

  it('applies typed ops to our own page and returns { txid, status }', async () => {
    const r = await call(port, 'POST', '/relay/governance', { ...T, 'x-governance-key': GOV_KEY }, body({ page: OURS.toUpperCase().replace('ACC://', 'acc://'), operations: ops }));
    expect(r.status).toBe(200);
    expect(r.json).toMatchObject({ txid: `acc://${'cc'.repeat(32)}@fictional-bank-tcl1.acme/book/2`, status: 'confirmed' });
    expect(govCalls).toEqual([{ op: { op: 'add-key', keyHash: 'dd'.repeat(32) }, page: OURS }, { op: { op: 'set-threshold', threshold: 2 }, page: OURS }]);
  });
});

describe('relay clients: governance refuses a change that would brick the page (G-65)', () => {
  const H = { 'x-relay-client': 'treasury-decision', 'x-api-key': TREASURY_KEY, 'x-governance-key': GOV_KEY };
  const post = (operations: unknown) => call(port, 'POST', '/relay/governance', H, JSON.stringify({ page: OURS, operations }));

  it('a threshold above the entries is refused before anything is applied, with the numbers', async () => {
    const r = await post([{ type: 'set-threshold', threshold: 2 }]);
    expect(r.status).toBe(400);
    expect(r.json).toMatchObject({ status: 'refused', error: 'threshold_exceeds_entries', refusal: { reason: 'threshold_exceeds_entries', threshold: 2, entries: 1, page: OURS }, txids: [] });
    expect(govCalls).toEqual([]);
  });

  it('the whole list is judged up front: a valid first op does not get submitted when a later one bricks the page', async () => {
    const r = await post([{ type: 'add-key', keyHash: 'dd'.repeat(32) }, { type: 'set-threshold', threshold: 3 }]);
    expect(r.status).toBe(400);
    expect(r.json.refusal).toMatchObject({ reason: 'threshold_exceeds_entries', opIndex: 1, threshold: 3, entries: 2 });
    expect(govCalls).toEqual([]);
  });

  it('removing the last key is refused (no_entries); removing a key not on the page is refused', async () => {
    expect((await post([{ type: 'remove-key', keyHash: 'aa'.repeat(32) }])).json).toMatchObject({ status: 'refused', error: 'no_entries' });
    expect((await post([{ type: 'remove-key', keyHash: 'ee'.repeat(32) }])).json).toMatchObject({ status: 'refused', error: 'entry_not_on_page' });
    expect((await post([{ type: 'add-key', keyHash: 'aa'.repeat(32) }])).json).toMatchObject({ status: 'refused', error: 'duplicate_entry' });
    expect(govCalls).toEqual([]);
  });

  it('an unreadable page is a 503 page_unreadable, and nothing is applied', async () => {
    pageReadFails = true;
    const r = await post([{ type: 'add-key', keyHash: 'dd'.repeat(32) }]);
    expect(r.status).toBe(503);
    expect(r.json).toMatchObject({ status: 'refused', error: 'page_unreadable' });
    expect(govCalls).toEqual([]);
  });

  it('a refusal from the per-operation check (fresh read inside applyKeyPageOp) is reported, not swallowed', async () => {
    applyOverride = async () => { throw new KeyPageGuardError({ reason: 'page_unreadable', page: OURS, message: 'FICTIONAL node down' }); };
    const r = await post([{ type: 'add-key', keyHash: 'dd'.repeat(32) }]);
    expect(r.status).toBe(503);
    expect(r.json).toMatchObject({ status: 'refused', error: 'page_unreadable' });

    applyOverride = async (op) => {
      const st = { version: 1, threshold: 1, keyHashes: [], entries: [] } as unknown as KeyPageResult['before'];
      return { ok: false, op: op.op, submitted: [], before: st, after: st, error: 'refused', refusal: { reason: 'threshold_exceeds_entries', threshold: 2, entries: 1, message: 'FICTIONAL' } };
    };
    const r2 = await post([{ type: 'add-key', keyHash: 'dd'.repeat(32) }]);
    expect(r2.status).toBe(400);
    expect(r2.json).toMatchObject({ status: 'refused', error: 'threshold_exceeds_entries' });
  });

  it('a valid change still passes', async () => {
    const r = await post([{ type: 'add-key', keyHash: 'dd'.repeat(32) }, { type: 'set-threshold', threshold: 2 }]);
    expect(r.status).toBe(200);
    expect(govCalls).toHaveLength(2);
  });
});

describe('behavior.priced_calls', () => {
  const T = `0x${'Ab'.repeat(20)}`;
  const load = (calls: string) => loadConfig(write('priced.yaml', baseYaml(`behavior:\n  value_ceiling: "100"\n  priced_calls:\n${calls}`)));
  it('says what a call moves, whatever the case of its address', () => {
    const c = load(`    - { chain_id: "1", target: "${T}", selector: "0x9C9A1061", amount: native }\n    - { chain_id: "1", target: "${T}", selector: "0x7137fd78", amount: 2 }\n`);
    expect(pricedCallsOf(c.behavior.priced_calls)).toEqual([
      { chainId: '1', target: T.toLowerCase(), selector: '9c9a1061', amountWord: null }, { chainId: '1', target: T.toLowerCase(), selector: '7137fd78', amountWord: 2 }]);
  });
  it('refuses a start that names one call twice, or an amount that is neither', () => {
    const one = `    - { chain_id: "1", target: "${T}", selector: "0x9c9a1061", amount: native }\n`;
    expect(() => load(one + one.replace(T, T.toLowerCase()).replace('native', '0'))).toThrow(/one call twice/);
    expect(() => load(one.replace('native', '"none"'))).toThrow();
    expect(() => load(one.replace('native', '-1'))).toThrow();
  });
});
