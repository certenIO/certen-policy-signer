/**
 * EWA-F172: a bound signer whose seats load no policy hash starts UNPINNED READ-ONLY instead of exiting, so the roster's consent watcher can observe a
 * seat's approvers through it before the pin step. DE-93 must hold exactly: while unpinned NOTHING signs, votes, prepares or accepts a decision, and each such
 * path is refused BY NAME (signer_unpinned). FICTIONAL parties, temp directories, a fake node; no network, no key.
 */
import { afterEach, describe, expect, it } from 'vitest';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import pino from 'pino';
import { loadConfig } from '../src/config.js';
import { buildUnpinnedReadOnly, isUnpinnedReadOnly, SIGNER_UNPINNED, unpinnedBoundSeats } from '../src/unpinned.js';
import { FakeNode } from './support/fake-node.js';
import { H, KEY } from './support/binding-fixtures.js';

const silent = pino({ level: 'silent' });
const dirs: string[] = [];
const servers: http.Server[] = [];
afterEach(() => { for (const s of servers.splice(0)) s.close(); for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });
const NL = String.fromCharCode(10);
const tmp = (): string => { const d = mkdtempSync(join(tmpdir(), 'ewa-f172-')); dirs.push(d); return d; };

const ADMIN = 'fic-admin-key-0123456789';
const WEB = 'fic-web-relay-key-0123456789';
const DECISION = 'fic-decision-relay-key-0123456789';
const TXONLY = 'fic-tx-only-relay-key-0123456789';
const PAGE = 'acc://fic-northfield.acme/book/2';
const BOOK = 'acc://fic-northfield.acme/book';
const DELEGATE_BOOK = 'acc://fic-mateo.acme/book';
const MACHINE_KEY = 'aa'.repeat(32);

/** the shape `tcl dax4 render` writes for a NEW bound seat: binding present, policy_hash absent (the pin step adds it) */
function config(binding: string, extra: string[] = []): string {
  const dir = tmp();
  const f = join(dir, 'signer.yaml');
  const state = join(dir, 'state.json').split(String.fromCharCode(92)).join('/');
  writeFileSync(f, [
    `wallet: { org_id: "fic-northfield", accumulate_endpoints: ["https://k.io/v3"], signer_url: "${PAGE}", seat: "seat:fic-northfield-machine" }`,
    'signer: { provider: "local", local: { allow_ephemeral: true } }',
    'policy: { url: "http://127.0.0.1:9099/policy" }',
    'trigger: { webhook: { enabled: true, bind: "127.0.0.1:0" } }',
    'officer_intake: { enabled: true, human_pages: ["acc://fic-northfield.acme/book/1"] }',
    `store: { path: "${state}" }`,
    'admin:',
    `  api_key: "${ADMIN}"`,
    '  relay_clients:',
    `    - { name: "fic-web", key: "${WEB}", scopes: ["proof", "tx", "chain"] }`,
    `    - { name: "fic-decision", key: "${DECISION}", scopes: ["proof", "tx", "pending", "chain", "governance", "pause"] }`,
    `    - { name: "fic-tx-only", key: "${TXONLY}", scopes: ["tx", "proof"] }`,
    binding, ...extra,
  ].join(NL));
  return f;
}
const UNPINNED = `binding: { authorized_approvers: ["${KEY('machine')}"], max_window_seconds: 5400, require_grant: true }`;
const PINNED = `binding: { authorized_approvers: ["${KEY('machine')}"], max_window_seconds: 5400, require_grant: true, policy_hash: "${H('policy-v1')}" }`;

/** the chain as the lead found it: the delegate mateo on page 2 (the enrolment is agreed but not applied), the machine key beside it */
function chain(): FakeNode {
  const node = new FakeNode();
  node.book(BOOK, [{ keyHashes: ['bb'.repeat(32)], threshold: 1 }, { keyHashes: [MACHINE_KEY], delegates: [DELEGATE_BOOK], threshold: 1, version: 3 }]);
  node.book(DELEGATE_BOOK, [{ keyHashes: ['cc'.repeat(32)], threshold: 1 }]);
  return node;
}

async function start(file = config(UNPINNED)) {
  const cfg = loadConfig(file);
  const node = chain();
  const ro = buildUnpinnedReadOnly(cfg, node.query, silent);
  servers.push(ro.server);
  await new Promise<void>((r) => ro.server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${(ro.server.address() as AddressInfo).port}`;
  const call = async (method: string, path: string, headers: Record<string, string> = {}, body?: unknown) => {
    const r = await fetch(base + path, { method, headers: { ...headers, ...(body === undefined ? {} : { 'content-type': 'application/json' }) }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
    const text = await r.text();
    let json: any; try { json = JSON.parse(text); } catch { json = text; }
    return { status: r.status, json };
  };
  return { cfg, node, ro, call };
}
const enc = (u: string): string => encodeURIComponent(u);
const web = { 'x-relay-client': 'fic-web', 'x-api-key': WEB };

describe('EWA-F172: the unpinned read-only start (config)', () => {
  it('a bound signer whose seats load no policy hash LOADS and is unpinned read-only; with the hash it starts normally', () => {
    const cfg = loadConfig(config(UNPINNED));
    expect(isUnpinnedReadOnly(cfg)).toBe(true);
    expect(unpinnedBoundSeats(cfg).map((s) => s.seat)).toEqual(['seat:fic-northfield-machine']);
    const pinned = loadConfig(config(PINNED));
    expect(isUnpinnedReadOnly(pinned)).toBe(false);
    expect(unpinnedBoundSeats(pinned)).toEqual([]);
  });

  it('an unbound signer is never unpinned read-only (it has no pin to wait for)', () => {
    expect(isUnpinnedReadOnly(loadConfig(config('')))).toBe(false);
  });

  it('a signer whose bound seats are PARTLY pinned is refused at boot (policy_hash is required, DE-93): one process signs for all its seats or none', () => {
    const f = config('', [
      'binding: { authorized_approvers: ["' + KEY('machine') + '"], max_window_seconds: 5400 }',
    ]);
    // turn it into a two-scope signer: one scope with its own pinned binding, the other inheriting the unpinned default
    const text = readFileSync(f, 'utf8')
      .replace(/wallet: \{[^\n]*\}/, `wallet: { org_id: "fic-northfield", accumulate_endpoints: ["https://k.io/v3"], scopes: [{ page: "${PAGE}", key: { provider: "local", local: { allow_ephemeral: true } }, binding: { authorized_approvers: ["${KEY('machine')}"], max_window_seconds: 5400, policy_hash: "${H('policy-v1')}" } }, { page: "acc://fic-northfield.acme/book/3", key: { provider: "local", local: { allow_ephemeral: true } } }] }`)
      .replace(/^signer: .*$/m, '');
    writeFileSync(f, text);
    expect(() => loadConfig(f)).toThrow(/policy_hash is required \(DE-93\).*give every bound seat its hash, or none/);
  });
});

describe('EWA-F172: the unpinned read-only process (served routes)', () => {
  it('health says unpinned (HTTP 503: it cannot do a signer\'s work), names the seat and that the read-only relay is served', async () => {
    const { call } = await start();
    const h = await call('GET', '/healthz');
    expect(h.status).toBe(503);
    expect(h.json).toMatchObject({ status: 'unpinned', mode: 'unpinned_read_only', signing: false, reason: SIGNER_UNPINNED, readOnlyRelay: true, seats: [{ seat: 'seat:fic-northfield-machine', page: PAGE, phase: 'unpinned' }] });
  });

  it('serves the consent watcher\'s read: GET /relay/keybook/:book shows the delegate on chain (the observation the roster needs to record the enrolment applied)', async () => {
    const { call } = await start();
    const r = await call('GET', `/relay/keybook/${enc(BOOK)}`, web);
    expect(r.status).toBe(200);
    expect(r.json.pages[1]).toMatchObject({ url: `${BOOK}/2`, keyHashes: [MACHINE_KEY], delegates: [DELEGATE_BOOK] });
    expect(Object.keys(r.json.delegateBooks)).toEqual([DELEGATE_BOOK]);
  });

  it('the read keeps the relay authentication and validation: no client 401, a wrong key 401, a client without scope chain 401 (it has no scope here), a page URL 400, a query string 400', async () => {
    const { call } = await start();
    expect((await call('GET', `/relay/keybook/${enc(BOOK)}`)).status).toBe(401);
    expect((await call('GET', `/relay/keybook/${enc(BOOK)}`, { 'x-relay-client': 'fic-web', 'x-api-key': WEB + 'x' })).status).toBe(401);
    expect((await call('GET', `/relay/keybook/${enc(BOOK)}`, { 'x-relay-client': 'fic-tx-only', 'x-api-key': TXONLY })).status).toBe(401);
    expect((await call('GET', `/relay/keybook/${enc(PAGE)}`, web)).status).toBe(400);
    expect((await call('GET', `/relay/keybook/${enc(BOOK)}?x=1`, web)).status).toBe(400);
  });

  it('without a relay client of scope chain the keybook read is refused by name too (wire enroll then refuses enroll_signer_unpinned)', async () => {
    const f = config(UNPINNED);
    writeFileSync(f, readFileSync(f, 'utf8').replace(/  relay_clients:[\s\S]*?(?=binding:)/, ''));
    const { call } = await start(f);
    expect((await call('GET', '/healthz')).json.readOnlyRelay).toBe(false);
    expect(await call('GET', `/relay/keybook/${enc(BOOK)}`, web)).toMatchObject({ status: 503, json: { error: SIGNER_UNPINNED } });
  });
});

describe('EWA-F172 adversarial: while unpinned NOTHING signs, votes, prepares or accepts a decision (DE-93), each refused by name', () => {
  const TX = 'ab'.repeat(32);
  const admin = { 'x-api-key': ADMIN };
  const dec = { 'x-relay-client': 'fic-decision', 'x-api-key': DECISION };
  const paths: Array<[string, string, Record<string, string>, unknown?]> = [
    // the decision trigger and the vote paths
    ['POST', '/v1/pending', {}, { txHash: TX }],
    ['POST', `/v1/requests/${TX}/retry`, admin, {}],
    ['GET', `/v1/requests/${TX}`, admin],
    ['GET', '/v1/requests', admin],
    // the pin itself (the hash is written by the pin step and the signer restarted; this process has no hash to pin)
    ['GET', '/v1/admin/pin', admin],
    ['POST', '/v1/admin/pin', admin, { seat: 'seat:fic-northfield-machine', hash: H('policy-v1'), by: 'seat:fic-operator', reason: 'FICTIONAL pin attempt' }],
    // every other admin path: pause, resume, nonces, keys, governance, signatures
    ['POST', '/v1/admin/pause', admin, { scope: 'seat', id: 'seat:fic-northfield-machine', by: 'seat:fic-operator', reason: 'FICTIONAL' }],
    ['POST', '/v1/admin/resume', admin, { scope: 'seat', id: 'seat:fic-northfield-machine', by: 'seat:fic-operator', reason: 'FICTIONAL' }],
    ['GET', '/v1/admin/pause', admin],
    ['POST', '/v1/admin/decisions/void', admin, { nonces: [H('n')], reason: 'policy_changed' }],
    ['GET', '/v1/admin/pubkey', admin],
    ['GET', '/v1/admin/page', admin],
    ['POST', '/v1/admin/key-page', admin, { type: 'add-key', keyHash: 'dd'.repeat(32) }],
    ['GET', '/v1/admin/tx-signatures', admin],
    ['GET', '/v1/admin/wrappers', admin],
    ['GET', '/v1/config/version', admin],
    ['GET', '/metrics', admin],
    // officer intake: prepare, submit, pending, proposals
    ['POST', '/relay/officer-signature/prepare', dec, { txHash: TX }],
    ['POST', '/relay/officer-signature', dec, { txHash: TX }],
    ['GET', `/relay/officer/pending/${enc('acc://fic-northfield.acme/book/1')}`, dec],
    ['POST', '/relay/governance/proposal', dec, { page: PAGE, operations: [] }],
    ['POST', '/relay/governance/proposal/withdraw', dec, {}],
    ['POST', '/relay/governance', dec, { page: PAGE, op: { type: 'add-key' } }],
    // every other relay route, even the read-only ones: only the consent watcher's keybook read is served
    ['POST', '/relay/pause', dec, { scope: 'subject', id: 'acc://fic-agent.acme', by: 'seat:fic-operator', reason: 'FICTIONAL' }],
    ['GET', '/relay/pause', dec],
    ['GET', `/relay/tx/${TX}/signatures`, dec],
    ['GET', `/relay/tx/${TX}/receipt`, dec],
    ['GET', `/relay/pending/${enc(PAGE)}`, dec],
    ['GET', `/relay/proof/tx/${TX}`, dec],
    ['POST', '/relay/evm/84532/call', dec, {}],
    ['GET', `/relay/data/${enc('acc://fic-northfield.acme/certen-grants')}`, dec],
    ['GET', `/relay/authorities/${enc('acc://fic-northfield.acme')}`, dec],
    ['GET', `/relay/history/${enc('acc://fic-northfield.acme/certen-grants')}`, dec],
    ['GET', `/relay/chainlen/${enc('acc://fic-northfield.acme/certen-grants')}`, dec],
    ['POST', `/relay/keybook/${enc(BOOK)}`, dec, {}],
    ['GET', '/v1/relay/tx/' + TX, { authorization: 'Bearer x' }],
    ['POST', '/healthz', {}],
    ['GET', '/', {}],
  ];

  it('every signing, vote, pin, pause, governance, intake and other relay path answers 503 signer_unpinned and asks the chain NOTHING', async () => {
    const { call, node } = await start();
    for (const [method, path, headers, body] of paths) {
      const r = await call(method, path, headers, body);
      expect({ method, path, status: r.status, error: r.json?.error }).toEqual({ method, path, status: 503, error: SIGNER_UNPINNED });
    }
    expect(node.log).toEqual([]);
  });

  it('the decision trigger cannot reach a vote even with a valid admin key AND a valid relay key on the same request', async () => {
    const { call, node } = await start();
    for (const p of ['/v1/pending', '/relay/officer-signature', '/relay/officer-signature/prepare', '/v1/admin/pin']) {
      expect((await call('POST', p, { ...admin, ...dec }, { txHash: TX })).json.error).toBe(SIGNER_UNPINNED);
    }
    expect(node.log).toEqual([]);
  });

  it('the process holds nothing that could sign: src/unpinned.ts imports no signer, keyring, orchestrator, poller, policy client, officer intake, vote backend or submitting client, and index.ts branches to it BEFORE any of them is built', () => {
    const src = readFileSync(join(import.meta.dirname, '..', 'src', 'unpinned.ts'), 'utf8');
    const imports = [...src.matchAll(/^import[^;]*from '([^']+)';$/gm)].map((m) => m[1]);
    expect(imports.sort()).toEqual(['./binding/node-source.js', './binding/read-cache.js', './config.js', './config.js', './logger.js', './relay-clients.js', 'node:http'].sort());
    const index = readFileSync(join(import.meta.dirname, '..', 'src', 'index.ts'), 'utf8');
    const branch = index.indexOf('if (isUnpinnedReadOnly(cfg))');
    expect(branch).toBeGreaterThan(0);
    for (const built of ['buildSignerFromSpec(', 'new MapKeyring(', 'new Orchestrator(', 'new Poller(', 'new HttpPolicyClient(', 'buildOfficerIntake(', 'createServer(', 'new GatewayVoteBackend(']) {
      const at = index.indexOf(built, index.indexOf('async function main()'));
      if (at >= 0) expect({ built, after: at > branch }).toEqual({ built, after: true });
    }
    // the branch returns: nothing after it runs in this mode
    expect(index.slice(branch, index.indexOf('// --- intake-only process', branch))).toMatch(/\n\s+return;\n\s+\}\n/);
  });

  it('the read-only relay client list carries ONLY scope chain, whatever the config granted (no pause, governance, pending, tx or proof scope exists in this process)', async () => {
    const { call } = await start();
    // fic-decision holds governance + pause in the config; here even its chain read is the only thing that answers
    expect((await call('GET', `/relay/keybook/${enc(BOOK)}`, dec)).status).toBe(200);
    expect((await call('GET', '/relay/pause', dec)).json.error).toBe(SIGNER_UNPINNED);
  });
});
