import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import http from 'node:http';
import pino from 'pino';
import { MockAccumulateClient } from '../src/accumulate/client.js';
import { HttpPolicyClient } from '../src/policy/policy.js';
import { MemoryStore } from '../src/store/store.js';
import { Resolver } from '../src/resolver.js';
import { LocalSigner } from '../src/signer/signer.js';
import { singleKeyring } from '../src/signer/keyring.js';
import { Orchestrator, OrchestratorOptions } from '../src/orchestrator.js';
import { memoryPauseStore, type PauseGate } from '../src/binding/pause-store.js';
import { derivedSeat } from '../src/binding/seats.js';
// @ts-expect-error — plain .mjs engine, no type declarations
import { decideByParity } from '../scripts/parity-policy-engine.mjs';
import { NO_PAUSES } from './support/no-pauses.js';
import { hashOf } from './support/honest-tx.js';

/**
 * End-to-end pipeline WITHOUT a live chain: real Resolver (CERTEN 4-blob decode) → real HttpPolicyClient
 * over HTTP → the real even-odd engine logic → real Orchestrator + signer → MockAccumulate.
 * Deterministic, runs in CI, exercises everything the live daemon does except the network.
 */
const silent = pino({ level: 'silent' });
const SIGNER = 'acc://o.acme/book/1';

/** Build a CERTEN_INTENT writeData body with the given wei amount(s) (or omit legs entirely). */
function certenBody(...amountsWei: (string | undefined)[]) {
  const toHex = (o: unknown) => Buffer.from(JSON.stringify(o), 'utf8').toString('hex');
  const amts = amountsWei.filter((a): a is string => a != null);
  const legs = amts.map((amountWei, i) => ({ legId: `l${i}`, chain: 'ethereum-sepolia', asset: { symbol: 'ETH' }, to: `0x${i}`, amountWei }));
  const blobs = [
    { kind: 'CERTEN_INTENT', intent_id: 'i1', description: 'Transfer test' },
    { protocol: 'CERTEN', legs },
    { authorization: { signature_threshold: 1 } },
    { nonce: 'n1' },
  ];
  return { type: 'writeData', entry: { type: 'doubleHash', data: blobs.map(toHex) } };
}

let engine: http.Server;
let engineUrl = '';
beforeAll(async () => {
  engine = http.createServer((req, res) => {
    const ch: Buffer[] = []; req.on('data', (c) => ch.push(c));
    req.on('end', () => { let b: any = {}; try { b = JSON.parse(Buffer.concat(ch).toString()); } catch {}
      const d = decideByParity(b); res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify(d)); });
  });
  await new Promise<void>((r) => engine.listen(0, '127.0.0.1', r));
  engineUrl = `http://127.0.0.1:${(engine.address() as any).port}/decision`;
});
afterAll(() => engine.close());

function pipeline(txHash: string, body: any, options?: OrchestratorOptions, pauses?: PauseGate) {
  const acc = new MockAccumulateClient();
  // `txHash` names the test's transaction; an honest node holds it under the hash of its body (VR C11 T-10), and that is what is handled
  void txHash;
  const tx = hashOf({ header: { principal: 'acc://a.acme/data' }, body });
  acc.addPending(tx, { body, principal: 'acc://a.acme/data' });
  const orch = new Orchestrator({ pauses: NO_PAUSES,
    accumulate: acc, keyring: singleKeyring(new LocalSigner(new Uint8Array(32).fill(7))),
    policy: new HttpPolicyClient({ url: engineUrl, timeoutMs: 3000 }),
    store: new MemoryStore(), resolver: new Resolver(acc), logger: silent, options, ...(pauses ? { pauses } : {}),
  });
  return { acc, orch, tx };
}
const H = (n: number) => n.toString(16).padStart(2, '0').repeat(32);

describe('full pipeline: CERTEN intent → HTTP even-odd engine → vote', () => {
  it('EVEN amountWei → engine approve → Accept vote submitted', async () => {
    const { acc, orch, tx } = pipeline(H(1), certenBody('4000'), { submitRejectVote: true });
    const r = await orch.handle({ txHash: tx, signerUrl: SIGNER });
    expect(r.status).toBe('signed');
    expect(acc.submissions).toHaveLength(1);
    expect((acc.submissions[0] as any).signatures[0].vote).toBeUndefined(); // accept omits vote
  });

  it('ODD amountWei → engine deny → Reject vote submitted', async () => {
    const { acc, orch, tx } = pipeline(H(2), certenBody('4001'), { submitRejectVote: true });
    const r = await orch.handle({ txHash: tx, signerUrl: SIGNER });
    expect(r.status).toBe('rejected');
    expect((acc.submissions[0] as any).signatures[0].vote).toBe('reject');
  });

  it('intent with NO parseable amount → engine fail-closed deny → no accept', async () => {
    const { acc, orch, tx } = pipeline(H(3), certenBody(undefined)); // no submitRejectVote → withhold
    const r = await orch.handle({ txHash: tx, signerUrl: SIGNER });
    expect(r.status).toBe('rejected');
    expect(acc.submissions).toHaveLength(0);
  });

  it('the decoded amountWei is what the engine actually gated on', async () => {
    // huge even wei beyond Number.MAX_SAFE_INTEGER must still approve (BigInt parity end-to-end)
    const { orch, tx } = pipeline(H(4), certenBody('90071992547409910'), { submitRejectVote: true });
    expect((await orch.handle({ txHash: tx, signerUrl: SIGNER })).status).toBe('signed');
    const { orch: orch2, tx: tx2 } = pipeline(H(5), certenBody('90071992547409911'), { submitRejectVote: true });
    expect((await orch2.handle({ txHash: tx2, signerUrl: SIGNER })).status).toBe('rejected');
  });

  it('multi-leg ALL even → approve (all-or-nothing)', async () => {
    const { orch, tx } = pipeline(H(7), certenBody('4000', '4002', '6'), { submitRejectVote: true });
    expect((await orch.handle({ txHash: tx, signerUrl: SIGNER })).status).toBe('signed');
  });

  it('multi-leg with ONE odd leg → whole intent rejected (all-or-nothing)', async () => {
    const { acc, orch, tx } = pipeline(H(8), certenBody('4000', '4001'), { submitRejectVote: true }); // leg1 odd
    const r = await orch.handle({ txHash: tx, signerUrl: SIGNER });
    expect(r.status).toBe('rejected');
    expect((acc.submissions[0] as any).signatures[0].vote).toBe('reject');
  });

  it('SR8 pause → withholds signature even when the engine approves', async () => {
    const pauses = memoryPauseStore([derivedSeat(SIGNER)]);
    await pauses.set({ scope: 'seat', id: derivedSeat(SIGNER), by: 'seat:fic-operator', reason: 'FICTIONAL: stop signing now' });
    const { acc, orch, tx } = pipeline(H(6), certenBody('4000'), undefined, pauses);
    const r = await orch.handle({ txHash: tx, signerUrl: SIGNER });
    expect(r.status).toBe('awaiting_policy');
    expect(r.lastError).toBe('paused');
    expect(acc.submissions).toHaveLength(0);
    // resume → now it signs
    await pauses.resume({ scope: 'seat', id: derivedSeat(SIGNER), by: 'seat:fic-operator', reason: 'FICTIONAL: resume signing' });
    const r2 = await orch.handle({ txHash: tx, signerUrl: SIGNER });
    expect(r2.status).toBe('signed');
    expect(acc.submissions).toHaveLength(1);
  });
});
