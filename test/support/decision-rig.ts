/**
 * VR C11 WP2: one pending transaction through the real orchestrator and a real HTTP policy client, for the tests that look at what a decision service receives.
 * Loopback only; the node is a mock that holds the transaction under its own hash; FICTIONAL accounts.
 */
import type { KernelControlCheck } from '../../src/kernel-control.js';
import { kernelControlOfToday } from './kernel-list.js';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import pino from 'pino';
import { MockAccumulateClient } from '../../src/accumulate/client.js';
import { Orchestrator, type OrchestratorOptions } from '../../src/orchestrator.js';
import { MockPolicyClient, type PolicyClient } from '../../src/policy/policy.js';
import { Resolver, type ResolveResult } from '../../src/resolver.js';
import { singleKeyring } from '../../src/signer/keyring.js';
import { LocalSigner } from '../../src/signer/signer.js';
import { MemoryStore, type Store } from '../../src/store/store.js';
import type { Decision, PolicyRequest } from '../../src/types.js';
import { hashOf } from './honest-tx.js';
import { NOW_S, type RawTx } from './kernel-entry.js';
import { NO_PAUSES } from './no-pauses.js';

export const RIG_PAGE = 'acc://fic-seat.acme/book/1';

export interface RigOptions {
  kernelControl?: KernelControlCheck;
  decision?: Decision['decision']; policy?: PolicyClient; nowS?: number; options?: OrchestratorOptions; store?: Store; page?: string;
  /** the resolver's answer, changed: a resolver that lets something through which the real one stops */
  tamper?: (r: ResolveResult) => ResolveResult;
}

export async function decide(tx: RawTx, o: RigOptions = {}) {
  const acc = new MockAccumulateClient();
  const txHash = hashOf(tx);
  const page = o.page ?? RIG_PAGE;
  acc.addPending(txHash, { rawTransaction: tx, body: tx.body, principal: String(tx.header['principal'] ?? '') });
  const asked: PolicyRequest[] = [];
  const inner = o.policy ?? new MockPolicyClient({ decision: o.decision ?? 'approve', reason: 'FICTIONAL engine' });
  const policy: PolicyClient = { decide: (r) => { asked.push(structuredClone(r)); return inner.decide(r); } };
  const store = o.store ?? new MemoryStore();
  const log: string[] = [];
  const real = new Resolver(acc);
  const resolver = o.tamper ? { resolve: async (ref: Parameters<Resolver['resolve']>[0]) => o.tamper!(await real.resolve(ref)) } as Resolver : real;
  const orch = new Orchestrator({
    pauses: NO_PAUSES, kernelControl: o.kernelControl ?? kernelControlOfToday(), accumulate: acc, keyring: singleKeyring(new LocalSigner(new Uint8Array(32).fill(7)), page), policy, store, resolver,
    logger: pino({ level: 'trace' }, { write: (s: string) => { log.push(s); } }), now: () => (o.nowS ?? NOW_S) * 1000, ...(o.options ? { options: o.options } : {}),
  });
  const run = () => orch.handle({ txHash, signerUrl: page });
  const out = await run();
  return { txHash, out, asked, request: asked[0]!, store, acc, log, run };
}

/** What JSON on a wire makes of a value. */
export const wire = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T;

const servers: http.Server[] = [];
export const closeServers = (): void => { for (const s of servers.splice(0)) s.close(); };
export async function listenOn(server: http.Server): Promise<string> {
  servers.push(server);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}
