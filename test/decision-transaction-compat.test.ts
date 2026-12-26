/**
 * VR C11 WP2: a decision service that does not know `transaction` or `transactionNotSent` goes on working. The Console's side is the real HTTP service, wire
 * checks and revision fingerprint, of its origin/main 1189dab and of the branch that reads kernel intents (byte copies, test/support/console/PIN.json); the engine is examples/policy-engine.mjs itself.
 */
import { spawn, type ChildProcess } from 'node:child_process';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import { afterAll, afterEach, describe, expect, it } from 'vitest';
import { DECISION_REQUEST_MAX_BYTES } from '../src/binding/decision-transaction.js';
import { HttpPolicyClient } from '../src/policy/policy.js';
import type { PolicyRequest } from '../src/types.js';
import * as branchPrint from './support/console/kernel/review/fingerprint.js';
import * as branchParse from './support/console/kernel/review/parse.js';
import { storable } from './support/console/kernel/review/storable.js';
import * as branchTransport from './support/console/kernel/service/transport.js';
import * as mainPrint from './support/console/main/review/fingerprint.js';
import * as mainParse from './support/console/main/review/parse.js';
import * as mainTransport from './support/console/main/service/transport.js';
import { decide } from './support/decision-rig.js';
import { NOW_S, kernelTx, writeOf, type RawTx } from './support/kernel-entry.js';

const OPEN = { notAfter: NOW_S + 3600 };
const plain = (data: string[], header: Record<string, unknown> = {}): RawTx => writeOf(data, 'acc://fic-harbor.acme/data', header);
const CASES: Array<[string, RawTx, 'transaction' | 'transactionNotSent']> = [
  ['a kernel payment', kernelTx([OPEN]), 'transaction'],
  ['16 legs', kernelTx(Array.from({ length: 16 }, (_, i) => ({ ...OPEN, chainId: i + 1 }))), 'transaction'],
  ['the largest data write', plain(['ab'.repeat(10_240), 'cd'.repeat(10_100)]), 'transaction'],
  ['a data write that does not fit', plain(['ab'], { memo: '\u0001'.repeat(9_000) }), 'transactionNotSent'],
];

const services: Array<{ close(): Promise<void> }> = [];
const CONSOLES = [
  ['origin/main', { ...mainPrint, ...mainParse, ...mainTransport }],
  ['the branch that reads kernel intents', { ...branchPrint, ...branchParse, ...branchTransport }],
] as const;
const kids: ChildProcess[] = [];
afterEach(async () => { for (const s of services.splice(0)) await s.close(); });
afterAll(() => { for (const k of kids) k.kill('SIGKILL'); });

describe.each(CONSOLES)('the Console of %s', (_c, { createPolicyService, parsePolicyRequest, TRANSPORT_DEFAULTS, fingerprint }) => {
  it.each(CASES)('%s: taken, parsed without a problem, answered; the vote is cast', async (_n, tx, member) => {
    const got: PolicyRequest[] = [];
    const service = createPolicyService({
      secret: 'fic-secret',
      decide: (_raw, parsed) => {
        const p = parsePolicyRequest(parsed);
        if (!p.ok) return { decision: 'deny', reason: p.problems.join('; ') };
        got.push(p.request as PolicyRequest);
        return { decision: 'approve' };
      },
    });
    services.push(service);
    const base = await service.listen(0, '127.0.0.1');
    const r = await decide(tx, { policy: new HttpPolicyClient({ url: base.replace(/\/$/, '').replace(TRANSPORT_DEFAULTS.path, '') + TRANSPORT_DEFAULTS.path, hmacSecret: 'fic-secret' }) });
    expect([r.out.status, r.acc.submissions.length]).toEqual(['signed', 1]);
    expect(got).toEqual([JSON.parse(JSON.stringify(r.request))]);
    expect(got[0]).toHaveProperty(member);
  });
  it('the signer\'s limit is the Console\'s: it answers 413 to one byte more', () => { expect(DECISION_REQUEST_MAX_BYTES).toBe(TRANSPORT_DEFAULTS.maxBodyBytes); });
  it.each(CASES)('%s: the next poll, or another page\'s, is not a new revision', async (_n, tx) => {
    const a = await decide(tx, { decision: 'pending' });
    await a.run();
    const b = await decide(tx, { decision: 'pending', page: 'acc://fic-another-seat-with-a-longer-name.acme/book/1' });
    expect(new Set([a.asked[0]!, a.asked[1]!, b.request].map((q) => fingerprint(q as never))).size).toBe(1);
  });
});

describe('the branch that reads kernel intents', () => {
  it.each(CASES)('%s: kept as it was sent; a kernel intent, and nothing else, is another revision than on origin/main', async (n, tx) => {
    const { request } = await decide(tx, { decision: 'pending' });
    expect(storable(request as never)).toBe(request);
    const same = branchPrint.fingerprint(request as never) === mainPrint.fingerprint(request as never);
    expect(same).toBe(n !== 'a kernel payment' && n !== '16 legs');
  });
});

describe('the reference engine', () => {
  it('approves and denies a request that carries it', async () => {
    const free = http.createServer();
    const port = await new Promise<number>((r) => free.listen(0, '127.0.0.1', () => r((free.address() as AddressInfo).port)));
    await new Promise((r) => free.close(r));
    const child = spawn(process.execPath, [join(import.meta.dirname, '..', 'examples', 'policy-engine.mjs')], { env: { ...process.env, POLICY_MODE: 'parity', PORT: String(port) }, stdio: ['ignore', 'pipe', 'pipe'] });
    kids.push(child);
    await new Promise<void>((ok, no) => { child.on('error', no); child.on('exit', () => no(new Error('engine exited'))); child.stdout!.on('data', (b: Buffer) => { if (b.toString().includes('listening on')) ok(); }); });
    const client = new HttpPolicyClient({ url: `http://127.0.0.1:${port}/decision` });
    const statuses: unknown[] = [];
    for (const [value, status] of [['4000', 'approve'], ['4001', 'deny']] as const) {
      const { request } = await decide(kernelTx([OPEN]), { decision: 'pending' });
      expect(request.transaction).toBeDefined();
      statuses.push([(await client.decide({ ...request, value, values: [value] })).decision, status]);
    }
    expect(statuses).toEqual([['approve', 'approve'], ['deny', 'deny']]);
  });
});
