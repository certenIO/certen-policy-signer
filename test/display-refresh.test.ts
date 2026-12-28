/**
 * VR C11 last look, finding 1: a kernel intent whose request an older signer stored with a shorter display. The next poll stores the display this version
 * makes, a person's approve works again, and an approval that an officer gave on the old display does not count for the new one: it is asked for again.
 * Driven through the orchestrator (the poll) and `buildOfficerIntake` over one store and one fake node. Keys are made in memory; every name is FICTIONAL.
 */
import { nodeVotes } from './support/node-votes.js';
import { createHash, generateKeyPairSync, sign as nodeSign, type KeyObject } from 'node:crypto';
import { mkdtempSync, readFileSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import pino from 'pino';
import { afterEach, describe, expect, it } from 'vitest';
import type { AuthorityVotes, AccumulateClient, ChainSignature } from '../src/accumulate/client.js';
import { RawAccumulateClient } from '../src/accumulate/raw-client.js';
import { bytesToHex, concatBytes, hexToBytes } from '../src/accumulate/signing.js';
import { memoryPauseStore } from '../src/binding/pause-store.js';
import type { Config } from '../src/config.js';
import type { DecoderRegistry } from '../src/decode/registry.js';
import { tclSummaryV1, type DisplayPair } from '../src/display.js';
import { buildOfficerIntake } from '../src/intake-only.js';
import { officerAuthMessage } from '../src/officer/auth.js';
import { countedSignatures, tallyPage } from '../src/officer/landed.js';
import { readPage } from '../src/ops/rotate.js';
import { Orchestrator } from '../src/orchestrator.js';
import { MockPolicyClient } from '../src/policy/policy.js';
import { Resolver } from '../src/resolver.js';
import { createServer } from '../src/server.js';
import { MapKeyring, noKeyKeyring } from '../src/signer/keyring.js';
import { LocalSigner } from '../src/signer/signer.js';
import { FileStore, MemoryStore, humanRecordId, type Store } from '../src/store/store.js';
import type { Decision, PolicyRequest } from '../src/types.js';
import { hashOf } from './support/honest-tx.js';
import { kernelTx, writeOf, type RawTx } from './support/kernel-entry.js';
import { NO_PAUSES } from './support/no-pauses.js';

const BOOK = 'acc://fict-refresh.acme/book';
const SEAT = `${BOOK}/2`; // the policy key's page
const PEOPLE = `${BOOK}/3`; // three officers, two must sign
const sha = (b: Uint8Array) => new Uint8Array(createHash('sha256').update(b).digest());

interface Officer { priv: KeyObject; raw: Uint8Array; keyHash: string }
const officer = (): Officer => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const raw = new Uint8Array(Buffer.from((publicKey.export({ format: 'jwk' }) as { x: string }).x, 'base64url'));
  return { priv: privateKey, raw, keyHash: bytesToHex(sha(raw)) };
};
const [ann, ben, cem] = [officer(), officer(), officer()];
const signed = (o: Officer, m: Uint8Array) => new Uint8Array(nodeSign(null, m, o.priv));

class Node {
  tx: RawTx = kernelTx([{ notAfter: Math.floor(Date.now() / 1000) + 3600 }]);
  hash = '';
  sigs: ChainSignature[] = [];
  submitted = 0;
  readable = true;
  /** As Accumulate's executor does (v2 sig_user.go, sig_common.go addSignature): every signature stays in the history, one of a key is active, the last. */
  lastUsed = new Map<string, number>();
  active = new Map<string, string>();
  delivered = false;
  /** the version of every page */
  version = 1;
  constructor(tx?: RawTx) { if (tx) this.tx = tx; else this.tx.header['memo'] = 'rent for May'; this.hash = hashOf(this.tx); }
  async query(url: string) {
    const keys = url.toLowerCase() === PEOPLE ? [ann, ben, cem].map((o) => ({ publicKeyHash: o.keyHash })) : [{ publicKeyHash: 'cc'.repeat(32) }];
    return { account: { type: 'keyPage', url, version: this.version, acceptThreshold: url.toLowerCase() === PEOPLE ? 2 : 1, keys } };
  }
  async getPendingTx() { return { found: true, principal: String(this.tx.header['principal']), body: this.tx.body, rawTransaction: structuredClone(this.tx) }; }
  async getSignerInfo() { return { version: this.version, lastUsedOn: Math.max(0, ...this.lastUsed.values()) }; }
  /** the node says yes to the next signature and it never comes on the chain */
  lose = false;
  take(keyHash: string, vote: string, timestamp: number) {
    this.lastUsed.set(keyHash, timestamp); this.active.set(keyHash, vote);
    this.delivered = [...this.active.values()].filter((v) => v === 'approve').length >= 2;
  }
  async listPendingForSigner() { return []; }
  async listPendingViaSignatureChain() { return []; }
  async getTxSignatures() { return this.readable ? { status: 'pending', delivered: false, signatures: [...this.sigs] } : { status: 'unknown', delivered: false, signatures: [], unavailable: true }; }
  /** the record shows the vote of a book as soon as the page has given it, or not yet */
  votesShown = true;
  async getAuthoritySignatures(): Promise<AuthorityVotes> {
    if (!this.readable) return { delivered: false, votes: [], unavailable: 'FICTIONAL node down' };
    return this.votesShown ? nodeVotes(this.sigs, (page) => readPage(this as unknown as RawAccumulateClient, page)) : { delivered: false, votes: [] };
  }
  async submit(env: any) {
    this.submitted++;
    const s = env.signatures[0];
    const [publicKeyHash, vote, timestamp] = [bytesToHex(sha(hexToBytes(s.publicKey))), s.vote === 'reject' || s.vote === 1 ? 'reject' as const : 'approve' as const, Number(s.timestamp)];
    const last = this.lastUsed.get(publicKeyHash) ?? 0;
    if (last >= timestamp) return { ok: false, code: 'badTimestamp', error: `invalid timestamp: have ${last}, got ${timestamp}` };
    if (this.lose) { this.lose = false; return { ok: true }; }
    this.take(publicKeyHash, vote, timestamp);
    this.sigs.push({ type: s.type, publicKeyHash, delegators: [], hops: [], signer: String(s.signer), vote, timestamp, signerVersion: Number(s.signerVersion) });
    return { ok: true };
  }
}

const call = (port: number, path: string, headers: Record<string, string>, body: unknown, method = 'POST') => new Promise<{ status: number; json: any }>((resolve, reject) => {
  const r = http.request({ host: '127.0.0.1', port, method, path, headers: { 'content-type': 'application/json', ...headers } }, (res) => {
    let t = ''; res.on('data', (c) => (t += c)); res.on('end', () => resolve({ status: res.statusCode!, json: t ? JSON.parse(t) : null }));
  });
  r.on('error', reject); r.end(JSON.stringify(body));
});

const servers: http.Server[] = [];
afterEach(() => { for (const s of servers.splice(0)) s.close(); });

/** One signer process: `human` pages have no key, the seat page has one and its engine leaves the approval to people. */
async function signer(node: Node, store: Store, o: { human?: boolean; keyed?: boolean; seat?: () => Decision } = { human: true }) {
  const asked: PolicyRequest[] = [];
  const logs: Array<Record<string, unknown>> = [];
  const logger = pino({ level: 'info' }, { write: (l: string) => { logs.push(JSON.parse(l)); } });
  const policy = new MockPolicyClient((r) => {
    asked.push(r);
    if (r.signerUrl === SEAT) return (o.seat ?? (() => ({ decision: 'pending', reason: 'awaiting_personal_signature', evidence: { deviceSignature: { accepted: true } } })))();
    return { decision: 'approve', reason: 'FICTIONAL rule' };
  });
  const acc = node as unknown as AccumulateClient;
  const orch = new Orchestrator({
    pauses: NO_PAUSES, accumulate: acc, policy, store, resolver: new Resolver(acc), logger, options: { submitRejectVote: true },
    readPage: (page) => readPage(node as unknown as RawAccumulateClient, page),
    keyring: o.keyed ? new MapKeyring([{ page: SEAT, book: BOOK, signer: new LocalSigner(new Uint8Array(32).fill(5)) }] as never) : noKeyKeyring('FICTIONAL: no key here'),
    ...(o.human ? { humanOnlyPages: [PEOPLE] } : {}), peoplesPages: [PEOPLE],
  });
  const cfg = { officer_intake: { enabled: true, human_pages: [PEOPLE], landed_timeout_ms: 300 }, decoders: { labels: {}, evm_abi: [] }, kernel: {}, relay: { evm: [], timeout_ms: 1000 } } as unknown as Config;
  const intake = buildOfficerIntake(cfg, node as unknown as RawAccumulateClient, store, {} as DecoderRegistry, logger, (h, a, raw) => orch.judgeKernelAgain(h, a, raw), (h) => orch.refreshStoredDisplay(h));
  await intake.restore();
  const server = createServer({ officerIntake: intake.handle, orchestrator: orch, store, keyring: {} as any, accumulate: {} as any, pause: memoryPauseStore(), logger });
  servers.push(server);
  const port = await new Promise<number>((r) => server.listen(0, '127.0.0.1', () => r((server.address() as { port: number }).port)));
  const PREP = '/relay/officer-signature/prepare';
  const prepare = (who: Officer, vote = 'approve') => {
    const ts = String(Date.now());
    return call(port, PREP, { 'x-officer-auth': `v1 key=${bytesToHex(who.raw)},ts=${ts},sig=${bytesToHex(signed(who, officerAuthMessage('POST', PREP, ts)))}` }, { ref: node.hash, page: PEOPLE, vote });
  };
  const send = (who: Officer, p: { json: any }) => call(port, '/relay/officer-signature', {}, { prepareId: p.json.prepareId, signature: bytesToHex(signed(who, sha(concatBytes(hexToBytes(p.json.sigMdHash), hexToBytes(p.json.txHash))))) });
  return {
    asked, logs, prepare, send,
    view: (who: Officer) => {
      const [ts, path] = [String(Date.now()), `/relay/officer/pending/${node.hash}`];
      return call(port, path, { 'x-officer-auth': `v1 key=${bytesToHex(who.raw)},ts=${ts},sig=${bytesToHex(signed(who, officerAuthMessage('GET', path, ts)))}` }, undefined, 'GET');
    },
    poll: (page = PEOPLE) => orch.handle({ txHash: node.hash, signerUrl: page }),
    sign: async (who: Officer, vote = 'approve') => { const p = await prepare(who, vote); return p.status === 200 ? send(who, p) : p; },
  };
}

/** Rewrite the stored request as an older signer left it: without the memo line, and with the digest of what it showed. */
async function asOldSigner(store: Store, key: string): Promise<PolicyRequest> {
  const now = (await store.getPolicyRequest(key))!;
  const display = now.display!.filter(([label]) => !label.startsWith('Memo')) as DisplayPair[];
  expect(display).toHaveLength(now.display!.length - 1);
  const old = { ...now, display, summaryHash: tclSummaryV1(display) };
  await store.savePolicyRequest(old, key);
  return old;
}
/** An approve that the older signer sent for `who`: on the chain, and in the intake's state without the digest it was given on. */
async function approvedOnOld(node: Node, store: Store, who: Officer): Promise<void> {
  const timestamp = (Date.now() + 5_000) * 1000;
  node.take(who.keyHash, 'approve', timestamp); // a clock ahead of ours: the next signature of this key must still be later
  node.sigs.push({ type: 'ed25519', publicKeyHash: who.keyHash, delegators: [], hops: [], signer: PEOPLE, vote: 'approve', timestamp, signerVersion: 1 });
  await store.saveIntakeRecord('submission', `old-${who.keyHash.slice(0, 6)}`, { prepareId: `old-${who.keyHash.slice(0, 6)}`, txHash: node.hash, keyHash: who.keyHash, page: PEOPLE, delegators: [], vote: 'approve', submittedAt: Date.now() - 60_000 });
}
const outcome = (r: { status: number; json: any }) => [r.status, r.json.error ?? r.json.status];

describe('a request that an older signer stored, waiting for a person', () => {
  async function waiting(store: Store = new MemoryStore()) {
    const node = new Node();
    const key = humanRecordId(node.hash, PEOPLE);
    expect((await (await signer(node, store)).poll()).status).toBe('awaiting_human');
    const full = (await store.getPolicyRequest(key))!;
    return { node, store, key, full, old: await asOldSigner(store, key) };
  }

  it('is refused until the poll, which stores the whole display; then an approve works. The engine is not asked again by the poll', async () => {
    const w = await waiting();
    const s = await signer(w.node, w.store);
    expect(outcome(await s.prepare(ann))).toEqual([409, 'kernel_display_incomplete']);
    expect((await s.poll()).status).toBe('awaiting_human');
    expect(s.asked).toHaveLength(0);
    expect(await w.store.getPolicyRequest(w.key)).toEqual(w.full); // same question, same id: only what it shows was made again
    const p = await s.prepare(ann);
    expect([p.status, p.json.summaryHash]).toEqual([200, w.full.summaryHash]);
    expect(outcome(await s.send(ann, p))).toEqual([200, 'landed']);
    expect(outcome(await s.sign(ben))).toEqual([200, 'landed']);
    expect((await w.store.get(w.key))?.status).toBe('signed');
  });

  it('the audit trail says what changed and why, and two more polls write nothing', async () => {
    const w = await waiting();
    const s = await signer(w.node, w.store);
    await s.poll();
    const change = { from: w.old.summaryHash, to: w.full.summaryHash, reason: expect.stringContaining('asked for again'), approvedBefore: [] };
    expect((await w.store.get(w.key))?.displayChanges).toEqual([expect.objectContaining(change)]);
    expect(s.logs.filter((l) => l.audit === 'stored_display_changed')).toEqual([expect.objectContaining({ from: change.from, to: change.to })]);
    let writes = 0;
    const [save, update] = [w.store.savePolicyRequest.bind(w.store), w.store.update.bind(w.store)];
    w.store.savePolicyRequest = async (...a) => { writes++; return save(...a); };
    w.store.update = async (...a) => { writes++; return update(...a); };
    await s.poll(); await s.poll();
    expect(writes).toBe(0);
    expect((await w.store.get(w.key))?.displayChanges).toHaveLength(1);
  });

  it('one approval given on the old display: the second officer cannot complete it until the first has approved again', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'c11-refresh-'));
    const w = await waiting(new FileStore(join(dir, 'state.json')));
    await approvedOnOld(w.node, w.store, ann);
    const store = new FileStore(join(dir, 'state.json')); // the upgrade is a restart
    const s = await signer(w.node, store);
    await s.poll();
    expect((await store.get(w.key))?.displayChanges?.[0]?.approvedBefore).toEqual([ann.keyHash]);
    const refused = await s.prepare(ben);
    expect(outcome(refused)).toEqual([409, 'approval_asked_again']);
    expect(refused.json.approveAgain).toEqual([ann.keyHash]);
    expect(refused.json.reason).toContain('what is shown for this payment has changed');
    expect(w.node.submitted).toBe(0);
    expect(outcome(await s.sign(ann))).toEqual([200, 'landed']);
    expect((await store.get(w.key))?.status).toBe('awaiting_human');
    expect([w.node.sigs.length, w.node.active.size, w.node.delivered]).toEqual([2, 1, false]); // both are in the history, one counts
    const again = await signer(w.node, new FileStore(join(dir, 'state.json'))); // what ann saw is remembered over a restart
    expect(outcome(await again.sign(ben))).toEqual([200, 'landed']);
    expect([w.node.submitted, w.node.delivered]).toEqual([2, true]);
  });

  it('near misses: a reject is not held back, and neither is an approve when the old one never came on the chain', async () => {
    const w = await waiting();
    await approvedOnOld(w.node, w.store, ann);
    const s = await signer(w.node, w.store);
    await s.poll();
    expect(outcome(await s.sign(ben, 'reject'))).toEqual([200, 'landed']);
    const v = await waiting();
    await approvedOnOld(v.node, v.store, ann);
    v.node.sigs = [];
    const t = await signer(v.node, v.store);
    await t.poll();
    expect(outcome(await t.sign(ben))).toEqual([200, 'landed']);
  });

  it('an officer who approved the old display and has refused since is not asked to approve again: the last vote of a key is the one that counts', async () => {
    const w = await waiting();
    await approvedOnOld(w.node, w.store, ann);
    const s = await signer(w.node, w.store);
    await s.poll();
    expect(outcome(await s.sign(ann, 'reject'))).toEqual([200, 'landed']);
    expect(outcome(await s.sign(ben))).toEqual([200, 'landed']);
    expect(w.node.delivered).toBe(false);
  });

  it('a later vote that was sent and lost replaces nothing: the old approval still holds the others, and nobody is told that it landed', async () => {
    for (const vote of ['reject', 'approve']) {
      const w = await waiting();
      await approvedOnOld(w.node, w.store, ann);
      const s = await signer(w.node, w.store);
      await s.poll();
      w.node.lose = true;
      expect(outcome(await s.sign(ann, vote))).toEqual([200, 'submitted']);
      const refused = await s.sign(ben);
      expect([outcome(refused), refused.json.approveAgain, w.node.delivered]).toEqual([[409, 'approval_asked_again'], [ann.keyHash], false]);
      expect(outcome(await s.sign(ann, vote))).toEqual([200, 'landed']); // and when it lands, it counts
      expect(outcome(await s.sign(ben))).toEqual([200, 'landed']);
      expect(w.node.delivered).toBe(vote === 'approve');
    }
  });

  it('an officer whose own old approval was lost is held by another one that is on the chain', async () => {
    const w = await waiting();
    await approvedOnOld(w.node, w.store, ben);
    w.node.sigs = []; w.node.active.clear(); w.node.lastUsed.clear();
    await approvedOnOld(w.node, w.store, ann);
    const s = await signer(w.node, w.store);
    await s.poll();
    const refused = await s.sign(ben);
    expect([outcome(refused), refused.json.approveAgain, w.node.delivered]).toEqual([[409, 'approval_asked_again'], [ann.keyHash], false]);
  });

  it('an old approval for another authority of the payment holds too; one that is final there cannot be asked for again, and is named so', async () => {
    const other = 'acc://fict-other.acme/book/1';
    for (const threshold of [2, 1]) {
      const w = await waiting();
      await approvedOnOld(w.node, w.store, ann);
      w.node.sigs[0]!.signer = other; w.node.active.clear();
      const [rec] = await w.store.listIntakeRecords('submission');
      await w.store.saveIntakeRecord('submission', String(rec!.prepareId), { ...rec, page: other });
      const query = w.node.query.bind(w.node);
      w.node.query = async (url) => (url === other ? { account: { type: 'keyPage', url, version: 1, acceptThreshold: threshold, keys: [ann, cem].map((o) => ({ publicKeyHash: o.keyHash })) } } : query(url));
      const s = await signer(w.node, w.store);
      await s.poll();
      expect(outcome(await s.prepare(ben))).toEqual([409, threshold === 2 ? 'approval_asked_again' : 'earlier_approval_final']);
      expect((await s.prepare(ben, 'reject')).status).toBe(200);
      w.node.query = async (url) => { if (url === other) throw new Error('FICTIONAL node down'); return query(url); };
      expect(outcome(await s.prepare(ben))).toEqual([503, 'signatures_unreadable']);
    }
  });

  it('an earlier approval is final only when the network records the vote of the book, never because the signatures add up to one', async () => {
    const w = await waiting();
    await approvedOnOld(w.node, w.store, ann);
    await approvedOnOld(w.node, w.store, ben);
    const s = await signer(w.node, w.store);
    w.node.votesShown = false;
    await s.poll();
    const open = await s.prepare(cem);
    expect(outcome(open)).toEqual([409, 'earlier_approval_not_known']);
    expect(open.json.reason).toMatch(/not known .* try again in a minute.* refused and sent again/);
    w.node.votesShown = true;
    expect(outcome(await s.prepare(cem))).toEqual([409, 'earlier_approval_final']);
    expect((await s.prepare(cem, 'reject')).status).toBe(200);
  });

  it('another page of the book gave the vote: an old approval that was one of two here made nothing, and is not blamed', async () => {
    const w = await waiting();
    await approvedOnOld(w.node, w.store, ann);
    const s = await signer(w.node, w.store);
    await s.poll();
    expect(outcome(await s.prepare(ben))).toEqual([409, 'approval_asked_again']);
    w.node.getAuthoritySignatures = async () => ({ delivered: false, votes: [{ origin: SEAT, authority: BOOK, delegators: [], vote: 'accept', historical: false }] });
    expect((await s.prepare(ben)).status).toBe(200);
  });

  it('an earlier approval on a page that has changed since: whether it counts is not known, and nobody guesses', async () => {
    const w = await waiting();
    await approvedOnOld(w.node, w.store, ann);
    w.node.version = 2;
    const s = await signer(w.node, w.store);
    await s.poll();
    expect(outcome(await s.prepare(ben))).toEqual([409, 'earlier_approval_not_known']);
    expect((await s.prepare(ben, 'reject')).status).toBe(200);
    expect((await w.store.get(w.key))).toMatchObject({ status: 'awaiting_human', lastError: expect.stringContaining('votes_not_known: ') });
    expect((await w.store.get(w.key))?.humanSignatures).toBeUndefined();
  });

  it('an old approval that has no timestamp on the record is still an old approval', async () => {
    const w = await waiting();
    await approvedOnOld(w.node, w.store, ann);
    const [rec] = await w.store.listIntakeRecords('submission');
    await w.store.saveIntakeRecord('submission', String(rec!.prepareId), { ...rec, timestamp: w.node.sigs[0]!.timestamp });
    delete w.node.sigs[0]!.timestamp;
    const s = await signer(w.node, w.store);
    await s.poll();
    expect(outcome(await s.prepare(ben))).toEqual([409, 'approval_asked_again']);
  });

  it('an old approval that went through a page of a delegate that cannot be read: it cannot be told whether it counts', async () => {
    const [below, book] = ['acc://fict-below.acme/book/1', 'acc://fict-below.acme/book'];
    const w = await waiting();
    await approvedOnOld(w.node, w.store, ann);
    Object.assign(w.node.sigs[0]!, { signer: below, delegators: [PEOPLE], hops: [PEOPLE] });
    const [rec] = await w.store.listIntakeRecords('submission');
    await w.store.saveIntakeRecord('submission', String(rec!.prepareId), { ...rec, page: below, delegators: [PEOPLE] });
    let readable = false;
    const query = w.node.query.bind(w.node);
    w.node.query = async (url): Promise<any> => {
      if (url === below && !readable) throw new Error('FICTIONAL node down');
      if (url === below) return { account: { type: 'keyPage', url, version: 1, acceptThreshold: 1, keys: [{ publicKeyHash: ann.keyHash }] } };
      const page = await query(url);
      return url === PEOPLE ? { account: { ...page.account, keys: [{ publicKeyHash: ben.keyHash }, { publicKeyHash: cem.keyHash }, { delegate: book }] } } : page;
    };
    const s = await signer(w.node, w.store);
    await s.poll();
    expect(outcome(await s.prepare(ben))).toEqual([503, 'signatures_unreadable']);
    readable = true;
    expect(outcome(await s.prepare(ben))).toEqual([409, 'approval_asked_again']);
  });

  it('the old approval of the same key on ANOTHER page is not the one this officer is about to replace', async () => {
    const other = 'acc://fict-other.acme/book/1';
    const w = await waiting();
    await approvedOnOld(w.node, w.store, ann);
    w.node.sigs[0]!.signer = other;
    const [rec] = await w.store.listIntakeRecords('submission');
    await w.store.saveIntakeRecord('submission', String(rec!.prepareId), { ...rec, page: other });
    const query = w.node.query.bind(w.node);
    w.node.query = async (url) => (url === other ? { account: { type: 'keyPage', url, version: 1, acceptThreshold: 2, keys: [ann, cem].map((o) => ({ publicKeyHash: o.keyHash })) } } : query(url));
    const s = await signer(w.node, w.store);
    await s.poll();
    const refused = await s.prepare(ann);
    expect([outcome(refused), refused.json.approveAgain]).toEqual([[409, 'approval_asked_again'], [ann.keyHash]]);
  });

  it('a changed name in the display alone is a change: an approve prepared before it is not submitted', async () => {
    const w = await waiting();
    await w.store.savePolicyRequest(w.full, w.key);
    const s = await signer(w.node, w.store);
    const p = await s.prepare(ann);
    const display = [...w.full.display!, ['Payee name', 'another'] as DisplayPair];
    await w.store.savePolicyRequest({ ...w.full, display, summaryHash: tclSummaryV1(display) }, w.key);
    expect([p.status, outcome(await s.send(ann, p)), w.node.submitted]).toEqual([200, [409, 'display_changed'], 0]);
  });

  it('a store that fails between the note and the display: the change is noted once', async () => {
    const w = await waiting();
    const save = w.store.savePolicyRequest.bind(w.store);
    w.store.savePolicyRequest = async () => { throw new Error('FICTIONAL disk'); };
    await expect((await signer(w.node, w.store)).poll()).rejects.toThrow('FICTIONAL disk');
    w.store.savePolicyRequest = save;
    await (await signer(w.node, w.store)).poll();
    expect((await w.store.get(w.key))?.displayChanges).toHaveLength(1);
    expect(await w.store.getPolicyRequest(w.key)).toEqual(w.full);
  });

  it('a real node: one key voted three times on one pending transaction, all three are in the answer, and its seat is counted once', async () => {
    const { result } = JSON.parse(readFileSync(new URL('./fixtures/kermit-80e3bb92-one-key-three-votes.json', import.meta.url), 'utf8'));
    const page = 'acc://fdb-compliance-tcl98.acme/book/2';
    const client = new RawAccumulateClient('http://127.0.0.1:1/v3', pino({ level: 'silent' }));
    client.query = async () => result;
    const all = await client.getTxSignatures('80e3bb9252f297d157b16936fb1b3731b1d09dfdb26bbfd8a1f0d2e53d231209', 'acc://fdb-registry-tcl98.acme/data');
    const key = all.signatures.find((x) => x.signer === page)!.publicKeyHash;
    expect(all.delivered).toBe(true);
    expect(all.signatures.filter((x) => x.publicKeyHash === key).map((x) => x.vote)).toEqual(['approve', 'reject', 'approve']);
    const st = { version: 2, threshold: 1, keyHashes: [key], entries: [{ keyHash: key, delegate: null }] };
    expect((await countedSignatures(all, page, st)).map((x) => [x.seat, x.vote])).toEqual([[`key:${key}`, 'approve']]);
    // the page needs one: its first approve was the book's vote (the principal has exactly one vote of that book, an accept), so the reject changed nothing
    const upTo = (n: number) => ({ ...all, signatures: all.signatures.filter((x) => x.publicKeyHash === key).slice(0, n) });
    expect(await tallyPage(upTo(2), page, st)).toMatchObject({ cast: 'approve', counted: [{ vote: 'approve' }] });
    const votes = await client.getAuthoritySignatures('80e3bb9252f297d157b16936fb1b3731b1d09dfdb26bbfd8a1f0d2e53d231209', 'acc://fdb-registry-tcl98.acme/data');
    expect(votes.votes.filter((v) => v.authority === 'acc://fdb-compliance-tcl98.acme/book' && !v.delegators.length).map((v) => v.vote)).toEqual(['accept']);
    // had the page needed two, each later vote of the key would have replaced the one before
    const two = { ...st, threshold: 2, entries: [...st.entries, { keyHash: 'ee'.repeat(32), delegate: null }] };
    for (const [n, vote] of [[1, 'approve'], [2, 'reject']] as const) {
      const t = await tallyPage(upTo(n), page, two);
      expect([t.cast, t.counted.map((x) => x.vote)]).toEqual([undefined, [vote]]);
    }
  });

  it('when the signatures cannot be read, nobody can say whether an old approval counts: refused, and to be tried again', async () => {
    const w = await waiting();
    await approvedOnOld(w.node, w.store, ann);
    const s = await signer(w.node, w.store);
    await s.poll();
    w.node.readable = false;
    expect(outcome(await s.prepare(ben))).toEqual([503, 'signatures_unreadable']);
    // the signatures can be read, the votes of the books cannot: whether the old approval is final is not known
    w.node.readable = true;
    w.node.getAuthoritySignatures = async () => ({ delivered: false, votes: [], unavailable: 'FICTIONAL node down' });
    expect(outcome(await s.prepare(ben))).toEqual([503, 'signatures_unreadable']);
  });

  it('an approve prepared on the old display is not submitted, before the poll or after it; it is judged again at the last moment', async () => {
    for (const polled of [false, true]) {
      const w = await waiting();
      await w.store.savePolicyRequest(w.full, w.key);
      const p = await (await signer(w.node, w.store)).prepare(ann);
      expect(p.status).toBe(200);
      // the same prepare as the older signer handed it out and kept it
      const [rec] = await w.store.listIntakeRecords('prepare');
      await w.store.saveIntakeRecord('prepare', p.json.prepareId, { ...rec, display: w.old.display, summaryHash: w.old.summaryHash });
      await w.store.savePolicyRequest(w.old, w.key);
      const s = await signer(w.node, w.store);
      if (polled) await s.poll();
      expect(outcome(await s.send(ann, p))).toEqual([409, 'display_changed']);
      expect(w.node.submitted).toBe(0);
    }
  });

  it('a prepare by the second officer is judged again at its signature: an old approval that came on the chain since holds it', async () => {
    const w = await waiting();
    await approvedOnOld(w.node, w.store, ann);
    const late = w.node.sigs.splice(0);
    const s = await signer(w.node, w.store);
    await s.poll();
    const p = await s.prepare(ben);
    expect(p.status).toBe(200);
    w.node.sigs.push(...late);
    expect(outcome(await s.send(ben, p))).toEqual([409, 'approval_asked_again']);
    expect(w.node.submitted).toBe(0);
  });

  it('a read whose transaction is another one changes nothing', async () => {
    const w = await waiting();
    const s = await signer(w.node, w.store);
    w.node.tx = kernelTx([{ notAfter: Math.floor(Date.now() / 1000) + 7200 }]);
    await s.poll();
    expect(await w.store.getPolicyRequest(w.key)).toEqual(w.old);
    expect((await w.store.get(w.key))?.displayChanges).toBeUndefined();
  });

  it('a request that already shows what this version shows is not touched', async () => {
    const node = new Node(writeOf(['7b7d']));
    const store = new MemoryStore();
    const s = await signer(node, store);
    await s.poll(); await s.poll();
    expect((await store.get(humanRecordId(node.hash, PEOPLE)))?.displayChanges).toBeUndefined();
    expect(outcome(await s.sign(ann))).toEqual([200, 'landed']);
    expect(outcome(await s.sign(ben))).toEqual([200, 'landed']);
  });
});

describe('a seat with a policy and people', () => {
  it('held for the people by the engine: the poll asks again with the whole display, and an approval given on the old one is asked for again', async () => {
    const [node, store] = [new Node(), new MemoryStore()];
    expect((await (await signer(node, store, { keyed: true })).poll(SEAT)).status).toBe('awaiting_policy');
    const old = await asOldSigner(store, node.hash);
    await approvedOnOld(node, store, ann);
    const s = await signer(node, store, { keyed: true });
    await s.poll(SEAT); await s.poll(SEAT);
    expect((await store.get(node.hash))?.displayChanges).toEqual([expect.objectContaining({ from: old.summaryHash })]);
    expect(outcome(await s.prepare(ben))).toEqual([409, 'approval_asked_again']);
    expect(outcome(await s.sign(ann))).toEqual([200, 'landed']);
    expect(outcome(await s.sign(ben))).toEqual([200, 'landed']);
    expect((await store.get(node.hash))?.status).toBe('signed');
  });

  /** The payment is final on the node: executed, or rejected. */
  const ends = (node: Node, how: 'executed' | 'failed' = 'executed') => {
    (node as unknown as { getPendingTx: unknown }).getPendingTx = async () => ({ found: true, [how]: true, status: how === 'executed' ? 'delivered' : 'rejected', principal: String(node.tx.header['principal']), body: node.tx.body, rawTransaction: structuredClone(node.tx) });
  };
  /** Two officers sign, both land, and the network has not written the vote of their book yet. */
  async function bothLanded(store: Store, vote = 'approve') {
    const node = new Node();
    const s = await signer(node, store, { keyed: true });
    await s.poll(SEAT);
    node.votesShown = false;
    for (const who of [ann, ben]) expect(outcome(await s.sign(who, vote))).toEqual([200, 'landed']);
    expect((await store.get(node.hash))?.status).toBe('awaiting_policy');
    return { node, s };
  }

  it('the poll finds the payment final before the landing is read again: it ends by the vote of the people\'s page, not as `final`', async () => {
    for (const [vote, how, status] of [['approve', 'executed', 'signed'], ['reject', 'failed', 'rejected']] as const) {
      const store = new MemoryStore();
      const { node, s } = await bothLanded(store, vote);
      node.votesShown = true; ends(node, how);
      const asked = s.asked.length;
      expect((await s.poll(SEAT)).status).toBe(status);
      const rc = (await store.getReceipt(node.hash))!;
      expect(rc).toMatchObject({ vote, signedBy: { page: PEOPLE }, policyEvidence: { personalSignature: { page: PEOPLE, vote, relayedBy: 'this-signer', completingKeyHash: ben.keyHash } } });
      expect([rc.voteNotSubmitted, s.asked.length]).toEqual([undefined, asked]);
      expect((await store.get(node.hash))?.pendingFinal?.outcome).toBe(`personal:${vote}`);
    }
  });

  it('a restart between the landing and the vote: the new process ends it the same way, with the time the signature was sent', async () => {
    const path = join(mkdtempSync(join(tmpdir(), 'c11-race-')), 'state.json');
    const { node } = await bothLanded(new FileStore(path));
    const store = new FileStore(path);
    const again = await signer(node, store, { keyed: true });
    node.votesShown = true; ends(node);
    expect((await again.poll(SEAT)).status).toBe('signed');
    const sent = (await store.listIntakeRecords('submission')).find((x) => x.keyHash === ben.keyHash)!;
    expect(await store.getReceipt(node.hash)).toMatchObject({ vote: 'approve', submittedAt: sent.submittedAt });
    expect(again.asked).toHaveLength(0);
  });

  it('the votes, the signatures or the page cannot be read: the request stays open without a receipt, and the next poll ends it', async () => {
    for (const what of ['votes', 'signatures', 'page'] as const) {
      const store = new MemoryStore();
      const { node } = await bothLanded(store);
      const s = await signer(node, store, { keyed: true });
      node.votesShown = true; ends(node);
      const real = { votes: node.getAuthoritySignatures.bind(node), signatures: node.getTxSignatures.bind(node), page: node.query.bind(node) };
      const votes = await node.getAuthoritySignatures();
      if (what === 'votes') node.getAuthoritySignatures = async () => ({ delivered: false, votes: [], unavailable: 'FICTIONAL node down' });
      if (what === 'signatures') node.getTxSignatures = (async () => ({ status: '', delivered: false, signatures: [], unavailable: 'FICTIONAL node down' })) as never;
      if (what === 'page') node.getAuthoritySignatures = async () => votes;
      if (what === 'page') node.query = async (url) => { if (url === PEOPLE) throw new Error('FICTIONAL node down'); return real.page(url); };
      expect(await s.poll(SEAT), what).toMatchObject({ status: 'awaiting_policy', lastError: expect.stringContaining('final_unconfirmed: ') });
      expect(await store.getReceipt(node.hash)).toBeUndefined();
      Object.assign(node, { getAuthoritySignatures: real.votes, getTxSignatures: real.signatures, query: real.page });
      expect((await s.poll(SEAT)).status, what).toBe('signed');
    }
  });

  it('near misses: no vote of the book, a vote of the seat\'s own page or of a page that nobody named as people\'s, which no officer gave here, or an abstention: `final`, as before', async () => {
    const vote = (origin: string, v: 'accept' | 'abstain') => [{ origin, authority: BOOK, delegators: [], vote: v, historical: true }];
    for (const votes of [[], vote(SEAT, 'accept'), vote(`${BOOK}/4`, 'accept'), vote(PEOPLE, 'abstain')]) {
      const [node, store] = [new Node(), new MemoryStore()];
      const s = await signer(node, store, { keyed: true });
      await s.poll(SEAT);
      node.getAuthoritySignatures = async () => ({ delivered: true, votes });
      ends(node);
      expect((await s.poll(SEAT)).status).toBe('final');
      expect(await store.getReceipt(node.hash)).toMatchObject({ voteNotSubmitted: { chainStatus: 'executed' } });
    }
  });

  it('people who signed elsewhere, on a page that the configuration names as people\'s: the request ends by their vote', async () => {
    const [node, store] = [new Node(), new MemoryStore()];
    const s = await signer(node, store, { keyed: true });
    await s.poll(SEAT);
    node.votesShown = false;
    const other = await signer(node, new MemoryStore(), { human: true });          // another signer's intake: this one's store knows nothing of it
    await other.poll();
    for (const who of [ann, ben]) expect(outcome(await other.sign(who, 'approve'))).toEqual([200, 'landed']);
    node.votesShown = true; ends(node);
    expect((await s.poll(SEAT)).status).toBe('signed');
    expect((await store.getReceipt(node.hash))!.policyEvidence).toMatchObject({ personalSignature: { page: PEOPLE, vote: 'approve', relayedBy: 'not-determined' } });
  });

  it('the votes cannot be read for more than an hour: an error is logged at every look, not only a warning', async () => {
    const store = new MemoryStore();
    const { node } = await bothLanded(store);
    const s = await signer(node, store, { keyed: true });
    node.votesShown = true; ends(node);
    node.getAuthoritySignatures = async () => ({ delivered: false, votes: [], unavailable: 'FICTIONAL node down' });
    const errors = () => s.logs.filter((l) => l['level'] === 50 && String(l['why']).includes('FICTIONAL node down')).length;
    await s.poll(SEAT); await s.poll(SEAT);
    expect(errors()).toBe(0);
    await store.update(node.hash, { createdAt: Date.now() - 3_700_000 });
    await s.poll(SEAT); await s.poll(SEAT);
    expect([errors(), (await store.get(node.hash))?.status]).toEqual([2, 'awaiting_policy']);
  });

  it('the engine never answered, and the people signed: their vote ends it, and the engine is not asked about a payment that is over', async () => {
    const store = new MemoryStore();
    const { node } = await bothLanded(store);
    await store.update(node.hash, { pending: undefined });
    const s = await signer(node, store, { keyed: true });
    node.votesShown = true; ends(node);
    expect([(await s.poll(SEAT)).status, s.asked.length]).toEqual(['signed', 0]);
  });

  it('a policy page that has voted, people on a page that no poll asks about: the display is made again when an officer looks, once, and is noted', async () => {
    for (const look of ['prepare', 'view']) {
      const [node, store] = [new Node(), new MemoryStore()];
      const o = { keyed: true, seat: (): Decision => ({ decision: 'approve', reason: 'FICTIONAL' }) };
      expect((await (await signer(node, store, o)).poll(SEAT)).status).toBe('signed');
      const full = (await store.getPolicyRequest(node.hash))!;
      const old = await asOldSigner(store, node.hash);
      const s = await signer(node, store, o);
      await s.poll(SEAT);
      expect(await store.getPolicyRequest(node.hash)).toEqual(old);
      if (look === 'view') {
        const v = await s.view(ann);
        expect([v.status, v.json.summaryHash, v.json.status]).toEqual([200, full.summaryHash, 'pending']);
      }
      const p = await s.prepare(ann);
      expect([p.status, p.json.summaryHash]).toEqual([200, full.summaryHash]);
      expect(await store.getPolicyRequest(node.hash)).toEqual(full);
      expect((await store.get(node.hash))?.displayChanges).toEqual([expect.objectContaining({ from: old.summaryHash, to: full.summaryHash })]);
      expect([(await store.get(node.hash))?.status, s.asked.length]).toEqual(['signed', 0]);
    }
  });

  it('two stored requests with different old displays: both changes stay in the audit trail', async () => {
    const [node, store] = [new Node(), new MemoryStore()];
    const o = { keyed: true, human: true, seat: (): Decision => ({ decision: 'approve', reason: 'FICTIONAL' }) };
    const first = await signer(node, store, o);
    await first.poll(SEAT); await first.poll();
    const key = humanRecordId(node.hash, PEOPLE);
    const a = await asOldSigner(store, key);
    const b = { ...a, display: a.display!.slice(0, -1), summaryHash: tclSummaryV1(a.display!.slice(0, -1)) };
    await store.savePolicyRequest(b, node.hash);
    await (await signer(node, store, o)).poll();
    expect((await store.get(key))?.displayChanges?.map((c) => c.from)).toEqual([a.summaryHash, b.summaryHash]);
  });

  it('a policy page that has voted and a human-only page: the poll of the human page also refreshes the request the intake reads', async () => {
    const [node, store] = [new Node(), new MemoryStore()];
    const o = { keyed: true, human: true, seat: (): Decision => ({ decision: 'approve', reason: 'FICTIONAL' }) };
    const first = await signer(node, store, o);
    expect((await first.poll(SEAT)).status).toBe('signed');
    expect((await first.poll()).status).toBe('awaiting_human');
    const key = humanRecordId(node.hash, PEOPLE);
    const full = (await store.getPolicyRequest(node.hash))!;
    await asOldSigner(store, node.hash); await asOldSigner(store, key);
    const s = await signer(node, store, o);
    await s.poll(SEAT); await s.poll();
    expect((await store.getPolicyRequest(node.hash))).toEqual(full);
    expect(outcome(await s.sign(ann))).toEqual([200, 'landed']);
  });
});
