/**
 * VR C11: what the raw client and the resolver do with each class of recorded status (the classes are Accumulate v1.4.2's status list, see
 * test/tx-status.test.ts and src/accumulate/tx-status.ts). A final failure is final (never voted on); routing and transport codes are not final;
 * a status not in the list is not final, never voted on, and alarmed by name. FICTIONAL accounts, no network: the node's answer is a fixed record.
 */
import { describe, expect, it } from 'vitest';
import pino from 'pino';
import { Writable } from 'node:stream';
import { RawAccumulateClient } from '../src/accumulate/raw-client.js';
import { Resolver } from '../src/resolver.js';
import { honest } from './support/honest-tx.js';

// Restated from accumulate v1.4.2 pkg/errors/status.yml (name, code), with the class the signer gives it.
const EXPECTED: Array<[string, number, string]> = [
  ['ok', 200, 'not_final'], ['delivered', 201, 'final_success'], ['pending', 202, 'not_final'], ['remote', 203, 'not_final'],
  ['wrongPartition', 301, 'not_final'],
  ['badRequest', 400, 'final_failure'], ['unauthenticated', 401, 'final_failure'], ['insufficientCredits', 402, 'final_failure'],
  ['unauthorized', 403, 'final_failure'], ['notFound', 404, 'final_failure'], ['notAllowed', 405, 'final_failure'],
  ['rejected', 406, 'final_rejected'], ['expired', 407, 'final_expired'], ['conflict', 409, 'final_failure'],
  ['badSignerVersion', 411, 'final_failure'], ['badTimestamp', 412, 'final_failure'], ['badUrlLength', 413, 'final_failure'],
  ['incompleteChain', 414, 'final_failure'], ['insufficientBalance', 415, 'final_failure'],
  ['internalError', 500, 'final_failure'], ['unknownError', 501, 'final_failure'], ['encodingError', 502, 'final_failure'],
  ['fatalError', 503, 'final_failure'], ['notReady', 504, 'not_final'], ['wrongType', 505, 'final_failure'], ['noPeer', 506, 'not_final'],
  ['peerMisbehaved', 507, 'not_final'], ['invalidRecord', 508, 'final_failure'], ['streamAborted', 509, 'not_final'],
];


const ACCOUNT = 'acc://fic-payer.acme/tokens';
const PAGE = 'acc://fic-seat.acme/book/1';
const T = honest({ type: 'sendTokens', to: [{ url: 'acc://fic-payee-b.acme/tokens', amount: '1000000' }] }, ACCOUNT);
const OTHER = honest({ type: 'sendTokens', to: [{ url: 'acc://fic-payee-a.acme/tokens', amount: '1' }] }, ACCOUNT).rawTransaction;

function node(status: string | undefined, statusNo: number | undefined, transaction: unknown = T.rawTransaction) {
  const lines: Array<Record<string, unknown>> = [];
  const logger = pino({ level: 'warn' }, new Writable({ write(c, _e, cb) { lines.push(JSON.parse(String(c))); cb(); } }));
  const client = new RawAccumulateClient('http://127.0.0.1:1', logger);
  (client as unknown as { query: () => Promise<unknown> }).query = async () => ({
    recordType: 'message', ...(status !== undefined ? { status } : {}), ...(statusNo !== undefined ? { statusNo } : {}), message: { type: 'transaction', transaction },
  });
  (client as unknown as { getSignerInfo: () => Promise<unknown> }).getSignerInfo = async () => ({ version: 1, lastUsedOn: 0, creditBalance: 100 });
  return { client, lines, resolve: () => new Resolver(client).resolve({ txHash: T.txHash, signerUrl: PAGE, principal: ACCOUNT }) };
}

describe('the raw client and the resolver, per class', () => {
  for (const [name, code, cls] of EXPECTED) {
    it(`${code} ${name}: ${cls}`, async () => {
      const n = node(name, code);
      const p = await n.client.getPendingTx(T.txHash, ACCOUNT);
      expect({ executed: p.executed, expired: p.expired, failed: !!p.failed, unknown: p.statusUnknown }).toEqual({
        executed: cls === 'final_success', expired: cls === 'final_expired', failed: cls === 'final_failure' || cls === 'final_rejected', unknown: undefined,
      });
      const r = await n.resolve();
      if (cls === 'not_final') expect(r.kind).toBe('resolved');
      else {
        expect(r.kind).toBe('gone');
        expect(r.kind === 'gone' ? r.chainStatus : undefined).toBe(
          cls === 'final_success' ? 'executed' : cls === 'final_expired' ? 'expired' : cls === 'final_rejected' ? 'rejected' : 'failed');
      }
    });
  }
  it('a final failure (415 insufficientBalance) whose body does not hash ends unjudged: gone, with the refusal and no transaction', async () => {
    const r = await node('insufficientBalance', 415, OTHER).resolve();
    expect({ kind: r.kind, reason: r.kind === 'gone' ? r.reason : undefined, unproven: r.kind === 'gone' ? r.unproven?.lastError : undefined, tx: r.kind === 'gone' ? r.tx : 'x' })
      .toEqual({ kind: 'gone', reason: 'failed', unproven: 'transaction_hash_mismatch', tx: undefined });
  });
  it('a pending read (202) whose body does not hash stays open (unproven)', async () => {
    expect((await node('pending', 202, OTHER).resolve()).kind).toBe('unproven');
  });
  it('an unknown status: not final, nothing judged or voted on (read again), and alarmed by name', async () => {
    const n = node('somethingNew', 999);
    const r = await n.resolve();
    expect({ kind: r.kind, error: r.kind === 'unavailable' ? r.error : undefined }).toEqual({ kind: 'unavailable', error: 'transaction_status_unknown: somethingNew (999)' });
    expect(n.lines.filter((l) => l['alarm'] === 'transaction_status_unknown' && l['level'] === 50)).toHaveLength(1);
  });
  it('a record without a status number is read by name; without either it is a pending read, as before', async () => {
    expect((await node('insufficientBalance', undefined).resolve()).kind).toBe('gone');
    expect((await node(undefined, undefined).resolve()).kind).toBe('resolved');
  });
  it('a status number given as a decimal string decides like a number', async () => {
    const p = await node('pending', '415' as unknown as number).client.getPendingTx(T.txHash, ACCOUNT);
    expect({ failed: p.failed, status: p.status }).toEqual({ failed: true, status: 'insufficientBalance' });
  });
});

// VR C11 review 6: every other place that reads a transaction status uses the same list.
function sigNode(rec: Record<string, unknown>) {
  const client = new RawAccumulateClient('http://127.0.0.1:1', pino({ level: 'silent' }));
  (client as unknown as { query: () => Promise<unknown> }).query = async () => ({ recordType: 'message', ...rec, signatures: { records: [] } });
  return client;
}
describe('the signature readers decide "delivered" by the status list', () => {
  const cases: Array<[string, Record<string, unknown>, boolean]> = [
    ['201 delivered', { status: 'delivered', statusNo: 201 }, true],
    ['the number decides over a pending name', { status: 'pending', statusNo: 201 }, true],
    ['415 insufficientBalance', { status: 'insufficientBalance', statusNo: 415 }, false],
    ['406 rejected', { status: 'rejected', statusNo: 406 }, false],
    ['a name not in the list ("executed")', { status: 'executed' }, false],
    ['202 pending', { status: 'pending', statusNo: 202 }, false],
  ];
  for (const [what, rec, delivered] of cases) {
    it(`${what}: delivered ${delivered}, in getTxSignatures and getAuthoritySignatures`, async () => {
      expect((await sigNode(rec).getTxSignatures(T.txHash, ACCOUNT)).delivered).toBe(delivered);
      expect((await sigNode(rec).getAuthoritySignatures(T.txHash, ACCOUNT)).delivered).toBe(delivered);
    });
  }
});

describe('the signature-chain listing keeps pending and unknown-status transactions, and drops final ones', () => {
  it('pending and unknown stay listed (the resolver alarms and never votes); 415, 406, 407 and 201 are dropped', async () => {
    const H = (n: number) => n.toString(16).padStart(64, '0');
    const states: Record<string, Record<string, unknown>> = {
      [H(1)]: { found: true, executed: false, expired: false },
      [H(2)]: { found: true, executed: false, expired: false, statusUnknown: 'weird (999)' },
      [H(3)]: { found: true, executed: false, expired: false, failed: true, status: 'insufficientBalance' },
      [H(4)]: { found: true, executed: false, expired: false, failed: true, status: 'rejected' },
      [H(5)]: { found: true, executed: false, expired: true },
      [H(6)]: { found: true, executed: true, expired: false },
    };
    const client = new RawAccumulateClient('http://127.0.0.1:1', pino({ level: 'silent' }));
    (client as unknown as { query: () => Promise<unknown> }).query = async () => ({
      records: Object.keys(states).map((h) => ({ value: { message: { type: 'signatureRequest', txID: `acc://${h}@fic-payer.acme/tokens` } } })),
    });
    (client as unknown as { getPendingTx: (h: string) => Promise<unknown> }).getPendingTx = async (h: string) => states[h];
    expect((await client.listPendingViaSignatureChain('acc://fic-seat.acme/book')).sort()).toEqual([H(1), H(2)]);
  });
});
