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
});
