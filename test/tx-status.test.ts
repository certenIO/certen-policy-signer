/**
 * VR C11: a transaction's recorded status, classified by Accumulate's own status list (accumulate v1.4.2 pkg/errors/status.yml), and what the
 * raw client and the resolver do with each class. A final failure is final (never voted on); routing and transport codes are not final; a status
 * not in the list is not final, never voted on, and alarmed by name. FICTIONAL accounts, no network: the node's answer is a fixed record.
 */
import { describe, expect, it } from 'vitest';
import { classifyTxStatus, ACCUMULATE_STATUSES } from '../src/accumulate/tx-status.js';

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

describe('the status list', () => {
  it('covers exactly the 29 statuses of accumulate v1.4.2', () => {
    expect(ACCUMULATE_STATUSES.map(([n, c]) => [n, c])).toEqual(EXPECTED.map(([n, c]) => [n, c]));
  });
  for (const [name, code, cls] of EXPECTED) {
    it(`${code} ${name} is ${cls}, by number, by name, and by name in any case`, () => {
      expect(classifyTxStatus(name, code)).toEqual({ cls, name, code });
      expect(classifyTxStatus(name, undefined)).toEqual({ cls, name, code });
      expect(classifyTxStatus(name.toUpperCase(), undefined).cls).toBe(cls);
    });
  }
  it('the number decides when both are given', () => {
    expect(classifyTxStatus('pending', 415).cls).toBe('final_failure');
  });
  it('an unknown code or name is unknown; no status at all is a pending read', () => {
    expect(classifyTxStatus('somethingNew', 999)).toEqual({ cls: 'unknown', name: 'somethingNew', code: 999 });
    expect(classifyTxStatus('somethingNew', undefined)).toEqual({ cls: 'unknown', name: 'somethingNew', code: null });
    expect(classifyTxStatus('executed', undefined).cls).toBe('unknown');
    expect(classifyTxStatus(undefined, undefined)).toEqual({ cls: 'not_final', name: '', code: null });
  });
});
