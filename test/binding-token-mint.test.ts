/**
 * EWA-F132 (DECISION.md DE-117, EWA-3-A5): the bank issuance account's declared mint, FDBUSD.mint(to, amount, ledgerRef), is BOUND as the request kind
 * token.mint at a seat WITHOUT allowRaw, exactly as a declared payment is bound (the ten request members, their hash, the commitment of the call). Live
 * (intent 445d2081, tx 809cf774...@fdb-issuance-tcl98.acme/data, 2026-11-29) it was NOT BOUND (`request_unbindable: binding_absent`) at bank-compliance and
 * bank-treasury: the decoder knew no typed kind for the call, so neither seat could decide the mint and the treasury officer was refused "no bound request".
 * The test drives the REAL pending transaction as the Kermit v3 API returned it (test/fixtures/ewa-f132-mint-445d2081.tx.json, public testnet data).
 * Any other unknown call stays not bound, and a malformed or refused mint keeps its decoder reason.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { buildPresentedRequest } from '../src/binding/request.js';
import { decode } from '../src/core/calldata.js';
import { hashRequest } from '../src/core/hashes.js';
import { mapDecoded } from '../src/core/raw-approval.js';
import { buildSelectorTable } from '../src/decode/abi.js';
import { createCertenIntentDecoder } from '../src/decode/decoders/certen-intent.js';
import type { LegCall } from '../src/types.js';
import { intentBody, leg } from './support/binding-fixtures.js';

const FIX = JSON.parse(readFileSync(new URL('./fixtures/ewa-f132-mint-445d2081.tx.json', import.meta.url), 'utf8')) as { txid: string; status: string; transaction: { header: Record<string, unknown>; body: Record<string, unknown> } };
const TX = /^acc:\/\/([0-9a-f]{64})@/.exec(FIX.txid)![1]!;
// the live case (testnet, public): the FDBUSD token, the fdb-issuance V7 (the ISSUER account) and Corrin's V7, 8,500,000 base units (85,000.00 FDBUSD)
const TOKEN = '0x5b392bf9e57fcf2afcf5c807ea954fb4b4b59ca4';
const ISSUER = '0x6d998b0fe42e7807a5515a7b7e85af23861671a4';
const HOLDER = '0xbb81e2e2d4176ba251c468d710ba4c82ad1147bd';
const REF = '0x32c35091ac67cca4434e63799c3f9b20fc495632d5c2562b2b1362b87d8e52ca';
const LIVE_CALLDATA = '0x1e458bee' + HOLDER.slice(2).padStart(64, '0') + (8_500_000).toString(16).padStart(64, '0') + REF.slice(2);
const word = (v: string): string => v.replace(/^0x/, '').toLowerCase().padStart(64, '0');
const mint = (to: string, amount: bigint | number, ref: string, tail = ''): string => '0x1e458bee' + word(to) + word(BigInt(amount).toString(16)) + word(ref) + tail;
const build = (callData: string, o: { allowRaw?: boolean; value?: string } = {}) =>
  buildPresentedRequest({ txHash: TX, rawTransaction: { body: intentBody({ legs: [leg({ from: ISSUER, token: TOKEN, to: TOKEN, payloadOverride: { callData, ...(o.value ? { value: o.value } : {}) }, ...(o.value ? { legOverride: { amountWei: o.value } } : {}) })] }) }, summary: { action: 'x' } as never }, { allowRaw: o.allowRaw ?? false });

describe('EWA-F132 the declared mint is bound at a seat without allowRaw', () => {
  it('the REAL pending mint of intent 445d2081 is the request kind token.mint: the holder, the token, the amount, and the commitment the intent states', () => {
    expect(FIX.status).toBe('pending');
    const r = buildPresentedRequest({ txHash: TX, rawTransaction: FIX.transaction, summary: { action: 'x' } as never }, { allowRaw: false });
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.request).toMatchObject({ chainId: 84532, kind: 'token.mint', source: ISSUER, target: TOKEN, beneficiary: HOLDER, asset: TOKEN, amount: '8500000', txHash: '0x' + TX, executionCommitment: '0x0a956764b609237615f2edc290471302755abb94773a1fccec8a51804393d8c2' });
    expect(Object.keys(r.value.request).sort()).toEqual(['amount', 'asset', 'beneficiary', 'chainId', 'executionCommitment', 'kind', 'operationId', 'source', 'target', 'txHash']);
    expect(r.value.legCount).toBe(1);
    expect(r.value.grantRefHash).toBeNull();
    // the execution handed to the Console is exactly the bytes the leg runs: the ledger reference is in them, bound by the commitment
    expect(r.value.execution).toEqual({ chainId: 84532, source: ISSUER, target: TOKEN, value: '0', calldata: LIVE_CALLDATA });
    expect(hashRequest(r.value.request)).toMatch(/^0x[0-9a-f]{64}$/);
  });
  it('another amount, holder or ledger reference is another request: a decision on one mint never binds another', () => {
    const base = build(mint(HOLDER, 8_500_000, REF));
    expect(base.ok).toBe(true);
    if (!base.ok) return;
    const h = hashRequest(base.value.request);
    for (const other of [mint(HOLDER, 8_500_001, REF), mint(ISSUER, 8_500_000, REF), mint(HOLDER, 8_500_000, '0x' + '77'.repeat(32))]) {
      const r = build(other);
      expect(r.ok && hashRequest(r.value.request)).not.toBe(h);
    }
  });
  it('a typed kind is bound whatever allowRaw says: at a seat that allows raw the mint is still token.mint, never raw', () => {
    const r = build(mint(HOLDER, 8_500_000, REF), { allowRaw: true });
    expect(r.ok && r.value.request['kind']).toBe('token.mint');
  });
  it('a malformed, oversized or refused mint keeps its decoder reason by name and stays not bound; any other unknown call stays not bound', () => {
    expect(build(mint(HOLDER, 0, REF))).toEqual({ ok: false, detail: 'mint_amount_zero', reason: 'binding_absent' });
    expect(build(mint(HOLDER, 1, '0x00'))).toEqual({ ok: false, detail: 'mint_reference_zero', reason: 'binding_absent' });
    expect(build(mint(HOLDER, 1, REF, '00'))).toEqual({ ok: false, detail: 'calldata_trailing_bytes', reason: 'binding_absent' });
    expect(build(mint(HOLDER, 1, REF).slice(0, -2))).toEqual({ ok: false, detail: 'calldata_too_short', reason: 'binding_absent' });
    expect(build('0x1e458bee' + '01' + word(HOLDER).slice(2) + word('1') + word(REF))).toEqual({ ok: false, detail: 'address_pad_dirty', reason: 'binding_absent' });
    expect(build(mint(HOLDER, 1, REF), { value: '1' })).toEqual({ ok: false, detail: 'token_call_carries_value', reason: 'binding_absent' });
    expect(build('0x1e458bef' + mint(HOLDER, 1, REF).slice(10))).toEqual({ ok: false, detail: 'selector_unknown', reason: 'binding_absent' });
    // oversized calldata is not calldata at all: refused before any kind, raw included, can describe it
    expect(build(mint(HOLDER, 1, REF) + '00'.repeat(65_536))).toEqual({ ok: false, detail: 'calldata_too_large' });
    // a refused mint is raw only at a seat that allows raw, never token.mint
    const raw = build(mint(HOLDER, 0, REF), { allowRaw: true });
    expect(raw.ok && raw.value.request['kind']).toBe('raw');
  });
  it('without the issuance flag the core decoder keeps the selector unknown and the mint NOT BOUND, as before EWA-F132', () => {
    const ex = { chainId: 84532, source: ISSUER, target: TOKEN, value: '0', calldata: LIVE_CALLDATA };
    for (const flags of [{}, { issuance: false }, { paymentReference: true, holderRegistry: true }]) {
      const d = decode(ex, { schema: 'certen.tokenreg/v1', tokens: [{ chainId: 84532, address: TOKEN, symbol: 'TOKEN', decimals: 0, ...flags }] }, { allowRaw: false });
      expect(d).toMatchObject({ status: 'undecoded', reason: 'selector_unknown' });
      expect(mapDecoded(d, false)).toMatchObject({ ok: false, reason: 'binding_absent' });
    }
  });
  it('the summary the seat sends beside the binding prices the mint at exactly its amount and reads its arguments from the pinned ABI', () => {
    const abi = [{ type: 'function', name: 'mint', inputs: [{ name: 'to', type: 'address' }, { name: 'amount', type: 'uint256' }, { name: 'ledgerRef', type: 'bytes32' }], outputs: [], stateMutability: 'nonpayable' }];
    const decoder = createCertenIntentDecoder({ pins: [{ chainId: 84532, address: TOKEN, name: 'FDBUSD', table: buildSelectorTable(abi), asset: { symbol: 'FDBUSD', decimals: 2 } }] });
    const out = decoder.decode(FIX.transaction.body as never, {} as never);
    expect(out).toBeDefined();
    const s = out!.summary;
    expect(s.values).toEqual(['8500000']);
    expect(s.unpricedLegs).toBeUndefined();
    expect((s.calldataDecoded as LegCall[])[0]).toMatchObject({ legIndex: 0, chainId: 84532, abi: 'FDBUSD', function: 'mint', signature: 'mint(address,uint256,bytes32)', args: { to: HOLDER, amount: '8500000', ledgerRef: REF } });
  });
});
