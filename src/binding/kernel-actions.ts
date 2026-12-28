/**
 * VR T-217: the binding of a payment from a kernel account. THE SAME FILE IN THE CONSOLE AND IN THE SIGNER (src/binding/kernel-actions.ts); each repository
 * holds it to its SHA-256 and to one vector file, because the Console decides on the request hash that the signer computes again.
 *
 * A kernel entry holds no Grant reference, no subject and no execution commitment, and it can hold several legs with several calls. So everything is made
 * from the bytes of the entry:
 *   an ACTION   one thing that leaves the account: the native value of a call; the amount of its transfer, transferFrom or approve (an allowance counts as
 *               what it lets go); the amount of a Midnight payment. Each is held to the limits and reserved on its own.
 *   the COVER   the one request that votes, the decision record and the signer name: the action itself when there is one, else the first action under a
 *               commitment over all of them. The transaction hash in it binds every byte of the entry.
 *               The three calls of a token that the old path binds beside those (transferWithReference as a transfer, setHolderStatus as holder.status, mint as
 *               token.mint; DE-107, DE-114, DE-117) are read as it reads them, by the core's decoder and with the same refusals.
 *   raw         a call nobody can value, as on the old path (DE-90, DE-91): bound only at a seat that allows raw, never within a Grant.
 *   control     a change of who controls the account. No Grant can name it and no limit holds it: people decide it.
 *
 * A Grant names accounts, tokens and payees with 20 bytes. A Midnight payee and token have 32: a Grant names the last 20 bytes of a hash over a domain, the
 * kind (shielded or not) and the 32 bytes (`midnightGrantAddress`). A Midnight account is named by the 20-byte kernel word of the entry's own index.
 */
import { keccak256Hex } from '../core/calldata-keccak.js';
import { SELECTOR_MINT, SELECTOR_SET_HOLDER_STATUS, SELECTOR_TRANSFER_WITH_REFERENCE, decode, readCalldata } from '../core/calldata.js';
import { TOKEN_REGISTRY_SCHEMA } from '../core/calldata-registry.js';
import { decodeEntry } from '../core/envelope.js';
import type { Grant } from '../core/grant-profile.js';
import { hashRequest } from '../core/hashes.js';
import { GRANTS_ACCOUNT, readGrantLineage, type AccumulateReader } from '../core/reader.js';

export interface KernelLegBytes {
  chainId: bigint;
  /** 20 bytes, `0x`, lower case */
  kernel: string;
  kind: 'execute' | 'control';
  /** `0x` and 64 hex digits */
  payloadHash: string;
  notAfter: bigint;
  /** EXECUTE on an EVM chain */
  calls: ReadonlyArray<{ target: string; value: bigint; data: string }>;
  /** EXECUTE on a Midnight network; `to` is the recipient, or the coin key of a shielded payment */
  midnight?: { shielded: boolean; token: string; amount: bigint; to: string };
}

export interface KernelAction {
  /** both from 0 */
  leg: number;
  call: number;
  /** the ten members that the core hashes */
  request: Record<string, string | number>;
  requestHash: string;
  /** the end of the leg's own window */
  leafExpiry: number;
  /** a raw action: why nobody can value the call */
  unvalued?: string;
}

export type KernelBinding =
  | { ok: true; control: boolean; actions: KernelAction[]; request: Record<string, string | number>; requestHash: string; leafExpiry: number }
  | { ok: false; detail: string };

const TRANSFER_FROM = '23b872dd';
const ZERO32 = '0'.repeat(64);
const digest = (tag: string, ...parts: string[]): string => keccak256Hex(new TextEncoder().encode([`certen:kernel-${tag}:v1`, ...parts].join('|')));

/** How a Grant names a Midnight token or payee: `hex32` is 64 lower-case hex digits, with or without `0x`. */
export const midnightGrantAddress = (shielded: boolean, hex32: string): string =>
  '0x' + digest('midnight', shielded ? 'shielded' : 'unshielded', hex32.replace(/^0x/, '').toLowerCase()).slice(-40);

const FLAGGED_CALLS: readonly string[] = [SELECTOR_TRANSFER_WITH_REFERENCE, SELECTOR_SET_HOLDER_STATUS, SELECTOR_MINT];
/** Is this one of the three calls that the core reads only at a token that somebody flagged for them? `data` is `0x` and lower-case hex. */
export const isFlaggedCall = (data: string): boolean => FLAGGED_CALLS.includes(data.slice(2, 10));

export type FlaggedCall = { ok: true; kind: 'erc20.transfer' | 'holder.status' | 'token.mint'; beneficiary: string; amount: string } | { ok: false; detail: string };
/**
 * One of those three calls, by its STRUCTURE: the called address is flagged for all of them, as in the signer's binding of the old path (DE-107), which has no
 * token list either. Whether the seat's own list says that the address is such a token is asked by the console, at the approval.
 */
export function readFlaggedCall(chainId: number, source: string, call: { target: string; value: bigint; data: string }): FlaggedCall {
  const token = { chainId, address: call.target, symbol: 'TOKEN', decimals: 0, paymentReference: true, holderRegistry: true, issuance: true };
  const d = decode({ chainId, source, target: call.target, value: call.value.toString(), calldata: call.data }, { schema: TOKEN_REGISTRY_SCHEMA, tokens: [token] }, { allowRaw: false });
  if (d.status !== 'decoded') return { ok: false, detail: d.reason + (d.detail === undefined ? '' : ' ' + d.detail) };
  if (d.kind !== 'erc20.transfer' && d.kind !== 'holder.status' && d.kind !== 'token.mint') return { ok: false, detail: `read as ${d.kind}` };
  return { ok: true, kind: d.kind, beneficiary: d.beneficiary, amount: d.amount };
}

type Move = { kind: string; target: string; beneficiary: string; asset: string; amount: string; unvalued?: string };

function movesOf(leg: KernelLegBytes, call: { target: string; value: bigint; data: string }): Move[] {
  const { target } = call;
  const native = (): Move => ({ kind: 'native.transfer', target, beneficiary: target, asset: 'native', amount: call.value.toString() });
  const raw = (why: string): Move[] => [{ kind: 'raw', target, beneficiary: target, asset: 'native', amount: call.value.toString(), unvalued: why }];
  if (call.data === '0x') return [native()];
  if (target === leg.kernel) return raw('the account calls itself');
  let token: Move;
  if (isFlaggedCall(call.data)) {
    // with native value, a wrong length, or what the token itself refuses, it stays a call without a value, as on the old path
    const f = readFlaggedCall(Number(leg.chainId), leg.kernel, call);
    return f.ok ? [{ kind: f.kind, target, beneficiary: f.beneficiary, asset: target, amount: f.amount }] : raw(f.detail);
  }
  if (call.data.slice(2, 10) === TRANSFER_FROM) {
    const w = call.data.slice(10);
    if (w.length !== 192 || !w.startsWith('0'.repeat(24)) || !w.slice(64).startsWith('0'.repeat(24))) return raw('transferFrom with other arguments than its own');
    token = { kind: 'erc20.transfer', target, beneficiary: '0x' + w.slice(88, 128), asset: target, amount: BigInt('0x' + w.slice(128)).toString() };
  } else {
    const r = readCalldata(call.data);
    if (!r.ok) return raw(r.reason + (r.detail === undefined ? '' : ' ' + r.detail));
    if (r.shape !== 'erc20') return raw('selector_unknown ' + call.data.slice(2, 10));
    token = { kind: r.kind, target, beneficiary: r.address, asset: target, amount: r.amount };
  }
  return call.value > 0n ? [native(), token] : [token];
}

/** The binding of the entry with these legs in this transaction. The caller has read them completely; the transaction hash is of the same bytes. */
export function kernelBindingOf(txHash: string, legs: readonly KernelLegBytes[]): KernelBinding {
  const tx = '0x' + txHash.replace(/^0x/i, '').toLowerCase();
  const actions: KernelAction[] = [];
  for (const [l, leg] of legs.entries()) {
    if (leg.chainId > BigInt(Number.MAX_SAFE_INTEGER) || leg.notAfter > BigInt(Number.MAX_SAFE_INTEGER)) return { ok: false, detail: `leg ${l + 1}: its network or its deadline is a number that no Grant can name` };
    const add = (call: number, move: number, m: Move): void => {
      const { unvalued, ...members } = m;
      const request = {
        chainId: Number(leg.chainId), source: leg.kernel, ...members, operationId: leg.payloadHash, txHash: tx,
        executionCommitment: digest('action', tx, String(l), String(call), String(move), leg.payloadHash),
      };
      actions.push({ leg: l, call, request, requestHash: hashRequest(request), leafExpiry: Number(leg.notAfter), ...(unvalued === undefined ? {} : { unvalued }) });
    };
    if (leg.kind === 'control') add(0, 0, { kind: 'raw', target: leg.kernel, beneficiary: leg.kernel, asset: 'native', amount: '0', unvalued: 'a change of who controls the account' });
    else if (leg.midnight !== undefined) {
      const { shielded, amount } = leg.midnight;
      const to = midnightGrantAddress(shielded, leg.midnight.to);
      const night = !shielded && leg.midnight.token.replace(/^0x/, '') === ZERO32;
      const token = midnightGrantAddress(shielded, leg.midnight.token);
      add(0, 0, night ? { kind: 'native.transfer', target: to, beneficiary: to, asset: 'native', amount: amount.toString() } : { kind: 'erc20.transfer', target: token, beneficiary: to, asset: token, amount: amount.toString() });
    } else for (const [c, call] of leg.calls.entries()) for (const [m, move] of movesOf(leg, call).entries()) add(c, m, move);
  }
  if (actions.length === 0) return { ok: false, detail: 'the entry holds no call' };
  const control = legs.some((l) => l.kind === 'control');
  const leafExpiry = Math.max(...actions.map((a) => a.leafExpiry));
  if (actions.length === 1) return { ok: true, control, actions, request: actions[0]!.request, requestHash: actions[0]!.requestHash, leafExpiry };
  // one call that nobody can value makes the whole payment raw, so that a seat which does not take raw refuses the whole of it
  const first = actions.find((a) => a.unvalued !== undefined) ?? actions[0]!;
  const request = { ...first.request, executionCommitment: digest('payment', tx, ...actions.map((a) => a.requestHash)) };
  return { ok: true, control, actions, request, requestHash: hashRequest(request), leafExpiry };
}

export interface KernelGrantRef { grantId: string; version: number; grantHash: string }
export type KernelGrantChoice =
  /** null: no Grant of this grantor names an account of the payment */
  | { ok: true; grantRef: KernelGrantRef | null; subject: string | null }
  | { ok: false; reason: 'kernel_grants_unreadable' | 'kernel_grant_ambiguous'; detail: string };

export type KernelGrantReader = AccumulateReader & { /** true only when the node answers that there is no such account; null: not known */ absent?(account: string): Promise<boolean | null> };

/**
 * Which Grant holds a kernel payment. The entry names none, so the account decides: a Grant whose scope names it. In force and covering every action (kind,
 * account, payee, asset) comes first; exactly one of them is taken. When none covers all, the one Grant in force that names the account is taken, and the check
 * against it says what it does not allow. An account whose only Grants have ended stays under them: it does not become an account without limits. Two Grants
 * that fit equally are told apart by the one that the payment names itself (`claimed`, the id in its claims of this grantor), which picks among them and adds none;
 * without such a name they, like anything that cannot be read, are refused by name. Amounts play no part, so a payment over the limit of one Grant does not slip into another.
 */
export async function chooseKernelGrant(reader: KernelGrantReader, a: { grantorAdi: string; grantorBook?: string | null; now: number; actions: readonly KernelAction[]; claimed?: string | null }): Promise<KernelGrantChoice> {
  const account = `${a.grantorAdi}/${GRANTS_ACCOUNT}`;
  const unreadable = (detail: string): KernelGrantChoice => ({ ok: false, reason: 'kernel_grants_unreadable', detail });
  const guarded = async <T>(f: () => Promise<T | null>): Promise<T | null> => { try { return (await f()) ?? null; } catch { return null; } };
  const books = await guarded(() => reader.authorities(account));
  if (books === null) return (await guarded(async () => (reader.absent === undefined ? null : reader.absent(account)))) === true ? { ok: true, grantRef: null, subject: null } : unreadable(`authorities ${account}`);
  const entries = await guarded(() => reader.dataEntries(account));
  if (entries === null) return unreadable(account);

  const names = (g: Grant): boolean => a.actions.some((x) => g.scope.accounts.some((s) => s.chainId === x.request['chainId'] && s.address === x.request['source']));
  const covers = (g: Grant): boolean => a.actions.every((x) => {
    const r = x.request;
    return (g.scope.actions as string[]).includes(String(r['kind'])) && g.scope.accounts.some((s) => s.chainId === r['chainId'] && s.address === r['source'])
      && g.scope.beneficiaries.some((s) => s.chainId === r['chainId'] && s.address === r['beneficiary']) && g.scope.assets.some((s) => s.chainId === r['chainId'] && s.token === r['asset']);
  });
  const ids = new Set<string>();
  for (const [i, e] of entries.entries()) {
    const d = decodeEntry({ account: 'grants', elements: e.elements });
    if (!d.ok || d.account !== 'grants') return unreadable(`entry ${i} of ${account}`);
    if (names(d.grant)) ids.add(d.grant.grantId);
  }
  const heads: Array<{ grant: Grant; ref: KernelGrantRef; status: string }> = [];
  for (const grantId of [...ids].sort()) {
    const r = await readGrantLineage(reader, { grantorAdi: a.grantorAdi, grantorBook: a.grantorBook ?? books[0] ?? '', grantId, now: a.now });
    if (!r.ok) return unreadable(`${grantId}: ${r.reason}`);
    const at = r.entries.find((e) => e.version === r.head.version && e.hash === r.head.hash);
    const d = at === undefined ? null : decodeEntry({ account: 'grants', elements: entries[at.index]?.elements ?? [] });
    if (d === null || !d.ok || d.account !== 'grants' || d.hash !== r.head.hash) return unreadable(`${grantId}: its head is not among the entries read`);
    heads.push({ grant: d.grant, ref: { grantId, version: r.head.version, grantHash: r.head.hash }, status: r.status });
  }
  const live = heads.filter((h) => h.status === 'in_force' && names(h.grant));
  const fit = live.filter((h) => covers(h.grant));
  const equal = fit.length > 0 ? fit : live;
  const named = equal.length > 1 ? equal.filter((h) => h.ref.grantId === a.claimed) : [];
  const from = named.length === 1 ? named : equal;
  if (from.length > 1) return { ok: false, reason: 'kernel_grant_ambiguous', detail: `${from.map((h) => h.ref.grantId).join(', ')} ${fit.length > 0 ? 'each allow this payment' : 'name its account, and none allows all of it'}` };
  // an earlier version named the account and the head does not, or the Grant has ended: the account is still one that a Grant holds
  const one = from[0] ?? heads[0];
  return { ok: true, grantRef: one?.ref ?? null, subject: one?.grant.subject.adi ?? null };
}
