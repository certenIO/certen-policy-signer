/**
 * Everything a kernel intent says, as the officer reads it (VR C11 WP1, C11-A1). Pure: the values come from the SDK's decoder (src/kernel/read.ts) and
 * nothing here is taken from what a sender wrote about the transaction. What the seat's own release list says of a verifier stands beside it, under names that say so. The screen renders this and nothing else (src/web/kernel-card.ts), and an
 * approval carries its digest, so what is approved is what was shown.
 *
 * Every field of the decoded intent is in the view; test/kernel-view.test.ts walks the decoded intent and fails on one that is not.
 */
import { createHash } from 'node:crypto';
import { instructionHash, validateInstruction } from '../declare/instruction.js';
import { formatUnitsExact, HOLDER_STATUS_NAMES, readCalldata } from '../core/calldata.js';
import { keccak256Hex } from '../core/calldata-keccak.js';
import { findToken, type TokenRegistry } from '../core/calldata-registry.js';
import { anchoredHash } from './anchors.js';
import { chainInfo } from './sdk/chains.js';
import type { KernelIntentLeg } from './sdk/kernel/build.js';
import { KERNEL_MIDNIGHT_ATTESTATION, type KernelMidnightPayment } from './sdk/kernel/midnight.js';
import { claimsWords, type KernelClaims } from './sdk/kernel/claims.js';
import { describeKernelOrder } from './sdk/kernel/order.js';
import { KERNEL_ZERO_HASH, type KernelCall, type KernelOp } from './sdk/kernel/wire.js';
import type { KernelReading, KernelStateNow } from './read.js';
import { partitionOf } from './partition.js';
import { isValidatorVerifier, leavesForUpdate, releasedHelper, releasedRow, unlistedIn, type KernelReleaseList } from './release.js';
import { plainText } from './plain-text.js';
import { isFlaggedCall, tokenCallOf } from './token-call.js';

export { plainText };

/** `loud`: the officer must not miss it. */
export interface KernelRow { label: string; value: string; loud?: true }
export interface KernelPart { title: string; rows: KernelRow[] }
export interface KernelLegView { title: string; rows: KernelRow[]; parts: KernelPart[] }
export interface KernelView {
  headline: string;
  rows: KernelRow[];
  legs: KernelLegView[];
}

const row = (label: string, value: string): KernelRow => ({ label, value });
const loud = (label: string, value: string): KernelRow => ({ label, value, loud: true });
const time = (s: bigint): string => (s < 253_402_300_800n ? `${new Date(Number(s) * 1000).toISOString().replace('.000Z', 'Z')} (${s})` : `${s} (Unix seconds, past the year 9999)`);
const chainName = (id: bigint): string => { const c = chainInfo(String(id)); return c ? `${c.displayName} (chain id ${id})` : `a network this console does not know (chain id ${id})`; };
const UNLIMITED = (1n << 256n) - 1n;

const selector = (signature: string): string => keccak256Hex(Buffer.from(signature, 'ascii')).slice(2, 10);

/** The calls beside transfer and approve that this console names: selector -> signature, what it does, and its arguments. */
const KNOWN_CALLS = new Map([
  { signature: 'transferFrom(address,address,uint256)', says: 'Moves a token from one account to another, using an allowance', args: ['address:From', 'address:To', 'amount:Amount'] },
  { signature: 'increaseAllowance(address,uint256)', says: 'Raises an allowance: the spender can move more of the token later, without asking again', args: ['address:Spender', 'amount:Raised by'] },
  { signature: 'setApprovalForAll(address,bool)', says: 'Lets an operator move every token this contract holds for the account, or takes that away', args: ['address:Operator', 'bool:Allowed'] },
].map((c) => [selector(c.signature), c] as const));
/** What a kernel may ask of itself: an approval of a message in the account's own name (EIP-1271). */
const SELF_CALLS = new Map([
  { signature: 'approveHash(bytes32,address,uint64)', says: 'APPROVES A MESSAGE in the name of this account. Whoever checks it is told that the account signed it; a signed message can move money', args: ['hash:Hash of the message', 'asker:Who may rely on it', 'time:Until'] },
  { signature: 'revokeHash(bytes32,address)', says: 'Withdraws the approval of a message', args: ['hash:Hash of the message', 'asker:Who could rely on it'] },
].map((c) => [selector(c.signature), c] as const));

function amountRows(chainId: bigint, token: string, label: string, amount: bigint, registry: TokenRegistry): KernelRow[] {
  const entry = chainId <= BigInt(Number.MAX_SAFE_INTEGER) ? findToken(registry, Number(chainId), token) : null;
  const units = entry === null ? null : formatUnitsExact(amount.toString(), entry.decimals);
  return entry === null || units === null
    ? [row(label, `${amount} base units of the token ${token}`), loud('UNKNOWN TOKEN', `${token} is not in this seat's token list: its name and decimals are not known here, so the amount is the raw number ${amount}`)]
    : [row(label, `${units} ${entry.symbol} (${amount} base units of the token ${token})`)];
}

/** The arguments as rows, or null when the bytes are not exactly these arguments. */
function argumentRows(args: string[], data: string, at: { chainId: bigint; token: string; registry: TokenRegistry }): KernelRow[] | null {
  const hex = data.slice(10);
  if (hex.length !== args.length * 64) return null;
  const rows: KernelRow[] = [];
  for (const [i, a] of args.entries()) {
    const [type, label] = a.split(':') as [string, string];
    const w = hex.slice(i * 64, i * 64 + 64);
    const v = BigInt('0x' + w);
    if (type === 'hash') rows.push(row(label, `0x${w}`));
    else if (type === 'amount') rows.push(...amountRows(at.chainId, at.token, label, v, at.registry));
    else if (type === 'bool') { if (v > 1n) return null; rows.push(row(label, v === 1n ? 'yes' : 'no')); }
    else if (type === 'time') { if (v >= 1n << 64n) return null; rows.push(row(label, time(v))); }
    else {
      if (v >= 1n << 160n) return null;
      rows.push(type === 'asker' && v === 0n ? loud(label, 'anyone') : row(label, `0x${w.slice(24)}`));
    }
  }
  return rows;
}

/** What the seat knows of bank payments: the contracts it names as anchors (`chainId:address`), and the instructions declared to it, by their hash. */
export interface BankPayments { anchors: ReadonlySet<string>; instructions: ReadonlyMap<string, unknown> }
const NO_BANK: BankPayments = { anchors: new Set(), instructions: new Map() };

/** ISO 4217: the currencies whose minor unit is not a hundredth. */
const DECIMALS = new Map([
  ...'BIF CLP DJF GNF ISK JPY KMF KRW PYG RWF UGX UYI VND VUV XAF XOF XPF'.split(' ').map((c) => [c, 0] as const),
  ...'BHD IQD JOD KWD LYD OMR TND'.split(' ').map((c) => [c, 3] as const), ...'CLF UYW'.split(' ').map((c) => [c, 4] as const),
]);

/** A call of `anchor(bytes32)`: the transaction holds a hash, and an instruction declared to this seat is shown only when that is its hash. */
function anchorRows(leg: KernelIntentLeg, call: KernelCall, hash: string, bank: BankPayments): KernelRow[] {
  const hashRow = row('Instruction hash', `0x${hash}`);
  if (!bank.anchors.has(`${leg.chainId}:${call.target}`)) {
    return [loud('Function', 'anchor(bytes32): the call that a bank payment is recorded with'), hashRow, loud('NOT VOUCHED FOR', `this seat does not name ${call.target} as a contract that bank payments are recorded at. What it does cannot be told from its name`)];
  }
  const says = row('Function', 'anchor(bytes32): a BANK PAYMENT. It records an instruction to a bank; no token moves by this call, the bank pays');
  const text = bank.instructions.get(hash);
  const read = text === undefined || text === null ? null : validateInstruction(text);
  if (read === null || !read.ok || instructionHash(read.value) !== hash) {
    return [says, hashRow, loud('PAYEE AND AMOUNT NOT KNOWN', 'the instruction with this hash was not declared to this seat, so who is paid and how much cannot be told from this screen')];
  }
  const { payer, payee, amount, currency, invoiceRef, poRef, category, dueDate } = read.value;
  if (!('bankAccountRef' in payee)) return [says, hashRow, loud('NOT A BANK PAYMENT', `the instruction with this hash is one to pay the address ${payee.v7} with a token, not one to a bank`)];
  return [
    says,
    row('Paid to', plainText(`${payee.adi}, bank account ${payee.bankAccountRef}`)),
    row('Amount', `${formatUnitsExact(String(amount), DECIMALS.get(currency) ?? 2)} ${currency}, money at a bank and no token (${amount} minor units)`),
    row('Paid by', payer),
    row('Paid for', plainText(`invoice ${invoiceRef}, order ${poRef}, ${category}, due ${dueDate}`)),
    hashRow,
    row('How this is known', 'the instruction was declared to this seat, and its own hash is the one in the transaction'),
  ];
}

const UNKNOWN_CALL = 'NOT KNOWN to this console. What this call does cannot be told from this screen: check the raw data below before you approve';

/** transferWithReference, mint and setHolderStatus; null when the bytes are not exactly such a call. */
function tokenCallRows(leg: KernelIntentLeg, call: KernelCall, registry: TokenRegistry): KernelRow[] | null {
  const d = tokenCallOf(leg, call, registry);
  if (d.read === null) return null;
  const { kind, beneficiary, amount } = d.read;
  const reference = `0x${call.data.slice(-64)}`;
  const amounts = (label: string): KernelRow[] => amountRows(leg.chainId, call.target, label, BigInt(amount), registry);
  const rows = kind === 'erc20.transfer'
    ? [row('Function', 'transferWithReference(address,uint256,bytes32): transfers a token and names what it pays'), row('To', beneficiary), ...amounts('Amount'), row('Payment reference', reference)]
    : kind === 'token.mint'
      ? [loud('Function', 'mint(address,uint256,bytes32): ISSUES NEW TOKENS. Nothing leaves this account'), row('To', beneficiary), ...amounts('Amount issued'), row('Issuance reference', reference)]
      : [loud('Function', 'setHolderStatus(address,uint8): changes whether an account may hold the token. Nothing moves'), row('Holder', beneficiary), row('New status', `${amount} (${HOLDER_STATUS_NAMES[Number(amount)]})`)];
  return d.listed ? rows : [...rows, loud('NOT VOUCHED FOR', `this seat's token list does not say that ${call.target} is a token with this function. What it does cannot be told from its name`)];
}

function functionRows(leg: KernelIntentLeg, call: KernelCall, registry: TokenRegistry, bank: BankPayments): KernelRow[] {
  const at = { chainId: leg.chainId, token: call.target, registry };
  const self = call.target === leg.kernel;
  if (call.data === '0x') return self ? [loud('Function', 'an empty call to the account itself, which the account refuses')] : [row('Function', 'none: a plain transfer of the network\'s own currency')];
  const reading = self ? null : readCalldata(call.data);
  if (reading?.ok && reading.shape === 'erc20') {
    const amount = BigInt(reading.amount);
    if (reading.kind === 'erc20.transfer') return [row('Function', 'transfer(address,uint256): transfers a token'), row('To', reading.address), ...amountRows(leg.chainId, call.target, 'Amount', amount, registry)];
    return [
      loud('Function', 'approve(address,uint256): an ALLOWANCE, not a transfer. Nothing moves now; the spender can move the token later, without asking again'),
      row('Spender', reading.address),
      ...amountRows(leg.chainId, call.target, 'Allowance', amount, registry),
      ...(amount === UNLIMITED ? [loud('UNLIMITED ALLOWANCE', 'the spender can take all of this token the account ever holds')] : []),
    ];
  }
  const token = !self && isFlaggedCall(call.data) ? tokenCallRows(leg, call, registry) : null;
  if (token !== null) return token;
  const anchored = self ? null : anchoredHash(call.data);
  if (anchored !== null) return anchorRows(leg, call, anchored, bank);
  const known = (self ? SELF_CALLS : KNOWN_CALLS).get(call.data.slice(2, 10));
  const args = known === undefined ? null : argumentRows(known.args, call.data, at);
  if (known !== undefined && args !== null) return [loud('Function', `${known.signature}: ${known.says}`), ...args];
  return [loud('Function', call.data.length >= 10 ? `selector ${call.data.slice(0, 10)}: ${UNKNOWN_CALL}` : UNKNOWN_CALL)];
}

function native(chainId: bigint, value: bigint): string {
  const c = chainInfo(String(chainId));
  return c ? `${formatUnitsExact(value.toString(), c.nativeDecimals)} ${c.nativeSymbol} (${value} base units)` : `${value} base units of the network's own currency`;
}

function callPart(leg: KernelIntentLeg, call: KernelCall, i: number, n: number, registry: TokenRegistry, bank: BankPayments): KernelPart {
  return {
    title: `Call ${i + 1} of ${n}`,
    rows: [
      row('Contract or account called', call.target === leg.kernel ? `${call.target} (this account itself)` : call.target),
      ...functionRows(leg, call, registry, bank),
      row('Value sent', native(leg.chainId, call.value)),
      row('Raw data', call.data === '0x' ? '0x (empty)' : call.data),
      row('Least gas for the call', `${call.minGas}${call.minGas === 0n ? ' (no floor is set)' : ''}`),
      row('Checks the answer', call.checkReturn ? 'yes: a call that answers false undoes this leg' : 'no: a call that answers false counts as done'),
    ],
  };
}

/** What the payments of one leg add up to: the network's own currency, and each token by its contract. */
function totalRows(leg: KernelIntentLeg, registry: TokenRegistry): KernelRow[] {
  const calls = leg.calls ?? [];
  const tokens = new Map<string, bigint>();
  for (const c of calls) {
    const r = c.target === leg.kernel ? null : readCalldata(c.data);
    const named = c.target !== leg.kernel && isFlaggedCall(c.data) ? tokenCallOf(leg, c, registry).read : null;
    const sent = r?.ok && r.shape === 'erc20' && r.kind === 'erc20.transfer' ? r.amount : named?.kind === 'erc20.transfer' ? named.amount : null;
    if (sent !== null) tokens.set(c.target, (tokens.get(c.target) ?? 0n) + BigInt(sent));
  }
  return [
    row('Total sent in the network\'s own currency', native(leg.chainId, calls.reduce((a, c) => a + c.value, 0n))),
    ...[...tokens].map(([token, sum]) => amountRows(leg.chainId, token, 'Total transferred', sum, registry)[0]!),
  ];
}

/**
 * What the seat's list says of a verifier that belongs to one partition of Accumulate, also when it does not say to which. Of the validators' verifier, and of an attestor record
 * of Midnight without those fields, it says nothing here, as before.
 */
function releaseRows(release: KernelReleaseList | null, chainId: bigint, v: { address: string; codeHash?: string }): KernelRow[] {
  const r = release === null ? undefined : releasedRow(release, chainId, v);
  if (r === undefined || isValidatorVerifier(r) || (r.role === undefined && r.partition === undefined && /^0x[0-9a-f]{64}$/i.test(r.address))) return [];
  return [
    row('Name in the release list', plainText(r.name)),
    ...(r.role === undefined ? [] : [row('What it is for', r.role === 'payments' ? 'payments (adapter A). It stops when Accumulate changes its rules' : 'changes of who controls the account (adapter C), also when Accumulate has changed its rules. It never lets a payment through')]),
    row('Partition of Accumulate it reads', r.partition ?? 'the release list does not name one, so it cannot be compared with the account\'s'),
    ...(r.anchor === undefined ? [] : [row('Anchor', r.anchor.toLowerCase())]),
  ];
}

function opPart(op: KernelOp, i: number, n: number, chainId: bigint, release: KernelReleaseList | null): KernelPart {
  const title = `Change ${i + 1} of ${n}`;
  const code = row('Code hash', op.codeHash);
  const listed = releaseRows(release, chainId, op.kind === 1 ? { address: op.addr, codeHash: op.codeHash } : { address: op.addr });
  if (op.kind === 1) return { title, rows: [loud('ADDS A VERIFIER', 'whatever this contract accepts, the account obeys. Whoever can make it accept a payment can move everything the account holds on this network'), row('Verifier', op.addr), code, ...listed] };
  if (op.kind === 2) return { title, rows: [loud('REMOVES A VERIFIER', 'this contract can no longer release payments. If no verifier that still works is left, the money cannot move'), row('Verifier', op.addr), code, ...listed] };
  const helper = release === null ? undefined : releasedHelper(release, chainId, { address: op.addr, codeHash: op.codeHash });
  return op.addr === '0x' + '00'.repeat(20)
    ? { title, rows: [loud('REMOVES THE HELPER', 'the account no longer answers extra questions of other contracts'), row('Helper', op.addr), code] }
    : { title, rows: [loud('SETS THE HELPER', 'this contract answers other contracts in the account\'s name. It cannot move money itself, but others may act on what it answers'), row('Helper', op.addr), code, ...(helper === undefined ? [] : [row('Name in the release list', plainText(helper.name))])] };
}

const NOTHING_CHANGES = 'nobody is added or removed. Every payment that is signed and not yet run stops being valid, and so does every message the account has approved';

/** T-408: the set before and after, when the signer said what the kernel answered. It is the signer's word: nothing in the transaction says it. */
function setRows(leg: KernelIntentLeg, { epoch, verifiers: now }: KernelStateNow, account: string, release: KernelReleaseList | null): KernelRow[] {
  const name = (a: string): string => { const r = release === null ? undefined : releasedRow(release, leg.chainId, { address: a }); return r === undefined ? `${a} (not on the list of released verifiers)` : `${plainText(r.name)} (${a})`; };
  const ops = (leg.ops ?? []).filter((o) => o.kind !== 3).map((o) => ({ op: o.kind === 1 ? 'add' as const : 'remove' as const, address: o.addr }));
  const after = new Set(now);
  for (const o of ops) { if (o.op === 'add') after.add(o.address); else after.delete(o.address); }
  const left = release === null ? 'kept' : leavesForUpdate(release, { chainId: leg.chainId, account, ops, now });
  if (epoch !== leg.epoch.toLowerCase()) return [row('The verifiers it has now', `${now.map(name).join(', ')}, as the kernel answered the signer of this seat, in epoch ${epoch}. This change is written for another epoch, so these are not the ones that it will meet`)];
  return [
    row('The verifiers it has now', `${now.map(name).join(', ')}, as the kernel answered the signer of this seat`),
    row('The verifiers it has after this', after.size === 0 ? 'none' : [...after].map(name).join(', ')),
    ...(left === 'unprepared' ? [loud('NOT READY FOR THE NEXT RULES OF ACCUMULATE', 'it has no whole pair of verifiers for them, before this change or after it. From KourouPatch1 on it could neither pay nor be changed. The pair for them has to be added before that')] : []),
  ];
}

/** The list has verifiers for the next rules, and none for the partition of this account: then nobody can have looked. */
function notCompared(leg: KernelIntentLeg, now: KernelStateNow | null, account: string, release: KernelReleaseList | null): KernelRow[] {
  const ops = (leg.ops ?? []).filter((o) => o.kind !== 3).map((o) => ({ op: o.kind === 1 ? 'add' as const : 'remove' as const, address: o.addr }));
  if (release === null || leavesForUpdate(release, { chainId: leg.chainId, account, ops, now: now?.verifiers ?? null }) !== 'elsewhere') return [];
  return [loud('NOT COMPARED WITH THE NEXT RULES OF ACCUMULATE', 'the list of released verifiers names some for them, but only for other partitions than the one this account is on. Whether the account still has one after this change was not checked')];
}

/** T-552: the one case in which a verifier goes that the list does not name. */
function makesRoom(leg: KernelIntentLeg, now: KernelStateNow | null, account: string, release: KernelReleaseList | null): KernelRow[] {
  const ops = (leg.ops ?? []).filter((o) => o.kind !== 3).map((o) => ({ op: o.kind === 1 ? 'add' as const : 'remove' as const, address: o.addr }));
  const left = release === null ? undefined : unlistedIn(release, { chainId: leg.chainId, account, ops, now: now?.verifiers ?? null });
  return left?.verdict !== 'room' ? [] : [loud('TAKES A VERIFIER AWAY THAT THE LIST DOES NOT NAME', `${left.who.join(' and ')} is not on the list of released verifiers, so nobody here can tell whose it is. The account has no room for the pair that the list names for the next rules of Accumulate (it has room for four), so one has to go first. Approve only if you know that this is the one; the pair comes next`)];
}

function controlRows(leg: KernelIntentLeg, changes: number, now: KernelStateNow | null, account: string, release: KernelReleaseList | null): KernelRow[] {
  const what = leg.midnight ? 'attestors' : 'verifiers';
  return [
    loud('THIS CHANGES WHO CONTROLS THE MONEY', changes === 0 ? NOTHING_CHANGES : `it changes the ${what} this account obeys. ${leg.midnight ? 'Whoever holds enough of the attestors\' keys can move what the account holds, and without them it stands still' : 'A verifier is a contract that decides whether a payment is genuine'}. Every payment signed before and not yet run stops being valid`),
    ...(now !== null ? setRows(leg, now, account, release) : [row(`The ${what} it has now`, 'not known here: this console reads no network, so it cannot name the set that results')]),
    ...notCompared(leg, now, account, release),
    ...makesRoom(leg, now, account, release),
  ];
}

function midnightParts(leg: KernelIntentLeg, release: KernelReleaseList | null): KernelPart[] {
  const p = leg.midnight!;
  if (p.kind === 1) return [{ title: 'Payment', rows: midnightPaymentRows(leg.chainId, p.payment) }];
  return p.ops.map((o, i): KernelPart => {
    const title = `Change ${i + 1} of ${p.ops.length}`;
    const listed = releaseRows(release, leg.chainId, { address: o.id });
    if (o.op === 'remove') return { title, rows: [loud('REMOVES AN ATTESTOR RECORD', 'these attestors can no longer release payments. If no record is left whose attestors can sign, the money cannot move'), row('Record', o.id), ...listed] };
    const r = p.added!;
    return {
      title,
      rows: [
        loud('ADDS AN ATTESTOR RECORD', `whoever holds keys with ${r.threshold} of ${r.powers.reduce((a, b) => a + b, 0)} votes can move everything the account holds on this network`),
        row('Record', o.id),
        ...listed,
        row('Votes needed', String(r.threshold)),
        ...r.keys.map((k, n) => row(`Place ${n + 1}`, r.powers[n] === 0 ? `empty: no votes, key x ${k.x}, y ${k.y}` : `${r.powers[n]} vote(s), key x ${k.x}, y ${k.y}`)),
      ],
    };
  });
}

function midnightPaymentRows(chainId: bigint, p: KernelMidnightPayment): KernelRow[] {
  const c = chainInfo(String(chainId));
  const night = p.kind === 'unshielded' && p.token === KERNEL_ZERO_HASH && c !== undefined;
  return [
    row('Kind', p.kind === 'shielded' ? 'shielded: the amount and the recipient are hidden on the network' : 'unshielded: anyone can see it'),
    row('Amount', night ? `${formatUnitsExact(p.amount.toString(), c.nativeDecimals)} ${c.nativeSymbol} (${p.amount} base units)` : `${p.amount} base units of the token below; its name and decimals are not known here`),
    row('Token', night ? `${c.nativeSymbol} (${p.token})` : p.token),
    ...(p.kind === 'shielded'
      ? [row('To, coin key', p.coinKey), row('To, encryption key', p.encKey), row('Public address', `none (${p.recipient})`)]
      : [row('To', p.recipient), row('Shielded keys', `none (${p.coinKey})`)]),
  ];
}

function legView(leg: KernelIntentLeg, i: number, n: number, registry: TokenRegistry, release: KernelReleaseList | null, bank: BankPayments, account: string, now: KernelStateNow | null): KernelLegView {
  const control = leg.kind === 2;
  const midnight = leg.midnight;
  const changes = midnight?.kind === 2 ? midnight.ops.length : (leg.ops?.length ?? 0);
  const salt = midnight?.kind === 2 ? midnight.salt : leg.salt;
  const parts = midnight ? midnightParts(leg, release) : control ? leg.ops!.map((o, k) => opPart(o, k, changes, leg.chainId, release)) : leg.calls!.map((c, k) => callPart(leg, c, k, leg.calls!.length, registry, bank));
  const failure = control ? 'All changes are made, or none.' : midnight ? 'The payment is made whole or not at all.' : 'All calls run, or none: when one fails the leg is undone.';
  return {
    title: `Leg ${i + 1} of ${n}: ${control ? 'change of control' : 'payment'} on ${chainName(leg.chainId)}`,
    rows: [
      row('Network', chainName(leg.chainId)),
      row(control ? 'Account changed (kernel)' : 'Paid from (kernel)', midnight ? `${midnight.address} (named ${leg.kernel} in the index)` : leg.kernel),
      ...(control ? controlRows(leg, changes, now, account, release) : midnight ? [] : totalRows(leg, registry)),
      row('Can run from', time(leg.notBefore)),
      row('Deadline', time(leg.notAfter)),
      row('Only after', leg.afterTx === KERNEL_ZERO_HASH ? `nothing: it waits for no earlier payment (${leg.afterTx})` : `the payment of transaction ${leg.afterTx} has run from this same account. If that never runs, this never runs`),
      row('Epoch', `${leg.epoch}. It runs only while the account's control has not changed since this epoch`),
      row('If something fails', `${failure} It can be tried again until the deadline.`),
      ...(midnight ? [row('Who attests the outcome', KERNEL_MIDNIGHT_ATTESTATION)] : []),
      ...(salt === undefined ? [] : [row('Salt', salt)]),
      row('Payload hash', leg.payloadHash),
    ],
    parts,
  };
}

/** Where the account of a change of control is, for whoever compares it with what a verifier reads. A list that names no partition has nothing to compare. */
function homeRows(release: KernelReleaseList | null, principal: string): KernelRow[] {
  if (release === null || (release.routing === undefined && !Object.values(release.chains).some((c) => c.verifiers.some((v) => v.partition !== undefined)))) return [];
  return [row('Partition of Accumulate the account is on', partitionOf(release.routing, principal) ?? 'not known here: the release list has no routing table that says it')];
}

/**
 * What the payment says of itself (T-340): its Grant, subject, mandate and policy, in the words that the SDK shows to whoever signs first. It is the sender's
 * word. Which of it is held against something is said beside it, so that nobody takes the rest for checked.
 */
function claimRows(claims: KernelClaims): KernelRow[] {
  const { grant, subject, mandate, policyHash, exception } = claims;
  const compared = [...(grant ? ['the Grant'] : []), ...(subject ? ['the address and the type of the subject'] : [])].join(' and ');
  const not = [...(subject?.keyBook ? ['the key book of the subject'] : []), ...(subject?.id ? ['the reference of the subject'] : []), ...(mandate ? ['the mandate'] : []), ...(policyHash ? ['the policy hash'] : []), ...(exception ? ['whether the exception was ever signed'] : [])];
  return [
    row('Claims (written by the sender)', claimsWords(claims).join(' ')),
    ...(compared === '' ? [] : [row('Compared with Accumulate', `${compared}, by a seat that binds its decisions to a Grant: when they are not the ones it finds itself, it does not approve. A seat without that compares nothing`)]),
    ...(not.length === 0 ? [] : [row('Not compared with anything', not.join(', '))]),
  ];
}

/** The view of an intent that was read. `release`: the seat's list, for what it says of the verifiers of a change of control. */
export function kernelView(reading: Extract<KernelReading, { state: 'read' }>, registry: TokenRegistry, release: KernelReleaseList | null = null, bank: BankPayments = NO_BANK): KernelView {
  const { intent, order, claims, approvers, txHash } = reading;
  const n = intent.legs.length;
  const networks = [...new Set(intent.legs.map((l) => chainName(l.chainId)))].join(', ');
  const { principal, initiator, memo, metadata } = intent.header as { principal: string; initiator?: string; memo: string; metadata?: string };
  return {
    headline: intent.kind === 'control' ? `Change who controls a kernel account on ${networks}` : `Kernel payment in ${n} leg${n === 1 ? '' : 's'} on ${networks}`,
    rows: [
      row('Kind', intent.kind === 'control' ? 'CONTROL (kind 2)' : 'EXECUTE (kind 1)'),
      row('Data account it is written to', principal),
      ...(intent.kind === 'control' ? homeRows(release, principal) : []),
      ...approvers.map((a, i) => loud(`Also has to be approved by${approvers.length === 1 ? '' : ` (${i + 1} of ${approvers.length})`}`, `${plainText(a)} (named in this transaction, beside the key books of the account: without its approval nothing of it runs)`)),
      row('Order between legs', order !== null ? describeKernelOrder(order, intent.legs.map((l) => chainName(l.chainId))) : n === 1 ? 'one leg, so there is no order' : 'none: each leg runs on its own, in any order, and one that fails stops no other'),
      row('Declared effects', 'No effect declared: nothing checks afterwards that this did what was meant'),
      row('Transaction signed', txHash),
      row('Signing began with (initiator)', initiator ?? 'none'),
      row('Memo (written by the sender)', memo === '' ? 'none' : plainText(memo)),
      ...(claims === null ? [] : claimRows(claims)),
      row('Header metadata', metadata === undefined ? 'none' : metadata),
      row('Also kept as the account\'s state', intent.writeToState ? 'yes' : 'no'),
      row('Account id', intent.accountId),
      row('Entry hash', intent.entryHash),
    ],
    legs: intent.legs.map((l, i) => legView(l, i, n, registry, release, bank, principal, reading.now)),
  };
}

/** What an approval commits to: everything shown, the transaction hash with it. */
export function kernelDigest(view: KernelView): string {
  return createHash('sha256').update(JSON.stringify(['certen:console:kernel-review:v1', view]), 'utf8').digest('hex');
}
