/**
 * REFERENCE ADAPTER — decoding an organization-specific intent payload.
 *
 * ─────────────────────────────────────────────────────────────────────────────────────────────────────
 *  This is the worked example to copy when writing a decoder for YOUR payload format. It is a real,
 *  in-production decoder (the Certen intent format), not a toy, and it is registered by default only
 *  because it is self-validating — it claims a transaction only when the payload genuinely is one.
 *  If you do not use this format, it will never match, and you can drop it from `resolver.decoders`.
 * ─────────────────────────────────────────────────────────────────────────────────────────────────────
 *
 * THE FORMAT. A `writeData` body whose entry carries four hex-encoded JSON blobs:
 *
 *     entry.data = [ hex(intent), hex(crossChain), hex(governance), hex(replay) ]
 *
 * `crossChain.legs[]` is the part that matters to a policy decision: each leg is a value movement, with
 * `amountWei` as its authoritative amount.
 *
 * THREE THINGS THIS EXAMPLE DOES THAT YOURS SHOULD TOO:
 *
 *  1. IT VALIDATES BEFORE CLAIMING. It decodes only if a blob actually parses as JSON, and declines
 *     otherwise. A decoder that claims anything shaped vaguely like its format will eventually hand the
 *     policy engine a description of a transaction that is not the one about to be signed.
 *
 *  2. IT SURFACES EVERY LEG IN `values`, not just the first. `value` stays leg 0 for display, but the
 *     value ceiling and any all-or-nothing policy gate read `values`. Report only leg 0 and a
 *     transaction can hide an over-limit amount in leg 2 and pass a ceiling it should have failed.
 *
 *  3. IT PREFERS THE PAYLOAD'S OWN ID as `operationId`. The intent's `intent_id` is stable across
 *     re-submissions in a way the transaction hash is not, so it is the id the policy engine can
 *     correlate against its own records.
 */
import { DecodeContext, DecodedAction, SummaryDecoder, TxBody } from '../types.js';
import type { IntentGrant, LegAsset, LegCall } from '../../types.js';
import { AbiFunction, argsNamed, decodeCalldata } from '../abi.js';
import { readCalldata } from '../../core/calldata.js';

/**
 * A contract pinned by (chainId, address) to an ABI. Phase 6.1 (`decoders.evm_abi[]`). Only a pinned
 * target counts as KNOWN; anything else is still read generically but reported `targetKnown: false`.
 */
export interface AbiPin {
  chainId: number;
  /** Lowercase 0x address. */
  address: string;
  name: string;
  table: Map<string, AbiFunction>;
  asset?: { symbol: string; decimals: number };
}

export interface CertenIntentOptions {
  pins?: AbiPin[];
  /** Lowercase address -> display name, for the business `actionSummary`. */
  labels?: Record<string, string>;
}

/** Well-known chain names a leg may carry instead of a numeric chainId. */
const CHAIN_IDS: Record<string, number> = {
  'ethereum-sepolia': 11155111, sepolia: 11155111, 'base-sepolia': 84532, 'arbitrum-sepolia': 421614, 'optimism-sepolia': 11155420,
};

/** Format a base-unit integer string with `decimals` and thousands separators: 4250000, 2 -> "42,500.00". */
export function formatUnits(amount: string, decimals: number): string {
  if (!/^\d+$/.test(amount)) return amount;
  const padded = amount.padStart(decimals + 1, '0');
  const int = padded.slice(0, padded.length - decimals).replace(/^0+(?=\d)/, '');
  const frac = decimals > 0 ? '.' + padded.slice(padded.length - decimals) : '';
  return int.replace(/\B(?=(\d{3})+(?!\d))/g, ',') + frac;
}

/** The four decoded blobs of an intent payload. */
export interface CertenIntent {
  intent?: Record<string, any>;
  crossChain?: { legs?: Array<Record<string, any>>; [k: string]: any };
  governance?: Record<string, any>;
  replay?: Record<string, any>;
}

/**
 * Decode the four blobs, or `undefined` if this is not a decodable intent.
 *
 * Self-validating: the payload counts as an intent only if the intent or crossChain blob parses as JSON.
 * Hex that decodes to garbage, an empty entry, or a different format all return undefined.
 */
export function decodeCertenIntent(body: { [k: string]: unknown }): CertenIntent | undefined {
  const entry = body?.entry as { data?: unknown[] } | undefined;
  const data = entry?.data;
  if (!Array.isArray(data) || data.length === 0) return undefined;

  const parseBlob = (hex: unknown): Record<string, any> | undefined => {
    if (hex == null) return undefined;
    try {
      const s = String(hex).startsWith('0x') ? String(hex).slice(2) : String(hex);
      return JSON.parse(Buffer.from(s, 'hex').toString('utf8'));
    } catch {
      return undefined;
    }
  };

  const [intent, crossChain, governance, replay] = [0, 1, 2, 3].map((i) => parseBlob(data[i]));
  if (!intent && !crossChain) return undefined;
  return { intent, crossChain, governance, replay };
}

/**
 * ERC-20 calldata a leg may carry in `executionPayload.callData`.
 *
 * WHY THIS EXISTS. A leg's `amountWei` is the NATIVE value forwarded with the call. A contract call
 * that moves tokens — `transfer(to, 1_000_000 USDC)` on the token contract — forwards no native value,
 * so its `amountWei` is "0" and, before this decoder read calldata, the policy engine saw a zero-value
 * leg and any ceiling passed it. Native value was regulated; token value was not. Verified in code on
 * 2026-09-03 and fixed here: the ERC-20 selectors the strict core decoder reads (transfer, approve) are decoded (see decodeErc20Calldata) and
 * their amounts join `values`.
 *
 * A leg whose calldata is present but NOT one of these is an arbitrary contract call. Its native value is
 * still in `values`; whatever the call does internally is not something this signer can price. That is
 * reported as `opaqueCallLegs` in `raw` and in the action text rather than as `unpricedLegs`, because
 * counting it as unpriced would make the local guard refuse every proof-gated escrow call (`ship`,
 * `confirm`) that carries no value and moves no tokens — and those are exactly what this signer exists
 * to approve. An engine that wants to refuse opaque calls can read the count and do so.
 */
export interface DecodedErc20Call {
  fn: string;
  args: Record<string, string>;
  /** The token amount in the token's base units, as a decimal string. */
  amount: string;
  text: string;
}

/**
 * Decode `transfer` or `approve` calldata, or `undefined` for anything else.
 *
 * ONE DECODER, ONE MEANING (DAX-W7, OQ-R6-2). This reader tells the policy engine what a call is, and the binding (what a signature
 * commits to) maps the same call through the strict core decoder. The two used to disagree: this reader accepted upper-case hex, a
 * dirty address pad, a missing 0x prefix and `transferFrom`, which the mapping refuses, so the engine could be told something the
 * binding would never sign. It now reads through the core's `readCalldata` and so refuses exactly what the core refuses: an
 * unknown selector (`transferFrom` included), a dirty pad, trailing bytes, upper case, no prefix. A call it does not read is an
 * opaque call (counted in `opaqueCallLegs`); it is never described as if it were understood.
 */
export function decodeErc20Calldata(callData: unknown): DecodedErc20Call | undefined {
  const r = readCalldata(callData);
  if (!r.ok || r.shape !== 'erc20') return undefined;
  const fn = r.kind === 'erc20.transfer' ? 'transfer' : 'approve';
  const who = r.kind === 'erc20.transfer' ? 'to' : 'spender';
  const args: Record<string, string> = { [who]: r.address, amount: r.amount };
  return { fn, args, amount: r.amount, text: `${fn}(${who} = ${r.address}, amount = ${r.amount})` };
}

/** Is there calldata on this leg at all? "0x" and "" are a native transfer. */
function hasCalldata(leg: Record<string, any>): boolean {
  const cd = leg?.executionPayload?.callData;
  return typeof cd === 'string' && cd.replace(/^0x/, '').length > 0;
}

const lower = (v: unknown): string | undefined => (typeof v === 'string' && v ? v.toLowerCase() : undefined);

/**
 * An EVM address as the validator will read it (go-ethereum `common.HexToAddress`): optional 0x, hex digits,
 * left-padded to 20 bytes, and the rightmost 20 bytes kept when longer. Undefined when it is not hex at all.
 * Used for self-call detection so a non-canonical spelling of the same account cannot hide a self-call.
 */
export function canonicalAddress(v: unknown): string | undefined {
  if (typeof v !== 'string') return undefined;
  const h = v.trim().replace(/^0[xX]/, '');
  if (h === '' || !/^[0-9a-fA-F]+$/.test(h)) return undefined;
  return '0x' + h.toLowerCase().padStart(40, '0').slice(-40);
}
function legChainId(leg: Record<string, any>): number | undefined {
  const raw = leg?.executionPayload?.chainId ?? leg?.chainId ?? leg?.chain_id;
  const n = typeof raw === 'string' && /^\d+$/.test(raw) ? Number(raw) : raw;
  if (typeof n === 'number' && Number.isSafeInteger(n) && n > 0) return n;
  return typeof leg?.chain === 'string' ? CHAIN_IDS[leg.chain.toLowerCase()] : undefined;
}
const ERC20_SIGNATURES: Record<string, string> = {
  transfer: 'transfer(address,uint256)', transferFrom: 'transferFrom(address,address,uint256)', approve: 'approve(address,uint256)',
};
/** Arg names a pinned call's token amount is read from. */
const AMOUNT_ARGS = ['amount', 'value', 'wad'];

/**
 * Build the CERTEN intent decoder, optionally with ABI pins (Phase 6.1). Registered as `certen-intent`
 * and, when `decoders.evm_abi` is configured, also resolvable under the name `evm-abi`.
 */
export function createCertenIntentDecoder(opts: CertenIntentOptions = {}): SummaryDecoder {
  const pins = new Map((opts.pins ?? []).map((p) => [`${p.chainId}:${p.address.toLowerCase()}`, p]));
  const labels = Object.fromEntries(Object.entries(opts.labels ?? {}).map(([k, v]) => [k.toLowerCase(), v]));
  const label = (a: string) => labels[a.toLowerCase()] ?? a;
  return {
  name: 'certen-intent',

  decode(body: TxBody, _ctx: DecodeContext): DecodedAction | undefined {
    if (body.type !== 'writeData') return undefined;

    const intent = decodeCertenIntent(body);
    const legs = intent?.crossChain?.legs;
    const leg0 = legs?.[0];
    // No legs means no value movement to describe — decline and let a later decoder handle it.
    if (!leg0) return undefined;

    const symbol = leg0.asset?.symbol ?? '';
    const human = leg0.amountEth ?? leg0.amountWei ?? '?';
    const desc = intent?.intent?.description || intent?.intent?.intentType || 'Intent';

    // EVERY amount — this is what the value ceiling and the policy gate actually read. Per leg that is
    // the native value (`amountWei`) AND, when the calldata is an ERC-20 transfer/transferFrom/approve,
    // the token amount. A token leg the bridge built from `tokenAddress` carries the same number in both
    // places, so equal amounts on one leg are listed once; a contract-call leg that moves tokens has
    // native "0" and a token amount, and the zero is dropped so a ceiling gates the amount that matters.
    const values: string[] = [];
    let pricedLegs = 0;
    let opaqueCallLegs = 0;
    const erc20ByLeg: (DecodedErc20Call | undefined)[] = [];
    // Phase 6.1: per contract-call leg, the decoded call; which targets are pinned; assets; self-calls.
    const calls: LegCall[] = [];
    const assets: LegAsset[] = [];
    let targetKnown = true;
    // true: some leg calls its own sender; false: every leg's sender and target were readable and differ;
    // undefined: some leg's sender or target could not be read, so a self-call rule stays indeterminate.
    let selfCall: boolean | undefined = false;
    let pinnedPhrase0: string | undefined;
    legs!.forEach((l, legIndex) => {
      const target = lower(l?.executionPayload?.target) ?? lower(l?.to);
      const from = lower(l?.from) ?? lower(l?.executionPayload?.from);
      const cTarget = canonicalAddress(l?.executionPayload?.target ?? l?.to);
      const cFrom = canonicalAddress(l?.from ?? l?.executionPayload?.from);
      if (cTarget && cFrom) { if (cTarget === cFrom) selfCall = true; }
      else if (selfCall !== true) selfCall = undefined;
      if (!hasCalldata(l)) return;
      const chainId = legChainId(l);
      const pin = chainId !== undefined && target ? pins.get(`${chainId}:${target}`) : undefined;
      if (!pin) targetKnown = false;
      const cd = String(l.executionPayload.callData).toLowerCase();
      const selector = '0x' + cd.replace(/^0x/, '').slice(0, 8);
      const base = { legIndex, ...(chainId !== undefined ? { chainId } : {}), target: target ?? '' };
      if (pin) {
        const dec = decodeCalldata(pin.table, cd);
        calls.push({ ...base, abi: pin.name, function: dec?.fn.name ?? '', signature: dec?.fn.signature ?? selector, args: dec?.args ?? {} });
        if (pin.asset) {
          assets.push({
            legIndex, chain: typeof l.chain === 'string' && l.chain ? l.chain : String(chainId),
            ...(chainId !== undefined ? { chainId } : {}), token: pin.address.toLowerCase(), symbol: pin.asset.symbol, decimals: pin.asset.decimals,
          });
        }
        if (legIndex === 0 && dec) {
          const to = dec.args['to'];
          const amount = AMOUNT_ARGS.map((k) => dec.args[k]).find((v) => v !== undefined);
          const ref = dec.args['paymentRef'] ?? dec.args['ref'];
          // a repeated name leaves no single payee, amount or reference: then every argument is written out
          const repeated = Object.keys(dec.args).some((k) => k.includes('#'));
          if (pin.asset && to && amount !== undefined && !repeated) {
            const cur = /USD/i.test(pin.asset.symbol) ? '$' : '';
            pinnedPhrase0 = `Pay ${cur}${formatUnits(amount, pin.asset.decimals)} ${pin.asset.symbol} to ${label(to)}`
              + (ref && /^0x[0-9a-f]{64}$/.test(ref) ? ` — ref 0x${ref.slice(2, 10)}…` : '');
          } else {
            const shown = Object.entries(dec.args).map(([k, v]) => `${k}=${/^0x[0-9a-f]{40}$/.test(v) ? label(v) : v}`).join(', ');
            pinnedPhrase0 = `${pin.name}.${dec.fn.name}(${shown})`;
          }
        }
      } else {
        const erc20 = decodeErc20Calldata(cd);
        calls.push({ ...base, abi: '', function: erc20?.fn ?? '', signature: erc20 ? ERC20_SIGNATURES[erc20.fn] : selector, args: erc20?.args ?? {} });
      }
    });
    for (const [legIndex, l] of legs!.entries()) {
      const native = l?.amountWei != null ? String(l.amountWei) : undefined;
      const erc20 = decodeErc20Calldata(l?.executionPayload?.callData);
      erc20ByLeg.push(erc20);
      // A pinned call that decoded is not opaque; a token amount it names is priced like an ERC-20 amount.
      const pinned = calls.find((c) => c.legIndex === legIndex && c.abi && c.function);
      // of a repeated name every amount counts
      const pinnedAmounts = !erc20 && pinned ? AMOUNT_ARGS.map((k) => argsNamed(pinned.args, k).map((a) => a.value).filter((v) => /^\d+$/.test(v))).find((v) => v.length > 0) ?? [] : [];
      if (!erc20 && !pinned && hasCalldata(l)) opaqueCallLegs++;
      const tokens = erc20 ? [erc20.amount] : pinnedAmounts;
      const legValues: string[] = [...tokens];
      if (native != null && !(tokens.length > 0 && (native === '0' || tokens.includes(native)))) legValues.push(native);
      if (legValues.length === 0) continue;
      pricedLegs++;
      values.push(...legValues);
    }

    // Legs we could NOT price at all: no native amount and no decodable token amount. `amountWei` is this
    // format's authoritative native amount, so a leg without one is malformed — it used to vanish here,
    // silently shortening `values`, and a ceiling then saw only the legs that happened to parse. Report
    // the count so the gate can tell a complete list from a partial one; the local guard refuses to sign
    // when it is > 0.
    const unpricedLegs = legs!.length - pricedLegs;
    const erc20_0 = erc20ByLeg[0];
    const tokenSuffix = erc20_0
      ? ` · ${erc20_0.fn} ${erc20_0.amount} token units on ${leg0.executionPayload?.target ?? leg0.asset?.contract_address ?? leg0.to ?? '?'}`
      : '';
    const opaqueSuffix = opaqueCallLegs > 0 ? ` · ${opaqueCallLegs} contract call${opaqueCallLegs > 1 ? 's' : ''} with undecoded calldata` : '';

    const legSuffix = legs!.length > 1 ? ` (+${legs!.length - 1} more leg${legs!.length > 2 ? 's' : ''})` : '';

    // WHO the intent is about, when it named someone. Promoted out of the blob so an engine reads one
    // documented field rather than digging through `raw`; the blob itself stays exactly as it was below.
    // A claim is taken only when it is an object carrying a non-empty `adi` — a bare string, or an object
    // with no identity in it, is a malformed claim and therefore no claim. The signer never invents one.
    /**
     * WHAT LEG 0 GRANTS, for the calls that grant something. T18/T21.
     *
     * `approve` only. `transfer` and `transferFrom` MOVE a balance and are already bounded by
     * `values[]`; calling them grants would put one number under two names and invite a rule set to
     * bound it twice while believing it had covered two different risks.
     *
     * Leg 0, like every other field in this summary. A multi-leg intent whose LATER leg carries the
     * approve is not described here — a known edge rather than a silent one, because the
     * `calldataDecoded` presence predicate still routes the whole transaction to a human, and that is
     * the control which depends on none of this being read correctly.
     *
     * `asset` is PASSED THROUGH, never inferred. `decimals` goes only when the payload states it and
     * states it sanely; a guessed precision is a wrong bound rather than a missing one, and an engine
     * that cannot scale should refuse to match rather than assume. The case that matters most needs
     * neither: 2^256 − 1 is unlimited at every precision. See IntentGrant.
     */
    const grantAsset = leg0.asset as { symbol?: unknown; decimals?: unknown } | undefined;
    const symbolOf = typeof grantAsset?.symbol === 'string' && grantAsset.symbol ? grantAsset.symbol : undefined;
    const decimalsOf =
      typeof grantAsset?.decimals === 'number' && Number.isInteger(grantAsset.decimals) &&
      grantAsset.decimals >= 0 && grantAsset.decimals <= 36
        ? grantAsset.decimals
        : undefined;

    const grant: IntentGrant | undefined =
      erc20_0?.fn === 'approve'
        ? {
            ...(erc20_0.args['spender'] ? { spender: erc20_0.args['spender'] } : {}),
            allowance: erc20_0.amount,
            ...(symbolOf !== undefined || decimalsOf !== undefined
              ? {
                  asset: {
                    ...(symbolOf !== undefined ? { symbol: symbolOf } : {}),
                    ...(decimalsOf !== undefined ? { decimals: decimalsOf } : {}),
                  },
                }
              : {}),
          }
        : undefined;

    const claimed = intent?.intent?.subject;
    const subject =
      claimed && typeof claimed === 'object' && typeof claimed.adi === 'string' && claimed.adi
        ? {
            adi: claimed.adi,
            ...(typeof claimed.keyBook === 'string' && claimed.keyBook ? { keyBook: claimed.keyBook } : {}),
            ...(typeof claimed.id === 'string' && claimed.id ? { id: claimed.id } : {}),
            ...(typeof claimed.assertedBy === 'string' && claimed.assertedBy ? { assertedBy: claimed.assertedBy } : {}),
          }
        : undefined;

    return {
      summary: {
        action: pinnedPhrase0
          ? `${pinnedPhrase0}${legSuffix}${opaqueSuffix}`
          : `${desc} — ${human} ${symbol} to ${leg0.to ?? '?'}${legSuffix}${tokenSuffix}${opaqueSuffix}`.replace(/\s+/g, ' ').trim(),
        chain: leg0.chain,
        target: leg0.to,
        value: leg0.amountWei != null ? String(leg0.amountWei) : undefined,
        values,
        ...(unpricedLegs > 0 ? { unpricedLegs } : {}),
        ...(calls.length ? { calldataDecoded: calls } : {}),
        ...(assets.length ? { assets } : {}),
        selfCall,
        targetKnown,
        // Spread, not `subject`: absent must be an ABSENT KEY on the wire, not `subject: undefined`.
        ...(subject ? { subject } : {}),
        ...(grant ? { grant } : {}),
        raw: {
          certenIntent: intent?.intent,
          legCount: legs!.length,
          ...(opaqueCallLegs > 0 ? { opaqueCallLegs } : {}),
          ...(erc20ByLeg.some(Boolean) ? { erc20: erc20ByLeg.map((e) => e ?? null) } : {}),
        },
      },
      operationId: intent?.intent?.intent_id ?? ((body.operationId as string) || undefined),
    };
  },
  };
}

/** The CERTEN intent decoder with no ABI pins: every contract-call target reads as unknown. */
export const certenIntentDecoder: SummaryDecoder = createCertenIntentDecoder();
