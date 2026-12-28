/**
 * The claims of a kernel payment (VF-26): under which Grant, for which subject, by which mandate and after which policy somebody asked for it.
 *
 * THE SAME FILE IN THE SDK, THE GATEWAY AND THE POLICY SIGNER; each holds it to its SHA-256. It imports nothing.
 *
 * They are the metadata of the transaction's header: `certen-claims/1;` and then canonical JSON (RFC 8785), at most 2048 bytes. So they are in the
 * transaction hash, under every signature of the payment, and in its evidence file. The kernel, the relayer and the proofs do not read them: a claim is the
 * word of whoever made the payment until somebody compares it with Accumulate. There is one spelling for one set of claims. A text that begins with
 * `certen-claims` and is not that spelling is not understood, never "no claims".
 *
 * The order of the legs (`certen-order`, C06-A8) stands in the same metadata. A payment with both has the order's text, `;`, and the claims' text, at most
 * 2048 bytes in all: a reader that knows only the order refuses or holds that, because it begins with `certen-order` and is neither order. A payment with one
 * of the two has that text alone.
 */
export const CLAIMS_PREFIX = 'certen-claims/1;';
export const CLAIMS_MAX_BYTES = 2048;

/** The two orders of the legs, as they stand in the metadata: what happens to the later legs when one can never run. */
export type ClaimsOrder = 'stop' | 'continue';
const ORDERS: readonly { order: ClaimsOrder; text: string }[] = [
  { order: 'stop', text: 'certen-order/1;on-failure=stop' }, { order: 'continue', text: 'certen-order/1;on-failure=continue' },
];

export interface KernelClaims {
  /** The Grant version. `grantor` is the ADI whose `certen-grants` account holds it. */
  grant?: { grantor: string; grantId: string; version: number; grantHash: string };
  /** Whom the payment is for or about. Needs `grant`: only the registry of the Grant's grantor can establish a subject. */
  subject?: { adi: string; type: 'agent' | 'merchant' | 'client'; keyBook?: string; id?: string };
  /** The mandate version, in the `certen-mandates` account of the same grantor. Needs `grant` and `subject`. */
  mandate?: { mandateId: string; version: number; mandateHash: string };
  /** The hash of the policy that the producer evaluated. Nobody compares it. */
  policyHash?: string;
  /** Needs `grant`. The producer says that the payment is above a limit for one payment, or calls something nobody can value, and needs a signed exception. */
  exception?: true;
}

export type ClaimsReading =
  /** no metadata, or metadata that is something else */
  | { state: 'none' }
  /** `text` is the whole metadata; `order` is there when the legs have one */
  | { state: 'claims'; claims: KernelClaims; order?: ClaimsOrder; text: string }
  /** it begins like claims and is none that can be relied on: not to be approved, and not to be shown as a payment without claims */
  | { state: 'unreadable'; why: string };

type Rec = Record<string, unknown>;
const ID = /^[a-z0-9][a-z0-9._-]{0,62}$/;
const HASH = /^0x[0-9a-f]{64}$/;
const ADI = /^acc:\/\/[a-z0-9][a-z0-9._-]*$/;
const URL_PATH = /^acc:\/\/[a-z0-9][a-z0-9._-]*(\/[a-z0-9][a-z0-9._-]*)+$/;
const isRec = (v: unknown): v is Rec => typeof v === 'object' && v !== null && !Array.isArray(v);
const isVersion = (v: unknown): boolean => typeof v === 'number' && Number.isSafeInteger(v) && v >= 1;
const matches = (re: RegExp, most = 512) => (v: unknown): boolean => typeof v === 'string' && v.length <= most && re.test(v);
/** Printable ASCII: every reader shows the same, and nothing can hide in it. */
const plain = (v: unknown): boolean => typeof v === 'string' && /^[ -~]{1,256}$/.test(v);

const RULES: Record<string, Record<string, (v: unknown) => boolean>> = {
  grant: { grantor: matches(ADI), grantId: matches(ID), version: isVersion, grantHash: matches(HASH) },
  subject: { adi: matches(ADI), type: (v) => v === 'agent' || v === 'merchant' || v === 'client', keyBook: matches(URL_PATH), id: plain },
  mandate: { mandateId: matches(ID), version: isVersion, mandateHash: matches(HASH) },
};
const OPTIONAL = new Set(['subject.keyBook', 'subject.id']);

/** Why these are not claims that can be written, or null. */
export function claimsProblem(v: unknown): string | null {
  if (!isRec(v)) return 'the claims are not an object';
  const names = Object.keys(v);
  if (names.length === 0) return 'there is no claim';
  for (const name of names) {
    const value = v[name];
    if (name === 'policyHash') {
      if (!matches(HASH)(value)) return 'policyHash is not 0x and 64 lower-case hex digits';
      continue;
    }
    if (name === 'exception') {
      if (value !== true) return 'exception is true or absent';
      continue;
    }
    const rules = Object.hasOwn(RULES, name) ? RULES[name] : undefined;
    if (rules === undefined) return `the member ${JSON.stringify(name.slice(0, 40))} is no claim`;
    if (!isRec(value)) return `${name} is not an object`;
    const extra = Object.keys(value).find((k) => !Object.hasOwn(rules, k));
    if (extra !== undefined) return `${name} has the member ${JSON.stringify(extra.slice(0, 40))}, which means nothing`;
    for (const [k, ok] of Object.entries(rules)) {
      if (!Object.hasOwn(value, k) && OPTIONAL.has(`${name}.${k}`)) continue;
      if (!ok(value[k])) return `${name}.${k} is missing or not in its form`;
    }
  }
  if (v['subject'] !== undefined && v['grant'] === undefined) return 'a subject needs a Grant: only the registry of its grantor can establish one';
  if (v['mandate'] !== undefined && (v['grant'] === undefined || v['subject'] === undefined)) return 'a mandate needs its Grant and the subject it was given to';
  if (v['exception'] !== undefined && v['grant'] === undefined) return 'an exception needs the Grant it is an exception to';
  return null;
}

/** RFC 8785 for what claims hold: objects, strings, whole numbers and `true`. */
const canonical = (v: unknown): string => (isRec(v)
  ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}` : JSON.stringify(v));

/** The one text of these claims, behind the order of the legs when they have one. Throws a RangeError for what is none. */
export function claimsText(claims: KernelClaims, order?: ClaimsOrder | null): string {
  const problem = claimsProblem(claims);
  if (problem !== null) throw new RangeError(`these claims cannot be written: ${problem}`);
  const first = order ? ORDERS.find((o) => o.order === order) : undefined;
  if (order && !first) throw new RangeError('these claims cannot be written: the order is stop or continue');
  const text = (first ? `${first.text};` : '') + CLAIMS_PREFIX + canonical(claims);
  const bytes = new TextEncoder().encode(text).length;
  if (bytes > CLAIMS_MAX_BYTES) throw new RangeError(`these claims cannot be written: they are ${bytes} bytes, and at most ${CLAIMS_MAX_BYTES} fit`);
  return text;
}

/** The metadata of the header for these claims, and the order of the legs when they have one: hex without `0x`. */
export const claimsMetadata = (claims: KernelClaims, order?: ClaimsOrder | null): string =>
  Array.from(new TextEncoder().encode(claimsText(claims, order)), (b) => b.toString(16).padStart(2, '0')).join('');

/** The claims in the metadata of a header (hex, with or without `0x`). Never throws. */
export function readClaims(metadata: unknown): ClaimsReading {
  if (metadata === undefined || metadata === null || metadata === '' || metadata === '0x') return { state: 'none' };
  if (typeof metadata !== 'string' || !/^(?:0x)?(?:[0-9a-fA-F]{2})+$/.test(metadata)) return { state: 'unreadable', why: 'the metadata of the header is not hex of whole bytes' };
  const bytes = Uint8Array.from((metadata.replace(/^0x/, '').match(/../g) ?? []).map((b) => parseInt(b, 16)));
  const name = CLAIMS_PREFIX.slice(0, 'certen-claims'.length);
  const latin = String.fromCharCode(...bytes.subarray(0, 64));
  // An order alone claims nothing. A text that begins like an order and is none that is known here may hold claims, so it is not "none".
  const begins = latin.toLowerCase().startsWith('certen-order') ? 'certen-order' : name;
  const not = (why: string): ClaimsReading => ({ state: 'unreadable', why: `the metadata begins with ${begins}, and ${why}` });
  let first: { order: ClaimsOrder; text: string } | undefined;
  if (begins === 'certen-order') {
    if (ORDERS.some((o) => o.text === latin && bytes.length === o.text.length)) return { state: 'none' };
    first = ORDERS.find((o) => latin.startsWith(`${o.text};`));
    if (!first) return not('is no order that is known here');
  } else if (latin.slice(0, name.length).toLowerCase() !== name) return { state: 'none' };
  if (bytes.length > CLAIMS_MAX_BYTES) return not(`is longer than ${CLAIMS_MAX_BYTES} bytes`);
  let text: string;
  let claims: unknown;
  try { text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes); } catch { return not('is not UTF-8'); }
  const said = first ? text.slice(first.text.length + 1) : text;
  if (!said.startsWith(CLAIMS_PREFIX)) return not(first ? `after its order there are no claims of the version ${CLAIMS_PREFIX.slice(0, -1)}` : `is not of the version ${CLAIMS_PREFIX.slice(0, -1)}`);
  try { claims = JSON.parse(said.slice(CLAIMS_PREFIX.length)); } catch { return not('holds no JSON'); }
  const problem = claimsProblem(claims);
  if (problem !== null) return not(problem);
  if (CLAIMS_PREFIX + canonical(claims) !== said) return not('is not in its one spelling (canonical JSON)');
  return { state: 'claims', claims: claims as KernelClaims, ...(first ? { order: first.order } : {}), text };
}

/** The order of the legs in metadata that holds claims behind it; null for every other metadata, an order alone included. */
export function orderBesideClaims(metadata: unknown): ClaimsOrder | null {
  const read = readClaims(metadata);
  return read.state === 'claims' ? read.order ?? null : null;
}

/** The claims in words, one line each, for whoever signs or reads. They are said to be claims. */
export function claimsWords(c: KernelClaims): string[] {
  return [
    ...(c.grant ? [`Claims the Grant ${c.grant.grantId}, version ${c.grant.version}, of ${c.grant.grantor} (${c.grant.grantHash}).`] : []),
    ...(c.subject ? [`Claims to be for the ${c.subject.type} ${c.subject.adi}${c.subject.keyBook ? ` (key book ${c.subject.keyBook})` : ''}${c.subject.id ? `, reference ${JSON.stringify(c.subject.id)}` : ''}.`] : []),
    ...(c.mandate ? [`Claims the mandate ${c.mandate.mandateId}, version ${c.mandate.version} (${c.mandate.mandateHash}).`] : []),
    ...(c.policyHash ? [`Claims that the policy ${c.policyHash} was evaluated before it was made. Nobody compares it.`] : []),
    ...(c.exception ? ['Says that it is outside a limit for one payment, or calls something nobody can value: it needs a signed exception.'] : []),
  ];
}

const lower = (v: unknown): unknown => (typeof v === 'string' ? v.toLowerCase().replace(/\/+$/, '') : v);
const renamed = (v: unknown, names: Record<string, string>): unknown =>
  (isRec(v) ? Object.fromEntries(Object.entries(v).filter(([, x]) => x !== undefined).map(([k, x]) => [Object.hasOwn(names, k) ? names[k] : k, x])) : v);

/**
 * The claims that a request of `POST /v1/transaction` makes, or null: `subject` at its top, and `grantRef`, `mandateRef`, `policyHash` and
 * `exceptionRequested` in its `intent`. The Grant is one of `subject.grantor`, or of the identity that pays when none is named. The gateway writes these and
 * the SDK expects these, so both read a request here. Throws a RangeError for what is no claim.
 */
export function claimsOfRequest(adiUrl: string, intent: Record<string, unknown>, subject?: unknown): KernelClaims | null {
  const there = (v: unknown): boolean => v !== undefined && v !== null;
  if (there(subject) && !isRec(subject)) throw new RangeError('these claims cannot be written: subject is not an object');
  const { grantor, ...who } = isRec(subject) ? subject : {};
  if (there(grantor) && !(isRec(grantor) && typeof grantor['adi'] === 'string')) throw new RangeError('these claims cannot be written: subject.grantor names no ADI');
  const ref = intent['grantRef'];
  const asked = intent['exceptionRequested'];
  const claims = {
    ...(there(ref) ? { grant: isRec(ref) ? { ...ref, grantor: lower(isRec(grantor) ? grantor['adi'] : adiUrl) } : ref } : {}),
    ...(isRec(subject) ? { subject: renamed({ ...who, adi: lower(who['adi']), key_book: lower(who['key_book']) }, { key_book: 'keyBook' }) } : {}),
    ...(there(intent['mandateRef']) ? { mandate: intent['mandateRef'] } : {}),
    ...(there(intent['policyHash']) ? { policyHash: intent['policyHash'] } : {}),
    ...(there(asked) && asked !== false ? { exception: asked } : {}),
  };
  if (Object.keys(claims).length === 0) return null;
  claimsText(claims as KernelClaims);
  return claims as KernelClaims;
}
