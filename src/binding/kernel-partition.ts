/**
 * On which partition of Accumulate an account is, by Accumulate's own routing table (internal/api/routing RouteTree): a route for the identity itself comes first; else the
 * first bits of sha256(identity) name the partition. So every account of an identity is on one. The rule is the one of the SDK (packages/sdk/src/kernel/partition.ts), which the
 * tests hold it to. The table comes from the release list in the config. The same rules as in the approval console (src/kernel/partition.ts), held to them by a test. Pure.
 */
import { createHash } from 'node:crypto';

/** `routing` of a node's answer to `network-status`. */
export interface KernelRoutingTable {
  overrides?: { account?: string; partition?: string }[] | null;
  routes: { length?: number; value?: number; partition?: string }[];
}

const identityOf = (url: unknown): string => /^(?:acc:\/\/)?([^/?#@]+)/i.exec(String(url ?? '').trim())?.[1]?.toLowerCase() ?? '';
const named = (p: unknown): string | null => (typeof p === 'string' && p.trim() !== '' ? p : null);

/** The partition of the account, or null when the table does not name exactly one: it is never guessed. */
export function partitionOf(table: unknown, account: string): string | null {
  const t = table as { overrides?: unknown; routes?: unknown } | null | undefined;
  const id = identityOf(account);
  if (id === '' || !Array.isArray(t?.routes) || !(t.overrides === undefined || t.overrides === null || Array.isArray(t.overrides))) return null;
  const own = ((t.overrides ?? []) as ({ account?: unknown; partition?: unknown } | null)[]).find((o) => identityOf(o?.account) === id);
  if (own) return named(own.partition);
  const first = createHash('sha256').update(id, 'utf8').digest().readBigUInt64BE(0);
  let found: unknown;
  let fits = 0;
  for (const r of t.routes as ({ length?: unknown; value?: unknown; partition?: unknown } | null)[]) {
    // with one BVN no bit is read: length 0, which the node's JSON leaves out, as it does with value 0
    const [length, value] = [Number(r?.length ?? 0), Number(r?.value ?? 0)];
    if (!Number.isInteger(length) || length < 0 || length > 53 || !Number.isSafeInteger(value) || value < 0) return null;
    if (first >> BigInt(64 - length) === BigInt(value)) { fits += 1; found = r?.partition; }
  }
  return fits === 1 ? named(found) : null;
}

/** Two names of one partition: Accumulate says `BVN1`, a gateway `bvn1`. */
export const samePartition = (a: string, b: string): boolean => a.trim().toLowerCase() === b.trim().toLowerCase();

const REAL = /^[a-z][a-z0-9_-]*$/i;
const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
/** The first member that is not one of these. A misspelt member would read as one that is not there. */
export const strangeMember = (x: object, known: readonly string[]): string | undefined => Object.keys(x).find((k) => !known.includes(k));
const strange = (x: object, known: readonly string[]): string | undefined => {
  const k = strangeMember(x, known);
  return k === undefined ? undefined : `has a member ${JSON.stringify(k)} that this signer does not know (${known.join(', ')})`;
};

/**
 * What is wrong with a routing table that somebody put into a setting, or undefined. A node builds the table for itself: its routes cover every account once, and each partition is
 * named a second time, in the override of its own account (internal/node/genesis/bootstrap.go). So one that was cut or misspelt by hand is seen here. One that is out of date is not.
 */
export function routingProblem(table: unknown): string | undefined {
  if (!isObj(table) || !Array.isArray(table['routes']) || table['routes'].length === 0) return 'it is no routing table of Accumulate (`routing` of the answer to network-status)';
  const odd = strange(table, ['overrides', 'routes']);
  if (odd !== undefined) return `it ${odd}`;
  const overrides = table['overrides'] ?? [];
  if (!Array.isArray(overrides)) return 'its overrides are no list';

  const own = new Map<string, string>();
  for (const [i, o] of (overrides as unknown[]).entries()) {
    if (!isObj(o)) return `override ${i} cannot be read`;
    const bad = strange(o, ['account', 'partition']);
    if (bad !== undefined) return `override ${i} ${bad}`;
    const id = typeof o['account'] === 'string' ? identityOf(o['account']) : '';
    if (id === '' || typeof o['partition'] !== 'string' || !REAL.test(o['partition'])) return `override ${i} does not name an account and a partition`;
    if (own.has(id)) return `override ${i}: ${id} stands there twice`;
    own.set(id, o['partition']);
  }
  const known = (p: string): boolean => { const at = own.get(`bvn-${p.toLowerCase()}.acme`); return at !== undefined && samePartition(at, p); };

  const spans: [bigint, bigint][] = [];
  for (const [i, r] of (table['routes'] as unknown[]).entries()) {
    if (!isObj(r)) return `route ${i} cannot be read`;
    const bad = strange(r, ['length', 'value', 'partition']);
    if (bad !== undefined) return `route ${i} ${bad}`;
    const { length = 0, value = 0, partition } = r;
    if (typeof length !== 'number' || !Number.isInteger(length) || length < 0 || length > 53 || typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value >= 2 ** length) return `route ${i}: its length and value are no first bits of an account`;
    if (typeof partition !== 'string' || !REAL.test(partition)) return `route ${i} names no partition`;
    if (!known(partition)) return `route ${i} names partition ${partition}, and no override says that acc://bvn-${partition}.acme is on it, as a node's table does for each of its partitions`;
    const size = 1n << BigInt(64 - length);
    spans.push([BigInt(value) * size, size]);
  }
  for (const [id, p] of own) if (!samePartition(p, 'Directory') && !known(p)) return `the override of ${id} names partition ${p}, which no override names as one of the network`;

  let next = 0n;
  for (const [start, size] of spans.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))) {
    if (start < next) return 'two routes lead the same accounts';
    if (start > next) break;
    next = start + size;
  }
  return next === 1n << 64n ? undefined : 'its routes do not lead every account to a partition';
}

/** Whether the table (a whole one) knows this partition. */
export const routes = (table: KernelRoutingTable, partition: string): boolean =>
  [...table.routes, ...(table.overrides ?? [])].some((r) => typeof r.partition === 'string' && samePartition(r.partition, partition));
