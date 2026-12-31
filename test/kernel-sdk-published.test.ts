/**
 * VR T-514: the rule for a change of verifiers is written here once more (binding/kernel-update.ts), because this process holds keys and takes no chain code of others into itself. So
 * that the copy cannot fall behind unseen, it is held to the review that the CERTEN SDK publishes on npm (`reviewKernelIntent`), over every small account and change of the shared cases.
 * package.json names the version. The workflow kernel-sdk.yml runs this file once a week against the newest version.
 * T-552: 0.23.0 is the last version that does not judge a verifier that the list does not name (its T-543). With every later one the two refuse the same.
 */
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { buildKernelIntent, reviewKernelIntent, type KernelIntent, type KernelReleaseList } from '@certen.io/sdk';
import { describe, expect, it } from 'vitest';
import { deadRow, forUpdate, unlisted, type UpdateChain } from '../src/binding/kernel-update.js';
import { KERNEL_FIXTURES } from './support/kernel-entry.js';

interface Row { address: string; codeHash: string; name: string; role?: string; anchor?: string; partition?: string }
const V = JSON.parse(readFileSync(join(KERNEL_FIXTURES, 'update-coming.json'), 'utf8')) as { stranger: string; lists: Record<string, Row[]> };
const CHAIN = 84532, KERNEL = '0x' + 'be'.repeat(20), HOME = 'BVN1', NOW = 1_800_000_000;
const row = (n: string): Row => V.lists['all']!.find((r) => r.name === n)!;
const at = (n: string): string => (n === 'stranger' ? V.stranger : n === 'stranger2' ? '0x' + '6f'.repeat(20) : row(n).address).toLowerCase();

const built = new Map<string, Promise<KernelIntent>>();
const intentOf = (add: string[], remove: string[]): Promise<KernelIntent> => {
  const key = `${add}|${remove}`;
  if (!built.has(key)) {
    built.set(key, buildKernelIntent({
      principalOrControlUrl: 'acc://some-org.acme/kernel-control', now: NOW,
      legs: [{ chainId: CHAIN, kernel: KERNEL, ops: [...add.map((n) => ({ kind: 'add' as const, addr: at(n), codeHash: row(n).codeHash })), ...remove.map((n) => ({ kind: 'remove' as const, addr: at(n) }))] }],
      evm: { call: async () => '0x' + '00'.repeat(32), getCode: async () => '0x01' },
    }));
  }
  return built.get(key)!;
};
const some = <T>(xs: readonly T[], most: number): T[][] => xs.reduce<T[][]>((all, x) => [...all, ...all.filter((s) => s.length < most).map((s) => [...s, x])], [[]]);

/** Every account of one to three of these verifiers, and every change of at most two additions to it that leaves it four at most. */
const HELD = ['OLD', 'A', 'C', 'A9', 'V1', 'stranger', 'stranger2'], ADDED = ['OLD2', 'A', 'C', 'V1'];
const LISTS: [string, object][] = [['version 4 only', {}], ['pair of BVN2 only', {}], ['all', {}], ['all', { somebodySigns: [at('V1')] }], ['all', { nobodySigns: [at('A'), at('V1')] }], ['version 4 only', { nobodySigns: [at('stranger')] }]];
/** What the review refuses about what the change leaves the account with. The rules about halves, order and partitions are the console's, not the signer's. */
const LEAVES = ['update_coming', 'update_coming_unknown', 'verifiers_unknown'], PROVES = ['update_level', 'nobody_signs'];
const SDK = (createRequire(import.meta.url)('@certen.io/sdk/package.json') as { version: string }).version;

describe('the rule is the one of the published SDK', () => {
  it.each(LISTS)('list "%s" %j', async (list, marks) => {
    const verifiers = V.lists[list]!.filter((r) => HELD.includes(r.name) || ADDED.includes(r.name)), chain = { verifiers, ...marks } as UpdateChain;
    const release = { kernelCreationHash: '0x' + 'aa'.repeat(32), chains: { [CHAIN]: { verifiers, ...marks } } } as unknown as KernelReleaseList;
    const count = { all: 0, refused: 0, stricter: 0, neverRuns: 0, room: 0 };
    for (const has of some(HELD, 3).filter((s) => s.length > 0)) {
      for (const add of some(ADDED.filter((n) => !has.includes(n) && verifiers.some((r) => r.name === n)), 2)) {
        for (const remove of some(has, 3)) {
          if (add.length + remove.length === 0 || add.length + remove.length > 4 || has.length + add.length - remove.length > 4 || (add.length === 0 && remove.length === has.length)) continue;
          const about = `[${has}] +[${add}] -[${remove}]`, intent = await intentOf(add, remove);
          const refusedAt = (level?: number): string[] => reviewKernelIntent(intent, { now: NOW, release, partition: HOME, paymentPartition: HOME, currentVerifiers: { [`${CHAIN}:${KERNEL}`]: has.map(at) }, ...(level === undefined ? {} : { updateLevel: level }) })
            .filter((f) => f.level === 'refuse').map((f) => f.rule);
          const change = { chain, partition: HOME, movingTo: null, current: has.map(at), ops: [...add.map((n) => ({ add: true, address: at(n) })), ...remove.map((n) => ({ add: false, address: at(n) }))] };
          const left = forUpdate(change), strange = unlisted(change), dead = add.some((n) => deadRow(chain, at(n)) !== undefined);
          const refuses = left === 'lost' || left === 'unknown' || !['fine', 'room'].includes(strange.verdict) || dead;
          count.all++;
          if (refuses) count.refused++;
          // One of two that the list does not name goes, to make room for its pair: the one case that is let through here and in a newer SDK, and told.
          if (strange.verdict === 'room') { count.room++; expect([remove.length, has.filter((n) => n.startsWith('stranger')).length], about).toEqual([1, 2]); }
          const unasked = refusedAt(), levels = refuses && unasked.length > 0 ? [] : [0, 1, 2].map(refusedAt), has_ = (rules: string[], of: string[]): boolean => rules.some((x) => of.includes(x));
          // 1. What the SDK refuses about the update to come, whatever the level, is refused here.
          if (has_(unasked, LEAVES)) expect(refuses, `${about}: the SDK says ${unasked}`).toBe(true);
          // 2. What nobody can prove at any level is refused here too. But such a change never runs, so it does no harm when it adds one that works.
          if (!refuses && levels.every((x) => has_(x, PROVES))) {
            count.neverRuns++;
            const works = (n: string): boolean => verifiers.some((x) => x.name === n && deadRow(chain, x.address) === undefined && (x.partition === undefined || x.partition === HOME));
            expect([has.filter((n) => !remove.includes(n)).some(works), add.some(works) || remove.length === 0], about).toEqual([false, true]);
          }
          // 3. What is refused here and not there is one thing alone, and with the newer SDK nothing: a verifier that the list does not name goes, and no whole pair that it names stays.
          if (refuses && !dead && unasked.length === 0 && !levels.every((x) => x.length > 0)) { count.stricter++; expect(strange.verdict, about).toBe('goes'); }
        }
      }
    }
    expect(count.all).toBeGreaterThan(200);
    expect(count.refused).toBeGreaterThan(50);
    expect(count.refused).toBeLessThan(count.all);
    expect(count.room > 0).toBe(list === 'all' && !('nobodySigns' in marks));
    if (SDK === '0.23.0') expect(count.stricter).toBeGreaterThan(0);
    else expect(count.stricter, `refused here and not by the SDK ${SDK}`).toBe(0);
  }, 120_000);
});
