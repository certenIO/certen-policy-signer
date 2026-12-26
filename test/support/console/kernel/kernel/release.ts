/**
 * The list of released verifiers a seat holds a change of control to (kernel-spec INTENT_WIRE section 5; the shape is the SDK's KernelReleaseList).
 *
 *   SEAT_KERNEL_RELEASE_LIST   the list as JSON text: {"kernelCreationHash": "0x..", "chains": {"<chain id>": {"verifiers": [{"address", "codeHash", "name"}]}}}.
 *                              Unset: no change of control of a kernel account can be approved at this seat (`release_list_missing`).
 *
 * On a Midnight network a verifier is an attestor record: `address` is its 32-byte id, which fixes the record, and `codeHash` is not looked at.
 * A malformed list refuses to start: a list that is silently ignored would refuse, and one that is half read could allow.
 */
export interface KernelReleaseList {
  release?: string;
  kernelCreationHash: string;
  chains: Record<string, { verifiers: Array<{ address: string; codeHash: string; name: string }> }>;
}

export class KernelReleaseListError extends Error {
  override name = 'KernelReleaseListError';
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const HASH = /^0x[0-9a-f]{64}$/i;

export function kernelReleaseFromEnv(env: Record<string, string | undefined>): KernelReleaseList | null {
  const text = (env['SEAT_KERNEL_RELEASE_LIST'] ?? '').trim();
  if (text === '') return null;
  const bad = (why: string): never => { throw new KernelReleaseListError(`SEAT_KERNEL_RELEASE_LIST is not a release list: ${why}`); };
  let v: unknown;
  try { v = JSON.parse(text); } catch { return bad('not JSON'); }
  if (!isObj(v) || typeof v['kernelCreationHash'] !== 'string' || !HASH.test(v['kernelCreationHash']) || !isObj(v['chains'])) return bad('it needs kernelCreationHash and chains');
  for (const [id, chain] of Object.entries(v['chains'])) {
    if (!/^[1-9][0-9]*$/.test(id) || !isObj(chain) || !Array.isArray(chain['verifiers'])) return bad(`chain ${id}`);
    for (const [i, x] of chain['verifiers'].entries()) {
      if (!isObj(x) || typeof x['address'] !== 'string' || !/^0x(?:[0-9a-f]{40}|[0-9a-f]{64})$/i.test(x['address']) || typeof x['codeHash'] !== 'string' || !HASH.test(x['codeHash']) || typeof x['name'] !== 'string') {
        return bad(`chain ${id}, verifier ${i}`);
      }
    }
  }
  return v as unknown as KernelReleaseList;
}

export function isReleased(list: KernelReleaseList, chainId: bigint, v: { address: string; codeHash?: string }): boolean {
  const listed = Object.hasOwn(list.chains, String(chainId)) ? list.chains[String(chainId)]!.verifiers : [];
  return listed.some((x) => x.address.toLowerCase() === v.address && (v.codeHash === undefined || x.codeHash.toLowerCase() === v.codeHash));
}
