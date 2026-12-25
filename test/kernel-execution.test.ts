/** VR T-203: the destination transaction of a kernel leg is the ONE transaction in which that kernel emitted Executed (or ControlApplied) for the Accumulate
 * transaction, and whose receipt succeeded. The event form is CertenKernel.sol's (certen-contracts c609afb). FICTIONAL addresses. */
import { describe, expect, it } from 'vitest';
import { ExecutionInputError, KERNEL_CONTROL_TOPIC, KERNEL_EXECUTED_TOPIC, findKernelExecution, type KernelExecutionQuery, type Rpc } from '../src/binding/evm-execution.js';

const KERNEL = '0x' + 'c0'.repeat(20);
const ACC = '0x' + 'ab'.repeat(32);
const LEAF = '0x' + '1e'.repeat(32);
const TX = '0x' + '1d'.repeat(32);
const VERIFIER = '0x' + '00'.repeat(12) + '5e'.repeat(20);
const hex = (n: number) => '0x' + n.toString(16);
type Log = { address: string; topics: string[]; data: string; transactionHash: string; blockNumber: string; removed?: boolean };
const log = (o: Partial<Log> = {}): Log => ({ address: KERNEL, topics: [KERNEL_EXECUTED_TOPIC, ACC, VERIFIER], data: LEAF, transactionHash: TX, blockNumber: hex(1050), ...o });
const control = (o: Partial<Log> = {}) => log({ topics: [KERNEL_CONTROL_TOPIC, ACC, VERIFIER], data: LEAF + 'ee'.repeat(32), ...o });
/** `filters`: whether the node keeps the filter it was asked for, as a real one does */
function chain(logs: Log[], o: { status?: string | null; head?: number; filters?: boolean } = {}) {
  const calls: Array<{ method: string; params: any[] }> = [];
  const rpc: Rpc = async (method, params) => {
    calls.push({ method, params: params as any[] });
    if (method === 'eth_blockNumber') return hex(o.head ?? 2000);
    if (method === 'eth_getLogs') {
      const f = (params as any[])[0];
      return logs.filter((l) => Number(l.blockNumber) >= Number(f.fromBlock) && Number(l.blockNumber) <= Number(f.toBlock)
        && (o.filters === false || (l.address.toLowerCase() === f.address && f.topics.every((t: string, i: number) => l.topics[i] === t))));
    }
    if (method === 'eth_getTransactionReceipt') return o.status === null ? null : { status: o.status ?? '0x1' };
    if (method === 'eth_getBlockByNumber') return { timestamp: hex(1_000_000 + 2 * Number((params as any[])[0])) };
    throw new Error(method);
  };
  return { rpc, calls };
}
const q = (o: Partial<KernelExecutionQuery> = {}): KernelExecutionQuery => ({ kernel: KERNEL, kind: 'EXECUTE', transactionHash: ACC, fromBlock: 1000, ...o });

describe('findKernelExecution', () => {
  it('finds the run by the kernel and the Accumulate transaction, checks the receipt, and gives the leaf as the chain has it', async () => {
    const c = chain([log()]);
    expect(await findKernelExecution(c.rpc, q({ kernel: KERNEL.toUpperCase().replace('0X', '0x') }))).toEqual({ found: true, txHash: TX, blockNumber: 1050, scannedFrom: 1000, scannedTo: 2000, leaf: LEAF });
    const asked = c.calls.filter((x) => x.method === 'eth_getLogs').map((x) => x.params[0]);
    expect(asked[0]).toEqual({ address: KERNEL, topics: [KERNEL_EXECUTED_TOPIC, ACC], fromBlock: hex(1000), toBlock: hex(1189) });
    for (const f of asked) expect(Number(f.toBlock) - Number(f.fromBlock)).toBeLessThan(200);
  });
  it('a change of control is its own event, and neither kind is found as the other', async () => {
    expect(await findKernelExecution(chain([control()]).rpc, q({ kind: 'CONTROL' }))).toMatchObject({ found: true, txHash: TX, leaf: LEAF });
    expect(await findKernelExecution(chain([control()]).rpc, q())).toMatchObject({ found: false, scannedTo: 2000, head: 2000 });
    expect(await findKernelExecution(chain([log()]).rpc, q({ kind: 'CONTROL' }))).toMatchObject({ found: false });
  });
  it('a node that ignores the filter is not believed: another kernel, another transaction, another event, a removed log', async () => {
    for (const l of [log({ address: '0x' + 'c1'.repeat(20) }), log({ topics: [KERNEL_EXECUTED_TOPIC, '0x' + 'ac'.repeat(32), VERIFIER] }), control(), log({ removed: true })]) {
      expect(await findKernelExecution(chain([l], { filters: false }).rpc, q())).toMatchObject({ found: false });
    }
  });
  it('two transactions are refused by name; a failed receipt is no run; no receipt is asked again', async () => {
    expect(await findKernelExecution(chain([log(), log({ transactionHash: '0x' + '2e'.repeat(32), blockNumber: hex(1500) })]).rpc, q())).toMatchObject({ found: false, refusal: 'execution_ambiguous' });
    expect(await findKernelExecution(chain([log()], { status: '0x0' }).rpc, q())).toMatchObject({ found: false, refusal: 'execution_receipt_failed' });
    await expect(findKernelExecution(chain([log()], { status: null }).rpc, q())).rejects.toThrow(/no receipt/);
  });
  it('an event of another form is unreadable, never read in part', async () => {
    for (const data of ['0x', LEAF + '00', LEAF + 'ee'.repeat(32), '0x' + 'zz'.repeat(32)]) await expect(findKernelExecution(chain([log({ data })]).rpc, q())).rejects.toThrow(/another form/);
    await expect(findKernelExecution(chain([control({ data: LEAF })]).rpc, q({ kind: 'CONTROL' }))).rejects.toThrow(/another form/);
  });
  it('says how far it looked, within the same limits, from a block or a time', async () => {
    expect(await findKernelExecution(chain([], { head: 5000 }).rpc, q(), { maxWindows: 3 })).toEqual({ found: false, scannedFrom: 1000, scannedTo: 1569, head: 5000 });
    expect(await findKernelExecution(chain([], { head: 5000 }).rpc, q({ fromBlock: undefined, fromTime: 1_003_001 }), { maxWindows: 1 })).toMatchObject({ scannedFrom: 1500 });
  });
  it('a wrong question is refused before the node is asked', async () => {
    const c = chain([]);
    for (const bad of [{ kernel: '0x12' }, { kernel: undefined }, { kind: 'execute' }, { kind: undefined }, { transactionHash: 'ab'.repeat(32) }, { fromBlock: undefined }, { fromBlock: -1 }, { fromTime: 5 }]) {
      await expect(findKernelExecution(c.rpc, q(bad as never)), JSON.stringify(bad)).rejects.toBeInstanceOf(ExecutionInputError);
    }
    expect(c.calls).toEqual([]);
  });
  it('the topics are keccak256 of the events of CertenKernel.sol', async () => {
    const { keccak_256 } = await import('@noble/hashes/sha3.js');
    const of = (s: string) => '0x' + Buffer.from(keccak_256(new TextEncoder().encode(s))).toString('hex');
    expect([KERNEL_EXECUTED_TOPIC, KERNEL_CONTROL_TOPIC]).toEqual([of('Executed(bytes32,bytes32,address)'), of('ControlApplied(bytes32,bytes32,address,bytes32)')]);
  });
});
