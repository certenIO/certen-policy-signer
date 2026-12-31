/** A release list of today, without a row for the next rules of Accumulate: a seat that has it approves a change of control as before (VR T-408). It names each chain of the tests, because one that it does not name is as good as no list. FICTIONAL. */
import { midnightRecordId } from './console/kernel/kernel/sdk/kernel/midnight.js';
import { keccak256 } from '../../src/core/calldata-keccak.js';
import { KernelControlCheck, readKernelReleaseList } from '../../src/kernel-control.js';

const verifiers = [{ address: '0x' + 'c2'.repeat(20), codeHash: '0x' + 'd2'.repeat(32), name: 'A' }, { address: '0x' + '41'.repeat(20), codeHash: '0x' + '42'.repeat(32), name: 'of the shared vectors' },
  { address: '0x' + 'f1'.repeat(20), codeHash: '0x' + 'd2'.repeat(32), name: 'V1' }]; // nobody signs for it (T-431)
const helpers = [{ address: '0x' + 'c2'.repeat(20), codeHash: '0x' + 'd2'.repeat(32), name: 'helper' }];
/** The record that the Midnight tests add. */
export const ADDED_RECORD = { keys: Array.from({ length: 8 }, () => ({ x: 0n, y: 1n })), powers: [3, 0, 0, 0, 0, 0, 0, 0], threshold: 2 };
const attestors = ['0x' + 'd1'.repeat(32), midnightRecordId(6436001n, ADDED_RECORD)].map((address, i) => ({ address, codeHash: '0x' + '00'.repeat(32), name: `attestors ${i}` }));
export const LIST_OF_TODAY = { kernelCreationHash: '0x' + 'aa'.repeat(32), chains: { 11155111: { verifiers, helpers }, 84532: { verifiers, helpers }, 421614: { verifiers, helpers }, 6436001: { verifiers: attestors } } };
const EPOCH = '0x' + Buffer.from(keccak256(Buffer.from('epoch()'))).toString('hex').slice(0, 8);
/** `has`: what a node of any chain says that the account has, in its first epoch. Without it nobody knows that, and then no verifier is taken away (T-546). */
export const kernelControlOfToday = (has?: string[]): KernelControlCheck => new KernelControlCheck({ list: readKernelReleaseList(LIST_OF_TODAY), ...(has === undefined ? {} : {
  nodes: async (chainId: bigint) => async (method: string, params: unknown) => (method === 'eth_chainId' ? '0x' + chainId.toString(16) : (params as [{ data: string }])[0].data === EPOCH ? '0x' + '00'.repeat(32)
    : '0x' + [0, 1, 2, 3].map((i) => (has[i] ?? '0x').slice(2).padStart(64, '0')).join('') + '00'.repeat(128)),
}) });
