/** A release list of today, without a row for the next rules of Accumulate: a seat that has it approves a change of control as before (VR T-408). It names each chain of the tests, because one that it does not name is as good as no list. FICTIONAL. */
import { KernelControlCheck, readKernelReleaseList } from '../../src/kernel-control.js';

const verifiers = [{ address: '0x' + 'c2'.repeat(20), codeHash: '0x' + 'd2'.repeat(32), name: 'A' }], attestors = [{ address: '0x' + 'd1'.repeat(32), codeHash: '0x' + '00'.repeat(32), name: 'attestors' }];
export const LIST_OF_TODAY = { kernelCreationHash: '0x' + 'aa'.repeat(32), chains: { 11155111: { verifiers }, 84532: { verifiers }, 421614: { verifiers }, 6436001: { verifiers: attestors } } };
export const kernelControlOfToday = (): KernelControlCheck => new KernelControlCheck({ list: readKernelReleaseList(LIST_OF_TODAY) });
