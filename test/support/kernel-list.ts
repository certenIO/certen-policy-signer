/** A release list of today, without a row for the next rules of Accumulate: a seat that has it approves a change of control as before (VR T-408). FICTIONAL. */
import { KernelControlCheck, readKernelReleaseList } from '../../src/kernel-control.js';

export const LIST_OF_TODAY = { kernelCreationHash: '0x' + 'aa'.repeat(32), chains: { 11155111: { verifiers: [{ address: '0x' + 'c2'.repeat(20), codeHash: '0x' + 'd2'.repeat(32), name: 'A' }] } } };
export const kernelControlOfToday = (): KernelControlCheck => new KernelControlCheck({ list: readKernelReleaseList(LIST_OF_TODAY) });
