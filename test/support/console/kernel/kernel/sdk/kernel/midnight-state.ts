/** Types only: the SDK's own midnight-state.ts reads a Midnight node, which the Console never does (scripts/sync-kernel-sdk.mjs says why this one file is not copied). */
import type { Hex } from './wire.js';

export interface MidnightKernelState {
  chainId: bigint;
  principalHash: Hex;
  controlHash: Hex;
  epoch: Hex;
  verifierIds: Hex[];
  used: Hex[];
}

export interface KernelMidnightReader {
  kernel(chainId: bigint, address: Hex): Promise<MidnightKernelState | null>;
}
