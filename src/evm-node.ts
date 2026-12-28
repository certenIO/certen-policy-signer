/**
 * The node of a chain for one request. A chain may have two (`relay.evm[]`: `rpc_url` and `second_rpc_url`). All that belongs to one request is asked of ONE
 * node, because two nodes can stand at different blocks: so the node is chosen beforehand, by asking the first for its chain id. The second is used only when
 * the first does not answer for this chain and the second does. A chain with one node is asked nothing beforehand.
 */
import type { Upstream } from './relay.js';

export interface EvmNode { chainId: number; rpcUrl: string; secondRpcUrl?: string }

export const evmNodes = (evm: ReadonlyArray<{ chain_id: number; rpc_url: string; second_rpc_url?: string }>): EvmNode[] =>
  evm.map((c) => ({ chainId: c.chain_id, rpcUrl: c.rpc_url, ...(c.second_rpc_url === undefined ? {} : { secondRpcUrl: c.second_rpc_url }) }));

export async function nodeOf(n: EvmNode, upstream: Upstream): Promise<string> {
  if (n.secondRpcUrl === undefined) return n.rpcUrl;
  const answers = async (url: string): Promise<boolean> => {
    const out = await upstream(url, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json' }, body: '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' });
    const id = 'error' in out || out.status !== 200 ? undefined : (out.body as { result?: unknown } | null)?.result;
    return typeof id === 'string' && /^0x[0-9a-f]+$/i.test(id) && BigInt(id) === BigInt(n.chainId);
  };
  return !(await answers(n.rpcUrl)) && await answers(n.secondRpcUrl) ? n.secondRpcUrl : n.rpcUrl;
}
