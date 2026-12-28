/** A chain may have a second node (relay.evm[].second_rpc_url): whatever is asked is asked of one node, the second only when the first does not answer for the chain. */
import { describe, expect, it } from 'vitest';
import pino from 'pino';
import { evmNodes, nodeOf } from '../src/evm-node.js';
import { buildKernelControl } from '../src/kernel-control.js';
import { stripSecrets, validateRelayEvm } from '../src/config.js';
import type { Upstream } from '../src/relay.js';

const FIRST = 'https://first.invalid/key-1', SECOND = 'https://second.invalid/key-2';
const node = { chainId: 84532, rpcUrl: FIRST, secondRpcUrl: SECOND };
const ok = (result: unknown) => ({ status: 200, body: { jsonrpc: '2.0', id: 1, result } });
function world(answers: Record<string, Awaited<ReturnType<Upstream>>>) {
  const asked: string[] = [];
  const upstream: Upstream = async (url) => { asked.push(url); return answers[url]!; };
  return { asked, upstream };
}

describe('the node of a chain', () => {
  it('with one node nothing is asked beforehand', async () => {
    const w = world({});
    expect(await nodeOf({ chainId: 84532, rpcUrl: FIRST }, w.upstream)).toBe(FIRST);
    expect(w.asked).toEqual([]);
  });
  it('the first node, as long as it answers for this chain', async () => {
    const w = world({ [FIRST]: ok('0x14a34') });
    expect(await nodeOf(node, w.upstream)).toBe(FIRST);
    expect(w.asked).toEqual([FIRST]);
  });
  it.each([
    ['cannot be reached', { error: 'upstream unreachable' }],
    ['is over its limit', { status: 429, body: null }],
    ['fails', { status: 503, body: { error: 'x' } }],
    ['refuses', { status: 200, body: { jsonrpc: '2.0', id: 1, error: { code: -32005, message: 'limit' } } }],
    ['is one of another chain', ok('0x1')],
  ])('the second, when the first %s', async (_w, first) => {
    const w = world({ [FIRST]: first, [SECOND]: ok('0x14a34') });
    expect(await nodeOf(node, w.upstream)).toBe(SECOND);
  });
  it('a second node that does not answer for the chain either is never used', async () => {
    for (const second of [{ error: 'upstream unreachable' }, ok('0x1')]) {
      const w = world({ [FIRST]: { status: 429, body: null }, [SECOND]: second });
      expect(await nodeOf(node, w.upstream)).toBe(FIRST);
    }
  });
});

describe('the config', () => {
  const evm = (c: object) => ({ relay: { evm: [{ chain_id: 84532, rpc_url: FIRST, ...c }] } }) as never;
  it('takes a second address, by env: too, and holds it as a secret', () => {
    process.env['EVM_NODE_TEST_URL'] = SECOND;
    const c = evm({ second_rpc_url: 'env:EVM_NODE_TEST_URL' }) as { relay: { evm: never[] } };
    validateRelayEvm(c as never);
    expect(evmNodes(c.relay.evm)).toEqual([node]);
    expect(evmNodes([{ chain_id: 84532, rpc_url: FIRST }])).toEqual([{ chainId: 84532, rpcUrl: FIRST }]);
    expect(JSON.stringify(stripSecrets(c))).not.toContain('second.invalid');
  });
  it.each([['env:EVM_NODE_TEST_UNSET'], ['ftp://x.invalid'], ['nonsense'], [FIRST]])('refuses the second address %s, without saying it', (second) => {
    let said = '';
    try { validateRelayEvm(evm({ second_rpc_url: second })); } catch (e) { said = (e as Error).message; }
    expect(said).toMatch(/^config: relay.evm chain_id 84532: second_rpc_url /);
    expect(said).not.toContain('invalid');
  });
});

describe('what a kernel account has now', () => {
  const KERNEL = '0x' + '5a'.repeat(20);
  it('is read whole at the second node when the first does not answer', async () => {
    const real = globalThis.fetch;
    const asked: string[] = [];
    globalThis.fetch = (async (url: string, init: { body: string }) => {
      asked.push(url);
      if (url === FIRST) return new Response('{}', { status: 403 });
      const q = JSON.parse(init.body) as { method: string; params: [{ data: string }] };
      const result = q.method === 'eth_chainId' ? '0x14a34' : '0x' + '0'.repeat(63) + '3';
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result }), { status: 200 });
    }) as never;
    try {
      const k = buildKernelControl({ kernel: {}, relay: { evm: [{ chain_id: 84532, rpc_url: FIRST, second_rpc_url: SECOND }], timeout_ms: 1000 } }, pino({ level: 'silent' }));
      const rpc = (k as unknown as { d: { nodes: (c: bigint) => Promise<(m: string, p: unknown[]) => Promise<unknown>> } }).d.nodes;
      expect(await (await rpc(84532n))('eth_call', [{ to: KERNEL, data: '0x' }, 'latest'])).toBe('0x' + '0'.repeat(63) + '3');
      expect(asked).toEqual([FIRST, SECOND, SECOND]);
    } finally { globalThis.fetch = real; }
  });
});
