/**
 * Decision-service relay on the admin API. FICTIONAL Business Transaction Controls lab, Phase 6.4.
 * Contract: transaction-controls docs/interfaces/phase6-seat-contract.md §2.
 *
 * P2: a seat's Console decision service has no chain code, no keys and no gateway client, so everything it
 * must read (proofs, who signed, receipts, an FDBUSD `holderStatus`) and the one thing it may ask for
 * (governance on a page this signer holds) goes through here. A6: every decision service has ITS OWN
 * credential, separate from `admin.api_key` and from the Phase 5 hub relay token, and a scope list.
 *
 * READ-ONLY except `POST /relay/governance`, which is the existing typed key-page path (never blind
 * signing), restricted to pages in this signer's keyring and gated by the `x-governance-key` as well.
 * The upstream fetch, parameter patterns and the Accumulate record normalisation are the Phase 5 relay's.
 */
import type { PauseOp, PauseOutcome } from './binding/pause-store.js';
import type { PauseState } from './core/pause.js';
import http from 'node:http';
import { createHash, timingSafeEqual } from 'node:crypto';
import { normalizeTxRecord, relaySignatureView } from './accumulate/raw-client.js';
import { extractAcceptance } from './decode/facts.js';
import { ACC_URL, DOT_SEGMENT, HEX64, UUID, accError, makeEvidenceFiles, makeUpstream, readCapped, send } from './relay.js';
import type { AccountAuthOp, KeyPageOp, KeyPageResult } from './ops/keypage.js';
import type { ProposalScope } from './officer/intake.js';
import type { PageState } from './ops/rotate.js';
import { checkKeyPageChange, KeyPageGuardError, KeyPageRefusal, operationsFromKeyPageOps } from './ops/keypage-guard.js';
import type { PolicyRequest } from './types.js';
import { Logger } from './logger.js';
import type { CountedReader } from './binding/read-cache.js';
import { relayAccountRoute } from './binding/relay-routes.js';
import { ExecutionInputError, findExecution, findKernelExecution, rpcOver } from './binding/evm-execution.js';
import { nodeOf, type EvmNode } from './evm-node.js';

export const RELAY_CLIENT_PREFIX = '/relay';
export type RelayScope = 'proof' | 'tx' | 'pending' | 'governance' | 'chain' | 'pause';

export interface RelayClientsDeps {
  clients: Array<{ name: string; key: string; scopes: RelayScope[] }>;
  /** Credentials a client key must never equal. Checked again here, not only in config. */
  reservedKeys: Array<string | undefined>;
  query: (scope: string, query?: unknown) => Promise<any>;
  gateway?: { url: string; apiKey: string };
  evm: EvmNode[];
  getPolicyRequest: (txHash: string) => Promise<PolicyRequest | undefined>;
  /** `admin.governance_admin_key`. Absent => the governance route is 403. */
  governanceKey?: string;
  /** Pages this signer holds a key for (the keyring). Governance is refused for any other page. */
  pages: () => string[];
  applyKeyPageOp?: (op: KeyPageOp, page: string) => Promise<KeyPageResult>;
  /**
   * G-65: read a key page off the chain at decision time. `POST /relay/governance` validates the WHOLE
   * operation list against what this returns before anything is signed, and refuses when it is absent or
   * the page cannot be read (`page_unreadable`) -- it never assumes a page state.
   */
  readPage?: (page: string) => Promise<PageState>;
  /** Phase 7: record a governance tx this signer submitted that still awaits another signature (officer intake). */
  recordAwaiting?: (r: { txHash: string; page: string; op: KeyPageOp }) => Promise<void>;
  /** Phase 7: `POST /relay/governance/proposal` (officer intake). Absent => 404. */
  propose?: (page: string, operations: KeyPageOp[], proposer: string, scope?: ProposalScope) => Promise<{ status: number; body: unknown }>;
  /** DAX-F188: `POST /relay/governance/proposal/withdraw` (officer intake). Absent => 403, as `propose`. */
  withdrawProposal?: (proposalId: string, by: string, note: string) => Promise<{ status: number; body: unknown }>;
  /**
   * The Accumulate facts the Console's reader needs (scope `chain`): one evaluation view of the SAME read cache the signer's own
   * decision binding uses, so the Console's reads and the signer's share the cache, the TTL, the concurrency bound and the
   * counters. Absent => the chain routes are 503.
   */
  chainReader?: () => CountedReader;
  /**
   * AGT-3: the PERSISTED pause this signer reads before every signature (src/binding/pause-store.ts), for the Console's person-held
   * agent pause (scope `pause`): `GET /relay/pause` reads it, `POST /relay/pause` and `/relay/resume` set and lift a SUBJECT pause
   * with a named seat and a reason (the core's own rules, DE-24 to DE-27). A seat-wide pause stays with the admin route. Absent => 503.
   */
  pause?: { snapshot(): PauseState; set(op: PauseOp): Promise<PauseOutcome>; resume(op: PauseOp): Promise<PauseOutcome> };
  timeoutMs?: number;
  logger: Logger;
  fetchImpl?: typeof fetch;
}

export type RelayClientsHandler = (req: http.IncomingMessage, res: http.ServerResponse, url: URL) => Promise<void>;

const digest = (s: string) => createHash('sha256').update(s).digest();
/** Constant-time: both sides hashed to equal length first, as `bearerMatches` does. */
function keyMatches(given: unknown, expected: string): boolean {
  const ok = timingSafeEqual(digest(typeof given === 'string' ? given : ''), digest(expected));
  return ok && typeof given === 'string' && expected.length > 0;
}

/** A key-page guard refusal as an HTTP answer: 503 when the page could not be read (retryable), else 400. */
function sendRefusal(res: http.ServerResponse, refusal: KeyPageRefusal, txids: string[] = []) {
  return send(res, refusal.reason === 'page_unreadable' ? 503 : 400, {
    txid: txids[txids.length - 1] ?? null, status: 'refused', error: refusal.reason, refusal, txids,
  });
}

/** the chain routes: the account is ONE percent-encoded path segment (no raw slash) */
const CHAIN_ROUTE = new RegExp('^/relay/(data|authorities|history|keybook|chainlen)/([^/]+)$');
const GOV_TYPES = new Set(['add-key', 'remove-key', 'set-threshold', 'set-reject-threshold', 'add-delegate', 'remove-delegate']);
const MAX_GOV_OPS = 10;
/** A list of hashes and names, a few KB for a leg. Also the limit of a payment's status and of the one small evidence file that is relayed, the Midnight entry. */
export const EVIDENCE_LIST_MAX_BYTES = 256 * 1024;
const sameUrl = (a: string, b: string) => a.toLowerCase().replace(/\/+$/, '') === b.toLowerCase().replace(/\/+$/, '');
const accUrlOk = (u: unknown): u is string => typeof u === 'string' && ACC_URL.test(u) && !DOT_SEGMENT.test(u.slice(6));

/** Validate one governance operation into a typed KeyPageOp, or return the reason it is refused. */
export function toKeyPageOp(o: unknown): KeyPageOp | string {
  if (!o || typeof o !== 'object' || Array.isArray(o)) return 'operation must be an object';
  const r = o as Record<string, unknown>;
  const type = r.type;
  if (typeof type !== 'string' || !GOV_TYPES.has(type)) return `operation type must be one of ${[...GOV_TYPES].join(', ')}`;
  switch (type) {
    case 'add-key':
    case 'remove-key':
      if (typeof r.keyHash !== 'string' || !HEX64.test(r.keyHash)) return `${type}: keyHash must be 64 hex characters`;
      return { op: type, keyHash: r.keyHash.replace(/^0x/, '').toLowerCase() };
    case 'set-threshold':
      if (typeof r.threshold !== 'number' || !Number.isInteger(r.threshold) || r.threshold < 1 || r.threshold > 1000) return 'set-threshold: threshold must be a positive integer';
      return { op: type, threshold: r.threshold };
    case 'set-reject-threshold':
      // DAX-F178: the page's reject threshold; the guard refuses one above the entries the page will hold
      if (typeof r.threshold !== 'number' || !Number.isInteger(r.threshold) || r.threshold < 1 || r.threshold > 1000) return 'set-reject-threshold: threshold must be a positive integer';
      return { op: type, threshold: r.threshold };
    default:
      if (!accUrlOk(r.delegate)) return `${type}: delegate must be an acc:// key book URL`;
      return { op: type as 'add-delegate' | 'remove-delegate', delegate: r.delegate };
  }
}

/** EWA SP-07: one account-authority operation of a proposal. Only remove-authority of a key BOOK; anything else is refused by name. */
export function toAccountAuthOp(o: unknown): AccountAuthOp | string {
  if (!o || typeof o !== 'object' || Array.isArray(o)) return 'operation must be an object';
  const r = o as Record<string, unknown>;
  if (r.type !== 'remove-authority') return 'an account-authority proposal carries remove-authority operations only';
  if (Object.keys(r).some((k) => k !== 'type' && k !== 'authority')) return 'remove-authority: only type and authority';
  if (!accUrlOk(r.authority) || /\/\d+\/?$/.test(r.authority)) return 'remove-authority: authority must be an acc:// key book URL';
  return { op: 'remove-authority', authority: r.authority.replace(/\/+$/, '') };
}

/** A seat's signer has little memory and signs with it: it relays no larger evidence file (the largest seen live, of Arbitrum Sepolia on 28 December 2026, has 7.3 MiB). The hub's relay takes 64 MiB. */
export const SEAT_EVIDENCE_FILE_MAX_BYTES = 24 * 1024 * 1024;
export function createRelayClientsHandler(d: RelayClientsDeps): RelayClientsHandler {
  const reserved = d.reservedKeys.filter((k): k is string => !!k);
  for (const c of d.clients) {
    if (!c.key || c.key.length < 16) throw new Error(`relay client ${c.name}: key must be at least 16 characters`);
    if (reserved.includes(c.key)) throw new Error(`relay client ${c.name}: key must not equal an admin or relay credential`);
  }
  const byName = new Map(d.clients.map((c) => [c.name, c]));
  const chains = new Map(d.evm.map((c) => [c.chainId, c]));
  const upstream = makeUpstream({ fetchImpl: d.fetchImpl, timeoutMs: d.timeoutMs, logger: d.logger, gatewayApiKey: d.gateway?.apiKey });
  /**
   * VR C11 (review 5, G2). An empty answer to a call is what a contract without that function gives, and also what a node gives that has no contract there, or
   * not yet. So the same node is asked at one block, the newest it has: the call again, and whether there is code. `at` names that block and its time, for the
   * asker to judge its age; nothing is added when the node does not answer all three alike.
   */
  const emptyAt = async (rpcUrl: string, tx: { to: string; data: string }): Promise<{ at?: { block: number; time: number; code: boolean } }> => {
    const ask = rpcOver((body) => upstream(rpcUrl, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json' }, body }));
    try {
      const head = await ask('eth_getBlockByNumber', ['latest', false]) as { number?: unknown; timestamp?: unknown } | null;
      const [block, time] = [Number(head?.number), Number(head?.timestamp)];
      if (typeof head?.number !== 'string' || typeof head.timestamp !== 'string' || !Number.isSafeInteger(block) || !Number.isSafeInteger(time)) return {};
      const [again, code] = [await ask('eth_call', [tx, head.number]), await ask('eth_getCode', [tx.to, head.number])];
      if (again !== '0x' || typeof code !== 'string' || !/^0x[0-9a-fA-F]*$/.test(code)) return {};
      return { at: { block, time, code: code !== '0x' } };
    } catch { return {}; }
  };
  const DUMMY = 'x'.repeat(32);

  const evidenceFile = makeEvidenceFiles({ fetchImpl: d.fetchImpl, logger: d.logger, gateway: d.gateway, maxFile: SEAT_EVIDENCE_FILE_MAX_BYTES });
  async function gatewayGet(res: http.ServerResponse, path: string, maxBytes?: number) {
    if (!d.gateway) return send(res, 503, { error: 'relay gateway not configured' });
    const out = await upstream(d.gateway.url.replace(/\/+$/, '') + path, {
      method: 'GET', headers: { accept: 'application/json', 'x-api-key': d.gateway.apiKey },
    }, maxBytes);
    if ('error' in out) return send(res, 502, { error: out.error });
    return send(res, out.status, out.body);
  }

  return async (req, res, url) => {
    const path = url.pathname;
    const method = req.method ?? 'GET';

    // --- auth: named client + its own key (constant-time; an unknown name still pays for a compare) ---
    const nameHdr = req.headers['x-relay-client'];
    const client = typeof nameHdr === 'string' ? byName.get(nameHdr) : undefined;
    const keyOk = keyMatches(req.headers['x-api-key'], client?.key ?? DUMMY);
    if (!client || !keyOk) return send(res, 401, { error: 'unauthorized' });
    const need = (scope: RelayScope) => client.scopes.includes(scope);

    let m: RegExpExecArray | null;

    // GET /relay/data|authorities|history|keybook|chainlen/:account  (scope chain; read-only, v3 only, strictly validated: src/binding/relay-routes.ts)
    if ((m = CHAIN_ROUTE.exec(path))) {
      if (!need('chain')) return send(res, 403, { error: 'forbidden: scope chain required' });
      if (method !== 'GET') return send(res, 405, { error: 'method not allowed' });
      if (url.search !== '') return send(res, 400, { error: 'no query parameters are accepted' });
      if (!d.chainReader) return send(res, 503, { error: 'chain reader not configured' });
      const out = await relayAccountRoute(d.chainReader(), m[1] as 'data' | 'authorities' | 'history' | 'keybook' | 'chainlen', m[2]);
      for (const [k, v] of Object.entries(out.headers)) res.setHeader(k, v);
      return send(res, out.status, out.body);
    }

    // AGT-3: the agent pause (scope pause). The signer is the enforcement point: what is set here is journalled and read again before
    // EVERY signature, a reject vote included (orchestrator pausedFor -> PauseStore.check -> core checkSigningFromText).
    if (path === '/relay/pause' || path === '/relay/resume') {
      if (!need('pause')) return send(res, 403, { error: 'forbidden: scope pause required' });
      if (!d.pause) return send(res, 503, { error: 'pause store not configured' });
      if (method === 'GET' && path === '/relay/pause') {
        const st = d.pause.snapshot();
        return send(res, 200, { pauses: st.pauses.filter((p) => p.scope === 'subject') });
      }
      if (method !== 'POST') return send(res, 405, { error: 'method not allowed' });
      let b: Record<string, unknown>;
      try { b = JSON.parse((await readJsonBody(req)) || '{}'); } catch { return send(res, 400, { error: 'body must be JSON' }); }
      if (b === null || typeof b !== 'object' || Array.isArray(b)) return send(res, 400, { error: 'body must be a JSON object' });
      const keys = Object.keys(b).sort().join(',');
      if (keys !== 'by,id,reason,scope') return send(res, 400, { error: 'body must be exactly {scope, id, by, reason}' });
      if (b.scope !== 'subject') return send(res, 400, { error: 'scope must be subject: a seat-wide pause is the admin route' });
      const op = { scope: 'subject' as const, id: String(b.id), by: String(b.by), reason: String(b.reason) };
      const out = path === '/relay/pause' ? await d.pause.set(op) : await d.pause.resume(op);
      if (!out.ok) return send(res, out.reason === 'not_paused' ? 409 : out.reason.startsWith('journal_') ? 500 : 400, { error: out.reason, ...(out.detail !== undefined ? { detail: out.detail } : {}) });
      d.logger.warn({ audit: path === '/relay/pause' ? 'subject_paused' : 'subject_resumed', client: client.name, id: op.id, by: op.by }, 'subject pause changed');
      return send(res, 200, { pauses: out.state.pauses.filter((p) => p.scope === 'subject'), ...(out.status ? { status: out.status } : {}) });
    }

    // GET /relay/proof/tx/:hash
    if ((m = /^\/relay\/proof\/tx\/([^/]+)$/.exec(path))) {
      if (!need('proof')) return send(res, 403, { error: 'forbidden: scope proof required' });
      if (method !== 'GET') return send(res, 405, { error: 'method not allowed' });
      if (!HEX64.test(m[1])) return send(res, 400, { error: 'hash must be 64 hex characters' });
      return gatewayGet(res, `/v1/proof/tx/${m[1].replace(/^0x/, '').toLowerCase()}`);
    }
    // GET /relay/proof/:id/bundle
    if ((m = /^\/relay\/proof\/([^/]+)\/bundle$/.exec(path))) {
      if (!need('proof')) return send(res, 403, { error: 'forbidden: scope proof required' });
      if (method !== 'GET') return send(res, 405, { error: 'method not allowed' });
      if (!UUID.test(m[1])) return send(res, 400, { error: 'id must be a UUID' });
      return gatewayGet(res, `/v1/proof/${m[1].toLowerCase()}/bundle`);
    }
    // GET /relay/transaction/:id/evidence  VR C11: the evidence list of a kernel payment, with who approved it. The gateway answers for the organisation of
    // this signer's own key only (404 for any other payment), and wants `transaction:read` of that key (403 without). Nothing of the caller is passed on.
    if ((m = /^\/relay\/transaction\/([^/]+)\/evidence$/.exec(path))) {
      if (!need('proof')) return send(res, 403, { error: 'forbidden: scope proof required' });
      if (method !== 'GET') return send(res, 405, { error: 'method not allowed' });
      if (!UUID.test(m[1])) return send(res, 400, { error: 'id must be a UUID' });
      return gatewayGet(res, `/v1/transaction/${m[1].toLowerCase()}/evidence`, EVIDENCE_LIST_MAX_BYTES);
    }
    // GET /relay/transaction/:id  VR T-203: where a kernel payment stands, leg by leg, as the gateway states it. Same key, same organisation, same limit.
    if ((m = /^\/relay\/transaction\/([^/]+)$/.exec(path))) {
      if (!need('proof')) return send(res, 403, { error: 'forbidden: scope proof required' });
      if (method !== 'GET') return send(res, 405, { error: 'method not allowed' });
      if (!UUID.test(m[1])) return send(res, 400, { error: 'id must be a UUID' });
      return gatewayGet(res, `/v1/transaction/${m[1].toLowerCase()}`, EVIDENCE_LIST_MAX_BYTES);
    }
    // GET /relay/transaction/:id/evidence/:sha256/file  VR T-393: one evidence file of any size, byte for byte and hashed here, for the Console's evidence bundle.
    if ((m = /^\/relay\/transaction\/([^/]+)\/evidence\/([^/]+)\/file$/.exec(path))) {
      if (!need('proof')) return send(res, 403, { error: 'forbidden: scope proof required' });
      if (method !== 'GET') return send(res, 405, { error: 'method not allowed' });
      return evidenceFile(res, m[1], m[2]);
    }
    // GET /relay/transaction/:id/evidence/:sha256  VR T-203: one evidence file that is canonical JSON and small: the entry of the Midnight attestors. It is
    // written out again from what was read, which for canonical JSON is the same bytes: the asker hashes them. A larger file, or one that is no JSON, is 502.
    if ((m = /^\/relay\/transaction\/([^/]+)\/evidence\/([^/]+)$/.exec(path))) {
      if (!need('proof')) return send(res, 403, { error: 'forbidden: scope proof required' });
      if (method !== 'GET') return send(res, 405, { error: 'method not allowed' });
      if (!UUID.test(m[1])) return send(res, 400, { error: 'id must be a UUID' });
      if (!/^[0-9a-f]{64}$/.test(m[2])) return send(res, 400, { error: 'the file is named by its SHA-256, 64 lowercase hex characters' });
      return gatewayGet(res, `/v1/transaction/${m[1].toLowerCase()}/evidence/${m[2]}`, EVIDENCE_LIST_MAX_BYTES);
    }
    // GET /relay/tx/:hash/signatures?principal=<acc url>
    if ((m = /^\/relay\/tx\/([^/]+)\/signatures$/.exec(path))) {
      if (!need('tx')) return send(res, 403, { error: 'forbidden: scope tx required' });
      if (method !== 'GET') return send(res, 405, { error: 'method not allowed' });
      if (!HEX64.test(m[1])) return send(res, 400, { error: 'hash must be 64 hex characters' });
      const principal = url.searchParams.get('principal') ?? '';
      if (!accUrlOk(principal)) return send(res, 400, { error: 'principal must be an acc:// account URL' });
      const hash = m[1].replace(/^0x/, '').toLowerCase();
      const id = `acc://${hash}@${principal.slice(6).replace(/\/+$/, '')}`;
      let rec: any;
      try { rec = await d.query(id); }
      catch (e) { return accError(res, e); }
      const n = normalizeTxRecord(rec);
      const body = n.body as { type?: unknown } | null;
      // The acceptance fact is decoded from the chain record itself, so a decision service can verify an acceptance
      // this signer never had to sign (e.g. bank compliance checking a customer's firm acceptance, decision 0028).
      const acceptance = extractAcceptance(n.body as Parameters<typeof extractAcceptance>[0], n.principal || principal);
      return send(res, 200, {
        txid: n.txid || id,
        status: n.status,
        header: n.header,
        bodyType: typeof body?.type === 'string' ? body.type : '',
        ...(acceptance ? { acceptance } : {}),
        // DAX-F177 (b): each signature also carries its signer version and, for the initiating one, initiator: true (raw-client.ts relaySignatureView)
        signatures: n.signatures.map(relaySignatureView),
      });
    }
    // GET /relay/tx/:hash/receipt
    if ((m = /^\/relay\/tx\/([^/]+)\/receipt$/.exec(path))) {
      if (!need('tx')) return send(res, 403, { error: 'forbidden: scope tx required' });
      if (method !== 'GET') return send(res, 405, { error: 'method not allowed' });
      if (!HEX64.test(m[1])) return send(res, 400, { error: 'hash must be 64 hex characters' });
      return gatewayGet(res, `/v1/proof/tx/${m[1].replace(/^0x/, '').toLowerCase()}/receipt`);
    }
    // GET /relay/pending/:hash
    if ((m = /^\/relay\/pending\/([^/]+)$/.exec(path))) {
      if (!need('pending')) return send(res, 403, { error: 'forbidden: scope pending required' });
      if (method !== 'GET') return send(res, 405, { error: 'method not allowed' });
      if (!HEX64.test(m[1])) return send(res, 400, { error: 'hash must be 64 hex characters' });
      const pr = await d.getPolicyRequest(m[1].replace(/^0x/, '').toLowerCase());
      if (!pr) return send(res, 404, { error: 'not found' });
      return send(res, 200, pr);
    }
    // POST /relay/evm/:chainId/call  { to, data } -> { result }, and with an empty result `at` (emptyAt below)
    if ((m = /^\/relay\/evm\/([^/]+)\/call$/.exec(path))) {
      if (!need('tx')) return send(res, 403, { error: 'forbidden: scope tx required' });
      if (method !== 'POST') return send(res, 405, { error: 'method not allowed' });
      if (!/^[1-9][0-9]{0,15}$/.test(m[1])) return send(res, 400, { error: 'chainId must be a positive integer' });
      const node = chains.get(Number(m[1]));
      if (!node) return send(res, 404, { error: 'unknown chain' });
      const raw = await readCapped(req, 64 * 1024);
      if (raw === null) return send(res, 413, { error: 'body too large' });
      let b: { to?: unknown; data?: unknown };
      try { b = JSON.parse(raw); } catch { return send(res, 400, { error: 'body must be JSON' }); }
      if (typeof b?.to !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(b.to)) return send(res, 400, { error: 'to must be a 0x 20-byte address' });
      if (typeof b.data !== 'string' || !/^0x(?:[0-9a-fA-F]{2})*$/.test(b.data)) return send(res, 400, { error: 'data must be 0x hex bytes' });
      const rpcUrl = await nodeOf(node, upstream);
      const out = await upstream(rpcUrl, {
        method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_call', params: [{ to: b.to, data: b.data }, 'latest'] }),
      });
      if ('error' in out) return send(res, 502, { error: out.error });
      const rpc = out.body as { result?: unknown; error?: { code?: unknown; message?: unknown; data?: unknown } } | null;
      // VR C11: a contract that reverts has answered, a node that fails has not. Told apart by the error itself (code 3, or revert data), never by its text.
      const reverted = rpc?.error?.code === 3 || (typeof rpc?.error?.data === 'string' && /^0x[0-9a-fA-F]*$/.test(rpc.error.data));
      if (rpc?.error) return send(res, 502, { error: 'eth_call failed', code: rpc.error.code ?? null, ...(reverted ? { reverted: true } : {}) });
      if (typeof rpc?.result !== 'string') return send(res, 502, { error: 'eth_call returned no result' });
      return send(res, 200, { result: rpc.result, ...(rpc.result === '0x' ? await emptyAt(rpcUrl, { to: b.to, data: b.data }) : {}) });
    }
    // POST /relay/evm/:chainId/execution  { account, operationId, fromBlock | fromTime } - read only (AGT scene-verify-9, EVIDENCE-AGT section 1): the ONE
    // transaction in which the account emitted LeafConsumed for this operation id, and whose receipt succeeded (src/binding/evm-execution.ts)
    // or { kernel, kind, transactionHash, fromBlock | fromTime } (VR T-203): the one in which the kernel ran this Accumulate transaction, with its leaf
    if ((m = /^\/relay\/evm\/([^/]+)\/execution$/.exec(path))) {
      if (!need('tx')) return send(res, 403, { error: 'forbidden: scope tx required' });
      if (method !== 'POST') return send(res, 405, { error: 'method not allowed' });
      if (!/^[1-9][0-9]{0,15}$/.test(m[1])) return send(res, 400, { error: 'chainId must be a positive integer' });
      const node = chains.get(Number(m[1]));
      if (!node) return send(res, 404, { error: 'unknown chain' });
      const raw = await readCapped(req, 16 * 1024);
      if (raw === null) return send(res, 413, { error: 'body too large' });
      let b: { account?: unknown; operationId?: unknown; kernel?: unknown; kind?: unknown; transactionHash?: unknown; fromBlock?: unknown; fromTime?: unknown };
      try { b = JSON.parse(raw); } catch { return send(res, 400, { error: 'body must be JSON' }); }
      if (b === null || typeof b !== 'object' || Array.isArray(b)) return send(res, 400, { error: 'body must be a JSON object' });
      const rpcUrl = await nodeOf(node, upstream);
      const rpc = rpcOver((body) => upstream(rpcUrl, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json' }, body }));
      const start = { ...(b.fromBlock !== undefined ? { fromBlock: b.fromBlock as number } : {}), ...(b.fromTime !== undefined ? { fromTime: b.fromTime as number } : {}) };
      try {
        if (b.kernel !== undefined || b.kind !== undefined || b.transactionHash !== undefined) {
          if (b.account !== undefined || b.operationId !== undefined) return send(res, 400, { error: 'give account and operationId, or kernel, kind and transactionHash, not both' });
          return send(res, 200, await findKernelExecution(rpc, { kernel: b.kernel as string, kind: b.kind as 'EXECUTE', transactionHash: b.transactionHash as string, ...start }));
        }
        const answer = await findExecution(rpc, { account: b.account as string, operationId: b.operationId as string, ...start });
        return send(res, 200, answer);
      } catch (e) {
        if (e instanceof ExecutionInputError) return send(res, 400, { error: e.message });
        return send(res, 502, { error: `execution lookup failed: ${(e as Error).message}` });
      }
    }
    // POST /relay/governance/proposal/withdraw  { proposalId, by, note } — DAX-F188; a proposal no signature was sent for becomes
    // `withdrawn` (never prepared again); one with a signature sent is refused by name. Nothing is signed or submitted.
    if (path === '/relay/governance/proposal/withdraw') {
      if (!need('governance')) return send(res, 403, { error: 'forbidden: scope governance required' });
      if (method !== 'POST') return send(res, 405, { error: 'method not allowed' });
      if (!d.governanceKey || !d.withdrawProposal) return send(res, 403, { error: 'proposals disabled (needs admin.governance_admin_key and officer_intake)' });
      if (!keyMatches(req.headers['x-governance-key'], d.governanceKey)) return send(res, 401, { error: 'unauthorized' });
      const raw = await readCapped(req, 16 * 1024);
      if (raw === null) return send(res, 413, { error: 'body too large' });
      let b: { proposalId?: unknown; by?: unknown; note?: unknown };
      try { b = JSON.parse(raw); } catch { return send(res, 400, { error: 'body must be JSON' }); }
      if (b === null || typeof b !== 'object' || Array.isArray(b)) return send(res, 400, { error: 'body must be a JSON object' });
      if (typeof b.proposalId !== 'string' || !/^(?:proposal:)?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(b.proposalId)) {
        return send(res, 400, { error: 'proposalId must be proposal:<uuid>' });
      }
      if (typeof b.by !== 'string' || !/^[^\u0000-\u001f\u007f]{1,128}$/.test(b.by) || b.by.trim() === '') return send(res, 400, { error: 'by must be 1..128 printable characters' });
      if (typeof b.note !== 'string' || !/^[^\u0000-\u001f\u007f]{12,2000}$/.test(b.note.trim())) return send(res, 400, { error: 'note must say why, in 12..2000 printable characters' });
      d.logger.warn({ audit: 'relay_governance_proposal_withdraw', client: client.name, proposalId: b.proposalId, by: b.by }, 'GOVERNANCE PROPOSAL WITHDRAWAL REQUESTED (relay client)');
      const out = await d.withdrawProposal(b.proposalId, b.by.trim(), b.note.trim());
      return send(res, out.status, out.body);
    }
    // POST /relay/governance/proposal  { page, operations: [...], proposer } — Phase 7; nothing is signed or submitted.
    if (path === '/relay/governance/proposal') {
      if (!need('governance')) return send(res, 403, { error: 'forbidden: scope governance required' });
      if (method !== 'POST') return send(res, 405, { error: 'method not allowed' });
      if (!d.governanceKey || !d.propose) return send(res, 403, { error: 'proposals disabled (needs admin.governance_admin_key and officer_intake)' });
      if (!keyMatches(req.headers['x-governance-key'], d.governanceKey)) return send(res, 401, { error: 'unauthorized' });
      const raw = await readCapped(req, 64 * 1024);
      if (raw === null) return send(res, 413, { error: 'body too large' });
      let b: { page?: unknown; operations?: unknown; proposer?: unknown; account?: unknown; signingPage?: unknown };
      try { b = JSON.parse(raw); } catch { return send(res, 400, { error: 'body must be JSON' }); }
      if (!accUrlOk(b?.page)) return send(res, 400, { error: 'page must be an acc:// key page URL' });
      if (typeof b.proposer !== 'string' || !/^[^\u0000-\u001f\u007f]{1,128}$/.test(b.proposer)) return send(res, 400, { error: 'proposer must be 1..128 printable characters' });
      if (!Array.isArray(b.operations) || b.operations.length === 0 || b.operations.length > MAX_GOV_OPS) {
        return send(res, 400, { error: `operations must be an array of 1..${MAX_GOV_OPS}` });
      }
      // EWA SP-07: { page: <the signing page>, account, operations: [remove-authority...] }, an updateAccountAuth on an account the page's book governs.
      // EWA SP-08: { page: <another party's page>, signingPage, operations: [one add-key with its FICTIONAL label] }, the cross-party attempt.
      if (b.account !== undefined && b.signingPage !== undefined) return send(res, 400, { error: 'a proposal names an account (account authority) or a signing page (cross-party), not both' });
      if (b.account !== undefined) {
        if (!accUrlOk(b.account)) return send(res, 400, { error: 'account must be an acc:// account URL' });
        const authorityOps: AccountAuthOp[] = [];
        for (const o of b.operations as unknown[]) {
          const v = toAccountAuthOp(o);
          if (typeof v === 'string') return send(res, 400, { error: v });
          authorityOps.push(v);
        }
        const signingPage = (b.page as string).replace(/\/+$/, '');
        d.logger.warn({ audit: 'relay_governance_proposal', scope: 'account-authority', client: client.name, account: b.account, signingPage, authorityOps, proposer: b.proposer }, 'GOVERNANCE PROPOSAL REQUESTED (relay client, account authority)');
        const out = await d.propose((b.account as string).replace(/\/+$/, ''), [], b.proposer, { kind: 'account-authority', signingPage, authorityOps });
        return send(res, out.status, out.body);
      }
      const ops: KeyPageOp[] = [];
      for (const o of b.operations) {
        const v = toKeyPageOp(o);
        if (typeof v === 'string') return send(res, 400, { error: v });
        ops.push(v);
      }
      if (b.signingPage !== undefined) {
        if (!accUrlOk(b.signingPage)) return send(res, 400, { error: 'signingPage must be an acc:// key page URL' });
        const first = (b.operations as unknown[])[0] as Record<string, unknown> | undefined;
        if (b.operations.length !== 1 || first?.type !== 'add-key') return send(res, 400, { error: 'a cross-party proposal is exactly one add-key' });
        if (typeof first.fictionalLabel !== 'string') return send(res, 400, { error: 'a cross-party add-key carries the fictionalLabel its key hash is the sha256 of' });
        const signingPage = b.signingPage.replace(/\/+$/, '');
        d.logger.warn({ audit: 'relay_governance_proposal', scope: 'cross-party', client: client.name, page: b.page, signingPage, ops, proposer: b.proposer }, 'GOVERNANCE PROPOSAL REQUESTED (relay client, cross-party)');
        const out = await d.propose((b.page as string).replace(/\/+$/, ''), ops, b.proposer, { kind: 'cross-party', signingPage, fictionalLabel: first.fictionalLabel });
        return send(res, out.status, out.body);
      }
      d.logger.warn({ audit: 'relay_governance_proposal', client: client.name, page: b.page, ops, proposer: b.proposer }, 'GOVERNANCE PROPOSAL REQUESTED (relay client)');
      const out = await d.propose((b.page as string).replace(/\/+$/, ''), ops, b.proposer);
      return send(res, out.status, out.body);
    }
    // POST /relay/governance  { page, operations: [...] }
    if (path === '/relay/governance') {
      if (!need('governance')) return send(res, 403, { error: 'forbidden: scope governance required' });
      if (method !== 'POST') return send(res, 405, { error: 'method not allowed' });
      if (!d.governanceKey || !d.applyKeyPageOp) return send(res, 403, { error: 'governance disabled (no admin.governance_admin_key configured)' });
      if (!keyMatches(req.headers['x-governance-key'], d.governanceKey)) return send(res, 401, { error: 'unauthorized' });
      const raw = await readCapped(req, 64 * 1024);
      if (raw === null) return send(res, 413, { error: 'body too large' });
      let b: { page?: unknown; operations?: unknown };
      try { b = JSON.parse(raw); } catch { return send(res, 400, { error: 'body must be JSON' }); }
      if (!accUrlOk(b?.page)) return send(res, 400, { error: 'page must be an acc:// key page URL' });
      const page = d.pages().find((p) => sameUrl(p, b.page as string));
      // Only a page this signer holds a key for (P3: never another party's page, never an arbitrary URL).
      if (!page) return send(res, 403, { error: 'forbidden: page is not held by this signer' });
      if (!Array.isArray(b.operations) || b.operations.length === 0 || b.operations.length > MAX_GOV_OPS) {
        return send(res, 400, { error: `operations must be an array of 1..${MAX_GOV_OPS}` });
      }
      const ops: KeyPageOp[] = [];
      for (const o of b.operations) {
        const v = toKeyPageOp(o);
        if (typeof v === 'string') return send(res, 400, { error: v });
        ops.push(v);
      }
      d.logger.warn({ audit: 'relay_governance_operation', client: client.name, page, ops }, 'GOVERNANCE OPERATION REQUESTED (relay client)');
      // G-65: the whole list, against the page as it reads now, before the first operation is signed --
      // each operation is its own transaction, so refusing the third after submitting the first two would
      // leave the page half-changed. Each operation is checked again, against a fresh read, inside
      // applyKeyPageOp.
      const check = await checkKeyPageChange(d.readPage, page, operationsFromKeyPageOps(ops));
      if (!check.ok) {
        d.logger.warn({ audit: 'relay_governance_refused', client: client.name, page, refusal: check.refusal }, 'GOVERNANCE OPERATION REFUSED: the change would brick the page or the page is unreadable');
        return sendRefusal(res, check.refusal);
      }
      const txids: string[] = [];
      let awaiting = false;
      for (const op of ops) {
        let r: KeyPageResult;
        try {
          r = await d.applyKeyPageOp(op, page);
        } catch (e) {
          if (!(e instanceof KeyPageGuardError)) throw e;
          d.logger.warn({ audit: 'relay_governance_refused', client: client.name, page, refusal: e.refusal }, 'GOVERNANCE OPERATION REFUSED');
          return sendRefusal(res, e.refusal, txids);
        }
        txids.push(...r.submitted);
        // Phase 7: a submitted transaction still waiting for another signature (a delegate's consent, a
        // threshold above one) is recorded so a human on that page can sign it through officer intake.
        if (r.submitted.length && (r.awaitingConsent || !r.ok) && d.recordAwaiting) {
          for (const t of r.submitted) {
            const hash = /([0-9a-fA-F]{64})/.exec(t)?.[1]?.toLowerCase();
            if (hash) await d.recordAwaiting({ txHash: hash, page, op }).catch((e) => d.logger.error({ err: (e as Error).message, tx: hash }, 'could not record awaiting governance transaction'));
          }
        }
        if (!r.ok && r.refusal) {
          d.logger.warn({ audit: 'relay_governance_refused', client: client.name, page, refusal: r.refusal }, 'GOVERNANCE OPERATION REFUSED');
          return sendRefusal(res, r.refusal, txids);
        }
        if (!r.ok) {
          d.logger.warn({ audit: 'relay_governance_result', client: client.name, page, ok: false }, 'GOVERNANCE OPERATION FAILED');
          return send(res, 400, { txid: txids[txids.length - 1] ?? null, status: 'failed', error: r.error ?? 'governance operation failed', txids });
        }
        if (r.awaitingConsent) awaiting = true;
      }
      d.logger.warn({ audit: 'relay_governance_result', client: client.name, page, ok: true, txids }, 'GOVERNANCE OPERATION COMPLETE');
      return send(res, 200, { txid: txids[txids.length - 1] ?? null, status: awaiting ? 'awaiting_consent' : 'confirmed', txids });
    }

    return send(res, 404, { error: 'not found' });
  };
}

/** a request body, at most 4 KiB (a pause body is a few short strings) */
function readJsonBody(req: http.IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    let b = '';
    req.on('data', (c) => { b += c; if (b.length > 4096) { reject(new Error('body too large')); req.destroy(); } });
    req.on('end', () => resolve(b));
    req.on('error', reject);
  });
}
