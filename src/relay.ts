/**
 * Read-only relay. Business Transaction Controls runbook Phase 5.3 (FICTIONAL lab), decision P2.
 *
 * P2: in every cell the headless signer is the ONLY component that talks to the CERTEN gateway or to
 * chains. A component that must READ Accumulate, the gateway's proof API or an EVM chain (the payment
 * hub's release gate) therefore reads through this relay rather than acquiring a chain client of its own.
 *
 * READ-ONLY BY CONSTRUCTION, not by convention:
 *   - Accumulate: only `query` is ever called; there is no route that reaches `submit`.
 *   - Gateway: an exact allowlist of GET proof/transaction paths; path params are validated; no query
 *     string, body or caller header is forwarded; redirects are not followed (the api key stays put).
 *   - EVM: an allowlist of read JSON-RPC methods; a batch containing any other method is refused WHOLE
 *     and nothing is forwarded.
 *   - No route touches the keyring (P3): nothing here can sign, and no response carries key material,
 *     the relay token, the gateway api key or an RPC URL (which often embeds a provider key).
 *
 * Bodies are passed through as the upstream returned them. They are READINGS for the caller to verify,
 * not evidence the relay vouches for — e.g. a proof's `requiredLevel` is relayer-set and never evidence (F5).
 */
import http from 'node:http';
import { createHash, timingSafeEqual } from 'node:crypto';
import { normalizeTxRecord, isDefinitiveNotFound } from './accumulate/raw-client.js';
import { Logger } from './logger.js';
import { nodeOf, type EvmNode } from './evm-node.js';

export const RELAY_PREFIX = '/v1/relay';

export const EVM_READ_METHODS: ReadonlySet<string> = new Set([
  'eth_chainId', 'eth_blockNumber', 'eth_getBlockByNumber', 'eth_getBlockByHash', 'eth_getTransactionReceipt',
  'eth_getTransactionByHash', 'eth_getLogs', 'eth_call', 'eth_getCode',
]);

const MAX_RPC_BODY = 1024 * 1024;
const MAX_BATCH = 100;
export const HEX64 = /^(?:0x)?[0-9a-fA-F]{64}$/;
export const UUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
/** Accumulate URL: authority + optional path; no userinfo, query, fragment, spaces or `@`. */
export const ACC_URL = /^acc:\/\/[A-Za-z0-9][A-Za-z0-9._-]*(?:\/[A-Za-z0-9._-]+)*\/?$/;
/** `.` / `..` path segments are refused outright rather than normalized. */
export const DOT_SEGMENT = /(^|\/)\.{1,2}(\/|$)/;
const TX_ID = /^acc:\/\/([0-9a-fA-F]{64})@([A-Za-z0-9][A-Za-z0-9._-]*(?:\/[A-Za-z0-9._-]+)*)$/;

export interface RelayDeps {
  /** Bearer token callers must present. Resolved secret; never logged or echoed. */
  token: string;
  /** Accumulate v3 `query` (RawAccumulateClient.query). The only Accumulate call the relay can make. */
  query: (scope: string, query?: unknown) => Promise<any>;
  gateway?: { url: string; apiKey: string };
  evm: EvmNode[];
  timeoutMs?: number;
  logger: Logger;
  /** Test seam; defaults to the global fetch. */
  fetchImpl?: typeof fetch;
}

export type RelayHandler = (req: http.IncomingMessage, res: http.ServerResponse, url: URL) => Promise<void>;

export function send(res: http.ServerResponse, code: number, obj: unknown) {
  // JSON only, never cached, and deliberately no Access-Control-* headers: a browser page on another
  // origin gets nothing from this surface.
  res.writeHead(code, { 'content-type': 'application/json', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
  res.end(JSON.stringify(obj));
}

/**
 * Constant-time bearer check. Both sides are hashed first so the comparison runs over equal-length
 * buffers whatever the caller sent — a length mismatch must not return early and leak the token length.
 */
export function bearerMatches(header: string | string[] | undefined, token: string): boolean {
  if (!token || typeof header !== 'string') return false;
  const m = /^Bearer ([^\s]+)$/.exec(header);
  const given = createHash('sha256').update(m ? m[1] : '').digest();
  const expected = createHash('sha256').update(token).digest();
  return timingSafeEqual(given, expected) && m !== null;
}

export function readCapped(req: http.IncomingMessage, cap: number): Promise<string | null> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0, over = false;
    req.on('data', (c: Buffer) => {
      if (over) return;
      size += c.length;
      if (size > cap) { over = true; resolve(null); return; }
      chunks.push(c);
    });
    req.on('end', () => { if (!over) resolve(Buffer.concat(chunks).toString('utf8')); });
    req.on('error', reject);
  });
}

/** The gateway sends no larger evidence file. */
const MAX_EVIDENCE_FILE = 64 * 1024 * 1024;
/** Each step of an evidence file has its own end: the gateway's answer, the reader who takes it, and the wait of the next one for both. */
const EVIDENCE_TIMEOUT_MS = 45_000;
const EVIDENCE_READER_MS = 45_000;
const EVIDENCE_WAIT_MS = 60_000;
/** One evidence file of a kernel payment, by the SHA-256 of its bytes. */
const EVIDENCE_FILE = /^\/v1\/relay\/gateway\/transaction\/([^/]+)\/evidence\/([^/]+)$/;

type GatewayRoute = { re: RegExp; param: 'hash' | 'uuid'; to: (p: string) => string };
/**
 * The gateway paths the relay will fetch — exactly these (api-gateway src/routes/proof.routes.ts and
 * transaction.routes.ts), with nothing derived from caller input but the validated param.
 */
export const GATEWAY_ROUTES: readonly GatewayRoute[] = [
  { re: /^\/v1\/relay\/gateway\/proof\/tx\/([^/]+)\/receipt$/, param: 'hash', to: (p) => `/v1/proof/tx/${p}/receipt` },
  { re: /^\/v1\/relay\/gateway\/proof\/tx\/([^/]+)$/, param: 'hash', to: (p) => `/v1/proof/tx/${p}` },
  { re: /^\/v1\/relay\/gateway\/proof\/([^/]+)\/bundle$/, param: 'uuid', to: (p) => `/v1/proof/${p}/bundle` },
  { re: /^\/v1\/relay\/gateway\/proof\/([^/]+)$/, param: 'uuid', to: (p) => `/v1/proof/${p}` },
  { re: /^\/v1\/relay\/gateway\/transaction\/([^/]+)$/, param: 'uuid', to: (p) => `/v1/transaction/${p}` },
  // the list of the evidence files of a kernel payment; the files themselves are sent byte for byte (see EVIDENCE_FILE)
  { re: /^\/v1\/relay\/gateway\/transaction\/([^/]+)\/evidence$/, param: 'uuid', to: (p) => `/v1/transaction/${p}/evidence` },
];

export type Upstream = (url: string, init: RequestInit, maxBytes?: number) => Promise<{ status: number; body: unknown } | { error: string }>;

interface UpstreamDeps { fetchImpl?: typeof fetch; timeoutMs?: number; logger: Logger; gatewayApiKey?: string }

/**
 * The one way the relay reaches an upstream: no redirects followed, a timeout, and a response that echoes the gateway api key is withheld. With `maxBytes`, a
 * longer answer is dropped while it is read. The answer is the bytes as they came.
 */
function makeUpstreamBytes(d: UpstreamDeps): (url: string, init: RequestInit, maxBytes?: number) => Promise<{ status: number; bytes: Buffer } | { error: string }> {
  const doFetch = d.fetchImpl ?? fetch;
  const timeoutMs = d.timeoutMs ?? 15_000;
  return async (url, init, maxBytes) => {
    let r: Response;
    try {
      r = await doFetch(url, { ...init, redirect: 'manual', signal: AbortSignal.timeout(timeoutMs) });
    } catch (e) {
      // The error text can carry the URL (and so an embedded provider key): log the kind, return nothing.
      d.logger.warn({ err: (e as Error).name }, 'relay: upstream unreachable');
      return { error: 'upstream unreachable' };
    }
    if (r.status >= 300 && r.status < 400) return { error: 'upstream redirected; not followed' };
    let bytes: Buffer;
    try {
      if (maxBytes === undefined) bytes = Buffer.from(await r.arrayBuffer());
      else {
        const parts: Uint8Array[] = [];
        let size = 0;
        for await (const part of (r.body ?? []) as AsyncIterable<Uint8Array>) {
          size += part.length;
          if (size > maxBytes) return { error: 'upstream response too large' };
          parts.push(part);
        }
        bytes = Buffer.concat(parts);
      }
    } catch (e) {
      d.logger.warn({ err: (e as Error).name }, 'relay: upstream broke off');
      return { error: 'upstream unreachable' };
    }
    if (d.gatewayApiKey && bytes.includes(d.gatewayApiKey)) return { error: 'upstream response withheld' };
    return { status: r.status, bytes };
  };
}

/** The same for JSON, which is all that every route but the evidence file takes. Shared by the hub relay and the decision-service relay. */
export function makeUpstream(d: UpstreamDeps): Upstream {
  const read = makeUpstreamBytes(d);
  return async (url, init, maxBytes) => {
    const r = await read(url, init, maxBytes);
    if ('error' in r) return r;
    const text = new TextDecoder().decode(r.bytes);
    if (text === '') return { status: r.status, body: null };
    try { return { status: r.status, body: JSON.parse(text) }; }
    catch { return { error: 'upstream returned non-JSON' }; }
  };
}

/**
 * One evidence file of a payment from the gateway, sent on as the bytes that came, and only when they hash to the name that was asked for. Shared by the hub
 * relay and the decision-service relay. One file at a time, until its last byte has left or its reader has gone: a file can be large, and two together would be twice
 * that in the memory of a seat's signer. A gateway or a reader that hangs is given up, and who has waited too long is told so, before anything is loaded for them.
 */
export function makeEvidenceFiles(d: UpstreamDeps & { gateway?: { url: string; apiKey: string }; evidenceMs?: { gateway: number; reader: number; wait: number }; maxFile?: number }): (res: http.ServerResponse, id: string, sha: string) => Promise<void> {
  const ms = d.evidenceMs ?? { gateway: EVIDENCE_TIMEOUT_MS, reader: EVIDENCE_READER_MS, wait: EVIDENCE_WAIT_MS };
  const fileOf = makeUpstreamBytes({ ...d, timeoutMs: ms.gateway, gatewayApiKey: d.gateway?.apiKey });
  let last: Promise<unknown> = Promise.resolve();
  const one = async (res: http.ServerResponse, gateway: { url: string; apiKey: string }, id: string, sha: string): Promise<void> => {
    const file = await fileOf(`${gateway.url.replace(/\/+$/, '')}/v1/transaction/${id.toLowerCase()}/evidence/${sha}`, { method: 'GET', headers: { 'x-api-key': gateway.apiKey } }, d.maxFile ?? MAX_EVIDENCE_FILE);
    if ('error' in file) return send(res, 502, { error: file.error });
    if (file.status !== 200) return send(res, file.status, { error: 'the gateway did not send the evidence file' });
    if (createHash('sha256').update(file.bytes).digest('hex') !== sha) return send(res, 502, { error: 'the evidence file does not hash to its name' });
    res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': file.bytes.length, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
    await new Promise<void>((done) => {
      if (res.destroyed) return done();
      const slow = setTimeout(() => { d.logger.warn({}, 'relay: an evidence file was not taken in time'); res.destroy(); done(); }, ms.reader);
      res.once('close', () => { clearTimeout(slow); done(); });
      res.end(file.bytes);
    });
  };
  return async (res, id, sha) => {
    if (!UUID.test(id)) return send(res, 400, { error: 'id must be a UUID' });
    if (!/^[0-9a-f]{64}$/.test(sha)) return send(res, 400, { error: 'an evidence file is named by its SHA-256, 64 lowercase hex characters' });
    const gateway = d.gateway;
    if (!gateway) return send(res, 503, { error: 'relay gateway not configured' });
    let waits = true;
    const late = setTimeout(() => { waits = false; send(res, 503, { error: 'another evidence file is being sent; ask again' }); }, ms.wait);
    const mine = last.then(() => {
      clearTimeout(late);
      // answered already, or the asker has gone: nothing is loaded for nobody
      return waits && !res.destroyed ? one(res, gateway, id, sha) : undefined;
    });
    last = mine.catch(() => undefined);
    return mine;
  };
}

export function createRelayHandler(d: RelayDeps): RelayHandler {
  if (!d.token) throw new Error('relay: refusing to start without a token');
  const chains = new Map(d.evm.map((c) => [c.chainId, c]));
  const upstream = makeUpstream({ fetchImpl: d.fetchImpl, timeoutMs: d.timeoutMs, logger: d.logger, gatewayApiKey: d.gateway?.apiKey });

  const evidenceFile = makeEvidenceFiles({ fetchImpl: d.fetchImpl, logger: d.logger, gateway: d.gateway });

  return async (req, res, url) => {
    const path = url.pathname;
    const method = req.method ?? 'GET';
    if (!bearerMatches(req.headers['authorization'], d.token)) return send(res, 401, { error: 'unauthorized' });

    // --- Accumulate ---
    if (path === `${RELAY_PREFIX}/accumulate/tx`) {
      if (method !== 'GET') return send(res, 405, { error: 'method not allowed' });
      const id = url.searchParams.get('id') ?? '';
      const m = TX_ID.exec(id);
      if (!m || DOT_SEGMENT.test(m[2])) return send(res, 400, { error: 'id must be acc://<64-hex-hash>@<principal>' });
      let rec: any;
      try { rec = await d.query(id); }
      catch (e) { return accError(res, e); }
      const out = normalizeTxRecord(rec);
      if (!out.txid) out.txid = id;
      if (!out.hash) out.hash = m[1].toLowerCase();
      return send(res, 200, out);
    }
    if (path === `${RELAY_PREFIX}/accumulate/account`) {
      if (method !== 'GET') return send(res, 405, { error: 'method not allowed' });
      const acct = url.searchParams.get('url') ?? '';
      if (!ACC_URL.test(acct) || DOT_SEGMENT.test(acct.slice(6))) return send(res, 400, { error: 'url must be an acc:// account URL' });
      let rec: any;
      try { rec = await d.query(acct); }
      catch (e) { return accError(res, e); }
      return send(res, 200, rec?.account ?? rec);
    }

    // --- Gateway ---
    if (path.startsWith(`${RELAY_PREFIX}/gateway/`)) {
      if (method !== 'GET') return send(res, 405, { error: 'method not allowed' });
      const ef = EVIDENCE_FILE.exec(path);
      if (ef) return evidenceFile(res, ef[1]!, ef[2]!);
      let target: string | undefined;
      let bad: string | undefined;
      for (const r of GATEWAY_ROUTES) {
        const m = r.re.exec(path);
        if (!m) continue;
        // Validated on the raw segment: no percent-decoding, so nothing encoded can smuggle a `/` or `..`.
        const param = m[1];
        if (r.param === 'hash') {
          if (HEX64.test(param)) target = r.to(param.replace(/^0x/, '').toLowerCase());
          else bad = 'hash must be 64 hex characters';
        } else if (UUID.test(param)) target = r.to(param.toLowerCase());
        else bad = 'id must be a UUID';
        break;
      }
      if (bad) return send(res, 400, { error: bad });
      if (!target) return send(res, 404, { error: 'not found' });
      if (!d.gateway) return send(res, 503, { error: 'relay gateway not configured' });
      const out = await upstream(d.gateway.url.replace(/\/+$/, '') + target, {
        method: 'GET', headers: { accept: 'application/json', 'x-api-key': d.gateway.apiKey },
      });
      if ('error' in out) return send(res, 502, { error: out.error });
      return send(res, out.status, out.body);
    }

    // --- EVM ---
    const em = new RegExp(`^${RELAY_PREFIX}/evm/([^/]+)$`).exec(path);
    if (em) {
      if (method !== 'POST') return send(res, 405, { error: 'method not allowed' });
      if (!/^[1-9][0-9]{0,15}$/.test(em[1])) return send(res, 400, { error: 'chainId must be a positive integer' });
      const node = chains.get(Number(em[1]));
      if (!node) return send(res, 404, { error: 'unknown chain' });
      if (Number(req.headers['content-length'] ?? 0) > MAX_RPC_BODY) return send(res, 413, { error: 'body too large' });
      const raw = await readCapped(req, MAX_RPC_BODY);
      if (raw === null) return send(res, 413, { error: 'body too large' });
      let parsed: unknown;
      try { parsed = JSON.parse(raw); }
      catch { return send(res, 400, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } }); }
      const checked = checkRpc(parsed);
      if ('reject' in checked) return send(res, 200, checked.reject);
      const out = await upstream(await nodeOf(node, upstream), {
        method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json' }, body: JSON.stringify(checked.forward),
      });
      if ('error' in out) return send(res, 502, { error: out.error });
      return send(res, out.status, out.body);
    }

    return send(res, 404, { error: 'not found' });
  };
}

export function accError(res: http.ServerResponse, e: unknown) {
  const msg = (e as Error)?.message ?? '';
  // "No such record" is an answer (404); anything else is a failure to ask (502), never an empty record.
  if (isDefinitiveNotFound(msg)) return send(res, 404, { error: 'not found' });
  return send(res, 502, { error: 'accumulate query failed' });
}

type RpcReq = { jsonrpc: '2.0'; id?: unknown; method: string; params?: unknown };
const rpcErr = (id: unknown, code: number, message: string) => ({ jsonrpc: '2.0', id: id ?? null, error: { code, message } });

/**
 * Validate a JSON-RPC request or batch against the read allowlist. Only re-serialized, validated fields
 * are forwarded. A batch with ANY invalid or forbidden entry is refused whole — partially forwarding a
 * batch would make "nothing forbidden reached the node" depend on per-entry bookkeeping.
 */
export function checkRpc(parsed: unknown): { forward: RpcReq | RpcReq[] } | { reject: unknown } {
  const one = (e: unknown): { ok: RpcReq } | { err: unknown } => {
    if (!e || typeof e !== 'object' || Array.isArray(e)) return { err: rpcErr(null, -32600, 'invalid request') };
    const o = e as Record<string, unknown>;
    const id = typeof o.id === 'string' || typeof o.id === 'number' || o.id === null ? o.id : null;
    if (o.jsonrpc !== '2.0' || typeof o.method !== 'string') return { err: rpcErr(id, -32600, 'invalid request') };
    if (!EVM_READ_METHODS.has(o.method)) return { err: rpcErr(id, -32601, `method not allowed by relay: ${o.method.slice(0, 64)}`) };
    if (o.params !== undefined && (typeof o.params !== 'object' || o.params === null)) return { err: rpcErr(id, -32602, 'invalid params') };
    return { ok: { jsonrpc: '2.0', ...(o.id !== undefined ? { id } : {}), method: o.method, ...(o.params !== undefined ? { params: o.params } : {}) } };
  };
  if (!Array.isArray(parsed)) {
    const r = one(parsed);
    return 'ok' in r ? { forward: r.ok } : { reject: r.err };
  }
  if (parsed.length === 0 || parsed.length > MAX_BATCH) return { reject: rpcErr(null, -32600, `batch must hold 1..${MAX_BATCH} requests`) };
  const results = parsed.map(one);
  if (results.every((r) => 'ok' in r)) return { forward: results.map((r) => (r as { ok: RpcReq }).ok) };
  return {
    reject: results.map((r, i) => ('err' in r ? r.err
      : rpcErr((parsed[i] as Record<string, unknown>).id, -32600, 'batch refused: it contains a request the relay does not allow'))),
  };
}

/** A dedicated listener for the relay when `relay.bind` is set; otherwise the relay shares the health server. */
export function createRelayServer(handler: RelayHandler, logger: Logger): http.Server {
  return http.createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://localhost');
    try {
      if (url.pathname === RELAY_PREFIX || url.pathname.startsWith(`${RELAY_PREFIX}/`)) return await handler(req, res, url);
      send(res, 404, { error: 'not found' });
    } catch (e) {
      logger.error({ err: (e as Error).name }, 'relay error');
      if (!res.headersSent) send(res, 500, { error: 'internal error' });
    }
  });
}
