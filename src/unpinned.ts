/**
 * EWA-F172: the UNPINNED READ-ONLY start of a bound signer. FICTIONAL Business Transaction Controls lab.
 *
 * A bound seat decides nothing until its loaded rule-set hash is pinned (DE-93). Its operator writes that hash into `binding.policy_hash` only at the pin
 * step, and the pin step needs the seat's roster to record the approvers the chain already holds (approver_page_mismatch otherwise). The roster's consent
 * watcher sees those approvers only through THIS signer's relay (GET /relay/keybook/:book, scope chain): a signer that exits while unpinned deadlocks the
 * order up -> enroll -> pin for every new seat.
 *
 * So a signer whose bound seats ALL lack `binding.policy_hash` starts in this mode instead of exiting. The mode is built so that DE-93 holds by construction,
 * not by a flag checked on each path:
 *   - it builds NO keyring, no signer, no key-spec client, no orchestrator, no poller, no policy client, no officer intake, no webhook listener, no hub relay,
 *     no journal writer: there is nothing in the process that could sign, vote, prepare or accept a decision;
 *   - the ONLY reader it holds is a read cache over the Accumulate `query` function (never a submitting client);
 *   - it serves exactly two things: `GET /healthz` (`status: unpinned`, HTTP 503, because this process cannot do a signer's work) and the chain relay route
 *     the consent watcher reads, `GET /relay/keybook/:book`, through the SAME authenticated relay-client handler (named client, own key, scope `chain`) and
 *     the same strict validation as a pinned signer;
 *   - every other request, of any method, is refused BY NAME: HTTP 503 `{ error: "signer_unpinned" }`. That covers the decision webhook, every admin route
 *     (pin, pause, resume, requests, approve, governance, nonces), officer intake (prepare, submit, proposals), the hub relay and every other relay route.
 * The pin step writes the hash and restarts the signer; with every bound seat's hash present the normal start runs, and the seat stays
 * `policy_pin_missing` until POST /v1/admin/pin (DE-93, unchanged).
 */
import http from 'node:http';
import type { Config, EffectiveSeat } from './config.js';
import { effectiveSeats } from './config.js';
import type { Logger } from './logger.js';
import { ReadCache } from './binding/read-cache.js';
import type { ChainQuery } from './binding/node-source.js';
import { createRelayClientsHandler, type RelayClientsHandler } from './relay-clients.js';

/** the one refusal of this mode: every path that could sign, vote, prepare, accept or change anything */
export const SIGNER_UNPINNED = 'signer_unpinned';

/** the bound seats of a config that carry no `binding.policy_hash` */
export function unpinnedBoundSeats(cfg: Pick<Config, 'wallet' | 'binding'>): EffectiveSeat[] {
  return effectiveSeats(cfg).filter((s) => s.binding !== undefined && s.binding.policy_hash === undefined);
}

/**
 * True when the signer must start UNPINNED READ-ONLY: it has at least one bound seat and NONE of its bound seats loads a policy hash. A signer whose bound
 * seats are partly pinned is refused at boot (config.ts validateBindings): one process either signs for every one of its seats under a loaded hash or for none.
 */
export function isUnpinnedReadOnly(cfg: Pick<Config, 'wallet' | 'binding'>): boolean {
  const bound = effectiveSeats(cfg).filter((s) => s.binding !== undefined);
  return bound.length > 0 && bound.every((s) => s.binding!.policy_hash === undefined);
}

/** the only route this mode serves besides /healthz: the consent watcher's roster read (the book is ONE percent-encoded path segment) */
const KEYBOOK_ROUTE = /^\/relay\/keybook\/[^/]+$/;

export interface UnpinnedReadOnlyDeps {
  /** the bound seats, all unpinned: shown on /healthz */
  seats: Array<{ seat: string; page: string }>;
  /** the relay-client handler restricted to the chain reader; absent when the config names no relay client with scope `chain` */
  relayClients?: RelayClientsHandler;
  logger: Logger;
}

function send(res: http.ServerResponse, code: number, obj: unknown): void {
  const s = JSON.stringify(obj);
  res.writeHead(code, { 'content-type': 'application/json' });
  res.end(s);
}

/** the health answer of this mode: unpinned, signing false, and whether the read-only relay is served */
export function unpinnedHealth(d: Pick<UnpinnedReadOnlyDeps, 'seats' | 'relayClients'>): Record<string, unknown> {
  return {
    status: 'unpinned',
    mode: 'unpinned_read_only',
    signing: false,
    reason: SIGNER_UNPINNED,
    readOnlyRelay: d.relayClients !== undefined,
    seats: d.seats.map((s) => ({ seat: s.seat, page: s.page, phase: 'unpinned' })),
    detail: 'no bound seat of this signer loads binding.policy_hash: it signs, votes, prepares and accepts nothing (DE-93); the pin step writes the hash and restarts it into normal operation',
  };
}

export function createUnpinnedReadOnlyServer(d: UnpinnedReadOnlyDeps): http.Server {
  return http.createServer((req, res) => {
    void (async () => {
      const method = req.method ?? 'GET';
      let url: URL;
      try {
        url = new URL(req.url ?? '/', 'http://localhost');
      } catch {
        return send(res, 400, { error: 'bad request' });
      }
      const path = url.pathname;
      if (method === 'GET' && (path === '/healthz' || path === '/health')) return send(res, 503, unpinnedHealth(d));
      if (method === 'GET' && KEYBOOK_ROUTE.test(path)) {
        if (!d.relayClients) return send(res, 503, { error: SIGNER_UNPINNED, detail: 'this unpinned signer has no relay client with scope chain: the read-only relay is not served' });
        return d.relayClients(req, res, url);
      }
      d.logger.warn({ method, path, refusal: SIGNER_UNPINNED }, 'refused: this signer is UNPINNED (read-only); it signs, votes, prepares and accepts nothing');
      return send(res, 503, { error: SIGNER_UNPINNED, detail: 'this signer is unpinned and read-only: only GET /healthz and GET /relay/keybook/:book are served (DE-93, EWA-F172)' });
    })().catch((err: Error) => {
      d.logger.error({ err: err.message }, 'unpinned read-only server error');
      if (!res.headersSent) send(res, 500, { error: 'internal' });
    });
  });
}

/**
 * Build the unpinned read-only process from a config `isUnpinnedReadOnly` accepted. `query` is the Accumulate READ function (the caller passes
 * `RawAccumulateClient.query`, never the client itself): nothing here can submit.
 */
export function buildUnpinnedReadOnly(cfg: Config, query: ChainQuery, logger: Logger): UnpinnedReadOnlyDeps & { server: http.Server } {
  if (!isUnpinnedReadOnly(cfg)) throw new Error('unpinned read-only: this config has a bound seat that loads a policy hash; start the signer normally');
  const seats = unpinnedBoundSeats(cfg).map((s) => ({ seat: s.seat, page: s.page }));
  const chainClients = (cfg.admin.relay_clients ?? []).filter((c) => c.scopes.includes('chain'));
  let relayClients: RelayClientsHandler | undefined;
  if (chainClients.length > 0) {
    const cache = new ReadCache(query, {
      ttlMs: cfg.reader.cache_ttl_seconds * 1000, maxConcurrent: cfg.reader.max_concurrency,
      backoffBaseMs: cfg.reader.backoff_base_ms, backoffMaxMs: cfg.reader.backoff_max_ms,
    });
    relayClients = createRelayClientsHandler({
      // each client keeps ONLY its chain scope: no other relay scope exists in this process
      clients: chainClients.map((c) => ({ name: c.name, key: c.key, scopes: ['chain' as const] })),
      reservedKeys: [cfg.admin.api_key, cfg.admin.governance_admin_key, cfg.relay.token],
      query: async () => { throw new Error(SIGNER_UNPINNED); },
      evm: [],
      getPolicyRequest: async () => undefined,
      pages: () => [],
      chainReader: () => cache.evaluation(),
      timeoutMs: cfg.relay.timeout_ms,
      logger,
    });
  }
  const deps = { seats, ...(relayClients ? { relayClients } : {}), logger };
  return { ...deps, server: createUnpinnedReadOnlyServer(deps) };
}
