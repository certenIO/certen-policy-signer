/**
 * The signer-facing HTTP surface: raw bytes in, signed raw bytes out.
 *
 * Extracted from the Phase 0 stub so that the MAC choke point exists EXACTLY ONCE. Phase 1 adds a
 * second service (the real, database-backed one) and duplicating this file would mean two places where
 * "sign the exact bytes you write" could drift apart — and drift there does not raise an error, it
 * makes the signer silently stop signing.
 *
 * Everything security-relevant lives here and is not parameterised:
 *
 *   - the body is read as raw bytes and never reparsed before the MAC is checked;
 *   - authentication happens BEFORE parsing, so no work is done on an unauthenticated body;
 *   - every response leaves through one `send()`, which signs the exact string it writes;
 *   - any throw anywhere becomes `pending`, never an approval.
 *
 * What IS parameterised is the decision: `decide(raw, parsed)`. A caller supplies the policy; it cannot
 * supply a way around the transport.
 */
import { createHash, timingSafeEqual } from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Decision } from '../contract/signer-types.js';
import {
  DEFAULT_MAX_SKEW_SECONDS,
  SIGNATURE_HEADER,
  readSignatureHeader,
  signBody,
  verifySignature,
  type VerifyFailure,
} from '../mac.js';

export type ServiceEvent =
  | { type: 'decision'; txHash: string | undefined; requestId: string | undefined; decision: 'approve' | 'deny' | 'pending'; outcome?: string }
  | { type: 'mac-failure'; reason: VerifyFailure; detail: string }
  | { type: 'unparseable'; detail: string }
  | { type: 'invalid-request'; detail: string }
  | { type: 'oversized'; bytes: number }
  | { type: 'not-found'; method: string | undefined; path: string }
  | { type: 'internal-error'; detail: string }
  | { type: 'integrity-warning'; txHash: string | undefined; detail: string }
  | { type: 'declaration'; txHash: string | undefined; accepted: boolean; outcome: string }
  | { type: 'instruction-declaration'; accepted: boolean; outcome: string; declaredBy?: string; instructionHash?: string }
  | { type: 'registration-declaration'; accepted: boolean; outcome: string; declaredBy?: string; registrationHash?: string }
  | { type: 'issuance-declaration'; accepted: boolean; outcome: string; declaredBy?: string; issuanceHash?: string }
  | { type: 'transaction-declaration'; accepted: boolean; outcome: string; declaredBy?: string; declarationHash?: string }
  | { type: 'exception-declaration'; accepted: boolean; outcome: string; declaredBy?: string; declarationHash?: string; requestHash?: string }
  | { type: 'enrolment'; accepted: boolean; outcome: string; inviteId?: string; keyHash?: string; proposalId?: number };

/**
 * What happened to a declaration, in the terms the caller needs.
 *
 * A status code and a machine-readable `reason`, because the three failures are three different
 * actions for whoever is calling: `malformed` means fix the body, `unknown-transaction` means retry
 * shortly, `changed-after-decision` means stop. A single "rejected" would leave a well-behaved
 * integration unable to tell a race from a permanent refusal, and it would retry one of them forever.
 */
export type DeclarationOutcome =
  | { accepted: true; txHash: string; changed: boolean }
  | { accepted: false; status: 400 | 404 | 409; reason: 'malformed' | 'unknown-transaction' | 'changed-after-decision'; detail: string };

export interface TransportOptions {
  /** Shared secret. Unset means the channel is unauthenticated — dev only; entry points refuse it. */
  secret?: string;
  path?: string;
  maxSkewSeconds?: number;
  maxBodyBytes?: number;
  signatureHeader?: string;
  onEvent?: (e: ServiceEvent) => void;
  /**
   * Produce the decision. Receives the raw bytes AND the parse of them (`undefined` if it did not
   * parse), so a caller can validate against the contract without re-reading the socket.
   *
   * A throw here is a failure to decide and becomes `pending`. That is why nothing downstream of this
   * catches its own database errors: the one layer that can tell "waiting" from "broken" is this one.
   */
  decide: (raw: string, parsed: unknown) => Promise<Decision> | Decision;
  /**
   * Runbook E Phase E1. Record what somebody TELLS the console about a transaction the signer sent.
   *
   * ── THE SAME DOOR, NOT A SECOND ONE ────────────────────────────────────────────────────────────
   *
   * `POST /declare` shares everything above the handler with `POST /policy`: the same secret, the same
   * HMAC-SHA256 over `<timestamp>.<rawBody>`, the same replay window, authentication before parsing,
   * and the same `send()` signing the exact bytes it writes. That is deliberate to the point of being
   * the reason this lives in transport.ts at all — a declaration endpoint with its own authentication
   * would be a second trust boundary on the same socket, guarding data that reaches the same screens.
   *
   * ── AND A DIFFERENT KIND OF ANSWER ─────────────────────────────────────────────────────────────
   *
   * `/policy` answers 200 with a `Decision` whatever happens, because the signer's client requires it
   * and because "we have no answer" is itself an answer there: `pending`. Nothing of the sort applies
   * here. The caller is a customer's integration, there is no decision to withhold, and the useful
   * thing to tell it is whether the declaration took effect and whether retrying would help. So this
   * returns a status code, and the fail-closed property it inherits is the one that matters: a
   * declaration that was not recorded is reported as not recorded, and the queue is untouched.
   *
   * Absent means the route does not exist and answers 404 like any other unknown path — which is what
   * a deployment that has not been told about declarations should do.
   */
  declare?: (declaration: unknown) => Promise<DeclarationOutcome> | DeclarationOutcome;
  declarePath?: string;
  /**
   * Phase 6 (contract §3). `POST /declare/instruction`, authenticated by a BEARER token from
   * DECLARATION_TOKENS rather than the policy MAC: the declarer is a party's back office, not the signer,
   * and must not hold the seat's policy secret. The token's NAME is what is recorded as the declarer.
   */
  declareInstruction?: {
    /** name → token. */
    tokens: ReadonlyMap<string, string>;
    handle: (body: unknown, declaredBy: string) => Promise<InstructionDeclarationOutcome> | InstructionDeclarationOutcome;
  };
  /**
   * Phase 9 (G-52). `POST /declare/registration`: a `holder-registration/v1`, authenticated EXACTLY like
   * `/declare/instruction` — a bearer from the seat's DECLARATION_TOKENS, checked before a byte of the
   * body is read, and the token's NAME recorded as the declarer.
   */
  declareRegistration?: {
    /** name → token. */
    tokens: ReadonlyMap<string, string>;
    handle: (body: unknown, declaredBy: string) => Promise<RegistrationDeclarationOutcome> | RegistrationDeclarationOutcome;
  };
  /**
   * EWA-3. `POST /declare/issuance`: an `issuance/v1`, authenticated EXACTLY like `/declare/instruction`
   * and `/declare/registration` (the shared bearer door), the token's NAME recorded as the declarer.
   */
  declareIssuance?: {
    /** name → token. */
    tokens: ReadonlyMap<string, string>;
    handle: (body: unknown, declaredBy: string) => Promise<IssuanceDeclarationOutcome> | IssuanceDeclarationOutcome;
  };
  /**
   * EWA-3 (EWA-F103 a, EWA-F116). `POST /declare/transaction`: an `account-creation/v1`, `authority-change/v1` or
   * `pending-rejection/v1`, authenticated EXACTLY like the other declaration doors (the shared bearer door), the
   * token's NAME recorded as the declarer.
   */
  declareTransaction?: {
    /** name → token. */
    tokens: ReadonlyMap<string, string>;
    handle: (body: unknown, declaredBy: string) => Promise<TransactionDeclarationOutcome> | TransactionDeclarationOutcome;
  };
  /**
   * EWA-F234b (EXCEPTIONS-EWA.md section 9). `POST /declare/exception`: the merchant exception declared to this (co-signer) seat for one request, the
   * exception document and its officers' approval envelope (src/declare/exception-declaration.ts), authenticated EXACTLY like the other declaration
   * doors (the shared bearer door), the token's NAME recorded as the declarer.
   */
  declareException?: {
    /** name → token. */
    tokens: ReadonlyMap<string, string>;
    handle: (body: unknown, declaredBy: string) => Promise<ExceptionDeclarationOutcome> | ExceptionDeclarationOutcome;
  };
  /**
   * EWA-F234b. `GET /declare/exception/:requestHash`: the declaration this (desk) seat hands out for a request it raised an exception for, the body the
   * lane then POSTs unchanged to each co-signer seat's /declare/exception. Bearer-authenticated by the same DECLARATION_TOKENS (the lane holds them).
   * 200 `{ ready: true, requestHash, exceptionHash, declaration }`; 404/409 `{ ready: false, reason, detail?, signed?, threshold? }`.
   */
  exceptionDeclaration?: {
    tokens: ReadonlyMap<string, string>;
    read: (requestHash: string, readBy: string) => Promise<{ status: number; body: Record<string, unknown> }>;
  };
  /**
   * Phase 7 (contract §6). `POST /enrol/request` and `GET /enrol/:inviteId/status`, authenticated by the
   * bearer SIGNLINK_TOKEN (constant-time), NOT the policy MAC: the caller is the firm's sign-link service,
   * which must not hold the seat's policy secret. The invite token inside the body is verified by the handler.
   */
  enrol?: {
    token: string;
    request: (body: unknown) => Promise<EnrolRequestResult>;
    status: (inviteId: string) => Promise<EnrolStatusResult>;
  };
  /** Body of GET /healthz. A throw is caught and reported, never fatal. */
  health?: () => Promise<Record<string, unknown>> | Record<string, unknown>;
  /**
   * Prometheus exposition for GET /metrics. Served UNAUTHENTICATED, like /healthz, because a scraper
   * is a machine on a private network and the numbers are counts and ages — no transaction content,
   * no account, no amount, no reason. Bind the service to a private interface, as the signer does.
   */
  metrics?: { render: () => Promise<string> };
}

export type EnrolRequestResult =
  | { accepted: true; inviteId: string; keyHash: string; proposalId: number; status: string }
  | { accepted: false; status: 400 | 403 | 409 | 410; reason: string; detail: string };

export type EnrolStatusResult =
  | { found: true; inviteId: string; status: string; keyHash?: string; proposalId?: number }
  | { found: false };

export type InstructionDeclarationOutcome =
  | { accepted: true; instructionHash: string; changed: boolean }
  | { accepted: false; status: 400 | 409; reason: string; detail: string };

export type TransactionDeclarationOutcome =
  | { accepted: true; declarationHash: string; changed: boolean }
  | { accepted: false; status: 400 | 409; reason: string; detail: string };

export type ExceptionDeclarationOutcome =
  | { accepted: true; declarationHash: string; requestHash: string; changed: boolean }
  | { accepted: false; status: 400 | 409; reason: string; detail: string };

export type IssuanceDeclarationOutcome =
  | { accepted: true; issuanceHash: string; changed: boolean }
  | { accepted: false; status: 400 | 409; reason: string; detail: string };

export type RegistrationDeclarationOutcome =
  | { accepted: true; registrationHash: string; changed: boolean }
  | { accepted: false; status: 400 | 409; reason: string; detail: string };

/** `name=token,name2=token2` → Map. Empty entries are ignored; a malformed entry throws. */
export function parseDeclarationTokens(raw: string | undefined): Map<string, string> {
  const out = new Map<string, string>();
  for (const part of (raw ?? '').split(',').map((p) => p.trim()).filter(Boolean)) {
    const i = part.indexOf('=');
    const name = i > 0 ? part.slice(0, i).trim() : '';
    const token = i > 0 ? part.slice(i + 1).trim() : '';
    if (!/^[A-Za-z0-9._-]{1,64}$/.test(name) || token.length < 16) {
      throw new Error('DECLARATION_TOKENS entries must be name=token with a token of at least 16 characters');
    }
    out.set(name, token);
  }
  return out;
}

/** Constant-time lookup of a presented bearer token; answers the token's name or undefined. */
export function bearerName(tokens: ReadonlyMap<string, string>, header: string | undefined): string | undefined {
  const m = /^Bearer\s+(\S+)$/i.exec(header ?? '');
  const presented = createHash('sha256').update(m?.[1] ?? '').digest();
  let found: string | undefined;
  for (const [name, token] of tokens) {
    // Every entry is compared, so the time taken does not say which (if any) matched.
    if (timingSafeEqual(presented, createHash('sha256').update(token).digest()) && m) found ??= name;
  }
  return found;
}

export const TRANSPORT_DEFAULTS = {
  path: '/policy',
  /** Runbook E Phase E1. Beside /policy, on the same socket and behind the same MAC. */
  declarePath: '/declare',
  /** Phase 6. Bearer-authenticated, NOT behind the policy MAC. */
  declareInstructionPath: '/declare/instruction',
  /** Phase 9 (G-52). Bearer-authenticated like /declare/instruction. */
  declareRegistrationPath: '/declare/registration',
  declareIssuancePath: '/declare/issuance',
  declareTransactionPath: '/declare/transaction',
  /** EWA-F234b. POST (co-signer intake) and GET /declare/exception/:requestHash (desk read), bearer-authenticated like /declare/transaction. */
  declareExceptionPath: '/declare/exception',
  maxBodyBytes: 64 * 1024,
} as const;

/** The answer when we do not have one. Never an approval, whatever went wrong to get here. */
const PENDING_ON_ERROR: Decision = { decision: 'pending', reason: 'console error; no decision' };

export interface PolicyService {
  server: http.Server;
  listen(port?: number, host?: string): Promise<string>;
  close(): Promise<void>;
  address(): AddressInfo | undefined;
}

export function createPolicyService(opts: TransportOptions): PolicyService {
  const path = opts.path ?? TRANSPORT_DEFAULTS.path;
  const declarePath = opts.declarePath ?? TRANSPORT_DEFAULTS.declarePath;
  const maxBodyBytes = opts.maxBodyBytes ?? TRANSPORT_DEFAULTS.maxBodyBytes;
  const maxSkewSeconds = opts.maxSkewSeconds ?? DEFAULT_MAX_SKEW_SECONDS;
  const signatureHeader = opts.signatureHeader ?? SIGNATURE_HEADER;
  const secret = opts.secret;

  const emit = (e: ServiceEvent): void => {
    try {
      opts.onEvent?.(e);
    } catch {
      /* an observer must never be able to change what we answer */
    }
  };

  /** The ONLY way a response leaves this service. Signs the exact bytes it writes. */
  const send = (res: http.ServerResponse, status: number, body: unknown): void => {
    const raw = JSON.stringify(body);
    const headers: Record<string, string> = {
      'content-type': 'application/json',
      'content-length': String(Buffer.byteLength(raw, 'utf8')),
      'cache-control': 'no-store',
    };
    if (secret) Object.assign(headers, signBody(secret, raw));
    res.writeHead(status, headers);
    res.end(raw);
  };

  const server = http.createServer((req, res) => {
    try {
      handle(req, res);
    } catch (err) {
      emit({ type: 'internal-error', detail: err instanceof Error ? err.message : String(err) });
      if (!res.headersSent) send(res, 200, PENDING_ON_ERROR);
      else res.end();
    }
  });

  /**
   * ── THE SERVER MUST OUTLAST ITS CLIENT'S IDLE TIMER ─────────────────────────────────────────────
   *
   * Node closes an idle keep-alive connection after 5 seconds. A client that pools connections and
   * holds them longer than that will, sooner or later, write a request into a socket this process
   * has already closed and get ECONNRESET back — for no reason to do with the request.
   *
   * That is fail-closed here: a signer that cannot reach us withholds. But it is indistinguishable
   * at the signer from a console that is genuinely broken, it costs a real poll, and it would appear
   * under load and never under test, which is the worst combination for anything on the decision
   * path.
   *
   * The remedy for a SERVER is the opposite of the one for a client: hold the connection open longer
   * than any client will, so the client is always the side that closes and the race has no losing
   * order. 72s is Fastify's default, which is what the web app in this same repo already gets for
   * free; Node requires headersTimeout to exceed keepAliveTimeout, or the other timer tears the idle
   * socket down instead and nothing has been fixed.
   *
   * Found from the test side, where a blocked event loop inverts the same 4s/5s race deterministically
   * — see the note in test/support/fake-idp.ts and docs/DECISIONS.md#keepalive-race.
   */
  server.keepAliveTimeout = 72_000;
  server.headersTimeout = 75_000;

  function handle(req: http.IncomingMessage, res: http.ServerResponse): void {
    const url = new URL(req.url ?? '/', 'http://placeholder');

    if (req.method === 'GET' && url.pathname === '/healthz') {
      void (async () => {
        try {
          const body = opts.health ? await opts.health() : {};
          send(res, 200, { status: 'ok', ...body });
        } catch (err) {
          const detail = err instanceof Error ? err.message : String(err);
          emit({ type: 'internal-error', detail: `health: ${detail}` });
          // Still 200. A liveness probe that fails because the DATABASE is unreachable invites an
          // orchestrator to restart or evict this process — and a console that is gone cannot answer
          // `pending`, while a console that is up with a dead database can. Degradation belongs in the
          // body, where an operator and an alert can read it; it does not belong in a status code that
          // something else will act on automatically.
          send(res, 200, { status: 'degraded', error: detail });
        }
      })();
      return;
    }

    if (req.method === 'GET' && url.pathname === '/metrics' && opts.metrics) {
      void (async () => {
        try {
          const body = await opts.metrics!.render();
          const buf = Buffer.from(body, 'utf8');
          const headers: Record<string, string> = {
            'content-type': 'text/plain; version=0.0.4; charset=utf-8',
            'content-length': String(buf.length),
            'cache-control': 'no-store',
          };
          if (secret) Object.assign(headers, signBody(secret, body));
          res.writeHead(200, headers);
          res.end(buf);
        } catch (err) {
          emit({ type: 'internal-error', detail: `metrics: ${err instanceof Error ? err.message : String(err)}` });
          // A scrape that fails must not take the process with it. 500 here makes `up` go to 0, which
          // is itself an alert.
          send(res, 500, { error: 'metrics unavailable' });
        }
      })();
      return;
    }

    // Two POST routes, one door. Everything between here and the dispatch below — the byte limit,
    // the raw body, the MAC check, the parse — is shared, because the security properties are shared
    // and a second copy of them is a second copy to get wrong.
    const isPolicy = req.method === 'POST' && url.pathname === path;
    const isDeclare = req.method === 'POST' && url.pathname === declarePath && opts.declare !== undefined;

    const isInstruction =
      req.method === 'POST' && url.pathname === TRANSPORT_DEFAULTS.declareInstructionPath && opts.declareInstruction !== undefined;
    if (isInstruction) return handleInstruction(req, res);
    const isRegistration =
      req.method === 'POST' && url.pathname === TRANSPORT_DEFAULTS.declareRegistrationPath && opts.declareRegistration !== undefined;
    if (isRegistration) return handleRegistration(req, res);
    const isIssuance =
      req.method === 'POST' && url.pathname === TRANSPORT_DEFAULTS.declareIssuancePath && opts.declareIssuance !== undefined;
    if (isIssuance) return handleIssuance(req, res);
    const isTransaction =
      req.method === 'POST' && url.pathname === TRANSPORT_DEFAULTS.declareTransactionPath && opts.declareTransaction !== undefined;
    if (isTransaction) return handleTransaction(req, res);
    const isException =
      req.method === 'POST' && url.pathname === TRANSPORT_DEFAULTS.declareExceptionPath && opts.declareException !== undefined;
    if (isException) return handleException(req, res);
    if (req.method === 'GET' && url.pathname.startsWith(TRANSPORT_DEFAULTS.declareExceptionPath + '/') && opts.exceptionDeclaration !== undefined) {
      return handleExceptionRead(req, res, decodeURIComponent(url.pathname.slice(TRANSPORT_DEFAULTS.declareExceptionPath.length + 1)));
    }

    if (opts.enrol && url.pathname.startsWith('/enrol/')) return handleEnrol(req, res, url);

    if (!isPolicy && !isDeclare) {
      emit({ type: 'not-found', method: req.method, path: url.pathname });
      // A console with no declaration handler answers exactly as it did before this route existed.
      return send(res, 404, { error: opts.declare ? `POST ${path} or POST ${declarePath}` : `POST ${path}` });
    }

    const chunks: Buffer[] = [];
    let bytes = 0;
    let aborted = false;

    req.on('data', (c: Buffer) => {
      if (aborted) return;
      bytes += c.length;
      if (bytes > maxBodyBytes) {
        aborted = true;
        emit({ type: 'oversized', bytes });
        send(res, 413, { error: 'request body too large' });
        req.destroy();
        return;
      }
      chunks.push(c);
    });

    req.on('error', (err) => {
      if (aborted) return;
      aborted = true;
      emit({ type: 'internal-error', detail: `request stream: ${err.message}` });
      if (!res.headersSent) send(res, 200, PENDING_ON_ERROR);
    });

    req.on('end', () => {
      if (aborted) return;
      const raw = Buffer.concat(chunks).toString('utf8');

      // Authenticate BEFORE parsing. Parsing an unauthenticated body is work done on an attacker's
      // behalf, and the reply must not vary with the content of a body we have not authenticated.
      if (secret) {
        const { value } = readSignatureHeader(req.headers, signatureHeader);
        const v = verifySignature({ secret, rawBody: raw, signatureHeader: value, maxSkewSeconds });
        if (!v.ok) {
          emit({ type: 'mac-failure', reason: v.reason, detail: v.detail });
          return send(res, 401, { error: 'unauthenticated request' });
        }
      }

      let parsed: unknown;
      try {
        parsed = JSON.parse(raw);
      } catch (err) {
        emit({ type: 'unparseable', detail: err instanceof Error ? err.message : String(err) });
        parsed = undefined;
      }

      if (isDeclare) {
        void (async () => {
          try {
            const outcome = await opts.declare!(parsed);
            if (outcome.accepted) {
              emit({ type: 'declaration', txHash: outcome.txHash, accepted: true, outcome: outcome.changed ? 'recorded' : 'unchanged' });
              send(res, 200, { accepted: true, txHash: outcome.txHash, changed: outcome.changed });
            } else {
              emit({ type: 'declaration', txHash: undefined, accepted: false, outcome: outcome.reason });
              send(res, outcome.status, { accepted: false, reason: outcome.reason, detail: outcome.detail });
            }
          } catch (err) {
            // The declaration was not recorded, and that is all the caller is told. Unlike /policy
            // there is no decision being withheld here: the queue is exactly as it was, the signer
            // will still be answered by the other route, and 503 says the useful thing — try again.
            emit({ type: 'internal-error', detail: `declare: ${err instanceof Error ? err.message : String(err)}` });
            send(res, 503, {
              accepted: false,
              reason: 'console-error',
              detail: 'The console could not record this declaration. Nothing was changed; retry.',
            });
          }
        })();
        return;
      }

      void (async () => {
        try {
          const decision = await opts.decide(raw, parsed);
          send(res, 200, decision);
        } catch (err) {
          // EVERY failure below the transport arrives here: the database is unreachable, the pool is
          // exhausted, a query timed out, a constraint was violated, a bug threw. All of them mean the
          // same thing to the signer — we do not have an answer — and all of them must produce the same
          // reply. This is the single place the fail-closed guarantee is realised in code.
          emit({ type: 'internal-error', detail: err instanceof Error ? err.message : String(err) });
          send(res, 200, PENDING_ON_ERROR);
        }
      })();
    });
  }

  function handleInstruction(req: http.IncomingMessage, res: http.ServerResponse): void {
    const cfg = opts.declareInstruction!;
    handleBearerDeclaration(req, res, cfg.tokens, 'declare/instruction', async (body, name) => {
      const out = await cfg.handle(body, name);
      if (out.accepted) {
        emit({ type: 'instruction-declaration', accepted: true, outcome: out.changed ? 'recorded' : 'unchanged', declaredBy: name, instructionHash: out.instructionHash });
        return { status: 200, body: { accepted: true, instructionHash: out.instructionHash, changed: out.changed } };
      }
      emit({ type: 'instruction-declaration', accepted: false, outcome: out.reason, declaredBy: name });
      return { status: out.status, body: { accepted: false, reason: out.reason, detail: out.detail } };
    }, () => emit({ type: 'instruction-declaration', accepted: false, outcome: 'unauthenticated' }));
  }

  function handleIssuance(req: http.IncomingMessage, res: http.ServerResponse): void {
    const cfg = opts.declareIssuance!;
    handleBearerDeclaration(req, res, cfg.tokens, 'declare/issuance', async (body, name) => {
      const out = await cfg.handle(body, name);
      if (out.accepted) {
        emit({ type: 'issuance-declaration', accepted: true, outcome: out.changed ? 'recorded' : 'unchanged', declaredBy: name, issuanceHash: out.issuanceHash });
        return { status: 200, body: { accepted: true, issuanceHash: out.issuanceHash, changed: out.changed } };
      }
      emit({ type: 'issuance-declaration', accepted: false, outcome: out.reason, declaredBy: name });
      return { status: out.status, body: { accepted: false, reason: out.reason, detail: out.detail } };
    }, () => emit({ type: 'issuance-declaration', accepted: false, outcome: 'unauthenticated' }));
  }

  function handleTransaction(req: http.IncomingMessage, res: http.ServerResponse): void {
    const cfg = opts.declareTransaction!;
    handleBearerDeclaration(req, res, cfg.tokens, 'declare/transaction', async (body, name) => {
      const out = await cfg.handle(body, name);
      if (out.accepted) {
        emit({ type: 'transaction-declaration', accepted: true, outcome: out.changed ? 'recorded' : 'unchanged', declaredBy: name, declarationHash: out.declarationHash });
        return { status: 200, body: { accepted: true, declarationHash: out.declarationHash, changed: out.changed } };
      }
      emit({ type: 'transaction-declaration', accepted: false, outcome: out.reason, declaredBy: name });
      return { status: out.status, body: { accepted: false, reason: out.reason, detail: out.detail } };
    }, () => emit({ type: 'transaction-declaration', accepted: false, outcome: 'unauthenticated' }));
  }

  function handleException(req: http.IncomingMessage, res: http.ServerResponse): void {
    const cfg = opts.declareException!;
    handleBearerDeclaration(req, res, cfg.tokens, 'declare/exception', async (body, name) => {
      const out = await cfg.handle(body, name);
      if (out.accepted) {
        emit({ type: 'exception-declaration', accepted: true, outcome: out.changed ? 'recorded' : 'unchanged', declaredBy: name, declarationHash: out.declarationHash, requestHash: out.requestHash });
        return { status: 200, body: { accepted: true, declarationHash: out.declarationHash, requestHash: out.requestHash, changed: out.changed } };
      }
      emit({ type: 'exception-declaration', accepted: false, outcome: out.reason, declaredBy: name });
      return { status: out.status, body: { accepted: false, reason: out.reason, detail: out.detail } };
    }, () => emit({ type: 'exception-declaration', accepted: false, outcome: 'unauthenticated' }));
  }

  /** EWA-F234b: GET /declare/exception/:requestHash, the desk's declaration for the lane; authenticated before anything is read */
  function handleExceptionRead(req: http.IncomingMessage, res: http.ServerResponse, requestHash: string): void {
    const cfg = opts.exceptionDeclaration!;
    const name = bearerName(cfg.tokens, req.headers['authorization']);
    req.resume();
    if (!name) {
      emit({ type: 'exception-declaration', accepted: false, outcome: 'read-unauthenticated' });
      return send(res, 401, { ready: false, reason: 'unauthenticated' });
    }
    void (async () => {
      try {
        const out = await cfg.read(requestHash, name);
        emit({ type: 'exception-declaration', accepted: out.body['ready'] === true, outcome: out.body['ready'] === true ? 'read-ready' : `read-${String(out.body['reason'])}`, declaredBy: name, requestHash });
        send(res, out.status, out.body);
      } catch (err) {
        emit({ type: 'internal-error', detail: `declare/exception read: ${err instanceof Error ? err.message : String(err)}` });
        send(res, 503, { ready: false, reason: 'console-error', detail: 'The console could not read the exception declaration; retry.' });
      }
    })();
  }

  function handleRegistration(req: http.IncomingMessage, res: http.ServerResponse): void {
    const cfg = opts.declareRegistration!;
    handleBearerDeclaration(req, res, cfg.tokens, 'declare/registration', async (body, name) => {
      const out = await cfg.handle(body, name);
      if (out.accepted) {
        emit({ type: 'registration-declaration', accepted: true, outcome: out.changed ? 'recorded' : 'unchanged', declaredBy: name, registrationHash: out.registrationHash });
        return { status: 200, body: { accepted: true, registrationHash: out.registrationHash, changed: out.changed } };
      }
      emit({ type: 'registration-declaration', accepted: false, outcome: out.reason, declaredBy: name });
      return { status: out.status, body: { accepted: false, reason: out.reason, detail: out.detail } };
    }, () => emit({ type: 'registration-declaration', accepted: false, outcome: 'unauthenticated' }));
  }

  /**
   * The one bearer-authenticated declaration door: authenticate before reading a byte, bound the body,
   * parse JSON, hand it to the route's handler, and turn a throw into a 503 that says nothing was recorded.
   * /declare/instruction and /declare/registration share it so their authentication cannot drift apart.
   */
  function handleBearerDeclaration(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    tokens: ReadonlyMap<string, string>,
    label: string,
    handle: (body: unknown, declaredBy: string) => Promise<{ status: number; body: Record<string, unknown> }>,
    onUnauthenticated: () => void,
  ): void {
    // Authenticate before reading a byte of the body.
    const name = bearerName(tokens, req.headers['authorization']);
    if (!name) {
      onUnauthenticated();
      req.resume();
      return send(res, 401, { accepted: false, reason: 'unauthenticated' });
    }
    const chunks: Buffer[] = [];
    let bytes = 0;
    let aborted = false;
    req.on('data', (c: Buffer) => {
      if (aborted) return;
      bytes += c.length;
      if (bytes > maxBodyBytes) {
        aborted = true;
        emit({ type: 'oversized', bytes });
        send(res, 413, { error: 'request body too large' });
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('error', () => {
      if (!aborted && !res.headersSent) send(res, 400, { accepted: false, reason: 'unreadable' });
      aborted = true;
    });
    req.on('end', () => {
      if (aborted) return;
      let parsed: unknown;
      try {
        parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      } catch {
        return send(res, 400, { accepted: false, reason: 'malformed', detail: 'body is not JSON' });
      }
      void (async () => {
        try {
          const out = await handle(parsed, name);
          send(res, out.status, out.body);
        } catch (err) {
          emit({ type: 'internal-error', detail: `${label}: ${err instanceof Error ? err.message : String(err)}` });
          send(res, 503, { accepted: false, reason: 'console-error', detail: 'The declaration was not recorded; retry.' });
        }
      })();
    });
  }

  function handleEnrol(req: http.IncomingMessage, res: http.ServerResponse, url: URL): void {
    const cfg = opts.enrol!;
    const statusMatch = /^\/enrol\/([^/]+)\/status$/.exec(url.pathname);
    const isRequest = url.pathname === '/enrol/request';
    if (!isRequest && !statusMatch) {
      req.resume();
      emit({ type: 'not-found', method: req.method, path: url.pathname });
      return send(res, 404, { error: 'POST /enrol/request or GET /enrol/:inviteId/status' });
    }
    // Authenticate before reading a byte of the body. One token, compared in constant time.
    if (!bearerName(new Map([['sign-link', cfg.token]]), req.headers['authorization'])) {
      req.resume();
      emit({ type: 'enrolment', accepted: false, outcome: 'unauthenticated' });
      return send(res, 401, { accepted: false, reason: 'unauthenticated' });
    }
    if (statusMatch) {
      req.resume();
      if (req.method !== 'GET') return send(res, 405, { error: 'method not allowed' });
      void (async () => {
        try {
          const out = await cfg.status(decodeURIComponent(statusMatch[1]!));
          if (!out.found) return send(res, 404, { found: false });
          send(res, 200, out);
        } catch (err) {
          emit({ type: 'internal-error', detail: `enrol/status: ${err instanceof Error ? err.message : String(err)}` });
          send(res, 503, { reason: 'console-error' });
        }
      })();
      return;
    }
    if (req.method !== 'POST') {
      req.resume();
      return send(res, 405, { error: 'method not allowed' });
    }
    const chunks: Buffer[] = [];
    let bytes = 0;
    let aborted = false;
    req.on('data', (c: Buffer) => {
      if (aborted) return;
      bytes += c.length;
      if (bytes > maxBodyBytes) {
        aborted = true;
        emit({ type: 'oversized', bytes });
        send(res, 413, { error: 'request body too large' });
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('error', () => {
      if (!aborted && !res.headersSent) send(res, 400, { accepted: false, reason: 'unreadable' });
      aborted = true;
    });
    req.on('end', () => {
      if (aborted) return;
      let parsed: unknown;
      try {
        parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      } catch {
        return send(res, 400, { accepted: false, reason: 'malformed', detail: 'body is not JSON' });
      }
      void (async () => {
        try {
          const out = await cfg.request(parsed);
          if (out.accepted) {
            emit({ type: 'enrolment', accepted: true, outcome: 'proposed', inviteId: out.inviteId, keyHash: out.keyHash, proposalId: out.proposalId });
            send(res, 200, out);
          } else {
            emit({ type: 'enrolment', accepted: false, outcome: out.reason });
            send(res, out.status, { accepted: false, reason: out.reason, detail: out.detail });
          }
        } catch (err) {
          emit({ type: 'internal-error', detail: `enrol/request: ${err instanceof Error ? err.message : String(err)}` });
          send(res, 503, { accepted: false, reason: 'console-error', detail: 'The enrolment request was not recorded; retry.' });
        }
      })();
    });
  }

  return {
    server,
    listen(port = 0, host = '127.0.0.1') {
      return new Promise<string>((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, host, () => {
          server.removeListener('error', reject);
          const a = server.address() as AddressInfo;
          resolve(`http://${host}:${a.port}${path}`);
        });
      });
    },
    close() {
      return new Promise<void>((resolve) => server.close(() => resolve()));
    },
    address() {
      const a = server.address();
      return a && typeof a === 'object' ? a : undefined;
    },
  };
}
