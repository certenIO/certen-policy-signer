/** Entry point: wire modules from config, run the startup self-check, start servers + poller. */
import { dirname, join } from 'node:path';
import { createHash } from 'node:crypto';
import { parseArgs, helpText, VERSION, BIN } from './cli.js';
import { loadConfig, parseBind, effectiveScopeRules, effectiveSeats, isIntakeOnly, pricedCallsOf, Config } from './config.js';
import { logger as baseLogger } from './logger.js';
import { MapKeyring, buildSignerFromSpec, bookOf, noKeyKeyring, SigningScope } from './signer/keyring.js';
import { RawAccumulateClient } from './accumulate/raw-client.js';
import { HttpPolicyClient, loadPolicyAdapter } from './policy/policy.js';
import { MemoryStore, FileStore } from './store/store.js';
import { Resolver } from './resolver.js';
import { buildRegistry, loadDecoderModules } from './decode/registry.js';
import { makeValueCeilingGuard } from './guard.js';
import { applyKeyPageOp } from './ops/keypage.js';
import { readPage } from './ops/rotate.js';
import { GatewayClient, GatewayVoteBackend } from './vote/adapters/certen-gateway.js';
import { buildNotifier, MultiNotifier, NotifyConfig } from './notify.js';
import { Orchestrator, ScopeRules, WrapperModeOptions } from './orchestrator.js';
import { FileWrapperRegistry, MemoryWrapperRegistry, WrapperRegistry, isRegisteredWrapperPage } from './registry/wrappers.js';
import { chainWrapperReader, checkWrapper, checkWrapperChange } from './delegation/wrapper.js';
import { Poller, openRequestsOf } from './poller.js';
import { createServer, HealthSource } from './server.js';
import { DecisionJournal } from './binding/journal.js';
import { NonceStore } from './binding/nonces.js';
import { PinStore } from './binding/pin-store.js';
import { RefusalReceipts } from './binding/refusals.js';
import { PauseStore } from './binding/pause-store.js';
import { ReadCache } from './binding/read-cache.js';
import { metrics } from './metrics.js';
import { createChainWorld } from './binding/chain-world.js';
import type { SeatRules } from './orchestrator.js';
import { bytesToHex } from './accumulate/signing.js';
import { createRelayHandler, createRelayServer, RelayHandler } from './relay.js';
import { createRelayClientsHandler, RelayClientsHandler } from './relay-clients.js';
import { createCertenIntentDecoder } from './decode/decoders/certen-intent.js';
import { buildSelectorTable } from './decode/abi.js';
import { buildOfficerIntake, startIntakeOnly } from './intake-only.js';
import { buildUnpinnedReadOnly, isUnpinnedReadOnly } from './unpinned.js';
import { buildKernelControl } from './kernel-control.js';
import { awaitingGovernanceRequest } from './display.js';

/** Host of an endpoint URL, for the startup log when `wallet.network` carries no label. */
function hostOf(endpoint: string): string {
  try { return new URL(endpoint).host; } catch { return endpoint; }
}

async function main() {
  // Argument handling before anything else: --help must answer even when there is no config, no key
  // and no network. It is printed raw rather than logged — a help screen wrapped in JSON is not help.
  const inv = parseArgs(process.argv.slice(2));
  if (inv.mode === 'help') { process.stdout.write(helpText()); return; }
  if (inv.mode === 'version') { process.stdout.write(`${BIN} ${VERSION}\n`); return; }
  if (inv.mode === 'store-repair') {
    // EWA-F175: offline, explicit, verifiable; prints counts, lost seqs and the evidence path, never a receipt's content
    const { repairStoreFile } = await import('./store/receipt-repair.js');
    try {
      const { evidence, repair } = repairStoreFile(inv.store, inv.foreignWriter);
      process.stdout.write(`${JSON.stringify({ repaired: inv.store, evidence, sha256: repair.evidence.sha256, counts: repair.counts, lostSeqs: repair.lostSeqs, foreignSeqs: repair.foreignSeqs, foreignWriter: repair.foreignWriter })}\n`);
      return;
    } catch (e) {
      process.stderr.write(`${BIN} store-repair REFUSED ${(e as Error).message}\n`);
      process.exit(3);
    }
  }
  if (inv.mode === 'error') {
    process.stderr.write(`${BIN}: ${inv.message}\nTry '${BIN} --help'.\n`);
    process.exit(2);
  }

  const cfg = loadConfig(inv.configPath);
  const logger = baseLogger.child({ org: cfg.wallet.org_id });

  // --- relay-only process: no scopes, no keyring, no poller, no votes; only the read-only relay listener ---
  if (cfg.relay.only) {
    if (cfg.wallet.scopes?.length) throw new Error('config: relay.only must not configure wallet.scopes');
    const reader = new RawAccumulateClient(cfg.wallet.accumulate_endpoints[0], logger);
    const handler = createRelayHandler({
      token: cfg.relay.token!,
      query: (scope, q) => reader.query(scope, q),
      gateway: cfg.relay.gateway ? { url: cfg.relay.gateway.url, apiKey: cfg.relay.gateway.api_key } : undefined,
      evm: cfg.relay.evm.map((c) => ({ chainId: c.chain_id, rpcUrl: c.rpc_url })),
      timeoutMs: cfg.relay.timeout_ms,
      logger,
    });
    const rb = parseBind(cfg.relay.bind!);
    createRelayServer(handler, logger).listen(rb.port, rb.host);
    logger.info({ bind: cfg.relay.bind, gateway: Boolean(cfg.relay.gateway), evm_chains: cfg.relay.evm.map((c) => c.chain_id) }, 'RELAY-ONLY mode: read-only relay listening; no signing scopes, keyring or poller');
    return;
  }

  // --- unpinned read-only process (EWA-F172, DE-93): every bound seat lacks binding.policy_hash. No keyring, no signer, no poller, no orchestrator,
  // no policy client, no officer intake, no webhook: only /healthz (status unpinned) and the consent watcher's GET /relay/keybook/:book. Every other
  // request is refused by name (signer_unpinned). The pin step writes the hash and restarts the signer into the normal start below.
  if (isUnpinnedReadOnly(cfg)) {
    const reader = new RawAccumulateClient(cfg.wallet.accumulate_endpoints[0], logger);
    const ro = buildUnpinnedReadOnly(cfg, (scope, q) => reader.query(scope, q), logger);
    const { host, port } = parseBind(cfg.health.bind);
    ro.server.listen(port, host, () => logger.info({ host, port }, 'http server listening (unpinned read-only: /healthz and GET /relay/keybook/:book only)'));
    logger.warn({ seats: ro.seats, readOnlyRelay: ro.relayClients !== undefined }, 'UNPINNED READ-ONLY mode: no bound seat loads binding.policy_hash; this signer signs, votes, prepares and accepts NOTHING (signer_unpinned) until the pin step writes the hash and restarts it');
    return;
  }

  // --- intake-only process (Phase 7): officer intake + relay; no keys, no keyring, no poller, no policy engine ---
  if (isIntakeOnly(cfg)) {
    await startIntakeOnly(cfg, logger);
    return;
  }

  // --- signing scopes + keyring (key custody) ---
  // Multi-scope: watch several key pages, each with its own key/provider. Single-scope (signer_url + the
  // top-level `signer`) folds into a one-element list so everything downstream is uniform.
  const scopes: SigningScope[] = (cfg.wallet.scopes?.length)
    ? cfg.wallet.scopes.map((s, i) => ({
        page: s.page,
        book: s.book ?? bookOf(s.page),
        signer: buildSignerFromSpec(s.key, logger, `scope[${i}] ${s.page}`),
        ...(s.acts_for ? { actsFor: s.acts_for } : {}),
        ...(s.keys
          ? {
              keys: Object.fromEntries(
                Object.entries(s.keys).map(([ref, spec]) => [ref, buildSignerFromSpec(spec, logger, `scope[${i}] ${s.page} key[${ref}]`)]),
              ),
            }
          : {}),
      }))
    : cfg.wallet.signer_url
      ? [{
          page: cfg.wallet.signer_url,
          book: bookOf(cfg.wallet.signer_url),
          signer: buildSignerFromSpec(cfg.signer!, logger, cfg.wallet.signer_url),
        }]
      : [];
  // G-69: human-only seats. Watched and decided like keyed scopes, but never in the keyring: no key exists
  // for them in this process, so every signing lookup for their pages refuses (MapKeyring is strict, and a
  // process with no keyed scope at all gets a keyring that holds nothing).
  const humanScopes = (cfg.wallet.human_scopes ?? []).map((s) => ({ page: s.page, book: s.book ?? bookOf(s.page) }));
  if (humanScopes.length) {
    logger.info({ humanScopes: humanScopes.map((s) => s.page) }, 'human-only seats: decided here, signed by their people through officer intake; this signer holds no key for them');
  }
  const keyring = scopes.length ? new MapKeyring(scopes) : noKeyKeyring('human-only signer');
  const endpoint = cfg.wallet.accumulate_endpoints[0];
  logger.info(
    { network: cfg.wallet.network ?? hostOf(endpoint), endpoint, scopes: scopes.map((s) => s.page) },
    scopes.length > 1 ? `starting policy signer (MULTI-SCOPE: ${scopes.length} pages)` : 'starting policy signer',
  );

  const accumulate = new RawAccumulateClient(cfg.wallet.accumulate_endpoints[0], logger, undefined, { submitTimeoutMs: cfg.wallet.submit_timeout_ms });

  /**
   * Build the policy client for one effective policy block.
   *
   * Shared by the process default and every per-scope override so the two cannot diverge — an override
   * gets the same adapter loading, the same HMAC handling, and the same legacy-header warning. Adapter
   * modules are loaded here, at boot, so a broken or missing one stops the process rather than silently
   * leaving the default shape in place and talking the wrong protocol to a real engine.
   */
  const buildPolicyClient = async (p: Config['policy'], label: string) => {
    const adapter = await loadPolicyAdapter(p.adapter_module);
    if (adapter) {
      logger.info({
        scope: label,
        adapter: adapter.name,
        reshapes: [adapter.buildRequest ? 'request' : undefined, adapter.parseResponse ? 'response' : undefined].filter(Boolean),
      }, 'policy adapter loaded');
    }
    return new HttpPolicyClient({
      adapter,
      url: p.url,
      timeoutMs: p.timeout_ms,
      hmacSecret: p.auth === 'hmac' ? p.hmac_secret : undefined,
      signatureHeader: p.signature_header,
      timestampHeader: p.timestamp_header,
      onLegacyHeader: (h) =>
        logger.warn(
          { scope: label, header: h, configured: p.signature_header },
          'policy engine authenticated its response with the legacy header; set policy.signature_header to match your engine',
        ),
    });
  };

  const policy = await buildPolicyClient(cfg.policy, 'default');

  // Durable state: which txs we have already voted on (never vote twice) + the receipt audit trail.
  // In memory, a restart forgets both.
  const store = cfg.store.path ? new FileStore(cfg.store.path) : new MemoryStore();
  if (!cfg.store.path) logger.warn('no store.path configured — signing history and receipts are IN MEMORY and lost on restart');
  else logger.info({ path: cfg.store.path }, 'durable store');

  // Intent decoding: built-ins plus anything from resolver.decoder_modules. Built BEFORE the poller
  // starts — a decoder module that fails to load must stop the boot, not surface later as transactions
  // being described generically to the policy engine.
  const externalDecoders = await loadDecoderModules(cfg.resolver.decoder_modules);
  // Phase 6.1: ABI pins from `decoders.evm_abi` (files already inlined by loadConfig). A broken ABI stops the boot.
  const pins = cfg.decoders.evm_abi.map((e) => ({
    chainId: e.chain_id, address: e.address.toLowerCase(), name: e.name, table: buildSelectorTable(e.abi), ...(e.asset ? { asset: e.asset } : {}),
  }));
  const decoders = buildRegistry(cfg.resolver.decoders, externalDecoders, logger, {
    certenIntent: createCertenIntentDecoder({ pins, labels: cfg.decoders.labels }),
  });
  logger.info({ configVersion: cfg.configVersion, pinnedTargets: pins.map((p) => `${p.chainId}:${p.address}`) }, 'signer config version');
  logger.info({ decoders: decoders.names() }, 'intent decoder chain (first claim wins)');

  const resolver = new Resolver(accumulate, decoders);
  // --- decision binding state (DAX-4S): the journal (nonces consumed, pauses), the persisted pause, the seats ---
  // Beside the store file. Read and VERIFIED here, at boot, before any poller starts: a journal that was edited, truncated or
  // re-chained (against its pin), a pause state that disagrees with it, or a state that cannot be read refuses the start, because
  // a signer that cannot tell what was spent or paused must not sign.
  const nowSeconds = () => Math.floor(Date.now() / 1000);
  const stateDir = cfg.store.path ? dirname(cfg.store.path) : undefined;
  const seatConfigs = effectiveSeats(cfg);
  const journal = new DecisionJournal({
    logId: `certen-signer:${cfg.wallet.org_id}`,
    ...(stateDir ? { path: join(stateDir, 'decision-journal.jsonl'), ...(cfg.store.pin_path ? { pinPath: cfg.store.pin_path } : {}) } : {}),
    onTornTail: (bytes) => logger.warn({ bytes }, 'decision journal: a torn last line (a crash inside an append that never returned) was cut off'),
  });
  if (stateDir) logger.info({ entries: journal.entries().length, head: journal.currentHead()?.seq ?? 0, pinned: true }, 'decision journal verified against its pin');
  else logger.warn('no store.path configured — the decision nonces consumed and the pause are IN MEMORY and lost on restart');
  const pause = new PauseStore({
    journal, ...(stateDir ? { statePath: join(stateDir, 'pause-state.json') } : {}),
    seats: seatConfigs.map((s) => s.seat), nowSeconds,
    onHeal: (m) => logger.warn({ detail: m }, 'persisted pause healed from the journal'),
  });
  const nonces = new NonceStore(journal, nowSeconds);
  // DE-93, DE-94: each bound seat loads the rule-set hash its operator configured; the persisted pin (the `policy.pinned` entries of the verified journal) is
  // compared with it. A seat is pinned only by the explicit step (POST /v1/admin/pin); until then it decides nothing.
  const policyPins = new PinStore({ journal, seats: seatConfigs.flatMap((s) => (s.binding?.policy_hash === undefined ? [] : [{ seat: s.seat, loadedHash: s.binding.policy_hash }])), nowSeconds });
  const refusals = new RefusalReceipts(journal, nowSeconds);
  const seatRules = new Map<string, SeatRules>();
  for (const s of seatConfigs) {
    const b = s.binding;
    seatRules.set(s.page.toLowerCase(), {
      seat: s.seat,
      ...(b ? {
        binding: {
          seat: s.seat, authorizedApprovers: b.authorized_approvers, maxWindowSeconds: b.max_window_seconds,
          policyHash: b.policy_hash!, requireGrant: b.require_grant, allowRaw: b.allow_raw, settlementHorizonSeconds: b.settlement_horizon_seconds,
          ...(b.grantor_adi && b.grantor_book ? { grantorAdi: b.grantor_adi, grantorBook: b.grantor_book } : {}),
        },
      } : {}),
    });
    if (b) {
      const phase = policyPins.snapshot().find((v) => v.seat === s.seat)?.phase;
      logger.info({ page: s.page, seat: s.seat, approvers: b.authorized_approvers.length, maxWindowSeconds: b.max_window_seconds, requireGrant: b.require_grant, allowRaw: b.allow_raw, settlementHorizonSeconds: b.settlement_horizon_seconds, policyPhase: phase }, 'decisions for this seat must be BOUND (certen.decision/v1)');
      if (phase !== 'pinned') logger.warn({ seat: s.seat, phase, loadedPolicyHash: b.policy_hash }, 'this seat decides NOTHING until its policy pin is set: every decision is refused (policy_pin_missing, or policy_hash_mismatch with pin_stale). Pin the loaded hash with POST /v1/admin/pin {seat, hash, by, reason}');
    }
  }
  // The reader of Accumulate facts (READER-MODEL-V2): ONE read cache for the decision binding AND the Console's `chain` relay routes,
  // so they share the cache, the 30-second TTL, the concurrency bound and the node back-off.
  const chainRelay = (cfg.admin.relay_clients ?? []).some((c) => c.scopes.includes('chain'));
  const readCache = seatConfigs.some((s) => s.binding) || chainRelay
    ? new ReadCache((scope, q) => accumulate.query(scope, q), {
        ttlMs: cfg.reader.cache_ttl_seconds * 1000, maxConcurrent: cfg.reader.max_concurrency,
        backoffBaseMs: cfg.reader.backoff_base_ms, backoffMaxMs: cfg.reader.backoff_max_ms, metrics,
      })
    : undefined;
  const bindingWorld = readCache && seatConfigs.some((s) => s.binding)
    ? createChainWorld({ evaluation: () => readCache.evaluation(), nowSeconds })
    : undefined;
  if (readCache) logger.info({ ttlSeconds: cfg.reader.cache_ttl_seconds, maxConcurrency: cfg.reader.max_concurrency, chainRelay }, 'accumulate reader: cached by account and main-chain length, hard TTL, bounded concurrency, node back-off');

  // SR4 local guard: refuse to sign above a value ceiling (see src/guard.ts — gates EVERY leg).
  const guard = cfg.behavior.value_ceiling
    ? makeValueCeilingGuard(BigInt(cfg.behavior.value_ceiling))
    : undefined;
  if (guard) logger.info({ ceiling: cfg.behavior.value_ceiling }, 'SR4 value ceiling active (every leg gated)');

  const delegators = cfg.wallet.attachment_model === 'delegate' && cfg.wallet.delegator_url
    ? [cfg.wallet.delegator_url]
    : undefined;
  // Wrapper mode (wrapper runbook): the enrolment registry names the wrapper books we serve; discovery
  // reads their pending lists and the orchestrator derives each vote's path from the votes recorded there.
  let wrapperRegistry: WrapperRegistry | undefined;
  let wrapperMode: WrapperModeOptions | undefined;
  if (cfg.wallet.attachment_model === 'wrapper') {
    const regPath = cfg.trigger.poller.wrapper_registry_path ?? (cfg.store.path ? join(dirname(cfg.store.path), 'wrappers.json') : undefined);
    wrapperRegistry = regPath ? new FileWrapperRegistry(regPath) : new MemoryWrapperRegistry();
    if (!regPath) logger.warn('wrapper mode with no store.path or wrapper_registry_path — the enrolment registry is IN MEMORY and lost on restart');
    const reg = wrapperRegistry;
    const wrapperReader = chainWrapperReader(accumulate as RawAccumulateClient);
    wrapperMode = {
      ourBook: scopes[0].book, ourPage: scopes[0].page,
      isEnrolledWrapperPage: (page) => isRegisteredWrapperPage(reg, page),
      wrapperBooks: async () => (await reg.list()).map((e) => e.wrapperBook),
      // The invariant, read live before every vote: Trust Stamp's book on every page, at a threshold
      // nobody can meet without it, and the wrapper governed by itself alone.
      checkWrapper: (book) => checkWrapper(wrapperReader, book, scopes[0].book),
      checkWrapperChange: (book, tx) => checkWrapperChange(wrapperReader, book, scopes[0].book, tx),
      registry: reg,
      readPage: (url) => wrapperReader.readPage(url),
    };
    logger.info({ page: scopes[0].page, registry: regPath ?? '(memory)', wrappers: (await reg.list()).length }, 'attachment model: WRAPPER delegate');
  }

  // --- per-scope rules: a fleet rarely shares one rulebook ---
  //
  // Each scope may override `policy` and `behavior`; what it does not state, it inherits. Built here, at
  // boot, so a scope pointing at an unreachable adapter module or an unresolvable secret stops the process
  // — the alternative is discovering it the first time that one agent has work, which could be days later.
  //
  // Only scopes that actually differ get an entry; the map is consulted per transaction, and an absent
  // key means "use the defaults" without allocating a duplicate client per page.
  const scopeRules = new Map<string, ScopeRules>();
  for (const s of [...(cfg.wallet.scopes ?? []), ...(cfg.wallet.human_scopes ?? [])]) {
    const eff = effectiveScopeRules(cfg, s);
    if (!eff.overridden) continue;
    const rules: ScopeRules = {};
    if (s.policy && Object.keys(s.policy).length) {
      rules.policy = await buildPolicyClient(eff.policy, s.page);
    }
    if (s.behavior?.value_ceiling !== undefined) {
      rules.guard = makeValueCeilingGuard(BigInt(eff.behavior.value_ceiling!));
    }
    if (s.behavior?.submit_reject_vote !== undefined) {
      rules.submitRejectVote = eff.behavior.submit_reject_vote;
    }
    scopeRules.set(s.page.toLowerCase(), rules);
    logger.info({
      scope: s.page,
      policyUrl: eff.policy.url,
      valueCeiling: eff.behavior.value_ceiling ?? null,
      submitRejectVote: eff.behavior.submit_reject_vote,
    }, 'scope runs under its own rules');
  }

  // --- how votes reach the chain: DIRECT (we submit) or GATEWAY (the api-gateway relays) ---
  // Either way the org's key stays here and the policy gate is unchanged. Discovery and intent decoding
  // are always ours: the gateway's pending list has no transaction body to gate on.
  let gatewayClient: GatewayClient | undefined;
  let votes;
  if (cfg.gateway.enabled) {
    gatewayClient = new GatewayClient({
      url: cfg.gateway.url!, apiKey: cfg.gateway.api_key!, identity: cfg.gateway.identity!,
      signerUrl: cfg.gateway.signer_url ?? cfg.wallet.signer_url, timeoutMs: cfg.gateway.timeout_ms,
    }, logger);
    votes = new GatewayVoteBackend(gatewayClient, keyring, logger, cfg.behavior.max_bad_version_retries);
    logger.info({ gateway: cfg.gateway.url, identity: cfg.gateway.identity }, 'vote backend: GATEWAY (external signing seam)');
  } else {
    logger.info('vote backend: DIRECT (submitting to Accumulate ourselves)');
  }

  // --- outbound notifications (optional): SMS / email / Slack / webhook, all fire-and-forget ---
  const notifier = buildNotifier(cfg.notify as NotifyConfig, logger);
  if (notifier instanceof MultiNotifier) {
    // Log which channel gets which events. A filter typo shows up here at boot, not as a text message
    // that never arrives during the incident it was configured for.
    for (const { channel, events } of notifier.describe()) {
      logger.info({ channel, events }, 'notification channel enabled');
    }
    if (cfg.notify.webhook?.url && !cfg.notify.webhook.hmac_secret) {
      logger.warn('notify.webhook.url is set without hmac_secret — events go out unsigned, so the receiver cannot tell they came from this signer');
    }
  }

  const orchestrator = new Orchestrator({
    accumulate, keyring, policy, store, resolver, logger, votes,
    notifier, orgId: cfg.wallet.org_id, scopeRules, configVersion: cfg.configVersion, displayLabels: cfg.decoders.labels, pins,
    kernelControl: buildKernelControl(cfg, logger),
    // G-65: an updateKeyPage is approved only after its operations are checked against the page as it reads now.
    readPage: (page) => readPage(accumulate, page),
    humanOnlyPages: humanScopes.map((s) => s.page),
    peoplesPages: cfg.officer_intake?.enabled ? cfg.officer_intake.human_pages ?? [] : [],
    pauses: pause, seats: seatRules, binding: { nonces, pins: policyPins, refusals, ...(bindingWorld ? { world: bindingWorld } : {}), nowSeconds },
    ...(wrapperMode ? { wrapper: wrapperMode } : {}),
    options: {
      submitRejectVote: cfg.behavior.submit_reject_vote,
      maxBadVersionRetries: cfg.behavior.max_bad_version_retries,
      submitOutcomeTimeoutMs: cfg.wallet.submit_outcome_timeout_ms,
      policyTtlSeconds: cfg.policy.async_ttl_seconds,
      guard,
      pricedCalls: pricedCallsOf(cfg.behavior.priced_calls),
      delegators,
      requireSignatureData: cfg.behavior.require_signature_data,
    },
  });

  // Wrapper mode: enrolment settlement on its OWN timer, always on — not a step of a successful poll cycle,
  // so a push-only deployment or a run of failing cycles still brings the registry up to date once the
  // enrolment transactions execute (wrapper runbook, change 6).
  if (wrapperMode) {
    const settleEvery = Math.max(5, cfg.trigger.poller.interval_seconds) * 1000;
    let settling = false;
    setInterval(() => {
      if (settling) return;
      settling = true;
      orchestrator.settleEnrolments()
        .catch((e) => logger.warn({ err: (e as Error).message }, 'enrolment settlement failed; will retry'))
        .finally(() => { settling = false; });
    }, settleEvery).unref();
  }

  // --- SR6 startup self-check: EACH scope's public key MUST be verifiably on its on-chain page ---
  // Fail-closed, per scope. A wallet that cannot prove it holds a key on a page it claims to sign for is
  // misconfigured, and every vote it casts for that page would be rejected by the network — silently.
  // An unreachable page (or one whose key hashes we cannot read) stops boot; that is exactly the case
  // where you most want it to stop.
  for (const scope of scopes) {
    // The page's named keys too: reading a public key never signs, and it is where a key source checks its
    // key (Vault's key type, a PKCS#11 token's extractable/sensitive flags, a KMS key spec). A named key
    // that cannot be read stops the boot here rather than at the first vote cast in that approver's name.
    for (const [ref, named] of Object.entries(scope.keys ?? {})) {
      let namedPub: Uint8Array;
      try {
        namedPub = await named.publicKey();
      } catch (e) {
        throw new Error(`startup self-check: key "${ref}" on ${scope.page} could not be read: ${(e as Error).message}`);
      }
      logger.info({ page: scope.page, keyRef: ref, keyHash: createHash('sha256').update(namedPub).digest('hex') }, 'named signer key readable');
    }
    const pub = await scope.signer.publicKey();
    const keyHash = createHash('sha256').update(pub).digest('hex');
    logger.info({ page: scope.page, pubkey: bytesToHex(pub), keyHash }, 'signer public key');
    try {
      const info = await accumulate.getSignerInfo(scope.page);
      logger.info({ page: scope.page, version: info.version, credits: info.creditBalance }, 'signer page reachable');
      if (info.creditBalance === 0) logger.warn({ page: scope.page }, 'signer page has NO CREDITS — votes will fail to submit until it is funded');

      const rec: any = await (accumulate as RawAccumulateClient).query(scope.page);
      const keys = rec?.account?.keys ?? rec?.data?.keys ?? [];
      if (!keys.length) throw new Error(`SR6: signer page ${scope.page} exposes no key hashes — cannot verify our key is on it`);
      const match = keys.some((k: any) => (k?.publicKeyHash ?? '').toString().toLowerCase() === keyHash);
      if (!match) throw new Error(`SR6: our public key (${keyHash}) is not on ${scope.page} — refusing to start`);
      logger.info({ page: scope.page }, 'SR6 self-check OK: pubkey matches page');
    } catch (e) {
      const msg = (e as Error).message;
      if (!cfg.wallet.allow_unverified_signer) {
        throw new Error(`SR6 self-check failed: ${msg} (set wallet.allow_unverified_signer to override — you will be signing unverified)`);
      }
      logger.warn({ page: scope.page, err: msg }, 'SR6 self-check FAILED but allow_unverified_signer is set — proceeding UNVERIFIED');
    }
  }

  // --- pollers: ONE PER SCOPE, all feeding the shared orchestrator (built before the server so /healthz
  //     can report on them). Each watches its own page + book, on its own backoff. ---
  // Human-only seats are polled exactly as keyed ones: account authority (the page's Pending index) and header
  // authority (the book's signature chain, F25).
  const pollers = cfg.trigger.poller.enabled
    ? [...scopes.map((s) => ({ ...s, human: false })), ...humanScopes.map((s) => ({ ...s, human: true }))].map((scope) => new Poller(
        accumulate, orchestrator, scope.page, cfg.trigger.poller.interval_seconds * 1000,
        logger.child({ scope: scope.page }), Date.now,
        // Supplement, never a replacement -- and only for a keyed scope: the gateway lists work for the keyed
        // identity, and a human-only page must not be handed (and so record) another seat's transactions.
        gatewayClient && !scope.human ? () => gatewayClient!.listPending() : undefined,
        scope.book,
        wrapperRegistry ? { registry: wrapperRegistry, concurrency: cfg.trigger.poller.wrapper_concurrency } : undefined,
        // DAX-F213: every signature request the book was sent, read forward from a durable cursor, and every open request driven until judged
        { cursors: store, revisit: openRequestsOf(store) },
      ))
    : [];
  // Unhealthy if ANY scope's discovery loop is stalled; lastSuccess is the oldest success across them.
  // `scopes()` additionally names WHICH page stalled — on a fleet, the aggregate boolean is not actionable.
  const pollerHealth: HealthSource | undefined = pollers.length
    ? {
        healthy: () => pollers.every((p) => p.healthy()),
        lastSuccess: () => Math.min(...pollers.map((p) => p.lastSuccess())),
        scopes: () => pollers.map((p) => ({ page: p.page(), healthy: p.healthy(), lastSuccess: p.lastSuccess() || null })),
      }
    : undefined;

  // --- read-only relay (P2): other components in the cell read chains and the gateway THROUGH us ---
  let relay: RelayHandler | undefined;
  if (cfg.relay.enabled) {
    relay = createRelayHandler({
      token: cfg.relay.token!,
      query: (scope, q) => (accumulate as RawAccumulateClient).query(scope, q),
      gateway: cfg.relay.gateway ? { url: cfg.relay.gateway.url, apiKey: cfg.relay.gateway.api_key } : undefined,
      evm: cfg.relay.evm.map((c) => ({ chainId: c.chain_id, rpcUrl: c.rpc_url })),
      timeoutMs: cfg.relay.timeout_ms,
      logger,
    });
    const where = cfg.relay.bind ?? cfg.health.bind;
    logger.info({ bind: where, gateway: Boolean(cfg.relay.gateway), evm_chains: cfg.relay.evm.map((c) => c.chain_id) }, 'read-only relay enabled (bearer token required)');
    if (cfg.relay.bind) {
      const rb = parseBind(cfg.relay.bind);
      createRelayServer(relay, logger).listen(rb.port, rb.host);
      relay = undefined;   // its own listener; not also on the health server
    }
  }

  // --- officer intake (Phase 7): personal signatures verified and submitted here; no human key in process ---
  const officerIntake = cfg.officer_intake.enabled ? buildOfficerIntake(cfg, accumulate, store, decoders, logger, (h, authority, raw) => orchestrator.judgeKernelAgain(h, authority, raw), (h) => orchestrator.refreshStoredDisplay(h)) : undefined;
  await officerIntake?.restore();   // G-39: open prepares and proposals survive a restart
  if (officerIntake) logger.info({ humanPages: cfg.officer_intake.human_pages }, 'officer intake enabled on /relay/officer*');

  // --- decision-service relay (6.4): one credential + scope list per Console decision service ---
  const governKeyPage = (op: Parameters<typeof applyKeyPageOp>[1], page: string) =>
    applyKeyPageOp({ accumulate, signer: keyring.forPage(page), logger, page, submitOutcomeTimeoutMs: cfg.wallet.submit_outcome_timeout_ms }, op);
  let relayClients: RelayClientsHandler | undefined;
  if (cfg.admin.relay_clients?.length) {
    const gw = cfg.relay.gateway
      ? { url: cfg.relay.gateway.url, apiKey: cfg.relay.gateway.api_key }
      : cfg.gateway.url && cfg.gateway.api_key ? { url: cfg.gateway.url, apiKey: cfg.gateway.api_key } : undefined;
    relayClients = createRelayClientsHandler({
      clients: cfg.admin.relay_clients,
      reservedKeys: [cfg.admin.api_key, cfg.admin.governance_admin_key, cfg.relay.token],
      query: (scope, q) => accumulate.query(scope, q),
      gateway: gw,
      evm: cfg.relay.evm.map((c) => ({ chainId: c.chain_id, rpcUrl: c.rpc_url })),
      getPolicyRequest: (h) => store.getPolicyRequest(h),
      governanceKey: cfg.admin.governance_admin_key,
      ...(readCache ? { chainReader: () => readCache.evaluation() } : {}),
      pages: () => keyring.scopes().map((s) => s.page),
      // AGT-3: the Console's agent pause writes the SAME persisted pause every signature reads
      pause,
      applyKeyPageOp: governKeyPage,
      // G-65: the whole operation list is checked against the page as it reads now, before anything is signed.
      readPage: (page) => readPage(accumulate, page),
      // Phase 7: a governance tx still awaiting a signature is stored so a human on that page can sign it via officer intake.
      recordAwaiting: async ({ txHash, page, op }) => store.savePolicyRequest(awaitingGovernanceRequest(txHash, page, op, { labels: cfg.decoders.labels })),
      ...(officerIntake ? { propose: officerIntake.propose, withdrawProposal: officerIntake.withdraw } : {}),
      timeoutMs: cfg.relay.timeout_ms,
      logger,
    });
    logger.info({ clients: cfg.admin.relay_clients.map((c) => ({ name: c.name, scopes: c.scopes })), gateway: Boolean(gw) }, 'decision-service relay enabled on /relay/*');
  }

  // --- server (health/metrics/webhook/admin) ---
  const server = createServer({
    relay, relayClients, officerIntake: officerIntake?.handle, configVersion: cfg.configVersion,
    orchestrator, store, keyring, accumulate, pause, nonces, pins: policyPins, logger, poller: pollerHealth,
    ...(wrapperRegistry ? { wrapperRegistry, wrapperOurBook: scopes[0].book } : {}),
    webhookHmacSecret: cfg.trigger.webhook.enabled ? cfg.trigger.webhook.hmac_secret : undefined,
    webhookSignatureHeader: cfg.trigger.webhook.signature_header,
    adminApiKey: cfg.admin.api_key,
    governanceAdminKey: cfg.admin.governance_admin_key,
    metricsPublic: cfg.observability.metrics_public,
    notify: (event) => notifier.emit({ event, at: new Date().toISOString(), orgId: cfg.wallet.org_id }),
    // The set of governable pages is bound HERE, from our own config: `keyring.forPage` throws for any page
    // we do not hold a key for, so a caller can never point governance at an arbitrary page. Default: scope 0.
    keyPage: (op, page) => {
      const target = page ?? scopes[0]?.page ?? '';   // a human-only signer has no scope 0: forPage refuses ''
      return applyKeyPageOp({ accumulate, signer: keyring.forPage(target), logger, page: target, submitOutcomeTimeoutMs: cfg.wallet.submit_outcome_timeout_ms }, op);
    },
    // Reading a page is a READ, so it is bound with no credential of its own beyond the admin key -- unlike
    // keyPage above, which changes who can act and therefore carries a second one. `keyring.forPage` still
    // bounds WHICH pages: the route only ever asks about scopes this wallet holds a key for.
    pageState: (page) => readPage(accumulate, page),
    humanPages: cfg.officer_intake?.enabled ? cfg.officer_intake.human_pages ?? [] : [],
  });
  const { host, port } = parseBind(cfg.health.bind);
  server.listen(port, host, () => logger.info({ host, port }, 'http server listening (health/metrics/webhook/admin)'));

  // The admin routes (incl. SR8 pause) share this listener, so without an api_key they are disabled
  // rather than exposed. Say so at boot — an operator who thinks pause is available must not find out
  // during the incident that it is not.
  if (cfg.admin.api_key) logger.info('admin routes enabled (x-api-key required)');
  else logger.warn({ bind: cfg.health.bind }, 'admin routes DISABLED (403): no admin.api_key configured — SR8 pause is unavailable');

  if (cfg.trigger.webhook.enabled && !cfg.trigger.webhook.hmac_secret) {
    logger.warn('webhook trigger enabled but no hmac_secret set — POST /v1/pending will return 403 rather than accept unauthenticated triggers');
  }

  for (const p of pollers) p.start();
  if (pollers.length) logger.info({ intervalSeconds: cfg.trigger.poller.interval_seconds, pollers: pollers.length }, 'poller started');

  let shuttingDown = false;
  const shutdown = () => {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.info('shutting down');
    for (const p of pollers) p.stop();
    // In-flight signing finishes against the durable store, so a restart resumes rather than re-votes.
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 5000).unref();
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main().catch((e) => { baseLogger.error({ err: e.message }, 'fatal startup error'); process.exit(1); });
