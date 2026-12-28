# Operations

Procedures for running this signer in production. Each states the **problem**, the **procedure**, and how
you **confirm** it worked.

"Confirmed" throughout means confirmed by observing the network or the running system — not by a command
exiting 0. That distinction matters more here than in most software: Accumulate executes asynchronously,
so a submitted transaction is not a completed one, and the difference between those two is where key
rotations go wrong.

| | |
|---|---|
| [Deploy](#deploy) | Both key postures |
| [Rotate the signing key](#rotate-the-signing-key) | Three modes, and how to pick |
| [Emergency stop](#emergency-stop) | Pause and resume |
| [Production cutover](#production-cutover) | Moving off a test network |
| [Backup and restore](#backup-and-restore) | The state file is the audit trail |
| [Restart and upgrade](#restart-and-upgrade) | The signing gap, and why there is one replica |
| [Release checks](#release-checks) | What to run before shipping a change |

---

## Deploy

### Pilot posture — key in process

The key is held in the signer's memory, read from a **mounted secret file**.

> Use a file, not an environment variable. Env vars are readable via `docker inspect` and
> `/proc/<pid>/environ`, and they leak into logs and crash dumps.

```bash
cd deploy
printf '%s' '<64-hex-char seed>' > signer-seed.txt && chmod 600 signer-seed.txt   # gitignored
cp .env.example .env          # set ADMIN_API_KEY
$EDITOR config.pilot.yaml     # wallet.org_id + wallet.signer_url
docker compose up -d --build
```

**Confirm:** `SR6 self-check OK` in the logs (the key is verifiably on the page), `/healthz` returns 200
with `poller.healthy: true`, and `POST /v1/admin/pause` **without** `x-api-key` returns 401/403.

### Production posture — key in Vault

The key is generated inside Vault and **never leaves it**. The signer sends a 32-byte preimage and
receives a signature; compromising the signer does not yield the key.

1. Create the ed25519 transit key (once):
   ```bash
   vault secrets enable transit
   vault write -f transit/keys/org-accum type=ed25519
   ```
2. Read its **public** key and derive the Accumulate key hash — the only thing that ever leaves Vault:
   ```bash
   # public_key is base64; the key page carries sha256(public_key_bytes)
   vault read -format=json transit/keys/org-accum
   ```
3. Put that key hash on your Accumulate key page — at onboarding for a new identity, or by
   [rotating](#rotate-the-signing-key) an existing page onto the Vault key.
4. Give the signer a Vault **token**, never a key:
   ```bash
   cd deploy
   $EDITOR config.vault.yaml     # signer.vault.addr / key_name; org_id; signer_url
   VAULT_TOKEN=<token> ADMIN_API_KEY=<key> docker compose -f docker-compose.vault.yml up -d --build
   ```

**Confirm:** `SR6 self-check OK` — the signer proving *on chain* that the key on your page is Vault's
public key. If it is not, it refuses to start.

**Beyond the example stack:** a real Vault cluster (not `-dev`, which is in-memory and auto-unsealed); a
scoped policy granting only `transit/sign/<key>` and read on `transit/keys/<key>`; a short-lived token via
AppRole or Kubernetes auth; and Vault audit logging enabled — its log is then a second, independent record
of every signature you produced.

---

## Rotate the signing key

**When:** suspected compromise, staff turnover, scheduled rotation, or migrating from the pilot posture to
Vault.

**The critical point:** a submitted rotation is **not** a rotated key. Rotation must be confirmed by
reading the key page's listed key hashes. The tooling does this and refuses to report success otherwise.

### The page version is not cosmetic — it decides which mode you want

The key page's **version** is the network's key-state guard. A signature carries `signerVersion`, and
bumping the version resets the page's nonces, invalidating signatures made at the old version. Accumulate's
two rotation transaction types treat it differently, deliberately:

- **`UpdateKey`** — swaps the key hash in place; nonces are not reset. Until the network turns on
  KourouPatch1 it does **not** change the page version, and **signatures already made at the current version
  remain valid.** From that patch on it advances the version by one, and they do not: **every transaction that
  still waits for signatures of this page has to be signed again.** Let waiting payments finish before a
  routine rotation.
- **`UpdateKeyPage`** — advances the version and resets all nonces, so **old-version signatures become
  invalid.**

**Consequence: for a compromised key, use `update` — not the default `updateKey`.** `updateKey` removes the
attacker's key from the page but, before KourouPatch1, does nothing about whatever they already signed at the
current version.

### Choosing a mode

| Mode | Transactions | Version | Downtime | Use when |
|---|---|---|---|---|
| `updateKey` *(default)* | 1, atomic | unchanged | brief — restart onto the new key | **Routine, scheduled rotation.** Simplest; no window where the page holds both keys or neither. |
| `update` | 1, atomic | +1 (nonces reset) | brief | **Suspected compromise.** Also the right form when replacing one entry of a multi-key page. |
| `add-then-remove` | 2 | +2 | none | **Zero-downtime** planned migrations, e.g. pilot key → Vault. The page briefly holds both keys, so you bring the signer up on the new key *while the old one still works*, confirm it signs, then remove the old key. **Not for a compromised key** — it leaves the attacker's key valid throughout the window. Requires the page threshold to tolerate the extra key. |

### Suspected compromise — do this first, ask questions after

```bash
curl -XPOST -H "x-api-key: $ADMIN_API_KEY" -H 'content-type: application/json' -d '{"by":"seat:<your-seat>","reason":"<why, at least 10 characters>"}' localhost:8080/v1/admin/pause    # stop signing NOW
npx tsx scripts/rotate-key.ts --config <cfg> --new-vault-key org-accum-v2 --mode update
```

`--mode update` bumps the page version, resetting nonces and invalidating signatures the attacker may
already have produced. Then repoint the signer at the new key, restart, confirm `SR6 self-check OK`, and
resume.

Afterwards, **audit the receipts** in your state file against your policy engine's own log, and look for
any decision you did not expect. This is exactly what the receipts exist for.

### Routine rotation

```bash
# The tool reads the SIGNER'S config, so it signs with whatever posture is deployed (local or Vault).
npx tsx scripts/rotate-key.ts --config deploy/config.pilot.yaml --new-seed-hex <new 64-hex seed>

# Vault → Vault: create transit/keys/org-accum-v2 first, then:
npx tsx scripts/rotate-key.ts --config deploy/config.vault.yaml --new-vault-key org-accum-v2
```

It prints the page's current keys, asks for confirmation, submits, and **polls the page until the new key
hash is listed and the old one is gone**. It refuses to start if the current key is not on the page (you
could not sign the rotation) or if the new key is already there.

Then point the signer at the new key and restart:

- pilot: write the new seed to `deploy/signer-seed.txt`
- Vault: set `signer.vault.key_name: org-accum-v2`

**Confirm:** the signer boots and logs `SR6 self-check OK`. That is the real check — if the new key is not
the one on the page, it refuses to start rather than casting votes the network will reject.

### Zero-downtime rotation

```bash
npx tsx scripts/rotate-key.ts --config <cfg> --new-seed-hex <new seed> --mode add-then-remove
```

The tool adds the new key, confirms **both** are live, then removes the old one. For a true no-gap
cutover, run it in two halves: add the key; switch and restart the signer onto it; verify it signs a real
transaction; only then remove the old key.

**Never remove the old key until the page confirms the new one is listed.** If the rotation tool reports
failure, the old key may still be the only valid one — leave it in place and investigate.

### Rotating without shell access

`POST /v1/admin/key-page` performs the same operations over HTTP, gated by a **governance-admin
credential** that is separate from the admin API key, and unset (therefore 403) in every shipped config.

```bash
curl -XPOST localhost:8080/v1/admin/key-page \
  -H "x-api-key: $ADMIN_API_KEY" -H "x-governance-key: $GOV_KEY" \
  -d '{"op":"rotate-key","newKeyHash":"<64hex>","mode":"update"}'
# also: {"op":"add-key"|"remove-key","keyHash":…} and {"op":"set-threshold","threshold":N}
```

The signer **builds the transaction itself**, forces the principal to its own key page, signs what it
built, and confirms the change on chain before responding. It refuses to remove a page's last key or set a
threshold that could never be met.

**Key-page guard (G-65).** Every path that builds, proposes, signs or votes on an `updateKeyPage` -- this
route, `POST /relay/governance`, `POST /relay/governance/proposal`, officer intake (prepare and, again,
right before submit) and the machine vote on a pending `updateKeyPage` -- applies the operations, in order,
to the page **as it reads on chain at that moment** (src/ops/keypage-guard.ts) and refuses a change that
would leave the page unsatisfiable: no entries; an accept threshold below one or above the entries; a
reject or response threshold above the entries that the change CREATES or WORSENS (one a v1 executor left
stale is not a brick -- the page still accepts -- so a change that keeps or improves it, such as an
emergency rotation, passes); a remove of an entry not on the page; an add or update
that duplicates an entry. Delegate seats count as entries. The answer carries a structured `refusal`
(`{reason, message, page, opIndex?, threshold?, entries?, entry?}`; reasons `no_entries`,
`threshold_below_one`, `threshold_exceeds_entries`, `reject_threshold_exceeds_entries`,
`response_threshold_exceeds_entries`, `entry_not_on_page`, `duplicate_entry`,
`unrecognized_operation`) and HTTP 400. A page that cannot be read is refused with `page_unreadable`
(HTTP 503); the signer never assumes a page state. The machine vote **withholds** its approve (no
signature of any kind): a bricking change is recorded `rejected` with a receipt naming
`blockedBy: keypage_guard` and the refusal; an unreadable page leaves the request `awaiting_policy` to be
asked again. A `reject` vote (an officer's, or the engine's `deny`) is never blocked by the guard.

### Reading the authority that actually governs

`GET /v1/admin/page` answers, per scope, what the **network** will enforce: the page's threshold, its
seats (including delegations to other key books), and its version. `GET /v1/admin/pubkey` answers the
neighbouring question -- which key this wallet signs with, and, since it may not be Ed25519, what kind.

```bash
curl -H "x-api-key: $ADMIN_API_KEY" localhost:8080/v1/admin/page
# {"pages":[{"page":"acc://bank.acme/book/1","book":"acc://bank.acme/book",
#            "signature_type":"ed25519",
#            "state":{"version":4,"threshold":2,"entry_count":3,
#                     "entries":[{"key_hash":"aa..","delegate":null},
#                                {"key_hash":null,"delegate":"acc://bank.acme/alice/book"}]}}]}
```

Both are reads, so they need only the admin key -- not the governance credential, which exists for the
routes that CHANGE who may act.

**A page that cannot be read reports a reason and no numbers**, per scope:

```bash
# {"pages":[{"page":"acc://bank.acme/roster/1","book":"acc://bank.acme/roster",
#            "signature_type":"ecdsaSha256","error":"connection refused"}]}
```

That shape is deliberate. A threshold of `0` is a plausible-looking number that means "this page
requires nobody", and a caller rendering it would state that in its own voice; and one unreachable page
is not an outage of the others, so the route does not fail whole. The approval console renders exactly
this, which is how it shows on-chain authority while holding no chain code of its own.

There is deliberately **no endpoint that signs an arbitrary hash.** An earlier build had one; blind signing
means the signer cannot know what it authorized, and "sign these 32 bytes" could be any transaction at all,
including one moving your funds. The worst a stolen governance credential can now do is reorganize your own
key page — still serious, still audited, but bounded.

---

## Read-only relay (P2)

FICTIONAL Business Transaction Controls lab, runbook Phase 5.3. Decision P2: in every cell the signer is
the **only** component that talks to the CERTEN gateway or to chains. A component that has to *read*
them (the bank payment hub's release gate) reads through this relay instead of holding a chain client of
its own. It is **read-only by construction**: Accumulate `query` only, an exact allowlist of gateway GET
paths, an allowlist of EVM read methods. No route reaches the keyring, submits, or signs (P3), and no
response carries the relay token, the gateway api key or an RPC URL.

```yaml
relay:
  enabled: true
  token: "env:RELAY_TOKEN"          # required when enabled; >= 16 chars; not an admin credential (A6)
  # bind: "127.0.0.1:8090"          # own listener; omit to share the health/admin listener
  gateway: { url: "https://gateway.example", api_key: "env:RELAY_GATEWAY_API_KEY" }
  evm:
    - { chain_id: 84532, rpc_url: "env:BASE_SEPOLIA_RPC_URL" }
```

Every route needs `Authorization: Bearer <token>` (constant-time compare; 401 otherwise). JSON only (but for an evidence file),
`cache-control: no-store`, no CORS headers.

| Route | Answers |
|---|---|
| `GET /v1/relay/accumulate/tx?id=acc://<hash>@<principal>` | `{txid, hash, status, statusNo, principal, header:{principal, authorities[], expireAtTime?, memo?}, body, signatures:[{signer, book, type, vote, keyHash?, delegators[], timestamp?}]}` |
| `GET /v1/relay/accumulate/account?url=acc://…` | the account record from v3 `query` |
| `GET /v1/relay/gateway/proof/tx/:hash[/receipt]`, `/proof/:uuid[/bundle]`, `/transaction/:uuid[/evidence]` | gateway status + JSON body, passed through |
| `GET /v1/relay/gateway/transaction/:uuid/evidence/:sha256` | one evidence file of a payment from a kernel account, byte for byte (`application/octet-stream`, at most 64 MiB); 502 when its bytes do not hash to its name |
| `POST /v1/relay/evm/:chainId` | JSON-RPC (single or batch) limited to `eth_chainId`, `eth_blockNumber`, `eth_getBlockByNumber`, `eth_getBlockByHash`, `eth_getTransactionReceipt`, `eth_getTransactionByHash`, `eth_getLogs`, `eth_call`, `eth_getCode`; 1 MB cap |

A forbidden RPC method answers `-32601` without forwarding; a batch holding one forbidden entry is
refused whole. Signatures with an unreadable vote are dropped, never reported as `accept`. Everything
relayed is a **reading for the caller to verify**, not evidence the signer vouches for — a proof's
`requiredLevel` in particular is relayer-set and never evidence (F5). Unreachable upstream: 502;
Accumulate "not found": 404.

## Emergency stop

```bash
curl -XPOST -H "x-api-key: $ADMIN_API_KEY" -H 'content-type: application/json' -d '{"by":"seat:<your-seat>","reason":"<why, at least 10 characters>"}' localhost:8080/v1/admin/pause
curl -XPOST -H "x-api-key: $ADMIN_API_KEY" -H 'content-type: application/json' -d '{"by":"seat:<your-seat>","reason":"<why, at least 10 characters>"}' localhost:8080/v1/admin/resume
curl -H "x-api-key: $ADMIN_API_KEY" localhost:8080/v1/admin/pause    # who paused, why, since when

### The policy pin (DE-93, DE-94)

A seat that requires binding decides nothing until its policy is PINNED. `binding.policy_hash` is the rule-set hash the seat loads at boot; the pin step pins exactly that hash.
Until it has, every decision is refused `policy_pin_missing` (a deny that would be a reject vote included); after the hash in the config changes the seat is `pin_stale` and
refuses `policy_hash_mismatch` (cause `pin_stale`) until the step is repeated.

```
curl -H "x-api-key: $ADMIN_API_KEY" localhost:8080/v1/admin/pin      # every seat: the hash it loaded, its pin, its phase (pin_pending, pinned, pin_stale)
curl -XPOST -H "x-api-key: $ADMIN_API_KEY" -H 'content-type: application/json' -d '{"seat":"seat:<seat>","hash":"0x<the loaded hash>","by":"seat:<your-seat>","reason":"<why, at least 10 characters>"}' localhost:8080/v1/admin/pin
```

The step is durable (a `policy.pinned` entry of `decision-journal.jsonl`, which names the previous pin) before it answers, survives a restart, and repeating it for the pinned hash is a 200 with `idempotent: true` and no second entry. Refusals by name (HTTP 400): `seat_required`, `seat_invalid`, `reason_required`, `pin_hash_malformed`, `pin_hash_not_loaded` (the step pins what the seat loaded, never another hash), `pin_seat_unknown`.
Every decision the binding check refuses is also a `binding.refused` entry of the journal (`requestHash`, `seat`, `reason` and, where they could be read, `nonce` and `txHash`; attributable only when it names both the request and the nonce); a refusal never consumes a nonce and never signs.
```

A pause names a **seat** (`by`, `seat:<name>`) and a **reason** (at least ten characters); without them it is refused by name
(`seat_required`, `reason_required`). Without `scope` and `id` it stops every seat this signer serves (each page has a seat id:
`wallet.seat` / `scopes[].seat`, else one derived from the page URL, shown by `GET /v1/admin/pause`). `{"scope":"seat","id":"seat:…"}`
stops one seat and `{"scope":"subject","id":"acc://<adi>"}` stops one subject; a resume lifts only its own scope and id. The pause is
written to disk (`pause-state.json`, with a hash-chained `decision-journal.jsonl`, beside `store.path`) before the call returns, is read
again before **every** signature (a reject vote included) and survives a restart of the signer. With no `store.path` it lives in memory only.

### Decision binding (`binding`)

The Accumulate facts behind a Grant (READER-MODEL-V2) are read through ONE cache shared with the Console relay routes: keyed by account
and main-chain length (one chain-length query per account per evaluation says whether anything changed), a hard TTL of at most 30
seconds (`reader.cache_ttl_seconds`, a revocation or supersede is visible within it), failures and incomplete answers never cached, one
read in flight per fact, at most `reader.max_concurrency` node queries at once, exponential back-off after a node-side error. A steady
state evaluation makes at most four node queries; `/metrics` shows `reader_node_queries_total`, `reader_cache_hits_total`,
`reader_cache_misses_total`, `reader_cache_invalidations_total`, `reader_coalesced_total` and `reader_backoff_refusals_total`, and the
journal entry that spends a nonce records the cost and the age of the facts it was bound on. The Grant is read from the grantor accounts
only (`binding.grantor_adi`, `binding.grantor_book`); no key page is read, so a key rotation does not change a verdict.

How the reader sees a data account on Accumulate v3 (settled by the DAX-3A run on Kermit, 2026-11-12): a data entry record carries no
timestamp. Its entries are the WriteData transactions of the account's **main chain** (the `data` chain query dates two byte-identical
entries, accept / revoke / accept, by the later one, so it is never asked), and the chain time of an entry is the time of the **minor
block** named by its `value.received`, read with a `block` query on the account: one-second resolution, so two entries of one second
compare equal and the library tie rule (the later list position wins) applies. A block time is chain history: it is remembered for the life
of the process (bounded), so a new entry costs one block query. Cost measured on Kermit (evidence `live-precheck-kermit-2026-11-12.json`):
a cold evaluation of the lab scene made 20 node queries (4 chain-length probes, 4 account reads, 3 main-chain pages, 9 distinct executing
blocks), the next evaluation made 4. A cold read grows with the number of distinct executing blocks of the entries (one query each, once)
and with one page per 100 records. A WriteData that is on the main chain but not `delivered`, a record that cannot be read exactly and a
block query that fails make the account unreadable (a named refusal), never an entry without a time.

A scope with a `binding` block accepts a decision only when its `record` (certen.decision/v1) names the exact transaction about to be
signed, an authorised approver, this seat, the pinned policy hash (when set) and an unspent nonce; a reply without one is refused. Every
accepted nonce is written to the journal before the signature is made, so a decision cannot be used twice, a restart included. Refusals are
named in the receipt (`binding: <reason>`) and sign nothing. `binding` requires `store.path`. Voiding the nonces of a re-issued decision:
`POST /v1/admin/decisions/void {"nonces":[…],"reason":"…"}`. Keep the journal's pin (`store.pin_path`) on a medium the signer's writer cannot edit
if you need a deleted or truncated journal to be a refusal to start.

Pause halts **all** signing immediately, including reject votes — a reject is still a signature, and a
paused signer that goes on submitting rejections is not paused. Pending transactions stay pending; nothing
is lost. The poller keeps discovering, so when you resume, the backlog is handled.

Requires `admin.api_key`. Without it every admin route returns 403 and **the pause is unavailable** — set
it before you need it, and verify it works during deployment rather than during an incident.

---

## Production cutover

**The problem:** everything is proven on a test network. A production network differs in ways that matter —
real value to buy credits, a different credit oracle price, real money at risk, and no faucet to bail you
out.

1. **Key first.** Generate the key in Vault. Do not create a production identity with a key that has ever
   existed outside Vault.
2. Provision your identity, key book, and key page with the Vault key's hash. **Fund the page with
   credits** — the signer cannot vote without them, and it warns at boot when the page has none.
3. Point `wallet.accumulate_endpoints` at your production node.
4. **Set `behavior.value_ceiling`.** On a test network an over-value bug is embarrassing; in production it
   is a loss. It gates every amount, as a big integer.
5. **Deploy paused.** Start the signer, confirm `SR6 self-check OK`, then pause before any real transaction
   exists. Unpause only after watching a full poll cycle.
6. **Rehearse the incident path before you need it:** pause, resume, and rotate against a throwaway page on
   the production network.

**Confirm:** one real, low-value transaction end to end — discovered → decision → vote → executed. Then
check the stored receipt matches what your policy engine's own log says it decided.

---

## Backup and restore

**What the state is:** `store.path` holds the signing history — which transactions have been voted on,
which is what prevents double-voting — and the **receipts**: what was decided, why, and your engine's
evidence.

> Deleting this volume does not clear a cache. It destroys the record of every decision you have made,
> and lets the signer re-vote everything still pending.

**Backup:** snapshot the volume, or just copy the file. Writes are atomic (temp file, fsync, rename), so a
copy taken at any moment is a valid, complete state.

```bash
docker compose exec -T signer cat /data/signer-state.json > backup-$(date +%F).json
```

**Restore:** stop the signer, put the file back, start it. A corrupt file makes it **refuse to start**
rather than silently beginning with an empty history.

### The growth limit, stated honestly

`FileStore` rewrites the whole file on every mutation. At pilot volume — tens to hundreds of transactions —
this is irrelevant. In the thousands it is not: each vote costs an O(n) rewrite. There is currently no
compaction and no retention policy.

**Trigger to act:** state file over ~5 MB, or a poll cycle spending measurable time persisting.

**When it matters** (not before — it is not free):

- Move to SQLite. `Store` is a deliberately narrow interface — `get`, `create`, `update`, `saveReceipt`,
  `getReceipt`, `listNonTerminal`, `tryLock`, `unlock` — precisely so this swap stays contained.
- Retention: terminal rows (`signed`, `rejected`, `expired`) older than N days can move out of the hot
  store — but **archive them, do not delete them.** Keep receipts indefinitely. They are the audit trail.

---

## Restart and upgrade

**The constraint: exactly one signer may run against one state volume.** The single-flight lock that
prevents double-voting is in-process, so two replicas could both vote on the same pending transaction. The
Helm chart enforces this (`replicaCount: 1`, `strategy: Recreate`) and fails the render if you raise it.

**What that costs:** a restart is a brief gap in signing. It is *safe* — pending transactions stay pending,
the poller picks them up next cycle, and the durable store means nothing is re-voted — but during the gap
you are approving nothing. Size it: container start + self-check + first poll ≈ one poll interval.

**Upgrade:**

1. `POST /v1/admin/pause` (with `by` and `reason`) — stop signing cleanly.
2. Wait for in-flight signing to finish (watch the logs; seconds).
3. `docker compose up -d --build`, or roll the Deployment. The state volume carries history across.
4. Confirm `SR6 self-check OK` and `/healthz` 200 with `poller.healthy: true`.
5. `POST /v1/admin/resume` (with `by` and `reason`).

---

## Release checks

Run before shipping a change. CI covers the offline tiers on every push; the live suites need a funded
identity on a test network and are run deliberately.

```bash
npm run typecheck
npm test                                   # the offline suite
npm run test:vault                         # the production key path (boots a dev Vault)
docker build -t certen/external-policy-signer .

# live, against a test network — see scripts/verify/README.md
npx tsx scripts/verify/deployed-container.ts   # the shipped container signs, end to end
npx tsx scripts/verify/vault-custody.ts        # a Vault-held key signs; no private key in process
npx tsx scripts/verify/key-rotation.ts         # all three rotation modes, confirmed on chain
npx tsx scripts/verify/concurrency.ts          # concurrent transactions, each voted exactly once
npx tsx scripts/verify/resilience.ts           # refuse-boot, engine-down recovery, pause, HMAC
npx tsx scripts/verify/faults.ts               # insufficient credits, expiry
```

## Decision-service relay (`/relay/*`)

FICTIONAL Business Transaction Controls lab, Phase 6.4. Served on the health/admin listener when
`admin.relay_clients[]` is set; otherwise `/relay/*` is 404. Each client sends `x-relay-client: <name>` and
`x-api-key: <key>` (compared in constant time; unknown client or wrong key → 401; missing scope → 403). The
admin key does not open these routes and a client key does not open the admin routes.

| Route | Scope | Result |
|---|---|---|
| `GET /relay/proof/tx/:hash` | proof | gateway `/v1/proof/tx/:hash` |
| `GET /relay/proof/:id/bundle` | proof | gateway `/v1/proof/:id/bundle` |
| `GET /relay/transaction/:id/evidence` | proof | gateway `/v1/transaction/:id/evidence`: the evidence list of a kernel payment of the signer's own organisation, with who approved it. The gateway key of this signer needs the scope `transaction:read` for it; without it the gateway's 403 is passed on. At most 256 KiB (502 above) |
| `GET /relay/transaction/:id` | proof | gateway `/v1/transaction/:id`: where a kernel payment stands, leg by leg. Same gateway scope and limit as the evidence list |
| `GET /relay/transaction/:id/evidence/:sha256` | proof | gateway `/v1/transaction/:id/evidence/:sha256`: one small evidence file that is canonical JSON (the entry of the Midnight attestors), at most 256 KiB. The proof file of an EVM leg is larger: ask for it with `/file` |
| `GET /relay/transaction/:id/evidence/:sha256/file` | proof | the same gateway route, for a file of any kind up to 24 MiB (a seat's signer has little memory; the hub's relay takes 64): the bytes as they came, sent only when they hash to the name (502 otherwise). One file at a time: the next is loaded when the last has left. The gateway and the reader each have 45 s, and who has waited 60 s for others gets 503. The Console puts it into its evidence bundle |
| `POST /relay/evm/:chainId/execution` `{account, operationId, fromBlock or fromTime}` or `{kernel, kind, transactionHash, fromBlock or fromTime}` | tx | the one transaction on a `relay.evm` chain in which the account executed the operation, or in which the kernel ran the Accumulate transaction (`kind` `EXECUTE` or `CONTROL`), with the kernel's `leaf`; or how far it looked; or a named refusal |
| `GET /relay/tx/:hash/signatures?principal=<acc url>` | tx | `{ txid, status, header, bodyType, signatures:[{signer, book, vote, keyHash?, delegators}] }` |
| `GET /relay/tx/:hash/receipt` | tx | gateway `/v1/proof/tx/:hash/receipt` |
| `POST /relay/evm/:chainId/call` `{to, data}` | tx | `{ result }` of `eth_call` on a `relay.evm` chain; with an empty `result` also `at: { block, time, code }`: the newest block of that node, where the call was empty again, and whether the contract has code there (left out when the node could not say); 502 with `reverted: true` when the contract refused the call |
| `GET /relay/pending/:hash` | pending | the PolicyRequest this signer built for the tx, or 404 |
| `POST /relay/governance` `{page, operations}` | governance + `x-governance-key` | `{ txid, status, txids }`; `status: refused` + `refusal` (400, or 503 `page_unreadable`) when the key-page guard refuses |
| `GET /relay/data/:account` | chain | `{ entries:[{ txId, time, elements:[hex] }] }` main-chain WriteData entries in chain order; `time` = block time, Unix seconds (omitted only when the node gave none: the Console then reads the account as unreadable) |
| `GET /relay/authorities/:account` | chain | `{ authorities:[book url] }` now |
| `GET /relay/history/:account` | chain | `{ types:[string], incomplete }` the account's own main chain from its creation |
| `GET /relay/keybook/:book` | chain | `{ pages:[{ url, keyHashes:[64 hex], delegates:[book url], threshold }] }` the roster of the Console's quorum (cached by the TTL alone; no online Grant or registration verdict reads it) |
| `GET /relay/chainlen/:account` | chain | `{ length }` the main-chain length: one node query, the key the reader cache uses |

`:account` of the chain routes is the acc:// URL percent-encoded as ONE path segment; `data`, `history` and `chainlen` answer only for
the three CERTEN data accounts (certen-grants, certen-subjects, certen-acceptances), `authorities` also for an ADI root, `keybook` for a key
book URL (not a page). A fact the node cannot give is 502 `unreadable`. The answers are pinned against copies of the Console's strict parsers
(`test/binding-console-contract.test.ts`).

The gateway is `relay.gateway`, else the top-level `gateway` block. Its key needs `proof:read` for the proof routes and the receipt, and `transaction:read`
only for the `/relay/transaction/` routes; without the second the Console shows "not available" for who approved a kernel payment and never learns how one ended, and all else works. The Console also needs every chain that kernel payments go to in `relay.evm`: it takes no EVM leg as done that it cannot see on the chain. Governance operations are the typed
`add-key`, `remove-key`, `set-threshold`, `add-delegate`, `remove-delegate` (1–10 per call, applied in order
through the same path as `POST /v1/admin/key-page`), and only for a page in this signer's keyring (else 403).
`status` is `confirmed`, `awaiting_consent` (a delegate must still sign, or the page needs more than one
signature) or `failed` (HTTP 400). The whole operation list is checked by the key-page guard against the page
as it reads now before the first operation is signed, and each operation again inside the key-page path. A submitted transaction still awaiting a signature is stored with its
governance display, so a human on the other page can sign it through officer intake as a transaction ref.

`GET /v1/config/version` (admin) returns the `configVersion` stamped on every PolicyRequest and Receipt.

## Officer intake (`/relay/officer*`, Phase 7)

FICTIONAL Business Transaction Controls lab. Enabled by `officer_intake.enabled` with a non-empty
`human_pages` list of key page URLs. No human key is ever configured: people sign on their own device and
this signer verifies and submits (contract `phase7-personal-signing-contract.md` §3–4).

Officer routes authenticate with `x-officer-auth: v1 key=<SPKI DER hex>,ts=<unix ms>,sig=<ECDSA hex>` over
`tcl-officer-read/v1
<METHOD>
<path+query>
<ts>` (±120 s; the key hash must be on a human page, read live
and cached ≤ 30 s). Any failure is `401 {"error":"officer_auth_failed"}`.

| Route | Auth | Result |
|---|---|---|
| `GET /relay/officer/pending/:ref[?principal=]` | officer | `{ref, kind, principal, page?, bodyType, display, summaryHash, expiresAt?, status, transaction?, transactionNotSent?}` (the last two for a data write, as in INTEGRATION.md) |
| `POST /relay/officer-signature/prepare` `{ref, page, delegators?, vote, principal?}` | officer | `{prepareId, txHash, sigMdHash, signerVersion, timestamp, principal, display, summaryHash, expiresAt}` |
| `POST /relay/officer-signature` `{prepareId, signature}` | the signature | `{txHash, status: landed\|submitted, page, keyHash}`. An approve of a kernel payment is submitted only after the policy engine was asked again: 409 `policy_refuses` or `handoff_withdrawn` is final, 503 means prepare again later. When what is shown for the payment changed since: 409 `display_changed` (load it again), or 409 `approval_asked_again` until the officers in `approveAgain` have approved again; 409 `earlier_approval_final` when a book's vote on the earlier display is already final (refuse the payment and send it again); 409 `earlier_approval_not_known` when it cannot be told whether the earlier approval still counts (try again in a minute; if it stays, refuse the payment and send it again); 503 `signatures_unreadable` when the chain cannot be read (try again). The prepare gives these too |
| `POST /relay/governance/proposal` `{page, operations, proposer}` | relay client `governance` + `x-governance-key` | `{proposalId, display, summaryHash}` |
| `POST /relay/governance/proposal/withdraw` `{proposalId, by, note}` (DAX-F188) | relay client `governance` + `x-governance-key` | `{proposalId, status: withdrawn, withdrawnBy, withdrawnAt, note, droppedPrepares, already}`; only a `proposed` proposal (no signature sent) is withdrawn, its open prepares are dropped and a later prepare answers 409 `proposal already withdrawn`; `submitting\|submitted\|landed` answers 409 `proposal already <status>`; unknown or expired 404 |

`ref` is a 64-hex transaction hash or `proposal:<id>`. `delegators` are key page URLs in wrapping order:
`delegators[0]` lists the signing page's book as a delegate, and the last is the outermost authority. The
signing page (or the outermost delegator) must be a human page. A prepare is single use and expires after
10 minutes. The intake re-reads the pages, recomputes `sigMdHash` (and a proposal's transaction hash, whose
`header.initiator` is that `sigMdHash`), verifies the ECDSA signature over `sha256(sigMdHash ‖ txHash)`, and
for a transaction ref confirms it is still pending; any mismatch or tampered echoed field is
`400 {"error":"signature_invalid"}` and nothing is submitted. It then polls the transaction's signatures for
this key up to `landed_timeout_ms`. A proposal submitted on a page whose threshold is above 1 is recorded by its transaction hash with the
proposal's display and summaryHash, so further officers on that page sign it as a transaction ref. Prepares and proposals are persisted in the signer's store (G-39; durable with `store.path`) and restored at
startup: an expired one is dropped, a used prepare is removed before its signature is verified and so is never
usable again, and a proposal a restart caught mid-submit is settled against the chain (on chain: `submitted`;
definitively absent: `proposed`; unreadable: left `submitting`, which nothing may prepare, until it can be read).
A submit that errors is likewise checked against the chain before the proposal is given back: a proposal
transaction that is on chain is never `proposed` again.

### A submit with no answer is not a refusal

`wallet.submit_timeout_ms` (default 15000, the raw client's timeout for every call) bounds one Accumulate
submit. When a submit gets no answer -- a timeout, a dropped connection, a proxy error -- the outcome is
UNKNOWN, and every path decides it from the chain by looking for THIS key's signature (with its delegators)
in the transaction's signature set:

- **Officer intake** (transaction refs and proposals; any submit error) polls for up to
  `officer_intake.landed_timeout_ms`: landed -> `200 landed` exactly as a success (the landing hook runs,
  the prepare stays used); absent -> `502 {"error":"submit_rejected","onChain":"absent"}`; unreadable ->
  `502 {"error":"submit_outcome_unknown","onChain":"unknown"}` (a proposal stays `submitting`).
- **The machine vote** and **governance** poll for up to `wallet.submit_outcome_timeout_ms` (default 30000):
  landed -> cast/submitted; otherwise a failure to retry (`error`, or governance's "outcome UNKNOWN, not
  refused" with the transaction hash kept), never a refusal. A node that ANSWERS with an error is still a
  refusal. A gateway submit that throws is an unknown outcome, retried next poll.

### Human-only seats (G-69)

A party with no machine page -- legal and board books (runbook A5), or a firm with only book/1 and its
people -- runs its seat with `wallet.human_scopes`. Each entry is a key page with **no key**:

- **Discovery** is the same as for a keyed scope: the page's Pending index (account authority) and the
  book's signature chain (header authority, F25), one poller per page.
- **Decision** is the same: the orchestrator resolves the transaction, stores the PolicyRequest (display,
  summaryHash, header, acceptance, decoded legs; `GET /relay/pending/:hash`) and asks the engine. `pending`
  is held with the G-64 hold record. SR4, G-65 and the on-chain deadline apply as for a keyed scope.
- **No signature, ever.** An approve, or a deny with `submit_reject_vote`, is recorded as
  **`awaiting_human`** with the receipt (decision, reason, evidence, and
  `policyEvidence.awaitingHumanSignature: {page, vote}`). A deny without `submit_reject_vote` is
  `rejected`, as for a keyed scope. The page has no entry in the keyring, so every signing lookup for it
  refuses; a process whose every seat is human-only holds a keyring with no key at all.
- **People sign** the stored request through officer intake (prepare with `ref` = the transaction hash,
  `page` = the human page, `vote` as the receipt says). The request ends when **the network
  records the vote of the page's own book** on the transaction (an authority signature on the principal's
  record, with this page as its origin): an accept ends it `signed`, a reject `rejected`. The signer's own
  count of the signatures never ends a request. The count is only shown: until the vote is there, every
  counted signature is kept on the request (`humanSignatures`). `lastError` says when something cannot be
  told: `votes_not_known` (timestamps missing, equal or out of order between pages, or a page that changed
  since it was signed on), `vote_not_on_chain` (the signatures add up, the network has no vote yet),
  `book_vote_unreadable` (the node did not answer). Then nobody is named; a request that the network has
  ended still ends, with a receipt without `signedBy` and with `policyEvidence.humanSignaturesNotKnown`.
  This is read when officer intake sees a signature land AND on every poll, so a signature that lands late
  is never lost. While `awaiting_human`, polls do not ask the engine again; the transaction executing or
  expiring also ends it.
- **A human vote that contradicts the owed vote** ends the request as the chain says (`signed` /
  `rejected`), but is never recorded as fulfilling the policy decision: the request and the receipt carry
  `humanOverride: {owed, cast}`, `lastError` is `human_override: owed X, cast Y`, and it is logged at warn.
- **Record identity.** A human-only page's request is keyed `<txHash>@<page>`, separate from a keyed seat's
  record for the same transaction (keyed by the tx hash), so one never pre-empts the other.
  `GET /v1/requests/:tx` returns every page's record under `seats`. A human-only poller gets no gateway
  pending-list supplement (that list is the keyed identity's).

A human-only page must be listed in `officer_intake.human_pages` (with intake enabled) and must not also be
a keyed scope or `wallet.signer_url`; any key field on the entry refuses the boot. A `policy` block is
required. A human-only page is a **seat** like a keyed scope: an entry may carry `seat` (`seat:<name>`) and `binding` (the top-level
`binding` applies when it does not), the pause with no scope pauses it, and a decision for it that requires binding is checked (and its
nonce consumed, DAX-4S) before it is recorded as `awaiting_human`; the receipt of that record carries the same `binding` members as a
signed one, and a replay, a mutated request or an unbound reply is refused by name and records nothing. A paused seat records no
`awaiting_human` either. The person's own signature through officer intake is not a decision and is not bound. Human-only seats and
`attachment_model: wrapper` cannot be combined (refused at boot). FICTIONAL example: `summit-inspection-tcl1` book/1, people on sign-link:

```yaml
wallet:
  org_id: "summit-inspection-tcl1 (FICTIONAL)"
  accumulate_endpoints: ["http://accumulate:26660/v3"]
  human_scopes:
    - page: "acc://summit-inspection-tcl1.acme/book/1"
policy: { url: "http://summit-console-decision:8080/decide", auth: "hmac", hmac_secret: "env:SUMMIT_POLICY_HMAC" }
officer_intake:
  enabled: true
  human_pages: ["acc://summit-inspection-tcl1.acme/book/1"]
```

A signer with `officer_intake` and no `wallet.scopes`, `wallet.signer_url`, `signer` or `wallet.human_scopes` runs **intake-only**:
no keys, no poller, no policy engine (the `policy` block may be omitted), only the relay and officer routes.
