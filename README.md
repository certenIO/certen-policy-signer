# certen-policy-signer

**Your key signs an Accumulate transaction only when your policy has approved that exact transaction, and
never twice on the same approval.**

The policy signer is the policy seat of the [CERTEN](https://github.com/certenIO) platform. You run it and
you hold the key. It finds the transactions that need your organization's signature, asks your own policy
engine what to do, and signs only on an approval. On a seat that requires decision binding, the approval has
to be a recorded decision bound to that exact request; a replayed decision or a request altered after
approval is refused before anything is signed.

> Everything described as proven here ran on public **testnets** (Accumulate Kermit and Base Sepolia) with
> **fictional parties**. No real money and no real organization is involved.

---

## The problem

An organization's approval rules (spending limits, a second approver, a fraud check, a compliance review, a
human sign-off) usually live in an application. The key that actually moves value lives somewhere else. The
link between them is a convention: if the application is bypassed, buggy, down, or simply misread what it
approved, the key can still sign.

Three failures follow from that gap:

- **An outage or a bug becomes an approval.** A timeout, a crash or a malformed answer ends up signed.
- **An approval is reused.** A decision made for one payment is replayed for a second one.
- **The request changes after approval.** The amount or the beneficiary is edited between "yes" and execution.

## What it unlocks

| Today | With the policy signer |
|---|---|
| The approval is an application record; the key signs whatever reaches it | The key signs only after your engine answers `approve` for that transaction |
| An engine outage, timeout or malformed answer may fall through | Every failure withholds the signature; an outage stalls, it never approves |
| An approval can be replayed for another payment | With `binding`: each decision carries a nonce, spent once and written to disk before the signature |
| Amount or beneficiary can change after approval | With `binding`: the decision must name the exact request recomputed from the pending transaction, or it is refused (`request_mismatch`) |
| Pausing an agent or a seat is an application flag | A durable pause, re-read before every signature, reject votes included |
| You change how transactions are built to add a gate | No change: the submitter names your key book as an authority, Accumulate holds the transaction until you vote |
| Audit is reconstructed from logs | A durable receipt per decision, with your `reason` and `evidence` verbatim, and a named refusal receipt for every refused decision |

## How it works

```mermaid
flowchart LR
  A[Submitter names your key book<br/>as a required authority] --> B[Accumulate holds the<br/>transaction PENDING]
  B --> C[Policy signer discovers it<br/>and decodes what it does]
  C --> D[Your policy engine<br/>POST decision request]
  D -->|approve| E{Seat requires binding?}
  E -->|no| S[Sign accept vote]
  E -->|yes| F[Check the decision record:<br/>exact request, approver, seat,<br/>policy pin, unspent nonce]
  F -->|ok: nonce spent, then| S
  F -->|refused| R[Sign nothing<br/>named refusal receipt]
  D -->|deny| J[Reject vote, or withhold<br/>per submit_reject_vote]
  D -->|pending| W[Sign nothing, ask again next poll]
  D -->|timeout / error / bad MAC| W
  S --> N[Accumulate executes once<br/>the authorities are satisfied]
```

The last branches are the point. **Every failure mode withholds the signature**: a timeout, a crash,
malformed JSON, a bad MAC, an unreachable engine, an unreadable payload, an adapter that throws. That is a
property of the code (`src/orchestrator.ts`, `src/policy/policy.ts`), not a setting.

It is **not custodial**: the key is generated and held by you, in your process, your Vault, an HSM token,
a cloud KMS or your Windows certificate store, and no one, including Certen, can make it sign without your
engine's approval.

## Place in the CERTEN platform

CERTEN is built on six shared modules: **Identity, Authority, Policy, Decision, Orchestration, Proof**. The
policy signer is where Policy and Decision meet a real key: it is the seat that turns a decision into an
Accumulate signature, or refuses to.

It is the signing seat in three released products:

| Product | What it does | Repository |
|---|---|---|
| **CERTEN DAX 1.0.0** | A bank and its client co-authorize tokenized-deposit payments | [certenIO/certen-dax](https://github.com/certenIO/certen-dax) |
| **CERTEN Agentic AI 1.0.0** | AI agents act only inside a human-signed Grant | [certenIO/certen-agt](https://github.com/certenIO/certen-agt) |
| **CERTEN EWA 1.0.0** | Enterprise decisions become enforced permissions | [certenIO/certen-ewa](https://github.com/certenIO/certen-ewa) |

## Proven live in three product gates

Each product gate means: every scene passed **twice** live on Accumulate Kermit and Base Sepolia at
identical frozen heads, the results were independently verified from the chains, and the evidence packs
were verified offline by someone outside the team.

| Gate | Passed | Signer commit pinned | What the signer showed |
|---|---|---|---|
| CERTEN Agentic AI | 2026-11-22 | [`e4b45c7`](https://github.com/certenIO/certen-policy-signer/commit/e4b45c7) | A-06: a paused agent got no signature from anyone. `dist/signer.cjs` (sha256 `257301a2…`) was reproduced from this commit |
| CERTEN DAX | 2026-11-28 | [`c05a6df`](https://github.com/certenIO/certen-policy-signer/commit/c05a6df) | D-04 / D-05: an amount or beneficiary changed after approval was refused before execution |
| CERTEN EWA | 2026-12-02 | [`20c23b3`](https://github.com/certenIO/certen-policy-signer/commit/20c23b3) (current `main`) | E3: every co-signing seat verified and spent the officers' exception once before signing |

## Check it yourself

You do not need to trust this page.

```bash
git clone https://github.com/certenIO/certen-policy-signer && cd certen-policy-signer
git log -1 --format='%h %ad %s' --date=short e4b45c7   # the AGT gate pin (also c05a6df for DAX, 20c23b3 for EWA)
```

- **Read the refusals.** The binding check and its refusal names are in
  [`src/binding/verify.ts`](src/binding/verify.ts) (`request_mismatch`, `decision_replayed`, `seat_mismatch`,
  `approver_not_authorized`, `policy_pin_missing`, `multi_leg_unsupported`, …); the nonce store is
  [`src/binding/nonces.ts`](src/binding/nonces.ts); the durable pause is
  [`src/binding/pause-store.ts`](src/binding/pause-store.ts); the refusal receipt is
  [`src/binding/refusals.ts`](src/binding/refusals.ts).
- **Read the preimage.** What the key signs is `SHA256(sigMdHash ‖ txHash)`
  ([`src/accumulate/signing.ts`](src/accumulate/signing.ts)), and the vote is folded into `sigMdHash`, so an
  accept and a reject are different preimages.
- **Run the offline suite** (no network, no key): see [Quick start](#quick-start-no-blockchain).
- **Reproduce the AGT bundle.** Check out `e4b45c7`, install and build as in the quick start, and compare
  `sha256sum dist/signer.cjs` with the hash the AGT gate pinned (`257301a2…`, full value in the
  [certen-agt](https://github.com/certenIO/certen-agt) evidence).
- **Look the transactions up.** The gate evidence in each product repository names the Kermit and Base
  Sepolia transactions; every one can be read from a public explorer or node.

## Honest limits

- **Testnets only.** All live evidence is from Accumulate Kermit and Base Sepolia with fictional parties.
- **No npm release.** `certen-policy-signer` is not on the npm registry; install from a clone.
- **The published container image is old.** `ghcr.io/certenio/certen-policy-signer` has tags `0.1.0` and
  `latest`, built on 2026-08-01, before decision binding, the policy pin and the durable pause. To run what
  the gates ran, build the image from the pinned commit (`docker compose up --build`).
- **One leg per bound decision.** An intent with more than one leg is refused by name
  (`multi_leg_unsupported`) on a binding seat.
- **`policy.auth: mtls` is not implemented.** The config refuses it; use `hmac`.
- **Single replica.** The state store and idempotency lock are per process; the Helm chart refuses
  `replicaCount` above 1.
- **The file store does not compact.** It rewrites the whole file on each change; see
  [OPERATIONS.md, "The growth limit, stated honestly"](docs/OPERATIONS.md#the-growth-limit-stated-honestly).
- **A per-person key held in the organization's Vault is attribution, not consent** (see
  [Security posture](#security-posture)).
- **Notifications are best-effort** and are the one thing here that does not fail closed.

---

## Is this for you?

Use it when a transaction on Accumulate needs a decision that lives **off** chain (a biometric re-auth,
a fraud rule, a compliance check, a spending limit, a human approval) and you want that decision
enforced cryptographically rather than by convention.

The user submitting the transaction names your key book as a required authority. From that moment the
transaction cannot execute without you, and this signer is what decides whether it does. **You do not
need to change how transactions are built** to put a policy gate on them.

New to Accumulate and Certen? **[docs/PRIMER.md](docs/PRIMER.md)** explains both networks in a page:
what an ADI, key book, and key page are, why a transaction sits pending, and how the proof cycle works.

---

## Quick start (no blockchain)

Requires Node 20 or later.

```bash
npm ci --ignore-scripts                    # never run dependency install scripts (supply chain)
node scripts/fix-accumulate-encoding.mjs   # the required accumulate.js patch (docs/DEPLOY.md explains why)
npm test                                   # 107 test files, over 1,300 cases, no network needed
npm run smoke                              # prove the Ed25519 preimage is valid and deterministic
npm run build                              # optional: bundle to dist/signer.cjs
```

These are the steps CI and the Dockerfile run. (`npm install` in a clone does the patch and the build for
you through the `prepare` hook, but it also runs every dependency's install scripts.)

Now run the signer against the reference policy engine:

```bash
# terminal 1: a policy engine that approves even amounts and denies odd ones
POLICY_MODE=parity node examples/policy-engine.mjs      # :9099, POST /decision

# terminal 2: the signer
cp config.minimal.yaml config.yaml && $EDITOR config.yaml
npx tsx src/index.ts config.yaml
curl localhost:8080/healthz
```

**[`config.minimal.yaml`](config.minimal.yaml) is the whole config**: five fields, because everything else
has a working default. [`config.example.yaml`](config.example.yaml) is the same file with every option and
the reasoning behind it, for when you need one. Note that the minimal config has no `store.path` (history is
then in memory and a restart can double-vote) and leaves `submit_reject_vote` at its default `false` (a deny
withholds); the comments at its foot name what to add next.

`examples/policy-engine.mjs` also has modes `approve`, `deny`, `fail` (an outage), `pending` and `subject`.
Then swap the engine for yours: **[`examples/policy-engine.mjs`](examples/policy-engine.mjs) has exactly
one function to replace (`checkPolicy`).** That is the whole integration for an unbound seat.

To watch all four outcomes against a real network, see [Quickstart](docs/QUICKSTART.md)
(`npm run quickstart`): it provisions throwaway testnet identities and runs approve, deny, engine-outage,
and async-challenge end to end.

---

## The contract

One HTTP POST per pending transaction (abridged; the full request is in
[docs/INTEGRATION.md](docs/INTEGRATION.md#request)):

```jsonc
// signer → you
{ "requestId": "a7f3…", "txHash": "9c2b…", "operationId": "PO-1043",
  "actionSummary": "Purchase order PO-1043 — 25000 USDC to Northwind",
  "values": ["25000", "500"], "unpricedLegs": 0, "target": "0xabc…", "chain": "ethereum", "expiresAt": "…",
  "subject": { "adi": "acc://alice.acme" },   // WHO it is about, when the payload named someone. May be absent.
  "header": { "principal": "acc://acme.acme/orders", "authorities": ["acc://inspector.acme/book"],
              "expiresAt": "…" },             // the tx header as Accumulate recorded it — see below
  "binding": { … }, "execution": { … } }      // only on a seat with a `binding` block — see below

// you → signer
{ "decision": "approve" | "deny" | "pending", "reason": "matched rule 12", "evidence": { … },
  "record": { … } }                            // certen.decision/v1, required on a binding seat
```

| Reply | Result |
|---|---|
| `approve` | Signs an accept vote. The transaction executes once its authorities are satisfied. |
| `deny` | With `behavior.submit_reject_vote: true` (set in every `deploy/` config), signs a reject vote and the transaction is rejected. With the code default `false`, withholds; the transaction lapses at its on-chain expiry. |
| `pending` | Signs nothing, asks again next poll. For human approvals and step-up challenges. |
| anything else, or nothing | Signs nothing, retries. Fail-closed. |

Key your engine's state on `txHash`, never on `requestId`: `requestId` is regenerated on every poll.

`header` is the pending transaction's own header, read from Accumulate for every transaction type:
`authorities` are exactly the additional authorities Accumulate will enforce, and the **submitter**
chose them, so a rule requiring a party must check the list and deny when the party is missing
(`checkRequiredParties` in [examples/policy-engine.mjs](examples/policy-engine.mjs)). `header.expiresAt`
is the on-chain deadline, and the signer refuses to sign once it has passed; the top-level `expiresAt` is
only the decision request's own TTL. Details in [docs/INTEGRATION.md](docs/INTEGRATION.md).

`subject` names the end user the transaction is about, so an engine holding a per-user binding (a
biometric re-auth, an MFA enrolment) can route the decision to the right person. It is an **assertion by
the intent producer, not a proof by the user it names**, and it may be absent; if your engine requires
one, answer `deny` rather than throwing, because a throw withholds and looks like an outage. Both points
are in [`docs/INTEGRATION.md`](docs/INTEGRATION.md#who-the-transaction-is-about).

`reason` and `evidence` are persisted verbatim in a durable receipt beside the vote (with `store.path` set):
the audit trail tying *"we decided this"* to *"this happened on chain."*

### Decision binding (the products' mode)

A scope with a `binding` block (`authorized_approvers`, `max_window_seconds`, `policy_hash`, and optionally
`require_grant`, `grantor_adi`, `grantor_book`, `allow_raw`, `settlement_horizon_seconds`; see
`src/config.ts`) accepts a decision only when the reply carries `record`, a `certen.decision/v1` object that
names:

- the exact request, recomputed by the signer from the pending transaction (`binding` in the request:
  chain, kind, source, target, beneficiary, asset, amount, execution commitment, validator operation id,
  transaction hash);
- an approver identity the seat lists, and this seat;
- the pinned policy hash (the seat decides nothing until `POST /v1/admin/pin` has pinned the hash it loaded);
- the Grant head, when the seat requires a Grant;
- an unspent nonce.

The signer authenticates `execution` against the intent's stated execution commitment before it asks. An
accepted nonce is written to the decision journal **before** the signature, so a decision cannot be used
twice, a restart included. A refusal signs nothing, spends nothing, and is journalled as a named
`binding.refused` receipt. `binding` requires `store.path`. Full rules:
[INTEGRATION.md](docs/INTEGRATION.md#decision-binding-binding-and-the-reply-record-dax-4s) and
[OPERATIONS.md](docs/OPERATIONS.md#decision-binding-binding).

Full details, including the signed channel and how to answer asynchronously:
**[docs/INTEGRATION.md](docs/INTEGRATION.md)**.

---

## Extending it without forking

Five seams, all configuration rather than code changes to this repo:

| Seam | What it decides | How |
|---|---|---|
| **Policy engine** | Whether to sign | `policy.url` → your HTTP endpoint |
| **Policy adapter** | What that call looks like on the wire | `policy.adapter_module` → your module ([example](examples/policy-adapter.mjs)) |
| **Intent decoder** | What your engine is shown | `resolver.decoder_modules` → your module ([example](examples/custom-decoder.mjs)); pinned contract ABIs via `decoders.evm_abi` |
| **Notifications** | Who gets told | `notify.sms` / `email` / `slack` / `webhook` |
| **Vote backend** | How the vote reaches the chain | `direct` (default), or the Certen api-gateway adapter (`gateway.enabled`) |

The decoder seam matters more than it looks. A pending transaction is bytes; something has to turn them
into *"Transfer 25000 USDC to Northwind"* before a policy decision means anything. Your payload format is
yours, so you supply that translation: a small module, loaded at boot, no fork required.

---

## Notifications

Get a text message when something needs your signature. Fill in a phone number and a Twilio credential:

```yaml
notify:
  sms:
    to: ["+15551234567"]
    from: "+15559876543"
    account_sid: "env:TWILIO_ACCOUNT_SID"
    auth_token: "env:TWILIO_AUTH_TOKEN"
```

Email (SendGrid), Slack, and a generic signed webhook are configured the same way, in any combination;
each is a single HTTPS POST, so none of them adds a dependency. Six events:
`pending.discovered`, `decision.approved`, `decision.denied`, `signature.failed`, `signer.paused`,
`signer.resumed`.

SMS and email default to the two a human must act on (work arrived, or a vote failed to submit) because
they cost money per message and interrupt someone. Webhook and Slack get everything. Override per channel
with `events: [...]`. For anything these four do not cover, the webhook channel carries the same payload to
your own endpoint: [`examples/notifier.mjs`](examples/notifier.mjs).

**Delivery is best-effort, and it is the one thing here that does not fail closed.** An undeliverable
notification is logged and dropped; it never delays or changes a signing decision, because a signer that
stopped signing because Twilio was down would be a worse signer. The durable record is the receipt store.

For a live work queue rather than a push ("what is waiting on a human right now"), poll
`GET /v1/requests?status=awaiting_policy` (admin). Each held request carries `pending`: the decision service's
latest reason, the rule-set / provider-config / signer-config versions it stamped, `since`,
`lastEvaluatedAt` and a bounded history of distinct reasons. Once decided, the hold is kept as
`pendingFinal` (with `endedAt` and `outcome`). `GET /v1/requests/:tx` returns both at the top level too.

---

## Already have an approvals API?

Point the signer at it. A **policy adapter** reshapes the request, the response, or both, so you do not
deploy a translating shim:

```yaml
policy:
  url: "https://approvals.internal/api/v2/authorize"
  adapter_module: "./adapters/our-approvals-api.mjs"
```

```js
export default {
  name: 'acme-approvals-v2',
  buildRequest: (req) => ({ body: { reference: req.operationId, amounts: req.values } }),
  parseResponse: ({ status, body }) => status === 403        // their API denies with a 403
    ? { decision: 'deny' }
    : { decision: JSON.parse(body).outcome === 'ALLOW' ? 'approve' : 'deny' },
};
```

The fail-closed rule is enforced around it, not delegated to it: only `approve`/`deny`/`pending` count, the
response MAC is verified before your parser sees the body, and an adapter that throws withholds. See
[`examples/policy-adapter.mjs`](examples/policy-adapter.mjs) and
[INTEGRATION.md](docs/INTEGRATION.md#pointing-the-signer-at-an-api-you-already-have).

---

## Security posture

Everything is fail-closed: the signer stops rather than signs when it cannot prove it should.

- **Key custody** (`signer.provider`, or `key.provider` per scope):
  - `vault-transit`: the key is generated in HashiCorp Vault and never leaves it; Vault signs. Ed25519 or
    `ecdsa-p256`, the key type a corporate PKI certificate actually is.
  - `pkcs11`: a non-extractable key in an HSM or SoftHSM token, with a process-held PIN or a per-signature
    PIN from the key holder (`pin_source`). Needs the optional `pkcs11js` addon, compiled explicitly
    (`scripts/build-pkcs11js.sh`).
  - `cloud-kms`: AWS KMS (P-256 or Ed25519), Azure Key Vault or GCP KMS (P-256).
  - `windows-cert-store`: a certificate the organization already issued (ADCS, or a PIV/CAC card), signed
    through [`agent/windows-cert-store`](agent/windows-cert-store); no key material in config.
  - `local` and `local-ecdsa-p256`: the key is held in-process from an `env:` ref or a mounted secret
    file; the pilot posture, a deliberate documented tradeoff.

  Details: [docs/DEPLOY.md](docs/DEPLOY.md) and [docs/KEY-SOURCES.md](docs/KEY-SOURCES.md).
- **A per-person key is attribution, not consent.** A key page holds several keys with a threshold, so a
  role page can carry one seat per approver and the *protocol* counts the approvals rather than an
  application, proven on the network by
  [`scripts/verify/vault-two-approvers.ts`](scripts/verify/vault-two-approvers.ts). But a per-person key
  living in the organisation's Vault means the organisation can sign as that person, without them. That
  is a pilot posture and it is written on the file that implements it
  (`src/signer/vault-transit.ts`); the production choice between it, the employee's own smartcard, and
  a remote signing service is a decision, not a default.
- **Startup self-check (SR6).** The configured key must be *verifiably* on the on-chain key page.
  Mismatch, unreachable page, or unreadable key hashes → refuse to start (unless you explicitly set
  `wallet.allow_unverified_signer: true`, which logs a warning). The failure it prevents is silent: a
  signer on the wrong key looks healthy while every vote it casts is rejected.
- **Admin routes are always authenticated.** They share the health listener, so `admin.api_key`, not a
  bind address, is what protects them. Without it, every admin route returns 403. Credentials are
  compared in constant time.
- **Read-only relay (optional, off by default).** `relay.enabled` lets another component in the cell read
  Accumulate, the gateway proof API and allowlisted EVM read methods *through* the signer, which stays the
  only thing in the cell that talks to chains or the gateway (P2). Its own bearer token; no route can
  sign or submit. See [OPERATIONS.md](docs/OPERATIONS.md#read-only-relay-p2).
- **Refuses to boot on an unusable key config** rather than generating a random key and casting votes the
  network will reject.
- **Signs only after an `approve`**, optionally over an HMAC-authenticated channel (`policy.auth: hmac`)
  with a replay window; on a binding seat, only on a bound, unspent decision record.
- **Value ceiling (SR4, optional).** `behavior.value_ceiling` refuses to sign if *any* amount exceeds it,
  compared as a big integer: at wei scale, `Number()` silently rounds and would wave an over-limit amount
  through. It also refuses when a leg moves value the decoder could not price: an amount you cannot read is
  not an amount under the limit.
- **Emergency pause.** `POST /v1/admin/pause` with `{"by":"seat:<name>","reason":"<at least 10 characters>"}`
  halts signing for every seat, including reject votes (a reject is still a signature);
  `{"scope":"seat"|"subject","id":…}` pauses one seat or one subject. The pause is written to disk before
  the call returns (with `store.path` set), re-read before every signature, and survives a restart. See
  [OPERATIONS.md](docs/OPERATIONS.md#emergency-stop).
- **Durable state.** With `store.path` set, signing history and receipts survive restart, so it never
  double-votes and the audit trail is not lost with the process. Without it the signer warns at boot and
  keeps them in memory.

A note on discovery, since it trips people up: header authorities are enforced by the network but do
**not** appear in `Pending()`. This signer finds them by walking the key book's signature chain; see
`listPendingViaSignatureChain` in `src/accumulate/raw-client.ts`.

---

## Deploy

**Run the container.** It is the supported way to hold a key: pinned runtime, non-root user, a declared
volume for the durable store, a healthcheck, and the seed arriving as a mounted file rather than an
environment variable that `docker inspect` will happily print.

```bash
cd deploy
printf '%s' '<64-hex seed>' > signer-seed.txt && chmod 600 signer-seed.txt
cp .env.example .env          # ADMIN_API_KEY (and POLICY_HMAC_SECRET if you sign the channel)
$EDITOR config.pilot.yaml     # wallet.org_id + wallet.signer_url (your key page)
docker compose up -d --build   # builds the signer image from this checkout
```

Images are published to `ghcr.io/certenio/certen-policy-signer` by the release workflow on a `v*` tag; the
current tags (`0.1.0`, `latest`) predate decision binding (see [Honest limits](#honest-limits)), which is why
the command above builds from source. **Pin a digest in production**: a tag can be moved to different bytes,
a digest cannot, and this container holds your signing key:

```bash
SIGNER_IMAGE=ghcr.io/certenio/certen-policy-signer@sha256:<digest> docker compose up -d
```

For the Vault key posture (key born in Vault, never leaves it): `docker compose -f docker-compose.vault.yml`
(its `vault` service is a dev Vault; see the file header and [docs/OPERATIONS.md](docs/OPERATIONS.md)).

A Helm chart is in [`deploy/helm`](deploy/helm); set `image.digest` there for the same reason. It pins
`replicaCount: 1` (and fails to render above 1) and `strategy: Recreate` deliberately: two replicas sharing
one state volume could both vote on the same transaction.

The package can also be embedded: `import` the pieces into your own service from a clone. That gives you
none of the custody posture above, so it is not what you run in production.

- **[docs/](docs/)**: the documentation index, in reading order.
- **[docs/PATTERNS.md](docs/PATTERNS.md)**: five deployment shapes: single-org gate, one seat of an M-of-N
  panel, many identities in one process, delegated authority, per-user re-authentication. Read yours; the
  other docs assume the first.
- **[docs/DEPLOY.md](docs/DEPLOY.md)**: key posture, guardrails, and why the `prepare` hook exists
  (it patches a real `accumulate.js` encoding bug; **do not delete it**).
- **[docs/OPERATIONS.md](docs/OPERATIONS.md)**: key rotation, the policy pin, decision binding, production
  cutover, backup and restore, upgrades, the decision-service and officer-intake relays, human-only seats,
  and the signing gap.
- **[docs/KEY-SOURCES.md](docs/KEY-SOURCES.md)**: PKCS#11 tokens and cloud KMS.

---

## Architecture

```
Trigger (poller/webhook) → Resolver+Decoder → Policy client → Binding check → Signer → Vote backend → Accumulate v3
                                  \____ Store: receipts · idempotency · decision journal ____/   Admin · Health · Metrics · Relay
```

| Module | Responsibility |
|---|---|
| `accumulate/signing.ts` | The exact signature preimage, `SHA256(sigMdHash‖txHash)` |
| `accumulate/raw-client.ts` | Accumulate v3 over raw JSON-RPC |
| `decode/` | The decoder registry and the built-in decoders (send-tokens, write-data, CERTEN intent, CERTEN Grant) |
| `policy/policy.ts` | HTTP policy client, HMAC request signing and response verification |
| `binding/` | Decision binding: request recomputation, nonces, policy pin, durable pause, decision journal, refusal receipts |
| `core/` | The shared CERTEN core, copied verbatim from its source commit (`core/SOURCE.json`) |
| `signer/` | `LocalSigner`, `LocalEcdsaP256Signer`, `VaultTransitSigner`, `Pkcs11Signer`, `CloudKmsSigner`, `WindowsCertStoreSigner`, and the multi-page keyring |
| `vote/` | `DirectVoteBackend` and the Certen gateway adapter |
| `officer/` | Officer signature intake: a person's own device signs, this signer reads the chain and submits (`/relay/officer*`) |
| `orchestrator.ts` | The pipeline: resolve → decide → bind → sign → submit → receipt |
| `poller.ts` · `server.ts` · `relay.ts` | Discovery; health, metrics, webhook, admin; read-only relay |

Two implementation decisions worth knowing:

- **Transport is raw JSON-RPC.** The typed SDK client has fragile internal circular dependencies under
  bundlers; raw JSON-RPC is version-independent.
- **The build is an esbuild bundle** (`dist/signer.cjs`) so the production artifact runs under plain
  `node`; `accumulate.js` uses extensionless imports that only a bundler resolves.

---

## Fleets: many pages, divergent rules, one process

One process can watch several key pages, each with its own key and its own custody. **Each page can also
carry its own rules**: the top-level `policy` and `behavior` blocks are defaults, and a scope states only
what differs.

```yaml
wallet:
  scopes:
    - page: "acc://seller-bot.acme/book/1"        # inherits everything
      key: { provider: "local", local: { seed_file: "/run/secrets/seller_seed" } }

    - page: "acc://trading-agent.acme/book/1"     # own engine, own secret, own ceiling
      key: { provider: "local", local: { seed_file: "/run/secrets/trading_seed" } }
      policy: { url: "https://rules.internal/trading/decide", hmac_secret: "env:TRADING_HMAC" }
      behavior: { value_ceiling: "100000" }

policy:
  url: "https://policy.internal/decision"
```

Each overriding scope gets its own policy client, credential, and guard, so an agent whose engine is down
stalls **that page only**, and a leaked per-agent secret does not authorize decisions for the rest. An
unknown key inside a scope's `policy`/`behavior` stops the boot rather than silently meaning "inherit".

Per-scope rules cover divergent *policy*. They do not partition the store or the admin credential, and
the pause is one switch per process (a bare `POST /v1/admin/pause` stops every scope; a scoped one stops
one seat or one subject). A tenant needing its own operator or genuine failure isolation is a container
boundary, not a config one.

See [`config.multi-scope.example.yaml`](config.multi-scope.example.yaml) and
[docs/PATTERNS.md §C](docs/PATTERNS.md#c--many-identities-one-process).

---

## Command line

The signer takes one argument, the config file, and `--help` describes the whole surface, including
the HTTP routes and which of them are admin-only:

```bash
node dist/signer.cjs --help                  # from a build (npm run build)
npx tsx src/index.ts --help                  # from source
docker run --rm ghcr.io/certenio/certen-policy-signer:<tag> --help
```

> The package is not on the npm registry, so `npm install -g certen-policy-signer` and
> `npx certen-policy-signer` do not work today. Do not `npm install -g <git-url>` either: npm prepares a git
> dependency by running `prepare` in a temp clone with no devDependencies, so the esbuild build fails there.
>
> `package.json` declares two bin names for the same bundle: `certen-policy-signer`, and
> `certen-external-policy-signer` as an alias for deployments that already call it that.

| | |
|---|---|
| `certen-policy-signer [config-path]` | Run. Config resolves from the argument, then `$CONFIG_PATH`, then `./config.yaml` |
| `--help`, `-h` | Usage, environment, and the HTTP surface |
| `--version`, `-v` | Package version |
| `$LOG_LEVEL` | Pino level; `info` by default |

An unrecognised flag exits `2` rather than being ignored: a flag that is silently dropped looks like
a setting that took effect.

---

## Scripts

| Command | What it does |
|---|---|
| `npm test` | The offline suite: no network, no key |
| `npm run test:vault` | Vault-Transit integration: boots a dev Vault, proves the production key path |
| `npm run test:pkcs11` | PKCS#11 integration: SoftHSM2 in a throwaway Docker container |
| `npm run test:kms` | AWS KMS integration against LocalStack in Docker |
| `npm run typecheck` | `tsc` |
| `npm run smoke` | The signing golden pipeline |
| `npm run quickstart` | The live four-outcome quickstart on a test network ([docs/QUICKSTART.md](docs/QUICKSTART.md)) |
| `npm run build` / `npm start` | Bundle to `dist/signer.cjs` and run |
| `npm run dev` | Run from source with reload |
| `npm run console` | The operator console (see [`console/`](console/)) |

Live verification scripts against a test network are in [`scripts/verify/`](scripts/verify/README.md).

Operator tool: rotate the signing key and confirm the change on chain:

```bash
npx tsx scripts/rotate-key.ts --config <cfg> --new-vault-key <key>   # or --new-key-hash / --new-seed-hex
```

---

## Open items

- Publish a current release (npm package and a container image built from a gate-pinned commit).
- Multi-leg intents on a binding seat (refused today as `multi_leg_unsupported`).
- `policy.auth: mtls` (refused at config load today).
- Compaction and retention for the file store.
- The production choice for per-person keys (organization Vault, employee smartcard, or a remote signing
  service).

The README's earlier wording, and the list of corrections made in this rewrite, are kept in
[docs/HISTORY.md](docs/HISTORY.md).

---

## License

Apache-2.0. See [LICENSE](LICENSE).
