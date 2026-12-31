# Integration guide

How to connect this signer to your own systems. There are three seams; most integrations use only the
first. Nothing here requires forking the repository.

```
   Accumulate                    THIS SIGNER                        YOUR SYSTEMS
   ──────────                    ───────────                        ────────────
   pending tx  ──discover──▶  ┌──────────────┐
                              │   decoder    │ ◀── SEAM 2: your payload format
                              │      ↓       │
                              │  "Transfer 25000 USDC to Northwind"
                              │      ↓       │
                              │ policy client│ ──POST /decision──▶  SEAM 1: your policy engine
                              │      ↓       │ ◀──approve/deny────
                              │   signer     │ ◀── your key (in-process or in Vault)
                              │      ↓       │
                              │ vote backend │ ◀── SEAM 3: how the vote reaches the chain
                              └──────┬───────┘
   vote + receipt  ◀────────────────┘
```

The invariant that holds across all of them: **nothing is ever signed without an explicit `approve`.**
Every failure mode — a timeout, a crash, malformed JSON, a bad MAC, an unreachable engine, an unreadable
payload — withholds the signature. This is not a policy you configure; it is how the code is written.

---

## Enrollment — proving control, before the first decision

Skip this if your engine decides on transaction content alone. Read it if your decision depends on
*who* the account holder is — a biometric match, a step-up challenge, a KYC record — because that
binding has to be established before the first decision, and the seams below cannot do it.

Seam 1 is **reactive**: it fires when a transaction is already pending, and the `account` it hands you
is trustworthy precisely because the chain asserted it. Enrollment has no such trigger. There is no
transaction yet, so nothing calls you, and the chain cannot help: it will confirm `acc://alice.acme`
exists, but existence is public. Anyone can read an ADI off the explorer and claim it.

Getting this wrong is the worst failure the system has: bind a biometric to an identity the enrollee
does not control and that person's face approves the real owner's transactions, permanently.

### The mechanism

Write a data entry to **your own** data account, naming the user's key book as an additional
authority in the transaction header:

```jsonc
{
  "principal":   "acc://your-org.acme/enrollments",   // yours; you own it and you pay
  "authorities": ["acc://alice.acme/book"],            // theirs; must also approve
  "expire":      { "atTime": "…" },                    // unsigned in time => enrollment lapses
  "memo":        "Enrollment request — Your Org (…)"   // what the user SEES in their inbox
}
```

You sign as initiator. Accumulate then refuses to execute until the named key book approves — header
authorities are **required**, not advisory. When it executes, that *is* the proof.

**Why this beats a signed nonce.** A nonce proves possession of one key currently listed on some
page. It does not prove that key satisfies the account's threshold: on a 2-of-3 book, one compromised
key would enroll an attacker. Here the protocol resolves the ADI's real authority — one key, 2-of-3,
a delegation chain, whatever it actually is. You never learn the structure and you never track key
rotation, because the check happens against live state every time. And the result is an on-chain
record an auditor can verify without your database.

### Validate the key book first — the part that is easy to get wrong

> **A key book can exist *under* an ADI without governing it.** `acc://alice.acme/book2` may be a
> real key book, a genuine child of `acc://alice.acme`, and hold keys belonging to someone else
> entirely. Deriving the ADI from the URL prefix and stopping there lets that person enroll as
> Alice.
>
> Read the ADI's **authority set** and confirm the book is in it, and is not disabled. This is three
> reads, no chain writes, nothing at risk — and it is the single check the security of enrollment
> rests on.

### The three outcomes

| Chain status | Meaning |
|---|---|
| `delivered` | **enrolled** — the book met its own threshold and accepted |
| `rejected` | **declined** — an explicit refusal, or an invalid authority was named |
| `expired` | **lapsed** — never signed inside the window |

The window is capped by the protocol at `Limits.PendingMajorBlocks` (default 14 major blocks, about
two weeks) whether or not you set `expire`, so `expire` can only shorten it. Hours is the right scale
for an enrollment session.

### How the user signs

Two routes, both verified end to end on Kermit. Neither requires Certen to hold a key.

**In your page, via the Certen Key Vault extension** — a **two-step** flow, and both steps are
required:

```js
const p = window.certen || window.accumulate;
const sel = await p.selectKey({ keyType: 'ed25519', purpose: 'Enrollment — Your Org' });
const sig = await p.signHash({ hash: preimage, address: keyPageUrl, keyType: 'ed25519',
                               humanReadable: { action: 'Sign Accumulate Transaction', memo: '…' } });
```

> Call `signHash` without `selectKey` first and the extension answers **`Vault is locked. Please
> unlock first.`** — however unlocked the vault is. The message names the wrong cause. If you see it,
> check for the missing first step before you believe it.
>
> And never retry automatically: each rejected call opens a popup, so a timer-driven retry buries the
> user in windows within seconds.

**Or in the terminal** — for agents, CI, and air-gapped signers:

```bash
certen pending list                      # the request appears, with your memo
certen pending sign <hash|TxID|inbox-id> --identity … --signer-url … --public-key …
certen pending submit <req-id> --sign-with <key> --hash <data_for_signature>
```

### Where it goes in your flow

```
1. user supplies their ADI + key book        → preflight()
2. create the enrollment transaction         → startEnrollment()
3. user signs                                → extension (in your page) or CLI
4. poll                                      → awaitEnrollment()
5. on ENROLLED, capture biometrics           → onEnrolled()   ← the function you replace
```

**Start here:** [`examples/enrollment.mjs`](../examples/enrollment.mjs) — a complete implementation
with one function to replace, the same shape as `policy-engine.mjs`. It carries the preflight check,
both signing routes, and the failure modes that are not obvious from the API surface.

Nothing in Seam 1 changes. Enrollment is additive: it establishes the binding that reauth later
relies on when it maps the `account` in a decision request back to whoever you enrolled.

---

## Seam 1 — your policy engine (the decision)

**This is the integration.** Everything else is optional.

The signer sends one HTTP POST per pending transaction and reads one field off the reply. It has no
opinion about what computes the answer: a rules engine, a biometric check, a review queue, a human with
a button, a call to the approvals service you already run.

**There are two supported ways in, and neither is the fallback.** Pick by whether the endpoint exists yet.

| | **A — write an endpoint** | **B — use one you already have** |
|---|---|---|
| You have | no approvals endpoint yet, or you want one scoped to this | a rules engine / approvals API already deployed |
| You write | a handler speaking the contract below | an adapter module mapping to your API's shape |
| Config | `policy.url` | `policy.url` + `policy.adapter_module` |
| Start from | [`examples/policy-engine.mjs`](../examples/policy-engine.mjs) | [`examples/policy-adapter.mjs`](../examples/policy-adapter.mjs) |
| Effort | one function | one file, two functions, both optional |

Both end in the same place: an `approve` produces a signature and nothing else does. The fail-closed
guarantees are identical — they are enforced by the signer either way, not by the code you write.

**Path A** is the rest of this section: the request shape, the reply, the four outcomes. Read it even if
you are taking path B, because an adapter maps *onto* this contract and the semantics of `pending`, `deny`,
and `values` are the same on both sides.

**Path B** is [Pointing the signer at an API you already have](#pointing-the-signer-at-an-api-you-already-have),
below.

**Start here for A:** [`examples/policy-engine.mjs`](../examples/policy-engine.mjs) is a complete, runnable
implementation with a single function to replace. Run it against the signer before writing any code of
your own.

### Request

```jsonc
POST <policy.url>    content-type: application/json
{
  "requestId":     "a7f3…",           // unique PER REQUEST — regenerated on every poll
  "txHash":        "9c2b…",           // the pending transaction — STABLE across polls
  "operationId":   "PO-1043",         // your own id, if your payload carried one
  "subject": {                        // WHO this is about, when the payload named someone. MAY BE ABSENT.
    "adi":        "acc://alice.acme",      //   the identity — key on THIS
    "keyBook":    "acc://alice.acme/book", //   a hint, not the identity
    "id":         "cust-99213",            //   the producer's own reference, if it sent one
    "assertedBy": "acc://acme-bank.acme"   //   who is making the claim
  },
  "signerUrl":     "acc://acme.acme/book/1",  // WHICH key page is asking
  "account":       "acc://acme.acme/orders",
  "chain":         "ethereum",
  "actionSummary": "Purchase order PO-1043 — 25000 USDC to Northwind",
  "target":        "0xabc…",
  "value":         "25000",           // first amount only — for display
  "values":        ["25000", "500"],  // EVERY amount — gate on these
  "unpricedLegs":  0,                 // absent or 0 => `values` is complete. > 0 => it is NOT
  "calldataDecoded": [               // one entry per contract-call leg (a stated string for a plain data write)
    { "legIndex": 0, "chainId": 84532, "target": "0x2d9e…", "abi": "FDBUSD",   // abi "" when the target is not pinned
      "function": "transferWithReference", "signature": "transferWithReference(address,uint256,bytes32)",
      "args": { "to": "0xe66e…", "amount": "4250000", "paymentRef": "0x9f1c…" } }   // "function" "" if undecodable
  ],
  "assets":        [{ "legIndex": 0, "chain": "base-sepolia", "chainId": 84532, "token": "0x2d9e…", "symbol": "FDBUSD", "decimals": 2 }],
  "selfCall":      false,             // true when a leg's target equals its `from` (the V7 calling itself)
  "targetKnown":   true,              // true only when EVERY contract-call leg's (chainId, target) is pinned
  "unknownTargets": { "list": [{ "address": "0x7a10…", "chainId": "84532", "leg": 1, "role": "payee" }], "total": 1 },  // kernel payment with targetKnown false only
  "bodyType":      "writeData",       // Accumulate body type
  "configVersion": "sha256:5b1e…",    // this signer's effective config, secrets removed (also on every Receipt)
  "governance": {                     // updateKeyPage / updateAccountAuth bodies only
    "kind": "updateKeyPage", "principal": "acc://acme.acme/book/1",
    "operations": [{ "type": "add", "keyHash": "ab12…" }, { "type": "setThreshold", "threshold": 2 }]
  },
  "acceptance": {                     // a canonical acceptance WriteData on acc://…/acceptances only
    "instructionHash": "9f1c…", "category": "equipment", "amount": 4250000, "firm": "acc://firm.acme/book"
  },
  "grant": {                          // what the call GRANTS. Absent for a transfer — see below
    "spender":   "0x68…",
    "allowance": "115792089237316195423570985008687907853269984665640564039457584007913129639935",
    "asset":     { "symbol": "USDC", "decimals": 6 }   // decimals ONLY when the payload stated it
  },
  "header": {                         // the transaction's OWN header, read from Accumulate — see below
    "principal":   "acc://acme.acme/orders",
    "authorities": ["acc://inspector.acme/book"],  // additional authorities Accumulate enforces; absent if none
    "expiresAt":   "2026-07-26T13:00:00Z",         // the ON-CHAIN deadline (header.expire.atTime); absent if none
    "memo":        "PO-1043"                       // submitter free text, display only; absent if none
  },
  "wrapper": {                        // attachment_model: wrapper only — WHICH subscriber's wrapper this vote is for
    "page": "acc://alice.acme/id/1",                 // the enrolled wrapper page; one request per wrapper on the tx
    "path": ["acc://alice.acme/id/1", "acc://acme.acme/treasury/1"]  // the path the vote travels, first hop first
  },
  "attachmentKind": "vote",           // attachment_model: wrapper only — "wrapper_create" | "seat_attach" | "vote" (see below)
  "binding": {                        // DAX-4S: only for a scope with a `binding` block, when the transaction can be read as an intent (below)
    "chainId": 84532, "kind": "erc20.transfer", "source": "0x…", "target": "0x…", "beneficiary": "0x…", "asset": "0x…", "amount": "1500000",
    "executionCommitment": "0x…", "validatorOperationId": "0x…", "txHash": "0x…",
    "legCount": 1,                    // the legs of the intent; always sent; above 1 the decision service refuses it by name (multi_leg_unsupported)
    "grantRef": { "grantId": "…", "version": 1, "grantHash": "0x…" }   // only when blob 0 of the intent names a Grant (the producer's claim)
  },
  "execution": {                      // DAX-4S round 5: what actually executes, a SIBLING of `binding` (never inside it); ONE mapped leg only, else omitted
    "chainId": 84532, "source": "0x…", "target": "0x…", "value": "0", "calldata": "0x…"   // value: decimal string in wei; calldata: 0x + lower-case hex
  },
  "transaction": {                    // writeData and writeDataTo only: the transaction itself, exactly as Accumulate holds it under txHash (below)
    "header": { "principal": "acc://acme.acme/orders", "memo": "PO-1043" },
    "body":   { "type": "writeData", "entry": { "type": "doubleHash", "data": ["7b22…"] } }
  },
  "kernelNow": { "chainId": "11155111", "kernel": "0x…", "epoch": "0x…", "verifiers": ["0x…"] },   // a change of the verifiers of a kernel account only: those it has now (below)
  "transactionNotSent": { "reason": "transaction_too_large", "transactionBytes": 70211, "limitBytes": 65536 },   // in its place when it cannot be sent
  "display":       [["Principal", "acc://acme.acme/orders"], ["Body type", "writeData"], ["Payer", "acc://acme.acme"]],  // Phase 7: what a human is shown
  "summaryHash":   "77533e7e…",       // tcl-summary/v1 of `display` (lowercase hex); tx hash and vote are NOT inside
  "expiresAt":     "2026-07-26T12:00:00Z"         // THIS REQUEST's validity (policy TTL) — not the on-chain deadline
}
```

### The transaction: `transaction` and `transactionNotSent`

A `writeData` or `writeDataTo` comes with the whole transaction, `{ header, body }`. The signer hashed the very copy it sends and got `txHash`. Hash it
again yourself before you rely on it: then what you read is what a signature on `txHash` authorises. It is the only way to see what a CERTEN kernel
payment does. It is in neither `summaryHash` nor `binding`, and you may ignore it.

When it cannot be sent, `transaction` is absent and `transactionNotSent.reason` says why: `transaction_too_large` (the whole request would be over
65,536 bytes of JSON; `transactionBytes` and `limitBytes` are given), or the name of the hash check it failed (`transaction_hash_mismatch`,
`transaction_body_not_canonical`, `transaction_hash_unverifiable`, `transaction_body_not_shown`, `transaction_body_missing`). The signer casts no
approve vote on a kernel intent whose transaction was not sent (`kernel_transaction_not_sent`). Allow request bodies of at least 64 KiB.

Some data writes get no question and no vote, approve or reject, because another write has the same hash: an entry with an item of exactly 64 bytes, and
an `accumulate` entry whose only item is 32 bytes, or is SHA-512(x) followed by x. The refusal is `transaction_body_not_canonical` with the `rule`
(`item_64_bytes`, `item_32_bytes`, `item_factom_entry`). If you make data writes that this signer votes on, do not write them in those shapes.

### What a kernel account has now: `kernelNow`

A change of the verifiers of a kernel account (a CONTROL intent) comes with `kernelNow`, `{ chainId, kernel, epoch, verifiers }`: the verifiers that the account has
now and the epoch it is in, as the kernel itself said at this signer's node. It is there only when `relay.evm` has a node for that chain, and `kernel.release_list_file` names a verifier for the
next rules of Accumulate on it or the change takes a verifier away. It is no part of the transaction and in no hash.

Under every policy the signer casts no approve vote on such a change when

- the account would have no whole pair of verifiers for the next rules of Accumulate after it, though the list names one for its partition (`kernel_update_coming`): from
  the update on it could not pay, or could never be changed again. A pair is a verifier for payments and one for changes of control over one `anchor`; half of one is none.
  Going back to a verifier of statement version 4 alone is such a change, also days before the update. The verifier of the validators (`V1`) counts only when the list
  names it in `somebodySigns`, beside `verifiers`; since 2026-12-26 nobody signs for it;
- that cannot be known, because no node says what the account has, or the list has no `routing` (`kernel_update_coming_unknown`);
- the signer has no list, or the list names no verifier for the chain (`kernel_release_list_missing`). This holds for a change of attestors on Midnight too; the rule
  about the update does not, because the update does not reach them;
- it adds a verifier that the list does not name with this code hash (`kernel_verifier_not_released`), or sets a helper that is not in the list's `helpers`
  (`kernel_helper_not_released`; without a list `kernel_release_list_missing`): whoever such a contract obeys can move everything the account holds. On Midnight the
  added record of attestors is held to the list by its id. Taking the helper away needs no row for it;
- it takes away a verifier that the list does not name, and no whole pair that the list names stays; or, of what stays, the list names none that works (`kernel_verifiers_unknown`).
  Nobody here can tell whether such a verifier is a pair of the next rules that a list of before does not know, or a stranger's. So with an old list too the pair is not taken away and version 4
  left alone, which would lock the account for good at the update. To be rid of a stranger's: add a pair of the list first, or name the address in `nobodySigns` of the chain.
  One way stays open: when the account is full, so that the pair of the list has no room (four verifiers at most), and one that works stays, one of several such verifiers may go in a change of
  its own. It is written to the log by its address, and the console shows it on the page. The last such one stays: one that the list names makes the room then;
- it takes a verifier away, and what stays is not known (`kernel_verifiers_unknown`): no node says what the account has (`relay.evm`), or the list has no `routing` and nothing that stays reads the
  partition of what goes;
- it adds a verifier for which nobody signs any more (`kernel_verifier_nobody_signs`): one that the list names in `nobodySigns`, or the validators' (`V`, `V1`) without
  `somebodySigns`. It proves nothing, and whoever has its old keys could move what the account holds.

A listed verifier of another partition than the account's gives nobody power, it only takes one of the four places. That check is the approval console's
(`verifier_partition`), not the signer's.

All signers that ask one approval console about the same account need the same list and a node for the same chains. `kernelNow` is part of what the console compares
between two questions: when one signer sends it and another does not, each question opens the item anew and the votes start over.

When the list names such verifiers only for other partitions than the account's, nothing was compared: the signer goes on and writes one warning to its log.

**The list and the one that follows it.** The list can carry its successors, so that nobody has to change a file at the hour of a release:

```json
{ "release": "...", "kernelCreationHash": "0x..", "chains": { }, "routing": { },
  "later": [{ "validFrom": "1798826400", "sha256": "<sum of JSON.stringify(list)>", "list": { "release": "...", "kernelCreationHash": "0x..", "chains": { }, "routing": { } } }] }
```

From the second `validFrom` on the signer goes by that list, by its clock and without a restart. The approval console reads the same form and changes over in the same second. All lists are checked
at the start: a wrong sum, a list that cannot be read, or a member that nobody reads (`Later` for `later`), refuses the boot. Every refusal above names the list that was asked by its release and sum, and the one that follows: when the console
said yes and the signer no, compare the two.

This signer is not told that Accumulate is about to move an account to another partition. A change that gets the account ready for the move, by adding the pair of the
partition it goes to, is refused (`kernel_update_coming`) until the account is there; the CERTEN SDK and CLI take it with `movingTo` (`--moving-to`).

A node that is configured and does not answer is no verdict: the request waits (`kernel_verifiers_unreadable`) and is asked again. So does a change whose leg names
another epoch than the one the account is in (`kernel_epoch_differs`): what the account has now is not what that change will meet. It is judged when the change before
it has run. One that is out of date waits until its deadline. And so does, for ten minutes at most, a change that the list of now refuses and the next one allows
(`kernel_release_list_changes`): the clock of whoever approved it can be ahead of this one, and a refusal here is final. Officer intake holds an
approve to the same, when it is prepared and when it is submitted. A reject is never withheld for it.

### Wrapper mode: `wrapper` and `attachmentKind`

With `attachment_model: wrapper` the signer is a delegate on each subscriber's wrapper book, and every
request names the wrapper it is for: `wrapper.page` and the path the vote travels. One transaction can
carry one request per wrapper on it, each its own question. `attachmentKind` says what the vote does:
`wrapper_create` (adding the signer to a new wrapper page; signed directly, `wrapper.path` is empty),
`seat_attach` (an org page adding the wrapper as a delegate) or `vote`.

The signer proves the wrapper still REQUIRES its vote before asking you. It does not prove which person
the wrapper's other entry belongs to: bind `wrapper.page` to your enrolled subject yourself, on every
request, and deny a page you did not enrol.

Register each wrapper with `POST /v1/admin/wrappers {"wrapper_book", "subject_id", "subscriber_book"}`
before building it. The creation vote later requires exactly that subscriber book.

### Pinned contracts, self-calls, governance and acceptances (Phase 6)

`decoders.evm_abi[]` pins a contract by `(chain_id, address)` to a JSON ABI (`abi_file`, relative to the
config file, or inline `abi`), optionally with the `asset` it is. For every contract-call leg of a CERTEN
intent the signer writes one `calldataDecoded` entry: a pinned target is decoded with its ABI (strictly —
non-canonical encodings read as undecoded); any other target is read generically (ERC-20 selectors) with
`abi: ""`, and makes `targetKnown` false. A pinned `transferWithReference(to, amount, paymentRef)` on an
asset produces the business summary `Pay $42,500.00 FDBUSD to Delta Equipment — ref 0x9f1c2b3a…`
(`decoders.labels` maps addresses to names). A decoded amount on a pinned call joins `values`.

When a function has two inputs with one name, `args` has neither under the bare name: each is sent as `name#position`, counted from 0 (`to#0`, `to#2`). A rule about
`to` must refuse such a call or hold for every one of them.

Of a CERTEN kernel payment `targetKnown` speaks of every payee too, not only of the contracts that are called: the receiver of currency, the receiver or
spender of a token call, every address another pinned call names, and the contract a change of control puts into the kernel. `unknownTargets` names the
first three that are not pinned (`{ address, chainId, leg, role }`) and gives the `total`. Pin a payee by its address; `abi: []` is enough.

An address also fits into `bytes32`, `bytes20` and up, `uint160`/`int160` and up, `bytes` and `string`. When a pinned contract takes such a parameter,
`targetKnown` is true only if the pin says what the parameter is. `transfer`, `approve` and `transferFrom` need nothing. For any other function:

- The parameter's name in the ABI says it, by its last word: an amount (`amount`, `value`, `wad`, `assets`, `shares`, `quantity`, `fee`, `price`, also with
  `min`, `max`, `in`, `out`), a time (`time`, `deadline`, `expiry`) or an id (`id`, `nonce`, `ref`, `reference`, `salt`); amounts and times only for integers.
- A name that ends in a word for a receiver (`to`, `recipient`, `receiver`, `payee`, `beneficiary`, `spender`, `account`, `owner`, ...) makes it a payee: the
  address in it is looked up on the chain of the call, like any other.
- For every other name write the role yourself, as one more key of that input in your ABI file: `recipient`, `amount`, `time`, `id` or `note` (`note`: any
  other content that pays nobody). It goes before the name. A word that is not one of these stops the start.

```json
{ "type": "function", "name": "depositForBurn", "inputs": [
  { "name": "amount", "type": "uint256" }, { "name": "destinationDomain", "type": "uint32" },
  { "name": "mintRecipient", "type": "bytes32" }, { "name": "burnToken", "type": "address" },
  { "name": "hookData", "type": "bytes", "role": "note" } ] }
```

Without it `targetKnown` is left out, and an engine must take the stricter outcome. Read the contract before you write a role: the signer believes it.

Before the officer intake submits a person's approve of a kernel payment, it sends the stored request again (a new `requestId`). `approve` lets it through,
and so does `pending` with `evidence.deviceSignature.accepted: true`. Everything else stops it by name, and `deny` also drops what was prepared.

`selfCall` is true when any leg's target equals its `from`. `governance` carries the typed operations of
`updateKeyPage` / `updateAccountAuth` (an operation this signer does not recognise is passed as
`{ type, unrecognized: true }`). `acceptance` is present only when the body is a WriteData on an
`acc://…/acceptances` account with exactly one data element that is byte-for-byte the canonical JSON
`{"amount":N,"category":S,"firm":S,"instructionHash":64hex}`. `bodyType` and `configVersion` are on every
request; `configVersion` is also on every receipt and at `GET /v1/config/version` (admin).

### Decision binding: `binding` and the reply `record` (DAX-4S)

A scope configured with `binding` accepts a decision only when the reply carries `record`, a `certen.decision/v1` object (DECISION.md
section 3) that names the exact transaction, an approver identity the seat lists, this seat, the pinned policy hash (when set), the Grant
head and an unused nonce. The request tells the decision service what the signer will bind: `binding` is the ten members of the core's
request hash, with `validatorOperationId` the validator's operation id recomputed from the four blobs of the pending transaction (never the
intent_id, never the blob-3 intent_hash), plus `legCount` (always) and `grantRef` (only when blob 0 of the intent carries one; omitted,
never `null`). It is ABSENT for a legacy scope and for a transaction the signer cannot read as an intent (an unsupported call, a malformed
`grantRef`): such a decision is refused by name (`presented_malformed`). A SEVERAL-LEG intent carries its `binding` with `legCount` above 1
so the decision service refuses it by name (`multi_leg_unsupported`) and so does the signer; neither side silently skips it. `execution` is the single call the leg runs, so a decision service can DECODE it (sign what you see) instead of reading prose. It is present
exactly when `binding` is present and the intent has ONE leg that maps to the ten request members, and omitted (never `null`) otherwise (a
several-leg intent, an unsupported call). The signer AUTHENTICATES it before it sends anything: keccak(chainid, target, value, keccak(calldata)),
the core's single-call commitment, must equal the intent's stated `executionCommitment`; if it does not, no `binding` and no `execution` are
sent and a decision for the transaction is refused `presented_malformed` (detail `execution_commitment_mismatch`). A decision service recomputes
the same commitment over `execution` and refuses a mismatch (`request_execution_mismatch`). There is no
`leafExpiry`: the on-chain leaf expiry is not a field of the pending transaction (the deployed account computes its leaf from its own
parameters), so a decision service that wants it must supply it from another source. The reply keeps `decision`,
`reason` and `evidence` as before and gains `record`; a scope without `binding` ignores the member.

### Display and summary hash (Phase 7)

`display` is the ordered `[label, value]` list a human is shown before signing personally, built only from
decoded facts: Principal and Body type always; for a payment Payer (the principal's identity), Payee, Amount
(with the pinned asset symbol), Instruction hash, Chain and Target; for an acceptance Firm, Instruction hash,
Amount and Category; for governance Page, Operation, Key hash or Delegate, and Threshold. A fact the decoders
did not produce is an absent pair — the signer never shows an invoice reference, because it never learns one.
`summaryHash = sha256("tcl-summary/v1
" + for each pair: len(label) ":" label "=" len(value) ":" value "
")`
with UTF-8 byte lengths. A signing client (Approver Signing Agent, sign-link) recomputes it over the display it
is shown and refuses when it differs from the hash in its link. See `src/display.ts` and
`test/fixtures/phase7-summary-vectors.json`.

### The transaction header: who Accumulate will wait for, and until when

`header` is the pending transaction's own header, read by the signer from the transaction record the
Accumulate node returns (`message.transaction.header`, in `src/accumulate/raw-client.ts` via
`src/accumulate/header.ts`). It is read for **every** transaction — a CERTEN intent, a plain WriteData
acceptance transaction, a token send — and never from the payload a producer wrote. The signer populates
it on every request; it is optional in the type only so an engine that predates it is unaffected.

- `principal` — the account the transaction acts on (`header.principal`). The same value as `account`.
- `authorities` — `header.authorities`: the **additional authorities Accumulate will enforce** on this
  transaction, on top of the principal account's own. Exactly what the network holds the transaction for.
- `expiresAt` — `header.expire.atTime`, as ISO-8601 UTC: the **on-chain deadline**. After it no signature
  can complete the transaction.
- `memo` — `header.memo`, when set. Free text chosen by the submitter: display it, never decide on it.

**The submitter composes `authorities`.** Accumulate enforces what is listed, not what *should* be
listed: a submitter that leaves out the party a payment needs gets a transaction that completes without
that party ever being asked. So if your rules say a class of payment requires a party — say, an inspection
firm's book above some amount — **check that `header.authorities` lists it and deny when it does not**.
[`checkRequiredParties(request, requiredBooks)`](../examples/policy-engine.mjs) does that comparison
(case-insensitive, trailing-slash-insensitive, exact book match) and fails closed: a request with no
`header` or no `authorities` has every required book missing.

**Two different expiries.** `header.expiresAt` is the transaction's on-chain deadline. The top-level
`expiresAt` is only how long this one decision request is valid (policy TTL) and has nothing to do with
the chain. **The signer refuses to sign — accept or reject — once `header.expiresAt` has passed, and
also when the header carries an expiry it cannot read.** It checks before asking you and again right
before signing, so an approval that arrives after the deadline never becomes a late signature. A refused
transaction is recorded with `lastError: header_deadline_passed` (status `expired`) or
`header_expiry_unreadable` (status `rejected`), and a receipt whose `policyEvidence.blockedBy` says which.

**Gate on `grant` as well as on `values`, and understand why both.** `values` bounds what MOVES. An
ERC-20 `approve` moves **nothing** and hands somebody standing authority to move a balance later,
without asking again — so a rule meaning *"small enough to approve automatically"* matches an
**unlimited** spending approval, and reads as though it did something careful. The risk of that call is
not in its amount.

`grant.allowance` is in the token's base units, unscaled, as a decimal string. `grant.asset.decimals`
is present only when the payload stated it: a guessed precision is a *wrong* bound rather than a
missing one, so refuse to match a scaled limit rather than assume. The case that matters most needs
neither field — an unlimited approval is `2^256 − 1` at every precision.

**Absent `grant` does not mean "grants nothing."** It means no grant this decoder could read. A call it
could not decode has no `grant` either, which is why a rule set should also route on `calldataDecoded`
being present: *every contract call is seen by a person* is a control that depends on none of this
being parsed correctly.

**Gate on `values`, not `value`.** A transaction can move value in several legs. `value` is the first,
carried for display; `values` is all of them. Check one and the rest are ungated — an amount over your
limit can ride along beside one under it.

**Treat `unpricedLegs > 0` as a deny.** It means the decoder found legs that move value but could not read
their amounts, so `values` is a *partial* list. Every entry in it can sit under your limit while the leg
missing from it does not — "all the amounts I can see are fine" is not the same statement as "all the
amounts are fine". The signer's own value ceiling refuses to sign in this case; your engine should too,
unless you have another way to bound what you cannot see. A well-formed payload never sets it.

**Token amounts are in `values` too.** A leg's `amountWei` is the *native* value forwarded with a call.
When the leg's calldata is an ERC-20 `transfer` or `approve` in the strict form the binding itself accepts (lower-case `0x` hex, a clean
address pad, no trailing bytes; `transferFrom` is not read), the token amount (in the
token's base units) is added to `values` and the call is spelled out in `calldataDecoded`. Before this,
a contract call moving a million USDC reached the engine as a zero-value leg. A leg whose calldata is
something else entirely — an escrow `confirm`, a governance call — keeps its native value in `values`
and is counted in `raw.opaqueCallLegs`: the signer cannot price what that call does internally, and
does not pretend to. Refuse those in your engine if your policy needs to; the signer does not, because
proof-gated calls that move nothing are the common case it exists to approve.

### Who the transaction is about

`subject` names the end user the transaction concerns — the person whose policy or biometric decision
gates it. It is what makes a per-user engine possible: `account` is the organization's data account, one
per deployment, and `operationId` is per operation, so before this field nothing on the request named a
person.

**Key on `subject.adi`.** It is the Accumulate ADI, and it is exactly what enrollment bound — the same
value you passed to `preflight(adiUrl, keyBookUrl)`. `keyBook` is carried when the producer knows it and
is a **hint**: a book can live under an ADI without governing it, and an ADI can be governed by several,
so a stored book URL is one authority among N rather than the identity.

What makes it go stale is **authority-set membership**, not keys. A book stops speaking for an ADI
through `UpdateAccountAuth` — removed from the set, or disabled in place — and none of its keys have to
change for that to happen. Key rotation is the opposite case and is often mistaken for this one:
`UpdateKeyPage` and `UpdateKey` change entries on a *page* and leave the book URL untouched, so a
binding does not go stale because a key moved. Read the ADI's authority set at verification time and you
are reading the thing that actually changes.

**It is an assertion, not a proof.** The subject is asserted by whoever wrote the intent, not proven by
the user it names. Nothing on chain binds it: Accumulate verified only that the submitter could sign for
the transaction's principal, and the subject is not the principal. Acting on `subject.adi` means trusting
the intent producer — in practice Certen's gateway, and behind it whichever customer holds the API key
that created the intent — to name the right person. A compromised producer can name any enrolled ADI it
likes and ask you to re-authenticate the wrong human. **The subject is an input to a decision, never an
authorization.**

The one field on this request that **cannot** be forged is `account`, the transaction's on-chain
principal: Accumulate's own consensus verified the submitter can sign for it.

**So pin the principal.** Accept a subject claim only when `account` is a data account belonging to a
customer you have a relationship with. That is one line of config, and it is the difference between
trusting anyone who can reach your endpoint and trusting claims written under an account you already
agreed to trust. It is the cheapest real hardening available and you should apply it on day one.

**It may be absent, and you must decide what that means.** Intents written before the field existed,
third-party producers, and payloads decoded by a custom decoder all carry no subject. The signer will
not fill one in. If your engine requires a subject, **return an explicit `deny`** —
`{"decision":"deny","reason":"no subject"}`.
Do not throw and do not return a 4xx: a throw, a timeout or a non-2xx **withholds** — no signature is
produced, but the transaction stays alive on chain until it expires, and from the outside that is
indistinguishable from your service being down. A missing identifier is the most tempting thing in the
world to throw on, and throwing is the one response that leaves nobody informed.

**`subject` is not `initiator` and not `account`.** `subject` is who the transaction is *about*;
`account` is the account it *acts on*; the initiator — whoever clicked submit — is not on this request at
all. Two people at one institution submit against the same `account` all day.

### Response

```jsonc
200 OK    content-type: application/json
{
  "decision": "approve" | "deny" | "pending",   // the only required field
  "reason":   "matched rule 12",                 // optional → stored in the receipt
  "evidence":  { "score": 0.98, "reviewer": "…" } // optional, any JSON → stored verbatim
}
```

`reason` and `evidence` are persisted in the signer's durable receipt alongside the transaction hash and
the vote. They are what an auditor reads later to connect *"we decided this"* to *"this happened on
chain."* Put your match scores, rule ids, reviewer identity, and ticket numbers in `evidence`.

### The four outcomes

| Reply | What the signer does |
|---|---|
| `approve` | Casts an **accept** vote with your key. The transaction executes. |
| `deny` | Casts a **reject** vote (or withholds — your `behavior.submit_reject_vote`). The transaction dies. |
| `pending` | **Signs nothing.** Leaves the transaction pending on chain and asks again next poll. |
| anything else | **Signs nothing**, retries. Covers non-2xx, non-JSON, unknown `decision`, timeout, unreachable host, bad MAC. |

Two consequences worth stating explicitly:

- **An outage cannot approve anything.** Taking this endpoint down — including an attacker doing so —
  stalls transactions. It never releases a signature.
- **If you want a failed check to *kill* a transaction, return `deny` explicitly.** Throwing or timing
  out withholds instead, and the transaction survives until it expires on chain. Failing loudly and
  failing closed are different behaviors; choose deliberately.
- **A missing `subject` is a decision you have to make, not an error to raise.** An engine that requires
  one and does not get it must answer `deny`. Throwing withholds, and a withheld transaction looks
  exactly like an outage to everyone watching.

### Answering asynchronously with `pending`

If your decision needs a human, a step-up challenge, or a review queue, return `pending`. The signer
withholds and re-asks on its poll interval, indefinitely — this costs nothing and is not recorded as an
error.

> **Key your state on `txHash`, never on `requestId`.** `requestId` is regenerated on every poll;
> `txHash` is stable for the life of the transaction. Keyed on `requestId`, you would open a brand new
> challenge on every poll — texting your user a fresh prompt every 20 seconds.

The alternative designs are worse, and it is worth knowing why. Returning `deny` to mean "not yet" casts
a real reject vote and kills a transaction you might have approved a minute later. Holding the HTTP
response open until a human answers ties up the request until it times out — and a timeout is
indistinguishable from an outage.

### Pointing the signer at an API you already have

Everything above assumes you are writing a new endpoint for the signer. If you already run an approvals
service, a rules engine, or a fraud API, an **adapter** lets the signer speak its shape directly — no shim
service to deploy, no fork.

```yaml
policy:
  url: "https://approvals.internal/api/v2/authorize"
  adapter_module: "./adapters/our-approvals-api.mjs"
```

The module default-exports `{ name, buildRequest?, parseResponse? }`. Supply only the direction you need —
omit one and the default shape is used for it.

**Start here:** [`examples/policy-adapter.mjs`](../examples/policy-adapter.mjs).

```js
export default {
  name: 'acme-approvals-v2',
  buildRequest: (req) => ({
    body: { reference: req.operationId, amounts: req.values, counterparty: req.target },
    headers: { 'x-api-key': process.env.APPROVALS_API_KEY },
  }),
  parseResponse: ({ status, body }) => {
    if (status === 403) return { decision: 'deny', reason: 'blocked' };   // their API denies with a 403
    const r = JSON.parse(body);
    if (r.outcome === 'ALLOW') return { decision: 'approve', reason: r.rule_name, evidence: { ruleId: r.rule_id } };
    if (r.outcome === 'REVIEW') return { decision: 'pending' };
    throw new Error(`unrecognized outcome: ${r.outcome}`);               // unknown → withhold
  },
};
```

Being handed the status matters: some APIs answer `403` for "denied", and the default path treats every
non-2xx as a failure — which withholds and leaves the transaction pending rather than killing it. An adapter
decides what a status means; the signer does not guess on your behalf.

**Three properties hold no matter what you write in there**, and they are enforced rather than trusted:

1. **Only `approve`, `deny`, and `pending` count.** Returning anything else — a different string,
   `undefined`, a stray object — is a failure to decide, and a failure to decide withholds. You cannot widen
   what counts as an approval from inside an adapter; you can only describe where to find one. Throwing has
   the same effect, so throwing on anything unrecognized is the correct default.
2. **The MAC still covers the bytes you build**, and the response MAC is verified **before** `parseResponse`
   sees the body. An adapter reshapes what a reply *means*; it has no say in whether the reply is authentic.
3. **An adapter that throws withholds** and never falls back to the default shape — sending a request the
   engine will misread is worse than sending none.

A module that fails to load, or that defines neither method, **stops the boot**. Running on with the default
shape against an engine expecting another one fails as transactions quietly never being signed.

### Authenticating the channel

Set `policy.auth: hmac` with a shared secret and the signer will sign its request and **require** a valid
signature on your response:

```yaml
policy:
  auth: "hmac"
  hmac_secret: "env:POLICY_HMAC_SECRET"
  signature_header: "x-signer-signature"   # point at whatever your engine emits
  timestamp_header: "x-signer-timestamp"
```

`auth: hmac` with an empty secret — including an `env:` ref pointing at a variable that is not set — is
**refused at startup**. The signer will not run in a state where its own config says the channel is
authenticated and it is in fact signing nothing and verifying nothing. `auth: mtls` is refused for the
same reason: it is not implemented, so terminate mTLS in a proxy in front of your engine and use `none`.

The MAC is `HMAC-SHA256(secret, "<timestamp>.<raw body>")`, with a five-minute freshness window bounding
replay. **Sign the exact bytes you send.** The signer verifies the raw response body, not a re-parse of
it, so signing a re-serialized copy fails the MAC forever — and because a bad MAC is a policy failure,
the signer would then silently never sign again. `examples/policy-engine.mjs` does this correctly.

An unauthenticated decision channel means anything that can reach the signer's outbound path can
authorize a signature. Use `hmac` (or mTLS) outside a trusted network.

---

## Seam 2 — the intent decoder (what gets decided on)

A pending transaction is bytes. Before your engine can decide anything, something must turn those bytes
into the sentence and amounts in the request above — and your payload format is yours, so this is the one
translation the signer cannot ship for you.

**Start here:** [`examples/custom-decoder.mjs`](../examples/custom-decoder.mjs).

You do not fork `src/`. Point the config at a file or a package:

```yaml
resolver:
  decoder_modules: ["./decoders/my-format.mjs"]
```

Default-export an object with a `name` and a `decode(body, ctx)`. Return a summary, or `undefined` to
decline and pass the transaction along. Confirm it loaded — the signer logs its whole chain at startup:

```
intent decoder chain (first claim wins)   decoders: ["my-format","send-tokens","certen-intent","write-data","fallback"]
```

### Rules

1. **Decline rather than guess.** Check a discriminator; confirm the payload parses; return `undefined`
   whenever you are unsure. A wrong summary is worse than no summary: your engine would approve a
   description that is not the transaction about to be signed, and that approval produces a real
   signature over the real bytes. A declined transaction still reaches your engine — described
   generically — and can still be denied.
2. **Put every amount in `values`.** See Seam 1.
3. **Prefer your own id as `operationId`.** It survives a re-submission in a way `txHash` does not, so
   it is what you can correlate against your own records.
4. **Emit `subject` if — and only if — your payload names one.** A decoder may set
   `summary.subject = { adi, keyBook?, id?, assertedBy? }` the same way the reference decoder does, and
   it reaches your engine as `request.subject`. **Do not invent one.** Mapping an organization ADI or an
   initiator into it because the field exists and is empty asserts a binding nobody made, and an engine
   downstream will re-authenticate the wrong person on the strength of it. Omitting it when the payload
   names nobody is the correct behaviour, and the signer will not fill it in.

**Order matters — first claim wins.** A specific decoder must precede a general one. The built-in
`write-data` decoder claims *every* data write, so anything understanding a particular data-write payload
must run ahead of it. Loaded modules run first by default; state an explicit order with
`resolver.decoders` if you need something else. An unknown name there stops the boot rather than running
one decoder short — because running short does not fail loudly, it fails as transactions quietly arriving
at your engine described as "Unrecognized data write".

A decoder that throws is treated as a decline and logged, so one malformed payload cannot stall the
queue. Prefer returning `undefined` explicitly.

### Built-ins

| Name | Claims |
|---|---|
| `send-tokens` | Native Accumulate token transfers. Reports every output amount. |
| `certen-intent` | A four-blob cross-chain intent format. Self-validating — it never matches a payload that is not genuinely one. Kept as a **worked reference**: [`src/decode/decoders/certen-intent.ts`](../src/decode/decoders/certen-intent.ts) is real production code and a good model to copy. |
| `certen-grant` | A CERTEN Grant entry on a grantor's `certen-grants` data account (EWA-F198): claimed only when the whole entry is a canonical Grant entry (core `decodeEntry`) whose grantor is that account's ADI. States the provable facts — no contract call (`selfCall: false`, `targetKnown: true`) — and names the Grant by id, version and hash, so a seat's rules decide it instead of staying indeterminate. Anything else declines to `write-data`. |
| `write-data` | Any data write. Reads only plain self-describing fields; never guesses at an encoded payload. |
| `fallback` | Always appended, always claims. Guarantees a transaction is never undescribed. |

---

## Seam 3 — the vote backend (how the vote reaches the chain)

Default is **direct**: the signer builds the Accumulate signature preimage itself and submits the
envelope to a v3 node. Self-contained, nothing else need exist. Most deployments never change this.

An optional adapter votes through the Certen api-gateway's external-signing seam instead
([`src/vote/adapters/certen-gateway.ts`](../src/vote/adapters/certen-gateway.ts)). Your key still never
leaves the process — the gateway computes what must be signed, hands over the bytes, and you decide
whether to sign them. Discovery and decoding stay local either way.

To add another backend, implement `VoteBackend` in [`src/vote/backend.ts`](../src/vote/backend.ts) — a
single `cast(tx, vote)` method — and wire it in `src/index.ts`.

> One Accumulate detail that surprises people: **the vote is fixed when the signing data is created.**
> Accumulate folds the vote into the signature metadata hash, so approve and reject are different
> preimages, not one preimage with a flag. A backend cannot sign first and choose the vote afterwards.

### Voting on a transaction you just submitted

This one does not affect the signer — it discovers work by polling its own key page, so by the time a
transaction is visible to it, it has already propagated. It matters if **you** write code that submits a
transaction and then votes on it from a different account, which is what an enrollment flow does.

A transaction is submitted on the **principal's** partition. A vote is submitted on the **signer's**.
Until the transaction has propagated between them, a vote against it has nothing to attach to — and it
is discarded **silently**. The signature is cryptographically perfect. Nothing raises. The transaction
stays pending and eventually lapses.

The network does report it, in a place that is easy to miss. A signature-only envelope normalises into
*two* messages — your signature, and a `RemoteTransaction` placeholder standing in for the transaction
being voted on — and they carry independent status codes:

```jsonc
[{ "txID": "acc://<placeholder>@<your signer>", "code": "notFound" },   // the vote is LOST
 { "txID": "acc://<txHash>@unknown",            "code": "ok"        }]  // looks fine
```

`v2.execute` in the JavaScript SDK will not surface this: it checks `res.result.error`, but `result`
here is an *array* of per-message statuses with no top-level error, so a dropped vote returns success.

Three rules follow, and [`examples/enrollment.mjs`](../examples/enrollment.mjs) implements all three:

1. **Confirm the transaction resolves before signing it.** Query it first. If it does not resolve, do
   not sign — a vote cast now is valid and attaches to nothing.
2. **Inspect every per-message `code`, not just the call's success.** Treat anything other than `ok`,
   `pending`, or `delivered` as a vote that did not land.
3. **Retry by re-signing, never by resubmitting.** Timestamps must strictly increase per key, so a
   replayed envelope is rejected as a replay. Build a fresh signature for each attempt.

> Measured on Kermit: a vote cast ~6 seconds after submission was dropped; the same code against the
> same transaction succeeded once it resolved. The window is short, but a machine will lose the race
> that a human clicking through a UI never notices.

---

## Key custody

The key source is set by `signer.provider`. The two basic postures:

- **`vault-transit` (production).** The key is generated inside HashiCorp Vault and never leaves it;
  Vault performs the Ed25519 signature. This process never holds private key material.
- **`local` (pilot).** The key is held in this process's memory, injected via an `env:` ref or a mounted
  secret file. Simpler, and a deliberate documented tradeoff.

The other providers keep the key in hardware or a managed service the party controls: `local-ecdsa-p256`
(an ECDSA P-256 key), `windows-cert-store` (a certificate in the Windows store, including a PIV/CAC card
through its minidriver), `pkcs11` (an HSM token) and `cloud-kms` (AWS, Azure or GCP KMS). See
[KEY-SOURCES.md](KEY-SOURCES.md).

Either way **the key is yours.** This software is not custodial and cannot sign without an `approve` from
your engine. Details and the threat model: [DEPLOY.md](DEPLOY.md).

A startup self-check (SR6) refuses to boot unless the configured key is verifiably present on the
on-chain key page. The failure it prevents is quiet: a signer on the wrong key produces votes the network
rejects, and it would otherwise look healthy while nothing it did ever took effect.

### A third posture: sign somewhere else entirely

What this signer signs is `dataForSignature` — `SHA256(sigMdHash || txHash)`, 32 bytes, computed from the
transaction hash and the signature metadata (see `src/accumulate/signing.ts`). Nothing about producing that
signature requires this process, or a network connection.

The CERTEN CLI signs exactly that shape, from a key it holds encrypted on disk:

```bash
certen keys sign --name <key> --hash <dataForSignature>   # prints 128 hex, sends nothing
```

It hex-decodes the input and Ed25519-signs the **raw bytes** — checked against a stock Ed25519 verifier,
which is the same construction Accumulate uses. So the air-gapped split works: carry the 32-byte hash to a
machine that holds the key, carry 128 hex characters back, and submit it through `certen tx sign` or the
vote backend of your choice.

That is the same seam an HSM uses. `certen keys sign` is just an implementation of it that needs no
integration work, which makes it a reasonable way to prove the rest of your pipeline before wiring Vault.

---

## What you get for free

Once the seams are wired, these hold without further configuration:

- **Never votes twice.** Signing history is idempotent and durable across restarts (`store.path`).
  Set it — without it, history and receipts die with the process, and a restart can double-vote.
- **A receipt per decision**, carrying your `reason` and `evidence` verbatim.
- **Emergency stop.** `POST /v1/admin/pause` halts all signing immediately. It suppresses reject votes
  too — a reject is still a signature.
- **A local value ceiling** (`behavior.value_ceiling`), gating every amount as a big integer, as
  defense-in-depth behind your engine. A backstop for an engine bug, not a policy.
- **Health and metrics.** `/healthz` reports key-provider reachability and poller liveness, without
  authentication; `/metrics` exposes decision and signing counts and is admin-authenticated unless
  `observability.metrics_public` is set.

---

## Integration checklist

1. Run [`examples/policy-engine.mjs`](../examples/policy-engine.mjs) and point `policy.url` at it.
2. Run the quickstart to watch approve, deny, outage, and pending end to end on a test network.
3. Replace `checkPolicy()` with a call to your engine. Gate on `values`.
4. If your transactions carry your own payload format, add a decoder (Seam 2) and confirm it in the
   startup log.
5. Turn on `policy.auth: hmac`.
6. Set `store.path` to a persistent volume.
7. Set `admin.api_key`, and verify the pause works before you need it.
8. Move to `vault-transit` custody for production.
9. Read [OPERATIONS.md](OPERATIONS.md) for key rotation, cutover, backup, and upgrades.
