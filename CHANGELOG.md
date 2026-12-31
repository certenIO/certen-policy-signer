# Changelog

Versions follow [semver](https://semver.org). For this package a **breaking change** means any of:

- a change to the policy decision contract (the request fields, the reply shape, or what a reply causes);
- a config key removed or given a different meaning — a *new optional* key is not breaking;
- an HTTP route removed, or one that starts requiring authentication it did not before;
- a change to what gets signed, or to the conditions under which a signature is withheld.

Anything in that list appears here with a migration note before it ships in a release.

## Unreleased

- **Breaking: a verifier that the release list does not name is neither taken away nor left alone without a word (T-514): `kernel_verifiers_unknown`.** With a list from before statement version 5 this signer approved a
  change that takes the pair of version 5 away and leaves version 4 alone: at Accumulate's next update the account would have been locked for good. It is now refused with any list, also one that is too old. The kernel is asked what the
  account has whenever a verifier is taken away, so such a change waits while the node does not answer. **Migration:** to take a stranger's verifier away, add a pair of the list first or name the address in `nobodySigns` of the chain.
  An account that is full, so that the pair of the list has no room, may take one of several such ones away in a change of its own while one that works stays, and the log names it (T-552).
- **Breaking: no verifier is taken away when it is not known what stays (T-546): `kernel_verifiers_unknown`.** Without a node in `relay.evm` for the chain, one that the list names was let go with a line in the log. **Migration:** name a node for each
  chain whose accounts change their verifiers.
- **A change that the list of now refuses and the next one allows waits when that one begins within ten minutes (T-546)**: `kernel_release_list_changes`. It was refused for good when the Console's clock was ahead of this one.
- **A member of the release list, or of one of its chains, that nobody reads refuses the boot (T-546).** With `Later` for `later` the list would not have changed over on the day. **Migration:** correct the name of the member.
- **The release list can carry the one that follows it** (`later`: `validFrom`, `sha256`, `list`). It goes by from that second on, without a restart, and in the Console in the same second. A plain list works as before.
  Refusals of a change of control name the list that was asked, by release and sum.
- The rule for a change of verifiers is held to the one that the CERTEN SDK publishes on npm (0.23.0), by a test over every small account and change. The SDK is a development dependency only. With any later version the two have to refuse the same (T-552).
- **A release list whose verifier or helper has a name with a blank at an end, or anywhere a sign that nobody sees or a blank that is no space, refuses the boot (T-448, T-460).** `V1 ` was read as another verifier than `V1`, so a change of control that added
  it could be approved though nobody signs for it any more. The same holds now when the list has one address twice: every row is looked at. **Migration:** correct the name in the list.
- **The response threshold of a key page counts for a Grant whoever signs it (T-449)**, as at Accumulate; it counted only when somebody signed as a delegate. A delegate, and a book of the subject, is the
  same one however the chain capitalises it. This signer reads no key page to judge a Grant, so no vote changes by it.
- **Two Grants that fit a kernel payment equally are told apart by the one that the payment names itself** (`grantRef`, in its claims). Until now such a payment was held as
  `kernel_grant_ambiguous` even when it said which Grant it was for, so an account with a second Grant over the same payee could not pay. The name only picks among Grants that hold
  the payment anyway, and is compared as before: a false version or hash is still refused. **This changes when a signature is given.** Migration: none; upgrade it with the Console, which picks by the same file.
- `relay.evm[]` takes a `second_rpc_url`: a node of another provider, asked when the first cannot be reached, is over its limit, or is one of another chain. All that belongs
  to one request is asked of one node. A chain without it is read as before.
- The `env:` addresses of `relay.evm` are also resolved, and the block checked, when the relay is off but decision services (`admin.relay_clients`) or the release list read
  the chains. Until now such an address was sent out as the text `env:NAME`, and every read failed. **Migration:** a config whose `relay.evm` names an unset variable
  or a chain twice now refuses the boot in that case too.

- **A seat rejects what a stranger parks on an account (T-437).** Such a transaction is no payment, so a seat with `binding` could not sign even a reject for it. When the Console has denied exactly that transaction, the seat now casts its
  reject vote, with `submit_reject_vote: true`. Nothing else is ever signed for it. A Console from before this answers as before, and the seat withholds.
- **A Grant can be signed by officers who are delegates of the grantor's page (T-429).** This signer reads such an entry. One from before this refuses the whole Grant account (`account_entry_undecodable`), so update every signer before the first one is written.
- **Breaking: a change of the verifiers of a kernel account needs a release list (T-408).** New key `kernel.release_list_file` (or `kernel.release_list` inline). Without it such a change gets no approval, by name
  (`kernel_release_list_missing`), from the machine vote and from officer intake. Rejects and payments are as before.
  So does one on a chain for which the list names no verifier, and a change of attestors on Midnight: name every chain of your kernel accounts.
  With it, a change that leaves the account without a whole pair of verifiers (payments and changes of control, over one anchor) for the next rules of Accumulate, though the list names one, is never approved
  (`kernel_update_coming`): from the update on the account could not pay, or could never be changed again. The verifier of the validators (`V1`) counts only when the list names it in `somebodySigns`. When that cannot be known the approval is refused too (`kernel_update_coming_unknown`), and when a configured node does not answer the request waits (`kernel_verifiers_unreadable`).
  It waits too when the change is written for another epoch than the one the account is in (`kernel_epoch_differs`): two changes that are each right alone could lock the account one after the other.
  The decision request has a new optional member `kernelNow`: which verifiers the account has now, and its epoch.
  It also holds what a change adds to the list (T-426): a verifier, or a record of attestors on Midnight, that the list does not name with this code hash (`kernel_verifier_not_released`), and a helper that is not in its `helpers`
  (`kernel_helper_not_released`), get no approval. Before, only the engine was told (`unknownTargets`). Every row of the list needs its `codeHash`.
  Migration: write the published list, with `routing`, to a file beside the config, and give `relay.evm` a node for each chain of your kernel accounts. Do it before the next change of control, not only before the update.

- **Further approvers of a kernel payment (T-362).** The transaction header can name key books that must approve this one payment beside those of the account (field 7, `authorities`). Such a payment was refused by name
  (`kernel_intent_undecodable`, rule `header_field`); it is now read, and the display says of each "Also has to be approved by". 1 to 16 entries that begin with `acc://`, each at most 1,024 bytes; anything else is refused as rule `approvers`.
  A header of exactly 64 bytes is refused as rule `header_64_bytes`: the network runs no such transaction.
  Migration: an engine that approves kernel payments on its own must read `header.authorities` and decide what it means. The approval console asks a person unless a rule names such payments. Upgrade the console with this version: an older one refuses them.
- **What a kernel payment claims (VF-26).** A payment from a kernel account can say in its header under which Grant, for which subject, by which mandate and after which policy it is made. The display and the policy request say it in
  words. An approval is withheld when the claims cannot be read (`kernel_claims_not_understood`, machine votes and officer intake), and, at a seat with bound decisions, when they name another Grant or subject than the one that the
  signer finds for the account itself (`grant_unverified`, `claimed_grant_differs` or `claimed_subject_differs`). A payment without claims is judged as before. A reject is never withheld for it. The type of the subject has to be that of the Grant too. The mandate,
  the policy hash and the subject's key book and reference are shown and not compared, and the display says so. It also says that the Grant and the subject are compared only at a seat with bound decisions.
  A payment whose legs run in an order can carry claims too (`certen-order/1;on-failure=stop;certen-claims/1;{...}`): both are shown and both are judged. Any other text that begins with `certen-order` is refused as before.

### Added (VR T-217, a kernel payment at a seat that requires bound decisions)

- Such a seat refused every payment from a kernel account (`binding_absent`). It now makes the binding from the bytes of the entry, as the approval console does (one file and one set of vectors in both), and finds the Grant that names the account by itself. An approval is signed only for that payment under that Grant; when the Grant cannot be told: `grant_unverified`. A change of who controls the account names no Grant. A call that cannot be valued is refused without `allowRaw`.
- `GET /relay/authorities/:account` answers `{ authorities: [], absent: true }` when the node says that a CERTEN data account does not exist (before: an error). Upgrade the signer before or with the console.

### Added (VR T-203, how a kernel payment ended)

- `POST /relay/evm/:chainId/execution` also finds the run of a kernel: `{ kernel, kind, transactionHash, fromBlock | fromTime }` gives the one transaction in which that kernel emitted `Executed` (or `ControlApplied`) for the Accumulate transaction, with the event's `leaf`. The question and the answer for a CertenAccount are unchanged.
- `GET /relay/transaction/:id` and `GET /relay/transaction/:id/evidence/:sha256` (client scope `proof`, read-only): where a kernel payment stands, and the entry of the Midnight attestors. Both need `transaction:read` on the signer's gateway key and are limited to 256 KiB.

### Added (VR C11, whom a kernel payment pays, and a last look before a device signs)

- `targetKnown` is sent for a kernel intent too: true when every call target and every payee of every leg is pinned in `decoders.evm_abi` on its chain, false when one is not, absent when it could not be asked (a call its pin cannot read, or a Midnight leg). `unknownTargets` = `{ list, total }` names the first three. To make a payee known, pin its address; `abi: []` is enough.
- `POST /relay/officer-signature` asks the policy engine about a kernel payment again before an approve is submitted. Refusals: `policy_refuses` and `handoff_withdrawn` (409, and every approve prepared for it is dropped), `rule_waits` and other names the engine gives, `policy_not_decided`, `policy_unreachable`, `kernel_payment_not_judged` (503, try again). A reject and an ordinary transaction are not asked about.
- `targetKnown` is left out when a pinned contract takes a parameter with room for an address (`bytes32`, `uint256`, `string`, ...) and the pin does not say what it is. Names such as `amount`, `deadline`, `orderId` and `mintRecipient` say it; for others add `"role"` to that input of the ABI (docs/INTEGRATION.md). The ERC-20 calls need nothing.
- `POST /relay/evm/:chainId/call` adds `at: { block, time, code }` to an empty result: whether the same node has a contract there, and at which block.
- Two inputs of a pinned ABI function with one name no longer hide each other: `calldataDecoded[].args` has each under its name and position (`to#0`, `to#2`), every repeated amount is in `values`, and the display has a row for each. Names that are there once are sent as before. Migration: upgrade the Console with this version; an engine that reads `args.to` finds none for such a call and must not take that for "no payee".
- `GET /relay/transaction/:id/evidence` (client scope `proof`, read-only): the gateway's evidence list of a kernel payment, for the Console's view of who approved it. It needs the scope `transaction:read` on the signer's gateway key; a key without it gets the gateway's 403 and nothing else changes. No scope is added by itself.
- `POST /relay/evm/:chainId/call` adds `reverted: true` to its 502 when the contract refused the call (JSON-RPC error code 3, or an error with revert data). Any other failure is an outage.
- Migration: an engine that answers `pending` while people sign on their own devices must say so for a kernel payment: `evidence.deviceSignature = { accepted: true }`. Upgrade the Console with this version; an older one gets no device approval of a kernel payment. The intake-only process has no policy engine and asks nobody.

### Added (VR C11 WP2, the transaction in the question)

- `PolicyRequest.transaction` = `{ header, body }` for every `writeData` and `writeDataTo`: the transaction as Accumulate holds it under `txHash`, sent only when this signer has hashed the exact copy it sends. It is stored and relayed with the request (`GET /relay/pending/:hash`, `GET /relay/officer/pending/:ref`), is in no hash and no binding, and is not logged. When it cannot be sent, `transactionNotSent` = `{ reason, transactionBytes?, limitBytes? }` is there instead; a request with its transaction is at most 65,536 bytes of JSON.
- An approve is refused (machine votes and officer intake) for a kernel intent whose transaction could not be sent: `kernel_transaction_not_sent`. A reject is not.
- An approve is refused for a change of control with an operation kind other than 1, 2 or 3: `kernel_intent_undecodable`, rule `control_op`. The kernel reverts on such an operation.
- Every vote, approve or reject, is withheld on a transaction whose hash is also the hash of another one: `transaction_body_not_canonical` with `rule`. An entry hash is a Merkle root without marks for leaves and nodes, and does not cover the entry's type, so a node could show a kernel payment as a write of 64 or 32 bytes under the payment's own hash. Rules: `item_64_bytes` (any item of exactly 64 bytes), `item_32_bytes` (an `accumulate` entry whose only item is 32 bytes), `item_factom_entry` (an `accumulate` entry whose only item is the hash preimage of a factom entry), `body_64_bytes` (a body that encodes to 64 bytes; the network runs none). The request stays open and is read again. Migration: such a write cannot be voted on with this signer, however honest; write 63 or 65 bytes, or a `doubleHash` entry for a lone 32-byte hash. A kernel intent with a 64-byte item had the name `kernel_intent_undecodable` and the status `rejected` before.
- Migration: a decision service that ignores unknown members needs no change; allow bodies of 64 KiB. The Console compares whole requests, so each open data write becomes one new revision at the first poll after the upgrade, and votes given before it are asked for again. A Console that copies `src/types.ts` re-syncs.

### Added (VR C11, what a kernel payment does, shown before it is signed)

- `display`, and so `summaryHash`, of a request about a kernel intent also holds what the intent does: network, account, window, control epoch, and every call, Midnight payment or change of control, read from the bytes that the signed hash covers. A request without a kernel intent is unchanged.
- The officer intake refuses an approve on a stored request that does not show them: `kernel_display_incomplete` (409). A reject is not refused.
- Legs on a Midnight network (chain ids 6436000, 6436001, 6436002, 6436099) are read, shown and held to `value_ceiling`: NIGHT as the native value, any other token and every shielded amount as a token amount.
- An approve is refused for a shielded amount above 2^64 - 1, which no coin can hold: `kernel_intent_undecodable`, rule `payment_never_runs`.
- The display of a kernel intent also has the memo (as text, invisible characters by their code), the initiator, header metadata that is no order, and whether the entry is kept as the account's state; each only when the transaction has it. An attestor place without votes is named.
- Migration: an open question about a kernel payment that was stored before the upgrade is asked again with the full display. A request that waits for a person (`awaiting_human`) is not asked again: the next poll makes its display and `summaryHash` again from the same transaction and keeps the rest.
- Each such change is kept on the request (`displayChanges`: when, from which digest to which, why, and whose approvals were counted then) and logged (`stored_display_changed`).
- An approval given on the earlier display does not count for the new one. While it is on the chain, the approve of another officer is refused (409 `approval_asked_again`, `approveAgain` names the keys) until the first officer has approved again; 503 `signatures_unreadable` when the chain cannot say. An approve prepared on the earlier display is not submitted: 409 `display_changed`. A reject is not held back. This holds for the approvals of every authority of the payment, and is judged by what stands on the chain: a later vote that was sent and lost replaces nothing. 409 `earlier_approval_final` when a book has already voted on the earlier display: the network takes one vote of a book, so the payment has to be refused and sent again.
- A payment that is final ends by the people's approval only when the page that gave the book's vote is one of `officer_intake.human_pages`, or this signer sent a signature for it; a vote of any other page is not called a person's. When the votes cannot be read for more than an hour, each further look logs an error.
- The display is also made again when the policy page has voted already and an officer looks at the payment, also when the people's page is not in `wallet.human_scopes`.
- A request for people ends as `signed` or `rejected` only when the network records the vote of the page's own book (`getAuthoritySignatures` on the principal's record). It ended by the signer's own count of the signatures before, which can say "approved" when the network does not: a signer chooses the timestamp of a vote, and a page can change between two votes. This holds for human-only seats, for a keyed seat whose people sign, and for `earlier_approval_final`. `finalBy` too names only books whose vote is on the record.
- A held request whose payment is final by now ends `signed` or `rejected` when the network records the vote of the seat's people, also after a restart. It could end `final`, "vote not submitted", when the poll came before the landing was read. When that vote cannot be read the request stays open (`final_unconfirmed`) and is read again.
- The count is for showing who has signed so far. A later vote of a key or delegate book replaces its earlier one there. Where the record does not say which votes stand, nobody is named and `lastError` starts with `votes_not_known`, `vote_not_on_chain` or `book_vote_unreadable`; the officer intake answers 409 `earlier_approval_not_known`. A receipt has no `signedBy` and no `humanSignatures` when they are not known, and `policyEvidence.humanSignaturesNotKnown` says why.
- A `suggest` of the initiator, and a vote that cannot be read, are no approvals in `getTxSignatures` and are left out of its list.
- `POST /relay/officer-signature` answers `landed` only when this very signature is on the chain (by its timestamp); an earlier one of the same key and vote no longer answers for it.

### Changed (VR C11, body hash and kernel amounts)

- Every vote, approve or reject, is withheld unless the transaction body read from the node encodes to the hash being signed, and is exactly the transaction the encoder reads (no member the encoder drops or reads otherwise). Names: `transaction_hash_mismatch`, `transaction_body_not_canonical` (with `at`, the first path that differs), `transaction_hash_unverifiable` (no encoder reads the body), `transaction_body_missing`, `transaction_body_not_shown`. This holds for machine votes (the request stays open, see below), the direct and gateway vote backends (`cast: 'none'`), and officer intake at prepare and again before submit (409). For machine votes the resolver runs the check straight after the node answers, before any decoder (built-in or loaded from `resolver.decoder_modules`) or anything else reads the body. A read that fails it is not a verdict: nothing is signed, and nothing reaches the policy engine, the notifier, binding (no decision nonce) or the receipt store. The request keeps its status and any hold, `lastError` names the rule, and `unprovenReads` counts the failures. The next read waits 30 s, doubling per failure to 15 min, and `signer_unproven_reads_total` counts them. From the third failure in a row the log line is an error carrying `alarm: <rule>`. A later read that hashes clears the count and proceeds as normal. A record's status is read by Accumulate's own status list (accumulate v1.4.2 `pkg/errors/status.yml`, table in `src/accumulate/tx-status.ts`): `delivered` is final success; `rejected`, `expired` and every other 4xx/5xx execution error (for example `insufficientBalance`, `unauthorized`) are final; `ok`, `pending`, `remote`, `wrongPartition`, `notReady`, `noPeer`, `peerMisbehaved` and `streamAborted` are not final; a status not in the list is not final, is never judged or voted on, and is logged as an error with `alarm: transaction_status_unknown`. Every reader of a status uses this one classification (`txReadState`): the resolver, officer prepare and submit (a status not in the list answers 503 at submit and 409 at prepare, a final failure 409, nothing signed), enrolment settlement, the signature-chain listing, and `delivered` in the signature readers. Only a final state read from the node ends the request: `not_found` as before; a final status (executed, expired, failed or rejected) whose body hashes is judged once as before; and a final status whose body does not hash ends the request with status `final`, `lastError` naming the rule and `finalUnjudged` (`chainStatus`, `bodyHashed: false`), never signed and never judged (no engine, notification, binding or receipt). A body that cannot be shown to be its transaction (metadata or data items that are not hex of whole bytes, a deadline no encoder can write, an unknown body type) gets the hash check's name, not the name of the rule that reads that field, and stays open like any other read that does not hash. The vote backends check again before they sign. With no stored request, officer intake builds what the officer sees from the same single read it checks and signs, and the transaction view answers 409 by the same names. Ordinary data writes with an item that is not hex or an empty entry, and unknown body types, are now refused by these names.
- With `value_ceiling` set, a CERTEN kernel payment's amounts are read from its payloads per leg and chain: the native value of each leg summed, and per token contract the summed amounts of `transfer`, `transferFrom` and `approve`. Each is held to the ceiling like every other amount (`local_guard_block`; the receipt carries `kernelAmounts`). Call data that is none of the three, or not their exact encoding, is refused (`kernel_call_unpriced`, with leg, chain, call, target and reason in the receipt).
- Migration: none for a transaction a node returns as it is. A seat with `value_ceiling` that approves kernel payments sets the ceiling for their amounts and sends token moves as one of the three calls.

### Changed (VR C06-A8, the order of the legs)

- The request header carries `metadata` (the header's metadata, lowercase hex, when set) and `order` (`onFailure`, `text`, `guarantee: "serviced"`, `words`) when the metadata is exactly `certen-order/1;on-failure=stop` or `certen-order/1;on-failure=continue`. The display gains an `Order` pair with the words. The relay's transaction view carries the same two members. New optional request fields: not breaking.
- An approve vote is withheld (status `rejected`, machine votes and officer intake) when the metadata begins with `certen-order` in any case and is neither text, or when an order is given to kernel legs that cannot keep it (two legs on one chain, or a leg that does not end after the one before it): `kernel_order_not_understood`. It is also withheld when the metadata is not hex of whole bytes: `header_metadata_unreadable`. A reject vote is still cast.
- Migration: none. A transaction without metadata is signed, shown and hashed for the display exactly as before (test/fixtures/kernel/order-none-approved.json, written at d948e1d). Other metadata is shown and changes nothing else.

### Changed (VC-081)

- An approve vote is withheld for a CERTEN kernel intent (a data entry that starts with the `CERTEN-KERNEL-INDEX` magic) at or after the earliest `notAfter` of its legs (`leaf_expiry_passed`, status `expired`), and for one that cannot be decoded completely (`kernel_intent_undecodable`, status `rejected`). This holds for machine votes and for officer intake. The time is the signer host's clock. A reject vote is still cast.
- An approve vote is withheld when the node returns only a `remote` body, which shows a hash and not the transaction (`transaction_body_not_shown`).
- When a decision names several approver keys, the leg deadline is read again before each key signs.
- Migration: none for other transactions. A kernel intent was approved before whatever its window or contents; a policy that relied on that must send the intent again with an open window.

### Changed (DAX-F213)

- Every seat now judges EVERY transaction its book was asked to sign, including one another authority made final before this seat could vote. Discovery reads the book's `signature` chain FORWARD from a durable cursor (`cursors` in the state file): Accumulate appends every signature request to the authority's signature chain whatever the transaction's state (accumulate v1.4.x `internal/core/execute/v2/block/msg_signature_request.go:136-142`, `internal/database/signatures.go:87-99`), so no request is missed whatever the poll timing. A book read for the first time starts at its head (its history is not judged). Open requests of the page are driven again every cycle until they are judged.
- A transaction that is final when judged (rejected by another authority, executed, failed or expired) is asked of the decision service once, through the normal decision layer (binding and all), and is never voted on. The request ends with the new terminal status `final`; the receipt carries `decision`, `reason`, evidence and `binding` as usual, no `vote`, and `voteNotSubmitted: { reason: 'transaction_final', chainStatus, finalBy, observedAt }` (`finalBy`: the books whose reject/abstain votes are on the transaction). Before, the seat recorded `expired` (or, if it never saw the transaction pending, nothing at all). A held request and a decided request whose vote had not landed are closed the same way without asking again. A transaction the chain has no record of is still `expired`. A human-only seat's `awaiting_human` request ends `signed`/`rejected` only when the people's own signatures met the page's threshold on chain; otherwise it ends `final` with the engine's decision and reason and `voteNotSubmitted` (was `signed` when executed and `expired` otherwise, whoever ended it). When the chain or the page cannot be read it stays `awaiting_human` with `lastError` `final_unconfirmed: …` and is read again.

### Changed (DAX-F191b)

- A bound decision released after a vote that was not cast (DAX-F191) is now retried on a schedule held in the journal: the release entry (`recheck.result` `decision_released`) carries `attempt` and `retryAfter`; the first release is retried at the next poll, each further one waits 15 s, doubling to at most 600 s. A presentation of the same decision inside the wait consumes nothing, casts nothing and writes nothing to the journal; it is logged (`decision retry held`) and the item reads `binding: decision_retry_held`. A release by a pause at the cast waits only for the resume. Before, a cause that persisted cost a consume and a release entry on every poll until the decision window ended (720 entries for a 5400 s window at a 15 s poll); now 15 attempts, 30 entries. The wait and the attempt count are folded from the journal, so they hold across a restart. Unchanged: a vote that landed or may have landed stays consumed, a sent vote is released only on a chain read that shows it absent, a voided nonce is never released, and a fresh decision (another nonce) is never held.

### Added (DAX-F188)

- `POST /relay/governance/proposal/withdraw` `{proposalId, by, note}` (scope `governance` + `x-governance-key`): an officer-intake proposal that no signature was sent for becomes `withdrawn`, persisted with who, when and why, with an audit line `governance_proposal_withdrawn`; its open prepares are dropped and any later prepare answers 409 `proposal already withdrawn`. A proposal that is `submitting`, `submitted` or `landed` refuses the withdrawal by name (409). The answer shape is `ProposalWithdrawal` in `src/types.ts`. Before, an issued officer link stayed signable for the proposal's 24 hours with no way to take it back.

### Fixed (DAX-F100)

- A transaction whose chain status is final-failed (an authority rejected it, or it ran and failed) is now `gone` for voting: the resolver ends the request as `expired` with the hold kept as history (`pendingFinal.outcome` `gone:failed`), the signature-chain listing drops it, and the policy engine is never asked about it again. Before, a held (`pending`) request on such a transaction was re-asked on every poll for the life of the signer (the idle lab: 686 policy round trips per 5 minutes from 12 dead requests). No signature that could still count is withheld: a transaction in a final-failed state takes no further votes.

### Changed (breaking: policy pin, calldata, leaf expiry; DAX-4S round 6)

- **A bound seat decides nothing until its policy is pinned.** `binding.policy_hash` is now REQUIRED (the hash the seat loads; a binding block without it refuses to start). The seat is `pin_pending` until `POST /v1/admin/pin {seat, hash, by, reason}` pins exactly the loaded hash (a named `seat:` identity, a reason of at least ten characters); until then every decision, a deny included, is refused `policy_pin_missing` before anything of it is read, and after the configured hash changes the seat is `pin_stale` (`policy_hash_mismatch`, detail `pin_stale`) until the step is repeated. The pin is a `policy.pinned` entry of the verified journal and survives a restart. The earlier "record the hash and do not compare it" reading is gone. Migration: set `binding.policy_hash` on every bound scope and run the pin step once per seat after the deploy.
- **Calldata is read strictly (core decoder, `mapDecoded`).** Upper-case hex digits in `callData` are REFUSED (`presented_malformed`, detail `calldata_hex_invalid`), not normalised; a call that no typed kind describes (an unknown selector, `transferFrom`, a dirty address word, trailing bytes, native value on a token call, a wrapper) is NOT BOUND (`binding_absent`, nothing is signed) unless the seat sets `allow_raw: true`, which binds it as the `raw` kind (beneficiary = target, asset = native, amount = native value; the review needs the execution and an exception). The refusal details are the decoder's own names (`selector_unknown`, `address_pad_dirty`, `token_call_carries_value`, ...) instead of `calldata_unsupported`, `action_unsupported`, `value_with_call`.
- **`binding.leafExpiry` is sent** (an upper bound of the contract expiry: the smaller of the leg `deadline_timestamp` and the header deadline plus the seat horizon), new optional seat setting `settlement_horizon_seconds` (default and minimum 3600, a smaller value refuses to start). `PolicyBinding.kind` gains `raw`. A Console that copies `src/types.ts` must re-sync.
- **Refusals are receipts.** Every refused decision is a `binding.refused` journal entry with the request hash, seat, reason and, where readable, the decision nonce and the transaction hash. A refusal never consumes a nonce.
- The shared core is re-copied from transaction-controls `641055f3` (round 7; only the online subject resolver changed: a suspended or retired subject answers before its acceptance is read) on top of `cef78ccc` (28 files, 5 new: `leaf-expiry`, `decision-wire`, `raw-approval`, `policy-pin`, `refusal-receipt`). A subject whose acceptance was written after its registration is in force from the acceptance on (prospective activation).

### Changed (breaking: pause)

- **The emergency pause is persisted and names a seat and a reason.** `POST /v1/admin/pause` and `/v1/admin/resume` now take
  `{"by":"seat:<name>","reason":"<at least 10 characters>"}` (a call without them is refused with `seat_required` or
  `reason_required`; before, a body-less call paused everything). `scope` (`seat` or `subject`) and `id` narrow it; without them
  it acts on every configured seat. The pause is written to disk before the call returns, read again before every signature (a reject
  vote included) and survives a restart (`pause-state.json` and a hash-chained `decision-journal.jsonl` beside `store.path`; without
  `store.path` it stays in memory). `GET /v1/admin/pause` shows who paused and why. Migration: add the body to every pause and resume
  call, the operator console now asks for both.
- **Receipts are append-only.** A second receipt for one unit of work is a second record (`getReceipt` is still the latest,
  `getReceipts` lists all) with a store-wide `seq` and `recordedAt`; a state file with a gap in `seq` refuses to start.
- `Receipt` gains `seq`, `recordedAt` and `binding`; `Decision` gains `record` (a Console that copies `src/types.ts` must re-sync).

### Added

- **G-69: human-only seats.** `wallet.human_scopes[]` runs a seat for a page with NO machine key: polled
  (account and header authority), resolved, stored and decided like a keyed scope, but never signed by this
  process. A decision that needs a signature is recorded with the new status `awaiting_human` (receipt and
  evidence kept); a person signs it through officer intake, and the landed signature ends the request
  (`signed` / `rejected`, with `signedBy`). The page must be in `officer_intake.human_pages` and may not also
  be a keyed scope. New request status `awaiting_human` (non-terminal).

- **AWS KMS Ed25519 in the `cloud-kms` key source.** An AWS key with `KeySpec: ECC_NIST_EDWARDS25519` now
  signs as `ed25519` (pure EdDSA over the preimage: `ED25519_SHA_512`, `MessageType: RAW`), with the raw
  32-byte public key (key hash = sha256 of it) and a local verification of every signature. The algorithm
  is read from the key's own `KeySpec`; any spec other than `ECC_NIST_P256` / `ECC_NIST_EDWARDS25519` is
  refused. The P-256 path is unchanged. `CloudKmsSigner.signatureType` is the key's own type once it has been read; for an AWS key it
  throws until then (as the Windows certificate-store signer does), so a guessed type can never reach signature
  metadata. Azure and GCP hold P-256 only and report `ecdsaSha256` from the start.

- **G-64: why a seat is holding is kept.** When the policy engine answers `pending`, the request record
  now stores `pending: { reason, versions: { ruleSetVersion, providerConfigVersion, signerConfigVersion },
  since, lastEvaluatedAt, evaluations, history[] }` (history: up to 20 distinct reasons, oldest dropped),
  updated on each re-evaluation and moved to `pendingFinal` (with `endedAt`, `outcome`) when the request
  is decided or goes away. Only the reason text (sanitised, length-capped, credential-shaped substrings
  redacted) and the three version stamps are stored -- never the decision's evidence. Persisted by the
  FileStore. Exposed on `GET /v1/requests` rows and at the top level of `GET /v1/requests/:tx`.

- **Rotation-safe reader, read cache and chain relay routes (DAX-4S round 2).** The Grant head and the subject are read by the core's ONLINE
  readers (no key page; the account authority rule and the account's main chain from its creation), the subject only through the
  grantor's registry and its own `certen-acceptances`. `binding.registry_principals` is REMOVED (nothing to list) and `binding.grantor_book`
  is required with `grantor_adi`. All node reads go through a cache keyed by account and main-chain length with a hard TTL of at most 30
  seconds, bounded concurrency and back-off (`reader` block). Relay clients with scope `chain` get GET `/relay/data|authorities|history|keybook/:account`.
  `PolicyRequest.binding` carries the ten members of the request to bind (a seat that requires binding only). `legCount` is derived from
  the legs and always supplied (a two-leg intent is `multi_leg_unsupported`). The request mapping refuses what the strict decoder refuses
  (checksum-case addresses, a missing 0x, a dirty address word). Pausing what is paused answers 200 `status: already_paused`.
- **`PolicyRequest.execution` (DAX-4S round 5, DAX7C-F1).** The bound request carries no calldata and no native value, so a decision service could
  not decode what executes. The request now also carries `execution` {chainId, source, target, value, calldata}, a SIBLING of `binding`, for a
  one-leg intent that maps to the ten request members (omitted, never null, otherwise). The signer authenticates it first: the core's single-call
  commitment keccak(chainid, target, value, keccak(calldata)) over it must equal the intent's stated `executionCommitment`; a mismatch sends no
  `binding` and no `execution` and a decision for it is refused `presented_malformed` (`execution_commitment_mismatch`). This tightens round 1's
  "the commitment is taken as stated": an intent whose stated commitment is not the single-call commitment of its own bytes is now refused.
  The shared core copy moves to 4ff146c (adds calldata-keccak, calldata-registry, calldata, calldata-display; the other 19 files are unchanged).
  A Console that copies `src/types.ts` must re-sync (`PolicyExecution`, `PolicyRequest.execution`).
- **`binding` carries `legCount` and the intent's `grantRef` (DAX-4S round 4).** `PolicyRequest.binding` had the ten members of the request hash and
  no `legCount`, and was sent for a one-leg transaction only, so a Console that requires `legCount` (DE-76) held every real request. It now
  always carries `legCount`, is sent for a several-leg intent too (the decision service refuses it by name, `multi_leg_unsupported`) and
  forwards blob 0 `grantRef` {grantId, version, grantHash} when the intent names a Grant. No `leafExpiry` is sent (no carrier on the wire).
  A Console that copies `src/types.ts` must re-sync (`PolicyBinding.legCount`, `PolicyBinding.grantRef`).
- **Reader settled on the real node (DAX-4S round 3).** A data entry has no timestamp on Accumulate v3: the reader now takes the entries of a
  data account from its MAIN chain (the data-chain query collapses byte-identical entries onto the later transaction) and dates each by the
  time of the minor block in `value.received` (one query per distinct block, remembered). `lastBlockTime` is no longer read as an entry time.
  `GET /relay/keybook/:book` now answers `{ pages:[{ url, keyHashes, delegates, threshold }] }` (delegate seats included; the quorum roster of
  the Console) and `GET /relay/chainlen/:account` answers `{ length }`. The shared core copy is at d9082fa (`block-time.ts`, `main-chain-entry.ts`).
  Read-only precheck on Kermit: head v3 and subject resolved, 20 node queries cold, 4 steady state (`scripts/verify/reader-live-precheck.ts`).
- **Decision binding (DAX-4S).** `binding` (top level or per scope) makes the signer accept a decision only when its certen.decision/v1
  `record` names the exact transaction about to be signed (the request hash is recomputed from the transaction, with the validator
  operation id recomputed from its four blobs), an authorised approver identity, this seat, the pinned policy hash, the head of the
  Grant (read from Accumulate, never the producer's claim) with its subject, and a nonce not used before. The nonce is journalled
  before the signature is made, so a replay inside the old 300-second window, after a restart or after a crash is refused. A refusal is
  named in the receipt and signs nothing. `POST /v1/admin/decisions/void` voids the nonces of a re-issued decision. The shared core
  (`src/core`) is a byte-for-byte copy of transaction-controls `packages/core`: `node scripts/sync-core.mjs`, `test/core-drift.test.ts`.

- **Human-only seats are seats (G-69 with DAX-4S).** A `wallet.human_scopes[]` entry takes the same `seat` and `binding` members as a
  `scopes[]` entry and is listed with the keyed seats: a top-level `binding` binds it, a pause with no scope pauses it, and its seat id
  can be named. A decision for a human-only seat that requires binding is checked (and its nonce consumed) before it is recorded as
  `awaiting_human`, and the receipt of that record carries the same `binding` members as a signed one; a replay, a mutated request or an
  unbound reply is refused by name and records nothing. A paused seat records no `awaiting_human` either. A human-only page and
  `attachment_model: wrapper` together are refused at boot: a wrapper vote travels a delegation path, a human-only page has none.
  Record keys: a human-only seat's records are keyed `<txHash>@<page>` (`recordId`), a wrapper path's `<txHash>:<path>` (`workKey`); the
  store files a row under `workKey ?? recordId ?? txHash`. `GET /v1/requests/<hash>:<path>` and `<hash>` both work.

- **Phase 8 key sources (FICTIONAL Business Transaction Controls lab).** `signer.provider: pkcs11` signs
  with a key in a PKCS#11 token: Ed25519 via `CKM_EDDSA`, P-256 via `CKM_ECDSA` with the output converted
  to DER. The key must be non-extractable and sensitive. The PIN is either process-held or released per
  signature by a PIN custodian (`pin_source`). `signer.provider: cloud-kms` signs with a P-256 key in AWS
  KMS, Azure Key Vault or Google Cloud KMS. `KeySigner.sign` takes an optional transaction context
  (`txHash`, `principal`, `page`), which existing providers ignore. A key source that throws while signing
  now makes the vote backend return `signing failed: …`; before, the exception propagated. Either way no
  signature is produced. See docs/KEY-SOURCES.md. `npm run test:pkcs11` (SoftHSM2) and `npm run test:kms`
  (LocalStack) exercise the real backends.

- **Phase 6 seat contract (FICTIONAL Business Transaction Controls lab).** ABI pins (`decoders.evm_abi[]`,
  `decoders.labels`) with a strict built-in ABI decoder; new PolicyRequest fields `bodyType`,
  `configVersion`, `assets`, `selfCall`, `targetKnown`, `governance`, `acceptance`; `configVersion` on
  every Receipt and at `GET /v1/config/version`; per-decision-service relay `/relay/*`
  (`admin.relay_clients[]`); built-in `governance` decoder.
  **Breaking (decision contract):** for a CERTEN intent `calldataDecoded` is now an array with one entry
  per contract-call leg (`{ legIndex, chainId, target, abi, function, signature, args }`) instead of a
  string, and is present for undecodable calls too (with `function: ""`). Migration: read
  `calldataDecoded[i].function` / `.args` instead of parsing the string.

- **`subject` on the policy decision request — WHO the transaction is about.** An optional object,
  `{ adi, keyBook?, id?, assertedBy? }`, carried whenever the payload named someone; the reference
  decoder reads it from blob 0 of a Certen intent, and the subject's ADI is written onto the receipt.
  It is what lets an engine holding a per-user binding — a biometric re-auth, an MFA enrolment — route a
  decision to the right enrolled person: `account` is the organisation's data account and `operationId`
  is per operation, so nothing on the request previously named a human.

  **Not breaking.** The field is optional at every layer. An engine that ignores it behaves exactly as
  today, and an intent that names nobody produces a request with **no `subject` key** — absence and
  "unknown" are the same wire state, and the signer never invents one.

  Two things an engine must be told, both documented in
  [`docs/INTEGRATION.md`](docs/INTEGRATION.md#who-the-transaction-is-about): the subject is an
  **assertion by the intent producer, not a proof by the user it names**, so pin `account` — the one
  field a submitter cannot forge — to a customer you have a relationship with; and if your engine
  requires a subject and does not get one it must return an explicit `deny`, because throwing merely
  withholds and looks identical to an outage. `docs/PATTERNS.md` pattern E and
  `examples/policy-engine.mjs` (`POLICY_MODE=subject`) show both.

- **Outbound notifications, with the channels built in.** `notify.sms` (Twilio or compatible),
  `notify.email` (SendGrid), `notify.slack`, and `notify.webhook` — any combination, each a single HTTPS
  POST, no new dependencies. Six events: `pending.discovered`, `decision.approved`, `decision.denied`,
  `signature.failed`, `signer.paused`, `signer.resumed`. SMS and email default to the two a human must act
  on, since they are metered and interrupt someone; webhook and Slack get everything. Off unless
  configured. Delivery is best-effort by design and can never delay or change a signing decision — the one
  subsystem here that does not fail closed, for the reason given in `src/notify.ts`.
- **Policy adapters.** `policy.adapter_module` points the signer at an approvals API you already run,
  reshaping the request, the response, or both, instead of making you deploy a translating shim. The
  fail-closed rule is enforced around the adapter rather than delegated to it: only `approve`/`deny`/
  `pending` count as decisions, the response MAC is verified before the adapter's parser sees the body, and
  an adapter that throws withholds. A module that fails to load, or defines neither method, stops the boot.
  Worked example: `examples/policy-adapter.mjs`.
- **Per-scope `policy` and `behavior`.** A scope in `wallet.scopes[]` may override either block, stating
  only what differs from the top-level defaults; what it does not state, it inherits field by field. Each
  overriding scope gets its own policy client, credential, and value-ceiling guard, so one agent's engine
  being unreachable stalls that page alone and a leaked per-agent secret does not authorize decisions for
  the rest. This is what makes a fleet with divergent rulebooks expressible in one process. Overrides are
  `.strict()`: an unknown key stops the boot rather than silently meaning "inherit". `policy.auth` is
  validated on the *merged* result, so a scope cannot downgrade itself to an unauthenticated channel.
  Duplicate pages in `scopes[]` and non-numeric `value_ceiling` values are now startup errors too.
- **`GET /v1/requests?status=`** — filter the audit view by request status, comma-separated. Filtering
  happens before the limit, so `?status=awaiting_policy` is a usable work queue on a busy signer. An
  unknown status is a 400 rather than a silently ignored filter.
- **`config.minimal.yaml`** — the five fields that have no default, which is the whole required config.
- **`docs/PRIMER.md`** — Accumulate and Certen for readers with no blockchain background.
- **`docs/PATTERNS.md`** — the four deployment shapes (single-org gate, M-of-N panel seat, many identities
  in one process, delegated authority), each with a config skeleton. The rest of the docs assume the first.
- **`docs/README.md`** — documentation index, in reading order.
- **Console: "Waiting on a decision" panel** — the work queue, with how long each item has been waiting.
- **Per-scope discovery health.** `/healthz` gains a `scopes[]` breakdown (page, healthy, lastSuccess) and
  names stalled pages in `reasons` as `poller_stalled:<page>`. Present only when more than one page is
  watched — on a single-scope signer the aggregate already is the answer. On a fleet the aggregate boolean
  was not actionable: twelve agents reported as one value, so an operator learned that discovery stopped but
  not which agent stopped.
- **Console: fleet awareness.** A **Page** column on both decision tables, a page filter scoping every
  table, and a per-page discovery table in the status panel (stalled first). All three appear only when the
  signer watches more than one page, so a single-scope console is unchanged.

### Changed

- **SP-10: a submit with no answer is decided from the chain.** Officer intake (transaction refs as well
  as proposals), the machine vote and governance read the transaction's signature set for their own
  signature after a submit error and act on it (landed / absent / unknown); a timeout is never recorded as a
  refusal. New `wallet.submit_timeout_ms` (default 15000, unchanged) and `wallet.submit_outcome_timeout_ms`
  (default 30000). `SubmitResult.uncertain` marks a submit that got no answer. Officer intake answers
  `502 submit_outcome_unknown` (`onChain: "unknown"`) when it cannot tell.

- **cloud-kms review #10.** An AWS key's metadata is re-read before every signature and a changed type or
  public key (a re-pointed alias) is refused; the declared type never follows the alias. One extra
  `GetPublicKey` per signature. The previous "type changed" check could never fire and is gone.

- **G-65 review #5.** A reject/response threshold already above the entries (a v1 executor never lowers
  them) no longer blocks every key-page change: only a change that creates or worsens one is refused, so a
  rotation or a repair on such a page passes. The accept-threshold rule is unchanged.

- **G-69 review fixes.** A human-only seat's request is keyed by transaction AND page, so it never
  pre-empts a keyed seat acting on the same transaction (`GET /v1/requests/:tx` lists all as `seats`), and
  human-only pollers no longer take the gateway pending list. `awaiting_human` ends only when the page's
  accept (or reject) threshold is met by distinct seats on chain, read on every poll as well as when a
  signature lands; partial signers are kept (`humanSignatures`). A vote opposite to the one owed is flagged
  (`humanOverride`). `ChainSignature` gains `vote`.

- **G-39 (signer half): officer-intake prepares and proposals survive a restart.** They are kept in the
  store (MemoryStore / FileStore: new `saveIntakeRecord` / `deleteIntakeRecord` / `listIntakeRecords`) and
  restored by `OfficerIntake.restore()` at startup, with expiry and single use intact (a prepare is deleted
  from the store before its signature is checked; a failed write refuses). A submit that errors is checked
  against the chain before a proposal is given back; a proposal transaction on chain stays `submitted` /
  `landed`, and one whose fate cannot be read stays `submitting` until a later read settles it.

- **G-47: the gateway vote backend signs only a preimage it built itself.** It rebuilds the Accumulate
  signing preimage (buildPreimage, as the direct backend) from the resolved transaction hash, its own key,
  key type, page and vote, plus the gateway's signer version and timestamp, and signs that. A gateway
  `data_for_signature` that differs, an absent/empty/different `transaction_hash` (absent used to default
  to ours and skip the check), a different or missing `signer_url`, or an unusable version/timestamp is
  refused before anything is signed.

- **G-65: a key-page change that would brick the page is refused everywhere the signer touches one.**
  This changes the conditions under which a signature is withheld: the machine vote no longer approves a
  pending `updateKeyPage` whose operations, applied to the page as it reads on chain, would leave no
  entries or a threshold above the entries, or whose page cannot be read (the request stays
  `awaiting_policy`). Officer intake refuses an approve on such a change at prepare and at submit, and
  `POST /relay/governance`, `POST /relay/governance/proposal` and `POST /v1/admin/key-page` refuse it
  before anything is signed. Migration: a deployment wiring `createRelayClientsHandler` or `Orchestrator`
  itself must pass `readPage`; without it governance is refused as `page_unreadable` (fail closed).
  `PageState` gains optional `rejectThreshold` / `responseThreshold`. See docs/OPERATIONS.md.

- **Container images published to `ghcr.io/certenio/certen-policy-signer`**, multi-arch, with provenance and
  an SBOM, via a `release` workflow triggered by a version tag. Docker is the primary artifact: this process
  holds a signing key, and the image is what carries the posture that needs — pinned runtime, non-root user,
  declared state volume, healthcheck, seed as a mounted file. Compose and the Helm chart now default to the
  published image and accept a **digest** (`SIGNER_IMAGE=…@sha256:…`, `image.digest`), which a tag cannot
  guarantee. The release workflow refuses to publish if the git tag and `package.json` version disagree,
  and smoke-runs both the built image and the packed npm tarball before publishing either.
- **Published to npm as `certen-policy-signer`.** The package was `private` and installable only by cloning.
  `certen-external-policy-signer` remains as a `bin` alias, so existing deployments are unaffected. npm is
  for evaluation and embedding; it provides none of the custody posture above.
- **The accumulate.js patch moved from `postinstall` to `prepare`.** npm runs `postinstall` for installed
  dependencies, so consumers of the published package saw it fire in their tree, find nothing to patch, and
  print a warning that read like a broken install. `prepare` runs on a local install and before publish, but
  not on a registry install — correct, because the published bundle already contains the patched code.
  No behavioral change in a clone or in Docker.

## 0.1.0

First pilot release.
