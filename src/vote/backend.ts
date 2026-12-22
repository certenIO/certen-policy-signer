/**
 * How a decided vote actually reaches the chain.
 *
 * Two backends, same orchestrator above them:
 *
 *   DIRECT   — we build the Accumulate signature preimage ourselves and submit the envelope to a v3 node.
 *              Self-contained; nothing else needs to exist. This is the proven pilot path.
 *
 *   GATEWAY  — we ask the Certen api-gateway for the signing data, sign it, and hand the signature back
 *              (`POST /v1/sign` -> `POST /v1/sign/:id/signature`). The org's key still never leaves us:
 *              the gateway hands us bytes to sign, and we decide whether to sign them.
 *
 * The vote is fixed when the signing data is requested — Accumulate folds the vote into the signature
 * metadata hash — so an approve and a reject are different preimages, not the same one with a flag.
 */
import { AccumulateClient } from '../accumulate/client.js';
import { awaitOwnSignature } from '../accumulate/submit-outcome.js';
import { Keyring } from '../signer/keyring.js';
import { AccumulateSignatureType } from '../signer/signer.js';
import { createHash } from 'node:crypto';
import { Logger } from '../logger.js';
import { Vote } from '../types.js';
import { bodyHashRefusal } from '../binding/body-hash.js';
import {
  buildPreimage, buildSignatureObject, buildDelegatedSignatureObject, buildSubmitEnvelope,
  bytesToHex, computeTimestamp, hexToBytes,
} from '../accumulate/signing.js';

/** The subset of a resolved tx a backend needs to cast a vote on it. */
export interface VotableTx {
  txHash: string;
  signerUrl: string;
  signerVersion: number;
  rawTransaction: unknown;
  lastUsedOn: number;
  account: string;
}

/**
 * What actually satisfied a vote. Runbook F Phase F4.
 *
 * Three facts and no verdict. The question this exists to answer is whether a PERSON approved
 * something or whether the organisation approved it in their name, and every honest answer rests on
 * all three -- any one alone is a guess. The algorithm is the tempting one and it is a heuristic: an
 * organisation may hold an ECDSA key, which F2 made configurable, so "ecdsaSha256 means somebody's
 * certificate" will be wrong in a deployment nobody has built yet.
 *
 * A classification computed here would be this process's opinion, frozen at the moment of signing and
 * impossible to check against the chain afterwards. The facts can be checked; the opinion could not.
 */
export interface VoteAttribution {
  /** The key page the signature was made on. For a delegated vote, the INNER one -- whose key it was. */
  page: string;
  signatureType: AccumulateSignatureType;
  /** sha256 of the public key: what a key page entry IS, and therefore comparable to one. */
  publicKeyHash: string;
  /** The seats this satisfied, outermost last. Empty for an ordinary vote on our own page. */
  delegators: string[];
  /**
   * Whose behalf this key is held on, when the deployment declared that it is somebody's.
   *
   * Present means THE ORGANISATION SIGNED IN A PERSON'S NAME: the key is ours, on a page inside their
   * identity, and nothing about their consent or presence is established by it. Absent is the ordinary
   * case -- the organisation signing as itself -- and stays silent, because an alarm that fires on
   * every transaction is worth nothing within a week.
   *
   * Declared rather than inferred: nothing on a key page distinguishes a person's certificate from a
   * software key, so this is the deployment's statement about its own key. See config.ts `acts_for`.
   */
  onBehalfOf?: string;
}

export interface VoteResult {
  ok: boolean;
  error?: string;
  /**
   * DAX-F191, on a failure only: `none` means NO signature left this process for this vote (no key for the ref, the key source refused,
   * a pause at the cast, a gateway answer refused before signing), so it cannot have landed. Absent on a failure means a signature was
   * (or may have been) sent: whether it landed is the chain's to say, and the caller must read it before treating it as not cast.
   */
  cast?: 'none';
  signatureHash?: string;
  timestamp?: number;
  /**
   * Present only when the vote was ACCEPTED. A record naming the key that "signed" a transaction
   * carrying no signature is worse than one that says nothing.
   */
  signedBy?: VoteAttribution;
}

/**
 * Which key casts the vote. Runbook F, T29.
 *
 * Without `keyRef` the scope's own key signs — the organisation, as itself, which is every deployment
 * shipped before this. With it, the NAMED key on that page signs, so what lands on chain is the
 * approver's own signature rather than the organisation's made in their name.
 *
 * The ref is opaque and arrives from the decision (`evidence.approverKeyRef`): the policy engine says
 * who approved, and this process holds the mapping from that ref to a key. Neither half can name a key
 * the other does not have — an unknown ref is refused, loudly, because the alternative is recording
 * one person's approval under somebody else's key.
 */
export interface CastOptions {
  keyRef?: string;
  /**
   * Evidence the signature commits to (wrapper runbook, change 4): `data` and `memo` go INTO the key
   * signature's metadata, so they are signed with the vote. Read from the decision's evidence by
   * `signatureEvidence`; absent means the signature is built exactly as before.
   */
  memo?: string;
  data?: Uint8Array;
  /**
   * The delegation path for THIS vote, hop order. Wrapper runbook, change 2: a wrapper's path differs
   * per transaction, so it cannot be fixed at boot. When given (even empty) it wins over the backend's
   * boot-time `delegators`; absent, the boot-time value applies exactly as before.
   */
  delegators?: string[];
}

export interface VoteBackend {
  /** Sign and cast `vote` on `tx`. Must be safe to call again if it fails. */
  cast(tx: VotableTx, vote: Vote, opts?: CastOptions): Promise<VoteResult>;
}

export interface DirectVoteOptions {
  maxBadVersionRetries?: number;
  /** After a submit that got no answer, how long to read the chain for our own signature (default 30 s). */
  submitOutcomeTimeoutMs?: number;
  /** Poll interval for that read (default 2 s). */
  submitOutcomePollMs?: number;
  delegators?: string[];
  now?: () => number;
}

/**
 * DIRECT: build the preimage, sign, submit the envelope to Accumulate.
 * Retries when the key page's version moves under us — that is a benign race, not a failure.
 */
export class DirectVoteBackend implements VoteBackend {
  private readonly now: () => number;
  constructor(
    private readonly accumulate: AccumulateClient,
    private readonly keyring: Keyring,
    private readonly logger: Logger,
    private readonly opts: DirectVoteOptions = {},
  ) {
    this.now = opts.now ?? Date.now;
  }

  async cast(tx: VotableTx, vote: Vote, castOpts: CastOptions = {}): Promise<VoteResult> {
    // VR C11 T-10: the body must be the transaction this signature names. Nothing is signed otherwise, whoever called.
    const unproven = bodyHashRefusal(tx.txHash, tx.rawTransaction);
    if (unproven) {
      this.logger.error({ tx: tx.txHash, err: unproven.lastError }, unproven.reason);
      return { ok: false, error: unproven.lastError, cast: 'none' };
    }
    const maxRetries = this.opts.maxBadVersionRetries ?? 3;
    let signerVersion = tx.signerVersion;
    let lastUsedOn = tx.lastUsedOn;
    // Pick the key that sits on THIS tx's page. Throws (fail-closed) if we hold no key for it.
    //
    // With a keyRef this resolves the NAMED key and, if there is no such key, throws rather than
    // falling back to the scope's own — see Keyring.forPage. That refusal is the point of T29: a
    // deployment that cannot sign as the named approver must not quietly sign as the organisation,
    // because the record would then say a person approved when their key never touched it.
    const scope = this.keyring.scopeFor(tx.signerUrl);
    const signer = this.keyring.forPage(tx.signerUrl, castOpts.keyRef);
    if (castOpts.keyRef) {
      this.logger.info({ tx: tx.txHash, page: tx.signerUrl, keyRef: castOpts.keyRef },
        'signing as the named approver rather than as the organisation');
    }

    for (let attempt = 0; attempt <= maxRetries; attempt++) {
      const publicKey = await signer.publicKey();
      const timestamp = computeTimestamp(lastUsedOn, this.now() * 1000);
      const delegators = castOpts.delegators ?? this.opts.delegators;
      // The key declares its own algorithm; the metadata must say the same thing, because the type is
      // inside the hash that gets signed. Never assume Ed25519 here — a PKI key on the page is normal.
      const pre = buildPreimage(hexToBytes(tx.txHash), {
        publicKey, signatureType: signer.signatureType, signerUrl: tx.signerUrl, signerVersion, timestamp, vote, delegators,
        ...(castOpts.memo ? { memo: castOpts.memo } : {}),
        ...(castOpts.data ? { data: castOpts.data } : {}),
      });
      // The key source is told which transaction this is (a per-signature credential names it to whoever
      // releases it). A key source that cannot sign — a custodian refusal, a device error — produces NO
      // signature: the vote is withheld and recorded as a signing failure, never retried around.
      let sigBytes: Uint8Array;
      try {
        sigBytes = await signer.sign(pre.dataForSignature, { txHash: tx.txHash, principal: tx.account, page: tx.signerUrl });
      } catch (e) {
        const msg = (e as Error).message;
        this.logger.error({ tx: tx.txHash, page: tx.signerUrl, err: msg }, 'signing failed; vote withheld');
        return { ok: false, error: `signing failed: ${msg}`, ...(attempt === 0 ? { cast: 'none' as const } : {}) };
      }
      const sigObj = delegators?.length
        ? buildDelegatedSignatureObject(pre, sigBytes, tx.txHash)
        : buildSignatureObject(pre, sigBytes, tx.txHash);

      let res = await this.accumulate.submit(buildSubmitEnvelope(tx.rawTransaction, sigObj));
      if (!res.ok && res.uncertain) {
        // No answer is not a refusal: read the chain for THIS signature before deciding anything.
        const outcome = await awaitOwnSignature({
          getTxSignatures: this.accumulate.getTxSignatures?.bind(this.accumulate),
          txHash: tx.txHash, principal: tx.account, keyHash: createHash('sha256').update(publicKey).digest('hex'),
          delegators: delegators ?? [], vote, timeoutMs: this.opts.submitOutcomeTimeoutMs ?? 30_000,
          ...(this.opts.submitOutcomePollMs ? { pollMs: this.opts.submitOutcomePollMs } : {}), now: this.now,
        });
        if (outcome === 'landed') {
          this.logger.warn({ tx: tx.txHash, err: res.error }, 'submit got no answer, but our signature is on chain: the vote was cast');
          res = { ok: true };
        } else {
          // Not cast as far as the chain can tell (or it cannot tell): a failure to retry, never a refusal.
          this.logger.warn({ tx: tx.txHash, err: res.error, onChain: outcome }, outcome === 'unknown'
            ? 'submit got no answer and the chain cannot be read: vote outcome UNKNOWN; will retry'
            : 'submit got no answer and our signature is not on chain; will retry');
          return { ok: false, error: `submit outcome ${outcome === 'unknown' ? 'unknown' : 'not on chain'} (${res.error ?? 'no answer'})` };
        }
      }
      if (res.ok || res.code === 'alreadySigned') {
        this.logger.info({ tx: tx.txHash, vote, signerVersion, timestamp, via: 'direct' }, 'vote submitted');
        return {
          ok: true,
          signatureHash: bytesToHex(pre.sigMdHash),
          timestamp,
          // The page we signed ON, which for a delegated vote is the inner one -- whose key it was --
          // with the seats it satisfied kept beside it rather than replacing it. Flattening to the
          // outer page would record every seated approval as the role having approved itself.
          signedBy: {
            page: tx.signerUrl,
            signatureType: signer.signatureType,
            publicKeyHash: createHash('sha256').update(publicKey).digest('hex'),
            delegators: [...(delegators ?? [])],
            ...(scope.actsFor ? { onBehalfOf: scope.actsFor } : {}),
          },
        };
      }
      if (res.code === 'badSignerVersion' && attempt < maxRetries) {
        const info = await this.accumulate.getSignerInfo(tx.signerUrl);
        this.logger.warn({ tx: tx.txHash, old: signerVersion, next: info.version }, 'badSignerVersion; re-resolving');
        signerVersion = info.version;
        lastUsedOn = info.lastUsedOn;
        continue;
      }
      this.logger.error({ tx: tx.txHash, code: res.code, err: res.error }, 'submit failed');
      return { ok: false, error: res.error ?? res.code ?? 'submit_failed' };
    }
    return { ok: false, error: 'exhausted badSignerVersion retries' };
  }
}
