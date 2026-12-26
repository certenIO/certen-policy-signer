/**
 * The one way a data write may be approved without its transaction (VR C11, T-130).
 *
 *   SEAT_OLD_SIGNER_UNCHECKED_DATA_WRITES   `allow`: the signer of this seat is too old to send the transaction of a data write, and approvals of one are
 *                                           taken all the same. Every page then says that the content was not checked. Unset, empty or `refuse`: such an
 *                                           approval is refused (`transaction_not_sent`). Anything else refuses to start.
 *
 * It covers only a signer that says nothing. One that says why it did not send the transaction (`transactionNotSent`) is not old, and its reason stands.
 * Nor does it cover a request that says it is a kernel intent, nor a transaction that was sent and is not the one of the hash.
 */
export const OLD_SIGNER_SETTING = 'SEAT_OLD_SIGNER_UNCHECKED_DATA_WRITES';

export class OldSignerSettingError extends Error {
  override name = 'OldSignerSettingError';
}

export function uncheckedDataWritesFromEnv(env: Record<string, string | undefined>): boolean {
  const v = (env[OLD_SIGNER_SETTING] ?? '').trim();
  if (v === '' || v === 'refuse') return false;
  if (v === 'allow') return true;
  throw new OldSignerSettingError(`${OLD_SIGNER_SETTING} must be allow or refuse`);
}
