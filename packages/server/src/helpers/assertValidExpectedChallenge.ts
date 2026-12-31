import { SimpleWebAuthnError } from '../errors/index.ts';

/**
 * Check the expected challenge to make sure it's valid to compare against what's reported in a
 * WebAuthn response.
 *
 * Invalid expected challenges will raise a `SimpleWebAuthnError` with `code: 'BAD_ARGUMENT'`
 */
export function assertValidExpectedChallenge(
  challenge: string | ((challenge: string) => boolean | Promise<boolean>),
): void {
  // A custom verifier will decide for itself, just assert that it's at least callable
  if (typeof challenge === 'function') {
    return;
  }

  // Reject a missing or empty expected challenge (e.g. `undefined` or `null` from a bad session
  // start, or DB read gone wrong) so we don't match a missing challenge in a response that omits it
  if (typeof challenge !== 'string' || challenge.length === 0) {
    throw new SimpleWebAuthnError({
      message: 'expectedChallenge must be a non-empty string or a function',
      code: 'BAD_ARGUMENT',
    });
  }
}
