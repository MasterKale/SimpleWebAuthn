import { SimpleWebAuthnError } from '../errors/index.ts';
import { assertValidExpectedChallenge } from './assertValidExpectedChallenge.ts';

/**
 * Check that the challenge reported in a WebAuthn response is an expected one.
 *
 * Raises a `SimpleWebAuthnError` if no match is found.
 */
export async function matchExpectedChallenge(
  responseChallenge: string,
  expectedChallenge: string | ((challenge: string) => boolean | Promise<boolean>),
): Promise<void> {
  assertValidExpectedChallenge(expectedChallenge);

  if (typeof expectedChallenge === 'function') {
    if (!(await expectedChallenge(responseChallenge))) {
      throw new SimpleWebAuthnError({
        message:
          `Custom challenge verifier returned false for response challenge "${responseChallenge}"`,
        code: 'UNEXPECTED_CHALLENGE',
      });
    }
    return;
  }

  if (responseChallenge !== expectedChallenge) {
    throw new SimpleWebAuthnError({
      message:
        `Unexpected response challenge "${responseChallenge}", expected "${expectedChallenge}"`,
      code: 'UNEXPECTED_CHALLENGE',
    });
  }
}
