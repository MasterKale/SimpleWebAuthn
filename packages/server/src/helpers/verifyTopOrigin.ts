import { SimpleWebAuthnError } from '../errors/index.ts';

/**
 * Check that a WebAuthn response that was generated cross-origin (e.g. within an iframe) came
 * from an expected top-level origin.
 *
 * Raises a `SimpleWebAuthnError` if the `crossOrigin` and `topOrigin` values in `clientDataJSON`
 * are unexpected values.
 */
export function verifyTopOrigin(opts: {
  crossOrigin?: boolean;
  topOrigin?: string;
  expectedTopOrigin?: string | string[];
}) {
  const { crossOrigin, topOrigin, expectedTopOrigin } = opts;
  if (crossOrigin) {
    /**
     * TODO: Since Safari doesn't support `topOrigin` as of May 2026, only check this when
     * `topOrigin` is available for now.
     */
    if (topOrigin) {
      if (!expectedTopOrigin) {
        /**
         * If `expectedTopOrigin` is not set, this should be considered an unexpected cross-origin
         * request. Reject the response while helping the RP understand how they need to update this
         * method call if they want to support verification of such WebAuthn requests.
         */
        throw new SimpleWebAuthnError({
          message:
            `Detected cross-origin response from top origin of "${topOrigin}", but a value for \`expectedTopOrigin\` was not specified`,
          code: 'UNEXPECTED_ORIGIN',
        });
      }

      if (Array.isArray(expectedTopOrigin)) {
        if (!expectedTopOrigin.includes(topOrigin)) {
          const joinedExpectedTopOrigin = expectedTopOrigin.join(', ');
          throw new SimpleWebAuthnError({
            message:
              `Unexpected cross-origin response top origin of "${topOrigin}", expected one of: ${joinedExpectedTopOrigin}`,
            code: 'UNEXPECTED_ORIGIN',
          });
        }
      } else if (topOrigin !== expectedTopOrigin) {
        throw new SimpleWebAuthnError({
          message:
            `Unexpected cross-origin response top origin of "${topOrigin}", expected: ${expectedTopOrigin}`,
          code: 'UNEXPECTED_ORIGIN',
        });
      }
    }
  } else if (topOrigin) {
    /**
     * If `topOrigin` is set despite `crossOrigin` being false, this is an unexpected request.
     *
     * See https://w3c.github.io/webauthn/#dom-collectedclientdata-toporigin.
     */
    throw new SimpleWebAuthnError({
      message:
        `Unexpected top origin of "${topOrigin}" within a non-cross-origin response. This error should be reported to the browser vendor as a WebAuthn specification violation with a link to https://w3c.github.io/webauthn/#dom-collectedclientdata-toporigin`,
      code: 'UNEXPECTED_ORIGIN',
    });
  }
}
