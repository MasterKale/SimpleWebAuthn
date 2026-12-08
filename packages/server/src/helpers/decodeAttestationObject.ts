import { isoCBOR } from './iso/index.ts';
import type { Uint8Array_ } from '../types/index.ts';
import { SimpleWebAuthnError } from '../errors/index.ts';

/**
 * Convert an AttestationObject buffer to a proper object
 *
 * @param base64AttestationObject Attestation Object buffer
 */
export function decodeAttestationObject(
  attestationObject: Uint8Array_,
): AttestationObject {
  const toReturn = _decodeAttestationObjectInternals.stubThis(
    isoCBOR.decodeFirst<AttestationObject>(attestationObject),
  );

  if (!(toReturn instanceof Map)) {
    throw new SimpleWebAuthnError({
      message: 'attestationObject was not a CBOR map',
      code: 'INVALID_ATTESTATION_OBJECT',
    });
  }
  return toReturn;
}

export type AttestationFormat =
  | 'fido-u2f'
  | 'packed'
  | 'android-safetynet'
  | 'android-key'
  | 'tpm'
  | 'apple'
  | 'none';

export type AttestationObject = {
  get(key: 'fmt'): AttestationFormat;
  get(key: 'attStmt'): AttestationStatement;
  get(key: 'authData'): Uint8Array_;
};

/**
 * `AttestationStatement` will be an instance of `Map`, but these keys help make finite the list of
 * possible values within it.
 */
export type AttestationStatement = {
  get(key: 'sig'): Uint8Array_ | undefined;
  get(key: 'x5c'): Uint8Array_[] | undefined;
  get(key: 'response'): Uint8Array_ | undefined;
  get(key: 'alg'): number | undefined;
  get(key: 'ver'): string | undefined;
  get(key: 'certInfo'): Uint8Array_ | undefined;
  get(key: 'pubArea'): Uint8Array_ | undefined;
  // `Map` properties
  readonly size: number;
};

/**
 * Make it possible to stub the return value during testing
 * @ignore Don't include this in docs output
 */
export const _decodeAttestationObjectInternals = {
  stubThis: (value: AttestationObject) => value,
};
