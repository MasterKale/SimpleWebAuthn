import type { AttestationFormatVerifierOpts } from '../verifyRegistrationResponse.ts';

import { COSEKEYS, isCOSEAlg } from '../../helpers/cose.ts';
import { convertCertBufferToPEM } from '../../helpers/convertCertBufferToPEM.ts';
import { validateCertificatePath } from '../../helpers/validateCertificatePath.ts';
import { getCertificateInfo } from '../../helpers/getCertificateInfo.ts';
import { verifySignature } from '../../helpers/verifySignature.ts';
import { isoUint8Array } from '../../helpers/iso/index.ts';
import { validateExtFIDOGenCEAAGUID } from '../../helpers/validateExtFIDOGenCEAAGUID.ts';
import { MetadataService } from '../../services/metadataService.ts';
import { verifyAttestationWithMetadata } from '../../metadata/verifyAttestationWithMetadata.ts';
import { SimpleWebAuthnError } from '../../errors/index.ts';
import { decodeCredentialPublicKey } from '../../helpers/decodeCredentialPublicKey.ts';

/**
 * Verify an attestation response with fmt 'packed'
 */
export async function verifyAttestationPacked(
  options: AttestationFormatVerifierOpts,
): Promise<boolean> {
  const {
    attStmt,
    clientDataHash,
    authData,
    credentialPublicKey,
    aaguid,
    rootCertificates,
  } = options;

  const sig = attStmt.get('sig');
  const x5c = attStmt.get('x5c');
  const alg = attStmt.get('alg');

  if (!sig) {
    throw new Error(
      'No attestation signature provided in attestation statement (Packed)',
    );
  }

  if (!alg) {
    throw new Error('Attestation statement did not contain alg (Packed)');
  }

  if (!isCOSEAlg(alg)) {
    throw new Error(
      `Attestation statement contained invalid alg ${alg} (Packed)`,
    );
  }

  const signatureBase = isoUint8Array.concat([authData, clientDataHash]);

  let verified = false;

  if (x5c) {
    const {
      subject,
      basicConstraintsCA,
      version,
      notBefore,
      notAfter,
      parsedCertificate,
    } = getCertificateInfo(x5c[0]);

    const { OU, CN, O, C } = subject;

    if (OU !== 'Authenticator Attestation') {
      throw new Error(
        'Certificate OU was not "Authenticator Attestation" (Packed|Full)',
      );
    }

    if (!CN) {
      throw new Error('Certificate CN was empty (Packed|Full)');
    }

    if (!O) {
      throw new Error('Certificate O was empty (Packed|Full)');
    }

    if (!C || C.length !== 2) {
      throw new Error(
        'Certificate C was not two-character ISO 3166 code (Packed|Full)',
      );
    }

    if (basicConstraintsCA) {
      throw new Error(
        'Certificate basic constraints CA was not `false` (Packed|Full)',
      );
    }

    if (version !== 2) {
      throw new Error(
        'Certificate version was not `3` (ASN.1 value of 2) (Packed|Full)',
      );
    }

    let now = new Date();
    if (notBefore > now) {
      throw new Error(
        `Certificate not good before "${notBefore.toString()}" (Packed|Full)`,
      );
    }

    now = new Date();
    if (notAfter < now) {
      throw new Error(
        `Certificate not good after "${notAfter.toString()}" (Packed|Full)`,
      );
    }

    // Validate attestation statement AAGUID against leaf cert AAGUID
    try {
      await validateExtFIDOGenCEAAGUID(
        parsedCertificate.tbsCertificate.extensions,
        aaguid,
      );
    } catch (err) {
      const _err = err as Error;
      throw new Error(`${_err.message} (Packed|Full)`);
    }

    // If available, validate attestation alg and x5c with info in the metadata statement
    const statement = await MetadataService.getStatement(aaguid);
    if (statement) {
      // The presence of x5c means this is a full attestation. Check to see if attestationTypes
      // includes packed attestations.
      if (statement.attestationTypes.indexOf('basic_full') < 0) {
        throw new Error(
          'Metadata does not indicate support for full attestations (Packed|Full)',
        );
      }

      try {
        await verifyAttestationWithMetadata({
          statement,
          credentialPublicKey,
          x5c,
          attestationStatementAlg: alg,
        });
      } catch (err) {
        const _err = err as Error;
        throw new Error(`${_err.message} (Packed|Full)`);
      }
    } else {
      try {
        // Try validating the certificate path using the root certificates set via SettingsService
        await validateCertificatePath(
          x5c.map(convertCertBufferToPEM),
          rootCertificates,
        );
      } catch (err) {
        const _err = err as Error;
        throw new Error(`${_err.message} (Packed|Full)`, { cause: _err });
      }
    }

    verified = await verifySignature({
      signature: sig,
      data: signatureBase,
      x509Certificate: x5c[0],
      hashAlgorithm: alg,
    });
  } else {
    /**
     * Validate that alg matches the algorithm of the credentialPublicKey in authenticatorData
     *
     * See https://www.w3.org/TR/webauthn-3/#sctn-packed-attestation > "Verification procedure"
     * > "If x5c is not present, self attestation is in use."
     */
    const decodedPubKey = decodeCredentialPublicKey(credentialPublicKey);
    const pubKeyAlg = decodedPubKey.get(COSEKEYS.alg);

    if (alg !== pubKeyAlg) {
      throw new SimpleWebAuthnError({
        message:
          `Attestation statement algorithm ${alg} was not the same as credential public key algorithm ${pubKeyAlg} (Packed|Self)`,
        code: 'INVALID_ATTESTATION_STATEMENT',
      });
    }

    verified = await verifySignature({
      signature: sig,
      data: signatureBase,
      credentialPublicKey,
      hashAlgorithm: alg,
    });
  }

  return verified;
}
