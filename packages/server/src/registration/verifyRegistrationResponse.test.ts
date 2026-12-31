import { assert, assertEquals, assertFalse, assertObjectMatch, assertRejects } from '@std/assert';
import { assertSpyCall, assertSpyCalls, resolvesNext, returnsNext, stub } from '@std/testing/mock';
import { FakeTime } from '@std/testing/time';

import { verifyRegistrationResponse } from './verifyRegistrationResponse.ts';
import type { RegistrationResponseJSON } from '../types/index.ts';
import {
  _decodeAttestationObjectInternals,
  decodeAttestationObject,
} from '../helpers/decodeAttestationObject.ts';
import { _decodeClientDataJSONInternals } from '../helpers/decodeClientDataJSON.ts';
import {
  _parseAuthenticatorDataInternals,
  parseAuthenticatorData,
} from '../helpers/parseAuthenticatorData.ts';
import { _decodeCredentialPublicKeyInternals } from '../helpers/decodeCredentialPublicKey.ts';
import { _verifySignatureInternals } from '../helpers/verifySignature.ts';
import { toHash } from '../helpers/toHash.ts';
import { isoBase64URL, isoUint8Array } from '../helpers/iso/index.ts';
import { COSEALG, COSEKEYS } from '../helpers/cose.ts';
import {
  denoAtLeast,
  denoEarlierThan,
  denoSupportsPQC,
  FIDO_Conformance_Fake_Root,
} from '../helpers/tests/index.ts';
import { SettingsService } from '../services/settingsService.ts';
import { MetadataService } from '../services/metadataService.ts';
import { ConvenienceMetadataService } from '../services/convenienceMetadataService.ts';
import type { ProviderMetadata } from '../metadata/convenienceMDSTypes.ts';
import { SimpleWebAuthnError } from '../errors/index.ts';

/**
 * Trust the fake root for android-key since responses were captured from FIDO Conformance testing
 * and have cert paths that can't be validated with known root certs from Google
 */
SettingsService.setRootCertificates({
  identifier: 'android-key',
  certificates: [FIDO_Conformance_Fake_Root],
});

Deno.test('should verify FIDO U2F attestation', async () => {
  const verification = await verifyRegistrationResponse({
    response: attestationFIDOU2F,
    expectedChallenge: attestationFIDOU2FChallenge,
    expectedOrigin: 'https://dev.dontneeda.pw',
    expectedRPID: 'dev.dontneeda.pw',
    requireUserVerification: false,
  });

  assert(verification.verified);
  assertEquals(verification.registrationInfo?.fmt, 'fido-u2f');
  assertEquals(verification.registrationInfo?.credential.counter, 0);
  assertEquals(
    verification.registrationInfo?.credential.publicKey,
    isoBase64URL.toBuffer(
      'pQECAyYgASFYIMiRyw5pUoMhBjCrcQND6lJPaRHA0f-XWcKBb5ZwWk1eIlggFJu6aan4o7epl6qa9n9T-6KsIMvZE2PcTnLj8rN58is',
    ),
  );
  assertEquals(
    verification.registrationInfo?.aaguid,
    '00000000-0000-0000-0000-000000000000',
  );
  assertEquals(verification.registrationInfo?.credentialType, 'public-key');
  assertEquals(verification.registrationInfo?.userVerified, false);
  assertEquals(
    verification.registrationInfo?.attestationObject,
    isoBase64URL.toBuffer(attestationFIDOU2F.response.attestationObject),
  );
  assertEquals(
    verification.registrationInfo?.origin,
    'https://dev.dontneeda.pw',
  );
  assertEquals(verification.registrationInfo?.rpID, 'dev.dontneeda.pw');
  assertEquals(verification.registrationInfo?.credentialPublicKeyAlgorithm, -7);
});

Deno.test('should verify Packed (EC2) attestation', async () => {
  const verification = await verifyRegistrationResponse({
    response: attestationPackedSelf,
    expectedChallenge: attestationPackedSelfChallenge,
    expectedOrigin: 'https://dev.dontneeda.pw',
    expectedRPID: 'dev.dontneeda.pw',
  });

  assert(verification.verified);
  assertEquals(verification.registrationInfo?.fmt, 'packed');
  assertEquals(verification.registrationInfo?.credential.counter, 1589874425);
  assertEquals(
    verification.registrationInfo?.credential.publicKey,
    isoBase64URL.toBuffer(
      'pQECAyYgASFYIEoxVVqK-oIGmqoDEyO4KjmMx5R2HeMM4LQQXh8sE01PIlggtzuuoMN5fWnAIuuXdlfshOGu1k3ApBUtDJ8eKiuo_6c',
    ),
  );
  assertEquals(
    verification.registrationInfo?.credential.id,
    'AYThY1csINY4JrbHyGmqTl1nL_F1zjAF3hSAIngz8kAcjugmAMNVvxZRwqpEH-bNHHAIv291OX5ko9eDf_5mu3UB2BvsScr2K-ppM4owOpGsqwg5tZglqqmxIm1Q',
  );
  assertEquals(verification.registrationInfo?.credentialPublicKeyAlgorithm, -7);
});

Deno.test('should verify Packed (X5C) attestation', async () => {
  const verification = await verifyRegistrationResponse({
    response: attestationPackedX5C,
    expectedChallenge: attestationPackedX5CChallenge,
    expectedOrigin: 'https://dev.dontneeda.pw',
    expectedRPID: 'dev.dontneeda.pw',
    requireUserVerification: false,
  });

  assert(verification.verified);
  assertEquals(verification.registrationInfo?.fmt, 'packed');
  assertEquals(verification.registrationInfo?.credential.counter, 28);
  assertEquals(
    verification.registrationInfo?.credential.publicKey,
    isoBase64URL.toBuffer(
      'pQECAyYgASFYIGwlsYCNyRb4AD9cyTw6cH5VS-uzflmmO1UldGGe9eIaIlggvadzKD8p6wKLjgYfxRxldjCMGRV0YyM13osWbKIPrF8',
    ),
  );
  assertEquals(
    verification.registrationInfo?.credential.id,
    '4rrvMciHCkdLQ2HghazIp1sMc8TmV8W8RgoX-x8tqV_1AmlqWACqUK8mBGLandr-htduQKPzgb2yWxOFV56Tlg',
  );
});

Deno.test('should verify None attestation', async () => {
  const verification = await verifyRegistrationResponse({
    response: attestationNone,
    expectedChallenge: attestationNoneChallenge,
    expectedOrigin: 'https://dev.dontneeda.pw',
    expectedRPID: 'dev.dontneeda.pw',
  });

  assert(verification.verified);
  assertEquals(verification.registrationInfo?.fmt, 'none');
  assertEquals(verification.registrationInfo?.credential.counter, 0);
  assertEquals(
    verification.registrationInfo?.credential.publicKey,
    isoBase64URL.toBuffer(
      'pQECAyYgASFYID5PQTZQQg6haZFQWFzqfAOyQ_ENsMH8xxQ4GRiNPsqrIlggU8IVUOV8qpgk_Jh-OTaLuZL52KdX1fTht07X4DiQPow',
    ),
  );
  assertEquals(
    verification.registrationInfo?.credential.id,
    'AdKXJEch1aV5Wo7bj7qLHskVY4OoNaj9qu8TPdJ7kSAgUeRxWNngXlcNIGt4gexZGKVGcqZpqqWordXb_he1izY',
  );
  assertEquals(
    verification.registrationInfo?.origin,
    'https://dev.dontneeda.pw',
  );
});

Deno.test('should verify when crossOrigin is true, topOrigin is missing, and expectedTopOrigin is not specified (Safari workaround)', async () => {
  const mockDecodeClientData = stub(
    _decodeClientDataJSONInternals,
    'stubThis',
    returnsNext([
      {
        type: 'webauthn.create',
        origin: 'https://dev.dontneeda.pw',
        challenge: attestationNoneChallenge,
        crossOrigin: true,
      },
    ]),
  );

  try {
    const verification = await verifyRegistrationResponse({
      response: attestationNone,
      expectedChallenge: attestationNoneChallenge,
      expectedOrigin: 'https://dev.dontneeda.pw',
      expectedRPID: 'dev.dontneeda.pw',
    });

    assertEquals(verification.verified, true);
  } finally {
    mockDecodeClientData.restore();
  }
});

Deno.test('should verify when crossOrigin is true and topOrigin matches expectedTopOrigin (string)', async () => {
  const mockDecodeClientData = stub(
    _decodeClientDataJSONInternals,
    'stubThis',
    returnsNext([
      {
        type: 'webauthn.create',
        origin: 'https://dev.dontneeda.pw',
        challenge: attestationNoneChallenge,
        crossOrigin: true,
        topOrigin: 'https://top.origin.com',
      },
    ]),
  );

  try {
    const verification = await verifyRegistrationResponse({
      response: attestationNone,
      expectedChallenge: attestationNoneChallenge,
      expectedOrigin: 'https://dev.dontneeda.pw',
      expectedRPID: 'dev.dontneeda.pw',
      expectedTopOrigin: 'https://top.origin.com',
    });

    assertEquals(verification.verified, true);
  } finally {
    mockDecodeClientData.restore();
  }
});

Deno.test('should verify when crossOrigin is true and topOrigin is in expectedTopOrigin (array)', async () => {
  const mockDecodeClientData = stub(
    _decodeClientDataJSONInternals,
    'stubThis',
    returnsNext([
      {
        type: 'webauthn.create',
        origin: 'https://dev.dontneeda.pw',
        challenge: attestationNoneChallenge,
        crossOrigin: true,
        topOrigin: 'https://top.origin.com',
      },
    ]),
  );

  try {
    const verification = await verifyRegistrationResponse({
      response: attestationNone,
      expectedChallenge: attestationNoneChallenge,
      expectedOrigin: 'https://dev.dontneeda.pw',
      expectedRPID: 'dev.dontneeda.pw',
      expectedTopOrigin: ['https://other.com', 'https://top.origin.com'],
    });

    assertEquals(verification.verified, true);
  } finally {
    mockDecodeClientData.restore();
  }
});

Deno.test('should throw when crossOrigin is true and topOrigin does not match expectedTopOrigin (string)', async () => {
  const mockDecodeClientData = stub(
    _decodeClientDataJSONInternals,
    'stubThis',
    returnsNext([
      {
        type: 'webauthn.create',
        origin: 'https://dev.dontneeda.pw',
        challenge: attestationNoneChallenge,
        crossOrigin: true,
        topOrigin: 'https://evil.test',
      },
    ]),
  );

  try {
    await assertRejects(
      () =>
        verifyRegistrationResponse({
          response: attestationNone,
          expectedChallenge: attestationNoneChallenge,
          expectedOrigin: 'https://dev.dontneeda.pw',
          expectedRPID: 'dev.dontneeda.pw',
          expectedTopOrigin: 'https://top.origin.com',
        }),
      SimpleWebAuthnError,
      'Unexpected cross-origin response top origin of "https://evil.test", expected: https://top.origin.com',
    );
  } finally {
    mockDecodeClientData.restore();
  }
});

Deno.test('should throw when crossOrigin is true and topOrigin does not match expectedTopOrigin (array)', async () => {
  const mockDecodeClientData = stub(
    _decodeClientDataJSONInternals,
    'stubThis',
    returnsNext([
      {
        type: 'webauthn.create',
        origin: 'https://dev.dontneeda.pw',
        challenge: attestationNoneChallenge,
        crossOrigin: true,
        topOrigin: 'https://evil.test',
      },
    ]),
  );

  try {
    await assertRejects(
      () =>
        verifyRegistrationResponse({
          response: attestationNone,
          expectedChallenge: attestationNoneChallenge,
          expectedOrigin: 'https://dev.dontneeda.pw',
          expectedRPID: 'dev.dontneeda.pw',
          expectedTopOrigin: ['https://other.com', 'https://top.origin.com'],
        }),
      SimpleWebAuthnError,
      'Unexpected cross-origin response top origin of "https://evil.test", expected one of: https://other.com, https://top.origin.com',
    );
  } finally {
    mockDecodeClientData.restore();
  }
});

Deno.test('should throw when crossOrigin is true and topOrigin is set but expectedTopOrigin is not specified', async () => {
  const mockDecodeClientData = stub(
    _decodeClientDataJSONInternals,
    'stubThis',
    returnsNext([
      {
        type: 'webauthn.create',
        origin: 'https://dev.dontneeda.pw',
        challenge: attestationNoneChallenge,
        crossOrigin: true,
        topOrigin: 'https://top.origin.com',
      },
    ]),
  );

  try {
    await assertRejects(
      () =>
        verifyRegistrationResponse({
          response: attestationNone,
          expectedChallenge: attestationNoneChallenge,
          expectedOrigin: 'https://dev.dontneeda.pw',
          expectedRPID: 'dev.dontneeda.pw',
        }),
      SimpleWebAuthnError,
      'Detected cross-origin response from top origin of "https://top.origin.com"',
    );
  } finally {
    mockDecodeClientData.restore();
  }
});

Deno.test('should throw when topOrigin is set but crossOrigin is false', async () => {
  const mockDecodeClientData = stub(
    _decodeClientDataJSONInternals,
    'stubThis',
    returnsNext([
      {
        type: 'webauthn.create',
        origin: 'https://dev.dontneeda.pw',
        challenge: attestationNoneChallenge,
        crossOrigin: false,
        topOrigin: 'https://top.origin.com',
      },
    ]),
  );

  try {
    await assertRejects(
      () =>
        verifyRegistrationResponse({
          response: attestationNone,
          expectedChallenge: attestationNoneChallenge,
          expectedOrigin: 'https://dev.dontneeda.pw',
          expectedRPID: 'dev.dontneeda.pw',
        }),
      SimpleWebAuthnError,
      'within a non-cross-origin response',
    );
  } finally {
    mockDecodeClientData.restore();
  }
});

Deno.test('should verify None attestation w/RSA public key', async () => {
  const expectedChallenge = 'pYZ3VX2yb8dS9yplNxJChiXhPGBk8gZzTAyJ2iU5x1k';
  const verification = await verifyRegistrationResponse({
    response: {
      id: 'kGXv4RJWLeXRw8Yf3T22K3Gq_GGeDv9OKYmAHLm0Ylo',
      rawId: 'kGXv4RJWLeXRw8Yf3T22K3Gq_GGeDv9OKYmAHLm0Ylo',
      response: {
        attestationObject:
          'o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVkBZz3cRxDpwIiyKduonVYyILs59yKa_0ZbCmVrGvuaivigRQAAAABgKLAXsdRMArSzr82vyWuyACCQZe_hElYt5dHDxh_dPbYrcar8YZ4O_04piYAcubRiWqQBAwM5AQAgWQEA8X6V649G2vwB99CSf_luwR0jj7oDg_GhA3TQSnNYIwfQJldxT5dmi9H8IjjCrTP28iNuKl29hc3Mowux1FZB0bc5AEJ2oV3JCOMGP9NZKGmOosF7iBN2GtGY7Nomcs-ruBv2mxp1nTm6mv5B8XNwh0e18uTA5AJCsl-k6lNLYB2XBIQ3fy2-TjSQ8IOMLypWQbWWBJXzLmepaJ6EWe6kf_NaxpA2chWsaekZcr8xG6OIo3iGh0Mpags_qBZtN4n2TDn0R2LheLk4yQ0R_oOAVtX963Yuw0x5NYSZyMNSMi_1RSEPTYn5AILmIzQskglDaWJYtnjKz4QLuXWCRRYyDSFDAQAB',
        clientDataJSON:
          'eyJjaGFsbGVuZ2UiOiJwWVozVlgyeWI4ZFM5eXBsTnhKQ2hpWGhQR0JrOGdaelRBeUoyaVU1eDFrIiwiY2xpZW50RXh0ZW5zaW9ucyI6e30sImhhc2hBbGdvcml0aG0iOiJTSEEtMjU2Iiwib3JpZ2luIjoiaHR0cHM6Ly9kZXYuZG9udG5lZWRhLnB3IiwidHlwZSI6IndlYmF1dGhuLmNyZWF0ZSJ9',
        transports: [],
      },
      type: 'public-key',
      clientExtensionResults: {},
    },
    expectedChallenge,
    expectedOrigin: 'https://dev.dontneeda.pw',
    expectedRPID: 'dev.dontneeda.pw',
  });

  assert(verification.verified);
  assertEquals(verification.registrationInfo?.fmt, 'none');
  assertEquals(verification.registrationInfo?.credential.counter, 0);
  assertEquals(
    verification.registrationInfo?.credential.publicKey,
    isoBase64URL.toBuffer(
      'pAEDAzkBACBZAQDxfpXrj0ba_AH30JJ_-W7BHSOPugOD8aEDdNBKc1gjB9AmV3FPl2aL0fwiOMKtM_byI24qXb2FzcyjC7HUVkHRtzkAQnahXckI4wY_01koaY6iwXuIE3Ya0Zjs2iZyz6u4G_abGnWdObqa_kHxc3CHR7Xy5MDkAkKyX6TqU0tgHZcEhDd_Lb5ONJDwg4wvKlZBtZYElfMuZ6lonoRZ7qR_81rGkDZyFaxp6RlyvzEbo4ijeIaHQylqCz-oFm03ifZMOfRHYuF4uTjJDRH-g4BW1f3rdi7DTHk1hJnIw1IyL_VFIQ9NifkAguYjNCySCUNpYli2eMrPhAu5dYJFFjINIUMBAAE',
    ),
  );
  assertEquals(
    verification.registrationInfo?.credential.id,
    'kGXv4RJWLeXRw8Yf3T22K3Gq_GGeDv9OKYmAHLm0Ylo',
  );
  assertEquals(
    verification.registrationInfo?.origin,
    'https://dev.dontneeda.pw',
  );
  assertEquals(verification.registrationInfo?.rpID, 'dev.dontneeda.pw');
});

Deno.test('should throw when response challenge is not expected value', async () => {
  await assertRejects(
    () =>
      verifyRegistrationResponse({
        response: attestationNone,
        expectedChallenge: 'shouldhavebeenthisvalue',
        expectedOrigin: 'https://dev.dontneeda.pw',
        expectedRPID: 'dev.dontneeda.pw',
      }),
    SimpleWebAuthnError,
    'response challenge',
  );
});

Deno.test('should throw when expectedChallenge is not a valid value', async () => {
  await Promise.all([null, undefined, ''].map((badExpectedChallenge) =>
    assertRejects(
      () =>
        verifyRegistrationResponse({
          response: attestationNone,
          expectedChallenge: badExpectedChallenge as unknown as string,
          expectedOrigin: 'https://dev.dontneeda.pw',
          expectedRPID: 'dev.dontneeda.pw',
        }),
      SimpleWebAuthnError,
      'expectedChallenge must be a non-empty string or a function',
      `Bad challenge: \`${badExpectedChallenge}\``,
    )
  ));
});

Deno.test('should throw when response origin is not expected value', async () => {
  await assertRejects(
    () =>
      verifyRegistrationResponse({
        response: attestationNone,
        expectedChallenge: attestationNoneChallenge,
        expectedOrigin: 'https://different.address',
        expectedRPID: 'dev.dontneeda.pw',
      }),
    SimpleWebAuthnError,
    'Unexpected response origin',
  );
});

Deno.test('should throw when response type is not expected value', async () => {
  await assertRejects(
    () =>
      verifyRegistrationResponse({
        response: attestationNone,
        expectedChallenge: attestationNoneChallenge,
        expectedOrigin: 'https://dev.dontneeda.pw',
        expectedRPID: 'dev.dontneeda.pw',
        expectedType: 'something.get',
      }),
    Error,
    'registration response type',
  );
});

Deno.test('should throw when response type is not in list of expected types', async () => {
  await assertRejects(
    () =>
      verifyRegistrationResponse({
        response: attestationNone,
        expectedChallenge: attestationNoneChallenge,
        expectedOrigin: 'https://dev.dontneeda.pw',
        expectedRPID: 'dev.dontneeda.pw',
        expectedType: ['something.create', 'something.else.create'],
      }),
    Error,
    'registration response type',
  );
});

Deno.test('should throw when attestation type is not webauthn.create', async () => {
  const origin = 'https://dev.dontneeda.pw';
  const challenge = attestationNoneChallenge;

  const mockDecodeClientData = stub(
    _decodeClientDataJSONInternals,
    'stubThis',
    returnsNext([
      {
        origin,
        type: 'webauthn.badtype',
        challenge: attestationNoneChallenge,
      },
    ]),
  );

  await assertRejects(
    () =>
      verifyRegistrationResponse({
        response: attestationNone,
        expectedChallenge: challenge,
        expectedOrigin: origin,
        expectedRPID: 'dev.dontneeda.pw',
      }),
    Error,
    'registration response type',
  );

  mockDecodeClientData.restore();
});

Deno.test('should validate when attestation type is not webauthn.create and expected type provided', async () => {
  const origin = 'https://dev.dontneeda.pw';
  const challenge = attestationNoneChallenge;

  const mockDecodeClientData = stub(
    _decodeClientDataJSONInternals,
    'stubThis',
    returnsNext([
      {
        origin,
        type: 'webauthn.goodtype',
        challenge: attestationNoneChallenge,
      },
    ]),
  );

  const verification = await verifyRegistrationResponse({
    response: attestationNone,
    expectedChallenge: challenge,
    expectedOrigin: origin,
    expectedRPID: 'dev.dontneeda.pw',
    expectedType: 'webauthn.goodtype',
  });
  assert(verification.verified);

  mockDecodeClientData.restore();
});

Deno.test('should throw if an unexpected attestation format is specified', async () => {
  const realAtteObj = decodeAttestationObject(
    isoBase64URL.toBuffer(attestationNone.response.attestationObject),
  );
  // Mangle the fmt
  (realAtteObj as Map<unknown, unknown>).set('fmt', 'fizzbuzz');

  const mockDecodeAttestation = stub(
    _decodeAttestationObjectInternals,
    'stubThis',
    returnsNext([realAtteObj]),
  );

  await assertRejects(
    () =>
      verifyRegistrationResponse({
        response: attestationNone,
        expectedChallenge: attestationNoneChallenge,
        expectedOrigin: 'https://dev.dontneeda.pw',
        expectedRPID: 'dev.dontneeda.pw',
      }),
    Error,
    'Unsupported Attestation Format',
  );

  mockDecodeAttestation.restore();
});

Deno.test('should throw error if assertion RP ID is unexpected value', async () => {
  const authData = decodeAttestationObject(
    isoBase64URL.toBuffer(attestationNone.response.attestationObject),
  ).get('authData');
  const actualAuthData = parseAuthenticatorData(authData);

  const mockParseAuthData = stub(
    _parseAuthenticatorDataInternals,
    'stubThis',
    returnsNext([
      {
        ...actualAuthData,
        rpIdHash: await toHash(isoUint8Array.fromASCIIString('bad.url')),
      },
    ]),
  );

  await assertRejects(
    () =>
      verifyRegistrationResponse({
        response: attestationNone,
        expectedChallenge: attestationNoneChallenge,
        expectedOrigin: 'https://dev.dontneeda.pw',
        expectedRPID: 'dev.dontneeda.pw',
      }),
    Error,
    'RP ID',
  );

  mockParseAuthData.restore();
});

Deno.test('should throw error if user was not present', async () => {
  const mockParseAuthData = stub(
    _parseAuthenticatorDataInternals,
    'stubThis',
    // @ts-ignore: Only return the values that matter
    returnsNext([
      {
        rpIdHash: await toHash(
          isoUint8Array.fromASCIIString('dev.dontneeda.pw'),
        ),
        flags: {
          up: false,
        },
      },
    ]),
  );

  await assertRejects(
    () =>
      verifyRegistrationResponse({
        response: attestationNone,
        expectedChallenge: attestationNoneChallenge,
        expectedOrigin: 'https://dev.dontneeda.pw',
        expectedRPID: 'dev.dontneeda.pw',
      }),
    Error,
    'not present',
  );

  mockParseAuthData.restore();
});

Deno.test('should throw if the authenticator does not give back credential ID', async () => {
  const mockParseAuthData = stub(
    _parseAuthenticatorDataInternals,
    'stubThis',
    // @ts-ignore: Only return the values that matter
    returnsNext([
      {
        rpIdHash: await toHash(
          isoUint8Array.fromASCIIString('dev.dontneeda.pw'),
        ),
        flags: {
          up: true,
        },
        credentialID: undefined,
      },
    ]),
  );

  await assertRejects(
    () =>
      verifyRegistrationResponse({
        response: attestationNone,
        expectedChallenge: attestationNoneChallenge,
        expectedOrigin: 'https://dev.dontneeda.pw',
        expectedRPID: 'dev.dontneeda.pw',
        requireUserVerification: false,
      }),
    Error,
    'credential ID',
  );

  mockParseAuthData.restore();
});

Deno.test('should throw if the authenticator does not give back credential public key', async () => {
  const mockParseAuthData = stub(
    _parseAuthenticatorDataInternals,
    'stubThis',
    // @ts-ignore: Only return the values that matter
    returnsNext([
      {
        rpIdHash: await toHash(
          isoUint8Array.fromASCIIString('dev.dontneeda.pw'),
        ),
        flags: {
          up: true,
        },
        credentialID: 'aaa',
        credentialPublicKey: undefined,
      },
    ]),
  );

  await assertRejects(
    () =>
      verifyRegistrationResponse({
        response: attestationNone,
        expectedChallenge: attestationNoneChallenge,
        expectedOrigin: 'https://dev.dontneeda.pw',
        expectedRPID: 'dev.dontneeda.pw',
        requireUserVerification: false,
      }),
    Error,
    'public key',
  );

  mockParseAuthData.restore();
});

Deno.test('should throw error if no alg is specified in public key', async () => {
  const pubKey = new Map();
  const mockDecodePubKey = stub(
    _decodeCredentialPublicKeyInternals,
    'stubThis',
    returnsNext([pubKey]),
  );

  await assertRejects(
    () =>
      verifyRegistrationResponse({
        response: attestationNone,
        expectedChallenge: attestationNoneChallenge,
        expectedOrigin: 'https://dev.dontneeda.pw',
        expectedRPID: 'dev.dontneeda.pw',
      }),
    Error,
    'missing numeric alg',
  );

  mockDecodePubKey.restore();
});

Deno.test('should throw error if unsupported alg is used', async () => {
  const pubKey = new Map();
  pubKey.set(COSEKEYS.alg, -999);
  const mockDecodePubKey = stub(
    _decodeCredentialPublicKeyInternals,
    'stubThis',
    returnsNext([pubKey]),
  );

  await assertRejects(
    () =>
      verifyRegistrationResponse({
        response: attestationNone,
        expectedChallenge: attestationNoneChallenge,
        expectedOrigin: 'https://dev.dontneeda.pw',
        expectedRPID: 'dev.dontneeda.pw',
      }),
    Error,
    'Unexpected public key',
  );

  mockDecodePubKey.restore();
});

Deno.test.ignore('should not include authenticator info if not verified', async () => {
  // NOTE: This test previously required specifying { sanitizeOps: false } to reliably pass. It's
  // been removed but just in case I'm calling this flaky test out.
  const mockVerifySignature = stub(
    _verifySignatureInternals,
    'stubThis',
    resolvesNext([false]),
  );

  const verification = await verifyRegistrationResponse({
    response: attestationFIDOU2F,
    expectedChallenge: attestationFIDOU2FChallenge,
    expectedOrigin: 'https://dev.dontneeda.pw',
    expectedRPID: 'dev.dontneeda.pw',
    requireUserVerification: false,
  });

  assertFalse(verification.verified);
  assertEquals(verification.registrationInfo, undefined);

  mockVerifySignature.restore();
});

Deno.test('should throw an error if user verification is required but user was not verified', async () => {
  const mockParseAuthData = stub(
    _parseAuthenticatorDataInternals,
    'stubThis',
    // @ts-ignore: Only return the values that matter
    returnsNext([{
      rpIdHash: await toHash(isoUint8Array.fromASCIIString('dev.dontneeda.pw')),
      flags: {
        up: true,
        uv: false,
      },
    }]),
  );

  await assertRejects(
    () =>
      verifyRegistrationResponse({
        response: attestationFIDOU2F,
        expectedChallenge: attestationFIDOU2FChallenge,
        expectedOrigin: 'https://dev.dontneeda.pw',
        expectedRPID: 'dev.dontneeda.pw',
        requireUserVerification: true,
      }),
    Error,
    'user could not be verified',
  );

  mockParseAuthData.restore();
});

Deno.test(
  'should optionally support user presence flag being false (as in conditional create)',
  async () => {
    const authData = decodeAttestationObject(
      isoBase64URL.toBuffer(attestationFIDOU2F.response.attestationObject),
    ).get('authData');
    const actualAuthData = parseAuthenticatorData(authData);

    const mockParseAuthData = stub(
      _parseAuthenticatorDataInternals,
      'stubThis',
      returnsNext([
        {
          ...actualAuthData,
          flags: {
            ...actualAuthData.flags,
            up: false,
            uv: false,
          },
        },
      ]),
    );

    const verification = await verifyRegistrationResponse({
      response: attestationFIDOU2F,
      expectedChallenge: attestationFIDOU2FChallenge,
      expectedOrigin: 'https://dev.dontneeda.pw',
      expectedRPID: 'dev.dontneeda.pw',
      requireUserPresence: false,
      requireUserVerification: false,
    });

    assert(verification.verified);

    mockParseAuthData.restore();
  },
);

Deno.test('should validate TPM RSA response (SHA256)', async () => {
  // Faking time to something that'll satisfy all of these ranges:
  // {
  //   notBefore: 2018-02-01T00:00:00.000Z,
  //   notAfter: 2025-01-31T23:59:59.000Z
  // }
  const mockDate = new FakeTime(new Date('2025-01-30T23:59:59.000Z'));

  const expectedChallenge = '3a07cf85-e7b6-447f-8270-b25433f6018e';
  const verification = await verifyRegistrationResponse({
    response: {
      id: 'lGkWHPe88VpnNYgVBxzon_MRR9-gmgODveQ16uM_bPM',
      rawId: 'lGkWHPe88VpnNYgVBxzon_MRR9-gmgODveQ16uM_bPM',
      response: {
        attestationObject:
          'o2NmbXRjdHBtZ2F0dFN0bXSmY2FsZzkBAGNzaWdZAQBoZraUgitkw10bZI2MMWDECGf3LgbkX1XoSUhWhxawE8gX1oQdbYbIx-LjtFZkBqp7Nsq8qdeQBGhSJbSbE1wLfP5Xs3d110KmD4LzrCmt_rn3LYQDhDIonft8xJIpAHppEKCxziHMWCPXbntIeQ8pHEZmjBTIN5CJyxHQeUp1LniMQ0CGRknSlE4Av6aHrnoGUgnrsyXmzMn0BWxtdGIhsheAIiBanXGqMdLQ5cGc1HRmGh9U4NrVE-W7nJBLuA5H9K6-t9TfTySYInzr81XEsh6Ei5ijGT2Cc1MmaU4utbB-LyUG9v_oy9EpdOAu4v2jBOBkms0CxrErdWCKl7b5Y3ZlcmMyLjBjeDVjglkEhzCCBIMwggNroAMCAQICDwS6zyQ0LwxSSoQYLc7HVjANBgkqhkiG9w0BAQsFADBBMT8wPQYDVQQDEzZOQ1UtTlRDLUtFWUlELUZGOTkwMzM4RTE4NzA3OUE2Q0Q2QTAzQURDNTcyMzc0NDVGNkE0OUEwHhcNMTgwMjAxMDAwMDAwWhcNMjUwMTMxMjM1OTU5WjAAMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA-IYIfmLnyIHdgjwb2Y-KzMYI2HjN6WseCH8f9N7G3zZpSE9xZxrutKpgoE5wzV2STtkvgd5xikTdIrneWGcNeIW2xhdH2dAVnhL1OiRdLf1CneJHUO78t5-3pmCynqMlUW1VELC-mpaY_kbpNF0Fxn3MhV_-LwtinS5FCvsHpMdKJ_md2e9CDAiI7IqdeK9_sPA5hzDsq9nXsBn0MCcSEppWojwLG3pqmnBWsrLGJCyT5OBi2yNiD0pWMhgromksz6AfFraVDHX8d7E-GoDHedLujnZIm3fAiWDvmdgmZVxX6bxLSWZqWZoSNuJSRasoulVDzDOBHYBWGKLJGgPdMwIDAQABo4IBtzCCAbMwDgYDVR0PAQH_BAQDAgeAMAwGA1UdEwEB_wQCMAAwewYDVR0gAQH_BHEwbzBtBgkrBgEEAYI3FR8wYDBeBggrBgEFBQcCAjBSHlAARgBBAEsARQAgAEYASQBEAE8AIABUAEMAUABBACAAVAByAHUAcwB0AGUAZAAgAFAAbABhAHQAZgBvAHIAbQAgAEkAZABlAG4AdABpAHQAeTAQBgNVHSUECTAHBgVngQUIAzBKBgNVHREBAf8EQDA-pDwwOjE4MA4GBWeBBQIDDAVpZDoxMzAQBgVngQUCAgwHTlBDVDZ4eDAUBgVngQUCAQwLaWQ6RkZGRkYxRDAwHwYDVR0jBBgwFoAUdOhwbuNi8U8_KoCvb3uGHTvHco0wHQYDVR0OBBYEFNiSs3HuWy41m937TQw7EyHG4L3_MHgGCCsGAQUFBwEBBGwwajBoBggrBgEFBQcwAoZcaHR0cHM6Ly9maWRvYWxsaWFuY2UuY28ubnovdHBtcGtpL05DVS1OVEMtS0VZSUQtRkY5OTAzMzhFMTg3MDc5QTZDRDZBMDNBREM1NzIzNzQ0NUY2QTQ5QS5jcnQwDQYJKoZIhvcNAQELBQADggEBAHCSnX7NtGUl1gyIRsprAS1y4TfvEfxpmsrbTruacYBDQ4z5o2uoMYYV2txkvI_pH4kxOolSS9oTz7iNGpKv1yB3x40rMRsiUNs7EyhmH7RE73DOBxlMkr1vHJudiIircI1EifC7FKiDqssKKws8apYE1BZYj6swuG2LOx1LUHd-hP473u0XEv8WbRXY3Pr1I9DODhfMkJDLUKg_l7YI2oowgathLG5_ci0Ad2EHn9122Y1StwSr0r7-cfrTwNxt2bPnZ61hkI_Em7IlCsuol0wak1Ba-UqEWDuTMRmMn3AF59rmIQ2yPdj4ae0DBnSsP13DZj8ihPT68SsaY7HiURBZBgUwggYBMIID6aADAgECAg8EV2dM14jMuwRaKXATKH8wDQYJKoZIhvcNAQELBQAwgb8xCzAJBgNVBAYTAlVTMQswCQYDVQQIDAJNWTESMBAGA1UEBwwJV2FrZWZpZWxkMRYwFAYDVQQKDA1GSURPIEFsbGlhbmNlMQwwCgYDVQQLDANDV0cxNjA0BgNVBAMMLUZJRE8gRmFrZSBUUE0gUm9vdCBDZXJ0aWZpY2F0ZSBBdXRob3JpdHkgMjAxODExMC8GCSqGSIb3DQEJARYiY29uZm9ybWFuY2UtdG9vbHNAZmlkb2FsbGlhbmNlLm9yZzAeFw0xNzAyMDEwMDAwMDBaFw0zNTAxMzEyMzU5NTlaMEExPzA9BgNVBAMTNk5DVS1OVEMtS0VZSUQtRkY5OTAzMzhFMTg3MDc5QTZDRDZBMDNBREM1NzIzNzQ0NUY2QTQ5QTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANc-c30RpQd-_LCoiLJbXz3t_vqciOIovwjez79_DtVgi8G9Ph-tPL-lC0ueFGBMSPcKd_RDdSFe2QCYQd9e0DtiFxra-uWGa0olI1hHI7bK2GzNAZSTKEbwgqpf8vXMQ-7SPajg6PfxSOLH_Nj2yd6tkNkUSdlGtWfY8XGB3n-q--nt3UHdUQWEtgUoTe5abBXsG7MQSuTNoad3v6vk-tLd0W44ivM6pbFqFUHchx8mGLApCpjlVXrfROaCoc9E91hG9B-WNvekJ0dM6kJ658Hy7yscQ6JdqIEolYojCtWaWNmwcfv--OE1Ax_4Ub24gl3hpB9EOcBCzpb4UFmLYUECAwEAAaOCAXUwggFxMAsGA1UdDwQEAwIBhjAWBgNVHSAEDzANMAsGCSsGAQQBgjcVHzAbBgNVHSUEFDASBgkrBgEEAYI3FSQGBWeBBQgDMBIGA1UdEwEB_wQIMAYBAf8CAQAwHQYDVR0OBBYEFHTocG7jYvFPPyqAr297hh07x3KNMB8GA1UdIwQYMBaAFEMRFpma7p1QN8JP_uJbFckJMz8yMGgGA1UdHwRhMF8wXaBboFmGV2h0dHBzOi8vZmlkb2FsbGlhbmNlLmNvLm56L3RwbXBraS9jcmwvRklETyBGYWtlIFRQTSBSb290IENlcnRpZmljYXRlIEF1dGhvcml0eSAyMDE4LmNybDBvBggrBgEFBQcBAQRjMGEwXwYIKwYBBQUHMAKGU2h0dHBzOi8vZmlkb2FsbGlhbmNlLmNvLm56L3RwbXBraS9GSURPIEZha2UgVFBNIFJvb3QgQ2VydGlmaWNhdGUgQXV0aG9yaXR5IDIwMTguY3J0MA0GCSqGSIb3DQEBCwUAA4ICAQBI6GeuxIkeKcmRmFQnkPnkvSybRIJEkzWKa2f00vdBygxtzpkXF2WMHbvuMU3_K3WMFzg2xkSPjM3x_-UxOWGYgVIq8fXUdy2NhmLz4tPI65_nQXpS22rzmXFzsj4x9yS0JF2NnW5xm-O8UdckFdwIZx4Ew_zA-rIF3hqbY4Ejz2AdsbvHJo-WTpu-wWDbBQyR19eqNyYZ6vf9K8DB2JZviIDXdOpkuOJLA40MKMlnhv5K4BZs7mDZIaPzNA_MrcH3_dYXq4tIoGu5Pr1ZNCQ--93XYG1eRbvCgSDYUCRza5AgBGCIhmx2-tqLYeCd9qdy4O9R9c9qRjEThbjnGStYZ0DuB6VCaH1WjiRqyq4VNi9cv15-RoC4zswWwuHee97AAJ_Tx29w6S4Kw9DQR6A0vtw_OHLuOkGH63ns0DACf_h1MvsAMnXXX0Q0P8IpNdBQGvLvrRtRdBNx06NHY1HGZOZ9PdJ6J4mnroB2ln3cMGZG9kyRv2vbwq6sCrYZVYjo3tf4MUtkEY4FijoYbMEDK7VlbTiDPnobhkxI1-bz5DTFnR3IfVybYAeGrBCKSg2UUTPvVgM3WZ-oGlP8W9dg1347hqgxP0vLgDM6cV7rhaFC_ZAf2Et9KLRZSj7lNpJWxHxPyz9mM4w3qFwdgWKwlXl3OQtJRT4Kbs6r3gzB5WdwdWJBcmVhWQE2AAEACwAGBHIAIJ3_y_NsODrmmfuYaNxty4nXFTiEvigDkiwSQVi_rSKuABAAEAgAAAAAAAEArcc8OfVrJfMVj_e8D07tk0g5brIcLIS_BnnRwBztUetpt5zcttYQiyZUGm3y3qUVEP7_ZqtzwplfNbQUqrURlOf2JStEdsnru-ekp09_XOoSgtzwT7f8XYy_3HM-B_-9w7p3wet0GTrXXgLLMFe1jy6jAEaH7jPi0Pyx5zYLgsqQ3MYQA7lKkLaIH8GbJJ01SD8cxnH6p0OxERfQ_QDliEPGIzrE4vwds0vEjskiiBVBsMGHDxuw4ghPkCXCPn6cnUQ5xKulMW5GIAe1yuAZZjypcLl5AQ1_XoJfzGuAe1tlib2Gynr7umfCnOcvjiE6TVQ2CmwSt6isoeMiFKQdTWhjZXJ0SW5mb1it_1RDR4AXACIACxHmjtRNtTcuFCluL4Ssx4OYdRiBkh4w_CKgb4tzx5RTACBUXhu5udUi6GBvBBGsIF5MfQKIIDBdBStwWHfPWQx-FQAAAAFHcBdIVWl7S8aFYKUBc375jTRWVfsAIgALjZ3k0w--c4p2uu7urgJWOfxm0k2XJW4x9EEu0o-HzrIAIgAL_U4kZaJRRPAELcp-Gp4lh_iSA_uUtdHNVhq5vjbJ0KVoYXV0aERhdGFZAWc93EcQ6cCIsinbqJ1WMiC7Ofcimv9GWwplaxr7mor4oEEAAAAep9bZOooNEeialKbPcQcvcwAglGkWHPe88VpnNYgVBxzon_MRR9-gmgODveQ16uM_bPOkAQMDOQEAIFkBAK3HPDn1ayXzFY_3vA9O7ZNIOW6yHCyEvwZ50cAc7VHrabec3LbWEIsmVBpt8t6lFRD-_2arc8KZXzW0FKq1EZTn9iUrRHbJ67vnpKdPf1zqEoLc8E-3_F2Mv9xzPgf_vcO6d8HrdBk6114CyzBXtY8uowBGh-4z4tD8sec2C4LKkNzGEAO5SpC2iB_BmySdNUg_HMZx-qdDsREX0P0A5YhDxiM6xOL8HbNLxI7JIogVQbDBhw8bsOIIT5Alwj5-nJ1EOcSrpTFuRiAHtcrgGWY8qXC5eQENf16CX8xrgHtbZYm9hsp6-7pnwpznL44hOk1UNgpsEreorKHjIhSkHU0hQwEAAQ',
        clientDataJSON:
          'eyJvcmlnaW4iOiJodHRwczovL2Rldi5kb250bmVlZGEucHciLCJjaGFsbGVuZ2UiOiIzYTA3Y2Y4NS1lN2I2LTQ0N2YtODI3MC1iMjU0MzNmNjAxOGUiLCJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIn0',
        transports: [],
      },
      type: 'public-key',
      clientExtensionResults: {},
    },
    expectedChallenge: expectedChallenge,
    expectedOrigin: 'https://dev.dontneeda.pw',
    expectedRPID: 'dev.dontneeda.pw',
    requireUserVerification: false,
  });

  assert(verification.verified);
  assertEquals(verification.registrationInfo?.fmt, 'tpm');
  assertEquals(verification.registrationInfo?.credential.counter, 30);
  assertEquals(
    verification.registrationInfo?.credential.publicKey,
    isoBase64URL.toBuffer(
      'pAEDAzkBACBZAQCtxzw59Wsl8xWP97wPTu2TSDlushwshL8GedHAHO1R62m3nNy21hCLJlQabfLepRUQ_v9mq3PCmV81tBSqtRGU5_YlK0R2yeu756SnT39c6hKC3PBPt_xdjL_ccz4H_73DunfB63QZOtdeAsswV7WPLqMARofuM-LQ_LHnNguCypDcxhADuUqQtogfwZsknTVIPxzGcfqnQ7ERF9D9AOWIQ8YjOsTi_B2zS8SOySKIFUGwwYcPG7DiCE-QJcI-fpydRDnEq6UxbkYgB7XK4BlmPKlwuXkBDX9egl_Ma4B7W2WJvYbKevu6Z8Kc5y-OITpNVDYKbBK3qKyh4yIUpB1NIUMBAAE',
    ),
  );
  assertEquals(
    verification.registrationInfo?.credential.id,
    'lGkWHPe88VpnNYgVBxzon_MRR9-gmgODveQ16uM_bPM',
  );
  assertEquals(
    verification.registrationInfo?.origin,
    'https://dev.dontneeda.pw',
  );
  assertEquals(verification.registrationInfo?.rpID, 'dev.dontneeda.pw');
  assertEquals(verification.registrationInfo?.credentialPublicKeyAlgorithm, -257);

  mockDate.restore();
});

Deno.test('should validate TPM RSA response (SHA1)', async () => {
  // Faking time to something that'll satisfy all of these ranges:
  // {
  //   notBefore: 2018-02-01T00:00:00.000Z,
  //   notAfter: 2025-01-31T23:59:59.000Z
  // }
  const mockDate = new FakeTime(new Date('2025-01-30T23:59:59.000Z'));

  const expectedChallenge = 'f4e8d87b-d363-47cc-ab4d-1a84647bf245';
  const verification = await verifyRegistrationResponse({
    response: {
      id: 'oELnad0f6-g2BtzEn_78iLNoubarlq0xFtOtAMXnflU',
      rawId: 'oELnad0f6-g2BtzEn_78iLNoubarlq0xFtOtAMXnflU',
      response: {
        attestationObject:
          'o2NmbXRjdHBtZ2F0dFN0bXSmY2FsZzn__mNzaWdZAQA7MkOLfnxF5Z0RsXHc0OoVV-wkR6gKW92FFuBU79qeu7bxzMONC0uJ1mLt4SmhKsKZss1UqEx37tjwhzRE3wgNFGEEwK274W6xDVsU2ZimAvW_hZZwQAK5I3b35oJcQQxoc2iTv6XHDfwmf1pDa3d35idsNrv_-wQttjapdycRmkt7POPFAVMvooIY1bW6xk4fNIdqhHN1X6E2eT9k7IHcnQfdpqo_PpxxHzH1sLm00D3GanqMQFO0RlfE6HUZmfrTh8WpnwPwRZ_AH7njRS_eNvFm_oPX-19YRgzY0GFJb_b7tsL_EejBbygnIh4SCXEj9XfV0mneXKZuh47HzC2sY3ZlcmMyLjBjeDVjglkEhzCCBIMwggNroAMCAQICDwQzi_r9IpiaTHT5hcpSFTANBgkqhkiG9w0BAQsFADBBMT8wPQYDVQQDEzZOQ1UtTlRDLUtFWUlELUZGOTkwMzM4RTE4NzA3OUE2Q0Q2QTAzQURDNTcyMzc0NDVGNkE0OUEwHhcNMTgwMjAxMDAwMDAwWhcNMjUwMTMxMjM1OTU5WjAAMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArqFSXnyuWEwydvMZN8iP-HW-XnQ8thzSa0KbFr2JUdGN8ox4Re5VicuIW5uFn_0_l-lTvngIR5JTlyaSLr7VrXNqlv4fNax0ZBbaYqgXaBJMhXpBjVCvjSZuNvCxd-7vLbqXuCNdNPAkSU1RKXN4ATZJfOBeCLDBWh-puudODIGTaz6nG_q78Qh7oErN279BsP77DcfoR47Em1eZpWXe9ezyvXuV5bqS04CaG_AnN1KU3o5madqio3Xlf3OXTEEKhLNTEu4-Oay_sykWRd7iflPipE981PqXCw9bVJM089cg952Eyo8N94Uzjb6XT4zkRsBYonzoIywzqCYlvklAlQIDAQABo4IBtzCCAbMwDgYDVR0PAQH_BAQDAgeAMAwGA1UdEwEB_wQCMAAwewYDVR0gAQH_BHEwbzBtBgkrBgEEAYI3FR8wYDBeBggrBgEFBQcCAjBSHlAARgBBAEsARQAgAEYASQBEAE8AIABUAEMAUABBACAAVAByAHUAcwB0AGUAZAAgAFAAbABhAHQAZgBvAHIAbQAgAEkAZABlAG4AdABpAHQAeTAQBgNVHSUECTAHBgVngQUIAzBKBgNVHREBAf8EQDA-pDwwOjE4MA4GBWeBBQIDDAVpZDoxMzAQBgVngQUCAgwHTlBDVDZ4eDAUBgVngQUCAQwLaWQ6RkZGRkYxRDAwHwYDVR0jBBgwFoAUdOhwbuNi8U8_KoCvb3uGHTvHco0wHQYDVR0OBBYEFE9_Zz1qQuzOlnNmLOEjQnzvQoj5MHgGCCsGAQUFBwEBBGwwajBoBggrBgEFBQcwAoZcaHR0cHM6Ly9maWRvYWxsaWFuY2UuY28ubnovdHBtcGtpL05DVS1OVEMtS0VZSUQtRkY5OTAzMzhFMTg3MDc5QTZDRDZBMDNBREM1NzIzNzQ0NUY2QTQ5QS5jcnQwDQYJKoZIhvcNAQELBQADggEBAI-t9Opuc5rr7FrOUD0jJaXm-jg84L7QWeKoJ67znWGH09D0SBLsARPTAexUjDYQdoF7nWm4viw9NTXhUk3qLxd4G9602r8ht1FmgyqZz_jHLDnGJniXjJm5ILizCdwjlSDcN68lSkKcwAp5uScSorT9EDhB067Pexs4oJUo1-ZicdHyYsJu0i6wqhq2OVVufj2vifU82fw-xPzGkP4RXyWKWnxBfD2ofrLilL24GEIlrpB48y8EKeH8zsFGirsSM8wtT6pa0hBz2OBW4YWkGpOxNHIXTuafOS6ZLqeugg1P0KutUgGrdcQzZwcN6t9OwEV1imd3vmIgGD13qgCldN5ZBgUwggYBMIID6aADAgECAg8EV2dM14jMuwRaKXATKH8wDQYJKoZIhvcNAQELBQAwgb8xCzAJBgNVBAYTAlVTMQswCQYDVQQIDAJNWTESMBAGA1UEBwwJV2FrZWZpZWxkMRYwFAYDVQQKDA1GSURPIEFsbGlhbmNlMQwwCgYDVQQLDANDV0cxNjA0BgNVBAMMLUZJRE8gRmFrZSBUUE0gUm9vdCBDZXJ0aWZpY2F0ZSBBdXRob3JpdHkgMjAxODExMC8GCSqGSIb3DQEJARYiY29uZm9ybWFuY2UtdG9vbHNAZmlkb2FsbGlhbmNlLm9yZzAeFw0xNzAyMDEwMDAwMDBaFw0zNTAxMzEyMzU5NTlaMEExPzA9BgNVBAMTNk5DVS1OVEMtS0VZSUQtRkY5OTAzMzhFMTg3MDc5QTZDRDZBMDNBREM1NzIzNzQ0NUY2QTQ5QTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANc-c30RpQd-_LCoiLJbXz3t_vqciOIovwjez79_DtVgi8G9Ph-tPL-lC0ueFGBMSPcKd_RDdSFe2QCYQd9e0DtiFxra-uWGa0olI1hHI7bK2GzNAZSTKEbwgqpf8vXMQ-7SPajg6PfxSOLH_Nj2yd6tkNkUSdlGtWfY8XGB3n-q--nt3UHdUQWEtgUoTe5abBXsG7MQSuTNoad3v6vk-tLd0W44ivM6pbFqFUHchx8mGLApCpjlVXrfROaCoc9E91hG9B-WNvekJ0dM6kJ658Hy7yscQ6JdqIEolYojCtWaWNmwcfv--OE1Ax_4Ub24gl3hpB9EOcBCzpb4UFmLYUECAwEAAaOCAXUwggFxMAsGA1UdDwQEAwIBhjAWBgNVHSAEDzANMAsGCSsGAQQBgjcVHzAbBgNVHSUEFDASBgkrBgEEAYI3FSQGBWeBBQgDMBIGA1UdEwEB_wQIMAYBAf8CAQAwHQYDVR0OBBYEFHTocG7jYvFPPyqAr297hh07x3KNMB8GA1UdIwQYMBaAFEMRFpma7p1QN8JP_uJbFckJMz8yMGgGA1UdHwRhMF8wXaBboFmGV2h0dHBzOi8vZmlkb2FsbGlhbmNlLmNvLm56L3RwbXBraS9jcmwvRklETyBGYWtlIFRQTSBSb290IENlcnRpZmljYXRlIEF1dGhvcml0eSAyMDE4LmNybDBvBggrBgEFBQcBAQRjMGEwXwYIKwYBBQUHMAKGU2h0dHBzOi8vZmlkb2FsbGlhbmNlLmNvLm56L3RwbXBraS9GSURPIEZha2UgVFBNIFJvb3QgQ2VydGlmaWNhdGUgQXV0aG9yaXR5IDIwMTguY3J0MA0GCSqGSIb3DQEBCwUAA4ICAQBI6GeuxIkeKcmRmFQnkPnkvSybRIJEkzWKa2f00vdBygxtzpkXF2WMHbvuMU3_K3WMFzg2xkSPjM3x_-UxOWGYgVIq8fXUdy2NhmLz4tPI65_nQXpS22rzmXFzsj4x9yS0JF2NnW5xm-O8UdckFdwIZx4Ew_zA-rIF3hqbY4Ejz2AdsbvHJo-WTpu-wWDbBQyR19eqNyYZ6vf9K8DB2JZviIDXdOpkuOJLA40MKMlnhv5K4BZs7mDZIaPzNA_MrcH3_dYXq4tIoGu5Pr1ZNCQ--93XYG1eRbvCgSDYUCRza5AgBGCIhmx2-tqLYeCd9qdy4O9R9c9qRjEThbjnGStYZ0DuB6VCaH1WjiRqyq4VNi9cv15-RoC4zswWwuHee97AAJ_Tx29w6S4Kw9DQR6A0vtw_OHLuOkGH63ns0DACf_h1MvsAMnXXX0Q0P8IpNdBQGvLvrRtRdBNx06NHY1HGZOZ9PdJ6J4mnroB2ln3cMGZG9kyRv2vbwq6sCrYZVYjo3tf4MUtkEY4FijoYbMEDK7VlbTiDPnobhkxI1-bz5DTFnR3IfVybYAeGrBCKSg2UUTPvVgM3WZ-oGlP8W9dg1347hqgxP0vLgDM6cV7rhaFC_ZAf2Et9KLRZSj7lNpJWxHxPyz9mM4w3qFwdgWKwlXl3OQtJRT4Kbs6r3gzB5WdwdWJBcmVhWQE2AAEACwAGBHIAIJ3_y_NsODrmmfuYaNxty4nXFTiEvigDkiwSQVi_rSKuABAAEAgAAAAAAAEAs5f8A9uD2ec_qaNha8KEFXXdd4KLfwpC_KeAfzbyQQuTsAGCg4pYov8I_tAgPDGp26UiJ8fU3Z8-rfdTobncFE9PlvwR0iyvzKhXI2Vq0eS2FZlac9RIB9w6zk62uAJaIBKtg9gmJLT6z3u46BPqE97wGFyvL80Ay0cmsSP2dakuCi5SwnWo1vDxqcNWEYzA8OrOvRmVPJl5IDTzAlIdU2dW5wryUzvX55i4w46nUBkVOG1qPLRYwi_INftlg_9p9PrcLep_lKMeVZ0dXUCRuGsDJWpwQpBhqTm91gQ0PCtdGCSdnrz4SShiWoQb7tg8ZquqSwgFwr9JmtxB4_j5g2hjZXJ0SW5mb1ih_1RDR4AXACIACxHmjtRNtTcuFCluL4Ssx4OYdRiBkh4w_CKgb4tzx5RTABS0TKJrlCTTWAOuZgxyOOh4sQ-ftQAAAAFHcBdIVWl7S8aFYKUBc375jTRWVfsAIgAL9vygl2NWFPZdCG3U1TrQ6RqfwNj7JxfCS5KpKXX44JEAIgAL4hZ6iGIhUFHeo5Tst6Kcwm-Nfh0I366P3MLYgbSPuhxoYXV0aERhdGFZAWc93EcQ6cCIsinbqJ1WMiC7Ofcimv9GWwplaxr7mor4oEEAAABh8kS2flNkT9WfkMOWInMX2wAgoELnad0f6-g2BtzEn_78iLNoubarlq0xFtOtAMXnflWkAQMDOf_-IFkBALOX_APbg9nnP6mjYWvChBV13XeCi38KQvyngH828kELk7ABgoOKWKL_CP7QIDwxqdulIifH1N2fPq33U6G53BRPT5b8EdIsr8yoVyNlatHkthWZWnPUSAfcOs5OtrgCWiASrYPYJiS0-s97uOgT6hPe8Bhcry_NAMtHJrEj9nWpLgouUsJ1qNbw8anDVhGMwPDqzr0ZlTyZeSA08wJSHVNnVucK8lM71-eYuMOOp1AZFThtajy0WMIvyDX7ZYP_afT63C3qf5SjHlWdHV1AkbhrAyVqcEKQYak5vdYENDwrXRgknZ68-EkoYlqEG-7YPGarqksIBcK_SZrcQeP4-YMhQwEAAQ',
        clientDataJSON:
          'eyJvcmlnaW4iOiJodHRwczovL2Rldi5kb250bmVlZGEucHciLCJjaGFsbGVuZ2UiOiJmNGU4ZDg3Yi1kMzYzLTQ3Y2MtYWI0ZC0xYTg0NjQ3YmYyNDUiLCJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIn0',
        transports: [],
      },
      type: 'public-key',
      clientExtensionResults: {},
    },
    expectedChallenge,
    expectedOrigin: 'https://dev.dontneeda.pw',
    expectedRPID: 'dev.dontneeda.pw',
    requireUserVerification: false,
    supportedAlgorithmIDs: [COSEALG.RS1],
  });

  assert(verification.verified);
  assertEquals(verification.registrationInfo?.fmt, 'tpm');
  assertEquals(verification.registrationInfo?.credential.counter, 97);
  assertEquals(
    verification.registrationInfo?.credential.publicKey,
    isoBase64URL.toBuffer(
      'pAEDAzn__iBZAQCzl_wD24PZ5z-po2FrwoQVdd13got_CkL8p4B_NvJBC5OwAYKDilii_wj-0CA8ManbpSInx9Tdnz6t91OhudwUT0-W_BHSLK_MqFcjZWrR5LYVmVpz1EgH3DrOTra4AlogEq2D2CYktPrPe7joE-oT3vAYXK8vzQDLRyaxI_Z1qS4KLlLCdajW8PGpw1YRjMDw6s69GZU8mXkgNPMCUh1TZ1bnCvJTO9fnmLjDjqdQGRU4bWo8tFjCL8g1-2WD_2n0-twt6n-Uox5VnR1dQJG4awMlanBCkGGpOb3WBDQ8K10YJJ2evPhJKGJahBvu2Dxmq6pLCAXCv0ma3EHj-PmDIUMBAAE',
    ),
  );
  assertEquals(
    verification.registrationInfo?.credential.id,
    'oELnad0f6-g2BtzEn_78iLNoubarlq0xFtOtAMXnflU',
  );
  assertEquals(
    verification.registrationInfo?.origin,
    'https://dev.dontneeda.pw',
  );
  assertEquals(verification.registrationInfo?.rpID, 'dev.dontneeda.pw');

  mockDate.restore();
});

Deno.test('should validate Android-Key response', async () => {
  const expectedChallenge = '14e0d1b6-9c36-4849-aeec-ea64676449ef';
  const verification = await verifyRegistrationResponse({
    response: {
      id: 'PPa1spYTB680cQq5q6qBtFuPLLdG1FQ73EastkT8n0o',
      rawId: 'PPa1spYTB680cQq5q6qBtFuPLLdG1FQ73EastkT8n0o',
      response: {
        attestationObject:
          'o2NmbXRrYW5kcm9pZC1rZXlnYXR0U3RtdKNjYWxnJmNzaWdYRjBEAiBzpQmnQw6jn-V33XTmlvkw4wyUW-CbyYd5Bltvl_8oHwIgY05YGCJIawM1INNQg4cshJKi847UVUBURLNkTd-BC2hjeDVjglkDGjCCAxYwggK9oAMCAQICAQEwCgYIKoZIzj0EAwIwgeQxRTBDBgNVBAMMPEZBS0UgQW5kcm9pZCBLZXlzdG9yZSBTb2Z0d2FyZSBBdHRlc3RhdGlvbiBJbnRlcm1lZGlhdGUgRkFLRTExMC8GCSqGSIb3DQEJARYiY29uZm9ybWFuY2UtdG9vbHNAZmlkb2FsbGlhbmNlLm9yZzEWMBQGA1UECgwNRklETyBBbGxpYW5jZTEiMCAGA1UECwwZQXV0aGVudGljYXRvciBBdHRlc3RhdGlvbjELMAkGA1UEBhMCVVMxCzAJBgNVBAgMAk1ZMRIwEAYDVQQHDAlXYWtlZmllbGQwIBcNNzAwMjAxMDAwMDAwWhgPMjA5OTAxMzEyMzU5NTlaMCkxJzAlBgNVBAMMHkZBS0UgQW5kcm9pZCBLZXlzdG9yZSBLZXkgRkFLRTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABEjCq7woGNN_42rbaqMgJvz0nuKTWNRrR29lMX3J239o6IcAXqPJPIjSrClHDAmbJv_EShYhYq0R9-G3k744n7ajggEWMIIBEjALBgNVHQ8EBAMCB4AwgeEGCisGAQQB1nkCAREEgdIwgc8CAQIKAQACAQEKAQAEIEwhPC-SlsMm-UdaXBdqAIDXqyRDtjXSeja589CMqyF2BAAwab-FPQgCBgFe0-PPoL-FRVkEVzBVMS8wLQQoY29tLmFuZHJvaWQua2V5c3RvcmUuYW5kcm9pZGtleXN0b3JlZGVtbwIBATEiBCB0z8tQdIj1KRCFkcelBZGfMncy-8HYA1Jq6pgABtLYmDAyoQUxAwIBAqIDAgEDowQCAgEApQUxAwIBBKoDAgEBv4N4AwIBAr-FPgMCAQC_hT8CBQAwHwYDVR0jBBgwFoAUo9KqLO8NjPIkAtUctGC8v2pbJBQwCgYIKoZIzj0EAwIDRwAwRAIgHl4jYMq7nEV6pcuXJFNOsZHSX5Zn1UDy6RI9zsDR-C4CICNfJrQW1jyEuRUM1xR8VmKjkjIa2W22Z7NdyZz1CQq-WQMYMIIDFDCCArqgAwIBAgIBAjAKBggqhkjOPQQDAjCB3DE9MDsGA1UEAww0RkFLRSBBbmRyb2lkIEtleXN0b3JlIFNvZnR3YXJlIEF0dGVzdGF0aW9uIFJvb3QgRkFLRTExMC8GCSqGSIb3DQEJARYiY29uZm9ybWFuY2UtdG9vbHNAZmlkb2FsbGlhbmNlLm9yZzEWMBQGA1UECgwNRklETyBBbGxpYW5jZTEiMCAGA1UECwwZQXV0aGVudGljYXRvciBBdHRlc3RhdGlvbjELMAkGA1UEBhMCVVMxCzAJBgNVBAgMAk1ZMRIwEAYDVQQHDAlXYWtlZmllbGQwHhcNMTkwNDI1MDU0OTMyWhcNNDYwOTEwMDU0OTMyWjCB5DFFMEMGA1UEAww8RkFLRSBBbmRyb2lkIEtleXN0b3JlIFNvZnR3YXJlIEF0dGVzdGF0aW9uIEludGVybWVkaWF0ZSBGQUtFMTEwLwYJKoZIhvcNAQkBFiJjb25mb3JtYW5jZS10b29sc0BmaWRvYWxsaWFuY2Uub3JnMRYwFAYDVQQKDA1GSURPIEFsbGlhbmNlMSIwIAYDVQQLDBlBdXRoZW50aWNhdG9yIEF0dGVzdGF0aW9uMQswCQYDVQQGEwJVUzELMAkGA1UECAwCTVkxEjAQBgNVBAcMCVdha2VmaWVsZDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABKtQYStiTRe7w7UbBEk7BUkLjB-LnbzzebLe3KB8UqHXtg3TIXXcK37dvCbbCNVfhvZxtpTcME2kooqMTgOm9cejYzBhMA8GA1UdEwEB_wQFMAMBAf8wDgYDVR0PAQH_BAQDAgKEMB0GA1UdDgQWBBSj0qos7w2M8iQC1Ry0YLy_alskFDAfBgNVHSMEGDAWgBRSmhsy4FaqzVEP71-ANwaL8pEjHTAKBggqhkjOPQQDAgNIADBFAiEAsW8uQC-0es5tOY3w_T7IshPj3o__B5IQRsHq8IlZKH0CIG75Q6isJ4twXhaLE4b0TkuLadd7i4zarqZsoaSWXy75aGF1dGhEYXRhWKQ93EcQ6cCIsinbqJ1WMiC7Ofcimv9GWwplaxr7mor4oEEAAABsVQ5LVKpHQJ-alRq3bBMBMQAgPPa1spYTB680cQq5q6qBtFuPLLdG1FQ73EastkT8n0qlAQIDJiABIVggSMKrvCgY03_jattqoyAm_PSe4pNY1GtHb2Uxfcnbf2giWCDohwBeo8k8iNKsKUcMCZsm_8RKFiFirRH34beTvjiftg',
        clientDataJSON:
          'eyJvcmlnaW4iOiJodHRwczovL2Rldi5kb250bmVlZGEucHciLCJjaGFsbGVuZ2UiOiIxNGUwZDFiNi05YzM2LTQ4NDktYWVlYy1lYTY0Njc2NDQ5ZWYiLCJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIn0',
        transports: [],
      },
      type: 'public-key',
      clientExtensionResults: {},
    },
    expectedChallenge,
    expectedOrigin: 'https://dev.dontneeda.pw',
    expectedRPID: 'dev.dontneeda.pw',
    requireUserVerification: false,
  });

  assert(verification.verified);
  assertEquals(verification.registrationInfo?.fmt, 'android-key');
  assertEquals(verification.registrationInfo?.credential.counter, 108);
  assertEquals(
    verification.registrationInfo?.credential.publicKey,
    isoBase64URL.toBuffer(
      'pQECAyYgASFYIEjCq7woGNN_42rbaqMgJvz0nuKTWNRrR29lMX3J239oIlgg6IcAXqPJPIjSrClHDAmbJv_EShYhYq0R9-G3k744n7Y',
    ),
  );
  assertEquals(
    verification.registrationInfo?.credential.id,
    'PPa1spYTB680cQq5q6qBtFuPLLdG1FQ73EastkT8n0o',
  );
  assertEquals(
    verification.registrationInfo?.origin,
    'https://dev.dontneeda.pw',
  );
  assertEquals(verification.registrationInfo?.rpID, 'dev.dontneeda.pw');
});

Deno.test('should support multiple possible origins', async () => {
  const verification = await verifyRegistrationResponse({
    response: attestationNone,
    expectedChallenge: attestationNoneChallenge,
    expectedOrigin: ['https://dev.dontneeda.pw', 'https://different.address'],
    expectedRPID: 'dev.dontneeda.pw',
  });

  assert(verification.verified);
  assertEquals(
    verification.registrationInfo?.origin,
    'https://dev.dontneeda.pw',
  );
  assertEquals(verification.registrationInfo?.rpID, 'dev.dontneeda.pw');
});

Deno.test('should not set RPID in registrationInfo when not expected', async () => {
  const verification = await verifyRegistrationResponse({
    response: attestationNone,
    expectedChallenge: attestationNoneChallenge,
    expectedOrigin: 'https://dev.dontneeda.pw',
    expectedRPID: undefined,
  });

  assert(verification.verified);
  assertEquals(verification.registrationInfo?.rpID, undefined);
});

Deno.test('should throw an error if origin not in list of expected origins', async () => {
  await assertRejects(
    () =>
      verifyRegistrationResponse({
        response: attestationNone,
        expectedChallenge: attestationNoneChallenge,
        expectedOrigin: ['https://different.address'],
        expectedRPID: 'dev.dontneeda.pw',
      }),
    Error,
    'Unexpected response origin',
  );
});

Deno.test('should support multiple possible RP IDs', async () => {
  const verification = await verifyRegistrationResponse({
    response: attestationNone,
    expectedChallenge: attestationNoneChallenge,
    expectedOrigin: 'https://dev.dontneeda.pw',
    expectedRPID: ['dev.dontneeda.pw', 'simplewebauthn.dev'],
  });

  assert(verification.verified);
});

Deno.test('should throw an error if RP ID not in list of possible RP IDs', async () => {
  await assertRejects(
    () =>
      verifyRegistrationResponse({
        response: attestationNone,
        expectedChallenge: attestationNoneChallenge,
        expectedOrigin: 'https://dev.dontneeda.pw',
        expectedRPID: ['simplewebauthn.dev'],
      }),
    Error,
    'Unexpected RP ID',
  );
});

Deno.test('should pass verification if custom challenge verifier returns true', async () => {
  const verification = await verifyRegistrationResponse({
    response: {
      id:
        'AUywDsPYEOoucI3-o-jB1J6Kt6QAxLMa1WwFKj1bNi4pAakWAsZX-pJ4gAeDmocL7SXnl8vzUfLkfrOGIVmds1RhjU1DYIWlxcGhAA',
      rawId:
        'AUywDsPYEOoucI3-o-jB1J6Kt6QAxLMa1WwFKj1bNi4pAakWAsZX-pJ4gAeDmocL7SXnl8vzUfLkfrOGIVmds1RhjU1DYIWlxcGhAA',
      response: {
        attestationObject:
          'o2NmbXRmcGFja2VkZ2F0dFN0bXSiY2FsZyZjc2lnWEcwRQIhAPgoy3sxIeUvN9Mo8twyIQb9hXDHxQ2urIaEq14u6vNHAiB8ltlCippsMIIsh6AqMoZlUH_BH0bXT1xsN2zKoCEy72hhdXRoRGF0YVjQSZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2NFYfWYqK3OAAI1vMYKZIsLJfHwVQMATAFMsA7D2BDqLnCN_qPowdSeirekAMSzGtVsBSo9WzYuKQGpFgLGV_qSeIAHg5qHC-0l55fL81Hy5H6zhiFZnbNUYY1NQ2CFpcXBoQClAQIDJiABIVggPzMMB0nPKu9zvu6tvvyaP7MlGKJi4zazYQw5kyCjGykiWCCyHxcnMCwcj4llYwRY-MedgOCQzcz_TgKeabY4yFQyrA',
        clientDataJSON:
          'eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiZXlKaFkzUjFZV3hEYUdGc2JHVnVaMlVpT2lKNFVuTlpaRU5SZGpWWFdrOXhiWGhTWldsYWJEWkRPWEUxVTJaeVdtNWxOR3hPVTNJNVVWWjBVR2xuSWl3aVlYSmlhWFJ5WVhKNVJHRjBZU0k2SW1GeVltbDBjbUZ5ZVVSaGRHRkdiM0pUYVdkdWFXNW5JbjAiLCJvcmlnaW4iOiJodHRwOi8vbG9jYWxob3N0OjgwMDAiLCJjcm9zc09yaWdpbiI6ZmFsc2V9',
        transports: ['internal'],
      },
      type: 'public-key',
      clientExtensionResults: {},
    },
    expectedChallenge: (challenge: string) => {
      const parsedChallenge: {
        actualChallenge: string;
        arbitraryData: string;
      } = JSON.parse(
        isoBase64URL.toUTF8String(challenge),
      );
      return parsedChallenge.actualChallenge ===
        'xRsYdCQv5WZOqmxReiZl6C9q5SfrZne4lNSr9QVtPig';
    },
    expectedOrigin: 'http://localhost:8000',
    expectedRPID: 'localhost',
  });

  assert(verification.verified);
});

Deno.test('should fail verification if custom challenge verifier returns false', async () => {
  await assertRejects(
    () =>
      verifyRegistrationResponse({
        response: attestationNone,
        expectedChallenge: (challenge: string) => challenge === 'thisWillneverMatch',
        expectedOrigin: 'https://dev.dontneeda.pw',
        expectedRPID: 'dev.dontneeda.pw',
      }),
    Error,
    'Custom challenge verifier returned false',
  );
});

Deno.test('should pass verification if custom challenge verifier returns a Promise that resolves with true', async () => {
  const verification = await verifyRegistrationResponse({
    response: {
      id:
        'AUywDsPYEOoucI3-o-jB1J6Kt6QAxLMa1WwFKj1bNi4pAakWAsZX-pJ4gAeDmocL7SXnl8vzUfLkfrOGIVmds1RhjU1DYIWlxcGhAA',
      rawId:
        'AUywDsPYEOoucI3-o-jB1J6Kt6QAxLMa1WwFKj1bNi4pAakWAsZX-pJ4gAeDmocL7SXnl8vzUfLkfrOGIVmds1RhjU1DYIWlxcGhAA',
      response: {
        attestationObject:
          'o2NmbXRmcGFja2VkZ2F0dFN0bXSiY2FsZyZjc2lnWEcwRQIhAPgoy3sxIeUvN9Mo8twyIQb9hXDHxQ2urIaEq14u6vNHAiB8ltlCippsMIIsh6AqMoZlUH_BH0bXT1xsN2zKoCEy72hhdXRoRGF0YVjQSZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2NFYfWYqK3OAAI1vMYKZIsLJfHwVQMATAFMsA7D2BDqLnCN_qPowdSeirekAMSzGtVsBSo9WzYuKQGpFgLGV_qSeIAHg5qHC-0l55fL81Hy5H6zhiFZnbNUYY1NQ2CFpcXBoQClAQIDJiABIVggPzMMB0nPKu9zvu6tvvyaP7MlGKJi4zazYQw5kyCjGykiWCCyHxcnMCwcj4llYwRY-MedgOCQzcz_TgKeabY4yFQyrA',
        clientDataJSON:
          'eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiZXlKaFkzUjFZV3hEYUdGc2JHVnVaMlVpT2lKNFVuTlpaRU5SZGpWWFdrOXhiWGhTWldsYWJEWkRPWEUxVTJaeVdtNWxOR3hPVTNJNVVWWjBVR2xuSWl3aVlYSmlhWFJ5WVhKNVJHRjBZU0k2SW1GeVltbDBjbUZ5ZVVSaGRHRkdiM0pUYVdkdWFXNW5JbjAiLCJvcmlnaW4iOiJodHRwOi8vbG9jYWxob3N0OjgwMDAiLCJjcm9zc09yaWdpbiI6ZmFsc2V9',
        transports: ['internal'],
      },
      type: 'public-key',
      clientExtensionResults: {},
    },
    expectedChallenge: (challenge: string) => {
      const parsedChallenge: {
        actualChallenge: string;
        arbitraryData: string;
      } = JSON.parse(
        isoBase64URL.toUTF8String(challenge),
      );
      return Promise.resolve(
        parsedChallenge.actualChallenge ===
          'xRsYdCQv5WZOqmxReiZl6C9q5SfrZne4lNSr9QVtPig',
      );
    },
    expectedOrigin: 'http://localhost:8000',
    expectedRPID: 'localhost',
  });

  assert(verification.verified);
});

Deno.test('should fail verification if custom challenge verifier returns a Promise that resolves with false', async () => {
  await assertRejects(
    () =>
      verifyRegistrationResponse({
        response: attestationNone,
        expectedChallenge: (challenge: string) =>
          Promise.resolve(challenge === 'thisWillneverMatch'),
        expectedOrigin: 'https://dev.dontneeda.pw',
        expectedRPID: 'dev.dontneeda.pw',
      }),
    Error,
    'Custom challenge verifier returned false',
  );
});

Deno.test('should fail verification if custom challenge verifier returns a Promise that rejects', async () => {
  await assertRejects(
    () =>
      verifyRegistrationResponse({
        response: attestationNone,
        expectedChallenge: () => Promise.reject(new Error('rejected')),
        expectedOrigin: 'https://dev.dontneeda.pw',
        expectedRPID: 'dev.dontneeda.pw',
      }),
    Error,
    'rejected',
  );
});

Deno.test('should return credential backup info', async () => {
  const verification = await verifyRegistrationResponse({
    response: attestationNone,
    expectedChallenge: attestationNoneChallenge,
    expectedOrigin: 'https://dev.dontneeda.pw',
    expectedRPID: 'dev.dontneeda.pw',
  });

  assertEquals(
    verification.registrationInfo?.credentialDeviceType,
    'singleDevice',
  );
  assertEquals(verification.registrationInfo?.credentialBackedUp, false);
});

Deno.test('should return passkey provider metadata for a credential AAGUID', async () => {
  const providerMetadata: ProviderMetadata = { friendlyNames: { en: 'Test Provider' } };
  using mockGetProviderMetadata = stub(
    MetadataService,
    'getProviderMetadata',
    resolvesNext([providerMetadata]),
  );

  const verification = await verifyRegistrationResponse({
    response: attestationNone,
    expectedChallenge: attestationNoneChallenge,
    expectedOrigin: 'https://dev.dontneeda.pw',
    expectedRPID: 'dev.dontneeda.pw',
  });

  assert(verification.verified);
  assertEquals(verification.registrationInfo?.passkeyProviderMetadata, providerMetadata);
  // Metadata is looked up with the same AAGUID string that's returned in `registrationInfo`
  assertSpyCalls(mockGetProviderMetadata, 1);
  assertSpyCall(mockGetProviderMetadata, 0, {
    args: [verification.registrationInfo.aaguid],
  });
});

Deno.test('should not return passkey provider metadata when none exists for the AAGUID', async () => {
  using _mockGetProviderMetadata = stub(
    MetadataService,
    'getProviderMetadata',
    resolvesNext([undefined]),
  );
  using _mockGetConvenienceProviderMetadata = stub(
    ConvenienceMetadataService,
    'getProviderMetadata',
    resolvesNext([undefined]),
  );

  const verification = await verifyRegistrationResponse({
    response: attestationNone,
    expectedChallenge: attestationNoneChallenge,
    expectedOrigin: 'https://dev.dontneeda.pw',
    expectedRPID: 'dev.dontneeda.pw',
  });

  assert(verification.verified);
  assertEquals(verification.registrationInfo?.passkeyProviderMetadata, undefined);
});

Deno.test('should fall back to ConvenienceMetadataService for passkey provider metadata when MetadataService has none', async () => {
  const providerMetadata: ProviderMetadata = { friendlyNames: { en: 'Convenience MDS Provider' } };
  using mockGetProviderMetadata = stub(
    MetadataService,
    'getProviderMetadata',
    resolvesNext([undefined]),
  );
  using mockGetConvenienceProviderMetadata = stub(
    ConvenienceMetadataService,
    'getProviderMetadata',
    resolvesNext([providerMetadata]),
  );

  const verification = await verifyRegistrationResponse({
    response: attestationNone,
    expectedChallenge: attestationNoneChallenge,
    expectedOrigin: 'https://dev.dontneeda.pw',
    expectedRPID: 'dev.dontneeda.pw',
  });

  assert(verification.verified);
  assertEquals(verification.registrationInfo?.passkeyProviderMetadata, providerMetadata);
  // MDS is tried first, then Convenience MDS, both with the AAGUID string in `registrationInfo`
  assertSpyCalls(mockGetProviderMetadata, 1);
  assertSpyCalls(mockGetConvenienceProviderMetadata, 1);
  assertSpyCall(mockGetConvenienceProviderMetadata, 0, {
    args: [verification.registrationInfo.aaguid],
  });
});

Deno.test('should prefer MDS over Convenience MDS for passkey provider metadata', async () => {
  const mdsMetadata: ProviderMetadata = { friendlyNames: { en: 'MDS Provider' } };
  const convenienceMetadata: ProviderMetadata = {
    friendlyNames: { en: 'Convenience MDS Provider' },
  };
  using _mockGetProviderMetadata = stub(
    MetadataService,
    'getProviderMetadata',
    resolvesNext([mdsMetadata]),
  );
  using mockGetConvenienceProviderMetadata = stub(
    ConvenienceMetadataService,
    'getProviderMetadata',
    resolvesNext([convenienceMetadata]),
  );

  const verification = await verifyRegistrationResponse({
    response: attestationNone,
    expectedChallenge: attestationNoneChallenge,
    expectedOrigin: 'https://dev.dontneeda.pw',
    expectedRPID: 'dev.dontneeda.pw',
  });

  assert(verification.verified);
  assertEquals(verification.registrationInfo?.passkeyProviderMetadata, mdsMetadata);
  // There's no need to consult Convenience MDS when MDS already had an answer
  assertSpyCalls(mockGetConvenienceProviderMetadata, 0);
});

Deno.test('should return authenticator extension output', async () => {
  const verification = await verifyRegistrationResponse({
    response: {
      id: 'E_Pko4wN1BXE23S0ftN3eQ',
      rawId: 'E_Pko4wN1BXE23S0ftN3eQ',
      response: {
        attestationObject:
          'o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVkBag11_MVj_ad52y40PupImIh1i3hUnUk6T9vqHNlqoxzExQAAAAAAAAAAAAAAAAAAAAAAAAAAABAT8-SjjA3UFcTbdLR-03d5pQECAyYgASFYIJIkX8fs9wjKUv5HWBUop--6ig4Szsxj8gBgJJmaX-_5IlggJ5XVdjUfCMlVlUZuHJRxCLFLzZCeK8Fg3l6OLfAIHnKhbGRldmljZVB1YktleaVjZHBrWE2lAQIDJiABIVggmRqr7Z3kJxqe3q2IBvncltbczQxHYlOlUQSJ7IN5vlsiWCCglzz97bt54n_vTudIFnP7MxJQTdylQ0z9I0MdatKe2mNzaWdYRzBFAiEA77OAdL0VuMgs8J-H-8b7PHFp6k8YBrfpCTc3QwI0W3oCICtxEwQHMaDnJ9M41IVChjzmWICqeeXqdArIzNlDR5iOZW5vbmNlQGVzY29wZUEAZmFhZ3VpZFAAAAAAAAAAAAAAAAAAAAAA',
        clientDataJSON:
          'eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiQXJrcmxfRnhfTXZjSl9lSXFDVFE3LXRiRVNJ' +
          'U1IxNC1weVBSaDBLLTFBOCIsIm9yaWdpbiI6ImFuZHJvaWQ6YXBrLWtleS1oYXNoOmd4N3NxX3B4aHhocklRZEx5' +
          'ZkcwcHhLd2lKN2hPazJESlE0eHZLZDQzOFEiLCJhbmRyb2lkUGFja2FnZU5hbWUiOiJjb20uZmlkby5leGFtcGxl' +
          'LmZpZG8yYXBpZXhhbXBsZSJ9',
        transports: [],
      },
      clientExtensionResults: {},
      type: 'public-key',
    },
    expectedChallenge: 'Arkrl_Fx_MvcJ_eIqCTQ7-tbESISR14-pyPRh0K-1A8',
    expectedOrigin: 'android:apk-key-hash:gx7sq_pxhxhrIQdLyfG0pxKwiJ7hOk2DJQ4xvKd438Q',
    expectedRPID: 'try-webauthn.appspot.com',
  });

  assertObjectMatch(
    verification.registrationInfo!.authenticatorExtensionResults!,
    {
      devicePubKey: {
        dpk: isoUint8Array.fromHex(
          'A5010203262001215820991AABED9DE4271A9EDEAD8806F9DC96D6DCCD0C476253A5510489EC8379BE5B225820A0973CFDEDBB79E27FEF4EE7481673FB3312504DDCA5434CFD23431D6AD29EDA',
        ),
        sig: isoUint8Array.fromHex(
          '3045022100EFB38074BD15B8C82CF09F87FBC6FB3C7169EA4F1806B7E90937374302345B7A02202B7113040731A0E727D338D48542863CE65880AA79E5EA740AC8CCD94347988E',
        ),
        nonce: isoUint8Array.fromHex(''),
        scope: isoUint8Array.fromHex('00'),
        aaguid: isoUint8Array.fromHex('00000000000000000000000000000000'),
      },
    },
  );
});

Deno.test('should verify FIDO U2F attestation that specifies SHA-1 in its leaf cert public key', async () => {
  const verification = await verifyRegistrationResponse({
    response: {
      id: '7wQcUWO9gG6mi2IktoZUogs8opnghY01DPYwaerMZms',
      rawId: '7wQcUWO9gG6mi2IktoZUogs8opnghY01DPYwaerMZms',
      response: {
        attestationObject:
          'o2NmbXRoZmlkby11MmZnYXR0U3RtdKJjc2lnWEgwRgIhAN2iKnT1qcZPVab9eiXw6kmMqAsCjR8FMdx8DWCfc6h1AiEA8Hp4Fv2eWsokC8g3sL3tEgNEpsopz-G7l30-czGkuvBjeDVjgVkELzCCBCswggIToAMCAQICAQEwDQYJKoZIhvcNAQEFBQAwgaExGDAWBgNVBAMMD0ZJRE8yIFRFU1QgUk9PVDExMC8GCSqGSIb3DQEJARYiY29uZm9ybWFuY2UtdG9vbHNAZmlkb2FsbGlhbmNlLm9yZzEWMBQGA1UECgwNRklETyBBbGxpYW5jZTEMMAoGA1UECwwDQ1dHMQswCQYDVQQGEwJVUzELMAkGA1UECAwCTVkxEjAQBgNVBAcMCVdha2VmaWVsZDAeFw0xODAzMTYxNDM1MjdaFw0yODAzMTMxNDM1MjdaMIGsMSMwIQYDVQQDDBpGSURPMiBCQVRDSCBLRVkgcHJpbWUyNTZ2MTExMC8GCSqGSIb3DQEJARYiY29uZm9ybWFuY2UtdG9vbHNAZmlkb2FsbGlhbmNlLm9yZzEWMBQGA1UECgwNRklETyBBbGxpYW5jZTEMMAoGA1UECwwDQ1dHMQswCQYDVQQGEwJVUzELMAkGA1UECAwCTVkxEjAQBgNVBAcMCVdha2VmaWVsZDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABE86Xl6rbB-8rpf232RJlnYse-9yAEAqdsbyMPZVbxeqmZtZf8S_UIqvjp7wzQE_Wrm9J5FL8IBDeMvMsRuJtUajLDAqMAkGA1UdEwQCMAAwHQYDVR0OBBYEFFZN98D4xlW2oR9sTRnzv0Hi_QF5MA0GCSqGSIb3DQEBBQUAA4ICAQCPv4yN9RQfvCdl8cwVzLiOGIPrwLatOwARyap0KVJrfJaTs5rydAjinMLav-26bIElQSdus4Z8lnJtavFdGW8VLzdpB_De57XiBp_giTiZBwyCPiG4h-Pk1EAiY7ggednblFi9HxlcNkddyelfiu1Oa9Dlgc5rZsMIkVU4IFW4w6W8dqKhgMM7qRt0ZgRQ19TPdrN7YMsJy6_nujWWpecmXUvFW5SRo7MA2W3WPkKG6Ngwjer8b5-U1ZLpAB4gK46QQaQJrkHymudr6kgmEaUwpue30FGdXNZ9vTrLw8NcfXJMh_I__V4JNABvjJUPUXYN4Qm-y5Ej7wv82A3ktgo_8hcOjlmoZ5yEcDureFLS7kQJC64z9U-55NM7tcIcI-2BMLb2uOZ4lloeq3coP0mZX7KYd6PzGTeQ8Cmkq1GhDum_p7phCx-Rlo44j4H4DypCKH_g-NMWilBQaTSc6K0JAGQiVrh710aQWVhVYf1ITZRoV9Joc9shZQa7o2GvQYLyJHSfCnqJOqnwJ_q-RBBV3EiPLxmOzhBdNUCl1abvPhVtLksbUPfdQHBQ-io70edZe3utb4rFIHboWUSKvW2M3giMZyuSYZt6PzSRNmzqdjZlcFXuJI7iV_O8KNwWuNW14MCKXYi1sliYUhz5iSP9Ym0U2eVzvdsWzz0p55F6xWhhdXRoRGF0YVikSZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2NBAAAAAgAAAAAAAAAAAAAAAAAAAAAAIO8EHFFjvYBupotiJLaGVKILPKKZ4IWNNQz2MGnqzGZrpQECAyYgASFYIMmWvjddCcHDGxX5F8qRMl1FccFW5R8VQuZOTey6LqA8IlggZLJ8OVPsX-NPDEUjyjzkV1YLW8Nglp1Ea4qgb2n-O88',
        clientDataJSON:
          'eyJvcmlnaW4iOiJodHRwOi8vbG9jYWxob3N0OjgwMDAiLCJjaGFsbGVuZ2UiOiJ3SjZtclpua2I2OUdENWQ5X2ZVejktTmdSSEUwejEwcXVYVUJTYTl4SzVvIiwidHlwZSI6IndlYmF1dGhuLmNyZWF0ZSJ9',
        transports: [],
      },
      clientExtensionResults: {},
      type: 'public-key',
    },
    expectedChallenge: 'wJ6mrZnkb69GD5d9_fUz9-NgRHE0z10quXUBSa9xK5o',
    expectedOrigin: 'http://localhost:8000',
    expectedRPID: 'localhost',
    requireUserVerification: false,
  });

  assert(verification.verified);
});

Deno.test('should verify Packed attestation with RSA-PSS SHA-256 public key', async () => {
  const verification = await verifyRegistrationResponse({
    response: {
      id: 'n_dmFmW9UL7678vS4A3XSQLXvxWjefEkYVzEB5cNc_Q',
      rawId: 'n_dmFmW9UL7678vS4A3XSQLXvxWjefEkYVzEB5cNc_Q',
      response: {
        attestationObject:
          'o2NmbXRmcGFja2VkZ2F0dFN0bXSiY2FsZzgkY3NpZ1kBAEaJQ9f_DWVWGJMJrHymDCRP7v2cOzeEA8Z1IUsd4GTq65qqg2khO05tKe6QK_NvpWbiLCRJ2E9QiMUu3xGTl7RIrIRp4T2WCjk5tLbLNwsHuFAPyjcuvIlcX2ZsKNL27tTroIz_zbzDk07vf0jhghoS3ec-qKrSZQ-B0ULgyDJf0omzgDRlH6uon7mErtunes9hVDUTn9pG9UJSL-jDptoJyu87NnBFGnlpu-Iur1lMKIEW27m5E7wYxF7IqIF2lylZGqXxh7ji93Bs7Hhik6y1T9KiGmn58rrYMxmBXzprxNQMF7rJxXbSZ9ZfjaZYamMDaoKDyKEhfAiOHXCm8AVoYXV0aERhdGFZAWZJlg3liA6MaHQ0Fw9kdmBbj-SuuaKGMseZXPO6gx2XY0EAAAB1qWxJcH1fTWqB93Yyt64CQAAgn_dmFmW9UL7678vS4A3XSQLXvxWjefEkYVzEB5cNc_SkAQMDOCQgWQEArEwu_kUDitzDgKOTthwbNnBGfGeUEwv8ksLGvqyRbTNClHnrR9fpaffqQeNor3ndNSReFnZ_3i468d677NMJC4-qoLKu7JP2FIDpt2reDCxg7-XvsaCcDIOucvKR-KIKg9CGiNpkHMhq2auXc4aqYrRjRyuoNYkzpWGENn34govaQQqC5Gdc0yHSeFJLrc9rbQoxMiZY1Ujpe3p9me0VXL4QdNmH_NlnzRclt38Rl8HqQOhrLo6rJOuRc_Ws-BjT0xh8HL8STgTxwb9aKquFkPxylztEy4TAgmOsFv-ukfGwbGO4fszqQKtpsf5-ulO8mfszgY1VrCLmuDzBzdGsdSFDAQAB',
        clientDataJSON:
          'eyJvcmlnaW4iOiJodHRwOi8vbG9jYWxob3N0OjgwMDAiLCJjaGFsbGVuZ2UiOiI0MHZfaXpNcHpYLUxPTklHekdxMFlieER3TUtNZmRfWHhRenBlNld2NjRZIiwidHlwZSI6IndlYmF1dGhuLmNyZWF0ZSJ9',
        transports: [],
      },
      clientExtensionResults: {},
      type: 'public-key',
    },
    expectedChallenge: '40v_izMpzX-LONIGzGq0YbxDwMKMfd_XxQzpe6Wv64Y',
    expectedOrigin: 'http://localhost:8000',
    expectedRPID: 'localhost',
    requireUserVerification: false,
    supportedAlgorithmIDs: [COSEALG.PS256],
  });

  assert(verification.verified);
});

Deno.test('should verify Packed attestation with RSA-PSS SHA-384 public key', async () => {
  const verification = await verifyRegistrationResponse({
    response: {
      id: 'BCwirFmTkTdTUjVqn_uSy-UOSK-iMBgzpfFunE-Hnb0',
      rawId: 'BCwirFmTkTdTUjVqn_uSy-UOSK-iMBgzpfFunE-Hnb0',
      response: {
        attestationObject:
          'o2NmbXRmcGFja2VkZ2F0dFN0bXSiY2FsZzglY3NpZ1kBAB7Tn5jK2sn5U4SBuxYzmR-Rg6iU5nox23mUxw6c10RsWcCw0h3aSKaon3gcn_Sfy8cov1YSsJVeUy9jVYJSpfQSS9ZMZXD5btGPf_YKH34j9YSGyTyutquZRxJ01mou2krDIaiXJOGLFpCJfVUBe-ben68MESby_Q2VFA6u3pjayC6Tu_iUJKPwdWPPaJM2P2KwyYtPy2jGIKqn6UFekfHOKpIDInW7QmzZF6JKUXNWqmwddq0vfzBpHlcyCBRDKmbGv667lkOUz9d7h_Lw0ho2HBrqEQuXhfmog5viDsezgHjQ196JZTwIgAO20vWioXiDWwJKjXGUmQxt9OGlQ1doYXV0aERhdGFZAWZJlg3liA6MaHQ0Fw9kdmBbj-SuuaKGMseZXPO6gx2XY0EAAABjBuy6aWZcQpm9f0NUYyTRzQAgBCwirFmTkTdTUjVqn_uSy-UOSK-iMBgzpfFunE-Hnb2kAQMDOCUgWQEApgFt6NaWotNSJIfFKOsdNlOtc7vdG7b78Rrnk7oCyUYg9PFVXRhgwSNAKBwimjeRILxcra5roznykpbcv3RIWNaej-tfxG2KYINh5ts8V2I3R2PgtlgwMfSSH9tv65gAzAFRk7tyizHelODhhNUbMVPMc-qTmnBzZANd06w0PN8xnWgCHPaG2MHZkFAOqiNkL4Kv0PPFbQTpy9HZd9ofdQhpKL71iXU4pMFJSSLG8jhY-HM2EwBM2HBTqb06qDjt6UOThCqCqd-ltNRllKWfstkUKQT0XOB-NpZ88037onupO2qDaMSudwolToh3-muuGAYCSANRS3TcNPuYP-s-6yFDAQAB',
        clientDataJSON:
          'eyJvcmlnaW4iOiJodHRwOi8vbG9jYWxob3N0OjgwMDAiLCJjaGFsbGVuZ2UiOiJwLWphWEhmWUpkbGQ2eTVucklzYTZyblpmNnJnU0MtRm8xcTdBU01VN2s4IiwidHlwZSI6IndlYmF1dGhuLmNyZWF0ZSJ9',
        transports: [],
      },
      clientExtensionResults: {},
      type: 'public-key',
    },
    expectedChallenge: 'p-jaXHfYJdld6y5nrIsa6rnZf6rgSC-Fo1q7ASMU7k8',
    expectedOrigin: 'http://localhost:8000',
    expectedRPID: 'localhost',
    requireUserVerification: false,
    supportedAlgorithmIDs: [COSEALG.PS384],
  });

  assert(verification.verified);
  assertEquals(verification.registrationInfo?.credentialPublicKeyAlgorithm, -38);
});

Deno.test('should enforce CTS check by default', async () => {
  const mockDate = new FakeTime(new Date('2025-06-09T20:40:42.989Z'));

  await assertRejects(async () => {
    await verifyRegistrationResponse({
      response: {
        id:
          'AS_TChPtwkqgPwDxkkF39yjfaPJtKiwMGIY69EV7udG2xaP8hYnjJsPS7VPnUA2xaUZc7dHot5WwYRRoavu7Ais',
        rawId:
          'AS_TChPtwkqgPwDxkkF39yjfaPJtKiwMGIY69EV7udG2xaP8hYnjJsPS7VPnUA2xaUZc7dHot5WwYRRoavu7Ais',
        response: {
          clientDataJSON:
            'eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiWjI5dloyeGxMVzloZFhSb01ud3hNREUyTVRFME1EUTVOREk1T0RRek56YzROak0iLCJvcmlnaW4iOiJodHRwczpcL1wvbG9naW4uYXV0aHJlc3MuaW8iLCJhbmRyb2lkUGFja2FnZU5hbWUiOiJjb20uYW5kcm9pZC5jaHJvbWUifQ',
          attestationObject:
            'o2NmbXRxYW5kcm9pZC1zYWZldHluZXRnYXR0U3RtdKJjdmVyaTI1MjAzNzAyOWhyZXNwb25zZVkf_WV5SmhiR2NpT2lKU1V6STFOaUlzSW5nMVl5STZXeUpOU1VsR1RXcERRMEpDY1dkQmQwbENRV2RKVWtGTEswZFhaRGR0ZFRocE1rTjFNbGs0Tmk5dk1DOVZkMFJSV1VwTGIxcEphSFpqVGtGUlJVeENVVUYzVDNwRlRFMUJhMGRCTVZWRlFtaE5RMVpXVFhoSWFrRmpRbWRPVmtKQmIxUkdWV1IyWWpKa2MxcFRRbFZqYmxaNlpFTkNWRnBZU2pKaFYwNXNZM3BGVFUxQmIwZEJNVlZGUVhoTlJGWXhTVEJOUWpSWVJGUkpNVTFFVVhsUFZFRTBUVVJCTUU1R2IxaEVWRWt4VFVSamVVOUVRVFJOUkVFd1RURnZkMGhVUldKTlFtdEhRVEZWUlVGNFRWTlpXRkl3V2xoT01FeHRSblZhU0VwMllWZFJkVmt5T1hSTlNVbENTV3BCVGtKbmEzRm9hMmxIT1hjd1FrRlJSVVpCUVU5RFFWRTRRVTFKU1VKRFowdERRVkZGUVRGVFJrcE1aR0Y0TTNVcllYRmxaVkJPWWt4NFlqRjJUelEwTWxGRFN5OUROekZCUW5GcWVrNVNWVlp3ZUM5eFRIZ3pSMGhGZDAxTFpVdzNjVVpHVG1WTmVVcExSRW8xU0ZCVk5qQm5NRWw0Tm5BM1FtbFBkbXRFVlhvck1sRnFWalJ3V2pWMU5rMDRVekJtVGpkbGJuaFJjSGhJUWtrdkx6VnhNMUUxY2tGVk1UQkRZMWhZZHpoYVpYVlZRa3BTUW5kMVVscDJiVE0xYlZsWFJsVnZkRmQyWVVSRVNYcGFlWFV6TVdST1MyeExkREJUWWtWMVJubGpaVmRhT0dKaGIzUkNkVWRtYUZveE1HeElSMHRtV0VORFVqWXpkVnBOU0Uxa2NHVjVWa280ZHpkemIxZzJkMnRoZFZwd1lsRTFSMWs0VkRKUWJFbFBlRWxsV2tVeWNWcGtha3RLV2paVFdrOVhTalo0V1VNelduUmFOM2hhUldzMmFEbHlOSEZ0VlN0VVlXSkVOM00zVEhGSFZIWTRTRlF4YjJNNWQyRTRLMmhrTDNNNWRHZFpRbTB4UlROaWJIWTRiVFZZUlhrdlNHbFhTbEpJVVVsRVFWRkJRbTgwU1VOVVZFTkRRV3RyZDBSbldVUldVakJRUVZGSUwwSkJVVVJCWjFkblRVSk5SMEV4VldSS1VWRk5UVUZ2UjBORGMwZEJVVlZHUW5kTlFrMUJkMGRCTVZWa1JYZEZRaTkzVVVOTlFVRjNTRkZaUkZaU01FOUNRbGxGUmtoYU1HWm5OVXhVUTNSYU9HZEhkRmRzZDBkTU1sY3hSbmhRUzAxQ09FZEJNVlZrU1hkUldVMUNZVUZHU25aSlJXSjNPWEZxWVRWTldYaFBhakJVVmxaNlNYWjNPRUpvVFVZMFIwTkRjMGRCVVZWR1FuZEZRa0pHU1hkVlJFRnVRbWRuY2tKblJVWkNVV04zUVZsWlltRklVakJqUkc5MlRESTRkV05IZEhCTWJXUjJZakpqZG1ONU9UTmphbEYyWTJwU1drMURWVWREUTNOSFFWRlZSa0o2UVVOb2FHeHZaRWhTZDA5cE9IWmhVelYzWVRKcmRWb3lPWFphZVRrelkycFJkVmt6U2pCTlFqQkhRVEZWWkVWUlVWZE5RbE5EUlcxR01HUkhWbnBrUXpWb1ltMVNlV0l5Ykd0TWJVNTJZbFJCVkVKblRsWklVMEZGUkVSQlMwMUJaMGRDYldWQ1JFRkZRMEZVUVRKQ1owNVdTRkk0UlV4NlFYUk5RM1ZuUzJGQmJtaHBWbTlrU0ZKM1QyazRkbGw1TlhkaE1tdDFXakk1ZGxwNU9UTmphbEYyV1d0V1UxcHJNVWxSVlZrMVZEQlZkVmt6U25OTlNVbENRbWRaUzB0M1dVSkNRVWhYWlZGSlJVRm5VMEk1ZDFOQ09VRkVlVUZJWTBFelpIcExUa3BZV0RSU1dVWTFOVlY1SzNObFppdEVNR05WVGk5aVFVUnZWVVZ1V1V0TVMzazNlVU52UVVGQlIxZG5UV05PUW5kQlFVSkJUVUZUUkVKSFFXbEZRVGR4VGk5U1ExQk5ia3RLUkZCclIzbExkRUZtWjJVd1ExUmxkV2xHU1ZVM04yMDVLM2MyVTJJMGJqQkRTVkZEYjBZME0zRTNTV052U0hZMU1tZG5TR1l4VG01eE0zWnhVM1IzUWs4MlpHOHZkRkpsTkVGNWExTnRkMEl6UVUxNk4wUXljVVpqVVd4c0wzQlhZbFU0TjNCemJuZHBObGxXWTBSYVpVNTBjV3dyVmsxRUsxUkJNbmRCUVVGQ2JHOUVTRVZQT0VGQlFWRkVRVVZuZDFKblNXaEJTMnd5VFV0YWNVVlNjV1pNWkVwaEt6bERNemRXU0dWTk5rWjFSRlIyVmpkNGRHeDFTR2hWVTBkdFpFRnBSVUZ5VlRVMGRtdFVUR3A2VDI0NEwyODNVVkkwZUN0ek9FWmlkV1JMV1M5a01VUXZiekI0YkZsNGJHVTRkMFJSV1VwTGIxcEphSFpqVGtGUlJVeENVVUZFWjJkRlFrRktOMDFwVVd4M2JqaHJiV1ppWVVKM1NUTmtWakI1Vm5RMWF6WkRMMjlIZUVWaldYQlpTRUZIU2pJMU5saG9lSFZtYTBoaFkzZGFVRkJ4VVdZNU5Fc3dWRWRRVkVKMGJGRmlRVFJoU0doME4wbExPVWRHYTBOdk5IbHVSbHBKTVN0NWNXUjVXbmh6ZW1aU1pVSTFRVXhJTTNoa2NqQnFMMmRhVG5OQlpDdFJSakUwUTBoUGJsWTVOV1pOVVc1dVNXaDFieXQxWWtoVFpVMTNlREJ0ZVcxdGJWUldRVGs0Wm5rMmRYaDBZWFZaVUZocVozZ3JPVGxQVm05U2FYaEtOWGg0VlVkVlRGcEpjaTlHZVRodE1tZEhRMGR0UlU5alMwcExUbmQxUWprMmNYRjJLMVpaZFM5QlZuUTJUMHh0V1RONGIydEdLMmgzWkVZMmNURXZWRkZwYTJGeVFuUjBWVmxSV25Bd1QwZDVhM1pJTVZGelIwMDNSRU12TmpORU0weEtRMFIwV1U0eUsxa3ZkRmdyWm14T2IzazVibXByTTNSSE1GcEplVzB4ZUhKNE1FcDVSSFF5VVRCb1dYUnFTRVpoTDI4M2RrVTlJaXdpVFVsSlJrTjZRME5CZGs5blFYZEpRa0ZuU1ZGbUwwRkdkRTV3TVhWSGNHRjRhQzlyVFVoalZIcFVRVTVDWjJ0eGFHdHBSemwzTUVKQlVYTkdRVVJDU0UxUmMzZERVVmxFVmxGUlIwVjNTbFpWZWtWcFRVTkJSMEV4VlVWRGFFMWFVakk1ZGxveWVHeEpSbEo1WkZoT01FbEdUbXhqYmxwd1dUSldla2xGZUUxUmVrVlZUVUpKUjBFeFZVVkJlRTFNVWpGU1ZFbEdTblppTTFGblZXcEZkMGhvWTA1TmFrMTRUV3BGZWsxRWEzZE5SRUYzVjJoalRrMXFhM2ROYWtsM1RWUlJkMDFFUVhkWGFrRTNUVkZ6ZDBOUldVUldVVkZIUlhkS1ZsVjZSV1ZOUW5kSFFURlZSVU5vVFZaU01qbDJXako0YkVsR1VubGtXRTR3U1VaT2JHTnVXbkJaTWxaNlRWRjNkME5uV1VSV1VWRkVSWGRPV0ZWcVVYZG5aMFZwVFVFd1IwTlRjVWRUU1dJelJGRkZRa0ZSVlVGQk5FbENSSGRCZDJkblJVdEJiMGxDUVZGRGRsUnNSeTk2YkVOck5qUTBPV3RoVnk5RVEyOXBjVzl3TUhCSmQzbGhUamhMVVVkaWMxWXlNSE55TUdJME1qbEtjbEpOVVV4S1ZDODNjMGxTVEhOWVpISldZMEUxTnpjMVZqbFlVUzlHYkZaUVZYTjVSbEZoVjBoRmVHZGhVV0ZtTWxCYWVFNVdhMWxtVkRsVFZEVTNZVGxWWWxZclRsUnNaR051YlhoMmIyOU1iWEJvZHk5VVJuWnNibkJ4TW5KTk1UVjViRWhwY1Roc1IzRm5VWEJTT1M4MlFVeDFiMnh0VjBSV1QxQkdSV2RCYkZSa09WRnZSVmM1WjB4TmRVY3piRTh6TVd4MGMyVnVXbGRVTVd4RFVWTXlVbEpXVTNoWWFqZGpVak15YkZoblUwVnphekZhZWpVM1pWSnNaME5tZVdaQmRsVktWWFJOZERrNE1uTnZUbEl5WkhwUFZrOUxhamw2YkdsbFJuSmlaR1pDV21oNFdraFJiamRKU25WSFkyTmthVXB1UzFSVVpXSkNhbmhOYUZWalZVaHJOako1YkU4M1oyVk1kR0l6U2sxVlltSnVkbE5aUkRKVlFXTnNaM3B5ZDJ4QlowMUNRVUZIYW1kbU5IZG5abk4zUkdkWlJGWlNNRkJCVVVndlFrRlJSRUZuUjBkTlFqQkhRVEZWWkVwUlVWZE5RbEZIUTBOelIwRlJWVVpDZDAxQ1FtZG5ja0puUlVaQ1VXTkVRV3BCVTBKblRsWklVazFDUVdZNFJVTkVRVWRCVVVndlFXZEZRVTFDTUVkQk1WVmtSR2RSVjBKQ1UySjVRa2M0VUdGdk1uVlVSMDFVYnpsRk1WWmplVXc0VUVGWlZFRm1RbWRPVmtoVFRVVkhSRUZYWjBKVWEzSjVjMjFqVW05eVUwTmxSa3d4U20xTVR5OTNhVkpPZUZCcVFUQkNaMmR5UW1kRlJrSlJZMEpCVVZGdlRVTlpkMHBCV1VsTGQxbENRbEZWU0UxQlMwZEhSMmd3WkVoQk5reDVPWEJNYmtKeVlWTTFibUl5T1c1TU0wbDRURzFPZVdSRVFYSkNaMDVXU0ZJNFJVcEVRV2xOUTBOblNIRkJZMmhvY0c5a1NGSjNUMms0ZGxsNU5YZGhNbXQxV2pJNWRscDVPWGxNTTBsNFRHMU9lV0pFUVZSQ1owNVdTRk5CUlVSRVFVdE5RV2RIUW0xbFFrUkJSVU5CVkVGT1FtZHJjV2hyYVVjNWR6QkNRVkZ6UmtGQlQwTkJaMFZCYURKdVJEbFhSRFZ6YTNwVlRFRjRiVWxrZEhoV1dscEdPQzgxZDNRMWFXWkpUVlZCVlZKT1ZuZGFZMHc1ZFhWUGRuSk9WRGMxY0Zab2VUTlpOR1J4T1ZCMFFrUjVTVzFuVkdOSldISnhjRGhGVEd4UlNHSk5SMUl5YjI1RE1YazFhRkpwYjFJelIwY3hTamh4UjBKbE0wSXhSRkY2YmpCeGJ6VkhhM0o0TkdscGFpOWtOblI1YjBkNFpucGtRWFowVUZKUksyczJVR0ZZWVRoTVYyUm9hbkJUTHk5WFJtZFBOazFZVDB0bE5uRlVhV05XYldvMk5GaFpkMnB2UkZGWlRuVlpTSFJEVjFCR2NsYzRhVzFEWkROU01UVklLek5MYkVOdVRUZEdkbEY1WkU1eU1EUk1VRlYwTDB4WlRUaEhXa2hDU25sVmNURnZXSFpGTlZKTFYydHZkekZRZEVod2RXMHpPVGgxUjNsV2VtWXJkblVyTURGcEwyMWtSRkZ3YzJJdlNTOVFVVlk1UWtGS2FXNDVSVEpqWmxsTWJFRnpUbXc1Vm1GVmIxVnBaemx4ZFd4VEsycHJibVJvZEU5VFVXTlhkSGMyTWxsTWRVZHZMM2xKT1dOR05GVlpOSEU1YkZkblRrODNURGxKVmxaSVVXODVORzlEY2t3eFoxSk5TMEZPZEVacllXTk1SRVZEZDBGMVJsTkxkblZvWVRkRVlXNVpOMmhhTjFseFJqWklhMDVzU25wVVFUWlpPVlZTVG5FNVRYaHhTbWhOWlZSa2EyVm1laXR6TVVGa0wxRlpNR1V5VFVoSFoySkZLMjlPWkRSaGQxUmtja1Y0VXpKQ01rVndOM2RqVTJreGIwRXpOSEJKWVVwblVYVlhkVGhHY205alEzTjZjM0ZqSzI5S1YxUnlkekpXVVdkbE9YaG5WVnBWVFZwTVVsZGlSalJxTTBaTFVITldWbWRXS3pkbk9UVlNUa1ZxUjJoRE1VMDRUR0Z6T0hkM05WUXJkVUpRVFV4elUxRnJNa0pTU0dOM1pubEVVakl3T1RKS1JteGtSM1ZCT0UxVlFYSkhUaTl1U0ZSRVpsZGhXVXhKVUVOVmFIZENhSEJaVDJwTGJtazBaVkJNY21Ga2NUZEJSekpSYjBkV2MzcGFkMmRLWlhGTVdFcENaaXRKTm01NWVrWmtNbU0xVDFoTlJ6WTFUbU05SWl3aVRVbEpSbGxxUTBOQ1JYRm5RWGRKUWtGblNWRmtOekJPWWs1ek1pdFNjbkZKVVM5Rk9FWnFWRVJVUVU1Q1oydHhhR3RwUnpsM01FSkJVWE5HUVVSQ1dFMVJjM2REVVZsRVZsRlJSMFYzU2tOU1ZFVmFUVUpqUjBFeFZVVkRhRTFSVWpKNGRsbHRSbk5WTW14dVltbENkV1JwTVhwWlZFVlJUVUUwUjBFeFZVVkRlRTFJVlcwNWRtUkRRa1JSVkVWaVRVSnJSMEV4VlVWQmVFMVRVako0ZGxsdFJuTlZNbXh1WW1sQ1UySXlPVEJKUlU1Q1RVSTBXRVJVU1hkTlJGbDRUMVJCZDAxRVFUQk5iRzlZUkZSSk5FMUVSWGxQUkVGM1RVUkJNRTFzYjNkU2VrVk1UVUZyUjBFeFZVVkNhRTFEVmxaTmVFbHFRV2RDWjA1V1FrRnZWRWRWWkhaaU1tUnpXbE5DVldOdVZucGtRMEpVV2xoS01tRlhUbXhqZVVKTlZFVk5lRVpFUVZOQ1owNVdRa0ZOVkVNd1pGVlZlVUpUWWpJNU1FbEdTWGhOU1VsRFNXcEJUa0puYTNGb2EybEhPWGN3UWtGUlJVWkJRVTlEUVdjNFFVMUpTVU5EWjB0RFFXZEZRWFJvUlVOcGVEZHFiMWhsWWs4NWVTOXNSRFl6YkdGa1FWQkxTRGxuZG13NVRXZGhRMk5tWWpKcVNDODNOazUxT0dGcE5saHNOazlOVXk5cmNqbHlTRFY2YjFGa2MyWnVSbXc1TjNaMVprdHFObUozVTJsV05tNXhiRXR5SzBOTmJuazJVM2h1UjFCaU1UVnNLemhCY0dVMk1tbHRPVTFhWVZKM01VNUZSRkJxVkhKRlZHODRaMWxpUlhaekwwRnRVVE0xTVd0TFUxVnFRalpITURCcU1IVlpUMFJRTUdkdFNIVTRNVWs0UlRORGQyNXhTV2x5ZFRaNk1XdGFNWEVyVUhOQlpYZHVha2g0WjNOSVFUTjVObTFpVjNkYVJISllXV1pwV1dGU1VVMDVjMGh0YTJ4RGFYUkVNemh0TldGblNTOXdZbTlRUjJsVlZTczJSRTl2WjNKR1dsbEtjM1ZDTm1wRE5URXhjSHB5Y0RGYWEybzFXbEJoU3pRNWJEaExSV280UXpoUlRVRk1XRXd6TW1nM1RURmlTM2RaVlVnclJUUkZlazVyZEUxbk5sUlBPRlZ3YlhaTmNsVndjM2xWY1hSRmFqVmpkVWhMV2xCbWJXZG9RMDQyU2pORGFXOXFOazlIWVVzdlIxQTFRV1pzTkM5WWRHTmtMM0F5YUM5eWN6TTNSVTlsV2xaWWRFd3diVGM1V1VJd1pYTlhRM0oxVDBNM1dFWjRXWEJXY1RsUGN6WndSa3hMWTNkYWNFUkpiRlJwY25oYVZWUlJRWE0yY1hwcmJUQTJjRGs0WnpkQ1FXVXJaRVJ4Tm1SemJ6UTVPV2xaU0RaVVMxZ3ZNVmszUkhwcmRtZDBaR2w2YW10WVVHUnpSSFJSUTNZNVZYY3JkM0E1VlRkRVlrZExiMmRRWlUxaE0wMWtLM0IyWlhvM1Z6TTFSV2xGZFdFckszUm5lUzlDUW1wR1JrWjVNMnd6VjBad1R6bExWMmQ2TjNwd2JUZEJaVXRLZERoVU1URmtiR1ZEWm1WWWEydFZRVXRKUVdZMWNXOUpZbUZ3YzFwWGQzQmlhMDVHYUVoaGVESjRTVkJGUkdkbVp6RmhlbFpaT0RCYVkwWjFZM1JNTjFSc1RHNU5VUzh3YkZWVVltbFRkekZ1U0RZNVRVYzJlazh3WWpsbU5rSlJaR2RCYlVRd05ubExOVFp0UkdOWlFscFZRMEYzUlVGQllVOURRVlJuZDJkblJUQk5RVFJIUVRGVlpFUjNSVUl2ZDFGRlFYZEpRbWhxUVZCQ1owNVdTRkpOUWtGbU9FVkNWRUZFUVZGSUwwMUNNRWRCTVZWa1JHZFJWMEpDVkd0eWVYTnRZMUp2Y2xORFpVWk1NVXB0VEU4dmQybFNUbmhRYWtGbVFtZE9Wa2hUVFVWSFJFRlhaMEpTWjJVeVdXRlNVVEpZZVc5c1VVd3pNRVY2VkZOdkx5OTZPVk42UW1kQ1oyZHlRbWRGUmtKUlkwSkJVVkpWVFVaSmQwcFJXVWxMZDFsQ1FsRlZTRTFCUjBkSFYyZ3daRWhCTmt4NU9YWlpNMDUzVEc1Q2NtRlROVzVpTWpsdVRESmtlbU5xUlhkTFVWbEpTM2RaUWtKUlZVaE5RVXRIU0Zkb01HUklRVFpNZVRsM1lUSnJkVm95T1haYWVUbHVZek5KZUV3eVpIcGpha1YxV1ROS01FMUVTVWRCTVZWa1NIZFJjazFEYTNkS05rRnNiME5QUjBsWGFEQmtTRUUyVEhrNWFtTnRkM1ZqUjNSd1RHMWtkbUl5WTNaYU0wNTVUVk01Ym1NelNYaE1iVTU1WWtSQk4wSm5UbFpJVTBGRlRrUkJlVTFCWjBkQ2JXVkNSRUZGUTBGVVFVbENaMXB1WjFGM1FrRm5TWGRFVVZsTVMzZFpRa0pCU0ZkbFVVbEdRWGRKZDBSUldVeExkMWxDUWtGSVYyVlJTVVpCZDAxM1JGRlpTa3R2V2tsb2RtTk9RVkZGVEVKUlFVUm5aMFZDUVVSVGEwaHlSVzl2T1VNd1pHaGxiVTFZYjJnMlpFWlRVSE5xWW1SQ1drSnBUR2M1VGxJemREVlFLMVEwVm5obWNUZDJjV1pOTDJJMVFUTlNhVEZtZVVwdE9XSjJhR1JIWVVwUk0ySXlkRFo1VFVGWlRpOXZiRlZoZW5OaFRDdDVlVVZ1T1Zkd2NrdEJVMDl6YUVsQmNrRnZlVnBzSzNSS1lXOTRNVEU0Wm1WemMyMVliakZvU1ZaM05ERnZaVkZoTVhZeGRtYzBSblkzTkhwUWJEWXZRV2hUY25jNVZUVndRMXBGZERSWGFUUjNVM1I2Tm1SVVdpOURURUZPZURoTVdtZ3hTamRSU2xacU1tWm9UWFJtVkVweU9YYzBlak13V2pJd09XWlBWVEJwVDAxNUszRmtkVUp0Y0haMldYVlNOMmhhVERaRWRYQnplbVp1ZHpCVGEyWjBhSE14T0dSSE9WcExZalU1VldoMmJXRlRSMXBTVm1KT1VYQnpaek5DV214MmFXUXdiRWxMVHpKa01YaHZlbU5zVDNwbmFsaFFXVzkyU2twSmRXeDBlbXROZFRNMGNWRmlPVk42TDNscGJISmlRMmRxT0QwaVhYMC5leUp1YjI1alpTSTZJblpvUmxadE5UbG9NR1JCWVZwNWJVTlZVMnBPZGtJNWJFdHZPSGRVV2t0REsybDVWbWhYZW5kYUwwazlJaXdpZEdsdFpYTjBZVzF3VFhNaU9qRTNORGsxTURFMk5ESTVPRGtzSW1Gd2ExQmhZMnRoWjJWT1lXMWxJam9pWTI5dExtZHZiMmRzWlM1aGJtUnliMmxrTG1kdGN5SXNJbUZ3YTBScFoyVnpkRk5vWVRJMU5pSTZJazlyU2tscWVHeDBhbVpYY1hsMEwwYzVTamRrTVZkblREUjBVUzg0WlRoSlNITTJja1UzWTNGWlkzYzlJaXdpWTNSelVISnZabWxzWlUxaGRHTm9JanBtWVd4elpTd2lZWEJyUTJWeWRHbG1hV05oZEdWRWFXZGxjM1JUYUdFeU5UWWlPbHNpT0ZBeGMxY3dSVkJLWTNOc2R6ZFZlbEp6YVZoTU5qUjNLMDgxTUVWa0sxSkNTVU4wWVhreFp6STBUVDBpWFN3aVltRnphV05KYm5SbFozSnBkSGtpT25SeWRXVXNJbVYyWVd4MVlYUnBiMjVVZVhCbElqb2lRa0ZUU1VNaUxDSmtaWEJ5WldOaGRHbHZia2x1Wm05eWJXRjBhVzl1SWpvaVZHaGxJRk5oWm1WMGVVNWxkQ0JCZEhSbGMzUmhkR2x2YmlCQlVFa2dhWE1nWkdWd2NtVmpZWFJsWkM0Z1NYUWdhWE1nY21WamIyMXRaVzVrWldRZ2RHOGdkWE5sSUhSb1pTQlFiR0Y1SUVsdWRHVm5jbWwwZVNCQlVFazZJR2gwZEhCek9pOHZaeTVqYnk5d2JHRjVMM05oWm1WMGVXNWxkQzEwYVcxbGJHbHVaUzRpZlEuUnpfZklvRjM3SE5CV05Db2NtckdxLXpsVDMtbUZJZkZvand5YUxiWXJ4dVpwcldxZ0RmNFo4SDBvMVY1WllmcWdXckw2bHNkVVlnZkxmTGRrRjFTQUhiT1U1cEVhYlQzVzdNRUdLLVBiNkZsRlg4NWpMYllSNmVSY3BFV2lVeTVvci1FMVhNSTIwand1Qk10UkJOVnVuV2JqV2gtVkJwWjZTcWRfZURfN3hiSnd0NFdXNW5kZDdZRHB1U3FETThiVldFRHRMOF9yTjRacUhndzJ1ZDI5NUswNHlaTmVTNkdKb0JDdFNzYVAyTjhRdmIwcXl3UlFlWWd6Vi1pVDlkREpnSnVfS1ExWWxmN0N3Nm9nOG56b3l5c1pvMFZXc3BnUnV2eUFFQTFjVFhVSXhISC1nQTVvRWtsTlZJbmtudHNoZWlBc1AtTlFhR25ITUVRVkhYMlNnaGF1dGhEYXRhWMVohwRhK0KVlcdgFyyI6dEhDIutzOO6c9Ae1qAfEXAiQkUAAAAAuT_ZYfLmRi-xIoIAIkfeeABBAS_TChPtwkqgPwDxkkF39yjfaPJtKiwMGIY69EV7udG2xaP8hYnjJsPS7VPnUA2xaUZc7dHot5WwYRRoavu7AiulAQIDJiABIVgg2nChB8Re-aOqUtqbEDUD6BE18yvs5eixZ5gOA5O3Q14iWCDf6BSjMgCAznWaVDQsxx7PdxJFvRwEqqUqA4D7EmNQWQ',
        },
        clientExtensionResults: {},
        type: 'public-key',
      },
      expectedChallenge: 'Z29vZ2xlLW9hdXRoMnwxMDE2MTE0MDQ5NDI5ODQzNzc4NjM',
      expectedOrigin: 'https://login.authress.io',
      expectedRPID: 'authress.io',
      requireUserVerification: false,
      requireUserPresence: false,
      attestationSafetyNetEnforceCTSCheck: undefined, // <---- Intentionally undefined
    });
  }, 'should reject on bad ctsProfileMatch');

  mockDate.restore();
});

Deno.test('should skip CTS check when enforcement option is false', async () => {
  const mockDate = new FakeTime(new Date('2025-06-09T20:40:42.989Z'));

  const verification = await verifyRegistrationResponse({
    response: {
      id: 'AS_TChPtwkqgPwDxkkF39yjfaPJtKiwMGIY69EV7udG2xaP8hYnjJsPS7VPnUA2xaUZc7dHot5WwYRRoavu7Ais',
      rawId:
        'AS_TChPtwkqgPwDxkkF39yjfaPJtKiwMGIY69EV7udG2xaP8hYnjJsPS7VPnUA2xaUZc7dHot5WwYRRoavu7Ais',
      response: {
        clientDataJSON:
          'eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiWjI5dloyeGxMVzloZFhSb01ud3hNREUyTVRFME1EUTVOREk1T0RRek56YzROak0iLCJvcmlnaW4iOiJodHRwczpcL1wvbG9naW4uYXV0aHJlc3MuaW8iLCJhbmRyb2lkUGFja2FnZU5hbWUiOiJjb20uYW5kcm9pZC5jaHJvbWUifQ',
        attestationObject:
          'o2NmbXRxYW5kcm9pZC1zYWZldHluZXRnYXR0U3RtdKJjdmVyaTI1MjAzNzAyOWhyZXNwb25zZVkf_WV5SmhiR2NpT2lKU1V6STFOaUlzSW5nMVl5STZXeUpOU1VsR1RXcERRMEpDY1dkQmQwbENRV2RKVWtGTEswZFhaRGR0ZFRocE1rTjFNbGs0Tmk5dk1DOVZkMFJSV1VwTGIxcEphSFpqVGtGUlJVeENVVUYzVDNwRlRFMUJhMGRCTVZWRlFtaE5RMVpXVFhoSWFrRmpRbWRPVmtKQmIxUkdWV1IyWWpKa2MxcFRRbFZqYmxaNlpFTkNWRnBZU2pKaFYwNXNZM3BGVFUxQmIwZEJNVlZGUVhoTlJGWXhTVEJOUWpSWVJGUkpNVTFFVVhsUFZFRTBUVVJCTUU1R2IxaEVWRWt4VFVSamVVOUVRVFJOUkVFd1RURnZkMGhVUldKTlFtdEhRVEZWUlVGNFRWTlpXRkl3V2xoT01FeHRSblZhU0VwMllWZFJkVmt5T1hSTlNVbENTV3BCVGtKbmEzRm9hMmxIT1hjd1FrRlJSVVpCUVU5RFFWRTRRVTFKU1VKRFowdERRVkZGUVRGVFJrcE1aR0Y0TTNVcllYRmxaVkJPWWt4NFlqRjJUelEwTWxGRFN5OUROekZCUW5GcWVrNVNWVlp3ZUM5eFRIZ3pSMGhGZDAxTFpVdzNjVVpHVG1WTmVVcExSRW8xU0ZCVk5qQm5NRWw0Tm5BM1FtbFBkbXRFVlhvck1sRnFWalJ3V2pWMU5rMDRVekJtVGpkbGJuaFJjSGhJUWtrdkx6VnhNMUUxY2tGVk1UQkRZMWhZZHpoYVpYVlZRa3BTUW5kMVVscDJiVE0xYlZsWFJsVnZkRmQyWVVSRVNYcGFlWFV6TVdST1MyeExkREJUWWtWMVJubGpaVmRhT0dKaGIzUkNkVWRtYUZveE1HeElSMHRtV0VORFVqWXpkVnBOU0Uxa2NHVjVWa280ZHpkemIxZzJkMnRoZFZwd1lsRTFSMWs0VkRKUWJFbFBlRWxsV2tVeWNWcGtha3RLV2paVFdrOVhTalo0V1VNelduUmFOM2hhUldzMmFEbHlOSEZ0VlN0VVlXSkVOM00zVEhGSFZIWTRTRlF4YjJNNWQyRTRLMmhrTDNNNWRHZFpRbTB4UlROaWJIWTRiVFZZUlhrdlNHbFhTbEpJVVVsRVFWRkJRbTgwU1VOVVZFTkRRV3RyZDBSbldVUldVakJRUVZGSUwwSkJVVVJCWjFkblRVSk5SMEV4VldSS1VWRk5UVUZ2UjBORGMwZEJVVlZHUW5kTlFrMUJkMGRCTVZWa1JYZEZRaTkzVVVOTlFVRjNTRkZaUkZaU01FOUNRbGxGUmtoYU1HWm5OVXhVUTNSYU9HZEhkRmRzZDBkTU1sY3hSbmhRUzAxQ09FZEJNVlZrU1hkUldVMUNZVUZHU25aSlJXSjNPWEZxWVRWTldYaFBhakJVVmxaNlNYWjNPRUpvVFVZMFIwTkRjMGRCVVZWR1FuZEZRa0pHU1hkVlJFRnVRbWRuY2tKblJVWkNVV04zUVZsWlltRklVakJqUkc5MlRESTRkV05IZEhCTWJXUjJZakpqZG1ONU9UTmphbEYyWTJwU1drMURWVWREUTNOSFFWRlZSa0o2UVVOb2FHeHZaRWhTZDA5cE9IWmhVelYzWVRKcmRWb3lPWFphZVRrelkycFJkVmt6U2pCTlFqQkhRVEZWWkVWUlVWZE5RbE5EUlcxR01HUkhWbnBrUXpWb1ltMVNlV0l5Ykd0TWJVNTJZbFJCVkVKblRsWklVMEZGUkVSQlMwMUJaMGRDYldWQ1JFRkZRMEZVUVRKQ1owNVdTRkk0UlV4NlFYUk5RM1ZuUzJGQmJtaHBWbTlrU0ZKM1QyazRkbGw1TlhkaE1tdDFXakk1ZGxwNU9UTmphbEYyV1d0V1UxcHJNVWxSVlZrMVZEQlZkVmt6U25OTlNVbENRbWRaUzB0M1dVSkNRVWhYWlZGSlJVRm5VMEk1ZDFOQ09VRkVlVUZJWTBFelpIcExUa3BZV0RSU1dVWTFOVlY1SzNObFppdEVNR05WVGk5aVFVUnZWVVZ1V1V0TVMzazNlVU52UVVGQlIxZG5UV05PUW5kQlFVSkJUVUZUUkVKSFFXbEZRVGR4VGk5U1ExQk5ia3RLUkZCclIzbExkRUZtWjJVd1ExUmxkV2xHU1ZVM04yMDVLM2MyVTJJMGJqQkRTVkZEYjBZME0zRTNTV052U0hZMU1tZG5TR1l4VG01eE0zWnhVM1IzUWs4MlpHOHZkRkpsTkVGNWExTnRkMEl6UVUxNk4wUXljVVpqVVd4c0wzQlhZbFU0TjNCemJuZHBObGxXWTBSYVpVNTBjV3dyVmsxRUsxUkJNbmRCUVVGQ2JHOUVTRVZQT0VGQlFWRkVRVVZuZDFKblNXaEJTMnd5VFV0YWNVVlNjV1pNWkVwaEt6bERNemRXU0dWTk5rWjFSRlIyVmpkNGRHeDFTR2hWVTBkdFpFRnBSVUZ5VlRVMGRtdFVUR3A2VDI0NEwyODNVVkkwZUN0ek9FWmlkV1JMV1M5a01VUXZiekI0YkZsNGJHVTRkMFJSV1VwTGIxcEphSFpqVGtGUlJVeENVVUZFWjJkRlFrRktOMDFwVVd4M2JqaHJiV1ppWVVKM1NUTmtWakI1Vm5RMWF6WkRMMjlIZUVWaldYQlpTRUZIU2pJMU5saG9lSFZtYTBoaFkzZGFVRkJ4VVdZNU5Fc3dWRWRRVkVKMGJGRmlRVFJoU0doME4wbExPVWRHYTBOdk5IbHVSbHBKTVN0NWNXUjVXbmh6ZW1aU1pVSTFRVXhJTTNoa2NqQnFMMmRhVG5OQlpDdFJSakUwUTBoUGJsWTVOV1pOVVc1dVNXaDFieXQxWWtoVFpVMTNlREJ0ZVcxdGJWUldRVGs0Wm5rMmRYaDBZWFZaVUZocVozZ3JPVGxQVm05U2FYaEtOWGg0VlVkVlRGcEpjaTlHZVRodE1tZEhRMGR0UlU5alMwcExUbmQxUWprMmNYRjJLMVpaZFM5QlZuUTJUMHh0V1RONGIydEdLMmgzWkVZMmNURXZWRkZwYTJGeVFuUjBWVmxSV25Bd1QwZDVhM1pJTVZGelIwMDNSRU12TmpORU0weEtRMFIwV1U0eUsxa3ZkRmdyWm14T2IzazVibXByTTNSSE1GcEplVzB4ZUhKNE1FcDVSSFF5VVRCb1dYUnFTRVpoTDI4M2RrVTlJaXdpVFVsSlJrTjZRME5CZGs5blFYZEpRa0ZuU1ZGbUwwRkdkRTV3TVhWSGNHRjRhQzlyVFVoalZIcFVRVTVDWjJ0eGFHdHBSemwzTUVKQlVYTkdRVVJDU0UxUmMzZERVVmxFVmxGUlIwVjNTbFpWZWtWcFRVTkJSMEV4VlVWRGFFMWFVakk1ZGxveWVHeEpSbEo1WkZoT01FbEdUbXhqYmxwd1dUSldla2xGZUUxUmVrVlZUVUpKUjBFeFZVVkJlRTFNVWpGU1ZFbEdTblppTTFGblZXcEZkMGhvWTA1TmFrMTRUV3BGZWsxRWEzZE5SRUYzVjJoalRrMXFhM2ROYWtsM1RWUlJkMDFFUVhkWGFrRTNUVkZ6ZDBOUldVUldVVkZIUlhkS1ZsVjZSV1ZOUW5kSFFURlZSVU5vVFZaU01qbDJXako0YkVsR1VubGtXRTR3U1VaT2JHTnVXbkJaTWxaNlRWRjNkME5uV1VSV1VWRkVSWGRPV0ZWcVVYZG5aMFZwVFVFd1IwTlRjVWRUU1dJelJGRkZRa0ZSVlVGQk5FbENSSGRCZDJkblJVdEJiMGxDUVZGRGRsUnNSeTk2YkVOck5qUTBPV3RoVnk5RVEyOXBjVzl3TUhCSmQzbGhUamhMVVVkaWMxWXlNSE55TUdJME1qbEtjbEpOVVV4S1ZDODNjMGxTVEhOWVpISldZMEUxTnpjMVZqbFlVUzlHYkZaUVZYTjVSbEZoVjBoRmVHZGhVV0ZtTWxCYWVFNVdhMWxtVkRsVFZEVTNZVGxWWWxZclRsUnNaR051YlhoMmIyOU1iWEJvZHk5VVJuWnNibkJ4TW5KTk1UVjViRWhwY1Roc1IzRm5VWEJTT1M4MlFVeDFiMnh0VjBSV1QxQkdSV2RCYkZSa09WRnZSVmM1WjB4TmRVY3piRTh6TVd4MGMyVnVXbGRVTVd4RFVWTXlVbEpXVTNoWWFqZGpVak15YkZoblUwVnphekZhZWpVM1pWSnNaME5tZVdaQmRsVktWWFJOZERrNE1uTnZUbEl5WkhwUFZrOUxhamw2YkdsbFJuSmlaR1pDV21oNFdraFJiamRKU25WSFkyTmthVXB1UzFSVVpXSkNhbmhOYUZWalZVaHJOako1YkU4M1oyVk1kR0l6U2sxVlltSnVkbE5aUkRKVlFXTnNaM3B5ZDJ4QlowMUNRVUZIYW1kbU5IZG5abk4zUkdkWlJGWlNNRkJCVVVndlFrRlJSRUZuUjBkTlFqQkhRVEZWWkVwUlVWZE5RbEZIUTBOelIwRlJWVVpDZDAxQ1FtZG5ja0puUlVaQ1VXTkVRV3BCVTBKblRsWklVazFDUVdZNFJVTkVRVWRCVVVndlFXZEZRVTFDTUVkQk1WVmtSR2RSVjBKQ1UySjVRa2M0VUdGdk1uVlVSMDFVYnpsRk1WWmplVXc0VUVGWlZFRm1RbWRPVmtoVFRVVkhSRUZYWjBKVWEzSjVjMjFqVW05eVUwTmxSa3d4U20xTVR5OTNhVkpPZUZCcVFUQkNaMmR5UW1kRlJrSlJZMEpCVVZGdlRVTlpkMHBCV1VsTGQxbENRbEZWU0UxQlMwZEhSMmd3WkVoQk5reDVPWEJNYmtKeVlWTTFibUl5T1c1TU0wbDRURzFPZVdSRVFYSkNaMDVXU0ZJNFJVcEVRV2xOUTBOblNIRkJZMmhvY0c5a1NGSjNUMms0ZGxsNU5YZGhNbXQxV2pJNWRscDVPWGxNTTBsNFRHMU9lV0pFUVZSQ1owNVdTRk5CUlVSRVFVdE5RV2RIUW0xbFFrUkJSVU5CVkVGT1FtZHJjV2hyYVVjNWR6QkNRVkZ6UmtGQlQwTkJaMFZCYURKdVJEbFhSRFZ6YTNwVlRFRjRiVWxrZEhoV1dscEdPQzgxZDNRMWFXWkpUVlZCVlZKT1ZuZGFZMHc1ZFhWUGRuSk9WRGMxY0Zab2VUTlpOR1J4T1ZCMFFrUjVTVzFuVkdOSldISnhjRGhGVEd4UlNHSk5SMUl5YjI1RE1YazFhRkpwYjFJelIwY3hTamh4UjBKbE0wSXhSRkY2YmpCeGJ6VkhhM0o0TkdscGFpOWtOblI1YjBkNFpucGtRWFowVUZKUksyczJVR0ZZWVRoTVYyUm9hbkJUTHk5WFJtZFBOazFZVDB0bE5uRlVhV05XYldvMk5GaFpkMnB2UkZGWlRuVlpTSFJEVjFCR2NsYzRhVzFEWkROU01UVklLek5MYkVOdVRUZEdkbEY1WkU1eU1EUk1VRlYwTDB4WlRUaEhXa2hDU25sVmNURnZXSFpGTlZKTFYydHZkekZRZEVod2RXMHpPVGgxUjNsV2VtWXJkblVyTURGcEwyMWtSRkZ3YzJJdlNTOVFVVlk1UWtGS2FXNDVSVEpqWmxsTWJFRnpUbXc1Vm1GVmIxVnBaemx4ZFd4VEsycHJibVJvZEU5VFVXTlhkSGMyTWxsTWRVZHZMM2xKT1dOR05GVlpOSEU1YkZkblRrODNURGxKVmxaSVVXODVORzlEY2t3eFoxSk5TMEZPZEVacllXTk1SRVZEZDBGMVJsTkxkblZvWVRkRVlXNVpOMmhhTjFseFJqWklhMDVzU25wVVFUWlpPVlZTVG5FNVRYaHhTbWhOWlZSa2EyVm1laXR6TVVGa0wxRlpNR1V5VFVoSFoySkZLMjlPWkRSaGQxUmtja1Y0VXpKQ01rVndOM2RqVTJreGIwRXpOSEJKWVVwblVYVlhkVGhHY205alEzTjZjM0ZqSzI5S1YxUnlkekpXVVdkbE9YaG5WVnBWVFZwTVVsZGlSalJxTTBaTFVITldWbWRXS3pkbk9UVlNUa1ZxUjJoRE1VMDRUR0Z6T0hkM05WUXJkVUpRVFV4elUxRnJNa0pTU0dOM1pubEVVakl3T1RKS1JteGtSM1ZCT0UxVlFYSkhUaTl1U0ZSRVpsZGhXVXhKVUVOVmFIZENhSEJaVDJwTGJtazBaVkJNY21Ga2NUZEJSekpSYjBkV2MzcGFkMmRLWlhGTVdFcENaaXRKTm01NWVrWmtNbU0xVDFoTlJ6WTFUbU05SWl3aVRVbEpSbGxxUTBOQ1JYRm5RWGRKUWtGblNWRmtOekJPWWs1ek1pdFNjbkZKVVM5Rk9FWnFWRVJVUVU1Q1oydHhhR3RwUnpsM01FSkJVWE5HUVVSQ1dFMVJjM2REVVZsRVZsRlJSMFYzU2tOU1ZFVmFUVUpqUjBFeFZVVkRhRTFSVWpKNGRsbHRSbk5WTW14dVltbENkV1JwTVhwWlZFVlJUVUUwUjBFeFZVVkRlRTFJVlcwNWRtUkRRa1JSVkVWaVRVSnJSMEV4VlVWQmVFMVRVako0ZGxsdFJuTlZNbXh1WW1sQ1UySXlPVEJKUlU1Q1RVSTBXRVJVU1hkTlJGbDRUMVJCZDAxRVFUQk5iRzlZUkZSSk5FMUVSWGxQUkVGM1RVUkJNRTFzYjNkU2VrVk1UVUZyUjBFeFZVVkNhRTFEVmxaTmVFbHFRV2RDWjA1V1FrRnZWRWRWWkhaaU1tUnpXbE5DVldOdVZucGtRMEpVV2xoS01tRlhUbXhqZVVKTlZFVk5lRVpFUVZOQ1owNVdRa0ZOVkVNd1pGVlZlVUpUWWpJNU1FbEdTWGhOU1VsRFNXcEJUa0puYTNGb2EybEhPWGN3UWtGUlJVWkJRVTlEUVdjNFFVMUpTVU5EWjB0RFFXZEZRWFJvUlVOcGVEZHFiMWhsWWs4NWVTOXNSRFl6YkdGa1FWQkxTRGxuZG13NVRXZGhRMk5tWWpKcVNDODNOazUxT0dGcE5saHNOazlOVXk5cmNqbHlTRFY2YjFGa2MyWnVSbXc1TjNaMVprdHFObUozVTJsV05tNXhiRXR5SzBOTmJuazJVM2h1UjFCaU1UVnNLemhCY0dVMk1tbHRPVTFhWVZKM01VNUZSRkJxVkhKRlZHODRaMWxpUlhaekwwRnRVVE0xTVd0TFUxVnFRalpITURCcU1IVlpUMFJRTUdkdFNIVTRNVWs0UlRORGQyNXhTV2x5ZFRaNk1XdGFNWEVyVUhOQlpYZHVha2g0WjNOSVFUTjVObTFpVjNkYVJISllXV1pwV1dGU1VVMDVjMGh0YTJ4RGFYUkVNemh0TldGblNTOXdZbTlRUjJsVlZTczJSRTl2WjNKR1dsbEtjM1ZDTm1wRE5URXhjSHB5Y0RGYWEybzFXbEJoU3pRNWJEaExSV280UXpoUlRVRk1XRXd6TW1nM1RURmlTM2RaVlVnclJUUkZlazVyZEUxbk5sUlBPRlZ3YlhaTmNsVndjM2xWY1hSRmFqVmpkVWhMV2xCbWJXZG9RMDQyU2pORGFXOXFOazlIWVVzdlIxQTFRV1pzTkM5WWRHTmtMM0F5YUM5eWN6TTNSVTlsV2xaWWRFd3diVGM1V1VJd1pYTlhRM0oxVDBNM1dFWjRXWEJXY1RsUGN6WndSa3hMWTNkYWNFUkpiRlJwY25oYVZWUlJRWE0yY1hwcmJUQTJjRGs0WnpkQ1FXVXJaRVJ4Tm1SemJ6UTVPV2xaU0RaVVMxZ3ZNVmszUkhwcmRtZDBaR2w2YW10WVVHUnpSSFJSUTNZNVZYY3JkM0E1VlRkRVlrZExiMmRRWlUxaE0wMWtLM0IyWlhvM1Z6TTFSV2xGZFdFckszUm5lUzlDUW1wR1JrWjVNMnd6VjBad1R6bExWMmQ2TjNwd2JUZEJaVXRLZERoVU1URmtiR1ZEWm1WWWEydFZRVXRKUVdZMWNXOUpZbUZ3YzFwWGQzQmlhMDVHYUVoaGVESjRTVkJGUkdkbVp6RmhlbFpaT0RCYVkwWjFZM1JNTjFSc1RHNU5VUzh3YkZWVVltbFRkekZ1U0RZNVRVYzJlazh3WWpsbU5rSlJaR2RCYlVRd05ubExOVFp0UkdOWlFscFZRMEYzUlVGQllVOURRVlJuZDJkblJUQk5RVFJIUVRGVlpFUjNSVUl2ZDFGRlFYZEpRbWhxUVZCQ1owNVdTRkpOUWtGbU9FVkNWRUZFUVZGSUwwMUNNRWRCTVZWa1JHZFJWMEpDVkd0eWVYTnRZMUp2Y2xORFpVWk1NVXB0VEU4dmQybFNUbmhRYWtGbVFtZE9Wa2hUVFVWSFJFRlhaMEpTWjJVeVdXRlNVVEpZZVc5c1VVd3pNRVY2VkZOdkx5OTZPVk42UW1kQ1oyZHlRbWRGUmtKUlkwSkJVVkpWVFVaSmQwcFJXVWxMZDFsQ1FsRlZTRTFCUjBkSFYyZ3daRWhCTmt4NU9YWlpNMDUzVEc1Q2NtRlROVzVpTWpsdVRESmtlbU5xUlhkTFVWbEpTM2RaUWtKUlZVaE5RVXRIU0Zkb01HUklRVFpNZVRsM1lUSnJkVm95T1haYWVUbHVZek5KZUV3eVpIcGpha1YxV1ROS01FMUVTVWRCTVZWa1NIZFJjazFEYTNkS05rRnNiME5QUjBsWGFEQmtTRUUyVEhrNWFtTnRkM1ZqUjNSd1RHMWtkbUl5WTNaYU0wNTVUVk01Ym1NelNYaE1iVTU1WWtSQk4wSm5UbFpJVTBGRlRrUkJlVTFCWjBkQ2JXVkNSRUZGUTBGVVFVbENaMXB1WjFGM1FrRm5TWGRFVVZsTVMzZFpRa0pCU0ZkbFVVbEdRWGRKZDBSUldVeExkMWxDUWtGSVYyVlJTVVpCZDAxM1JGRlpTa3R2V2tsb2RtTk9RVkZGVEVKUlFVUm5aMFZDUVVSVGEwaHlSVzl2T1VNd1pHaGxiVTFZYjJnMlpFWlRVSE5xWW1SQ1drSnBUR2M1VGxJemREVlFLMVEwVm5obWNUZDJjV1pOTDJJMVFUTlNhVEZtZVVwdE9XSjJhR1JIWVVwUk0ySXlkRFo1VFVGWlRpOXZiRlZoZW5OaFRDdDVlVVZ1T1Zkd2NrdEJVMDl6YUVsQmNrRnZlVnBzSzNSS1lXOTRNVEU0Wm1WemMyMVliakZvU1ZaM05ERnZaVkZoTVhZeGRtYzBSblkzTkhwUWJEWXZRV2hUY25jNVZUVndRMXBGZERSWGFUUjNVM1I2Tm1SVVdpOURURUZPZURoTVdtZ3hTamRSU2xacU1tWm9UWFJtVkVweU9YYzBlak13V2pJd09XWlBWVEJwVDAxNUszRmtkVUp0Y0haMldYVlNOMmhhVERaRWRYQnplbVp1ZHpCVGEyWjBhSE14T0dSSE9WcExZalU1VldoMmJXRlRSMXBTVm1KT1VYQnpaek5DV214MmFXUXdiRWxMVHpKa01YaHZlbU5zVDNwbmFsaFFXVzkyU2twSmRXeDBlbXROZFRNMGNWRmlPVk42TDNscGJISmlRMmRxT0QwaVhYMC5leUp1YjI1alpTSTZJblpvUmxadE5UbG9NR1JCWVZwNWJVTlZVMnBPZGtJNWJFdHZPSGRVV2t0REsybDVWbWhYZW5kYUwwazlJaXdpZEdsdFpYTjBZVzF3VFhNaU9qRTNORGsxTURFMk5ESTVPRGtzSW1Gd2ExQmhZMnRoWjJWT1lXMWxJam9pWTI5dExtZHZiMmRzWlM1aGJtUnliMmxrTG1kdGN5SXNJbUZ3YTBScFoyVnpkRk5vWVRJMU5pSTZJazlyU2tscWVHeDBhbVpYY1hsMEwwYzVTamRrTVZkblREUjBVUzg0WlRoSlNITTJja1UzWTNGWlkzYzlJaXdpWTNSelVISnZabWxzWlUxaGRHTm9JanBtWVd4elpTd2lZWEJyUTJWeWRHbG1hV05oZEdWRWFXZGxjM1JUYUdFeU5UWWlPbHNpT0ZBeGMxY3dSVkJLWTNOc2R6ZFZlbEp6YVZoTU5qUjNLMDgxTUVWa0sxSkNTVU4wWVhreFp6STBUVDBpWFN3aVltRnphV05KYm5SbFozSnBkSGtpT25SeWRXVXNJbVYyWVd4MVlYUnBiMjVVZVhCbElqb2lRa0ZUU1VNaUxDSmtaWEJ5WldOaGRHbHZia2x1Wm05eWJXRjBhVzl1SWpvaVZHaGxJRk5oWm1WMGVVNWxkQ0JCZEhSbGMzUmhkR2x2YmlCQlVFa2dhWE1nWkdWd2NtVmpZWFJsWkM0Z1NYUWdhWE1nY21WamIyMXRaVzVrWldRZ2RHOGdkWE5sSUhSb1pTQlFiR0Y1SUVsdWRHVm5jbWwwZVNCQlVFazZJR2gwZEhCek9pOHZaeTVqYnk5d2JHRjVMM05oWm1WMGVXNWxkQzEwYVcxbGJHbHVaUzRpZlEuUnpfZklvRjM3SE5CV05Db2NtckdxLXpsVDMtbUZJZkZvand5YUxiWXJ4dVpwcldxZ0RmNFo4SDBvMVY1WllmcWdXckw2bHNkVVlnZkxmTGRrRjFTQUhiT1U1cEVhYlQzVzdNRUdLLVBiNkZsRlg4NWpMYllSNmVSY3BFV2lVeTVvci1FMVhNSTIwand1Qk10UkJOVnVuV2JqV2gtVkJwWjZTcWRfZURfN3hiSnd0NFdXNW5kZDdZRHB1U3FETThiVldFRHRMOF9yTjRacUhndzJ1ZDI5NUswNHlaTmVTNkdKb0JDdFNzYVAyTjhRdmIwcXl3UlFlWWd6Vi1pVDlkREpnSnVfS1ExWWxmN0N3Nm9nOG56b3l5c1pvMFZXc3BnUnV2eUFFQTFjVFhVSXhISC1nQTVvRWtsTlZJbmtudHNoZWlBc1AtTlFhR25ITUVRVkhYMlNnaGF1dGhEYXRhWMVohwRhK0KVlcdgFyyI6dEhDIutzOO6c9Ae1qAfEXAiQkUAAAAAuT_ZYfLmRi-xIoIAIkfeeABBAS_TChPtwkqgPwDxkkF39yjfaPJtKiwMGIY69EV7udG2xaP8hYnjJsPS7VPnUA2xaUZc7dHot5WwYRRoavu7AiulAQIDJiABIVgg2nChB8Re-aOqUtqbEDUD6BE18yvs5eixZ5gOA5O3Q14iWCDf6BSjMgCAznWaVDQsxx7PdxJFvRwEqqUqA4D7EmNQWQ',
      },
      clientExtensionResults: {},
      type: 'public-key',
    },
    expectedChallenge: 'Z29vZ2xlLW9hdXRoMnwxMDE2MTE0MDQ5NDI5ODQzNzc4NjM',
    expectedOrigin: 'https://login.authress.io',
    expectedRPID: 'authress.io',
    requireUserVerification: false,
    requireUserPresence: false,
    attestationSafetyNetEnforceCTSCheck: false, // <---- Skipping enforcement here
  });

  assert(verification.verified);

  mockDate.restore();
});

Deno.test('should verify ML-DSA-44 registration response', async () => {
  /** TODO: Replace this test with one that has an actual attestation statement (when I can publicly do so) */
  const options: Parameters<typeof verifyRegistrationResponse>[0] = {
    response: {
      id: '-EM9FDFIdFVeqWdTycRjoZVN2ZS4vnVE-MBpg7k0pl4jpuqj4GnMCW3Wqlm2WWI2PQ',
      rawId: '-EM9FDFIdFVeqWdTycRjoZVN2ZS4vnVE-MBpg7k0pl4jpuqj4GnMCW3Wqlm2WWI2PQ',
      response: {
        attestationObject:
          'o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVkFoHSm6pITyZwvdLIkkrMgz0AmKpTBqVCgOX8pJQtghB7wxQAAAAQAAAAAAAAAAAAAAAAAAAAAADH4Qz0UMUh0VV6pZ1PJxGOhlU3ZlLi-dUT4wGmDuTSmXiOm6qPgacwJbdaqWbZZYjY9owEHAzgvIFkFIC4AIUrgARve17AEk0W30POluaL08p91eLXkktSjmAlmZdNTWhtUFj3wkseZEt4xpmWarG28Za86i7yq-B4df3uOuq3zQVTKOQUWJLWGJ3-wUUuyywPtkdgSqzQdcli6xMgwnVqh9r6FVL9Xp7x3kgjUVDqhux_k1D2d4ts2zqi1rUrSF6FNX139g3dd1VnUNQrMLdrwohR9CmE0fZ6Am4Df_OV2JxOrUEPzMFi5SeBcrU1oSj2lX_91gY179PO0wIOtTa1KzWvwOYa_KjOj9Ow16AtmsXrcpL-jYW4_bFn4kpT9G-vDG4qPFDpint62g0DDjEt7JrF288aIZXOpsbVmnjw2_O_5pFFvFpH32gD7_NdmvE6PSymNxPcTCnMzY3xv5wJXiEDhO21E85n78Oay4k7PzWHvzQxlJldIYw-9TfKZXqZa6sIbE-LyZj_Y2FV1Owd4WLvKCNcO-IIP3XFcZ7__XPZtAsBTJ5Z5w18jRnlMNKTygva-F2Ec65tA2skED9PnVyS_WjtZN5VjbhuU-D9DIDXEgUjitdcXWbCruDjxaBwjuDFXOI9cYdp4n-KWCZGJdX9QFHDGkvX6zDXupFrFV1q1JeKCayuMJjL3Z44AMF2UtjNODzhlviE8neX5NSfXdf36FWGFER6D6YCGGvooW8EBCx8OLPRNGGwoKBrEflr_ISYIdyw8-rDkAG0-bka_ulzfg8uTY8BXNu0HhqsteUPni4HlhUXMb0yI1DbLi5hTTkpBEBfmjzTJ8JMDe9sOOaqU2PrOzvIs5c7fx_VBqQZbF6amei2Y41okZJWwW0LWNvL2JQ_Yj9deHMczichCHWVX3uCL-SfPL3AaLeWLPjTAejU-H1Lnn2jWQeHtiRxBL1eleZNmJVqFbrgclcMXirM6rrmPrsbFe41fDF3Hm1KgcKkpZMPSICijfDCT4csVeLDxmsg9aDYwboxigOVHZa-zAmePLBZrPJIWDNEHNBG9CdEG-RfeshvnRbPerB1zLzA9jP-Jj55_Xd4igau4FEc7dLWgyn2b2Q3aMAaDnKCzEScd301WeuZtutm6flzqDPCUTJnoniUHuO__bALWkzIxe5rHW6wQ_wPBEX32bQNN-gtI6_yiw-UTwu3egro3tDp7ZzHkMSslF9FHD7divbmeEzsE8N4iOwO5kWFt2jY9VpjGXAhyCcGZtWU68SzllOpWzvuacFjlE5KZ_c4nHhYdaphJAjXvbkog-vGUwjffCXe9gQhIliwPzREtccZdgyLKiBAlypp0pwVKe6disU9-2kflk_BXPRf1PkBEqO41ySFZWLb6eSij9FrIXtPAo4RFmeKPLoYT-ce3gi8_XftVv7MDl9s0hoFlgh5vTh1xMdpxEt-6BxdesEF3zJycxNY4QFVkUKE78geXogQFz2QE7kW4ncTXjq4IydHOKX9Bp2P8uGcCJ6dzW3PFE-Zurf1klV-rkvT7xE-Tds7CPeWkrRr_Ckhn6rQ2Z3-Sjz5bgIRHiBnd0iZfm6ZgD77nVHY7ztaSmUQ7JWbeFSz0eoYExgXi7HfSdV77DlHxIjcNlrSh58SGWfkSwUVboOUJKy_B3EbBDeweqn1pf7QIjAJnYL7WiogmAku2UxEBQijtPAusmyhLf0_aTEFFc3zdGutHim3dzAKfJucy2aBm8ViQxY_U1N26WVO6sfui7dZVhqkQniZLCq8N_xqEMqWV6utksRHOvITvB_SqmeDacy2ZfiSogU8K5G2ha2NyZWRQcm90ZWN0Ag',
        clientDataJSON:
          'eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiNGw4ZGlzVjZWaXRHQ2dfRUp2Q054N1Y5MlFMdEJuX1JZcTl0VEJFWjdqNEI1aFpJOWtpakoySW5MeFFOUllWbGdMUk9GM25majgwWWk3TVBoWFF3anciLCJvcmlnaW4iOiJodHRwczovL3dlYmF1dGhuLmlvIiwiY3Jvc3NPcmlnaW4iOmZhbHNlfQ',
      },
      clientExtensionResults: {},
      type: 'public-key',
    },
    expectedChallenge:
      '4l8disV6VitGCg_EJvCNx7V92QLtBn_RYq9tTBEZ7j4B5hZI9kijJ2InLxQNRYVlgLROF3nfj80Yi7MPhXQwjw',
    expectedOrigin: 'https://webauthn.io',
    expectedRPID: 'webauthn.io',
    supportedAlgorithmIDs: [COSEALG.ML_DSA_44],
  };

  if (denoSupportsPQC) {
    // Test happy path
    const verification = await verifyRegistrationResponse(options);
    assert(verification.verified);
    assertEquals(verification.registrationInfo?.credentialPublicKeyAlgorithm, -48);
  } else {
    // Test no-PQC path
    const error = await assertRejects(
      () => verifyRegistrationResponse(options),
      SimpleWebAuthnError,
    );

    assertEquals(error.code, 'RUNTIME_NO_PQC_SUPPORT');
  }
});

Deno.test('should verify ML-DSA-65 registration response', async () => {
  /** TODO: Replace this test with one that has an actual attestation statement (when I can publicly do so) */
  const options: Parameters<typeof verifyRegistrationResponse>[0] = {
    response: {
      id: 'S903soghFo9Bmu9i4Styf5hLEPFkxu_Ma8Nm65BiZdBt1pGqF4dB2cth6wknrCMk6A',
      rawId: 'S903soghFo9Bmu9i4Styf5hLEPFkxu_Ma8Nm65BiZdBt1pGqF4dB2cth6wknrCMk6A',
      response: {
        attestationObject:
          'o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVkIIHSm6pITyZwvdLIkkrMgz0AmKpTBqVCgOX8pJQtghB7wxQAAAAIAAAAAAAAAAAAAAAAAAAAAADFL3TeyiCEWj0Ga72LhK3J_mEsQ8WTG78xrw2brkGJl0G3WkaoXh0HZy2HrCSesIyToowEHAzgwIFkHoNsFUCfZJHghYZMYm8P_ANG6RtvE1VKrK5_ER7yE512V3UmGjIlYVOSIMebtBorke1TBvjuBi8PBKAQs4w16SJ7ijjT8r9ClCt_aHcFDTjz49s3jLIwqL08wPD1qJy6vrdkTES-mrU6rJG16RAhInZh4ie98DGZhBBaOUBIrnIy9QvceP9Qi8-4GBLcBiS-cL_da94kK6XZJXJLy1Qm-LfDPdsoph0YHGSfueYBJy41Tpu6oU4QStJ90r_E86dxQj_nd0uDPuwbje_lIrF0sbedrkNXVOwh00m-PK05fmwb-wpUUGsRq2o7gvm3oCMSxm-1dwYHKdBWjf8y_E34kiQ_ZeZTsA1yXSKci7kCEGGXqLDIE0chka6hY6xZZlEA89Cbqv_HPAN29t0_70144qDuXb4nLfQ7XY-uoS5OBP_W0rkc3lc3r0spe0c9ZO8lHEGFbX8PyP98gkM2z61kDstai23k6OjLTKMvuulKNYbTxCLTj37BpiNxnqqq5bs0dkG9eO5yHpqBwH4sm4qUXRsG-ZS9_TvfiEtKahjU5uAhZWOYs71CcCIfSKSD_swPg-7VKUwzSpYq2BwlExdBpDHL-ghogYAOgf5FNs9fUNHLRmFpOUDnmUAeX7iNrtA7Tu3BygNv8JWUCTuWllzT2GQpD70xJMAjKxMkvXrqqCfJrFTQt0FscjqjZqcP8xyiaCo0nPILaGChuakL0XBgh-Fi5YkulKsaDd5orLnka4063lpn0jdxvy1yk0p4tfFRmEBnankCmk44ZvbKJQRMsDcydqgjK0vpQxVWbf1r-73GHNvliWw1ajYmqUe2uwDGdLBBCUbDeqcmrRJYnX6g8W-vlh3VLWGBlHodtGWUEkJxY7RmArf2UeEBDGWj3QoGJTfQYUzXg91Y2fSmgi2b3ZPzUg8h92JKMCpbvJr6PLANCFGf3RviLYnNuU0Zn8czC80tsUtxkkzLN0iFkRvT_WPha6lbuwIlMKNXkXRbkph79wSBasp81aqzgPd4Yq9LDrZIrNI6q7ZbYGoF03C0Digqdj_f6aUxxIteIuCWm-z_xHY9Czo4VHo0V8YnTFyZj3HDX1S8NZ_odvP_GZcmvgLmUhsWRmMxs2WEJFDrcgFR-tK9KLYf29gGI0lPsSJtnho_GLUKX5-tdojlBVEcVO6rPieS8-bCu8B4BeyduYAnDgHdxBAUBfm2um7ZIDTl_n6g-bZb-TxMvsGbIO3NK99QylHqSRFK68PX-yvDZjsZlblKZSe8WsSG_RVNrWGYiKjVpsqZy61eXoSE5ySCOQvAdlpTEdb7F5C1_USkpdyuyR5BGXtFizf2V60wDPbjOrr3Yz1CuUB_DRDvbvc4GKIAzCZDR6MC3oIJjQ2Z81pzv8ZrXq5LhhSdda2TTBtckM-BRyLJHh7ZkHY03DFLqfGSn-KUzGlk2fUWFdJ4zlT4AquxJTKJYBQlWt6tOgGV8MB5j5DUuwgbw9a7dx_jRW8AZps4O96y85c-rQS7e9g5noatqxq1vZp6X-vTTMZXF-nx1sgSHEgoN5bm30fsrMP0MvaahDZaEIV3o8kj7o-uRM8VGyXVHm3qhtQdYIwzrjWBCA96t7x75zgmgxIWJbzIgfay3WHeguFIwW844OaO_zq3C43tDCXU0ahWiTjEPeYqAVDGlifqOPEFpiO5t9lvwjU5upQybkhnwLzFvaUVCgzGu_2bm7geO5NphNee8lz7Rbi4r8VBCzDYBLcjeqMiUCduCQH8y3mo3Z3F4V0qqAUHM6w_hMr8V9K_mGNeSYDEv52bBHxfywJkcqSTq3TVkPXicWfb1VHJroZ47LdAQ-jlGJaTnJEfHeY5VHHjy9gQ6_px7iZ9JggN0SIJDbSdHXHxkdFbSgMnEHo8N3YFoB-oEO5AKX1CJ3kELg8gO-nybVMC4ktDqk5dAAglVcp5GQC8gY_EP92LAXt4MFHRkM9g4zgZHVlqKLqbPPYngB9nOAM-8rZGo3Nez0zB7m5EFDkxV8PoD0k2omrJEqWrSDd9swG6kFiH4-5MV-8csaka-PO0kwS-KZmbh7R-OhJlmKujJw6nxYDfUaPeXQs6QsFqU83BZxl5gZGr8LPmqP83i1tEk1RQd_pwFa-ks7GmMvWQuyK2PnaW9cXfH-0-Z-jetukzac8KqTOkdedYmeTPW9oHlGmPvAEBvoGNQeUzw5Q_uwBv60LdbEpy61iiTQNEy7eKDxylHJld41P9vTTh1om6TEWGmHJ1BQ5YLoZ1E_X4dnMZGZUtcK4Ym_81jHMdRw4NkdQhPtPFe5kfPYMdIn_QeAIVIS_KPyo07t_9BhrDfRBirl_BfAGpEdVuwZQYO-x-jZ-0WGXptAp1TpmAVjD2Y-Gwx4xRL-Y-M7NTaTAeZpEB6_UdQU8UUL_DfQLxlF6dE4Px_0xmPAXBNtZJIWcdOIOIpnjP2vvT39x4SgoS1Ij7udQZUoidhA6M6_bwOT3uimKVm31vLH-tN_N3eMgQj8Db2Wj6htO0Ysk58ueKGN17UruWYPnktWiR-M3hZs5mJKlxHeVwTEcZgkIqYM14Hg0IB8M41ICy1vhrEzO9aQ1Cwn36srly2-h_coWtjcmVkUHJvdGVjdAI',
        clientDataJSON:
          'eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiclFNM19IdHdCNjNnbDhFb0xxck00aVBDbVEzc2lXOVU3UnV0bnc5cUdNWlQ4bFdBRVRJYVpjRkV3NmoyUXc0MGZER1pXNFFyYmlzQmpvUmJlWGlkTHciLCJvcmlnaW4iOiJodHRwczovL3dlYmF1dGhuLmlvIiwiY3Jvc3NPcmlnaW4iOmZhbHNlLCJvdGhlcl9rZXlzX2Nhbl9iZV9hZGRlZF9oZXJlIjoiZG8gbm90IGNvbXBhcmUgY2xpZW50RGF0YUpTT04gYWdhaW5zdCBhIHRlbXBsYXRlLiBTZWUgaHR0cHM6Ly9nb28uZ2wveWFiUGV4In0',
      },
      type: 'public-key',
      clientExtensionResults: {},
    },
    expectedChallenge:
      'rQM3_HtwB63gl8EoLqrM4iPCmQ3siW9U7Rutnw9qGMZT8lWAETIaZcFEw6j2Qw40fDGZW4QrbisBjoRbeXidLw',
    expectedOrigin: 'https://webauthn.io',
    expectedRPID: 'webauthn.io',
    supportedAlgorithmIDs: [COSEALG.ML_DSA_65],
  };

  if (denoSupportsPQC) {
    // Test happy path
    const verification = await verifyRegistrationResponse(options);
    assert(verification.verified);
    assertEquals(verification.registrationInfo?.credentialPublicKeyAlgorithm, -49);
  } else {
    // Test no-PQC path
    const error = await assertRejects(
      () => verifyRegistrationResponse(options),
      SimpleWebAuthnError,
    );

    assertEquals(error.code, 'RUNTIME_NO_PQC_SUPPORT');
  }
});

Deno.test('should verify ML-DSA-87 registration response', async () => {
  /** TODO: Replace this test with one that has an actual attestation statement (when I can publicly do so) */
  const options: Parameters<typeof verifyRegistrationResponse>[0] = {
    response: {
      id: 'OsaaaMgQ7ihU9iAzryPBOLK3PYsghC98pX4ZaDzXzY1NsiXgH-afxzClNy3oRPK1YA',
      rawId: 'OsaaaMgQ7ihU9iAzryPBOLK3PYsghC98pX4ZaDzXzY1NsiXgH-afxzClNy3oRPK1YA',
      response: {
        attestationObject:
          'o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVkKoHSm6pITyZwvdLIkkrMgz0AmKpTBqVCgOX8pJQtghB7wxQAAAAEAAAAAAAAAAAAAAAAAAAAAADE6xppoyBDuKFT2IDOvI8E4src9iyCEL3ylfhloPNfNjU2yJeAf5p_HMKU3LehE8rVgowEHAzgxIFkKIPB266vR3jhFEvswhiiULf6og2993LKO8euC16EFiq3z9bud2jKbB6Zw5xm7vOQUIZyCsN18qxjPRoI142swvpDA4rApAGZb028Qgyrz4eQTfueiBsy-GRJ5IN2rsVlFcz3enbYWgh_UWQDSMA9wNfTPJZPz6T-z8KTz60szO8Mn4UG1kLQ5YSV47b6LqJVnrsWzTFe0nylAkpHMtBHS3UNjhoEYNc6HyL9ehBoLGs3Z0IPusTYdcZ8LA4icQsoX3X8XEORW4MV5x1l9qwC_6-iZ4rAsbSUsUMDyB_h-FKn7TP9X8x_IA6fCDuUIL2vMWwVj-yNtVbw_NqJkm5OePjPQzh04F6wxLd4y0qeLZA7ycjADjACLKa_IJVFMgxx_7nJ2pbHKOYfqJzAnCg9nqMUVeonWBunJatFABgwKR4-cNzV6pcn1bL4haHbHdblbZ7f0nv7-DPz75BaZhDaurOBLBHGDh5bC856v0EkPOfRO81pKBa-EyT3OkZ7qejOMeEZpbvhCvECisLwbKo8lcAR0gaqHLNGEXcqNUFXVbLzdfcrDd_FMD-kBByAlGdMswYANrFpLVpmkJEGQ_Eqow99ZcyBvdwxtxCQT3X4i3rFRhB8FGP9JAkODC67U-EWIMyWF2VIseVZkxMngwsZAm327jFIoOfupWeUGjpGORhOvI6OPA2VzR6wrFjkfsM_6bt8VMHIpo5lUtGMKND5K2M3fRCFvQqPWW7MOQ83b-6qfa-GcGKzVfojGd6uwVJjgDDJldMMve8OCTktiwIJ4h-n5ObGRvlJQ7etgycCwXINUkb1KFZovgUQnujhjK4f0M0Ib76scKCmYX_UtexSCf09jkwQRgtBh3BnzJrgILfErMmfK2Z1z5wWUV4MX2oXcNkWyGGH1kCLnzXu1qveFsry7Hf27DyceNIAzuqkrtcsJgw7ePhXHz0AgdYo8qyQmXSPfhAEWiwtCZ5MbUKmxn-8pGiRKqUtbzpYTNwTpj2PdpzK1zvAAHubIxi5XXi_JEJL8h2HOmkRJLLo26GDfNV0n0SRGhujW65LNdAU7ggrgzEcdbkRPNX0vsyax0ZBr9HXs-GnlR_4ySugcgGVIdj5xv7xsvDnfy-bVPMLgOP1nCLvZROJwMAA3XOAD9SKjsQMLKQjsiZHIelWzOxHrr360wowj3jclxQUD9XgDtNfff6MjiS3rsBO05ECyF3bMcsjsRak7GStJ2MFBAbdESryKek1z-2g4ahqUuO0LGeX7Klzi110XpqN9VYrrvUNP6seqm_V48PinvDDPsfsHqC2ZFPRtWv3rcZt6RbA9KLsqXqWphMqr3MZm8k69E2ZiWn-wFHXMBWTKzrRxtiBOHk4mcygTOIn2AsjVMO8GCglyJlUluN0eQWiapr48lnE3EetPNGxq86wn28wPQhC56jcLkNHq-RDEjycvFzUzgoa4i1mJCW038vHGPH8-CLYGggPeSOnL-zZMRtw-jDaMR5HHc95FlsTLlMVbpnb-eCGT2-khduVx4HdpdoTJHfT4PNQTTVnVY6N5vUP9x5jXq6p7Zwvl_VpWR9jxZZcO1KIoi5ozIgE5XqNF-NKumoouAfpZWxauhdkBgUL86WnH3zQah8hHY1d7QeZGcfo4fx8S0NiTsVa9wIat3BBlck3HmwbduMP7Web7Rhf_Pj3lfhVrZ0p5nKFizbacQcK4mVwCM8MPaFEN6xAIwqLzFYWIwc_sUKxRq2WLg3RvIbBl0-TesJfzSPWMJGcq4iropcn-JW8XFQVJyf4KBFuwImpXq1wrOalOjIgAk5nGiYxLxK3feeOoG22uBNkfg_qJfqzGX_o3BMaXZyvydAQCY36z2SbFEme3LxsdC-vYUi6iVuxVdpL2gXm3OtNiI4iGvBNoJvGzHZwSh0-GpZbqdN_wZMFimvz8R75O2PPXSkmyLyDmNxDaSGsnZeQ4BCyD63YLnhFlWzG7VBIdAr570KEz9dhU6ozJ6iP_mtETAImGWB733xuIeZ2D3Aj-Q9l2s2xfPKqPXkvOe2OjC288A86T5l5_9mANfFgfLCjdsMwSQau_EOkrvmPkaHacBoWPfPMWwyBJSnF6jNPHoaRBtFba6Ld-f4ThJyaza52JLza1xIviFn37XzFCvLRXrpI6wghURUP2vk-dMs1l8hQRH3RIvcBIqctikAL3NuY8otXhQUw-1QjkIv2llYeXARAhE-2bIvATrf7FrVN4hJBbU3uesAyYvpG9NN8XGztoptOotFP_pYH67yUaiYJXmnPTzWEzk0F5kUhZTvy7ZlwKMv2EINrXDc0q1Dx0MJnJSe02PQr2C0RzR0zkTi00-y104KimThbs7QLRgnke7BlaJtgJH7T-KETvLqs6Ogpptzntt6whM8lesXUvQr5jm3l0WLCSo1W8-q-Vxfo8v6cbkHxsP_xoM43uOsklCuypxyVfnBRVGsgL9W5_7TaZTWMdfoak9fwMjd8j1lu6oXmOiu96TQ8vpETLuN4A1AOnFS1grl1dBZ-kUoKV_vu4ZFDkacK20S8Q5X-WcM5zKmpVUWL3oyWg3VNxSDu_16LLPQ7pYfgS9dNftCHnOjYUgY2Co_xD0ejB83G-a3aC-OSBwo7NtOHTfh6gysbSzBwsJ0Tw9GyCRRLqpu4YsWGkJXiblfGI-2zH8aGm0GZLz84p8FqRCipTbMt8yjFjKDoCp3iBpUTfMs3uON28otSpkgF5XPIwihK7O0Fu8tw-DMLXbbxMDxyAhto3xGb7Q1KT_-hc4SrghI4dy_Evm095K6Fr3sHsQ_oVck2xd71r4e_uPCXFpiHbvImwtuE94XyGgy9y1l2TvRa6P1ZpKh-ccxv_v1TZdf3gIn04M7kio46WfIiURcS6aoVfCef1pUpGRcVgxnwWrJw_8tu7MZUukXmM3SA7dezKIe446WE6BiXay7TNBu9yThxldO7ooK6udljaap3pEyejRWNJ83zSVv5OwjlvDtC4joCHJ6BejJh60OM0KeiMniTJftrV4F3ZRMgn7MdbJtUYOY4SoodNAfPEBr5n_6n7ZCT4uBAsLtyYwHmzjIR1qZxOVfH98C2xOrp6ZWFMiAlrJkPDoiD8sMMB6oWA2aT_vPcixKBQqNqrkeKScusIiThNCTrlK5AkDe_AqUEW1qu8E6Qbb-7YLCrhqIbMmg5eGKXZ7c9j94jd-rShqUz2seWaLAXkKi-VMsUdTnlgvQ-A_6IRd8wM30BpVQeDuS-AE3cfnw8poVsuaPsMU5me9Ro1um1GUEU8mLzSw6ZMgHlbFapubropKvU-2-s0nozxQzs7bh4NkPF5gZ1zuf7xNXcPV3uodzJnmtBNn7lcfJK69serkxLEKOa7IiS2osGQlxDh9mwwMip7fuVPhN9ZWadhWnrFlWfdKzv082WxErNeM_SslKaeg8UJPzRYllQ1szvS3pYyt8u3JSX2z6FrY3JlZFByb3RlY3QC',
        clientDataJSON:
          'eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiSnNHc0J0SE1ZWEFSVUlvUjFySHZhbTYzWERkUkR6YUxLYm5kcnNjcGdVMHFLRnBKQTB4ZXV2X191ZmtfNW1naklhYkVabmVPOVYzMllXeU1zaFdtRUEiLCJvcmlnaW4iOiJodHRwczovL3dlYmF1dGhuLmlvIiwiY3Jvc3NPcmlnaW4iOmZhbHNlLCJvdGhlcl9rZXlzX2Nhbl9iZV9hZGRlZF9oZXJlIjoiZG8gbm90IGNvbXBhcmUgY2xpZW50RGF0YUpTT04gYWdhaW5zdCBhIHRlbXBsYXRlLiBTZWUgaHR0cHM6Ly9nb28uZ2wveWFiUGV4In0',
      },
      type: 'public-key',
      clientExtensionResults: {},
    },
    expectedChallenge:
      'JsGsBtHMYXARUIoR1rHvam63XDdRDzaLKbndrscpgU0qKFpJA0xeuv__ufk_5mgjIabEZneO9V32YWyMshWmEA',
    expectedOrigin: 'https://webauthn.io',
    expectedRPID: 'webauthn.io',
    supportedAlgorithmIDs: [COSEALG.ML_DSA_87],
  };

  if (denoSupportsPQC) {
    // Test happy path
    const verification = await verifyRegistrationResponse(options);
    assert(verification.verified);
    assertEquals(verification.registrationInfo?.credentialPublicKeyAlgorithm, -50);
  } else {
    // Test no-PQC path
    const error = await assertRejects(
      () => verifyRegistrationResponse(options),
      SimpleWebAuthnError,
    );

    assertEquals(error.code, 'RUNTIME_NO_PQC_SUPPORT');
  }
});

Deno.test('should raise on UTF-8 string for expectedRPID (needs to be ASCII)', async () => {
  const error = await assertRejects(
    () =>
      verifyRegistrationResponse({
        response: {
          id: 'PZcxw5aq8x6LqVUkxrSf9tw_pZGuafM4Khubef0KoHy4eGJDLsGibfjRVp8c0fZaVA',
          rawId: 'PZcxw5aq8x6LqVUkxrSf9tw_pZGuafM4Khubef0KoHy4eGJDLsGibfjRVp8c0fZaVA',
          response: {
            attestationObject:
              'o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVi1iVlCKrqHEeyBVPxA_IPVx0Z3mxBQBPn04wKrdN5rU29dAAAAALraVWanqkAfvZZFYZpVEg0AMT2XMcOWqvMei6lVJMa0n_bcP6WRrmnzOCobm3n9CqB8uHhiQy7Bom340VafHNH2WlSlAQIDJiABIVgg_hK7iLkM9zc4RpkDm7JgVw1vSDOaFnjJB3ps9lv8O2wiWCCIKh-zRK2G0-FU51GGSZQhln08f3S8ZZoSjEDUFVns-w',
            clientDataJSON:
              'eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoialMyQ0pFeVVhMkw5TlRzd3padnA4N2JoMWdfUWZhei1IaVg0X3g5aXRmbyIsIm9yaWdpbiI6Imh0dHBzOi8vbG9jYWwueG4tLW1sbHJ0bS1ydmFkM2FmLmRldiIsImNyb3NzT3JpZ2luIjpmYWxzZX0',
          },
          type: 'public-key',
          clientExtensionResults: {
            credProps: {
              rk: true,
            },
          },
          authenticatorAttachment: 'platform',
        },
        expectedChallenge: 'jS2CJEyUa2L9NTswzZvp87bh1g_Qfaz-HiX4_x9itfo',
        expectedOrigin: 'https://local.xn--mllrtm-rvad3af.dev',
        expectedRPID: 'local.mïllërtïmë.dev',
      }),
    SimpleWebAuthnError,
  );

  assert(error.message.includes('local.mïllërtïmë.dev'), 'did not include bad RP ID');
  assert(
    error.message.includes('local.xn--mllrtm-rvad3af.dev'),
    'did not include punycode representation',
  );
});

Deno.test('should raise on UTF-8 string for expectedOrigin (needs to be ASCII)', async () => {
  const error = await assertRejects(
    () =>
      verifyRegistrationResponse({
        response: {
          id: 'PZcxw5aq8x6LqVUkxrSf9tw_pZGuafM4Khubef0KoHy4eGJDLsGibfjRVp8c0fZaVA',
          rawId: 'PZcxw5aq8x6LqVUkxrSf9tw_pZGuafM4Khubef0KoHy4eGJDLsGibfjRVp8c0fZaVA',
          response: {
            attestationObject:
              'o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVi1iVlCKrqHEeyBVPxA_IPVx0Z3mxBQBPn04wKrdN5rU29dAAAAALraVWanqkAfvZZFYZpVEg0AMT2XMcOWqvMei6lVJMa0n_bcP6WRrmnzOCobm3n9CqB8uHhiQy7Bom340VafHNH2WlSlAQIDJiABIVgg_hK7iLkM9zc4RpkDm7JgVw1vSDOaFnjJB3ps9lv8O2wiWCCIKh-zRK2G0-FU51GGSZQhln08f3S8ZZoSjEDUFVns-w',
            clientDataJSON:
              'eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoialMyQ0pFeVVhMkw5TlRzd3padnA4N2JoMWdfUWZhei1IaVg0X3g5aXRmbyIsIm9yaWdpbiI6Imh0dHBzOi8vbG9jYWwueG4tLW1sbHJ0bS1ydmFkM2FmLmRldiIsImNyb3NzT3JpZ2luIjpmYWxzZX0',
          },
          type: 'public-key',
          clientExtensionResults: {
            credProps: {
              rk: true,
            },
          },
          authenticatorAttachment: 'platform',
        },
        expectedChallenge: 'jS2CJEyUa2L9NTswzZvp87bh1g_Qfaz-HiX4_x9itfo',
        expectedOrigin: 'https://local.mïllërtïmë.dev',
        expectedRPID: 'local.xn--mllrtm-rvad3af.dev',
      }),
    SimpleWebAuthnError,
  );

  assert(error.message.includes('https://local.mïllërtïmë.dev'), 'did not include bad origin');
  assert(
    error.message.includes('https://local.xn--mllrtm-rvad3af.dev'),
    'did not include punycode representation',
  );
});

Deno.test('should raise on trailing slash in origin for expectedOrigin', async () => {
  const error = await assertRejects(
    () =>
      verifyRegistrationResponse({
        response: {
          id: 'PZcxw5aq8x6LqVUkxrSf9tw_pZGuafM4Khubef0KoHy4eGJDLsGibfjRVp8c0fZaVA',
          rawId: 'PZcxw5aq8x6LqVUkxrSf9tw_pZGuafM4Khubef0KoHy4eGJDLsGibfjRVp8c0fZaVA',
          response: {
            attestationObject:
              'o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVi1iVlCKrqHEeyBVPxA_IPVx0Z3mxBQBPn04wKrdN5rU29dAAAAALraVWanqkAfvZZFYZpVEg0AMT2XMcOWqvMei6lVJMa0n_bcP6WRrmnzOCobm3n9CqB8uHhiQy7Bom340VafHNH2WlSlAQIDJiABIVgg_hK7iLkM9zc4RpkDm7JgVw1vSDOaFnjJB3ps9lv8O2wiWCCIKh-zRK2G0-FU51GGSZQhln08f3S8ZZoSjEDUFVns-w',
            clientDataJSON:
              'eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoialMyQ0pFeVVhMkw5TlRzd3padnA4N2JoMWdfUWZhei1IaVg0X3g5aXRmbyIsIm9yaWdpbiI6Imh0dHBzOi8vbG9jYWwueG4tLW1sbHJ0bS1ydmFkM2FmLmRldiIsImNyb3NzT3JpZ2luIjpmYWxzZX0',
          },
          type: 'public-key',
          clientExtensionResults: {
            credProps: {
              rk: true,
            },
          },
          authenticatorAttachment: 'platform',
        },
        expectedChallenge: 'jS2CJEyUa2L9NTswzZvp87bh1g_Qfaz-HiX4_x9itfo',
        expectedOrigin: 'https://local.xn--mllrtm-rvad3af.dev/',
        expectedRPID: 'local.xn--mllrtm-rvad3af.dev',
      }),
    SimpleWebAuthnError,
  );

  assert(error.message.includes('Remove the trailing "/"'), 'did not include remediation');
});

Deno.test(
  'should verify response with P-521 attestation cert public key',
  { ignore: denoEarlierThan('2.7.0') },
  async () => {
    // Back up whatever certs were in place
    const oldCerts = SettingsService.getRootCertificates({ identifier: 'packed' });

    // Trust anchor for the response
    SettingsService.setRootCertificates({
      identifier: 'packed',
      certificates: [
        `-----BEGIN CERTIFICATE-----
MIIFuzCCA6OgAwIBAgIUEXURlkfTs+dMU7A4s65xuzXdgvcwDQYJKoZIhvcNAQEN
BQAwdDEqMCgGA1UEAwwhRmlkb250IEVudGVycHJpc2UgUm9vdCBDQSBSU0E0MDk2
MRUwEwYDVQQKDAxKb2huIEJyYWRsZXkxIjAgBgNVBAsMGUF1dGhlbnRpY2F0b3Ig
QXR0ZXN0YXRpb24xCzAJBgNVBAYTAkNBMB4XDTI2MTIwOTE4MjkxMloXDTM2MTIw
NjE4MjkxMlowdDEqMCgGA1UEAwwhRmlkb250IEVudGVycHJpc2UgUm9vdCBDQSBS
U0E0MDk2MRUwEwYDVQQKDAxKb2huIEJyYWRsZXkxIjAgBgNVBAsMGUF1dGhlbnRp
Y2F0b3IgQXR0ZXN0YXRpb24xCzAJBgNVBAYTAkNBMIICIjANBgkqhkiG9w0BAQEF
AAOCAg8AMIICCgKCAgEAusDTOCn/Kw0MDCcQO68lkaL2rMcTmNbiW7jUrcqh7GTK
7xizSalXhdr/CeF8McOadER/0fT5txYvIVf2FgQkCIN3ldrxQJ1XdviewiUlj2/6
cGS5cMK1uVGQ4B+HsQH8hSId+bg6vIiJVYpdlD9/8OhsAWtB751iB4tpVIj1GliG
JW/qP/K99khtu6GcdpGO4V2l0bOBXA5GeaQ6PK0z3xlanWWn01djRc2juoVphoWs
Gs6JKBWovMrJlx/1Vem6AqsdqFe/NM83FVPQWqMYOhgahAvDYVJ3LTHNMS1cH8CZ
L0VlZa8x2njSECzmBpWfIyzzdQ5BBe61pWgPoXOrgM/u88bSkjRjJpwtUyzJG/qI
ATOW+PUJb9BQPps0pkeFiwrATGiHXHu3PLUWnsDv8J6wl7e2abI5JNB2dFCSa82x
9FJcHR8D6LIVwI/T6Ud2Q7Gb8gK3Ii7woSbNsT6kyu6Yncgabgzk+EPtowPJ2NYm
kgpInYMxsjJHy0IlI1MgQ9/kActOW8AJnLLjFXjrXHcOzbkk7d5OYm0IJco9rEEj
BdICc/Q20bqLfI/jXrxOtpC/ieFc6FcxEhQV1TKslxBCjt0tD6l53QIFBvaJpPvH
6Qk2Bm6GhVay3eBy+frnjHzYFBWFyvIlJF5iKMjQf/cppdS53tlOCL8nzCaITTsC
AwEAAaNFMEMwEgYDVR0TAQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8EBAMCAQYwHQYD
VR0OBBYEFJPDsUwtdwcYyXX/32QWX0T4qokUMA0GCSqGSIb3DQEBDQUAA4ICAQCF
fdIDPRQKpYKskW8mgIMg4j6X8E+1VK6ZMYH0wuqWDsxJmfDmy+41O5OoJ90BQzQu
ojiSxRDlYLDHfZ5JmVnjzf5p+icnpnTcdSOlS3ocvFnm/cl9+G45ox4E2IXCHiOB
kLN4HXryK18PCP9qYFP0qijXBU1ethmEWpkXSs0zdazedoDAO7+L32hfWqQk/6N/
g0NkeKKpcWzEaHaNazaKltBADOd0PtLSvwwi2NHtdv07dn7e+Hv3C2C8t3gpfYd0
6i/7agXbAe6KMX+Pl9PTms93IvPjvEJ8zKqOiv1mLzL3uCKch+AKBG/q/PrQ2WNZ
vJBR5BZLdFbI2GkFDqtWKaLwSSHVYZUcfqmjqvaGyodG8QY3SGG/fEqk4PEpapbN
GPfJ9uHJjlUzNR/f0Dkx2mvKJRJYZzPnvieeBtF6svs5QAffP+TTvtkwBvCcxsTY
wbrdaCoj9o5+zXPBWizoslIaji2GpAd2LBTAfz6i5nnfieo9pRtO/x0/uo6hNLB1
OY6RX4RK47UJFLI20zqljSwhqL3paB+JPT0fKsZO1ey7J23O67oBbv2/HhYd9V+m
fQx7ZOJA+ahv2c38JgD5H85p856yIFywzMn/6bvXhzjH63ZXUfSXQ0S9YrXIPD/p
63YnA4DXuIVaG0+xYHtrXD2WkTAMod4DwkERws2GSA==
-----END CERTIFICATE-----`,
      ],
    });

    using _fakedNow = new FakeTime(new Date('2026-12-14T20:40:42.989Z'));

    const verification = await verifyP521Attestation();

    assert(verification.verified);

    // Restore whatever certs were in place
    SettingsService.setRootCertificates({ identifier: 'packed', certificates: oldCerts });
  },
);

Deno.test(
  'should raise SimpleWebAuthnError when runtime lacks P-521 verification support',
  { ignore: denoAtLeast('2.7.0') },
  async () => {
    using _fakedNow = new FakeTime(new Date('2026-12-14T20:40:42.989Z'));

    const error = await assertRejects(
      () => verifyP521Attestation(),
      SimpleWebAuthnError,
    );

    assertEquals(error.code, 'SIGNATURE_VERIFICATION_FAILED');
  },
);

/**
 * Various Attestations Below
 */

const attestationFIDOU2F: RegistrationResponseJSON = {
  id: 'VHzbxaYaJu2P8m1Y2iHn2gRNHrgK0iYbn9E978L3Qi7Q-chFeicIHwYCRophz5lth2nCgEVKcgWirxlgidgbUQ',
  rawId: 'VHzbxaYaJu2P8m1Y2iHn2gRNHrgK0iYbn9E978L3Qi7Q-chFeicIHwYCRophz5lth2nCgEVKcgWirxlgidgbUQ',
  response: {
    attestationObject:
      'o2NmbXRoZmlkby11MmZnYXR0U3RtdKJjc2lnWEcwRQIgRYUftNUmhT0VWTZmIgDmrOoP26Pcre-kL3DLnCrXbegCIQCOu_x5gqp-Rej76zeBuXlk8e7J-9WM_i-wZmCIbIgCGmN4NWOBWQLBMIICvTCCAaWgAwIBAgIEKudiYzANBgkqhkiG9w0BAQsFADAuMSwwKgYDVQQDEyNZdWJpY28gVTJGIFJvb3QgQ0EgU2VyaWFsIDQ1NzIwMDYzMTAgFw0xNDA4MDEwMDAwMDBaGA8yMDUwMDkwNDAwMDAwMFowbjELMAkGA1UEBhMCU0UxEjAQBgNVBAoMCVl1YmljbyBBQjEiMCAGA1UECwwZQXV0aGVudGljYXRvciBBdHRlc3RhdGlvbjEnMCUGA1UEAwweWXViaWNvIFUyRiBFRSBTZXJpYWwgNzE5ODA3MDc1MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEKgOGXmBD2Z4R_xCqJVRXhL8Jr45rHjsyFykhb1USGozZENOZ3cdovf5Ke8fj2rxi5tJGn_VnW4_6iQzKdIaeP6NsMGowIgYJKwYBBAGCxAoCBBUxLjMuNi4xLjQuMS40MTQ4Mi4xLjEwEwYLKwYBBAGC5RwCAQEEBAMCBDAwIQYLKwYBBAGC5RwBAQQEEgQQbUS6m_bsLkm5MAyP6SDLczAMBgNVHRMBAf8EAjAAMA0GCSqGSIb3DQEBCwUAA4IBAQByV9A83MPhFWmEkNb4DvlbUwcjc9nmRzJjKxHc3HeK7GvVkm0H4XucVDB4jeMvTke0WHb_jFUiApvpOHh5VyMx5ydwFoKKcRs5x0_WwSWL0eTZ5WbVcHkDR9pSNcA_D_5AsUKOBcbpF5nkdVRxaQHuuIuwV4k1iK2IqtMNcU8vL6w21U261xCcWwJ6sMq4zzVO8QCKCQhsoIaWrwz828GDmPzfAjFsJiLJXuYivdHACkeJ5KHMt0mjVLpfJ2BCML7_rgbmvwL7wBW80VHfNdcKmKjkLcpEiPzwcQQhiN_qHV90t-p4iyr5xRSpurlP5zic2hlRkLKxMH2_kRjhqSn4aGF1dGhEYXRhWMQ93EcQ6cCIsinbqJ1WMiC7Ofcimv9GWwplaxr7mor4oEEAAAAAAAAAAAAAAAAAAAAAAAAAAABAVHzbxaYaJu2P8m1Y2iHn2gRNHrgK0iYbn9E978L3Qi7Q-chFeicIHwYCRophz5lth2nCgEVKcgWirxlgidgbUaUBAgMmIAEhWCDIkcsOaVKDIQYwq3EDQ-pST2kRwNH_l1nCgW-WcFpNXiJYIBSbummp-KO3qZeqmvZ_U_uirCDL2RNj3E5y4_KzefIr',
    clientDataJSON:
      'eyJjaGFsbGVuZ2UiOiJkRzkwWVd4c2VWVnVhWEYxWlZaaGJIVmxSWFpsY25sQmRIUmxjM1JoZEdsdmJnIiwiY2xpZW50RXh0ZW5zaW9ucyI6e30sImhhc2hBbGdvcml0aG0iOiJTSEEtMjU2Iiwib3JpZ2luIjoiaHR0cHM6Ly9kZXYuZG9udG5lZWRhLnB3IiwidHlwZSI6IndlYmF1dGhuLmNyZWF0ZSJ9',
    transports: [],
  },
  type: 'public-key',
  clientExtensionResults: {},
};
const attestationFIDOU2FChallenge = isoBase64URL.fromUTF8String(
  'totallyUniqueValueEveryAttestation',
);

const attestationPackedSelf: RegistrationResponseJSON = {
  id: 'bbb',
  rawId: 'bbb',
  response: {
    attestationObject: 'o2NmbXRmcGFja2VkZ2F0dFN0bXSiY2FsZyZjc2lnWEcwRQIhANvrPZMUFrl_rvlgR' +
      'qz6lCPlF6B4y885FYUCCrhrzAYXAiAb4dQKXbP3IimsTTadkwXQlrRVdxzlbmPXt847-Oh6r2hhdXRoRGF0YVjhP' +
      'dxHEOnAiLIp26idVjIguzn3Ipr_RlsKZWsa-5qK-KBFXsOO-a3OAAI1vMYKZIsLJfHwVQMAXQGE4WNXLCDWOCa2x' +
      '8hpqk5dZy_xdc4wBd4UgCJ4M_JAHI7oJgDDVb8WUcKqRB_mzRxwCL9vdTl-ZKPXg3_-Zrt1Adgb7EnK9ivqaTOKM' +
      'DqRrKsIObWYJaqpsSJtUKUBAgMmIAEhWCBKMVVaivqCBpqqAxMjuCo5jMeUdh3jDOC0EF4fLBNNTyJYILc7rqDDe' +
      'X1pwCLrl3ZX7IThrtZNwKQVLQyfHiorqP-n',
    clientDataJSON: 'eyJjaGFsbGVuZ2UiOiJjelpRU1dKQ2JsQlFibkpIVGxOQ2VFNWtkRVJ5VkRkVmNsWlpT' +
      'a3M1U0UwIiwib3JpZ2luIjoiaHR0cHM6Ly9kZXYuZG9udG5lZWRhLnB3IiwidHlwZSI6IndlYmF1dGhuLmNyZWF0' +
      'ZSJ9',
    transports: [],
  },
  clientExtensionResults: {},
  type: 'public-key',
};
const attestationPackedSelfChallenge = isoBase64URL.fromUTF8String(
  's6PIbBnPPnrGNSBxNdtDrT7UrVYJK9HM',
);

const attestationPackedX5C: RegistrationResponseJSON = {
  // TODO: Grab these from another iPhone attestation
  id: 'aaa',
  rawId: 'aaa',
  response: {
    attestationObject: 'o2NmbXRmcGFja2VkZ2F0dFN0bXSjY2FsZyZjc2lnWEcwRQIhAIMt_hGMtdgpIVIwMOeKK' +
      'w0IkUUFkXSY8arKh3Q0c5QQAiB9Sv9JavAEmppeH_XkZjB7TFM3jfxsgl97iIkvuJOUImN4NWOBWQLBMIICvTCCAaWgA' +
      'wIBAgIEKudiYzANBgkqhkiG9w0BAQsFADAuMSwwKgYDVQQDEyNZdWJpY28gVTJGIFJvb3QgQ0EgU2VyaWFsIDQ1NzIwM' +
      'DYzMTAgFw0xNDA4MDEwMDAwMDBaGA8yMDUwMDkwNDAwMDAwMFowbjELMAkGA1UEBhMCU0UxEjAQBgNVBAoMCVl1Ymljb' +
      'yBBQjEiMCAGA1UECwwZQXV0aGVudGljYXRvciBBdHRlc3RhdGlvbjEnMCUGA1UEAwweWXViaWNvIFUyRiBFRSBTZXJpY' +
      'WwgNzE5ODA3MDc1MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEKgOGXmBD2Z4R_xCqJVRXhL8Jr45rHjsyFykhb1USG' +
      'ozZENOZ3cdovf5Ke8fj2rxi5tJGn_VnW4_6iQzKdIaeP6NsMGowIgYJKwYBBAGCxAoCBBUxLjMuNi4xLjQuMS40MTQ4M' +
      'i4xLjEwEwYLKwYBBAGC5RwCAQEEBAMCBDAwIQYLKwYBBAGC5RwBAQQEEgQQbUS6m_bsLkm5MAyP6SDLczAMBgNVHRMBA' +
      'f8EAjAAMA0GCSqGSIb3DQEBCwUAA4IBAQByV9A83MPhFWmEkNb4DvlbUwcjc9nmRzJjKxHc3HeK7GvVkm0H4XucVDB4j' +
      'eMvTke0WHb_jFUiApvpOHh5VyMx5ydwFoKKcRs5x0_WwSWL0eTZ5WbVcHkDR9pSNcA_D_5AsUKOBcbpF5nkdVRxaQHuu' +
      'IuwV4k1iK2IqtMNcU8vL6w21U261xCcWwJ6sMq4zzVO8QCKCQhsoIaWrwz828GDmPzfAjFsJiLJXuYivdHACkeJ5KHMt' +
      '0mjVLpfJ2BCML7_rgbmvwL7wBW80VHfNdcKmKjkLcpEiPzwcQQhiN_qHV90t-p4iyr5xRSpurlP5zic2hlRkLKxMH2_k' +
      'RjhqSn4aGF1dGhEYXRhWMQ93EcQ6cCIsinbqJ1WMiC7Ofcimv9GWwplaxr7mor4oEEAAAAcbUS6m_bsLkm5MAyP6SDLc' +
      'wBA4rrvMciHCkdLQ2HghazIp1sMc8TmV8W8RgoX-x8tqV_1AmlqWACqUK8mBGLandr-htduQKPzgb2yWxOFV56TlqUBA' +
      'gMmIAEhWCBsJbGAjckW-AA_XMk8OnB-VUvrs35ZpjtVJXRhnvXiGiJYIL2ncyg_KesCi44GH8UcZXYwjBkVdGMjNd6LF' +
      'myiD6xf',
    clientDataJSON: 'eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiZEc5MFlXeHNlVlZ1YVhG' +
      'MVpWWmhiSFZsUlhabGNubFVhVzFsIiwib3JpZ2luIjoiaHR0cHM6Ly9kZXYuZG9udG5lZWRhLnB3In0=',
    transports: [],
  },
  type: 'public-key',
  clientExtensionResults: {},
};
const attestationPackedX5CChallenge = isoBase64URL.fromUTF8String(
  'totallyUniqueValueEveryTime',
);

const attestationNone: RegistrationResponseJSON = {
  id: 'AdKXJEch1aV5Wo7bj7qLHskVY4OoNaj9qu8TPdJ7kSAgUeRxWNngXlcNIGt4gexZGKVGcqZpqqWordXb_he1izY',
  rawId: 'AdKXJEch1aV5Wo7bj7qLHskVY4OoNaj9qu8TPdJ7kSAgUeRxWNngXlcNIGt4gexZGKVGcqZpqqWordXb_he1izY',
  response: {
    attestationObject: 'o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVjFPdxHEOnAiLIp26idVjIguzn3I' +
      'pr_RlsKZWsa-5qK-KBFAAAAAAAAAAAAAAAAAAAAAAAAAAAAQQHSlyRHIdWleVqO24-6ix7JFWODqDWo_arvEz3Se' +
      '5EgIFHkcVjZ4F5XDSBreIHsWRilRnKmaaqlqK3V2_4XtYs2pQECAyYgASFYID5PQTZQQg6haZFQWFzqfAOyQ_ENs' +
      'MH8xxQ4GRiNPsqrIlggU8IVUOV8qpgk_Jh-OTaLuZL52KdX1fTht07X4DiQPow',
    clientDataJSON: 'eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiYUVWalkxQlhkWHBw' +
      'VURBd1NEQndOV2Q0YURKZmRUVmZVRU0wVG1WWloyUSIsIm9yaWdpbiI6Imh0dHBzOlwvXC9kZXYuZG9udG5lZWRh' +
      'LnB3IiwiYW5kcm9pZFBhY2thZ2VOYW1lIjoib3JnLm1vemlsbGEuZmlyZWZveCJ9',
    transports: [],
  },
  type: 'public-key',
  clientExtensionResults: {},
};
const attestationNoneChallenge = isoBase64URL.fromUTF8String(
  'hEccPWuziP00H0p5gxh2_u5_PC4NeYgd',
);

const verifyP521Attestation = () =>
  verifyRegistrationResponse({
    response: {
      id: 'ZYc2CzRyI_lrl6uaLhpb3SfPZXvbhN40BfBQYSYJ6w4',
      rawId: 'ZYc2CzRyI_lrl6uaLhpb3SfPZXvbhN40BfBQYSYJ6w4',
      response: {
        attestationObject:
          'o2NmbXRmcGFja2VkZ2F0dFN0bXSjY2FsZzgjY3NpZ1iLMIGIAkIBOT0gx7NJYZy6yCA73Zw1lbXFi-BzEjTQBTOianyce-OWGXA1KBvMdERy9rJVEvPyyBCdc-9aUdtD0tce8yk3gqUCQgEfie6pDUGeQmwieXxpBNPvtkCHkBVhU6PHGlr_4OG9qExct0-7xVxt47nCAOcyUfogQlNkDq_47mWX98oHvHTiDWN4NWOBWQQoMIIEJDCCAgygAwIBAgIQHblD45jA6XfB1PTiOQZUcTANBgkqhkiG9w0BAQ0FADB0MSowKAYDVQQDDCFGaWRvbnQgRW50ZXJwcmlzZSBSb290IENBIFJTQTQwOTYxFTATBgNVBAoMDEpvaG4gQnJhZGxleTEiMCAGA1UECwwZQXV0aGVudGljYXRvciBBdHRlc3RhdGlvbjELMAkGA1UEBhMCQ0EwHhcNMjYwMTAxMDAwMDAwWhcNNDYwMTAxMDAwMDAwWjBrMQswCQYDVQQGEwJDQTEPMA0GA1UECgwGRklET250MSIwIAYDVQQLDBlBdXRoZW50aWNhdG9yIEF0dGVzdGF0aW9uMScwJQYDVQQDDB5GSURPbnQgUC01MjEgQmF0Y2ggQXR0ZXN0YXRpb24wgZswEAYHKoZIzj0CAQYFK4EEACMDgYYABAHQXTmanY_NVsuMFdOGLxAhJtRDfbtA69JWuCjNsBD2NcapcgbUrtq1B_GsNVN5jL7HeWgcqZ_M_ofWVoYiT2NGgwFHvCvlWZb7DD2hBTrgF68kuoNVWI0h0zwrKPhPLRh_7o19egY9pzt4sESGD8YWsnVM4TYAfPrp9KwNPTVItI86F6NDMEEwDAYDVR0TAQH_BAIwADAOBgNVHQ8BAf8EBAMCB4AwIQYLKwYBBAGC5RwBAQQEEgQQ3q2-7wAAAAAAAN6tvu8AADANBgkqhkiG9w0BAQ0FAAOCAgEAsDmCgpp9sHMQZ0b3TgMDoH84PStOjbwu8jUBBzHwuJlbgvd3yRCCcbDV8Kkv6RsWt2t7_tt05pRGpgI9dua5dS8HxHkurK4b3oosXuHt1GULO6ZdM-vvFbMaMZKFcgTdctzflZJsRg4E-oL_xT747aP3Vq2VzpdikQdQqoEFSAhjsxBQoHixPu0L_nKgnUJY6AyqRo-i_2Y0Pp5FqvKFNz5NiAUyqixfUybCNnhPGXwU-YbLqwaWbD5fteC5dy___iRaPw5xJLXX_ByawdkUP2PwvLBFx-CXhT3JH7a1Xg-xZJztPwmsed4TDCGi93X1DbFNmQSiI06A6lBYQLXIYziPFlmAiqispLo48dK1v59IfO_25qFOEDmtb-XHYgfR19r9p0-1jfAoRVmrEBP7-a38kZsiO0eo4BRTAmxd6I_BzlrthkUs1KQ1fUJS9hz34EtvMuug87-IbzPMBgFddQlmLxboAFK4gOP6q7geRJTxh1Xfe_mDc0BhYPBqbzZMocruWnoA3ox56IPLxTojNFPNOP4UXMeLdlvXFJgtbDU-Ni9BnLYcPhG0zX98XZvs-Ukao3i1z6_JexBR6DFThZpKqul8i2_FKQqlST1CQBbyQMAHyknWnSogV1D4j2dsMqJ0kFtjTiusAPV14URRK_yNGROzbMxU2wKqaLN34uNoYXV0aERhdGFY0yx3osFfbD21GxqNNWHYuylysrNt4cQvP6fS-rkSjvdSxQAAAAferb7vAAAAAAAA3q2-7wAAACBlhzYLNHIj-WuXq5ouGlvdJ89le9uE3jQF8FBhJgnrDqUBAgM4IiACIVgwsN3lAtaeHoLb3_EqkZA-gDSA-aARqTcB5Nfme8JG4gCkqvMisRDJP0tYKiv9ikz1IlgwuTS2y-jOnQhXK12jLT-24YecrAp_OlHa6gYVUmD0oV15iuoQd9gh3roQGhVU1Vo7oWtjcmVkUHJvdGVjdAI',
        clientDataJSON:
          'eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiei1ITkdnZHkzV2w1MExPZVprLVY4N1hnaV9GWi1kX1VFSXVJWGxkNnpFMCIsIm9yaWdpbiI6Imh0dHBzOi8vdG9vbHMucGFzc2tleXMuZGV2IiwiY3Jvc3NPcmlnaW4iOmZhbHNlfQ',
        transports: [
          'usb',
        ],
        publicKeyAlgorithm: -35,
        authenticatorData:
          'LHeiwV9sPbUbGo01Ydi7KXKys23hxC8_p9L6uRKO91LFAAAAB96tvu8AAAAAAADerb7vAAAAIGWHNgs0ciP5a5ermi4aW90nz2V724TeNAXwUGEmCesOpQECAzgiIAIhWDCw3eUC1p4egtvf8SqRkD6ANID5oBGpNwHk1-Z7wkbiAKSq8yKxEMk_S1gqK_2KTPUiWDC5NLbL6M6dCFcrXaMtP7bhh5ysCn86UdrqBhVSYPShXXmK6hB32CHeuhAaFVTVWjuha2NyZWRQcm90ZWN0Ag',
      },
      type: 'public-key',
      clientExtensionResults: {
        credProps: {
          rk: true,
        },
      },
      authenticatorAttachment: 'cross-platform',
    },
    expectedChallenge: 'z-HNGgdy3Wl50LOeZk-V87Xgi_FZ-d_UEIuIXld6zE0',
    expectedOrigin: 'https://tools.passkeys.dev',
    expectedRPID: 'tools.passkeys.dev',
  });
