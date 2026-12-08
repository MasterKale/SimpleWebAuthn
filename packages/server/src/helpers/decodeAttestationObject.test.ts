import { assert, assertEquals, assertThrows } from '@std/assert';

import { decodeAttestationObject } from './decodeAttestationObject.ts';
import { isoBase64URL, isoUint8Array } from './iso/index.ts';
import { SimpleWebAuthnError } from '../errors/index.ts';

Deno.test('should decode base64url-encoded indirect attestationObject', () => {
  const decoded = decodeAttestationObject(
    isoBase64URL.toBuffer(
      'o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVjEAbElFazplpnc037DORGDZNjDq86cN9vm6' +
        '+APoAM20wtBAAAAAAAAAAAAAAAAAAAAAAAAAAAAQKmPuEwByQJ3e89TccUSrCGDkNWquhevjLLn/' +
        'KNZZaxQQ0steueoG2g12dvnUNbiso8kVJDyLa+6UiA34eniujWlAQIDJiABIVggiUk8wN2j' +
        '+3fkKI7KSiLBkKzs3FfhPZxHgHPnGLvOY/YiWCBv7+XyTqArnMVtQ947/8Xk8fnVCdLMRWJGM1VbNevVcQ==',
      'base64',
    ),
  );

  assertEquals(
    decoded.get('fmt'),
    'none',
  );
  assertEquals(
    decoded.get('attStmt'),
    new Map(),
  );
  assert(decoded.get('authData'));
});

Deno.test('should decode base64url-encoded direct attestationObject', () => {
  const decoded = decodeAttestationObject(
    isoBase64URL.toBuffer(
      'o2NmbXRoZmlkby11MmZnYXR0U3RtdKJjc2lnWEgwRgIhAK40WxA0t7py7AjEXvwGwTlmqlvrOk' +
        's5g9lf+9zXzRiVAiEA3bv60xyXveKDOusYzniD7CDSostCet9PYK7FLdnTdZNjeDVjgVkCwTCCAr0wggGloAMCAQICBCrn' +
        'YmMwDQYJKoZIhvcNAQELBQAwLjEsMCoGA1UEAxMjWXViaWNvIFUyRiBSb290IENBIFNlcmlhbCA0NTcyMDA2MzEwIBcNMT' +
        'QwODAxMDAwMDAwWhgPMjA1MDA5MDQwMDAwMDBaMG4xCzAJBgNVBAYTAlNFMRIwEAYDVQQKDAlZdWJpY28gQUIxIjAgBgNV' +
        'BAsMGUF1dGhlbnRpY2F0b3IgQXR0ZXN0YXRpb24xJzAlBgNVBAMMHll1YmljbyBVMkYgRUUgU2VyaWFsIDcxOTgwNzA3NT' +
        'BZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABCoDhl5gQ9meEf8QqiVUV4S/Ca+Oax47MhcpIW9VEhqM2RDTmd3HaL3+SnvH' +
        '49q8YubSRp/1Z1uP+okMynSGnj+jbDBqMCIGCSsGAQQBgsQKAgQVMS4zLjYuMS40LjEuNDE0ODIuMS4xMBMGCysGAQQBgu' +
        'UcAgEBBAQDAgQwMCEGCysGAQQBguUcAQEEBBIEEG1Eupv27C5JuTAMj+kgy3MwDAYDVR0TAQH/BAIwADANBgkqhkiG9w0B' +
        'AQsFAAOCAQEAclfQPNzD4RVphJDW+A75W1MHI3PZ5kcyYysR3Nx3iuxr1ZJtB+F7nFQweI3jL05HtFh2/4xVIgKb6Th4eV' +
        'cjMecncBaCinEbOcdP1sEli9Hk2eVm1XB5A0faUjXAPw/+QLFCjgXG6ReZ5HVUcWkB7riLsFeJNYitiKrTDXFPLy+sNtVN' +
        'utcQnFsCerDKuM81TvEAigkIbKCGlq8M/NvBg5j83wIxbCYiyV7mIr3RwApHieShzLdJo1S6XydgQjC+/64G5r8C+8AVvN' +
        'FR3zXXCpio5C3KRIj88HEEIYjf6h1fdLfqeIsq+cUUqbq5T+c4nNoZUZCysTB9v5EY4akp+GhhdXRoRGF0YVjEAbElFazp' +
        'lpnc037DORGDZNjDq86cN9vm6+APoAM20wtBAAAAAAAAAAAAAAAAAAAAAAAAAAAAQGFYevaR71ptU5YtXOSnVzPQTsGgK+' +
        'gLiBKnqPWBmZXNRvjISqlLxiwApzlrfkTc3lEMYMatjeACCnsijOkNEGOlAQIDJiABIVggdWLG6UvGyHFw/k/bv6/k6z/L' +
        'LgSO5KXzXw2EcUxkEX8iWCBeaVLz/cbyoKvRIg/q+q7tan0VN+i3WR0BOBCcuNP7yw==',
      'base64',
    ),
  );

  assertEquals(
    decoded.get('fmt'),
    'fido-u2f',
  );
  assert(decoded.get('attStmt').get('sig'));
  assert(decoded.get('attStmt').get('x5c'));
  assert(decoded.get('authData'));
});

Deno.test('should throw when attestationObject does not decode to a map', () => {
  // {"fmt": "none", "attStmt": {}, "authData": h""}
  const map = 'a363666d74646e6f6e656761747453746d74a068617574684461746140';
  // Tag 999, and the "self-described CBOR" tag 55799
  const tags = ['d903e7', 'd9d9f7'];

  for (const tag of tags) {
    const error = assertThrows(
      () => decodeAttestationObject(isoUint8Array.fromHex(`${tag}${map}`)),
      SimpleWebAuthnError,
      'not a CBOR map',
    );
    assertEquals(error.code, 'INVALID_ATTESTATION_OBJECT');
  }
});
