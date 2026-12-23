export { StandardWebAuthnVerifier, type StandardWebAuthnVerifierOptions } from './verifier.js';
export { parseAttestationObject, verifyAttestationStatement, type AttestationFormat, type AttestationObject } from './attestation.js';
export { parseCoseKey, encodeCoseKey, verifyWebAuthnSignature, ecdsaDerToP1363, ecdsaP1363ToDer, publicKeyObject, isSupportedAlgorithm, type CoseKey, type CoseAlgorithm } from './cose.js';
export { decodeCbor, encodeCbor, type CborValue, type CborMap, type CborKey } from './cbor.js';
