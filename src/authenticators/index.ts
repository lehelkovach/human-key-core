// Production-safe exports. TestAuthenticator is intentionally NOT re-exported
// here; import it from '@human-key/core/test-authenticator' in tests only.
export * from './types.js';
export * from './webauthn/index.js';
export { Ed25519WebAuthnVerifier, ed25519Verify, ed25519PublicKeyObject, ed25519PrivateKeyFromSeed } from './ed25519-verifier.js';
export { rpIdMatchesOrigin, parseAuthenticatorData, parseClientData, encodeCoseEd25519Key, parseCoseEd25519Key, signedData } from './webauthn-bytes.js';
