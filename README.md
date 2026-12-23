# human-key-core

**Start here for the cyber-sovereignty design** · [White paper](docs/SOVEREIGNTY-WHITEPAPER.md) · [Build handoff (implementation spec)](docs/BUILD-HANDOFF.md) · [HumanKey v0 for Patronus](docs/patronus/HUMANKEY-V0.md) · [Shared test profile](https://github.com/lehelkovach/key-chain-network/blob/741eee771a89d28a665d9941d0d3a0f1b06b6082/docs/INTEGRATION-PROFILE.md)

**HumanKey** supplies evidence that a specific human controller, on a device
they hold, approved a specific action — and nothing more. It does not decide
who is a member (GovernChain's admission does), and it does not decide what an
action may do (KeyChain's authorization does). The three claims are kept
independently testable; see the [white paper](docs/SOVEREIGNTY-WHITEPAPER.md).

## Current direction

- **Passkeys first.** Approval is a WebAuthn assertion, with user verification
  performed on the device, over a fresh challenge that the server bound to the
  exact action, session, account epoch, purpose and deadline.
- **Controller evidence, not identity.** HumanKey issues a signed
  `ControllerReceipt` naming an opaque per-polity subject. It never states who
  enrolled, whether a PIN or biometric was used, or whether the display was
  trustworthy.
- **Nothing speculative in the first cycle.** No biometric database, no
  soulbound NFT, no public identity ledger, no global uniqueness claim. Those
  parts of the original design return only with a measured need and their own
  review ([HUMANKEY-V0](docs/patronus/HUMANKEY-V0.md), "When the deferred parts
  come back").
- **Recovery is a first-class, audited operation.** A hold, alerts to every
  registered device, independent review for lost-all-device cases, atomic
  credential rotation, and the same subject afterwards.

## What is implemented

This repository now contains `@human-key/core`, a strict TypeScript library
and HTTP service with **zero runtime dependencies** (Node 22, `node:crypto`,
`node:http`, `node:test`). It covers the [build handoff](docs/BUILD-HANDOFF.md)
up to, but not including, a durable store and the admission adapter.

| Module | What it does |
| --- | --- |
| `src/canonical/` | RFC 8785 JCS subset and `actionDigest` for `civic-lab/0.1`; reproduces [`test/vectors/civic_lab_v0_1.json`](test/vectors/civic_lab_v0_1.json) byte for byte |
| `src/core/records.ts` | Strict parse of `ballot.cast` and `explanation.read` (exact keys, allowed choices, 1–120 s lifetime, `issuedAt <= now < expiresAt`) with typed errors |
| `src/core/store.ts` | The private records (account, credential, binding, ceremony, recovery_case, outbox) behind a `Store.transaction(fn)` interface, plus an in-memory implementation that is atomic and serialized |
| `src/authenticators/webauthn/` | The production `StandardWebAuthnVerifier` over `node:crypto` alone: a minimal CBOR decoder, COSE keys for ES256 (P-256) and EdDSA (Ed25519), strict DER handling for ECDSA signatures, attestation `none` and packed self-attestation (other formats and certificate chains are refused with a typed error, not pretended), rpIdHash, UP/UV flags, AAGUID, monotonic signature counter |
| `src/authenticators/` | WebAuthn-shaped `Authenticator` and `WebAuthnVerifier` interfaces with real byte formats; the older Ed25519-only verifier; a **test-only** deterministic `TestAuthenticator` (EdDSA or ES256, `none` or packed, stale counters on request) on its own entry point |
| `src/core/ceremony.ts` | Enrollment, approval and sign-in options/finish and cancel: fresh server-bound challenges, origin allowlist, RP ID, ceremony type, user verification, one challenge one attempt, re-resolution of the immutable action at finish, consume-and-receipt in one transaction, counter anomalies recorded as `credential.counter_anomaly` events |
| `src/core/receipt.ts` | `ControllerReceipt` as a compact EdDSA JWS (`typ: civic-lab/ControllerReceipt+jws`, `kid` = RFC 7638 JWK thumbprint, canonical JSON segments), `verifyControllerReceipt`, `checkReceiptStatus`, issuer descriptors; deterministic example in [`test/vectors/controller_receipt_example.json`](test/vectors/controller_receipt_example.json) |
| `src/core/recovery.ts` | Recovery cases with hold, outbox alerts, review, denial and appeal, and atomic completion (revoke, bump epoch, close ceremonies, emit revocation) |
| `src/status.ts` | Private `status(subject, polity) → {epoch, active}` for authorized verifiers only |
| `src/http/` | The HTTP surface over `node:http` ([`docs/HTTP-API.md`](docs/HTTP-API.md)): enrollment, approval and sign-in routes, subjects, receipt verification, the rate-limited generic recovery channel with owner cancel and operator review, `PUT /v1/requests/:ref` into the trusted request store, `GET /v1/status/:polity/:subject` behind verifier tokens, `/.well-known/humankey/issuer.json`; opaque `HttpOnly SameSite=Strict` cookie or bearer sessions; JSON only with exact-member validation; configuration from `HUMANKEY_*` ([`.env.example`](.env.example)) |
| `web/` | The browser demo served at `GET /`: enrol a passkey, approve the sample ballot, see and verify the receipt JWS, replay the finished ceremony and watch it fail |

```sh
npm install              # typescript is the only (dev) dependency
npm test                 # build, then node:test against the acceptance scenarios (software authenticator)
npm run test:webauthn    # the same flow with a real passkey in headless Chromium (needs a global Playwright; skips otherwise)
npm run serve            # HTTP service; see .env.example (set HUMANKEY_EPHEMERAL_KEY=1 to try it without a seed)
npm run demo:recovery
```

The tests cover the handoff's acceptance list: enrollment then verified
approval; failure for wrong origin, RP ID, session, purpose, stale epoch,
missing user verification, changed proposal, cancelled request and concurrent
duplicate finishes; two authenticators on one account; two polities with
different subjects that stay stable after recovery; loss of all authenticators
followed by recovery, with the old receipt rejected and a new approval accepted
for the same subject; and no account or credential identifier in any receipt.
The verifier has its own vectors built from `node:crypto` keys for both
algorithms (wrong rpIdHash, missing UV, wrong challenge, origin not allowed,
counter regression, unsupported attestation formats, malformed CBOR). The HTTP
tests run the routes through a `node:http` client, and `npm run test:webauthn`
drives the demo page in headless Chromium with a CDP virtual authenticator:
enrol, approve, verify, replay refused, counter advanced, sign back in — once
with an EdDSA passkey and once with ES256.

### Still planned

- **SQL store.** The `Store` interface is the seam; a transactional SQL
  implementation with pinned migrations is the next step. Today only the
  in-memory store exists, so nothing here is durable: `npm run serve` loses
  accounts, credentials, cases and sessions on restart.
- **Attestation beyond self-attestation.** The verifier accepts `none` and
  packed self-attestation, which is what passkeys return under
  `attestation: "none"`. Certificate-chain attestation and authenticator
  metadata (for risk policy on AAGUIDs) are refused rather than checked.
- **Outbox delivery.** Alerts and revocation events are written to the outbox
  atomically but nothing delivers them yet; the recovery case id reaches the
  owner only through that channel, so a deployment needs a delivery worker.
- **Operational hardening.** The request store should become the GovernChain
  integration instead of `PUT /v1/requests`; the signing key should come from a
  key store rather than a seed; rate limiting is per process and per remote
  address; the demo routes must be off outside demonstrations.
- **Admission adapter.** Membership status (provider, domain, assurance,
  active, expiry, appeal reference) stays in the polity's admission service;
  the adapter described in the handoff is not started.

A passing simulation is not a production voting system. Consenting volunteers,
accessibility testing and dispute handling come before any real decision.

## Documents

| Document | What it covers |
| --- | --- |
| [`docs/SOVEREIGNTY-WHITEPAPER.md`](docs/SOVEREIGNTY-WHITEPAPER.md) | What a digital institution can know about a human; the claims HumanKey makes and does not make |
| [`docs/BUILD-HANDOFF.md`](docs/BUILD-HANDOFF.md) | Implementation spec: records, interfaces, ceremony, acceptance tests, cross-repository contract |
| [`docs/HTTP-API.md`](docs/HTTP-API.md) | Route contract of the HTTP service with curl examples and the environment variables |
| [`docs/patronus/HUMANKEY-V0.md`](docs/patronus/HUMANKEY-V0.md) | HumanKey v0 for Patronus: passkey approval and recovery now; biometrics, tokens and ledgers deferred. Rungs in [`docs/patronus/LADDER.md`](docs/patronus/LADDER.md) |

## Historical design (v0.9)

[`docs/TECHNICAL-DESIGN.md`](docs/TECHNICAL-DESIGN.md) and
[`docs/WHITEPAPER.md`](docs/WHITEPAPER.md) record the original July 2025
design: live face and voice capture under liveness conditions, biometric
embeddings in a user-held vault, a soulbound token anchored to a Layer 1 chain,
decentralized verification nodes and a Layer 2 DAG for authentication traffic,
with biometric rebinding as a first-class operation.

They are kept as the long-term vision and as the record of where the project
started. **Where they conflict with the documents above, they are superseded**:
the first cycle collects no biometrics, mints no token, writes no public
ledger and claims no global uniqueness. What survives directly is the
user-controlled approval surface (the Guardian, now a passkey ceremony) and
rebinding as the common case (now recovery). The mapping is in
[HUMANKEY-V0](docs/patronus/HUMANKEY-V0.md), "Mapping from the v0.9 design".

## Related projects

HumanKey is one piece of a wider set of designs. The ones it touches most
directly:

- [`knowshowgo`](https://github.com/lehelkovach/knowshowgo) — semantic memory
  substrate; a natural home for provenance-bearing identity assertions.
- [`truth-app`](https://github.com/lehelkovach/truth-app) — reasoning workbench
  built on provenance and attribution, where "who asserted this" matters.
- [`key-chain-network`](https://github.com/lehelkovach/key-chain-network) — key
  management, adjacent to the vault and recovery protocol described here.
