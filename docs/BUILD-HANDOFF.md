# HumanKey implementation handoff

**Status, 23 December 2026.** The first PR delivers the library half of this handoff against base commit 3fbb019: `@human-key/core` with the JCS subset and `actionDigest` (reproducing the shared vectors), strict `civic-lab/0.1` action parsing, the six private records behind a transactional `Store` interface with an in-memory implementation, WebAuthn-shaped authenticator and verifier interfaces with an Ed25519 verifier and a test-only software authenticator, enrollment and approval ceremonies with one-attempt challenges and consume-and-receipt in one transaction, `ControllerReceipt` as a compact EdDSA JWS aligned with the KeyChain verifier (RFC 7638 `kid`, canonical segments, issuer descriptors), recovery cases with hold, alerts, review, appeal and atomic rotation, and the private `status(subject, polity)` lookup. All acceptance scenarios below run under `npm test` with a fixed clock and the test authenticator; `npm run demo:recovery` shows the old receipt rejected and a new approval accepted for the same subject. Not yet delivered: the SQL store and migrations, a maintained WebAuthn library adapter and real passkeys (`npm run test:webauthn`), the HTTP endpoints and their rate limiting, and the admission adapter. See the README's "What is implemented".

Start from main and inspect docs/TECHNICAL-DESIGN.md. Avoid unrelated work on dev. Compare any existing implementation in the selected checkout before creating modules. The first PR delivers local enrollment and action-bound authentication with synthetic accounts. The second implements recovery and an admission adapter.

## Modules and storage

Use existing repository conventions. For an empty service, propose strict TypeScript, a maintained WebAuthn server/browser pair and a transactional SQL store. Pin dependencies and migrations. Use a development relying party on localhost with an explicit origin allowlist. Separate configuration from fixture values.

| Private record | Required fields and invariant |
|---|---|
| account | account_id, status, credential_epoch, created_at. Never recycle IDs |
| credential | unique credential_id, account_id, public_key, sign_count, backup flags, status |
| binding | account_id, polity, random subject. Unique on (account_id, polity) and (polity, subject) |
| ceremony | request, purpose, session, challenge, action_digest, expiry, consumed_at. Single use |
| recovery_case | case_id, account_id, state, hold_until, reviewer, decision_ref |
| outbox | event_id, account_id, epoch, event_kind, delivery_state. Idempotent delivery |

Never collect biometric samples. Keep the eligibility slot in the polity's admission service. HumanKey maps the recovered account back to the existing subject. A second device attaches to that account through a separately authorized enrollment ceremony.

## Proposed interfaces and ceremony

1. POST /v1/enrollment/options followed by /v1/enrollment/finish. Bind a fresh server challenge to the onboarding session and intended account. Verify expected origin, RP ID, ceremony type, challenge and user verification with the library. Persist public credential material and reject reassignment. A successful new account has no automatic membership.
2. POST /v1/approval/options accepts a request reference from an authenticated session. Resolve its immutable action from the trusted request store. Render exact human-readable fields from that record, including the choice and recipient. Store a fresh random challenge bound server-side to the action digest, session, subject, epoch, purpose and deadline. Cancel produces no receipt.
3. POST /v1/approval/finish verifies WebAuthn authentication against stored public material and checks the challenge binding, current state and session. Treat counter anomalies according to authenticator capabilities and reviewed risk policy. In one transaction consume the ceremony and write the receipt event. Return ControllerReceipt under the shared profile to the trusted relying service. Keep private action data out of logs.
4. POST /v1/recovery opens a case through a rate-limited channel with generic replies. On credible risk suspend issuance, alert existing channels and require independent review for lost-all-device recovery. Record denial and appeal. At completion rotate credentials, increase epoch, close pending ceremonies and publish a revocation event atomically. A stale grant must fail even if notification delivery is delayed.
5. Implement private status(subject, polity) returning epoch and active state to the authorized verifier only. Do not expose a public account lookup.

## Acceptance tests

Use a virtual authenticator and a fixed test clock. Separate real ceremony tests from mocked controller receipts. Expect success for a new enrollment followed by a verified approval, and failure for wrong origin, RP ID, session, purpose, stale epoch, missing UV, changed proposal, cancelled request and concurrent duplicate finishes. Test two authenticators, two polities and loss of all authenticators. Verify scoped subjects differ across polities and remain stable after recovery. Verify no private credential or account identifier appears in public output.

For the admission adapter, return provider, domain, assurance description, active status, expiry and appeal reference. Roster evidence must be described as roster evidence. Reject unknown providers and do not silently treat lack of enrollment as fraud. Evaluate inclusion and recovery with consenting volunteers before handling real decisions.

Suggested scripts to add are `npm test`, `npm run test:webauthn` and `npm run demo:recovery`. The demo must show the old receipt rejected and a new approval accepted for the same subject. No live identity service is required.

## Cross-repository handoff

[Contract and test cases](https://github.com/lehelkovach/key-chain-network/blob/741eee771a89d28a665d9941d0d3a0f1b06b6082/docs/INTEGRATION-PROFILE.md) · [GovernChain](https://github.com/lehelkovach/govern-chain/blob/75f5babb74f8bdd7a266782845c0d6604cbc34ff/docs/SOVEREIGNTY-WHITEPAPER.md) · [KeyChain](https://github.com/lehelkovach/key-chain-network/blob/443b6bc681ccf5e77d5ed6251c879ee17c23006b/docs/SOVEREIGNTY-WHITEPAPER.md)

Use the pinned design snapshots above for context. Read [this project's white paper](SOVEREIGNTY-WHITEPAPER.md) and use the current checkout for implementation. Start with a failing fixture, make the smallest change that passes, then add denial cases. Keep fixture credentials synthetic and record any incompatible interfaces. Report the exact base commit, changed files, commands and results, remaining assumptions and rollback instructions in each implementation PR. A passing simulation is insufficient for production voting.
