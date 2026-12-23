# HumanKey rungs in the Patronus roadmap

Each rung is one reviewable change: a failing test first, then the change, then the test
passing. MVP 1.0 code lives in the Patronus guardian; this repository holds the design.

| Rung | What | Exit (test) | MVP | Status |
|---|---|---|---|---|
| HK-1 | Narrow the design to passkey v0 plus recovery | A design note that PT-G3 implements ([HUMANKEY-V0.md](HUMANKEY-V0.md)) | 1.0 | done (2026-12-17), awaiting the owner's review |
| HK-2 | Second passkey, offline recovery phrase, recovery alerts and delay | A lost device cannot get new mandates; recovery alone does not open the vault | 2.0 | largely implemented (2026-12-23) in this repository: second passkey through an authorized enrollment (`add-device`), recovery case with hold, alerts and independent review, atomic rotation that also signs the account out, revoked credential refused for approval and sign-in; served over HTTP (`docs/HTTP-API.md`) and tested with real passkeys in headless Chromium (`npm run test:webauthn`, EdDSA and ES256) as well as the software authenticator; alert delivery, offline recovery phrase and vault wrapping not started |
| HK-3 | Consent history the owner can read | Every approval and revocation listed with its proposal | 2.0 | open |

The guardian's passkey approval (PT-G3) is done and tested with a software authenticator.
The HK-2 work lives in this repository (`src/core/recovery.ts`, `src/core/ceremony.ts`,
`src/authenticators/webauthn/`, `src/http/`) and now runs against real passkeys; wiring it
to the Patronus guardian and delivering the recovery alerts are still open.
