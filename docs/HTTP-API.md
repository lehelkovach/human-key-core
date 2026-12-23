# HumanKey HTTP API

The HTTP surface over the library (`src/http/`, `node:http` only). JSON in,
JSON out. Start it with `npm run serve`; configuration is in
[`.env.example`](../.env.example). Everything below is served by
`createHumanKeyServer` from `@human-key/core/http`; the demo page is an
opt-in extra.

## Conventions

- **Media type.** Every `POST`/`PUT` must send `Content-Type: application/json`
  (optionally `; charset=utf-8`). Anything else is `415 UNSUPPORTED_MEDIA_TYPE`.
  Bodies over 64 KiB are `413 PAYLOAD_TOO_LARGE`.
- **Strict bodies.** Each route lists the exact members it accepts. A missing
  required member, an unknown member or a wrong type is `400 BAD_REQUEST`;
  invalid JSON or a non-object body is `400 MALFORMED_JSON`.
- **Errors.** `{"error": "<CODE>", "message": "..."}`. Library codes keep their
  names (`CEREMONY_CONSUMED`, `STALE_EPOCH`, `COUNTER_ANOMALY`, …) and map to
  400 (malformed or failed verification), 401 (no session), 403 (wrong
  session, origin or token), 404, 409 (consumed, cancelled, suspended, revoked,
  stale epoch, changed proposal), 410 (expired ceremony), 429 (recovery rate
  limit). Messages never contain action data.
- **Sessions.** An opaque token `hks_…` issued by the enrollment or sign-in
  options call, returned in the body as `session` and as an `HttpOnly;
  SameSite=Strict` cookie `humankey-session` (`Secure` when any origin is
  https). Send it back as the cookie (browsers) or as `Authorization: Bearer
  hks_…`. It is anonymous until the ceremony finishes, then bound to the
  account for `HUMANKEY_SESSION_TTL_SECONDS`. Completing a recovery case signs
  the account out everywhere. Sessions live in memory.
- **Cross-site.** A cookie session must send an `Origin` header that is on the
  allowlist (`403 ORIGIN_REQUIRED` / `403 ORIGIN_NOT_ALLOWED`). An `Origin`
  that is present and not allowed is refused for every state-changing request.
- **Credentials on the wire.** `credential` members take the JSON form of a
  `PublicKeyCredential` (`credential.toJSON()` in the browser): `id`, optional
  `rawId` (must equal `id`), optional `type: "public-key"`, optional
  `authenticatorAttachment` and `clientExtensionResults`, and `response` with
  base64url members: `clientDataJSON` and `attestationObject` (plus optional
  `transports`, `authenticatorData`, `publicKey`, `publicKeyAlgorithm`) for
  registration; `clientDataJSON`, `authenticatorData`, `signature` and optional
  `userHandle` for assertions.
- **Responses** carry `Cache-Control: no-store`, `X-Content-Type-Options:
  nosniff` and `Referrer-Policy: no-referrer`.

## Public

### `GET /.well-known/humankey/issuer.json`

The issuer descriptor a verifier loads into its trust store: `issuer`, `typ`
(`civic-lab/ControllerReceipt+jws`), `kid` (RFC 7638 thumbprint) and
`publicKeyJwk` (OKP/Ed25519).

```sh
curl -s http://localhost:8787/.well-known/humankey/issuer.json
```

### `POST /v1/receipts/verify`

Body `{ "jws": string, "expect"?: { aud?, polity?, request?, actionDigest?, subject? } }`.
Verifies a `ControllerReceipt` JWS against this service's own key and current
status (epoch and active state). Always `200`: `{ "valid": true, "receipt" }`
or `{ "valid": false, "error": "<ReceiptError code>", "message" }`. A relying
service should verify independently with the descriptor and `GET /v1/status`;
this route exists for demonstrations and diagnostics.

## Devices (session)

### `POST /v1/enrollment/options`

Body `{}` or `{ "mode": "new-account" }` for a new account; `{ "mode":
"add-device" }` with an authenticated session to attach another passkey to
the same account; `{ "mode": "recovery", "caseId", "accountId" }` to attach
the first passkey of a new epoch after a completed recovery case. Returns
`{ ceremonyId, mode, publicKey, session }` where `publicKey` is a
`PublicKeyCredentialCreationOptionsJSON` (`rp`, `user` with a random handle
and generic labels, `challenge`, `pubKeyCredParams` EdDSA then ES256,
`authenticatorSelection` requiring user verification and a resident key,
`attestation: "none"`, `timeout`). Sets the session cookie. `409
ALREADY_AUTHENTICATED` if a logged-in session asks for a new account.

### `POST /v1/enrollment/finish`

Body `{ "ceremonyId", "credential" }` with the session from the options
call. Verifies the registration (client data, origin allowlist, RP ID hash,
UP and UV, attested credential data, attestation `none` or packed
self-attestation) and stores the credential. `201 { accountId, credentialId,
credentialEpoch, session, expiresAt }`; the session is now authenticated.
Each ceremony allows one attempt.

### `POST /v1/enrollment/cancel`, `POST /v1/approval/cancel`

Body `{ "ceremonyId" }` with the ceremony's session. `204`. The ceremony is
consumed and no receipt or event is written.

### `POST /v1/session/options` and `POST /v1/session/finish`

Sign-in for a returning device. Options body `{}` returns `{ ceremonyId,
publicKey, session }` where `publicKey` is a
`PublicKeyCredentialRequestOptionsJSON` without `allowCredentials` (the
authenticator offers its discoverable credential). Finish body `{ "ceremonyId",
"credential" }` returns `200 { accountId, credentialId, credentialEpoch,
session, expiresAt }` and binds the session. Revoked credentials and unknown
credentials are refused (`409 CREDENTIAL_REVOKED`, `404 UNKNOWN_CREDENTIAL`).

### `GET /v1/session`, `POST /v1/session/logout`

`GET` returns `{ authenticated, accountId, expiresAt }`. `POST` with body `{}`
ends the session (`204`, clears the cookie).

### `POST /v1/subjects`

Body `{ "polity" }`, authenticated. Returns `{ polity, subject }`: the
opaque subject this account has in that polity, created on first use. This
is what the owner gives the polity's admission service; the account id never
leaves HumanKey's private records except to its owner.

### `POST /v1/approval/options`

Body `{ "requestRef", "purpose"? }`, authenticated. Resolves the immutable
action from the trusted request store, renders `display` (`polity`, `aud`,
`request`, `action`, `expiresAt`, and `choice`/`motion` or `resource`) and
returns `{ ceremonyId, purpose, display, publicKey }` with
`publicKey.allowCredentials` listing the account's active credentials and
`userVerification: "required"`. The challenge is bound server-side to the
action digest, session, subject, epoch, purpose and deadline. A ballot for
another subject is `400 SUBJECT_MISMATCH`; an agent action is `400
HUMAN_REQUIRED`.

### `POST /v1/approval/finish`

Body `{ "ceremonyId", "credential", "purpose"? }`, authenticated with the
same session. Re-resolves the action (a changed proposal is `409
BINDING_MISMATCH`), checks the epoch, verifies the assertion including the
signature counter (a counter that does not increase is `400
COUNTER_ANOMALY`, recorded as a `credential.counter_anomaly` event), then in
one transaction consumes the ceremony, updates the counter and writes the
receipt event. `200 { receipt, jws }`.

```sh
# Bearer flow with a device that speaks JSON. The browser demo does the same with cookies.
S=$(curl -s -X POST localhost:8787/v1/enrollment/options -H 'content-type: application/json' -d '{}')
SESSION=$(echo "$S" | sed 's/.*"session":"\([^"]*\)".*/\1/')
# ... run navigator.credentials.create with $S.publicKey, then:
curl -s -X POST localhost:8787/v1/enrollment/finish -H 'content-type: application/json' \
  -H "authorization: Bearer $SESSION" -d '{"ceremonyId":"cer_…","credential":{…}}'
curl -s -X POST localhost:8787/v1/subjects -H 'content-type: application/json' \
  -H "authorization: Bearer $SESSION" -d '{"polity":"coop-a"}'
curl -s -X POST localhost:8787/v1/approval/options -H 'content-type: application/json' \
  -H "authorization: Bearer $SESSION" -d '{"requestRef":"req-007"}'
```

## Recovery

### `POST /v1/recovery` (the person's channel)

Body `{ "accountId", "lostAllAuthenticators": boolean, "channel"? }`.
Unauthenticated, rate limited per remote address (default 5 per 15 minutes,
`429 RATE_LIMITED`). Always `202 { "status": "accepted", "message" }`
whether or not the account exists or already has a case: the reply is
generic. Opening a case suspends issuance, writes an audit event and an
alert for every registered device. The case id reaches the owner through
those alerts and the operator through the routes below, never through this
reply.

### `POST /v1/recovery/cases/:caseId/appeal`

Body `{ "appealRef" }`. Same channel rules and the same generic `202`.

### `POST /v1/recovery/cases/:caseId/cancel`

Body `{}`. Either an authenticated session of the account the case belongs
to (the owner stopping it from a registered device; other accounts see
`404`) or an operator token. Issuance resumes. Returns the case.

### Operator routes (operator bearer token)

- `GET /v1/recovery/cases?accountId=…` → `{ cases: [...] }`
- `GET /v1/recovery/cases/:caseId` → the case
- `POST /v1/recovery/cases/:caseId/review` body `{ "decision": "approve" | "deny", "decisionRef", "reviewer"? }` (defaults to the token id)
- `POST /v1/recovery/cases/:caseId/complete` body `{}` → `{ caseId, accountId, previousEpoch, newEpoch, revokedCredentials, closedCeremonies, sessionsRevoked }`. Refused while the hold is active (`409 HOLD_ACTIVE`) or review is outstanding (`409 REVIEW_REQUIRED`).

```sh
OP='authorization: Bearer replace-with-a-long-random-operator-token'
curl -s "localhost:8787/v1/recovery/cases?accountId=acct_…" -H "$OP"
curl -s -X POST localhost:8787/v1/recovery/cases/case_…/review -H "$OP" \
  -H 'content-type: application/json' -d '{"decision":"approve","decisionRef":"review-2026-12-23-1"}'
curl -s -X POST localhost:8787/v1/recovery/cases/case_…/complete -H "$OP" -H 'content-type: application/json' -d '{}'
```

After completion the person enrols the new device with `POST
/v1/enrollment/options` in `recovery` mode; the account keeps its subjects.

## Relying service

### `PUT /v1/requests/:requestRef` (operator bearer token)

Body: the immutable `civic-lab/0.1` action. Parsed strictly (`400
INVALID_SCHEMA` and friends); `action.request` must equal the path
reference. `204`. This fills the trusted request store the approval
ceremony resolves from; in a deployment the store is GovernChain's and this
route is replaced by that integration.

```sh
curl -s -X PUT localhost:8787/v1/requests/req-007 -H "$OP" -H 'content-type: application/json' -d @test/vectors/ballot.json
```

## Verifier

### `GET /v1/status/:polity/:subject` (verifier bearer token)

`200 { "epoch": n, "active": bool }` or `404 SUBJECT_UNKNOWN`. Without a
valid verifier token: `403 VERIFIER_TOKEN_REQUIRED`. There is no public
account lookup and no route that takes an account id from a verifier.

```sh
curl -s localhost:8787/v1/status/coop-a/pSHwUV7twAzWB39msywSRA -H 'authorization: Bearer replace-with-a-long-random-verifier-token'
```

## Demo (`HUMANKEY_DEMO=1`, the default of `npm run serve`)

- `GET /`, `/demo.js`, `/demo.css`: the browser page (`web/`), served with a
  strict Content Security Policy.
- `POST /v1/demo/ballot`, body `{}`, authenticated: registers the sample
  `ballot.cast` from the shared vectors for the caller's subject in `coop-a`
  and returns `{ requestRef, action }`. A stand-in for the relying service;
  not for deployments.

## Environment

| Variable | Meaning | Default |
| --- | --- | --- |
| `HUMANKEY_RP_ID` | WebAuthn RP ID (host name) | required |
| `HUMANKEY_RP_NAME` | `rp.name` shown by the authenticator | `HumanKey` |
| `HUMANKEY_ORIGINS` | Comma list of exact allowed origins within the RP ID; http only for localhost | required |
| `HUMANKEY_ISSUER` | Receipt issuer name | required |
| `HUMANKEY_SIGNING_SEED_HEX` | 32-byte Ed25519 seed, hex; development only | required unless ephemeral |
| `HUMANKEY_EPHEMERAL_KEY` | `1` to run with a random key and a loud warning | unset |
| `HUMANKEY_HOST`, `HUMANKEY_PORT` | Listen address | `127.0.0.1`, `8787` |
| `HUMANKEY_VERIFIER_TOKENS` | `id=token` list for `GET /v1/status` | none (route unreachable) |
| `HUMANKEY_OPERATOR_TOKENS` | `id=token` list for request registration and recovery review | none |
| `HUMANKEY_RECOVERY_HOLD_SECONDS` | Hold before a case can complete | `86400` |
| `HUMANKEY_SESSION_TTL_SECONDS` | Authenticated session lifetime | `43200` |
| `HUMANKEY_DEMO` | `1` serves the demo page and ballot route | `1` |

The store behind `npm run serve` is in memory: accounts, credentials,
cases and sessions are gone on restart. A durable store is the next piece
of work (README, "Still planned").
