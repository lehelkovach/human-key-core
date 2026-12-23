# HumanKey v0 for Patronus: passkeys first

17 December 2026 · Design note for rung HK-1 · Status: proposal for the owner's review

## Decision

Patronus needs one thing from HumanKey now: **proof that the owner, on the owner's own
device, approved this exact action.** Platform passkeys (WebAuthn) already give that, on
devices people own, with keys that never leave secure hardware. So HumanKey v0 is a
passkey profile plus recovery, and the biometric, token and ledger parts of the v0.9
design wait until a measured need appears.

## What v0 is

1. **Approval = a passkey assertion over the proposal digest.** The agent freezes a
   proposal (target, fields, data released, cost ceiling, expiry, nonce). Its SHA-256
   digest of the canonical JSON is the WebAuthn challenge. The device signs it after user
   verification (Face ID, fingerprint or PIN, done on the device).
2. **The guardian turns a verified assertion into a signed mandate.** It checks origin,
   RP ID, user verification, the challenge and the credential, then issues a mandate that
   names the credential and the digest of the assertion.
3. **One challenge, one attempt; one proposal, one approval.** A replayed assertion cannot
   mint a second mandate, even on devices whose signature counter stays at zero.
4. **No biometric data leaves the device.** HumanKey stores credential ids and public keys
   only.

Implemented as rung PT-G3 in the Patronus guardian (`packages/guardian`, `approval.mjs`)
on SimpleWebAuthn, and tested with a software authenticator that refuses wrong origins,
wrong RP IDs, other proposals' assertions, unregistered devices, missing user
verification and replays.

## Mapping from the v0.9 design

| v0.9 component | v0 | Why |
|---|---|---|
| Guardian Agent (local, user-controlled) | Kept: the Patronus guardian | It is the part that must exist first |
| Live face and voice capture, embeddings | Deferred | The device's own user verification already binds the owner; storing biometric templates adds legal duties (BIPA, GDPR Art. 9) and breach risk with no MVP benefit |
| Randomised passphrase, challenge questions | Deferred | Knowledge factors add friction and phishing surface that passkeys remove |
| Soulbound token on a Layer 1 chain | Deferred | A public record of identity events is not needed for one owner and is hard to undo |
| Layer 2 DAG for authentication traffic | Deferred | No shared network exists yet to settle on |
| Decentralised verification nodes | Deferred | Verification is local: the guardian checks the signature |
| Rebinding as a first-class operation | Kept as recovery (HK-2) | Lost devices are the common case, not ageing faces |

## Recovery (rung HK-2, MVP 2.0)

- Two passkeys on two devices, plus an offline recovery phrase that wraps the guardian key.
- Recovery starts a waiting period with alerts to every registered device; the owner can
  stop it from any of them.
- A lost device's credential is revoked; it can no longer approve.
- Recovery restores the ability to approve, not the vault: vault keys stay wrapped until
  the owner approves again (Patronus design 5.2).

## Consent history (rung HK-3, MVP 2.0)

Every registration, approval, refusal and revocation is listed for the owner with the
proposal it concerned, in plain words, from the guardian's signed activity log.

## When the deferred parts come back

Each returns only with a measured need and its own design review:

- **Personhood** (one person, one account) when Patronus shares scarce resources between
  owners, such as ComputeNet credits. Prefer an existing proof (for example a
  privacy-preserving credential) over collecting biometrics.
- **Public anchoring** when third parties must check an owner's key history without
  trusting the operator.

## Open questions for the owner

1. Is the deferral of biometrics acceptable for v0 and v1?
2. Which recovery wait (24 hours, 72 hours, 7 days) fits the owner's risk tolerance?
3. Should the v0.9 documents stay as the long-term vision in this repository, marked as
   such (this note proposes yes)?
