# HumanKey • What can a digital institution know about a human?

## A limited claim with practical consequences

A participant replaces a phone between two meetings. The cooperative must restore access without granting a second vote or exposing the person's memberships elsewhere. The enduring object is a governed account relationship. Devices and keys can change. Admission and voting rights belong to the community's rules.

HumanKey supplies evidence about a human controller and the action presented to them. KeyChain checks the authority to perform that action. GovernChain decides who has standing. Keep the following claims independently testable.

| Claim | Evidence | What remains uncertain |
|---|---|---|
| Credential control | Valid relying-party-bound authentication ceremony | Who originally enrolled |
| Local verification | Authenticator reports user verification | Whether a PIN or biometric was used, whether coercion occurred |
| Action approval | Fresh challenge bound to the displayed revision and action | Whether the display was trustworthy and the person understood it |
| Uniqueness in a domain | Explicit admission process, duplicate review and appeal | Global uniqueness or accuracy beyond the provider's population |
| Membership | Polity-specific admission and current status | Eligibility for a particular decision |

### Relationship to the original design

The [earlier technical design](TECHNICAL-DESIGN.md) explores biometric anchoring, a Guardian and a non-transferable identity. Preserve the Guardian as the user's approval surface. It shows the relying party, proposed action, scope, duration and consequence before requesting confirmation. A non-transferable record can describe an issuer's policy. A token, DID or device identifier alone cannot establish one living person per account.

The first implementation uses [WebAuthn](https://www.w3.org/TR/webauthn-2/) with local verification and a scoped membership adapter. No biometric enrollment database, mandatory NFT, public identity ledger or global duplicate claim. A synced passkey can work across devices. Document that property in any assurance statement. Make alternative enrollment and human appeal available before attempting a real pilot.

### Recovery is political

An enrollment officer who can silently replace a credential can exercise power over a member. Require an audit record, independent review for exceptional recovery, notification through an existing channel where available, a hold while contested and a route to restore access. Rotate credentials under the same membership slot. Invalidate outstanding grants. Preserve prior accepted actions as historical events subject to challenge.

Use an independent opaque subject per polity. Keep the mapping in a restricted identity store. Minimize timestamps in exports and exclude contact information, credentials and recovery evidence. Pairwise identifiers limit simple joins. Colluding operators can still correlate traffic or shared enrollment data. Document administrators who can make that link and why.

### Evaluation

Measure successful enrollment and recovery, false rejection, reported duplicate admissions, time to appeal and completion without a smartphone. Report the denominator and admission method for each. A fixture with three issued memberships demonstrates roster enforcement only. Any stronger claim requires an independently evaluated personhood provider, accessibility testing and dispute handling.

## Design record

21 December 2026 • Proposal for review. [Implementation plan](BUILD-HANDOFF.md) · [Shared lab contract](https://github.com/lehelkovach/key-chain-network/blob/741eee771a89d28a665d9941d0d3a0f1b06b6082/docs/INTEGRATION-PROFILE.md)

